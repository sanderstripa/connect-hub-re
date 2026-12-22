//! Single-use, expiring node operations delivered only to a separately
//! authorized pulling node. No arbitrary commands, endpoint changes, client
//! credentials or root actions. A claim is never redelivered after a failure.
use crate::data::{Store,StoreError,with_pool};
use connect_hub_domain::*;
use rand_core::{OsRng,RngCore};
use zeroize::Zeroizing;
use std::{path::{Path,PathBuf},time::Duration};

fn engine(v:NodeControlEngine)->&'static str{match v{NodeControlEngine::Xray=>"xray",NodeControlEngine::PrivateTunnel=>"private-tunnel"}}
fn parse_engine(v:&str)->Result<NodeControlEngine,StoreError>{match v{"xray"=>Ok(NodeControlEngine::Xray),"private-tunnel"=>Ok(NodeControlEngine::PrivateTunnel),_=>Err(StoreError::InvalidPersisted)}}
fn action(v:NodeControlAction)->&'static str{match v{NodeControlAction::Status=>"status",NodeControlAction::Start=>"start",NodeControlAction::Stop=>"stop",NodeControlAction::Restart=>"restart"}}
fn parse_action(v:&str)->Result<NodeControlAction,StoreError>{match v{"status"=>Ok(NodeControlAction::Status),"start"=>Ok(NodeControlAction::Start),"stop"=>Ok(NodeControlAction::Stop),"restart"=>Ok(NodeControlAction::Restart),_=>Err(StoreError::InvalidPersisted)}}
fn canonical(id:&str)->bool{uuid::Uuid::parse_str(id).is_ok_and(|v|v.to_string()==id)}
fn valid_result(r:&NodeControlResult)->bool{match r.outcome{
    NodeControlOutcome::Ok=>r.phase.is_some()&&r.active.is_some_and(|n|n<=100000),
    NodeControlOutcome::Denied|NodeControlOutcome::Failed=>r.phase.is_none()&&r.active.is_none(),
}}
#[derive(sqlx::FromRow)]
struct Row{
    engine:String,allow_changes:i32,expires_at:i64,last_poll:Option<i64>,job_id:Option<String>,job_action:Option<String>,
    job_deadline:Option<i64>,claimed_at:Option<i64>,completed_at:Option<i64>,result:Option<String>,
}
impl Row{
    fn job(&self)->Result<Option<NodeControlJob>,StoreError>{
        let Some(id)=&self.job_id else{return Ok(None);};
        if !canonical(id){return Err(StoreError::InvalidPersisted);}
        Ok(Some(NodeControlJob{id:id.clone(),engine:parse_engine(&self.engine)?,action:parse_action(self.job_action.as_deref().ok_or(StoreError::InvalidPersisted)?)?,expires_at:self.job_deadline.ok_or(StoreError::InvalidPersisted)?}))
    }
}
pub(crate) async fn issue(db:&Store,id:&str,origin:&str,now:i64,req:&NodeControlRequest)->Result<NodeControlGrant,StoreError>{
    if !origin.starts_with("https://")||origin.len()>512||now<0||!(60..=2592000).contains(&req.lifetime_seconds){return Err(StoreError::InvalidPersisted);}
    let expires=now.checked_add(req.lifetime_seconds).ok_or(StoreError::InvalidPersisted)?;
    let mut random=Zeroizing::new([0u8;32]);OsRng.fill_bytes(&mut*random);
    let token=hex::encode(&*random);let hash=crate::node_heartbeat::fingerprint(&token).ok_or(StoreError::InvalidPersisted)?;
    let count=with_pool!(db,|pool|sqlx::query("INSERT INTO node_control(node_id,token_hash,origin,engine,allow_changes,issued_at,expires_at)
      SELECT id,$2,$3,$4,$5,$6,$7 FROM network_nodes WHERE id=$1
      ON CONFLICT(node_id) DO UPDATE SET token_hash=excluded.token_hash,origin=excluded.origin,engine=excluded.engine,allow_changes=excluded.allow_changes,issued_at=excluded.issued_at,expires_at=excluded.expires_at,last_poll=NULL,
      job_id=NULL,job_action=NULL,job_deadline=NULL,claimed_at=NULL,completed_at=NULL,result=NULL").bind(id).bind(hash).bind(origin).bind(engine(req.engine)).bind(i32::from(req.allow_changes)).bind(now).bind(expires).execute(pool).await.map(|r|r.rows_affected()))?;
    if count!=1{return Err(StoreError::NotFound);}
    Ok(NodeControlGrant{endpoint:format!("{origin}/api/v1/network/nodes/{id}/control/poll"),token,engine:req.engine,allow_changes:req.allow_changes,expires_at:expires})
}
pub(crate) async fn revoke(db:&Store,id:&str)->Result<(),StoreError>{
    with_pool!(db,|pool|sqlx::query("DELETE FROM node_control WHERE node_id=$1").bind(id).execute(pool).await.map(|_|()))?;Ok(())
}
pub(crate) async fn state(db:&Store,id:&str,origin:&str,now:i64)->Result<NodeControlState,StoreError>{
    let exists:Option<String>=with_pool!(db,|pool|sqlx::query_scalar("SELECT id FROM network_nodes WHERE id=$1").bind(id).fetch_optional(pool).await)?;
    if exists.is_none(){return Err(StoreError::NotFound);}
    let row:Option<Row>=with_pool!(db,|pool|sqlx::query_as("SELECT engine,allow_changes,expires_at,last_poll,job_id,job_action,job_deadline,claimed_at,completed_at,result FROM node_control WHERE node_id=$1 AND origin=$2").bind(id).bind(origin).fetch_optional(pool).await)?;
    let Some(row)=row else{return Ok(NodeControlState{node_id:id.into(),engine:None,allow_changes:false,expires_at:None,last_poll:None,job:None,job_state:None,result:None});};
    let job=row.job()?;
    let result=row.result.as_deref().map(serde_json::from_str::<NodeControlResult>).transpose().map_err(|_|StoreError::InvalidPersisted)?;
    if result.as_ref().is_some_and(|v|!valid_result(v)){return Err(StoreError::InvalidPersisted);}
    let job_state=job.as_ref().map(|j|(if row.completed_at.is_some(){"completed"}else if j.expires_at<=now {
        if row.claimed_at.is_some(){"unknown"}else{"expired"}
    }else if row.claimed_at.is_some(){"claimed"}else{"queued"}).to_owned());
    Ok(NodeControlState{node_id:id.into(),engine:Some(parse_engine(&row.engine)?),allow_changes:row.allow_changes==1,expires_at:Some(row.expires_at),last_poll:row.last_poll,job,job_state,result})
}
pub(crate) async fn queue(db:&Store,id:&str,origin:&str,now:i64,requested:NodeControlAction)->Result<NodeControlState,StoreError>{
    let jid=uuid::Uuid::new_v4().to_string();
    let deadline=now.checked_add(120).ok_or(StoreError::InvalidPersisted)?;
    let minimum=now.checked_add(30).ok_or(StoreError::InvalidPersisted)?;
    let count=with_pool!(db,|pool|sqlx::query("UPDATE node_control SET job_id=$3,job_action=$4,job_deadline=CASE WHEN expires_at<$5 THEN expires_at ELSE $5 END,claimed_at=NULL,completed_at=NULL,result=NULL
      WHERE node_id=$1 AND origin=$2 AND issued_at<=$6 AND expires_at>=$7 AND (allow_changes=1 OR $4='status')
      AND (job_id IS NULL OR completed_at IS NOT NULL OR job_deadline<=$6)")
        .bind(id).bind(origin).bind(jid).bind(action(requested)).bind(deadline).bind(now).bind(minimum).execute(pool).await.map(|r|r.rows_affected()))?;
    if count!=1{return Err(StoreError::Conflict);}
    state(db,id,origin,now).await
}
/// Outer None: key/origin/cadence denied. Inner None: authorized, no work.
pub(crate) async fn poll(db:&Store,id:&str,hash:&str,origin:&str,now:i64,input:&NodeControlPoll)->Result<Option<Option<NodeControlJob>>,StoreError>{
    if input.ack.as_ref().is_some_and(|ack|!canonical(&ack.id)||!valid_result(&ack.result)){return Err(StoreError::InvalidPersisted);}
    with_pool!(db,|pool|{
        let mut tx=pool.begin().await?;
        // Acquires the per-node write lock on both storage backends.
        let row:Option<Row>=sqlx::query_as("UPDATE node_control SET last_poll=$4 WHERE node_id=$1 AND token_hash=$2 AND origin=$3 AND issued_at<=$4 AND expires_at>$4
          AND (last_poll IS NULL OR last_poll<=$5) RETURNING engine,allow_changes,expires_at,last_poll,job_id,job_action,job_deadline,claimed_at,completed_at,result").bind(id).bind(hash).bind(origin).bind(now).bind(now.saturating_sub(5)).fetch_optional(&mut*tx).await?;
        let Some(row)=row else{tx.rollback().await?;return Ok(None);};
        if let Some(ack)=&input.ack{
            let raw=serde_json::to_string(&ack.result).map_err(|_|StoreError::InvalidPersisted)?;
            // A stale or foreign acknowledgment never updates another operation.
            sqlx::query("UPDATE node_control SET completed_at=$3,result=$4 WHERE node_id=$1 AND job_id=$2 AND claimed_at IS NOT NULL AND completed_at IS NULL AND job_deadline>$3")
                .bind(id).bind(&ack.id).bind(now).bind(raw).execute(&mut*tx).await?;
        }
        let job=if row.claimed_at.is_none()&&row.completed_at.is_none(){
            if let Some(job)=row.job()?.filter(|j|j.expires_at>now){
                if row.allow_changes==0&&job.action!=NodeControlAction::Status{return Err(StoreError::InvalidPersisted);}
                sqlx::query("UPDATE node_control SET claimed_at=$3 WHERE node_id=$1 AND job_id=$2 AND claimed_at IS NULL").bind(id).bind(&job.id).bind(now).execute(&mut*tx).await?;
                Some(job)
            }else{None}
        }else{None};
        tx.commit().await?;Ok::<_,StoreError>(Some(job))
    })
}

// Explicitly approved local agent configuration. The coordinator cannot
// select a different engine or elevate a status-only grant.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentPolicy{endpoint:String,token_file:PathBuf,engine:NodeControlEngine,allow_changes:bool}
pub enum AgentPoll{Ready(Option<NodeControlJob>),Revoked}
pub struct Agent{endpoint:String,token:Zeroizing<String>,pub engine:NodeControlEngine,pub allow_changes:bool}
fn local_file(path:&Path,secret:bool)->anyhow::Result<Zeroizing<Vec<u8>>>{
    use std::io::Read;
    let meta=std::fs::symlink_metadata(path)?;
    anyhow::ensure!(meta.is_file()&&meta.len()<=8192,"invalid local node-control file");
    #[cfg(target_os="linux")]
    let file=std::fs::File::from(rustix::fs::open(path,rustix::fs::OFlags::RDONLY|rustix::fs::OFlags::NOFOLLOW|rustix::fs::OFlags::NONBLOCK|rustix::fs::OFlags::CLOEXEC,rustix::fs::Mode::empty())?);
    #[cfg(not(target_os="linux"))]
    let file=std::fs::File::open(path)?;
    let meta=file.metadata()?;
    anyhow::ensure!(meta.is_file()&&meta.len()<=8192,"invalid local node-control file");
    #[cfg(unix)]{
        use std::os::unix::fs::PermissionsExt;
        anyhow::ensure!(!secret||meta.permissions().mode()&0o077==0,"node-control token must be private");
    }
    let mut bytes=Zeroizing::new(Vec::new());file.take(8193).read_to_end(&mut bytes)?;
    anyhow::ensure!(bytes.len()<=8192,"invalid local node-control file");Ok(bytes)
}
impl Agent{
    pub fn from_policy(path:&Path)->anyhow::Result<Self>{
        let policy:AgentPolicy=serde_json::from_slice(&local_file(path,false)?).map_err(|_|anyhow::anyhow!("invalid node-control policy"))?;
        let uri:axum::http::Uri=policy.endpoint.parse().map_err(|_|anyhow::anyhow!("invalid coordinator endpoint"))?;
        let id=uri.path().strip_prefix("/api/v1/network/nodes/").and_then(|s|s.strip_suffix("/control/poll"));
        anyhow::ensure!(uri.scheme_str()==Some("https")&&uri.query().is_none()&&uri.authority().is_some_and(|a|!a.as_str().contains('@')&&!a.host().is_empty())&&id.is_some_and(canonical)&&
            policy.endpoint.len()<=768&&!policy.endpoint.bytes().any(|b|b.is_ascii_control()||matches!(b,b'"'|b'\\')),"invalid coordinator endpoint");
        let bytes=local_file(&policy.token_file,true)?;
        let token=Zeroizing::new(std::str::from_utf8(&bytes).map_err(|_|anyhow::anyhow!("invalid node-control token"))?.strip_suffix('\n').ok_or_else(||anyhow::anyhow!("invalid node-control token"))?.to_owned());
        anyhow::ensure!(crate::node_heartbeat::fingerprint(&token).is_some(),"invalid node-control token");
        Ok(Self{endpoint:policy.endpoint,token,engine:policy.engine,allow_changes:policy.allow_changes})
    }
    pub fn permitted(&self,job:&NodeControlJob,now:i64)->bool{
        canonical(&job.id)&&job.engine==self.engine&&(job.action==NodeControlAction::Status||self.allow_changes)&&job.expires_at>now&&job.expires_at<=now.saturating_add(130)
    }
    pub async fn poll(&self,ack:Option<NodeControlAck>)->anyhow::Result<AgentPoll>{
        use tokio::{io::{AsyncReadExt,AsyncWriteExt},process::Command};
        use std::process::Stdio;
        let json=serde_json::to_string(&NodeControlPoll{ack})?;
        let config=Zeroizing::new(format!("url = \"{}\"\nheader = \"Authorization: Bearer {}\"\nheader = \"Content-Type: application/json\"\ndata = \"{}\"\n",self.endpoint,&*self.token,json.replace('\\',"\\\\").replace('"',"\\\"")));
        let mut child=Command::new("/usr/bin/curl").args(["--disable","--globoff","--config","-","--proto","=https","--noproxy","*","--connect-timeout","5","--max-time","10","--max-filesize","4096","--silent","--fail","--write-out","\n%{http_code}"])
            .env_clear().stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).kill_on_drop(true).spawn()?;
        let mut stdin=child.stdin.take().ok_or_else(||anyhow::anyhow!("node-control pipe unavailable"))?;
        stdin.write_all(config.as_bytes()).await?;drop(stdin);
        let mut result=Vec::new();
        let status=tokio::time::timeout(Duration::from_secs(12),async{
            child.stdout.take().ok_or_else(||anyhow::anyhow!("node-control pipe unavailable"))?.take(4102).read_to_end(&mut result).await?;
            let status=child.wait().await?;Ok::<_,anyhow::Error>(status)
        }).await??;
        if result.ends_with(b"\n401")||result.ends_with(b"\n403"){return Ok(AgentPoll::Revoked);}
        anyhow::ensure!(status.success()&&result.len()<=4100&&result.ends_with(b"\n200"),"node-control poll not accepted");
        result.truncate(result.len()-4);
        serde_json::from_slice(&result).map(AgentPoll::Ready).map_err(|_|anyhow::anyhow!("invalid node-control response"))
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn local_scope_is_independent_from_coordinator_grant(){
        let agent=Agent{endpoint:"https://fixture.invalid".into(),token:Zeroizing::new("0".repeat(64)),engine:NodeControlEngine::Xray,allow_changes:false};
        let mut job=NodeControlJob{id:uuid::Uuid::new_v4().to_string(),engine:NodeControlEngine::Xray,action:NodeControlAction::Status,expires_at:120};
        assert!(agent.permitted(&job,100));
        job.action=NodeControlAction::Start;assert!(!agent.permitted(&job,100));
        job.action=NodeControlAction::Status;job.engine=NodeControlEngine::PrivateTunnel;assert!(!agent.permitted(&job,100));
        job.engine=NodeControlEngine::Xray;assert!(!agent.permitted(&job,120));
    }
    #[tokio::test]
    async fn scoped_single_claim_control_and_revoke(){
        let dir=tempfile::tempdir().unwrap();let db=crate::data::open(&dir.path().join("control.sqlite")).await.unwrap();
        let node=crate::nodes::create(&db,NodeDraft{name:"one".into(),host:"one.invalid".into(),port:443}).await.unwrap();
        let other=crate::nodes::create(&db,NodeDraft{name:"two".into(),host:"two.invalid".into(),port:443}).await.unwrap();
        let origin="https://master.invalid:18443";
        let heartbeat=crate::node_heartbeat::issue(&db,&node.id,origin,100,1000).await.unwrap();
        let request=NodeControlRequest{engine:NodeControlEngine::PrivateTunnel,allow_changes:false,lifetime_seconds:1000};
        let grant=issue(&db,&node.id,origin,100,&request).await.unwrap();
        let hash=crate::node_heartbeat::fingerprint(&grant.token).unwrap();
        let empty=NodeControlPoll{ack:None};
        assert!(queue(&db,&node.id,origin,101,NodeControlAction::Start).await.is_err());
        let job=queue(&db,&node.id,origin,101,NodeControlAction::Status).await.unwrap().job.unwrap();
        assert!(queue(&db,&node.id,origin,102,NodeControlAction::Status).await.is_err());
        let health_hash=crate::node_heartbeat::fingerprint(&heartbeat.token).unwrap();
        assert!(poll(&db,&node.id,&health_hash,origin,102,&empty).await.unwrap().is_none());
        assert!(poll(&db,&other.id,&hash,origin,102,&empty).await.unwrap().is_none());
        assert!(poll(&db,&node.id,&hash,"https://other.invalid",102,&empty).await.unwrap().is_none());
        assert_eq!(poll(&db,&node.id,&hash,origin,102,&empty).await.unwrap(),Some(Some(job.clone())));
        assert!(poll(&db,&node.id,&hash,origin,103,&empty).await.unwrap().is_none());
        assert_eq!(poll(&db,&node.id,&hash,origin,108,&empty).await.unwrap(),Some(None));
        let result=NodeControlResult{outcome:NodeControlOutcome::Ok,phase:Some(RuntimePhase::Stopped),active:Some(0)};
        let wrong=NodeControlPoll{ack:Some(NodeControlAck{id:uuid::Uuid::new_v4().to_string(),result:result.clone()})};
        assert_eq!(poll(&db,&node.id,&hash,origin,114,&wrong).await.unwrap(),Some(None));
        assert_eq!(state(&db,&node.id,origin,114).await.unwrap().job_state.as_deref(),Some("claimed"));
        let ack=NodeControlPoll{ack:Some(NodeControlAck{id:job.id,result:result.clone()})};
        assert_eq!(poll(&db,&node.id,&hash,origin,120,&ack).await.unwrap(),Some(None));
        let finished=state(&db,&node.id,origin,120).await.unwrap();
        assert_eq!(finished.job_state.as_deref(),Some("completed"));assert_eq!(finished.result,Some(result));
        let request=NodeControlRequest{allow_changes:true,..request};
        let rotated=issue(&db,&node.id,origin,130,&request).await.unwrap();
        assert!(poll(&db,&node.id,&hash,origin,131,&empty).await.unwrap().is_none());
        let hash=crate::node_heartbeat::fingerprint(&rotated.token).unwrap();
        queue(&db,&node.id,origin,131,NodeControlAction::Start).await.unwrap();
        assert!(poll(&db,&node.id,&hash,origin,132,&empty).await.unwrap().unwrap().is_some());
        assert_eq!(state(&db,&node.id,origin,252).await.unwrap().job_state.as_deref(),Some("unknown"));
        assert_eq!(poll(&db,&node.id,&hash,origin,252,&empty).await.unwrap(),Some(None));
        crate::nodes::update(&db,&node.id,NodeDraft{name:"edited".into(),host:"one.invalid".into(),port:443}).await.unwrap();
        assert!(poll(&db,&node.id,&hash,origin,260,&empty).await.unwrap().is_none());
        assert!(state(&db,&node.id,origin,260).await.unwrap().engine.is_none());
        let grant=issue(&db,&node.id,origin,261,&request).await.unwrap();
        let hash=crate::node_heartbeat::fingerprint(&grant.token).unwrap();
        revoke(&db,&node.id).await.unwrap();
        assert!(poll(&db,&node.id,&hash,origin,262,&empty).await.unwrap().is_none());
    }
}
