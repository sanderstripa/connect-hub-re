//! Scoped, revocable node health reports. The receiver makes no outbound
//! request and the token cannot authorize any administrator or data operation.
use crate::data::{Store, StoreError, with_pool};
use connect_hub_domain::{NodeHealth, NodeHeartbeat, NodePairGrant};
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;
use std::time::Duration;

pub(crate) const MIN_LIFETIME:i64=60;
pub(crate) const MAX_LIFETIME:i64=30*24*60*60;
const ONLINE_SECONDS:i64=90;
pub(crate) fn fingerprint(secret:&str)->Option<String>{
    crate::subscription_access::fingerprint(secret)
}
pub(crate) fn validate(p:&NodeHeartbeat)->bool{
    !p.version.is_empty() && p.version.len()<=80 &&
    p.version.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'.'|b'-'|b'+'|b'~'|b'_')) &&
    p.cpu_busy_percent.is_none_or(|v|v<=100) &&
    p.memory.is_none_or(|m|m.total_bytes>0 && m.available_bytes<=m.total_bytes && m.total_bytes<=i64::MAX as u64) &&
    p.uptime_seconds.is_none_or(|v|v<=i64::MAX as u64)
}
pub(crate) async fn issue(db:&Store,id:&str,origin:&str,now:i64,lifetime:i64)->Result<NodePairGrant,StoreError>{
    if !(MIN_LIFETIME..=MAX_LIFETIME).contains(&lifetime)||now<0||!origin.starts_with("https://")||origin.len()>512{
        return Err(StoreError::InvalidPersisted);
    }
    let expires=now.checked_add(lifetime).ok_or(StoreError::InvalidPersisted)?;
    let mut bytes=Zeroizing::new([0u8;32]);OsRng.fill_bytes(&mut *bytes);
    let token=hex::encode(&*bytes);
    let hash=fingerprint(&token).ok_or(StoreError::InvalidPersisted)?;
    let rows=with_pool!(db,|pool|sqlx::query(
        "INSERT INTO node_heartbeat(node_id,token_hash,origin,issued_at,expires_at)
         SELECT id,$2,$3,$4,$5 FROM network_nodes WHERE id=$1
         ON CONFLICT(node_id) DO UPDATE SET token_hash=excluded.token_hash,origin=excluded.origin,
             issued_at=excluded.issued_at,expires_at=excluded.expires_at,received_at=NULL,payload=NULL"
    ).bind(id).bind(hash).bind(origin).bind(now).bind(expires).execute(pool).await.map(|r|r.rows_affected()))?;
    if rows!=1{return Err(StoreError::NotFound);}
    Ok(NodePairGrant{endpoint:format!("{origin}/api/v1/network/nodes/{id}/heartbeat"),token,expires_at:expires})
}
pub(crate) async fn revoke(db:&Store,id:&str)->Result<(),StoreError>{
    with_pool!(db,|pool|sqlx::query("DELETE FROM node_heartbeat WHERE node_id=$1").bind(id).execute(pool).await.map(|_|()))?;
    Ok(())
}
pub(crate) async fn accept(db:&Store,id:&str,hash:&str,origin:&str,now:i64,sample:&NodeHeartbeat)->Result<bool,StoreError>{
    if !validate(sample){return Err(StoreError::InvalidPersisted);}
    let payload=serde_json::to_string(sample).map_err(|_|StoreError::InvalidPersisted)?;
    // Single guarded write: rotation, revocation, deleted node, expiry and
    // earlier wall-clock or replayed reports cannot update current health.
    // A reporter can write at most once in five seconds.
    Ok(with_pool!(db,|pool|sqlx::query(
        "UPDATE node_heartbeat SET received_at=$5,payload=$6 WHERE node_id=$1 AND token_hash=$2 AND origin=$3
         AND issued_at<=$5 AND expires_at>$5 AND (received_at IS NULL OR received_at<=$4)"
    ).bind(id).bind(hash).bind(origin).bind(now.saturating_sub(5)).bind(now).bind(payload)
        .execute(pool).await.map(|r|r.rows_affected()))?==1)
}
pub(crate) async fn status(db:&Store,id:&str,origin:&str,now:i64)->Result<NodeHealth,StoreError>{
    let row:Option<(String,Option<String>,Option<i64>,Option<i64>,Option<i64>,Option<String>)>=with_pool!(db,|pool|sqlx::query_as(
        "SELECT n.id,h.origin,h.issued_at,h.expires_at,h.received_at,h.payload
         FROM network_nodes n LEFT JOIN node_heartbeat h ON h.node_id=n.id WHERE n.id=$1"
    ).bind(id).fetch_optional(pool).await)?;
    let (node_id,paired_origin,issued,expires_at,received_at,payload)=row.ok_or(StoreError::NotFound)?;
    health(node_id,paired_origin,issued,expires_at,received_at,payload,origin,now)
}
fn health(node_id:String,paired_origin:Option<String>,issued:Option<i64>,expires_at:Option<i64>,received_at:Option<i64>,payload:Option<String>,origin:&str,now:i64)->Result<NodeHealth,StoreError>{
    if paired_origin.as_deref()!=Some(origin){
        return Ok(NodeHealth{node_id,state:"unpaired".into(),received_at:None,expires_at:None,sample:None});
    }
    let sample=payload.map(|raw|serde_json::from_str::<NodeHeartbeat>(&raw)).transpose().map_err(|_|StoreError::InvalidPersisted)?;
    if sample.as_ref().is_some_and(|p|!validate(p))||sample.is_some()!=received_at.is_some(){return Err(StoreError::InvalidPersisted);}
    let state=if expires_at.is_none_or(|e|e<=now)||issued.is_none_or(|i|i>now){"expired"}
        else if received_at.is_none(){"waiting"}
        else if received_at.is_some_and(|r|r<=now&&now-r<=ONLINE_SECONDS){"online"}else{"offline"};
    Ok(NodeHealth{node_id,state:state.into(),received_at,expires_at,sample})
}

#[derive(sqlx::FromRow)]
struct OverviewRow {
    id:String,name:String,host:String,port:i32,
    origin:Option<String>,issued_at:Option<i64>,expires_at:Option<i64>,received_at:Option<i64>,payload:Option<String>,
}
pub(crate) async fn overview(db:&Store,origin:&str,now:i64)->Result<Vec<connect_hub_domain::NodeOverview>,StoreError>{
    let rows=with_pool!(db,|pool|sqlx::query_as::<_,OverviewRow>(
        "SELECT n.id,n.name,n.host,n.port,h.origin,h.issued_at,h.expires_at,h.received_at,h.payload
         FROM network_nodes n LEFT JOIN node_heartbeat h ON h.node_id=n.id ORDER BY n.name,n.id"
    ).fetch_all(pool).await)?;
    rows.into_iter().map(|r|{
        let node=crate::nodes::Row{id:r.id.clone(),name:r.name,host:r.host,port:r.port}.try_into()?;
        let health=health(r.id,r.origin,r.issued_at,r.expires_at,r.received_at,r.payload,origin,now)?;
        Ok(connect_hub_domain::NodeOverview{node,health})
    }).collect()
}

// The sender is a local, explicitly invoked operator command. It accepts a
// fixed receiver endpoint, never follows redirects and only sends its own
// bounded resource summary. The secret travels through a pipe, never argv.
#[derive(Debug,PartialEq,Eq)]
pub enum SendOutcome { Accepted, Retry, Rejected }
pub async fn send(endpoint:&str,token:&str)->anyhow::Result<SendOutcome>{
    use tokio::{io::AsyncWriteExt,process::Command};
    use std::process::Stdio;
    let uri:axum::http::Uri=endpoint.parse().map_err(|_|anyhow::anyhow!("invalid node receiver endpoint"))?;
    let id=uri.path().strip_prefix("/api/v1/network/nodes/").and_then(|s|s.strip_suffix("/heartbeat"));
    anyhow::ensure!(uri.scheme_str()==Some("https") && uri.query().is_none() &&
        uri.authority().is_some_and(|a|!a.as_str().contains('@')&&!a.host().is_empty()) &&
        id.is_some_and(|id|uuid::Uuid::parse_str(id).is_ok_and(|v|v.to_string()==id)) &&
        endpoint.len()<=768 && !endpoint.bytes().any(|b|b.is_ascii_control()||matches!(b,b'"'|b'\\')),
        "receiver must be an exact HTTPS node heartbeat endpoint");
    anyhow::ensure!(fingerprint(token).is_some(),"invalid pairing token");
    let sample=crate::host_metrics::collect().await;
    let report=NodeHeartbeat{version:env!("CARGO_PKG_VERSION").into(),cpu_busy_percent:sample.cpu_busy_percent,
        memory:sample.memory,uptime_seconds:sample.uptime_seconds};
    anyhow::ensure!(validate(&report),"invalid local host observation");
    let json=serde_json::to_string(&report)?;
    // curl config quoting: only escaped JSON and validated endpoint/hex secret.
    let config=Zeroizing::new(format!("url = \"{endpoint}\"\nheader = \"Authorization: Bearer {token}\"\nheader = \"Content-Type: application/json\"\ndata = \"{}\"\n",json.replace('\\',"\\\\").replace('"',"\\\"")));
    let mut child=Command::new("/usr/bin/curl").args(["--disable","--globoff","--config","-","--proto","=https","--noproxy","*",
        "--connect-timeout","5","--max-time","10","--max-filesize","4096","--silent","--output","/dev/null","--write-out","%{http_code}"])
        .env_clear().stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).kill_on_drop(true).spawn()?;
    let mut stdin=child.stdin.take().ok_or_else(||anyhow::anyhow!("sender pipe unavailable"))?;
    stdin.write_all(config.as_bytes()).await?;drop(stdin);
    let response=match tokio::time::timeout(Duration::from_secs(12),child.wait_with_output()).await {
        Ok(Ok(response))=>response,
        _=>return Ok(SendOutcome::Retry),
    };
    Ok(match (response.status.success(),response.stdout.as_slice()){
        (true,b"204")=>SendOutcome::Accepted,
        (true,b"408"|b"429")=>SendOutcome::Retry,
        (true,code) if code.first()==Some(&b'5')=>SendOutcome::Retry,
        (false,_)=>SendOutcome::Retry,
        _=>SendOutcome::Rejected,
    })
}

#[cfg(test)]
mod tests{
    use super::*;
    use connect_hub_domain::NodeDraft;
    #[tokio::test]
    async fn scoped_health_lifecycle(){
        let dir=tempfile::tempdir().unwrap();
        let db_path=dir.path().join("node.sqlite");
        let db=crate::data::open(&db_path).await.unwrap();
        let node=crate::nodes::create(&db,NodeDraft{name:"one".into(),host:"one.invalid".into(),port:443}).await.unwrap();
        let other=crate::nodes::create(&db,NodeDraft{name:"two".into(),host:"two.invalid".into(),port:443}).await.unwrap();
        let origin="https://master.invalid:18443";
        let sample=NodeHeartbeat{version:"1.0.0".into(),cpu_busy_percent:Some(12),memory:None,uptime_seconds:Some(90)};
        let before=status(&db,&node.id,origin,100).await.unwrap();
        assert_eq!(before.state,"unpaired");
        let first=issue(&db,&node.id,origin,100,600).await.unwrap();
        let key=fingerprint(&first.token).unwrap();
        assert_eq!(status(&db,&node.id,origin,100).await.unwrap().state,"waiting");
        assert!(!accept(&db,&other.id,&key,origin,101,&sample).await.unwrap());
        assert!(!accept(&db,&node.id,&key,"https://other.invalid",101,&sample).await.unwrap());
        assert!(!accept(&db,&node.id,&key,origin,99,&sample).await.unwrap());
        assert!(accept(&db,&node.id,&key,origin,101,&sample).await.unwrap());
        assert!(!accept(&db,&node.id,&key,origin,102,&sample).await.unwrap());
        assert!(!accept(&db,&node.id,&key,origin,100,&sample).await.unwrap());
        let present=status(&db,&node.id,origin,102).await.unwrap();
        assert_eq!(present.state,"online");assert_eq!(present.sample,Some(sample.clone()));
        let overview=overview(&db,origin,102).await.unwrap();
        assert_eq!(overview.len(),2);
        assert_eq!(overview[0].health,present);
        assert_eq!(overview[1].health.state,"unpaired");
        assert_eq!(status(&db,&node.id,origin,192).await.unwrap().state,"offline");
        assert_eq!(status(&db,&node.id,origin,700).await.unwrap().state,"expired");
        assert!(!accept(&db,&node.id,&key,origin,700,&sample).await.unwrap());
        let stored:String=sqlx::query_scalar("SELECT token_hash FROM node_heartbeat").fetch_one(db.sqlite().unwrap()).await.unwrap();
        assert_eq!(stored,key);assert_ne!(stored,first.token);
        db.close().await;
        let db=crate::data::open(&db_path).await.unwrap();
        assert_eq!(status(&db,&node.id,origin,105).await.unwrap().sample,Some(sample.clone()));
        let rotated=issue(&db,&node.id,origin,106,600).await.unwrap();
        assert!(!accept(&db,&node.id,&key,origin,107,&sample).await.unwrap());
        let key=fingerprint(&rotated.token).unwrap();
        assert!(accept(&db,&node.id,&key,origin,107,&sample).await.unwrap());
        crate::nodes::update(&db,&node.id,NodeDraft{name:"edited".into(),host:node.host.clone(),port:443}).await.unwrap();
        assert!(!accept(&db,&node.id,&key,origin,112,&sample).await.unwrap());
        let rotated=issue(&db,&node.id,origin,113,600).await.unwrap();
        let key=fingerprint(&rotated.token).unwrap();
        revoke(&db,&node.id).await.unwrap();
        assert!(!accept(&db,&node.id,&key,origin,114,&sample).await.unwrap());
        let rotated=issue(&db,&node.id,origin,115,600).await.unwrap();
        let key=fingerprint(&rotated.token).unwrap();
        crate::nodes::delete(&db,&node.id).await.unwrap();
        assert!(!accept(&db,&node.id,&key,origin,116,&sample).await.unwrap());
    }
}
