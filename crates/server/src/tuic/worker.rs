//! Dedicated unprivileged TUIC process boundary. Explicit, typed local
//! IPC only: no shell, arbitrary paths, database, network management or root.
use super::{TuicRuntime, Result, WorkerEndpoint, managed};
use connect_hub_domain::{Client,Connection,TuicProfile,TuicProfileRequest,TuicUserStats,Protocol,RuntimeAction,RuntimeStatus};
use serde::{Deserialize,Serialize};
use std::{os::unix::fs::PermissionsExt,time::Duration};
use tokio::{net::{UnixListener,UnixStream},time::timeout};
use crate::local_worker::{Account,accounts,euid,egid,check_dir,check_socket,read_frame,write_frame,SocketGuard};

const DIR: &str = "/run/connect-hub-re-tuic";
const SOCKET: &str = "/run/connect-hub-re-tuic/control.sock";
const WORKER: &str = "connect-hub-re-tuic";

#[derive(Serialize,Deserialize)]
#[serde(tag="op",rename_all="snake_case",deny_unknown_fields)]
enum Request {
    Status{},
    Endpoint{},
    Stats{},
    Action{action:RuntimeAction,records:Vec<(Connection,Vec<Client>)>},
    Profile{record:Connection,client:Client,request:TuicProfileRequest},
}
#[derive(Serialize,Deserialize)]
#[serde(tag="kind",content="value",rename_all="snake_case")]
enum Reply { Status(RuntimeStatus), Endpoint(WorkerEndpoint), Stats(Vec<TuicUserStats>), Profile(TuicProfile), Error(String) }

fn allowed_records(records:&[(Connection,Vec<Client>)])->bool{
    records.len()==1&&records.iter().all(|(r,c)|r.config.enabled&&r.config.protocol==Protocol::Tuic
        &&c.len()<=512&&c.iter().all(|x|x.connection_id==r.id&&x.config.enabled))
}
async fn handle(runtime:&mut TuicRuntime,request:Request)->Result<Reply>{
    match request{
        Request::Status{}=>Ok(Reply::Status(runtime.status())),
        Request::Endpoint{}=>{
            let e=runtime.options.as_ref().and_then(|o|o.managed.as_ref()).ok_or("managed worker endpoint unavailable")?;
            Ok(Reply::Endpoint(WorkerEndpoint{listen:e.listen,sni:e.sni.clone()}))
        },
        Request::Stats{}=>Ok(Reply::Stats(runtime.stats().await?)),
        Request::Action{action,records}=>{
            if matches!(action,RuntimeAction::Stop){
                if !records.is_empty(){return Err("worker stop does not accept records".into());}
            }else if !allowed_records(&records){return Err("worker requires one enabled TUIC endpoint and its own clients".into());}
            Ok(Reply::Status(runtime.action_with_rows(&records,action).await?))
        },
        Request::Profile{record,client,request}=>{
            if record.config.protocol!=Protocol::Tuic||client.connection_id!=record.id{
                return Err("invalid worker profile record or ownership".into());
            }
            Ok(Reply::Profile(runtime.profile_for(&record,&client,&request,crate::now()).await?))
        }
    }
}

/// Operates only under the dedicated worker UID; the policy, executable,
/// and private TLS key are never supplied by a panel IPC request.
pub async fn serve()->Result<()>{
    let(panel,worker)=accounts(WORKER)?;
    if euid()!=worker.uid||egid()!=worker.gid{return Err("run the TUIC worker under its dedicated unprivileged account".into());}
    let options=managed::load()?;
    // Require a complete validated policy and local TLS identity before
    // accepting IPC. The root service's actual networking policy is separate.
    managed::validate_worker_deployment(&options)?;
    managed::check_tls(&options).await?;
    check_dir(DIR,panel,worker,true)?;
    std::os::unix::fs::chown(DIR,None,Some(panel.gid)).map_err(|_|"cannot assign worker socket directory group")?;
    check_dir(DIR,panel,worker,false)?;
    // Refuse existing names; systemd owns the RuntimeDirectory lifecycle.
    if std::fs::symlink_metadata(SOCKET).is_ok(){return Err("worker socket already exists".into());}
    let listener=UnixListener::bind(SOCKET).map_err(|_|"cannot bind private worker socket")?;
    let socket_guard=SocketGuard::new(SOCKET)?;
    std::os::unix::fs::chown(SOCKET,None,Some(panel.gid)).map_err(|_|"cannot assign worker socket group")?;
    std::fs::set_permissions(SOCKET,std::fs::Permissions::from_mode(0o660)).map_err(|_|"cannot protect worker socket")?;
    check_socket(DIR,SOCKET,panel,worker)?;
    let mut runtime=TuicRuntime::new(Some(options));
    let mut term=tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).map_err(|_|"cannot set worker shutdown signal")?;
    let mut interrupt=tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt()).map_err(|_|"cannot set worker interrupt signal")?;
    loop {
        let (mut stream,_)=tokio::select!{
            _=term.recv()=>break,
            _=interrupt.recv()=>break,
            r=listener.accept()=>r.map_err(|_|"worker socket accept failed")?,
        };
        // Same named local panel UID only, not group membership by itself.
        if !stream.peer_cred().ok().is_some_and(|c|c.uid()==panel.uid&&c.gid()==panel.gid){continue;}
        let Ok(Ok(request))=timeout(Duration::from_secs(3),read_frame(&mut stream)).await else{continue;};
        let reply=match handle(&mut runtime,request).await {Ok(r)=>r,Err(e)=>Reply::Error(e)};
        // Do not cancel an in-flight transition on a disconnected client.
        let _=timeout(Duration::from_secs(3),write_frame(&mut stream,&reply)).await;
    }
    runtime.stop_all().await?;
    drop(listener);
    drop(socket_guard);
    Ok(())
}
pub struct WorkerClient{panel:Account,worker:Account,endpoint:WorkerEndpoint}
impl WorkerClient{
    pub async fn connect()->Result<Self>{
        let(panel,worker)=accounts(WORKER)?;
        if euid()!=panel.uid||egid()!=panel.gid{return Err("worker client must run under the packaged panel account".into());}
        let endpoint=match Self::request(panel,worker,Request::Endpoint{}).await?{
            Reply::Endpoint(e)=>e,_=>return Err("unexpected worker endpoint response".into()),
        };
        let s=Self{panel,worker,endpoint};
        s.status().await?;
        Ok(s)
    }
    pub(super) fn endpoint(&self)->&WorkerEndpoint{&self.endpoint}
    async fn call(&self,request:Request)->Result<Reply>{
        Self::request(self.panel,self.worker,request).await
    }
    async fn request(panel:Account,worker:Account,request:Request)->Result<Reply>{
        check_socket(DIR,SOCKET,panel,worker)?;
        let seconds=match &request{
            Request::Status{}|Request::Endpoint{}=>4, Request::Stats{}=>8, Request::Profile{..}=>20,
            Request::Action{..}=>75,
        };
        let reply=timeout(Duration::from_secs(seconds),async{
            let mut s=UnixStream::connect(SOCKET).await.map_err(|_|"worker connection failed")?;
            let cred=s.peer_cred().map_err(|_|"worker identity unavailable")?;
            if cred.uid()!=worker.uid||cred.gid()!=worker.gid{return Err("unexpected worker identity".into());}
            write_frame(&mut s,&request).await?;
            read_frame::<Reply>(&mut s).await
        }).await.map_err(|_|"worker request timed out; state is unknown")??;
        match reply{Reply::Error(e)=>Err(e),v=>Ok(v)}
    }
    pub async fn status(&self)->Result<RuntimeStatus>{
        match self.call(Request::Endpoint{}).await?{Reply::Endpoint(e) if e==self.endpoint=>(),_=>return Err("worker endpoint changed; restart panel after operator verification".into())};
        match self.call(Request::Status{}).await?{Reply::Status(v)=>Ok(v),_=>Err("unexpected worker status response".into())}
    }
    pub async fn stats(&self)->Result<Vec<TuicUserStats>>{
        match self.call(Request::Stats{}).await?{Reply::Stats(v)=>Ok(v),_=>Err("unexpected worker stats response".into())}
    }
    pub async fn action(&self,db:&crate::data::Store,action:RuntimeAction)->Result<RuntimeStatus>{
        let records=if matches!(action,RuntimeAction::Stop){vec![]}else{
            let rows=crate::data::runtime_snapshot(db).await.map_err(|_|"cannot read TUIC configuration")?;
            let mut active=Vec::new();
            for (r,clients) in &rows{
                if !r.config.enabled||r.config.protocol!=Protocol::Tuic{continue;}
                if rows.iter().any(|(other,_)|other.id!=r.id&&other.config.enabled&&other.config.port==r.config.port){
                    return Err("TUIC port conflicts with another enabled connection".into());
                }
                if clients.len()>512{return Err("worker client inventory limit exceeded".into());}
                // Disabled account secrets need not cross the IPC boundary.
                active.push((r.clone(),clients.iter().filter(|c|c.config.enabled).cloned().collect()));
            }
            if !allowed_records(&active)||!self.endpoint.owns(&active[0].0){return Err("worker requires one enabled TUIC endpoint".into());}
            active
        };
        match self.call(Request::Action{action,records}).await?{Reply::Status(v)=>Ok(v),_=>Err("unexpected worker action response".into())}
    }
    pub async fn profile_for(&self,record:&Connection,client:&Client,request:&TuicProfileRequest)->Result<TuicProfile>{
        if !self.endpoint.owns(record)||!client.config.enabled{return Err("worker profile must match the verified endpoint".into());}
        let request=Request::Profile{record:record.clone(),client:client.clone(),request:request.clone()};
        match self.call(request).await?{Reply::Profile(v)=>Ok(v),_=>Err("unexpected worker profile response".into())}
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    use crate::local_worker::MAX_FRAME;
    use tokio::io::AsyncWriteExt;
    #[test]
    fn only_enabled_owned_tuic_records(){
        use connect_hub_domain::{ConnectionDraft,ClientDraft};
        let mut r=Connection{id:"r".into(),created_at:0,updated_at:0,config:ConnectionDraft{
            name:"fixture".into(),protocol:Protocol::Tuic,listen:"11.78.1.2".parse().unwrap(),
            port:24443,enabled:true,settings:serde_json::json!({"sni":"tuic.test"})}};
        let mut c=Client{id:"c".into(),connection_id:r.id.clone(),created_at:0,updated_at:0,config:ClientDraft{
            name:"fixture".into(),enabled:true,expires_at:None,quota_bytes:None,credentials:serde_json::json!({"uuid":"fixture","password":"fixture"})}};
        assert!(allowed_records(&[(r.clone(),vec![c.clone()])]));
        assert!(!allowed_records(&[(r.clone(),vec![]),(r.clone(),vec![])]));
        c.connection_id="other".into();
        assert!(!allowed_records(&[(r.clone(),vec![c])]));
        r.config.enabled=false;
        assert!(!allowed_records(&[(r.clone(),vec![])]));
        r.config.enabled=true;r.config.protocol=Protocol::Vless;
        assert!(!allowed_records(&[(r,vec![])]));
    }
    #[tokio::test]
    async fn bounded_typed_frames(){
        let(mut a,mut b)=UnixStream::pair().unwrap();
        write_frame(&mut a,&Request::Status{}).await.unwrap();
        assert!(matches!(read_frame::<Request>(&mut b).await.unwrap(),Request::Status{}));
        a.write_u32((MAX_FRAME+1) as u32).await.unwrap();
        assert!(read_frame::<Request>(&mut b).await.is_err());
        let(mut a,mut b)=UnixStream::pair().unwrap();
        let bad=br#"{"op":"status","command":"anything"}"#;
        a.write_u32(bad.len() as u32).await.unwrap();a.write_all(bad).await.unwrap();
        assert!(read_frame::<Request>(&mut b).await.is_err());
    }
}
