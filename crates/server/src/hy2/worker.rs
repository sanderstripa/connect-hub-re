//! Dedicated unprivileged Hysteria2 process boundary. Explicit, typed local
//! IPC only: no shell, arbitrary paths, database, network management or root.
use super::{Hy2Runtime, Result, WorkerEndpoint, managed};
use connect_hub_domain::{Client,Connection,Hy2Profile,Hy2ProfileRequest,Hy2UserStats,Protocol,RuntimeAction,RuntimeStatus};
use serde::{Deserialize,Serialize,de::DeserializeOwned};
use std::{io::Read,os::unix::fs::{FileTypeExt,MetadataExt,PermissionsExt},path::Path,time::Duration};
use tokio::{io::{AsyncReadExt,AsyncWriteExt},net::{UnixListener,UnixStream},time::timeout};
use zeroize::Zeroizing;

const DIR: &str = "/run/connect-hub-re-hy2";
const SOCKET: &str = "/run/connect-hub-re-hy2/control.sock";
const MAX_FRAME: usize = 2*1024*1024;
const PANEL: &str = "connect-hub-re";
const WORKER: &str = "connect-hub-re-hy2";

#[derive(Clone, Copy)]
struct Account { uid:u32, gid:u32 }
fn account(name:&str)->Result<Account>{
    // Debian package accounts are local, created explicitly by the operator.
    // No NSS/network lookup or caller-supplied identity.
    let f=std::fs::File::open("/etc/passwd").map_err(|_|"cannot read local worker accounts")?;
    let m=f.metadata().map_err(|_|"cannot inspect local worker accounts")?;
    if m.uid()!=0 || m.mode()&0o022!=0 || !m.is_file() || m.len()>256*1024 {
        return Err("invalid local account file".into());
    }
    let mut raw=String::new();
    f.take(256*1024+1).read_to_string(&mut raw).map_err(|_|"invalid local account file")?;
    if raw.len()>256*1024{return Err("local account file too large".into());}
    let mut found=None;
    for line in raw.lines(){
        let fields:Vec<_>=line.split(':').collect();
        if fields.first().copied()!=Some(name){continue;}
        if fields.len()!=7||found.is_some(){return Err("ambiguous local worker account".into());}
        let uid=fields[2].parse::<u32>().map_err(|_|"invalid local worker UID")?;
        let gid=fields[3].parse::<u32>().map_err(|_|"invalid local worker GID")?;
        if uid==0||gid==0{return Err("worker and panel accounts must be unprivileged".into());}
        found=Some(Account{uid,gid});
    }
    found.ok_or_else(||"dedicated local service account is missing".into())
}
fn accounts()->Result<(Account,Account)>{
    let panel=account(PANEL)?;let worker=account(WORKER)?;
    if panel.uid==worker.uid||panel.gid==worker.gid{return Err("panel and worker need distinct accounts and groups".into());}
    Ok((panel,worker))
}
fn euid()->u32{rustix::process::geteuid().as_raw()}
fn egid()->u32{rustix::process::getegid().as_raw()}
fn check_dir(panel:Account,worker:Account,preparing:bool)->Result<()> {
    let dir=Path::new(DIR);
    let parent=dir.parent().ok_or("missing worker directory parent")?;
    let m=std::fs::symlink_metadata(parent).map_err(|_|"worker directory parent unavailable")?;
    if !m.is_dir()||m.uid()!=0||m.mode()&0o022!=0||dir.canonicalize().ok().as_deref()!=Some(dir){
        return Err("worker directory is not canonical under a root-controlled parent".into());
    }
    let m=std::fs::symlink_metadata(dir).map_err(|_|"worker directory unavailable")?;
    if !m.is_dir()||m.uid()!=worker.uid||m.mode()&0o777!=0o750
        || !(m.gid()==panel.gid || preparing&&m.gid()==worker.gid) {
        return Err("worker directory owner, group or mode invalid".into());
    }
    Ok(())
}
fn check_socket(panel:Account,worker:Account)->Result<()>{
    check_dir(panel,worker,false)?;
    let m=std::fs::symlink_metadata(SOCKET).map_err(|_|"worker socket unavailable")?;
    if !m.file_type().is_socket()||m.uid()!=worker.uid||m.gid()!=panel.gid||m.mode()&0o777!=0o660{
        return Err("worker socket owner, group or mode invalid".into());
    }
    Ok(())
}

#[derive(Serialize,Deserialize)]
#[serde(tag="op",rename_all="snake_case",deny_unknown_fields)]
enum Request {
    Status{},
    Endpoint{},
    Stats{},
    Action{action:RuntimeAction,records:Vec<(Connection,Vec<Client>)>},
    Profile{record:Connection,clients:Vec<Client>,client_id:String,request:Hy2ProfileRequest},
}
#[derive(Serialize,Deserialize)]
#[serde(tag="kind",content="value",rename_all="snake_case")]
enum Reply { Status(RuntimeStatus), Endpoint(WorkerEndpoint), Stats(Vec<Hy2UserStats>), Profile(Hy2Profile), Error(String) }

async fn read_frame<T:DeserializeOwned>(s:&mut UnixStream)->Result<T>{
    let length=s.read_u32().await.map_err(|_|"invalid worker frame header")? as usize;
    if length==0||length>MAX_FRAME{return Err("invalid worker frame size".into());}
    let mut raw=Zeroizing::new(vec![0u8;length]);
    s.read_exact(&mut raw).await.map_err(|_|"incomplete worker frame")?;
    serde_json::from_slice(&raw).map_err(|_|"invalid worker frame".into())
}
async fn write_frame<T:Serialize>(s:&mut UnixStream,v:&T)->Result<()>{
    let raw=Zeroizing::new(serde_json::to_vec(v).map_err(|_|"cannot encode worker frame")?);
    if raw.is_empty()||raw.len()>MAX_FRAME{return Err("worker frame too large".into());}
    s.write_u32(raw.len() as u32).await.map_err(|_|"worker frame write failed")?;
    s.write_all(&raw).await.map_err(|_|"worker frame write failed".into())
}
fn allowed_records(records:&[(Connection,Vec<Client>)])->bool{
    records.len()==1&&records.iter().all(|(r,c)|r.config.enabled&&r.config.protocol==Protocol::Hysteria2
        &&c.len()<=512&&c.iter().all(|x|x.connection_id==r.id))
}
async fn handle(runtime:&mut Hy2Runtime,request:Request)->Result<Reply>{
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
            }else if !allowed_records(&records){return Err("worker requires one enabled Hysteria2 endpoint and its own clients".into());}
            Ok(Reply::Status(runtime.action_with_rows(&records,action).await?))
        },
        Request::Profile{record,clients,client_id,request}=>{
            if record.config.protocol!=Protocol::Hysteria2||clients.len()>512||clients.iter().any(|c|c.connection_id!=record.id){
                return Err("invalid worker profile record or ownership".into());
            }
            let client=clients.iter().find(|c|c.id==client_id).ok_or("worker profile client not found")?;
            Ok(Reply::Profile(runtime.profile_for(&record,&clients,client,&request,crate::now()).await?))
        }
    }
}

/// Operates only under the dedicated worker UID; the policy, executable,
/// and private TLS key are never supplied by a panel IPC request.
pub async fn serve()->Result<()>{
    let(panel,worker)=accounts()?;
    if euid()!=worker.uid||egid()!=worker.gid{return Err("run the Hysteria2 worker under its dedicated unprivileged account".into());}
    let options=managed::load()?;
    // Require a complete validated policy and local TLS identity before
    // accepting IPC. The root service's actual networking policy is separate.
    managed::deployment_dropin().await?;
    check_dir(panel,worker,true)?;
    std::os::unix::fs::chown(DIR,None,Some(panel.gid)).map_err(|_|"cannot assign worker socket directory group")?;
    check_dir(panel,worker,false)?;
    // Refuse existing names; systemd owns the RuntimeDirectory lifecycle.
    if std::fs::symlink_metadata(SOCKET).is_ok(){return Err("worker socket already exists".into());}
    let listener=UnixListener::bind(SOCKET).map_err(|_|"cannot bind private worker socket")?;
    let socket_guard=SocketGuard::new()?;
    std::os::unix::fs::chown(SOCKET,None,Some(panel.gid)).map_err(|_|"cannot assign worker socket group")?;
    std::fs::set_permissions(SOCKET,std::fs::Permissions::from_mode(0o660)).map_err(|_|"cannot protect worker socket")?;
    check_socket(panel,worker)?;
    let mut runtime=Hy2Runtime::new(Some(options));
    let mut term=tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).map_err(|_|"cannot set worker shutdown signal")?;
    let mut interrupt=tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt()).map_err(|_|"cannot set worker interrupt signal")?;
    loop {
        let (mut stream,_)=tokio::select!{
            _=term.recv()=>break,
            _=interrupt.recv()=>break,
            r=listener.accept()=>r.map_err(|_|"worker socket accept failed")?,
        };
        // Same named local panel UID only, not group membership by itself.
        if stream.peer_cred().ok().map(|c|c.uid())!=Some(panel.uid){continue;}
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
struct SocketGuard{inode:u64,device:u64}
impl SocketGuard{
    fn new()->Result<Self>{
        let m=std::fs::symlink_metadata(SOCKET).map_err(|_|"cannot inspect worker socket")?;
        if !m.file_type().is_socket(){return Err("not a worker socket".into());}
        Ok(Self{inode:m.ino(),device:m.dev()})
    }
}
impl Drop for SocketGuard{
    fn drop(&mut self){
        if std::fs::symlink_metadata(SOCKET).is_ok_and(|m|m.file_type().is_socket()&&m.ino()==self.inode&&m.dev()==self.device){
            let _=std::fs::remove_file(SOCKET);
        }
    }
}

pub struct WorkerClient{panel:Account,worker:Account,endpoint:WorkerEndpoint}
impl WorkerClient{
    pub async fn connect()->Result<Self>{
        let(panel,worker)=accounts()?;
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
        check_socket(panel,worker)?;
        let seconds=match &request{
            Request::Status{}|Request::Endpoint{}=>4, Request::Stats{}=>8, Request::Profile{..}=>20,
            Request::Action{..}=>60,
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
        match self.call(Request::Status{}).await?{Reply::Status(v)=>Ok(v),_=>Err("unexpected worker status response".into())}
    }
    pub async fn stats(&self)->Result<Vec<Hy2UserStats>>{
        match self.call(Request::Stats{}).await?{Reply::Stats(v)=>Ok(v),_=>Err("unexpected worker stats response".into())}
    }
    pub async fn action(&self,db:&crate::data::Store,action:RuntimeAction)->Result<RuntimeStatus>{
        let records=if matches!(action,RuntimeAction::Stop){vec![]}else{
            let rows=crate::data::runtime_snapshot(db).await.map_err(|_|"cannot read Hysteria2 configuration")?;
            let mut active=Vec::new();
            for (r,clients) in &rows{
                if !r.config.enabled||r.config.protocol!=Protocol::Hysteria2{continue;}
                if rows.iter().any(|(other,_)|other.id!=r.id&&other.config.enabled&&other.config.port==r.config.port){
                    return Err("Hysteria2 port conflicts with another enabled connection".into());
                }
                if clients.len()>512{return Err("worker client inventory limit exceeded".into());}
                // Disabled account secrets need not cross the IPC boundary.
                active.push((r.clone(),clients.iter().filter(|c|c.config.enabled).cloned().collect()));
            }
            if !allowed_records(&active){return Err("worker requires one enabled Hysteria2 endpoint".into());}
            active
        };
        match self.call(Request::Action{action,records}).await?{Reply::Status(v)=>Ok(v),_=>Err("unexpected worker action response".into())}
    }
    pub async fn profile_for(&self,record:&Connection,clients:&[Client],client:&Client,request:&Hy2ProfileRequest)->Result<Hy2Profile>{
        let request=Request::Profile{record:record.clone(),clients:clients.to_vec(),client_id:client.id.clone(),request:request.clone()};
        match self.call(request).await?{Reply::Profile(v)=>Ok(v),_=>Err("unexpected worker profile response".into())}
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn only_enabled_owned_hy2_records(){
        use connect_hub_domain::{ConnectionDraft,ClientDraft};
        let mut r=Connection{id:"r".into(),created_at:0,updated_at:0,config:ConnectionDraft{
            name:"fixture".into(),protocol:Protocol::Hysteria2,listen:"11.78.1.2".parse().unwrap(),
            port:24443,enabled:true,settings:serde_json::json!({"sni":"hy2.test"})}};
        let mut c=Client{id:"c".into(),connection_id:r.id.clone(),created_at:0,updated_at:0,config:ClientDraft{
            name:"fixture".into(),enabled:true,expires_at:None,quota_bytes:None,credentials:serde_json::json!({"auth":"fixture"})}};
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
