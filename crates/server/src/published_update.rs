//! Root-only control of the locally managed Xray process. No HTTP or network listener.
use std::{fs,os::unix::fs::{FileTypeExt,MetadataExt,PermissionsExt},path::{Path,PathBuf},time::Duration};
use connect_hub_domain::RuntimeStatus;
use serde::{Deserialize,Serialize};
use tokio::{net::{UnixListener,UnixStream},time::timeout};
use crate::local_worker::{account,euid,egid,read_frame,write_frame,SocketGuard};

const DIR:&str="/var/lib/connect-hub-re";
const SOCKET:&str="/var/lib/connect-hub-re/core-update.sock";
pub(crate) const BINARY:&str="/usr/lib/connect-hub-re/xray";
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(tag="action",rename_all="snake_case",deny_unknown_fields)]
pub(crate) enum Request { Status {}, Validate { candidate:PathBuf }, Restart {} }
type Reply=Result<RuntimeStatus,String>;
fn directory()->Result<crate::local_worker::Account,String>{
    let panel=account("connect-hub-re")?;
    let path=Path::new(DIR);
    let meta=fs::symlink_metadata(path).map_err(|_|"managed panel directory unavailable")?;
    if !meta.is_dir()||meta.uid()!=panel.uid||meta.gid()!=panel.gid||meta.mode()&0o777!=0o700||path.canonicalize().ok().as_deref()!=Some(path){
        return Err("untrusted panel state directory".into());
    }
    Ok(panel)
}
pub(crate) fn socket()->Result<crate::local_worker::Account,String>{
    let panel=directory()?;
    let meta=fs::symlink_metadata(SOCKET).map_err(|_|"managed Xray control unavailable")?;
    if !meta.file_type().is_socket()||meta.uid()!=panel.uid||meta.gid()!=panel.gid||meta.mode()&0o777!=0o600{
        return Err("invalid Xray control socket".into());
    }
    Ok(panel)
}
pub(crate) fn candidate(path:&Path)->Result<(),String>{
    let parent=path.parent().ok_or("missing staging directory")?;
    let basename=parent.file_name().and_then(|v|v.to_str()).ok_or("invalid staging name")?;
    if path.file_name().and_then(|v|v.to_str())!=Some("new")||parent.parent()!=Some(Path::new("/usr/lib/connect-hub-re"))||
        !basename.starts_with(".core-update-xray.")||basename.len()!=(".core-update-xray.".len()+8)||
        !basename.as_bytes()[".core-update-xray.".len()..].iter().all(u8::is_ascii_alphanumeric)||
        path.canonicalize().ok().as_deref()!=Some(path){return Err("only a fixed managed staging executable is accepted".into());}
    for path in [Path::new("/"),Path::new("/usr"),Path::new("/usr/lib"),Path::new("/usr/lib/connect-hub-re"),parent]{
        let m=fs::symlink_metadata(path).map_err(|_|"candidate parent unavailable")?;
        if !m.is_dir()||m.uid()!=0||m.mode()&0o022!=0{return Err("untrusted candidate parent".into());}
    }
    let m=fs::symlink_metadata(path).map_err(|_|"candidate unavailable")?;
    if !m.is_file()||m.uid()!=0||m.gid()!=0||m.mode()&0o7777!=0o755||m.len()==0||m.len()>100*1024*1024{return Err("untrusted candidate".into());}
    Ok(())
}
pub(crate) fn bind()->Result<(UnixListener,SocketGuard),String>{
    let panel=directory()?;
    if euid()!=panel.uid||egid()!=panel.gid{return Err("not the managed panel account".into());}
    // A previous process may have been killed; reject a live socket or foreign file.
    if fs::symlink_metadata(SOCKET).is_ok(){
        socket()?;
        if std::os::unix::net::UnixStream::connect(SOCKET).is_ok(){return Err("Xray control already live".into());}
        fs::remove_file(SOCKET).map_err(|_|"cannot remove stale control socket")?;
    }
    let listener=UnixListener::bind(SOCKET).map_err(|_|"cannot bind Xray control socket")?;
    let guard=SocketGuard::new(SOCKET)?;
    fs::set_permissions(SOCKET,fs::Permissions::from_mode(0o600)).map_err(|_|"cannot protect Xray control socket")?;
    socket()?;
    Ok((listener,guard))
}
pub(crate) async fn accept(listener:&UnixListener)->Option<(UnixStream,Request)>{
    let (mut stream,_)=listener.accept().await.ok()?;
    if stream.peer_cred().ok()?.uid()!=0{return None}
    let request=timeout(Duration::from_secs(3),read_frame(&mut stream)).await.ok()?.ok()?;
    Some((stream,request))
}
pub(crate) async fn reply(mut stream:UnixStream,result:Reply){let _=timeout(Duration::from_secs(3),write_frame(&mut stream,&result)).await;}
pub(crate) async fn call(request:Request)->Result<RuntimeStatus,String>{
    if euid()!=0{return Err("local root operator required".into());}
    let panel=socket()?;
    let mut stream=timeout(Duration::from_secs(3),UnixStream::connect(SOCKET)).await.map_err(|_|"Xray control connection timeout")?.map_err(|_|"Xray control unavailable")?;
    let peer=stream.peer_cred().map_err(|_|"cannot authenticate Xray control peer")?;
    if peer.uid()!=panel.uid||peer.gid()!=panel.gid{return Err("unexpected Xray control peer".into());}
    timeout(Duration::from_secs(3),write_frame(&mut stream,&request)).await.map_err(|_|"Xray control write timeout")??;
    timeout(Duration::from_secs(100),read_frame::<Reply>(&mut stream)).await.map_err(|_|"Xray operation timed out; state unknown")??
}
#[derive(clap::ValueEnum,Clone,Debug)]
pub enum ControlAction { Status, Validate, Restart }
pub async fn control(action:ControlAction,candidate_path:Option<PathBuf>)->anyhow::Result<()>{
    let request=match (action,candidate_path){
        (ControlAction::Status,None)=>Request::Status {},
        (ControlAction::Validate,Some(candidate))=>Request::Validate{candidate},
        (ControlAction::Restart,None)=>Request::Restart {},
        _=>anyhow::bail!("invalid Xray control arguments"),
    };
    let status=call(request).await.map_err(anyhow::Error::msg)?;
    println!("{}",serde_json::to_string(&(status.phase,status.active_connections))?);
    Ok(())
}
#[cfg(test)]mod tests{
    use super::*;
    #[test]fn boundary_rejects_external_candidate_and_unknown_actions(){
        assert!(candidate(Path::new("/tmp/new")).is_err());
        assert!(serde_json::from_str::<Request>(r#"{"action":"restart","command":"bash"}"#).is_err());
        assert!(serde_json::from_str::<Request>(r#"{"action":"stop"}"#).is_err());
    }
}
