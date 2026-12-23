//! Shared filesystem and framing boundary for the dedicated local engine workers.
use serde::{Serialize,de::DeserializeOwned};
use std::{io::Read,os::unix::fs::{FileTypeExt,MetadataExt},path::Path};
use tokio::{io::{AsyncReadExt,AsyncWriteExt},net::UnixStream};
use zeroize::Zeroizing;
type Result<T> = std::result::Result<T,String>;
const PANEL:&str="connect-hub-re";
pub(crate) const MAX_FRAME:usize=2*1024*1024;
#[derive(Clone, Copy)]
pub(crate) struct Account { pub uid:u32, pub gid:u32 }
pub(crate) fn account(name:&str)->Result<Account>{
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
pub(crate) fn accounts(worker_name:&str)->Result<(Account,Account)>{
    let panel=account(PANEL)?;let worker=account(worker_name)?;
    if panel.uid==worker.uid||panel.gid==worker.gid{return Err("panel and worker need distinct accounts and groups".into());}
    Ok((panel,worker))
}
pub(crate) fn euid()->u32{rustix::process::geteuid().as_raw()}
pub(crate) fn egid()->u32{rustix::process::getegid().as_raw()}
pub(crate) fn check_dir(dir_name:&str,panel:Account,worker:Account,preparing:bool)->Result<()> {
    let dir=Path::new(dir_name);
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
pub(crate) fn check_socket(dir:&str,socket:&str,panel:Account,worker:Account)->Result<()>{
    check_dir(dir,panel,worker,false)?;
    let m=std::fs::symlink_metadata(socket).map_err(|_|"worker socket unavailable")?;
    if !m.file_type().is_socket()||m.uid()!=worker.uid||m.gid()!=panel.gid||m.mode()&0o777!=0o660{
        return Err("worker socket owner, group or mode invalid".into());
    }
    Ok(())
}

pub(crate) async fn read_frame<T:DeserializeOwned>(s:&mut UnixStream)->Result<T>{
    let length=s.read_u32().await.map_err(|_|"invalid worker frame header")? as usize;
    if length==0||length>MAX_FRAME{return Err("invalid worker frame size".into());}
    let mut raw=Zeroizing::new(vec![0u8;length]);
    s.read_exact(&mut raw).await.map_err(|_|"incomplete worker frame")?;
    serde_json::from_slice(&raw).map_err(|_|"invalid worker frame".into())
}
pub(crate) async fn write_frame<T:Serialize>(s:&mut UnixStream,v:&T)->Result<()>{
    let raw=Zeroizing::new(serde_json::to_vec(v).map_err(|_|"cannot encode worker frame")?);
    if raw.is_empty()||raw.len()>MAX_FRAME{return Err("worker frame too large".into());}
    s.write_u32(raw.len() as u32).await.map_err(|_|"worker frame write failed")?;
    s.write_all(&raw).await.map_err(|_|"worker frame write failed".into())
}
pub(crate) struct SocketGuard{inode:u64,device:u64,socket:&'static str}
impl SocketGuard{
    pub(crate) fn new(socket:&'static str)->Result<Self>{
        let m=std::fs::symlink_metadata(socket).map_err(|_|"cannot inspect worker socket")?;
        if !m.file_type().is_socket(){return Err("not a worker socket".into());}
        Ok(Self{inode:m.ino(),device:m.dev(),socket})
    }
}
impl Drop for SocketGuard{
    fn drop(&mut self){
        if std::fs::symlink_metadata(self.socket).is_ok_and(|m|m.file_type().is_socket()&&m.ino()==self.inode&&m.dev()==self.device){
            let _=std::fs::remove_file(self.socket);
        }
    }
}

