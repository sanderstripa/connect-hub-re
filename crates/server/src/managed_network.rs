//! Deterministic opt-in systemd policy renderer for root-approved private
//! networking. Runs as the panel account; fixed files/owners only.
use std::{collections::BTreeSet,fs,path::Path,os::unix::fs::PermissionsExt};
use anyhow::{Result,ensure,Context};
use std::os::unix::fs::MetadataExt;

pub const ROOT:&str="/etc/connect-hub-re/private-network";
pub const ACTIVE:&str="/run/connect-hub-re-network/active";
pub const MAINTENANCE:&str="/run/lock/connect-hub-re-network-maintenance";
fn exists(path:&Path)->Result<bool>{
    match fs::symlink_metadata(path){Ok(_)=>Ok(true),Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(false),Err(e)=>Err(e.into())}
}
fn check(path:&Path,uid:u32,gid:u32,mode:u32,dir:bool)->Result<()>{
    let meta=fs::symlink_metadata(path).context("managed private-network file unavailable")?;
    ensure!((if dir{meta.is_dir()}else{meta.is_file()})&&meta.uid()==uid&&meta.gid()==gid&&meta.permissions().mode()&0o7777==mode,
        "managed private-network file ownership/type/permissions invalid");Ok(())
}
pub struct Deployment{pub tunnel:bool,pub agent:bool,pub dropin:String}
pub fn deployment()->Result<Deployment>{
    let root=Path::new(ROOT);
    let uid=rustix::process::geteuid().as_raw();
    let gid=rustix::process::getegid().as_raw();
    ensure!(uid!=0&&gid!=0,"managed private-network validation must run as nonroot service account");
    check(Path::new("/etc/connect-hub-re"),0,0,0o755,true)?;
    check(root,0,gid,0o750,true)?;
    let tunnel=exists(&root.join("tunnel.json"))?;
    let agent=exists(&root.join("agent.json"))?;
    ensure!(tunnel||agent,"no private-network policy staged");
    let mut peers=BTreeSet::new();
    let mut files=BTreeSet::new();
    let mut dropin=String::from("[Service]\nEnvironment=CONNECT_HUB_MANAGED_NETWORK=true\nRuntimeDirectory=connect-hub-re-network\nRuntimeDirectoryMode=0700\n");
    if tunnel{
        for name in ["tunnel.json","tunnel.pem","tunnel-ca.pem"]{
            check(&root.join(name),0,gid,0o640,false)?;files.insert(name);
        }
        check(&root.join("tunnel.key"),uid,gid,0o600,false)?;files.insert("tunnel.key");
        let (peer,has_socks)=crate::private_tunnel::managed_peer(root)?;
        if has_socks{check(&root.join("tunnel-socks.json"),uid,gid,0o600,false)?;files.insert("tunnel-socks.json");}
        peers.insert(peer);
        dropin.push_str("Environment=CONNECT_HUB_TUNNEL_POLICY=/etc/connect-hub-re/private-network/tunnel.json\n");
    }
    if agent{
        check(&root.join("agent.json"),0,gid,0o640,false)?;files.insert("agent.json");
        check(&root.join("agent.token"),uid,gid,0o600,false)?;files.insert("agent.token");
        peers.insert(crate::node_control::managed_peer(root)?);
        dropin.push_str("Environment=CONNECT_HUB_NODE_CONTROL_POLICY=/etc/connect-hub-re/private-network/agent.json\n");
    }
    for entry in fs::read_dir(root)?{
        let name=entry?.file_name();ensure!(name.to_str().is_some_and(|s|files.contains(s)),"unexpected managed private-network file");
    }
    for peer in peers{
        dropin.push_str(&format!("IPAddressAllow={peer}/{}\n",if peer.is_ipv4(){32}else{128}));
    }
    Ok(Deployment{tunnel,agent,dropin})
}
pub fn maintenance()->bool{exists(Path::new(MAINTENANCE)).unwrap_or(true)}
pub(crate) fn mark_active()->Result<()>{
    use std::io::Write;
    let mut file=fs::OpenOptions::new().write(true).create_new(true).open(ACTIVE)?;
    file.write_all(b"active\n")?;Ok(())
}
pub(crate) fn clear_active()->Result<()>{
    match fs::remove_file(ACTIVE){Ok(())=>Ok(()),Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(()),Err(e)=>Err(e.into())}
}
