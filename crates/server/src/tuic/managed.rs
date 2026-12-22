//! Explicit root-controlled singleton TUIC endpoint for the packaged local-only service.
use super::{TuicOptions,Result,domain,Settings};
use connect_hub_domain::Connection;
use serde::Deserialize;
use std::{net::{Ipv4Addr,SocketAddr},path::{Path,PathBuf},time::Duration};
use sha2::{Digest,Sha256};
const POLICY:&str="/etc/connect-hub-re/tuic/publication.json";
const CERT:&str="/etc/connect-hub-re/tuic/server.pem";
const KEY:&str="/etc/connect-hub-re/tuic/server.key";
const BINARY:&str="/usr/lib/connect-hub-re/tuic-server";
const BINARY_SHA:&str="d056071a146c04ab8d4455a3798f31f39072f19e209e508595f1879e2d6b372c";
const DROPIN:&str="/etc/systemd/system/connect-hub-re.service.d/45-managed-tuic.conf";
const BASE:&str="/usr/lib/systemd/system/connect-hub-re.service";
const BASE_SHA:&str="50458bb311ad8bd019308ccd86f4bff6270c09074329b722631437acf3a2f9cf";

#[derive(Clone,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub struct Endpoint{
    pub(super) listen:SocketAddr,
    pub(super) sni:String,
    allowed_hosts:Vec<Ipv4Addr>,
}
fn eligible_ip(ip: Ipv4Addr) -> bool {
    let [a,b,c,_] = ip.octets();
    !(a == 0 || a == 10 || a == 127 || a >= 224
        || a == 100 && (64..=127).contains(&b)
        || a == 169 && b == 254
        || a == 172 && (16..=31).contains(&b)
        || a == 192 && (b == 168 || b == 0 && (c == 0 || c == 2) || b == 88 && c == 99)
        || a == 198 && (b == 18 || b == 19 || b == 51 && c == 100)
        || a == 203 && b == 0 && c == 113)
}
fn eligible(a: SocketAddr) -> bool {
    matches!(a, SocketAddr::V4(v) if eligible_ip(*v.ip()) && v.port() != 0)
}


impl Endpoint{
    fn parse(raw:&[u8])->Result<Self>{
        let v:Self=serde_json::from_slice(raw).map_err(|_|"invalid managed TUIC policy")?;
        if !eligible(v.listen)||v.listen.port()<1024||!domain(&v.sni)||v.sni!=v.sni.to_ascii_lowercase()
            ||v.allowed_hosts.is_empty()||v.allowed_hosts.len()>16{return Err("invalid managed TUIC endpoint or address allowlist".into());}
        let mut seen=std::collections::BTreeSet::new();
        if v.allowed_hosts.iter().any(|a|!eligible_ip(*a)||std::net::IpAddr::from(*a)==v.listen.ip()||!seen.insert(*a)){
            return Err("managed TUIC requires distinct explicit non-reserved IPv4 hosts other than the listener".into());
        }
        Ok(v)
    }
    pub(super) fn validate(&self,r:&Connection,s:&Settings)->Result<()>{
        if SocketAddr::new(r.config.listen,r.config.port)!=self.listen||s.sni!=self.sni{
            return Err("TUIC record must match the root-owned listener and TLS name".into());
        }
        Ok(())
    }
    pub(super) fn server_name(&self)->&str{&self.sni}
    fn dropin(&self)->String{
        let sorted:std::collections::BTreeSet<_>=self.allowed_hosts.iter().collect();
        format!("[Service]\n# Managed TUIC: exact bidirectional host allowlist; default deny remains.\nIPAddressAllow={}\n",
            sorted.iter().map(|a|format!("{a}/32")).collect::<Vec<_>>().join(" "))
    }
}
#[cfg(unix)]
fn root_file(path: &Path, max: u64, secret: bool, executable: bool) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    if !path.is_absolute() || path.canonicalize().ok().as_deref() != Some(path) {
        return Err("managed TUIC path is not a canonical root-controlled file".into());
    }
    let m = std::fs::symlink_metadata(path).map_err(|_| "managed TUIC file unavailable")?;
    if m.uid() != 0 || !m.is_file() || m.mode() & 0o6022 != 0 || m.len() == 0 || m.len() > max
        || secret && m.mode() & 0o137 != 0
        || executable && m.mode() & 0o111 != 0o111 {
        return Err("invalid managed TUIC file owner, type, size or permissions".into());
    }
    #[cfg(target_os = "linux")]
    if secret && (m.mode() & 0o777 != 0o640 || m.gid() != rustix::process::getegid().as_raw()) {
        return Err("managed TUIC key must be root-owned 0640 with the service effective group".into());
    }
    for parent in path.ancestors().skip(1) {
        let m = std::fs::symlink_metadata(parent).map_err(|_| "managed TUIC parent unavailable")?;
        if !m.is_dir() || m.uid() != 0 || m.mode() & 0o022 != 0 {
            return Err("managed TUIC parent is not root controlled".into());
        }
    }
    Ok(())
}
#[cfg(not(unix))]
fn root_file(_: &Path,_:u64,_:bool,_:bool)->Result<()> {
    Err("managed TUIC requires Unix".into())
}


fn sha(path:&Path,expected:&str)->Result<()>{
    use std::io::Read;
    let mut f=std::fs::File::open(path).map_err(|_|"cannot open managed TUIC executable or template")?;
    let mut digest=Sha256::new();let mut b=[0u8;65536];
    loop{let n=f.read(&mut b).map_err(|_|"cannot read managed TUIC file")?;if n==0{break;}digest.update(&b[..n]);}
    if hex::encode(digest.finalize())!=expected{return Err("managed TUIC checksum mismatch".into());}Ok(())
}
pub fn load()->Result<TuicOptions>{
    #[cfg(not(target_os="linux"))]
    return Err("managed TUIC requires Linux".into());
    #[cfg(target_os="linux")]
    if rustix::process::geteuid().is_root(){return Err("managed TUIC must run unprivileged".into());}
    root_file(Path::new(POLICY),16384,false,false)?;
    let managed=Endpoint::parse(&std::fs::read(POLICY).map_err(|_|"cannot read managed TUIC policy")?)?;
    root_file(Path::new(BINARY),100*1024*1024,false,true)?;
    sha(Path::new(BINARY),BINARY_SHA)?;
    root_file(Path::new(CERT),512*1024,false,false)?;
    root_file(Path::new(KEY),128*1024,true,false)?;
    Ok(TuicOptions{binary:PathBuf::from(BINARY),certificate:PathBuf::from(CERT),private_key:PathBuf::from(KEY),
        allow_local_destinations:false,managed:Some(managed)})
}
pub fn validate_deployment(o:&TuicOptions)->Result<()>{
    let current=load()?;
    if current.managed!=o.managed||current.binary!=o.binary||current.certificate!=o.certificate||
        current.private_key!=o.private_key||o.allow_local_destinations{return Err("managed TUIC policy changed; restart after operator verification".into());}
    root_file(Path::new(BASE),16384,false,false)?;
    sha(Path::new(BASE),BASE_SHA)?;
    root_file(Path::new(DROPIN),16384,false,false)?;
    let endpoint=current.managed.as_ref().ok_or("missing managed TUIC policy")?;
    if std::fs::read(DROPIN).ok().as_deref()!=Some(endpoint.dropin().as_bytes()){
        return Err("managed TUIC requires the exact generated service drop-in".into());
    }
    let dir=Path::new(DROPIN).parent().ok_or("managed TUIC service drop-in directory missing")?;
    let entries=std::fs::read_dir(dir).map_err(|_|"cannot inspect managed TUIC service drop-ins")?
        .collect::<std::io::Result<Vec<_>>>().map_err(|_|"cannot enumerate managed TUIC service drop-ins")?;
    if entries.len()!=1||entries[0].path()!=Path::new(DROPIN){
        return Err("managed TUIC does not accept additional service drop-ins".into());
    }
    if std::fs::read_to_string("/proc/self/cgroup").ok().as_deref()!=Some("0::/system.slice/connect-hub-re.service\n"){
        return Err("managed TUIC requires the packaged systemd service cgroup".into());
    }
    Ok(())
}
// The worker must actually run under this fixed, root-controlled service.
pub fn validate_worker_deployment(o:&TuicOptions)->Result<()> {
    const UNIT:&str="/etc/systemd/system/connect-hub-re-tuic.service";
    const DROP:&str="/etc/systemd/system/connect-hub-re-tuic.service.d/30-policy.conf";
    const UNIT_SHA:&str="1d3e5d13f943310577fc8193eedbfad348cb7bd0756c4f12fcedc49dd137be13";
    let current=load()?;
    if current.managed!=o.managed||current.binary!=o.binary||current.certificate!=o.certificate||
        current.private_key!=o.private_key||o.allow_local_destinations{return Err("managed TUIC worker policy changed".into());}
    root_file(Path::new(UNIT),16384,false,false)?;
    sha(Path::new(UNIT),UNIT_SHA)?;
    root_file(Path::new(DROP),16384,false,false)?;
    let endpoint=current.managed.as_ref().ok_or("missing managed TUIC worker policy")?;
    if std::fs::read(DROP).ok().as_deref()!=Some(endpoint.dropin().as_bytes()){
        return Err("managed TUIC worker requires the exact generated service drop-in".into());
    }
    let entries=std::fs::read_dir(Path::new(DROP).parent().ok_or("missing worker drop-in directory")?)
        .map_err(|_|"cannot inspect managed TUIC worker drop-ins")?
        .collect::<std::io::Result<Vec<_>>>().map_err(|_|"cannot enumerate worker drop-ins")?;
    if entries.len()!=1||entries[0].path()!=Path::new(DROP){
        return Err("managed TUIC worker does not accept additional service drop-ins".into());
    }
    if std::fs::read_to_string("/proc/self/cgroup").ok().as_deref()!=Some("0::/system.slice/connect-hub-re-tuic.service\n"){
        return Err("managed TUIC worker requires its dedicated systemd cgroup".into());
    }
    Ok(())
}
pub(super) async fn check_trust(o: &TuicOptions) -> Result<()> {
    let endpoint = o.managed.as_ref().ok_or("missing managed TUIC policy")?;
    // Verify the exact leaf name and validity through the system trust store.
    // The full-chain file may contain intermediates. No custom CA or bypass.
    let status = tokio::time::timeout(Duration::from_secs(8),
        tokio::process::Command::new("/usr/bin/openssl")
            .args(["verify", "-purpose", "sslserver", "-verify_hostname", endpoint.sni.as_str(), "-untrusted"])
            .arg(&o.certificate).arg(&o.certificate).env_clear()
            .stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null()).kill_on_drop(true).status())
        .await.map_err(|_| "managed TUIC trust verification timed out")?
        .map_err(|_| "cannot run fixed certificate verifier")?;
    if !status.success() {return Err("managed TUIC certificate name, validity or system trust verification failed".into());}
    Ok(())
}


pub(super) async fn check_tls(o:&TuicOptions)->Result<()>{
    check_trust(o).await?;
    async fn public_key(args: &[&str], path: &Path) -> Result<Vec<u8>> {
        let out=tokio::time::timeout(Duration::from_secs(8),
            tokio::process::Command::new("/usr/bin/openssl").args(args).arg(path)
                .env_clear().stdin(std::process::Stdio::null()).stderr(std::process::Stdio::null())
                .kill_on_drop(true).output())
            .await.map_err(|_|"managed TUIC key-pair verification timed out")?
            .map_err(|_|"cannot verify managed TUIC key pair")?;
        if !out.status.success() || out.stdout.is_empty() || out.stdout.len()>16*1024 {
            return Err("managed TUIC public key verification failed".into());
        }
        Ok(out.stdout)
    }
    let from_cert=public_key(&["x509","-noout","-pubkey","-in"],&o.certificate).await?;
    let from_key=public_key(&["pkey","-pubout","-passin","pass:","-in"],&o.private_key).await?;
    if from_cert != from_key {return Err("managed TUIC certificate and private key do not match".into());}

    Ok(())
}
pub async fn deployment_dropin()->Result<String>{
    let o=load()?;check_tls(&o).await?;
    Ok(o.managed.as_ref().ok_or("missing managed TUIC policy")?.dropin())
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn exact_record_and_default_profile_boundary(){
        use connect_hub_domain::{Connection,ConnectionDraft,Client,ClientDraft,Protocol,TuicProfileRequest};
        use serde_json::json;
        let endpoint=Endpoint::parse(br#"{"listen":"11.78.2.2:24443","sni":"tuic.fixture.invalid","allowed_hosts":["11.78.2.3"]}"#).unwrap();
        let mut r=Connection{id:"listener".into(),created_at:0,updated_at:0,config:ConnectionDraft{
            name:"TUIC".into(),protocol:Protocol::Tuic,listen:endpoint.listen.ip(),port:endpoint.listen.port(),enabled:true,settings:json!({"sni":"tuic.fixture.invalid"})}};
        let c=Client{id:"client".into(),connection_id:r.id.clone(),created_at:0,updated_at:0,config:ClientDraft{
            name:"device".into(),enabled:true,quota_bytes:None,expires_at:None,credentials:serde_json::to_value(super::super::generate_credentials().unwrap()).unwrap()}};
        assert!(super::super::Candidate::new(&r,&[c.clone()],0).is_err());
        assert!(super::super::Candidate::with_endpoint(&r,&[c.clone()],0,Some(&endpoint)).is_ok());
        let request=TuicProfileRequest{server_host:"tuic.fixture.invalid".into(),local_port:19801,udp_relay_mode:None};
        assert!(super::super::profile(&r,&c,&request,0).is_err());
        assert!(super::super::profile_inner(&r,&c,&request,0).is_ok());
        r.config.settings=json!({"sni":"other.fixture.invalid"});
        assert!(super::super::Candidate::with_endpoint(&r,&[c.clone()],0,Some(&endpoint)).is_err());
        r.config.settings=json!({"sni":"tuic.fixture.invalid"});r.config.port=24444;
        assert!(super::super::Candidate::with_endpoint(&r,&[c],0,Some(&endpoint)).is_err());
    }
    #[test]fn exact_bounded_allowed_hosts(){
        let good=Endpoint::parse(br#"{"listen":"11.78.2.2:24443","sni":"tuic.fixture.invalid","allowed_hosts":["11.78.2.4","11.78.2.3"]}"#).unwrap();
        assert_eq!(good.dropin(),"[Service]\n# Managed TUIC: exact bidirectional host allowlist; default deny remains.\nIPAddressAllow=11.78.2.3/32 11.78.2.4/32\n");
        for bad in [br#"{"listen":"0.0.0.0:24443","sni":"tuic.fixture.invalid","allowed_hosts":["11.78.2.3"]}"#.as_slice(),
          br#"{"listen":"11.78.2.2:24443","sni":"tuic.fixture.invalid","allowed_hosts":["127.0.0.1"]}"#,
          br#"{"listen":"11.78.2.2:24443","sni":"tuic.fixture.invalid","allowed_hosts":["11.78.2.2"]}"#,
          br#"{"listen":"11.78.2.2:24443","sni":"tuic.fixture.invalid","allowed_hosts":["11.78.2.3","11.78.2.3"]}"#]{
            assert!(Endpoint::parse(bad).is_err());
        }
    }
}
