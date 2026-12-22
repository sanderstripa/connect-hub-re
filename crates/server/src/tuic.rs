//! Independent TUIC v5 adapter for the externally supplied Rust engine 2.5.0.
//! Local listeners or explicit managed singleton; no automatic certificate issuance or installation.
pub mod managed;
#[cfg(target_os="linux")]
pub mod worker;
use connect_hub_domain::{Client, Connection, Protocol, RuntimeAction, RuntimePhase, RuntimeStatus, TuicCredentials, TuicProfile, TuicProfileRequest, TuicUserStats};
use rand_core::{OsRng, RngCore};
use serde::Deserialize;
use serde_json::{Value,json};
use crate::data::Store;
use std::{collections::{BTreeMap,HashSet}, io::Write as _, net::{IpAddr,SocketAddr}, path::{Path,PathBuf}, process::Stdio, time::Duration};
use tempfile::TempDir;
use tokio::{net::{TcpListener,UdpSocket},process::{Child,Command},time::{sleep,timeout}};
use uuid::Uuid;
use zeroize::Zeroizing;
type Result<T> = std::result::Result<T,String>;

#[derive(Clone)]
pub struct TuicOptions {
    pub binary: PathBuf,
    pub certificate: PathBuf,
    pub private_key: PathBuf,
    /// Explicit local-fixture permission. Never inferred from stored settings.
    pub allow_local_destinations: bool,
    pub managed: Option<managed::Endpoint>,
}
#[derive(Clone,Copy,Deserialize)]
#[serde(rename_all="snake_case")]
enum Congestion { Bbr, Cubic, #[serde(alias="newreno")] NewReno }
impl Default for Congestion { fn default()->Self {Self::Bbr} }
impl Congestion {
    fn engine(self)->&'static str {match self{Self::Bbr=>"bbr",Self::Cubic=>"cubic",Self::NewReno=>"newreno"}}
    fn link(self)->&'static str {match self{Self::NewReno=>"new_reno",_=>self.engine()}}
}
#[derive(Clone,Copy,Deserialize)]
#[serde(rename_all="lowercase")]
enum UdpMode {Native,Quic}
impl Default for UdpMode {fn default()->Self{Self::Native}}
impl UdpMode {fn as_str(self)->&'static str{match self{Self::Native=>"native",Self::Quic=>"quic"}}}
fn default_alpn()->Vec<String>{vec!["h3".into(),"spdy/3.1".into()]}
fn default_idle()->u64{30}
fn default_auth()->u64{3}
fn default_packet()->u32{1500}
fn default_connections()->u32{64}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    sni:String,
    #[serde(default)]
    congestion_control:Congestion,
    #[serde(default="default_alpn")]
    alpn:Vec<String>,
    #[serde(default)]
    udp_relay_mode:UdpMode,
    #[serde(default="default_idle")]
    max_idle_time:u64,
    #[serde(default="default_auth")]
    authentication_timeout:u64,
    #[serde(default="default_packet")]
    max_udp_relay_packet_size:u32,
    #[serde(default="default_connections")]
    max_connections_per_user:u32,
}
fn domain(s:&str)->bool{
    s.len()<=253&&s.contains('.')&&s.parse::<IpAddr>().is_err()&&s.split('.').all(|l|!l.is_empty()&&l.len()<=63&&!l.starts_with('-')&&!l.ends_with('-')&&l.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'))
}
impl Settings {
    fn parse(record:&Connection)->Result<Self>{
        if record.config.protocol!=Protocol::Tuic{return Err("not a TUIC connection".into());}
        let s:Self=serde_json::from_value(record.config.settings.clone()).map_err(|_|"invalid or unsupported TUIC settings")?;
        let mut seen=HashSet::new();
        if !domain(&s.sni)||s.alpn.is_empty()||s.alpn.len()>8
            ||s.alpn.iter().any(|a|a.is_empty()||a.len()>32||!a.bytes().all(|b|b.is_ascii_graphic()&&b!=b',')||!seen.insert(a))
            ||!(5..=600).contains(&s.max_idle_time)||!(1..=60).contains(&s.authentication_timeout)
            ||!(576..=65_245).contains(&s.max_udp_relay_packet_size)||!(1..=1024).contains(&s.max_connections_per_user)
        {return Err("invalid or unsafe TUIC settings".into());}
        Ok(s)
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CredentialInput { uuid:String,password:String }
fn credentials(c:&Client)->Result<(Uuid,Zeroizing<String>)>{
    let v:CredentialInput=serde_json::from_value(c.config.credentials.clone()).map_err(|_|"invalid or unsupported TUIC client credentials")?;
    let id=Uuid::parse_str(&v.uuid).map_err(|_|"invalid TUIC UUID")?;
    let secret=Zeroizing::new(v.password);
    if id.is_nil()||secret.is_empty()||secret.len()>256||secret.chars().any(|c|c.is_control()){return Err("invalid TUIC UUID or password".into());}
    Ok((id,secret))
}
fn random_hex()->Result<String>{
    let mut random=Zeroizing::new([0u8;32]);
    OsRng.try_fill_bytes(&mut *random).map_err(|_|"OS randomness unavailable")?;
    Ok(hex::encode(*random))
}
pub fn generate_credentials()->Result<TuicCredentials>{
    Ok(TuicCredentials{uuid:Uuid::new_v4().to_string(),password:random_hex()?})
}
fn eligible(client:&Client,now:i64)->bool{client.config.enabled&&client.config.expires_at.is_none_or(|v|v>now)}
fn check_policy(c:&Client)->Result<()>{
    if c.config.quota_bytes.is_some_and(|n|n>0)||c.config.expires_at.is_some(){return Err("TUIC persistent quota or scheduled expiry enforcement is not implemented yet".into());}
    Ok(())
}
/// Encode query and userinfo as URI components; never accept arbitrary URL fragments.
fn encode(s:&str)->String{
    let mut out=String::new();
    for b in s.bytes(){
        if b.is_ascii_alphanumeric()||matches!(b,b'-'|b'.'|b'_'|b'~'){out.push(char::from(b));}
        else {use std::fmt::Write;let _=write!(out,"%{b:02X}");}
    }
    out
}
fn host(s:&str)->Result<String>{
    if let Ok(ip)=s.parse::<IpAddr>(){
        if ip.is_unspecified()||ip.is_multicast(){return Err("invalid TUIC server host".into());}
        return Ok(match ip{IpAddr::V4(_)=>ip.to_string(),IpAddr::V6(_)=>format!("[{ip}]")});
    }
    if domain(s){Ok(s.into())}else{Err("invalid TUIC server host".into())}
}
pub fn profile(record:&Connection,c:&Client,request:&TuicProfileRequest,now:i64)->Result<TuicProfile>{
    if !record.config.listen.is_loopback(){return Err("managed TUIC profile requires verified runtime policy".into());}
    profile_inner(record,c,request,now)
}
fn profile_inner(record:&Connection,c:&Client,request:&TuicProfileRequest,now:i64)->Result<TuicProfile>{
    if !record.config.enabled||c.connection_id!=record.id||!eligible(c,now){return Err("inactive TUIC connection or client".into());}
    if request.local_port==0||record.config.port==0{return Err("invalid local or server port".into());}
    check_policy(c)?;
    let s=Settings::parse(record)?;
    let (uuid,password)=credentials(c)?;
    let host=host(&request.server_host)?;
    let mode=match request.udp_relay_mode.as_deref(){None=>s.udp_relay_mode,Some("native")=>UdpMode::Native,Some("quic")=>UdpMode::Quic,_=>return Err("invalid TUIC UDP relay mode".into())};
    let address=format!("{host}:{}",record.config.port);
    let link=format!("tuic://{uuid}:{}@{address}?sni={}&alpn={}&congestion_control={}&udp_relay_mode={}&allow_insecure=0&disable_sni=0",
        encode(&password),encode(&s.sni),encode(&s.alpn.join(",")),s.congestion_control.link(),mode.as_str());
    // Native engine config: the client must trust the certificate issuer.
    // The operator's local certificate/key paths are never put into profiles.
    let config=json!({
        "server":address,"uuid":uuid.to_string(),"password":&*password,
        "udp_relay_mode":mode.as_str(),"zero_rtt_handshake":false,
        "tls":{"sni":s.sni,"alpn":s.alpn,"skip_cert_verify":false,"disable_sni":false},
        "backend":{"mode":"quinn","quinn":{"congestion_control":{"controller":s.congestion_control.engine()}}},
        "local":{"server":format!("127.0.0.1:{}",request.local_port),"dual_stack":false,"max_packet_size":s.max_udp_relay_packet_size},
        "experimental":{"early_auth":false,"max_idle_time":format!("{}s",s.max_idle_time)},
        "log_level":"error","reconnect":true
    });
    Ok(TuicProfile{link,config})
}
struct Candidate {
    bind:SocketAddr,
    settings:Settings,
    users:BTreeMap<Uuid,(String,String,Zeroizing<String>)>,
}
impl Candidate {
    #[cfg(test)]
    fn new(record:&Connection,clients:&[Client],now:i64)->Result<Self>{
        Self::with_endpoint(record,clients,now,None)
    }
    fn with_endpoint(record:&Connection,clients:&[Client],now:i64,endpoint:Option<&managed::Endpoint>)->Result<Self>{
        if record.config.port==0{return Err("invalid TUIC port".into());}
        if clients.len()>512{return Err("TUIC client inventory exceeds local milestone limit".into());}
        let settings=Settings::parse(record)?;
        if let Some(e)=endpoint{e.validate(record,&settings)?;}
        else if !record.config.listen.is_loopback(){return Err("local TUIC requires a loopback listener".into());}
        let mut users=BTreeMap::new();
        for c in clients.iter().filter(|c|eligible(c,now)){
            if c.connection_id!=record.id{return Err("invalid TUIC client ownership".into());}
            check_policy(c)?;
            let (id,secret)=credentials(c)?;
            if users.insert(id,(c.id.clone(),c.config.name.clone(),secret)).is_some(){return Err("duplicate TUIC client UUID".into());}
        }
        if users.is_empty(){return Err("no enabled TUIC clients".into());}
        Ok(Self{bind:SocketAddr::new(record.config.listen,record.config.port),settings,users})
    }
    fn render(&self,options:&TuicOptions,dir:&Path,port:u16,token:&str)->Result<Zeroizing<String>>{
        let users=self.users.iter().map(|(id,(_,_,secret))|(id.to_string(),json!(&**secret))).collect::<serde_json::Map<String,Value>>();
        let s=&self.settings;
        let config=json!({
            "server":self.bind.to_string(),"data_dir":dir,
            "users":users,"log_level":"off","dual_stack":false,"udp_relay_ipv6":self.bind.is_ipv6(),
            "tls":{"self_sign":false,"auto_ssl":false,"certificate":options.certificate,"private_key":options.private_key,"hostname":s.sni,"alpn":s.alpn},
            "security":{"drop_loopback":!options.allow_local_destinations,"drop_private":!options.allow_local_destinations},
            "experimental":{"early_auth":false},"zero_rtt_handshake":false,
            "auth_timeout":format!("{}s",s.authentication_timeout),"max_external_packet_size":s.max_udp_relay_packet_size,
            "backend":{"mode":"quinn","quinn":{"congestion_control":{"controller":s.congestion_control.engine()},"max_idle_time":format!("{}s",s.max_idle_time)}},
            "restful":{"enabled":true,"addr":format!("127.0.0.1:{port}"),"secret":token,"maximum_clients_per_user":s.max_connections_per_user}
        });
        serde_json::to_string(&config).map(Zeroizing::new).map_err(|_|"could not serialize TUIC configuration".into())
    }
}
fn regular(path:&Path)->Result<PathBuf>{
    let p=path.canonicalize().map_err(|_|"TUIC operator-supplied file does not exist")?;
    if !p.is_file(){return Err("TUIC operator-supplied path is not a regular file".into());}
    Ok(p)
}
fn checked_options(options:&TuicOptions)->Result<TuicOptions>{
    if options.managed.is_some(){
        if std::fs::read_to_string("/proc/self/cgroup").ok().as_deref()==Some("0::/system.slice/connect-hub-re-tuic.service\n"){
            managed::validate_worker_deployment(options)?;
        }else{managed::validate_deployment(options)?;}
        return Ok(options.clone());
    }
    let binary=regular(&options.binary)?;
    let certificate=regular(&options.certificate)?;
    let private_key=regular(&options.private_key)?;
    #[cfg(unix)]{
        use std::os::unix::fs::PermissionsExt;
        if binary.metadata().map_err(|_|"cannot inspect TUIC executable")?.permissions().mode()&0o111==0{return Err("TUIC executable is not executable".into());}
        if private_key.metadata().map_err(|_|"cannot inspect TUIC private key")?.permissions().mode()&0o077!=0{return Err("TUIC private key must not be readable by group or others".into());}
    }
    Ok(TuicOptions{binary,certificate,private_key,allow_local_destinations:options.allow_local_destinations,managed:None})
}
async fn controller(port:u16,token:&str,path:&str)->Result<Value>{
    if !matches!(path,"/online"|"/traffic"){return Err("unsupported TUIC controller route".into());}
    let value=crate::sudoku::read_local_controller(port,token,path).await.map_err(|_|"TUIC controller unavailable or invalid response")?;
    if !value.is_object(){return Err("invalid TUIC controller data".into());}
    Ok(value)
}
struct Running{
    child:Child,
    _dir:TempDir,
    port:u16,
    token:Zeroizing<String>,
    users:BTreeMap<Uuid,(String,String)>,
}
impl Running {
    async fn start(options:&TuicOptions,candidate:Candidate)->Result<Self>{
        let bind_socket=UdpSocket::bind(candidate.bind).await.map_err(|_|"TUIC UDP listener address unavailable")?;
        let listener=TcpListener::bind("127.0.0.1:0").await.map_err(|_|"could not reserve TUIC controller")?;
        let port=listener.local_addr().map_err(|_|"could not read TUIC controller address")?.port();
        let token=Zeroizing::new(random_hex()?);
        let dir=tempfile::tempdir().map_err(|_|"could not allocate TUIC private directory")?;
        let config=candidate.render(options,dir.path(),port,&token)?;
        let path=dir.path().join("tuic.json");
        let mut opts=std::fs::OpenOptions::new();opts.write(true).create_new(true);
        #[cfg(unix)]{use std::os::unix::fs::OpenOptionsExt;opts.mode(0o600);}
        let mut file=opts.open(&path).map_err(|_|"could not create TUIC private config")?;
        file.write_all(config.as_bytes()).map_err(|_|"could not write TUIC config")?;
        file.sync_all().map_err(|_|"could not finish TUIC config")?;drop(file);drop(config);
        let users=candidate.users.into_iter().map(|(id,(cid,name,_))|(id,(cid,name))).collect();
        let addr=candidate.bind;
        drop(listener);drop(bind_socket);
        let child=Command::new(&options.binary).arg("-c").arg(path).current_dir(dir.path())
            .env_remove("RUST_LOG").env_remove("TUIC_CONFIG_FORMAT")
            .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).kill_on_drop(true).spawn()
            .map_err(|_|"could not launch TUIC engine")?;
        let mut running=Self{child,_dir:dir,port,token,users};
        let startup=timeout(Duration::from_secs(30),async{
            loop{
                if running.child.try_wait().map_err(|_|"could not observe TUIC engine")?.is_some(){return Err("TUIC engine exited during startup".to_owned());}
                if controller(port,&running.token,"/online").await.is_ok()
                    && matches!(UdpSocket::bind(addr).await,Err(e) if e.kind()==std::io::ErrorKind::AddrInUse){return Ok(());}
                sleep(Duration::from_millis(150)).await;
            }
        }).await;
        match startup{Ok(Ok(()))=>Ok(running),Ok(Err(e))=>Err(e),Err(_)=>Err("TUIC controller/UDP listener readiness timed out".into())}
    }
    async fn stop(&mut self)->Result<()>{
        if self.child.try_wait().map_err(|_|"could not observe TUIC engine")?.is_none(){self.child.kill().await.map_err(|_|"could not stop TUIC engine")?;}
        Ok(())
    }
    async fn stats(&self)->Result<Vec<TuicUserStats>>{
        let online=controller(self.port,&self.token,"/online").await?;
        let traffic=controller(self.port,&self.token,"/traffic").await?;
        project_stats(&self.users,&online,&traffic)
    }
}
fn project_stats(users:&BTreeMap<Uuid,(String,String)>,online:&Value,traffic:&Value)->Result<Vec<TuicUserStats>>{
    users.iter().map(|(uuid,(client_id,name))|{
        let key=uuid.to_string();
        let count=match online.get(&key){None=>0,Some(v)=>v.as_u64().ok_or("invalid TUIC active count")?};
        let (up,down)=match traffic.get(&key){None=>(0,0),Some(v)=>(v["tx"].as_u64().ok_or("invalid TUIC upload count")?,v["rx"].as_u64().ok_or("invalid TUIC download count")?)};
        Ok(TuicUserStats{client_id:client_id.clone(),display_name:name.clone(),active_connections:count,upload_bytes:up,download_bytes:down})
    }).collect()
}
pub struct TuicRuntime{options:Option<TuicOptions>,active:Option<Running>,status:RuntimeStatus}
impl TuicRuntime{
    pub fn new(options:Option<TuicOptions>)->Self{
        let phase=if options.is_some(){RuntimePhase::Stopped}else{RuntimePhase::NotConfigured};
        Self{options,active:None,status:RuntimeStatus{phase,active_connections:0,started_at:None,message:None}}
    }
    fn clear(&mut self,phase:RuntimePhase,message:Option<String>){self.status=RuntimeStatus{phase,active_connections:0,started_at:None,message};}
    pub fn status(&mut self)->RuntimeStatus{
        if self.active.as_mut().is_some_and(|a|a.child.try_wait().map_or(true,|v|v.is_some())){
            self.active=None;self.clear(RuntimePhase::Failed,Some("TUIC engine process exited".into()));
        }
        self.status.clone()
    }
    pub fn running(&mut self)->bool{self.status().phase==RuntimePhase::Running}
    pub async fn stats(&mut self)->Result<Vec<TuicUserStats>>{
        self.status();self.active.as_ref().ok_or("TUIC engine is not running")?.stats().await
    }
    pub async fn profile_for(&self,record:&Connection,c:&Client,request:&TuicProfileRequest,now:i64)->Result<TuicProfile>{
        if let Some(o)=self.options.as_ref().filter(|o|o.managed.is_some()){
            let o=checked_options(o)?;
            let e=o.managed.as_ref().ok_or("missing managed TUIC endpoint")?;
            e.validate(record,&Settings::parse(record)?)?;
            if request.server_host!=e.server_name(){return Err("managed TUIC requires the exact root-owned hostname".into());}
            managed::check_tls(&o).await?;
            return profile_inner(record,c,request,now);
        }
        profile(record,c,request,now)
    }
    pub async fn stop_all(&mut self)->Result<()> {
        if let Some(a)=self.active.as_mut(){a.stop().await?;}
        self.active=None;self.clear(RuntimePhase::Stopped,None);Ok(())
    }
    pub async fn action(&mut self,db:&Store,action:RuntimeAction)->Result<RuntimeStatus>{
        let rows=if matches!(action,RuntimeAction::Stop){vec![]}else{
            crate::data::runtime_snapshot(db).await.map_err(|_|"could not read TUIC configuration")?
        };
        self.action_with_rows(&rows,action).await
    }
    pub(super) async fn action_with_rows(&mut self,rows:&[(Connection,Vec<Client>)],action:RuntimeAction)->Result<RuntimeStatus>{
        self.status();
        let options=self.options.clone().ok_or("TUIC executable and certificate not configured")?;
        if matches!(action,RuntimeAction::Stop){self.stop_all().await?;return Ok(self.status());}
        let options=checked_options(&options)?;
        if matches!(action,RuntimeAction::Start)&&self.running(){return Err("TUIC already running".into());}
        let mut selected=rows.iter().filter(|(r,_)|r.config.enabled&&r.config.protocol==Protocol::Tuic);
        let (record,clients)=selected.next().ok_or("no enabled TUIC connection")?;
        if selected.next().is_some(){return Err("this milestone supports one enabled TUIC connection".into());}
        // Conservative conflict rule shared with the other process supervisors.
        if rows.iter().any(|(r,_)|r.id!=record.id&&r.config.enabled&&r.config.port==record.config.port){return Err("TUIC port conflicts with another enabled connection".into());}
        let candidate=Candidate::with_endpoint(record,clients,crate::now(),options.managed.as_ref())?;
        if options.managed.is_some(){managed::check_tls(&options).await?;}
        if matches!(action,RuntimeAction::Validate){
            let mut observed=self.status();observed.message=Some("Rust settings and TLS file paths validated; actual engine acceptance requires startup".into());return Ok(observed);
        }
        if let Some(a)=self.active.as_mut(){a.stop().await?;}
        self.active=None;self.clear(RuntimePhase::Stopped,None);
        match Running::start(&options,candidate).await{
            Ok(a)=>{self.active=Some(a);self.status=RuntimeStatus{phase:RuntimePhase::Running,active_connections:1,started_at:Some(crate::now()),message:Some("TUIC UDP listener and authenticated controller observed; client traffic not implied".into())};Ok(self.status())}
            Err(e)=>{self.clear(RuntimePhase::Failed,Some(e.clone()));Err(e)}
        }
    }
}

/// Exact address/name reported by the authenticated dedicated worker at
/// panel startup. This conveys ownership, not a successful data connection.
#[derive(Clone,Debug,PartialEq,Eq,serde::Serialize,serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WorkerEndpoint {
    pub listen: SocketAddr,
    pub sni: String,
}
impl WorkerEndpoint {
    pub(crate) fn owns(&self,record:&Connection)->bool {
        record.config.protocol==Protocol::Tuic
            && SocketAddr::new(record.config.listen,record.config.port)==self.listen
            && Settings::parse(record).is_ok_and(|s|s.sni==self.sni)
    }
}
pub enum TuicControl {
    Local(TuicRuntime),
    #[cfg(target_os="linux")]
    Worker(worker::WorkerClient),
}
impl TuicControl {
    pub fn new(options:Option<TuicOptions>)->Self{Self::Local(TuicRuntime::new(options))}
    #[cfg(target_os="linux")]
    pub async fn remote()->Result<Self>{Ok(Self::Worker(worker::WorkerClient::connect().await?))}
    #[cfg(target_os="linux")]
    pub(crate) fn worker_endpoint(&self)->Option<WorkerEndpoint>{
        match self {Self::Worker(w)=>Some(w.endpoint().clone()),Self::Local(_)=>None}
    }
    pub async fn status(&mut self)->RuntimeStatus{
        match self{
            Self::Local(r)=>r.status(),
            #[cfg(target_os="linux")]
            Self::Worker(w)=>w.status().await.unwrap_or(RuntimeStatus{
                phase:RuntimePhase::Failed,active_connections:0,started_at:None,
                message:Some("TUIC worker unavailable; runtime state unknown".into()),
            }),
        }
    }
    pub async fn running_or_unknown(&mut self)->bool{
        match self{
            Self::Local(r)=>r.running(),
            #[cfg(target_os="linux")]
            Self::Worker(w)=>w.status().await.map_or(true,|s|s.phase==RuntimePhase::Running),
        }
    }
    pub async fn action(&mut self,db:&Store,action:RuntimeAction)->Result<RuntimeStatus>{
        match self{
            Self::Local(r)=>r.action(db,action).await,
            #[cfg(target_os="linux")]
            Self::Worker(w)=>w.action(db,action).await,
        }
    }
    pub async fn stats(&mut self)->Result<Vec<TuicUserStats>>{
        match self{
            Self::Local(r)=>r.stats().await,
            #[cfg(target_os="linux")]
            Self::Worker(w)=>w.stats().await,
        }
    }
    pub async fn profile_for(&self,r:&Connection,client:&Client,request:&TuicProfileRequest,now:i64)->Result<TuicProfile>{
        match self{
            Self::Local(v)=>v.profile_for(r,client,request,now).await,
            #[cfg(target_os="linux")]
            Self::Worker(w)=>w.profile_for(r,client,request).await,
        }
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    use connect_hub_domain::{ClientDraft,ConnectionDraft};
    fn fixture()->(Connection,Client){
        let r=Connection{id:"listener".into(),created_at:0,updated_at:0,config:ConnectionDraft{name:"TUIC".into(),protocol:Protocol::Tuic,listen:"127.0.0.1".parse().unwrap(),port:12345,enabled:true,settings:json!({"sni":"tuic.test"})}};
        let c=Client{id:"client".into(),connection_id:r.id.clone(),created_at:0,updated_at:0,config:ClientDraft{name:"device".into(),enabled:true,quota_bytes:None,expires_at:None,credentials:serde_json::to_value(generate_credentials().unwrap()).unwrap()}};
        (r,c)
    }
    #[test]fn credentials_are_unique_and_profile_escape_is_strict(){
        let (r,mut c)=fixture();
        assert_ne!(generate_credentials().unwrap().uuid,generate_credentials().unwrap().uuid);
        assert_eq!(generate_credentials().unwrap().password.len(),64);
        c.config.credentials["password"]=json!("a@b:?#%/é");
        let p=profile(&r,&c,&TuicProfileRequest{server_host:"::1".into(),local_port:1080,udp_relay_mode:Some("quic".into())},0).unwrap();
        assert!(p.link.contains("a%40b%3A%3F%23%25%2F%C3%A9@[::1]:12345"));
        assert!(p.link.contains("allow_insecure=0"));assert_eq!(p.config["tls"]["skip_cert_verify"],false);assert_eq!(p.config["password"],"a@b:?#%/é");assert_eq!(p.config["udp_relay_mode"],"quic");
        assert!(profile(&r,&c,&TuicProfileRequest{server_host:"example.test?inject=x".into(),local_port:1080,udp_relay_mode:None},0).is_err());
    }
    #[test]fn candidate_rejects_duplicate_and_unknown_or_unsupported_policy(){
        let (mut r,mut c)=fixture();
        let mut duplicate=c.clone();duplicate.id="duplicate".into();
        assert!(Candidate::new(&r,&[c.clone(),duplicate.clone()],0).is_err());
        duplicate.config.enabled=false;
        assert_eq!(Candidate::new(&r,&[c.clone(),duplicate],0).unwrap().users.len(),1);
        c.config.quota_bytes=Some(100);assert!(Candidate::new(&r,&[c.clone()],0).is_err());
        c.config.quota_bytes=None;c.config.expires_at=Some(10);assert!(Candidate::new(&r,&[c.clone()],0).is_err());
        c.config.expires_at=None;r.config.settings["zero_rtt_handshake"]=json!(true);assert!(Candidate::new(&r,&[c.clone()],0).is_err());
        r.config.settings=json!({"sni":"tuic.test"});r.config.listen="0.0.0.0".parse().unwrap();assert!(Candidate::new(&r,&[c],0).is_err());
    }
    #[test]fn rendered_config_keeps_secure_defaults_and_operator_only_paths(){
        let (r,c)=fixture();let candidate=Candidate::new(&r,&[c],0).unwrap();
        let opts=TuicOptions{binary:"/engine".into(),certificate:"/public.pem".into(),private_key:"/private.pem".into(),allow_local_destinations:false,managed:None};
        let raw=candidate.render(&opts,Path::new("/runtime"),23456,"token").unwrap();
        let v:Value=serde_json::from_str(&raw).unwrap();
        assert_eq!(v["tls"]["auto_ssl"],false);assert_eq!(v["security"]["drop_loopback"],true);
        assert_eq!(v["security"]["drop_private"],true);assert_eq!(v["zero_rtt_handshake"],false);assert_eq!(v["experimental"]["early_auth"],false);
        assert_eq!(v["restful"]["addr"],"127.0.0.1:23456");assert_eq!(v["restful"]["secret"],"token");
    }
    #[test]fn stats_project_only_known_client_ids(){
        let id=Uuid::new_v4();let other=Uuid::new_v4();
        let users=BTreeMap::from([(id,("c1".into(),"device".into()))]);
        let online=json!({id.to_string():3,other.to_string():99});
        let traffic=json!({id.to_string():{"tx":10,"rx":20,"requests":3}});
        let stats=project_stats(&users,&online,&traffic).unwrap();
        assert_eq!(stats.len(),1);assert_eq!(stats[0].client_id,"c1");assert_eq!(stats[0].active_connections,3);assert_eq!(stats[0].upload_bytes,10);assert_eq!(stats[0].download_bytes,20);
    }
}
