//! Independent Hysteria2 adapter to the Rust Shoes CLI, pinned protocol contract 0.3.8.
//! Local fixture mode or one explicitly managed endpoint with a default-deny allowlist.
pub mod managed;
#[cfg(target_os="linux")]
pub mod worker;
use connect_hub_domain::{Client,Connection,Protocol,RuntimeAction,RuntimePhase,RuntimeStatus,Hy2Credentials,Hy2Profile,Hy2ProfileRequest,Hy2UserStats};
use rand_core::{OsRng,RngCore};
use serde::Deserialize;
use serde_json::{Value,json};
use crate::data::Store;
use sha2::{Digest,Sha256};
use std::{collections::HashSet,net::{IpAddr,SocketAddr},path::{Path,PathBuf},time::Duration,io::Write,process::Stdio};
use tempfile::TempDir;
use tokio::{net::UdpSocket,process::{Child,Command},time::{sleep,timeout}};
use zeroize::Zeroizing;
type Result<T>=std::result::Result<T,String>;
const MAX_LISTENERS:usize=8;
const MAX_CONNECTIONS:u32=256;

#[derive(Clone)]
pub struct Hy2Options{
    pub binary:PathBuf,
    pub certificate:PathBuf,
    pub private_key:PathBuf,
    /// Exact literal destinations supplied by the operator.
    pub local_targets:Vec<SocketAddr>,
    pub managed:Option<managed::Endpoint>,
}
fn true_value()->bool{true}
fn default_connections()->u32{64}
#[derive(Clone,Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings{
    sni:String,
    #[serde(default="true_value")]udp_enabled:bool,
    #[serde(default="default_connections")]max_connections:u32,
}
fn domain(s:&str)->bool{
    s.len()<=253&&s.contains('.')&&s.parse::<IpAddr>().is_err()&&s.split('.').all(|l|!l.is_empty()&&l.len()<=63&&!l.starts_with('-')&&!l.ends_with('-')&&l.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'))
}
impl Settings{
    fn parse(r:&Connection)->Result<Self>{
        if r.config.protocol!=Protocol::Hysteria2{return Err("not a Hysteria2 connection".into());}
        let s:Self=serde_json::from_value(r.config.settings.clone()).map_err(|_|"invalid or unsupported Hysteria2 settings")?;
        if !domain(&s.sni)||!(1..=MAX_CONNECTIONS).contains(&s.max_connections){return Err("invalid Hysteria2 SNI or connection limit".into());}
        Ok(s)
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthInput{auth:String}
fn credential(c:&Client)->Result<Zeroizing<String>>{
    let v:AuthInput=serde_json::from_value(c.config.credentials.clone()).map_err(|_|"invalid or unsupported Hysteria2 credentials")?;
    let token=Zeroizing::new(v.auth);
    // Shoes uses the Hysteria-Auth HTTP/3 header; do not normalize imported tokens.
    if token.is_empty()||token.len()>256||!token.bytes().all(|b|b.is_ascii_graphic()){return Err("Hysteria2 token must be 1–256 visible ASCII bytes".into());}
    Ok(token)
}
fn random_hex()->Result<String>{
    let mut b=Zeroizing::new([0u8;32]);OsRng.try_fill_bytes(&mut *b).map_err(|_|"OS randomness unavailable")?;
    Ok(hex::encode(*b))
}
pub fn generate_credentials()->Result<Hy2Credentials>{Ok(Hy2Credentials{auth:random_hex()?})}
fn eligible(c:&Client,now:i64)->bool{c.config.enabled&&c.config.expires_at.is_none_or(|v|v>now)}
fn policy(c:&Client)->Result<()>{
    if c.config.quota_bytes.is_some_and(|v|v>0)||c.config.expires_at.is_some(){return Err("Hysteria2 durable quotas and scheduled expiry are not implemented".into());}
    Ok(())
}
fn encode(s:&str)->String{
    let mut result=String::new();
    for b in s.bytes(){
        if b.is_ascii_alphanumeric()||matches!(b,b'-'|b'.'|b'_'|b'~'){result.push(char::from(b));}
        else{use std::fmt::Write;let _=write!(result,"%{b:02X}");}
    }
    result
}
fn host(s:&str)->Result<String>{
    if let Ok(ip)=s.parse::<IpAddr>(){
        if ip.is_unspecified()||ip.is_multicast(){return Err("invalid Hysteria2 host".into());}
        return Ok(match ip{IpAddr::V4(_)=>ip.to_string(),IpAddr::V6(_)=>format!("[{ip}]")});
    }
    if domain(s){Ok(s.into())}else{Err("invalid Hysteria2 host".into())}
}
pub fn profile(r:&Connection,c:&Client,request:&Hy2ProfileRequest,now:i64)->Result<Hy2Profile>{
    if !r.config.enabled||c.connection_id!=r.id||!eligible(c,now){return Err("inactive Hysteria2 connection or client".into());}
    policy(c)?;
    if request.local_port==0||r.config.port==0{return Err("invalid Hysteria2 local or server port".into());}
    let s=Settings::parse(r)?;let auth=credential(c)?;let address=format!("{}:{}",host(&request.server_host)?,r.config.port);
    let link=format!("hysteria2://{}@{address}/?sni={}&insecure=0",encode(&auth),encode(&s.sni));
    // Native Hysteria client configuration. No certificate bypass, ACME,
    // implicit bandwidth promises or machine-local key paths are exported.
    let config=json!({"server":address,"auth":&*auth,"tls":{"sni":s.sni,"insecure":false},"socks5":{"listen":format!("127.0.0.1:{}",request.local_port),"disableUDP":!s.udp_enabled}});
    Ok(Hy2Profile{link,config})
}
pub fn validate_profile_account(r:&Connection,clients:&[Client],now:i64)->Result<()>{Candidate::new(r,clients,now).map(|_|())}
struct Candidate{
    connection_id:String,client_id:String,name:String,bind:SocketAddr,settings:Settings,auth:Zeroizing<String>,
}
impl Candidate{
    fn new(r:&Connection,clients:&[Client],now:i64)->Result<Self>{
        Self::with_endpoint(r, clients, now, None)
    }
    fn with_endpoint(r:&Connection,clients:&[Client],now:i64,endpoint:Option<&managed::Endpoint>)->Result<Self>{
        let bind = SocketAddr::new(r.config.listen,r.config.port);
        if match endpoint { Some(e) => bind != e.listen, None => !r.config.listen.is_loopback() || r.config.port == 0 } {
            return Err("Hysteria2 listener is outside the configured endpoint policy".into());
        }
        if clients.len()>512{return Err("Hysteria2 client inventory limit exceeded".into());}
        let settings=Settings::parse(r)?;
        if endpoint.is_some_and(|e| settings.sni != e.sni) { return Err("Hysteria2 TLS name differs from managed endpoint".into()); }
        let mut active=clients.iter().filter(|c|eligible(c,now));
        let c=active.next().ok_or("no enabled Hysteria2 client")?;
        // Never combine accounts or silently drop enabled users.
        if active.next().is_some(){return Err("the pinned Hysteria2 engine supports exactly one enabled client per listener".into());}
        if c.connection_id!=r.id{return Err("invalid Hysteria2 client ownership".into());}
        policy(c)?;
        Ok(Self{connection_id:r.id.clone(),client_id:c.id.clone(),name:c.config.name.clone(),bind:SocketAddr::new(r.config.listen,r.config.port),settings,auth:credential(c)?})
    }
    fn render(&self,options:&Hy2Options,socket:&Path,token:&str)->Result<Zeroizing<String>>{
        let mut rules=Vec::new();
        // IP-literal address masks, exact ports, no resolver lookup, deny all
        // other destinations. No arbitrary rule strings are read from the DB.
        for target in &options.local_targets{
            rules.push(json!({"masks":target.to_string(),"action":"allow","no_resolve":true}));
        }
        rules.push(json!({"conditions":{"any_destination":true},"action":"block"}));
        let config=json!([
            {"global_settings":{"max_connections":self.settings.max_connections}},
            {"clash_api_path":socket,"secret":token},
            {"name":"connect-hub-hy2","address":self.bind.to_string(),"transport":"quic",
                "quic_settings":{"cert":options.certificate,"key":options.private_key,"alpn_protocols":["h3"],"num_endpoints":1},
                "protocol":{"type":"hysteria2","password":&*self.auth,"udp_enabled":self.settings.udp_enabled},
                "rules":rules}
        ]);
        serde_json::to_string(&config).map(Zeroizing::new).map_err(|_|"cannot serialize Hysteria2 candidate".into())
    }
}
fn checked_options(o:&Hy2Options)->Result<Hy2Options>{
    if o.managed.is_some() { managed::check_files(o)?; return Ok(o.clone()); }
    fn regular(p:&Path)->Result<PathBuf>{
        let p=p.canonicalize().map_err(|_|"Hysteria2 operator file unavailable")?;
        if !p.is_file(){return Err("Hysteria2 operator path is not a regular file".into());}Ok(p)
    }
    let binary=regular(&o.binary)?;let certificate=regular(&o.certificate)?;let private_key=regular(&o.private_key)?;
    #[cfg(unix)]{
        use std::os::unix::fs::PermissionsExt;
        if binary.metadata().map_err(|_|"cannot inspect Hysteria2 executable")?.permissions().mode()&0o111==0{return Err("Hysteria2 binary is not executable".into());}
        if private_key.metadata().map_err(|_|"cannot inspect Hysteria2 private key")?.permissions().mode()&0o077!=0{return Err("Hysteria2 private key must not be readable by group or others".into());}
    }
    let mut seen=HashSet::new();
    if o.local_targets.is_empty()||o.local_targets.len()>16||o.local_targets.iter().any(|a|!a.is_ipv4()||!a.ip().is_loopback()||a.port()==0||!seen.insert(*a)){
        return Err("Hysteria2 requires 1–16 distinct operator-approved IPv4 loopback test destinations".into());
    }
    Ok(Hy2Options{binary,certificate,private_key,local_targets:o.local_targets.clone(),managed:None})
}
struct Prepared{
    dir:TempDir,config:PathBuf,socket:PathBuf,token:Zeroizing<String>,
    bind:SocketAddr,connection_id:String,client_id:String,name:String,
}
impl Prepared{
    async fn new(options:&Hy2Options,c:Candidate)->Result<Self>{
        let dir=tempfile::tempdir().map_err(|_|"cannot create Hysteria2 private runtime directory")?;
        #[cfg(unix)]{
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.path(),std::fs::Permissions::from_mode(0o700)).map_err(|_|"cannot protect Hysteria2 runtime directory")?;
        }
        let socket=dir.path().join("control.sock");
        let config=dir.path().join("server.yaml");
        let token=Zeroizing::new(random_hex()?);
        let raw=c.render(options,&socket,&token)?;
        let mut f=std::fs::OpenOptions::new();f.create_new(true).write(true);
        #[cfg(unix)]{use std::os::unix::fs::OpenOptionsExt;f.mode(0o600);}
        let mut file=f.open(&config).map_err(|_|"cannot create private Hysteria2 config")?;
        file.write_all(raw.as_bytes()).map_err(|_|"cannot write private Hysteria2 config")?;
        file.sync_all().map_err(|_|"cannot finish private Hysteria2 config")?;
        drop(file);drop(raw);
        let result=timeout(Duration::from_secs(15),Command::new(&options.binary).arg("--threads").arg("1").arg("--dry-run").arg(&config)
            .current_dir(dir.path()).env_clear().stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).kill_on_drop(true).status())
            .await.map_err(|_|"Hysteria2 engine validation timed out")?.map_err(|_|"cannot execute Hysteria2 validation")?;
        if !result.success(){return Err("Hysteria2 engine rejected configuration or certificate".into());}
        Ok(Self{dir,config,socket,token,bind:c.bind,connection_id:c.connection_id,client_id:c.client_id,name:c.name})
    }
}
#[cfg(unix)]
async fn controller(socket:&Path,token:&str,path:&str)->Result<Value>{
    use tokio::{io::{AsyncReadExt,AsyncWriteExt},net::UnixStream};
    use std::os::unix::fs::{FileTypeExt,PermissionsExt};
    if !matches!(path,"/version"|"/connections"){return Err("invalid Hysteria2 controller operation".into());}
    let m=std::fs::symlink_metadata(socket).map_err(|_|"Hysteria2 controller unavailable")?;
    if !m.file_type().is_socket()||m.permissions().mode()&0o077!=0{return Err("Hysteria2 controller is not owner-only".into());}
    timeout(Duration::from_secs(3),async{
        let mut s=UnixStream::connect(socket).await.map_err(|_|"cannot connect to Hysteria2 controller")?;
        let req=format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n");
        s.write_all(req.as_bytes()).await.map_err(|_|"Hysteria2 controller request failed")?;
        // The pinned controller responds with a fixed-length JSON body.
        let mut buf=Vec::new();s.take(2*1024*1024+1).read_to_end(&mut buf).await.map_err(|_|"Hysteria2 controller response failed")?;
        if buf.len()>2*1024*1024{return Err("Hysteria2 controller response too large".into());}
        parse_response(&buf)
    }).await.map_err(|_|"Hysteria2 controller request timed out")?
}
#[cfg(not(unix))]
async fn controller(_: &Path,_:&str,_:&str)->Result<Value>{Err("Hysteria2 controller requires Unix sockets".into())}
fn parse_response(buf:&[u8])->Result<Value>{
    let pos=buf.windows(4).position(|w|w==b"\r\n\r\n").ok_or("invalid Hysteria2 controller response")?;
    if pos>16*1024{return Err("Hysteria2 controller header too large".into());}
    let headers=std::str::from_utf8(&buf[..pos]).map_err(|_|"invalid controller header")?;
    if !headers.lines().next().is_some_and(|s|s.starts_with("HTTP/1.1 200 ")||s.starts_with("HTTP/1.0 200 ")){return Err("Hysteria2 controller rejected request".into());}
    let mut size=None;
    for line in headers.lines().skip(1){
        let (k,v)=line.split_once(':').ok_or("invalid Hysteria2 controller header")?;
        if k.eq_ignore_ascii_case("transfer-encoding"){return Err("unexpected Hysteria2 controller transfer encoding".into());}
        if k.eq_ignore_ascii_case("content-length"){
            if size.is_some(){return Err("ambiguous Hysteria2 controller length".into());}
            size=Some(v.trim().parse::<usize>().map_err(|_|"invalid Hysteria2 controller length")?);
        }
    }
    let body=&buf[pos+4..];
    if size!=Some(body.len()){return Err("incomplete Hysteria2 controller response".into());}
    serde_json::from_slice(body).map_err(|_|"invalid Hysteria2 controller JSON".into())
}
struct Running{child:Child,p:Prepared}
impl Running{
    async fn start(o:&Hy2Options,p:Prepared)->Result<Self>{
        let probe=UdpSocket::bind(p.bind).await.map_err(|_|"Hysteria2 UDP port unavailable")?;
        drop(probe);
        let child=Command::new(&o.binary).args(["--threads","1","--no-reload"]).arg(&p.config).current_dir(p.dir.path())
            .env_clear().stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).kill_on_drop(true).spawn().map_err(|_|"cannot launch Hysteria2 engine")?;
        let mut r=Self{child,p};
        let ready=timeout(Duration::from_secs(15),async{
            loop{
                if r.exited(){return Err("Hysteria2 process exited during startup".to_owned());}
                if let Ok(v)=controller(&r.p.socket,&r.p.token,"/version").await{
                    if v["version"]!="shoes 0.3.8"{return Err("unexpected Hysteria2 engine version".into());}
                    if matches!(UdpSocket::bind(r.p.bind).await,Err(e) if e.kind()==std::io::ErrorKind::AddrInUse){
                        r.stats().await?;return Ok(());
                    }
                }
                sleep(Duration::from_millis(100)).await;
            }
        }).await;
        match ready{Ok(Ok(()))=>Ok(r),Ok(Err(e))=>{let _=r.stop().await;Err(e)},Err(_)=>{let _=r.stop().await;Err("Hysteria2 listener/controller readiness timed out".into())}}
    }
    fn exited(&mut self)->bool{self.child.try_wait().map_or(true,|v|v.is_some())}
    async fn stop(&mut self)->Result<()>{
        if !self.exited(){self.child.kill().await.map_err(|_|"cannot stop Hysteria2 process")?;}Ok(())
    }
    async fn stats(&self)->Result<Hy2UserStats>{
        let v=controller(&self.p.socket,&self.p.token,"/connections").await?;
        project_stats(&self.p.connection_id,&self.p.client_id,&self.p.name,&v)
    }
}
fn project_stats(connection:&str,client:&str,name:&str,v:&Value)->Result<Hy2UserStats>{
    // One isolated process per listener, with exactly one authenticated token.
    // Cumulative counters therefore correspond to that client's authenticated
    // traffic; counts are proxied flows, not connected devices.
    Ok(Hy2UserStats{connection_id:connection.into(),client_id:client.into(),display_name:name.into(),
        active_flows:v["connections"].as_array().ok_or("invalid Hysteria2 active flows")?.len(),
        upload_bytes:v["uploadTotal"].as_u64().ok_or("invalid Hysteria2 upload counter")?,
        download_bytes:v["downloadTotal"].as_u64().ok_or("invalid Hysteria2 download counter")?})
}
pub struct Hy2Runtime{options:Option<Hy2Options>,active:Vec<Running>,status:RuntimeStatus}
impl Hy2Runtime{
    pub fn new(options:Option<Hy2Options>)->Self{
        let phase=if options.is_some(){RuntimePhase::Stopped}else{RuntimePhase::NotConfigured};
        Self{options,active:vec![],status:RuntimeStatus{phase,active_connections:0,started_at:None,message:None}}
    }
    fn clear(&mut self,phase:RuntimePhase,message:Option<String>){self.status=RuntimeStatus{phase,active_connections:0,started_at:None,message};}
    pub fn status(&mut self)->RuntimeStatus{
        if self.active.iter_mut().any(Running::exited){
            // Treat a partial service as failed; kill the rest on drop, never
            // report an incomplete multi-listener start as healthy.
            self.active.clear();self.clear(RuntimePhase::Failed,Some("Hysteria2 engine process exited; remaining children stopped".into()));
        }
        self.status.clone()
    }
    pub fn running(&mut self)->bool{self.status().phase==RuntimePhase::Running}
    async fn stop_all(&mut self)->Result<()>{
        let mut failed=false;
        for r in &mut self.active{if r.stop().await.is_err(){failed=true;}}
        self.active.clear();
        if failed{self.clear(RuntimePhase::Failed,Some("could not stop every Hysteria2 child cleanly".into()));Err("could not stop every Hysteria2 child cleanly".into())}else{Ok(())}
    }
    pub async fn stats(&mut self)->Result<Vec<Hy2UserStats>>{
        self.status();
        if self.active.is_empty(){return Err("Hysteria2 is not running".into());}
        let mut rows=Vec::new();
        for r in &self.active{rows.push(r.stats().await?);}Ok(rows)
    }
    pub async fn profile_for(&self,r:&Connection,clients:&[Client],client:&Client,request:&Hy2ProfileRequest,now:i64)->Result<Hy2Profile>{
        let endpoint=self.options.as_ref().and_then(|o|o.managed.as_ref());
        Candidate::with_endpoint(r,clients,now,endpoint)?;
        if let Some(e)=endpoint {
            if request.server_host != e.sni { return Err("managed Hysteria2 profile requires the configured hostname".into()); }
            let o=self.options.as_ref().ok_or("managed Hysteria2 unavailable")?;
            managed::check_files(o)?;
            managed::check_trust(o).await?;
        }
        profile(r,client,request,now)
    }
    pub async fn action(&mut self,db:&Store,action:RuntimeAction)->Result<RuntimeStatus>{
        self.options.as_ref().ok_or("Hysteria2 executable, TLS and local targets are not configured")?;
        let rows=if matches!(action,RuntimeAction::Stop){vec![]}else{
            crate::data::runtime_snapshot(db).await.map_err(|_|"cannot read Hysteria2 configuration")?
        };
        self.action_with_rows(&rows,action).await
    }
    async fn action_with_rows(&mut self,rows:&[(Connection,Vec<Client>)],action:RuntimeAction)->Result<RuntimeStatus>{
        self.status();
        let options=self.options.clone().ok_or("Hysteria2 executable, TLS and local targets are not configured")?;
        if matches!(action,RuntimeAction::Stop){self.stop_all().await?;self.clear(RuntimePhase::Stopped,None);return Ok(self.status());}
        #[cfg(not(unix))]{return Err("Hysteria2 local runtime requires Unix".into());}
        let o=checked_options(&options)?;
        if o.managed.is_some(){managed::check_trust(&o).await?;}
        if matches!(action,RuntimeAction::Start)&&self.running(){return Err("Hysteria2 already running".into());}
        let mut candidates=Vec::new();
        let mut tokens=HashSet::new();
        for (r,clients) in rows.iter().filter(|(r,_)|r.config.enabled&&r.config.protocol==Protocol::Hysteria2){
            if candidates.len()>=if o.managed.is_some(){1}else{MAX_LISTENERS}{return Err("Hysteria2 local listener limit exceeded".into());}
            if rows.iter().any(|(other,_)|other.id!=r.id&&other.config.enabled&&other.config.port==r.config.port){return Err("Hysteria2 port conflicts with another enabled connection".into());}
            if o.local_targets.iter().any(|a|a.port()==r.config.port){return Err("Hysteria2 target port conflicts with a configured listener".into());}
            let c=Candidate::with_endpoint(r,clients,crate::now(),o.managed.as_ref())?;
            if !tokens.insert(<[u8;32]>::from(Sha256::digest(c.auth.as_bytes()))){return Err("duplicate Hysteria2 authentication token across listeners".into());}
            candidates.push(c);
        }
        if candidates.is_empty(){return Err("no enabled Hysteria2 connection".into());}
        // Validate ALL exact configs without disrupting a running service.
        let mut prepared=Vec::new();
        for c in candidates{prepared.push(Prepared::new(&o,c).await?);}
        if matches!(action,RuntimeAction::Validate){let mut s=self.status();s.message=Some("Hysteria2 engine accepted every candidate and TLS file pair".into());return Ok(s);}
        self.stop_all().await?;self.clear(RuntimePhase::Stopped,None);
        for p in prepared{
            match Running::start(&o,p).await{
                Ok(r)=>self.active.push(r),
                Err(e)=>{let _=self.stop_all().await;self.clear(RuntimePhase::Failed,Some(e.clone()));return Err(e);}
            }
        }
        self.status=RuntimeStatus{phase:RuntimePhase::Running,active_connections:self.active.len(),started_at:Some(crate::now()),message:Some(if o.managed.is_some(){"Hysteria2 managed UDP endpoint and private controller observed; one client"}else{"Hysteria2 local UDP listeners and private controllers observed; one client per listener"}.into())};
        Ok(self.status())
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
        record.config.protocol==Protocol::Hysteria2
            && SocketAddr::new(record.config.listen,record.config.port)==self.listen
            && Settings::parse(record).is_ok_and(|s|s.sni==self.sni)
    }
}
pub enum Hy2Control {
    Local(Hy2Runtime),
    #[cfg(target_os="linux")]
    Worker(worker::WorkerClient),
}
impl Hy2Control {
    pub fn new(options:Option<Hy2Options>)->Self{Self::Local(Hy2Runtime::new(options))}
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
                message:Some("Hysteria2 worker unavailable; runtime state unknown".into()),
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
    pub async fn stats(&mut self)->Result<Vec<Hy2UserStats>>{
        match self{
            Self::Local(r)=>r.stats().await,
            #[cfg(target_os="linux")]
            Self::Worker(w)=>w.stats().await,
        }
    }
    pub async fn profile_for(&self,r:&Connection,clients:&[Client],client:&Client,request:&Hy2ProfileRequest,now:i64)->Result<Hy2Profile>{
        match self{
            Self::Local(v)=>v.profile_for(r,clients,client,request,now).await,
            #[cfg(target_os="linux")]
            Self::Worker(w)=>w.profile_for(r,clients,client,request).await,
        }
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    use connect_hub_domain::{ConnectionDraft,ClientDraft};
    fn fixture()->(Connection,Client){
        let r=Connection{id:"listener".into(),created_at:0,updated_at:0,config:ConnectionDraft{name:"hy2".into(),protocol:Protocol::Hysteria2,listen:"127.0.0.1".parse().unwrap(),port:443,enabled:true,settings:json!({"sni":"hy2.test"})}};
        let c=Client{id:"client".into(),connection_id:r.id.clone(),created_at:0,updated_at:0,config:ClientDraft{name:"device".into(),enabled:true,quota_bytes:None,expires_at:None,credentials:json!({"auth":"a@b:?#%/"})}};
        (r,c)
    }
    #[test]
    fn native_profile_preserves_token_and_requires_tls(){
        let (r,c)=fixture();
        let p=profile(&r,&c,&Hy2ProfileRequest{server_host:"::1".into(),local_port:1080},1).unwrap();
        assert_eq!(p.link,"hysteria2://a%40b%3A%3F%23%25%2F@[::1]:443/?sni=hy2.test&insecure=0");
        assert_eq!(p.config["auth"],"a@b:?#%/");assert_eq!(p.config["tls"]["insecure"],false);
        assert!(profile(&r,&c,&Hy2ProfileRequest{server_host:"evil.test/path".into(),local_port:1080},1).is_err());
    }
    #[test]
    fn refuses_unsupported_account_policy(){
        let (mut r,c)=fixture();let mut other=c.clone();other.id="other".into();
        assert!(Candidate::new(&r,&[c.clone(),other.clone()],1).is_err());
        other.config.enabled=false;
        assert!(Candidate::new(&r,&[c.clone(),other],1).is_ok());
        let mut quota=c.clone();quota.config.quota_bytes=Some(1);
        assert!(Candidate::new(&r,&[quota],1).is_err());
        let mut exp=c.clone();exp.config.expires_at=Some(10);
        assert!(Candidate::new(&r,&[exp],1).is_err());
        r.config.settings["obfs"]=json!("unsupported");
        assert!(Candidate::new(&r,&[c],1).is_err());
    }
    #[test]
    fn stats_strict_and_secret_free(){
        let v=json!({"connections":[{"secret":"not returned"}],"uploadTotal":10,"downloadTotal":20});
        let row=project_stats("l","c","device",&v).unwrap();
        assert_eq!((row.active_flows,row.upload_bytes,row.download_bytes),(1,10,20));
        assert!(!serde_json::to_string(&row).unwrap().contains("secret"));
        assert!(project_stats("l","c","device",&json!({"connections":[],"uploadTotal":-1,"downloadTotal":0})).is_err());
    }
}
