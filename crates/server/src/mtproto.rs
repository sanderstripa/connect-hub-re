//! Independent control-plane integration with the separately supplied Rust Telemt
//! executable (3.5.17 contract). This local milestone does not expose a public proxy.
use connect_hub_domain::{Client, Connection, MtprotoProfile, MtprotoProfileRequest, MtprotoUserStats, Protocol, RuntimeAction, RuntimePhase, RuntimeStatus};
use rand_core::{OsRng, RngCore};
use serde::Deserialize;
use serde_json::Value;
use crate::data::Store;
use std::{collections::HashSet, fmt::Write as _, io::Write as _, net::{IpAddr, SocketAddr}, path::{Path, PathBuf}, process::Stdio, time::Duration};
use tempfile::TempDir;
use tokio::{net::{TcpListener, TcpStream}, process::{Child, Command}, time::{sleep, timeout}};
use zeroize::Zeroizing;
type Result<T> = std::result::Result<T, String>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    #[serde(default)]
    fake_tls_domain: String,
    #[serde(default)]
    public_listener: bool,
    #[serde(default)]
    web: Option<WebSettings>,
    #[serde(default)]
    mask_target: Option<SocketAddr>,
    #[serde(default)]
    mask_proxy_protocol: u8,
    #[serde(default)]
    prefer_ipv6: bool,
    #[serde(default)]
    socks5_upstream: Option<SocketAddr>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WebSettings {
    host:String,
    public_addr:SocketAddr,
    #[serde(default)]
    base_path:String,
    decoy:SocketAddr,
    #[serde(default="default_carrier")]
    carrier:String,
}
fn default_carrier()->String{"https".into()}
impl WebSettings {
    fn valid(&self, port:u16)->bool {
        domain(&self.host) && self.public_addr.port()==443 && !self.public_addr.ip().is_unspecified() && !self.public_addr.ip().is_loopback() && !self.public_addr.ip().is_multicast()
        && self.decoy.ip().is_loopback() && self.decoy.port()!=0 && self.decoy.port()!=port
        && self.base_path.len()<=128 && (self.base_path.is_empty() || self.base_path.split('/').all(|s|!s.is_empty()&&s.as_bytes()[0].is_ascii_alphanumeric()&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_')))
        && matches!(self.carrier.as_str(),"https"|"https-lanes"|"websocket"|"websocket-lanes")
    }
}
impl Settings {
    fn parse(record: &Connection) -> Result<Self> {
        if record.config.protocol != Protocol::Mtproto { return Err("not an MTProto connection".into()); }
        let s: Self=serde_json::from_value(record.config.settings.clone()).map_err(|_|"invalid or unsupported MTProto settings")?;
        if s.web.as_ref().is_some_and(|w| !w.valid(record.config.port) || s.public_listener || !record.config.listen.is_loopback() || s.mask_target.is_some() || !s.fake_tls_domain.is_empty())
            || s.web.is_none() && !domain(&s.fake_tls_domain)
            || s.mask_proxy_protocol>2
            || s.mask_proxy_protocol!=0 && s.mask_target.is_none()
            || s.mask_target.is_some_and(|a|!a.ip().is_loopback()||a.port()==0||a.port()==record.config.port)
            || s.socks5_upstream.is_some_and(|a|!a.ip().is_loopback()||a.port()==0||a.port()==record.config.port)
        {return Err("invalid or unsafe MTProto settings".into());}
        Ok(s)
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Credentials {
    secret: String,
    #[serde(default)]
    max_unique_ips: Option<u32>,
    #[serde(default)]
    max_tcp_conns: Option<u32>,
}
fn domain(s: &str)->bool {
    s.len()<=253 && s.contains('.') && s.parse::<IpAddr>().is_err()
        && s.split('.').all(|l| !l.is_empty() && l.len()<=63 && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|b| b.is_ascii_alphanumeric()||b==b'-'))
}
fn key(secret:&str,domain:&str)->Result<String>{
    // Imported FakeTLS links have ee + 16 secret bytes + the exact domain bytes.
    // Reject a changed SNI rather than silently changing the existing client's key.
    let bytes=Zeroizing::new(hex::decode(secret).map_err(|_|"invalid MTProto secret")?);
    if bytes.len()==16 { return Ok(hex::encode(&*bytes)); }
    if bytes.len()>17 && bytes[0]==0xee && bytes[17..]==*domain.as_bytes() {return Ok(hex::encode(&bytes[1..17]));}
    Err("MTProto secret must be 16 bytes or a matching FakeTLS secret".into())
}
impl Credentials {
    fn parse(c:&Client,s:&Settings)->Result<Self>{
        let mut v:Self=serde_json::from_value(c.config.credentials.clone()).map_err(|_|"invalid or unsupported MTProto client credentials")?;
        v.secret=if s.web.is_some() {
            let input=v.secret.strip_prefix("dd").filter(|_|v.secret.len()==34).unwrap_or(&v.secret);
            let bytes=hex::decode(input).map_err(|_|"invalid WEB secret")?;
            if bytes.len()!=16{return Err("WEB requires a raw or dd 16-byte secret".into());}
            hex::encode(bytes)
        }else{key(&v.secret,&s.fake_tls_domain)?};
        if v.max_unique_ips.is_some_and(|n|n>100_000)||v.max_tcp_conns.is_some_and(|n|n>100_000){return Err("MTProto client limit exceeds supported range".into());}
        Ok(v)
    }
}
pub fn generate_secret()->Result<String>{
    let mut secret=Zeroizing::new([0u8;16]);
    OsRng.try_fill_bytes(&mut *secret).map_err(|_|"OS randomness unavailable")?;
    Ok(hex::encode(*secret))
}
fn eligible(client:&Client,now:i64)->bool {
    client.config.enabled && client.config.expires_at.is_none_or(|v|v>now)
}
/// Convert the stored Unix timestamp into the engine's UTC ISO-8601 field.
/// Only the calendar range representable by the documented API is supported.
fn expiry_iso(timestamp:i64)->Result<String>{
    if !(0..=253_402_300_799).contains(&timestamp){return Err("MTProto expiry outside supported UTC calendar range".into());}
    let leap=|year:i64|year%4==0&&(year%100!=0||year%400==0);
    let mut days=timestamp/86_400;
    let mut year=1970;
    while days>=if leap(year){366}else{365}{days-=if leap(year){366}else{365};year+=1;}
    let month_days=[31,if leap(year){29}else{28},31,30,31,30,31,31,30,31,30,31];
    let mut month=1;
    for days_in_month in month_days{if days<days_in_month{break;}days-=days_in_month;month+=1;}
    let hour=timestamp/3600%24;let minute=timestamp/60%60;let second=timestamp%60;
    Ok(format!("{year:04}-{month:02}-{:02}T{hour:02}:{minute:02}:{second:02}Z",days+1))
}
/// Positive quotas require a dedicated persistent state path at activation.
fn check_policy(c:&Client)->Result<()> {
    if c.config.quota_bytes.is_some_and(|n|n<0) {
        return Err("negative MTProto quota".into());
    }
    if let Some(expiry)=c.config.expires_at {expiry_iso(expiry)?;}
    Ok(())
}
pub fn profile(record:&Connection,client:&Client,request:&MtprotoProfileRequest,now:i64)->Result<MtprotoProfile>{
    if !record.config.enabled || !eligible(client,now) || client.connection_id!=record.id{return Err("inactive MTProto client or connection".into());}
    check_policy(client)?;
    let s=Settings::parse(record)?;
    let c=Credentials::parse(client,&s)?;
    if let Some(w)=&s.web{
        use base64::{Engine as _,engine::general_purpose::URL_SAFE_NO_PAD};
        if request.server_host!=w.host{return Err("WEB profile must use the exact configured HTTPS hostname".into());}
        let (host,secret)=if w.base_path.is_empty(){(w.host.clone(),format!("dd{}",c.secret))}else{
            let mut raw=vec![0x70,0xdd];raw.extend(hex::decode(&c.secret).map_err(|_|"invalid WEB secret")?);
            (format!("{}%2F{}",w.host,w.base_path.replace('/',"%2F")),URL_SAFE_NO_PAD.encode(raw))
        };
        return Ok(MtprotoProfile{link:format!("tg://webproxy?server={host}&secret={secret}")});
    }
    let host=&request.server_host;
    // Domains are ASCII. For IPv6, percent encode colon in the URI query value.
    let host=if let Ok(ip)=host.parse::<IpAddr>(){
        if ip.is_unspecified()||ip.is_multicast(){return Err("invalid MTProto server host".into());}
        ip.to_string().replace(':',"%3A")
    }else if domain(host){host.clone()}else{return Err("invalid MTProto server host".into());};
    Ok(MtprotoProfile{link:format!("tg://proxy?server={host}&port={}&secret=ee{}{}",record.config.port,c.secret,hex::encode(s.fake_tls_domain.as_bytes()))})
}

/// Render strict TOML using only validated ASCII strings and numeric values; do
/// not accept arbitrary TOML snippets from clients or forward external URLs.
#[cfg(test)]
fn render(record:&Connection,clients:&[Client],now:i64,api_port:u16,token:&str)->Result<Zeroizing<String>>{
    render_with_state(record,clients,now,api_port,token,None)
}
fn render_with_state(record:&Connection,clients:&[Client],now:i64,api_port:u16,token:&str,quota_state:Option<&Path>)->Result<Zeroizing<String>>{
    let s=Settings::parse(record)?;
    if (!record.config.listen.is_loopback() && !(s.public_listener && s.web.is_none() && record.config.port>=1024 && !record.config.listen.is_multicast())) || record.config.port==0 || record.config.port==api_port {
        return Err("MTProto requires loopback or explicit public FakeTLS and a distinct controller port".into());
    }
    if clients.len()>4096{return Err("MTProto user limit exceeded".into());}
    let mut users=Vec::new();
    let mut seen=HashSet::new();
    for client in clients.iter().filter(|c|eligible(c,now)) {
        check_policy(client)?;
        if quota_state.is_none() && client.config.quota_bytes.is_some_and(|n|n>0) {return Err("MTProto quota requires dedicated persistent state".into());}
        let c=Credentials::parse(client,&s)?;
        if client.connection_id!=record.id || uuid::Uuid::parse_str(&client.id).is_err(){return Err("invalid MTProto client identity".into());}
        if !seen.insert(c.secret.clone()){return Err("duplicate MTProto client secret".into());}
        users.push((format!("u_{}",client.id.replace('-',"")),c,client.config.expires_at.map(expiry_iso).transpose()?));
    }
    if users.is_empty(){return Err("no enabled MTProto clients".into());}
    let mut result=Zeroizing::new(format!(
        "[general]\nconfig_strict = true\nuse_middle_proxy = false\nlog_level = \"silent\"\n[general.modes]\nclassic = false\nsecure = false\ntls = true\n[general.links]\nshow = []\n[network]\nipv4 = true\nipv6 = {}\nprefer = {}\nstun_use = false\nhttp_ip_detect_urls = []\n[server]\nport = {}\nlisten_tcp = true\n[[server.listeners]]\nip = \"{}\"\nport = {}\n[server.api]\nenabled = true\nlisten = \"127.0.0.1:{api_port}\"\nwhitelist = [\"127.0.0.1/32\"]\nread_only = true\nauth_header = \"Bearer {token}\"\nminimal_runtime_enabled = false\n[censorship]\ntls_domain = \"{}\"\ntls_emulation = false\nmask = {}\nunknown_sni_action = \"{}\"\n",
        s.prefer_ipv6 || record.config.listen.is_ipv6(), if s.prefer_ipv6 {6}else{4},record.config.port,record.config.listen,record.config.port,s.fake_tls_domain,s.mask_target.is_some(),if s.mask_target.is_some(){"mask"}else{"drop"}));
    if let Some(path)=quota_state {
        let path=path.to_str().filter(|p|p.starts_with('/')&&!p.chars().any(char::is_control)).ok_or("invalid MTProto quota checkpoint path")?;
        let escaped=serde_json::to_string(path).map_err(|_|"invalid MTProto quota checkpoint path")?;
        *result=result.replacen("[general]\n",&format!("[general]\nquota_state_path = {escaped}\n"),1);
    }
    if let Some(w)=&s.web{
        let text=result.replace("classic = false\nsecure = false\ntls = true","classic = true\nsecure = true\ntls = false")
            .replace("[server.api]","transport = \"web\"\nproxy_protocol = false\nweb_client_ip_source = \"x_forwarded_for\"\nweb_trusted_proxy_cidrs = [\"127.0.0.1/32\", \"::1/128\"]\n[server.api]")
            .replace("tls_domain = \"\"","tls_domain = \"example.com\"");
        *result=text;
        write!(result,"[web]\nenabled = true\ncarrier = \"{}\"\n[[web.vhosts]]\nhost = \"{}\"\nbase_path = \"{}\"\npublic_addr = \"{}\"\n[web.vhosts.decoy]\nmode = \"http_upstream\"\nupstream = \"http://{}\"\n",w.carrier,w.host,w.base_path,w.public_addr,w.decoy).map_err(|_|"could not write WEB configuration")?;
        for (id,_,_) in &users {writeln!(result,"[[web.vhosts.profiles]]\nuser = \"{id}\"\nsecret_mode = \"dd\"").map_err(|_|"could not write WEB profile")?;}
    }
    if let Some(target)=s.mask_target {
        write!(result,"mask_host = \"{}\"\nmask_port = {}\nmask_proxy_protocol = {}\n",target.ip(),target.port(),s.mask_proxy_protocol).map_err(|_|"could not write MTProto configuration")?;
    }
    if let Some(target)=s.socks5_upstream{
        write!(result,"[[upstreams]]\ntype = \"socks5\"\naddress = \"{target}\"\nipv4 = true\nipv6 = {}\n",s.prefer_ipv6).map_err(|_|"could not write MTProto upstream")?;
    }
    result.push_str("[access.users]\n");
    for (id,c,_) in &users {writeln!(result,"{id} = \"{}\"",c.secret).map_err(|_|"could not write MTProto user")?;}
    result.push_str("[access.user_max_unique_ips]\n");
    for (id,c,_) in &users {if let Some(n)=c.max_unique_ips{writeln!(result,"{id} = {n}").map_err(|_|"could not write MTProto limit")?;}}
    result.push_str("[access.user_max_tcp_conns]\n");
    for (id,c,_) in &users {if let Some(n)=c.max_tcp_conns{writeln!(result,"{id} = {n}").map_err(|_|"could not write MTProto limit")?;}}
    result.push_str("[access.user_expirations]\n");
    for (id,_,expiry) in &users {if let Some(date)=expiry{writeln!(result,"{id} = \"{date}\"").map_err(|_|"could not write MTProto expiry")?;}}
    result.push_str("[access.user_data_quota]\n");
    for client in clients.iter().filter(|c|eligible(c,now)) {
        if let Some(bytes)=client.config.quota_bytes.filter(|n|*n>0) {
            writeln!(result,"u_{} = {bytes}",client.id.replace('-',"")).map_err(|_|"could not write MTProto quota")?;
        }
    }
    Ok(result)
}
fn binary(path:&Path)->Result<PathBuf>{
    let path=path.canonicalize().map_err(|_|"MTProto executable does not exist")?;
    if !path.is_file(){return Err("MTProto executable is not a regular file".into());}
    #[cfg(unix)] { use std::os::unix::fs::PermissionsExt; if path.metadata().map_err(|_|"cannot inspect MTProto executable")?.permissions().mode()&0o111==0{return Err("MTProto executable is not executable".into());}}
    Ok(path)
}
async fn api(port:u16,token:&str,path:&str)->Result<Value>{
    if !matches!(path,"/v1/health"|"/v1/users"){return Err("unsupported MTProto controller request".into());}
    let response=crate::sudoku::read_local_controller(port,token,path).await.map_err(|_|"MTProto controller unavailable or invalid response")?;
    if response["ok"]!=true{return Err("MTProto controller rejected the request".into());}
    response.get("data").cloned().ok_or("missing MTProto controller data".into())
}
#[derive(Deserialize)]
struct UserRow {
    username:String,
    current_connections:u64,
    active_unique_ips:u64,
    total_octets:u64,
}
fn parse_stats(data:Value)->Result<Vec<MtprotoUserStats>>{
    let rows:Vec<UserRow>=serde_json::from_value(data).map_err(|_|"invalid MTProto user statistics")?;
    rows.into_iter().map(|r|{
        let id=r.username.strip_prefix("u_").and_then(|s|uuid::Uuid::parse_str(s).ok()).ok_or("unexpected MTProto username")?;
        Ok(MtprotoUserStats{client_id:id.to_string(),display_name:None,current_connections:r.current_connections,active_unique_ips:r.active_unique_ips,total_octets:r.total_octets})
    }).collect()
}
struct Running {
    child:Child,
    _dir:TempDir,
    port:u16,
    token:Zeroizing<String>,
}
impl Running {
    async fn start(bin:&Path,record:&Connection,clients:&[Client],quota_state:Option<&Path>)->Result<Self>{
        let bind=SocketAddr::new(record.config.listen,record.config.port);
        // Probe the desired bind, then release immediately before launching.
        let data_listener=TcpListener::bind(bind).await.map_err(|_|"MTProto listen address unavailable")?;
        let listener=TcpListener::bind("127.0.0.1:0").await.map_err(|_|"could not reserve MTProto controller")?;
        let port=listener.local_addr().map_err(|_|"could not read MTProto controller address")?.port();
        let token=Zeroizing::new(format!("{}{}",generate_secret()?,generate_secret()?));
        let config=render_with_state(record,clients,crate::now(),port,&token,quota_state)?;
        let dir=tempfile::tempdir().map_err(|_|"could not allocate MTProto private directory")?;
        let path=dir.path().join("telemt.toml");
        let mut opts=std::fs::OpenOptions::new();opts.write(true).create_new(true);
        #[cfg(unix)] {use std::os::unix::fs::OpenOptionsExt;opts.mode(0o600);}
        let mut file=opts.open(&path).map_err(|_|"could not create MTProto private configuration")?;
        file.write_all(config.as_bytes()).map_err(|_|"could not write MTProto configuration")?;
        file.sync_all().map_err(|_|"could not finish MTProto configuration")?;drop(file);drop(config);
        drop(data_listener);drop(listener);
        let mut child=Command::new(bin).arg("run").arg(&path).current_dir(dir.path())
            .env_remove("RUST_LOG").stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true).spawn()
            .map_err(|_|"could not launch Telemt")?;
        if let Some(output)=child.stdout.take(){tokio::spawn(crate::security::drain_core_diagnostics(crate::security::CoreLog::Telemt,output));}
        if let Some(output)=child.stderr.take(){tokio::spawn(crate::security::drain_core_diagnostics(crate::security::CoreLog::Telemt,output));}
        let mut active=Self{child,_dir:dir,port,token};
        let startup=timeout(Duration::from_secs(60),async{
            loop {
                if active.child.try_wait().map_err(|_|"could not observe Telemt")?.is_some(){return Err("Telemt exited during startup".to_owned());}
                if api(port,&active.token,"/v1/health").await.is_ok_and(|v|v["status"]=="ok"&&v["read_only"]==true)
                    && timeout(Duration::from_secs(1),TcpStream::connect(if bind.ip().is_unspecified(){SocketAddr::new(if bind.is_ipv6(){"::1".parse().unwrap()}else{"127.0.0.1".parse().unwrap()},bind.port())}else{bind})).await.is_ok_and(|v|v.is_ok()) {return Ok(());}
                sleep(Duration::from_millis(200)).await;
            }
        }).await;
        match startup {Ok(Ok(()))=>Ok(active),Ok(Err(e))=>Err(e),Err(_)=>Err("Telemt controller/listener readiness timed out".into())}
    }
    async fn stop(&mut self)->Result<()>{
        if self.child.try_wait().map_err(|_|"could not observe Telemt")?.is_none(){
            #[cfg(target_os="linux")]
            {
                use rustix::process::{Pid,Signal,kill_process};
                let pid=self.child.id().and_then(|p|i32::try_from(p).ok()).and_then(Pid::from_raw).ok_or("Telemt PID unavailable")?;
                if kill_process(pid,Signal::TERM).is_ok() {
                    if let Ok(Ok(status))=timeout(Duration::from_secs(10),self.child.wait()).await {
                        if status.success(){return Ok(());}
                        return Err("Telemt stopped without confirming graceful checkpoint".into());
                    }
                }
                self.child.kill().await.map_err(|_|"could not stop Telemt")?;
                return Err("Telemt required forced stop; quota checkpoint not confirmed".into());
            }
            #[cfg(not(target_os="linux"))]
            self.child.kill().await.map_err(|_|"could not stop Telemt")?;
        }
        Ok(())
    }
}
pub struct MtprotoRuntime {
    binary:Option<PathBuf>,
    active:Vec<Running>,
    quota_state:Option<PathBuf>,
    status:RuntimeStatus,
    #[cfg(target_os="linux")]
    worker:Option<crate::primary_worker::WorkerClient>,
}
impl MtprotoRuntime {
    pub fn new(binary:Option<PathBuf>)->Self{
        let phase=if binary.is_some(){RuntimePhase::Stopped}else{RuntimePhase::NotConfigured};
        Self{binary,active:Vec::new(),quota_state:None,#[cfg(target_os="linux")] worker:None,status:RuntimeStatus{phase,active_connections:0,started_at:None,message:None}}
    }
    #[cfg(target_os="linux")]
    pub(crate) fn with_quota_state(mut self,path:PathBuf)->Self {self.quota_state=Some(path);self}
    fn clear(&mut self,phase:RuntimePhase,message:Option<String>){
        self.status=RuntimeStatus{phase,active_connections:0,started_at:None,message};
    }
    pub fn status(&mut self)->RuntimeStatus{
        let before=self.active.len();
        self.active.retain_mut(|a|a.child.try_wait().is_ok_and(|v|v.is_none()));
        if self.active.len()!=before{
            self.status.phase=RuntimePhase::Failed;
            self.status.active_connections=self.active.len();
            self.status.message=Some("One or more Telemt listeners exited".into());
        }
        self.status.clone()
    }
    pub fn running(&mut self)->bool{self.status().phase==RuntimePhase::Running}
    #[cfg(target_os="linux")]
    pub(crate) async fn attach_worker(&mut self)->Result<()> {
        if !self.active.is_empty(){return Err("cannot attach worker while running".into());}
        self.worker=Some(crate::primary_worker::WorkerClient::connect(crate::primary_worker::Kind::Mtproto, self.binary.as_deref().ok_or("worker executable not configured")?, None, false).await?);
        Ok(())
    }
    #[cfg(target_os="linux")]
    pub(crate) fn remote_worker(&self)->Option<crate::primary_worker::WorkerClient>{self.worker.clone()}
    pub(crate) fn is_dedicated(&self)->bool{
        #[cfg(target_os="linux")]
        {return self.worker.is_some();}
        #[cfg(not(target_os="linux"))]
        false
    }
    pub(crate) async fn observed_status(&mut self)->RuntimeStatus {
        #[cfg(target_os="linux")]
        if let Some(worker)=&self.worker{return worker.status().await.unwrap_or_else(|error|RuntimeStatus{phase:RuntimePhase::Failed,active_connections:0,started_at:None,message:Some(format!("dedicated MTProto worker unavailable; state unknown: {error}"))});}
        self.status()
    }
    pub(crate) async fn running_or_unknown(&mut self)->bool {
        #[cfg(target_os="linux")]
        if self.worker.is_some(){return !matches!(self.observed_status().await.phase,RuntimePhase::Stopped|RuntimePhase::NotConfigured);}
        self.running()
    }
    pub async fn stats(&mut self)->Result<Vec<MtprotoUserStats>>{
        #[cfg(target_os="linux")]
        if let Some(worker)=&self.worker{return worker.mtproto_stats().await;}
        self.status();
        if self.active.is_empty(){return Err("MTProto is not running".into());}
        let mut tasks=tokio::task::JoinSet::new();
        for a in &self.active{let port=a.port;let token=a.token.clone();tasks.spawn(async move{parse_stats(api(port,&token,"/v1/users").await?)});}
        let mut stats=Vec::new();
        while let Some(result)=tasks.join_next().await{stats.extend(result.map_err(|_|"MTProto stats task failed")??);}
        stats.sort_by(|a,b|a.client_id.cmp(&b.client_id));
        Ok(stats)
    }
    pub async fn action(&mut self,db:&Store,action:RuntimeAction)->Result<RuntimeStatus>{
        #[cfg(target_os="linux")]
        if let Some(worker)=&self.worker{return worker.action(db,action).await;}
        let rows=if matches!(action,RuntimeAction::Stop){vec![]}else{crate::data::runtime_snapshot(db).await.map_err(|_|"could not read MTProto configuration")?};
        self.action_with_rows(&rows,action).await
    }
    async fn stop_all(&mut self)->Result<()>{
        let mut tasks=tokio::task::JoinSet::new();
        for mut active in std::mem::take(&mut self.active){tasks.spawn(async move{active.stop().await});}
        let mut failed=false;
        while let Some(result)=tasks.join_next().await{failed|=!matches!(result,Ok(Ok(())));}
        if failed{self.clear(RuntimePhase::Failed,Some("MTProto graceful shutdown failed".into()));return Err("MTProto quota checkpoint not confirmed".into());}
        self.clear(RuntimePhase::Stopped,None);Ok(())
    }
    pub(crate) async fn action_with_rows(&mut self,rows:&[(Connection,Vec<Client>)],action:RuntimeAction)->Result<RuntimeStatus>{
        self.status();
        let bin=self.binary.clone().ok_or("Telemt executable not configured")?;
        if matches!(action,RuntimeAction::Stop){self.stop_all().await?;return Ok(self.status());}
        let bin=binary(&bin)?;
        if matches!(action,RuntimeAction::Start)&&self.running(){return Err("MTProto already running".into());}
        let selected:Vec<_>=rows.iter().filter(|(c,_)|c.config.enabled&&c.config.protocol==Protocol::Mtproto).collect();
        if selected.is_empty()||selected.len()>crate::listener_state::MAX_LISTENERS{return Err("invalid number of MTProto listeners".into());}
        let mut ids=HashSet::new();
        let mut candidates=Vec::new();
        for (record,clients) in selected{
            if !ids.insert(&record.id)||rows.iter().any(|(c,_)|c.id!=record.id&&c.config.enabled&&c.config.port==record.config.port){return Err("MTProto port or identity conflicts with another enabled connection".into());}
            let quota=self.quota_state.as_ref().map(|p|{
                let root=p.parent().ok_or("invalid MTProto state root")?;
                Ok::<_,String>(crate::listener_state::connection_directory(root,&record.id,!matches!(action,RuntimeAction::Validate))?.join("quota-state.json"))
            }).transpose()?;
            let candidate_port=if record.config.port==1{2}else{1};
            render_with_state(record,clients,crate::now(),candidate_port,"validation-only",quota.as_deref())?;
            candidates.push((record.clone(),clients.clone(),quota));
        }
        if matches!(action,RuntimeAction::Validate){
            let mut observed=self.status();observed.message=Some("Rust settings validated; Telemt acceptance requires actual startup".into());return Ok(observed);
        }
        self.stop_all().await?;
        let mut tasks=tokio::task::JoinSet::new();
        for (record,clients,quota) in candidates{let bin=bin.clone();tasks.spawn(async move{Running::start(&bin,&record,&clients,quota.as_deref()).await});}
        let mut error=None;
        while let Some(result)=tasks.join_next().await{
            match result{Ok(Ok(a))=>self.active.push(a),Ok(Err(e))=>{error.get_or_insert(e);},Err(_)=>{error.get_or_insert("MTProto startup task failed".into());}}
        }
        if let Some(error)=error{
            let _=self.stop_all().await;self.clear(RuntimePhase::Failed,Some(error.clone()));return Err(error);
        }
        self.status=RuntimeStatus{phase:RuntimePhase::Running,active_connections:self.active.len(),started_at:Some(crate::now()),message:Some("Local listeners and controllers verified; Telegram reachability not verified".into())};
        Ok(self.status())
    }

}

#[cfg(test)]
mod tests{
    use super::*;
    use connect_hub_domain::{ClientDraft,ConnectionDraft};
    use serde_json::json;
    fn fixture()->(Connection,Client){
        let c=Connection{id:"connection".into(),created_at:0,updated_at:0,config:ConnectionDraft{name:"Telegram".into(),protocol:Protocol::Mtproto,listen:"127.0.0.1".parse().unwrap(),port:12345,enabled:true,settings:json!({"fake_tls_domain":"example.test"})}};
        let u=Client{id:uuid::Uuid::new_v4().to_string(),connection_id:c.id.clone(),created_at:0,updated_at:0,config:ClientDraft{name:"device".into(),enabled:true,quota_bytes:None,expires_at:None,credentials:json!({"secret":"0123456789abcdef0123456789abcdef","max_tcp_conns":4})}};
        (c,u)
    }
    #[test]
    fn web_profile_and_private_ingress_are_exact(){
        let (mut r,c)=fixture();
        r.config.settings=json!({"web":{"host":"proxy.example.test","public_addr":"203.0.113.10:443","base_path":"telegram/web","decoy":"127.0.0.1:18081","carrier":"https"}});
        let config=render(&r,&[c.clone()],0,1025,"fixture").unwrap();
        assert!(config.contains("transport = \"web\"")&&config.contains("secret_mode = \"dd\""));
        let p=profile(&r,&c,&MtprotoProfileRequest{server_host:"proxy.example.test".into()},0).unwrap();
        assert!(p.link.starts_with("tg://webproxy?server=proxy.example.test%2Ftelegram%2Fweb&secret="));
        assert!(profile(&r,&c,&MtprotoProfileRequest{server_host:"wrong.example.test".into()},0).is_err());
        r.config.listen="0.0.0.0".parse().unwrap();assert!(render(&r,&[c.clone()],0,1025,"fixture").is_err());
        r.config.settings=json!({"fake_tls_domain":"example.test","public_listener":true});
        assert!(render(&r,&[c],0,1025,"fixture").is_ok());
    }
    #[test]fn native_secret_and_legacy_link(){
        let (r,mut c)=fixture();
        assert_ne!(generate_secret().unwrap(),generate_secret().unwrap());
        assert_eq!(generate_secret().unwrap().len(),32);
        let request=MtprotoProfileRequest{server_host:"example.test".into()};
        let link=profile(&r,&c,&request,0).unwrap().link;
        let secret=link.split("secret=").nth(1).unwrap();
        c.config.credentials["secret"]=json!(secret);
        assert_eq!(profile(&r,&c,&request,0).unwrap().link,link);
        assert!(key(secret,"other.test").is_err());
        assert!(profile(&r,&c,&MtprotoProfileRequest{server_host:"bad.test&port=1".into()},0).is_err());
    }
    #[test]fn strict_and_distinct_accounts(){
        let (mut r,c)=fixture();
        let mut d=c.clone();d.id=uuid::Uuid::new_v4().to_string();
        assert!(render(&r,&[c.clone(),d.clone()],0,12346,"safe").is_err());
        d.config.credentials["secret"]=json!(generate_secret().unwrap());
        let config=render(&r,&[c.clone(),d.clone()],0,12346,"safe").unwrap();
        assert!(config.contains("read_only = true")&&config.contains(&format!("u_{}",d.id.replace('-',""))));
        let mut disabled=d.clone();disabled.config.enabled=false;
        assert!(!render(&r,&[c.clone(),disabled],0,12346,"safe").unwrap().contains(&format!("u_{}",d.id.replace('-',""))));
        r.config.settings["unknown"]=json!(true);
        assert!(render(&r,&[c],0,12346,"safe").is_err());
    }
    #[test]fn fail_closed_for_unsupported_policy_and_public_bind(){
        let (mut r,mut c)=fixture();
        c.config.quota_bytes=Some(500);
        assert!(render(&r,&[c.clone()],0,12346,"safe").is_err());
        c.config.quota_bytes=None;c.config.expires_at=Some(900);
        assert!(render(&r,&[c.clone()],0,12346,"safe").unwrap().contains("1970-01-01T00:15:00Z"));
        assert!(render(&r,&[c.clone()],901,12346,"safe").is_err());
        c.config.expires_at=None;r.config.listen="0.0.0.0".parse().unwrap();
        assert!(render(&r,&[c],0,12346,"safe").is_err());
    }
    #[test]fn quota_requires_persistent_state_and_preserves_exact_bytes(){
        let (r,mut c)=fixture();
        c.config.quota_bytes=Some(987654321);
        assert!(render(&r,&[c.clone()],0,12346,"safe").is_err());
        let candidate=render_with_state(&r,&[c.clone()],0,12346,"safe",Some(Path::new("/var/lib/worker/quota.json"))).unwrap();
        assert!(candidate.contains("quota_state_path = \"/var/lib/worker/quota.json\""));
        assert!(candidate.contains(&format!("[access.user_data_quota]\nu_{} = 987654321",c.id.replace('-', ""))));
    }
    #[test]fn utc_expiry_boundaries(){
        assert_eq!(expiry_iso(0).unwrap(),"1970-01-01T00:00:00Z");
        assert_eq!(expiry_iso(951_782_400).unwrap(),"2000-02-29T00:00:00Z");
        assert_eq!(expiry_iso(253_402_300_799).unwrap(),"9999-12-31T23:59:59Z");
        assert!(expiry_iso(253_402_300_800).is_err());
    }
    #[test]fn statistics_projection_excludes_engine_secrets(){
        let id=uuid::Uuid::new_v4();
        let data=json!([{"username":format!("u_{}",id.simple()),"current_connections":2,"active_unique_ips":1,"total_octets":19,"links":{"tls":["secret"]}}]);
        let out=parse_stats(data).unwrap();
        assert_eq!(out[0].client_id,id.to_string());assert_eq!(out[0].total_octets,19);
        assert!(!serde_json::to_string(&out).unwrap().contains("secret"));
    }
}
