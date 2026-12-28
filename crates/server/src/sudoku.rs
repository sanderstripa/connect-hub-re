//! Independent control-plane integration with an operator-provided Sudoku core.
//! The upstream core binds :port, not an arbitrary address. Activation therefore
//! requires explicit operator opt-in; its controller always binds loopback.
use connect_hub_domain::{Client, Connection, Protocol, RuntimeAction, RuntimePhase, RuntimeStatus,
    SudokuKeys, SudokuProfile, SudokuProfileRequest, SudokuStats};
use rand_core::{OsRng, RngCore};
use serde::Deserialize;
use serde_json::{Value,json};
use sha2::{Digest,Sha256};
use crate::{data::Store,runtime::{Deadline,ExpiryClock}};
use std::{collections::HashSet,io::Write,net::{IpAddr,SocketAddr},path::{Path,PathBuf},process::Stdio,time::{Duration,UNIX_EPOCH}};
use tempfile::TempDir;
use tokio::{io::{AsyncReadExt,AsyncWriteExt},net::{TcpListener,TcpStream},process::{Child,Command},sync::{oneshot,watch},task::JoinHandle,time::{sleep,timeout}};

type Result<T> = std::result::Result<T,String>;
mod keys;
const MAX_RESPONSE:usize=512*1024;
#[derive(Clone,Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    master_public_key:String,
    #[serde(default="default_aead")]
    aead:String,
    #[serde(default="default_ascii")]
    ascii:String,
    #[serde(default="padding_min")]
    padding_min:u8,
    #[serde(default="padding_max")]
    padding_max:u8,
    #[serde(default)]
    custom_table:String,
    #[serde(default)]
    custom_tables:Vec<String>,
    #[serde(default="default_true")]
    enable_pure_downlink:bool,
    #[serde(default="default_off")]
    multiplex:String,
    #[serde(default)]
    client_multiplex:Option<String>,
    #[serde(default)]
    httpmask:Mask,
    #[serde(default)]
    fallback_address:Option<SocketAddr>,
}
fn default_aead()->String{"chacha20-poly1305".into()}
fn default_ascii()->String{"prefer_entropy".into()}
fn padding_min()->u8{5}
fn padding_max()->u8{15}
fn default_true()->bool{true}
fn default_off()->String{"off".into()}
#[derive(Clone,Deserialize)]
#[serde(default,deny_unknown_fields)]
struct Mask {mode:String,path_root:String,client_tls:bool,client_host:String,client_mode:Option<String>}
impl Default for Mask{
    fn default()->Self{Self{mode:"auto".into(),path_root:String::new(),client_tls:false,client_host:String::new(),client_mode:None}}
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Credential {
    key:String,
    #[serde(default)]
    bandwidth_mbps:Option<[f64;2]>,
}
fn hex_len(s:&str,n:usize)->bool{s.len()==n && s.bytes().all(|b|b.is_ascii_hexdigit())}
fn layout(s:&str)->bool{
    s.len()==8 && s.bytes().filter(|b|*b==b'x').count()==2 &&
    s.bytes().filter(|b|*b==b'p').count()==2 && s.bytes().filter(|b|*b==b'v').count()==4
}
fn safe_host(s:&str)->bool{
    !s.is_empty() && s.len()<=253 && s.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'.'|b'-'))
}
fn address_valid(s:&str)->bool{
    if let Ok(a)=s.parse::<SocketAddr>(){return a.port()>0 && !a.ip().is_unspecified();}
    s.rsplit_once(':').is_some_and(|(host,port)|safe_host(host)&&port.parse::<u16>().is_ok_and(|p|p>0))
}
impl Settings {
    fn client_mode(&self)->&str{self.httpmask.client_mode.as_deref().filter(|v|!v.is_empty()).unwrap_or(&self.httpmask.mode)}
    fn client_multiplex(&self)->&str{self.client_multiplex.as_deref().filter(|v|!v.is_empty()).unwrap_or(&self.multiplex)}
    fn parse(record:&Connection)->Result<Self>{
        let s:Self=serde_json::from_value(record.config.settings.clone()).map_err(|_|"invalid Sudoku settings or unknown field")?;
        if !hex_len(&s.master_public_key,64)
            || !matches!(s.aead.as_str(),"chacha20-poly1305"|"aes-128-gcm")
            || !matches!(s.ascii.as_str(),"prefer_entropy"|"prefer_ascii"|"up_ascii_down_entropy"|"up_entropy_down_ascii")
            || s.padding_min>s.padding_max || s.padding_max>100
            || (!s.custom_table.is_empty()&&!layout(&s.custom_table))
            || s.custom_tables.len()>420 || s.custom_tables.iter().any(|t|!layout(t))
            || (!s.custom_tables.is_empty()&&!s.custom_table.is_empty())
            || !matches!(s.multiplex.as_str(),"off"|"auto"|"on")
            || !matches!(s.client_multiplex(),"off"|"auto"|"on")
            || (s.multiplex=="on")!=(s.client_multiplex()=="on")
            || !matches!(s.httpmask.mode.as_str(),"off"|"auto"|"stream"|"poll"|"ws"|"legacy")
            || !(s.client_mode()==s.httpmask.mode || s.httpmask.mode=="auto" && matches!(s.client_mode(),"stream"|"poll"|"ws"))
            || s.httpmask.path_root.len()>128 || !s.httpmask.path_root.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'_'|b'-'|b'.'|b'~'))
            || matches!(s.httpmask.path_root.as_str(),"."|"..")
            || (!s.httpmask.client_host.is_empty()&&!safe_host(&s.httpmask.client_host))
            || (matches!(s.httpmask.mode.as_str(),"off"|"legacy")&&(s.httpmask.client_tls||!s.httpmask.client_host.is_empty()||!s.httpmask.path_root.is_empty()))
            || s.fallback_address.is_some_and(|a|!a.ip().is_loopback()||a.port()==0||a.port()==record.config.port)
        {return Err("unsupported or unsafe Sudoku configuration".into());}
        Ok(s)
    }
    fn base(&self)->Value{
        json!({"transport":"tcp","aead":self.aead,"ascii":self.ascii,"padding_min":self.padding_min,
            "padding_max":self.padding_max,"custom_table":self.custom_table,"custom_tables":self.custom_tables,
            "enable_pure_downlink":self.enable_pure_downlink,"multiplex":self.multiplex,
            "httpmask":{"disable":self.httpmask.mode=="off","mode":if self.httpmask.mode=="off"{"auto"}else{self.httpmask.mode.as_str()},"path_root":self.httpmask.path_root}})
    }
}
impl Credential{
    fn parse(client:&Client)->Result<Self>{
        let c:Self=serde_json::from_value(client.config.credentials.clone()).map_err(|_|"invalid Sudoku client credentials")?;
        if ![16,64,128].into_iter().any(|n|hex_len(&c.key,n))
            || c.bandwidth_mbps.is_some_and(|v|v.iter().any(|n|!n.is_finite()||*n<0.0||*n>100000.0)){
            return Err("invalid Sudoku device key/hash or bandwidth".into());
        }
        Ok(c)
    }
    fn hash(&self)->Result<String>{
        if self.key.len()==16{return Ok(self.key.to_ascii_lowercase());}
        let raw=hex::decode(&self.key).map_err(|_|"invalid device key")?;
        Ok(hex::encode(&Sha256::digest(raw)[..8]))
    }
}
/// Render one explicit wildcard candidate. Exact device hashes are used in the
/// server configuration; no client private key is written to the engine file.
pub fn render_server(record:&Connection,clients:&[Client],now:i64)->Result<Value>{
    render_server_with_state(record,clients,now,false)
}
fn monthly_quota(bytes:Option<i64>)->Result<Option<i64>>{
    match bytes { None|Some(0)=>Ok(None),Some(n) if n>0&&n%1_000_000_000==0=>Ok(Some(n/1_000_000_000)),_=>Err("Sudoku monthly quota must be a whole decimal GB (1000000000 bytes)".into()) }
}
fn render_server_with_state(record:&Connection,clients:&[Client],now:i64,persistent:bool)->Result<Value>{
    if record.config.protocol!=Protocol::Sudoku || !record.config.enabled{return Err("select an enabled Sudoku connection".into());}
    if !matches!(record.config.listen,IpAddr::V6(v) if v.is_unspecified()) || record.config.port==0{
        return Err("this Sudoku core listens on all interfaces; the connection address must explicitly be ::".into());
    }
    let opts=Settings::parse(record)?;
    let mut users=Vec::new();
    let mut seen=HashSet::new();
    for client in clients.iter().filter(|c|c.config.enabled&&c.config.expires_at.is_none_or(|t|t>now)){
        if client.connection_id!=record.id{return Err("client belongs to another connection".into());}
        if client.config.expires_at.is_some()&&!persistent{return Err("Sudoku expiry requires dedicated supervision".into());}
        let quota=monthly_quota(client.config.quota_bytes)?;
        if quota.is_some()&&!persistent{return Err("Sudoku monthly quota requires dedicated persistent state".into());}
        let c=Credential::parse(client)?;
        keys::validate_device(&c.key,&opts.master_public_key)?;
        let hash=c.hash()?;
        if !seen.insert(hash.clone()){return Err("duplicate Sudoku device hash".into());}
        let mut user=json!({"alias":client.id,"key":hash});
        if let Some(gb)=quota{user["data"]=json!(gb);}
        if let Some(bandwidth)=c.bandwidth_mbps{user["bandwidth"]=json!(bandwidth);}
        users.push(user);
    }
    if users.is_empty(){return Err("refusing to start Sudoku without an eligible device whitelist".into());}
    let mut config=opts.base();
    config["mode"]=json!("server");
    config["local_port"]=json!(record.config.port);
    config["key"]=json!(opts.master_public_key.to_ascii_lowercase());
    config["suspicious_action"]=json!(if opts.fallback_address.is_some(){"fallback"}else{"silent"});
    if let Some(addr)=opts.fallback_address{config["fallback_address"]=json!(addr.to_string());}
    config["users"]=json!(users);
    Ok(config)
}
pub fn render_client(record:&Connection,client:&Client,request:&SudokuProfileRequest,now:i64)->Result<Value>{
    if record.config.protocol!=Protocol::Sudoku || client.connection_id!=record.id || !record.config.enabled ||
        !client.config.enabled || client.config.expires_at.is_some_and(|t|t<=now){
        return Err("select an enabled Sudoku client".into());
    }
    if !address_valid(&request.server_address)||request.local_port==0{return Err("invalid profile host or local port".into());}
    let opts=Settings::parse(record)?;
    let c=Credential::parse(client)?;
    if c.key.len()==16{return Err("a device hash cannot be exported as a private client key".into());}
    keys::validate_device(&c.key,&opts.master_public_key)?;
    monthly_quota(client.config.quota_bytes)?;
    let mut config=opts.base();
    config["mode"]=json!("client");config["name"]=json!(record.config.name);
    config["local_port"]=json!(request.local_port);
    config["server_address"]=json!(request.server_address);
    config["key"]=json!(c.key.to_ascii_lowercase());
    config["multiplex"]=json!(opts.client_multiplex());
    config["httpmask"]["mode"]=json!(if opts.client_mode()=="off"{"auto"}else{opts.client_mode()});
    config["httpmask"]["tls"]=json!(opts.httpmask.client_tls);
    config["httpmask"]["host"]=json!(opts.httpmask.client_host);
    config["rule_urls"]=json!(["global"]);
    Ok(config)
}
fn binary(path:&Path)->Result<PathBuf>{
    let path=path.canonicalize().map_err(|_|"Sudoku executable not found")?;
    if !path.is_file(){return Err("Sudoku executable is not a regular file".into());}
    Ok(path)
}
fn private_file(dir:&TempDir,config:&Value)->Result<PathBuf>{
    let path=dir.path().join("config.json");
    let mut f=std::fs::OpenOptions::new().create_new(true).write(true).open(&path).map_err(|_|"could not create private Sudoku config")?;
    serde_json::to_writer(&mut f,config).map_err(|_|"could not serialize Sudoku config")?;
    f.flush().map_err(|_|"could not flush Sudoku config")?;
    Ok(path)
}
fn command(bin:&Path)->Command{
    let mut cmd=Command::new(bin);
    cmd.stdin(Stdio::null()).kill_on_drop(true);
    cmd
}
async fn output(mut cmd:Command)->Result<String>{
    // Output is never logged. Only expected fields are parsed and returned.
    let out=timeout(Duration::from_secs(10),cmd.output()).await.map_err(|_|"Sudoku command timed out")?.map_err(|_|"could not run Sudoku executable")?;
    if !out.status.success(){return Err("Sudoku rejected the operation".into());}
    if out.stdout.len()+out.stderr.len()>MAX_RESPONSE{return Err("Sudoku command output exceeded limit".into());}
    Ok(format!("{}\n{}",String::from_utf8_lossy(&out.stdout),String::from_utf8_lossy(&out.stderr)))
}
pub fn generate_keys()->Result<SudokuKeys>{keys::generate()}
pub fn generate_device_key(record:&Connection,master_private_key:String)->Result<String>{
    if record.config.protocol!=Protocol::Sudoku{return Err("not a Sudoku connection".into());}
    let opts=Settings::parse(record)?;
    let secret=zeroize::Zeroizing::new(master_private_key);
    keys::device(&secret,&opts.master_public_key)
}
pub async fn export_profile(bin:&Path,config:Value)->Result<SudokuProfile>{
    let bin=binary(bin)?;
    let dir=tempfile::tempdir().map_err(|_|"could not allocate private config directory")?;
    let path=private_file(&dir,&config)?;
    let mut cmd=command(&bin);cmd.args(["-c"]).arg(path).arg("-export-link");
    let out=output(cmd).await?;
    let link=out.lines().find_map(|line|{
        let (_,suffix)=line.split_once("sudoku://")?;
        let token:String=suffix.chars().take_while(|c|!c.is_whitespace()&&!c.is_control()).collect();
        (!token.is_empty()&&token.len()<65536).then(||format!("sudoku://{token}"))
    }).ok_or("Sudoku export returned an unexpected link format")?;
    Ok(SudokuProfile{config,link})
}
async fn verify(bin:&Path,config:&Value)->Result<()>{
    let bin=binary(bin)?;
    let dir=tempfile::tempdir().map_err(|_|"could not allocate private config directory")?;
    let path=private_file(&dir,config)?;
    let mut cmd=command(&bin);cmd.arg("-c").arg(path).arg("-test");
    output(cmd).await?;
    Ok(())
}
/// Fixed loopback-only read from the authenticated engine controller. Never
/// accepts a caller-supplied URL, follows redirects, or exposes its token.
async fn controller_json(port:u16,token:&str,path:&str)->Result<Value>{
    if !matches!(path,"/users"|"/version"){return Err("unsupported Sudoku controller route".into());}
    read_local_controller(port,token,path).await
}
/// Internal bounded loopback HTTP JSON reader; callers restrict the route.
pub(crate) async fn read_local_controller(port:u16,token:&str,path:&str)->Result<Value>{
    timeout(Duration::from_secs(3),async{
        let mut stream=TcpStream::connect(("127.0.0.1",port)).await.map_err(|_|"Sudoku controller unavailable")?;
        let request=format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n");
        stream.write_all(request.as_bytes()).await.map_err(|_|"Sudoku controller request failed")?;
        let mut response=Vec::new();
        (&mut stream).take((MAX_RESPONSE+1) as u64).read_to_end(&mut response).await.map_err(|_|"Sudoku controller response failed")?;
        if response.len()>MAX_RESPONSE{return Err("Sudoku controller response too large".into());}
        let idx=response.windows(4).position(|w|w==b"\r\n\r\n").ok_or("invalid Sudoku controller response")?;
        let header=std::str::from_utf8(&response[..idx]).map_err(|_|"invalid Sudoku controller header")?;
        if !header.lines().next().is_some_and(|line|line.starts_with("HTTP/1.1 200 ")||line.starts_with("HTTP/1.0 200 ")){
            return Err("Sudoku controller rejected the request".into());
        }
        let mut length=None;
        let mut chunked=false;
        for line in header.lines().skip(1){
            if let Some((key,val))=line.split_once(':'){
                if key.eq_ignore_ascii_case("content-length"){length=val.trim().parse::<usize>().ok();}
                if key.eq_ignore_ascii_case("transfer-encoding"){chunked=val.trim().eq_ignore_ascii_case("chunked");}
            }
        }
        let body=&response[idx+4..];
        let value=if chunked{
            if length.is_some(){return Err("ambiguous Sudoku controller response".into());}
            serde_json::from_slice(&decode_chunks(body)?)
        }else{
            if length.is_some_and(|n|n!=body.len()){return Err("incomplete Sudoku controller response".into());}
            serde_json::from_slice(body)
        };
        value.map_err(|_|"invalid Sudoku controller JSON".into())
    }).await.map_err(|_|"Sudoku controller timed out")?
}
fn decode_chunks(mut bytes:&[u8])->Result<Vec<u8>>{
    let mut result=Vec::new();
    loop{
        let end=bytes.windows(2).position(|w|w==b"\r\n").ok_or("invalid chunked response")?;
        let line=std::str::from_utf8(&bytes[..end]).map_err(|_|"invalid chunk size")?;
        let n=usize::from_str_radix(line.split(';').next().unwrap_or(""),16).map_err(|_|"invalid chunk size")?;
        bytes=&bytes[end+2..];
        if n==0{
            if bytes.starts_with(b"\r\n"){return Ok(result);}
            return Err("unexpected chunked trailer".into());
        }
        if n>MAX_RESPONSE-result.len()||bytes.len()<n+2||&bytes[n..n+2]!=b"\r\n"{return Err("invalid chunk body".into());}
        result.extend_from_slice(&bytes[..n]);bytes=&bytes[n+2..];
    }
}
#[derive(Clone,Copy,PartialEq,Eq)]
enum End {Exited,Stopped,Expired,StopFailed}
struct Running{
    stop:Option<oneshot::Sender<()>>,
    end:watch::Receiver<Option<End>>,
    task:JoinHandle<End>,
    cutoff:Option<i64>,
    controller_port:u16,
    token:String,
}
impl Running{
    async fn start(bin:&Path,mut config:Value,state_dir:Option<&Path>,cutoff:Option<i64>,deadline:Option<Deadline>)->Result<Self>{
        let bin=binary(bin)?;
        let listener=TcpListener::bind("127.0.0.1:0").await.map_err(|_|"could not reserve controller port")?;
        let port=listener.local_addr().map_err(|_|"could not read controller port")?.port();
        let data_port=config["local_port"].as_u64().ok_or("invalid data port")? as u16;
        if port==data_port{return Err("controller and data port collision; retry".into());}
        let mut token_bytes=[0u8;32];OsRng.fill_bytes(&mut token_bytes);
        let token=hex::encode(token_bytes);
        config["external_controller"]=json!(format!("127.0.0.1:{port}"));
        config["secret"]=json!(token);
        let dir=tempfile::tempdir().map_err(|_|"could not allocate private config directory")?;
        let candidate=private_file(&dir,&config)?;
        // Preflight the exact candidate before opening any listener.
        let mut check=command(&bin);check.arg("-c").arg(&candidate).arg("-test");output(check).await?;
        // The native quota checkpoint is adjacent to the config. Preserve the
        // exact filename across every managed restart, with atomically replaced
        // private config and no changes to the upstream usage file.
        let path=if let Some(state)=state_dir{
            let mut file=tempfile::NamedTempFile::new_in(state).map_err(|_|"could not create persistent Sudoku configuration")?;
            serde_json::to_writer(&mut file,&config).map_err(|_|"could not serialize Sudoku config")?;
            file.as_file().sync_all().map_err(|_|"could not sync Sudoku config")?;
            let path=state.join("server.config.json");
            file.persist(&path).map_err(|_|"could not replace Sudoku config")?;
            path
        }else{candidate};
        if deadline.as_ref().is_some_and(Deadline::elapsed){return Err("Sudoku client expiry reached before startup".into());}
        drop(listener);
        let mut cmd=command(&bin);
        cmd.arg("-c").arg(path).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child=cmd.spawn().map_err(|_|"could not launch Sudoku")?;
        if let Some(output)=child.stdout.take(){tokio::spawn(crate::security::drain_core_diagnostics(crate::security::CoreLog::Sudoku,output));}
        if let Some(output)=child.stderr.take(){tokio::spawn(crate::security::drain_core_diagnostics(crate::security::CoreLog::Sudoku,output));}
        let (stop,mut stop_requested)=oneshot::channel();
        let (report,end)=watch::channel(None);
        let task=tokio::spawn(async move{
            let _dir=dir;
            let expires=async {
                match deadline.as_ref(){Some(limit)=>limit.wait().await,None=>std::future::pending::<()>().await}
            };
            let expiry_grace=async {
                match deadline.as_ref(){Some(limit)=>limit.wait_before(Duration::from_secs(1)).await,None=>std::future::pending::<()>().await}
            };
            tokio::pin!(expires);
            let reason=tokio::select!{
                biased;
                _=expiry_grace=>End::Expired,
                _=&mut stop_requested=>End::Stopped,
                _=child.wait()=>End::Exited,
            };
            let reason=match reason {
                End::Expired=>{
                    // Request the upstream checkpoint just before expiry.
                    // Enforce the hard deadline independently if it stalls.
                    tokio::select!{
                        biased;
                        _=&mut expires=>if child.kill().await.is_ok(){End::Expired}else{End::StopFailed},
                        _=graceful_stop(&mut child)=>End::Expired,
                    }
                },
                End::Stopped=>{
                    // During a normal shutdown, never wait beyond a key's
                    // independently supervised deadline, even if a core stalls.
                    tokio::select!{
                        biased;
                        _=&mut expires=>if child.kill().await.is_ok(){End::Expired}else{End::StopFailed},
                        result=graceful_stop(&mut child)=>if result.is_ok(){End::Stopped}else{End::StopFailed},
                    }
                }
                other=>other
            };
            drop(child);
            report.send_replace(Some(reason));
            reason
        });
        let mut running=Self{stop:Some(stop),end,task,cutoff,controller_port:port,token};
        for _ in 0..30{
            if running.observed_end().is_some(){return Err("Sudoku exited during startup".into());}
            if controller_json(port,&running.token,"/version").await.is_ok() &&
                TcpStream::connect(("127.0.0.1",data_port)).await.is_ok(){return Ok(running);}
            sleep(Duration::from_millis(100)).await;
        }
        let _=running.stop().await;
        Err("Sudoku startup did not pass readiness checks".into())
    }
    fn observed_end(&self)->Option<End>{
        (*self.end.borrow()).or_else(||self.task.is_finished().then_some(End::StopFailed))
    }
    async fn stop(&mut self)->Result<()>{
        if let Some(stop)=self.stop.take(){let _=stop.send(());}
        match (&mut self.task).await{
            Ok(End::Stopped|End::Expired|End::Exited)=>Ok(()),
            _=>Err("Sudoku graceful shutdown or quota checkpoint not confirmed".into())
        }
    }
}
async fn graceful_stop(child:&mut Child)->Result<()>{
        if child.try_wait().map_err(|_|"could not observe Sudoku process")?.is_none(){
            #[cfg(target_os="linux")]
            {
                use rustix::process::{Pid,Signal,kill_process};
                let pid=child.id().and_then(|p|i32::try_from(p).ok()).and_then(Pid::from_raw).ok_or("Sudoku PID unavailable")?;
                if kill_process(pid,Signal::TERM).is_ok() {
                    if let Ok(Ok(status))=timeout(Duration::from_secs(10),child.wait()).await {
                        if status.success(){return Ok(());}
                        return Err("Sudoku stopped without confirming graceful checkpoint".into());
                    }
                }
                child.kill().await.map_err(|_|"could not stop Sudoku")?;
                return Err("Sudoku required forced stop; quota checkpoint not confirmed".into());
            }
            #[cfg(not(target_os="linux"))]
            child.kill().await.map_err(|_|"could not stop Sudoku")?;
        }
        Ok(())
}
pub struct SudokuRuntime{
    bin:Option<PathBuf>,
    allow_wildcard:bool,
    active:Vec<Running>,
    state_dir:Option<PathBuf>,
    clock:ExpiryClock,
    status:RuntimeStatus,
    #[cfg(target_os="linux")]
    worker:Option<crate::primary_worker::WorkerClient>,
}
impl SudokuRuntime{
    pub fn new(bin:Option<PathBuf>,allow_wildcard:bool)->Self{
        let phase=if bin.is_some(){RuntimePhase::Stopped}else{RuntimePhase::NotConfigured};
        Self{bin,allow_wildcard,active:Vec::new(),state_dir:None,clock:ExpiryClock::new(),#[cfg(target_os="linux")] worker:None,status:RuntimeStatus{phase,active_connections:0,started_at:None,message:None}}
    }
    #[cfg(target_os="linux")]
    pub(crate) fn with_state_dir(mut self,path:PathBuf)->Self{self.state_dir=Some(path);self}
    fn clear(&mut self,phase:RuntimePhase,message:Option<String>){
        self.status=RuntimeStatus{phase,active_connections:0,started_at:None,message};
    }
    pub fn binary(&self)->Result<PathBuf>{self.bin.clone().ok_or("Sudoku executable is not configured".into())}
    pub fn status(&mut self)->RuntimeStatus{
        let mut cutoff=None;let mut failed=false;let mut expired=false;
        self.active.retain(|a|match a.observed_end(){
            None=>true,
            Some(End::Expired)=>{expired=true;cutoff=cutoff.max(a.cutoff);false},
            Some(_)=>{failed=true;false},
        });
        if let Some(t)=cutoff{self.clock.record_cutoff(t);}
        if expired||failed{
            self.status.active_connections=self.active.len();
            self.status.phase=if failed{RuntimePhase::Failed}else{RuntimePhase::Stopped};
            self.status.message=Some(if expired{"engine stopped at client expiry"}else{"Sudoku process exited or shutdown failed"}.into());
        }
        self.status.clone()
    }
    pub(crate) fn expiry_now(&mut self)->i64 {self.clock.sample().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs().min(i64::MAX as u64) as i64}
    pub fn running(&mut self)->bool{self.status().phase==RuntimePhase::Running}
    #[cfg(target_os="linux")]
    pub(crate) async fn attach_worker(&mut self)->Result<()> {
        if !self.active.is_empty(){return Err("cannot attach worker while running".into());}
        self.worker=Some(crate::primary_worker::WorkerClient::connect(crate::primary_worker::Kind::Sudoku, self.bin.as_deref().ok_or("worker executable not configured")?, None, self.allow_wildcard).await?);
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
        if let Some(worker)=&self.worker{return worker.status().await.unwrap_or_else(|error|RuntimeStatus{phase:RuntimePhase::Failed,active_connections:0,started_at:None,message:Some(format!("dedicated Sudoku worker unavailable; state unknown: {error}"))});}
        self.status()
    }
    pub(crate) async fn running_or_unknown(&mut self)->bool {
        #[cfg(target_os="linux")]
        if self.worker.is_some(){return !matches!(self.observed_status().await.phase,RuntimePhase::Stopped|RuntimePhase::NotConfigured);}
        self.running()
    }
    pub async fn stats(&mut self)->Result<SudokuStats>{
        #[cfg(target_os="linux")]
        if let Some(worker)=&self.worker{return worker.sudoku_stats().await;}
        self.status();
        if self.active.is_empty(){return Err("Sudoku is not running".into());}
        let mut tasks=tokio::task::JoinSet::new();
        for active in &self.active{let port=active.controller_port;let token=active.token.clone();tasks.spawn(async move{
            let value=controller_json(port,&token,"/users").await?;
            serde_json::from_value::<SudokuStats>(value).map_err(|_|"invalid Sudoku user statistics".to_owned())
        });}
        let mut total=SudokuStats{count:0,active:0,up:0,down:0,users:Vec::new()};
        while let Some(result)=tasks.join_next().await{
            let row=result.map_err(|_|"Sudoku stats task failed")??;
            total.count=total.count.saturating_add(row.count);total.active=total.active.saturating_add(row.active);
            total.up=total.up.saturating_add(row.up);total.down=total.down.saturating_add(row.down);total.users.extend(row.users);
        }
        total.users.sort_by(|a,b|a.name.cmp(&b.name));Ok(total)
    }
    pub async fn action(&mut self,db:&Store,action:RuntimeAction)->Result<RuntimeStatus>{
        #[cfg(target_os="linux")]
        if let Some(worker)=&self.worker{return worker.action(db,action).await;}
        let rows=if matches!(action,RuntimeAction::Stop){vec![]}else{crate::data::runtime_snapshot(db).await.map_err(|_|"could not read Sudoku configuration")?};
        self.action_with_rows(&rows,action).await
    }
    async fn stop_all(&mut self)->Result<()>{
        let mut tasks=tokio::task::JoinSet::new();
        for mut active in std::mem::take(&mut self.active){tasks.spawn(async move{active.stop().await});}
        let mut failed=false;
        while let Some(result)=tasks.join_next().await{failed|=!matches!(result,Ok(Ok(())));}
        if failed{self.clear(RuntimePhase::Failed,Some("Sudoku graceful shutdown failed".into()));return Err("Sudoku quota checkpoint not confirmed".into());}
        self.clear(RuntimePhase::Stopped,None);Ok(())
    }
    pub(crate) async fn action_with_rows(&mut self,rows:&[(Connection,Vec<Client>)],action:RuntimeAction)->Result<RuntimeStatus>{
        self.status();
        if matches!(action,RuntimeAction::Stop){
            if self.bin.is_none()&&self.active.is_empty(){return Err("Sudoku executable not configured".into());}
            self.stop_all().await?;return Ok(self.status());
        }
        let bin=self.binary()?;
        if matches!(action,RuntimeAction::Start)&&self.running(){return Err("Sudoku is already running".into());}
        let selected:Vec<_>=rows.iter().filter(|(c,_)|c.config.enabled&&c.config.protocol==Protocol::Sudoku).collect();
        if selected.is_empty()||selected.len()>crate::listener_state::MAX_LISTENERS{return Err("invalid number of Sudoku listeners".into());}
        let now=self.expiry_now();
        let mut ids=HashSet::new();
        let mut candidates=Vec::new();
        for (record,clients) in selected{
            if !ids.insert(&record.id)||rows.iter().any(|(c,_)|c.config.enabled&&c.id!=record.id&&c.config.port==record.config.port){
                return Err("Sudoku wildcard port or identity conflicts with another enabled connection".into());
            }
            let state=self.state_dir.as_ref().map(|root|crate::listener_state::connection_directory(root,&record.id,!matches!(action,RuntimeAction::Validate))).transpose()?;
            let config=render_server_with_state(record,clients,now,state.is_some())?;
            let cutoff=clients.iter().filter(|c|c.config.enabled).filter_map(|c|c.config.expires_at).filter(|t|*t>now).min();
            candidates.push((config,state,cutoff));
        }
        let mut checks=tokio::task::JoinSet::new();
        for (config,_,_) in &candidates{let bin=bin.clone();let config=config.clone();checks.spawn(async move{verify(&bin,&config).await});}
        while let Some(result)=checks.join_next().await{result.map_err(|_|"Sudoku config validation task failed")??;}
        if matches!(action,RuntimeAction::Validate){
            let mut observed=self.status();observed.message=Some("Sudoku accepted the candidate configurations".into());return Ok(observed);
        }
        if !self.allow_wildcard{return Err("Sudoku wildcard activation requires the explicit operator flag; use an isolated network".into());}
        self.stop_all().await?;
        let mut tasks=tokio::task::JoinSet::new();
        for (config,state,cutoff) in candidates{
            let deadline=cutoff.map(|t|Deadline::new(t,self.clock.sample())).transpose().map_err(|e|e.to_string())?;
            let bin=bin.clone();tasks.spawn(async move{Running::start(&bin,config,state.as_deref(),cutoff,deadline).await});
        }
        let mut error=None;
        while let Some(result)=tasks.join_next().await{
            match result{Ok(Ok(a))=>self.active.push(a),Ok(Err(e))=>{error.get_or_insert(e);},Err(_)=>{error.get_or_insert("Sudoku startup task failed".into());}}
        }
        if let Some(error)=error{
            let _=self.stop_all().await;self.clear(RuntimePhase::Failed,Some(error.clone()));return Err(error);
        }
        self.status=RuntimeStatus{phase:RuntimePhase::Running,active_connections:self.active.len(),started_at:Some(crate::now()),message:None};Ok(self.status())
    }

}

#[cfg(test)]
mod tests{
    use super::*;
    use connect_hub_domain::{ConnectionDraft,ClientDraft};
    fn fixture()->(Connection,Client){
        let keys=generate_keys().unwrap();
        let connection=Connection{id:"node".into(),created_at:0,updated_at:0,config:ConnectionDraft{name:"Test".into(),protocol:Protocol::Sudoku,
            listen:"::".parse().unwrap(),port:12345,enabled:true,settings:json!({"master_public_key":keys.master_public_key})}};
        let client=Client{id:"device".into(),connection_id:connection.id.clone(),created_at:0,updated_at:0,config:ClientDraft{name:"Test".into(),enabled:true,
            quota_bytes:None,expires_at:None,credentials:json!({"key":keys.client_private_key,"bandwidth_mbps":[20.0,5.0]})}};
        (connection,client)
    }
    #[test]
    fn exact_whitelist_never_contains_private_key(){
        let (c,k)=fixture();
        let output=render_server(&c,&[k.clone()],0).unwrap();
        assert_eq!(output["users"][0]["key"],Credential::parse(&k).unwrap().hash().unwrap());
        assert_eq!(output["users"][0]["bandwidth"],json!([20.0,5.0]));
        assert!(!output.to_string().contains(k.config.credentials["key"].as_str().unwrap()));
        assert!(render_server(&c,&[k.clone(),k],0).is_err());
    }
    #[test]
    fn refuses_unsafe_or_unimplemented_settings(){
        let (mut c,mut k)=fixture();
        c.config.listen="127.0.0.1".parse().unwrap();assert!(render_server(&c,&[k.clone()],0).is_err());
        c.config.listen="::".parse().unwrap();
        k.config.enabled=false;assert!(render_server(&c,&[k.clone()],0).is_err());k.config.enabled=true;
        k.config.quota_bytes=Some(1);assert!(render_server(&c,&[k.clone()],0).is_err());
        assert!(render_server_with_state(&c,&[k.clone()],0,true).is_err());
        k.config.quota_bytes=Some(2_000_000_000);
        assert!(render_server(&c,&[k.clone()],0).is_err());
        assert_eq!(render_server_with_state(&c,&[k.clone()],0,true).unwrap()["users"][0]["data"],2);
        k.config.quota_bytes=None;
        k.config.expires_at=Some(100);assert!(render_server(&c,&[k.clone()],0).is_err());assert!(render_server_with_state(&c,&[k.clone()],0,true).is_ok());assert!(render_server_with_state(&c,&[k.clone()],100,true).is_err());k.config.expires_at=None;
        c.config.settings["unrecognized"]=json!(true);assert!(render_server(&c,&[k],0).is_err());
    }
    #[test]
    fn client_profile_preserves_key_and_transport(){
        let (mut c,k)=fixture();
        c.config.settings["httpmask"]=json!({"mode":"ws","client_tls":true,"client_host":"example.test","path_root":"abc"});
        let profile=render_client(&c,&k,&SudokuProfileRequest{server_address:"example.test:443".into(),local_port:1080},0).unwrap();
        assert_eq!(profile["key"],k.config.credentials["key"]);assert_eq!(profile["httpmask"]["tls"],true);
        assert!(profile.get("users").is_none());assert!(profile.get("master_public_key").is_none());
        c.config.settings["httpmask"]=json!({"mode":"auto","client_mode":"ws","client_tls":true,"client_host":"example.test","path_root":"abc"});
        c.config.settings["client_multiplex"]=json!("auto");
        let p=render_client(&c,&k,&SudokuProfileRequest{server_address:"example.test:443".into(),local_port:1080},0).unwrap();
        assert_eq!(p["httpmask"]["mode"],"ws");
        assert_eq!(p["multiplex"],"auto");
        let server=render_server(&c,&[k.clone()],0).unwrap();
        assert_eq!(server["httpmask"]["mode"],"auto");
        assert_eq!(server["multiplex"],"off");
        c.config.settings["client_multiplex"]=json!("on");
        assert!(render_server(&c,&[k],0).is_err());
    }
    #[test]
    fn handles_bounded_chunked_controller_json(){
        assert_eq!(decode_chunks(b"4\r\n{}  \r\n0\r\n\r\n").unwrap(),b"{}  ");
        assert!(decode_chunks(b"fffffff\r\n").is_err());
    }
}
