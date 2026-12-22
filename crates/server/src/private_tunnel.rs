//! An ordinary fixed-service TCP tunnel over mutual TLS. The local operator
//! chooses both peers, the certificate trust/pin, and one service mapping.
//! A peer cannot select a destination, port, or command. No public client
//! listener, dynamic forwarding, HTTP proxy or route mutation is provided.
use connect_hub_domain::{PrivateTunnelStatus, RuntimePhase};
use serde::Deserialize;
use sha2::{Digest,Sha256};
use std::{
    io::{BufReader,Read},net::{IpAddr,SocketAddr},path::{Path,PathBuf},
    sync::{Arc,atomic::{AtomicU64,AtomicUsize,Ordering}},time::Duration
};
use tokio::{
    io::{AsyncRead,AsyncWrite,AsyncReadExt,AsyncWriteExt},
    net::{TcpListener,TcpStream},
    task::{JoinHandle,JoinSet},sync::oneshot,time::timeout
};
use tokio_rustls::{TlsAcceptor,TlsConnector,rustls::{
    self,ClientConfig,ServerConfig,RootCertStore,
    pki_types::{CertificateDer,PrivateKeyDer,ServerName},
    server::WebPkiClientVerifier
}};
use zeroize::Zeroizing;
type Result<T>=std::result::Result<T,&'static str>;
const MAX_FILE:u64=128*1024;
const HANDSHAKE:Duration=Duration::from_secs(8);
const CONNECT:Duration=Duration::from_secs(5);
const SESSION:Duration=Duration::from_secs(3600);
const ALPN:&[u8]=b"connect-hub-private-tunnel/1";
const READY:&[u8;4]=b"CHRE";

#[derive(Clone,Deserialize)]
#[serde(tag="role",rename_all="kebab-case",deny_unknown_fields)]
enum Endpoint{
    Server{listen:SocketAddr,peer_ip:IpAddr,target:SocketAddr},
    Client{listen:SocketAddr,remote:SocketAddr,server_name:String},
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy{
    name:String,
    endpoint:Endpoint,
    certificate:PathBuf,
    private_key:PathBuf,
    peer_ca:PathBuf,
    peer_leaf_sha256:String,
    max_sessions:usize,
    #[serde(default)]
    xray_peer_credentials:Option<PathBuf>,
}
#[derive(Clone)]
enum Transport{
    Server(TlsAcceptor),
    Client(TlsConnector,ServerName<'static>),
}
#[derive(Clone)]
struct Approved{
    name:String,endpoint:Endpoint,transport:Transport,pin:[u8;32],limit:usize,peer:Option<Arc<crate::network_policy::PeerOutbound>>,
}
fn unicast(ip:IpAddr)->bool{
    !ip.is_unspecified()&&!ip.is_multicast()&&!matches!(ip,IpAddr::V4(v) if v.is_broadcast()||v.is_link_local())&&
        !matches!(ip,IpAddr::V6(v) if v.is_unicast_link_local()||v.to_ipv4_mapped().is_some())
}
fn valid(socket:SocketAddr)->bool{
    unicast(socket.ip())&&socket.port()>=1024&&!matches!(socket,SocketAddr::V6(v) if v.scope_id()!=0||v.flowinfo()!=0)
}
fn local(socket:SocketAddr)->bool{valid(socket)&&socket.ip().is_loopback()}
fn read(path:&Path,secret:bool)->Result<Zeroizing<Vec<u8>>>{
    let meta=std::fs::symlink_metadata(path).map_err(|_|"tunnel file unavailable")?;
    if !meta.is_file()||meta.len()>MAX_FILE{return Err("tunnel file is not a bounded regular file");}
    #[cfg(target_os="linux")]
    let file=std::fs::File::from(rustix::fs::open(path,rustix::fs::OFlags::RDONLY|rustix::fs::OFlags::NOFOLLOW|rustix::fs::OFlags::NONBLOCK|rustix::fs::OFlags::CLOEXEC,rustix::fs::Mode::empty()).map_err(|_|"tunnel file unavailable")?);
    #[cfg(not(target_os="linux"))]
    let file=std::fs::File::open(path).map_err(|_|"tunnel file unavailable")?;
    let meta=file.metadata().map_err(|_|"tunnel file unavailable")?;
    if !meta.is_file()||meta.len()>MAX_FILE{return Err("tunnel file is not a bounded regular file");}
    #[cfg(unix)]{
        use std::os::unix::fs::PermissionsExt;
        if secret&&meta.permissions().mode()&0o077!=0{return Err("tunnel private key must not be accessible to group or others");}
    }
    let mut bytes=Zeroizing::new(Vec::new());
    file.take(MAX_FILE+1).read_to_end(&mut bytes).map_err(|_|"tunnel file unreadable")?;
    if bytes.len() as u64>MAX_FILE{return Err("tunnel file exceeds size limit");}
    Ok(bytes)
}
fn certs(path:&Path)->Result<Vec<CertificateDer<'static>>>{
    let bytes=read(path,false)?;
    let certs=rustls_pemfile::certs(&mut BufReader::new(&bytes[..])).collect::<std::result::Result<Vec<_>,_>>().map_err(|_|"invalid certificate PEM")?;
    if certs.is_empty()||certs.len()>8{return Err("invalid certificate chain length");}
    Ok(certs)
}
fn private_key(path:&Path)->Result<PrivateKeyDer<'static>>{
    let bytes=read(path,true)?;
    rustls_pemfile::private_key(&mut BufReader::new(&bytes[..])).map_err(|_|"invalid private key PEM")?.ok_or("missing private key")
}
fn load(path:&Path)->Result<Approved>{
    let bytes=read(path,false)?;
    let policy:Policy=serde_json::from_slice(&bytes).map_err(|_|"invalid tunnel policy")?;
    if policy.name.is_empty()||policy.name.len()>80||policy.name.chars().any(char::is_control)||!(1..=32).contains(&policy.max_sessions){
        return Err("invalid tunnel name or session limit");
    }
    let pin:[u8;32]=hex::decode(&policy.peer_leaf_sha256).map_err(|_|"invalid peer certificate fingerprint")?.try_into().map_err(|_|"invalid peer certificate fingerprint")?;
    if policy.peer_leaf_sha256.len()!=64{return Err("invalid peer certificate fingerprint");}
    let mut roots=RootCertStore::empty();
    for cert in certs(&policy.peer_ca)?{roots.add(cert).map_err(|_|"invalid peer CA")?;}
    let chain=certs(&policy.certificate)?;
    let key=private_key(&policy.private_key)?;
    let provider=Arc::new(rustls::crypto::ring::default_provider());
    let transport=match &policy.endpoint{
        Endpoint::Server{listen,peer_ip,target}=>{
            if !valid(*listen)||!unicast(*peer_ip)||!target.ip().is_loopback()||target.port()==0||listen==target||
                listen.is_ipv4()!=peer_ip.is_ipv4(){return Err("server needs exact bind/peer IP and a distinct loopback target");}
            let verifier=WebPkiClientVerifier::builder_with_provider(Arc::new(roots),provider.clone()).build().map_err(|_|"invalid client CA")?;
            let mut config=ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13]).map_err(|_|"TLS setup failed")?
                .with_client_cert_verifier(verifier).with_single_cert(chain,key).map_err(|_|"invalid server identity")?;
            config.alpn_protocols=vec![ALPN.to_vec()];config.send_tls13_tickets=0;
            Transport::Server(TlsAcceptor::from(Arc::new(config)))
        },
        Endpoint::Client{listen,remote,server_name}=>{
            if !local(*listen)||!valid(*remote)||listen==remote{return Err("client needs loopback bind and exact distinct remote IP");}
            let name=ServerName::try_from(server_name.clone()).map_err(|_|"invalid TLS server name")?;
            let mut config=ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13]).map_err(|_|"TLS setup failed")?
                .with_root_certificates(roots).with_client_auth_cert(chain,key).map_err(|_|"invalid client identity")?;
            config.alpn_protocols=vec![ALPN.to_vec()];config.resumption=rustls::client::Resumption::disabled();
            Transport::Client(TlsConnector::from(Arc::new(config)),name)
        }
    };
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Credentials{username:String,password:String}
    let peer=if let Some(path)=&policy.xray_peer_credentials{
        let Endpoint::Client{listen,..}=&policy.endpoint else{return Err("peer SOCKS service needs an explicitly approved client tunnel");};
        let raw=read(path,true)?;
        let auth:Credentials=serde_json::from_slice(&raw).map_err(|_|"invalid peer SOCKS credentials")?;
        Some(Arc::new(crate::network_policy::PeerOutbound::new(*listen,auth.username,auth.password)?))
    }else{None};
    Ok(Approved{name:policy.name,endpoint:policy.endpoint,transport,pin,limit:policy.max_sessions,peer})
}
#[cfg(target_os="linux")]
pub(crate) fn managed_peer(root:&Path)->anyhow::Result<(std::net::IpAddr,bool)>{
    let path=root.join("tunnel.json");
    let policy:Policy=serde_json::from_slice(&read(&path,false).map_err(anyhow::Error::msg)?).map_err(|_|anyhow::anyhow!("invalid tunnel policy"))?;
    anyhow::ensure!(policy.certificate==root.join("tunnel.pem")&&policy.private_key==root.join("tunnel.key")&&policy.peer_ca==root.join("tunnel-ca.pem"),"managed TLS files must be in the fixed policy directory");
    if let Some(credentials)=&policy.xray_peer_credentials{anyhow::ensure!(credentials==&root.join("tunnel-socks.json"),"managed SOCKS credentials must be in the fixed policy directory");}
    let approved=load(&path).map_err(anyhow::Error::msg)?;
    Ok((match approved.endpoint{Endpoint::Server{peer_ip,..}=>peer_ip,Endpoint::Client{remote,..}=>remote.ip()},approved.peer.is_some()))
}
fn pinned(chain:Option<&[CertificateDer<'_>]>,pin:&[u8;32])->bool{
    chain.and_then(|v|v.first()).is_some_and(|cert|Sha256::digest(cert.as_ref()).as_slice()==pin)
}
#[derive(Default)]
struct Counters{active:AtomicUsize,accepted:AtomicU64,denied:AtomicU64,sent:AtomicU64,received:AtomicU64}
struct Guard(Arc<Counters>);
impl Guard{
    fn new(c:Arc<Counters>)->Self{c.active.fetch_add(1,Ordering::Relaxed);Self(c)}
}
impl Drop for Guard{fn drop(&mut self){self.0.active.fetch_sub(1,Ordering::Relaxed);}}
async fn copy<R:AsyncRead+Unpin,W:AsyncWrite+Unpin>(mut r:R,mut w:W,c:&AtomicU64)->std::io::Result<()>{
    let mut buf=Zeroizing::new([0u8;16384]);
    loop{
        let n=r.read(&mut *buf).await?;
        if n==0{w.shutdown().await?;return Ok(());}
        w.write_all(&buf[..n]).await?;c.fetch_add(n as u64,Ordering::Relaxed);
    }
}
async fn relay<A:AsyncRead+AsyncWrite+Unpin,B:AsyncRead+AsyncWrite+Unpin>(a:A,b:B,c:&Counters){
    let (ar,aw)=tokio::io::split(a);let(br,bw)=tokio::io::split(b);
    let _=timeout(SESSION,async{tokio::try_join!(copy(ar,bw,&c.sent),copy(br,aw,&c.received))}).await;
}
async fn run_flow(policy:Approved,incoming:TcpStream,peer:SocketAddr,c:Arc<Counters>)->Result<()>{
    let _guard=Guard::new(c.clone());
    match (&policy.endpoint,&policy.transport){
        (Endpoint::Server{peer_ip,target,..},Transport::Server(tls))=>{
            if peer.ip()!=*peer_ip{return Err("peer address refused");}
            let mut stream=timeout(HANDSHAKE,tls.accept(incoming)).await.map_err(|_|"TLS timeout")?.map_err(|_|"mutual TLS rejected")?;
            if stream.get_ref().1.alpn_protocol()!=Some(ALPN)||!pinned(stream.get_ref().1.peer_certificates(),&policy.pin){return Err("peer protocol or certificate pin mismatch");}
            // The mutually authenticated client confirms its peer pin before
            // the server opens the fixed local target.
            let mut ready=[0u8;4];
            timeout(HANDSHAKE,stream.read_exact(&mut ready)).await.map_err(|_|"peer readiness timeout")?.map_err(|_|"peer readiness failed")?;
            if &ready!=READY{return Err("peer readiness failed");}
            // Target is never touched until address, CA, proof of key possession,
            // validity, purpose and exact leaf fingerprint all pass.
            let dst=timeout(CONNECT,TcpStream::connect(target)).await.map_err(|_|"target timeout")?.map_err(|_|"target unavailable")?;
            timeout(HANDSHAKE,stream.write_all(READY)).await.map_err(|_|"target readiness timeout")?.map_err(|_|"target readiness failed")?;
            c.accepted.fetch_add(1,Ordering::Relaxed);relay(stream,dst,&c).await;
        },
        (Endpoint::Client{remote,..},Transport::Client(tls,name))=>{
            let dst=timeout(CONNECT,TcpStream::connect(remote)).await.map_err(|_|"peer timeout")?.map_err(|_|"peer unavailable")?;
            let mut stream=timeout(HANDSHAKE,tls.connect(name.clone(),dst)).await.map_err(|_|"TLS timeout")?.map_err(|_|"mutual TLS rejected")?;
            if stream.get_ref().1.alpn_protocol()!=Some(ALPN)||!pinned(stream.get_ref().1.peer_certificates(),&policy.pin){return Err("peer protocol or certificate pin mismatch");}
            timeout(HANDSHAKE,async{stream.write_all(READY).await?;let mut ready=[0u8;4];stream.read_exact(&mut ready).await?;if &ready!=READY{return Err(std::io::Error::other("peer not ready"));}Ok::<_,std::io::Error>(())}).await.map_err(|_|"target readiness timeout")?.map_err(|_|"target readiness failed")?;
            c.accepted.fetch_add(1,Ordering::Relaxed);relay(incoming,stream,&c).await;
        },
        _=>return Err("inconsistent tunnel configuration"),
    }
    Ok(())
}
async fn serve(listener:TcpListener,policy:Approved,c:Arc<Counters>,mut stop:oneshot::Receiver<()>)->std::io::Result<()>{
    let mut tasks=JoinSet::new();
    loop{
        tokio::select!{
            _=&mut stop=>{tasks.shutdown().await;return Ok(());},
            incoming=listener.accept()=>{
                let(stream,peer)=incoming?;
                if tasks.len()>=policy.limit{c.denied.fetch_add(1,Ordering::Relaxed);continue;}
                let c=c.clone();let policy=policy.clone();
                tasks.spawn(async move{if run_flow(policy,stream,peer,c.clone()).await.is_err(){c.denied.fetch_add(1,Ordering::Relaxed);}});
            },
            _=tasks.join_next(),if !tasks.is_empty()=>{}
        }
    }
}
pub struct Runtime{
    policy:Option<Approved>,task:Option<JoinHandle<std::io::Result<()>>>,stop:Option<oneshot::Sender<()>>,c:Arc<Counters>,started:Option<i64>,failed:bool,managed:bool,
}
impl Default for Runtime{fn default()->Self{Self{policy:None,task:None,stop:None,c:Arc::new(Counters::default()),started:None,failed:false,managed:false}}}
impl Drop for Runtime{fn drop(&mut self){if let Some(task)=self.task.take(){task.abort();}}}
impl Runtime{
    pub fn from_policy(path:&Path)->Result<Self>{let mut runtime=Self::default();runtime.policy=Some(load(path)?);Ok(runtime)}
    pub fn xray_peer(&self)->Option<Arc<crate::network_policy::PeerOutbound>>{self.policy.as_ref()?.peer.clone()}
    #[cfg(target_os="linux")]
    pub(crate) fn enable_managed_marker(&mut self){self.managed=true;}

    pub fn status(&mut self)->PrivateTunnelStatus{
        if self.task.as_ref().is_some_and(|t|t.is_finished()){self.task.take();self.stop.take();self.started=None;self.failed=true;}
        let (role,listen,fixed_endpoint)=match self.policy.as_ref().map(|p|&p.endpoint){
            Some(Endpoint::Server{listen,target,..})=>(Some("server".into()),Some(*listen),Some(*target)),
            Some(Endpoint::Client{listen,remote,..})=>(Some("client".into()),Some(*listen),Some(*remote)),
            None=>(None,None,None),
        };
        PrivateTunnelStatus{name:self.policy.as_ref().map(|p|p.name.clone()),role,listen,fixed_endpoint,
            phase:if self.policy.is_none(){RuntimePhase::NotConfigured}else if self.task.is_some(){RuntimePhase::Running}else if self.failed{RuntimePhase::Failed}else{RuntimePhase::Stopped},
            started_at:self.started,active_sessions:self.c.active.load(Ordering::Relaxed),accepted_sessions:self.c.accepted.load(Ordering::Relaxed),
            denied_sessions:self.c.denied.load(Ordering::Relaxed),sent_bytes:self.c.sent.load(Ordering::Relaxed),received_bytes:self.c.received.load(Ordering::Relaxed)}
    }
    pub async fn start(&mut self)->Result<PrivateTunnelStatus>{
        self.status();
        if self.task.is_some(){return Err("tunnel already running");}
        let policy=self.policy.clone().ok_or("tunnel is not configured by local operator")?;
        let addr=match &policy.endpoint{Endpoint::Server{listen,..}|Endpoint::Client{listen,..}=>*listen};
        let listener=TcpListener::bind(addr).await.map_err(|_|"approved tunnel listener unavailable")?;
        #[cfg(target_os="linux")]
        if self.managed{
            if crate::managed_network::maintenance(){return Err("managed network maintenance in progress");}
            crate::managed_network::mark_active().map_err(|_|"managed tunnel activity marker unavailable")?;
            if crate::managed_network::maintenance(){
                crate::managed_network::clear_active().map_err(|_|"managed tunnel activity marker unavailable")?;
                return Err("managed network maintenance in progress");
            }
        }
        self.c=Arc::new(Counters::default());self.failed=false;self.started=Some(crate::now());
        let (stop,rx)=oneshot::channel();self.stop=Some(stop);
        self.task=Some(tokio::spawn(serve(listener,policy,self.c.clone(),rx)));
        Ok(self.status())
    }
    pub async fn stop(&mut self)->PrivateTunnelStatus{
        if let Some(stop)=self.stop.take(){let _=stop.send(());}
        if let Some(mut task)=self.task.take(){if timeout(Duration::from_secs(3),&mut task).await.is_err(){task.abort();let _=task.await;}}
        self.started=None;self.failed=false;
        #[cfg(target_os="linux")]
        if self.managed&&crate::managed_network::clear_active().is_err(){self.failed=true;}
        self.status()
    }
    pub async fn action(&mut self,action:connect_hub_domain::RuntimeAction)->Result<PrivateTunnelStatus>{
        use connect_hub_domain::RuntimeAction::*;
        match action{
            Start=>self.start().await,
            Stop=>Ok(self.stop().await),
            Restart=>{self.stop().await;self.start().await},
            Validate=>{if self.policy.is_none(){Err("tunnel is not configured by local operator")}else{Ok(self.status())}},
        }
    }
}
pub async fn cli(path:&Path)->anyhow::Result<()>{
    let mut runtime=Runtime::from_policy(path).map_err(anyhow::Error::msg)?;
    runtime.start().await.map_err(anyhow::Error::msg)?;
    println!("Private mTLS tunnel ready.");
    tokio::select!{
        signal=tokio::signal::ctrl_c()=>signal?,
        result=runtime.task.as_mut().expect("started tunnel")=>{
            result??;anyhow::bail!("tunnel listener stopped");
        }
    }
    runtime.stop().await;
    Ok(())
}

#[cfg(all(test,unix))]
mod tests{
    use super::*;
    use serde_json::json;
    use std::{os::unix::fs::PermissionsExt,process::{Command,Stdio}};
    fn openssl(dir:&Path,args:&[&str]){
        assert!(Command::new("openssl").current_dir(dir).args(args).stdout(Stdio::null()).stderr(Stdio::null()).status().unwrap().success());
    }
    fn issue(dir:&Path,name:&str,server:bool){
        let key=format!("{name}.key");let csr=format!("{name}.csr");let pem=format!("{name}.pem");let ext=format!("{name}.ext");
        openssl(dir,&["req","-new","-newkey","rsa:2048","-nodes","-subj",&format!("/CN={name}.fixture.invalid"),"-keyout",&key,"-out",&csr]);
        std::fs::set_permissions(dir.join(&key),std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::write(dir.join(&ext),if server{"basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:server.fixture.invalid\n"}else{"basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n"}).unwrap();
        openssl(dir,&["x509","-req","-days","1","-in",&csr,"-CA","ca.pem","-CAkey","ca.key","-CAcreateserial","-extfile",&ext,"-out",&pem]);
    }
    fn pin(dir:&Path,name:&str)->String{hex::encode(Sha256::digest(certs(&dir.join(format!("{name}.pem"))).unwrap()[0].as_ref()))}
    fn policy(dir:&Path,file:&str,identity:&str,remote_pin:&str,endpoint:serde_json::Value)->PathBuf{
        let path=dir.join(file);
        std::fs::write(&path,serde_json::to_vec(&json!({"name":"Fixture tunnel","endpoint":endpoint,"certificate":dir.join(format!("{identity}.pem")),
            "private_key":dir.join(format!("{identity}.key")),"peer_ca":dir.join("ca.pem"),"peer_leaf_sha256":remote_pin,"max_sessions":4})).unwrap()).unwrap();path
    }
    async fn port()->SocketAddr{
        let socket=TcpListener::bind("127.0.0.1:0").await.unwrap();socket.local_addr().unwrap()
    }
    async fn denied(runtime:&mut Runtime,addr:SocketAddr){
        runtime.start().await.unwrap();
        let mut s=TcpStream::connect(addr).await.unwrap();
        let _=s.write_all(b"denied fixture").await;
        let mut b=[0u8;1];
        match timeout(Duration::from_secs(5),s.read(&mut b)).await.expect("denied session must close"){
            Ok(0)|Err(_)=>{},Ok(_)=>panic!("denied tunnel returned application data")
        }
        let status=runtime.stop().await;
        assert_eq!(status.accepted_sessions,0);assert!(status.denied_sessions>=1);
    }
    #[tokio::test]
    async fn fixed_mtls_tunnel_accepts_only_paired_peers_and_stops_live_traffic(){
        let dir=tempfile::tempdir().unwrap();let dir=dir.path();
        openssl(dir,&["req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=Disposable Tunnel CA","-addext","basicConstraints=critical,CA:TRUE","-addext","keyUsage=critical,keyCertSign,cRLSign","-keyout","ca.key","-out","ca.pem"]);
        issue(dir,"server",true);issue(dir,"client",false);issue(dir,"wrong",false);
        let target=TcpListener::bind("127.0.0.1:0").await.unwrap();let dst=target.local_addr().unwrap();
        let contacts=Arc::new(AtomicUsize::new(0));let count=contacts.clone();
        let echo=tokio::spawn(async move{let mut streams=JoinSet::new();loop{tokio::select!{
            accepted=target.accept()=>{let(mut s,_)=accepted.unwrap();count.fetch_add(1,Ordering::SeqCst);streams.spawn(async move{let(mut r,mut w)=s.split();let _=tokio::io::copy(&mut r,&mut w).await;});},
            _=streams.join_next(),if !streams.is_empty()=>{}
        }}});
        let server_addr=port().await;let mut client_addr=port().await;while client_addr==server_addr{client_addr=port().await;}
        let server_path=policy(dir,"server.json","server",&pin(dir,"client"),json!({"role":"server","listen":server_addr,"peer_ip":"127.0.0.1","target":dst}));
        let mut server=Runtime::from_policy(&server_path).unwrap();server.start().await.unwrap();
        let endpoint=|name:&str|json!({"role":"client","listen":client_addr,"remote":server_addr,"server_name":name});
        let server_pin=pin(dir,"server");
        for (identity,peer_pin,name) in [("wrong",server_pin.clone(),"server.fixture.invalid"),("client","0".repeat(64),"server.fixture.invalid"),("client",server_pin.clone(),"wrong.fixture.invalid")]{
            let path=policy(dir,"client.json",identity,&peer_pin,endpoint(name));
            let mut client=Runtime::from_policy(&path).unwrap();denied(&mut client,client_addr).await;
        }
        assert_eq!(contacts.load(Ordering::SeqCst),0,"unauthorized TLS session contacted target");
        let path=policy(dir,"client.json","client",&server_pin,endpoint("server.fixture.invalid"));
        let mut client=Runtime::from_policy(&path).unwrap();client.start().await.unwrap();
        let mut stream=TcpStream::connect(client_addr).await.unwrap();
        let payload=b"private tunnel fixture";
        stream.write_all(payload).await.unwrap();let mut result=vec![0;payload.len()];
        timeout(Duration::from_secs(5),stream.read_exact(&mut result)).await.unwrap().unwrap();assert_eq!(result,payload);
        let stats=timeout(Duration::from_secs(2),async{
            loop{let stats=server.status();if stats.sent_bytes>=payload.len() as u64&&stats.received_bytes>=payload.len() as u64{break stats;}
                tokio::time::sleep(Duration::from_millis(10)).await;}
        }).await.unwrap();
        assert_eq!(stats.active_sessions,1);assert_eq!(stats.accepted_sessions,1);
        assert!(stats.sent_bytes>=payload.len() as u64&&stats.received_bytes>=payload.len() as u64);
        assert_eq!(contacts.load(Ordering::SeqCst),1);
        server.stop().await;
        let mut byte=[0u8;1];
        match timeout(Duration::from_secs(5),stream.read(&mut byte)).await.expect("stop must close live session"){Ok(0)|Err(_)=>{},Ok(_)=>panic!("stopped session remained open")}
        assert_eq!(client.stop().await.phase,RuntimePhase::Stopped);
        assert!(TcpStream::connect(client_addr).await.is_err());
        let bad=policy(dir,"bad.json","server",&pin(dir,"client"),json!({"role":"server","listen":server_addr,"peer_ip":"127.0.0.1","target":"192.0.2.1:12345"}));
        assert!(Runtime::from_policy(&bad).is_err());
        echo.abort();
    }
}
