//! Native Rust fixed-destination TCP/UDP forwarding. No transparent interception,
//! DNS resolution, arbitrary destination requests, or public listening.
use connect_hub_domain::{Connection,Client,ForwardStats,Protocol,RuntimeAction,RuntimePhase,RuntimeStatus};
use serde::Deserialize;
use sqlx::SqlitePool;
use std::{collections::{HashMap,HashSet},net::{SocketAddr,Ipv4Addr},sync::{Arc,atomic::{AtomicU64,AtomicUsize,Ordering}},time::Duration};
use tokio::{io::{AsyncRead,AsyncReadExt,AsyncWrite,AsyncWriteExt},net::{TcpListener,TcpStream,UdpSocket},sync::{mpsc,oneshot},task::{JoinHandle,JoinSet},time::{Instant,timeout,sleep_until}};
type Result<T>=std::result::Result<T,String>;
const MAX_LISTENERS:usize=8;
const MAX_TARGETS:usize=16;
const MAX_FLOWS:usize=32;
const MAX_DATAGRAM:usize=65507;
const UDP_IDLE:Duration=Duration::from_secs(15);
const TCP_DURATION:Duration=Duration::from_secs(120);
#[derive(Clone)]
pub struct ForwardOptions{pub local_targets:Vec<SocketAddr>}
#[derive(Clone,Copy,Deserialize)]
enum Network{
    #[serde(rename="tcp")]Tcp,
    #[serde(rename="udp")]Udp,
    #[serde(rename="tcp,udp")]Both,
}
impl Network{
    fn tcp(self)->bool{matches!(self,Self::Tcp|Self::Both)}
    fn udp(self)->bool{matches!(self,Self::Udp|Self::Both)}
}
fn default_flows()->usize{16}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings{
    address:Ipv4Addr,
    port:u16,
    network:Network,
    #[serde(default="default_flows")]max_flows:usize,
}
struct Candidate{
    id:String,name:String,listen:SocketAddr,target:SocketAddr,settings:Settings,
}
fn local(a:SocketAddr)->bool{a.is_ipv4()&&a.ip().is_loopback()&&a.port()!=0}
fn candidates(rows:&[(Connection,Vec<Client>)],o:&ForwardOptions)->Result<Vec<Candidate>>{
    let mut targets=HashSet::new();
    if o.local_targets.is_empty()||o.local_targets.len()>MAX_TARGETS||o.local_targets.iter().any(|a|!local(*a)||!targets.insert(*a)){return Err("forwarding requires 1–16 distinct operator-approved IPv4 loopback targets".into());}
    let mut result=vec![];
    for (r,clients) in rows.iter().filter(|(r,_)|r.config.enabled&&r.config.protocol==Protocol::DokodemoDoor){
        if result.len()>=MAX_LISTENERS{return Err("forwarding listener limit exceeded".into());}
        let listen=SocketAddr::new(r.config.listen,r.config.port);
        if !local(listen){return Err("fixed forwarding requires an IPv4 loopback listener".into());}
        if !clients.is_empty(){return Err("fixed forwarding has no client authentication; remove client records before enabling".into());}
        let config:Settings=serde_json::from_value(r.config.settings.clone()).map_err(|_|"invalid or unsupported fixed forwarding settings")?;
        if !(1..=MAX_FLOWS).contains(&config.max_flows){return Err("forwarding flow limit must be 1–32".into());}
        let target=SocketAddr::from((config.address,config.port));
        if !targets.contains(&target){return Err("forwarding destination is not in the operator allowlist".into());}
        if rows.iter().any(|(other,_)|other.config.enabled&&other.config.port==target.port()){return Err("forwarding target conflicts with an enabled listener port".into());}
        if rows.iter().any(|(other,_)|other.id!=r.id&&other.config.enabled&&other.config.port==listen.port()){return Err("forwarding listener port conflicts with another connection".into());}
        result.push(Candidate{id:r.id.clone(),name:r.config.name.clone(),listen,target,settings:config});
    }
    if result.is_empty(){return Err("no enabled fixed forwarding connection".into());}Ok(result)
}
#[derive(Default)]
struct Counters{tcp:AtomicUsize,udp:AtomicUsize,up:AtomicU64,down:AtomicU64}
struct FlowGuard{c:Arc<Counters>,tcp:bool}
impl FlowGuard{
    fn new(c:Arc<Counters>,tcp:bool)->Self{(if tcp{&c.tcp}else{&c.udp}).fetch_add(1,Ordering::Relaxed);Self{c,tcp}}
}
impl Drop for FlowGuard{fn drop(&mut self){(if self.tcp{&self.c.tcp}else{&self.c.udp}).fetch_sub(1,Ordering::Relaxed);}}
async fn copy_counted<R:AsyncRead+Unpin,W:AsyncWrite+Unpin>(mut r:R,mut w:W,c:&AtomicU64)->std::io::Result<()>{
    let mut data=[0u8;8192];
    loop{let n=r.read(&mut data).await?;if n==0{w.shutdown().await?;return Ok(());}
        w.write_all(&data[..n]).await?;c.fetch_add(n as u64,Ordering::Relaxed);}
}
async fn tcp_flow(mut client:TcpStream,target:SocketAddr,c:Arc<Counters>){
    let _guard=FlowGuard::new(c.clone(),true);
    let Ok(Ok(mut dst))=timeout(Duration::from_secs(3),TcpStream::connect(target)).await else{return};
    let (cr,cw)=client.split();let (dr,dw)=dst.split();
    let _=timeout(TCP_DURATION,async{tokio::try_join!(copy_counted(cr,dw,&c.up),copy_counted(dr,cw,&c.down))}).await;
}
async fn tcp_loop(socket:TcpListener,target:SocketAddr,limit:usize,c:Arc<Counters>,mut stop:oneshot::Receiver<()>)->std::io::Result<()>{
    let mut flows=JoinSet::new();
    loop{tokio::select!{
        _=&mut stop=>{flows.shutdown().await;return Ok(());},
        result=socket.accept()=>{
            let (stream,_)=result?;
            if flows.len()<limit{flows.spawn(tcp_flow(stream,target,c.clone()));}
        },
        _=flows.join_next(),if !flows.is_empty()=>{}
    }}
}
async fn udp_flow(socket:Arc<UdpSocket>,peer:SocketAddr,target:SocketAddr,mut channel:mpsc::Receiver<Vec<u8>>,c:Arc<Counters>)->std::io::Result<()>{
    let _guard=FlowGuard::new(c.clone(),false);
    let dst=UdpSocket::bind("127.0.0.1:0").await?;dst.connect(target).await?;
    let mut reply=vec![0;65536];let mut deadline=Instant::now()+UDP_IDLE;
    loop{tokio::select!{
        packet=channel.recv()=>match packet{
            Some(data)=>{let n=dst.send(&data).await?;c.up.fetch_add(n as u64,Ordering::Relaxed);deadline=Instant::now()+UDP_IDLE;},
            None=>return Ok(())
        },
        incoming=dst.recv(&mut reply)=>{let n=incoming?;if n<=MAX_DATAGRAM{let sent=socket.send_to(&reply[..n],peer).await?;c.down.fetch_add(sent as u64,Ordering::Relaxed);deadline=Instant::now()+UDP_IDLE;}},
        _=sleep_until(deadline)=>return Ok(()),
    }}
}
async fn udp_loop(socket:UdpSocket,target:SocketAddr,limit:usize,c:Arc<Counters>,mut stop:oneshot::Receiver<()>)->std::io::Result<()>{
    let socket=Arc::new(socket);let mut buf=vec![0;65536];let mut flows=JoinSet::new();
    let mut peers:HashMap<SocketAddr,mpsc::Sender<Vec<u8>>>=HashMap::new();
    loop{tokio::select!{
        _=&mut stop=>{flows.shutdown().await;return Ok(());},
        result=socket.recv_from(&mut buf)=>{
            let (n,peer)=result?;if n>MAX_DATAGRAM{continue;}
            if let Some(tx)=peers.get(&peer){
                if !tx.is_closed(){let _=tx.try_send(buf[..n].to_vec());continue;}
                peers.remove(&peer);
            }
            if flows.len()>=limit{continue;}
            let (tx,rx)=mpsc::channel(4);
            let _=tx.try_send(buf[..n].to_vec());peers.insert(peer,tx);
            let s=socket.clone();let counter=c.clone();
            flows.spawn(async move{let _=udp_flow(s,peer,target,rx,counter).await;peer});
        },
        result=flows.join_next(),if !flows.is_empty()=>{
            if let Some(Ok(peer))=result{
                if peers.get(&peer).is_some_and(|s|s.is_closed()){peers.remove(&peer);}
            }else{peers.retain(|_,s|!s.is_closed());}
        }
    }}
}
struct Prepared{candidate:Candidate,tcp:Option<TcpListener>,udp:Option<UdpSocket>}
impl Prepared{
    async fn bind(candidate:Candidate)->Result<Self>{
        let tcp=if candidate.settings.network.tcp(){Some(TcpListener::bind(candidate.listen).await.map_err(|_|"forwarding TCP listener unavailable")?)}else{None};
        let udp=if candidate.settings.network.udp(){Some(UdpSocket::bind(candidate.listen).await.map_err(|_|"forwarding UDP listener unavailable")?)}else{None};
        Ok(Self{candidate,tcp,udp})
    }
    fn start(self)->Running{
        let c=Arc::new(Counters::default());let mut tasks=vec![];let mut stops=vec![];
        if let Some(tcp)=self.tcp{let (tx,rx)=oneshot::channel();stops.push(tx);tasks.push(tokio::spawn(tcp_loop(tcp,self.candidate.target,self.candidate.settings.max_flows,c.clone(),rx)));}
        if let Some(udp)=self.udp{let (tx,rx)=oneshot::channel();stops.push(tx);tasks.push(tokio::spawn(udp_loop(udp,self.candidate.target,self.candidate.settings.max_flows,c.clone(),rx)));}
        Running{id:self.candidate.id,name:self.candidate.name,c,tasks,stops}
    }
}
struct Running{id:String,name:String,c:Arc<Counters>,tasks:Vec<JoinHandle<std::io::Result<()>>>,stops:Vec<oneshot::Sender<()>>}
impl Drop for Running{fn drop(&mut self){for task in &self.tasks{task.abort();}}}
impl Running{
    fn exited(&self)->bool{self.tasks.iter().any(|t|t.is_finished())}
    fn stats(&self)->ForwardStats{ForwardStats{connection_id:self.id.clone(),display_name:self.name.clone(),active_tcp:self.c.tcp.load(Ordering::Relaxed),active_udp:self.c.udp.load(Ordering::Relaxed),upload_bytes:self.c.up.load(Ordering::Relaxed),download_bytes:self.c.down.load(Ordering::Relaxed)}}
    async fn stop(&mut self){for stop in self.stops.drain(..){let _=stop.send(());}for t in self.tasks.drain(..){let _=t.await;}}
}
pub struct ForwardRuntime{options:Option<ForwardOptions>,active:Vec<Running>,status:RuntimeStatus}
impl ForwardRuntime{
    pub fn new(options:Option<ForwardOptions>)->Self{let phase=if options.is_some(){RuntimePhase::Stopped}else{RuntimePhase::NotConfigured};Self{options,active:vec![],status:RuntimeStatus{phase,active_connections:0,started_at:None,message:None}}}
    fn clear(&mut self,phase:RuntimePhase,message:Option<String>){self.status=RuntimeStatus{phase,active_connections:0,started_at:None,message};}
    pub fn status(&mut self)->RuntimeStatus{
        if self.active.iter().any(Running::exited){self.active.clear();self.clear(RuntimePhase::Failed,Some("forwarding listener task terminated".into()));}self.status.clone()
    }
    pub fn running(&mut self)->bool{self.status().phase==RuntimePhase::Running}
    async fn stop_all(&mut self){for r in &mut self.active{r.stop().await;}self.active.clear();}
    pub fn stats(&mut self)->Result<Vec<ForwardStats>>{self.status();if self.active.is_empty(){return Err("fixed forwarding is not running".into());}Ok(self.active.iter().map(Running::stats).collect())}
    pub async fn action(&mut self,db:&SqlitePool,action:RuntimeAction)->Result<RuntimeStatus>{
        self.status();
        let o=self.options.clone().ok_or("fixed forwarding requires an explicit local target allowlist")?;
        if matches!(action,RuntimeAction::Stop){self.stop_all().await;self.clear(RuntimePhase::Stopped,None);return Ok(self.status());}
        if matches!(action,RuntimeAction::Start)&&self.running(){return Err("fixed forwarding is already running".into());}
        let rows=crate::data::runtime_snapshot(db).await.map_err(|_|"cannot read fixed forwarding records")?;
        let proposed=candidates(&rows,&o)?;
        if matches!(action,RuntimeAction::Validate){let mut s=self.status();s.message=Some("fixed forwarding configuration and destination policy validated; bind occurs on start".into());return Ok(s);}
        self.stop_all().await;self.clear(RuntimePhase::Stopped,None);
        let mut prepared=Vec::new();
        // Bind every socket before spawning a single forwarding task.
        for c in proposed{match Prepared::bind(c).await{
            Ok(p)=>prepared.push(p),Err(e)=>{self.clear(RuntimePhase::Failed,Some(e.clone()));return Err(e);}
        }}
        self.active=prepared.into_iter().map(Prepared::start).collect();
        self.status=RuntimeStatus{phase:RuntimePhase::Running,active_connections:self.active.len(),started_at:Some(crate::now()),message:Some("local fixed TCP/UDP forwarding listeners bound; no client authentication".into())};Ok(self.status())
    }
}
