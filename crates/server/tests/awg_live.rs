//! Actual Rust awgtun CLI traffic tests, exclusively in isolated Linux namespaces.
#![cfg(target_os="linux")]
use axum::{Router,body::{Body,to_bytes},http::{Request,StatusCode,header}};
use base64::{Engine as _,engine::general_purpose::STANDARD};
use connect_hub_domain::{AwgCredentials,AwgPeerStats,AwgProfile,Client,Connection,RuntimePhase,RuntimeStatus};
use connect_hub_server::{auth,data,http,awg::AwgOptions};
use serde_json::{Value,json};
use std::{net::SocketAddr,os::fd::OwnedFd,path::{Path,PathBuf},process::Stdio,time::Duration};
use tokio::{io::{AsyncBufReadExt,AsyncReadExt,AsyncWriteExt,BufStream},net::{TcpListener,TcpStream,UdpSocket,UnixStream},process::{Child,Command},time::{sleep,timeout}};
use tower::ServiceExt;
const ORIGIN:&str="http://127.0.0.1:8080";
const PASSWORD:&str="awg-disposable-test-password";
async fn call(app:&Router,method:&str,path:&str,cookie:Option<&str>,origin:Option<&str>,body:Option<Value>)->axum::response::Response{
    let mut b=Request::builder().method(method).uri(path);
    if let Some(c)=cookie{b=b.header(header::COOKIE,c);}
    if let Some(o)=origin{b=b.header(header::ORIGIN,o);}
    let body=if let Some(v)=body{b=b.header(header::CONTENT_TYPE,"application/json");Body::from(v.to_string())}else{Body::empty()};
    app.clone().oneshot(b.body(body).unwrap()).await.unwrap()
}
async fn parse<T:serde::de::DeserializeOwned>(resp:axum::response::Response)->T{
    let status=resp.status();let body=to_bytes(resp.into_body(),1024*1024).await.unwrap();
    if status!=StatusCode::OK&&status!=StatusCode::CREATED{
        let error=serde_json::from_slice::<connect_hub_domain::ErrorBody>(&body).ok().map(|e|e.error).unwrap_or_default();
        panic!("request failed: {status} {error}");
    }
    serde_json::from_slice(&body).unwrap()
}
async fn post<T:serde::de::DeserializeOwned>(app:&Router,path:&str,cookie:&str,body:Value)->T{parse(call(app,"POST",path,Some(cookie),Some(ORIGIN),Some(body)).await).await}
async fn login(app:&Router)->String{
    let response=call(app,"POST","/api/v1/auth/login",None,Some(ORIGIN),Some(json!({"username":"admin","password":PASSWORD}))).await;
    assert_eq!(response.status(),StatusCode::OK);
    response.headers()[header::SET_COOKIE].to_str().unwrap().split(';').next().unwrap().to_owned()
}
async fn fixture(options:Option<AwgOptions>)->(tempfile::TempDir,Router,String){
    let temp=tempfile::tempdir().unwrap();
    let db=data::open(&temp.path().join("db.sqlite")).await.unwrap();
    auth::create_admin(&db,"admin",PASSWORD.into()).await.unwrap();
    let app=http::router(http::AppState::with_awg(db,ORIGIN.into(),None,None,false,None,None,options).await.unwrap(),None);
    let cookie=login(&app).await;
    (temp,app,cookie)
}
async fn records(app:&Router,cookie:&str,port:u16)->(Connection,Vec<Client>){
    let settings:Value=post(app,"/api/v1/runtime/awg/settings",cookie,json!({})).await;
    let r:Connection=post(app,"/api/v1/connections",cookie,json!({"name":"AWG","protocol":"amneziawg","listen":"0.0.0.0","port":port,"enabled":true,"settings":settings})).await;
    let mut peers=vec![];
    for (index,enabled) in [(2,true),(3,true),(4,false)]{
        let keys:AwgCredentials=post(app,"/api/v1/runtime/awg/credentials",cookie,json!({})).await;
        let c:Client=post(app,&format!("/api/v1/connections/{}/clients",r.id),cookie,json!({"name":format!("peer{index}"),"enabled":enabled,"credentials":{"private_key":keys.private_key,"public_key":keys.public_key,"preshared_key":keys.preshared_key,"address":format!("10.77.0.{index}"),"keepalive":"15-25"}})).await;
        peers.push(c);
    }
    (r,peers)
}
async fn profile(app:&Router,cookie:&str,r:&Connection,c:&Client)->AwgProfile{
    post(app,&format!("/api/v1/connections/{}/clients/{}/awg-profile",r.id,c.id),cookie,json!({"server_host":"198.18.0.1"})).await
}
#[tokio::test]
async fn authenticated_awg_api_without_engine(){
    let (_temp,app,cookie)=fixture(None).await;
    assert_eq!(call(&app,"POST","/api/v1/runtime/awg/settings",None,Some(ORIGIN),Some(json!({}))).await.status(),StatusCode::UNAUTHORIZED);
    assert_eq!(call(&app,"POST","/api/v1/runtime/awg/credentials",Some(&cookie),Some("http://bad.test"),Some(json!({}))).await.status(),StatusCode::FORBIDDEN);
    let status:RuntimeStatus=parse(call(&app,"GET","/api/v1/runtime/awg",Some(&cookie),None,None).await).await;
    assert_eq!(status.phase,RuntimePhase::NotConfigured);
    let (r,peers)=records(&app,&cookie,51820).await;
    let p=profile(&app,&cookie,&r,&peers[0]).await;
    assert!(p.config.contains("Endpoint = 198.18.0.1:51820"));assert!(p.config.contains("RandomTrailers = true"));
    let path=format!("/api/v1/connections/{}/clients/{}/awg-profile",r.id,peers[2].id);
    assert_eq!(call(&app,"POST",&path,Some(&cookie),Some(ORIGIN),Some(json!({"server_host":"198.18.0.1"}))).await.status(),StatusCode::BAD_REQUEST);
    assert_eq!(call(&app,"POST","/api/v1/runtime/awg",Some(&cookie),Some(ORIGIN),Some(json!("start"))).await.status(),StatusCode::CONFLICT);
}
async fn peer_ip(ip:&Path,args:&[&str]){
    let o=Command::new(ip).args(["netns","exec","awg-peer"]).arg(ip).args(args).output().await.unwrap();
    assert!(o.status.success(),"fixture ip command failed: {}",String::from_utf8_lossy(&o.stderr));
}
// Convert the exported, independently rendered .conf to the core's UAPI.
// This is test-only; the production adapter does not invoke awg or wg-quick.
fn client_request(profile:&str,wrong:bool)->(String,String,String){
    let mut out="set=1\n".to_owned();let mut address=String::new();let mut route=String::new();
    let mut in_peer=false;
    for line in profile.lines(){
        if line=="[Peer]"{in_peer=true;continue;}
        let Some((name,value))=line.split_once(" = ")else{continue;};
        let key=match name{
            "Address"=>{address=value.into();continue;},
            "MTU"|"DNS"=>continue,
            "PrivateKey"=>"private_key","PublicKey"=>"public_key","PresharedKey"=>"preshared_key",
            "Endpoint"=>"endpoint","AllowedIPs"=>{route=value.into(); "allowed_ip"},
            "PersistentKeepalive"=>"persistent_keepalive_interval",
            "Jc"=>"jc","Jmin"=>"jmin","Jmax"=>"jmax","S1"=>"s1","S2"=>"s2","S3"=>"s3","S4"=>"s4",
            "H1"=>"h1","H2"=>"h2","H3"=>"h3","H4"=>"h4","I1"=>"i1","I2"=>"i2","I3"=>"i3","I4"=>"i4","I5"=>"i5",
            "HeaderProtectionKey"=>"header_protection_key","ContentPaddingAddition"=>"content_padding_addition",
            "RekeyAfterTime"=>"rekey_after_time","RekeyTimeout"=>"rekey_timeout","RejectAfterTime"=>"reject_after_time",
            "KeepaliveTimeout"=>"keepalive_timeout","MaxHandshakeAttempts"=>"max_handshake_attempts","RandomTrailers"=>"random_trailers",
            _=>panic!("unsupported profile field {name}"),
        };
        let encoded=if matches!(key,"private_key"|"public_key"|"preshared_key"|"header_protection_key"){
            if key=="private_key"&&wrong{hex::encode([42;32])}else{hex::encode(STANDARD.decode(value).unwrap())}
        }else{value.to_owned()};
        if key=="public_key"{assert!(in_peer);}
        out.push_str(&format!("{key}={encoded}\n"));
    }
    out.push('\n');(out,address,route)
}
struct PeerProcess{child:Child,_control:BufStream<UnixStream>}
impl PeerProcess{
    async fn start(ip:&Path,binary:&Path,p:&AwgProfile,wrong:bool)->Self{
        let (request,address,route)=client_request(&p.config,wrong);
        let (parent,child)=std::os::unix::net::UnixStream::pair().unwrap();
        parent.set_nonblocking(true).unwrap();let control=BufStream::new(UnixStream::from_std(parent).unwrap());
        let fd:OwnedFd=child.into();
        let child=Command::new(ip).args(["netns","exec","awg-peer"]).arg(binary).args(["--foreground","--threads","1","--disable-drop-privileges","--disable-connected-udp","--uapi-fd","0","ch-awgc"])
            .stdin(Stdio::from(fd)).stdout(Stdio::null()).stderr(Stdio::inherit()).kill_on_drop(true).spawn().unwrap();
        let mut p=Self{child,_control:control};
        timeout(Duration::from_secs(8),async{
            p._control.write_all(request.as_bytes()).await.unwrap();p._control.flush().await.unwrap();
            let mut answer=String::new();p._control.read_line(&mut answer).await.unwrap();assert_eq!(answer,"errno=0\n");
            let mut blank=String::new();p._control.read_line(&mut blank).await.unwrap();assert_eq!(blank,"\n");
        }).await.expect("client UAPI deadline");
        peer_ip(ip,&["link","set","dev","ch-awgc","mtu","1280"]).await;
        peer_ip(ip,&["address","add",&address,"dev","ch-awgc"]).await;
        peer_ip(ip,&["link","set","dev","ch-awgc","up"]).await;
        peer_ip(ip,&["route","add",&route,"dev","ch-awgc"]).await;
        p
    }
    async fn stop(&mut self){self.child.kill().await.unwrap();}
}
#[tokio::test]
#[ignore="subprocess probe, invoked only by real_awg_tunnel"]
async fn awg_peer_probe(){
    let port=std::env::var("AWG_TEST_ECHO_PORT").expect("fixture port").parse::<u16>().unwrap();
    let should_pass=std::env::var("AWG_TEST_EXPECT").unwrap()=="yes";
    let target=SocketAddr::from(([10,77,0,1],port));
    let tcp=timeout(Duration::from_secs(if should_pass{12}else{3}),async{
        let mut s=TcpStream::connect(target).await?;
        s.write_all(b"awg-tcp-fixture").await?;let mut echo=[0;15];s.read_exact(&mut echo).await?;
        Ok::<bool,std::io::Error>(&echo==b"awg-tcp-fixture")
    }).await;
    assert_eq!(matches!(tcp,Ok(Ok(true))),should_pass,"real AWG TCP transit");
    if should_pass{
        let u=UdpSocket::bind("0.0.0.0:0").await.unwrap();
        u.connect(target).await.unwrap();u.send(b"awg-udp-fixture").await.unwrap();
        let mut echo=[0;64];let n=timeout(Duration::from_secs(5),u.recv(&mut echo)).await.unwrap().unwrap();
        assert_eq!(&echo[..n],b"awg-udp-fixture");
    }
}
async fn probe(ip:&Path,port:u16,expect:bool){
    let bin=std::env::current_exe().unwrap();
    let o=Command::new(ip).args(["netns","exec","awg-peer","env",&format!("AWG_TEST_ECHO_PORT={port}"),if expect{"AWG_TEST_EXPECT=yes"}else{"AWG_TEST_EXPECT=no"}]).arg(bin)
        .args(["--ignored","--exact","awg_peer_probe","--nocapture"]).output().await.unwrap();
    assert!(o.status.success(),"peer probe failed: {} {}",String::from_utf8_lossy(&o.stdout),String::from_utf8_lossy(&o.stderr));
}
#[tokio::test]
#[ignore="requires checksum-verified awgtun and disposable Linux namespaces"]
async fn real_awg_tunnel(){
    let binary=PathBuf::from(std::env::var("CONNECT_HUB_AWG_TEST_BINARY").unwrap());
    let ip=PathBuf::from(std::env::var("CONNECT_HUB_AWG_IP_BINARY").unwrap());
    assert_ne!(std::fs::read_link("/proc/self/ns/net").unwrap(),std::fs::read_link("/proc/1/ns/net").unwrap());
    let (_temp,app,cookie)=fixture(Some(AwgOptions{binary:binary.clone(),ip_binary:ip.clone()})).await;
    let port=std::net::UdpSocket::bind("0.0.0.0:0").unwrap().local_addr().unwrap().port();
    let (record,peers)=records(&app,&cookie,port).await;
    let status:RuntimeStatus=post(&app,"/api/v1/runtime/awg",&cookie,json!("validate")).await;
    assert_eq!(status.phase,RuntimePhase::Stopped);
    let status:RuntimeStatus=post(&app,"/api/v1/runtime/awg",&cookie,json!("start")).await;
    assert_eq!(status.phase,RuntimePhase::Running);
    let tcp=TcpListener::bind("10.77.0.1:0").await.unwrap();let echo_port=tcp.local_addr().unwrap().port();
    let udp=UdpSocket::bind(("10.77.0.1",echo_port)).await.unwrap();
    let tcp_task=tokio::spawn(async move{loop{let (mut s,_)=tcp.accept().await.unwrap();tokio::spawn(async move{let (mut r,mut w)=s.split();let _=tokio::io::copy(&mut r,&mut w).await;});}});
    let udp_task=tokio::spawn(async move{let mut buf=[0;1024];loop{let (n,from)=udp.recv_from(&mut buf).await.unwrap();udp.send_to(&buf[..n],from).await.unwrap();}});
    for peer in &peers[..2]{
        let p=profile(&app,&cookie,&record,peer).await;
        let mut client=PeerProcess::start(&ip,&binary,&p,false).await;
        probe(&ip,echo_port,true).await;
        client.stop().await;
    }
    let p=profile(&app,&cookie,&record,&peers[0]).await;
    let mut bad=PeerProcess::start(&ip,&binary,&p,true).await;
    probe(&ip,echo_port,false).await;bad.stop().await;
    // Disabled configured identity is omitted from the server's actual readback.
    let stats:Vec<AwgPeerStats>=parse(call(&app,"GET","/api/v1/runtime/awg/peers",Some(&cookie),None,None).await).await;
    assert_eq!(stats.len(),2);assert!(stats.iter().all(|p|p.upload_bytes>0&&p.download_bytes>0));
    assert!(!stats.iter().any(|p|p.client_id==peers[2].id));
    let path=format!("/api/v1/connections/{}/clients/{}",record.id,peers[0].id);
    assert_eq!(call(&app,"DELETE",&path,Some(&cookie),Some(ORIGIN),None).await.status(),StatusCode::CONFLICT);
    tcp_task.abort();udp_task.abort();
    let status:RuntimeStatus=post(&app,"/api/v1/runtime/awg",&cookie,json!("restart")).await;
    assert_eq!(status.phase,RuntimePhase::Running);
    let status:RuntimeStatus=post(&app,"/api/v1/runtime/awg",&cookie,json!("stop")).await;
    assert_eq!(status.phase,RuntimePhase::Stopped);
    let o=Command::new(&ip).args(["link","show","dev","ch-awg0"]).output().await.unwrap();
    assert!(!o.status.success(),"transient TUN remained after stop");
    assert!(std::net::UdpSocket::bind(("0.0.0.0",port)).is_ok());
    sleep(Duration::from_millis(10)).await;
}
