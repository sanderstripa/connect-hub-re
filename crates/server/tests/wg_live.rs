//! Standard WireGuard Rust server and independent Linux kernel peer traffic tests, exclusively in isolated Linux namespaces.
#![cfg(target_os="linux")]
use axum::{Router,body::{Body,to_bytes},http::{Request,StatusCode,header}};
use connect_hub_domain::{AwgCredentials,AwgPeerStats,AwgProfile,Client,Connection,RuntimePhase,RuntimeStatus};
use connect_hub_server::{auth,data,http,awg::AwgOptions};
use serde_json::{Value,json};
use std::{net::SocketAddr,path::{Path,PathBuf},time::Duration};
use tokio::{io::{AsyncReadExt,AsyncWriteExt},net::{TcpListener,TcpStream,UdpSocket},process::Command,time::{sleep,timeout}};
use tower::ServiceExt;
const ORIGIN:&str="http://127.0.0.1:8080";
const PASSWORD:&str="wg-disposable-test-password";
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
    let app=http::router(http::AppState::with_networks(db,ORIGIN.into(),None,None,false,None,None,None,None,options,None).await.unwrap(),None);
    let cookie=login(&app).await;
    (temp,app,cookie)
}
async fn records(app:&Router,cookie:&str,port:u16)->(Connection,Vec<Client>){
    let settings:Value=post(app,"/api/v1/runtime/wg/settings",cookie,json!({})).await;
    let r:Connection=post(app,"/api/v1/connections",cookie,json!({"name":"WireGuard","protocol":"wireguard","listen":"0.0.0.0","port":port,"enabled":true,"settings":settings})).await;
    let mut peers=vec![];
    for (index,enabled) in [(2,true),(3,true),(4,false)]{
        let keys:AwgCredentials=post(app,"/api/v1/runtime/wg/credentials",cookie,json!({})).await;
        let c:Client=post(app,&format!("/api/v1/connections/{}/clients",r.id),cookie,json!({"name":format!("peer{index}"),"enabled":enabled,"credentials":{"private_key":keys.private_key,"public_key":keys.public_key,"preshared_key":keys.preshared_key,"address":format!("10.78.0.{index}"),"keepalive":"25"}})).await;
        peers.push(c);
    }
    (r,peers)
}
async fn profile(app:&Router,cookie:&str,r:&Connection,c:&Client)->AwgProfile{
    post(app,&format!("/api/v1/connections/{}/clients/{}/wg-profile",r.id,c.id),cookie,json!({"server_host":"198.18.0.1"})).await
}
#[tokio::test]
async fn authenticated_wg_api_without_engine(){
    let (_temp,app,cookie)=fixture(None).await;
    assert_eq!(call(&app,"POST","/api/v1/runtime/wg/settings",None,Some(ORIGIN),Some(json!({}))).await.status(),StatusCode::UNAUTHORIZED);
    assert_eq!(call(&app,"POST","/api/v1/runtime/wg/credentials",Some(&cookie),Some("http://bad.test"),Some(json!({}))).await.status(),StatusCode::FORBIDDEN);
    let status:RuntimeStatus=parse(call(&app,"GET","/api/v1/runtime/wg",Some(&cookie),None,None).await).await;
    assert_eq!(status.phase,RuntimePhase::NotConfigured);
    let (r,peers)=records(&app,&cookie,51820).await;
    let p=profile(&app,&cookie,&r,&peers[0]).await;
    assert!(p.config.contains("Endpoint = 198.18.0.1:51820"));assert!(!p.config.contains("RandomTrailers")&&!p.config.contains("H1 ="));
    let path=format!("/api/v1/connections/{}/clients/{}/wg-profile",r.id,peers[2].id);
    assert_eq!(call(&app,"POST",&path,Some(&cookie),Some(ORIGIN),Some(json!({"server_host":"198.18.0.1"}))).await.status(),StatusCode::BAD_REQUEST);
    let p=format!("/api/v1/connections/{}/clients/{}/wg-parameters",r.id,peers[0].id);
    let request=json!({"server_host":"198.18.0.1"});
    assert_eq!(call(&app,"POST",&p,None,Some(ORIGIN),Some(request.clone())).await.status(),StatusCode::UNAUTHORIZED);
    assert_eq!(call(&app,"POST",&p,Some(&cookie),Some("http://bad.test"),Some(request.clone())).await.status(),StatusCode::FORBIDDEN);
    let fragment:AwgProfile=post(&app,&p,&cookie,request).await;
    assert!(!fragment.config.contains("PrivateKey")&&fragment.config.contains("PresharedKey"));

    assert_eq!(call(&app,"POST","/api/v1/runtime/wg",Some(&cookie),Some(ORIGIN),Some(json!("start"))).await.status(),StatusCode::CONFLICT);
}
async fn peer_ip(ip:&Path,args:&[&str]){
    let o=Command::new(ip).args(["netns","exec","wg-peer"]).arg(ip).args(args).output().await.unwrap();
    assert!(o.status.success(),"fixture ip command failed: {}",String::from_utf8_lossy(&o.stderr));
}

async fn kernel_peer(ip:&Path,wg:&Path,p:&AwgProfile,wrong:bool){
    use std::process::Stdio;
    let mut address=String::new();let mut route=String::new();let mut config=String::new();
    for line in p.config.lines(){
        if let Some(v)=line.strip_prefix("Address = "){address=v.into();continue;}
        if line.starts_with("MTU = ")||line.starts_with("DNS = "){continue;}
        if let Some(v)=line.strip_prefix("AllowedIPs = "){route=v.into();}
        if wrong&&line.starts_with("PrivateKey = "){
            use base64::{Engine as _,engine::general_purpose::STANDARD};
            config.push_str(&format!("PrivateKey = {}\n",STANDARD.encode([42u8;32])));
        }else{config.push_str(line);config.push('\n');}
    }
    peer_ip(ip,&["link","add","ch-wgc","type","wireguard"]).await;
    // Feed the reference tool directly through stdin, so fixture private keys
    // are never copied to files or process arguments across namespaces.
    let mut child=Command::new(ip).args(["netns","exec","wg-peer"]).arg(wg).args(["setconf","ch-wgc","/dev/stdin"])
        .stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::piped()).kill_on_drop(true).spawn().unwrap();
    let mut input=child.stdin.take().unwrap();input.write_all(config.as_bytes()).await.unwrap();drop(input);
    let output=timeout(Duration::from_secs(8),child.wait_with_output()).await.unwrap().unwrap();
    let mut diagnostic=String::from_utf8_lossy(&output.stderr).into_owned();
    for line in config.lines(){
        if let Some((name,value))=line.split_once(" = "){
            if matches!(name,"PrivateKey"|"PublicKey"|"PresharedKey"){diagnostic=diagnostic.replace(value,"[fixture key]");}
        }
    }
    assert!(output.status.success(),"reference kernel WireGuard config failed: {}",diagnostic.trim());
    peer_ip(ip,&["link","set","dev","ch-wgc","mtu","1280"]).await;
    peer_ip(ip,&["address","add",&address,"dev","ch-wgc"]).await;
    peer_ip(ip,&["link","set","dev","ch-wgc","up"]).await;
    peer_ip(ip,&["route","add",&route,"dev","ch-wgc"]).await;
}
#[tokio::test]
#[ignore="subprocess probe, invoked only by real_wg_tunnel"]
async fn wg_peer_probe(){
    let port=std::env::var("WG_TEST_ECHO_PORT").expect("fixture port").parse::<u16>().unwrap();
    let should_pass=std::env::var("WG_TEST_EXPECT").unwrap()=="yes";
    let target=SocketAddr::from(([10,78,0,1],port));
    let tcp=timeout(Duration::from_secs(if should_pass{12}else{3}),async{
        let mut s=TcpStream::connect(target).await?;
        s.write_all(b"wg-tcp-fixture").await?;let mut echo=[0;14];s.read_exact(&mut echo).await?;
        Ok::<bool,std::io::Error>(&echo==b"wg-tcp-fixture")
    }).await;
    assert_eq!(matches!(tcp,Ok(Ok(true))),should_pass,"real WireGuard TCP transit");
    if should_pass{
        let u=UdpSocket::bind("0.0.0.0:0").await.unwrap();
        u.connect(target).await.unwrap();u.send(b"wg-udp-fixture").await.unwrap();
        let mut echo=[0;64];let n=timeout(Duration::from_secs(5),u.recv(&mut echo)).await.unwrap().unwrap();
        assert_eq!(&echo[..n],b"wg-udp-fixture");
    }
}
async fn probe(ip:&Path,port:u16,expect:bool){
    let bin=std::env::current_exe().unwrap();
    let o=Command::new(ip).args(["netns","exec","wg-peer","env",&format!("WG_TEST_ECHO_PORT={port}"),if expect{"WG_TEST_EXPECT=yes"}else{"WG_TEST_EXPECT=no"}]).arg(bin)
        .args(["--ignored","--exact","wg_peer_probe","--nocapture"]).output().await.unwrap();
    assert!(o.status.success(),"peer probe failed: {} {}",String::from_utf8_lossy(&o.stdout),String::from_utf8_lossy(&o.stderr));
}
#[tokio::test]
#[ignore="requires checksum-verified awgtun and disposable Linux namespaces"]
async fn real_wg_tunnel(){
    let binary=PathBuf::from(std::env::var("CONNECT_HUB_WG_TEST_BINARY").unwrap());
    let ip=PathBuf::from(std::env::var("CONNECT_HUB_WG_IP_BINARY").unwrap());
    assert_ne!(std::fs::read_link("/proc/self/ns/net").unwrap(),std::fs::read_link("/proc/1/ns/net").unwrap());
    let wg=PathBuf::from(std::env::var("CONNECT_HUB_WG_REFERENCE_BINARY").unwrap());
    let (_temp,app,cookie)=fixture(Some(AwgOptions{binary:binary.clone(),ip_binary:ip.clone()})).await;
    let port=std::net::UdpSocket::bind("0.0.0.0:0").unwrap().local_addr().unwrap().port();
    let (record,peers)=records(&app,&cookie,port).await;
    // The independent standard WireGuard tool creates this key on the
    // fixture peer side. The panel only receives the public key and address.
    let output=Command::new(&wg).arg("genkey").output().await.unwrap();
    assert!(output.status.success());
    let private=zeroize::Zeroizing::new(String::from_utf8(output.stdout).unwrap().trim().to_owned());
    let mut child=Command::new(&wg).arg("pubkey").stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::null()).spawn().unwrap();
    let mut input=child.stdin.take().unwrap();
    input.write_all(private.as_bytes()).await.unwrap();input.write_all(b"\n").await.unwrap();drop(input);
    let output=timeout(Duration::from_secs(8),child.wait_with_output()).await.unwrap().unwrap();
    assert!(output.status.success());
    let public=String::from_utf8(output.stdout).unwrap().trim().to_owned();
    let enrolled:Client=post(&app,&format!("/api/v1/connections/{}/clients",record.id),&cookie,
        json!({"name":"Public key only","enabled":true,"credentials":{"public_key":public,"address":"10.78.0.5","keepalive":"25"}})).await;
    assert!(enrolled.config.credentials.get("private_key").is_none());
    assert!(enrolled.config.credentials.get("preshared_key").is_none());
    let enrollment_path=format!("/api/v1/connections/{}/clients/{}",record.id,enrolled.id);
    let saved:Client=parse(call(&app,"GET",&enrollment_path,Some(&cookie),None,None).await).await;
    assert!(saved.config.credentials.get("private_key").is_none());
    let req=json!({"server_host":"198.18.0.1"});
    assert_eq!(call(&app,"POST",&format!("{enrollment_path}/wg-profile"),Some(&cookie),Some(ORIGIN),Some(req.clone())).await.status(),StatusCode::BAD_REQUEST);
    let fragment:AwgProfile=post(&app,&format!("{enrollment_path}/wg-parameters"),&cookie,req).await;
    assert!(!fragment.config.contains("PrivateKey")&&!fragment.config.contains("PresharedKey")&&!fragment.config.contains(private.as_str()));
    let device=AwgProfile{config:fragment.config.replacen("[Interface]\n",&format!("[Interface]\nPrivateKey = {}\n",private.as_str()),1)};
    let status:RuntimeStatus=post(&app,"/api/v1/runtime/wg",&cookie,json!("validate")).await;
    assert_eq!(status.phase,RuntimePhase::Stopped);
    let status:RuntimeStatus=post(&app,"/api/v1/runtime/wg",&cookie,json!("start")).await;
    assert_eq!(status.phase,RuntimePhase::Running);
    let tcp=TcpListener::bind("10.78.0.1:0").await.unwrap();let echo_port=tcp.local_addr().unwrap().port();
    let udp=UdpSocket::bind(("10.78.0.1",echo_port)).await.unwrap();
    let tcp_task=tokio::spawn(async move{loop{let (mut s,_)=tcp.accept().await.unwrap();tokio::spawn(async move{let (mut r,mut w)=s.split();let _=tokio::io::copy(&mut r,&mut w).await;});}});
    let udp_task=tokio::spawn(async move{let mut buf=[0;1024];loop{let (n,from)=udp.recv_from(&mut buf).await.unwrap();udp.send_to(&buf[..n],from).await.unwrap();}});
    for peer in &peers[..2]{
        let p=profile(&app,&cookie,&record,peer).await;
        kernel_peer(&ip,&wg,&p,false).await;
        probe(&ip,echo_port,true).await;
        peer_ip(&ip,&["link","delete","ch-wgc"]).await;
    }
    println!("Standard WireGuard: existing PSK peers carried TCP and UDP; testing device-enrolled peer without PSK");
    kernel_peer(&ip,&wg,&device,false).await;
    probe(&ip,echo_port,true).await;
    peer_ip(&ip,&["link","delete","ch-wgc"]).await;
    println!("Standard WireGuard: independent device public-key enrollment without stored private key or PSK carried real TCP and UDP");
    let p=profile(&app,&cookie,&record,&peers[0]).await;
    kernel_peer(&ip,&wg,&p,true).await;
    probe(&ip,echo_port,false).await;peer_ip(&ip,&["link","delete","ch-wgc"]).await;
    // Disabled configured identity is omitted from the server's actual readback.
    let stats:Vec<AwgPeerStats>=parse(call(&app,"GET","/api/v1/runtime/wg/peers",Some(&cookie),None,None).await).await;
    assert_eq!(stats.len(),3);assert!(stats.iter().all(|p|p.upload_bytes>0&&p.download_bytes>0));
    assert!(stats.iter().any(|p|p.client_id==enrolled.id));
    assert!(!stats.iter().any(|p|p.client_id==peers[2].id));
    let path=format!("/api/v1/connections/{}/clients/{}",record.id,peers[0].id);
    assert_eq!(call(&app,"DELETE",&path,Some(&cookie),Some(ORIGIN),None).await.status(),StatusCode::CONFLICT);
    tcp_task.abort();udp_task.abort();
    let status:RuntimeStatus=post(&app,"/api/v1/runtime/wg",&cookie,json!("restart")).await;
    assert_eq!(status.phase,RuntimePhase::Running);
    let status:RuntimeStatus=post(&app,"/api/v1/runtime/wg",&cookie,json!("stop")).await;
    assert_eq!(status.phase,RuntimePhase::Stopped);
    let o=Command::new(&ip).args(["link","show","dev","ch-wg0"]).output().await.unwrap();
    assert!(!o.status.success(),"transient TUN remained after stop");
    assert!(std::net::UdpSocket::bind(("0.0.0.0",port)).is_ok());
    sleep(Duration::from_millis(10)).await;
}
