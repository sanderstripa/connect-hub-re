//! Native Rust fixed forwarding API, real loopback TCP and UDP.

use axum::{Router,body::{Body,to_bytes},http::{Request,StatusCode,header}};
use connect_hub_domain::{Client,Connection,RuntimePhase,RuntimeStatus,ForwardStats,LocalNetworkSnapshot,NetworkEngine};
use connect_hub_server::{auth,data,http,forward::ForwardOptions};
use serde_json::{Value,json};
use std::{net::SocketAddr,time::Duration};
use tokio::{io::{AsyncReadExt,AsyncWriteExt},net::{TcpListener,TcpStream,UdpSocket},time::{sleep,timeout}};
use tower::ServiceExt;
const ORIGIN:&str="http://127.0.0.1:8080";
const PASSWORD:&str="forward-disposable-test-password";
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
async fn echo()->(SocketAddr,tokio::task::JoinHandle<()>,tokio::task::JoinHandle<()>){
    let tcp=TcpListener::bind("127.0.0.1:0").await.unwrap();let addr=tcp.local_addr().unwrap();
    let udp=UdpSocket::bind(addr).await.unwrap();
    let a=tokio::spawn(async move{loop{let (mut s,_)=tcp.accept().await.unwrap();tokio::spawn(async move{let (mut r,mut w)=s.split();let _=tokio::io::copy(&mut r,&mut w).await;});}});
    let b=tokio::spawn(async move{let mut buf=[0;1024];loop{let (n,peer)=udp.recv_from(&mut buf).await.unwrap();udp.send_to(&buf[..n],peer).await.unwrap();}});
    (addr,a,b)
}
async fn tcp_proof(port:u16){
    timeout(Duration::from_secs(3),async{
        let mut s=TcpStream::connect(("127.0.0.1",port)).await.unwrap();
        s.write_all(b"native-tcp").await.unwrap();let mut reply=[0;10];s.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply,b"native-tcp");s.shutdown().await.unwrap();let mut end=Vec::new();s.read_to_end(&mut end).await.unwrap();assert!(end.is_empty());
    }).await.unwrap();
}
async fn udp_proof(port:u16){
    let a=UdpSocket::bind("127.0.0.1:0").await.unwrap();let b=UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for (socket,proof) in [(&a,b"first-udp".as_slice()),(&b,b"second-udp".as_slice()),(&a,b"again".as_slice())]{
        socket.send_to(proof,("127.0.0.1",port)).await.unwrap();
        let mut reply=[0;64];let (n,src)=timeout(Duration::from_secs(3),socket.recv_from(&mut reply)).await.unwrap().unwrap();
        assert_eq!(src.port(),port);assert_eq!(&reply[..n],proof);
    }
}
#[tokio::test]
async fn real_fixed_forwarding_with_policy_and_lifecycle(){
    let (target,tcp_task,udp_task)=echo().await;
    let dir=tempfile::tempdir().unwrap();
    let db=data::open(&dir.path().join("db.sqlite")).await.unwrap();auth::create_admin(&db,"admin",PASSWORD.into()).await.unwrap();
    let options=ForwardOptions{local_targets:vec![target]};
    let app=http::router(http::AppState::with_networks(db,ORIGIN.into(),None,None,false,None,None,None,None,None,Some(options)).await.unwrap(),None);
    assert_eq!(call(&app,"GET","/api/v1/runtime/forward",None,None,None).await.status(),StatusCode::UNAUTHORIZED);
    let cookie=login(&app).await;
    assert_eq!(call(&app,"POST","/api/v1/runtime/forward",Some(&cookie),Some("http://bad.test"),Some(json!("start"))).await.status(),StatusCode::FORBIDDEN);
    let port=loop{
        let s=TcpListener::bind("127.0.0.1:0").await.unwrap();let p=s.local_addr().unwrap().port();
        if UdpSocket::bind(("127.0.0.1",p)).await.is_ok(){break p;}
    };
    let record:Connection=post(&app,"/api/v1/connections",&cookie,json!({"name":"fixed","protocol":"dokodemo-door","listen":"127.0.0.1","port":port,"enabled":true,"settings":{"address":"127.0.0.1","port":target.port(),"network":"tcp,udp","max_flows":4}})).await;
    let bad_port=loop{let socket=TcpListener::bind("127.0.0.1:0").await.unwrap();let p=socket.local_addr().unwrap().port();if p!=port&&p!=target.port(){break p;}};
    let bad:Connection=post(&app,"/api/v1/connections",&cookie,json!({"name":"bad","protocol":"dokodemo-door","listen":"127.0.0.1","port":bad_port,"enabled":true,"settings":{"address":"127.0.0.2","port":target.port(),"network":"tcp"}})).await;
    let path=format!("/api/v1/connections/{}",bad.id);
    assert_eq!(call(&app,"POST","/api/v1/runtime/forward",Some(&cookie),Some(ORIGIN),Some(json!("validate"))).await.status(),StatusCode::CONFLICT);
    assert!(call(&app,"DELETE",&path,Some(&cookie),Some(ORIGIN),None).await.status().is_success());
    let client:Client=post(&app,&format!("/api/v1/connections/{}/clients",record.id),&cookie,json!({"name":"not authenticated","enabled":false})).await;
    assert_eq!(call(&app,"POST","/api/v1/runtime/forward",Some(&cookie),Some(ORIGIN),Some(json!("validate"))).await.status(),StatusCode::CONFLICT);
    assert!(call(&app,"DELETE",&format!("/api/v1/connections/{}/clients/{}",record.id,client.id),Some(&cookie),Some(ORIGIN),None).await.status().is_success());
    let status:RuntimeStatus=post(&app,"/api/v1/runtime/forward",&cookie,json!("validate")).await;assert_eq!(status.phase,RuntimePhase::Stopped);
    let status:RuntimeStatus=post(&app,"/api/v1/runtime/forward",&cookie,json!("start")).await;assert_eq!(status.phase,RuntimePhase::Running);
    assert!(TcpListener::bind(("127.0.0.2",port)).await.is_ok());
    assert!(UdpSocket::bind(("127.0.0.2",port)).await.is_ok());
    tcp_proof(port).await;udp_proof(port).await;
    let snapshot: LocalNetworkSnapshot = parse(call(
        &app, "GET", "/api/v1/network/local", Some(&cookie), None, None
    ).await).await;
    let forward = snapshot.engines.iter().find(|row| row.engine == NetworkEngine::Forward).unwrap();
    assert_eq!((forward.phase, forward.active_connections), (RuntimePhase::Running, 1));

    let deadline=tokio::time::Instant::now()+Duration::from_secs(3);
    loop{let rows:Vec<ForwardStats>=parse(call(&app,"GET","/api/v1/runtime/forward/stats",Some(&cookie),None,None).await).await;
        assert_eq!(rows.len(),1);assert_eq!(rows[0].connection_id,record.id);
        if rows[0].upload_bytes>=34&&rows[0].download_bytes>=34{break;}
        assert!(tokio::time::Instant::now()<deadline);sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(call(&app,"DELETE",&format!("/api/v1/connections/{}",record.id),Some(&cookie),Some(ORIGIN),None).await.status(),StatusCode::CONFLICT);
    let status:RuntimeStatus=post(&app,"/api/v1/runtime/forward",&cookie,json!("restart")).await;assert_eq!(status.phase,RuntimePhase::Running);
    tcp_proof(port).await;
    let status:RuntimeStatus=post(&app,"/api/v1/runtime/forward",&cookie,json!("stop")).await;assert_eq!(status.phase,RuntimePhase::Stopped);
    assert!(TcpListener::bind(("127.0.0.1",port)).await.is_ok());
    assert!(UdpSocket::bind(("127.0.0.1",port)).await.is_ok());
    let snapshot: LocalNetworkSnapshot = parse(call(
        &app, "GET", "/api/v1/network/local", Some(&cookie), None, None
    ).await).await;
    let forward = snapshot.engines.iter().find(|row| row.engine == NetworkEngine::Forward).unwrap();
    assert_eq!((forward.phase, forward.active_connections), (RuntimePhase::Stopped, 0));
    tcp_task.abort();udp_task.abort();
}
