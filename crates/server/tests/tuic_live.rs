//! Real checksum-pinned TUIC server/client and disposable TLS fixtures.
//! Execute only in an isolated loopback-only network namespace.
use axum::{Router,body::{Body,to_bytes},http::{Request,StatusCode,header}};
use connect_hub_domain::{Client,Connection,RuntimePhase,RuntimeStatus,TuicCredentials,TuicProfile,TuicUserStats};
use connect_hub_server::{auth,data,http,tuic::TuicOptions};
use serde_json::{Value,json};
use std::{net::SocketAddr,path::{Path,PathBuf},process::Stdio,time::Duration};
use tokio::{io::{AsyncReadExt,AsyncWriteExt},net::{TcpListener,TcpStream,UdpSocket},process::{Child,Command},time::{sleep,timeout}};
use tower::ServiceExt;
const ORIGIN:&str="http://127.0.0.1:8080";
const PASSWORD:&str="tuic-disposable-test-password";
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
fn free_tcp()->u16{std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()}
fn free_udp()->u16{std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()}
fn openssl(dir:&Path,args:&[&str]){
    let out=std::process::Command::new("openssl").args(args).current_dir(dir).output().unwrap();
    assert!(out.status.success(),"disposable TLS fixture creation failed: {}",String::from_utf8_lossy(&out.stderr));
}
fn tls_fixture(dir:&Path)->(PathBuf,PathBuf,PathBuf){
    openssl(dir,&["req","-x509","-newkey","rsa:2048","-nodes","-days","2","-keyout","ca.key","-out","ca.pem","-subj","/CN=TUIC Test CA","-addext","basicConstraints=critical,CA:TRUE","-addext","keyUsage=critical,keyCertSign,cRLSign"]);
    openssl(dir,&["req","-new","-newkey","rsa:2048","-nodes","-keyout","server.key","-out","server.csr","-subj","/CN=tuic.test"]);
    std::fs::write(dir.join("server.ext"),"basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:tuic.test\n").unwrap();
    openssl(dir,&["x509","-req","-in","server.csr","-CA","ca.pem","-CAkey","ca.key","-CAcreateserial","-days","2","-out","server.pem","-extfile","server.ext"]);
    #[cfg(unix)]{use std::os::unix::fs::PermissionsExt;std::fs::set_permissions(dir.join("server.key"),std::fs::Permissions::from_mode(0o600)).unwrap();}
    (dir.join("ca.pem"),dir.join("server.pem"),dir.join("server.key"))
}
async fn echo_tcp()->(SocketAddr,tokio::task::JoinHandle<()>){
    let socket=TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr=socket.local_addr().unwrap();
    let task=tokio::spawn(async move{loop{
        let (mut stream,_)=socket.accept().await.unwrap();
        tokio::spawn(async move{let (mut r,mut w)=stream.split();let _=tokio::io::copy(&mut r,&mut w).await;});
    }});
    (addr,task)
}
async fn echo_udp()->(SocketAddr,tokio::task::JoinHandle<()>){
    let socket=UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr=socket.local_addr().unwrap();
    let task=tokio::spawn(async move{let mut buf=[0;2048];loop{
        let (n,peer)=socket.recv_from(&mut buf).await.unwrap();socket.send_to(&buf[..n],peer).await.unwrap();
    }});
    (addr,task)
}
async fn socks_request(port:u16,command:u8,target:SocketAddr)->std::io::Result<(TcpStream,SocketAddr)>{
    let mut stream=TcpStream::connect(("127.0.0.1",port)).await?;
    stream.write_all(&[5,1,0]).await?;
    let mut auth=[0;2];stream.read_exact(&mut auth).await?;
    if auth!=[5,0]{return Err(std::io::Error::other("SOCKS authentication rejected"));}
    let SocketAddr::V4(target)=target else{return Err(std::io::Error::other("fixture needs IPv4"));};
    let mut request=vec![5,command,0,1];request.extend(target.ip().octets());request.extend(target.port().to_be_bytes());stream.write_all(&request).await?;
    let mut hdr=[0;4];stream.read_exact(&mut hdr).await?;
    if hdr[0]!=5||hdr[1]!=0{return Err(std::io::Error::other("SOCKS request rejected"));}
    let ip=match hdr[3]{
        1=>{let mut b=[0;4];stream.read_exact(&mut b).await?;std::net::IpAddr::from(b)},
        4=>{let mut b=[0;16];stream.read_exact(&mut b).await?;std::net::IpAddr::from(b)},
        _=>return Err(std::io::Error::other("non-IP SOCKS fixture binding"))
    };
    let p=stream.read_u16().await?;
    let ip=if ip.is_unspecified(){"127.0.0.1".parse().unwrap()}else{ip};
    Ok((stream,SocketAddr::new(ip,p)))
}
const PROOF:&[u8]=b"connect-hub-tuic-proof";
async fn tcp(port:u16,target:SocketAddr)->bool{
    timeout(Duration::from_secs(8),async{
        let (mut stream,_)=socks_request(port,1,target).await.ok()?;
        stream.write_all(PROOF).await.ok()?;let mut reply=vec![0;PROOF.len()];stream.read_exact(&mut reply).await.ok()?;
        Some(reply==PROOF)
    }).await.ok().flatten().unwrap_or(false)
}
async fn udp(port:u16,target:SocketAddr)->bool{
    timeout(Duration::from_secs(8),async{
        let (_control,relay)=socks_request(port,3,"0.0.0.0:0".parse().unwrap()).await.ok()?;
        let socket=UdpSocket::bind("127.0.0.1:0").await.ok()?;
        let SocketAddr::V4(target)=target else{return None};
        let mut frame=vec![0,0,0,1];frame.extend(target.ip().octets());frame.extend(target.port().to_be_bytes());frame.extend(PROOF);
        socket.send_to(&frame,relay).await.ok()?;
        let mut reply=[0;2048];let (n,_)=socket.recv_from(&mut reply).await.ok()?;
        Some(n>=10&&reply[0..4]==[0,0,0,1]&&reply[10..n]==*PROOF)
    }).await.ok().flatten().unwrap_or(false)
}
async fn start_client(bin:&Path,dir:&Path,name:&str,config:&Value,port:u16)->Child{
    let path=dir.join(format!("{name}.json"));
    let mut opts=std::fs::OpenOptions::new();opts.write(true).create_new(true);
    #[cfg(unix)]{use std::os::unix::fs::OpenOptionsExt;opts.mode(0o600);}
    let mut file=opts.open(&path).unwrap();serde_json::to_writer(&mut file,config).unwrap();drop(file);
    let mut child=Command::new(bin).arg("-c").arg(path).current_dir(dir).env_remove("TUIC_CONFIG_FORMAT")
        .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).kill_on_drop(true).spawn().unwrap();
    for _ in 0..100{
        assert!(child.try_wait().unwrap().is_none(),"TUIC test client exited before local SOCKS readiness");
        if TcpStream::connect(("127.0.0.1",port)).await.is_ok(){return child;}
        sleep(Duration::from_millis(100)).await;
    }
    panic!("TUIC test client SOCKS listener not ready");
}
async fn stats(app:&Router,cookie:&str)->Vec<TuicUserStats>{parse(call(app,"GET","/api/v1/runtime/tuic/users",Some(cookie),None,None).await).await}
#[tokio::test]
async fn authenticated_tuic_endpoints_without_external_engine(){
    let dir=tempfile::tempdir().unwrap();
    let db=data::open(&dir.path().join("db.sqlite")).await.unwrap();auth::create_admin(&db,"admin",PASSWORD.into()).await.unwrap();
    let app=http::router(http::AppState::new(db,ORIGIN.into()).await.unwrap(),None);
    assert_eq!(call(&app,"GET","/api/v1/runtime/tuic",None,None,None).await.status(),StatusCode::UNAUTHORIZED);
    let cookie=login(&app).await;
    assert_eq!(call(&app,"POST","/api/v1/runtime/tuic/credentials",Some(&cookie),Some("https://invalid.test"),None).await.status(),StatusCode::FORBIDDEN);
    let response=call(&app,"POST","/api/v1/runtime/tuic/credentials",Some(&cookie),Some(ORIGIN),None).await;
    assert_eq!(response.headers()[header::CACHE_CONTROL],"no-store");
    let keys:TuicCredentials=parse(response).await;assert_eq!(keys.uuid.len(),36);assert_eq!(keys.password.len(),64);
    let status:RuntimeStatus=parse(call(&app,"GET","/api/v1/runtime/tuic",Some(&cookie),None,None).await).await;
    assert_eq!(status.phase,RuntimePhase::NotConfigured);
}
#[tokio::test]
#[ignore="requires trusted checksum-verified TUIC binaries and isolated network"]
async fn real_tuic_tcp_udp_tls_auth_stats_and_lifecycle(){
    let server_bin=PathBuf::from(std::env::var("CONNECT_HUB_TUIC_SERVER_TEST_BINARY").unwrap());
    let client_bin=PathBuf::from(std::env::var("CONNECT_HUB_TUIC_CLIENT_TEST_BINARY").unwrap());
    let dir=tempfile::tempdir().unwrap();
    let (ca,certificate,private_key)=tls_fixture(dir.path());
    let db=data::open(&dir.path().join("db.sqlite")).await.unwrap();auth::create_admin(&db,"admin",PASSWORD.into()).await.unwrap();
    let options=TuicOptions{binary:server_bin,certificate,private_key,allow_local_destinations:true,managed:None};
    let app=http::router(http::AppState::with_tuic(db,ORIGIN.into(),None,None,false,None,Some(options)).await.unwrap(),None);
    let cookie=login(&app).await;
    let port=free_udp();
    let connection:Connection=post(&app,"/api/v1/connections",&cookie,json!({"name":"TUIC","protocol":"tuic","listen":"127.0.0.1","port":port,"enabled":true,"settings":{"sni":"tuic.test","congestion_control":"cubic","max_idle_time":5,"alpn":["h3"],"authentication_timeout":3}})).await;
    let path=format!("/api/v1/connections/{}/clients",connection.id);
    let mut users=Vec::new();
    for name in ["native","quic","disabled"]{
        let creds:TuicCredentials=post(&app,"/api/v1/runtime/tuic/credentials",&cookie,Value::Null).await;
        let c:Client=post(&app,&path,&cookie,json!({"name":name,"enabled":name!="disabled","credentials":creds})).await;
        users.push(c);
    }
    let status:RuntimeStatus=post(&app,"/api/v1/runtime/tuic",&cookie,json!("validate")).await;assert_eq!(status.phase,RuntimePhase::Stopped);
    let status:RuntimeStatus=post(&app,"/api/v1/runtime/tuic",&cookie,json!("start")).await;assert_eq!(status.phase,RuntimePhase::Running);
    assert!(UdpSocket::bind(("127.0.0.2",port)).await.is_ok(),"TUIC unexpectedly opened another loopback IP");
    let rows=stats(&app,&cookie).await;assert_eq!(rows.len(),2);
    let (tcp_target,tcp_task)=echo_tcp().await;
    let (udp_target,udp_task)=echo_udp().await;
    let mut clients=Vec::new();let mut template=None;
    for (user,mode) in users[..2].iter().zip(["native","quic"]){
        let socks=free_tcp();
        let profile:TuicProfile=post(&app,&format!("{path}/{}/tuic-profile",user.id),&cookie,json!({"server_host":"127.0.0.1","local_port":socks,"udp_relay_mode":mode})).await;
        assert!(profile.link.starts_with("tuic://")&&profile.link.contains("allow_insecure=0")&&profile.link.contains(&format!("udp_relay_mode={mode}")));
        let mut config=profile.config;
        // The only fixture-specific trust setting: our disposable private CA.
        config["tls"]["certificates"]=json!([ca]);config["tls"]["disable_native_certs"]=json!(true);
        let child=start_client(&client_bin,dir.path(),mode,&config,socks).await;
        assert!(tcp(socks,tcp_target).await,"TUIC TCP proof failed for {mode}");
        assert!(udp(socks,udp_target).await,"TUIC UDP proof failed for {mode}");
        clients.push(child);template=Some(config);
    }
    let online=stats(&app,&cookie).await;assert!(online.iter().all(|u|u.active_connections>0),"TUIC active authenticated sessions not observed");
    let template=template.unwrap();
    for name in ["unknown_uuid","wrong_password","disabled","wrong_sni","untrusted_ca"]{
        let socks=free_tcp();let mut config=template.clone();config["local"]["server"]=json!(format!("127.0.0.1:{socks}"));
        // Keep the client lazy so its local SOCKS listener starts before the rejected handshake.
        match name{
            "unknown_uuid"=>config["uuid"]=json!(uuid::Uuid::new_v4().to_string()),
            "wrong_password"=>config["password"]=json!("incorrect-fixture-password"),
            "disabled"=>{config["uuid"]=users[2].config.credentials["uuid"].clone();config["password"]=users[2].config.credentials["password"].clone();},
            "wrong_sni"=>config["tls"]["sni"]=json!("wrong.test"),
            "untrusted_ca"=>{config["tls"]["certificates"]=json!([]);config["tls"]["disable_native_certs"]=json!(false);},
            _=>unreachable!()
        }
        let mut child=start_client(&client_bin,dir.path(),name,&config,socks).await;
        assert!(!tcp(socks,tcp_target).await,"TUIC accepted {name}");let _=child.kill().await;
    }
    for mut c in clients{c.kill().await.unwrap();}
    // Engine accounts bytes on sampler tick or connection close.
    let deadline=tokio::time::Instant::now()+Duration::from_secs(35);
    loop{
        let rows=stats(&app,&cookie).await;
        if rows.len()==2&&rows.iter().all(|r|r.upload_bytes>0&&r.download_bytes>0){break;}
        assert!(tokio::time::Instant::now()<deadline,"TUIC real traffic counters did not settle on both accounts");
        sleep(Duration::from_millis(200)).await;
    }
    assert_eq!(call(&app,"DELETE",&format!("{path}/{}",users[0].id),Some(&cookie),Some(ORIGIN),None).await.status(),StatusCode::CONFLICT);
    let status:RuntimeStatus=post(&app,"/api/v1/runtime/tuic",&cookie,json!("restart")).await;assert_eq!(status.phase,RuntimePhase::Running);
    let status:RuntimeStatus=post(&app,"/api/v1/runtime/tuic",&cookie,json!("stop")).await;assert_eq!(status.phase,RuntimePhase::Stopped);
    assert!(UdpSocket::bind(("127.0.0.1",port)).await.is_ok());
    tcp_task.abort();udp_task.abort();
}
