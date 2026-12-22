//! Real checksum-pinned Hysteria2 server/client and disposable TLS fixtures.
//! Execute only in an isolated loopback-only network namespace.
use axum::{Router,body::{Body,to_bytes},http::{Request,StatusCode,header}};
use connect_hub_domain::{Client,Connection,RuntimePhase,RuntimeStatus,Hy2Credentials,Hy2Profile,Hy2UserStats};
use connect_hub_server::{auth,data,http,hy2::Hy2Options};
use serde_json::{Value,json};
use std::{net::SocketAddr,path::{Path,PathBuf},process::Stdio,time::Duration};
use tokio::{io::{AsyncReadExt,AsyncWriteExt},net::{TcpListener,TcpStream,UdpSocket},process::{Child,Command},time::{sleep,timeout}};
use tower::ServiceExt;
const ORIGIN:&str="http://127.0.0.1:8080";
const PASSWORD:&str="hy2-disposable-test-password";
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
    openssl(dir,&["req","-x509","-newkey","rsa:2048","-nodes","-days","2","-keyout","ca.key","-out","ca.pem","-subj","/CN=Hysteria2 Test CA","-addext","basicConstraints=critical,CA:TRUE","-addext","keyUsage=critical,keyCertSign,cRLSign"]);
    openssl(dir,&["req","-new","-newkey","rsa:2048","-nodes","-keyout","server.key","-out","server.csr","-subj","/CN=hy2.test"]);
    std::fs::write(dir.join("server.ext"),"basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:hy2.test\n").unwrap();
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
const PROOF:&[u8]=b"connect-hub-hy2-proof";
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
async fn start_client(bin:&Path,dir:&Path,name:&str,config:&Value,port:u16)->Option<Child>{
    let path=dir.join(format!("{name}.json"));
    let mut opts=std::fs::OpenOptions::new();opts.write(true).create_new(true);
    #[cfg(unix)]{use std::os::unix::fs::OpenOptionsExt;opts.mode(0o600);}
    let mut file=opts.open(&path).unwrap();serde_json::to_writer(&mut file,config).unwrap();drop(file);
    let mut child=Command::new(bin).arg("client").arg("-c").arg(path).current_dir(dir)
        .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).kill_on_drop(true).spawn().unwrap();
    for _ in 0..100{
        if child.try_wait().unwrap().is_some(){return None;}
        if TcpStream::connect(("127.0.0.1",port)).await.is_ok(){return Some(child);}
        sleep(Duration::from_millis(100)).await;
    }
    None
}
async fn stats(app:&Router,cookie:&str)->Vec<Hy2UserStats>{parse(call(app,"GET","/api/v1/runtime/hy2/users",Some(cookie),None,None).await).await}
#[tokio::test]
async fn authenticated_hy2_endpoints_without_external_engine(){
    let dir=tempfile::tempdir().unwrap();
    let db=data::open(&dir.path().join("db.sqlite")).await.unwrap();auth::create_admin(&db,"admin",PASSWORD.into()).await.unwrap();
    let app=http::router(http::AppState::new(db,ORIGIN.into()).await.unwrap(),None);
    assert_eq!(call(&app,"GET","/api/v1/runtime/hy2",None,None,None).await.status(),StatusCode::UNAUTHORIZED);
    let cookie=login(&app).await;
    assert_eq!(call(&app,"POST","/api/v1/runtime/hy2/credentials",Some(&cookie),Some("https://invalid.test"),None).await.status(),StatusCode::FORBIDDEN);
    let response=call(&app,"POST","/api/v1/runtime/hy2/credentials",Some(&cookie),Some(ORIGIN),None).await;
    assert_eq!(response.headers()[header::CACHE_CONTROL],"no-store");
    let keys:Hy2Credentials=parse(response).await;assert_eq!(keys.auth.len(),64);
    let status:RuntimeStatus=parse(call(&app,"GET","/api/v1/runtime/hy2",Some(&cookie),None,None).await).await;
    assert_eq!(status.phase,RuntimePhase::NotConfigured);
}
#[tokio::test]
#[ignore="requires trusted checksum-verified Shoes and Hysteria reference client in isolated network"]
async fn real_hy2_tcp_udp_tls_auth_stats_and_lifecycle(){
    let server_bin=PathBuf::from(std::env::var("CONNECT_HUB_HY2_SERVER_TEST_BINARY").unwrap());
    let client_bin=PathBuf::from(std::env::var("CONNECT_HUB_HY2_REFERENCE_TEST_BINARY").unwrap());
    let dir=tempfile::tempdir().unwrap();
    let (ca,certificate,private_key)=tls_fixture(dir.path());
    let (tcp_target,tcp_task)=echo_tcp().await;
    let (udp_target,udp_task)=echo_udp().await;
    let (blocked,blocked_task)=echo_tcp().await;
    let db=data::open(&dir.path().join("db.sqlite")).await.unwrap();auth::create_admin(&db,"admin",PASSWORD.into()).await.unwrap();
    let options=Hy2Options{binary:server_bin,certificate,private_key,local_targets:vec![tcp_target,udp_target],managed:None};
    let app=http::router(http::AppState::with_hy2(db,ORIGIN.into(),None,None,false,None,None,None,Some(options)).await.unwrap(),None);
    let cookie=login(&app).await;
    let mut ports=Vec::new();let mut users=Vec::new();let mut paths=Vec::new();
    for name in ["first","second"]{
        let port=loop{let p=free_udp();if !ports.contains(&p)&&p!=tcp_target.port()&&p!=udp_target.port(){break p;}};
        ports.push(port);
        let connection:Connection=post(&app,"/api/v1/connections",&cookie,json!({"name":name,"protocol":"hysteria2","listen":"127.0.0.1","port":port,"enabled":true,"settings":{"sni":"hy2.test","udp_enabled":true,"max_connections":32}})).await;
        let path=format!("/api/v1/connections/{}/clients",connection.id);
        let creds:Hy2Credentials=post(&app,"/api/v1/runtime/hy2/credentials",&cookie,Value::Null).await;
        let c:Client=post(&app,&path,&cookie,json!({"name":name,"enabled":true,"credentials":creds})).await;
        paths.push(path);users.push(c);
    }
    let creds:Hy2Credentials=post(&app,"/api/v1/runtime/hy2/credentials",&cookie,Value::Null).await;
    let extra:Client=post(&app,&paths[0],&cookie,json!({"name":"extra","enabled":true,"credentials":creds})).await;
    let response=call(&app,"POST","/api/v1/runtime/hy2",Some(&cookie),Some(ORIGIN),Some(json!("validate"))).await;
    assert_eq!(response.status(),StatusCode::CONFLICT);
    assert!(call(&app,"DELETE",&format!("{}/{}",paths[0],extra.id),Some(&cookie),Some(ORIGIN),None).await.status().is_success());
    let status:RuntimeStatus=post(&app,"/api/v1/runtime/hy2",&cookie,json!("validate")).await;assert_eq!(status.phase,RuntimePhase::Stopped);
    let status:RuntimeStatus=post(&app,"/api/v1/runtime/hy2",&cookie,json!("start")).await;assert_eq!(status.phase,RuntimePhase::Running);assert_eq!(status.active_connections,2);
    assert_eq!(stats(&app,&cookie).await.len(),2);
    let mut clients=Vec::new();let mut configs=Vec::new();
    for i in 0..2{
        assert!(UdpSocket::bind(("127.0.0.2",ports[i])).await.is_ok());
        let socks=free_tcp();
        let profile:Hy2Profile=post(&app,&format!("{}/{}/hy2-profile",paths[i],users[i].id),&cookie,json!({"server_host":"127.0.0.1","local_port":socks})).await;
        assert!(profile.link.starts_with("hysteria2://")&&profile.link.contains("insecure=0"));
        let mut config=profile.config;
        assert_eq!(config["tls"]["insecure"],false);
        config["tls"]["ca"]=json!(ca);
        let child=start_client(&client_bin,dir.path(),&format!("accepted-{i}"),&config,socks).await.expect("reference client failed TLS/authentication");
        assert!(tcp(socks,tcp_target).await,"Hysteria2 TCP proof failed");
        assert!(udp(socks,udp_target).await,"Hysteria2 UDP proof failed");
        assert!(!tcp(socks,blocked).await,"Hysteria2 ACL permitted an unspecified destination");
        clients.push(child);configs.push(config);
    }
    for name in ["cross_listener","wrong_token","wrong_sni","untrusted_ca"]{
        let socks=free_tcp();let mut config=configs[0].clone();config["socks5"]["listen"]=json!(format!("127.0.0.1:{socks}"));
        match name{
            "cross_listener"=>config["auth"]=configs[1]["auth"].clone(),
            "wrong_token"=>config["auth"]=json!("incorrect-fixture-token"),
            "wrong_sni"=>config["tls"]["sni"]=json!("wrong.test"),
            "untrusted_ca"=>{config["tls"].as_object_mut().unwrap().remove("ca");},
            _=>unreachable!()
        }
        if let Some(mut child)=start_client(&client_bin,dir.path(),name,&config,socks).await{
            assert!(!tcp(socks,tcp_target).await,"Hysteria2 accepted {name}");let _=child.kill().await;
        }
    }
    for mut c in clients{c.kill().await.unwrap();}
    let deadline=tokio::time::Instant::now()+Duration::from_secs(30);
    loop{
        let rows=stats(&app,&cookie).await;
        if rows.len()==2&&rows.iter().all(|r|r.upload_bytes>0&&r.download_bytes>0)&&users.iter().all(|u|rows.iter().any(|r|r.client_id==u.id)){break;}
        assert!(tokio::time::Instant::now()<deadline,"Hysteria2 traffic counters not observed for both listeners");
        sleep(Duration::from_millis(200)).await;
    }
    assert_eq!(call(&app,"DELETE",&format!("{}/{}",paths[0],users[0].id),Some(&cookie),Some(ORIGIN),None).await.status(),StatusCode::CONFLICT);
    let status:RuntimeStatus=post(&app,"/api/v1/runtime/hy2",&cookie,json!("restart")).await;assert_eq!(status.phase,RuntimePhase::Running);
    let status:RuntimeStatus=post(&app,"/api/v1/runtime/hy2",&cookie,json!("stop")).await;assert_eq!(status.phase,RuntimePhase::Stopped);
    for port in ports{assert!(UdpSocket::bind(("127.0.0.1",port)).await.is_ok());}
    tcp_task.abort();udp_task.abort();blocked_task.abort();
}
