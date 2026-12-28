//! Exercises the real pinned core in a disposable network namespace.
use axum::{Router,body::{Body,to_bytes},http::{Request,StatusCode,header}};
use connect_hub_domain::{Client,Connection,RuntimePhase,RuntimeStatus,SudokuKeys,SudokuProfile,SudokuStats,SudokuDeviceKey};
use connect_hub_server::{auth,data,http};
use serde_json::{Value,json};
use std::{net::SocketAddr,path::{Path,PathBuf},process::Stdio,time::Duration};
use tokio::{io::{AsyncReadExt,AsyncWriteExt},net::{TcpListener,TcpStream,UdpSocket},process::{Child,Command},time::{sleep,timeout}};
use tower::ServiceExt;
const ORIGIN:&str="http://127.0.0.1:8080";
const PASSWORD:&str="sudoku-fixture-password";
async fn call(app:&Router,method:&str,path:&str,cookie:Option<&str>,origin:Option<&str>,body:Option<Value>)->axum::response::Response{
    let mut b=Request::builder().method(method).uri(path);
    if let Some(cookie)=cookie{b=b.header(header::COOKIE,cookie);}
    if let Some(origin)=origin{b=b.header(header::ORIGIN,origin);}
    let body=if let Some(value)=body{b=b.header(header::CONTENT_TYPE,"application/json");Body::from(value.to_string())}else{Body::empty()};
    app.clone().oneshot(b.body(body).unwrap()).await.unwrap()
}
async fn parse<T:serde::de::DeserializeOwned>(response:axum::response::Response,expected:StatusCode)->T{
    let status=response.status();
    let data=to_bytes(response.into_body(),1024*1024).await.unwrap();
    // Never print private key/profile responses in CI diagnostics.
    assert_eq!(status,expected,"unexpected HTTP response status");
    serde_json::from_slice(&data).unwrap()
}
async fn write(app:&Router,path:&str,cookie:&str,body:Value)->axum::response::Response{
    call(app,"POST",path,Some(cookie),Some(ORIGIN),Some(body)).await
}
async fn login(app:&Router)->String{
    let resp=call(app,"POST","/api/v1/auth/login",None,Some(ORIGIN),Some(json!({"username":"admin","password":PASSWORD}))).await;
    assert_eq!(resp.status(),StatusCode::OK);
    resp.headers()[header::SET_COOKIE].to_str().unwrap().split(';').next().unwrap().to_owned()
}
fn free_port()->u16{std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()}
async fn connect(port:u16)->TcpStream{
    for _ in 0..100{
        if let Ok(stream)=TcpStream::connect(("127.0.0.1",port)).await{return stream;}
        sleep(Duration::from_millis(100)).await;
    }
    panic!("Sudoku client listener did not become available")
}
async fn socks_connect(port:u16,target:SocketAddr)->std::io::Result<TcpStream>{
    let mut stream=connect(port).await;
    stream.write_all(&[5,1,0]).await?;
    let mut reply=[0;2];stream.read_exact(&mut reply).await?;
    if reply!=[5,0]{return Err(std::io::Error::other("SOCKS auth rejected"));}
    let mut request=vec![5,1,0,1,127,0,0,1];request.extend(target.port().to_be_bytes());
    stream.write_all(&request).await?;
    let mut hdr=[0;4];stream.read_exact(&mut hdr).await?;
    if hdr[1]!=0{return Err(std::io::Error::other("SOCKS connect rejected"));}
    match hdr[3]{
        1=>{let mut buf=[0;6];stream.read_exact(&mut buf).await?;},
        4=>{let mut buf=[0;18];stream.read_exact(&mut buf).await?;},
        3=>{let n=stream.read_u8().await? as usize;let mut buf=vec![0;n+2];stream.read_exact(&mut buf).await?;},
        _=>return Err(std::io::Error::other("invalid SOCKS address")),
    }
    Ok(stream)
}
async fn fixture_rules()->(SocketAddr,tokio::task::JoinHandle<()>){
    let listener=TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address=listener.local_addr().unwrap();
    let task=tokio::spawn(async move{
        loop{
            let (mut stream,_)=listener.accept().await.unwrap();
            tokio::spawn(async move{
                let mut req=vec![0;4096];let _=stream.read(&mut req).await;
                let body="DOMAIN-SUFFIX,invalid.test\n";
                let reply=format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len());
                let _=stream.write_all(reply.as_bytes()).await;
            });
        }
    });
    (address,task)
}
async fn echo()->(SocketAddr,tokio::task::JoinHandle<()>){
    let listener=TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address=listener.local_addr().unwrap();
    let task=tokio::spawn(async move{
        loop{
            let (mut stream,_)=listener.accept().await.unwrap();
            tokio::spawn(async move{
                let mut message=[0u8;17];
                if stream.read_exact(&mut message).await.is_ok(){let _=stream.write_all(&message).await;}
            });
        }
    });
    (address,task)
}
async fn run_client(binary:&Path,config:&Value,dir:&tempfile::TempDir,name:&str)->Child{
    let path=dir.path().join(name);
    std::fs::write(&path,serde_json::to_vec(config).unwrap()).unwrap();
    let check=Command::new(binary).arg("-c").arg(&path).arg("-test").output().await.unwrap();
    assert!(check.status.success(),"real Sudoku client configuration rejected");
    Command::new(binary).arg("-c").arg(path).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).kill_on_drop(true).spawn().unwrap()
}
async fn relay(port:u16,target:SocketAddr)->std::io::Result<()>{
    let mut stream=socks_connect(port,target).await?;
    stream.write_all(b"connect-hub-proof").await?;
    let mut message=[0u8;17];stream.read_exact(&mut message).await?;
    if &message!=b"connect-hub-proof"{return Err(std::io::Error::other("echo mismatch"));}
    Ok(())
}
async fn udp_echo()->(SocketAddr,tokio::task::JoinHandle<()>){
    let socket=UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address=socket.local_addr().unwrap();
    let task=tokio::spawn(async move{
        let mut buf=[0u8;2048];
        loop{
            let (n,peer)=socket.recv_from(&mut buf).await.unwrap();
            socket.send_to(&buf[..n],peer).await.unwrap();
        }
    });
    (address,task)
}
async fn relay_udp(port:u16,target:SocketAddr)->std::io::Result<()>{
    let mut control=connect(port).await;
    control.write_all(&[5,1,0]).await?;
    let mut auth=[0u8;2];control.read_exact(&mut auth).await?;
    if auth!=[5,0]{return Err(std::io::Error::other("SOCKS UDP authentication failed"));}
    control.write_all(&[5,3,0,1,0,0,0,0,0,0]).await?;
    let mut header=[0u8;4];control.read_exact(&mut header).await?;
    if header!=[5,0,0,1]{return Err(std::io::Error::other("expected IPv4 SOCKS UDP association"));}
    let mut bound=[0u8;6];control.read_exact(&mut bound).await?;
    let relay_port=u16::from_be_bytes([bound[4],bound[5]]);
    let socket=UdpSocket::bind("127.0.0.1:0").await?;
    socket.connect(("127.0.0.1",relay_port)).await?;
    let mut packet=vec![0,0,0,1,127,0,0,1];
    packet.extend(target.port().to_be_bytes());packet.extend(b"sudoku-udp-proof");
    socket.send(&packet).await?;
    let mut reply=[0u8;2048];let n=socket.recv(&mut reply).await?;
    if n<10||reply[..4]!=[0,0,0,1]||&reply[10..n]!=b"sudoku-udp-proof"{
        return Err(std::io::Error::other("SOCKS UDP reply did not contain the expected payload"));
    }
    drop(control);Ok(())
}
#[tokio::test]
async fn sudoku_routes_are_authorized_even_without_core(){
    let dir=tempfile::tempdir().unwrap();
    let db=data::open(&dir.path().join("test.sqlite")).await.unwrap();
    auth::create_admin(&db,"admin",PASSWORD.into()).await.unwrap();
    let app=http::router(http::AppState::new(db,ORIGIN.into()).await.unwrap(),None);
    for path in ["/api/v1/runtime/sudoku","/api/v1/runtime/sudoku/users"]{
        assert_eq!(call(&app,"GET",path,None,None,None).await.status(),StatusCode::UNAUTHORIZED);
    }
    let cookie=login(&app).await;
    assert_eq!(call(&app,"POST","/api/v1/runtime/sudoku/keys",Some(&cookie),None,None).await.status(),StatusCode::FORBIDDEN);
    assert_eq!(write(&app,"/api/v1/runtime/sudoku/keys",&cookie,json!(null)).await.status(),StatusCode::OK);
    let status:RuntimeStatus=parse(call(&app,"GET","/api/v1/runtime/sudoku",Some(&cookie),None,None).await,StatusCode::OK).await;
    assert_eq!(status.phase,RuntimePhase::NotConfigured);
}
#[tokio::test]
#[ignore="requires verified Sudoku core in isolated network namespace"]
async fn real_sudoku_keys_profiles_whitelist_stats_and_process_lifecycle(){
    timeout(Duration::from_secs(150),async{
        let binary=PathBuf::from(std::env::var_os("CONNECT_HUB_SUDOKU_TEST_BINARY").expect("set verified core"));
        let directory=tempfile::tempdir().unwrap();
        let db=data::open(&directory.path().join("data.sqlite")).await.unwrap();
        auth::create_admin(&db,"admin",PASSWORD.into()).await.unwrap();
        let restricted=http::router(http::AppState::with_engines(db.clone(),ORIGIN.into(),None,Some(binary.clone()),false).await.unwrap(),None);
        let cookie=login(&restricted).await;
        eprintln!("Generating native Rust master and device keys");
        let keys:SudokuKeys=parse(write(&restricted,"/api/v1/runtime/sudoku/keys",&cookie,json!(null)).await,StatusCode::OK).await;
        let server_port=free_port();
        let record:Connection=parse(write(&restricted,"/api/v1/connections",&cookie,json!({"name":"fixture","protocol":"sudoku","listen":"::","port":server_port,"enabled":true,"settings":{"master_public_key":keys.master_public_key,"httpmask":{"mode":"off"}}})).await,StatusCode::CREATED).await;
        let clients_path=format!("/api/v1/connections/{}/clients",record.id);
        let client:Client=parse(write(&restricted,&clients_path,&cookie,json!({"name":"Allowed device","enabled":true,"credentials":{"key":keys.client_private_key,"bandwidth_mbps":[20,20]}})).await,StatusCode::CREATED).await;
        let runtime="/api/v1/runtime/sudoku";
        assert_eq!(write(&restricted,runtime,&cookie,json!("validate")).await.status(),StatusCode::OK);
        assert_eq!(write(&restricted,runtime,&cookie,json!("start")).await.status(),StatusCode::CONFLICT);
        assert!(TcpStream::connect(("127.0.0.1",server_port)).await.is_err());
        drop(restricted);
        let app=http::router(http::AppState::with_engines(db.clone(),ORIGIN.into(),None,Some(binary.clone()),true).await.unwrap(),None);
        let profile_path=format!("{clients_path}/{}/sudoku-profile",client.id);
        let wrong=connect_hub_server::sudoku::generate_keys().unwrap();
        let scoped_key_path=format!("/api/v1/connections/{}/sudoku-device-key",record.id);
        assert_eq!(write(&app,&scoped_key_path,&cookie,json!({"master_private_key":wrong.master_private_key})).await.status(),StatusCode::BAD_REQUEST);
        let (rule_addr,rules)=fixture_rules().await;
        let (target,echo)=echo().await;
        let (udp_target,udp_task)=udp_echo().await;
        for mask in ["off","ws","stream","poll","auto"]{
            eprintln!("Testing Sudoku transport {mask}");
            let mut cfg=record.config.clone();cfg.settings["httpmask"]=json!({"mode":mask});
            if mask=="auto"{cfg.settings["httpmask"]["client_mode"]=json!("ws");cfg.settings["client_multiplex"]=json!("auto");}
            let path=format!("/api/v1/connections/{}",record.id);
            assert_eq!(call(&app,"PUT",&path,Some(&cookie),Some(ORIGIN),Some(serde_json::to_value(cfg).unwrap())).await.status(),StatusCode::OK);
            let port=free_port();
            let profile:SudokuProfile=parse(write(&app,&profile_path,&cookie,json!({"server_address":format!("127.0.0.1:{server_port}"),"local_port":port})).await,StatusCode::OK).await;
            assert!(profile.link.starts_with("sudoku://"));
            if mask=="auto"{assert_eq!(profile.config["httpmask"]["mode"],"ws");assert_eq!(profile.config["multiplex"],"auto");}
            assert_eq!(profile.config["key"],client.config.credentials["key"]);
            let export:Value=parse(write(&app,"/api/v1/subscriptions/export",&cookie,json!({"format":"profiles","entries":[{"connection_id":record.id,"client_id":client.id,"server_host":"127.0.0.1","local_port":port}]})).await,StatusCode::OK).await;
            assert!(export["profiles"][0]["link"].as_str().is_some_and(|s|s.starts_with("sudoku://")));
            assert!(export["profiles"][0]["config"]==profile.config,"subscription changed native Sudoku configuration");

            let started:RuntimeStatus=parse(write(&app,runtime,&cookie,json!("start")).await,StatusCode::OK).await;
            assert_eq!(started.phase,RuntimePhase::Running);
            assert_eq!(call(&app,"DELETE",&format!("{clients_path}/{}",client.id),Some(&cookie),Some(ORIGIN),None).await.status(),StatusCode::CONFLICT);
            let mut config=profile.config;
            // Do not download the default upstream rules. Serve an isolated
            // synthetic reject rule only: PAC with no direct manager proxies all other targets.
            config["rule_urls"]=json!([format!("!http://{rule_addr}/fixture.list")]);
            let mut core=run_client(&binary,&config,&directory,&format!("client-{mask}.json")).await;
            timeout(Duration::from_secs(15),relay(port,target)).await.expect("Sudoku relay timed out").expect("Sudoku relay rejected valid key");
            if matches!(mask,"off"|"ws"){
                timeout(Duration::from_secs(12),relay_udp(port,udp_target)).await.expect("Sudoku UoT relay timed out").expect("Sudoku UoT relay failed");
            }
            let mut measured=false;
            for _ in 0..10{
                let stats:SudokuStats=parse(call(&app,"GET","/api/v1/runtime/sudoku/users",Some(&cookie),None,None).await,StatusCode::OK).await;
                assert_eq!(stats.count,1);assert_eq!(stats.users[0].name,client.id);
                assert_eq!(stats.users[0].display_name.as_deref(),Some("Allowed device"));
                eprintln!("observed wire counters: {} / {}",stats.users[0].up_total,stats.users[0].down_total);
                if stats.users[0].up_total>0&&stats.users[0].down_total>0{measured=true;break;}
                sleep(Duration::from_millis(250)).await;
            }
            assert!(measured,"no observed user traffic; direct routing would not count");
            core.kill().await.unwrap();
            // A second native key uses the same master and is never registered.
            let new_path=format!("/api/v1/connections/{}/sudoku-device-key",record.id);
            let extra:SudokuDeviceKey=parse(write(&app,&new_path,&cookie,json!({"master_private_key":keys.master_private_key})).await,StatusCode::OK).await;
            let bad=extra.client_private_key;
            assert_ne!(bad,client.config.credentials["key"].as_str().unwrap());
            let bad_port=free_port();config["key"]=json!(bad);config["local_port"]=json!(bad_port);
            let mut bad_core=run_client(&binary,&config,&directory,&format!("rejected-{mask}.json")).await;
            let result=timeout(Duration::from_secs(5),relay(bad_port,target)).await;
            assert!(!matches!(result,Ok(Ok(()))),"unregistered device passed whitelist");
            bad_core.kill().await.unwrap();
            let restart:RuntimeStatus=parse(write(&app,runtime,&cookie,json!("restart")).await,StatusCode::OK).await;
            assert_eq!(restart.phase,RuntimePhase::Running);
            let stopped:RuntimeStatus=parse(write(&app,runtime,&cookie,json!("stop")).await,StatusCode::OK).await;
            assert_eq!(stopped.phase,RuntimePhase::Stopped);
            assert!(TcpStream::connect(("127.0.0.1",server_port)).await.is_err());
        }
        echo.abort();udp_task.abort();rules.abort();
    }).await.unwrap()
}

#[tokio::test]
#[ignore="requires verified Sudoku core in isolated network namespace"]
async fn simultaneous_sudoku_listeners_keep_keys_and_statistics_separate(){
    let binary=PathBuf::from(std::env::var_os("CONNECT_HUB_SUDOKU_TEST_BINARY").unwrap());
    let directory=tempfile::tempdir().unwrap();
    let db=data::open(&directory.path().join("db.sqlite")).await.unwrap();
    auth::create_admin(&db,"admin",PASSWORD.into()).await.unwrap();
    let app=http::router(http::AppState::with_engines(db,ORIGIN.into(),None,Some(binary.clone()),true).await.unwrap(),None);
    let cookie=login(&app).await;
    let (rule_addr,rules)=fixture_rules().await;
    let (target,echo)=echo().await;
    let first=free_port();let mut second=free_port();while first==second{second=free_port();}
    let mut clients=Vec::new();
    for (n,port) in [first,second].into_iter().enumerate(){
        let keys:SudokuKeys=parse(write(&app,"/api/v1/runtime/sudoku/keys",&cookie,json!(null)).await,StatusCode::OK).await;
        let record:Connection=parse(write(&app,"/api/v1/connections",&cookie,json!({"name":format!("listener-{n}"),"protocol":"sudoku","listen":"::","port":port,"enabled":true,"settings":{"master_public_key":keys.master_public_key,"httpmask":{"mode":"off"}}})).await,StatusCode::CREATED).await;
        let path=format!("/api/v1/connections/{}/clients",record.id);
        let client:Client=parse(write(&app,&path,&cookie,json!({"name":format!("client-{n}"),"enabled":true,"credentials":{"key":keys.client_private_key}})).await,StatusCode::CREATED).await;
        clients.push((record,client));
    }
    let runtime="/api/v1/runtime/sudoku";
    let started:RuntimeStatus=parse(write(&app,runtime,&cookie,json!("start")).await,StatusCode::OK).await;
    assert_eq!((started.phase,started.active_connections),(RuntimePhase::Running,2));
    let mut configs=Vec::new();
    for (n,(record,client)) in clients.iter().enumerate(){
        let port=free_port();
        let profile:SudokuProfile=parse(write(&app,&format!("/api/v1/connections/{}/clients/{}/sudoku-profile",record.id,client.id),&cookie,json!({"server_address":format!("127.0.0.1:{}",record.config.port),"local_port":port})).await,StatusCode::OK).await;
        let mut config=profile.config;
        config["rule_urls"]=json!([format!("!http://{rule_addr}/fixture.list")]);
        let mut core=run_client(&binary,&config,&directory,&format!("multi-{n}.json")).await;
        timeout(Duration::from_secs(15),relay(port,target)).await.unwrap().unwrap();
        core.kill().await.unwrap();
        configs.push(config);
    }
    let stats:SudokuStats=parse(call(&app,"GET","/api/v1/runtime/sudoku/users",Some(&cookie),None,None).await,StatusCode::OK).await;
    assert_eq!(stats.count,2);
    assert!(clients.iter().all(|(_,c)|stats.users.iter().any(|u|u.name==c.id)));
    let port=free_port();configs[0]["local_port"]=json!(port);configs[0]["server_address"]=json!(format!("127.0.0.1:{second}"));
    let mut wrong=run_client(&binary,&configs[0],&directory,"wrong-listener.json").await;
    assert!(!matches!(timeout(Duration::from_secs(5),relay(port,target)).await,Ok(Ok(()))));
    wrong.kill().await.unwrap();
    let stopped:RuntimeStatus=parse(write(&app,runtime,&cookie,json!("stop")).await,StatusCode::OK).await;
    assert_eq!((stopped.phase,stopped.active_connections),(RuntimePhase::Stopped,0));
    for port in [first,second]{assert!(TcpStream::connect(("127.0.0.1",port)).await.is_err());}
    rules.abort();echo.abort();
}
