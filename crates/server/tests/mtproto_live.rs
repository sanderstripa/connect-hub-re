//! Real Telemt lifecycle, rendered users, and FakeTLS authentication in an
//! isolated loopback-only namespace. No Telegram service is contacted.
use axum::{Router,body::{Body,to_bytes},http::{Request,StatusCode,header}};
use connect_hub_domain::{Client,Connection,RuntimeStatus,RuntimePhase,MtprotoProfile,MtprotoSecret,MtprotoUserStats};
use connect_hub_server::{auth,data,http};
use hmac::{Hmac,Mac};
use rand_core::{OsRng,RngCore};
use serde_json::{Value,json};
use sha2::Sha256;
use std::{path::PathBuf,time::Duration};
use tokio::{net::TcpStream,io::{AsyncReadExt,AsyncWriteExt},time::timeout};
use tower::ServiceExt;
const ORIGIN:&str="http://127.0.0.1:8080";
const PASSWORD:&str="mtproto-fixture-password";
async fn call(app:&Router,method:&str,path:&str,cookie:Option<&str>,origin:Option<&str>,body:Option<Value>)->axum::response::Response{
    let mut b=Request::builder().method(method).uri(path);
    if let Some(c)=cookie{b=b.header(header::COOKIE,c);}
    if let Some(o)=origin{b=b.header(header::ORIGIN,o);}
    let body=if let Some(v)=body{b=b.header(header::CONTENT_TYPE,"application/json");Body::from(v.to_string())}else{Body::empty()};
    app.clone().oneshot(b.body(body).unwrap()).await.unwrap()
}
async fn parse<T:serde::de::DeserializeOwned>(resp:axum::response::Response)->T{
    let code=resp.status();
    let body=to_bytes(resp.into_body(),1024*1024).await.unwrap();
    if code!=StatusCode::OK && code!=StatusCode::CREATED{
        let error=serde_json::from_slice::<connect_hub_domain::ErrorBody>(&body).ok().map(|e|e.error).unwrap_or_default();
        panic!("request failed: {code} {error}");
    }
    serde_json::from_slice(&body).unwrap()
}
async fn post<T:serde::de::DeserializeOwned>(app:&Router,path:&str,cookie:&str,body:Value)->T{
    parse(call(app,"POST",path,Some(cookie),Some(ORIGIN),Some(body)).await).await
}
async fn login(app:&Router)->String{
    let resp=call(app,"POST","/api/v1/auth/login",None,Some(ORIGIN),Some(json!({"username":"admin","password":PASSWORD}))).await;
    assert_eq!(resp.status(),StatusCode::OK);
    resp.headers()[header::SET_COOKIE].to_str().unwrap().split(';').next().unwrap().to_owned()
}
fn free_port()->u16{std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()}
/// Construct a minimal TLS 1.3 ClientHello using the public FakeTLS wire
/// authentication contract: HMAC of the record with zeroed random, XOR time.
fn extension(out:&mut Vec<u8>,kind:u16,data:&[u8]){
    out.extend(kind.to_be_bytes());out.extend((data.len() as u16).to_be_bytes());out.extend(data);
}
fn signature(key:&[u8],message:&[u8])->[u8;32]{
    let mut mac=Hmac::<Sha256>::new_from_slice(key).unwrap();mac.update(message);mac.finalize().into_bytes().into()
}
fn client_hello(secret:&[u8],host:&str)->Vec<u8>{
    let mut body=vec![3,3];body.extend([0u8;32]);
    let mut session=[0u8;32];OsRng.fill_bytes(&mut session);
    body.push(32);body.extend(session);
    body.extend([0,2,0x13,1,1,0]);
    let mut extensions=Vec::new();
    let mut sni=Vec::new();sni.extend(((3+host.len()) as u16).to_be_bytes());sni.push(0);sni.extend((host.len() as u16).to_be_bytes());sni.extend(host.as_bytes());
    extension(&mut extensions,0,&sni);
    extension(&mut extensions,43,&[2,3,4]);extension(&mut extensions,10,&[0,2,0,29]);
    extension(&mut extensions,13,&[0,2,8,4]);
    let mut share=vec![0,36,0,29,0,32];let mut k=[0u8;32];OsRng.fill_bytes(&mut k);share.extend(k);
    extension(&mut extensions,51,&share);
    let pad=512usize-(4+body.len()+2+extensions.len()+4);
    extension(&mut extensions,21,&vec![0;pad]);
    body.extend((extensions.len() as u16).to_be_bytes());body.extend(extensions);
    let n=body.len();let mut payload=vec![1,((n>>16)&255) as u8,((n>>8)&255) as u8,(n&255) as u8];payload.extend(body);
    let mut record=vec![22,3,1];record.extend((payload.len() as u16).to_be_bytes());record.extend(payload);
    let mut proof=signature(secret,&record);
    for (a,b) in proof[28..].iter_mut().zip((connect_hub_server::now() as u32).to_le_bytes()){*a^=b;}
    record[11..43].copy_from_slice(&proof);record
}
async fn authenticate(port:u16,secret:&[u8])->bool{
    let hello=client_hello(secret,"example.test");
    timeout(Duration::from_secs(8),async{
        let mut stream=TcpStream::connect(("127.0.0.1",port)).await.ok()?;
        stream.write_all(&hello).await.ok()?;
        let mut reply=Vec::new();
        // Expected server flight: TLS ServerHello, ChangeCipherSpec, ApplicationData.
        for ty in [22,20,23]{
            let mut h=[0u8;5];stream.read_exact(&mut h).await.ok()?;
            if h[0]!=ty{return None;}
            let len=u16::from_be_bytes([h[3],h[4]]) as usize;if len==0||len>18432{return None;}
            let mut v=vec![0;len];stream.read_exact(&mut v).await.ok()?;
            reply.extend(h);reply.extend(v);
        }
        if reply.len()<43{return None;}
        let actual=reply[11..43].to_vec();reply[11..43].fill(0);
        let mut message=hello[11..43].to_vec();message.extend(reply);
        Some(actual==signature(secret,&message))
    }).await.ok().flatten().unwrap_or(false)
}
#[tokio::test]
async fn authenticated_mtproto_endpoints_without_external_engine(){
    let dir=tempfile::tempdir().unwrap();
    let db=data::open(&dir.path().join("db.sqlite")).await.unwrap();
    auth::create_admin(&db,"admin",PASSWORD.into()).await.unwrap();
    let app=http::router(http::AppState::new(db,ORIGIN.into()).await.unwrap(),None);
    assert_eq!(call(&app,"GET","/api/v1/runtime/mtproto",None,None,None).await.status(),StatusCode::UNAUTHORIZED);
    let cookie=login(&app).await;
    assert_eq!(call(&app,"POST","/api/v1/runtime/mtproto/secret",Some(&cookie),Some("https://invalid.test"),None).await.status(),StatusCode::FORBIDDEN);
    let response=call(&app,"POST","/api/v1/runtime/mtproto/secret",Some(&cookie),Some(ORIGIN),None).await;
    assert_eq!(response.headers()[header::CACHE_CONTROL],"no-store");
    let secret:MtprotoSecret=parse(response).await;assert_eq!(secret.secret.len(),32);
    let status:RuntimeStatus=parse(call(&app,"GET","/api/v1/runtime/mtproto",Some(&cookie),None,None).await).await;
    assert_eq!(status.phase,RuntimePhase::NotConfigured);
}
#[tokio::test]
#[ignore="requires trusted checksum-verified Telemt and an isolated network"]
async fn real_telemt_authentication_users_and_lifecycle(){
    let bin=PathBuf::from(std::env::var("CONNECT_HUB_TELEMT_TEST_BINARY").unwrap());
    let dir=tempfile::tempdir().unwrap();
    let db=data::open(&dir.path().join("db.sqlite")).await.unwrap();
    auth::create_admin(&db,"admin",PASSWORD.into()).await.unwrap();
    let app=http::router(http::AppState::with_all_engines(db,ORIGIN.into(),None,None,false,Some(bin)).await.unwrap(),None);
    let cookie=login(&app).await;
    let port=free_port();
    let connection:Connection=post(&app,"/api/v1/connections",&cookie,json!({"name":"Telegram","protocol":"mtproto","listen":"127.0.0.1","port":port,"enabled":true,"settings":{"fake_tls_domain":"example.test"}})).await;
    let path=format!("/api/v1/connections/{}/clients",connection.id);
    let mut clients=Vec::new();
    let expiry=connect_hub_server::now()+20;
    for name in ["one","two","disabled","expiring"]{
        let secret:MtprotoSecret=post(&app,"/api/v1/runtime/mtproto/secret",&cookie,Value::Null).await;
        let client:Client=post(&app,&path,&cookie,json!({"name":name,"enabled":name!="disabled","expires_at":if name=="expiring"{Some(expiry)}else{None},"credentials":{"secret":secret.secret,"max_unique_ips":2,"max_tcp_conns":4}})).await;
        clients.push(client);
    }
    let one=&clients[0];let profile:MtprotoProfile=post(&app,&format!("{path}/{}/mtproto-profile",one.id),&cookie,json!({"server_host":"127.0.0.1"})).await;
    assert!(profile.link.starts_with(&format!("tg://proxy?server=127.0.0.1&port={port}&secret=ee")));
    assert!(profile.link.ends_with(&hex::encode("example.test")));
    let status:RuntimeStatus=post(&app,"/api/v1/runtime/mtproto",&cookie,json!("validate")).await;
    assert_eq!(status.phase,RuntimePhase::Stopped);
    let status:RuntimeStatus=post(&app,"/api/v1/runtime/mtproto",&cookie,json!("start")).await;
    assert_eq!(status.phase,RuntimePhase::Running);
    assert!(TcpStream::connect(("127.0.0.2",port)).await.is_err(),"Telemt unexpectedly bound a second loopback address");
    let rows:Vec<MtprotoUserStats>=parse(call(&app,"GET","/api/v1/runtime/mtproto/users",Some(&cookie),None,None).await).await;
    assert_eq!(rows.len(),3);assert!(rows.iter().any(|r|r.client_id==one.id&&r.display_name.as_deref()==Some("one")));
    for c in &clients[..2]{
        let secret=hex::decode(c.config.credentials["secret"].as_str().unwrap()).unwrap();
        assert!(authenticate(port,&secret).await,"configured FakeTLS secret was not authenticated");
    }
    let expiry_secret=hex::decode(clients[3].config.credentials["secret"].as_str().unwrap()).unwrap();
    assert!(authenticate(port,&expiry_secret).await,"future-expiring client rejected prematurely");
    assert!(connect_hub_server::now()<expiry,"expiry test fixture took too long");
    tokio::time::sleep(Duration::from_secs((expiry-connect_hub_server::now()+1).max(0) as u64)).await;
    assert!(!authenticate(port,&expiry_secret).await,"expired client authenticated without restart");
    let expired=call(&app,"POST",&format!("{path}/{}/mtproto-profile",clients[3].id),Some(&cookie),Some(ORIGIN),Some(json!({"server_host":"127.0.0.1"}))).await;
    assert_eq!(expired.status(),StatusCode::BAD_REQUEST);
    let secret=hex::decode(clients[2].config.credentials["secret"].as_str().unwrap()).unwrap();
    assert!(!authenticate(port,&secret).await,"disabled client's handshake was accepted");
    assert!(!authenticate(port,&[0xab;16]).await,"unregistered client's handshake was accepted");
    assert_eq!(call(&app,"DELETE",&format!("{path}/{}",one.id),Some(&cookie),Some(ORIGIN),None).await.status(),StatusCode::CONFLICT);
    let status:RuntimeStatus=post(&app,"/api/v1/runtime/mtproto",&cookie,json!("restart")).await;assert_eq!(status.phase,RuntimePhase::Running);
    let status:RuntimeStatus=post(&app,"/api/v1/runtime/mtproto",&cookie,json!("stop")).await;assert_eq!(status.phase,RuntimePhase::Stopped);
    assert!(TcpStream::connect(("127.0.0.1",port)).await.is_err());
}
