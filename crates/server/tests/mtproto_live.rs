//! Real Telemt lifecycle, rendered users, and FakeTLS authentication in an
//! isolated loopback-only namespace. No Telegram service is contacted.
use axum::{Router,body::{Body,to_bytes},http::{Request,StatusCode,header}};
use connect_hub_domain::{Client,Connection,RuntimeStatus,RuntimePhase,MtprotoProfile,MtprotoSecret,MtprotoUserStats};
use connect_hub_server::{auth,data,http};
use hmac::{Hmac,Mac};
use rand_core::{OsRng,RngCore};
use serde_json::{Value,json};
use sha2::{Digest,Sha256};
use std::{io::Write,net::SocketAddr,path::PathBuf,process::{Command,Stdio},time::Duration};
use tokio::{net::{TcpListener,TcpStream},io::{AsyncReadExt,AsyncWriteExt},time::timeout};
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
async fn fake_tls(port:u16,secret:&[u8])->Option<TcpStream>{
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
        (actual==signature(secret,&message)).then_some(stream)
    }).await.ok().flatten()
}
async fn authenticate(port:u16,secret:&[u8])->bool{fake_tls(port,secret).await.is_some()}
/// Test-only cipher oracle. The fixture keys are generated for this disposable
/// namespace and never represent real clients; production does not use OpenSSL.
fn ctr(key:&[u8],iv:&[u8],input:&[u8])->Option<Vec<u8>>{
    let mut child=Command::new("openssl").args(["enc","-aes-256-ctr","-K",&hex::encode(key),"-iv",&hex::encode(iv),"-nopad"]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().ok()?;
    child.stdin.take()?.write_all(input).ok()?;
    let out=child.wait_with_output().ok()?;
    (out.status.success()&&out.stdout.len()==input.len()).then_some(out.stdout)
}
fn salted_key(nonce:&[u8],key:&[u8])->[u8;32]{
    let mut hash=Sha256::new();hash.update(&nonce[8..40]);hash.update(key);hash.finalize().into()
}
const PROOF:&[u8;16]=b"connect-hub-test";
fn proof_frame()->Vec<u8>{let mut frame=16u32.to_le_bytes().to_vec();frame.extend(PROOF);frame}
async fn relay(port:u16,secret:&[u8])->bool{
    timeout(Duration::from_secs(8),async{
        let mut client=fake_tls(port,secret).await?;
        // Official obfuscated padded intermediate transport, DC 2.
        let mut nonce=[0u8;64];OsRng.fill_bytes(&mut nonce);
        nonce[0]=0x42;nonce[56..60].fill(0xdd);nonce[60..62].copy_from_slice(&2i16.to_le_bytes());
        let mut plaintext=nonce.to_vec();plaintext.extend(proof_frame());
        let encrypted=ctr(&salted_key(&nonce,secret),&nonce[40..56],&plaintext)?;
        let mut inner=nonce[..56].to_vec();inner.extend(&encrypted[56..]);
        let mut frame=vec![20,3,3,0,1,1,23,3,3];frame.extend((inner.len() as u16).to_be_bytes());frame.extend(inner);
        client.write_all(&frame).await.ok()?;
        let mut reply=Vec::new();
        while reply.len()<20 {
            let mut h=[0u8;5];client.read_exact(&mut h).await.ok()?;
            if h[0]!=23{return None;}
            let n=u16::from_be_bytes([h[3],h[4]]) as usize;if n==0||n>18432{return None;}
            let mut buf=vec![0;n];client.read_exact(&mut buf).await.ok()?;reply.extend(buf);
        }
        nonce.reverse();
        let data=ctr(&salted_key(&nonce,secret),&nonce[40..56],&reply)?;
        Some(data==proof_frame())
    }).await.ok().flatten().unwrap_or(false)
}
/// Local SOCKS endpoint models a DC, without contacting any external address.
/// It decrypts the upstream's obfuscated transport and returns only the exact
/// expected frame; health probes cannot produce the proof.
async fn fake_dc(mut socket:TcpStream)->Option<()>{
    let mut greeting=[0u8;2];socket.read_exact(&mut greeting).await.ok()?;
    if greeting[0]!=5{return None;}
    let mut methods=vec![0;greeting[1] as usize];socket.read_exact(&mut methods).await.ok()?;
    if !methods.contains(&0){return None;}socket.write_all(&[5,0]).await.ok()?;
    let mut request=[0u8;4];socket.read_exact(&mut request).await.ok()?;
    if request[..3]!=[5,1,0]{return None;}
    let n=match request[3]{1=>4,4=>16,3=>socket.read_u8().await.ok()? as usize,_=>return None};
    let mut address=vec![0;n+2];socket.read_exact(&mut address).await.ok()?;
    socket.write_all(&[5,0,0,1,127,0,0,1,0,0]).await.ok()?;
    let mut nonce=[0u8;64];socket.read_exact(&mut nonce).await.ok()?;
    let mut frame=[0u8;20];socket.read_exact(&mut frame).await.ok()?;
    let mut data=nonce.to_vec();data.extend(frame);
    // DC-side transport uses the nonce-derived key without the proxy secret.
    let plaintext=ctr(&nonce[8..40],&nonce[40..56],&data)?;
    if plaintext[64..]!=proof_frame(){return None;}
    nonce.reverse();
    let encrypted=ctr(&nonce[8..40],&nonce[40..56],&proof_frame())?;
    socket.write_all(&encrypted).await.ok()?;
    // Keep the DC open until the client consumes its response: WEB CLOSE is
    // an abort, not a half-close, and can discard buffered DATA.
    let _=timeout(Duration::from_secs(8),socket.read_u8()).await;
    Some(())
}
async fn socks_fixture()->(SocketAddr,tokio::task::JoinHandle<()>){
    let listener=TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr=listener.local_addr().unwrap();
    let task=tokio::spawn(async move{loop{
        let (socket,_)=listener.accept().await.unwrap();
        tokio::spawn(async move{let _=timeout(Duration::from_secs(10),fake_dc(socket)).await;});
    }});
    (addr,task)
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
    let (upstream,fixture)=socks_fixture().await;
    let connection:Connection=post(&app,"/api/v1/connections",&cookie,json!({"name":"Telegram","protocol":"mtproto","listen":"127.0.0.1","port":port,"enabled":true,"settings":{"fake_tls_domain":"example.test","socks5_upstream":upstream}})).await;
    let path=format!("/api/v1/connections/{}/clients",connection.id);
    let mut clients=Vec::new();
    let expiry=connect_hub_server::now()+35;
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
        assert!(relay(port,&secret).await,"configured client could not relay the proof frame through Telemt and local SOCKS fixture");
    }
    let traffic:Vec<MtprotoUserStats>=parse(call(&app,"GET","/api/v1/runtime/mtproto/users",Some(&cookie),None,None).await).await;
    assert!(traffic.iter().any(|r|r.client_id==one.id&&r.total_octets>0),"real relay did not produce MTProto traffic counters");
    let expiry_secret=hex::decode(clients[3].config.credentials["secret"].as_str().unwrap()).unwrap();
    assert!(relay(port,&expiry_secret).await,"future-expiring client rejected prematurely");
    assert!(connect_hub_server::now()<expiry,"expiry test fixture took too long");
    tokio::time::sleep(Duration::from_secs((expiry-connect_hub_server::now()+1).max(0) as u64)).await;
    assert!(!relay(port,&expiry_secret).await,"expired client relayed data without restart");
    let expired=call(&app,"POST",&format!("{path}/{}/mtproto-profile",clients[3].id),Some(&cookie),Some(ORIGIN),Some(json!({"server_host":"127.0.0.1"}))).await;
    assert_eq!(expired.status(),StatusCode::BAD_REQUEST);
    let secret=hex::decode(clients[2].config.credentials["secret"].as_str().unwrap()).unwrap();
    assert!(!authenticate(port,&secret).await,"disabled client's handshake was accepted");
    assert!(!authenticate(port,&[0xab;16]).await,"unregistered client's handshake was accepted");
    assert_eq!(call(&app,"DELETE",&format!("{path}/{}",one.id),Some(&cookie),Some(ORIGIN),None).await.status(),StatusCode::CONFLICT);
    let status:RuntimeStatus=post(&app,"/api/v1/runtime/mtproto",&cookie,json!("restart")).await;assert_eq!(status.phase,RuntimePhase::Running);
    let status:RuntimeStatus=post(&app,"/api/v1/runtime/mtproto",&cookie,json!("stop")).await;assert_eq!(status.phase,RuntimePhase::Stopped);
    assert!(TcpStream::connect(("127.0.0.1",port)).await.is_err());
    fixture.abort();
}


/// A wire-level WEB client fixture using the documented Telegram carrier.
async fn web_request(port:u16,method:&str,path:&str,headers:&[(&str,&str)],body:&[u8])->(u16,std::collections::BTreeMap<String,String>,Vec<u8>){
    let mut socket=TcpStream::connect(("127.0.0.1",port)).await.unwrap();
    let mut request=format!("{method} {path} HTTP/1.1\r\nHost: proxy.example.test\r\nX-Forwarded-For: 198.51.100.12\r\nConnection: close\r\nContent-Length: {}\r\n",body.len());
    for (name,value) in headers{request.push_str(&format!("{name}: {value}\r\n"));}
    request.push_str("\r\n");
    socket.write_all(request.as_bytes()).await.unwrap();socket.write_all(body).await.unwrap();
    let mut raw=Vec::new();
    timeout(Duration::from_secs(35),socket.take(2*1024*1024).read_to_end(&mut raw)).await.unwrap().unwrap();
    let offset=raw.windows(4).position(|w|w==b"\r\n\r\n").unwrap();
    let head=std::str::from_utf8(&raw[..offset]).unwrap();
    let mut lines=head.split("\r\n");
    let status=lines.next().unwrap().split_whitespace().nth(1).unwrap().parse().unwrap();
    let headers:std::collections::BTreeMap<String,String>=lines.filter_map(|line|line.split_once(':').map(|(k,v)|(k.to_ascii_lowercase(),v.trim().to_owned()))).collect();
    let mut body=&raw[offset+4..];
    if headers.get("transfer-encoding").is_some_and(|v|v.eq_ignore_ascii_case("chunked")){
        let mut decoded=Vec::new();
        loop{
            let end=body.windows(2).position(|w|w==b"\r\n").unwrap();
            let size=usize::from_str_radix(std::str::from_utf8(&body[..end]).unwrap(),16).unwrap();
            body=&body[end+2..];
            if size==0{break;}
            assert!(size+2<=body.len()&&&body[size..size+2]==b"\r\n");
            decoded.extend_from_slice(&body[..size]);body=&body[size+2..];
        }
        (status,headers,decoded)
    }else{(status,headers,body.to_vec())}
}
fn web_frame(kind:u8,id:u32,payload:&[u8])->Vec<u8>{
    let mut frame=vec![kind,(id>>16) as u8,(id>>8) as u8,id as u8];
    frame.extend((payload.len() as u32).to_be_bytes());frame.extend(payload);frame
}
fn append_web_data(mut frames:&[u8],relay:&mut Vec<u8>){
    while !frames.is_empty(){
        assert!(frames.len()>=8);
        let n=u32::from_be_bytes(frames[4..8].try_into().unwrap()) as usize;
        assert!(n<=frames.len()-8);
        if frames[0]==2&&frames[1..4]==[0,0,1]{relay.extend_from_slice(&frames[8..8+n]);}
        frames=&frames[8+n..];
    }
}
async fn ws_send(socket:&mut TcpStream,opcode:u8,payload:&[u8]){
    let mut frame=vec![0x80|opcode];
    if payload.len()<126{frame.push(0x80|payload.len() as u8);}
    else{assert!(payload.len()<=65535);frame.push(0x80|126);frame.extend((payload.len() as u16).to_be_bytes());}
    let mut mask=[0u8;4];OsRng.fill_bytes(&mut mask);frame.extend(mask);
    frame.extend(payload.iter().enumerate().map(|(i,b)|b^mask[i%4]));
    socket.write_all(&frame).await.unwrap();
}
async fn websocket_carrier(port:u16,token:&str,carrier:&str,batch:&[u8])->Vec<u8>{
    use base64::{Engine as _,engine::general_purpose::STANDARD};
    let mut key=[0u8;16];OsRng.fill_bytes(&mut key);
    let protocol=if carrier=="websocket-lanes"{format!("tproxy-lane-v1.{token}.1")}else{format!("tproxy-v1.{token}")};
    let mut socket=TcpStream::connect(("127.0.0.1",port)).await.unwrap();
    let request=format!("GET /telegram/web/api/v1/ws HTTP/1.1\r\nHost: proxy.example.test\r\nX-Forwarded-For: 198.51.100.12\r\nOrigin: https://proxy.example.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {}\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: {protocol}\r\n\r\n",STANDARD.encode(key));
    socket.write_all(request.as_bytes()).await.unwrap();
    timeout(Duration::from_secs(10),async{
        let mut response=Vec::new();
        while !response.ends_with(b"\r\n\r\n"){
            assert!(response.len()<8192);
            response.push(socket.read_u8().await.unwrap());
        }
        let response=String::from_utf8(response).unwrap();
        assert!(response.starts_with("HTTP/1.1 101"));
        assert!(response.lines().any(|line|line.split_once(':').is_some_and(|(k,v)|k.eq_ignore_ascii_case("sec-websocket-protocol")&&v.trim()==protocol)));
        ws_send(&mut socket,2,batch).await;
        let mut relay=Vec::new();let mut message=Vec::new();
        while relay.len()<20{
            let mut header=[0u8;2];socket.read_exact(&mut header).await.unwrap();
            assert_eq!(header[1]&0x80,0);
            let n=match header[1]&127{126=>socket.read_u16().await.unwrap() as u64,127=>socket.read_u64().await.unwrap(),n=>n as u64};
            assert!(n<=2*1024*1024);
            let mut data=vec![0;n as usize];socket.read_exact(&mut data).await.unwrap();
            match header[0]&15 {
                2|0=>{message.extend(data);if header[0]&0x80!=0{append_web_data(&message,&mut relay);message.clear();}},
                9=>ws_send(&mut socket,10,&data).await,
                10=>(),
                _=>panic!("unexpected WEB websocket frame type"),
            }
        }
        ws_send(&mut socket,8,&1000u16.to_be_bytes()).await;
        relay
    }).await.expect("WEB websocket traffic timed out")
}
async fn web_relay(port:u16,secret:&[u8],carrier:&str){
    use base64::{Engine as _,engine::general_purpose::URL_SAFE_NO_PAD};
    let mut dd=vec![0xdd];dd.extend(secret);
    let capability=URL_SAFE_NO_PAD.encode(signature(&dd,b"tdesktop-web-proxy-bridge-v2\nproxy.example.test\ntelegram/web"));
    let (_,_,document)=web_request(port,"GET",&format!("/telegram/web/?bridge={capability}"),&[("Accept","application/vnd.telemt.web-recovery+json")],&[]).await;
    let recovery:Value=serde_json::from_slice(&document).expect("authenticated WEB recovery document");
    let bootstrap=recovery.as_object().unwrap().iter().find(|(k,v)|k.to_ascii_lowercase().contains("bootstrap")&&v.as_str().is_some_and(|v|v.len()==43)).and_then(|(_,v)|v.as_str()).expect("fresh bootstrap token");
    let authorization=format!("Bearer {bootstrap}");
    let (status,headers,welcome)=web_request(port,"POST","/telegram/web/api/v1/session",&[("Authorization",&authorization),("Content-Type","application/octet-stream")],&web_frame(0x10,0,&[1])).await;
    assert_eq!(status,200);assert_eq!(welcome,web_frame(0x11,0,&[]));
    assert_eq!(headers.get("x-carrier-mode").map(String::as_str),Some(carrier));
    let token=headers.get("x-session-token").unwrap();
    let auth=format!("Bearer {token}");
    // Ordinary MTProxy padded-intermediate bytes carried without FakeTLS.
    let mut nonce=[0u8;64];OsRng.fill_bytes(&mut nonce);
    nonce[0]=0x42;nonce[56..60].fill(0xdd);nonce[60..62].copy_from_slice(&2i16.to_le_bytes());
    let mut plain=nonce.to_vec();plain.extend(proof_frame());
    let encrypted=ctr(&salted_key(&nonce,secret),&nonce[40..56],&plain).unwrap();
    let mut packet=nonce[..56].to_vec();packet.extend(&encrypted[56..]);
    let mut batch=web_frame(1,1,&[]);batch.extend(web_frame(2,1,&packet));
    let relay=if carrier.starts_with("websocket"){websocket_carrier(port,token,carrier,&batch).await}else{
    let mut up_headers=vec![("Authorization",auth.as_str()),("Content-Type","application/octet-stream"),("X-Up-Seq","1")];
    if carrier=="https-lanes"{up_headers.push(("X-Lane-ID","1"));}
    let (status,_,_)=web_request(port,"POST","/telegram/web/api/v1/up",&up_headers,&batch).await;
    assert_eq!(status,204);
    let mut cursor="0".to_owned();let mut relay=Vec::new();
    for _ in 0..4 {
        let mut headers=vec![("Authorization",auth.as_str()),("X-Down-Cursor",cursor.as_str())];
        if carrier=="https-lanes"{headers.push(("X-Lane-ID","1"));}
        let (status,h,body)=web_request(port,"POST","/telegram/web/api/v1/down",&headers,&[]).await;
        assert!(status==200||status==204,"{carrier} downlink returned HTTP {status}");
        cursor=h.get("x-down-cursor").unwrap().clone();
        append_web_data(&body,&mut relay);
        if relay.len()>=20{break;}
    }
    relay};
    nonce.reverse();
    let decrypted=ctr(&salted_key(&nonce,secret),&nonce[40..56],&relay).unwrap();
    assert_eq!(decrypted,proof_frame(),"WEB authenticated carrier did not relay the proof frame");
    let _=web_request(port,"DELETE","/telegram/web/api/v1/session",&[("Authorization",&auth)],&[]).await;
}

#[tokio::test]
#[ignore="requires trusted checksum-verified Telemt and isolated network"]
async fn real_web_listener_decoy_and_link(){
    let bin=PathBuf::from(std::env::var("CONNECT_HUB_TELEMT_TEST_BINARY").unwrap());
    let dir=tempfile::tempdir().unwrap();
    let db=data::open(&dir.path().join("db.sqlite")).await.unwrap();
    auth::create_admin(&db,"admin",PASSWORD.into()).await.unwrap();
    let app=http::router(http::AppState::with_all_engines(db,ORIGIN.into(),None,None,false,Some(bin)).await.unwrap(),None);
    let cookie=login(&app).await;
    let port=free_port();
    let decoy=TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr=decoy.local_addr().unwrap();
    let task=tokio::spawn(async move{
        loop{let (mut stream,_)=decoy.accept().await.unwrap();tokio::spawn(async move{
            let mut data=[0u8;4096];let _=stream.read(&mut data).await;
            let _=stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nWEB-DECO").await;
        });}
    });
    let (upstream,upstream_task)=socks_fixture().await;
    let r:Connection=post(&app,"/api/v1/connections",&cookie,json!({"name":"Telegram WEB","protocol":"mtproto","listen":"127.0.0.1","port":port,"enabled":true,"settings":{"socks5_upstream":upstream,"web":{"host":"proxy.example.test","public_addr":"203.0.113.10:443","base_path":"telegram/web","decoy":addr,"carrier":"https"}}})).await;
    let c:Client=post(&app,&format!("/api/v1/connections/{}/clients",r.id),&cookie,json!({"name":"web","enabled":true,"credentials":{"secret":"0123456789abcdef0123456789abcdef"}})).await;
    let mut fake_port=free_port();while fake_port==port{fake_port=free_port();}
    let fake:Connection=post(&app,"/api/v1/connections",&cookie,json!({"name":"Telegram FakeTLS","protocol":"mtproto","listen":"127.0.0.1","port":fake_port,"enabled":true,"settings":{"socks5_upstream":upstream,"fake_tls_domain":"example.test"}})).await;
    let fake_client:Client=post(&app,&format!("/api/v1/connections/{}/clients",fake.id),&cookie,json!({"name":"FakeTLS client","enabled":true,"credentials":{"secret":"abcdef0123456789abcdef0123456789"}})).await;
    let fake_secret=hex::decode("abcdef0123456789abcdef0123456789").unwrap();
    let p:MtprotoProfile=post(&app,&format!("/api/v1/connections/{}/clients/{}/mtproto-profile",r.id,c.id),&cookie,json!({"server_host":"proxy.example.test"})).await;
    assert!(p.link.starts_with("tg://webproxy?server=proxy.example.test%2Ftelegram%2Fweb&secret="));
    let status:RuntimeStatus=post(&app,"/api/v1/runtime/mtproto",&cookie,json!("start")).await;
    assert_eq!((status.phase,status.active_connections),(RuntimePhase::Running,2));
    assert!(relay(fake_port,&fake_secret).await,"independent FakeTLS listener failed");
    assert!(!authenticate(fake_port,&hex::decode("0123456789abcdef0123456789abcdef").unwrap()).await,"WEB key was accepted on another listener");
    let mut s=TcpStream::connect(("127.0.0.1",port)).await.unwrap();
    s.write_all(b"GET /telegram/web/ HTTP/1.1\r\nHost: proxy.example.test\r\nX-Forwarded-For: 198.51.100.12\r\nConnection: close\r\n\r\n").await.unwrap();
    let mut response=Vec::new();
    timeout(Duration::from_secs(8),s.read_to_end(&mut response)).await.unwrap().unwrap();
    assert!(String::from_utf8_lossy(&response).contains("WEB-DECO"));
    web_relay(port,&hex::decode("0123456789abcdef0123456789abcdef").unwrap(),"https").await;
    let stats:Vec<MtprotoUserStats>=parse(call(&app,"GET","/api/v1/runtime/mtproto/users",Some(&cookie),None,None).await).await;
    assert_eq!(stats.len(),2);
    assert!(stats.iter().any(|u|u.client_id==c.id)&&stats.iter().any(|u|u.client_id==fake_client.id));
    let stopped:RuntimeStatus=post(&app,"/api/v1/runtime/mtproto",&cookie,json!("stop")).await;
    assert_eq!(stopped.active_connections,0);
    assert!(TcpStream::connect(("127.0.0.1",fake_port)).await.is_err());
    for carrier in ["https-lanes","websocket","websocket-lanes"]{
        let mut draft=r.config.clone();draft.settings["web"]["carrier"]=json!(carrier);
        let _:Connection=parse(call(&app,"PUT",&format!("/api/v1/connections/{}",r.id),Some(&cookie),Some(ORIGIN),Some(serde_json::to_value(draft).unwrap())).await).await;
        let status:RuntimeStatus=post(&app,"/api/v1/runtime/mtproto",&cookie,json!("start")).await;
        assert_eq!((status.phase,status.active_connections),(RuntimePhase::Running,2));
        assert!(relay(fake_port,&fake_secret).await);
        web_relay(port,&hex::decode("0123456789abcdef0123456789abcdef").unwrap(),carrier).await;
        let _:RuntimeStatus=post(&app,"/api/v1/runtime/mtproto",&cookie,json!("stop")).await;
    }
    task.abort();
    upstream_task.abort();
}
