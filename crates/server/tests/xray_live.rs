//! Real loopback traffic, run with CONNECT_HUB_XRAY_TEST_BINARY and --ignored.
use connect_hub_domain::{Client, ClientDraft, Connection, ConnectionDraft, Protocol};
use connect_hub_server::xray::{self, RunningEngine};
use serde_json::{Value, json};
use std::{net::SocketAddr, path::PathBuf, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{sleep, timeout},
};

fn free_port() -> u16 {
    // Keep listener ports distinct from Linux's ephemeral client range and
    // from earlier fixtures (including sockets still in TIME_WAIT).
    // Probe the wildcard address because XHTTP public fixtures bind it.
    use std::sync::atomic::{AtomicU16, Ordering};
    static NEXT: AtomicU16 = AtomicU16::new(20000);
    loop {
        let port = NEXT.fetch_add(1, Ordering::Relaxed);
        assert!(port < 30000, "fixture listener port range exhausted");
        if std::net::TcpListener::bind(("0.0.0.0", port)).is_ok() {
            return port;
        }
    }
}
fn configuration(port: u16, protocol: Protocol, credentials: Value) -> Value {
    configuration_with(port, protocol, credentials, json!({}))
}
fn configuration_with(port:u16,protocol:Protocol,credentials:Value,settings:Value)->Value {
    let (c,k)=records_with(port,protocol,credentials,settings);
    xray::render_local(&[(c,vec![k])],0).unwrap()
}
fn records_with(port:u16,protocol:Protocol,credentials:Value,settings:Value)->(Connection,Client){
    let c = Connection {
        id: "local".into(),
        config: ConnectionDraft {
            name: "Local test".into(),
            protocol,
            listen: "127.0.0.1".parse().unwrap(),
            port,
            enabled: true,
            settings,
        },
        created_at: 0,
        updated_at: 0,
    };
    let k = Client {
        id: "test".into(),
        connection_id: c.id.clone(),
        config: ClientDraft {
            name: "Fixture".into(),
            enabled: true,
            quota_bytes: None,
            expires_at: None,
            credentials,
        },
        created_at: 0,
        updated_at: 0,
    };
    (c,k)
}
async fn connect(port: u16) -> TcpStream {
    for _ in 0..60 {
        if let Ok(stream) = TcpStream::connect(("127.0.0.1", port)).await {
            return stream;
        }
        sleep(Duration::from_millis(50)).await;
    }
    panic!("loopback listener did not become available")
}
async fn authenticate(stream: &mut TcpStream, password: &[u8]) -> [u8; 2] {
    stream.write_all(&[5, 1, 2]).await.unwrap();
    let mut answer = [0; 2];
    stream.read_exact(&mut answer).await.unwrap();
    assert_eq!(answer, [5, 2]);
    let mut auth = vec![1, 5];
    auth.extend_from_slice(b"alice");
    auth.push(password.len() as u8);
    auth.extend_from_slice(password);
    stream.write_all(&auth).await.unwrap();
    stream.read_exact(&mut answer).await.unwrap();
    answer
}
async fn relay(port: u16, target: SocketAddr, auth: bool) {
    let mut s = connect(port).await;
    eprintln!("SOCKS listener connected");
    if auth {
        assert_eq!(authenticate(&mut s, b"secret").await, [1, 0]);
    } else {
        s.write_all(&[5, 1, 0]).await.unwrap();
        let mut answer = [0; 2];
        s.read_exact(&mut answer).await.unwrap();
        assert_eq!(answer, [5, 0]);
    }
    eprintln!("SOCKS authentication completed");
    let mut request = vec![5, 1, 0, 1, 127, 0, 0, 1];
    request.extend(target.port().to_be_bytes());
    s.write_all(&request).await.unwrap();
    eprintln!("SOCKS connect request sent");
    let mut header = [0; 4];
    s.read_exact(&mut header).await.unwrap();
    eprintln!("SOCKS connect reply received");
    assert_eq!(header[0], 5);
    assert_eq!(header[1], 0);
    match header[3] {
        1 => {
            let mut b = [0; 6];
            s.read_exact(&mut b).await.unwrap();
        }
        4 => {
            let mut b = [0; 18];
            s.read_exact(&mut b).await.unwrap();
        }
        3 => {
            let n = s.read_u8().await.unwrap();
            let mut b = vec![0; usize::from(n) + 2];
            s.read_exact(&mut b).await.unwrap();
        }
        _ => panic!("invalid SOCKS response"),
    };
    s.write_all(b"connect-hub-proof").await.unwrap();
    eprintln!("Echo payload sent");
    let mut echo = [0; 17];
    s.read_exact(&mut echo).await.unwrap();
    assert_eq!(&echo, b"connect-hub-proof");
}
async fn target() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        eprintln!("Echo target accepted");
        let mut message = [0; 17];
        s.read_exact(&mut message).await.unwrap();
        s.write_all(&message).await.unwrap();
    });
    (addr, task)
}
async fn start_fixture(binary: &std::path::Path, config: &Value) -> RunningEngine {
    // These are synthetic CI credentials, never a user's stored configuration.
    let mut fixture = tempfile::Builder::new().suffix(".json").tempfile().unwrap();
    serde_json::to_writer(fixture.as_file_mut(), config).unwrap();
    use std::io::Write;
    fixture.as_file_mut().flush().unwrap();
    let output = tokio::process::Command::new(binary)
        .arg("run")
        .arg("-test")
        .arg("-format=json")
        .arg("-config")
        .arg(fixture.path())
        .output()
        .await
        .unwrap();
    assert!(
        output.status.success(),
        "synthetic Xray fixture rejected: {}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    RunningEngine::start(binary, config).await.unwrap_or_else(|error| {
        let diagnostics = connect_hub_server::security::dashboard_logs()
            .map(|logs| logs.lines.into_iter()
                .filter(|line| line.source == "Xray" && line.message.starts_with("Xray startup failed:"))
                .map(|line| line.message).collect::<Vec<_>>())
            .unwrap_or_default();
        panic!("synthetic Xray fixture could not start: {error}; classified startup failures: {diagnostics:?}")
    })
}
fn binary() -> PathBuf {
    std::env::var_os("CONNECT_HUB_XRAY_TEST_BINARY")
        .map(PathBuf::from)
        .expect("set CONNECT_HUB_XRAY_TEST_BINARY to a verified Xray core")
}

#[tokio::test]
#[ignore = "requires a verified external Xray core"]
async fn real_authenticated_socks_traffic_and_rejection() {
    timeout(Duration::from_secs(20), async {
        let bin = binary();
        let port = free_port();
        let config = configuration(
            port,
            Protocol::Socks,
            json!({"username":"alice","password":"secret"}),
        );
        let mut engine = start_fixture(&bin, &config).await;
        let mut wrong = connect(port).await;
        let reply = authenticate(&mut wrong, b"wrong").await;
        assert_ne!(reply[1], 0);
        drop(wrong);
        let (target, task) = target().await;
        relay(port, target, true).await;
        task.await.unwrap();
        engine.stop().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires a verified external Xray core"]
async fn real_vless_loopback_traffic() {
    let diagnostics = tempfile::tempdir().unwrap();
    let server_log = diagnostics.path().join("vless-server.log");
    let client_log = diagnostics.path().join("vless-client.log");
    let outcome=timeout(Duration::from_secs(20),async{
        let bin=binary();let server_port=free_port();let mut client_port=free_port();while client_port==server_port{client_port=free_port();}
        let id="93640058-3f65-43d9-820f-668c361d3055";let mut config=configuration(server_port,Protocol::Vless,json!({"id":id}));
        let (target,task)=target().await;
        assert!(config["outbounds"][0].get("settings").is_none());
        // The real core rejects private destinations by default for VLESS.
        // Permit ONLY this CI echo listener in the synthetic test config.
        // The production candidate generator retains the engine safety policy.
        config["outbounds"][0]["settings"]=json!({"finalRules":[{"action":"allow","network":"tcp","ip":["127.0.0.1/32"],"port":target.port()}]});
        config["log"]=json!({"loglevel":"debug","error":server_log.display().to_string()});
        let mut server=start_fixture(&bin,&config).await;
        let client_config=json!({"log":{"loglevel":"debug","error":client_log.display().to_string()},"inbounds":[{"listen":"127.0.0.1","port":client_port,"protocol":"socks","settings":{"auth":"noauth","udp":false}}],"outbounds":[{"protocol":"vless","settings":{"address":"127.0.0.1","port":server_port,"id":id,"encryption":"none"},"streamSettings":{"network":"raw","security":"none"}}]});
        let mut client=start_fixture(&bin,&client_config).await;relay(client_port,target,false).await;task.await.unwrap();client.stop().await.unwrap();server.stop().await.unwrap();
    }).await;
    if outcome.is_err() {
        eprintln!(
            "Synthetic VLESS server log:\n{}\nSynthetic VLESS client log:\n{}",
            std::fs::read_to_string(server_log).unwrap_or_default(),
            std::fs::read_to_string(client_log).unwrap_or_default()
        );
    }
    outcome.unwrap();
}

#[tokio::test]
#[ignore = "requires a verified external Xray core"]
async fn real_core_accepts_new_protocols_and_transport_candidates() {
    let bin=binary();
    let id=json!({"id":"93640058-3f65-43d9-820f-668c361d3055"});
    for (protocol,credential) in [
        (Protocol::Http,json!({"username":"alice","password":"secret"})),
        (Protocol::Vmess,id.clone()),
        (Protocol::Trojan,json!({"password":"synthetic-long-password"})),
        (Protocol::Shadowsocks,json!({"password":"synthetic-long-password"})),
    ] {
        eprintln!("checking {}",protocol.name());
        let config=configuration(free_port(),protocol,credential);
        let mut engine=start_fixture(&bin,&config).await;
        engine.stop().await.unwrap();
    }
    for transport in [
        json!({"network":"websocket","path":"/test"}),
        json!({"network":"grpc","service_name":"test"}),
        json!({"network":"httpupgrade","path":"/test"}),
        json!({"network":"xhttp","path":"/test","mode":"packet-up"}),
    ] {
        eprintln!("checking transport {}",transport["network"]);
        let config=configuration_with(free_port(),Protocol::Vless,id.clone(),json!({"transport":transport}));
        let mut engine=start_fixture(&bin,&config).await;
        engine.stop().await.unwrap();
    }
}

#[tokio::test]
#[ignore = "requires a verified external Xray core"]
async fn real_xhttp_and_websocket_traffic() {
    timeout(Duration::from_secs(30),async {
        let bin=binary();
        let id="93640058-3f65-43d9-820f-668c361d3055";
        for (options,client_stream) in [
            (json!({"network":"websocket","path":"/test"}),json!({"network":"ws","security":"none","wsSettings":{"path":"/test"}})),
            (json!({"network":"xhttp","path":"/test","mode":"packet-up"}),json!({"network":"xhttp","security":"none","xhttpSettings":{"path":"/test","mode":"packet-up"}})),
        ] {
            let server_port=free_port();let mut client_port=free_port();while client_port==server_port{client_port=free_port();}
            let (target,task)=target().await;
            let (record,account)=records_with(server_port,Protocol::Vless,json!({"id":id}),json!({"transport":options}));
            let mut config=xray::render_local(&[(record.clone(),vec![account.clone()])],0).unwrap();
            config["outbounds"][0]["settings"]=json!({"finalRules":[{"action":"allow","network":"tcp","ip":["127.0.0.1/32"],"port":target.port()}]});
            let mut server=start_fixture(&bin,&config).await;
            let client_config=xray::client_profile(&record,&[account.clone()],&account,"127.0.0.1",client_port,None,0).unwrap();
            assert_eq!(client_config["outbounds"][0]["streamSettings"]["network"],client_stream["network"]);
            let mut client=start_fixture(&bin,&client_config).await;
            relay(client_port,target,false).await;
            task.await.unwrap();
            client.stop().await.unwrap();server.stop().await.unwrap();
        }
    }).await.unwrap();
}

#[tokio::test]
#[ignore = "requires a verified external Xray core and OpenSSL"]
async fn real_tls_and_reality_traffic_with_local_certificate() {
    for transport in std::iter::once(json!({"network":"raw"})).chain(["auto","packet-up","stream-up","stream-one"].into_iter().map(|mode|json!({"network":"xhttp","path":"/secure","mode":mode}))) {
        secure_transport(transport,"h2").await;
    }
    secure_transport(json!({"network":"xhttp","path":"/secure","mode":"packet-up","extra":{"xPaddingBytes":"100-1000","xmux":{"maxConnections":3}}}),"h2").await;
    secure_transport(json!({"network":"xhttp","path":"/secure","mode":"stream-one"}),"h3").await;
    secure_transport(json!({"network":"xhttp","path":"/secure","mode":"packet-up","extra":{"downloadSettings":{"address":"127.0.0.1","port":1,"network":"xhttp","security":"tls","tlsSettings":{"serverName":"localhost","alpn":["h2"]},"xhttpSettings":{"path":"/secure"}}}}),"h2").await;
}
async fn secure_transport(mut transport:Value,alpn:&str) {
    let binary=binary();
    let dir=tempfile::tempdir().unwrap();
    let key=dir.path().join("key.pem");
    let certificate=dir.path().join("certificate.pem");
    let status=tokio::process::Command::new("openssl")
        .args(["req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=localhost","-addext","subjectAltName=DNS:localhost"])
        .arg("-keyout").arg(&key).arg("-out").arg(&certificate)
        .stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null())
        .status().await.unwrap();
    assert!(status.success());
    let cert=std::fs::read_to_string(&certificate).unwrap();
    let private=std::fs::read_to_string(&key).unwrap();
    let id=json!({"id":"93640058-3f65-43d9-820f-668c361d3055"});
    let port=if alpn=="h3"{std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()}else{free_port()};
    let split=transport["extra"].get("downloadSettings").is_some();
    if split{transport["extra"]["downloadSettings"]["port"]=json!(port);}
    let (mut record,account)=records_with(port,Protocol::Vless,id.clone(),json!({"transport":transport.clone(),"security":{"type":"tls","certificate":cert.lines().collect::<Vec<_>>(),"key":private.lines().collect::<Vec<_>>(),"alpn":[alpn]}}));
    if transport["network"]=="xhttp"{record.config.listen="0.0.0.0".parse().unwrap();record.config.settings["public_listener"]=json!(true);}
    let mut tls=xray::render_local(&[(record.clone(),vec![account.clone()])],0).unwrap();
    let (echo,task)=target().await;
    tls["outbounds"][0]["settings"]=json!({"finalRules":[{"action":"allow","network":"tcp","ip":["127.0.0.1/32"],"port":echo.port()}]});
    let mut process=start_fixture(&binary,&tls).await;
    let client_port=free_port();
    let client_config=xray::client_profile(&record,&[account.clone()],&account,"127.0.0.1",client_port,Some("localhost"),0).unwrap();
    assert!(!client_config.to_string().contains("PRIVATE KEY"),"client profile includes server secret");
    if transport["network"]=="xhttp" {
        let link=xray::xhttp_share(&record,&[account.clone()],&account,"127.0.0.1",Some("localhost"),0).unwrap();
        assert!(link.contains("type=xhttp&security=tls")&&link.contains("path=%2Fsecure")&&!link.contains("PRIVATE"));
    }
    let mut client=start_fixture(&binary,&client_config).await;
    timeout(Duration::from_secs(12),relay(client_port,echo,false)).await.unwrap();
    task.await.unwrap();
    client.stop().await.unwrap();
    process.stop().await.unwrap();
    if alpn=="h3"||split{return;}
    // Fixed synthetic X25519 bytes, not a production private key. The fallback
    // target stays on the loopback, and no external network request is made.
    let target_port=free_port();
    let mut fallback=tokio::process::Command::new("openssl")
        .arg("s_server").arg("-accept").arg(format!("127.0.0.1:{target_port}"))
        .arg("-cert").arg(&certificate).arg("-key").arg(&key)
        .args(["-tls1_3","-alpn","h2,http/1.1","-www"])
        .stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null())
        .kill_on_drop(true).spawn().unwrap();
    drop(connect(target_port).await);
    let server_port=free_port();
    let (mut record,account)=records_with(server_port,Protocol::Vless,id,json!({"transport":transport.clone(),"security":{"type":"reality","target":format!("127.0.0.1:{target_port}"),"server_names":["localhost"],"private_key":"AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA","short_ids":["0123456789abcdef"]}}));
    if transport["network"]=="xhttp"{record.config.listen="0.0.0.0".parse().unwrap();record.config.settings["public_listener"]=json!(true);}
    let mut reality=xray::render_local(&[(record.clone(),vec![account.clone()])],0).unwrap();
    let (echo,task)=target().await;
    reality["outbounds"][0]["settings"]=json!({"finalRules":[{"action":"allow","network":"tcp","ip":["127.0.0.1/32"],"port":echo.port()}]});
    let mut process=start_fixture(&binary,&reality).await;
    let client_port=free_port();
    let client_config=xray::client_profile(&record,&[account.clone()],&account,"127.0.0.1",client_port,None,0).unwrap();
    assert_eq!(client_config["outbounds"][0]["streamSettings"]["realitySettings"]["password"],"B6N8vBQgk8i3VdwbEOhstCY3StFqqFPtC9_AsrhtHHw");
    assert!(!client_config.to_string().contains("AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA"));
    if transport["network"]=="xhttp"{
        let link=xray::xhttp_share(&record,&[account.clone()],&account,"127.0.0.1",None,0).unwrap();
        assert!(link.contains("type=xhttp&security=reality")&&link.contains("pbk=B6N8vBQgk8i3VdwbEOhstCY3StFqqFPtC9_AsrhtHHw")&&!link.contains("AQIDBAUGBwg"));
    }
    let mut client=start_fixture(&binary,&client_config).await;
    timeout(Duration::from_secs(12),relay(client_port,echo,false)).await.unwrap();
    task.await.unwrap();
    client.stop().await.unwrap();
    process.stop().await.unwrap();
    fallback.kill().await.unwrap();
}

#[tokio::test]
#[ignore = "requires a verified external Xray core"]
async fn real_http_authentication_and_connect_traffic() {
    timeout(Duration::from_secs(15),async{
        let bin=binary();
        let port=free_port();
        let mut config=configuration(port,Protocol::Http,json!({"username":"alice","password":"secret"}));
        let (target,task)=target().await;
        config["outbounds"][0]["settings"]=json!({"finalRules":[{"action":"allow","network":"tcp","ip":["127.0.0.1/32"],"port":target.port()}]});
        let mut engine=start_fixture(&bin,&config).await;
        async fn response(stream:&mut TcpStream)->String {
            let mut data=Vec::new();
            while data.len()<8192 && !data.ends_with(b"\r\n\r\n") {
                data.push(stream.read_u8().await.unwrap());
            }
            String::from_utf8_lossy(&data).into_owned()
        }
        let mut wrong=connect(port).await;
        wrong.write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes()).await.unwrap();
        assert!(response(&mut wrong).await.contains(" 407 "));
        drop(wrong);
        let mut good=connect(port).await;
        good.write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: Basic YWxpY2U6c2VjcmV0\r\n\r\n").as_bytes()).await.unwrap();
        assert!(response(&mut good).await.contains(" 200 "));
        good.write_all(b"connect-hub-proof").await.unwrap();
        let mut echo=[0;17];
        good.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo,b"connect-hub-proof");
        task.await.unwrap();
        engine.stop().await.unwrap();
    }).await.unwrap();
}

#[tokio::test]
#[ignore = "requires a verified external Xray core"]
async fn real_vmess_trojan_shadowsocks_traffic() {
    timeout(Duration::from_secs(40),async{
        let bin=binary();
        let id="93640058-3f65-43d9-820f-668c361d3055";
        let password="synthetic-long-password";
        for (protocol,credential,mut outbound) in [
            (Protocol::Vmess,json!({"id":id}),json!({"id":id,"security":"auto"})),
            (Protocol::Trojan,json!({"password":password}),json!({"password":password})),
            (Protocol::Shadowsocks,json!({"password":password}),json!({"password":password,"method":"aes-256-gcm"})),
        ] {
            eprintln!("checking traffic {}",protocol.name());
            let server_port=free_port();
            let mut client_port=free_port();while client_port==server_port{client_port=free_port();}
            let (target,task)=target().await;
            let mut config=configuration(server_port,protocol,credential);
            config["outbounds"][0]["settings"]=json!({"finalRules":[{"action":"allow","network":"tcp","ip":["127.0.0.1/32"],"port":target.port()}]});
            let mut server=start_fixture(&bin,&config).await;
            outbound["address"]=json!("127.0.0.1");
            outbound["port"]=json!(server_port);
            let mut outbound_config=json!({"protocol":protocol.name(),"settings":outbound});
            if protocol!=Protocol::Shadowsocks {outbound_config["streamSettings"]=json!({"network":"raw","security":"none"});}
            let client_config=json!({"log":{"loglevel":"warning"},"inbounds":[{"listen":"127.0.0.1","port":client_port,"protocol":"socks","settings":{"auth":"noauth","udp":false}}],"outbounds":[outbound_config]});
            let mut client=start_fixture(&bin,&client_config).await;
            relay(client_port,target,false).await;
            task.await.unwrap();
            client.stop().await.unwrap();server.stop().await.unwrap();
        }
    }).await.unwrap();
}

#[tokio::test]
#[ignore="requires a verified external Xray core"]
async fn real_native_xray_client_profiles(){
    timeout(Duration::from_secs(60),async{
        let bin=binary();
        for (protocol,credential) in [
            (Protocol::Vless,json!({"id":"93640058-3f65-43d9-820f-668c361d3055"})),
            (Protocol::Vmess,json!({"id":"93640058-3f65-43d9-820f-668c361d3055"})),
            (Protocol::Trojan,json!({"password":"synthetic-long-password"})),
            (Protocol::Shadowsocks,json!({"password":"synthetic-long-password"})),
            (Protocol::Socks,json!({"username":"alice","password":"secret"})),
            (Protocol::Http,json!({"username":"alice","password":"secret"})),
        ]{
            let server_port=free_port();let mut client_port=free_port();while client_port==server_port{client_port=free_port();}
            let (r,c)=records_with(server_port,protocol,credential,json!({}));
            assert!(xray::client_profile(&r,&[c.clone()],&c,"example.test",client_port,None,0).is_err(),"unencrypted non-loopback profile accepted");
            let mut config=xray::render_local(&[(r.clone(),vec![c.clone()])],0).unwrap();
            let client_config=xray::client_profile(&r,&[c.clone()],&c,"127.0.0.1",client_port,None,0).unwrap();
            let (echo,task)=target().await;
            config["outbounds"][0]["settings"]=json!({"finalRules":[{"action":"allow","network":"tcp","ip":["127.0.0.1/32"],"port":echo.port()}]});
            let mut server=start_fixture(&bin,&config).await;
            let mut client=start_fixture(&bin,&client_config).await;
            relay(client_port,echo,false).await;task.await.unwrap();
            client.stop().await.unwrap();server.stop().await.unwrap();
        }
    }).await.unwrap();
}

#[test]
fn public_websocket_mode_restricts_the_listener_and_exports_only_the_selected_client() {
    use connect_hub_server::xray::publication::{Publication, PUBLISHED_WS_PATH, PUBLISHED_WS_PORT};
    let route = Publication::from_https_origin("https://panel.example:18443").unwrap();
    let credential = "577d747e-740a-4f2a-bec6-25971eefafdd";
    let (record, client) = records_with(PUBLISHED_WS_PORT, Protocol::Vless, json!({"id":credential}),
        json!({"transport":{"network":"websocket","path":PUBLISHED_WS_PATH}}));
    let mut second = client.clone();
    second.id = "unselected".into();
    second.config.credentials = json!({"id":"6df9f303-899e-4e59-9ec8-0e93946eaa19"});
    let records = vec![(record.clone(), vec![client.clone(), second.clone()])];
    let actual = route.render(&records, 0).unwrap();
    assert_eq!(actual["inbounds"][0]["listen"], "127.0.0.1");
    assert_eq!(actual["inbounds"][0]["port"], PUBLISHED_WS_PORT);
    assert_eq!(actual["inbounds"][0]["streamSettings"]["wsSettings"]["path"], PUBLISHED_WS_PATH);
    assert_eq!(actual["outbounds"][0]["settings"]["firewall"][0]["action"], "block");
    let profile = route.profile(&records, &record.id, &client.id, 0).unwrap();
    assert!(profile.uri.starts_with(&format!("vless://{credential}@panel.example:18443?")));
    assert!(profile.uri.contains("security=tls"));
    assert!(!profile.uri.contains("allowInsecure"));
    assert!(!profile.uri.contains("6df9f303"));
    assert!(route.profile(&records, "wrong", &client.id, 0).is_err());
    let mut different = record.clone();
    different.config.listen = "0.0.0.0".parse().unwrap();
    assert!(route.render(&[(different, vec![client.clone()])], 0).is_err());
    let mut different = record.clone();
    different.config.settings = json!({"transport":{"network":"websocket","path":"/unexpected"}});
    assert!(route.render(&[(different, vec![client.clone()])], 0).is_err());
    assert!(route.render(&[(record.clone(), vec![client.clone()]), (record, vec![client])], 0).is_err());
    assert!(Publication::from_https_origin("http://panel.example").is_err());
    assert!(Publication::from_https_origin("https://user@panel.example").is_err());
}

#[tokio::test]
#[ignore = "requires a verified external Xray core"]
async fn xray_accepts_the_exact_published_websocket_candidate() {
    use connect_hub_server::xray::publication::{Kind, Publication};
    let engine = PathBuf::from(std::env::var_os("CONNECT_HUB_XRAY_TEST_BINARY").expect("verified Xray test binary"));
    let route = Publication::with_routes("https://panel.example:18443", true, true).unwrap();
    let mut both = Vec::new();
    for (kind, credentials) in [
        (Kind::Vless, json!({"id":"577d747e-740a-4f2a-bec6-25971eefafdd"})),
        (Kind::Trojan, json!({"password":"disposable-fixture-password"})),
        (Kind::Vmess, json!({"id":"47aab704-0e91-46df-beb1-f6b94164567d"})),
    ] {
        let (mut record, mut client) = records_with(
            kind.port(), kind.protocol(), credentials,
            json!({"transport":{"network":"websocket","path":kind.path()}}),
        );
        record.id = format!("fixture-{}", kind.protocol().name());
        client.connection_id = record.id.clone();
        let record = (record, vec![client]);
        let candidate = route.render(std::slice::from_ref(&record), 0).unwrap();
        xray::verify(&engine, &candidate).await.unwrap();
        both.push(record);
    }
    let candidate = route.render(&both, 0).unwrap();
    assert_eq!(candidate["inbounds"].as_array().unwrap().len(), 3);
    xray::verify(&engine, &candidate).await.unwrap();
    let vless_only = Publication::from_https_origin("https://panel.example:18443").unwrap();
    assert!(vless_only.render(&both, 0).is_err());
    let mut colliding = both.clone();
    colliding[1].0.config.port = Kind::Vless.port();
    assert!(route.render(&colliding, 0).is_err());
}

/// Check the pinned upstream statistics API in a disposable local process.
/// The only management listener is a filesystem socket in a private directory.
/// No credentials, traffic contents, IP statistics, reset or write calls are used.
#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "requires a verified external Xray core"]
async fn real_private_unix_per_client_byte_counters() {
    use std::{collections::BTreeMap, os::unix::fs::{FileTypeExt, PermissionsExt}, process::Stdio};
    async fn counters(bin: &std::path::Path, socket: &std::path::Path) -> BTreeMap<String, u64> {
        let output = timeout(Duration::from_secs(5), tokio::process::Command::new(bin)
            .args(["api", "statsquery", "--timeout=3", "-pattern", "user>>>", "-reset=false"])
            .arg(format!("--server=unix:{}", socket.display()))
            .stdin(Stdio::null()).kill_on_drop(true).output()).await.unwrap().unwrap();
        assert!(output.status.success(), "private statistics query failed: {}", String::from_utf8_lossy(&output.stderr));
        let result: Value = serde_json::from_slice(&output.stdout).unwrap();
        let mut rows = BTreeMap::new();
        if let Some(stats) = result.get("stat").and_then(Value::as_array) {
            for stat in stats {
                let name = stat["name"].as_str().expect("counter name");
                let value = stat.get("value").map(|v| v.as_u64().expect("nonnegative bytes")).unwrap_or(0);
                assert!(rows.insert(name.to_owned(), value).is_none());
            }
        }
        rows
    }

    timeout(Duration::from_secs(45), async {
        let bin = binary();
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(std::fs::metadata(dir.path()).unwrap().permissions().mode() & 0o777, 0o700);
        let socket = dir.path().join("stats.sock");
        let labels = ["fixture-first", "fixture-second"];
        let secrets = ["93640058-3f65-43d9-820f-668c361d3055", "6df9f303-899e-4e59-9ec8-0e93946eaa19"];
        // Keep the intended ports reserved while allocating all fixture echo
        // listeners. Previously the kernel could return a just-released
        // server/client port to a target, or the second client could reuse a
        // port still winding down from the first session.
        let server_reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let server_port = server_reservation.local_addr().unwrap().port();
        let client_reservations: Vec<_> = (0..2).map(|_|
            std::net::TcpListener::bind("127.0.0.1:0").unwrap()
        ).collect();
        let (record, first) = records_with(server_port, Protocol::Vless, json!({"id":secrets[0]}), json!({}));
        let mut second = first.clone();
        second.id = "second".into();
        second.config.credentials = json!({"id":secrets[1]});
        let mut config = xray::render_local(&[(record.clone(), vec![first.clone(), second.clone()])], 0).unwrap();
        let (echo_first, task_first) = target().await;
        let (echo_second, task_second) = target().await;
        // Only permit the two test echo listeners in this synthetic fixture.
        config["outbounds"][0]["settings"] = json!({"finalRules":[
            {"action":"allow","network":"tcp","ip":["127.0.0.1/32"],"port":echo_first.port()},
            {"action":"allow","network":"tcp","ip":["127.0.0.1/32"],"port":echo_second.port()}
        ]});
        config["api"] = json!({"tag":"test-stats","listen":socket.to_str().unwrap(),"services":["StatsService"]});
        config["stats"] = json!({});
        config["policy"] = json!({"levels":{"0":{"statsUserUplink":true,"statsUserDownlink":true}}});
        for (i, label) in labels.iter().enumerate() {
            config["inbounds"][0]["settings"]["users"][i]["email"] = json!(label);
        }
        drop(server_reservation);
        let mut engine = start_fixture(&bin, &config).await;
        assert!(std::fs::symlink_metadata(&socket).unwrap().file_type().is_socket());
        let before = counters(&bin, &socket).await;
        let count = |rows: &BTreeMap<String, u64>, label: &str, direction: &str| {
            rows.get(&format!("user>>>{label}>>>traffic>>>{direction}")).copied().unwrap_or(0)
        };
        for label in labels {
            for direction in ["uplink", "downlink"] { assert_eq!(count(&before, label, direction), 0); }
        }
        let mut baseline = before;
        for (i, ((account, (echo, task)), reservation)) in [(first, (echo_first, task_first)), (second, (echo_second, task_second))].into_iter().zip(client_reservations).enumerate() {
            let client_port = reservation.local_addr().unwrap().port();
            let client_config = xray::client_profile(&record, &[account.clone()], &account, "127.0.0.1", client_port, None, 0).unwrap();
            drop(reservation);
            let mut client = start_fixture(&bin, &client_config).await;
            relay(client_port, echo, false).await;
            task.await.unwrap();
            client.stop().await.unwrap();
            let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
            let observed = loop {
                let rows = counters(&bin, &socket).await;
                if ["uplink", "downlink"].iter().all(|d| count(&rows, labels[i], d) >= 17) { break rows; }
                assert!(tokio::time::Instant::now() < deadline, "no real byte statistics observed");
                sleep(Duration::from_millis(100)).await;
            };
            for direction in ["uplink", "downlink"] {
                assert_eq!(count(&observed, labels[1-i], direction), count(&baseline, labels[1-i], direction));
            }
            assert_eq!(counters(&bin, &socket).await, observed, "read unexpectedly reset counters");
            baseline = observed;
        }
        engine.stop().await.unwrap();
        eprintln!("Private Unix statistics fixture: two independent clients, real nonzero byte counters, read did not reset");
    }).await.unwrap();
}

async fn relay_domain(port:u16,host:&str,target_port:u16){
    let mut stream=connect(port).await;
    assert_eq!(authenticate(&mut stream,b"secret").await,[1,0]);
    let mut request=vec![5,1,0,3,host.len() as u8];
    request.extend(host.as_bytes());
    request.extend(target_port.to_be_bytes());
    stream.write_all(&request).await.unwrap();
    let mut header=[0;4];stream.read_exact(&mut header).await.unwrap();
    assert_eq!(header[..2],[5,0]);
    let len=match header[3]{1=>4,4=>16,3=>stream.read_u8().await.unwrap() as usize,_=>panic!("invalid SOCKS response")};
    let mut tail=vec![0;len+2];stream.read_exact(&mut tail).await.unwrap();
    stream.write_all(b"connect-hub-proof").await.unwrap();
    let mut echo=[0;17];stream.read_exact(&mut echo).await.unwrap();assert_eq!(&echo,b"connect-hub-proof");
}

#[tokio::test]
#[ignore="requires a verified external Xray core"]
async fn real_ordered_routes_and_explicit_tcp_dns(){
    timeout(Duration::from_secs(40),async{
        use connect_hub_domain::XrayNetworkPolicy;
        let bin=binary();
        let port=free_port();
        let original=configuration(port,Protocol::Socks,json!({"username":"alice","password":"secret"}));
        let listener=TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dst=listener.local_addr().unwrap();
        // Ordered reject before direct. The forbidden target is a real
        // reachable socket, not an address that happens not to be listening.
        let mut config=original.clone();
        let policy:XrayNetworkPolicy=serde_json::from_value(json!({"rules":[
            {"action":"reject","kind":"cidr","value":"127.0.0.1/32"},
            {"action":"direct","kind":"cidr","value":"127.0.0.0/8"}],"resolvers":[]})).unwrap();
        connect_hub_server::network_policy::apply(&mut config,&policy).unwrap();
        let mut engine=start_fixture(&bin,&config).await;
        let mut stream=connect(port).await;assert_eq!(authenticate(&mut stream,b"secret").await,[1,0]);
        let mut request=vec![5,1,0,1,127,0,0,1];request.extend(dst.port().to_be_bytes());
        stream.write_all(&request).await.unwrap();
        assert!(timeout(Duration::from_secs(2),listener.accept()).await.is_err(),"rejected destination was contacted");
        drop(stream);drop(listener);engine.stop().await.unwrap();

        let mut config=original.clone();
        let mut policy=policy;
        policy.rules.reverse();
        connect_hub_server::network_policy::apply(&mut config,&policy).unwrap();
        let mut engine=start_fixture(&bin,&config).await;
        let (address,echo)=target().await;relay(port,address,true).await;echo.await.unwrap();
        engine.stop().await.unwrap();

        let inventory=connect_hub_server::geodata::inventory(Some(&bin));
        assert!(inventory.iter().all(|asset|asset.verified&&!asset.tags.is_empty()));
        assert!(inventory[0].tags.contains(&"PRIVATE".to_owned()));
        assert!(inventory[1].tags.contains(&"CATEGORY-ADS-ALL".to_owned()));
        let mut policy:XrayNetworkPolicy=serde_json::from_value(json!({"rules":[
            {"action":"reject","kind":"geo-ip","value":"PRIVATE"}],"resolvers":[]})).unwrap();
        assert!(connect_hub_server::geodata::validate_rules(&bin,&policy).is_ok());
        let missing=tempfile::tempdir().unwrap();
        let dummy=missing.path().join("xray");std::fs::write(&dummy,b"fixture").unwrap();
        assert!(connect_hub_server::geodata::validate_rules(&dummy,&policy).is_err());
        policy.rules[0].value="NO-SUCH-FIXTURE-TAG".into();
        assert!(connect_hub_server::geodata::validate_rules(&bin,&policy).is_err());
        policy.rules[0].value="PRIVATE".into();
        let mut config=original.clone();
        connect_hub_server::network_policy::apply(&mut config,&policy).unwrap();
        let mut engine=start_fixture(&bin,&config).await;
        let listener=TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut stream=connect(port).await;assert_eq!(authenticate(&mut stream,b"secret").await,[1,0]);
        let mut request=vec![5,1,0,1,127,0,0,1];request.extend(listener.local_addr().unwrap().port().to_be_bytes());
        stream.write_all(&request).await.unwrap();
        assert!(timeout(Duration::from_secs(2),listener.accept()).await.is_err(),"GeoIP rejected destination was contacted");
        drop(stream);drop(listener);engine.stop().await.unwrap();

        // Independent, local DNS-over-TCP responder for a reserved fixture name.
        let dns=TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dns_addr=dns.local_addr().unwrap();
        let observed=std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let observed_dns=observed.clone();
        let responder=tokio::spawn(async move{
            loop{
                let (mut stream,_)=dns.accept().await.unwrap();
                let observed=observed_dns.clone();
                tokio::spawn(async move{
                    let n=stream.read_u16().await.unwrap() as usize;
                    let mut request=vec![0;n];stream.read_exact(&mut request).await.unwrap();
                    assert!(n>=20);
                    assert_eq!(&request[4..6],&[0,1]);
                    let mut end=12usize;
                    let mut labels=Vec::new();
                    loop{
                        let len=request[end] as usize;end+=1;
                        if len==0{break;}
                        labels.push(std::str::from_utf8(&request[end..end+len]).unwrap().to_ascii_lowercase());end+=len;
                    }
                    observed.fetch_add(1,std::sync::atomic::Ordering::SeqCst);
                    assert_eq!(labels.join("."),"mapped.fixture.invalid");
                    let kind=u16::from_be_bytes([request[end],request[end+1]]);
                    end+=4;
                    let mut answer=request[..end].to_vec();
                    answer[2..4].copy_from_slice(&[0x81,0x80]);
                    answer[6..8].copy_from_slice(&[0,if kind==1{1}else{0}]);answer[8..12].fill(0);
                    if kind==1{answer.extend_from_slice(&[0xc0,0x0c,0,1,0,1,0,0,0,30,0,4,127,0,0,1]);}
                    stream.write_u16(answer.len() as u16).await.unwrap();stream.write_all(&answer).await.unwrap();
                });
            }
        });
        let mut config=original;
        let policy:XrayNetworkPolicy=serde_json::from_value(json!({"rules":[
            {"action":"reject","kind":"domain","value":"blocked.fixture.invalid"},
            {"action":"reject","kind":"geo-site","value":"CATEGORY-ADS-ALL"}],"resolvers":[dns_addr]})).unwrap();
        connect_hub_server::geodata::validate_rules(&bin,&policy).unwrap();
        connect_hub_server::network_policy::apply(&mut config,&policy).unwrap();
        let mut engine=start_fixture(&bin,&config).await;
        let (address,echo)=target().await;
        relay_domain(port,"mapped.fixture.invalid",address.port()).await;
        echo.await.unwrap();
        assert!(observed.load(std::sync::atomic::Ordering::SeqCst)>0,"configured DNS was not queried");
        sleep(Duration::from_millis(500)).await;
        let before=observed.load(std::sync::atomic::Ordering::SeqCst);
        for host in ["blocked.fixture.invalid","doubleclick.net"]{
            let mut stream=connect(port).await;assert_eq!(authenticate(&mut stream,b"secret").await,[1,0]);
            let host=host.as_bytes();
            let mut request=vec![5,1,0,3,host.len() as u8];request.extend(host);request.extend(address.port().to_be_bytes());
            stream.write_all(&request).await.unwrap();
            sleep(Duration::from_millis(500)).await;
            assert_eq!(observed.load(std::sync::atomic::Ordering::SeqCst),before,"blocked name was resolved");
        }
        engine.stop().await.unwrap();responder.abort();
        eprintln!("Ordered routes, GeoIP/GeoSite and configured TCP DNS verified using real authenticated client traffic");
    }).await.unwrap()
}

#[cfg(unix)]
#[tokio::test]
#[ignore="requires verified external Xray core and local OpenSSL fixture tool"]
async fn real_approved_peer_route_uses_native_mtls_tunnel_without_direct_fallback(){
    use connect_hub_domain::XrayNetworkPolicy;
    use connect_hub_server::{network_policy,private_tunnel};
    use sha2::{Digest,Sha256};
    use std::{os::unix::fs::PermissionsExt,process::{Command,Stdio},path::Path};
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
    fn pin(dir:&Path,name:&str)->String{
        let result=Command::new("openssl").current_dir(dir).args(["x509","-in",&format!("{name}.pem"),"-outform","DER"]).output().unwrap();
        assert!(result.status.success());hex::encode(Sha256::digest(result.stdout))
    }
    async fn refused(port:u16,target:&TcpListener){
        let mut stream=connect(port).await;assert_eq!(authenticate(&mut stream,b"secret").await,[1,0]);
        let mut request=vec![5,1,0,1,127,0,0,1];request.extend(target.local_addr().unwrap().port().to_be_bytes());
        stream.write_all(&request).await.unwrap();
        let _=stream.write_all(b"fixture proof").await;
        assert!(timeout(Duration::from_secs(2),target.accept()).await.is_err(),"peer route silently contacted direct destination");
    }
    timeout(Duration::from_secs(45),async{
        let dir=tempfile::tempdir().unwrap();let dir=dir.path();
        openssl(dir,&["req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=Disposable Peer CA","-addext","basicConstraints=critical,CA:TRUE","-addext","keyUsage=critical,keyCertSign,cRLSign","-keyout","ca.key","-out","ca.pem"]);
        issue(dir,"server",true);issue(dir,"client",false);
        // Reserve all listener addresses together to avoid accidental duplicates.
        let ports:Vec<_>=(0..4).map(|_|std::net::TcpListener::bind("127.0.0.1:0").unwrap()).collect();
        let p:Vec<_>=ports.iter().map(|s|s.local_addr().unwrap()).collect();drop(ports);
        let(sock,server_addr,client_addr,front)=(p[0],p[1],p[2],p[3]);
        let server_policy=dir.join("server.json");let client_policy=dir.join("client.json");let creds=dir.join("socks.json");
        std::fs::write(&server_policy,serde_json::to_vec(&json!({"name":"approved service","endpoint":{"role":"server","listen":server_addr,"peer_ip":"127.0.0.1","target":sock},
            "certificate":dir.join("server.pem"),"private_key":dir.join("server.key"),"peer_ca":dir.join("ca.pem"),"peer_leaf_sha256":pin(dir,"client"),"max_sessions":4})).unwrap()).unwrap();
        std::fs::write(&client_policy,serde_json::to_vec(&json!({"name":"approved peer","endpoint":{"role":"client","listen":client_addr,"remote":server_addr,"server_name":"server.fixture.invalid"},
            "certificate":dir.join("client.pem"),"private_key":dir.join("client.key"),"peer_ca":dir.join("ca.pem"),"peer_leaf_sha256":pin(dir,"server"),"max_sessions":4,"xray_peer_credentials":creds})).unwrap()).unwrap();
        let bin=binary();
        let mut remote=start_fixture(&bin,&configuration(sock.port(),Protocol::Socks,json!({"username":"alice","password":"peer-secret"}))).await;
        let mut server=private_tunnel::Runtime::from_policy(&server_policy).unwrap();server.start().await.unwrap();
        let policy:XrayNetworkPolicy=serde_json::from_value(json!({"rules":[{"action":"peer","kind":"cidr","value":"127.0.0.1/32"}],"resolvers":[]})).unwrap();
        let original=configuration(front.port(),Protocol::Socks,json!({"username":"alice","password":"secret"}));
        assert!(network_policy::apply(&mut original.clone(),&policy).is_err());
        let target_wrong=TcpListener::bind("127.0.0.1:0").await.unwrap();
        // Incorrect local operator-supplied SOCKS credentials must not cause
        // a silent direct route even though the TLS peer itself is trusted.
        std::fs::write(&creds,r#"{"username":"alice","password":"wrong"}"#).unwrap();
        std::fs::set_permissions(&creds,std::fs::Permissions::from_mode(0o600)).unwrap();
        let mut client=private_tunnel::Runtime::from_policy(&client_policy).unwrap();client.start().await.unwrap();
        let mut config=original.clone();
        let peer=client.xray_peer().unwrap();
        network_policy::apply_with_peer(&mut config,&policy,Some(&peer)).unwrap();
        let mut front_engine=start_fixture(&bin,&config).await;
        refused(front.port(),&target_wrong).await;
        front_engine.stop().await.unwrap();client.stop().await;drop(target_wrong);
        std::fs::write(&creds,r#"{"username":"alice","password":"peer-secret"}"#).unwrap();
        let mut client=private_tunnel::Runtime::from_policy(&client_policy).unwrap();client.start().await.unwrap();
        let mut config=original;
        let peer=client.xray_peer().unwrap();
        network_policy::apply_with_peer(&mut config,&policy,Some(&peer)).unwrap();
        let mut front_engine=start_fixture(&bin,&config).await;
        let (addr,echo)=target().await;relay(front.port(),addr,true).await;echo.await.unwrap();
        assert!(server.status().accepted_sessions>=1,"traffic did not use mTLS tunnel");
        assert!(client.status().sent_bytes>0,"traffic did not use the approved peer listener");
        client.stop().await;
        let direct_target=TcpListener::bind("127.0.0.1:0").await.unwrap();
        refused(front.port(),&direct_target).await;
        front_engine.stop().await.unwrap();server.stop().await;remote.stop().await.unwrap();
        eprintln!("Verified actual named peer route through authenticated SOCKS over native mutual TLS; no fallback when peer fails");
    }).await.unwrap()
}

#[cfg(unix)]
#[tokio::test]
#[ignore="requires trusted Xray, OpenSSL and an isolated network"]
async fn real_sampled_xhttp_quota_survives_restart(){
    use connect_hub_domain::{RuntimeAction,RuntimePhase};
    use connect_hub_server::{data,runtime::Runtime};
    use std::os::unix::fs::PermissionsExt;
    timeout(Duration::from_secs(60),async{
        let bin=binary();let dir=tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(),std::fs::Permissions::from_mode(0o700)).unwrap();
        let (first,first_task)=target().await;let (second,second_task)=target().await;
        let forbidden=TcpListener::bind("127.0.0.1:0").await.unwrap();let forbidden_addr=forbidden.local_addr().unwrap();
        // Test-only executable shim permits exactly the disposable echo sockets.
        // The real core owns the listener, encryption, counters and connections.
        let wrapper=dir.path().join("fixture-xray");
        let ports=[first.port(),second.port(),forbidden_addr.port()];
        let code=format!("#!/usr/bin/python3\nimport json,os,sys\na=sys.argv[1:]\nif 'run' in a and '-config' in a:\n p=a[a.index('-config')+1]\n with open(p) as f: c=json.load(f)\n if any(i.get('protocol')=='vless' for i in c.get('inbounds',[])):\n  c['outbounds'][0]['settings']={{'finalRules':[{{'action':'allow','network':'tcp','ip':['127.0.0.1/32'],'port':v}} for v in {:?}]}}\n  with open(p,'w') as f: json.dump(c,f)\nos.execv({},[{},*a])\n",ports,serde_json::to_string(&bin).unwrap(),serde_json::to_string(&bin).unwrap());
        std::fs::write(&wrapper,code).unwrap();std::fs::set_permissions(&wrapper,std::fs::Permissions::from_mode(0o700)).unwrap();
        let key=dir.path().join("key.pem");let cert=dir.path().join("cert.pem");
        assert!(tokio::process::Command::new("openssl").args(["req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=localhost","-addext","subjectAltName=DNS:localhost"]).arg("-keyout").arg(&key).arg("-out").arg(&cert).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status().await.unwrap().success());
        let cert=std::fs::read_to_string(cert).unwrap();let key=std::fs::read_to_string(key).unwrap();
        let (r,c)=records_with(free_port(),Protocol::Vless,json!({"id":"93640058-3f65-43d9-820f-668c361d3055"}),json!({"transport":{"network":"xhttp","path":"/quota","mode":"packet-up"},"security":{"type":"tls","certificate":cert.lines().collect::<Vec<_>>(),"key":key.lines().collect::<Vec<_>>(),"alpn":["h2"]}}));
        let db=data::open(&dir.path().join("db.sqlite")).await.unwrap();let r=data::create_connection(&db,r.config).await.unwrap();
        let mut limited=c.config.clone();limited.quota_bytes=Some(16);let limited=data::create_client(&db,&r.id,limited).await.unwrap();
        let mut other=c.config;other.credentials=json!({"id":"6df9f303-899e-4e59-9ec8-0e93946eaa19"});let other=data::create_client(&db,&r.id,other).await.unwrap();
        let rows=vec![(r.clone(),vec![limited.clone(),other.clone()])];let cap_path=dir.path().join("quota.json");
        let mut runtime=Runtime::new(Some(wrapper.clone())).with_quota_state(cap_path.clone()).unwrap();
        assert_eq!(runtime.action(&db,RuntimeAction::Start).await.unwrap().phase,RuntimePhase::Running);
        let p=free_port();let profile=xray::client_profile(&r,&rows[0].1,&limited,"127.0.0.1",p,Some("localhost"),0).unwrap();let mut client=start_fixture(&bin,&profile).await;
        relay(p,first,false).await;first_task.await.unwrap();client.stop().await.unwrap();
        runtime.quota_tick(&rows,&Default::default()).await.unwrap();
        let state:Value=serde_json::from_slice(&std::fs::read(&cap_path).unwrap()).unwrap();let counters=&state["clients"][&limited.id]["total"];
        assert!(counters.as_array().unwrap().iter().map(|n|n.as_u64().unwrap()).sum::<u64>()>=16);
        // Verify the live supervisor removed the exhausted key before any
        // operator stop, not merely when the panel is restarted.
        let mut denied=start_fixture(&bin,&profile).await;let mut s=connect(p).await;
        s.write_all(&[5,1,0]).await.unwrap();let mut reply=[0;2];s.read_exact(&mut reply).await.unwrap();assert_eq!(reply,[5,0]);
        let mut request=vec![5,1,0,1,127,0,0,1];request.extend(forbidden_addr.port().to_be_bytes());s.write_all(&request).await.unwrap();
        assert!(timeout(Duration::from_secs(2),forbidden.accept()).await.is_err(),"live exhausted key was not removed");drop(s);denied.stop().await.unwrap();
        assert_eq!(runtime.action(&db,RuntimeAction::Stop).await.unwrap().phase,RuntimePhase::Stopped);drop(runtime);
        let mut runtime=Runtime::new(Some(wrapper)).with_quota_state(cap_path).unwrap();
        assert_eq!(runtime.action(&db,RuntimeAction::Start).await.unwrap().phase,RuntimePhase::Running);
        // Old limited key is no longer admitted after a process restart.
        let mut client=start_fixture(&bin,&profile).await;let mut s=connect(p).await;
        s.write_all(&[5,1,0]).await.unwrap();let mut reply=[0;2];s.read_exact(&mut reply).await.unwrap();assert_eq!(reply,[5,0]);
        let mut connect_request=vec![5,1,0,1,127,0,0,1];connect_request.extend(forbidden_addr.port().to_be_bytes());s.write_all(&connect_request).await.unwrap();
        assert!(timeout(Duration::from_secs(2),forbidden.accept()).await.is_err(),"exhausted key reached the echo target");drop(s);client.stop().await.unwrap();
        let p=free_port();let profile=xray::client_profile(&r,&rows[0].1,&other,"127.0.0.1",p,Some("localhost"),0).unwrap();let mut client=start_fixture(&bin,&profile).await;
        relay(p,second,false).await;second_task.await.unwrap();client.stop().await.unwrap();
        runtime.action(&db,RuntimeAction::Stop).await.unwrap();
    }).await.unwrap();
}
