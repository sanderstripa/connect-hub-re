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
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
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
    RunningEngine::start(binary, config).await.unwrap()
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
    let port=free_port();
    let (record,account)=records_with(port,Protocol::Vless,id.clone(),json!({"security":{"type":"tls","certificate":cert.lines().collect::<Vec<_>>(),"key":private.lines().collect::<Vec<_>>(),"alpn":["h2"]}}));
    let mut tls=xray::render_local(&[(record.clone(),vec![account.clone()])],0).unwrap();
    let (echo,task)=target().await;
    tls["outbounds"][0]["settings"]=json!({"finalRules":[{"action":"allow","network":"tcp","ip":["127.0.0.1/32"],"port":echo.port()}]});
    let mut process=start_fixture(&binary,&tls).await;
    let client_port=free_port();
    let client_config=xray::client_profile(&record,&[account.clone()],&account,"127.0.0.1",client_port,Some("localhost"),0).unwrap();
    assert!(!client_config.to_string().contains("PRIVATE KEY"),"client profile includes server secret");
    let mut client=start_fixture(&binary,&client_config).await;
    timeout(Duration::from_secs(12),relay(client_port,echo,false)).await.unwrap();
    task.await.unwrap();
    client.stop().await.unwrap();
    process.stop().await.unwrap();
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
    let (record,account)=records_with(server_port,Protocol::Vless,id,json!({"security":{"type":"reality","target":format!("127.0.0.1:{target_port}"),"server_names":["localhost"],"private_key":"AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA","short_ids":["0123456789abcdef"]}}));
    let mut reality=xray::render_local(&[(record.clone(),vec![account.clone()])],0).unwrap();
    let (echo,task)=target().await;
    reality["outbounds"][0]["settings"]=json!({"finalRules":[{"action":"allow","network":"tcp","ip":["127.0.0.1/32"],"port":echo.port()}]});
    let mut process=start_fixture(&binary,&reality).await;
    let client_port=free_port();
    let client_config=xray::client_profile(&record,&[account.clone()],&account,"127.0.0.1",client_port,None,0).unwrap();
    assert_eq!(client_config["outbounds"][0]["streamSettings"]["realitySettings"]["password"],"B6N8vBQgk8i3VdwbEOhstCY3StFqqFPtC9_AsrhtHHw");
    assert!(!client_config.to_string().contains("AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA"));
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
