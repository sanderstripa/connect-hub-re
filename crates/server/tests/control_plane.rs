use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use connect_hub_domain::{Client, Connection, LocalNetworkSnapshot, RuntimePhase};
use connect_hub_server::{auth, data, http, inspect};
use serde_json::{Value, json};
use tower::ServiceExt;

const ORIGIN: &str = "http://127.0.0.1:8080";
const PASSWORD: &str = "local-test-only-password";
async fn app() -> (tempfile::TempDir, Router, data::Store) {
    let directory = tempfile::tempdir().unwrap();
    let db = data::open(&directory.path().join("data.sqlite"))
        .await
        .unwrap();
    auth::create_admin(&db, "admin", PASSWORD.into())
        .await
        .unwrap();
    let app = http::router(
        http::AppState::new(db.clone(), ORIGIN.into())
            .await
            .unwrap(),
        None,
    );
    (directory, app, db)
}
async fn call(
    app: &Router,
    method: &str,
    path: &str,
    cookie: Option<&str>,
    origin: Option<&str>,
    body: Option<Value>,
) -> axum::response::Response {
    let mut b = Request::builder().method(method).uri(path);
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, c);
    }
    if let Some(o) = origin {
        b = b.header(header::ORIGIN, o);
    }
    let body = if let Some(value) = body {
        b = b.header(header::CONTENT_TYPE, "application/json");
        Body::from(value.to_string())
    } else {
        Body::empty()
    };
    app.clone().oneshot(b.body(body).unwrap()).await.unwrap()
}
async fn body<T: serde::de::DeserializeOwned>(response: axum::response::Response) -> T {
    serde_json::from_slice(&to_bytes(response.into_body(), 1024 * 1024).await.unwrap()).unwrap()
}
async fn login(app: &Router) -> String {
    let response = call(
        app,
        "POST",
        "/api/v1/auth/login",
        None,
        Some(ORIGIN),
        Some(json!({"username":"admin","password":PASSWORD})),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let set_cookie = response
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(set_cookie.contains("HttpOnly") && set_cookie.contains("SameSite=Strict"));
    set_cookie.split(';').next().unwrap().to_owned()
}
fn connection(name: &str) -> Value {
    json!({"name":name,"protocol":"vless","listen":"127.0.0.1","port":443,"enabled":false,"settings":{"future":{"value":7}}})
}

#[tokio::test]
async fn explicit_connection_apply_requires_same_enabled_protocol_and_exact_row() {
    let (_directory,app,db)=app().await;
    let cookie=login(&app).await;
    let mut original:connect_hub_domain::ConnectionDraft=serde_json::from_value(connection("apply listener")).unwrap();
    original.enabled=true;
    let old=data::create_connection(&db,original.clone()).await.unwrap();
    let path=format!("/api/v1/connections/{}/apply",old.id);
    let mut draft=original.clone();
    draft.name=" renamed ".into();draft.port=8443;
    let request=serde_json::to_value(&draft).unwrap();
    assert_eq!(call(&app,"POST",&path,None,Some(ORIGIN),Some(request.clone())).await.status(),StatusCode::UNAUTHORIZED);
    let result:connect_hub_domain::ConnectionApplyResult=body(call(&app,"POST",&path,Some(&cookie),Some(ORIGIN),Some(request)).await).await;
    assert!(!result.restart_needed&&result.runtime.is_none());
    let saved=data::get_connection(&db,&old.id).await.unwrap();
    assert_eq!(saved.config.name,"renamed");assert_eq!(saved.config.port,8443);assert_eq!(saved.config.settings,old.config.settings);
    let mut rejected=draft.clone();rejected.protocol=connect_hub_domain::Protocol::Trojan;
    assert_eq!(call(&app,"POST",&path,Some(&cookie),Some(ORIGIN),Some(serde_json::to_value(rejected).unwrap())).await.status(),StatusCode::BAD_REQUEST);
    let mut rejected=draft.clone();rejected.enabled=false;
    assert_eq!(call(&app,"POST",&path,Some(&cookie),Some(ORIGIN),Some(serde_json::to_value(rejected).unwrap())).await.status(),StatusCode::BAD_REQUEST);
    assert!(matches!(data::save_connection_candidate(&db,&old,&old).await,Err(data::StoreError::Conflict)));
    assert_eq!(data::get_connection(&db,&old.id).await.unwrap(),saved);
}

#[tokio::test]
async fn explicit_client_apply_saves_exact_scoped_candidate_when_stopped() {
    let (_directory,app,db)=app().await;
    let cookie=login(&app).await;
    let record=data::create_connection(&db,serde_json::from_value(connection("apply")).unwrap()).await.unwrap();
    let path=format!("/api/v1/connections/{}/clients/apply",record.id);
    let input=json!({"client_id":null,"draft":{"name":" initial ","enabled":true,"credentials":{"id":"synthetic"},"quota_bytes":123}});
    assert_eq!(call(&app,"POST",&path,None,Some(ORIGIN),Some(input.clone())).await.status(),StatusCode::UNAUTHORIZED);
    let result:connect_hub_domain::ClientApplyResult=body(call(&app,"POST",&path,Some(&cookie),Some(ORIGIN),Some(input)).await).await;
    assert!(result.saved_enabled&&!result.rolled_back&&!result.restart_needed);
    let old=data::get_client(&db,&record.id,&result.client_id).await.unwrap();
    assert_eq!(old.config.name,"initial");
    let mut changed=old.clone();
    changed.config.name="replacement".into();
    data::save_client_candidate(&db,&changed,Some(&old)).await.unwrap();
    assert!(data::save_client_candidate(&db,&old,Some(&old)).await.is_err());
    let update=json!({"client_id":old.id,"draft":{"name":" final ","enabled":true,"credentials":{"id":"new-synthetic"}}});
    let result:connect_hub_domain::ClientApplyResult=body(call(&app,"POST",&path,Some(&cookie),Some(ORIGIN),Some(update)).await).await;
    let current=data::get_client(&db,&record.id,&result.client_id).await.unwrap();
    assert_eq!(current.config.name,"final");
    assert_eq!(current.config.credentials["id"],"new-synthetic");
}

#[tokio::test]
async fn explicit_client_revocation_is_authenticated_scoped_and_preserves_credentials() {
    let (_directory, app, db)=app().await;
    let cookie=login(&app).await;
    let record=data::create_connection(&db,serde_json::from_value(connection("revocation")).unwrap()).await.unwrap();
    let other=data::create_connection(&db,serde_json::from_value(connection("other")).unwrap()).await.unwrap();
    let client=data::create_client(&db,&record.id,serde_json::from_value(json!({"name":"fixture","enabled":true,"credentials":{"id":"fixture-secret"}})).unwrap()).await.unwrap();
    let path=format!("/api/v1/connections/{}/clients/{}/revoke",record.id,client.id);
    let incorrect=format!("/api/v1/connections/{}/clients/{}/revoke",other.id,client.id);
    assert_eq!(call(&app,"POST",&path,None,Some(ORIGIN),None).await.status(),StatusCode::UNAUTHORIZED);
    assert_eq!(call(&app,"POST",&path,Some(&cookie),Some("https://wrong.invalid"),None).await.status(),StatusCode::FORBIDDEN);
    assert_eq!(call(&app,"POST",&incorrect,Some(&cookie),Some(ORIGIN),None).await.status(),StatusCode::NOT_FOUND);
    assert!(data::get_client(&db,&record.id,&client.id).await.unwrap().config.enabled);
    let response=call(&app,"POST",&path,Some(&cookie),Some(ORIGIN),None).await;
    assert_eq!(response.status(),StatusCode::OK);
    let result:connect_hub_domain::ClientRevocation=body(response).await;
    assert_eq!(result.client_id,client.id);
    assert!(!result.restarted&&!result.restart_needed);
    let disabled=data::get_client(&db,&record.id,&client.id).await.unwrap();
    assert!(!disabled.config.enabled);
    assert_eq!(disabled.config.credentials,client.config.credentials);
    assert_eq!(call(&app,"POST",&path,Some(&cookie),Some(ORIGIN),None).await.status(),StatusCode::OK);
}

#[tokio::test]
async fn authentication_origin_and_revocation() {
    let (_directory, app, db) = app().await;
    assert_eq!(
        call(&app, "GET", "/api/v1/dashboard", None, None, None)
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(
            &app,
            "POST",
            "/api/v1/auth/login",
            None,
            Some("https://other.invalid"),
            Some(json!({"username":"admin","password":PASSWORD}))
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(
            &app,
            "POST",
            "/api/v1/auth/login",
            None,
            Some(ORIGIN),
            Some(json!({"username":"admin","password":"incorrect-password"}))
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
    let cookie = login(&app).await;
    for path in ["/api/v1/dashboard/logs","/api/v1/dashboard/xray/online","/api/v1/dashboard/xray/metrics","/api/v1/dashboard/xray/history","/api/v1/dashboard/xray/config"]{
        assert_eq!(call(&app,"GET",path,None,None,None).await.status(),StatusCode::UNAUTHORIZED);
    }
    assert_eq!(body::<Value>(call(&app,"GET","/api/v1/dashboard/xray/metrics",Some(&cookie),None,None).await).await,Value::Null);
    assert_eq!(call(&app,"GET","/api/v1/runtime/xray/observed-usage",None,None,None).await.status(),StatusCode::UNAUTHORIZED);
    let observed:Value=body(call(&app,"GET","/api/v1/runtime/xray/observed-usage",Some(&cookie),None,None).await).await;
    assert_eq!(observed,json!([]));
    let stored: String = sqlx::query_scalar("SELECT token_hash FROM sessions")
        .fetch_one(db.sqlite().unwrap())
        .await
        .unwrap();
    assert_ne!(stored, cookie.split_once('=').unwrap().1);
    assert_eq!(
        call(
            &app,
            "GET",
            "/api/v1/auth/session",
            Some(&cookie),
            None,
            None
        )
        .await
        .status(),
        StatusCode::OK
    );
    assert_eq!(
        call(
            &app,
            "POST",
            "/api/v1/connections",
            Some(&cookie),
            None,
            Some(connection("blocked"))
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(
            &app,
            "POST",
            "/api/v1/auth/logout",
            Some(&cookie),
            Some(ORIGIN),
            None
        )
        .await
        .status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        call(
            &app,
            "GET",
            "/api/v1/auth/session",
            Some(&cookie),
            None,
            None
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn configuration_round_trip_and_client_scope() {
    let (_directory, app, db) = app().await;
    let cookie = login(&app).await;
    let create = |name| {
        call(
            &app,
            "POST",
            "/api/v1/connections",
            Some(&cookie),
            Some(ORIGIN),
            Some(connection(name)),
        )
    };
    let first = create("one").await;
    assert_eq!(first.status(), StatusCode::CREATED);
    let a: Connection = body(first).await;
    let b: Connection = body(create("two").await).await;
    let path = format!("/api/v1/connections/{}/clients", a.id);
    let raw =
        json!({"name":"device","enabled":true,"quota_bytes":1000,"credentials":{"test":"kept"}});
    let created = call(&app, "POST", &path, Some(&cookie), Some(ORIGIN), Some(raw)).await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let client: Client = body(created).await;
    let other = format!("/api/v1/connections/{}/clients/{}", b.id, client.id);
    assert_eq!(
        call(&app, "DELETE", &other, Some(&cookie), Some(ORIGIN), None)
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
    let list: Vec<Client> = body(call(&app, "GET", &path, Some(&cookie), None, None).await).await;
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].config.credentials["test"], "kept");
    let mut changed = a.config.clone();
    changed.name = "renamed".into();
    let a_path = format!("/api/v1/connections/{}", a.id);
    let updated: Connection = body(
        call(
            &app,
            "PUT",
            &a_path,
            Some(&cookie),
            Some(ORIGIN),
            Some(serde_json::to_value(changed).unwrap()),
        )
        .await,
    )
    .await;
    assert_eq!(updated.config.settings["future"]["value"], 7);
    assert_eq!(
        call(&app, "DELETE", &a_path, Some(&cookie), Some(ORIGIN), None)
            .await
            .status(),
        StatusCode::NO_CONTENT
    );
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM clients")
        .fetch_one(db.sqlite().unwrap())
        .await
        .unwrap();
    assert_eq!(n, 0);
    assert_eq!(data::list_connections(&db).await.unwrap().len(), 1);
}

#[tokio::test]
async fn inventory_is_non_mutating_and_never_exports_row_values() {
    let (dir, _app, db) = app().await;
    db.close().await;
    let path = dir.path().join("data.sqlite");
    let before = std::fs::read(&path).unwrap();
    let inventory = inspect::inventory(&path).await.unwrap();
    let json = serde_json::to_string(&inventory).unwrap();
    assert!(
        inventory
            .tables
            .iter()
            .any(|t| t.name == "administrators" && t.rows == 1)
    );
    assert!(!json.contains(PASSWORD));
    assert!(!json.contains("$argon2"));
    assert_eq!(before, std::fs::read(&path).unwrap());
}

#[tokio::test]
async fn runtime_requires_administrator_and_origin_even_when_unconfigured() {
    let (_directory,app,_db)=app().await;
    let path="/api/v1/runtime/xray";
    assert_eq!(call(&app,"GET",path,None,None,None).await.status(),StatusCode::UNAUTHORIZED);
    assert_eq!(call(&app,"GET","/api/v1/runtime/xray/usage",None,None,None).await.status(),StatusCode::UNAUTHORIZED);
    let cookie=login(&app).await;
    let empty: Value = body(call(&app,"GET","/api/v1/runtime/xray/usage",Some(&cookie),None,None).await).await;
    assert!(empty.is_null());
    let observed:connect_hub_domain::RuntimeStatus=body(call(&app,"GET",path,Some(&cookie),None,None).await).await;
    assert_eq!(observed.phase,connect_hub_domain::RuntimePhase::NotConfigured);
    assert_eq!(call(&app,"POST",path,Some(&cookie),None,Some(json!("start"))).await.status(),StatusCode::FORBIDDEN);
    assert_eq!(call(&app,"POST",path,Some(&cookie),Some(ORIGIN),Some(json!("start"))).await.status(),StatusCode::CONFLICT);
}

#[tokio::test]
#[ignore = "requires a verified external Xray core"]
async fn runtime_api_controls_real_process_and_serializes_configuration_edits() {
    use connect_hub_domain::{RuntimeStatus,RuntimePhase};
    use tokio::net::TcpStream;
    let directory=tempfile::tempdir().unwrap();
    let db=data::open(&directory.path().join("runtime.sqlite")).await.unwrap();
    auth::create_admin(&db,"admin",PASSWORD.into()).await.unwrap();
    let binary=std::env::var_os("CONNECT_HUB_XRAY_TEST_BINARY").unwrap().into();
    let app=http::router(http::AppState::with_xray(db.clone(),ORIGIN.into(),Some(binary)).await.unwrap(),None);
    let cookie=login(&app).await;
    let port=std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let record:Connection=body(call(&app,"POST","/api/v1/connections",Some(&cookie),Some(ORIGIN),Some(json!({"name":"fixture","protocol":"socks","listen":"127.0.0.1","port":port,"enabled":true}))).await).await;
    let path=format!("/api/v1/connections/{}/clients",record.id);
    let client:Client=body(call(&app,"POST",&path,Some(&cookie),Some(ORIGIN),Some(json!({"name":"device","enabled":true,"credentials":{"username":"alice","password":"secret"}}))).await).await;
    let endpoint="/api/v1/runtime/xray";
    for action in ["validate","start"] {
        let result=call(&app,"POST",endpoint,Some(&cookie),Some(ORIGIN),Some(json!(action))).await;
        assert_eq!(result.status(),StatusCode::OK);
        let result:RuntimeStatus=body(result).await;
        assert_eq!(result.phase,if action=="start"{RuntimePhase::Running}else{RuntimePhase::Stopped});
    }
    assert!(TcpStream::connect(("127.0.0.1",port)).await.is_ok());
    let client_path=format!("{path}/{}",client.id);
    assert_eq!(call(&app,"DELETE",&client_path,Some(&cookie),Some(ORIGIN),None).await.status(),StatusCode::CONFLICT);
    let restart=call(&app,"POST",endpoint,Some(&cookie),Some(ORIGIN),Some(json!("restart"))).await;
    assert_eq!(restart.status(),StatusCode::OK);
    let status:RuntimeStatus=body(restart).await;
    assert_eq!(status.phase,RuntimePhase::Running);
    assert!(TcpStream::connect(("127.0.0.1",port)).await.is_ok());
    let stop=call(&app,"POST",endpoint,Some(&cookie),Some(ORIGIN),Some(json!("stop"))).await;
    assert_eq!(stop.status(),StatusCode::OK);
    let status:RuntimeStatus=body(stop).await;
    assert_eq!(status.phase,RuntimePhase::Stopped);
    assert!(TcpStream::connect(("127.0.0.1",port)).await.is_err());
    assert_eq!(call(&app,"DELETE",&client_path,Some(&cookie),Some(ORIGIN),None).await.status(),StatusCode::NO_CONTENT);
    assert_eq!(call(&app,"POST",endpoint,Some(&cookie),Some(ORIGIN),Some(json!("start"))).await.status(),StatusCode::CONFLICT);
}

#[tokio::test]
async fn private_subscription_export_is_exact_ordered_and_fail_closed(){
    use base64::{Engine as _,engine::general_purpose::STANDARD};
    use connect_hub_domain::{ConnectionDraft,ClientDraft,Protocol};
    let (_directory,app,db)=app().await;
    let cookie=login(&app).await;
    let create=|protocol,name:&str,port,settings|ConnectionDraft{name:name.into(),protocol,listen:"127.0.0.1".parse().unwrap(),port,enabled:true,settings};
    let client=|credentials|ClientDraft{name:"device".into(),enabled:true,quota_bytes:None,expires_at:None,credentials};
    let mt=data::create_connection(&db,create(Protocol::Mtproto,"Telegram",20001,json!({"fake_tls_domain":"example.test"}))).await.unwrap();
    let m=data::create_client(&db,&mt.id,client(json!({"secret":"0123456789abcdef0123456789abcdef"}))).await.unwrap();
    let hy=data::create_connection(&db,create(Protocol::Hysteria2,"Hysteria",20002,json!({"sni":"example.test"}))).await.unwrap();
    let h=data::create_client(&db,&hy.id,client(json!({"auth":"fixture+value@not-a-real-secret"}))).await.unwrap();
    let tu=data::create_connection(&db,create(Protocol::Tuic,"TUIC",20003,json!({"sni":"example.test"}))).await.unwrap();
    let t=data::create_client(&db,&tu.id,client(json!({"uuid":"b3d0fe8c-236d-48e9-a500-b6f28e2d435b","password":"fixture-password:+%@"}))).await.unwrap();
    let w=data::create_connection(&db,create(Protocol::Wireguard,"WireGuard",20004,connect_hub_server::awg::generate_wireguard_settings().unwrap())).await.unwrap();
    let keys=connect_hub_server::awg::generate_credentials().unwrap();
    let p=data::create_client(&db,&w.id,client(json!({"private_key":keys.private_key,"public_key":keys.public_key,"preshared_key":keys.preshared_key,"address":"10.78.0.2","keepalive":"25"}))).await.unwrap();
    let aw=data::create_connection(&db,create(Protocol::Amneziawg,"AWG",20005,connect_hub_server::awg::generate_settings().unwrap())).await.unwrap();
    let keys=connect_hub_server::awg::generate_credentials().unwrap();
    let a=data::create_client(&db,&aw.id,client(json!({"private_key":keys.private_key,"public_key":keys.public_key,"preshared_key":keys.preshared_key,"address":"10.77.0.2","keepalive":"15-25"}))).await.unwrap();
    let entry=|r:&Connection,c:&Client|json!({"connection_id":r.id,"client_id":c.id,"server_host":"example.test","local_port":1080});
    let path="/api/v1/subscriptions/export";
    let selection=vec![entry(&hy,&h),entry(&mt,&m),entry(&tu,&t)];
    let request=json!({"format":"links","entries":selection});
    assert_eq!(call(&app,"POST",path,None,Some(ORIGIN),Some(request.clone())).await.status(),StatusCode::UNAUTHORIZED);
    assert_eq!(call(&app,"POST",path,Some(&cookie),Some("https://other.invalid"),Some(request.clone())).await.status(),StatusCode::FORBIDDEN);
    let response=call(&app,"POST",path,Some(&cookie),Some(ORIGIN),Some(request.clone())).await;
    assert_eq!(response.status(),StatusCode::OK);assert_eq!(response.headers()[header::CACHE_CONTROL],"no-store");
    let plain:Value=body(response).await;
    let expected=vec![
        connect_hub_server::hy2::profile(&hy,&h,&connect_hub_domain::Hy2ProfileRequest{server_host:"example.test".into(),local_port:1080},connect_hub_server::now()).unwrap().link,
        connect_hub_server::mtproto::profile(&mt,&m,&connect_hub_domain::MtprotoProfileRequest{server_host:"example.test".into()},connect_hub_server::now()).unwrap().link,
        connect_hub_server::tuic::profile(&tu,&t,&connect_hub_domain::TuicProfileRequest{server_host:"example.test".into(),local_port:1080,udp_relay_mode:None},connect_hub_server::now()).unwrap().link,
    ].join("\n")+"\n";
    assert!(plain["data"].as_str()==Some(expected.as_str()),"export must preserve native links and selection order");
    let response=call(&app,"POST",path,Some(&cookie),Some(ORIGIN),Some(json!({"format":"base64","entries":selection}))).await;
    assert_eq!(response.status(),StatusCode::OK);
    let encoded:Value=body(response).await;
    assert!(STANDARD.decode(encoded["data"].as_str().unwrap()).unwrap()==expected.as_bytes(),"Base64 round trip changed links");
    let profiles:Value=body(call(&app,"POST",path,Some(&cookie),Some(ORIGIN),Some(json!({"format":"profiles","entries":[entry(&w,&p),entry(&aw,&a)]}))).await).await;
    assert_eq!(profiles["profiles"].as_array().unwrap().len(),2);
    for (i,c) in [p.clone(),a.clone()].iter().enumerate(){
        let text=profiles["profiles"][i]["config"].as_str().expect("native tunnel configuration");
        assert!(text.contains(c.config.credentials["private_key"].as_str().unwrap()),"native client key not preserved");
        assert!(profiles["profiles"][i]["link"].is_null());
    }
    // SVG contains grid geometry only; decode the actual generated symbol
    // using an independent implementation in the CI control-plane job.
    let qr_link:Value=body(call(&app,"POST",path,Some(&cookie),Some(ORIGIN),Some(json!({"format":"qr","entries":[entry(&hy,&h)]}))).await).await;
    let qr_config:Value=body(call(&app,"POST",path,Some(&cookie),Some(ORIGIN),Some(json!({"format":"qr","entries":[entry(&w,&p)]}))).await).await;
    for (qr,expected) in [
        (&qr_link,expected.lines().next().unwrap()),
        (&qr_config,profiles["profiles"][0]["config"].as_str().unwrap()),
    ]{
        let svg=qr["data"].as_str().expect("QR SVG");
        assert!(svg.starts_with("<svg ")&&svg.ends_with("</svg>")&&!svg.contains(expected),"QR must use grid markup, not interpolate credentials");
        if std::env::var_os("CONNECT_HUB_QR_TEST").is_some(){
            let directory=tempfile::tempdir().unwrap();
            let svg_path=directory.path().join("profile.svg");let png_path=directory.path().join("profile.png");
            std::fs::write(&svg_path,svg).unwrap();
            let width:i32=svg.split("width=\"").nth(1).unwrap().split('"').next().unwrap().parse().unwrap();
            let pixels=(width*8).to_string();
            let rendered=std::process::Command::new("rsvg-convert").args(["-w",&pixels,"-h",&pixels,"-o"]).arg(&png_path).arg(&svg_path).output().unwrap();
            assert!(rendered.status.success(),"QR rasterization failed");
            let decoded=std::process::Command::new("zbarimg").args(["--quiet","--raw"]).arg(&png_path).output().unwrap();
            assert!(decoded.status.success(),"independent QR decode failed");
            assert!(decoded.stdout.strip_suffix(b"\n")==Some(expected.as_bytes()),"QR payload changed");
        }
    }
    for bad in [
        json!({"format":"qr","entries":selection}),
        json!({"format":"links","entries":[entry(&w,&p)]}),
        json!({"format":"links","entries":[entry(&hy,&h),entry(&hy,&h)]}),
        json!({"format":"links","entries":[]}),
        json!({"format":"links","entries":[{"connection_id":hy.id,"client_id":h.id,"server_host":"https://evil.invalid/path","local_port":1080}]}),
    ]{
        let r=call(&app,"POST",path,Some(&cookie),Some(ORIGIN),Some(bad)).await;
        assert_eq!(r.status(),StatusCode::BAD_REQUEST);
    }
    let xr=data::create_connection(&db,create(Protocol::Vless,"VLESS",20006,json!({}))).await.unwrap();
    let x=data::create_client(&db,&xr.id,client(json!({"id":"93640058-3f65-43d9-820f-668c361d3055"}))).await.unwrap();
    let other=data::create_client(&db,&xr.id,client(json!({"id":"cb16f515-8245-45eb-857f-122c5f06b4bd"}))).await.unwrap();
    let xentry=json!({"connection_id":xr.id,"client_id":x.id,"server_host":"127.0.0.1","local_port":1080});
    let native:Value=body(call(&app,"POST",path,Some(&cookie),Some(ORIGIN),Some(json!({"format":"profiles","entries":[xentry]}))).await).await;
    assert_eq!(native["profiles"][0]["config"]["outbounds"][0]["settings"]["id"],x.config.credentials["id"]);
    assert!(!native.to_string().contains(other.config.credentials["id"].as_str().unwrap()),"unselected client credential leaked");
    assert_eq!(call(&app,"POST",path,Some(&cookie),Some(ORIGIN),Some(json!({"format":"links","entries":[xentry]}))).await.status(),StatusCode::BAD_REQUEST);
    assert_eq!(call(&app,"POST",path,Some(&cookie),Some(ORIGIN),Some(json!({"format":"profiles","entries":[entry(&xr,&x)]}))).await.status(),StatusCode::BAD_REQUEST);
    let missing=json!({"format":"links","entries":[entry(&hy,&h),entry(&mt,&h)]});
    let response=call(&app,"POST",path,Some(&cookie),Some(ORIGIN),Some(missing)).await;
    assert_eq!(response.status(),StatusCode::NOT_FOUND);
    let error:Value=body(response).await;assert!(error["data"].is_null()&&error["profiles"].is_null());
    let mut disabled=m.config.clone();disabled.enabled=false;
    data::update_client(&db,&mt.id,&m.id,disabled).await.unwrap();
    assert_eq!(call(&app,"POST",path,Some(&cookie),Some(ORIGIN),Some(request)).await.status(),StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn local_network_snapshot_requires_session_and_reports_only_local_state() {
    let (_directory, app, _db) = app().await;
    let path = "/api/v1/network/local";
    assert_eq!(
        call(&app, "GET", path, None, None, None).await.status(),
        StatusCode::UNAUTHORIZED
    );
    let cookie = login(&app).await;
    let response = call(&app, "GET", path, Some(&cookie), None, None).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let snapshot: LocalNetworkSnapshot = body(response).await;
    assert!(snapshot.captured_at > 0);
    assert_eq!(snapshot.engines.len(), 8);
    assert!(snapshot.engines.iter().all(|row|
        row.phase == RuntimePhase::NotConfigured && row.active_connections == 0
    ));
    assert_eq!(
        call(&app, "POST", path, Some(&cookie), Some(ORIGIN), Some(json!({}))).await.status(),
        StatusCode::METHOD_NOT_ALLOWED
    );
}

#[tokio::test]
async fn node_registry_persists_and_enforces_auth_origin_and_unique_endpoint() {
    use connect_hub_domain::NetworkNode;
    let (dir, app, db) = app().await;
    let path = "/api/v1/network/nodes";
    let draft = json!({"name":"Example node","host":" EXAMPLE.INVALID. ","port":443});
    assert_eq!(
        call(&app, "GET", path, None, None, None).await.status(),
        StatusCode::UNAUTHORIZED
    );
    let cookie = login(&app).await;
    assert_eq!(
        call(&app, "POST", path, Some(&cookie), Some("http://other.invalid"), Some(draft.clone())).await.status(),
        StatusCode::FORBIDDEN
    );
    for malformed in [
        json!({"name":"Example","host":"https://user:password@example.invalid","port":443}),
        json!({"name":"Example","host":"example.invalid","port":0}),
    ] {
        assert_eq!(
            call(&app, "POST", path, Some(&cookie), Some(ORIGIN), Some(malformed)).await.status(),
            StatusCode::BAD_REQUEST
        );
    }
    let response = call(&app, "POST", path, Some(&cookie), Some(ORIGIN), Some(draft.clone())).await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let row: NetworkNode = body(response).await;
    assert_eq!(row.host, "example.invalid");
    assert_eq!(
        call(&app, "POST", path, Some(&cookie), Some(ORIGIN), Some(draft)).await.status(),
        StatusCode::CONFLICT
    );
    let entry = format!("{path}/{}", row.id);
    let changed: NetworkNode = body(call(&app, "PUT", &entry, Some(&cookie), Some(ORIGIN),
        Some(json!({"name":"Renamed node","host":"2001:0db8::1","port":8443}))).await).await;
    assert_eq!(changed.id, row.id);
    assert_eq!(changed.host, "2001:db8::1");

    db.close().await;
    let reopened = data::open(&dir.path().join("data.sqlite")).await.unwrap();
    let app = http::router(http::AppState::new(reopened, ORIGIN.into()).await.unwrap(), None);
    let rows: Vec<NetworkNode> = body(call(&app, "GET", path, Some(&cookie), None, None).await).await;
    assert_eq!(rows, vec![changed]);
    assert_eq!(call(&app, "DELETE", &entry, Some(&cookie), Some(ORIGIN), None).await.status(), StatusCode::NO_CONTENT);
    assert_eq!(call(&app, "DELETE", &entry, Some(&cookie), Some(ORIGIN), None).await.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn published_profile_requires_an_authenticated_same_origin_session_and_opt_in() {
    let (_directory, app, _db) = app().await;
    let path = "/api/v1/connections/fixture/clients/example/published-vless";
    assert_eq!(
        call(&app, "POST", path, None, Some(ORIGIN), None).await.status(),
        StatusCode::UNAUTHORIZED
    );
    let cookie = login(&app).await;
    assert_eq!(
        call(&app, "POST", path, Some(&cookie), Some("http://other.invalid"), None).await.status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(&app, "POST", path, Some(&cookie), Some(ORIGIN), None).await.status(),
        StatusCode::CONFLICT
    );
}

#[tokio::test]
async fn first_published_connection_is_created_once_with_an_independent_client_key() {
    use connect_hub_domain::{PublishedVlessEntry, PublishedVlessState};
    const PUBLIC_ORIGIN: &str = "https://panel.fixture.invalid:18443";
    let dir = tempfile::tempdir().unwrap();
    let db = data::open(&dir.path().join("published.sqlite")).await.unwrap();
    auth::create_admin(&db, "admin", PASSWORD.into()).await.unwrap();
    let dummy = auth::hash("dummy fixture password".into()).await.unwrap();
    let token = auth::authenticate(&db, "admin", PASSWORD.into(), &dummy).await.unwrap();
    let cookie = format!("{}={token}", auth::COOKIE);
    let state = http::AppState::with_xray(db.clone(), PUBLIC_ORIGIN.into(), Some("/nonexecuted/fixture/xray".into())).await.unwrap();
    state.enable_xray_publication().await.unwrap();
    let app = http::router(state, None);
    let path = "/api/v1/network/vless";
    let status: PublishedVlessState = body(call(&app, "GET", path, Some(&cookie), None, None).await).await;
    assert!(status.available && status.entry.is_none());
    assert_eq!(call(&app, "POST", path, Some(&cookie), Some(ORIGIN), None).await.status(), StatusCode::FORBIDDEN);
    let response = call(&app, "POST", path, Some(&cookie), Some(PUBLIC_ORIGIN), None).await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let entry: PublishedVlessEntry = body(response).await;
    assert_eq!(call(&app, "POST", path, Some(&cookie), Some(PUBLIC_ORIGIN), None).await.status(), StatusCode::CONFLICT);
    let snapshot = data::runtime_snapshot(&db).await.unwrap();
    assert_eq!(snapshot.len(), 1);
    assert_eq!(snapshot[0].0.id, entry.connection_id);
    assert_eq!(snapshot[0].1.len(), 1);
    assert_eq!(snapshot[0].1[0].id, entry.client_id);
    let key = snapshot[0].1[0].config.credentials["id"].as_str().unwrap();
    assert_eq!(uuid::Uuid::parse_str(key).unwrap().get_version_num(), 4);
    let profile = format!("/api/v1/connections/{}/clients/{}/published-vless", entry.connection_id, entry.client_id);
    let response: Value = body(call(&app, "POST", &profile, Some(&cookie), Some(PUBLIC_ORIGIN), None).await).await;
    assert!(response["uri"].as_str().unwrap().starts_with(&format!("vless://{key}@panel.fixture.invalid:18443")));
}

#[tokio::test]
async fn published_vless_grpc_requires_a_separate_trusted_edge_flag() {
    use connect_hub_domain::{PublishedVlessEntry, PublishedVlessState};
    const PUBLIC_ORIGIN: &str = "https://panel.fixture.invalid:18443";
    let dir = tempfile::tempdir().unwrap();
    let db = data::open(&dir.path().join("grpc.sqlite")).await.unwrap();
    auth::create_admin(&db, "admin", PASSWORD.into()).await.unwrap();
    let hash = auth::hash("dummy fixture password".into()).await.unwrap();
    let token = auth::authenticate(&db, "admin", PASSWORD.into(), &hash).await.unwrap();
    let cookie = format!("{}={token}", auth::COOKIE);
    let state = http::AppState::with_xray(db.clone(),PUBLIC_ORIGIN.into(),Some("/nonexecuted/fixture/xray".into())).await.unwrap();
    state.enable_xray_publication().await.unwrap();
    let app = http::router(state.clone(),None);
    let endpoint="/api/v1/network/vless-grpc";
    assert_eq!(call(&app,"GET",endpoint,None,None,None).await.status(),StatusCode::UNAUTHORIZED);
    let status:PublishedVlessState=body(call(&app,"GET",endpoint,Some(&cookie),None,None).await).await;
    assert!(!status.available);
    assert_eq!(call(&app,"POST",endpoint,Some(&cookie),Some(PUBLIC_ORIGIN),None).await.status(),StatusCode::CONFLICT);
    state.configure_xray_transports(true,true,true).await.unwrap();
    assert_eq!(call(&app,"POST",endpoint,Some(&cookie),Some(ORIGIN),None).await.status(),StatusCode::FORBIDDEN);
    let response=call(&app,"POST",endpoint,Some(&cookie),Some(PUBLIC_ORIGIN),None).await;
    assert_eq!(response.status(),StatusCode::CREATED);
    let entry:PublishedVlessEntry=body(response).await;
    assert_eq!(call(&app,"POST","/api/v1/network/vless",Some(&cookie),Some(PUBLIC_ORIGIN),None).await.status(),StatusCode::CONFLICT);
    let snapshot=data::runtime_snapshot(&db).await.unwrap();
    assert_eq!(snapshot[0].0.config.port,19093);
    assert_eq!(snapshot[0].0.config.settings["transport"]["service_name"],"connect-re-vless");
    let profile=format!("/api/v1/connections/{}/clients/{}/published-vless",entry.connection_id,entry.client_id);
    let response:Value=body(call(&app,"POST",&profile,Some(&cookie),Some(PUBLIC_ORIGIN),None).await).await;
    let uri=response["uri"].as_str().unwrap();
    assert!(uri.contains("type=grpc")&&uri.contains("serviceName=connect-re-vless")&&uri.contains("alpn=h2")&&!uri.contains("allowInsecure"));
    state.configure_xray_routes(true,true).await.unwrap();
    assert_eq!(call(&app,"POST",&profile,Some(&cookie),Some(PUBLIC_ORIGIN),None).await.status(),StatusCode::BAD_REQUEST);
    state.configure_xray_transports(true,true,true).await.unwrap();
    let mut invalid=snapshot.clone();
    invalid[0].0.config.settings["transport"]["service_name"]=json!("arbitrary");
    let publication=connect_hub_server::xray::publication::Publication::with_transports(PUBLIC_ORIGIN,true,true,true).unwrap();
    assert!(publication.render(&invalid,0).is_err());
    invalid[0].0.config.settings["transport"]["service_name"]=json!("connect-re-vless");
    invalid[0].0.config.settings["transport"]["multi_mode"]=json!(true);
    assert!(publication.render(&invalid,0).is_err());
}

#[tokio::test]
async fn published_trojan_requires_an_explicit_edge_and_its_own_profile_route() {
    use connect_hub_domain::{PublishedVlessEntry, PublishedVlessState};
    const PUBLIC_ORIGIN: &str = "https://panel.fixture.invalid:18443";
    let dir = tempfile::tempdir().unwrap();
    let db = data::open(&dir.path().join("trojan.sqlite")).await.unwrap();
    auth::create_admin(&db, "admin", PASSWORD.into()).await.unwrap();
    let hash = auth::hash("dummy fixture password".into()).await.unwrap();
    let token = auth::authenticate(&db, "admin", PASSWORD.into(), &hash).await.unwrap();
    let cookie = format!("{}={token}", auth::COOKIE);
    let state = http::AppState::with_xray(
        db.clone(), PUBLIC_ORIGIN.into(), Some("/nonexecuted/fixture/xray".into()),
    ).await.unwrap();
    state.enable_xray_publication().await.unwrap();
    let app = http::router(state.clone(), None);
    let path = "/api/v1/network/trojan";
    let status: PublishedVlessState = body(call(&app, "GET", path, Some(&cookie), None, None).await).await;
    assert!(!status.available);
    assert_eq!(call(&app, "POST", path, Some(&cookie), Some(PUBLIC_ORIGIN), None).await.status(), StatusCode::CONFLICT);
    state.configure_xray_publication(true).await.unwrap();
    let response = call(&app, "POST", path, Some(&cookie), Some(PUBLIC_ORIGIN), None).await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let entry: PublishedVlessEntry = body(response).await;
    let response = call(&app, "POST", "/api/v1/network/vless", Some(&cookie), Some(PUBLIC_ORIGIN), None).await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let vless: PublishedVlessEntry = body(response).await;
    assert_ne!(vless.connection_id, entry.connection_id);
    for duplicate in [path, "/api/v1/network/vless"] {
        assert_eq!(call(&app, "POST", duplicate, Some(&cookie), Some(PUBLIC_ORIGIN), None).await.status(), StatusCode::CONFLICT);
    }
    let base = format!("/api/v1/connections/{}/clients/{}", entry.connection_id, entry.client_id);
    assert_eq!(call(&app, "POST", &format!("{base}/published-vless"), Some(&cookie), Some(PUBLIC_ORIGIN), None).await.status(), StatusCode::BAD_REQUEST);
    assert_eq!(call(&app, "POST", &format!("{base}/published-trojan"), Some(&cookie), Some(ORIGIN), None).await.status(), StatusCode::FORBIDDEN);
    let response: Value = body(call(&app, "POST", &format!("{base}/published-trojan"), Some(&cookie), Some(PUBLIC_ORIGIN), None).await).await;
    let snapshot = data::runtime_snapshot(&db).await.unwrap();
    assert_eq!(snapshot.len(), 2);
    let (_, clients) = snapshot.iter().find(|(record, _)| record.id == entry.connection_id).unwrap();
    let secret = clients[0].config.credentials["password"].as_str().unwrap();
    let vless_path = format!("/api/v1/connections/{}/clients/{}/published-vless", vless.connection_id, vless.client_id);
    let vless_profile: Value = body(call(&app, "POST", &vless_path, Some(&cookie), Some(PUBLIC_ORIGIN), None).await).await;
    assert!(vless_profile["uri"].as_str().unwrap().starts_with("vless://"));
    assert!(!vless_profile["uri"].as_str().unwrap().contains(secret));
    assert_eq!(secret.len(), 32);
    let uri = response["uri"].as_str().unwrap();
    assert!(uri.starts_with(&format!("trojan://{secret}@panel.fixture.invalid:18443?")));
    assert!(uri.contains("security=tls"));
    assert!(uri.contains("path=%2Fconnect-re%2Ftrojan"));
    assert!(!uri.contains("allowInsecure"));
    let list_path="/api/v1/subscriptions/published/clients";
    let export_path="/api/v1/subscriptions/published/export";
    assert_eq!(call(&app,"GET",list_path,None,None,None).await.status(),StatusCode::UNAUTHORIZED);
    let expired = data::create_client(&db,&vless.connection_id,connect_hub_domain::ClientDraft{
        name:"Expired fixture".into(),enabled:true,quota_bytes:None,
        expires_at:Some(connect_hub_server::now()-1),credentials:json!({"id":"93640058-3f65-43d9-820f-668c361d3055"}),
    }).await.unwrap();
    let choices:Value=body(call(&app,"GET",list_path,Some(&cookie),None,None).await).await;
    assert_eq!(choices["clients"].as_array().unwrap().len(),2);
    assert!(!choices.to_string().contains(secret));
    assert!(!choices.to_string().contains(&expired.id));
    assert_eq!(call(&app,"POST",export_path,Some(&cookie),Some(PUBLIC_ORIGIN),
        Some(json!({"format":"links","entries":[{"connection_id":vless.connection_id,"client_id":expired.id}]}))).await.status(),StatusCode::NOT_FOUND);
    let request=json!({"format":"links","entries":[vless.clone(),entry.clone()]});
    assert_eq!(call(&app,"POST",export_path,None,Some(PUBLIC_ORIGIN),Some(request.clone())).await.status(),StatusCode::UNAUTHORIZED);
    assert_eq!(call(&app,"POST",export_path,Some(&cookie),Some(ORIGIN),Some(request.clone())).await.status(),StatusCode::FORBIDDEN);
    let result=call(&app,"POST",export_path,Some(&cookie),Some(PUBLIC_ORIGIN),Some(request.clone())).await;
    assert_eq!(result.status(),StatusCode::OK);
    assert_eq!(result.headers()[header::CACHE_CONTROL],"no-store");
    let result:Value=body(result).await;
    let expected=format!("{}\n{uri}\n",vless_profile["uri"].as_str().unwrap());
    assert_eq!(result["data"].as_str(),Some(expected.as_str()));
    let response:Value=body(call(&app,"POST",export_path,Some(&cookie),Some(PUBLIC_ORIGIN),Some(json!({"format":"base64","entries":[vless.clone(),entry.clone()]}))).await).await;
    use base64::{Engine as _,engine::general_purpose::STANDARD};
    assert_eq!(STANDARD.decode(response["data"].as_str().unwrap()).unwrap(),expected.as_bytes());
    assert_eq!(call(&app,"POST",export_path,Some(&cookie),Some(PUBLIC_ORIGIN),Some(json!({"format":"qr","entries":[vless.clone(),entry.clone()]}))).await.status(),StatusCode::BAD_REQUEST);
    assert_eq!(call(&app,"POST",export_path,Some(&cookie),Some(PUBLIC_ORIGIN),Some(json!({"format":"links","entries":[entry.clone(),entry.clone()]}))).await.status(),StatusCode::BAD_REQUEST);
    let groups="/api/v1/subscriptions/saved";
    let draft=json!({"name":"Private fixture","entries":[vless.clone(),entry.clone()]});
    assert_eq!(call(&app,"GET",groups,None,None,None).await.status(),StatusCode::UNAUTHORIZED);
    assert_eq!(call(&app,"POST",groups,Some(&cookie),Some(ORIGIN),Some(draft.clone())).await.status(),StatusCode::FORBIDDEN);
    let expired_group=json!({"name":"Expired fixture","entries":[{"connection_id":vless.connection_id,"client_id":expired.id}]});
    assert_eq!(call(&app,"POST",groups,Some(&cookie),Some(PUBLIC_ORIGIN),Some(expired_group)).await.status(),StatusCode::NOT_FOUND);
    let created=call(&app,"POST",groups,Some(&cookie),Some(PUBLIC_ORIGIN),Some(draft)).await;
    assert_eq!(created.status(),StatusCode::CREATED);
    let group:Value=body(created).await;
    assert!(!group.to_string().contains(secret));
    let group_path=format!("{groups}/{}",group["id"].as_str().unwrap());
    let saved_export=format!("{group_path}/export");
    let access_path=format!("{group_path}/access");
    let fetch_path="/api/v1/subscriptions/fetch";
    let import_path="/api/v1/subscriptions/import";
    async fn bearer(app:&Router, path:&str, token:&str)->axum::response::Response {
        app.clone().oneshot(Request::builder().uri(path).header(header::AUTHORIZATION,format!("Bearer {token}")).body(Body::empty()).unwrap()).await.unwrap()
    }
    assert_eq!(call(&app,"GET",fetch_path,Some(&cookie),None,None).await.status(),StatusCode::UNAUTHORIZED);
    assert_eq!(call(&app,"POST",&access_path,Some(&cookie),Some(ORIGIN),Some(json!({"lifetime_seconds":60}))).await.status(),StatusCode::FORBIDDEN);
    assert_eq!(call(&app,"POST",&access_path,Some(&cookie),Some(PUBLIC_ORIGIN),Some(json!({"lifetime_seconds":31536001}))).await.status(),StatusCode::BAD_REQUEST);
    let access:Value=body(call(&app,"POST",&access_path,Some(&cookie),Some(PUBLIC_ORIGIN),Some(json!({"lifetime_seconds":600}))).await).await;
    let token=access["token"].as_str().unwrap();
    assert_eq!(token.len(),64);
    assert!(!access["endpoint"].as_str().unwrap().contains(token));
    assert_eq!(access["endpoint"],format!("{PUBLIC_ORIGIN}{fetch_path}"));
    assert!(access["import_url"].is_null());
    assert_eq!(call(&app,"GET",&format!("{import_path}?access={token}"),None,None,None).await.status(),StatusCode::UNAUTHORIZED);
    let stored:String=sqlx::query_scalar("SELECT token_hash FROM subscription_access").fetch_one(db.sqlite().unwrap()).await.unwrap();
    assert_ne!(stored,token);
    let metadata:Value=body(call(&app,"GET",&access_path,Some(&cookie),None,None).await).await;
    assert_eq!(metadata["expires_at"],access["expires_at"]);
    assert_eq!(metadata["url_import_available"],false);
    assert!(!metadata.to_string().contains(token));
    let fetched=bearer(&app,fetch_path,token).await;
    assert_eq!(fetched.status(),StatusCode::OK);
    assert_eq!(fetched.headers()[header::CACHE_CONTROL],"no-store");
    assert_eq!(fetched.headers()[header::CONTENT_TYPE],"text/plain; charset=utf-8");
    let fetched=to_bytes(fetched.into_body(),1024*1024).await.unwrap();
    assert!(STANDARD.decode(fetched).unwrap()==expected.as_bytes());
    assert_eq!(bearer(&app,fetch_path,&"0".repeat(64)).await.status(),StatusCode::UNAUTHORIZED);
    assert_eq!(bearer(&app,&format!("{fetch_path}?unused=1"),token).await.status(),StatusCode::UNAUTHORIZED);
    assert_eq!(bearer(&app,"/api/v1/connections",token).await.status(),StatusCode::UNAUTHORIZED);

    let mut new_state=http::AppState::with_xray(db.clone(),PUBLIC_ORIGIN.into(),Some("/nonexecuted/fixture/xray".into())).await.unwrap();
    http::AppState::enable_subscription_urls(&mut new_state).await.unwrap();
    new_state.configure_xray_publication(true).await.unwrap();
    http::AppState::enable_subscription_urls(&mut new_state).await.unwrap();
    let restarted=http::router(new_state,None);
    assert_eq!(bearer(&restarted,fetch_path,token).await.status(),StatusCode::OK);
    let imported=call(&restarted,"GET",&format!("{import_path}?access={token}"),None,None,None).await;
    assert_eq!(imported.status(),StatusCode::OK);
    assert_eq!(imported.headers()[header::CACHE_CONTROL],"no-store");
    assert_eq!(imported.headers()[header::REFERRER_POLICY],"no-referrer");
    let fetched=to_bytes(imported.into_body(),1024*1024).await.unwrap();
    assert!(STANDARD.decode(fetched).unwrap()==expected.as_bytes());
    assert_eq!(call(&restarted,"GET",import_path,Some(&cookie),None,None).await.status(),StatusCode::UNAUTHORIZED);
    for malformed in [format!("{import_path}?access={token}&access={token}"),format!("{import_path}?access={token}&extra=1"),
        format!("{import_path}?access=%{}",&token[..2]),format!("{import_path}?other={token}")] {
        assert_eq!(call(&restarted,"GET",&malformed,None,None,None).await.status(),StatusCode::UNAUTHORIZED);
    }
    assert_eq!(bearer(&restarted,&format!("{import_path}?access={token}"),token).await.status(),StatusCode::UNAUTHORIZED);
    assert_eq!(call(&restarted,"GET",&format!("{fetch_path}?access={token}"),None,None,None).await.status(),StatusCode::UNAUTHORIZED);
    let mut alternate=http::AppState::with_xray(db.clone(),"https://alternate.fixture.invalid:18443".into(),Some("/nonexecuted/fixture/xray".into())).await.unwrap();
    alternate.configure_xray_publication(true).await.unwrap();
    http::AppState::enable_subscription_urls(&mut alternate).await.unwrap();
    let alternate_app=http::router(alternate,None);
    assert_eq!(bearer(&alternate_app,fetch_path,token).await.status(),StatusCode::UNAUTHORIZED);
    assert_eq!(call(&alternate_app,"GET",&format!("{import_path}?access={token}"),None,None,None).await.status(),StatusCode::UNAUTHORIZED);

    let listed:Value=body(call(&restarted,"GET",groups,Some(&cookie),None,None).await).await;
    assert_eq!(listed,json!([group]));
    let saved:Value=body(call(&restarted,"POST",&saved_export,Some(&cookie),Some(PUBLIC_ORIGIN),Some(json!({"format":"links"}))).await).await;
    assert_eq!(saved["data"].as_str(),Some(expected.as_str()));
    assert_eq!(call(&restarted,"POST",&saved_export,None,Some(PUBLIC_ORIGIN),Some(json!({"format":"links"}))).await.status(),StatusCode::UNAUTHORIZED);
    assert_eq!(call(&restarted,"POST",&saved_export,Some(&cookie),Some(PUBLIC_ORIGIN),Some(json!({"format":"links","entries":[entry.clone()]}))).await.status(),StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(call(&restarted,"DELETE",&group_path,Some(&cookie),Some(ORIGIN),None).await.status(),StatusCode::FORBIDDEN);
    let mut disabled=clients[0].config.clone(); disabled.enabled=false;
    data::update_client(&db,&entry.connection_id,&entry.client_id,disabled).await.unwrap();
    assert_ne!(call(&restarted,"POST",&saved_export,Some(&cookie),Some(PUBLIC_ORIGIN),Some(json!({"format":"links"}))).await.status(),StatusCode::OK);
    assert_eq!(bearer(&restarted,fetch_path,token).await.status(),StatusCode::CONFLICT);
    assert_eq!(call(&restarted,"GET",&format!("{import_path}?access={token}"),None,None,None).await.status(),StatusCode::CONFLICT);
    data::update_client(&db,&entry.connection_id,&entry.client_id,clients[0].config.clone()).await.unwrap();
    let replacement:Value=body(call(&restarted,"POST",&access_path,Some(&cookie),Some(PUBLIC_ORIGIN),Some(json!({"lifetime_seconds":60}))).await).await;
    let next_token=replacement["token"].as_str().unwrap();
    assert_eq!(replacement["import_url"],format!("{PUBLIC_ORIGIN}{import_path}?access={next_token}"));
    assert_eq!(call(&restarted,"GET",&format!("{import_path}?access={token}"),None,None,None).await.status(),StatusCode::UNAUTHORIZED);
    assert_eq!(call(&restarted,"GET",&format!("{import_path}?access={next_token}"),None,None,None).await.status(),StatusCode::OK);
    assert_eq!(bearer(&restarted,fetch_path,token).await.status(),StatusCode::UNAUTHORIZED);
    assert_eq!(bearer(&restarted,fetch_path,next_token).await.status(),StatusCode::OK);
    assert_eq!(call(&restarted,"DELETE",&access_path,Some(&cookie),Some(PUBLIC_ORIGIN),None).await.status(),StatusCode::NO_CONTENT);
    assert_eq!(bearer(&restarted,fetch_path,next_token).await.status(),StatusCode::UNAUTHORIZED);
    assert_eq!(call(&restarted,"GET",&format!("{import_path}?access={next_token}"),None,None,None).await.status(),StatusCode::UNAUTHORIZED);
    let last:Value=body(call(&restarted,"POST",&access_path,Some(&cookie),Some(PUBLIC_ORIGIN),Some(json!({"lifetime_seconds":60}))).await).await;
    let last_token=last["token"].as_str().unwrap();
    let now=connect_hub_server::now();
    sqlx::query("UPDATE subscription_access SET issued_at=?1,expires_at=?2")
        .bind(now-70).bind(now-10).execute(db.sqlite().unwrap()).await.unwrap();
    assert_eq!(call(&restarted,"GET",&format!("{import_path}?access={last_token}"),None,None,None).await.status(),StatusCode::UNAUTHORIZED);
    assert_eq!(call(&restarted,"DELETE",&group_path,Some(&cookie),Some(PUBLIC_ORIGIN),None).await.status(),StatusCode::NO_CONTENT);
    assert_eq!(bearer(&restarted,fetch_path,last_token).await.status(),StatusCode::UNAUTHORIZED);
    assert_eq!(call(&restarted,"POST",&saved_export,Some(&cookie),Some(PUBLIC_ORIGIN),Some(json!({"format":"links"}))).await.status(),StatusCode::NOT_FOUND);
    let single:Value=body(call(&app,"POST",export_path,Some(&cookie),Some(PUBLIC_ORIGIN),Some(json!({"format":"links","entries":[vless.clone()]}))).await).await;
    assert!(!single["data"].as_str().unwrap().contains(secret));
    let q:Value=body(call(&app,"POST",export_path,Some(&cookie),Some(PUBLIC_ORIGIN),Some(json!({"format":"qr","entries":[vless.clone()]}))).await).await;
    let svg=q["data"].as_str().unwrap();
    assert!(svg.starts_with("<svg") && !svg.contains(vless_profile["uri"].as_str().unwrap()));
    if std::env::var_os("CONNECT_HUB_QR_TEST").is_some() {
        let directory=tempfile::tempdir().unwrap();
        let svg_path=directory.path().join("profile.svg"); let png_path=directory.path().join("profile.png");
        std::fs::write(&svg_path,svg).unwrap();
        let width:i32=svg.split("width=\"").nth(1).unwrap().split('"').next().unwrap().parse().unwrap();
        let pixels=(width*8).to_string();
        let rendered=std::process::Command::new("rsvg-convert").args(["-w",&pixels,"-h",&pixels,"-o"]).arg(&png_path).arg(&svg_path).output().unwrap();
        assert!(rendered.status.success(),"published QR rasterization failed");
        let decoded=std::process::Command::new("zbarimg").args(["--quiet","--raw"]).arg(&png_path).output().unwrap();
        assert!(decoded.status.success(),"published QR independent decode failed");
        assert_eq!(decoded.stdout.strip_suffix(b"\n"),Some(vless_profile["uri"].as_str().unwrap().as_bytes()));
    }
    let mut inactive=clients[0].config.clone(); inactive.enabled=false;
    data::update_client(&db,&entry.connection_id,&entry.client_id,inactive).await.unwrap();
    // The disabled sole Trojan client makes that enabled listener invalid; the
    // export must not silently return a stale secret for either selection.
    assert_ne!(call(&app,"POST",export_path,Some(&cookie),Some(PUBLIC_ORIGIN),Some(request)).await.status(),StatusCode::OK);
}

#[tokio::test]
async fn vmess_publication_uses_a_separate_opt_in_and_verified_tls_profile_shape() {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use connect_hub_domain::PublishedVlessEntry;
    const PUBLIC_ORIGIN: &str = "https://panel.fixture.invalid:18443";
    let dir = tempfile::tempdir().unwrap();
    let db = data::open(&dir.path().join("vmess.sqlite")).await.unwrap();
    auth::create_admin(&db, "admin", PASSWORD.into()).await.unwrap();
    let hash = auth::hash("dummy fixture password".into()).await.unwrap();
    let token = auth::authenticate(&db, "admin", PASSWORD.into(), &hash).await.unwrap();
    let cookie = format!("{}={token}", auth::COOKIE);
    let state = http::AppState::with_xray(
        db, PUBLIC_ORIGIN.into(), Some("/nonexecuted/fixture/xray".into()),
    ).await.unwrap();
    state.configure_xray_publication(true).await.unwrap();
    let app = http::router(state.clone(), None);
    let endpoint = "/api/v1/network/vmess";
    assert_eq!(call(&app, "POST", endpoint, Some(&cookie), Some(PUBLIC_ORIGIN), None).await.status(), StatusCode::CONFLICT);
    state.configure_xray_routes(true, true).await.unwrap();
    let response = call(&app, "POST", endpoint, Some(&cookie), Some(PUBLIC_ORIGIN), None).await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let entry: PublishedVlessEntry = body(response).await;
    let url = format!("/api/v1/connections/{}/clients/{}/published-vmess", entry.connection_id, entry.client_id);
    assert_eq!(call(&app, "POST", &url, Some(&cookie), Some(ORIGIN), None).await.status(), StatusCode::FORBIDDEN);
    let profile: Value = body(call(&app, "POST", &url, Some(&cookie), Some(PUBLIC_ORIGIN), None).await).await;
    let encoded = profile["uri"].as_str().unwrap().strip_prefix("vmess://").unwrap();
    let data: Value = serde_json::from_slice(&STANDARD.decode(encoded).unwrap()).unwrap();
    assert_eq!(data["aid"], "0");
    assert_eq!(data["tls"], "tls");
    assert_eq!(data["net"], "ws");
    assert_eq!(data["path"], "/connect-re/vmess");
    assert_eq!(data["sni"], "panel.fixture.invalid");
    assert!(data.get("allowInsecure").is_none());
    assert_eq!(uuid::Uuid::parse_str(data["id"].as_str().unwrap()).unwrap().get_version_num(), 4);
}

#[tokio::test]
async fn password_rotation_requires_origin_and_current_password_then_revokes_every_session() {
    let (_directory, app, _) = app().await;
    let first = login(&app).await;
    let second = login(&app).await;
    let next = "local-rotated-fixture-password";
    let path = "/api/v1/auth/password";
    let payload = json!({"current_password":PASSWORD,"new_password":next});
    assert_eq!(call(&app, "POST", path, None, Some(ORIGIN), Some(payload.clone())).await.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(call(&app, "POST", path, Some(&first), Some("https://elsewhere.invalid"), Some(payload.clone())).await.status(), StatusCode::FORBIDDEN);
    assert_eq!(call(&app, "POST", path, Some(&first), Some(ORIGIN), Some(json!({
        "current_password":"fixture-wrong-current-password","new_password":next
    }))).await.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(call(&app, "POST", path, Some(&first), Some(ORIGIN), Some(json!({
        "current_password":PASSWORD,"new_password":"short"
    }))).await.status(), StatusCode::BAD_REQUEST);
    assert_eq!(call(&app, "GET", "/api/v1/auth/session", Some(&second), None, None).await.status(), StatusCode::OK);
    let response = call(&app, "POST", path, Some(&first), Some(ORIGIN), Some(payload)).await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert!(response.headers().get(header::SET_COOKIE).unwrap().to_str().unwrap().contains("Max-Age=0"));
    for cookie in [&first, &second] {
        assert_eq!(call(&app, "GET", "/api/v1/auth/session", Some(cookie), None, None).await.status(), StatusCode::UNAUTHORIZED);
    }
    for (password, expected) in [(PASSWORD, StatusCode::UNAUTHORIZED), (next, StatusCode::OK)] {
        assert_eq!(call(&app, "POST", "/api/v1/auth/login", None, Some(ORIGIN), Some(json!({
            "username":"admin","password":password
        }))).await.status(), expected);
    }
}

#[tokio::test]
async fn host_metrics_require_session_and_return_only_aggregate_observations() {
    let (_directory, app, _) = app().await;
    let endpoint = "/api/v1/dashboard/host";
    assert_eq!(call(&app, "GET", endpoint, None, None, None).await.status(), StatusCode::UNAUTHORIZED);
    let cookie = login(&app).await;
    let response = call(&app, "GET", endpoint, Some(&cookie), None, None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let data: Value = body(response).await;
    let expected = ["sampled_at","cpu_busy_percent","cpu_busy_tenths","memory","swap","load_average","logical_cpus","physical_cores","cpu_mhz","network_rx_bytes","network_tx_bytes","network_rx_packets","network_tx_packets","tcp_connections","udp_connections","disk_read_bytes","disk_write_bytes","online_keys","host_ipv4","host_ipv6","root_filesystem","root_filesystem_used_bytes","uptime_seconds","panel_rss_bytes","panel_threads"];
    let object=data.as_object().unwrap();
    assert_eq!(object.len(),expected.len());
    assert!(expected.into_iter().all(|key|object.contains_key(key)));
    let metrics: connect_hub_domain::HostMetrics = serde_json::from_value(data).unwrap();
    assert!(metrics.sampled_at > 0);
    assert!(metrics.cpu_busy_percent.is_none_or(|value| value <= 100));
    assert!(metrics.cpu_busy_tenths.is_none_or(|value| value <= 1000));
    assert!(metrics.host_ipv4.as_deref().is_none_or(|ip| ip.parse::<std::net::Ipv4Addr>().is_ok()));
    assert!(metrics.host_ipv6.as_deref().is_none_or(|ip| ip.parse::<std::net::Ipv6Addr>().is_ok()));
    #[cfg(target_os = "linux")]
    {
        let memory = metrics.memory.unwrap();
        assert!(memory.total_bytes > 0 && memory.available_bytes <= memory.total_bytes);
        let disk = metrics.root_filesystem.unwrap();
        assert!(disk.total_bytes > 0 && disk.available_bytes <= disk.total_bytes);
        assert!(metrics.uptime_seconds.is_some());
        let swap=metrics.swap.unwrap();
        assert!(swap.available_bytes<=swap.total_bytes);
        assert!(metrics.load_average.is_some());
        assert!(metrics.logical_cpus.is_some());
    }
}

#[tokio::test]
async fn host_history_is_authenticated_and_contains_real_bounded_samples() {
    let (_directory, app, _) = app().await;
    let endpoint = "/api/v1/dashboard/host/history";
    assert_eq!(call(&app, "GET", endpoint, None, None, None).await.status(), StatusCode::UNAUTHORIZED);
    let cookie = login(&app).await;
    for _ in 0..20 {
        let response = call(&app, "GET", endpoint, Some(&cookie), None, None).await;
        assert_eq!(response.status(), StatusCode::OK);
        let samples: Vec<connect_hub_domain::HostMetrics> = serde_json::from_value(body(response).await).unwrap();
        if let Some(last) = samples.last() {
            assert!(samples.len() <= 721 && last.sampled_at > 0);
            #[cfg(target_os = "linux")]
            assert!(last.memory.is_some() && last.root_filesystem.is_some());
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    panic!("background host history never produced a sample");
}


#[tokio::test]
async fn maintenance_inventory_is_auth_only_and_uses_a_fixed_component_list() {
    let (_directory, app, _) = app().await;
    let endpoint = "/api/v1/maintenance/components";
    assert_eq!(call(&app, "GET", endpoint, None, None, None).await.status(), StatusCode::UNAUTHORIZED);
    let cookie = login(&app).await;
    let response = call(&app, "GET", endpoint, Some(&cookie), None, None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let data: connect_hub_domain::ComponentInventory = serde_json::from_value(body(response).await).unwrap();
    assert!(data.checked_at > 0 && !data.panel_version.is_empty());
    let mut ids: Vec<_> = data.items.iter().map(|row| row.id.as_str()).collect();
    ids.sort_unstable();
    #[cfg(target_os = "linux")]
    assert_eq!(ids, ["acme", "awg", "base-files", "caddy", "caddy-managed", "connect-hub-re", "fail2ban", "forward", "hysteria2", "mtproto", "openssl", "sudoku", "tuic", "wg", "xray"]);
    #[cfg(not(target_os = "linux"))]
    assert_eq!(ids, ["acme", "awg", "base-files", "caddy", "connect-hub-re", "fail2ban", "forward", "mtproto", "openssl", "sudoku", "wg"]);
    #[cfg(target_os = "linux")]
    assert!(data.items.iter().any(|row| row.id == "caddy-managed" && row.candidate.is_none()));
    let endpoint="/api/v1/maintenance/os-plan";
    assert_eq!(call(&app,"GET",endpoint,None,None,None).await.status(),StatusCode::UNAUTHORIZED);
    let plan:connect_hub_domain::AptUpgradePlan=body(call(&app,"GET",endpoint,Some(&cookie),None,None).await).await;
    assert!(plan.checked_at>0 && matches!(plan.state.as_str(),"local_cache"|"unknown"));
    if plan.state=="unknown" { assert!(plan.upgrades.is_empty() && plan.new_dependencies.is_empty()); }
    let endpoint="/api/v1/maintenance/https-certificate";
    assert_eq!(call(&app,"GET",endpoint,None,None,None).await.status(),StatusCode::UNAUTHORIZED);
    let certificate:connect_hub_domain::HttpsCertificateStatus=body(call(&app,"GET",endpoint,Some(&cookie),None,None).await).await;
    assert_eq!(certificate.state,"not_configured");
    assert!(certificate.certificate.is_none() && certificate.verify_code.is_none());


}

#[tokio::test]
async fn node_heartbeat_rejects_admin_scope_wrong_origin_and_unauthorized_reports(){
    const HTTPS:&str="https://master.invalid:18443";
    let dir=tempfile::tempdir().unwrap();
    let db=data::open(&dir.path().join("node-heartbeat.sqlite")).await.unwrap();
    auth::create_admin(&db,"admin",PASSWORD.into()).await.unwrap();
    let dummy=auth::hash("dummy fixture password".into()).await.unwrap();
    let token=auth::authenticate(&db,"admin",PASSWORD.into(),&dummy).await.unwrap();
    let cookie=format!("{}={token}",auth::COOKIE);
    let server=http::router(http::AppState::new(db.clone(),HTTPS.into()).await.unwrap(),None);
    let root="/api/v1/network/nodes";
    let row:connect_hub_domain::NetworkNode=body(call(&server,"POST",root,Some(&cookie),Some(HTTPS),
        Some(json!({"name":"fixture","host":"node.invalid","port":18443}))).await).await;
    let base=format!("{root}/{}",row.id);
    let pair=format!("{base}/pair");let ping=format!("{base}/heartbeat");let health=format!("{base}/health");
    let draft=json!({"lifetime_seconds":600});
    let sample=json!({"version":"1.0.0","cpu_busy_percent":31,"memory":{"total_bytes":1024,"available_bytes":512},"uptime_seconds":123});
    assert_eq!(call(&server,"POST",&pair,None,Some(HTTPS),Some(draft.clone())).await.status(),StatusCode::UNAUTHORIZED);
    assert_eq!(call(&server,"POST",&pair,Some(&cookie),Some(ORIGIN),Some(draft.clone())).await.status(),StatusCode::FORBIDDEN);
    let grant:connect_hub_domain::NodePairGrant=body(call(&server,"POST",&pair,Some(&cookie),Some(HTTPS),Some(draft)).await).await;
    assert_eq!(grant.endpoint,format!("{HTTPS}{ping}"));
    async fn report(server:&Router,path:&str,token:&str,sample:Value)->StatusCode{
        server.clone().oneshot(Request::builder().method("POST").uri(path)
            .header(header::AUTHORIZATION,format!("Bearer {token}")).header(header::CONTENT_TYPE,"application/json")
            .body(Body::from(sample.to_string())).unwrap()).await.unwrap().status()
    }
    assert_eq!(call(&server,"POST",&ping,Some(&cookie),Some(HTTPS),Some(sample.clone())).await.status(),StatusCode::UNAUTHORIZED);
    assert_eq!(report(&server,&ping,&"0".repeat(64),sample.clone()).await,StatusCode::UNAUTHORIZED);
    assert_eq!(report(&server,&format!("{ping}?extra=1"),&grant.token,sample.clone()).await,StatusCode::UNAUTHORIZED);
    let mut invalid=sample.clone();invalid["cpu_busy_percent"]=json!(101);
    assert_eq!(report(&server,&ping,&grant.token,invalid).await,StatusCode::BAD_REQUEST);
    assert_eq!(report(&server,&ping,&grant.token,sample.clone()).await,StatusCode::NO_CONTENT);
    let observed:Value=body(call(&server,"GET",&health,Some(&cookie),None,None).await).await;
    assert_eq!(observed["state"],"online");assert_eq!(observed["sample"],sample);
    assert!(!observed.to_string().contains(&grant.token));
    let overview="/api/v1/network/nodes/overview";
    assert_eq!(call(&server,"GET",overview,None,None,None).await.status(),StatusCode::UNAUTHORIZED);
    let list:Value=body(call(&server,"GET",overview,Some(&cookie),None,None).await).await;
    assert_eq!(list[0]["node"]["id"],row.id);
    assert_eq!(list[0]["health"],observed);
    assert!(!list.to_string().contains(&grant.token));
    assert_eq!(server.clone().oneshot(Request::builder().uri("/api/v1/dashboard")
        .header(header::AUTHORIZATION,format!("Bearer {}",grant.token)).body(Body::empty()).unwrap()).await.unwrap().status(),StatusCode::UNAUTHORIZED);
    assert_eq!(call(&server,"DELETE",&pair,Some(&cookie),Some(HTTPS),None).await.status(),StatusCode::NO_CONTENT);
    assert_eq!(report(&server,&ping,&grant.token,sample).await,StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn xray_network_policy_requires_admin_and_exact_origin_and_persists(){
    let (_directory,app,db)=app().await;
    let path="/api/v1/network/xray-policy";
    assert_eq!(call(&app,"GET",path,None,None,None).await.status(),StatusCode::UNAUTHORIZED);
    let cookie=login(&app).await;
    let empty:Value=body(call(&app,"GET",path,Some(&cookie),None,None).await).await;
    assert_eq!(empty,json!({"rules":[],"resolvers":[]}));
    let missing_peer:Value=body(call(&app,"GET","/api/v1/network/xray-peer",Some(&cookie),None,None).await).await;
    assert!(missing_peer.is_null());
    let peer_policy=json!({"rules":[{"action":"peer","kind":"domain","value":"fixture.invalid"}],"resolvers":[]});
    assert_eq!(call(&app,"PUT",path,Some(&cookie),Some(ORIGIN),Some(peer_policy)).await.status(),StatusCode::CONFLICT);
    let policy=json!({"rules":[{"action":"reject","kind":"domain","value":"fixture.invalid"},{"action":"direct","kind":"cidr","value":"192.0.2.0/24"}],"resolvers":["192.0.2.53:53"]});
    assert_eq!(call(&app,"PUT",path,Some(&cookie),Some("http://other.invalid"),Some(policy.clone())).await.status(),StatusCode::FORBIDDEN);
    let response=call(&app,"PUT",path,Some(&cookie),Some(ORIGIN),Some(policy.clone())).await;
    assert_eq!(response.status(),StatusCode::OK);
    assert_eq!(body::<Value>(response).await,policy);
    let invalid=json!({"rules":[{"action":"reject","kind":"domain","value":"regexp:.*"}],"resolvers":[]});
    assert_eq!(call(&app,"PUT",path,Some(&cookie),Some(ORIGIN),Some(invalid)).await.status(),StatusCode::BAD_REQUEST);
    assert_eq!(serde_json::to_value(connect_hub_server::network_policy::load(&db).await.unwrap()).unwrap(),policy);
}

#[tokio::test]
async fn private_tunnel_is_disabled_without_local_policy_and_admin_scope(){
    let (_directory,app,_db)=app().await;
    let path="/api/v1/network/private-tunnel";
    assert_eq!(call(&app,"GET",path,None,None,None).await.status(),StatusCode::UNAUTHORIZED);
    let cookie=login(&app).await;
    let value:Value=body(call(&app,"GET",path,Some(&cookie),None,None).await).await;
    assert_eq!(value["phase"],"not_configured");
    assert_eq!(call(&app,"POST",path,Some(&cookie),Some("http://other.invalid"),Some(json!("start"))).await.status(),StatusCode::FORBIDDEN);
    assert_eq!(call(&app,"POST",path,Some(&cookie),Some(ORIGIN),Some(json!("start"))).await.status(),StatusCode::CONFLICT);
}

#[tokio::test]
async fn node_control_uses_separate_scoped_grant_and_no_admin_bearer(){
    const HTTPS:&str="https://master.invalid:18443";
    let dir=tempfile::tempdir().unwrap();let db=data::open(&dir.path().join("node-control.sqlite")).await.unwrap();
    auth::create_admin(&db,"admin",PASSWORD.into()).await.unwrap();
    let dummy=auth::hash("dummy fixture password".into()).await.unwrap();let token=auth::authenticate(&db,"admin",PASSWORD.into(),&dummy).await.unwrap();
    let cookie=format!("{}={token}",auth::COOKIE);let server=http::router(http::AppState::new(db.clone(),HTTPS.into()).await.unwrap(),None);
    let node:connect_hub_domain::NetworkNode=body(call(&server,"POST","/api/v1/network/nodes",Some(&cookie),Some(HTTPS),Some(json!({"name":"fixture","host":"node.invalid","port":18443}))).await).await;
    let base=format!("/api/v1/network/nodes/{}/control",node.id);let jobs=format!("{base}/jobs");let poll=format!("{base}/poll");
    let draft=json!({"engine":"private-tunnel","allow_changes":false,"lifetime_seconds":600});
    assert_eq!(call(&server,"POST",&base,None,Some(HTTPS),Some(draft.clone())).await.status(),StatusCode::UNAUTHORIZED);
    assert_eq!(call(&server,"POST",&base,Some(&cookie),Some(ORIGIN),Some(draft.clone())).await.status(),StatusCode::FORBIDDEN);
    let grant:connect_hub_domain::NodeControlGrant=body(call(&server,"POST",&base,Some(&cookie),Some(HTTPS),Some(draft)).await).await;
    assert_eq!(grant.endpoint,format!("{HTTPS}{poll}"));
    assert_eq!(call(&server,"POST",&jobs,Some(&cookie),Some(HTTPS),Some(json!("stop"))).await.status(),StatusCode::CONFLICT);
    assert_eq!(call(&server,"POST",&jobs,Some(&cookie),Some(HTTPS),Some(json!("status"))).await.status(),StatusCode::OK);
    let req=|path:&str,key:&str|Request::builder().method("POST").uri(path).header(header::AUTHORIZATION,format!("Bearer {key}")).header(header::CONTENT_TYPE,"application/json").body(Body::from(json!({"ack":null}).to_string())).unwrap();
    let wrong=server.clone().oneshot(req(&poll,&"0".repeat(64))).await.unwrap();assert_eq!(wrong.status(),StatusCode::UNAUTHORIZED);
    let query=server.clone().oneshot(req(&format!("{poll}?x=1"),&grant.token)).await.unwrap();assert_eq!(query.status(),StatusCode::UNAUTHORIZED);
    let result=server.clone().oneshot(req(&poll,&grant.token)).await.unwrap();assert_eq!(result.status(),StatusCode::OK);
    let job:Value=body(result).await;assert_eq!(job["action"],"status");assert_eq!(job["engine"],"private-tunnel");
    let response=server.clone().oneshot(Request::builder().uri("/api/v1/dashboard").header(header::AUTHORIZATION,format!("Bearer {}",grant.token)).body(Body::empty()).unwrap()).await.unwrap();
    assert_eq!(response.status(),StatusCode::UNAUTHORIZED);
    let state:Value=body(call(&server,"GET",&base,Some(&cookie),None,None).await).await;
    assert_eq!(state["job_state"],"claimed");assert!(!state.to_string().contains(&grant.token));
    assert_eq!(call(&server,"DELETE",&base,Some(&cookie),Some(HTTPS),None).await.status(),StatusCode::NO_CONTENT);
    let result=server.clone().oneshot(req(&poll,&grant.token)).await.unwrap();assert_eq!(result.status(),StatusCode::UNAUTHORIZED);
    for engine in ["sudoku","mtproto"] {
        let grant:connect_hub_domain::NodeControlGrant=body(call(&server,"POST",&base,Some(&cookie),Some(HTTPS),Some(json!({"engine":engine,"allow_changes":true,"lifetime_seconds":600}))).await).await;
        assert_eq!(call(&server,"POST",&jobs,Some(&cookie),Some(HTTPS),Some(json!("restart"))).await.status(),StatusCode::OK);
        let claimed:Value=body(server.clone().oneshot(req(&poll,&grant.token)).await.unwrap()).await;
        assert_eq!(claimed["engine"],engine);assert_eq!(claimed["action"],"restart");
        assert_eq!(call(&server,"DELETE",&base,Some(&cookie),Some(HTTPS),None).await.status(),StatusCode::NO_CONTENT);
    }
}

#[tokio::test]
async fn port_diagnostics_are_authenticated_read_only_and_redact_settings() {
    use connect_hub_domain::PortDiagnostics;
    let (_directory, app, db) = app().await;
    let path = "/api/v1/network/ports";
    assert_eq!(call(&app, "GET", path, None, None, None).await.status(), StatusCode::UNAUTHORIZED);
    let cookie = login(&app).await;
    let mut draft = connection("diagnostic");
    draft["enabled"] = json!(true);
    draft["settings"] = json!({"private_key": "do-not-export-this"});
    data::create_connection(&db, serde_json::from_value(draft).unwrap()).await.unwrap();
    let response = call(&app, "GET", path, Some(&cookie), None, None).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let raw: Value = body(response).await;
    assert!(!raw.to_string().contains("do-not-export-this"));
    let report: PortDiagnostics = serde_json::from_value(raw).unwrap();
    assert_eq!(report.configured.len(), 1);
    assert_eq!(report.configured[0].socket.port, 443);
    assert!(report.captured_at > 0);
    assert_eq!(call(&app, "POST", path, Some(&cookie), Some(ORIGIN), Some(json!({}))).await.status(), StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test]
async fn native_subscriptions_and_monitoring_tokens_without_legacy_xray_edge(){
    use connect_hub_domain::{ConnectionDraft,ClientDraft,Protocol};
    use base64::{Engine as _,engine::general_purpose::STANDARD};
    const HOST:&str="https://panel.fixture.invalid:18443";
    let dir=tempfile::tempdir().unwrap();
    let db=data::open(&dir.path().join("native-sub.sqlite")).await.unwrap();
    auth::create_admin(&db,"admin",PASSWORD.into()).await.unwrap();
    let hash=auth::hash("dummy fixture password".into()).await.unwrap();
    let cookie=format!("{}={}",auth::COOKIE,auth::authenticate(&db,"admin",PASSWORD.into(),&hash).await.unwrap());
    let mut state=http::AppState::new(db.clone(),HOST.into()).await.unwrap();
    http::AppState::enable_subscription_urls(&mut state).await.unwrap();
    let app=http::router(state,None);
    let r=data::create_connection(&db,ConnectionDraft{name:"Telegram".into(),protocol:Protocol::Mtproto,
        listen:"0.0.0.0".parse().unwrap(),port:20001,enabled:true,settings:json!({"fake_tls_domain":"example.test","public_listener":true})}).await.unwrap();
    let c=data::create_client(&db,&r.id,ClientDraft{name:"Phone".into(),enabled:true,quota_bytes:None,
        expires_at:None,credentials:json!({"secret":"0123456789abcdef0123456789abcdef"})}).await.unwrap();
    let v=data::create_connection(&db,ConnectionDraft{name:"XHTTP".into(),protocol:Protocol::Vless,
        listen:"0.0.0.0".parse().unwrap(),port:20002,enabled:true,settings:json!({"public_listener":true,
        "transport":{"network":"xhttp","path":"/secure","mode":"auto"},
        "security":{"type":"reality","target":"example.test:443","server_names":["example.test"],
        "private_key":"AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA","short_ids":["0123456789abcdef"]}})}).await.unwrap();
    let vc=data::create_client(&db,&v.id,ClientDraft{name:"Laptop".into(),enabled:true,quota_bytes:None,
        expires_at:None,credentials:json!({"id":"93640058-3f65-43d9-820f-668c361d3055"})}).await.unwrap();
    let selected_v=json!({"connection_id":v.id,"client_id":vc.id});
    let chosen=json!({"connection_id":r.id,"client_id":c.id});
    let choices:Value=body(call(&app,"GET","/api/v1/subscriptions/published/clients",Some(&cookie),None,None).await).await;
    assert!(choices["clients"].as_array().unwrap().iter().any(|e|e["selection"]==chosen));
    assert!(choices["clients"].as_array().unwrap().iter().any(|e|e["selection"]==selected_v));
    let groups="/api/v1/subscriptions/saved";
    let group:Value=body(call(&app,"POST",groups,Some(&cookie),Some(HOST),Some(json!({"name":"Telegram","entries":[chosen.clone()]}))).await).await;
    let group_path=format!("{groups}/{}",group["id"].as_str().unwrap());
    assert_eq!(call(&app,"PUT",&group_path,Some(&cookie),Some(HOST),Some(json!({"name":"Telegram devices","entries":[chosen,selected_v]}))).await.status(),StatusCode::OK);
    let access:Value=body(call(&app,"POST",&format!("{group_path}/access"),Some(&cookie),Some(HOST),Some(json!({"lifetime_seconds":31536000}))).await).await;
    let token=access["token"].as_str().unwrap();
    let response=call(&app,"GET",&format!("/api/v1/subscriptions/import?access={token}"),None,None,None).await;
    assert_eq!(response.status(),StatusCode::OK);
    assert_eq!(response.headers()["profile-title"],format!("base64:{}",STANDARD.encode("Telegram devices")));
    let data=to_bytes(response.into_body(),1024*1024).await.unwrap();
    let text=String::from_utf8(STANDARD.decode(data).unwrap()).unwrap();
    assert!(text.starts_with("tg://proxy?server=panel.fixture.invalid&port=20001&secret=ee"));
    assert!(text.contains("vless://93640058-3f65-43d9-820f-668c361d3055@panel.fixture.invalid:20002?"));
    assert!(text.contains("type=xhttp&security=reality"));
    assert!(!text.contains("AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA"));
    let tokens="/api/v1/settings/integration-tokens";
    let grant:Value=body(call(&app,"POST",tokens,Some(&cookie),Some(HOST),Some(json!({"name":"monitor","enabled":true}))).await).await;
    let monitor=grant["token"].as_str().unwrap();
    let get=|path:&str,bearer:&str|Request::builder().uri(path).header(header::AUTHORIZATION,format!("Bearer {bearer}")).body(Body::empty()).unwrap();
    assert_eq!(app.clone().oneshot(get("/api/v1/integrations/status",monitor)).await.unwrap().status(),StatusCode::OK);
    assert_eq!(app.clone().oneshot(get("/api/v1/connections",monitor)).await.unwrap().status(),StatusCode::UNAUTHORIZED);
    assert_eq!(app.clone().oneshot(get("/api/v1/subscriptions/fetch",monitor)).await.unwrap().status(),StatusCode::UNAUTHORIZED);
    assert_eq!(app.clone().oneshot(get("/api/v1/integrations/status",token)).await.unwrap().status(),StatusCode::UNAUTHORIZED);
    let key_path=format!("{tokens}/{}",grant["record"]["id"].as_str().unwrap());
    assert_eq!(call(&app,"PUT",&key_path,Some(&cookie),Some(HOST),Some(json!({"name":"monitor","enabled":false}))).await.status(),StatusCode::OK);
    assert_eq!(app.clone().oneshot(get("/api/v1/integrations/status",monitor)).await.unwrap().status(),StatusCode::UNAUTHORIZED);
    assert_eq!(call(&app,"DELETE",&key_path,Some(&cookie),Some(HOST),None).await.status(),StatusCode::NO_CONTENT);
}
