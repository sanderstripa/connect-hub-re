//! Integration against an isolated, private, disposable PostgreSQL server in CI.
use axum::{Router,body::{Body,to_bytes},http::{Request,StatusCode,header}};
use connect_hub_domain::{Client,Connection,ConnectionDraft,ClientDraft,Protocol,RuntimeStatus,RuntimePhase};
use connect_hub_server::{auth,data,http,forward::ForwardOptions};
use serde_json::{Value,json};
use std::{path::PathBuf,time::Duration};
use tokio::{net::{TcpListener,TcpStream},io::{AsyncReadExt,AsyncWriteExt},time::timeout};
use tower::ServiceExt;
const ORIGIN:&str="http://127.0.0.1:8080";
const PASSWORD:&str="postgres-fixture-only-password";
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
async fn target()->data::Store{
    let path=PathBuf::from(std::env::var("CONNECT_HUB_PG_TEST_SOCKET").expect("private disposable socket fixture"));
    let port=std::env::var("CONNECT_HUB_PG_TEST_PORT").unwrap().parse().unwrap();
    data::open_postgres(&path,port,"ch_fixture_db","ch_fixture").await.unwrap()
}
#[tokio::test]
#[ignore="requires a dedicated disposable PostgreSQL cluster"]
async fn postgres_copy_api_runtime_and_reopen(){
    let pg=target().await;
    assert!(pg.is_postgres());assert_eq!(data::admin_count(&pg).await.unwrap(),0);
    data::ping(&pg).await.unwrap();
    let dir=tempfile::tempdir().unwrap();
    let source=dir.path().join("source.sqlite");
    let sqlite=data::open(&source).await.unwrap();
    auth::create_admin(&sqlite,"admin",PASSWORD.into()).await.unwrap();
    let dummy=auth::hash("dummy-password-only".into()).await.unwrap();
    let session=auth::authenticate(&sqlite,"admin",PASSWORD.into(),&dummy).await.unwrap();
    let mut fixtures=Vec::new();
    for (i,proto) in Protocol::ALL.into_iter().enumerate(){
        let draft=ConnectionDraft{name:format!("source-{i}"),protocol:proto,listen:"127.0.0.1".parse().unwrap(),port:20000+i as u16,enabled:false,settings:json!({"fixture":{"index":i,"unknown":"проверка"}})};
        let c=data::create_connection(&sqlite,draft).await.unwrap();
        let client=data::create_client(&sqlite,&c.id,ClientDraft{name:format!("device-{i}"),enabled:i%2==0,quota_bytes:Some(9_000_000_000),expires_at:Some(4_000_000_000),credentials:json!({"key":format!("synthetic-only-{i}"),"other":[true,null]})}).await.unwrap();
        fixtures.push((c,client));
    }
    let source_app = http::router(http::AppState::new(sqlite.clone(), ORIGIN.into()).await.unwrap(), None);
    let source_cookie = format!("{}={session}", auth::COOKIE);
    let created_node = call(&source_app, "POST", "/api/v1/network/nodes", Some(&source_cookie), Some(ORIGIN),
        Some(json!({"name":"fixture node","host":"registry-fixture.invalid","port":443}))).await;
    assert_eq!(created_node.status(), StatusCode::CREATED);
    let expected_node: connect_hub_domain::NetworkNode = body(created_node).await;
    sqlx::query("INSERT INTO node_heartbeat(node_id,token_hash,origin,issued_at,expires_at) VALUES($1,$2,'https://panel.fixture.invalid:18443',10,100)")
        .bind(&expected_node.id).bind("c".repeat(64)).execute(sqlite.sqlite().unwrap()).await.unwrap();
    sqlx::query("INSERT INTO node_control(node_id,token_hash,origin,engine,allow_changes,issued_at,expires_at) VALUES($1,$2,'https://panel.fixture.invalid:18443','xray',1,10,100)")
        .bind(&expected_node.id).bind("d".repeat(64)).execute(sqlite.sqlite().unwrap()).await.unwrap();
    let observed_generation=uuid::Uuid::new_v4().to_string();
    sqlx::query("INSERT INTO xray_observed_usage(client_id,generation,uplink_total,downlink_total,uplink_last,downlink_last,sampled_at) VALUES($1,$2,17,29,7,9,10)")
        .bind(&fixtures[0].1.id).bind(&observed_generation).execute(sqlite.sqlite().unwrap()).await.unwrap();
    let group_id=uuid::Uuid::new_v4().to_string();
    let members=json!([{"connection_id":fixtures[0].0.id,"client_id":fixtures[0].1.id}]).to_string();
    sqlx::query("INSERT INTO saved_subscriptions(slot,id,name,entries) VALUES(1,$1,'fixture group',$2)")
        .bind(&group_id).bind(&members).execute(sqlite.sqlite().unwrap()).await.unwrap();
    sqlx::query("INSERT INTO subscription_access(group_id,token_hash,origin,issued_at,expires_at) VALUES($1,$2,'https://panel.fixture.invalid:18443',10,100)")
        .bind(&group_id).bind("b".repeat(64)).execute(sqlite.sqlite().unwrap()).await.unwrap();
    let policy=json!({"rules":[{"action":"reject","kind":"domain","value":"fixture.invalid"}],"resolvers":["192.0.2.53:53"]});
    assert_eq!(call(&source_app,"PUT","/api/v1/network/xray-policy",Some(&source_cookie),Some(ORIGIN),Some(policy.clone())).await.status(),StatusCode::OK);
    let before_with_policy=data::runtime_snapshot_with_policy(&sqlite,true).await.unwrap();
    let before=before_with_policy.0.clone();
    // Copy an actual consistent offline backup, never the active WAL file:
    // the overview sampler can write to the live fixture until shutdown.
    let backup=tempfile::Builder::new().prefix("copy-fixture-").suffix(".sqlite").tempfile_in(dir.path()).unwrap();
    sqlx::query("VACUUM INTO ?1").bind(backup.path().to_str().unwrap()).execute(sqlite.sqlite().unwrap()).await.unwrap();
    drop(source_app);
    sqlite.close().await;
    let source=backup.path().to_path_buf();
    let original=std::fs::read(&source).unwrap();

    // Force a destination insert failure after administrators and connection rows
    // have been inserted, with a fixture-only constraint, rather than altering
    // SQLite internals or making an unsafe file copy of a WAL-mode database.
    let pool=pg.postgres().unwrap();
    sqlx::query("ALTER TABLE clients ADD CONSTRAINT fixture_copy_failure CHECK (name <> 'device-12')").execute(pool).await.unwrap();
    let error=data::copy_sqlite_to_postgres(&source,&pg).await.unwrap_err();
    assert!(error.to_string().contains("client copy failed"));
    assert_eq!(data::admin_count(&pg).await.unwrap(),0);
    assert!(data::runtime_snapshot(&pg).await.unwrap().is_empty());
    assert_eq!(original,std::fs::read(&source).unwrap(),"source was modified during failed copy");
    sqlx::query("ALTER TABLE clients DROP CONSTRAINT fixture_copy_failure").execute(pool).await.unwrap();

    let report=data::copy_sqlite_to_postgres(&source,&pg).await.unwrap();
    assert_eq!(report.network_nodes, 1);
    assert_eq!(report.saved_subscriptions, 1);
    assert_eq!(report.observed_usage_rows, 1);
    let observed: (String,i64,i64,i64,i64,i64) = sqlx::query_as("SELECT generation,uplink_total,downlink_total,uplink_last,downlink_last,sampled_at FROM xray_observed_usage WHERE client_id=$1")
        .bind(&fixtures[0].1.id).fetch_one(pg.postgres().unwrap()).await.unwrap();
    assert_eq!(observed,(observed_generation,17,29,7,9,10));
    assert_eq!(report.subscription_access_not_copied, 1);
    let access_count:i64=sqlx::query_scalar("SELECT count(*) FROM subscription_access").fetch_one(pg.postgres().unwrap()).await.unwrap();
    assert_eq!(access_count,0);
    assert_eq!(serde_json::to_value(connect_hub_server::network_policy::load(&pg).await.unwrap()).unwrap(),policy);
    let pairing_count:i64=sqlx::query_scalar("SELECT count(*) FROM node_heartbeat").fetch_one(pg.postgres().unwrap()).await.unwrap();
    assert_eq!(pairing_count,0);
    let control_count:i64=sqlx::query_scalar("SELECT count(*) FROM node_control").fetch_one(pg.postgres().unwrap()).await.unwrap();
    assert_eq!(control_count,0);
    let saved:(String,String)=sqlx::query_as("SELECT id,entries FROM saved_subscriptions")
        .fetch_one(pg.postgres().unwrap()).await.unwrap();
    assert_eq!(saved,(group_id,members));
    let target_app = http::router(http::AppState::new(pg.clone(), ORIGIN.into()).await.unwrap(), None);
    let target_cookie = login(&target_app).await;
    let copied: Vec<connect_hub_domain::NetworkNode> = body(call(
        &target_app, "GET", "/api/v1/network/nodes", Some(&target_cookie), None, None
    ).await).await;
    assert_eq!(copied, vec![expected_node]);

    assert_eq!((report.administrators,report.connections,report.clients,report.sessions_not_copied),(1,13,13,1));
    assert_eq!(original,std::fs::read(&source).unwrap(),"source was modified");
    assert_eq!(before,data::runtime_snapshot(&pg).await.unwrap(),"configuration or credential parity failed");
    assert_eq!(before_with_policy,data::runtime_snapshot_with_policy(&pg,true).await.unwrap(),"atomic configuration and Xray policy snapshot parity failed");
    assert!(auth::identity(&pg,&session).await.is_err(),"old SQLite session leaked into PostgreSQL");
    assert!(data::copy_sqlite_to_postgres(&source,&pg).await.is_err(),"nonempty destination overwritten");
    assert_eq!(before,data::runtime_snapshot(&pg).await.unwrap());

    const PUBLIC_ORIGIN: &str = "https://panel.fixture.invalid:18443";
    let pub_state = http::AppState::with_xray(pg.clone(), PUBLIC_ORIGIN.into(), Some("/nonexecuted/fixture/xray".into())).await.unwrap();
    pub_state.enable_xray_publication().await.unwrap();
    let pub_app = http::router(pub_state, None);
    let node_control_path=format!("/api/v1/network/nodes/{}/control",copied[0].id);
    let node_grant:connect_hub_domain::NodeControlGrant=body(call(&pub_app,"POST",&node_control_path,Some(&target_cookie),Some(PUBLIC_ORIGIN),
        Some(json!({"engine":"xray","allow_changes":false,"allow_inventory":true,"lifetime_seconds":600}))).await).await;
    assert_eq!(call(&pub_app,"POST",&format!("{node_control_path}/jobs"),Some(&target_cookie),Some(PUBLIC_ORIGIN),Some(json!("status"))).await.status(),StatusCode::OK);
    let poll=Request::builder().method("POST").uri(format!("{node_control_path}/poll")).header(header::AUTHORIZATION,format!("Bearer {}",node_grant.token))
                .header(header::CONTENT_TYPE,"application/json").body(Body::from(json!({"ack":null,"inventory":{"kind":"selected",
            "entries":[{"id":fixtures[0].0.id,"name":"PG inventory fixture","protocol":"vless","listen":"127.0.0.1","port":20000,"enabled":false,"clients":1}],
            "missing_selected":0,"truncated":false}}).to_string())).unwrap();
    let result=pub_app.clone().oneshot(poll).await.unwrap();
    assert_eq!(result.status(),StatusCode::OK);let claimed:Value=body(result).await;assert_eq!(claimed["action"],"status");
    let inventory:Value=body(call(&pub_app,"GET",&node_control_path,Some(&target_cookie),None,None).await).await;
    assert_eq!(inventory["inventory"]["entries"][0]["name"],"PG inventory fixture");
    assert_eq!(call(&pub_app,"DELETE",&node_control_path,Some(&target_cookie),Some(PUBLIC_ORIGIN),None).await.status(),StatusCode::NO_CONTENT);
    for engine in ["sudoku","mtproto"] {
        let grant:connect_hub_domain::NodeControlGrant=body(call(&pub_app,"POST",&node_control_path,Some(&target_cookie),Some(PUBLIC_ORIGIN),
            Some(json!({"engine":engine,"allow_changes":false,"lifetime_seconds":600}))).await).await;
        assert_eq!(serde_json::to_value(grant.engine).unwrap(),engine);
        assert_eq!(call(&pub_app,"DELETE",&node_control_path,Some(&target_cookie),Some(PUBLIC_ORIGIN),None).await.status(),StatusCode::NO_CONTENT);
    }
    let response = call(&pub_app,"POST","/api/v1/network/vless",Some(&target_cookie),Some(PUBLIC_ORIGIN),None).await;
    assert_eq!(response.status(),StatusCode::CREATED);
    let entry:connect_hub_domain::PublishedVlessEntry=body(response).await;
    let group=call(&pub_app,"POST","/api/v1/subscriptions/saved",Some(&target_cookie),Some(PUBLIC_ORIGIN),Some(json!({"name":"PG private fixture","entries":[entry.clone()]}))).await;
    assert_eq!(group.status(),StatusCode::CREATED);
    let group:Value=body(group).await;
    let group_path=format!("/api/v1/subscriptions/saved/{}",group["id"].as_str().unwrap());
    let export:Value=body(call(&pub_app,"POST",&format!("{group_path}/export"),Some(&target_cookie),Some(PUBLIC_ORIGIN),Some(json!({"format":"links"}))).await).await;
    assert!(export["data"].as_str().unwrap().starts_with("vless://"));
    let access_path=format!("{group_path}/access");
    let access:Value=body(call(&pub_app,"POST",&access_path,Some(&target_cookie),Some(PUBLIC_ORIGIN),Some(json!({"lifetime_seconds":60}))).await).await;
    let fetch=Request::builder().uri("/api/v1/subscriptions/fetch").header(header::AUTHORIZATION,format!("Bearer {}",access["token"].as_str().unwrap())).body(Body::empty()).unwrap();
    let fetched=pub_app.clone().oneshot(fetch).await.unwrap();
    assert_eq!(fetched.status(),StatusCode::OK);
    use base64::{Engine as _,engine::general_purpose::STANDARD};
    let encoded=to_bytes(fetched.into_body(),1024*1024).await.unwrap();
    assert!(STANDARD.decode(encoded).unwrap()==export["data"].as_str().unwrap().as_bytes());
    assert_eq!(call(&pub_app,"DELETE",&group_path,Some(&target_cookie),Some(PUBLIC_ORIGIN),None).await.status(),StatusCode::NO_CONTENT);
    data::delete_connection(&pg,&entry.connection_id).await.unwrap();
    let target_socket=TcpListener::bind("127.0.0.1:0").await.unwrap();let echo_addr=target_socket.local_addr().unwrap();
    let echo_task=tokio::spawn(async move{let (mut s,_)=target_socket.accept().await.unwrap();let (mut r,mut w)=s.split();tokio::io::copy(&mut r,&mut w).await.unwrap();});
    let options=ForwardOptions{local_targets:vec![echo_addr]};
    let app=http::router(http::AppState::with_networks(pg.clone(),ORIGIN.into(),None,None,false,None,None,None,None,None,Some(options)).await.unwrap(),None);
    assert_eq!(call(&app,"GET","/api/v1/health",None,None,None).await.status(),StatusCode::OK);
    let cookie=login(&app).await;
    let dashboard:Value=body(call(&app,"GET","/api/v1/dashboard",Some(&cookie),None,None).await).await;
    assert_eq!(dashboard["connections"],13);assert_eq!(dashboard["clients"],13);
    let old=&fixtures[0].0;let client=&fixtures[0].1;
    let path=format!("/api/v1/connections/{}",old.id);
    let mut updated=client.config.clone();updated.name="renamed-device".into();
    let response=call(&app,"PUT",&format!("{path}/clients/{}",client.id),Some(&cookie),Some(ORIGIN),Some(serde_json::to_value(updated).unwrap())).await;
    assert_eq!(response.status(),StatusCode::OK);
    let changed:Client=body(response).await;assert_eq!(changed.config.name,"renamed-device");
    assert_eq!(call(&app,"DELETE",&path,Some(&cookie),Some(ORIGIN),None).await.status(),StatusCode::NO_CONTENT);
    assert!(data::get_client(&pg,&old.id,&client.id).await.is_err(),"foreign key cascade failed");
    // The same private export endpoint uses the PostgreSQL snapshot and
    // preserves the selected account's credential. Remove the fixture after.
    let sub_c=data::create_connection(&pg,ConnectionDraft{name:"postgres-subscription".into(),protocol:Protocol::Mtproto,listen:"127.0.0.1".parse().unwrap(),port:21100,enabled:true,settings:json!({"fake_tls_domain":"example.test"})}).await.unwrap();
    let sub_p=data::create_client(&pg,&sub_c.id,ClientDraft{name:"sample".into(),enabled:true,quota_bytes:None,expires_at:None,credentials:json!({"secret":"0123456789abcdef0123456789abcdef"})}).await.unwrap();
    let response=call(&app,"POST","/api/v1/subscriptions/export",Some(&cookie),Some(ORIGIN),Some(json!({"format":"links","entries":[{"connection_id":sub_c.id,"client_id":sub_p.id,"server_host":"example.test"}]}))).await;
    assert_eq!(response.status(),StatusCode::OK);
    let links:Value=body(response).await;
    let native=connect_hub_server::mtproto::profile(&sub_c,&sub_p,&connect_hub_domain::MtprotoProfileRequest{server_host:"example.test".into()},connect_hub_server::now()).unwrap().link+"\n";
    assert!(links["data"].as_str()==Some(native.as_str()),"export must preserve native link");
    let mut listener=sub_c.config.clone();listener.name="replacement listener".into();listener.port=21101;
    let resp=call(&app,"POST",&format!("/api/v1/connections/{}/apply",sub_c.id),Some(&cookie),Some(ORIGIN),Some(serde_json::to_value(&listener).unwrap())).await;
    assert_eq!(resp.status(),StatusCode::OK);
    let listener_result:connect_hub_domain::ConnectionApplyResult=body(resp).await;
    assert_eq!(listener_result.connection_id,sub_c.id);assert!(!listener_result.restart_needed);
    let saved_listener=data::get_connection(&pg,&sub_c.id).await.unwrap();
    assert_eq!(saved_listener.config,listener);
    assert!(matches!(data::save_connection_candidate(&pg,&sub_c,&sub_c).await,Err(data::StoreError::Conflict)));
    let apply_path=format!("/api/v1/connections/{}/clients/apply",sub_c.id);
    let mut replacement=sub_p.config.clone();
    replacement.name="replacement".into();
    let resp=call(&app,"POST",&apply_path,Some(&cookie),Some(ORIGIN),Some(json!({"client_id":sub_p.id,"draft":replacement}))).await;
    assert_eq!(resp.status(),StatusCode::OK);
    let applied:connect_hub_domain::ClientApplyResult=body(resp).await;
    assert_eq!(applied.client_id,sub_p.id);
    assert_eq!(data::get_client(&pg,&sub_c.id,&sub_p.id).await.unwrap().config.name,"replacement");
    let revoke_path=format!("/api/v1/connections/{}/clients/{}/revoke",sub_c.id,sub_p.id);
    let response=call(&app,"POST",&revoke_path,Some(&cookie),Some(ORIGIN),None).await;
    assert_eq!(response.status(),StatusCode::OK);
    let revoked:connect_hub_domain::ClientRevocation=body(response).await;
    assert_eq!(revoked.client_id,sub_p.id);
    let saved=data::get_client(&pg,&sub_c.id,&sub_p.id).await.unwrap();
    assert!(!saved.config.enabled);
    assert_eq!(saved.config.credentials,sub_p.config.credentials);
    data::delete_connection(&pg,&sub_c.id).await.unwrap();
    // Run native forwarding from the PostgreSQL-backed runtime snapshot.
    let port=loop{let socket=TcpListener::bind("127.0.0.1:0").await.unwrap();let p=socket.local_addr().unwrap().port();if !(20000..20013).contains(&p){break p;}};
    let create=call(&app,"POST","/api/v1/connections",Some(&cookie),Some(ORIGIN),Some(json!({"name":"postgres-forward","protocol":"dokodemo-door","listen":"127.0.0.1","port":port,"enabled":true,"settings":{"address":"127.0.0.1","port":echo_addr.port(),"network":"tcp"}}))).await;
    assert_eq!(create.status(),StatusCode::CREATED);
    let created:Connection=body(create).await;
    let response=call(&app,"POST","/api/v1/runtime/forward",Some(&cookie),Some(ORIGIN),Some(json!("start"))).await;
    assert_eq!(response.status(),StatusCode::OK);
    let running:RuntimeStatus=body(response).await;assert_eq!(running.phase,RuntimePhase::Running);
    timeout(Duration::from_secs(3),async{
        let mut s=TcpStream::connect(("127.0.0.1",port)).await.unwrap();s.write_all(b"pg-proof").await.unwrap();
        let mut reply=[0;8];s.read_exact(&mut reply).await.unwrap();assert_eq!(&reply,b"pg-proof");
    }).await.unwrap();
    let response=call(&app,"POST","/api/v1/runtime/forward",Some(&cookie),Some(ORIGIN),Some(json!("stop"))).await;
    assert_eq!(response.status(),StatusCode::OK);
    assert_eq!(call(&app,"POST","/api/v1/auth/logout",Some(&cookie),Some(ORIGIN),None).await.status(),StatusCode::NO_CONTENT);
    assert_eq!(call(&app,"GET","/api/v1/dashboard",Some(&cookie),None,None).await.status(),StatusCode::UNAUTHORIZED);
    drop(app);pg.close().await;echo_task.abort();
    let reopened=target().await;
    assert_eq!(data::get_connection(&reopened,&created.id).await.unwrap(),created);
    assert_eq!(data::admin_count(&reopened).await.unwrap(),1);
    let after=data::dashboard(&reopened).await.unwrap();assert_eq!((after.connections,after.clients,after.enabled_connections),(13,12,1));
    let second = auth::authenticate(&reopened, "admin", PASSWORD.into(), &dummy).await.unwrap();
    let replacement = "postgres-new-fixture-password";
    let (rotated, concurrent) = tokio::join!(
        auth::rotate_password(&reopened, &second, PASSWORD.into(), replacement.into()),
        auth::authenticate(&reopened, "admin", PASSWORD.into(), &dummy)
    );
    rotated.unwrap();
    assert!(auth::identity(&reopened, &second).await.is_err());
    match concurrent {
        Ok(token) => assert!(auth::identity(&reopened, &token).await.is_err(), "old login survived commit"),
        Err(auth::AuthError::Invalid) => {},
        Err(error) => panic!("unexpected concurrent login failure: {error}"),
    }
    assert!(matches!(auth::authenticate(&reopened, "admin", PASSWORD.into(), &dummy).await, Err(auth::AuthError::Invalid)));
    let current = auth::authenticate(&reopened, "admin", replacement.into(), &dummy).await.unwrap();
    assert_eq!(auth::identity(&reopened, &current).await.unwrap(), "admin");
    reopened.close().await;
}

#[tokio::test]
#[ignore="requires disposable PostgreSQL with TLS and an empty restore database"]
async fn postgres_tls_backup_restore_and_rollback(){
    let socket=PathBuf::from(std::env::var("CONNECT_HUB_PG_TEST_SOCKET").unwrap());
    let port=std::env::var("CONNECT_HUB_PG_TEST_PORT").unwrap().parse().unwrap();
    let ca=PathBuf::from(std::env::var("CONNECT_HUB_PG_TEST_CA").unwrap());
    let source=data::open_postgres_tls("localhost",port,"ch_tls_db","ch_fixture",&ca).await.unwrap();
    assert!(data::open_postgres_tls("127.0.0.1",port,"ch_tls_db","ch_fixture",&ca).await.is_err());
    let other_ca=PathBuf::from(std::env::var("CONNECT_HUB_PG_TEST_WRONG_CA").unwrap());
    assert!(data::open_postgres_tls("localhost",port,"ch_tls_db","ch_fixture",&other_ca).await.is_err());
    auth::create_admin(&source,"admin",PASSWORD.into()).await.unwrap();
    let dummy=auth::hash("dummy fixture password".into()).await.unwrap();
    let token=auth::authenticate(&source,"admin",PASSWORD.into(),&dummy).await.unwrap();
    let draft=ConnectionDraft{name:"database fixture".into(),protocol:Protocol::Vless,listen:"127.0.0.1".parse().unwrap(),port:23333,enabled:false,settings:json!({"fixture":"original"})};
    let conn=data::create_connection(&source,draft).await.unwrap();
    let client=data::create_client(&source,&conn.id,ClientDraft{name:"test".into(),enabled:true,quota_bytes:Some(9_000_000_000),expires_at:None,credentials:json!({"key":"fixture-only"})}).await.unwrap();
    sqlx::query("INSERT INTO overview_host_history(sampled_at,sample) VALUES(1,'{}')").execute(source.postgres().unwrap()).await.unwrap();
    let dir=tempfile::tempdir().unwrap();
    let mut factors=connect_hub_server::mfa::Factors{totp:Some("3132333435363738393031323334353637383930".into()),..Default::default()};
    let codes=factors.codes();
    sqlx::query("UPDATE administrators SET mfa_state=$1 WHERE username='admin'").bind(serde_json::to_string(&factors).unwrap()).execute(source.postgres().unwrap()).await.unwrap();
    let archive=dir.path().join("snapshot.pg.json");
    let report=connect_hub_server::pg_snapshot::backup(&source,&archive).await.unwrap();
    assert_eq!(report["administrators"],1);assert_eq!(report["clients"],1);
    assert!(connect_hub_server::pg_snapshot::backup(&source,&archive).await.is_err());
    let dest=data::open_postgres(&socket,port,"ch_restore_db","ch_fixture").await.unwrap();
    let pool=dest.postgres().unwrap();
    sqlx::query("ALTER TABLE clients ADD CONSTRAINT fixture_reject CHECK(false)").execute(pool).await.unwrap();
    assert!(connect_hub_server::pg_snapshot::restore(&dest,&archive).await.is_err());
    assert_eq!(data::admin_count(&dest).await.unwrap(),0);
    sqlx::query("ALTER TABLE clients DROP CONSTRAINT fixture_reject").execute(pool).await.unwrap();
    assert_eq!(connect_hub_server::pg_snapshot::restore(&dest,&archive).await.unwrap(),report);
    assert_eq!(serde_json::to_value(data::get_client(&dest,&conn.id,&client.id).await.unwrap().config).unwrap(),serde_json::to_value(client.config).unwrap());
    assert!(auth::identity(&dest,&token).await.is_err());
    assert!(auth::authenticate(&dest,"admin",PASSWORD.into(),&dummy).await.is_err());
    assert!(auth::authenticate_factor(&dest,"admin",PASSWORD.into(),&dummy,Some(&codes[0])).await.is_ok());
    assert!(auth::authenticate_factor(&dest,"admin",PASSWORD.into(),&dummy,Some(&codes[0])).await.is_err());
    assert!(connect_hub_server::pg_snapshot::restore(&dest,&archive).await.is_err());
    assert_eq!(sqlx::query_scalar::<_,i64>("SELECT count(*) FROM overview_host_history").fetch_one(pool).await.unwrap(),1);
    let broken=dir.path().join("broken.pg.json");
    let mut bytes=std::fs::read(&archive).unwrap();let last=bytes.len()-1;bytes[last]=b'!';
    std::fs::write(&broken,bytes).unwrap();
    #[cfg(unix)] {use std::os::unix::fs::PermissionsExt;std::fs::set_permissions(&broken,std::fs::Permissions::from_mode(0o600)).unwrap();}
    assert!(connect_hub_server::pg_snapshot::restore(&dest,&broken).await.is_err());
    assert_eq!(auth::identity(&source,&token).await.unwrap(),"admin");
}
