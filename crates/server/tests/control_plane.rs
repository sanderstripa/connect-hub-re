use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use connect_hub_domain::{Client, Connection};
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
    let cookie=login(&app).await;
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
