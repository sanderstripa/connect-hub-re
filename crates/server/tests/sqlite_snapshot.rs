use connect_hub_domain::{ClientDraft, ConnectionDraft, Protocol};
use connect_hub_server::{auth, data};
use serde_json::{Value, json};
use std::path::Path;
use std::process::Output;
use tokio::process::Command;

const PASSWORD: &str = "snapshot-fixture-password";

async fn command(db: &Path, operation: &str, flag: &str, file: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_connect-hub"))
        .arg("--database")
        .arg(db)
        .arg(operation)
        .arg(flag)
        .arg(file)
        .output()
        .await
        .unwrap()
}

fn successful(output: Output) -> Value {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

#[tokio::test]
async fn backup_online_wal_and_restore_with_login_but_without_prior_sessions() {
    let dir = tempfile::tempdir().unwrap();
    let live = dir.path().join("live.sqlite");
    let backup = dir.path().join("backup.sqlite");
    let recovered = dir.path().join("recovered.sqlite");
    let source = data::open(&live).await.unwrap();
    auth::create_admin(&source, "admin", PASSWORD.into())
        .await
        .unwrap();
    let dummy = auth::hash("dummy-fixture-password".into()).await.unwrap();
    let session = auth::authenticate(&source, "admin", PASSWORD.into(), &dummy)
        .await
        .unwrap();
    let connection = data::create_connection(
        &source,
        ConnectionDraft {
            name: "fixture".into(),
            protocol: Protocol::Vless,
            listen: "127.0.0.1".parse().unwrap(),
            port: 18800,
            enabled: false,
            settings: json!({"fixture": "preserve"}),
        },
    )
    .await
    .unwrap();
    let client = data::create_client(
        &source,
        &connection.id,
        ClientDraft {
            name: "initial client".into(),
            enabled: true,
            quota_bytes: None,
            expires_at: None,
            credentials: json!({"value": "synthetic-only"}),
        },
    )
    .await
    .unwrap();
    let node_id = uuid::Uuid::new_v4().to_string();
    sqlx::query("INSERT INTO network_nodes(id,name,host,port) VALUES(?1,'fixture node','host.invalid',18443)")
        .bind(&node_id).execute(source.sqlite().unwrap()).await.unwrap();
    let group_id = uuid::Uuid::new_v4().to_string();
    let members = json!([{"connection_id":connection.id,"client_id":client.id}]).to_string();
    sqlx::query("INSERT INTO saved_subscriptions(slot,id,name,entries) VALUES(1,?1,'fixture group',?2)")
        .bind(&group_id).bind(&members).execute(source.sqlite().unwrap()).await.unwrap();
    sqlx::query("INSERT INTO subscription_access(group_id,token_hash,origin,issued_at,expires_at) VALUES(?1,?2,'https://panel.fixture.invalid:18443',10,100)")
        .bind(&group_id).bind("a".repeat(64)).execute(source.sqlite().unwrap()).await.unwrap();
    sqlx::query("INSERT INTO node_heartbeat(node_id,token_hash,origin,issued_at,expires_at) VALUES(?1,?2,'https://panel.fixture.invalid:18443',10,100)")
        .bind(&node_id).bind("c".repeat(64)).execute(source.sqlite().unwrap()).await.unwrap();
    sqlx::query("INSERT INTO node_control(node_id,token_hash,origin,engine,allow_changes,issued_at,expires_at) VALUES(?1,?2,'https://panel.fixture.invalid:18443','xray',1,10,100)")
        .bind(&node_id).bind("d".repeat(64)).execute(source.sqlite().unwrap()).await.unwrap();
    let policy=json!({"rules":[{"action":"reject","kind":"cidr","value":"192.0.2.0/24"}],"resolvers":["192.0.2.53:53"]});
    sqlx::query("INSERT INTO xray_network_policy(slot,policy) VALUES(1,?1)").bind(policy.to_string()).execute(source.sqlite().unwrap()).await.unwrap();
    assert!(dir.path().join("live.sqlite-wal").metadata().unwrap().len() > 0);

    let report = successful(command(&live, "backup-db", "--destination", &backup).await);
    assert_eq!(
        report,
        json!({"administrators": 1, "connections": 1, "clients": 1, "network_nodes": 1, "saved_subscriptions": 1})
    );
    assert_eq!(auth::identity(&source, &session).await.unwrap(), "admin");
    let hash_before = std::fs::read(&backup).unwrap();
    assert!(
        !command(&live, "backup-db", "--destination", &backup)
            .await
            .status
            .success()
    );
    assert_eq!(std::fs::read(&backup).unwrap(), hash_before);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(backup.metadata().unwrap().permissions().mode() & 0o077, 0);
        let link = dir.path().join("destination-link");
        std::os::unix::fs::symlink(&backup, &link).unwrap();
        assert!(
            !command(&live, "backup-db", "--destination", &link)
                .await
                .status
                .success()
        );
        assert_eq!(std::fs::read(&backup).unwrap(), hash_before);
    }
    data::delete_client(&source, &connection.id, &client.id)
        .await
        .unwrap();
    assert_eq!(
        successful(command(&recovered, "restore-db", "--source", &backup).await),
        report
    );
    assert_eq!(std::fs::read(&backup).unwrap(), hash_before);
    let restored = data::open(&recovered).await.unwrap();
    assert_eq!(
        data::get_client(&restored, &connection.id, &client.id)
            .await
            .unwrap()
            .config
            .credentials,
        client.config.credentials
    );
    assert_eq!(
        sqlx::query_scalar::<_, String>("SELECT id FROM network_nodes")
            .fetch_one(restored.sqlite().unwrap())
            .await
            .unwrap(),
        node_id
    );
    let saved: (String,String) = sqlx::query_as("SELECT id,entries FROM saved_subscriptions")
        .fetch_one(restored.sqlite().unwrap()).await.unwrap();
    assert_eq!(saved,(group_id,members));
    let copied_access:i64=sqlx::query_scalar("SELECT count(*) FROM subscription_access").fetch_one(restored.sqlite().unwrap()).await.unwrap();
    let original_access:i64=sqlx::query_scalar("SELECT count(*) FROM subscription_access").fetch_one(source.sqlite().unwrap()).await.unwrap();
    assert_eq!((original_access,copied_access),(1,0));
    assert_eq!(serde_json::to_value(connect_hub_server::network_policy::load(&restored).await.unwrap()).unwrap(),policy);
    let copied_pair:i64=sqlx::query_scalar("SELECT count(*) FROM node_heartbeat").fetch_one(restored.sqlite().unwrap()).await.unwrap();
    let original_pair:i64=sqlx::query_scalar("SELECT count(*) FROM node_heartbeat").fetch_one(source.sqlite().unwrap()).await.unwrap();
    assert_eq!((original_pair,copied_pair),(1,0));
    let original_control:i64=sqlx::query_scalar("SELECT count(*) FROM node_control").fetch_one(source.sqlite().unwrap()).await.unwrap();
    let copied_control:i64=sqlx::query_scalar("SELECT count(*) FROM node_control").fetch_one(restored.sqlite().unwrap()).await.unwrap();
    assert_eq!((original_control,copied_control),(1,0));
    assert!(auth::identity(&restored, &session).await.is_err());
    let fresh = auth::authenticate(&restored, "admin", PASSWORD.into(), &dummy)
        .await
        .unwrap();
    assert_eq!(auth::identity(&restored, &fresh).await.unwrap(), "admin");
}

#[tokio::test]
async fn unsupported_source_leaves_no_destination() {
    let dir = tempfile::tempdir().unwrap();
    let live = dir.path().join("unsupported.sqlite");
    let out = dir.path().join("never-created.sqlite");
    let db = data::open(&live).await.unwrap();
    sqlx::query("CREATE VIEW unsupported AS SELECT 1")
        .execute(db.sqlite().unwrap())
        .await
        .unwrap();
    let result = command(&out, "restore-db", "--source", &live).await;
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("unsupported triggers or views"));
    assert!(!out.exists());
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn managed_snapshot_rotates_only_safe_managed_files() {
    use std::{fs, os::unix::fs::{DirBuilderExt, symlink}};
    let dir = tempfile::tempdir().unwrap();
    let live = dir.path().join("live.sqlite");
    let store = data::open(&live).await.unwrap();
    auth::create_admin(&store, "admin", PASSWORD.into()).await.unwrap();
    let vault = dir.path().join("backups");
    fs::DirBuilder::new().mode(0o700).create(&vault).unwrap();
    let alias = dir.path().join("alias");
    symlink(&vault, &alias).unwrap();
    assert!(!command(&live, "backup-managed", "--directory", &alias).await.status.success());
    assert_eq!(successful(command(&live, "backup-managed", "--directory", &vault).await)["administrators"], 1);
    let first = fs::read_dir(&vault).unwrap().filter_map(Result::ok)
        .find(|path| path.path().extension().is_some_and(|ext| ext == "sqlite"))
        .unwrap().path();
    let original = fs::read(&first).unwrap();
    for index in 0..13 {
        fs::copy(&first,vault.join(format!("connect-hub-re-1-{index:032x}.sqlite"))).unwrap();
    }
    successful(command(&live,"backup-managed","--directory",&vault).await);
    assert_eq!(fs::read(&first).unwrap(),original);
    assert!(!vault.join(format!("connect-hub-re-1-{:032x}.sqlite",0)).exists());
    assert_eq!(fs::read_dir(&vault).unwrap().count(),15); // 14 snapshots plus lock.
    let bad=vault.join("connect-hub-re-2-00000000000000000000000000000000.sqlite");
    symlink(&first,&bad).unwrap();
    assert!(!command(&live,"backup-managed","--directory",&vault).await.status.success());
    assert_eq!(fs::read(&first).unwrap(),original);

}

#[tokio::test]
async fn known_prior_schema_is_restored_into_a_new_file_without_modifying_source() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("schema-two.sqlite");
    let restored_path = dir.path().join("schema-ten.sqlite");
    let previous = data::open(&source).await.unwrap();
    auth::create_admin(&previous, "admin", PASSWORD.into()).await.unwrap();
    sqlx::query("DROP TABLE overview_host_history").execute(previous.sqlite().unwrap()).await.unwrap();
    sqlx::query("DROP TABLE overview_xray_history").execute(previous.sqlite().unwrap()).await.unwrap();
    sqlx::query("DROP TABLE node_control").execute(previous.sqlite().unwrap()).await.unwrap();
    sqlx::query("DROP TABLE xray_network_policy").execute(previous.sqlite().unwrap()).await.unwrap();
    sqlx::query("DROP TABLE node_heartbeat").execute(previous.sqlite().unwrap()).await.unwrap();
    sqlx::query("DROP TABLE xray_observed_usage").execute(previous.sqlite().unwrap()).await.unwrap();
    sqlx::query("DROP TABLE integration_tokens").execute(previous.sqlite().unwrap()).await.unwrap();
    sqlx::query("DROP TABLE subscription_access").execute(previous.sqlite().unwrap()).await.unwrap();
    sqlx::query("DROP TABLE saved_subscriptions").execute(previous.sqlite().unwrap()).await.unwrap();
    for name in ["connections_created_id","clients_connection_created_id","sessions_administrator"] {sqlx::query(&format!("DROP INDEX {name}")).execute(previous.sqlite().unwrap()).await.unwrap();}
    sqlx::query("ALTER TABLE administrators DROP COLUMN mfa_state").execute(previous.sqlite().unwrap()).await.unwrap();
    sqlx::query("DELETE FROM _sqlx_migrations WHERE version>=3").execute(previous.sqlite().unwrap()).await.unwrap();
    // Explicitly checkpoint the disposable prior-schema fixture before
    // byte-comparing its main file. Pool shutdown alone does not guarantee
    // that the WAL has been folded into the main database yet.
    let checkpoint: (i64,i64,i64) = sqlx::query_as("PRAGMA wal_checkpoint(TRUNCATE)")
        .fetch_one(previous.sqlite().unwrap()).await.unwrap();
    assert_eq!(checkpoint, (0,0,0), "fixture checkpoint was incomplete");
    previous.close().await;
    let original = std::fs::read(&source).unwrap();
    let report = successful(command(&restored_path, "restore-db", "--source", &source).await);
    assert_eq!(report["saved_subscriptions"], 0);
    assert_eq!(std::fs::read(&source).unwrap(), original);
    let restored = data::open(&restored_path).await.unwrap();
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM saved_subscriptions")
        .fetch_one(restored.sqlite().unwrap()).await.unwrap();
    assert_eq!(count,0);
    let observed:i64=sqlx::query_scalar("SELECT COUNT(*) FROM xray_observed_usage").fetch_one(restored.sqlite().unwrap()).await.unwrap();
    assert_eq!(observed,0);
    let host: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM overview_host_history").fetch_one(restored.sqlite().unwrap()).await.unwrap();
    let xray: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM overview_xray_history").fetch_one(restored.sqlite().unwrap()).await.unwrap();
    assert_eq!((host, xray), (0, 0));
    let hash = auth::hash("dummy fixture password".into()).await.unwrap();
    assert!(auth::authenticate(&restored, "admin", PASSWORD.into(), &hash).await.is_ok());
}

#[tokio::test]
async fn release_106_database_migrates_without_losing_records(){
    let dir=tempfile::tempdir().unwrap();
    let live=dir.path().join("live.sqlite");
    let store=data::open(&live).await.unwrap();
    auth::create_admin(&store,"admin",PASSWORD.into()).await.unwrap();
    let pool=store.sqlite().unwrap();
    for index in ["connections_created_id","clients_connection_created_id","sessions_administrator"] {
        sqlx::query(&format!("DROP INDEX {index}")).execute(pool).await.unwrap();
    }
    sqlx::query("ALTER TABLE administrators DROP COLUMN mfa_state").execute(pool).await.unwrap();
    sqlx::query("DROP TABLE integration_tokens").execute(pool).await.unwrap();
    sqlx::query("DELETE FROM _sqlx_migrations WHERE version>=11").execute(pool).await.unwrap();
    sqlx::query("INSERT INTO overview_host_history(sampled_at,sample) VALUES(1,'{}')").execute(pool).await.unwrap();
    store.close().await;
    let upgraded=data::open(&live).await.unwrap();
    let pool=upgraded.sqlite().unwrap();
    assert_eq!(sqlx::query_scalar::<_,i64>("SELECT max(version) FROM _sqlx_migrations").fetch_one(pool).await.unwrap(),14);
    assert_eq!(sqlx::query_scalar::<_,i64>("SELECT count(*) FROM overview_host_history").fetch_one(pool).await.unwrap(),1);
    let hash=auth::hash("dummy fixture password".into()).await.unwrap();
    assert!(auth::authenticate(&upgraded,"admin",PASSWORD.into(),&hash).await.is_ok());
}
