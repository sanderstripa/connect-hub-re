use connect_hub_server::{auth, data};

#[tokio::test]
async fn recovers_one_account_and_invalidates_only_its_active_sessions() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("panel.sqlite");
    let store = data::open(&path).await.unwrap();
    let old = "disposable-original-password";
    let new = "disposable-recovered-password";
    let other = "disposable-other-password";
    auth::create_admin(&store, "fixture", old.into())
        .await
        .unwrap();
    auth::create_admin(&store, "other-admin", other.into())
        .await
        .unwrap();
    let dummy = auth::hash("disposable-dummy-password".into())
        .await
        .unwrap();
    let one = auth::authenticate(&store, "fixture", old.into(), &dummy)
        .await
        .unwrap();
    let two = auth::authenticate(&store, "fixture", old.into(), &dummy)
        .await
        .unwrap();
    let separate = auth::authenticate(&store, "other-admin", other.into(), &dummy)
        .await
        .unwrap();

    assert!(
        auth::recover_sqlite_admin(&path, "missing-admin", new.into())
            .await
            .is_err()
    );
    assert!(
        auth::recover_sqlite_admin(&path, "fixture", old.into())
            .await
            .is_err()
    );
    assert_eq!(auth::identity(&store, &one).await.unwrap(), "fixture");
    auth::recover_sqlite_admin(&path, "fixture", new.into())
        .await
        .unwrap();

    for stale in [one, two] {
        assert!(auth::identity(&store, &stale).await.is_err());
    }
    assert!(
        auth::authenticate(&store, "fixture", old.into(), &dummy)
            .await
            .is_err()
    );
    let fresh = auth::authenticate(&store, "fixture", new.into(), &dummy)
        .await
        .unwrap();
    assert_eq!(auth::identity(&store, &fresh).await.unwrap(), "fixture");
    assert_eq!(
        auth::identity(&store, &separate).await.unwrap(),
        "other-admin"
    );
}

#[tokio::test]
async fn missing_file_is_not_created_and_piped_recovery_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("missing.sqlite");
    assert!(
        auth::recover_sqlite_admin(&path, "fixture", "disposable-password".into())
            .await
            .is_err()
    );
    assert!(!path.exists());
    let run = std::process::Command::new(env!("CARGO_BIN_EXE_connect-hub"))
        .args(["recover-admin", "--username", "fixture", "--database"])
        .arg(&path)
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    assert!(!run.status.success());
    assert!(String::from_utf8_lossy(&run.stderr).contains("interactive trusted terminal"));
    assert!(!path.exists());
}
