use connect_hub_server::{auth, data};
use std::process::Stdio;
use tokio::{io::AsyncWriteExt, process::Command};

#[tokio::test]
async fn generated_credential_can_be_delivered_without_an_argument_or_output() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("bootstrap.sqlite");
    let password = "disposable-guided-credential";
    let mut process = Command::new(env!("CARGO_BIN_EXE_connect-hub"))
        .arg("--database")
        .arg(&path)
        .arg("create-admin")
        .arg("--username")
        .arg("hub-fixture")
        .arg("--password-stdin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = process.stdin.take().unwrap();
    input
        .write_all(format!("{password}\n").as_bytes())
        .await
        .unwrap();
    drop(input);
    let response = process.wait_with_output().await.unwrap();
    assert!(
        response.status.success(),
        "{}",
        String::from_utf8_lossy(&response.stderr)
    );
    for pipe in [&response.stdout, &response.stderr] {
        assert!(!String::from_utf8_lossy(pipe).contains(password));
    }
    let db = data::open(&path).await.unwrap();
    let dummy = auth::hash("another-fixture-password".into()).await.unwrap();
    let session = auth::authenticate(&db, "hub-fixture", password.into(), &dummy)
        .await
        .unwrap();
    assert_eq!(auth::identity(&db, &session).await.unwrap(), "hub-fixture");
}
