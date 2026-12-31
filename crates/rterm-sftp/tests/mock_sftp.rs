//! End-to-end SFTP test against the bundled mock server example.

use rterm_sftp::SftpClient;
use rterm_ssh::{AuthCredentials, HostKeyPolicy, SshHandlerState};
use std::sync::Arc;

#[path = "../examples/mock_sftp.rs"]
#[allow(dead_code)]
mod mock;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lists_mock_directory_and_pages_until_eof() {
    let port = mock::start_mock_sftp(0, "deploy", "secret", None).await.expect("start mock server");
    let creds = AuthCredentials {
        username: "deploy".into(),
        password: Some("secret".into()),
        ..Default::default()
    };
    let conn = rterm_ssh::connect(
        "127.0.0.1",
        port,
        &creds,
        HostKeyPolicy::TrustOnce,
        Arc::new(SshHandlerState::default()),
        15,
    )
    .await
    .expect("connect");
    let channel = conn.open_sftp().await.expect("open sftp subsystem");
    let client = SftpClient::new(channel).await.expect("sftp init");

    let home = client.realpath(".").await.expect("realpath");
    assert_eq!(home, "/home/deploy");

    let entries = client.list_dir(&home).await.expect("list_dir");
    let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
    assert!(names.contains(&"app.py"), "missing app.py in {names:?}");
    assert!(names.contains(&"logs"), "missing logs in {names:?}");
    assert_eq!(names.len(), 7);
    let app = entries.iter().find(|e| e.name == "app.py").unwrap();
    assert_eq!(app.size, Some(2148));
    assert!(!app.is_dir());
    assert_eq!(app.mtime, Some(1_767_139_200));
    let logs = entries.iter().find(|e| e.name == "logs").unwrap();
    assert!(logs.is_dir());

    let nested = client.list_dir("/home/deploy/logs").await.expect("list nested");
    assert_eq!(nested.len(), 7, "mock server serves the same listing for every directory");

    let _ = conn.disconnect().await;
}
