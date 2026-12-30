//! End-to-end SSH test against an in-process russh server: connect, exec and shell.

use rterm_ssh::{AuthCredentials, HostKeyPolicy, ShellOptions, SshHandlerState};
use russh::server::{self, Auth, Msg, Session};
use russh::{Channel, ChannelId};
use std::sync::Arc;
use std::time::Duration;

#[derive(Clone)]
struct MockServer;

impl server::Server for MockServer {
    type Handler = Self;
    fn new_client(&mut self, _: Option<std::net::SocketAddr>) -> Self {
        Self
    }
}

impl server::Handler for MockServer {
    type Error = russh::Error;

    async fn auth_password(&mut self, _user: &str, password: &str) -> Result<Auth, Self::Error> {
        Ok(if password == "secret" { Auth::Accept } else { Auth::reject() })
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _term: &str,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let cmd = String::from_utf8_lossy(data);
        session.channel_success(channel)?;
        session.data(channel, format!("mock-exec:{cmd}\n").into_bytes())?;
        session.exit_status_request(channel, 7)?;
        session.eof(channel)?;
        session.close(channel)?;
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        session.data(channel, b"mock-shell ready\r\n".to_vec())?;
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let text = String::from_utf8_lossy(data);
        session.data(channel, format!("echo:{text}").into_bytes())?;
        Ok(())
    }
}

async fn start_server() -> u16 {
    let mut config = russh::server::Config::default();
    config.inactivity_timeout = Some(Duration::from_secs(60));
    config.auth_rejection_time = Duration::from_millis(10);
    config.auth_rejection_time_initial = Some(Duration::from_millis(0));
    config.keys = vec![
        russh::keys::PrivateKey::random(&mut rand10::rng(), russh::keys::Algorithm::Ed25519)
            .expect("host key"),
    ];
    let config = Arc::new(config);
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let config = config.clone();
            tokio::spawn(async move {
                let _ = server::run_stream(config, socket, MockServer).await;
            });
        }
    });
    port
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connect_exec_and_shell_against_mock_server() {
    let port = start_server().await;
    let creds = AuthCredentials {
        username: "test".into(),
        password: Some("secret".into()),
        use_agent: false,
        keyboard_interactive: false,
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

    let out = conn.exec("uname -a").await.expect("exec");
    assert_eq!(out.stdout_text().trim(), "mock-exec:uname -a");
    assert_eq!(out.exit_code, 7);

    let mut shell = conn.open_shell(&ShellOptions::default()).await.expect("shell");
    let chunk = tokio::time::timeout(Duration::from_secs(5), shell.output.recv())
        .await
        .expect("shell greeting timeout")
        .expect("shell channel closed");
    assert!(
        String::from_utf8_lossy(&chunk).contains("mock-shell ready"),
        "unexpected greeting: {:?}",
        String::from_utf8_lossy(&chunk)
    );

    shell.write(b"ping\r").await.expect("shell write");
    let mut seen = String::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !seen.contains("echo:ping") && tokio::time::Instant::now() < deadline {
        if let Ok(Some(chunk)) = tokio::time::timeout(Duration::from_millis(500), shell.output.recv()).await {
            seen.push_str(&String::from_utf8_lossy(&chunk));
        }
    }
    assert!(seen.contains("echo:ping"), "echo not received: {seen:?}");

    let _ = conn.disconnect().await;
}
