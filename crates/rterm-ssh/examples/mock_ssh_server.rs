//! Minimal local SSH server used to verify the rterm client/GUI end to end.
//!
//! Usage: `mock_ssh_server [port]` (port 0 picks a free port, printed on stdout).
//! Accepts any user with password `secret`; `exec` replies `mock-exec:<cmd>\n`
//! and exits 0; an interactive shell prints `mock-shell ready` and echoes input.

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
        eprintln!("mock-ssh exec: {cmd}");
        session.channel_success(channel)?;
        session.data(channel, format!("mock-exec:{cmd}\n").into_bytes())?;
        session.exit_status_request(channel, 0)?;
        session.eof(channel)?;
        session.close(channel)?;
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        eprintln!("mock-ssh shell session opened");
        session.channel_success(channel)?;
        session.data(channel, b"mock-shell ready\r\n$ ".to_vec())?;
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let text = String::from_utf8_lossy(data);
        eprintln!("mock-ssh input: {text:?}");
        session.data(channel, format!("echo:{text}").into_bytes())?;
        Ok(())
    }
}

#[tokio::main]
async fn main() {
    let port: u16 = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let mut config = russh::server::Config::default();
    config.inactivity_timeout = Some(Duration::from_secs(120));
    config.auth_rejection_time = Duration::from_millis(10);
    config.auth_rejection_time_initial = Some(Duration::from_millis(0));
    let host_key = russh::keys::PrivateKey::random(&mut rand10::rng(), russh::keys::Algorithm::Ed25519)
        .expect("generate host key");
    let openssh_pub = host_key.public_key().to_openssh().expect("encode host public key");
    config.keys = vec![host_key];
    let config = Arc::new(config);
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
        .await
        .expect("bind mock ssh server");
    let bound_port = listener.local_addr().unwrap().port();
    // Optional second argument: write a known_hosts entry for this host key.
    if let Some(path) = std::env::args().nth(2) {
        let line = format!("[127.0.0.1]:{bound_port} {openssh_pub}\n");
        std::fs::write(&path, line).expect("write known_hosts");
    }
    println!("{bound_port}");
    use std::io::Write;
    std::io::stdout().flush().ok();
    loop {
        let Ok((socket, _)) = listener.accept().await else { break };
        let config = config.clone();
        tokio::spawn(async move {
            if let Err(e) = server::run_stream(config, socket, MockServer).await {
                eprintln!("mock-ssh connection ended: {e}");
            }
        });
    }
}
