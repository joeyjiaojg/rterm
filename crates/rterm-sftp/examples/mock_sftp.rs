//! Minimal SSH + SFTP mock server used for manual UI testing and integration tests.
//!
//! Run it directly to exercise the GUI against a fake host:
//! `cargo run -p rterm-sftp --example mock_sftp -- --port 2222 --known-hosts <data-dir>/known_hosts`
//!
//! The server accepts a single user/password, serves a small fictional directory
//! tree at `/home/deploy`, and answers a few shell commands with ANSI output.

use russh::server::{self, Auth, Msg, Session};
use russh::{Channel, ChannelId};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

const SSH_FXP_INIT: u8 = 1;
const SSH_FXP_VERSION: u8 = 2;
const SSH_FXP_CLOSE: u8 = 4;
const SSH_FXP_OPENDIR: u8 = 11;
const SSH_FXP_READDIR: u8 = 12;
const SSH_FXP_REALPATH: u8 = 16;
const SSH_FXP_STATUS: u8 = 101;
const SSH_FXP_HANDLE: u8 = 102;
const SSH_FXP_NAME: u8 = 104;

const HOME: &str = "/home/deploy";
const MTIME: u32 = 1_767_139_200; // 2026-01-01 00:00:00 UTC

#[derive(Clone)]
pub struct MockSftpConfig {
    pub user: String,
    pub password: String,
}

struct MockSftpHandler {
    cfg: MockSftpConfig,
    sftp_channel: Option<ChannelId>,
    rx: Vec<u8>,
    listing_sent: bool,
    line: String,
}

fn push_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn push_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn push_str(out: &mut Vec<u8>, s: &str) {
    push_u32(out, s.len() as u32);
    out.extend_from_slice(s.as_bytes());
}

fn take_u32(data: &[u8]) -> Option<(u32, &[u8])> {
    if data.len() < 4 {
        return None;
    }
    Some((u32::from_be_bytes(data[..4].try_into().ok()?), &data[4..]))
}

fn take_str(data: &[u8]) -> Option<(String, &[u8])> {
    let (len, rest) = take_u32(data)?;
    let len = len as usize;
    if rest.len() < len {
        return None;
    }
    Some((String::from_utf8_lossy(&rest[..len]).into_owned(), &rest[len..]))
}

fn frame(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 5);
    push_u32(&mut out, 1 + body.len() as u32);
    out.push(kind);
    out.extend_from_slice(body);
    out
}

fn status(id: u32, code: u32, msg: &str) -> Vec<u8> {
    let mut body = Vec::new();
    push_u32(&mut body, id);
    push_u32(&mut body, code);
    push_str(&mut body, msg);
    push_str(&mut body, "");
    frame(SSH_FXP_STATUS, &body)
}

fn prompt() -> Vec<u8> {
    b"\x1b[1;32mdeploy@mock-web\x1b[0m:\x1b[1;34m~\x1b[0m$ ".to_vec()
}

fn file_entry(name: &str, dir: bool, size: u64) -> (String, u64, u32) {
    let longname = if dir {
        format!("drwxr-xr-x 2 deploy deploy 4096 Dec 30 12:00 {name}")
    } else {
        format!("-rw-r--r-- 1 deploy deploy {size} Dec 30 12:00 {name}")
    };
    let mode = if dir { 0o040755 } else { 0o100644 };
    (longname, size, mode)
}

fn directory_listing() -> Vec<u8> {
    let entries: [(&str, bool, u64); 7] = [
        ("deploy", true, 4096),
        ("logs", true, 4096),
        ("app.py", false, 2148),
        ("config.toml", false, 512),
        ("deploy.sh", false, 1024),
        ("README.md", false, 3200),
        ("release-2026.12.tar.gz", false, 5_242_880),
    ];
    let mut body = Vec::new();
    push_u32(&mut body, entries.len() as u32);
    for (name, dir, size) in entries {
        let (longname, size, mode) = file_entry(name, dir, size);
        push_str(&mut body, name);
        push_str(&mut body, &longname);
        push_u32(&mut body, 0x0d); // size | permissions | acmodtime
        push_u64(&mut body, size);
        push_u32(&mut body, mode);
        push_u32(&mut body, MTIME);
        push_u32(&mut body, MTIME);
    }
    body
}

impl MockSftpHandler {
    fn shell_line(&mut self, session: &mut Session, channel: ChannelId, line: &str) -> Result<bool, russh::Error> {
        let out = match line.trim() {
            "" => String::new(),
            "ls" | "ls -l" | "ll" => {
                let mut s = String::from("\x1b[1;34mdeploy\x1b[0m  \x1b[1;34mlogs\x1b[0m  app.py  config.toml  deploy.sh  README.md  release-2026.12.tar.gz\r\n");
                s.push_str("app.py  config.toml  deploy.sh  README.md  release-2026.12.tar.gz\r\n");
                s
            }
            "whoami" => "deploy\r\n".into(),
            "pwd" => format!("{HOME}\r\n"),
            "date" => "Wed Dec 30 12:00:00 UTC 2026\r\n".into(),
            "uname -a" => "Linux mock-web 6.8.0-mock #1 SMP x86_64 GNU/Linux\r\n".into(),
            "exit" | "logout" => {
                session.eof(channel)?;
                session.close(channel)?;
                return Ok(false);
            }
            other => {
                let cmd = other.split_whitespace().next().unwrap_or(other);
                format!("\x1b[1;31mmock-shell:\x1b[0m {cmd}: command not found (try ls, pwd, whoami, date, uname -a)\r\n")
            }
        };
        let mut bytes = out.into_bytes();
        bytes.extend_from_slice(&prompt());
        session.data(channel, bytes)?;
        Ok(true)
    }

    fn handle_sftp_packets(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            if self.rx.len() < 4 {
                break;
            }
            let len = u32::from_be_bytes(self.rx[..4].try_into().unwrap()) as usize;
            if self.rx.len() < 4 + len {
                break;
            }
            let pkt: Vec<u8> = self.rx.drain(..4 + len).skip(4).collect();
            let kind = pkt[0];
            let body = &pkt[1..];
            match kind {
                SSH_FXP_INIT => {
                    let mut b = Vec::new();
                    push_u32(&mut b, 3);
                    out.extend_from_slice(&frame(SSH_FXP_VERSION, &b));
                }
                SSH_FXP_REALPATH => {
                    let Some((id, rest)) = take_u32(body) else { continue };
                    let path = take_str(rest).map(|(p, _)| p).unwrap_or_default();
                    let resolved = if path.is_empty() || path == "." {
                        HOME.to_string()
                    } else if path.starts_with('/') {
                        path
                    } else {
                        format!("{HOME}/{path}")
                    };
                    let mut b = Vec::new();
                    push_u32(&mut b, id);
                    push_u32(&mut b, 1);
                    push_str(&mut b, &resolved);
                    push_str(&mut b, &resolved);
                    push_u32(&mut b, 0); // empty attrs
                    out.extend_from_slice(&frame(SSH_FXP_NAME, &b));
                }
                SSH_FXP_OPENDIR => {
                    let Some((id, _)) = take_u32(body) else { continue };
                    self.listing_sent = false;
                    let mut b = Vec::new();
                    push_u32(&mut b, id);
                    push_str(&mut b, "dir-1");
                    out.extend_from_slice(&frame(SSH_FXP_HANDLE, &b));
                }
                SSH_FXP_READDIR => {
                    let Some((id, _)) = take_u32(body) else { continue };
                    if self.listing_sent {
                        out.extend_from_slice(&status(id, 1, "end of directory"));
                    } else {
                        self.listing_sent = true;
                        let mut b = Vec::new();
                        push_u32(&mut b, id);
                        b.extend_from_slice(&directory_listing());
                        out.extend_from_slice(&frame(SSH_FXP_NAME, &b));
                    }
                }
                SSH_FXP_CLOSE => {
                    let Some((id, _)) = take_u32(body) else { continue };
                    out.extend_from_slice(&status(id, 0, "OK"));
                }
                _ => {
                    if let Some((id, _)) = take_u32(body) {
                        out.extend_from_slice(&status(id, 8, "operation unsupported by mock server"));
                    }
                }
            }
        }
        out
    }
}

impl server::Handler for MockSftpHandler {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        Ok(if user == self.cfg.user && password == self.cfg.password {
            Auth::Accept
        } else {
            Auth::reject()
        })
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

    async fn shell_request(&mut self, channel: ChannelId, session: &mut Session) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        let banner = b"\x1b[1;36mMock SSH/SFTP server\x1b[0m \xe2\x80\x94 files under /home/deploy\r\nType \x1b[1mls\x1b[0m, \x1b[1mpwd\x1b[0m, \x1b[1mwhoami\x1b[0m, \x1b[1mdate\x1b[0m or \x1b[1mexit\x1b[0m.\r\n";
        session.data(channel, banner.to_vec())?;
        session.data(channel, prompt())?;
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
        session.exit_status_request(channel, 0)?;
        session.eof(channel)?;
        session.close(channel)?;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if name == "sftp" {
            self.sftp_channel = Some(channel);
            session.channel_success(channel)?;
        } else {
            session.channel_failure(channel)?;
        }
        Ok(())
    }

    async fn data(&mut self, channel: ChannelId, data: &[u8], session: &mut Session) -> Result<(), Self::Error> {
        if self.sftp_channel == Some(channel) {
            self.rx.extend_from_slice(data);
            let reply = self.handle_sftp_packets();
            if !reply.is_empty() {
                session.data(channel, reply)?;
            }
            return Ok(());
        }
        for &byte in data {
            match byte {
                b'\r' | b'\n' => {
                    let line = std::mem::take(&mut self.line);
                    session.data(channel, b"\r\n".to_vec())?;
                    if !self.shell_line(session, channel, &line)? {
                        return Ok(());
                    }
                }
                0x7f | 0x08 => {
                    if self.line.pop().is_some() {
                        session.data(channel, b"\x08 \x08".to_vec())?;
                    }
                }
                0x03 => {
                    self.line.clear();
                    let mut bytes = b"^C\r\n".to_vec();
                    bytes.extend_from_slice(&prompt());
                    session.data(channel, bytes)?;
                }
                b if b >= 0x20 => {
                    self.line.push(b as char);
                    session.data(channel, vec![b])?;
                }
                _ => {}
            }
        }
        Ok(())
    }
}

/// Start the mock server on `port` (0 = pick a free port). Returns the bound port.
/// When `known_hosts` is given, the server's host key is written there so a
/// client using that file trusts the host without prompting.
pub async fn start_mock_sftp(
    port: u16,
    user: &str,
    password: &str,
    known_hosts: Option<PathBuf>,
) -> std::io::Result<u16> {
    let key = russh::keys::PrivateKey::random(&mut rand10::rng(), russh::keys::Algorithm::Ed25519)
        .expect("generate host key");
    if let Some(path) = &known_hosts {
        let openssh = key.public_key().to_openssh().expect("encode host key");
        let line: String = openssh.split_whitespace().take(2).collect::<Vec<_>>().join(" ");
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let text = format!(
            "[127.0.0.1]:{port} {line}\n[localhost]:{port} {line}\n"
        );
        std::fs::write(path, text)?;
    }
    let mut config = russh::server::Config::default();
    config.inactivity_timeout = Some(Duration::from_secs(300));
    config.auth_rejection_time = Duration::from_millis(10);
    config.auth_rejection_time_initial = Some(Duration::from_millis(0));
    config.keys = vec![key];
    let config = Arc::new(config);
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await?;
    let bound = listener.local_addr()?.port();
    // The known_hosts port is only known after binding when port == 0; rewrite
    // the file in that case so clients dialing the ephemeral port still match.
    if port == 0 {
        if let Some(path) = &known_hosts {
            let openssh = config.keys[0].public_key().to_openssh().expect("encode host key");
            let line: String = openssh.split_whitespace().take(2).collect::<Vec<_>>().join(" ");
            let text = format!(
                "[127.0.0.1]:{bound} {line}\n[localhost]:{bound} {line}\n"
            );
            std::fs::write(path, text)?;
        }
    }
    let cfg = MockSftpConfig {
        user: user.to_string(),
        password: password.to_string(),
    };
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let config = config.clone();
            let handler = MockSftpHandler {
                cfg: cfg.clone(),
                sftp_channel: None,
                rx: Vec::new(),
                listing_sent: false,
                line: String::new(),
            };
            tokio::spawn(async move {
                let _ = server::run_stream(config, socket, handler).await;
            });
        }
    });
    Ok(bound)
}

fn main() {
    let mut port = 2222u16;
    let mut user = "deploy".to_string();
    let mut password = "secret".to_string();
    let mut known_hosts: Option<PathBuf> = None;
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--port" => port = it.next().and_then(|v| v.parse().ok()).unwrap_or(port),
            "--user" => user = it.next().unwrap_or(user),
            "--password" => password = it.next().unwrap_or(password),
            "--known-hosts" => known_hosts = it.next().map(PathBuf::from),
            other => eprintln!("ignoring argument: {other}"),
        }
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    runtime.block_on(async move {
        match start_mock_sftp(port, &user, &password, known_hosts).await {
            Ok(bound) => {
                println!("mock-sftp listening on 127.0.0.1:{bound} (user={user}, password={password})");
                std::future::pending::<()>().await;
            }
            Err(e) => eprintln!("mock-sftp failed: {e}"),
        }
    });
}
