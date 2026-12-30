//! SSH connection establishment, authentication, interactive shell and exec.

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use russh::client::{AuthResult, Handle, KeyboardInteractiveAuthResponse, Msg};
use russh::keys::agent::client::{AgentClient, AgentStream};
use russh::keys::{HashAlg, PrivateKeyWithHashAlg, decode_secret_key};
use russh::{Channel, ChannelMsg, Pty};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;

use crate::handler::{ClientHandler, HostKeyPolicy, SshHandlerState};

#[derive(Debug, Clone, Default)]
pub struct AuthCredentials {
    pub username: String,
    pub password: Option<String>,
    pub key_path: Option<PathBuf>,
    pub key_passphrase: Option<String>,
    pub use_agent: bool,
    pub keyboard_interactive: bool,
}

pub struct SshConnection {
    pub handle: Handle<ClientHandler>,
    pub state: Arc<SshHandlerState>,
    pub host: String,
    pub port: u16,
    pub banner: Option<String>,
}

pub async fn connect(
    host: &str,
    port: u16,
    creds: &AuthCredentials,
    policy: HostKeyPolicy,
    state: Arc<SshHandlerState>,
    keepalive_secs: u32,
) -> Result<SshConnection> {
    let mut config = russh::client::Config::default();
    config.nodelay = true;
    config.max_channels = 4096;
    config.keepalive_interval = if keepalive_secs > 0 {
        Some(Duration::from_secs(keepalive_secs as u64))
    } else {
        None
    };
    config.keepalive_max = 3;

    let handler = ClientHandler {
        host: host.to_string(),
        port,
        policy,
        state: state.clone(),
    };
    let mut handle = russh::client::connect(Arc::new(config), (host, port), handler)
        .await
        .with_context(|| format!("connecting to {host}:{port}"))?;

    authenticate(&mut handle, creds).await?;
    let banner = state.banner.lock().unwrap().clone();
    Ok(SshConnection {
        handle,
        state,
        host: host.to_string(),
        port,
        banner,
    })
}

async fn authenticate(handle: &mut Handle<ClientHandler>, creds: &AuthCredentials) -> Result<()> {
    let user = creds.username.clone();
    let mut errors = Vec::new();

    // 1. Explicit private key, or standard default keys when no password specified.
    let mut key_candidates = Vec::new();
    if let Some(path) = &creds.key_path {
        key_candidates.push(path.clone());
    } else if creds.password.is_none() || creds.key_path.is_none() {
        key_candidates.extend(default_key_paths());
    }
    for path in key_candidates {
        if !path.exists() {
            continue;
        }
        let key_text = std::fs::read_to_string(&path)?;
        match decode_secret_key(&key_text, creds.key_passphrase.as_deref()) {
            Ok(key) => {
                let hash_alg = if key.algorithm().is_rsa() {
                    handle
                        .best_supported_rsa_hash()
                        .await
                        .ok()
                        .flatten()
                        .unwrap_or(Some(HashAlg::Sha512))
                } else {
                    None
                };
                let with_alg = PrivateKeyWithHashAlg::new(Arc::new(key), hash_alg);
                match handle.authenticate_publickey(user.clone(), with_alg).await {
                    Ok(AuthResult::Success) => return Ok(()),
                    Ok(other) => errors.push(format!("{}: auth {other:?}", path.display())),
                    Err(e) => errors.push(format!("{}: {e}", path.display())),
                }
            }
            Err(e) => errors.push(format!("{}: {e}", path.display())),
        }
    }

    // 2. SSH agent (OpenSSH ssh-agent / Pageant-compatible named pipe).
    if creds.use_agent {
        match agent_auth(handle, &user).await {
            Ok(true) => return Ok(()),
            Ok(false) => errors.push("agent: no identity accepted".into()),
            Err(e) => errors.push(format!("agent: {e}")),
        }
    }

    // 3. Password.
    if let Some(password) = &creds.password {
        match handle.authenticate_password(user.clone(), password.clone()).await {
            Ok(AuthResult::Success) => return Ok(()),
            Ok(other) => errors.push(format!("password: auth {other:?}")),
            Err(e) => errors.push(format!("password: {e}")),
        }
    }

    // 4. Keyboard-interactive (2FA / OTP / PAM).
    if creds.keyboard_interactive {
        match handle
            .authenticate_keyboard_interactive_start(user.clone(), None)
            .await
        {
            Ok(KeyboardInteractiveAuthResponse::Success) => return Ok(()),
            Ok(KeyboardInteractiveAuthResponse::InfoRequest { name, instructions, prompts }) => {
                let mut responses = Vec::new();
                for prompt in prompts {
                    if let Some(password) = &creds.password {
                        responses.push(password.clone());
                        continue;
                    }
                    bail!(
                        "keyboard-interactive challenge from {name:?}: {instructions:?} \
                         requires a password or interactive response (prompt: {})",
                        prompt.prompt
                    );
                }
                match handle.authenticate_keyboard_interactive_respond(responses).await {
                    Ok(KeyboardInteractiveAuthResponse::Success) => return Ok(()),
                    Ok(other) => errors.push(format!("keyboard-interactive: {other:?}")),
                    Err(e) => errors.push(format!("keyboard-interactive: {e}")),
                }
            }
            Ok(other) => errors.push(format!("keyboard-interactive: {other:?}")),
            Err(e) => errors.push(format!("keyboard-interactive: {e}")),
        }
    }

    if errors.is_empty() {
        bail!("no authentication method available for user '{}'", user)
    }
    bail!("SSH authentication failed:\n  {}", errors.join("\n  "))
}

async fn agent_auth(handle: &mut Handle<ClientHandler>, user: &str) -> Result<bool> {
    let socket = crate::handler::default_agent_socket()
        .context("no SSH agent socket found (SSH_AUTH_SOCK / openssh-ssh-agent)")?;
    let mut client = connect_agent(&socket).await?;
    let identities = client.request_identities().await?;
    for identity in identities {
        let key = identity.public_key().into_owned();
        match handle
            .authenticate_publickey_with(user.to_string(), key, None, &mut client)
            .await
        {
            Ok(AuthResult::Success) => return Ok(true),
            _ => continue,
        }
    }
    Ok(false)
}

type BoxedAgent = AgentClient<Box<dyn AgentStream + Send + Unpin + 'static>>;

async fn connect_agent(socket: &str) -> Result<BoxedAgent> {
    #[cfg(unix)]
    {
        let stream = tokio::net::UnixStream::connect(socket).await?;
        Ok(AgentClient::connect(stream).dynamic())
    }
    #[cfg(windows)]
    {
        let stream = tokio::net::windows::named_pipe::ClientOptions::new().open(socket)?;
        Ok(AgentClient::connect(stream).dynamic())
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = socket;
        bail!("SSH agent is unavailable on this platform")
    }
}

fn default_key_paths() -> Vec<PathBuf> {
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from);
    let Some(home) = home else { return Vec::new() };
    let ssh = home.join(".ssh");
    ["id_ed25519", "id_ecdsa", "id_rsa"]
        .iter()
        .map(|name| ssh.join(name))
        .collect()
}

pub struct ShellOptions {
    pub term: String,
    pub cols: u32,
    pub rows: u32,
    pub env: BTreeMap<String, String>,
    pub x11: bool,
    pub x11_display: Option<String>,
    pub x11_cookie: Option<(String, String)>,
    pub agent_forward: bool,
}

impl Default for ShellOptions {
    fn default() -> Self {
        Self {
            term: "xterm-256color".into(),
            cols: 120,
            rows: 32,
            env: BTreeMap::new(),
            x11: false,
            x11_display: None,
            x11_cookie: None,
            agent_forward: false,
        }
    }
}

/// An interactive remote shell channel with async output stream and input writer.
pub struct SshTerminal {
    writer: ChannelWriteHalfWrapper,
    input: mpsc::UnboundedSender<Vec<u8>>,
    pub output: mpsc::UnboundedReceiver<Vec<u8>>,
    pub closed: Arc<std::sync::atomic::AtomicBool>,
}

impl SshTerminal {
    pub fn input_tx(&self) -> mpsc::UnboundedSender<Vec<u8>> {
        self.input.clone()
    }
}

struct ChannelWriteHalfWrapper {
    inner: russh::ChannelWriteHalf<Msg>,
}

impl SshTerminal {
    pub async fn write(&self, data: &[u8]) -> Result<()> {
        self.writer.inner.data_bytes(Bytes::copy_from_slice(data)).await?;
        Ok(())
    }

    pub async fn resize(&self, cols: u32, rows: u32) -> Result<()> {
        self.writer.inner.window_change(cols, rows, 0, 0).await?;
        Ok(())
    }

    pub async fn send_ctrl_c(&self) -> Result<()> {
        self.write(&[0x03]).await
    }

    pub async fn close(&self) -> Result<()> {
        self.writer.inner.eof().await?;
        self.writer.inner.close().await?;
        self.closed.store(true, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }
}

impl SshConnection {
    pub async fn open_shell(&self, opts: &ShellOptions) -> Result<SshTerminal> {
        let channel = self.handle.channel_open_session().await?;
        let (reader, writer) = channel.split();

        if opts.x11 {
            let display = opts.x11_display.clone()
                .or_else(|| self.state.x11_display.clone())
                .context("X11 forwarding enabled but no DISPLAY/X server configured")?;
            let (proto, cookie) = opts.x11_cookie.clone()
                .or_else(|| self.state.x11_cookie.clone())
                .unwrap_or_else(|| ("MIT-MAGIC-COOKIE-1".into(), "00000000000000000000000000000000".into()));
            let screen = crate::handler::x11_screen_number(&display);
            writer
                .request_x11(true, false, proto, cookie, screen)
                .await
                .context("server rejected X11 forwarding request")?;
        }
        if opts.agent_forward {
            writer.agent_forward(true).await?;
        }
        let modes = [
            (Pty::ISIG, 1),
            (Pty::ICANON, 1),
            (Pty::ECHO, 1),
            (Pty::IEXTEN, 1),
            (Pty::ICRNL, 1),
            (Pty::OPOST, 1),
            (Pty::ONLCR, 1),
        ];
        writer
            .request_pty(true, &opts.term, opts.cols, opts.rows, 0, 0, &modes)
            .await
            .context("server rejected PTY request")?;
        for (k, v) in &opts.env {
            let _ = writer.set_env(true, k.clone(), v.clone()).await;
        }
        writer.request_shell(true).await.context("server rejected shell")?;

        let (tx, rx) = mpsc::unbounded_channel();
        let (input_tx, mut input_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let writer = ChannelWriteHalfWrapper { inner: writer };
        let writer_task = writer.inner.make_writer();
        tokio::spawn(async move {
            let mut writer = writer_task;
            while let Some(data) = input_rx.recv().await {
                if writer.write_all(&data).await.is_err() {
                    break;
                }
                let _ = writer.flush().await;
            }
        });
        let closed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let closed_task = closed.clone();
        tokio::spawn(async move {
            let mut reader = reader;
            loop {
                match reader.wait().await {
                    None => break,
                    Some(ChannelMsg::Data { data })
                    | Some(ChannelMsg::ExtendedData { data, .. }) => {
                        if tx.send(data.to_vec()).is_err() {
                            break;
                        }
                    }
                    Some(ChannelMsg::Close) | Some(ChannelMsg::Eof) => break,
                    _ => {}
                }
            }
            closed_task.store(true, std::sync::atomic::Ordering::SeqCst);
        });
        Ok(SshTerminal {
            writer,
            input: input_tx,
            output: rx,
            closed,
        })
    }

    /// Execute a command without a PTY and return stdout, stderr, and exit code.
    pub async fn exec(&self, command: &str) -> Result<ExecOutput> {
        let mut channel = self.handle.channel_open_session().await?;
        channel.exec(true, command).await?;
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut exit_code = None;
        while let Some(msg) = channel.wait().await {
            match msg {
                ChannelMsg::Data { data } => stdout.extend_from_slice(&data),
                ChannelMsg::ExtendedData { data, ext } if ext == 1 => {
                    stderr.extend_from_slice(&data)
                }
                ChannelMsg::ExitStatus { exit_status } => exit_code = Some(exit_status),
                ChannelMsg::Eof | ChannelMsg::Close => break,
                ChannelMsg::Failure => bail!("remote exec failed: {command}"),
                _ => {}
            }
        }
        Ok(ExecOutput {
            stdout,
            stderr,
            exit_code: exit_code.unwrap_or(0),
        })
    }

    /// Open the `sftp` subsystem channel for `rterm-sftp`.
    pub async fn open_sftp(&self) -> Result<Channel<Msg>> {
        let channel = self.handle.channel_open_session().await?;
        channel.request_subsystem(true, "sftp").await?;
        Ok(channel)
    }

    pub async fn disconnect(&self) -> Result<()> {
        self.handle
            .disconnect(russh::Disconnect::ByApplication, "bye", "")
            .await?;
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct ExecOutput {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub exit_code: u32,
}

impl ExecOutput {
    pub fn stdout_text(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }

    pub fn stderr_text(&self) -> String {
        String::from_utf8_lossy(&self.stderr).into_owned()
    }
}

/// Convenience helper: connect, run one command, disconnect.
pub async fn exec_once(
    host: &str,
    port: u16,
    creds: &AuthCredentials,
    policy: HostKeyPolicy,
    command: &str,
) -> Result<ExecOutput> {
    let state = Arc::new(SshHandlerState::default());
    let conn = connect(host, port, creds, policy, state, 0).await?;
    let out = conn.exec(command).await?;
    let _ = conn.disconnect().await;
    Ok(out)
}

/// Parse an `id@host` or `user:password@host` quick-connect string.
pub fn parse_target(input: &str) -> Result<(String, String, Option<String>, u16)> {
    let (user_part, rest) = match input.split_once('@') {
        Some((u, r)) => (Some(u), r),
        None => (None, input),
    };
    let (host, port) = if let Some(stripped) = rest.strip_prefix('[') {
        let (h, p) = stripped
            .split_once("]:")
            .context("invalid IPv6 target, expected [host]:port")?;
        (h.to_string(), p.parse::<u16>()?)
    } else if let Some((h, p)) = rest.rsplit_once(':') {
        (h.to_string(), p.parse::<u16>()?)
    } else {
        (rest.to_string(), 22)
    };
    let (username, password) = match user_part {
        Some(u) => match u.split_once(':') {
            Some((name, pass)) => (name.to_string(), Some(pass.to_string())),
            None => (u.to_string(), None),
        },
        None => (
            std::env::var("USERNAME")
                .or_else(|_| std::env::var("USER"))
                .unwrap_or_else(|_| "root".into()),
            None,
        ),
    };
    Ok((host, username, password, port))
}

