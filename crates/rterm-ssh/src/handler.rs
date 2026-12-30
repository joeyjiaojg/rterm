//! Client event handler: host-key policy, X11, remote port forwarding, agent forwarding.

use anyhow::{Context, Result};
use rterm_core::known_hosts::{HostKeyStatus, KnownHosts, fingerprint};
use russh::client::{ChannelOpenHandle, DisconnectReason, Handler, Msg, Session};
use russh::keys::PublicKeyOrCertificate;
use russh::Channel;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tokio::io::AsyncWriteExt;

#[derive(Clone)]
pub enum HostKeyPolicy {
    /// Trust on first use, persisted in an OpenSSH `known_hosts` file.
    KnownHosts(KnownHosts),
    /// Trust for this session only (MobaXterm's "trust once" prompt).
    TrustOnce,
    /// Accept any host key. Only for lab / trusted-LAN use.
    AcceptAny,
    /// Ask the UI via callback; `true` means "trust (and persist if path is set)".
    Prompt {
        known_hosts_path: Option<PathBuf>,
        cb: Arc<dyn Fn(&str, &str) -> bool + Send + Sync>,
    },
}

impl std::fmt::Debug for HostKeyPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::KnownHosts(_) => f.write_str("KnownHosts"),
            Self::TrustOnce => f.write_str("TrustOnce"),
            Self::AcceptAny => f.write_str("AcceptAny"),
            Self::Prompt { .. } => f.write_str("Prompt"),
        }
    }
}

impl HostKeyPolicy {
    pub fn verify(&mut self, host: &str, port: u16, key: &PublicKeyOrCertificate) -> Result<bool> {
        let fp = fingerprint(&key.public_key());
        match self {
            Self::AcceptAny => Ok(true),
            Self::TrustOnce => Ok(true),
            Self::Prompt { known_hosts_path, cb } => {
                // Consult known_hosts first: already-trusted hosts must not prompt,
                // and changed keys must be rejected outright rather than prompted.
                if let Some(path) = known_hosts_path {
                    let kh = KnownHosts::open(path.clone())?;
                    match kh.check(host, port, key)? {
                        HostKeyStatus::Trusted => return Ok(true),
                        HostKeyStatus::Mismatch { expected, actual } => {
                            anyhow::bail!(
                                "HOST KEY MISMATCH for {host}:{port}\n  expected: {expected}\n  actual:   {actual}"
                            )
                        }
                        HostKeyStatus::Unknown { .. } => {}
                    }
                }
                Ok(cb(host, &fp))
            }
            Self::KnownHosts(kh) => match kh.check(host, port, key)? {
                HostKeyStatus::Trusted => Ok(true),
                HostKeyStatus::Mismatch { expected, actual } => {
                    anyhow::bail!(
                        "HOST KEY MISMATCH for {host}:{port}\n  expected: {expected}\n  actual:   {actual}"
                    )
                }
                HostKeyStatus::Unknown { fingerprint } => {
                    anyhow::bail!("UNKNOWN HOST KEY for {host}:{port} ({fingerprint})")
                }
            },
        }
    }

    pub fn trust(&mut self, host: &str, port: u16, key: &PublicKeyOrCertificate) -> Result<()> {
        match self {
            Self::KnownHosts(kh) => kh.trust(host, port, key, true)?,
            Self::Prompt { known_hosts_path: Some(path), .. } => {
                let mut kh = KnownHosts::open(path.clone())?;
                kh.trust(host, port, key, true)?;
            }
            _ => {}
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct RemoteRoute {
    pub connected_address: String,
    pub connected_port: u32,
    pub target_host: String,
    pub target_port: u32,
}

#[derive(Debug, Default)]
pub struct SshHandlerState {
    pub x11_display: Option<String>,
    pub x11_cookie: Option<(String, String)>,
    pub routes: Mutex<Vec<RemoteRoute>>,
    pub banner: Mutex<Option<String>>,
    pub agent_socket: Option<String>,
}

impl SshHandlerState {
    pub fn add_route(&self, route: RemoteRoute) {
        self.routes.lock().unwrap().push(route);
    }

    pub fn remove_route(&self, address: &str, port: u32) {
        self.routes.lock().unwrap().retain(|r| {
            !(r.connected_address.eq_ignore_ascii_case(address) && r.connected_port == port)
        });
    }

    fn resolve_target(&self, address: &str, port: u32) -> Option<(String, u32)> {
        let routes = self.routes.lock().unwrap();
        let r = routes
            .iter()
            .find(|r| r.connected_address.eq_ignore_ascii_case(address) && r.connected_port == port)
            .or_else(|| routes.first());
        r.map(|r| (r.target_host.clone(), r.target_port))
    }
}

pub struct ClientHandler {
    pub host: String,
    pub port: u16,
    pub policy: HostKeyPolicy,
    pub state: Arc<SshHandlerState>,
}

impl Handler for ClientHandler {
    type Error = anyhow::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool> {
        let fp = fingerprint(&server_public_key.public_key());
        match self.policy.verify(&self.host, self.port, server_public_key) {
            Ok(true) => {
                self.policy.trust(&self.host, self.port, server_public_key)?;
                tracing::debug!("accepted host key {fp} for {}:{}", self.host, self.port);
                Ok(true)
            }
            Ok(false) => Ok(false),
            Err(e) => Err(e),
        }
    }

    async fn auth_banner(&mut self, banner: &str, _session: &mut Session) -> Result<()> {
        *self.state.banner.lock().unwrap() = Some(banner.to_string());
        Ok(())
    }

    async fn disconnected(&mut self, reason: DisconnectReason<Self::Error>) -> Result<()> {
        tracing::debug!("SSH disconnected: {reason:?}");
        Ok(())
    }

    async fn server_channel_open_x11(
        &mut self,
        channel: Channel<Msg>,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<()> {
        reply.accept().await;
        let display = self.state.x11_display.clone();
        tokio::spawn(async move {
            if let Some(display) = display {
                if let Err(e) = forward_x11(channel, &display).await {
                    tracing::warn!("X11 forwarding failed: {e:#}");
                }
            } else {
                tracing::warn!("received X11 channel but no local X server is configured");
            }
        });
        Ok(())
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: Channel<Msg>,
        connected_address: &str,
        connected_port: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<()> {
        let Some((host, port)) = self.state.resolve_target(connected_address, connected_port) else {
            reply.reject(russh::ChannelOpenFailure::AdministrativelyProhibited).await;
            return Ok(());
        };
        reply.accept().await;
        tokio::spawn(async move {
            match tokio::net::TcpStream::connect((host.as_str(), port as u16)).await {
                Ok(mut tcp) => {
                    let mut ssh = channel.into_stream();
                    let _ = tokio::io::copy_bidirectional(&mut ssh, &mut tcp).await;
                    let _ = tcp.shutdown().await;
                }
                Err(e) => tracing::warn!("remote forward target {host}:{port} failed: {e}"),
            }
        });
        Ok(())
    }

    async fn server_channel_open_agent_forward(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<()> {
        let socket = self.state.agent_socket.clone();
        reply.accept().await;
        tokio::spawn(async move {
            if let Some(path) = socket {
                if let Err(e) = forward_agent(channel, &path).await {
                    tracing::debug!("agent forward ended: {e:#}");
                }
            }
        });
        Ok(())
    }
}

/// Connect an SSH X11 channel to the local X server TCP display.
pub async fn forward_x11(channel: Channel<Msg>, display: &str) -> Result<()> {
    let port = x11_display_port(display)?;
    let mut tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .with_context(|| format!("connecting to local X server on 127.0.0.1:{port}"))?;
    let mut ssh = channel.into_stream();
    tokio::io::copy_bidirectional(&mut ssh, &mut tcp).await?;
    Ok(())
}

pub fn x11_display_port(display: &str) -> Result<u16> {
    let (_, number) = display
        .rsplit_once(':')
        .context("DISPLAY must be like :0 or 127.0.0.1:0")?;
    let num: u16 = number
        .split('.')
        .next()
        .unwrap_or("0")
        .parse()
        .context("invalid X display number")?;
    Ok(6000 + num)
}

async fn forward_agent(channel: Channel<Msg>, path: &str) -> Result<()> {
    let mut ssh = channel.into_stream();
    #[cfg(unix)]
    {
        let mut agent = tokio::net::UnixStream::connect(path).await?;
        tokio::io::copy_bidirectional(&mut ssh, &mut agent).await?;
    }
    #[cfg(windows)]
    {
        let mut agent = tokio::net::windows::named_pipe::ClientOptions::new().open(path)?;
        tokio::io::copy_bidirectional(&mut ssh, &mut agent).await?;
    }
    #[cfg(not(any(unix, windows)))]
    let _ = (ssh, path);
    Ok(())
}

/// Extract the X11 screen number from a DISPLAY string.
pub fn x11_screen_number(display: &str) -> u32 {
    display
        .rsplit_once(':')
        .and_then(|(_, rest)| rest.split('.').nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}

pub fn default_agent_socket() -> Option<String> {
    #[cfg(unix)]
    {
        std::env::var("SSH_AUTH_SOCK").ok()
    }
    #[cfg(windows)]
    {
        if std::path::Path::new(r"\\.\pipe\openssh-ssh-agent").exists() {
            Some(r"\\.\pipe\openssh-ssh-agent".into())
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn x11_display_parsing() {
        assert_eq!(x11_display_port(":0").unwrap(), 6000);
        assert_eq!(x11_display_port("localhost:12.0").unwrap(), 6012);
        assert_eq!(x11_screen_number("localhost:12.1"), 1);
        assert!(x11_display_port("invalid").is_err());
    }

    #[test]
    fn prompt_policy_uses_known_hosts_first() {
        use russh::keys::{PrivateKey, PublicKeyOrCertificate};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let path = std::env::temp_dir().join(format!("rterm-ssh-prompt-{}.txt", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let key = PrivateKey::random(&mut rand10::rng(), russh::keys::Algorithm::Ed25519)
            .unwrap()
            .public_key()
            .clone();
        let pkc = PublicKeyOrCertificate::from(key.clone());
        let mut kh = KnownHosts::open(&path).unwrap();
        kh.trust("127.0.0.1", 2222, &pkc, true).unwrap();

        let calls = Arc::new(AtomicUsize::new(0));
        let calls_ref = calls.clone();
        let mut policy = HostKeyPolicy::Prompt {
            known_hosts_path: Some(path.clone()),
            cb: Arc::new(move |_, _| {
                calls_ref.fetch_add(1, Ordering::SeqCst);
                true
            }),
        };
        // Trusted key: accepted without invoking the prompt callback.
        assert!(policy.verify("127.0.0.1", 2222, &pkc).unwrap());
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        // Unknown host: callback is invoked.
        assert!(policy.verify("127.0.0.1", 2223, &pkc).unwrap());
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Different key for the trusted endpoint: hard mismatch, no prompt.
        let other = PrivateKey::random(&mut rand10::rng(), russh::keys::Algorithm::Ed25519)
            .unwrap()
            .public_key()
            .clone();
        let other_pkc = PublicKeyOrCertificate::from(other);
        let err = policy.verify("127.0.0.1", 2222, &other_pkc).unwrap_err();
        assert!(format!("{err:#}").contains("HOST KEY MISMATCH"));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let _ = std::fs::remove_file(&path);
    }
}
