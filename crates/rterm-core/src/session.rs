use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Protocol handled by a saved bookmark. Matches MobaXterm's session types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SessionKind {
    #[default]
    Ssh,
    Telnet,
    Rdp,
    Vnc,
    Serial,
    LocalShell,
    Wsl,
    Sftp,
    Mosh,
    RawTcp,
}

impl SessionKind {
    pub fn as_moba_type(self) -> &'static str {
        match self {
            Self::Ssh => "SSH",
            Self::Telnet => "Telnet",
            Self::Rdp => "RDP",
            Self::Vnc => "VNC",
            Self::Serial => "Serial",
            Self::LocalShell => "Shell",
            Self::Wsl => "WSL",
            Self::Sftp => "SFTP",
            Self::Mosh => "Mosh",
            Self::RawTcp => "RawTCP",
        }
    }

    pub fn from_moba_type(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "ssh" | "ssh2" | "sftp" => Self::Ssh,
            "telnet" => Self::Telnet,
            "rdp" => Self::Rdp,
            "vnc" => Self::Vnc,
            "serial" | "serialu" => Self::Serial,
            "shell" | "localshell" | "mintty" | "bash" | "powershell" => Self::LocalShell,
            "wsl" => Self::Wsl,
            "mosh" => Self::Mosh,
            "rawtcp" | "tcp" => Self::RawTcp,
            _ => Self::Ssh,
        }
    }
}

/// Authentication material. Secrets are stored in the encrypted vault, never in
/// `sessions.toml`; `password` / `passphrase` are only populated at connect time.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AuthMethod {
    #[default]
    Auto,
    Agent,
    Password { password: Option<String> },
    PublicKey {
        key_path: PathBuf,
        passphrase: Option<String>,
    },
    KeyboardInteractive,
}

/// A single bookmark, equivalent to a MobaXterm `[Bookmark]` section.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Session {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub folder: String,
    pub kind: SessionKind,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub auth: AuthMethod,
    #[serde(default)]
    pub jump_host: Option<String>,
    #[serde(default)]
    pub x11_forwarding: bool,
    #[serde(default)]
    pub agent_forwarding: bool,
    #[serde(default)]
    pub auto_sftp: bool,
    #[serde(default)]
    pub keepalive_secs: u32,
    #[serde(default)]
    pub connect_timeout_secs: u32,
    #[serde(default)]
    pub term: String,
    #[serde(default)]
    pub font_size: f32,
    #[serde(default)]
    pub color: Option<String>,
    #[serde(default)]
    pub initial_command: Option<String>,
    #[serde(default)]
    pub tunnels: Vec<TunnelRule>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub last_used: Option<chrono::DateTime<chrono::Utc>>,
}

impl Session {
    pub fn new(name: impl Into<String>, kind: SessionKind) -> Self {
        let name = name.into();
        Self {
            id: uuid_short(),
            name: name.clone(),
            folder: String::new(),
            kind,
            host: String::new(),
            port: default_port(kind),
            username: String::new(),
            auth: AuthMethod::Auto,
            jump_host: None,
            x11_forwarding: false,
            agent_forwarding: false,
            auto_sftp: kind == SessionKind::Ssh,
            keepalive_secs: 15,
            connect_timeout_secs: 15,
            term: "xterm-256color".into(),
            font_size: 13.0,
            color: None,
            initial_command: None,
            tunnels: Vec::new(),
            env: BTreeMap::new(),
            notes: String::new(),
            last_used: None,
        }
    }

    pub fn address(&self) -> String {
        if self.host.is_empty() {
            self.name.clone()
        } else if self.port == default_port(self.kind) {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    pub fn display_label(&self) -> String {
        if self.username.is_empty() || self.host.is_empty() {
            self.name.clone()
        } else {
            format!("{}@{}", self.username, self.address())
        }
    }
}

pub fn default_port(kind: SessionKind) -> u16 {
    match kind {
        SessionKind::Ssh | SessionKind::Sftp | SessionKind::Mosh => 22,
        SessionKind::Telnet => 23,
        SessionKind::Rdp => 3389,
        SessionKind::Vnc => 5900,
        SessionKind::RawTcp => 22,
        SessionKind::Serial | SessionKind::LocalShell | SessionKind::Wsl => 0,
    }
}

/// Port forwarding rules: local (`-L`), remote (`-R`), dynamic SOCKS5 (`-D`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelRule {
    pub id: String,
    pub name: String,
    pub kind: TunnelKind,
    pub listen_host: String,
    pub listen_port: u16,
    pub target_host: String,
    pub target_port: u16,
    pub enabled: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TunnelKind {
    Local,
    Remote,
    Dynamic,
}

impl TunnelRule {
    pub fn new(kind: TunnelKind, listen_port: u16, target_host: &str, target_port: u16) -> Self {
        Self {
            id: uuid_short(),
            name: format!("{}:{}", kind.as_flag(), listen_port),
            kind,
            listen_host: "127.0.0.1".into(),
            listen_port,
            target_host: target_host.into(),
            target_port,
            enabled: true,
        }
    }
}

impl TunnelKind {
    pub fn as_flag(self) -> &'static str {
        match self {
            Self::Local => "-L",
            Self::Remote => "-R",
            Self::Dynamic => "-D",
        }
    }
}

/// A saved macro / multi-host command (unlimited, unlike the 4 in Home edition).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacroCommand {
    pub id: String,
    pub name: String,
    pub command: String,
    pub target_session_ids: Vec<String>,
    #[serde(default)]
    pub confirm: bool,
}

/// Global settings, deliberately free of any session/tunnel/macro caps.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorkspaceConfig {
    pub data_dir: PathBuf,
    pub portable: bool,
    pub theme: String,
    pub x11_display: Option<String>,
    pub x11_auth_cookie: Option<String>,
    pub x11_auto_start_server: bool,
    pub default_shell: String,
    pub scrollback_lines: usize,
    pub sync_input: bool,
    pub close_tab_confirm: bool,
    pub vault_enabled: bool,
    #[serde(default)]
    pub macros: Vec<MacroCommand>,
    #[serde(default)]
    pub tunnels: Vec<TunnelRule>,
}

impl WorkspaceConfig {
    pub fn new(data_dir: PathBuf) -> Self {
        Self {
            data_dir,
            portable: false,
            theme: "dark".into(),
            x11_display: None,
            x11_auth_cookie: None,
            x11_auto_start_server: false,
            default_shell: default_local_shell(),
            scrollback_lines: 10_000,
            sync_input: false,
            close_tab_confirm: false,
            vault_enabled: false,
            macros: Vec::new(),
            tunnels: Vec::new(),
        }
    }

    pub fn sessions_path(&self) -> PathBuf {
        self.data_dir.join("sessions.toml")
    }

    pub fn config_path(&self) -> PathBuf {
        self.data_dir.join("config.toml")
    }

    pub fn vault_path(&self) -> PathBuf {
        self.data_dir.join("vault.enc")
    }

    pub fn known_hosts_path(&self) -> PathBuf {
        self.data_dir.join("known_hosts")
    }
}

pub fn default_local_shell() -> String {
    #[cfg(windows)]
    {
        "powershell.exe".into()
    }
    #[cfg(not(windows))]
    {
        std::env::var("SHELL").unwrap_or_else(|_| "/bin/sh".into())
    }
}

/// Thread-safe, unlimited session repository persisted as TOML.
#[derive(Debug, Clone, Default)]
pub struct SessionStore {
    sessions: Vec<Session>,
    path: Option<PathBuf>,
}

impl SessionStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let sessions = if path.exists() {
            let text = std::fs::read_to_string(path)
                .with_context(|| format!("reading {}", path.display()))?;
            toml::from_str::<SessionList>(&text)
                .with_context(|| format!("parsing {}", path.display()))?
                .sessions
        } else {
            Vec::new()
        };
        Ok(Self {
            sessions,
            path: Some(path.to_path_buf()),
        })
    }

    pub fn save(&self) -> Result<()> {
        let Some(path) = &self.path else { return Ok(()) };
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let text = toml::to_string_pretty(&SessionList {
            sessions: self.sessions.clone(),
        })?;
        std::fs::write(path, text)?;
        Ok(())
    }

    pub fn set_path(&mut self, path: impl Into<PathBuf>) {
        self.path = Some(path.into());
    }

    pub fn all(&self) -> &[Session] {
        &self.sessions
    }

    pub fn len(&self) -> usize {
        self.sessions.len()
    }

    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }

    pub fn get(&self, id: &str) -> Option<&Session> {
        self.sessions.iter().find(|s| s.id == id)
    }

    pub fn insert(&mut self, session: Session) -> Result<()> {
        if let Some(existing) = self.sessions.iter_mut().find(|s| s.id == session.id) {
            *existing = session;
        } else {
            self.sessions.push(session);
        }
        self.save()
    }

    pub fn remove(&mut self, id: &str) -> Result<Option<Session>> {
        let pos = self.sessions.iter().position(|s| s.id == id);
        let removed = match pos {
            Some(i) => {
                let s = self.sessions.remove(i);
                self.save()?;
                Some(s)
            }
            None => None,
        };
        Ok(removed)
    }

    pub fn delete(&mut self, id: &str) -> Result<bool> {
        let before = self.sessions.len();
        self.sessions.retain(|s| s.id != id);
        let changed = self.sessions.len() < before;
        if changed {
            self.save()?;
        }
        Ok(changed)
    }

    pub fn search(&self, query: &str) -> Vec<&Session> {
        let q = query.to_ascii_lowercase();
        self.sessions
            .iter()
            .filter(|s| {
                s.name.to_ascii_lowercase().contains(&q)
                    || s.host.to_ascii_lowercase().contains(&q)
                    || s.username.to_ascii_lowercase().contains(&q)
                    || s.folder.to_ascii_lowercase().contains(&q)
            })
            .collect()
    }

    pub fn folders(&self) -> Vec<String> {
        let mut folders: Vec<String> = self
            .sessions
            .iter()
            .map(|s| s.folder.clone())
            .filter(|f| !f.is_empty())
            .collect();
        folders.sort();
        folders.dedup();
        folders
    }
}

#[derive(Serialize, Deserialize)]
struct SessionList {
    sessions: Vec<Session>,
}

/// Short, collision-resistant identifier without an extra dependency.
pub fn uuid_short() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id() as u128;
    let counter = {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed) as u128
    };
    format!("{:016x}{:04x}", nanos ^ (pid << 32) ^ counter, pid & 0xffff)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_roundtrip_and_unlimited_store() {
        let dir = std::env::temp_dir().join(format!("rterm-core-test-{}", uuid_short()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sessions.toml");
        let mut store = SessionStore::load(&path).unwrap();
        for i in 0..40 {
            let mut s = Session::new(format!("host-{i}"), SessionKind::Ssh);
            s.host = format!("10.0.0.{i}");
            s.username = "ops".into();
            s.tunnels.push(TunnelRule::new(TunnelKind::Local, 8000 + i, "127.0.0.1", 80));
            store.insert(s).unwrap();
        }
        assert_eq!(store.len(), 40);
        let loaded = SessionStore::load(&path).unwrap();
        assert_eq!(loaded.len(), 40);
        assert_eq!(loaded.search("10.0.0.7").len(), 1);
        assert_eq!(loaded.get(&loaded.all()[0].id).unwrap().tunnels.len(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn moba_type_mapping() {
        assert_eq!(SessionKind::from_moba_type("SSH"), SessionKind::Ssh);
        assert_eq!(SessionKind::from_moba_type("Serial"), SessionKind::Serial);
        assert_eq!(SessionKind::Ssh.as_moba_type(), "SSH");
    }
}
