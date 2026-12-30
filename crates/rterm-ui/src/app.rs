//! Main desktop application: session tree, tabbed terminals, SFTP side pane,
//! tunnels, macros, settings and host-key TOFU prompts.

use eframe::egui;
use rterm_core::session::{AuthMethod, MacroCommand, Session, SessionKind, SessionStore, WorkspaceConfig};
use rterm_proto::rdp_inproc::{RdpEvent, RdpInput, RdpInprocConfig, RdpSession};
use rterm_proto::vnc::{RfbHandshake, VncEvent, VncInput};
use rterm_ssh::{AuthCredentials, SshConnection, SshHandlerState, TunnelHandle};
use rterm_terminal::{Screen, TerminalEvent};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::runtime::{Builder, Runtime};
use tokio::sync::{mpsc, oneshot};

use crate::terminal_view::draw_terminal;

enum AsyncEvent {
    Connected {
        tab_id: String,
        title: String,
        conn: Arc<SshConnection>,
        sftp: Option<rterm_sftp::SftpClient>,
        output: mpsc::UnboundedReceiver<Vec<u8>>,
        input: mpsc::UnboundedSender<Vec<u8>>,
        sftp_path: Option<String>,
        sftp_entries: Vec<rterm_sftp::FileEntry>,
    },
    Failed {
        tab_id: String,
        error: String,
    },
    SftpListed {
        tab_id: String,
        path: String,
        entries: Vec<rterm_sftp::FileEntry>,
    },
    SftpError {
        message: String,
    },
    TunnelStarted {
        handle: TunnelHandle,
        label: String,
    },
    HostKeyPrompt {
        host: String,
        fingerprint: String,
        reply: oneshot::Sender<bool>,
    },
    /// Telnet / Serial session established with terminal byte channels.
    ProtoConnected {
        tab_id: String,
        title: String,
        output: mpsc::UnboundedReceiver<Vec<u8>>,
        input: mpsc::UnboundedSender<Vec<u8>>,
    },
    /// VNC session handshake complete; framebuffer events stream to the UI.
    VncReady {
        tab_id: String,
        title: String,
        info: RfbHandshake,
        events: mpsc::UnboundedReceiver<VncEvent>,
        input: mpsc::UnboundedSender<VncInput>,
    },
    XServerStarted {
        name: String,
        display: String,
        cookie: Option<String>,
    },
    XServerFailed {
        message: String,
    },
}

struct VncView {
    input: mpsc::UnboundedSender<VncInput>,
    events: mpsc::UnboundedReceiver<VncEvent>,
    width: u16,
    height: u16,
    rgba: Vec<u8>,
    dirty: bool,
    texture: Option<egui::TextureHandle>,
    last_pointer: Option<(u16, u16, u8)>,
    closed: Option<String>,
    desktop_name: String,
    logged_update: bool,
}

struct RdpView {
    input: mpsc::UnboundedSender<RdpInput>,
    events: mpsc::UnboundedReceiver<RdpEvent>,
    width: u16,
    height: u16,
    rgba: Vec<u8>,
    dirty: bool,
    texture: Option<egui::TextureHandle>,
    last_pointer: Option<(u16, u16, u8)>,
    closed: Option<String>,
    connected: bool,
    logged_update: bool,
    scroll_accum: f32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TabStatus {
    Connecting,
    Connected,
    Error,
    Closed,
}

struct Tab {
    id: String,
    title: String,
    status: TabStatus,
    screen: Screen,
    output: Option<mpsc::UnboundedReceiver<Vec<u8>>>,
    input: Option<mpsc::UnboundedSender<Vec<u8>>>,
    conn: Option<Arc<SshConnection>>,
    sftp: Option<rterm_sftp::SftpClient>,
    sftp_path: String,
    sftp_entries: Vec<rterm_sftp::FileEntry>,
    vnc: Option<VncView>,
    rdp: Option<RdpView>,
    font_size: f32,
    error: Option<String>,
}

impl Tab {
    fn new(id: String, title: String, cfg: &WorkspaceConfig) -> Self {
        Self {
            id,
            title,
            status: TabStatus::Connecting,
            screen: Screen::new(120, 32, cfg.scrollback_lines),
            output: None,
            input: None,
            conn: None,
            sftp: None,
            sftp_path: "/".into(),
            sftp_entries: Vec::new(),
            vnc: None,
            rdp: None,
            font_size: 13.0,
            error: None,
        }
    }
}

pub struct MxtApp {
    runtime: Runtime,
    cfg: WorkspaceConfig,
    store: SessionStore,
    events_tx: mpsc::UnboundedSender<AsyncEvent>,
    events_rx: mpsc::UnboundedReceiver<AsyncEvent>,
    tabs: Vec<Tab>,
    active: usize,
    search: String,
    show_sftp: bool,
    show_tunnels: bool,
    show_macros: bool,
    show_settings: bool,
    show_add_session: bool,
    new_name: String,
    new_host: String,
    new_user: String,
    new_port: String,
    compose: String,
    status: String,
    tunnel_local: String,
    tunnel_socks: String,
    macro_name: String,
    macro_command: String,
    master_password: String,
    x11_display: String,
    tunnels: Vec<(String, TunnelHandle)>,
    pending_prompt: Option<(String, String, oneshot::Sender<bool>)>,
    import_path: String,
}

impl MxtApp {
    pub fn new(_cc: &eframe::CreationContext<'_>, open_target: Option<String>) -> Self {
        let runtime = Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .expect("tokio runtime");
        let exe_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()));
        let portable = exe_dir
            .as_ref()
            .is_some_and(|d| d.join("rterm.portable").exists());
        let data_dir = exe_dir
            .filter(|_| portable)
            .map(|d| d.join("data"))
            .unwrap_or_else(|| {
                let home = std::env::var_os("USERPROFILE")
                    .or_else(|| std::env::var_os("HOME"))
                    .unwrap_or_else(|| ".".into());
                PathBuf::from(home).join(".rterm")
            });
        let mut cfg = WorkspaceConfig::new(data_dir);
        cfg.portable = portable;
        if let Ok(text) = std::fs::read_to_string(cfg.config_path()) {
            if let Ok(loaded) = toml::from_str::<WorkspaceConfig>(&text) {
                cfg.macros = loaded.macros;
                cfg.tunnels = loaded.tunnels;
                cfg.theme = loaded.theme;
                cfg.scrollback_lines = loaded.scrollback_lines;
                cfg.sync_input = loaded.sync_input;
            }
        }
        let _ = std::fs::create_dir_all(&cfg.data_dir);
        let mut store = SessionStore::load(cfg.sessions_path()).unwrap_or_else(|e| {
            eprintln!("session load warning: {e}");
            SessionStore::new()
        });
        store.set_path(cfg.sessions_path());
        let (events_tx, events_rx) = mpsc::unbounded_channel();
        let x11_display = cfg
            .x11_display
            .clone()
            .or_else(|| rterm_local::detect_x_server().map(|s| s.display))
            .unwrap_or_else(|| ":0".into());

        let mut app = Self {
            runtime,
            cfg,
            store,
            events_tx,
            events_rx,
            tabs: Vec::new(),
            active: 0,
            search: String::new(),
            show_sftp: true,
            show_tunnels: false,
            show_macros: false,
            show_settings: false,
            show_add_session: false,
            new_name: String::new(),
            new_host: String::new(),
            new_user: String::new(),
            new_port: "22".into(),
            compose: String::new(),
            status: "Ready — unlimited sessions, tunnels and macros".into(),
            tunnel_local: "8080:127.0.0.1:80".into(),
            tunnel_socks: "1080".into(),
            macro_name: String::new(),
            macro_command: String::new(),
            master_password: String::new(),
            x11_display,
            tunnels: Vec::new(),
            pending_prompt: None,
            import_path: String::new(),
        };
        if let Some(target) = open_target {
            app.auto_open(&target);
        }
        app
    }

    fn auto_open(&mut self, target: &str) {
        let found = self
            .store
            .all()
            .iter()
            .find(|s| {
                s.name.eq_ignore_ascii_case(target)
                    || s.id == target
                    || s.display_label().eq_ignore_ascii_case(target)
            })
            .cloned();
        match found {
            Some(session) => {
                tracing::info!(session = %session.name, kind = ?session.kind, "auto-opening session");
                self.open_session(session);
            }
            None => {
                self.status = format!("Session '{target}' not found for --open");
                tracing::warn!("{}", self.status);
            }
        }
    }

    fn open_session(&mut self, session: Session) {
        match session.kind {
            SessionKind::Ssh | SessionKind::Sftp | SessionKind::Mosh | SessionKind::Wsl => {
                self.open_ssh(session)
            }
            SessionKind::LocalShell => {
                let shell = if session.host.trim().is_empty() {
                    self.cfg.default_shell.clone()
                } else {
                    session.host.clone()
                };
                self.open_local_shell(&shell);
            }
            SessionKind::Telnet | SessionKind::RawTcp => self.open_telnet(session),
            SessionKind::Serial => self.open_serial(session),
            SessionKind::Vnc => self.open_vnc(session),
            SessionKind::Rdp => self.open_rdp(session),
        }
    }

    fn open_telnet(&mut self, session: Session) {
        let tab_id = rterm_core::session::uuid_short();
        let title = session.display_label();
        let tab = Tab::new(tab_id.clone(), title.clone(), &self.cfg);
        self.tabs.push(tab);
        self.active = self.tabs.len() - 1;
        self.status = format!("Connecting (telnet) to {title}...");
        let tx = self.events_tx.clone();
        let host = session.host.clone();
        let port = session.port;
        let term = session.term.clone();
        let user = session.username.clone();
        let password = match &session.auth {
            AuthMethod::Password { password } => password.clone(),
            _ => None,
        };
        let timeout = std::time::Duration::from_secs(session.connect_timeout_secs.max(1) as u64);
        self.runtime.spawn(async move {
            let res = tokio::task::spawn_blocking(move || {
                rterm_proto::telnet::connect(&host, port, &term, 120, 32, timeout)
            })
            .await;
            match res {
                Ok(Ok(sess)) => {
                    let rterm_proto::telnet::TelnetSession { output, input } = sess;
                    if !user.is_empty() {
                        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
                        let _ = input.send(format!("{user}\r").into_bytes());
                        if let Some(pw) = password {
                            tokio::time::sleep(std::time::Duration::from_millis(400)).await;
                            let _ = input.send(format!("{pw}\r").into_bytes());
                        }
                    }
                    let _ = tx.send(AsyncEvent::ProtoConnected { tab_id, title, output, input });
                }
                Ok(Err(e)) => {
                    let _ = tx.send(AsyncEvent::Failed { tab_id, error: format!("{e:#}") });
                }
                Err(e) => {
                    let _ = tx.send(AsyncEvent::Failed { tab_id, error: format!("telnet task failed: {e}") });
                }
            }
        });
    }

    fn open_serial(&mut self, session: Session) {
        let tab_id = rterm_core::session::uuid_short();
        let title = if session.name.is_empty() { format!("Serial: {}", session.host) } else { session.name.clone() };
        let mut tab = Tab::new(tab_id.clone(), title.clone(), &self.cfg);
        if session.host.trim().is_empty() {
            tab.status = TabStatus::Error;
            tab.error = Some("Serial session has no port (set Host to COM3 or /dev/ttyUSB0)".into());
            self.tabs.push(tab);
            self.active = self.tabs.len() - 1;
            return;
        }
        self.tabs.push(tab);
        self.active = self.tabs.len() - 1;
        self.status = format!("Opening serial port {title}...");
        let tx = self.events_tx.clone();
        let cfg = rterm_proto::serial::SerialConfig {
            port: session.host.trim().to_string(),
            ..Default::default()
        };
        self.runtime.spawn(async move {
            let res = tokio::task::spawn_blocking(move || rterm_proto::serial::open_async(&cfg)).await;
            match res {
                Ok(Ok(sess)) => {
                    let rterm_proto::serial::SerialSession { output, input } = sess;
                    let _ = tx.send(AsyncEvent::ProtoConnected { tab_id, title, output, input });
                }
                Ok(Err(e)) => {
                    let _ = tx.send(AsyncEvent::Failed { tab_id, error: format!("{e:#}") });
                }
                Err(e) => {
                    let _ = tx.send(AsyncEvent::Failed { tab_id, error: format!("serial task failed: {e}") });
                }
            }
        });
    }

    fn open_vnc(&mut self, session: Session) {
        let tab_id = rterm_core::session::uuid_short();
        let title = session.display_label();
        let tab = Tab::new(tab_id.clone(), title.clone(), &self.cfg);
        self.tabs.push(tab);
        self.active = self.tabs.len() - 1;
        self.status = format!("Connecting (VNC) to {title}...");
        let tx = self.events_tx.clone();
        let host = session.host.clone();
        let port = session.port;
        let password = match &session.auth {
            AuthMethod::Password { password } => password.clone(),
            _ => None,
        };
        let username = if session.username.is_empty() { None } else { Some(session.username.clone()) };
        let timeout = std::time::Duration::from_secs(session.connect_timeout_secs.max(1) as u64);
        self.runtime.spawn(async move {
            let res = tokio::task::spawn_blocking(move || {
                rterm_proto::vnc::spawn(&host, port, username, password, timeout)
            })
            .await;
            match res {
                Ok(Ok(sess)) => {
                    let _ = tx.send(AsyncEvent::VncReady {
                        tab_id,
                        title,
                        info: sess.info,
                        events: sess.events,
                        input: sess.input,
                    });
                }
                Ok(Err(e)) => {
                    let _ = tx.send(AsyncEvent::Failed { tab_id, error: format!("{e:#}") });
                }
                Err(e) => {
                    let _ = tx.send(AsyncEvent::Failed { tab_id, error: format!("vnc task failed: {e}") });
                }
            }
        });
    }

    fn open_rdp(&mut self, session: Session) {
        let password = match &session.auth {
            AuthMethod::Password { password } => password.clone(),
            _ => None,
        };
        let cfg = RdpInprocConfig {
            host: session.host.clone(),
            port: session.port,
            username: session.username.clone(),
            domain: String::new(),
            password: password.clone().unwrap_or_default(),
            width: 1280,
            height: 800,
            timeout: std::time::Duration::from_secs(session.connect_timeout_secs.max(1) as u64),
        };
        match rterm_proto::rdp_inproc::spawn(cfg) {
            Ok(RdpSession { events, input, width, height }) => {
                let tab_id = rterm_core::session::uuid_short();
                let title = session.display_label();
                let mut tab = Tab::new(tab_id, title.clone(), &self.cfg);
                tab.rdp = Some(RdpView {
                    input,
                    events,
                    width,
                    height,
                    rgba: vec![0u8; width as usize * height as usize * 4],
                    dirty: true,
                    texture: None,
                    last_pointer: None,
                    closed: None,
                    connected: false,
                    logged_update: false,
                    scroll_accum: 0.0,
                });
                self.tabs.push(tab);
                self.active = self.tabs.len() - 1;
                self.status = format!("Connecting (RDP in-process) to {title}...");
                tracing::info!("RDP in-process session starting: {title}");
                return;
            }
            Err(e) => {
                tracing::warn!("in-process RDP unavailable ({e:#}); falling back to external client");
            }
        }
        let cfg = rterm_proto::rdp::RdpConfig {
            host: session.host.clone(),
            port: session.port,
            username: session.username.clone(),
            domain: String::new(),
            password,
            width: 1280,
            height: 800,
        };
        match rterm_proto::rdp::launch(&cfg) {
            Ok(launch) => {
                tracing::info!(program = %launch.program, "RDP external client launched");
                self.status = format!(
                    "RDP: launched external client {} (pid {}) for {}",
                    launch.program,
                    launch.child.id(),
                    session.display_label()
                );
            }
            Err(e) => {
                self.status = format!("RDP launch failed: {e:#}");
            }
        }
    }

    fn open_ssh(&mut self, session: Session) {
        let tab_id = rterm_core::session::uuid_short();
        let title = session.display_label();
        let mut tab = Tab::new(tab_id.clone(), title.clone(), &self.cfg);
        tab.sftp_path = "/".into();
        self.tabs.push(tab);
        self.active = self.tabs.len() - 1;
        self.status = format!("Connecting to {title}...");

        let tx = self.events_tx.clone();
        let cfg = self.cfg.clone();
        let x11_display = self.x11_display.clone();
        let handle = self.runtime.handle().clone();
        self.runtime.spawn(async move {
            let state = Arc::new(SshHandlerState {
                x11_display: session.x11_forwarding.then(|| x11_display.clone()),
                x11_cookie: session
                    .x11_forwarding
                    .then(|| rterm_local::read_xauthority_cookie())
                    .flatten(),
                agent_socket: rterm_ssh::handler::default_agent_socket(),
                ..Default::default()
            });
            let known_path = cfg.known_hosts_path();
            let prompt_tx = tx.clone();
            let policy = rterm_ssh::HostKeyPolicy::Prompt {
                known_hosts_path: Some(known_path.clone()),
                cb: Arc::new(move |host, fp| {
                    let (reply_tx, reply_rx) = oneshot::channel();
                    let _ = prompt_tx.send(AsyncEvent::HostKeyPrompt {
                        host: host.to_string(),
                        fingerprint: fp.to_string(),
                        reply: reply_tx,
                    });
                    tokio::task::block_in_place(|| {
                        tokio::runtime::Handle::current().block_on(reply_rx)
                    })
                    .unwrap_or(false)
                }),
            };
            let creds = AuthCredentials {
                username: session.username.clone(),
                password: match &session.auth {
                    AuthMethod::Password { password } => password.clone(),
                    _ => None,
                },
                key_path: match &session.auth {
                    AuthMethod::PublicKey { key_path, .. } => Some(key_path.clone()),
                    _ => None,
                },
                key_passphrase: match &session.auth {
                    AuthMethod::PublicKey { passphrase, .. } => passphrase.clone(),
                    _ => None,
                },
                use_agent: true,
                keyboard_interactive: true,
            };
            let conn = match rterm_ssh::connect(
                &session.host,
                session.port,
                &creds,
                policy,
                state,
                session.keepalive_secs,
            )
            .await
            {
                Ok(c) => Arc::new(c),
                Err(e) => {
                    let _ = tx.send(AsyncEvent::Failed {
                        tab_id: tab_id.clone(),
                        error: format!("{e:#}"),
                    });
                    return;
                }
            };
            let shell_opts = rterm_ssh::ShellOptions {
                term: session.term.clone(),
                x11: session.x11_forwarding,
                x11_display: Some(x11_display.clone()),
                ..Default::default()
            };
            let shell = match conn.open_shell(&shell_opts).await {
                Ok(s) => s,
                Err(e) => {
                    let _ = tx.send(AsyncEvent::Failed {
                        tab_id: tab_id.clone(),
                        error: format!("{e:#}"),
                    });
                    return;
                }
            };
            let (sftp, path, entries) = if session.auto_sftp {
                match conn.open_sftp().await {
                    Ok(ch) => match rterm_sftp::SftpClient::new(ch).await {
                        Ok(client) => {
                            let home = client.realpath(".").await.unwrap_or_else(|_| "/".into());
                            let list = client.list_dir(&home).await.unwrap_or_default();
                            (Some(client), home, list)
                        }
                        Err(_) => (None, "/".into(), Vec::new()),
                    },
                    Err(_) => (None, "/".into(), Vec::new()),
                }
            } else {
                (None, "/".into(), Vec::new())
            };
            let _ = handle;
            let input = shell.input_tx();
            let output = shell.output;
            let sftp_path = if sftp.is_some() { Some(path) } else { None };
            let _ = tx.send(AsyncEvent::Connected {
                tab_id,
                title,
                conn,
                sftp,
                output,
                input,
                sftp_path,
                sftp_entries: entries,
            });
        });
    }

    fn open_local_shell(&mut self, shell: &str) {
        let tab_id = rterm_core::session::uuid_short();
        let mut tab = Tab::new(tab_id.clone(), format!("Local: {shell}"), &self.cfg);
        match rterm_local::LocalShell::spawn_async(shell, 120, 32, None) {
            Ok((output, input)) => {
                tab.status = TabStatus::Connected;
                tab.output = Some(output);
                tab.input = Some(input);
                self.status = format!("Local shell: {shell}");
            }
            Err(e) => {
                tab.status = TabStatus::Error;
                tab.error = Some(e.to_string());
            }
        }
        self.tabs.push(tab);
        self.active = self.tabs.len() - 1;
    }

    fn send_to_all(&mut self, command: &str) {
        let bytes = format!("{command}\r");
        for tab in &self.tabs {
            if tab.status == TabStatus::Connected {
                if let Some(tx) = &tab.input {
                    let _ = tx.send(bytes.as_bytes().to_vec());
                }
            }
        }
    }

    fn list_sftp(&mut self, tab_id: String, path: String) {
        let Some(idx) = self.tabs.iter().position(|t| t.id == tab_id) else { return };
        let Some(client) = self.tabs[idx].sftp.clone() else { return };
        let tx = self.events_tx.clone();
        self.runtime.spawn(async move {
            let resolved = client.realpath(&path).await.unwrap_or(path.clone());
            match client.list_dir(&resolved).await {
                Ok(entries) => {
                    let _ = tx.send(AsyncEvent::SftpListed {
                        tab_id,
                        path: resolved,
                        entries,
                    });
                }
                Err(e) => {
                    let _ = tx.send(AsyncEvent::SftpError {
                        message: format!("{e:#}"),
                    });
                }
            }
        });
    }

    fn drain_events(&mut self) {
        while let Ok(ev) = self.events_rx.try_recv() {
            match ev {
                AsyncEvent::Connected {
                    tab_id,
                    title,
                    conn,
                    sftp,
                    output,
                    input,
                    sftp_path,
                    sftp_entries,
                } => {
                    if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id) {
                        tab.status = TabStatus::Connected;
                        tab.title = title.clone();
                        tab.conn = Some(conn);
                        tab.sftp = sftp;
                        tab.output = Some(output);
                        tab.input = Some(input);
                        if let Some(p) = sftp_path {
                            tab.sftp_path = p;
                        }
                        tab.sftp_entries = sftp_entries;
                        tracing::info!("SSH session connected: {title}");
                        self.status = format!("Connected: {title}");
                    }
                }
                AsyncEvent::Failed { tab_id, error } => {
                    if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id) {
                        tab.status = TabStatus::Error;
                        tab.error = Some(error.clone());
                    }
                    tracing::warn!("connection failed: {error}");
                    self.status = format!("Connection failed: {error}");
                }
                AsyncEvent::SftpListed { tab_id, path, entries } => {
                    if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id) {
                        tab.sftp_path = path;
                        tab.sftp_entries = entries;
                    }
                }
                AsyncEvent::SftpError { message } => self.status = message,
                AsyncEvent::TunnelStarted { handle, label } => {
                    self.tunnels.push((label.clone(), handle));
                    self.status = format!("Tunnel active: {label}");
                }
                AsyncEvent::HostKeyPrompt {
                    host,
                    fingerprint,
                    reply,
                } => {
                    self.pending_prompt = Some((host, fingerprint, reply));
                }
                AsyncEvent::ProtoConnected { tab_id, title, output, input } => {
                    if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id) {
                        tab.status = TabStatus::Connected;
                        tab.title = title.clone();
                        tab.output = Some(output);
                        tab.input = Some(input);
                        tracing::info!("terminal session connected: {title}");
                        self.status = format!("Connected: {title}");
                    }
                }
                AsyncEvent::VncReady { tab_id, title, info, events, input } => {
                    if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id) {
                        tab.status = TabStatus::Connected;
                        tab.title = format!("{title} [{}x{}]", info.width, info.height);
                        tab.vnc = Some(VncView {
                            input,
                            events,
                            width: info.width,
                            height: info.height,
                            rgba: vec![0u8; info.width as usize * info.height as usize * 4],
                            dirty: true,
                            texture: None,
                            last_pointer: None,
                            closed: None,
                            desktop_name: info.name.clone(),
                            logged_update: false,
                        });
                        tracing::info!(width = info.width, height = info.height, "VNC session connected: {title}");
                        self.status = format!("VNC connected: {title} ({})", info.name);
                    }
                }
                AsyncEvent::XServerStarted { name, display, cookie } => {
                    self.x11_display = display.clone();
                    self.cfg.x11_display = Some(display.clone());
                    self.cfg.x11_auto_start_server = true;
                    self.cfg.x11_auth_cookie = cookie;
                    self.save_config();
                    self.status = format!("X server {name} ready on {display}");
                }
                AsyncEvent::XServerFailed { message } => {
                    self.status = format!("X server start failed: {message}");
                }
            }
        }
    }

    fn pump_tabs(&mut self, ctx: &egui::Context) {
        let mut to_remove = Vec::new();
        for (i, tab) in self.tabs.iter_mut().enumerate() {
            if let Some(rdp) = &mut tab.rdp {
                let title = tab.title.clone();
                let mut events = Vec::new();
                while let Ok(ev) = rdp.events.try_recv() {
                    events.push(ev);
                }
                for ev in events {
                    match ev {
                        RdpEvent::Connected { width, height } => {
                            rdp.connected = true;
                            rdp.width = width;
                            rdp.height = height;
                            rdp.rgba = vec![0u8; width as usize * height as usize * 4];
                            rdp.dirty = true;
                            tab.status = TabStatus::Connected;
                            tracing::info!(width, height, "RDP session connected: {title}");
                            self.status = format!("RDP connected: {title} ({width}x{height})");
                        }
                        RdpEvent::Resize { width, height } => {
                            rdp.width = width;
                            rdp.height = height;
                            rdp.rgba = vec![0u8; width as usize * height as usize * 4];
                            rdp.dirty = true;
                        }
                        RdpEvent::Update { x, y, w, h, rgba } => {
                            let stride = rdp.width as usize * 4;
                            let row = w as usize * 4;
                            if rgba.len() == row * h as usize
                                && x as usize + w as usize <= rdp.width as usize
                                && y as usize + h as usize <= rdp.height as usize
                            {
                                for r in 0..h as usize {
                                    let dst = (y as usize + r) * stride + x as usize * 4;
                                    if dst + row <= rdp.rgba.len() {
                                        rdp.rgba[dst..dst + row]
                                            .copy_from_slice(&rgba[r * row..(r + 1) * row]);
                                    }
                                }
                                rdp.dirty = true;
                            }
                        }
                        RdpEvent::Closed(msg) => {
                            rdp.closed = Some(msg.clone());
                            tab.status = TabStatus::Error;
                            tab.error = Some(format!("RDP session closed: {msg}"));
                        }
                    }
                }
                if rdp.dirty && rdp.connected && !rdp.logged_update {
                    rdp.logged_update = true;
                    tracing::info!(width = rdp.width, height = rdp.height, "RDP framebuffer update applied");
                }
                if rdp.closed.is_some() {
                    continue;
                }
            }
            if let Some(vnc) = &mut tab.vnc {
                let mut events = Vec::new();
                while let Ok(ev) = vnc.events.try_recv() {
                    events.push(ev);
                }
                for ev in events {
                    match ev {
                        VncEvent::Resize { width, height } => {
                            vnc.width = width;
                            vnc.height = height;
                            vnc.rgba = vec![0u8; width as usize * height as usize * 4];
                            vnc.dirty = true;
                        }
                        VncEvent::Update { x, y, w, h, rgba } => {
                            let stride = vnc.width as usize * 4;
                            let row = w as usize * 4;
                            if rgba.len() == row * h as usize && x as usize + w as usize <= vnc.width as usize {
                                for r in 0..h as usize {
                                    let dst = (y as usize + r) * stride + x as usize * 4;
                                    if dst + row <= vnc.rgba.len() {
                                        vnc.rgba[dst..dst + row]
                                            .copy_from_slice(&rgba[r * row..(r + 1) * row]);
                                    }
                                }
                                vnc.dirty = true;
                            }
                        }
                        VncEvent::Bell => {}
                        VncEvent::Clipboard(text) => {
                            ctx.copy_text(text);
                        }
                        VncEvent::Closed(msg) => {
                            vnc.closed = Some(msg.clone());
                            tab.status = TabStatus::Error;
                            tab.error = Some(format!("VNC connection closed: {msg}"));
                        }
                    }
                }
                if vnc.dirty && !vnc.logged_update {
                    vnc.logged_update = true;
                    tracing::info!(width = vnc.width, height = vnc.height, "VNC framebuffer update applied");
                }
                if vnc.closed.is_some() {
                    continue;
                }
            }
            let chunks: Vec<Vec<u8>> = match &mut tab.output {
                Some(rx) => {
                    let mut v = Vec::new();
                    while let Ok(chunk) = rx.try_recv() {
                        if chunk.is_empty() {
                            tab.status = TabStatus::Closed;
                            break;
                        }
                        v.push(chunk);
                    }
                    v
                }
                None => Vec::new(),
            };
            for chunk in chunks {
                tab.screen.feed(&chunk);
                for ev in tab.screen.take_events() {
                    match ev {
                        TerminalEvent::Title(t) => tab.title = t,
                        TerminalEvent::Clipboard(text) => {
                            ctx.copy_text(text);
                        }
                        TerminalEvent::Bell => {}
                    }
                }
            }
            if tab.status == TabStatus::Closed {
                to_remove.push(i);
            }
        }
        for i in to_remove.into_iter().rev() {
            self.tabs.remove(i);
            if self.active >= self.tabs.len() {
                self.active = self.tabs.len().saturating_sub(1);
            }
        }
    }

    fn save_config(&self) {
        let text = toml::to_string_pretty(&self.cfg).unwrap_or_default();
        let _ = std::fs::write(self.cfg.config_path(), text);
    }

    fn import_file(&mut self) {
        if self.import_path.trim().is_empty() {
            self.status = "Enter a .mxtsessions or MobaXterm.ini path first".into();
            return;
        }
        let path = PathBuf::from(&self.import_path);
        let result = if path.extension().and_then(|e| e.to_str()) == Some("mxtsessions") {
            rterm_core::moba::import_mxtsessions(&path)
        } else {
            let text = rterm_core::moba::read_ini_text(&path).unwrap_or_default();
            if text.contains("#109#") || text.contains("#98#") {
                rterm_core::moba::parse_mxtsessions(&text)
            } else {
                rterm_core::ssh_config::import_ssh_config(&path)
            }
        };
        match result {
            Ok(sessions) => {
                let n = sessions.len();
                for s in sessions {
                    let _ = self.store.insert(s);
                }
                self.status = format!("Imported {n} sessions (total: {})", self.store.len());
            }
            Err(e) => self.status = format!("Import failed: {e:#}"),
        }
    }
}

impl eframe::App for MxtApp {
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.drain_events();
        self.pump_tabs(ctx);
        ctx.request_repaint_after(std::time::Duration::from_millis(120));
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();

        // Host-key TOFU dialog
        if let Some((host, fp, reply)) = self.pending_prompt.take() {
            let mut accept = None;
            egui::Window::new("Untrusted SSH host key")
                .collapsible(false)
                .show(&ctx, |ui| {
                    ui.label(format!("Host: {host}"));
                    ui.label("Fingerprint (SHA256):");
                    ui.monospace(&fp);
                    ui.label("Only accept if you verified this fingerprint out-of-band.");
                    ui.horizontal(|ui| {
                        if ui.button("Trust & Save").clicked() {
                            accept = Some(true);
                        }
                        if ui.button("Cancel").clicked() {
                            accept = Some(false);
                        }
                    });
                });
            match accept {
                Some(v) => {
                    let _ = reply.send(v);
                }
                None => self.pending_prompt = Some((host, fp, reply)),
            }
        }

        // Top toolbar
        egui::Panel::top("menu").show(ui, |ui| {
            egui::menu::MenuBar::new().ui(ui, |ui| {
                ui.label(egui::RichText::new("rterm").strong());
                ui.separator();
                if ui.button("Local Shell").clicked() {
                    let default_shell = self.cfg.default_shell.clone();
                    self.open_local_shell(&default_shell);
                }
                if ui.button("Import").clicked() {
                    self.show_settings = true;
                }
                if ui.button("Tunnels").clicked() {
                    self.show_tunnels = !self.show_tunnels;
                }
                if ui.button("Macros").clicked() {
                    self.show_macros = !self.show_macros;
                }
                if ui.button("SFTP").clicked() {
                    self.show_sftp = !self.show_sftp;
                }
                if ui.button("Settings").clicked() {
                    self.show_settings = !self.show_settings;
                }
                ui.separator();
                ui.label(format!("{} sessions · {} tunnels · {} macros · no limits",
                    self.store.len(), self.cfg.tunnels.len() + self.tunnels.len(), self.cfg.macros.len()));
            });
        });

        // Left sidebar: session manager
        egui::Panel::left("sessions")
            .resizable(true)
            .default_size(260.0)
            .min_size(180.0)
            .show(ui, |ui| {
                ui.heading("User sessions");
                ui.horizontal(|ui| {
                    ui.text_edit_singleline(&mut self.search);
                    if ui.button("+").clicked() {
                        self.show_add_session = !self.show_add_session;
                    }
                });
                if self.show_add_session {
                    ui.separator();
                    ui.horizontal(|ui| {
                        ui.label("Name");
                        ui.text_edit_singleline(&mut self.new_name);
                    });
                    ui.horizontal(|ui| {
                        ui.label("Host");
                        ui.text_edit_singleline(&mut self.new_host);
                    });
                    ui.horizontal(|ui| {
                        ui.label("User");
                        ui.text_edit_singleline(&mut self.new_user);
                        ui.label("Port");
                        ui.text_edit_singleline(&mut self.new_port);
                    });
                    if ui.button("Add bookmark").clicked() {
                        let mut s = Session::new(
                            if self.new_name.is_empty() { &self.new_host } else { &self.new_name },
                            SessionKind::Ssh,
                        );
                        s.host = self.new_host.clone();
                        s.username = self.new_user.clone();
                        s.port = self.new_port.parse().unwrap_or(22);
                        let _ = self.store.insert(s);
                        self.new_name.clear();
                        self.new_host.clear();
                        self.show_add_session = false;
                    }
                }
                ui.separator();
                let folders: BTreeMap<String, Vec<Session>> = {
                    let mut map: BTreeMap<String, Vec<Session>> = BTreeMap::new();
                    let search = self.search.to_lowercase();
                    for s in self.store.all() {
                        if !search.is_empty()
                            && !s.name.to_lowercase().contains(&search)
                            && !s.host.to_lowercase().contains(&search)
                        {
                            continue;
                        }
                        map.entry(s.folder.clone()).or_default().push(s.clone());
                    }
                    map
                };
                egui::ScrollArea::vertical().show(ui, |ui| {
                    for (folder, items) in folders {
                        if !folder.is_empty() {
                            ui.collapsing(&folder, |ui| {
                                for s in items {
                                    if ui.button(format!("{} ({})", s.name, s.kind.as_moba_type())).clicked() {
                                        self.open_session(s);
                                    }
                                }
                            });
                        } else {
                            for s in items {
                                if ui.button(format!("{} ({})", s.name, s.kind.as_moba_type())).clicked() {
                                    self.open_session(s);
                                }
                            }
                        }
                    }
                    if self.store.is_empty() {
                        ui.label("No bookmarks yet. Import MobaXterm .mxtsessions in Settings.");
                    }
                });
            });

        // Right panel: tunnels / macros / settings
        if self.show_tunnels || self.show_macros || self.show_settings {
            egui::Panel::right("tools")
                .resizable(true)
                .default_size(320.0)
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        if ui.selectable_label(self.show_tunnels, "Tunnels").clicked() {
                            self.show_tunnels = !self.show_tunnels;
                        }
                        if ui.selectable_label(self.show_macros, "Macros").clicked() {
                            self.show_macros = !self.show_macros;
                        }
                        if ui.selectable_label(self.show_settings, "Settings").clicked() {
                            self.show_settings = !self.show_settings;
                        }
                    });
                    ui.separator();
                    if self.show_tunnels {
                        ui.heading("SSH tunnels (unlimited)");
                        ui.label("Local -L [listen:]port:host:target_port");
                        ui.text_edit_singleline(&mut self.tunnel_local);
                        ui.label("SOCKS5 -D listen_port");
                        ui.text_edit_singleline(&mut self.tunnel_socks);
                        if ui.button("Start tunnel on active tab").clicked() {
                            if let Some(tab) = self.tabs.get(self.active) {
                                if let Some(conn) = tab.conn.clone() {
                                    let tx = self.events_tx.clone();
                                    let local = self.tunnel_local.clone();
                                    let socks = self.tunnel_socks.clone();
                                    self.runtime.spawn(async move {
                                        let parts: Vec<&str> = local.split(':').collect();
                                        if parts.len() == 3 {
                                            if let Ok(listen) = format!("127.0.0.1:{}", parts[0]).parse() {
                                                if let Ok(port) = parts[2].parse() {
                                                    if let Ok(h) = rterm_ssh::start_local(
                                                        conn.clone(), listen, parts[1].into(), port,
                                                    ).await {
                                                        let _ = tx.send(AsyncEvent::TunnelStarted {
                                                            handle: h, label: format!("-L {local}"),
                                                        });
                                                    }
                                                }
                                            }
                                        }
                                        if let Ok(port) = socks.parse::<u16>() {
                                            if let Ok(listen) = format!("127.0.0.1:{port}").parse() {
                                                if let Ok(h) = rterm_ssh::start_socks5(conn, listen).await {
                                                    let _ = tx.send(AsyncEvent::TunnelStarted {
                                                        handle: h, label: format!("-D {port}"),
                                                    });
                                                }
                                            }
                                        }
                                    });
                                } else {
                                    self.status = "Open an SSH tab first".into();
                                }
                            }
                        }
                        ui.separator();
                        for (label, _) in &self.tunnels {
                            ui.label(format!("● {label}"));
                        }
                    }
                    if self.show_macros {
                        ui.heading("Macros / MultiExec (unlimited)");
                        let macros = self.cfg.macros.clone();
                        for m in &macros {
                            ui.horizontal(|ui| {
                                ui.label(&m.name);
                                if ui.button("Run all").clicked() {
                                    self.send_to_all(&m.command);
                                }
                            });
                        }
                        ui.separator();
                        ui.text_edit_singleline(&mut self.macro_name);
                        ui.text_edit_singleline(&mut self.macro_command);
                        if ui.button("Save macro").clicked() {
                            self.cfg.macros.push(MacroCommand {
                                id: rterm_core::session::uuid_short(),
                                name: self.macro_name.clone(),
                                command: self.macro_command.clone(),
                                target_session_ids: Vec::new(),
                                confirm: false,
                            });
                            self.save_config();
                            self.macro_name.clear();
                            self.macro_command.clear();
                        }
                        ui.separator();
                        ui.checkbox(&mut self.cfg.sync_input, "Sync input to all tabs");
                        ui.horizontal(|ui| {
                            ui.text_edit_singleline(&mut self.compose);
                            if ui.button("Send").clicked() {
                                let compose = self.compose.clone();
                    self.send_to_all(&compose);
                                self.compose.clear();
                            }
                        });
                    }
                    if self.show_settings {
                        ui.heading("Import / Export");
                        ui.label("MobaXterm .mxtsessions, MobaXterm.ini or ~/.ssh/config");
                        ui.text_edit_singleline(&mut self.import_path);
                        if ui.button("Import file").clicked() {
                            self.import_file();
                        }
                        if ui.button("Export .mxtsessions").clicked() {
                            let path = self.cfg.data_dir.join("MobaXterm Sessions.mxtsessions");
                            let _ = std::fs::write(&path, rterm_core::moba::export_mxtsessions(self.store.all()));
                            self.status = format!("Exported to {}", path.display());
                        }
                        ui.separator();
                        ui.heading("X11 server");
                        ui.label("DISPLAY (VcXsrv / Xming / Xpra / XQuartz):");
                        ui.text_edit_singleline(&mut self.x11_display);
                        if let Some(x) = rterm_local::detect_x_server() {
                            ui.label(format!("Detected: {} ({})", x.name, x.display));
                        }
                        if ui.button("Start X server").clicked() {
                            let tx = self.events_tx.clone();
                            let display = self.x11_display.clone();
                            self.status = "Starting X server...".into();
                            self.runtime.spawn(async move {
                                let res = tokio::task::spawn_blocking(move || {
                                    rterm_local::ensure_x_server(
                                        Some(&display),
                                        std::time::Duration::from_secs(10),
                                    )
                                })
                                .await;
                                match res {
                                    Ok(Ok(server)) => {
                                        let _ = tx.send(AsyncEvent::XServerStarted {
                                            name: server.name.clone(),
                                            display: server.display.clone(),
                                            cookie: server.cookie.map(|(_, c)| c),
                                        });
                                    }
                                    Ok(Err(e)) => {
                                        let _ = tx.send(AsyncEvent::XServerFailed {
                                            message: format!("{e:#}"),
                                        });
                                    }
                                    Err(e) => {
                                        let _ = tx.send(AsyncEvent::XServerFailed {
                                            message: format!("x server task failed: {e}"),
                                        });
                                    }
                                }
                            });
                        }
                        ui.separator();
                        ui.heading("Credential vault");
                        ui.label("Argon2id + AES-256-GCM (no entry limits)");
                        ui.add(egui::TextEdit::singleline(&mut self.master_password).password(true));
                        if ui.button("Open / create vault").clicked() {
                            match rterm_core::vault::Vault::open(self.cfg.vault_path(), &self.master_password) {
                                Ok(v) => {
                                    self.status = format!("Vault unlocked: {} passwords", v.data().passwords.len());
                                    self.cfg.vault_enabled = true;
                                    self.save_config();
                                }
                                Err(e) => self.status = format!("Vault error: {e}"),
                            }
                        }
                        ui.separator();
                        ui.label(format!("Data directory: {}", self.cfg.data_dir.display()));
                    }
                });
        }

        // Central panel: tab bar + terminal + SFTP side pane
        egui::CentralPanel::default().show(ui, |ui| {
            let mut close_idx = None;
            ui.horizontal_wrapped(|ui| {
                for (i, tab) in self.tabs.iter().enumerate() {
                    let color = match tab.status {
                        TabStatus::Connecting => egui::Color32::from_rgb(240, 180, 40),
                        TabStatus::Connected => egui::Color32::from_rgb(60, 200, 110),
                        TabStatus::Error => egui::Color32::from_rgb(230, 70, 70),
                        TabStatus::Closed => egui::Color32::GRAY,
                    };
                    ui.horizontal(|ui| {
                        ui.label(egui::RichText::new("●").color(color));
                        if ui.selectable_label(i == self.active, &tab.title).clicked() {
                            self.active = i;
                        }
                        if ui.small_button("×").clicked() {
                            close_idx = Some(i);
                        }
                    });
                }
            });
            if let Some(i) = close_idx {
                self.tabs.remove(i);
                if self.active >= self.tabs.len() {
                    self.active = self.tabs.len().saturating_sub(1);
                }
            }
            ui.separator();

            if self.tabs.is_empty() {
                ui.centered_and_justified(|ui| {
                    ui.heading("rterm");
                    ui.label("Select a bookmark on the left, or click Local Shell.");
                    ui.label("Unlimited sessions, tunnels and macros — Apache-2.0, pure Rust.");
                });
            } else {
                let active = self.active.min(self.tabs.len() - 1);
                self.active = active;
                let has_sftp = self.show_sftp && self.tabs[active].sftp.is_some();
                let available = ui.available_width();
                let sftp_w = if has_sftp { (available * 0.32).clamp(230.0, 460.0) } else { 0.0 };
                ui.horizontal_top(|ui| {
                    let term_w = if has_sftp { available - sftp_w - 6.0 } else { available };
                    ui.allocate_ui_with_layout(
                        egui::vec2(term_w, ui.available_height()),
                        egui::Layout::top_down(egui::Align::Min),
                        |ui| {
                            let tab = &mut self.tabs[active];
                            if let Some(err) = &tab.error {
                                egui::Frame::new().fill(egui::Color32::from_rgb(60, 20, 20)).show(ui, |ui| {
                                    ui.label(egui::RichText::new(err).color(egui::Color32::from_rgb(255, 180, 180)));
                                });
                            }
                            let input = tab.input.as_ref().map(|tx| tx.clone());
                            if let Some(rdp) = &mut tab.rdp {
                                draw_rdp(ui, &ctx, rdp);
                            } else if let Some(vnc) = &mut tab.vnc {
                                draw_vnc(ui, &ctx, vnc);
                            } else if let Some(tx) = input {
                                draw_terminal(ui, &mut tab.screen, &tx, tab.font_size);
                            } else if tab.error.is_none() {
                                ui.label("Connecting...");
                            }
                        },
                    );
                    if has_sftp {
                        ui.separator();
                        ui.allocate_ui_with_layout(
                            egui::vec2(sftp_w, ui.available_height()),
                            egui::Layout::top_down(egui::Align::Min),
                            |ui| {
                                ui.heading("SFTP");
                                let mut path = self.tabs[active].sftp_path.clone();
                                if ui.text_edit_singleline(&mut path).lost_focus()
                                    && ui.input(|i| i.key_pressed(egui::Key::Enter))
                                {
                                    let id = self.tabs[active].id.clone();
                                    self.list_sftp(id, path);
                                }
                                if ui.button("Refresh").clicked() {
                                    let id = self.tabs[active].id.clone();
                                    let path = self.tabs[active].sftp_path.clone();
                                    self.list_sftp(id, path);
                                }
                                let entries = self.tabs[active].sftp_entries.clone();
                                let tab_id = self.tabs[active].id.clone();
                                egui::ScrollArea::vertical().show(ui, |ui| {
                                    for e in entries {
                                        let label = if e.is_dir() {
                                            format!("📁 {}/", e.name)
                                        } else {
                                            format!("📄 {} ({})", e.name, e.size.unwrap_or(0))
                                        };
                                        if ui.selectable_label(false, label).double_clicked() {
                                            let full = rterm_sftp::SftpClient::join_dir(&self.tabs[active].sftp_path, &e.name);
                                            if e.is_dir() {
                                                self.list_sftp(tab_id.clone(), full);
                                            }
                                        }
                                    }
                                });
                            },
                        );
                    }
                });
            }
        });

        egui::Panel::bottom("status").show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(&self.status);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label("X11: ".to_owned() + &self.x11_display);
                });
            });
        });
    }
}

/// Map egui keys that do not produce text to X11 keysyms.
fn key_to_keysym(key: egui::Key) -> Option<u32> {
    use egui::Key::*;
    Some(match key {
        Enter => 0xFF0D,
        Backspace => 0xFF08,
        Tab => 0xFF09,
        Escape => 0xFF1B,
        Insert => 0xFF63,
        Delete => 0xFFFF,
        Home => 0xFF50,
        End => 0xFF57,
        PageUp => 0xFF55,
        PageDown => 0xFF56,
        ArrowLeft => 0xFF51,
        ArrowUp => 0xFF52,
        ArrowRight => 0xFF53,
        ArrowDown => 0xFF54,
        ShiftLeft => 0xFFE1,
        ShiftRight => 0xFFE2,
        ControlLeft => 0xFFE3,
        ControlRight => 0xFFE4,
        AltLeft => 0xFFE9,
        AltRight => 0xFFEA,
        SuperLeft => 0xFFEB,
        SuperRight => 0xFFEC,
        F1 => 0xFFBE,
        F2 => 0xFFBF,
        F3 => 0xFFC0,
        F4 => 0xFFC1,
        F5 => 0xFFC2,
        F6 => 0xFFC3,
        F7 => 0xFFC4,
        F8 => 0xFFC5,
        F9 => 0xFFC6,
        F10 => 0xFFC7,
        F11 => 0xFFC8,
        F12 => 0xFFC9,
        _ => return None,
    })
}

fn draw_vnc(ui: &mut egui::Ui, ctx: &egui::Context, vnc: &mut VncView) {
    if vnc.closed.is_some() {
        return;
    }
    let (w, h) = (vnc.width as usize, vnc.height as usize);
    if vnc.dirty && w > 0 && h > 0 && vnc.rgba.len() == w * h * 4 {
        let image = egui::ColorImage::from_rgba_unmultiplied([w, h], &vnc.rgba);
        if let Some(tex) = &mut vnc.texture {
            tex.set(image, egui::TextureOptions::NEAREST);
        } else {
            vnc.texture = Some(ctx.load_texture("vnc-framebuffer", image, egui::TextureOptions::NEAREST));
        }
        vnc.dirty = false;
    }
    ui.horizontal(|ui| {
        ui.label(format!("VNC: {} ({}x{})", vnc.desktop_name, vnc.width, vnc.height));
        ui.label("Click to focus, then type. Mouse buttons and text are forwarded.");
    });
    let avail = ui.available_size();
    if vnc.width == 0 || vnc.height == 0 || avail.x <= 1.0 || avail.y <= 1.0 {
        return;
    }
    let scale = (avail.x / vnc.width as f32).min(avail.y / vnc.height as f32).max(0.01);
    let size = egui::vec2(vnc.width as f32 * scale, vnc.height as f32 * scale);
    let (rect, response) = ui.allocate_exact_size(size, egui::Sense::click_and_drag());
    if let Some(tex) = &vnc.texture {
        ui.painter().image(
            tex.id(),
            rect,
            egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
            egui::Color32::WHITE,
        );
    }
    if response.clicked() || response.drag_started() {
        response.request_focus();
    }
    if let Some(pos) = response.interact_pointer_pos() {
        let rx = ((pos.x - rect.min.x) / rect.width().max(1.0)).clamp(0.0, 0.999);
        let ry = ((pos.y - rect.min.y) / rect.height().max(1.0)).clamp(0.0, 0.999);
        let x = (rx * vnc.width as f32) as u16;
        let y = (ry * vnc.height as f32) as u16;
        let mask = ui.input(|i| {
            let mut m = 0u8;
            if i.pointer.button_down(egui::PointerButton::Primary) {
                m |= 1;
            }
            if i.pointer.button_down(egui::PointerButton::Middle) {
                m |= 2;
            }
            if i.pointer.button_down(egui::PointerButton::Secondary) {
                m |= 4;
            }
            m
        });
        if vnc.last_pointer != Some((x, y, mask)) {
            let _ = vnc.input.send(VncInput::Pointer { mask, x, y });
            vnc.last_pointer = Some((x, y, mask));
        }
    }
    if response.has_focus() {
        let events = ui.input(|i| i.events.clone());
        for ev in events {
            match ev {
                egui::Event::Key { key, pressed, .. } => {
                    if let Some(keysym) = key_to_keysym(key) {
                        let _ = vnc.input.send(VncInput::Key { down: pressed, keysym });
                    }
                }
                egui::Event::Text(text) => {
                    for ch in text.chars() {
                        let keysym = if (ch as u32) < 0x100 {
                            ch as u32
                        } else {
                            0x0100_0000 | ch as u32
                        };
                        let _ = vnc.input.send(VncInput::Key { down: true, keysym });
                        let _ = vnc.input.send(VncInput::Key { down: false, keysym });
                    }
                }
                _ => {}
            }
        }
    }
}

fn key_to_scancode(key: egui::Key) -> Option<(u8, bool)> {
    use egui::Key::*;
    Some(match key {
        Escape => (0x01, false),
        Num1 => (0x02, false),
        Num2 => (0x03, false),
        Num3 => (0x04, false),
        Num4 => (0x05, false),
        Num5 => (0x06, false),
        Num6 => (0x07, false),
        Num7 => (0x08, false),
        Num8 => (0x09, false),
        Num9 => (0x0A, false),
        Num0 => (0x0B, false),
        Minus => (0x0C, false),
        Equals | Plus => (0x0D, false),
        Backspace => (0x0E, false),
        Tab => (0x0F, false),
        Q => (0x10, false),
        W => (0x11, false),
        E => (0x12, false),
        R => (0x13, false),
        T => (0x14, false),
        Y => (0x15, false),
        U => (0x16, false),
        I => (0x17, false),
        O => (0x18, false),
        P => (0x19, false),
        OpenBracket => (0x1A, false),
        CloseBracket => (0x1B, false),
        Enter => (0x1C, false),
        ControlLeft => (0x1D, false),
        A => (0x1E, false),
        S => (0x1F, false),
        D => (0x20, false),
        F => (0x21, false),
        G => (0x22, false),
        H => (0x23, false),
        J => (0x24, false),
        K => (0x25, false),
        L => (0x26, false),
        Semicolon | Colon => (0x27, false),
        Quote => (0x28, false),
        Backtick => (0x29, false),
        ShiftLeft => (0x2A, false),
        Backslash | Pipe => (0x2B, false),
        Z => (0x2C, false),
        X => (0x2D, false),
        C => (0x2E, false),
        V => (0x2F, false),
        B => (0x30, false),
        N => (0x31, false),
        M => (0x32, false),
        Comma => (0x33, false),
        Period => (0x34, false),
        Slash => (0x35, false),
        ShiftRight => (0x36, false),
        AltLeft => (0x38, false),
        Space => (0x39, false),
        CapsLock => (0x3A, false),
        F1 => (0x3B, false),
        F2 => (0x3C, false),
        F3 => (0x3D, false),
        F4 => (0x3E, false),
        F5 => (0x3F, false),
        F6 => (0x40, false),
        F7 => (0x41, false),
        F8 => (0x42, false),
        F9 => (0x43, false),
        F10 => (0x44, false),
        NumLock => (0x45, false),
        ScrollLock => (0x46, false),
        Home => (0x47, true),
        ArrowUp => (0x48, true),
        PageUp => (0x49, true),
        ArrowLeft => (0x4B, true),
        ArrowRight => (0x4D, true),
        End => (0x4F, true),
        ArrowDown => (0x50, true),
        PageDown => (0x51, true),
        Insert => (0x52, true),
        Delete => (0x53, true),
        F11 => (0x57, false),
        F12 => (0x58, false),
        ControlRight => (0x1D, true),
        AltRight => (0x38, true),
        SuperLeft => (0x5B, true),
        SuperRight => (0x5C, true),
        Menu => (0x5D, true),
        Pause => (0x45, true),
        PrintScreen => (0x37, true),
        _ => return None,
    })
}

fn draw_rdp(ui: &mut egui::Ui, ctx: &egui::Context, rdp: &mut RdpView) {
    if rdp.closed.is_some() {
        return;
    }
    ctx.request_repaint_after(std::time::Duration::from_millis(16));
    let (w, h) = (rdp.width as usize, rdp.height as usize);
    if rdp.dirty && w > 0 && h > 0 && rdp.rgba.len() == w * h * 4 {
        let image = egui::ColorImage::from_rgba_unmultiplied([w, h], &rdp.rgba);
        if let Some(tex) = &mut rdp.texture {
            tex.set(image, egui::TextureOptions::NEAREST);
        } else {
            rdp.texture = Some(ctx.load_texture("rdp-framebuffer", image, egui::TextureOptions::NEAREST));
        }
        rdp.dirty = false;
    }
    ui.horizontal(|ui| {
        ui.label(if rdp.connected {
            format!("RDP (in-process IronRDP): {}x{}", rdp.width, rdp.height)
        } else {
            "RDP: connecting...".to_string()
        });
        ui.label("Click to focus, then type. Mouse, wheel and keys are forwarded.");
    });
    let avail = ui.available_size();
    if rdp.width == 0 || rdp.height == 0 || avail.x <= 1.0 || avail.y <= 1.0 {
        return;
    }
    let scale = (avail.x / rdp.width as f32).min(avail.y / rdp.height as f32).max(0.01);
    let size = egui::vec2(rdp.width as f32 * scale, rdp.height as f32 * scale);
    let (rect, response) = ui.allocate_exact_size(size, egui::Sense::click_and_drag());
    if let Some(tex) = &rdp.texture {
        ui.painter().image(
            tex.id(),
            rect,
            egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
            egui::Color32::WHITE,
        );
    }
    if response.clicked() || response.drag_started() {
        response.request_focus();
    }
    if let Some(pos) = response.interact_pointer_pos() {
        let rx = ((pos.x - rect.min.x) / rect.width().max(1.0)).clamp(0.0, 0.999);
        let ry = ((pos.y - rect.min.y) / rect.height().max(1.0)).clamp(0.0, 0.999);
        let x = (rx * rdp.width as f32) as u16;
        let y = (ry * rdp.height as f32) as u16;
        let buttons = ui.input(|i| {
            let mut b = 0u8;
            if i.pointer.button_down(egui::PointerButton::Primary) {
                b |= 1;
            }
            if i.pointer.button_down(egui::PointerButton::Secondary) {
                b |= 2;
            }
            if i.pointer.button_down(egui::PointerButton::Middle) {
                b |= 4;
            }
            b
        });
        if rdp.last_pointer != Some((x, y, buttons)) {
            let _ = rdp.input.send(RdpInput::Pointer { x, y, buttons });
            rdp.last_pointer = Some((x, y, buttons));
        }
        if response.hovered() || response.has_focus() {
            let delta = ui.input(|i| i.smooth_scroll_delta.y);
            if delta != 0.0 {
                rdp.scroll_accum += delta;
                while rdp.scroll_accum.abs() >= 20.0 {
                    let step = if rdp.scroll_accum > 0.0 { 120 } else { -120 };
                    let _ = rdp.input.send(RdpInput::Wheel { x, y, delta: step });
                    rdp.scroll_accum -= if step > 0 { 20.0 } else { -20.0 };
                }
            }
        }
    }
    if response.has_focus() {
        let events = ui.input(|i| i.events.clone());
        for ev in events {
            match ev {
                egui::Event::Key { key, pressed, .. } => {
                    if let Some((scancode, extended)) = key_to_scancode(key) {
                        let _ = rdp.input.send(RdpInput::Key { down: pressed, scancode, extended });
                    }
                }
                egui::Event::Text(text) => {
                    for ch in text.chars() {
                        // ASCII is delivered through scan codes; send Unicode only for the rest.
                        if ch.is_ascii() || ch.is_control() {
                            continue;
                        }
                        let mut buf = [0u16; 2];
                        for unit in ch.encode_utf16(&mut buf) {
                            let _ = rdp.input.send(RdpInput::Unicode { down: true, ch: *unit });
                            let _ = rdp.input.send(RdpInput::Unicode { down: false, ch: *unit });
                        }
                    }
                }
                _ => {}
            }
        }
    }
}
