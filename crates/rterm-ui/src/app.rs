//! Main desktop application: session tree, tabbed terminals, SFTP side pane,
//! tunnels, macros, settings and host-key TOFU prompts.

use eframe::egui;
use egui::Color32;
use rterm_core::session::{default_port, AuthMethod, MacroCommand, Session, SessionKind, SessionStore, WorkspaceConfig};
use crate::theme;
use rterm_proto::rdp_inproc::{RdpEvent, RdpInput, RdpInprocConfig, RdpSession};
use rterm_proto::vnc::{RfbHandshake, VncEvent, VncInput};
use rterm_ssh::{AuthCredentials, SshConnection, SshHandlerState, TunnelHandle};
use rterm_terminal::{Screen, TerminalEvent};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::runtime::{Builder, Runtime};
use tokio::sync::{mpsc, oneshot};

use crate::terminal_view::{draw_terminal, TerminalInteraction};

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
    kind: SessionKind,
    address: String,
    term: TerminalInteraction,
    font_size: f32,
    error: Option<String>,
    /// Session that spawned this tab, used by "Reconnect".
    origin: Option<Session>,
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
            kind: SessionKind::Ssh,
            address: String::new(),
            term: TerminalInteraction::default(),
            font_size: 13.0,
            error: None,
            origin: None,
        }
    }
}

pub struct RtermApp {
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
    editor: Option<SessionEditor>,
    selected_session: Option<String>,
    sidebar_collapsed: bool,
    quick_connect: String,
    show_help: bool,
    focus_search: bool,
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
    screenshot_ui: Option<PathBuf>,
    screenshot_frames: u32,
    screenshot_requested: bool,
    screenshot_done: Arc<std::sync::atomic::AtomicBool>,
    screenshot_start: std::time::Instant,
    screenshot_wait_ms: u64,
}

impl RtermApp {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        open_target: Option<String>,
        screenshot_ui: Option<PathBuf>,
        data_dir_override: Option<PathBuf>,
        demo: Option<String>,
    ) -> Self {
        theme::apply(&cc.egui_ctx);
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
        let data_dir = data_dir_override.unwrap_or_else(|| {
            exe_dir
                .filter(|_| portable)
                .map(|d| d.join("data"))
                .unwrap_or_else(|| {
                let home = std::env::var_os("USERPROFILE")
                    .or_else(|| std::env::var_os("HOME"))
                    .unwrap_or_else(|| ".".into());
                    PathBuf::from(home).join(".rterm")
                })
        });
        let mut cfg = WorkspaceConfig::new(data_dir);
        cfg.portable = portable && cfg.data_dir.ends_with("data");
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
            eprintln!("session load warning: {e:#}");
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
            editor: None,
            selected_session: None,
            sidebar_collapsed: false,
            quick_connect: String::new(),
            show_help: false,
            focus_search: false,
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
            screenshot_ui,
            screenshot_frames: 0,
            screenshot_requested: false,
            screenshot_done: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            screenshot_start: std::time::Instant::now(),
            screenshot_wait_ms: 700,
        };
        if let Some(target) = open_target {
            app.auto_open(&target);
        }
        if let Some(spec) = demo {
            app.apply_demo(&spec);
        }
        app
    }

    /// Developer helper used by `--demo` to drive UI states for screenshot capture.
    fn apply_demo(&mut self, spec: &str) {
        for part in spec.split(',').map(str::trim).filter(|p| !p.is_empty()) {
            let (key, val) = part.split_once(':').unwrap_or((part, ""));
            match key {
                "new-session" => self.editor = Some(SessionEditor::new()),
                "edit" => {
                    let found = self
                        .store
                        .all()
                        .iter()
                        .find(|s| s.name.eq_ignore_ascii_case(val))
                        .or_else(|| self.store.all().iter().find(|s| !s.folder.is_empty()))
                        .or_else(|| self.store.all().first());
                    if let Some(s) = found {
                        self.editor = Some(SessionEditor::from_session(s));
                    }
                }
                "help" => self.show_help = true,
                "panel" => self.toggle_panel(val),
                "search" => {
                    self.search = val.to_string();
                    self.focus_search = true;
                }
                "select" => self.selected_session = Some(val.to_string()),
                "collapse" => self.sidebar_collapsed = true,
                "sftp" => self.show_sftp = val != "off",
                "qc" => self.quick_connect = val.to_string(),
                "wait" => self.screenshot_wait_ms = val.parse().unwrap_or(700),
                other => tracing::warn!("unknown --demo action: {other}"),
            }
        }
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
        let mut tab = Tab::new(tab_id.clone(), title.clone(), &self.cfg);
        tab.kind = session.kind;
        tab.address = format!("{}:{}", session.host, session.port);
        tab.origin = Some(session.clone());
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
        tab.kind = SessionKind::Serial;
        tab.address = session.host.clone();
        tab.origin = Some(session.clone());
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
        let mut tab = Tab::new(tab_id.clone(), title.clone(), &self.cfg);
        tab.kind = SessionKind::Vnc;
        tab.address = format!("{}:{}", session.host, session.port);
        tab.origin = Some(session.clone());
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
                tab.kind = SessionKind::Rdp;
                tab.address = format!("{}:{}", session.host, session.port);
                tab.origin = Some(session.clone());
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
        tab.kind = session.kind;
        tab.address = format!("{}:{}", session.host, session.port);
        tab.origin = Some(session.clone());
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
        tab.kind = SessionKind::LocalShell;
        tab.address = shell.to_string();
        let mut origin = Session::new(format!("Local: {shell}"), SessionKind::LocalShell);
        origin.host = shell.to_string();
        tab.origin = Some(origin);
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
                        TerminalEvent::Title(t) => {
                            let cleaned = sanitize_terminal_title(&t);
                            if !cleaned.is_empty() {
                                tab.title = cleaned;
                            }
                        }
                        TerminalEvent::Clipboard(text) => {
                            ctx.copy_text(text);
                        }
                        TerminalEvent::Bell => {}
                        TerminalEvent::Reply(bytes) => {
                            if let Some(tx) = &tab.input {
                                let _ = tx.send(bytes);
                            }
                        }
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

    fn toggle_panel(&mut self, panel: &str) {
        let was = match panel {
            "tunnels" => self.show_tunnels,
            "macros" => self.show_macros,
            "settings" => self.show_settings,
            _ => false,
        };
        self.show_tunnels = false;
        self.show_macros = false;
        self.show_settings = false;
        if !was {
            match panel {
                "tunnels" => self.show_tunnels = true,
                "macros" => self.show_macros = true,
                "settings" => self.show_settings = true,
                _ => {}
            }
        }
    }

    fn close_tab(&mut self, i: usize) {
        if i < self.tabs.len() {
            let tab = self.tabs.remove(i);
            self.active = self.active.min(self.tabs.len().saturating_sub(1));
            self.status = format!("Closed {}", tab.title);
        }
    }

    fn quick_connect_submit(&mut self) {
        let input = self.quick_connect.clone();
        match theme::parse_quick_connect(&input) {
            Some(session) => {
                self.quick_connect.clear();
                self.open_session(session);
            }
            None => {
                self.status = format!(
                    "Cannot parse '{input}' — try ssh user@host:22, vnc host, rdp user@host, serial COM3 or local"
                );
            }
        }
    }

    fn save_editor(&mut self, mut ed: SessionEditor) {
        let kind = ed.kind;
        let port = if ed.port.trim().is_empty() {
            default_port(kind)
        } else {
            match ed.port.trim().parse::<u16>() {
                Ok(p) => p,
                Err(_) => {
                    ed.error = Some("Port must be a number between 1 and 65535".into());
                    self.editor = Some(ed);
                    return;
                }
            }
        };
        if ed.host.trim().is_empty() && !matches!(kind, SessionKind::LocalShell | SessionKind::Wsl) {
            ed.error = Some("Host is required for this session type".into());
            self.editor = Some(ed);
            return;
        }
        let name = if ed.name.trim().is_empty() {
            if ed.host.trim().is_empty() {
                "Local shell".to_string()
            } else {
                ed.host.trim().to_string()
            }
        } else {
            ed.name.trim().to_string()
        };
        let is_new = ed.id.is_none();
        let mut session = ed
            .id
            .as_deref()
            .and_then(|id| self.store.get(id).cloned())
            .unwrap_or_else(|| Session::new(&name, kind));
        session.name = name;
        session.folder = ed.folder.trim().to_string();
        session.kind = kind;
        session.host = ed.host.trim().to_string();
        session.port = port;
        session.username = ed.username.trim().to_string();
        session.x11_forwarding = ed.x11_forwarding;
        session.auto_sftp = ed.auto_sftp;
        session.notes = ed.notes.clone();
        session.jump_host = if ed.jump_host.trim().is_empty() {
            None
        } else {
            Some(ed.jump_host.trim().to_string())
        };
        session.auth = match ed.auth {
            AuthKind::Auto => AuthMethod::Auto,
            AuthKind::Agent => AuthMethod::Agent,
            AuthKind::Password => AuthMethod::Password {
                password: if ed.password.is_empty() { None } else { Some(ed.password.clone()) },
            },
            AuthKind::PublicKey => AuthMethod::PublicKey {
                key_path: PathBuf::from(ed.key_path.trim()),
                passphrase: None,
            },
            AuthKind::KeyboardInteractive => AuthMethod::KeyboardInteractive,
        };
        match self.store.insert(session.clone()) {
            Ok(()) => {
                self.selected_session = Some(session.id.clone());
                self.status = format!(
                    "{} session '{}'",
                    if is_new { "Created" } else { "Saved" },
                    session.name
                );
                self.editor = None;
            }
            Err(e) => {
                ed.error = Some(format!("Could not save session: {e:#}"));
                self.editor = Some(ed);
            }
        }
    }

    fn editor_window(&mut self, ctx: &egui::Context) {
        let Some(mut ed) = self.editor.take() else { return };
        let mut save = false;
        let mut cancel = false;
        let title = if ed.id.is_none() { "New session" } else { "Edit session" };
        egui::Window::new(title)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .default_width(480.0)
            .frame(egui::Frame::new().fill(theme::BG_PANEL).stroke(egui::Stroke::new(1.0, theme::BORDER)).corner_radius(10.0).inner_margin(egui::Margin::same(14)))
            .show(ctx, |ui| {
                ui.set_width(470.0);
                egui::Grid::new("session-editor-grid").num_columns(2).spacing([12.0, 8.0]).show(ui, |ui| {
                    ui.label(egui::RichText::new("Name").color(theme::TEXT_DIM));
                    ui.add(egui::TextEdit::singleline(&mut ed.name).desired_width(320.0).hint_text("My server"));
                    ui.end_row();
                    ui.label(egui::RichText::new("Folder").color(theme::TEXT_DIM));
                    ui.add(egui::TextEdit::singleline(&mut ed.folder).desired_width(320.0).hint_text("Prod/Linux"));
                    ui.end_row();
                    ui.label(egui::RichText::new("Protocol").color(theme::TEXT_DIM));
                    let old_kind = ed.kind;
                    egui::ComboBox::from_id_salt("ed-kind")
                        .width(320.0)
                        .selected_text(protocol_label(ed.kind))
                        .show_ui(ui, |ui| {
                            for k in [
                                SessionKind::Ssh,
                                SessionKind::Sftp,
                                SessionKind::Mosh,
                                SessionKind::Telnet,
                                SessionKind::Rdp,
                                SessionKind::Vnc,
                                SessionKind::Serial,
                                SessionKind::LocalShell,
                                SessionKind::Wsl,
                                SessionKind::RawTcp,
                            ] {
                                ui.selectable_value(&mut ed.kind, k, protocol_label(k));
                            }
                        });
                    if ed.kind != old_kind {
                        let old_default = default_port(old_kind).to_string();
                        if ed.port.trim().is_empty() || ed.port == old_default {
                            ed.port = default_port(ed.kind).to_string();
                        }
                        if ed.kind == SessionKind::Ssh {
                            ed.auto_sftp = true;
                        }
                    }
                    ui.end_row();
                    let needs_port = !matches!(ed.kind, SessionKind::Serial | SessionKind::LocalShell | SessionKind::Wsl);
                    ui.label(egui::RichText::new(if needs_port { "Host" } else { "Device / shell" }).color(theme::TEXT_DIM));
                    let host_hint = match ed.kind {
                        SessionKind::Serial => "COM3 or /dev/ttyUSB0",
                        SessionKind::LocalShell => "empty = default shell",
                        _ => "hostname or IP",
                    };
                    ui.add(egui::TextEdit::singleline(&mut ed.host).desired_width(320.0).hint_text(host_hint));
                    ui.end_row();
                    ui.label(egui::RichText::new("Port").color(theme::TEXT_DIM));
                    ui.add_enabled(needs_port, egui::TextEdit::singleline(&mut ed.port).desired_width(100.0));
                    ui.end_row();
                    ui.label(egui::RichText::new("Username").color(theme::TEXT_DIM));
                    ui.add(egui::TextEdit::singleline(&mut ed.username).desired_width(320.0).hint_text("root"));
                    ui.end_row();
                    ui.label(egui::RichText::new("Authentication").color(theme::TEXT_DIM));
                    egui::ComboBox::from_id_salt("ed-auth")
                        .width(320.0)
                        .selected_text(ed.auth.label())
                        .show_ui(ui, |ui| {
                            for a in AuthKind::ALL {
                                ui.selectable_value(&mut ed.auth, a, a.label());
                            }
                        });
                    ui.end_row();
                    if ed.auth == AuthKind::Password {
                        ui.label(egui::RichText::new("Password").color(theme::TEXT_DIM));
                        ui.add(egui::TextEdit::singleline(&mut ed.password).password(true).desired_width(320.0));
                        ui.end_row();
                    }
                    if ed.auth == AuthKind::PublicKey {
                        ui.label(egui::RichText::new("Private key").color(theme::TEXT_DIM));
                        ui.add(egui::TextEdit::singleline(&mut ed.key_path).desired_width(320.0).hint_text("~/.ssh/id_ed25519"));
                        ui.end_row();
                    }
                    ui.label(egui::RichText::new("Jump host").color(theme::TEXT_DIM));
                    ui.add(egui::TextEdit::singleline(&mut ed.jump_host).desired_width(320.0).hint_text("optional bastion"));
                    ui.end_row();
                    ui.label(egui::RichText::new("Options").color(theme::TEXT_DIM));
                    ui.horizontal(|ui| {
                        ui.checkbox(&mut ed.x11_forwarding, "X11 forwarding");
                        ui.checkbox(&mut ed.auto_sftp, "Auto SFTP sidebar");
                    });
                    ui.end_row();
                    ui.label(egui::RichText::new("Notes").color(theme::TEXT_DIM));
                    ui.add(egui::TextEdit::multiline(&mut ed.notes).desired_rows(2).desired_width(320.0));
                    ui.end_row();
                });
                if let Some(err) = &ed.error {
                    ui.add_space(4.0);
                    ui.label(egui::RichText::new(err).color(theme::RED));
                }
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui
                        .add(egui::Button::new(egui::RichText::new("Save session").strong()).fill(theme::ACCENT))
                        .clicked()
                    {
                        save = true;
                    }
                    if ui.button("Cancel").clicked() {
                        cancel = true;
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(egui::RichText::new("Stored in sessions.toml").size(10.5).color(theme::TEXT_FAINT));
                    });
                });
            });
        if save {
            self.save_editor(ed);
        } else if !cancel {
            self.editor = Some(ed);
        }
    }

    fn help_window(&mut self, ctx: &egui::Context) {
        if !self.show_help {
            return;
        }
        egui::Window::new("Shortcuts & about")
            .collapsible(false)
            .resizable(false)
            .open(&mut self.show_help)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .default_width(420.0)
            .show(ctx, |ui| {
                ui.heading(egui::RichText::new("rterm").color(theme::ACCENT_SOFT));
                ui.label(format!("Version {} — MobaXterm-compatible remote workspace (Apache-2.0)", env!("CARGO_PKG_VERSION")));
                ui.add_space(6.0);
                egui::Grid::new("shortcut-grid").num_columns(2).spacing([24.0, 6.0]).show(ui, |ui| {
                    for (keys, desc) in [
                        ("Ctrl+Shift+T", "New session"),
                        ("Ctrl+Shift+W", "Close active tab"),
                        ("Ctrl+Tab", "Next tab"),
                        ("Ctrl+Shift+K", "Focus session search"),
                        ("Ctrl+Shift+= / -", "Terminal font size"),
                        ("Ctrl+Shift+C / V", "Copy selection / paste into terminal"),
                        ("Mouse drag / double-click", "Select text / select word (auto-copies)"),
                        ("Mouse wheel", "Terminal scrollback"),
                    ] {
                        ui.label(egui::RichText::new(keys).monospace().color(theme::ACCENT_SOFT));
                        ui.label(desc);
                        ui.end_row();
                    }
                });
                ui.add_space(6.0);
                ui.separator();
                ui.label(egui::RichText::new("Unlimited sessions, tunnels and macros. No account, no telemetry.").color(theme::TEXT_DIM));
            });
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

fn protocol_label(kind: SessionKind) -> &'static str {
    match kind {
        SessionKind::Ssh => "SSH",
        SessionKind::Sftp => "SFTP",
        SessionKind::Mosh => "MOSH",
        SessionKind::Telnet => "Telnet",
        SessionKind::Rdp => "RDP",
        SessionKind::Vnc => "VNC",
        SessionKind::Serial => "Serial",
        SessionKind::LocalShell => "Local shell",
        SessionKind::Wsl => "WSL",
        SessionKind::RawTcp => "Raw TCP",
    }
}

fn truncate_chars(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        text.to_string()
    } else {
        let mut out: String = text.chars().take(max.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AuthKind {
    Auto,
    Agent,
    Password,
    PublicKey,
    KeyboardInteractive,
}

impl AuthKind {
    const ALL: [AuthKind; 5] = [
        AuthKind::Auto,
        AuthKind::Agent,
        AuthKind::Password,
        AuthKind::PublicKey,
        AuthKind::KeyboardInteractive,
    ];

    fn label(self) -> &'static str {
        match self {
            AuthKind::Auto => "Auto (agent / key)",
            AuthKind::Agent => "SSH agent",
            AuthKind::Password => "Password",
            AuthKind::PublicKey => "Private key",
            AuthKind::KeyboardInteractive => "Keyboard-interactive",
        }
    }
}

struct SessionEditor {
    id: Option<String>,
    name: String,
    folder: String,
    kind: SessionKind,
    host: String,
    port: String,
    username: String,
    auth: AuthKind,
    password: String,
    key_path: String,
    jump_host: String,
    x11_forwarding: bool,
    auto_sftp: bool,
    notes: String,
    error: Option<String>,
}

impl SessionEditor {
    fn new() -> Self {
        Self {
            id: None,
            name: String::new(),
            folder: String::new(),
            kind: SessionKind::Ssh,
            host: String::new(),
            port: default_port(SessionKind::Ssh).to_string(),
            username: String::new(),
            auth: AuthKind::Auto,
            password: String::new(),
            key_path: String::new(),
            jump_host: String::new(),
            x11_forwarding: false,
            auto_sftp: true,
            notes: String::new(),
            error: None,
        }
    }

    fn from_session(s: &Session) -> Self {
        let (auth, password, key_path) = match &s.auth {
            AuthMethod::Agent => (AuthKind::Agent, String::new(), String::new()),
            AuthMethod::Password { password } => {
                (AuthKind::Password, password.clone().unwrap_or_default(), String::new())
            }
            AuthMethod::PublicKey { key_path, .. } => {
                (AuthKind::PublicKey, String::new(), key_path.display().to_string())
            }
            AuthMethod::KeyboardInteractive => (AuthKind::KeyboardInteractive, String::new(), String::new()),
            AuthMethod::Auto => (AuthKind::Auto, String::new(), String::new()),
        };
        Self {
            id: Some(s.id.clone()),
            name: s.name.clone(),
            folder: s.folder.clone(),
            kind: s.kind,
            host: s.host.clone(),
            port: s.port.to_string(),
            username: s.username.clone(),
            auth,
            password,
            key_path,
            jump_host: s.jump_host.clone().unwrap_or_default(),
            x11_forwarding: s.x11_forwarding,
            auto_sftp: s.auto_sftp,
            notes: s.notes.clone(),
            error: None,
        }
    }
}

#[derive(Default)]
struct Tree {
    folders: BTreeMap<String, Tree>,
    sessions: Vec<Session>,
}

fn build_tree(sessions: &[Session], query: &str) -> Tree {
    let mut root = Tree::default();
    for s in sessions {
        if !theme::session_matches(s, query) {
            continue;
        }
        let mut node = &mut root;
        for part in s
            .folder
            .split(|c| c == '/' || c == '\\')
            .map(str::trim)
            .filter(|p| !p.is_empty())
        {
            node = node.folders.entry(part.to_string()).or_default();
        }
        node.sessions.push(s.clone());
    }
    root
}

enum SidebarAction {
    Select(String),
    Open(Session),
    Edit(Session),
    Duplicate(Session),
    Delete(String),
}

fn draw_badge(ui: &mut egui::Ui, label: &str, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(40.0, 18.0), egui::Sense::hover());
    ui.painter().rect_filled(
        rect,
        5.0,
        Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 40),
    );
    ui.painter().rect_stroke(
        rect,
        5.0,
        egui::Stroke::new(1.0, Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 130)),
        egui::StrokeKind::Inside,
    );
    ui.painter().text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        label,
        egui::FontId::new(9.5, egui::FontFamily::Monospace),
        color,
    );
}

fn tab_status_color(status: TabStatus) -> Color32 {
    match status {
        TabStatus::Connecting => theme::AMBER,
        TabStatus::Connected => theme::GREEN,
        TabStatus::Error => theme::RED,
        TabStatus::Closed => theme::TEXT_FAINT,
    }
}

fn tab_status_label(status: TabStatus) -> &'static str {
    match status {
        TabStatus::Connecting => "Connecting",
        TabStatus::Connected => "Connected",
        TabStatus::Error => "Error",
        TabStatus::Closed => "Closed",
    }
}

/// Secondary line shown under a session name: user@host[:port], plus flags.
fn session_details(s: &Session) -> String {
    let mut out = String::new();
    if !s.username.is_empty() && !s.host.is_empty() {
        out.push_str(&s.username);
        out.push('@');
    }
    if !s.host.is_empty() {
        out.push_str(&s.address());
    }
    if s.x11_forwarding {
        out.push_str(" · X11");
    }
    if out.is_empty() {
        out.push_str(&s.name);
    }
    out
}

fn draw_session_row(ui: &mut egui::Ui, s: &Session, selected: bool, actions: &mut Vec<SidebarAction>) {
    let width = ui.available_width().max(150.0);
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(width, 42.0), egui::Sense::click());
    let resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);
    let painter = ui.painter().clone();
    if selected {
        painter.rect_filled(rect, 7.0, theme::BG_SELECTED);
    } else if resp.hovered() {
        painter.rect_filled(rect, 7.0, theme::BG_HOVER);
    }
    let (label, color) = theme::kind_badge(s.kind);
    let badge = egui::Rect::from_min_size(
        egui::pos2(rect.left() + 8.0, rect.center().y - 9.0),
        egui::vec2(36.0, 18.0),
    );
    painter.rect_filled(
        badge,
        5.0,
        Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 46),
    );
    painter.text(
        badge.center(),
        egui::Align2::CENTER_CENTER,
        label,
        egui::FontId::new(9.5, egui::FontFamily::Monospace),
        color,
    );
    let name = truncate_chars(&s.name, 28);
    painter.text(
        egui::pos2(rect.left() + 52.0, rect.top() + 5.0),
        egui::Align2::LEFT_TOP,
        name,
        egui::FontId::proportional(13.0),
        theme::TEXT,
    );
    let sub = session_details(s);
    painter.text(
        egui::pos2(rect.left() + 52.0, rect.top() + 23.0),
        egui::Align2::LEFT_TOP,
        truncate_chars(&sub, 34),
        egui::FontId::proportional(10.5),
        theme::TEXT_DIM,
    );
    if resp.double_clicked() {
        actions.push(SidebarAction::Open(s.clone()));
    } else if resp.clicked() {
        actions.push(SidebarAction::Select(s.id.clone()));
    }
    resp.context_menu(|ui| {
        if ui.button("Connect").clicked() {
            actions.push(SidebarAction::Open(s.clone()));
            ui.close();
        }
        if ui.button("Edit…").clicked() {
            actions.push(SidebarAction::Edit(s.clone()));
            ui.close();
        }
        if ui.button("Duplicate").clicked() {
            actions.push(SidebarAction::Duplicate(s.clone()));
            ui.close();
        }
        ui.separator();
        if ui.button("Delete").clicked() {
            actions.push(SidebarAction::Delete(s.id.clone()));
            ui.close();
        }
    });
}

fn draw_tree(
    ui: &mut egui::Ui,
    node: &Tree,
    depth: usize,
    selected: Option<&str>,
    force_open: bool,
    actions: &mut Vec<SidebarAction>,
) {
    for (name, child) in &node.folders {
        let mut header = egui::CollapsingHeader::new(
            egui::RichText::new(name).color(theme::TEXT_DIM).size(12.5),
        )
        .id_salt((depth, name.as_str()))
        .default_open(true);
        if force_open {
            header = header.open(Some(true));
        }
        header.show(ui, |ui| {
            ui.indent(("tree-indent", depth, name.as_str()), |ui| {
                draw_tree(ui, child, depth + 1, selected, force_open, actions);
            });
        });
    }
    for s in &node.sessions {
        draw_session_row(ui, s, selected == Some(s.id.as_str()), actions);
    }
}

/// Shells running in ConPTY report their full executable path as title; show
/// just the program name instead of `C:////Windows////System32////...////powershell.exe`.
fn sanitize_terminal_title(raw: &str) -> String {
    let t = raw.trim();
    let lower = t.to_ascii_lowercase();
    if lower.ends_with(".exe") && (t.contains('\\') || t.contains('/')) {
        let base = t.rsplit(['\\', '/']).next().unwrap_or(t);
        return base.to_string();
    }
    t.to_string()
}

fn draw_tab(ui: &mut egui::Ui, index: usize, tab: &Tab, active: bool) -> Option<TabAction> {
    let title_font = egui::FontId::proportional(13.0);
    let shown_title = truncate_chars(&tab.title, 22);
    let text_w = ui.fonts_mut(|f| {
        f.layout_no_wrap(shown_title.clone(), title_font.clone(), theme::TEXT)
            .size()
            .x
    });
    let width = (text_w + 88.0).clamp(140.0, 270.0);
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(width, 32.0), egui::Sense::click());
    let resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);
    let painter = ui.painter().clone();
    let bg = if active {
        theme::BG_PANEL
    } else if resp.hovered() {
        theme::BG_HOVER
    } else {
        Color32::TRANSPARENT
    };
    painter.rect_filled(
        rect,
        egui::CornerRadius { nw: 8, ne: 8, sw: 0, se: 0 },
        bg,
    );
    if active {
        painter.rect_filled(
            egui::Rect::from_min_size(rect.min, egui::vec2(rect.width(), 2.0)),
            0.0,
            theme::ACCENT,
        );
    }
    let (label, color) = theme::kind_badge(tab.kind);
    let badge_rect = egui::Rect::from_min_size(
        egui::pos2(rect.left() + 8.0, rect.center().y - 8.0),
        egui::vec2(34.0, 16.0),
    );
    painter.rect_filled(
        badge_rect,
        4.0,
        Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 46),
    );
    painter.text(
        badge_rect.center(),
        egui::Align2::CENTER_CENTER,
        label,
        egui::FontId::new(9.0, egui::FontFamily::Monospace),
        color,
    );
    painter.circle_filled(
        egui::pos2(badge_rect.right() + 9.0, rect.center().y),
        3.0,
        tab_status_color(tab.status),
    );
    painter.text(
        egui::pos2(badge_rect.right() + 17.0, rect.center().y),
        egui::Align2::LEFT_CENTER,
        shown_title,
        title_font,
        if active { theme::TEXT } else { theme::TEXT_DIM },
    );
    let close_rect = egui::Rect::from_center_size(
        egui::pos2(rect.right() - 15.0, rect.center().y),
        egui::vec2(18.0, 18.0),
    );
    let close_hover = resp.hover_pos().is_some_and(|p| close_rect.contains(p));
    if close_hover {
        painter.rect_filled(close_rect, 4.0, theme::BG_HOVER);
    }
    painter.text(
        close_rect.center(),
        egui::Align2::CENTER_CENTER,
        "✕",
        egui::FontId::proportional(11.0),
        if close_hover { theme::TEXT } else { theme::TEXT_FAINT },
    );
    if resp.middle_clicked() {
        return Some(TabAction::Close(index));
    }
    if resp.clicked() {
        if resp.interact_pointer_pos().is_some_and(|p| close_rect.contains(p)) {
            return Some(TabAction::Close(index));
        }
        return Some(TabAction::Select(index));
    }
    None
}

enum TabAction {
    Select(usize),
    Close(usize),
}

impl eframe::App for RtermApp {
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.drain_events();
        self.pump_tabs(ctx);
        if let Some(path) = self.screenshot_ui.clone() {
            self.screenshot_frames += 1;
            ctx.request_repaint();
            if self.screenshot_frames >= 24
                && !self.screenshot_requested
                && self.screenshot_start.elapsed()
                    >= std::time::Duration::from_millis(self.screenshot_wait_ms)
            {
                self.screenshot_requested = true;
                let done = self.screenshot_done.clone();
                ctx.request_screenshot(move |image| {
                    let (w, h) = (image.width(), image.height());
                    let mut out = Vec::with_capacity(w * h * 3 + 32);
                    out.extend_from_slice(format!("P6\n{w} {h}\n255\n").as_bytes());
                    for p in image.pixels() {
                        out.push(p.r());
                        out.push(p.g());
                        out.push(p.b());
                    }
                    match std::fs::write(&path, out) {
                        Ok(_) => tracing::info!(path = %path.display(), width = w, height = h, "UI screenshot saved"),
                        Err(e) => tracing::error!("UI screenshot failed: {e}"),
                    }
                    done.store(true, std::sync::atomic::Ordering::SeqCst);
                });
            }
            if self.screenshot_done.load(std::sync::atomic::Ordering::SeqCst) && self.screenshot_frames > 30 {
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
        }
        ctx.request_repaint_after(std::time::Duration::from_millis(120));
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();

        // ---- global keyboard shortcuts ----
        let (cmd, shift) = ui.input(|i| (i.modifiers.command, i.modifiers.shift));
        if cmd && shift {
            let (new_tab, close_tab, focus_search, zoom_in, zoom_out) = ui.input(|i| {
                (
                    i.key_pressed(egui::Key::T),
                    i.key_pressed(egui::Key::W),
                    i.key_pressed(egui::Key::K),
                    i.key_pressed(egui::Key::Equals) || i.key_pressed(egui::Key::Plus),
                    i.key_pressed(egui::Key::Minus),
                )
            });
            if new_tab {
                self.editor = Some(SessionEditor::new());
            }
            if close_tab && !self.tabs.is_empty() {
                self.close_tab(self.active.min(self.tabs.len() - 1));
            }
            if focus_search {
                self.focus_search = true;
                self.sidebar_collapsed = false;
            }
            if let Some(tab) = self.tabs.get_mut(self.active) {
                if zoom_in {
                    tab.font_size = (tab.font_size + 1.0).min(28.0);
                }
                if zoom_out {
                    tab.font_size = (tab.font_size - 1.0).max(8.0);
                }
            }
        }
        if cmd && !shift && !self.tabs.is_empty() && ui.input(|i| i.key_pressed(egui::Key::Tab)) {
            self.active = (self.active + 1) % self.tabs.len();
        }

        // ---- modal dialogs ----
        if let Some((host, fp, reply)) = self.pending_prompt.take() {
            let mut accept = None;
            egui::Window::new("Untrusted SSH host key")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .frame(
                    egui::Frame::new()
                        .fill(theme::BG_PANEL)
                        .stroke(egui::Stroke::new(1.0, theme::AMBER))
                        .corner_radius(10.0)
                        .inner_margin(egui::Margin::same(16)),
                )
                .show(&ctx, |ui| {
                    ui.set_width(420.0);
                    ui.horizontal(|ui| {
                        ui.label(egui::RichText::new("⚠").size(20.0).color(theme::AMBER));
                        ui.heading("Untrusted SSH host key");
                    });
                    ui.label(format!("Host: {host}"));
                    ui.label(egui::RichText::new("Fingerprint (SHA256):").color(theme::TEXT_DIM));
                    ui.code(&fp);
                    ui.label(
                        egui::RichText::new("Only accept if you verified this fingerprint out-of-band.")
                            .color(theme::TEXT_DIM)
                            .size(12.0),
                    );
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui
                            .add(egui::Button::new(egui::RichText::new("Trust & Save").strong()).fill(theme::ACCENT))
                            .clicked()
                        {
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
        self.editor_window(&ctx);
        self.help_window(&ctx);

        // ---- top bar ----
        egui::Panel::top("topbar")
            .frame(
                egui::Frame::new()
                    .fill(theme::BG_SIDEBAR)
                    .inner_margin(egui::Margin::symmetric(10, 7))
                    .stroke(egui::Stroke::new(1.0, theme::BORDER)),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    let (logo_rect, _) = ui.allocate_exact_size(egui::vec2(26.0, 26.0), egui::Sense::hover());
                    ui.painter().rect_filled(logo_rect, 7.0, theme::ACCENT);
                    ui.painter().text(
                        logo_rect.center(),
                        egui::Align2::CENTER_CENTER,
                        "R",
                        egui::FontId::new(16.0, egui::FontFamily::Proportional),
                        egui::Color32::WHITE,
                    );
                    ui.label(egui::RichText::new("rterm").size(17.0).strong());
                    ui.label(
                        egui::RichText::new(env!("CARGO_PKG_VERSION"))
                            .size(10.5)
                            .color(theme::TEXT_FAINT),
                    );
                    ui.add_space(2.0);
                    ui.separator();
                    if ui
                        .add(
                            egui::Button::new(egui::RichText::new("＋ New session").strong())
                                .fill(theme::ACCENT)
                                .stroke(egui::Stroke::NONE),
                        )
                        .on_hover_text("Create a saved session (Ctrl+Shift+T)")
                        .clicked()
                    {
                        self.editor = Some(SessionEditor::new());
                    }
                    if ui
                        .button("Local shell")
                        .on_hover_text("Open a local PTY shell")
                        .clicked()
                    {
                        let shell = self.cfg.default_shell.clone();
                        self.open_local_shell(&shell);
                    }
                    ui.separator();
                    let qc = ui.add(
                        egui::TextEdit::singleline(&mut self.quick_connect)
                            .desired_width(280.0)
                            .hint_text("Quick connect: ssh user@host:22 · vnc host · rdp user@host · serial COM3 · local"),
                    );
                    let qc_enter = qc.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    if ui.button("Connect").clicked() || qc_enter {
                        self.quick_connect_submit();
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .selectable_label(self.show_help, "?")
                            .on_hover_text("Shortcuts & about")
                            .clicked()
                        {
                            self.show_help = !self.show_help;
                        }
                        ui.separator();
                        if ui
                            .selectable_label(self.show_settings, "Settings")
                            .on_hover_text("Import / export, X11 server, credential vault")
                            .clicked()
                        {
                            self.toggle_panel("settings");
                        }
                        if ui
                            .selectable_label(self.show_macros, "Macros")
                            .on_hover_text("Saved macros and multi-exec input")
                            .clicked()
                        {
                            self.toggle_panel("macros");
                        }
                        if ui
                            .selectable_label(self.show_tunnels, "Tunnels")
                            .on_hover_text("SSH local port forwarding and SOCKS5")
                            .clicked()
                        {
                            self.toggle_panel("tunnels");
                        }
                        if ui
                            .selectable_label(self.show_sftp, "SFTP")
                            .on_hover_text("Toggle the SFTP sidebar")
                            .clicked()
                        {
                            self.show_sftp = !self.show_sftp;
                        }
                    });
                });
            });

        // ---- left sidebar: session manager ----
        let mut actions: Vec<SidebarAction> = Vec::new();
        if self.sidebar_collapsed {
            egui::Panel::left("rail")
                .exact_size(42.0)
                .frame(
                    egui::Frame::new()
                        .fill(theme::BG_SIDEBAR)
                        .inner_margin(egui::Margin::symmetric(4, 8))
                        .stroke(egui::Stroke::new(1.0, theme::BORDER)),
                )
                .show(ui, |ui| {
                    if ui
                        .button("☰")
                        .on_hover_text("Show sessions")
                        .clicked()
                    {
                        self.sidebar_collapsed = false;
                    }
                    ui.add_space(6.0);
                    if ui.button("＋").on_hover_text("New session").clicked() {
                        self.editor = Some(SessionEditor::new());
                    }
                });
        } else {
            egui::Panel::left("sessions")
                .resizable(true)
                .default_size(286.0)
                .min_size(230.0)
                .max_size(430.0)
                .frame(
                    egui::Frame::new()
                        .fill(theme::BG_SIDEBAR)
                        .inner_margin(egui::Margin::same(8))
                        .stroke(egui::Stroke::new(1.0, theme::BORDER)),
                )
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            egui::RichText::new("SESSIONS")
                                .size(11.0)
                                .strong()
                                .color(theme::TEXT_DIM),
                        );
                        ui.label(
                            egui::RichText::new(format!("{}", self.store.len()))
                                .size(10.5)
                                .color(theme::ACCENT_SOFT),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui
                                .small_button("–")
                                .on_hover_text("Collapse sidebar")
                                .clicked()
                            {
                                self.sidebar_collapsed = true;
                            }
                            if ui
                                .small_button("＋")
                                .on_hover_text("New session (Ctrl+Shift+T)")
                                .clicked()
                            {
                                self.editor = Some(SessionEditor::new());
                            }
                        });
                    });
                    let search = ui.add(
                        egui::TextEdit::singleline(&mut self.search)
                            .id_salt("session-search")
                            .desired_width(f32::INFINITY)
                            .hint_text("Search sessions…  (Ctrl+Shift+K)"),
                    );
                    if self.focus_search {
                        search.request_focus();
                        self.focus_search = false;
                    }
                    ui.add_space(4.0);
                    let force_open = !self.search.trim().is_empty();
                    let tree = build_tree(self.store.all(), &self.search);
                    egui::ScrollArea::vertical()
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            if tree.folders.is_empty() && tree.sessions.is_empty() {
                                ui.add_space(14.0);
                                let msg = if self.store.is_empty() {
                                    "No saved sessions yet.\nClick ＋ to create one, or import a MobaXterm .mxtsessions file (Settings)."
                                } else {
                                    "No sessions match your search."
                                };
                                ui.label(egui::RichText::new(msg).size(12.0).color(theme::TEXT_DIM));
                            }
                            draw_tree(
                                ui,
                                &tree,
                                0,
                                self.selected_session.as_deref(),
                                force_open,
                                &mut actions,
                            );
                        });
                    ui.separator();
                    ui.horizontal(|ui| {
                        if ui.button("Import").clicked() {
                            self.show_tunnels = false;
                            self.show_macros = false;
                            self.show_settings = true;
                        }
                        if ui.button("Export").clicked() {
                            let path = self.cfg.data_dir.join("MobaXterm Sessions.mxtsessions");
                            let _ = std::fs::write(
                                &path,
                                rterm_core::moba::export_mxtsessions(self.store.all()),
                            );
                            self.status = format!("Exported to {}", path.display());
                        }
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.label(
                                egui::RichText::new("double-click to open")
                                    .size(10.0)
                                    .color(theme::TEXT_FAINT),
                            );
                        });
                    });
                });
        }
        for action in actions {
            match action {
                SidebarAction::Select(id) => self.selected_session = Some(id),
                SidebarAction::Open(session) => {
                    self.selected_session = Some(session.id.clone());
                    self.open_session(session);
                }
                SidebarAction::Edit(session) => {
                    self.editor = Some(SessionEditor::from_session(&session));
                }
                SidebarAction::Duplicate(session) => {
                    let mut copy = session.clone();
                    copy.id = rterm_core::session::uuid_short();
                    copy.name = format!("{} copy", session.name);
                    copy.last_used = None;
                    if let Err(e) = self.store.insert(copy.clone()) {
                        self.status = format!("Duplicate failed: {e:#}");
                    } else {
                        self.selected_session = Some(copy.id.clone());
                        self.status = format!("Duplicated session '{}'", copy.name);
                    }
                }
                SidebarAction::Delete(id) => {
                    let _ = self.store.delete(&id);
                    if self.selected_session.as_deref() == Some(id.as_str()) {
                        self.selected_session = None;
                    }
                    self.status = "Session deleted".into();
                }
            }
        }

        // ---- right tools panel ----
        if self.show_tunnels || self.show_macros || self.show_settings {
            egui::Panel::right("tools")
                .resizable(true)
                .default_size(340.0)
                .min_size(280.0)
                .frame(
                    egui::Frame::new()
                        .fill(theme::BG_SIDEBAR)
                        .inner_margin(egui::Margin::same(10))
                        .stroke(egui::Stroke::new(1.0, theme::BORDER)),
                )
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        if ui.selectable_label(self.show_tunnels, "Tunnels").clicked() {
                            self.toggle_panel("tunnels");
                        }
                        if ui.selectable_label(self.show_macros, "Macros").clicked() {
                            self.toggle_panel("macros");
                        }
                        if ui.selectable_label(self.show_settings, "Settings").clicked() {
                            self.toggle_panel("settings");
                        }
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.small_button("✕").on_hover_text("Close panel").clicked() {
                                self.show_tunnels = false;
                                self.show_macros = false;
                                self.show_settings = false;
                            }
                        });
                    });
                    ui.separator();
                    egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                        if self.show_tunnels {
                            ui.heading("SSH tunnels");
                            ui.label(
                                egui::RichText::new("Unlimited local forwards and SOCKS5 proxies")
                                    .size(11.5)
                                    .color(theme::TEXT_DIM),
                            );
                            ui.add_space(4.0);
                            ui.label(egui::RichText::new("Local -L  [listen:]port:host:target_port").size(11.5).color(theme::TEXT_DIM));
                            ui.add(egui::TextEdit::singleline(&mut self.tunnel_local).desired_width(f32::INFINITY));
                            ui.label(egui::RichText::new("SOCKS5 -D  listen_port").size(11.5).color(theme::TEXT_DIM));
                            ui.add(egui::TextEdit::singleline(&mut self.tunnel_socks).desired_width(f32::INFINITY));
                            if ui
                                .add(egui::Button::new(egui::RichText::new("Start tunnel on active tab").strong()).fill(theme::ACCENT))
                                .clicked()
                            {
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
                                                            conn.clone(),
                                                            listen,
                                                            parts[1].into(),
                                                            port,
                                                        )
                                                        .await
                                                        {
                                                            let _ = tx.send(AsyncEvent::TunnelStarted {
                                                                handle: h,
                                                                label: format!("-L {local}"),
                                                            });
                                                        }
                                                    }
                                                }
                                            }
                                            if let Ok(port) = socks.parse::<u16>() {
                                                if let Ok(listen) = format!("127.0.0.1:{port}").parse() {
                                                    if let Ok(h) = rterm_ssh::start_socks5(conn, listen).await {
                                                        let _ = tx.send(AsyncEvent::TunnelStarted {
                                                            handle: h,
                                                            label: format!("-D {port}"),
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
                            ui.add_space(6.0);
                            for (label, _) in &self.tunnels {
                                egui::Frame::new()
                                    .fill(theme::BG_PANEL)
                                    .corner_radius(6.0)
                                    .inner_margin(egui::Margin::symmetric(8, 5))
                                    .show(ui, |ui| {
                                        ui.horizontal(|ui| {
                                            ui.label(egui::RichText::new("●").color(theme::GREEN).size(10.0));
                                            ui.label(egui::RichText::new(label).monospace().size(12.0));
                                        });
                                    });
                            }
                        }
                        if self.show_macros {
                            ui.heading("Macros & MultiExec");
                            let macros = self.cfg.macros.clone();
                            if macros.is_empty() {
                                ui.label(egui::RichText::new("No macros saved yet.").color(theme::TEXT_DIM).size(12.0));
                            }
                            for m in &macros {
                                egui::Frame::new()
                                    .fill(theme::BG_PANEL)
                                    .corner_radius(6.0)
                                    .inner_margin(egui::Margin::symmetric(8, 6))
                                    .show(ui, |ui| {
                                        ui.horizontal(|ui| {
                                            ui.vertical(|ui| {
                                                ui.label(egui::RichText::new(&m.name).strong());
                                                ui.label(egui::RichText::new(&m.command).monospace().size(11.0).color(theme::TEXT_DIM));
                                            });
                                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                                if ui.small_button("Run all").clicked() {
                                                    self.send_to_all(&m.command);
                                                }
                                            });
                                        });
                                    });
                            }
                            ui.add_space(6.0);
                            ui.label(egui::RichText::new("New macro").size(11.5).color(theme::TEXT_DIM));
                            ui.add(egui::TextEdit::singleline(&mut self.macro_name).desired_width(f32::INFINITY).hint_text("Name"));
                            ui.add(egui::TextEdit::singleline(&mut self.macro_command).desired_width(f32::INFINITY).hint_text("Command"));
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
                            ui.add_space(2.0);
                            ui.horizontal(|ui| {
                                ui.add(egui::TextEdit::singleline(&mut self.compose).desired_width(ui.available_width() - 70.0).hint_text("Send to all tabs…"));
                                if ui.button("Send").clicked() {
                                    let compose = self.compose.clone();
                                    self.send_to_all(&compose);
                                    self.compose.clear();
                                }
                            });
                        }
                        if self.show_settings {
                            ui.heading("Import / Export");
                            ui.label(
                                egui::RichText::new("MobaXterm .mxtsessions, MobaXterm.ini or ~/.ssh/config")
                                    .size(11.5)
                                    .color(theme::TEXT_DIM),
                            );
                            ui.add(egui::TextEdit::singleline(&mut self.import_path).desired_width(f32::INFINITY).hint_text("Path to file"));
                            ui.horizontal(|ui| {
                                if ui.add(egui::Button::new("Import file").fill(theme::ACCENT)).clicked() {
                                    self.import_file();
                                }
                                if ui.button("Export .mxtsessions").clicked() {
                                    let path = self.cfg.data_dir.join("MobaXterm Sessions.mxtsessions");
                                    let _ = std::fs::write(
                                        &path,
                                        rterm_core::moba::export_mxtsessions(self.store.all()),
                                    );
                                    self.status = format!("Exported to {}", path.display());
                                }
                            });
                            ui.separator();
                            ui.heading("X11 server");
                            ui.label(
                                egui::RichText::new("DISPLAY (VcXsrv / Xming / Xpra / XQuartz):")
                                    .size(11.5)
                                    .color(theme::TEXT_DIM),
                            );
                            ui.add(egui::TextEdit::singleline(&mut self.x11_display).desired_width(120.0));
                            if let Some(x) = rterm_local::detect_x_server() {
                                ui.label(
                                    egui::RichText::new(format!("✓ Detected: {} ({})", x.name, x.display))
                                        .color(theme::GREEN)
                                        .size(12.0),
                                );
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
                            ui.label(
                                egui::RichText::new("Argon2id + AES-256-GCM · no entry limits")
                                    .size(11.5)
                                    .color(theme::TEXT_DIM),
                            );
                            ui.add(
                                egui::TextEdit::singleline(&mut self.master_password)
                                    .password(true)
                                    .desired_width(f32::INFINITY)
                                    .hint_text("Master password"),
                            );
                            if ui.button("Open / create vault").clicked() {
                                match rterm_core::vault::Vault::open(
                                    self.cfg.vault_path(),
                                    &self.master_password,
                                ) {
                                    Ok(v) => {
                                        self.status = format!(
                                            "Vault unlocked: {} passwords",
                                            v.data().passwords.len()
                                        );
                                        self.cfg.vault_enabled = true;
                                        self.save_config();
                                    }
                                    Err(e) => self.status = format!("Vault error: {e}"),
                                }
                            }
                            ui.separator();
                            ui.label(
                                egui::RichText::new(format!("Data directory: {}", self.cfg.data_dir.display()))
                                    .size(11.0)
                                    .color(theme::TEXT_FAINT),
                            );
                        }
                    });
                });
        }

        // ---- central area ----
        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(theme::BG_DEEP)
                    .inner_margin(egui::Margin::symmetric(10, 8)),
            )
            .show(ui, |ui| {
                if self.tabs.is_empty() {
                    self.draw_welcome(ui);
                } else {
                    // tab strip
                    let mut tab_action: Option<TabAction> = None;
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 3.0;
                        let active = self.active.min(self.tabs.len() - 1);
                        for (i, tab) in self.tabs.iter().enumerate() {
                            if let Some(a) = draw_tab(ui, i, tab, i == active) {
                                tab_action = Some(a);
                            }
                        }
                        if ui
                            .add(egui::Button::new("＋").frame(false))
                            .on_hover_text("New session (Ctrl+Shift+T)")
                            .clicked()
                        {
                            self.editor = Some(SessionEditor::new());
                        }
                    });
                    match tab_action {
                        Some(TabAction::Select(i)) => self.active = i,
                        Some(TabAction::Close(i)) => self.close_tab(i),
                        None => {}
                    }
                    if self.tabs.is_empty() {
                        self.draw_welcome(ui);
                        return;
                    }
                    let active = self.active.min(self.tabs.len() - 1);
                    self.active = active;

                    // identity strip
                    let (title, address, kind, status, font_size, has_sftp_tab) = {
                        let tab = &self.tabs[active];
                        (
                            tab.title.clone(),
                            tab.address.clone(),
                            tab.kind,
                            tab.status,
                            tab.font_size,
                            tab.sftp.is_some(),
                        )
                    };
                    let sftp_on = self.show_sftp;
                    let mut font_delta = 0.0f32;
                    let mut toggle_sftp = false;
                    egui::Frame::new()
                        .fill(theme::BG_PANEL)
                        .corner_radius(8.0)
                        .stroke(egui::Stroke::new(1.0, theme::BORDER))
                        .inner_margin(egui::Margin::symmetric(10, 6))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                let (label, color) = theme::kind_badge(kind);
                                draw_badge(ui, label, color);
                                ui.label(egui::RichText::new(&title).strong());
                                if !address.is_empty() && !title.contains(&address) {
                                    ui.label(
                                        egui::RichText::new(&address)
                                            .color(theme::TEXT_DIM)
                                            .monospace()
                                            .size(12.0),
                                    );
                                }
                                ui.label(
                                    egui::RichText::new(format!("● {}", tab_status_label(status)))
                                        .color(tab_status_color(status))
                                        .size(11.5),
                                );
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    if has_sftp_tab
                                        && ui
                                            .selectable_label(sftp_on, "SFTP")
                                            .on_hover_text("Show / hide SFTP pane")
                                            .clicked()
                                    {
                                        toggle_sftp = true;
                                    }
                                    if ui.small_button("A+").on_hover_text("Larger terminal font (Ctrl+Shift+=)").clicked() {
                                        font_delta = 1.0;
                                    }
                                    ui.label(
                                        egui::RichText::new(format!("{font_size:.0}px"))
                                            .color(theme::TEXT_FAINT)
                                            .size(11.0),
                                    );
                                    if ui.small_button("A-").on_hover_text("Smaller terminal font (Ctrl+Shift+-)").clicked() {
                                        font_delta = -1.0;
                                    }
                                });
                            });
                        });
                    if font_delta != 0.0 {
                        let tab = &mut self.tabs[active];
                        tab.font_size = (tab.font_size + font_delta).clamp(8.0, 28.0);
                    }
                    if toggle_sftp {
                        self.show_sftp = !self.show_sftp;
                    }
                    ui.add_space(4.0);

                    let has_sftp = self.show_sftp && self.tabs[active].sftp.is_some();
                    let available = ui.available_width();
                    let sftp_w = if has_sftp { (available * 0.30).clamp(250.0, 430.0) } else { 0.0 };
                    let tab_id = self.tabs[active].id.clone();
                    let sftp_path = self.tabs[active].sftp_path.clone();
                    let sftp_entries = self.tabs[active].sftp_entries.clone();
                    let mut reconnect: Option<Session> = None;
                    ui.horizontal_top(|ui| {
                        let term_w = if has_sftp { available - sftp_w - 8.0 } else { available };
                        ui.allocate_ui_with_layout(
                            egui::vec2(term_w, ui.available_height()),
                            egui::Layout::top_down(egui::Align::Min),
                            |ui| {
                                let tab = &mut self.tabs[active];
                                if let Some(err) = &tab.error {
                                    let origin = tab.origin.clone();
                                    egui::Frame::new()
                                        .fill(egui::Color32::from_rgb(70, 24, 30))
                                        .corner_radius(6.0)
                                        .inner_margin(egui::Margin::symmetric(10, 8))
                                        .stroke(egui::Stroke::new(1.0, egui::Color32::from_rgb(140, 50, 60)))
                                        .show(ui, |ui| {
                                            ui.vertical(|ui| {
                                                ui.label(
                                                    egui::RichText::new(format!("✖ {err}"))
                                                        .color(egui::Color32::from_rgb(255, 190, 190))
                                                        .size(12.5),
                                                );
                                                if origin.is_some() {
                                                    ui.add_space(4.0);
                                                    if ui
                                                        .button("⟳ Reconnect")
                                                        .on_hover_text("Close this tab and open the session again")
                                                        .clicked()
                                                    {
                                                        reconnect = Some(origin.clone().unwrap());
                                                    }
                                                }
                                            });
                                        });
                                    ui.add_space(4.0);
                                }
                                let input = tab.input.as_ref().map(|tx| tx.clone());
                                if let Some(rdp) = &mut tab.rdp {
                                    draw_rdp(ui, &ctx, rdp);
                                } else if let Some(vnc) = &mut tab.vnc {
                                    draw_vnc(ui, &ctx, vnc);
                                } else if let Some(tx) = input {
                                    draw_terminal(ui, &mut tab.screen, &tx, tab.font_size, &mut tab.term);
                                } else if tab.error.is_none() {
                                    ui.add_space(48.0);
                                    ui.vertical_centered(|ui| {
                                        ui.spinner();
                                        ui.label(egui::RichText::new("Connecting…").color(theme::TEXT_DIM));
                                    });
                                }
                            },
                        );
                        if has_sftp {
                            let mut refresh = false;
                            let mut go_parent = false;
                            let mut navigate: Option<String> = None;
                            let mut open_dir: Option<String> = None;
                            egui::Frame::new()
                                .fill(theme::BG_PANEL)
                                .corner_radius(8.0)
                                .stroke(egui::Stroke::new(1.0, theme::BORDER))
                                .inner_margin(egui::Margin::same(8))
                                .show(ui, |ui| {
                                    ui.vertical(|ui| {
                                    ui.set_width((sftp_w - 16.0).max(120.0));
                                    ui.horizontal(|ui| {
                                        ui.label(
                                            egui::RichText::new("FILES")
                                                .size(11.0)
                                                .strong()
                                                .color(theme::TEXT_DIM),
                                        );
                                        ui.label(
                                            egui::RichText::new(format!("{} items", sftp_entries.len()))
                                                .size(10.5)
                                                .color(theme::TEXT_FAINT),
                                        );
                                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                            if ui.small_button("⟳").on_hover_text("Refresh").clicked() {
                                                refresh = true;
                                            }
                                            if ui.small_button("↑ Up").clicked() {
                                                go_parent = true;
                                            }
                                        });
                                    });
                                    let mut path_edit = sftp_path.clone();
                                    let path_resp = ui.add(
                                        egui::TextEdit::singleline(&mut path_edit)
                                            .desired_width(f32::INFINITY)
                                            .font(egui::TextStyle::Monospace)
                                            .hint_text("/path"),
                                    );
                                    if path_resp.lost_focus()
                                        && ui.input(|i| i.key_pressed(egui::Key::Enter))
                                        && path_edit != sftp_path
                                    {
                                        navigate = Some(path_edit);
                                    }
                                    ui.add_space(2.0);
                                    egui::ScrollArea::vertical()
                                        .auto_shrink([false, false])
                                        .show(ui, |ui| {
                                            if sftp_entries.is_empty() {
                                                ui.label(
                                                    egui::RichText::new("(empty directory)")
                                                        .size(12.0)
                                                        .color(theme::TEXT_FAINT),
                                                );
                                            }
                                            for e in &sftp_entries {
                                                let (row_rect, row_resp) = ui.allocate_exact_size(
                                                    egui::vec2(ui.available_width(), 24.0),
                                                    egui::Sense::click(),
                                                );
                                                let meta = format!(
                                                    "{} · modified {}",
                                                    e.longname.trim(),
                                                    theme::format_unix_time(e.mtime.unwrap_or(0))
                                                );
                                                let row_resp = row_resp
                                                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                                                    .on_hover_text(meta);
                                                if row_resp.hovered() {
                                                    ui.painter().rect_filled(row_rect, 4.0, theme::BG_HOVER);
                                                }
                                                let (icon, color) = if e.is_dir() {
                                                    ("▸", theme::ACCENT_SOFT)
                                                } else {
                                                    ("·", theme::TEXT_DIM)
                                                };
                                                ui.painter().text(
                                                    egui::pos2(row_rect.left() + 6.0, row_rect.center().y),
                                                    egui::Align2::LEFT_CENTER,
                                                    icon,
                                                    egui::FontId::proportional(13.0),
                                                    color,
                                                );
                                                let name = if e.is_dir() {
                                                    format!("{}/", e.name)
                                                } else {
                                                    e.name.clone()
                                                };
                                                ui.painter().text(
                                                    egui::pos2(row_rect.left() + 18.0, row_rect.center().y),
                                                    egui::Align2::LEFT_CENTER,
                                                    truncate_chars(&name, 28),
                                                    egui::FontId::proportional(12.5),
                                                    theme::TEXT,
                                                );
                                                if !e.is_dir() {
                                                    ui.painter().text(
                                                        egui::pos2(row_rect.right() - 6.0, row_rect.center().y),
                                                        egui::Align2::RIGHT_CENTER,
                                                        theme::format_size(e.size.unwrap_or(0)),
                                                        egui::FontId::proportional(11.0),
                                                        theme::TEXT_DIM,
                                                    );
                                                }
                                                if row_resp.double_clicked() && e.is_dir() {
                                                    open_dir = Some(rterm_sftp::SftpClient::join_dir(
                                                        &sftp_path,
                                                        &e.name,
                                                    ));
                                                }
                                            }
                                        });
                                    });
                                });
                            if refresh {
                                self.list_sftp(tab_id.clone(), sftp_path.clone());
                            }
                            if go_parent {
                                let parent = rterm_sftp::SftpClient::parent_dir(&sftp_path);
                                self.list_sftp(tab_id.clone(), parent);
                            }
                            if let Some(path) = navigate {
                                self.list_sftp(tab_id.clone(), path);
                            }
                            if let Some(path) = open_dir {
                                self.list_sftp(tab_id.clone(), path);
                            }
                        }
                    });
                    if let Some(session) = reconnect {
                        self.close_tab(active);
                        self.open_session(session);
                    }
                }
            });

        // ---- status bar ----
        egui::Panel::bottom("status")
            .frame(
                egui::Frame::new()
                    .fill(theme::BG_SIDEBAR)
                    .inner_margin(egui::Margin::symmetric(10, 4))
                    .stroke(egui::Stroke::new(1.0, theme::BORDER)),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(egui::RichText::new("●").color(theme::GREEN).size(9.0));
                    ui.label(egui::RichText::new(&self.status).size(12.0).color(theme::TEXT_DIM));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(
                            egui::RichText::new(format!("X11 {}", self.x11_display))
                                .size(11.0)
                                .color(theme::TEXT_FAINT),
                        );
                        ui.separator();
                        ui.label(
                            egui::RichText::new(format!(
                                "{} sessions · {} tunnels · {} macros · unlimited",
                                self.store.len(),
                                self.cfg.tunnels.len() + self.tunnels.len(),
                                self.cfg.macros.len()
                            ))
                            .size(11.0)
                            .color(theme::TEXT_FAINT),
                        );
                    });
                });
            });
    }

}

impl RtermApp {
    fn draw_welcome(&mut self, ui: &mut egui::Ui) {
        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.vertical_centered(|ui| {
                ui.add_space(48.0);
                let (logo_rect, _) = ui.allocate_exact_size(egui::vec2(64.0, 64.0), egui::Sense::hover());
                ui.painter().rect_filled(logo_rect, 16.0, theme::ACCENT);
                ui.painter().text(
                    logo_rect.center(),
                    egui::Align2::CENTER_CENTER,
                    "R",
                    egui::FontId::new(36.0, egui::FontFamily::Proportional),
                    egui::Color32::WHITE,
                );
                ui.add_space(10.0);
                ui.label(egui::RichText::new("rterm").size(30.0).strong());
                ui.label(
                    egui::RichText::new("Open remote workspace — SSH · SFTP · VNC · RDP · Telnet · Serial")
                        .color(theme::TEXT_DIM)
                        .size(14.0),
                );
                ui.add_space(18.0);
                ui.allocate_ui_with_layout(
                    egui::vec2(580.0, 34.0),
                    egui::Layout::left_to_right(egui::Align::Center),
                    |ui| {
                        if ui
                            .add(
                                egui::Button::new(egui::RichText::new("＋ New session").strong())
                                    .fill(theme::ACCENT)
                                    .min_size(egui::vec2(150.0, 32.0)),
                            )
                            .clicked()
                        {
                            self.editor = Some(SessionEditor::new());
                        }
                        if ui
                            .add(egui::Button::new("Open local shell").min_size(egui::vec2(150.0, 32.0)))
                            .clicked()
                        {
                            let shell = self.cfg.default_shell.clone();
                            self.open_local_shell(&shell);
                        }
                        if ui
                            .add(egui::Button::new("Import sessions").min_size(egui::vec2(150.0, 32.0)))
                            .clicked()
                        {
                            self.toggle_panel("settings");
                        }
                    },
                );
                ui.add_space(24.0);
                let mut recent: Vec<Session> = self.store.all().to_vec();
                recent.sort_by(|a, b| b.last_used.cmp(&a.last_used));
                recent.truncate(6);
                if recent.is_empty() {
                    ui.label(
                        egui::RichText::new(
                            "No saved sessions yet — create one with ＋ New session, or import a MobaXterm .mxtsessions file from Settings.",
                        )
                        .color(theme::TEXT_FAINT)
                        .size(12.5),
                    );
                } else {
                    ui.label(
                        egui::RichText::new("SAVED SESSIONS")
                            .size(11.0)
                            .strong()
                            .color(theme::TEXT_FAINT),
                    );
                    ui.add_space(4.0);
                    ui.allocate_ui_with_layout(
                        egui::vec2(580.0, 0.0),
                        egui::Layout::top_down(egui::Align::Min),
                        |ui| {
                            for s in recent {
                                let (rect, resp) = ui.allocate_exact_size(
                                    egui::vec2(580.0, 42.0),
                                    egui::Sense::click(),
                                );
                                let resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);
                                let painter = ui.painter().clone();
                                let bg = if resp.hovered() { theme::BG_HOVER } else { theme::BG_PANEL };
                                painter.rect_filled(rect, 8.0, bg);
                                painter.rect_stroke(
                                    rect,
                                    8.0,
                                    egui::Stroke::new(1.0, theme::BORDER),
                                    egui::StrokeKind::Inside,
                                );
                                let (label, color) = theme::kind_badge(s.kind);
                                let badge = egui::Rect::from_min_size(
                                    egui::pos2(rect.left() + 12.0, rect.center().y - 9.0),
                                    egui::vec2(38.0, 18.0),
                                );
                                painter.rect_filled(
                                    badge,
                                    5.0,
                                    Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 46),
                                );
                                painter.text(
                                    badge.center(),
                                    egui::Align2::CENTER_CENTER,
                                    label,
                                    egui::FontId::new(9.5, egui::FontFamily::Monospace),
                                    color,
                                );
                                painter.text(
                                    egui::pos2(rect.left() + 60.0, rect.center().y),
                                    egui::Align2::LEFT_CENTER,
                                    truncate_chars(&s.name, 40),
                                    egui::FontId::proportional(13.5),
                                    theme::TEXT,
                                );
                                painter.text(
                                    egui::pos2(rect.right() - 16.0, rect.center().y),
                                    egui::Align2::RIGHT_CENTER,
                                    truncate_chars(&session_details(&s), 36),
                                    egui::FontId::proportional(11.5),
                                    theme::TEXT_DIM,
                                );
                                if resp.clicked() {
                                    self.open_session(s);
                                }
                            }
                        },
                    );
                }
                ui.add_space(20.0);
                ui.label(
                    egui::RichText::new(
                        "Tip: use the Quick connect box above —  ssh alice@10.0.0.5  ·  vnc 10.0.0.8  ·  rdp winbox  ·  serial COM3  ·  local",
                    )
                    .size(12.0)
                    .color(theme::TEXT_FAINT),
                );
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

fn draw_remote_pill(painter: &egui::Painter, frame: egui::Rect, text: &str) {
    let galley = painter.layout_no_wrap(
        text.to_owned(),
        egui::FontId::proportional(11.0),
        theme::TEXT_DIM,
    );
    let pos = egui::pos2(frame.left() + 12.0, frame.top() + 10.0);
    let bg = egui::Rect::from_min_size(
        pos - egui::vec2(6.0, 3.0),
        galley.size() + egui::vec2(12.0, 6.0),
    );
    painter.rect_filled(bg, 5.0, Color32::from_rgba_unmultiplied(11, 15, 21, 205));
    painter.galley(pos, galley, theme::TEXT_DIM);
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
    let avail = ui.available_size();
    if avail.x <= 1.0 || avail.y <= 1.0 {
        return;
    }
    let (frame_rect, _) = ui.allocate_exact_size(avail, egui::Sense::hover());
    let ready = vnc.width > 0 && vnc.height > 0;
    let surface_rect = if ready {
        let inner = frame_rect.shrink(8.0);
        let scale = (inner.width() / vnc.width as f32)
            .min(inner.height() / vnc.height as f32)
            .max(0.01);
        egui::Rect::from_center_size(
            inner.center(),
            egui::vec2(vnc.width as f32 * scale, vnc.height as f32 * scale),
        )
    } else {
        egui::Rect::NOTHING
    };
    let response = ui.interact(
        surface_rect,
        ui.scope_id().with("vnc-surface"),
        egui::Sense::click_and_drag(),
    );
    let painter = ui.painter_at(frame_rect);
    painter.rect_filled(frame_rect, 8.0, theme::BG_TERMINAL);
    let border = if response.has_focus() { theme::ACCENT } else { theme::BORDER };
    painter.rect_stroke(frame_rect, 8.0, egui::Stroke::new(1.0, border), egui::StrokeKind::Inside);
    if ready {
        if let Some(tex) = &vnc.texture {
            painter.image(
                tex.id(),
                surface_rect,
                egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
                egui::Color32::WHITE,
            );
        }
    } else {
        let galley = painter.layout_no_wrap(
            "Waiting for the first framebuffer update…".to_owned(),
            egui::FontId::proportional(13.0),
            theme::TEXT_DIM,
        );
        let pos = frame_rect.center() - galley.size() / 2.0;
        painter.galley(pos, galley, theme::TEXT_DIM);
    }
    let pill = if ready {
        format!(
            "VNC · {} · {}×{} · click to focus, mouse & keyboard forwarded",
            vnc.desktop_name, vnc.width, vnc.height
        )
    } else {
        format!("VNC · {} · connecting…", vnc.desktop_name)
    };
    draw_remote_pill(&painter, frame_rect, &pill);
    if response.clicked() || response.drag_started() {
        response.request_focus();
    }
    if let Some(pos) = response.interact_pointer_pos() {
        let rx = ((pos.x - surface_rect.min.x) / surface_rect.width().max(1.0)).clamp(0.0, 0.999);
        let ry = ((pos.y - surface_rect.min.y) / surface_rect.height().max(1.0)).clamp(0.0, 0.999);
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
    let avail = ui.available_size();
    if avail.x <= 1.0 || avail.y <= 1.0 {
        return;
    }
    let (frame_rect, _) = ui.allocate_exact_size(avail, egui::Sense::hover());
    let ready = rdp.width > 0 && rdp.height > 0;
    let surface_rect = if ready {
        let inner = frame_rect.shrink(8.0);
        let scale = (inner.width() / rdp.width as f32)
            .min(inner.height() / rdp.height as f32)
            .max(0.01);
        egui::Rect::from_center_size(
            inner.center(),
            egui::vec2(rdp.width as f32 * scale, rdp.height as f32 * scale),
        )
    } else {
        egui::Rect::NOTHING
    };
    let response = ui.interact(
        surface_rect,
        ui.scope_id().with("rdp-surface"),
        egui::Sense::click_and_drag(),
    );
    let painter = ui.painter_at(frame_rect);
    painter.rect_filled(frame_rect, 8.0, theme::BG_TERMINAL);
    let border = if response.has_focus() { theme::ACCENT } else { theme::BORDER };
    painter.rect_stroke(frame_rect, 8.0, egui::Stroke::new(1.0, border), egui::StrokeKind::Inside);
    if ready {
        if let Some(tex) = &rdp.texture {
            painter.image(
                tex.id(),
                surface_rect,
                egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
                egui::Color32::WHITE,
            );
        }
    } else {
        let galley = painter.layout_no_wrap(
            "Negotiating RDP session…".to_owned(),
            egui::FontId::proportional(13.0),
            theme::TEXT_DIM,
        );
        let pos = frame_rect.center() - galley.size() / 2.0;
        painter.galley(pos, galley, theme::TEXT_DIM);
    }
    let pill = if ready {
        format!(
            "RDP · in-process IronRDP · {}×{} · click to focus, mouse, wheel & keyboard forwarded",
            rdp.width, rdp.height
        )
    } else {
        "RDP · connecting…".to_string()
    };
    draw_remote_pill(&painter, frame_rect, &pill);
    if response.clicked() || response.drag_started() {
        response.request_focus();
    }
    if let Some(pos) = response.interact_pointer_pos() {
        let rx = ((pos.x - surface_rect.min.x) / surface_rect.width().max(1.0)).clamp(0.0, 0.999);
        let ry = ((pos.y - surface_rect.min.y) / surface_rect.height().max(1.0)).clamp(0.0, 0.999);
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
