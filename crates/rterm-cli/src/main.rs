use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use rterm_core::known_hosts::KnownHosts;
use rterm_core::session::{AuthMethod, Session, SessionStore, WorkspaceConfig};
use rterm_local::detect_x_server;
use rterm_ssh::{AuthCredentials, HostKeyPolicy as SshHostKeyPolicy, SshConnection, SshHandlerState};
use rterm_ssh::connection::parse_target;
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Parser)]
#[command(name = "rterm", version, about = "MobaXterm-compatible Rust remote workspace")]
struct Cli {
    /// Data directory (defaults to ./rterm-data or portable directory)
    #[arg(long, global = true)]
    data_dir: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// List saved sessions (no limit)
    List {
        #[arg(short, long)]
        query: Option<String>,
    },
    /// Add a bookmark
    Add {
        name: String,
        host: String,
        #[arg(short, long, default_value_t = 22)]
        port: u16,
        #[arg(short, long)]
        user: Option<String>,
        #[arg(long)]
        x11: bool,
    },
    /// Import MobaXterm `.mxtsessions` / `MobaXterm.ini` or OpenSSH config
    Import {
        #[arg(long)]
        mxtsessions: Option<PathBuf>,
        #[arg(long)]
        ssh_config: Option<PathBuf>,
        #[arg(long)]
        dry_run: bool,
    },
    /// Export sessions to MobaXterm `.mxtsessions`
    Export { output: PathBuf },
    /// Execute a command on a saved session or host[:port]
    Exec {
        target: String,
        command: String,
        #[arg(short, long)]
        user: Option<String>,
        #[arg(short, long)]
        password: Option<String>,
        #[arg(short = 'i', long)]
        key: Option<PathBuf>,
        #[arg(long)]
        insecure: bool,
    },
    /// Interactive SSH shell (line mode)
    Shell {
        target: String,
        #[arg(short, long)]
        user: Option<String>,
        #[arg(short, long)]
        password: Option<String>,
        #[arg(short = 'i', long)]
        key: Option<PathBuf>,
        #[arg(long)]
        x11: bool,
        #[arg(long)]
        insecure: bool,
    },
    /// Manage port forwarding tunnels
    Tunnel {
        target: String,
        #[arg(long)]
        local: Vec<String>,
        #[arg(long)]
        remote: Vec<String>,
        #[arg(long)]
        socks: Vec<u16>,
        #[arg(short, long)]
        user: Option<String>,
        #[arg(short, long)]
        password: Option<String>,
        #[arg(short = 'i', long)]
        key: Option<PathBuf>,
        #[arg(long, default_value_t = 60)]
        seconds: u64,
        #[arg(long)]
        insecure: bool,
    },
    /// SFTP file operations
    Sftp {
        #[command(subcommand)]
        action: SftpAction,
    },
    /// Saved macros (unlimited)
    Macro {
        #[command(subcommand)]
        action: MacroAction,
    },
    /// Show X11 / X server status, or start an installed X server
    X11 {
        /// Launch an installed X server (VcXsrv/Xming/Xvfb/xpra/XQuartz) if none is reachable
        #[arg(long)]
        start: bool,
        /// Preferred display such as :0 or :1
        #[arg(long)]
        display: Option<String>,
        /// Seconds to wait for the X server to accept connections
        #[arg(long, default_value_t = 10)]
        wait: u64,
    },
    /// Interactive Telnet client with IAC negotiation
    Telnet {
        /// Saved session name/host, or [user@]host[:port]
        target: String,
        #[arg(short, long)]
        user: Option<String>,
        #[arg(short, long)]
        password: Option<String>,
    },
    /// Serial console client (use --list to enumerate ports)
    Serial {
        /// Serial port (COM3, /dev/ttyUSB0) or saved session name
        port: Option<String>,
        #[arg(long)]
        list: bool,
        #[arg(long, default_value_t = 115200)]
        baud: u32,
        /// Framing such as 8N1, 7E2
        #[arg(long, default_value = "8N1")]
        framing: String,
        /// Flow control: none, xonxoff or rtscts
        #[arg(long, default_value = "none")]
        flow: String,
    },
    /// VNC (RFB 3.8) client: handshake and capture a framebuffer screenshot
    Vnc {
        /// Saved session name/host, or host[:port]
        target: String,
        /// Username for VeNCrypt X509Plain authentication
        #[arg(short, long)]
        user: Option<String>,
        #[arg(short, long)]
        password: Option<String>,
        /// Write the captured framebuffer as a PPM (P6) image
        #[arg(long)]
        screenshot: Option<PathBuf>,
        #[arg(long, default_value_t = 10)]
        timeout: u64,
    },
    /// Launch an RDP session using FreeRDP or Windows mstsc
    Rdp {
        /// Saved session name/host, or host[:port]
        target: String,
        #[arg(short, long)]
        user: Option<String>,
        #[arg(short, long)]
        password: Option<String>,
        #[arg(long)]
        domain: Option<String>,
        #[arg(long, default_value_t = 1280)]
        width: u16,
        #[arg(long, default_value_t = 800)]
        height: u16,
        /// Print the external command instead of launching it
        #[arg(long)]
        print_command: bool,
        /// Connect with the built-in IronRDP protocol stack instead of an external client
        #[arg(long)]
        in_process: bool,
        /// Save the first in-process RDP framebuffer as a PPM (P6) image
        #[arg(long)]
        screenshot: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum SftpAction {
    Ls {
        target: String,
        #[arg(default_value = ".")]
        path: String,
        #[arg(short, long)]
        user: Option<String>,
        #[arg(short, long)]
        password: Option<String>,
        #[arg(short = 'i', long)]
        key: Option<PathBuf>,
        #[arg(long)]
        insecure: bool,
    },
    Get {
        target: String,
        remote: String,
        local: PathBuf,
        #[arg(short, long)]
        user: Option<String>,
        #[arg(short, long)]
        password: Option<String>,
        #[arg(short = 'i', long)]
        key: Option<PathBuf>,
        #[arg(long)]
        insecure: bool,
    },
    Put {
        target: String,
        local: PathBuf,
        remote: String,
        #[arg(short, long)]
        user: Option<String>,
        #[arg(short, long)]
        password: Option<String>,
        #[arg(short = 'i', long)]
        key: Option<PathBuf>,
        #[arg(long)]
        insecure: bool,
    },
}

#[derive(Subcommand)]
enum MacroAction {
    List,
    Add { name: String, command: String },
}

fn config(data_dir: Option<PathBuf>) -> Result<WorkspaceConfig> {
    let portable_marker = std::env::current_exe()?
        .parent()
        .map(|p| p.join("rterm.portable"));
    let dir = data_dir
        .or_else(|| {
            if portable_marker.as_ref().is_some_and(|p| p.exists()) {
                std::env::current_exe().ok().and_then(|e| e.parent().map(|p| p.join("data")))
            } else {
                None
            }
        })
        .unwrap_or_else(|| {
            let home = std::env::var_os("USERPROFILE")
                .or_else(|| std::env::var_os("HOME"))
                .unwrap_or_else(|| ".".into());
            PathBuf::from(home).join(".rterm")
        });
    Ok(WorkspaceConfig::new(dir))
}

fn policy(config: &WorkspaceConfig, insecure: bool) -> Result<SshHostKeyPolicy> {
    if insecure {
        return Ok(SshHostKeyPolicy::TrustOnce);
    }
    let kh = KnownHosts::open(config.known_hosts_path())?;
    Ok(SshHostKeyPolicy::KnownHosts(kh))
}

fn creds_from(
    username: Option<String>,
    password: Option<String>,
    key: Option<PathBuf>,
    session: Option<&Session>,
) -> AuthCredentials {
    let mut creds = AuthCredentials {
        username: username
            .or_else(|| session.map(|s| s.username.clone()))
            .unwrap_or_else(|| "root".into()),
        password,
        key_path: key,
        use_agent: true,
        keyboard_interactive: true,
        ..Default::default()
    };
    if let Some(s) = session {
        match &s.auth {
            AuthMethod::PublicKey { key_path, .. } if creds.key_path.is_none() => {
                creds.key_path = Some(key_path.clone());
            }
            AuthMethod::Password { password: Some(p) } if creds.password.is_none() => {
                creds.password = Some(p.clone());
            }
            _ => {}
        }
    }
    creds
}

fn resolve_target(
    target: &str,
    store: &SessionStore,
) -> Result<(String, u16, AuthCredentials, bool, Option<String>)> {
    if let Some(s) = store.all().iter().find(|s| {
        s.name.eq_ignore_ascii_case(target)
            || s.display_label().eq_ignore_ascii_case(target)
            || s.id == target
    }) {
        return Ok((
            s.host.clone(),
            s.port,
            creds_from(None, None, None, Some(s)),
            s.x11_forwarding,
            s.initial_command.clone(),
        ));
    }
    let (host, user, password, port) = parse_target(target)?;
    Ok((
        host,
        port,
        creds_from(Some(user), password, None, None),
        false,
        None,
    ))
}

async fn connect_target(
    cfg: &WorkspaceConfig,
    store: &SessionStore,
    target: &str,
    cli_user: Option<String>,
    cli_password: Option<String>,
    cli_key: Option<PathBuf>,
    insecure: bool,
    x11: bool,
) -> Result<Arc<SshConnection>> {
    let (host, port, mut creds, session_x11, _) = resolve_target(target, store)?;
    if let Some(u) = cli_user {
        creds.username = u;
    }
    if cli_password.is_some() {
        creds.password = cli_password;
    }
    if cli_key.is_some() {
        creds.key_path = cli_key;
    }
    let session = store.all().iter().find(|s| s.host == host && s.port == port);
    let state = Arc::new(SshHandlerState {
        x11_display: if x11 || session_x11 {
            detect_x_server().map(|s| s.display)
        } else {
            None
        },
        x11_cookie: if x11 || session_x11 {
            detect_x_server().and_then(|s| s.cookie)
        } else {
            None
        },
        agent_socket: rterm_ssh::handler::default_agent_socket(),
        ..Default::default()
    });
    let conn = rterm_ssh::connect(
        &host,
        port,
        &creds,
        policy(cfg, insecure)?,
        state,
        session.map(|s| s.keepalive_secs).unwrap_or(15),
    )
    .await?;
    Ok(Arc::new(conn))
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .init();
    let cli = Cli::parse();
    let cfg = config(cli.data_dir)?;
    let mut store = SessionStore::load(cfg.sessions_path())?;

    match cli.command {
        Commands::List { query } => {
            let sessions = match &query {
                Some(q) => store.search(q),
                None => store.all().iter().collect(),
            };
            if sessions.is_empty() {
                println!("No sessions. Import with: rterm import --mxtsessions <file>");
            }
            for s in sessions {
                println!(
                    "{:<24} {:<12} {:<28} {:<10} x11={}",
                    s.name,
                    s.kind.as_moba_type(),
                    s.display_label(),
                    s.folder,
                    s.x11_forwarding
                );
            }
        }
        Commands::Add { name, host, port, user, x11 } => {
            let mut s = Session::new(name, rterm_core::SessionKind::Ssh);
            s.host = host;
            s.port = port;
            s.username = user.unwrap_or_default();
            s.x11_forwarding = x11;
            let label = s.display_label();
            store.insert(s)?;
            println!("Added {label} (total sessions: {})", store.len());
        }
        Commands::Import { mxtsessions, ssh_config, dry_run } => {
            let mut imported = Vec::new();
            if let Some(path) = mxtsessions {
                let found = rterm_core::moba::import_mxtsessions(&path)?;
                println!("{}: {} bookmarks", path.display(), found.len());
                imported.extend(found);
            }
            if let Some(path) = ssh_config {
                let found = rterm_core::ssh_config::import_ssh_config(&path)?;
                println!("{}: {} hosts", path.display(), found.len());
                imported.extend(found);
            }
            if imported.is_empty() {
                bail!("specify --mxtsessions or --ssh-config");
            }
            if dry_run {
                for s in &imported {
                    println!("  [{}] {} -> {}@{}:{}", s.folder, s.name, s.username, s.host, s.port);
                }
            } else {
                for s in imported {
                    store.insert(s)?;
                }
                println!("Imported; total sessions: {}", store.len());
            }
        }
        Commands::Export { output } => {
            let text = rterm_core::moba::export_mxtsessions(store.all());
            std::fs::write(&output, text)?;
            println!("Exported {} sessions to {}", store.len(), output.display());
        }
        Commands::Exec { target, command, user, password, key, insecure } => {
            let conn = connect_target(&cfg, &store, &target, user, password, key, insecure, false).await?;
            let out = conn.exec(&command).await?;
            print!("{}", out.stdout_text());
            if !out.stderr.is_empty() {
                eprint!("{}", out.stderr_text());
            }
            let _ = conn.disconnect().await;
            if out.exit_code != 0 {
                std::process::exit(out.exit_code as i32);
            }
        }
        Commands::Shell { target, user, password, key, x11, insecure } => {
            let conn = connect_target(&cfg, &store, &target, user, password, key, insecure, x11).await?;
            let term = rterm_ssh::ShellOptions {
                x11,
                x11_display: detect_x_server().map(|s| s.display),
                x11_cookie: detect_x_server().and_then(|s| s.cookie),
                ..Default::default()
            };
            let mut shell = conn.open_shell(&term).await?;
            let mut screen = rterm_terminal::Screen::new(term.cols as usize, term.rows as usize, cfg.scrollback_lines);
            use tokio::io::{AsyncBufReadExt, BufReader};
            let mut lines = BufReader::new(tokio::io::stdin()).lines();
            loop {
                tokio::select! {
                    chunk = shell.output.recv() => {
                        let Some(chunk) = chunk else { break };
                        if chunk.is_empty() { break; }
                        screen.feed(&chunk);
                        print!("{}", String::from_utf8_lossy(&chunk));
                        use std::io::Write;
                        std::io::stdout().flush()?;
                    }
                    line = lines.next_line() => {
                        match line {
                            Ok(Some(line)) => {
                                if shell.write(format!("{line}\r").as_bytes()).await.is_err() { break; }
                            }
                            _ => break,
                        }
                    }
                }
            }
            let _ = conn.disconnect().await;
        }
        Commands::Tunnel { target, local, remote, socks, user, password, key, seconds, insecure } => {
            let conn = connect_target(&cfg, &store, &target, user, password, key, insecure, false).await?;
            let mut handles = Vec::new();
            for spec in local {
                let (listen, host, port) = parse_local_spec(&spec)?;
                handles.push(rterm_ssh::start_local(conn.clone(), listen, host.clone(), port).await?);
                println!("-L {listen} -> {host}:{port}");
            }
            for spec in remote {
                let (host, listen_port, target_host, target_port) = parse_remote_spec(&spec)?;
                handles.push(
                    rterm_ssh::start_remote(conn.clone(), &host, listen_port, &target_host, target_port).await?,
                );
                println!("-R {host}:{listen_port} -> {target_host}:{target_port}");
            }
            for port in socks {
                let listen = format!("127.0.0.1:{port}").parse()?;
                handles.push(rterm_ssh::start_socks5(conn.clone(), listen).await?);
                println!("-D {listen} (SOCKS5)");
            }
            if handles.is_empty() {
                bail!("specify at least one of --local, --remote, --socks");
            }
            println!("Tunnels active for {seconds}s (Ctrl+C to stop)...");
            tokio::time::sleep(std::time::Duration::from_secs(seconds)).await;
            drop(handles);
            let _ = conn.disconnect().await;
        }
        Commands::Sftp { action } => match action {
            SftpAction::Ls { target, path, user, password, key, insecure } => {
                let conn = connect_target(&cfg, &store, &target, user, password, key, insecure, false).await?;
                let client = rterm_sftp::SftpClient::new(conn.open_sftp().await?).await?;
                let dir = client.realpath(&path).await?;
                println!("Directory: {dir}");
                for e in client.list_dir(&dir).await? {
                    let kind = if e.is_dir() { "d" } else { "-" };
                    println!("{kind} {:>12} {}", e.size.unwrap_or(0), e.name);
                }
                let _ = conn.disconnect().await;
            }
            SftpAction::Get { target, remote, local, user, password, key, insecure } => {
                let conn = connect_target(&cfg, &store, &target, user, password, key, insecure, false).await?;
                let client = rterm_sftp::SftpClient::new(conn.open_sftp().await?).await?;
                client.download(&remote, &local, None).await?;
                println!("Downloaded {remote} -> {}", local.display());
                let _ = conn.disconnect().await;
            }
            SftpAction::Put { target, local, remote, user, password, key, insecure } => {
                let conn = connect_target(&cfg, &store, &target, user, password, key, insecure, false).await?;
                let client = rterm_sftp::SftpClient::new(conn.open_sftp().await?).await?;
                client.upload(&local, &remote, None).await?;
                println!("Uploaded {} -> {remote}", local.display());
                let _ = conn.disconnect().await;
            }
        },
        Commands::Macro { action } => {
            let text = std::fs::read_to_string(cfg.config_path()).unwrap_or_default();
            let mut cfg_data: WorkspaceConfig = if text.is_empty() {
                cfg.clone()
            } else {
                toml::from_str(&text).context("parsing config")?
            };
            match action {
                MacroAction::List => {
                    for m in &cfg_data.macros {
                        println!("{}: {}", m.name, m.command);
                    }
                }
                MacroAction::Add { name, command } => {
                    cfg_data.macros.push(rterm_core::MacroCommand {
                        id: rterm_core::session::uuid_short(),
                        name,
                        command,
                        target_session_ids: Vec::new(),
                        confirm: false,
                    });
                    std::fs::write(cfg.config_path(), toml::to_string_pretty(&cfg_data)?)?;
                    println!("Saved macro (total: {})", cfg_data.macros.len());
                }
            }
        }
        Commands::X11 { start, display, wait } => {
            if start {
                let server = rterm_local::ensure_x_server(
                    display.as_deref(),
                    std::time::Duration::from_secs(wait),
                )?;
                println!(
                    "X server {} started: DISPLAY={} pid={:?} managed={}",
                    server.name, server.display, server.pid(), server.managed
                );
                if let Some((name, cookie)) = &server.cookie {
                    println!("{name}={cookie}");
                }
                if let Some(file) = &server.auth_file {
                    println!("XAUTHORITY={}", file.display());
                }
            } else {
                match detect_x_server() {
                    Some(info) => println!("X server: {} DISPLAY={}", info.name, info.display),
                    None => println!(
                        "No X server detected. Install VcXsrv/Xpra, start one with `rterm x11 --start`, or enable X410."
                    ),
                }
            }
        }
        Commands::Telnet { target, user, password } => {
            let (host, port, sess, sess_user, sess_pw) = resolve_proto_target(&target, 23, &store, true);
            let user = user.or(sess_user).unwrap_or_default();
            let password = password.or(sess_pw);
            let _ = (sess.as_ref().map(|s| s.name.clone()), &user, &password);
            let term = sess.as_ref().map(|s| s.term.clone()).unwrap_or_else(|| "xterm-256color".into());
            println!("Telnet {host}:{port} (Ctrl+C to exit)");
            let session = tokio::task::spawn_blocking(move || {
                rterm_proto::telnet::connect(&host, port, &term, 120, 32, std::time::Duration::from_secs(15))
            })
            .await??;
            let rterm_proto::telnet::TelnetSession { output, input } = session;
            interactive_loop(output, input).await;
        }
        Commands::Serial { port, list, baud, framing, flow } => {
            if list || port.is_none() {
                let ports = rterm_proto::serial::list_ports()?;
                if ports.is_empty() {
                    println!("No serial ports found.");
                }
                for p in ports {
                    println!("{p}");
                }
                if port.is_none() {
                    return Ok(());
                }
            }
            let port = port.unwrap();
            let mut scfg = rterm_proto::serial::SerialConfig { port: port.clone(), baud, ..Default::default() };
            scfg.parse_framing(&framing)?;
            scfg.parse_flow(&flow)?;
            println!(
                "Serial {port} {baud} {framing} flow={flow} (Ctrl+C to exit)"
            );
            let session = tokio::task::spawn_blocking(move || rterm_proto::serial::open_async(&scfg)).await??;
            let rterm_proto::serial::SerialSession { output, input } = session;
            interactive_loop(output, input).await;
        }
        Commands::Vnc { target, user, password, screenshot, timeout } => {
            let (host, port, sess, sess_user, sess_pw) = resolve_proto_target(&target, 5900, &store, true);
            let username = user.or(sess_user);
            let password = password.or(sess_pw);
            let host_for_task = host.clone();
            let shot = tokio::task::spawn_blocking(move || {
                rterm_proto::vnc::capture_screenshot(
                    &host_for_task,
                    port,
                    username.as_deref(),
                    password.as_deref(),
                    std::time::Duration::from_secs(timeout),
                )
            })
            .await??;
            let sec = match shot.info.security {
                rterm_proto::vnc::SEC_VNC_AUTH => "vnc-auth",
                rterm_proto::vnc::SEC_VENCRYPT => "vencrypt-tls",
                _ => "none",
            };
            println!(
                "VNC {}:{port} desktop=\"{}\" {}x{} security={sec}",
                host, shot.info.name, shot.info.width, shot.info.height
            );
            if let Some(path) = screenshot {
                std::fs::write(&path, shot.framebuffer.to_ppm())?;
                println!("Saved {}x{} framebuffer to {}", shot.framebuffer.width, shot.framebuffer.height, path.display());
            } else {
                println!("Captured {}x{} framebuffer (pass --screenshot out.ppm to save)", shot.info.width, shot.info.height);
            }
            let _ = sess;
        }
        Commands::Rdp { target, user, password, domain, width, height, print_command, in_process, screenshot } => {
            let (host, port, sess, sess_user, sess_pw) = resolve_proto_target(&target, 3389, &store, true);
            let username = user.or(sess_user).unwrap_or_default();
            let domain = domain.unwrap_or_default();
            let password = password.or(sess_pw);
            let _ = sess;
            if in_process {
                let cfg = rterm_proto::rdp_inproc::RdpInprocConfig {
                    host: host.clone(),
                    port,
                    username: username.clone(),
                    domain,
                    password: password.clone().unwrap_or_default(),
                    width,
                    height,
                    timeout: std::time::Duration::from_secs(20),
                };
                let mut session = rterm_proto::rdp_inproc::spawn(cfg)?;
                let mut fb = rterm_proto::vnc::FrameBuffer::new(width, height);
                let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
                loop {
                    let ev = match tokio::time::timeout_at(deadline, session.events.recv()).await {
                        Ok(Some(ev)) => ev,
                        Ok(None) => bail!("RDP in-process session ended unexpectedly"),
                        Err(_) => bail!("RDP in-process session timed out waiting for {host}:{port}"),
                    };
                    match ev {
                        rterm_proto::rdp_inproc::RdpEvent::Connected { width, height } => {
                            println!("RDP in-process connected to {host}:{port} as {username} ({width}x{height})");
                            if screenshot.is_none() {
                                break;
                            }
                        }
                        rterm_proto::rdp_inproc::RdpEvent::Resize { width, height } => {
                            fb = rterm_proto::vnc::FrameBuffer::new(width, height);
                        }
                        rterm_proto::rdp_inproc::RdpEvent::Update { x, y, w, h, rgba } => {
                            fb.apply_rgba(x, y, w, h, &rgba)?;
                            if let Some(path) = &screenshot {
                                std::fs::write(path, fb.to_ppm())?;
                                println!(
                                    "Saved in-process RDP {}x{} framebuffer to {}",
                                    fb.width,
                                    fb.height,
                                    path.display()
                                );
                                break;
                            }
                        }
                        rterm_proto::rdp_inproc::RdpEvent::Closed(msg) => {
                            bail!("RDP in-process session closed: {msg}");
                        }
                    }
                }
                drop(session.input);
                return Ok(());
            }
            let cfg = rterm_proto::rdp::RdpConfig {
                host,
                port,
                username,
                domain,
                password,
                width,
                height,
            };
            if print_command {
                println!("{}", rterm_proto::rdp::describe_launch(&cfg)?);
            } else {
                let launch = rterm_proto::rdp::launch(&cfg)?;
                println!("Launched {} (pid {}) {:?}", launch.program, launch.child.id(), launch.args);
            }
        }
    }
    Ok(())
}

/// Resolve a protocol target: either a saved session (by name/id) or [user@]host[:port].
/// Returns (host, port, session, session_username, session_password).
fn resolve_proto_target(
    target: &str,
    default_port: u16,
    store: &SessionStore,
    want_user: bool,
) -> (String, u16, Option<Session>, Option<String>, Option<String>) {
    if let Some(s) = store.all().iter().find(|s| {
        s.name.eq_ignore_ascii_case(target) || s.id == target || s.display_label().eq_ignore_ascii_case(target)
    }) {
        let user = if want_user && !s.username.is_empty() { Some(s.username.clone()) } else { None };
        let pw = match &s.auth {
            AuthMethod::Password { password } => password.clone(),
            _ => None,
        };
        let port = if s.port == 0 { default_port } else { s.port };
        let host = if s.host.is_empty() { s.name.clone() } else { s.host.clone() };
        return (host, port, Some(s.clone()), user, pw);
    }
    let (user_part, rest) = match target.rsplit_once('@') {
        Some((u, r)) => (Some(u.to_string()), r),
        None => (None, target),
    };
    let (host, port) = if let Some((h, p)) = rest.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            (h.to_string(), port)
        } else {
            (rest.to_string(), default_port)
        }
    } else {
        (rest.to_string(), default_port)
    };
    (host, port, None, user_part.filter(|_| want_user), None)
}

async fn interactive_loop(
    mut output: tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
    input: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
) {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    loop {
        tokio::select! {
            chunk = output.recv() => {
                let Some(chunk) = chunk else { break };
                if chunk.is_empty() { break; }
                let mut stdout = tokio::io::stdout();
                if stdout.write_all(&chunk).await.is_err() { break; }
                if stdout.flush().await.is_err() { break; }
            }
            line = lines.next_line() => {
                match line {
                    Ok(Some(line)) => {
                        if input.send(format!("{line}\r\n").into_bytes()).is_err() { break; }
                    }
                    _ => break,
                }
            }
        }
    }
}

fn parse_local_spec(spec: &str) -> Result<(std::net::SocketAddr, String, u16)> {
    // [listen_host:]listen_port:target_host:target_port
    let parts: Vec<&str> = spec.split(':').collect();
    match parts.as_slice() {
        [port, thost, tport] => Ok((
            format!("127.0.0.1:{port}").parse()?,
            thost.to_string(),
            tport.parse()?,
        )),
        [lhost, port, thost, tport] => Ok((
            format!("{lhost}:{port}").parse()?,
            thost.to_string(),
            tport.parse()?,
        )),
        _ => bail!("invalid -L spec '{spec}', expected [listen_host:]port:target_host:target_port"),
    }
}

fn parse_remote_spec(spec: &str) -> Result<(String, u16, String, u16)> {
    let parts: Vec<&str> = spec.split(':').collect();
    match parts.as_slice() {
        [lport, thost, tport] => Ok(("127.0.0.1".into(), lport.parse()?, thost.to_string(), tport.parse()?)),
        [lhost, lport, thost, tport] => Ok((lhost.to_string(), lport.parse()?, thost.to_string(), tport.parse()?)),
        _ => bail!("invalid -R spec '{spec}', expected [listen_host:]port:target_host:target_port"),
    }
}

