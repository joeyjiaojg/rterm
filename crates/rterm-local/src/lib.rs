//! Local shell (Windows ConPTY / Unix PTY), X11 server discovery and auth cookie,
//! and built-in Unix-toolbox detection (WSL, Git Bash, MSYS2, Cygwin).

use anyhow::{Context, Result};
use portable_pty::{CommandBuilder, MasterPty, NativePtySystem, PtySize, PtySystem};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::mpsc;

pub struct LocalShell {
    master: Box<dyn MasterPty + Send>,
    child: Arc<std::sync::Mutex<Box<dyn portable_pty::Child + Send + Sync>>>,
    writer: Arc<std::sync::Mutex<Box<dyn Write + Send>>>,
    pub output: mpsc::UnboundedReceiver<Vec<u8>>,
}

impl LocalShell {
    pub fn spawn(shell: &str, cols: u16, rows: u16, cwd: Option<&Path>) -> Result<Self> {
        let pty_system = NativePtySystem::default();
        let pair = pty_system.openpty(PtySize {
            rows,
            cols,
            pixel_width: 0,
            pixel_height: 0,
        })?;
        let mut cmd = CommandBuilder::new(shell);
        if let Some(dir) = cwd {
            cmd.cwd(dir);
        }
        #[cfg(windows)]
        {
            cmd.env("TERM", "xterm-256color");
        }
        let child = pair.slave.spawn_command(cmd)?;
        drop(pair.slave);

        let mut reader = pair.master.try_clone_reader()?;
        let writer = pair.master.take_writer()?;
        let (tx, rx) = mpsc::unbounded_channel();
        std::thread::spawn(move || {
            let mut buf = [0u8; 8192];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if tx.send(buf[..n].to_vec()).is_err() {
                            break;
                        }
                    }
                }
            }
        });
        Ok(Self {
            master: pair.master,
            child: Arc::new(std::sync::Mutex::new(child)),
            writer: Arc::new(std::sync::Mutex::new(writer)),
            output: rx,
        })
    }

    pub fn write(&self, data: &[u8]) -> Result<()> {
        let mut w = self.writer.lock().unwrap();
        w.write_all(data)?;
        w.flush()?;
        Ok(())
    }

    pub fn resize(&self, cols: u16, rows: u16) -> Result<()> {
        self.master.resize(PtySize {
            rows,
            cols,
            pixel_width: 0,
            pixel_height: 0,
        })?;
        Ok(())
    }

    pub fn try_wait(&self) -> Result<Option<u32>> {
        let status = self.child.lock().unwrap().try_wait()?;
        Ok(status.map(|s| s.exit_code()))
    }

    pub fn kill(&self) -> Result<()> {
        let _ = self.child.lock().unwrap().kill();
        Ok(())
    }

    /// Spawn a local shell with async output/input channels (for GUI integration).
    pub fn spawn_async(
        shell: &str,
        cols: u16,
        rows: u16,
        cwd: Option<&Path>,
    ) -> Result<(mpsc::UnboundedReceiver<Vec<u8>>, mpsc::UnboundedSender<Vec<u8>>)> {
        let mut local = Self::spawn(shell, cols, rows, cwd)?;
        let (dummy_tx, dummy_rx) = mpsc::unbounded_channel();
        let mut out_rx = std::mem::replace(&mut local.output, dummy_rx);
        drop(dummy_tx);
        let (gui_tx, gui_rx) = mpsc::unbounded_channel();
        std::thread::spawn(move || {
            while let Some(chunk) = out_rx.blocking_recv() {
                if gui_tx.send(chunk).is_err() {
                    break;
                }
            }
        });
        let (input_tx, mut input_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let writer = local.writer.clone();
        std::thread::spawn(move || {
            while let Some(data) = input_rx.blocking_recv() {
                let mut w = writer.lock().unwrap();
                if w.write_all(&data).is_err() || w.flush().is_err() {
                    break;
                }
            }
            let _ = local.kill();
        });
        Ok((gui_rx, input_tx))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XServerInfo {
    pub name: String,
    pub display: String,
    pub cookie: Option<(String, String)>,
}

/// Detect a running or installed Windows X server (VcXsrv / Xming / X410 / Xpra).
pub fn detect_x_server() -> Option<XServerInfo> {
    if let Ok(display) = std::env::var("DISPLAY") {
        if !display.is_empty() {
            return Some(XServerInfo {
                name: "existing DISPLAY".into(),
                display,
                cookie: read_xauthority_cookie(),
            });
        }
    }
    #[cfg(windows)]
    {
        let candidates = [
            ("VcXsrv", r"C:\Program Files\VcXsrv\vcxsrv.exe"),
            ("Xming", r"C:\Program Files (x86)\Xming\Xming.exe"),
            ("Xpra", r"C:\Program Files\Xpra\bin\xpra.exe"),
        ];
        for (name, path) in candidates {
            if Path::new(path).exists() {
                let cookie = read_xauthority_cookie();
                return Some(XServerInfo {
                    name: name.into(),
                    display: ":0".into(),
                    cookie,
                });
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        if Path::new("/Applications/XQuartz.app").exists() {
            return Some(XServerInfo {
                name: "XQuartz".into(),
                display: ":0".into(),
                cookie: read_xauthority_cookie(),
            });
        }
    }
    None
}

/// Parse the first MIT-MAGIC-COOKIE-1 entry from raw `.Xauthority` bytes.
pub fn parse_xauthority(data: &[u8]) -> Option<(String, String)> {
    let mut pos = 0usize;
    let take_u16 = |p: &mut usize| -> Option<u16> {
        if *p + 2 > data.len() {
            return None;
        }
        let v = u16::from_be_bytes([data[*p], data[*p + 1]]);
        *p += 2;
        Some(v)
    };
    let take_vec = |p: &mut usize| -> Option<Vec<u8>> {
        let n = take_u16(p)? as usize;
        if *p + n > data.len() {
            return None;
        }
        let v = data[*p..*p + n].to_vec();
        *p += n;
        Some(v)
    };
    while pos < data.len() {
        let _family = take_u16(&mut pos)?;
        let _addr = take_vec(&mut pos)?;
        let _number = take_vec(&mut pos)?;
        let name = String::from_utf8_lossy(&take_vec(&mut pos)?).into_owned();
        let cookie = take_vec(&mut pos)?;
        if name == "MIT-MAGIC-COOKIE-1" {
            return Some((name, hex_encode(&cookie)));
        }
    }
    None
}

/// Read the first MIT-MAGIC-COOKIE-1 entry from `~/.Xauthority`.
pub fn read_xauthority_cookie() -> Option<(String, String)> {
    let home = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME"))?;
    let path = PathBuf::from(home).join(".Xauthority");
    let data = std::fs::read(path).ok()?;
    parse_xauthority(&data)
}

/// Encode a single MIT-MAGIC-COOKIE-1 entry in `.Xauthority` binary format.
pub fn encode_xauthority(display_number: &str, cookie_hex: &str) -> Vec<u8> {
    let host = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "localhost".into());
    let cookie = hex_decode(cookie_hex).unwrap_or_default();
    let mut out = Vec::new();
    // FamilyLocal = 256
    out.extend_from_slice(&256u16.to_be_bytes());
    for field in [host.as_bytes(), display_number.as_bytes(), b"MIT-MAGIC-COOKIE-1", cookie.as_slice()] {
        out.extend_from_slice(&(field.len() as u16).to_be_bytes());
        out.extend_from_slice(field);
    }
    out
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = (bytes[i] as char).to_digit(16)?;
        let lo = (bytes[i + 1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

/// Generate a fresh 16-byte MIT-MAGIC-COOKIE-1 value as 32 hex characters.
pub fn generate_cookie_hex() -> String {
    use std::hash::{BuildHasher, Hasher};
    let mut bytes = [0u8; 16];
    for chunk in bytes.chunks_mut(8) {
        let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        hasher.write_u128(nanos);
        hasher.write_u32(std::process::id());
        let v = hasher.finish();
        chunk.copy_from_slice(&v.to_be_bytes());
    }
    hex_encode(&bytes)
}

/// Extract the display number from forms like `:0`, `:10`, `localhost:10.0`.
pub fn display_number(display: &str) -> Option<u32> {
    let rest = display.rsplit_once(':').map(|(_, r)| r).unwrap_or(display);
    let head = rest.split('.').next()?;
    head.parse::<u32>().ok()
}

/// TCP port an X server listens on for `display` (6000 + display number).
pub fn display_to_port(display: &str) -> Option<u16> {
    display_number(display).and_then(|n| 6000u16.checked_add(n as u16))
}

fn port_is_open(port: u16) -> bool {
    std::net::TcpStream::connect_timeout(
        &std::net::SocketAddr::from(([127, 0, 0, 1], port)),
        std::time::Duration::from_millis(150),
    )
    .is_ok()
}

/// Pick the first display number in 0..=99 whose TCP port is free.
pub fn pick_free_display() -> u32 {
    (0..100)
        .find(|n| !port_is_open(6000 + *n as u16))
        .unwrap_or(99)
}

#[derive(Debug)]
#[allow(dead_code)]
enum XServerBinary {
    VcXsrv(PathBuf),
    Xming(PathBuf),
    Xvfb(PathBuf),
    Xpra(PathBuf),
    XQuartz,
}

fn find_x_server_binary() -> Option<XServerBinary> {
    #[cfg(windows)]
    {
        for (name, path) in [
            (0, r"C:/Program Files/VcXsrv/vcxsrv.exe"),
            (0, r"C:/Program Files (x86)/VcXsrv/vcxsrv.exe"),
            (1, r"C:/Program Files/Xming/Xming.exe"),
            (1, r"C:/Program Files (x86)/Xming/Xming.exe"),
        ] {
            if Path::new(path).is_file() {
                return Some(if name == 0 {
                    XServerBinary::VcXsrv(PathBuf::from(path))
                } else {
                    XServerBinary::Xming(PathBuf::from(path))
                });
            }
        }
        if let Some(p) = which("vcxsrv.exe") {
            return Some(XServerBinary::VcXsrv(p));
        }
        if let Some(p) = which("Xming.exe") {
            return Some(XServerBinary::Xming(p));
        }
        if let Some(p) = which("Xvfb.exe") {
            return Some(XServerBinary::Xvfb(p));
        }
        if let Some(p) = which("xpra.exe") {
            return Some(XServerBinary::Xpra(p));
        }
    }
    #[cfg(target_os = "macos")]
    {
        if Path::new("/Applications/XQuartz.app").exists() {
            return Some(XServerBinary::XQuartz);
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(p) = which("Xvfb") {
            return Some(XServerBinary::Xvfb(p));
        }
        if let Some(p) = which("Xephyr") {
            return Some(XServerBinary::Xvfb(p));
        }
        if let Some(p) = which("Xvnc") {
            return Some(XServerBinary::Xvfb(p));
        }
        if let Some(p) = which("xpra") {
            return Some(XServerBinary::Xpra(p));
        }
    }
    None
}

/// A running X server, either pre-existing (`managed == false`) or launched by us.
#[derive(Debug)]
pub struct StartedXServer {
    pub name: String,
    pub display: String,
    pub cookie: Option<(String, String)>,
    pub auth_file: Option<PathBuf>,
    pub managed: bool,
    child: Option<std::process::Child>,
}

impl StartedXServer {
    pub fn pid(&self) -> Option<u32> {
        self.child.as_ref().map(|c| c.id())
    }

    pub fn is_running(&mut self) -> bool {
        match &mut self.child {
            Some(child) => matches!(child.try_wait(), Ok(None)),
            None => true,
        }
    }

    pub fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// If an X server is already reachable (DISPLAY env or a listening :N port),
/// return it. Otherwise locate an installed server binary, generate a fresh
/// MIT-MAGIC-COOKIE-1, launch the server and wait until its TCP port accepts
/// connections.
pub fn ensure_x_server(preferred_display: Option<&str>, wait: std::time::Duration) -> Result<StartedXServer> {
    if let Ok(display) = std::env::var("DISPLAY") {
        if !display.is_empty() {
            if let Some(port) = display_to_port(&display) {
                if port_is_open(port) {
                    return Ok(StartedXServer {
                        name: "existing DISPLAY".into(),
                        display,
                        cookie: read_xauthority_cookie(),
                        auth_file: None,
                        managed: false,
                        child: None,
                    });
                }
            }
        }
    }
    let display_num = preferred_display
        .and_then(display_number)
        .unwrap_or_else(pick_free_display);
    let display = format!(":{display_num}");
    let port = 6000 + display_num as u16;
    let binary = find_x_server_binary().context(
        "no X server installed (looked for VcXsrv, Xming, Xvfb, xpra, XQuartz). Install VcXsrv or use the Windows Store X410",
    )?;

    let cookie_hex = generate_cookie_hex();
    let auth_file = std::env::temp_dir().join(format!("rterm-xauthority-{}-{display_num}", std::process::id()));
    std::fs::create_dir_all(auth_file.parent().unwrap_or(Path::new("."))).ok();

    let (name, mut cmd) = match &binary {
        XServerBinary::VcXsrv(p) => {
            std::fs::write(&auth_file, encode_xauthority(&display_num.to_string(), &cookie_hex))?;
            let mut c = std::process::Command::new(p);
            c.args([
                &display,
                "-multiwindow",
                "-clipboard",
                "-wgl",
                "-auth",
                auth_file.to_str().unwrap_or(""),
            ]);
            ("VcXsrv".to_string(), c)
        }
        XServerBinary::Xming(p) => {
            std::fs::write(&auth_file, encode_xauthority(&display_num.to_string(), &cookie_hex))?;
            let mut c = std::process::Command::new(p);
            c.args([&display, "-multiwindow", "-clipboard", "-auth", auth_file.to_str().unwrap_or("")]);
            ("Xming".to_string(), c)
        }
        XServerBinary::Xvfb(p) => {
            std::fs::write(&auth_file, encode_xauthority(&display_num.to_string(), &cookie_hex))?;
            let mut c = std::process::Command::new(p);
            c.args([
                &display,
                "-screen",
                "0",
                "1920x1080x24",
                "-auth",
                auth_file.to_str().unwrap_or(""),
            ]);
            ("Xvfb".to_string(), c)
        }
        XServerBinary::Xpra(p) => {
            let mut c = std::process::Command::new(p);
            c.args(["start", &display, "--start-new-commands=no"]);
            ("Xpra".to_string(), c)
        }
        XServerBinary::XQuartz => {
            let mut c = std::process::Command::new("open");
            c.args(["-a", "XQuartz"]);
            ("XQuartz".to_string(), c)
        }
    };

    let child = cmd
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .with_context(|| format!("launching {name}"))?;

    let mut server = StartedXServer {
        name,
        display: display.clone(),
        cookie: Some(("MIT-MAGIC-COOKIE-1".to_string(), cookie_hex)),
        auth_file: Some(auth_file),
        managed: true,
        child: Some(child),
    };

    let deadline = std::time::Instant::now() + wait;
    loop {
        if port_is_open(port) {
            break;
        }
        if let Some(child) = server.child.as_mut() {
            if let Ok(Some(status)) = child.try_wait() {
                return Err(anyhow::anyhow!(
                    "{} exited before opening display {display} ({status})",
                    server.name
                ));
            }
        }
        if std::time::Instant::now() >= deadline {
            let waited = wait.as_secs_f32();
            server.stop();
            anyhow::bail!(
                "{} did not open display {display} (port {port}) within {waited:.1}s",
                server.name
            );
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    Ok(server)
}

/// Legacy helper kept for compatibility: launches VcXsrv on `:0` with a fresh
/// Xauthority file.
pub fn launch_x_server(vcxsrv_path: &Path) -> Result<std::process::Child> {
    let display = ":0";
    let cookie_hex = generate_cookie_hex();
    let auth_file = std::env::temp_dir().join(format!("rterm-xauthority-{}", std::process::id()));
    std::fs::write(&auth_file, encode_xauthority("0", &cookie_hex))?;
    let child = std::process::Command::new(vcxsrv_path)
        .args([
            display,
            "-multiwindow",
            "-clipboard",
            "-wgl",
            "-auth",
            auth_file.to_str().context("invalid auth path")?,
        ])
        .spawn()
        .context("launching VcXsrv")?;
    Ok(child)
}

/// Built-in Unix-like toolchains available locally (equivalent to MobaXterm's
/// bundled MSYS2/Cygwin tools, using the ones already installed on Windows).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalToolchain {
    pub name: String,
    pub shell: String,
    pub args: Vec<String>,
}

pub fn detect_toolchains() -> Vec<LocalToolchain> {
    let mut out = Vec::new();
    #[cfg(windows)]
    {
        if which("wsl.exe").is_some() {
            out.push(LocalToolchain {
                name: "WSL".into(),
                shell: "wsl.exe".into(),
                args: vec!["--cd".into(), "~".into()],
            });
        }
        if which("bash.exe").is_some() {
            out.push(LocalToolchain {
                name: "Git Bash".into(),
                shell: "bash.exe".into(),
                args: vec!["-li".into()],
            });
        }
        if let Some(path) = which("pwsh.exe") {
            out.push(LocalToolchain {
                name: "PowerShell 7".into(),
                shell: path.to_string_lossy().into_owned(),
                args: Vec::new(),
            });
        }
        out.push(LocalToolchain {
            name: "PowerShell".into(),
            shell: "powershell.exe".into(),
            args: Vec::new(),
        });
        out.push(LocalToolchain {
            name: "Command Prompt".into(),
            shell: "cmd.exe".into(),
            args: Vec::new(),
        });
    }
    #[cfg(not(windows))]
    {
        let shell = std::env::var("SHELL").unwrap_or_else(|_| "/bin/sh".into());
        out.push(LocalToolchain {
            name: "Local shell".into(),
            shell,
            args: Vec::new(),
        });
    }
    out
}

pub fn which(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_and_toolchains() {
        assert_eq!(hex_encode(&[0x00, 0xab, 0xff]), "00abff");
        assert!(!detect_toolchains().is_empty());
    }

    #[test]
    fn xauthority_roundtrip_and_display_parsing() {
        let cookie = generate_cookie_hex();
        assert_eq!(cookie.len(), 32);
        assert_ne!(cookie, generate_cookie_hex());
        let encoded = encode_xauthority("7", &cookie);
        let parsed = parse_xauthority(&encoded).unwrap();
        assert_eq!(parsed, ("MIT-MAGIC-COOKIE-1".to_string(), cookie));
        assert_eq!(hex_decode("00abff").unwrap(), vec![0x00, 0xab, 0xff]);
        assert!(hex_decode("0").is_none());

        assert_eq!(display_number(":0"), Some(0));
        assert_eq!(display_number("localhost:10.0"), Some(10));
        assert_eq!(display_number(":99"), Some(99));
        assert_eq!(display_to_port(":1"), Some(6001));
        assert_eq!(display_number("bogus"), None);
    }

    #[test]
    fn spawn_async_roundtrip() {
        #[cfg(windows)]
        let shell = "cmd.exe";
        #[cfg(not(windows))]
        let shell = "/bin/sh";
        let (mut rx, tx) = LocalShell::spawn_async(shell, 80, 24, None).expect("spawn local shell");
        tx.send(b"echo rterm-probe\r\n".to_vec()).unwrap();
        let mut buf = Vec::new();
        let mut answered = 0usize;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let mut ok = false;
        while std::time::Instant::now() < deadline {
            match rx.try_recv() {
                Ok(chunk) => buf.extend_from_slice(&chunk),
                Err(tokio::sync::mpsc::error::TryRecvError::Empty) => {
                    std::thread::sleep(std::time::Duration::from_millis(30));
                }
                Err(_) => break,
            }
            let text = String::from_utf8_lossy(&buf);
            // ConPTY asks for the cursor position before drawing; a real
            // terminal has to answer, so emulate the emulator here.
            let queries = text.matches("\x1b[6n").count();
            while answered < queries {
                let _ = tx.send(b"\x1b[1;1R".to_vec());
                answered += 1;
            }
            if text.matches("rterm-probe").count() >= 2 {
                ok = true;
                break;
            }
        }
        let text = String::from_utf8_lossy(&buf);
        assert!(ok, "shell did not echo the command back: {text:?}");
        drop(tx);
    }

    #[test]
    fn ensure_x_server_without_binary_reports_clearly() {
        // Only meaningful when no X server is installed; if one is present the
        // call may actually launch it, so just assert it does not panic.
        if find_x_server_binary().is_none() && std::env::var("DISPLAY").is_err() {
            let err = ensure_x_server(None, std::time::Duration::from_millis(500)).unwrap_err();
            let text = format!("{err:#}");
            assert!(text.contains("no X server installed"), "unexpected error: {text}");
        }
    }
}
