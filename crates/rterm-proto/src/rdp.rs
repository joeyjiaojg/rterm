//! RDP launcher. A full native RDP protocol stack (X.224/MCS/TLS/CredSSP and
//! bitmap decompression) is out of scope here, so RDP sessions are delegated to
//! an installed FreeRDP client when available, otherwise to Windows' built-in
//! `mstsc.exe` (Remote Desktop Connection) via a generated `.rdp` file.

use anyhow::{Context, Result, bail};
use std::path::{Path, PathBuf};
use std::process::{Child, Command};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RdpConfig {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub domain: String,
    pub password: Option<String>,
    pub width: u16,
    pub height: u16,
}

impl Default for RdpConfig {
    fn default() -> Self {
        Self {
            host: String::new(),
            port: 3389,
            username: String::new(),
            domain: String::new(),
            password: None,
            width: 1280,
            height: 800,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RdpClientKind {
    FreeRdp(PathBuf),
    Mstsc(PathBuf),
}

fn find_in_path(names: &[&str]) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        for name in names {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

/// Locate a usable external RDP client.
pub fn detect_client() -> Option<RdpClientKind> {
    if let Some(p) = find_in_path(&["wfreerdp.exe", "wfreerdp", "xfreerdp3", "xfreerdp", "sdl-freerdp3", "sdl-freerdp"]) {
        return Some(RdpClientKind::FreeRdp(p));
    }
    #[cfg(windows)]
    {
        let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
        let mstsc = PathBuf::from(root).join("System32").join("mstsc.exe");
        if mstsc.is_file() {
            return Some(RdpClientKind::Mstsc(mstsc));
        }
    }
    None
}

/// Arguments for a FreeRDP command line (without the program name).
pub fn freerdp_args(cfg: &RdpConfig) -> Vec<String> {
    let mut args = Vec::new();
    if cfg.port == 3389 {
        args.push(format!("/v:{}", cfg.host));
    } else {
        args.push(format!("/v:{}:{}", cfg.host, cfg.port));
    }
    if !cfg.username.is_empty() {
        args.push(format!("/u:{}", cfg.username));
    }
    if !cfg.domain.is_empty() {
        args.push(format!("/d:{}", cfg.domain));
    }
    if let Some(pw) = &cfg.password {
        if !pw.is_empty() {
            args.push(format!("/p:{pw}"));
        }
    }
    args.push(format!("/w:{}", cfg.width));
    args.push(format!("/h:{}", cfg.height));
    args.push("/cert:ignore".into());
    args
}

/// Contents of a `.rdp` file understood by `mstsc.exe`.
pub fn rdp_file_contents(cfg: &RdpConfig) -> String {
    let address = if cfg.port == 3389 {
        cfg.host.clone()
    } else {
        format!("{}:{}", cfg.host, cfg.port)
    };
    let user = if cfg.domain.is_empty() {
        cfg.username.clone()
    } else if cfg.username.is_empty() {
        cfg.domain.clone()
    } else {
        format!("{}\\{}", cfg.domain, cfg.username)
    };
    let mut out = String::new();
    out.push_str(&format!("full address:s:{address}\r\n"));
    if !user.is_empty() {
        out.push_str(&format!("username:s:{user}\r\n"));
    }
    out.push_str(&format!("desktopwidth:i:{}\r\n", cfg.width));
    out.push_str(&format!("desktopheight:i:{}\r\n", cfg.height));
    out.push_str("prompt for credentials:i:1\r\n");
    out.push_str("session bpp:i:32\r\n");
    out.push_str("audiomode:i:0\r\n");
    out.push_str("redirectclipboard:i:1\r\n");
    out
}

#[derive(Debug)]
pub struct RdpLaunch {
    pub program: String,
    pub args: Vec<String>,
    pub child: Child,
    /// Generated `.rdp` file (mstsc only); kept so callers can clean up later.
    pub temp_file: Option<PathBuf>,
}

/// Build the external command for the resolved client without spawning it.
pub fn build_command(cfg: &RdpConfig) -> Result<(RdpClientKind, Vec<String>, Option<PathBuf>)> {
    if cfg.host.trim().is_empty() {
        bail!("RDP host is empty");
    }
    let client = detect_client().context(
        "no RDP client found: install FreeRDP (wfreerdp/xfreerdp) or use Windows mstsc.exe",
    )?;
    match &client {
        RdpClientKind::FreeRdp(_) => Ok((client, freerdp_args(cfg), None)),
        RdpClientKind::Mstsc(_) => {
            let path = std::env::temp_dir().join(format!(
                "rterm-rdp-{}-{}.rdp",
                std::process::id(),
                rterm_timestamp()
            ));
            std::fs::write(&path, rdp_file_contents(cfg))
                .with_context(|| format!("writing {}", path.display()))?;
            Ok((client, vec![path.to_string_lossy().into_owned()], Some(path)))
        }
    }
}

fn rterm_timestamp() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

/// Launch the external RDP client for `cfg`.
pub fn launch(cfg: &RdpConfig) -> Result<RdpLaunch> {
    let (client, args, temp_file) = build_command(cfg)?;
    let program = match &client {
        RdpClientKind::FreeRdp(p) | RdpClientKind::Mstsc(p) => p.clone(),
    };
    let child = Command::new(&program)
        .args(&args)
        .spawn()
        .with_context(|| format!("launching {}", program.display()))?;
    Ok(RdpLaunch {
        program: program.to_string_lossy().into_owned(),
        args,
        child,
        temp_file,
    })
}

/// Render the command line that would be executed (for previews/tests).
pub fn describe_launch(cfg: &RdpConfig) -> Result<String> {
    match detect_client() {
        Some(RdpClientKind::FreeRdp(p)) => {
            Ok(format!("{} {}", p.display(), freerdp_args(cfg).join(" ")))
        }
        Some(RdpClientKind::Mstsc(p)) => {
            let tmp = std::env::temp_dir().join("session.rdp");
            Ok(format!("{} {}  [contents: {}]", p.display(), tmp.display(), rdp_file_contents(cfg).replace("\r\n", " | ")))
        }
        None => bail!("no RDP client found (install FreeRDP or use Windows mstsc.exe)"),
    }
}

/// Keep clippy happy about `Path` import on all platforms.
#[allow(dead_code)]
fn _path_marker(_p: &Path) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn freerdp_args_and_rdp_file() {
        let cfg = RdpConfig {
            host: "win.example.com".into(),
            port: 3389,
            username: "alice".into(),
            domain: "CORP".into(),
            password: Some("pw".into()),
            width: 1600,
            height: 900,
        };
        let args = freerdp_args(&cfg);
        assert!(args.contains(&"/v:win.example.com".to_string()));
        assert!(args.contains(&"/u:alice".to_string()));
        assert!(args.contains(&"/d:CORP".to_string()));
        assert!(args.contains(&"/p:pw".to_string()));
        assert!(args.contains(&"/w:1600".to_string()));
        assert!(args.contains(&"/h:900".to_string()));

        let file = rdp_file_contents(&cfg);
        assert!(file.contains("full address:s:win.example.com\r\n"));
        assert!(file.contains("username:s:CORP\\alice\r\n"));
        assert!(file.contains("desktopwidth:i:1600\r\n"));
        assert!(file.contains("desktopheight:i:900\r\n"));

        let custom = RdpConfig { port: 3390, domain: String::new(), ..cfg };
        let args = freerdp_args(&custom);
        assert!(args.contains(&"/v:win.example.com:3390".to_string()));
        let file = rdp_file_contents(&custom);
        assert!(file.contains("full address:s:win.example.com:3390\r\n"));
        assert!(file.contains("username:s:alice\r\n"));
    }

    #[test]
    fn empty_host_rejected() {
        assert!(build_command(&RdpConfig::default()).is_err());
    }
}
