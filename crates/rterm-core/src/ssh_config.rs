//! OpenSSH `~/.ssh/config` importer and resolver.

use anyhow::{Context, Result};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::session::{AuthMethod, Session, SessionKind, TunnelKind, TunnelRule};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SshConfigEntry {
    pub patterns: Vec<String>,
    pub options: BTreeMap<String, String>,
}

pub fn parse_ssh_config(text: &str) -> Vec<SshConfigEntry> {
    let mut entries = Vec::new();
    let mut current: Option<SshConfigEntry> = None;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once(['=', ' ']) else {
            continue;
        };
        let key = key.trim().to_ascii_lowercase();
        let value = value.trim().trim_matches('"').to_string();
        if key == "host" {
            if let Some(prev) = current.take() {
                entries.push(prev);
            }
            current = Some(SshConfigEntry {
                patterns: value.split_whitespace().map(str::to_string).collect(),
                options: BTreeMap::new(),
            });
        } else if let Some(entry) = current.as_mut() {
            entry.options.entry(key).or_insert(value);
        }
    }
    if let Some(entry) = current {
        entries.push(entry);
    }
    entries
}

pub fn import_ssh_config(path: impl AsRef<Path>) -> Result<Vec<Session>> {
    let path = path.as_ref();
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("reading {}", path.display()))?;
    Ok(entries_to_sessions(&parse_ssh_config(&text)))
}

pub fn entries_to_sessions(entries: &[SshConfigEntry]) -> Vec<Session> {
    let mut out = Vec::new();
    for entry in entries {
        for pattern in &entry.patterns {
            if pattern.contains('*') || pattern.contains('?') || pattern.starts_with('!') {
                continue;
            }
            let hostname = entry
                .options
                .get("hostname")
                .cloned()
                .unwrap_or_else(|| pattern.clone());
            let mut session = Session::new(pattern, SessionKind::Ssh);
            session.host = hostname;
            if let Some(user) = entry.options.get("user") {
                session.username = user.clone();
            }
            if let Some(port) = entry.options.get("port").and_then(|p| p.parse().ok()) {
                session.port = port;
            }
            if let Some(id) = entry.options.get("identityfile") {
                session.auth = AuthMethod::PublicKey {
                    key_path: PathBuf::from(id),
                    passphrase: None,
                };
            }
            if let Some(v) = entry.options.get("forwardx11") {
                session.x11_forwarding = v.eq_ignore_ascii_case("yes");
            }
            if let Some(v) = entry.options.get("forwardagent") {
                session.agent_forwarding = v.eq_ignore_ascii_case("yes");
            }
            if let Some(jump) = entry.options.get("proxyjump") {
                session.jump_host = Some(jump.clone());
            }
            if let Some(cmd) = entry.options.get("remotecommand") {
                session.initial_command = Some(cmd.clone());
            }
            if let Some(term) = entry.options.get("requesttty") {
                session.env.insert("REQUEST_TTY".into(), term.clone());
            }
            for (key, rule_kind) in [
                ("localforward", TunnelKind::Local),
                ("remoteforward", TunnelKind::Remote),
                ("dynamicforward", TunnelKind::Dynamic),
            ] {
                if let Some(spec) = entry.options.get(key) {
                    if let Some(tunnel) = parse_forward_spec(spec, rule_kind) {
                        session.tunnels.push(tunnel);
                    }
                }
            }
            out.push(session);
        }
    }
    out
}

/// Parse `127.0.0.1:8080 localhost:80`, `8080 127.0.0.1:80`, or `1080`.
pub fn parse_forward_spec(spec: &str, kind: TunnelKind) -> Option<TunnelRule> {
    let parts: Vec<&str> = spec.split_whitespace().collect();
    if parts.is_empty() {
        return None;
    }
    let listen = parts[0];
    let (listen_host, listen_port) = split_host_port(listen, "127.0.0.1")?;
    if kind == TunnelKind::Dynamic {
        return Some(TunnelRule::new(kind, listen_port, "", 0));
    }
    let target = parts.get(1).copied().unwrap_or(listen);
    let (target_host, target_port) = split_host_port(target, "127.0.0.1")?;
    let mut rule = TunnelRule::new(kind, listen_port, &target_host, target_port);
    rule.listen_host = listen_host;
    Some(rule)
}

fn split_host_port(s: &str, default_host: &str) -> Option<(String, u16)> {
    if let Some((h, p)) = s.rsplit_once(':') {
        let port = p.parse().ok()?;
        let host = if h.is_empty() { default_host } else { h };
        Some((host.to_string(), port))
    } else {
        Some((default_host.to_string(), s.parse().ok()?))
    }
}

pub fn default_ssh_config_path() -> Option<PathBuf> {
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))?;
    Some(PathBuf::from(home).join(".ssh").join("config"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_import_ssh_config() {
        let text = "\
Host prod-*
    HostName 10.1.2.3
    User ops
    Port 2222
    IdentityFile ~/.ssh/id_ed25519
    ForwardX11 yes
    LocalForward 127.0.0.1:8080 127.0.0.1:80
    DynamicForward 1080
";
        let entries = parse_ssh_config(text);
        assert_eq!(entries.len(), 1);
        let sessions = entries_to_sessions(&entries);
        assert_eq!(sessions.len(), 0, "wildcard hosts are not literal bookmarks");

        let text2 = text.replace("prod-*", "prod-01");
        let sessions = entries_to_sessions(&parse_ssh_config(&text2));
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].host, "10.1.2.3");
        assert_eq!(sessions[0].port, 2222);
        assert_eq!(sessions[0].username, "ops");
        assert!(sessions[0].x11_forwarding);
        assert_eq!(sessions[0].tunnels.len(), 2);
        assert_eq!(sessions[0].tunnels[0].listen_port, 8080);
        assert_eq!(sessions[0].tunnels[1].kind, TunnelKind::Dynamic);
    }
}
