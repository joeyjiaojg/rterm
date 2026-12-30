//! Bidirectional compatibility with MobaXterm's `.mxtsessions` / `MobaXterm.ini`
//! bookmark files.
//!
//! MobaXterm encodes each bookmark as an INI key whose value is a `%`-separated
//! blob starting with `#<protocol>#<subprotocol>%`. Folder membership is carried
//! by `SubRep` on the surrounding `[Bookmarks]` section.

use anyhow::{Context, Result};
use std::collections::BTreeMap;
use std::path::Path;

use crate::session::{AuthMethod, MacroCommand, Session, SessionKind};

/// Minimal INI representation preserving section and key order.
#[derive(Debug, Clone, Default)]
pub struct IniFile {
    pub sections: Vec<IniSection>,
}

#[derive(Debug, Clone, Default)]
pub struct IniSection {
    pub name: String,
    pub entries: Vec<(String, String)>,
}

impl IniFile {
    pub fn parse(text: &str) -> Self {
        let text = text.trim_start_matches('\u{feff}');
        let mut file = IniFile::default();
        let mut current: Option<IniSection> = None;
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                if let Some(sec) = current.take() {
                    file.sections.push(sec);
                }
                current = Some(IniSection {
                    name: line[1..line.len() - 1].to_string(),
                    entries: Vec::new(),
                });
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                if let Some(sec) = current.as_mut() {
                    sec.entries.push((k.trim().to_string(), v.trim().to_string()));
                }
            }
        }
        if let Some(sec) = current {
            file.sections.push(sec);
        }
        file
    }

    pub fn section(&self, name: &str) -> Option<&IniSection> {
        self.sections
            .iter()
            .find(|s| s.name.eq_ignore_ascii_case(name))
    }

    pub fn get(&self, section: &str, key: &str) -> Option<&str> {
        self.section(section)?
            .entries
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v.as_str())
    }

    pub fn to_string(&self) -> String {
        let mut out = String::new();
        for sec in &self.sections {
            out.push('[');
            out.push_str(&sec.name);
            out.push_str("]\r\n");
            for (k, v) in &sec.entries {
                out.push_str(k);
                out.push('=');
                out.push_str(v);
                out.push_str("\r\n");
            }
            out.push_str("\r\n");
        }
        out
    }
}

/// Parse a `.mxtsessions` file into our unlimited `Session` list.
pub fn import_mxtsessions(path: impl AsRef<Path>) -> Result<Vec<Session>> {
    let path = path.as_ref();
    let text = read_ini_text(path)?;
    parse_mxtsessions(&text)
}

pub fn read_ini_text(path: &Path) -> Result<String> {
    let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    if bytes.starts_with(&[0xff, 0xfe]) {
        let mut units = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]));
        let mut s = String::new();
        while let Some(u) = units.next() {
            // Handle UTF-16 surrogate pairs.
            if (0xD800..0xDC00).contains(&u) {
                if let Some(low) = units.next() {
                    let cp = 0x10000 + (((u as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                    s.push(char::from_u32(cp).unwrap_or('\u{fffd}'));
                }
            } else {
                s.push(char::from_u32(u as u32).unwrap_or('\u{fffd}'));
            }
        }
        Ok(s)
    } else if bytes.starts_with(&[0xfe, 0xff]) {
        let mut units = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]));
        let mut s = String::new();
        while let Some(u) = units.next() {
            s.push(char::from_u32(u as u32).unwrap_or('\u{fffd}'));
        }
        Ok(s)
    } else {
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }
}

pub fn parse_mxtsessions(text: &str) -> Result<Vec<Session>> {
    let ini = IniFile::parse(text);
    let mut sessions = Vec::new();
    let mut macros = Vec::new();

    for sec in &ini.sections {
        if !sec.name.starts_with("Bookmarks") {
            continue;
        }
        let mut folder = String::new();
        let mut img_num = String::new();
        let mut section_x11 = false;
        for (k, v) in &sec.entries {
            if k.eq_ignore_ascii_case("SubRep") {
                folder = v.to_string();
            } else if k.eq_ignore_ascii_case("ImgNum") {
                img_num = v.clone();
            } else if k.eq_ignore_ascii_case("X11Forward") {
                section_x11 = v == "1" || v.eq_ignore_ascii_case("yes");
            }
        }
        for (name, blob) in &sec.entries {
            if name.eq_ignore_ascii_case("SubRep")
                || name.eq_ignore_ascii_case("ImgNum")
                || name.eq_ignore_ascii_case("X11Forward")
            {
                continue;
            }
            let blob = blob.trim();
            if !blob.starts_with('#') {
                // MobaXterm macro sections use `Name=command` style entries.
                if sec.name.eq_ignore_ascii_case("Macros") {
                    macros.push(MacroCommand {
                        id: crate::session::uuid_short(),
                        name: name.clone(),
                        command: blob.to_string(),
                        target_session_ids: Vec::new(),
                        confirm: false,
                    });
                }
                continue;
            }
            if let Some(mut session) = parse_bookmark(name, blob, &folder, &img_num) {
                if section_x11 {
                    session.x11_forwarding = true;
                }
                sessions.push(session);
            }
        }
    }
    Ok(sessions)
}

/// Decode a MobaXterm bookmark blob into a `Session`.
pub fn parse_bookmark(name: &str, blob: &str, folder: &str, img_num: &str) -> Option<Session> {
    let trimmed = blob.trim_start_matches('#');
    let (code, rest) = trimmed.split_once('#')?;
    let code: u32 = code.parse().ok()?;
    // Blob layout: `#<protocol>#<subprotocol>%<field0>%<field1>%...`
    let (_subprotocol, params) = rest.split_once('%')?;
    let fields: Vec<&str> = params.split('%').collect();
    let kind = match code {
        109 => SessionKind::Ssh,
        98 => SessionKind::Telnet,
        131 => SessionKind::Serial,
        97 => SessionKind::Rdp,
        99 => SessionKind::Vnc,
        110 => SessionKind::Sftp,
        _ if img_num == "42" => SessionKind::Serial,
        _ => SessionKind::Ssh,
    };

    let mut session = Session::new(name, kind);
    session.folder = folder.trim_matches('\\').to_string();

    match kind {
        SessionKind::Serial => {
            // #131#8%-2%<baud>%3%0%0%1%2%<COM port>#...
            if fields.len() > 1 {
                session.port = fields[1].parse().unwrap_or(9600) as u16;
            }
            if fields.len() > 7 {
                session.host = format!("COM{}", fields[7]);
            }
            session.notes = "MobaXterm serial bookmark".into();
        }
        SessionKind::Ssh | SessionKind::Telnet | SessionKind::Rdp | SessionKind::Vnc | SessionKind::Sftp => {
            if fields.len() > 0 {
                let raw_host = fields[0].trim();
                if let Some((user, host)) = raw_host.split_once('@') {
                    session.username = user.to_string();
                    session.host = host.to_string();
                } else {
                    session.host = raw_host.to_string();
                }
            }
            if fields.len() > 1 {
                session.port = fields[1].parse::<u16>().unwrap_or_default();
            }
            if session.port == 0 {
                session.port = match kind {
                    SessionKind::Telnet => 23,
                    SessionKind::Rdp => 3389,
                    SessionKind::Vnc => 5900,
                    _ => 22,
                };
            }
            if fields.len() > 2 && !fields[2].is_empty() && session.username.is_empty() {
                session.username = fields[2].to_string();
            }
            if fields.len() > 3 && !fields[3].is_empty() {
                session.auth = AuthMethod::PublicKey {
                    key_path: fields[3].replace('/', "\\").into(),
                    passphrase: None,
                };
            }
        }
        _ => {}
    }

    // Font size appears after the `#<fontname>%` marker.
    if let Some(pos) = blob.find("#MobaFont%") {
        let after = &blob[pos + "#MobaFont%".len()..];
        if let Some(size) = after.split('%').next().and_then(|s| s.parse::<f32>().ok()) {
            if (6.0..=36.0).contains(&size) {
                session.font_size = size;
            }
        }
    }
    if let Some(pos) = blob.find("%xterm") {
        let after = &blob[pos + 1..];
        if let Some(term) = after.split('%').next() {
            if !term.is_empty() {
                session.term = term.to_string();
            }
        }
    }
    // X11 forwarding flag in MobaXterm's advanced SSH settings blob.
    session.x11_forwarding = blob.contains("%1%0%0%1#MobaFont")
        || blob.contains("X11Forward=1")
        || blob.contains("%-1%1%0%0%1#MobaFont");
    Some(session)
}

/// Export sessions back into a `.mxtsessions` file that MobaXterm can import.
pub fn export_mxtsessions(sessions: &[Session]) -> String {
    let mut by_folder: BTreeMap<String, Vec<&Session>> = BTreeMap::new();
    for s in sessions {
        by_folder.entry(s.folder.clone()).or_default().push(s);
    }
    let mut ini = IniFile::default();
    let mut index = 0usize;
    for (folder, group) in by_folder {
        let section_name = if index == 0 {
            "Bookmarks".to_string()
        } else {
            format!("Bookmarks_{index}")
        };
        index += 1;
        let mut entries = vec![
            ("SubRep".into(), folder.clone()),
            ("ImgNum".into(), "41".into()),
        ];
        if group.iter().any(|s| s.x11_forwarding) {
            entries.push(("X11Forward".into(), "1".into()));
        }
        let mut sec = IniSection {
            name: section_name,
            entries,
        };
        let mut used_keys = std::collections::BTreeSet::new();
        for s in group {
            let mut key = s.name.clone();
            if !used_keys.insert(key.clone()) {
                let mut n = 2;
                loop {
                    let candidate = format!("{} ({n})", s.name);
                    if used_keys.insert(candidate.clone()) {
                        key = candidate;
                        break;
                    }
                    n += 1;
                }
            }
            let code = match s.kind {
                SessionKind::Telnet => "98#1",
                SessionKind::Serial => "131#8",
                SessionKind::Rdp => "97#0",
                SessionKind::Vnc => "99#0",
                _ => "109#0",
            };
            let key_path = match &s.auth {
                AuthMethod::PublicKey { key_path, .. } => key_path.to_string_lossy().into_owned(),
                _ => String::new(),
            };
            let x11 = if s.x11_forwarding { "1" } else { "0" };
            let value = format!(
                "#{code}%{}%{}%{}%{}%%-1%-1%%%%%{}%%0%0%0%%%{}%0%0%0%%1080%%0%0%1#MobaFont%{}%0%0%0%15%236,236,236%30,30,30%180,180,192%0%-1%0%%{}%-1%-1%_Std_Colors_0_%80%24%0%1%-1%<none>%%0#0# #-1",
                s.host,
                s.port,
                s.username,
                key_path,
                x11,
                x11,
                s.font_size as i32,
                s.term,
            );
            sec.entries.push((key, value));
        }
        ini.sections.push(sec);
    }
    ini.to_string()
}

/// Extract macros from `MobaXterm.ini` (`[Macros]` section).
pub fn import_mobaxterm_macros(text: &str) -> Vec<MacroCommand> {
    let ini = IniFile::parse(text);
    let mut out = Vec::new();
    if let Some(sec) = ini.section("Macros") {
        for (name, command) in &sec.entries {
            if !command.is_empty() {
                out.push(MacroCommand {
                    id: crate::session::uuid_short(),
                    name: name.clone(),
                    command: command.clone(),
                    target_session_ids: Vec::new(),
                    confirm: false,
                });
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_real_mxtsessions_sample() {
        let sample = "[Bookmarks]\r\nSubRep=Robotics\r\nImgNum=41\r\n1 - roscore= #109#0%root@localhost%2200%%%-1%-1%cd dev/robosub-ros__PTVIRG__source onboard/catkin_ws/devel/setup.bash__PTVIRG__roscore%%%%-1%-1%0%%%-1%0%0%0%%1080%%0%0%1#MobaFont%10%0%0%-1%15%236,236,236%30,30,30%180,180,192%0%-1%0%%xterm%-1%-1%_Std_Colors_0_%80%24%0%1%-1% %%0#0# #-1\r\nlandside=#109#0%root@localhost%2201%%%-1%-1%%%%%-1%-1%0%%%-1%0%0%0%%1080%%0%0%1#MobaFont%10%0%0%-1%15%236,236,236%30,30,30%180,180,192%0%-1%0%%xterm%-1%-1%_Std_Colors_0_%80%24%0%1%-1% %%0#0# #-1\r\n";
        let sessions = parse_mxtsessions(sample).unwrap();
        assert_eq!(sessions.len(), 2);
        assert_eq!(sessions[0].kind, SessionKind::Ssh);
        assert_eq!(sessions[0].username, "root");
        assert_eq!(sessions[0].host, "localhost");
        assert_eq!(sessions[0].port, 2200);
        assert_eq!(sessions[0].folder, "Robotics");
        assert_eq!(sessions[0].font_size, 10.0);
        assert_eq!(sessions[0].term, "xterm");
        assert_eq!(sessions[1].name, "landside");
        assert_eq!(sessions[1].port, 2201);
    }

    #[test]
    fn export_and_reimport_roundtrip() {
        let mut s = Session::new("web-01", SessionKind::Ssh);
        s.host = "10.0.0.5".to_string();
        s.port = 2222;
        s.username = "deploy".to_string();
        s.folder = "Prod/Web".to_string();
        s.x11_forwarding = true;
        let text = export_mxtsessions(&[s.clone()]);
        let parsed = parse_mxtsessions(&text).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].host, "10.0.0.5");
        assert_eq!(parsed[0].port, 2222);
        assert_eq!(parsed[0].username, "deploy");
        assert_eq!(parsed[0].folder, "Prod/Web");
        assert_eq!(parsed[0].x11_forwarding, true);
    }
}
