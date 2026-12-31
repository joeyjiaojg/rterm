//! Shared visual language for the rterm desktop UI: palette, egui theme,
//! protocol badges and small pure helpers used by the shell and the sidebar.

use egui::{Color32, CornerRadius, Stroke};
use rterm_core::session::{Session, SessionKind, default_port};

pub const BG_DEEP: Color32 = Color32::from_rgb(11, 15, 21);
pub const BG_SIDEBAR: Color32 = Color32::from_rgb(16, 21, 29);
pub const BG_PANEL: Color32 = Color32::from_rgb(21, 27, 37);
pub const BG_INPUT: Color32 = Color32::from_rgb(12, 17, 24);
pub const BG_TERMINAL: Color32 = Color32::from_rgb(14, 18, 26);
pub const BG_HOVER: Color32 = Color32::from_rgb(30, 39, 53);
pub const BG_SELECTED: Color32 = Color32::from_rgb(30, 58, 95);
pub const BORDER: Color32 = Color32::from_rgb(35, 45, 60);
pub const TEXT: Color32 = Color32::from_rgb(226, 232, 240);
pub const TEXT_DIM: Color32 = Color32::from_rgb(140, 154, 172);
pub const TEXT_FAINT: Color32 = Color32::from_rgb(96, 109, 128);
pub const ACCENT: Color32 = Color32::from_rgb(61, 139, 253);
pub const ACCENT_SOFT: Color32 = Color32::from_rgb(122, 178, 255);
pub const GREEN: Color32 = Color32::from_rgb(63, 196, 128);
pub const AMBER: Color32 = Color32::from_rgb(240, 180, 60);
pub const RED: Color32 = Color32::from_rgb(235, 87, 87);
pub const PURPLE: Color32 = Color32::from_rgb(168, 120, 240);
pub const CYAN: Color32 = Color32::from_rgb(56, 189, 214);
pub const ORANGE: Color32 = Color32::from_rgb(240, 140, 60);
pub const TEAL: Color32 = Color32::from_rgb(45, 190, 170);

/// Install the rterm dark theme and typography on the egui context.
pub fn apply(ctx: &egui::Context) {
    let mut v = egui::Visuals::dark();
    v.dark_mode = true;
    v.panel_fill = BG_DEEP;
    v.window_fill = BG_PANEL;
    v.window_stroke = Stroke::new(1.0, BORDER);
    v.window_corner_radius = CornerRadius::same(10);
    v.menu_corner_radius = CornerRadius::same(8);
    v.extreme_bg_color = BG_INPUT;
    v.faint_bg_color = Color32::from_rgb(19, 25, 35);
    v.override_text_color = Some(TEXT);
    v.hyperlink_color = ACCENT_SOFT;
    v.warn_fg_color = AMBER;
    v.error_fg_color = RED;
    v.selection.bg_fill = Color32::from_rgb(38, 79, 135);
    v.selection.stroke = Stroke::new(1.0, TEXT);

    let w = &mut v.widgets;
    w.noninteractive.bg_fill = BG_PANEL;
    w.noninteractive.weak_bg_fill = BG_PANEL;
    w.noninteractive.bg_stroke = Stroke::new(1.0, BORDER);
    w.noninteractive.fg_stroke = Stroke::new(1.0, TEXT);
    w.noninteractive.corner_radius = CornerRadius::same(6);

    w.inactive.bg_fill = Color32::from_rgb(28, 36, 49);
    w.inactive.weak_bg_fill = Color32::from_rgb(28, 36, 49);
    w.inactive.bg_stroke = Stroke::new(1.0, BORDER);
    w.inactive.fg_stroke = Stroke::new(1.0, TEXT);
    w.inactive.corner_radius = CornerRadius::same(6);
    w.inactive.expansion = 0.0;

    w.hovered.bg_fill = Color32::from_rgb(40, 52, 70);
    w.hovered.weak_bg_fill = Color32::from_rgb(40, 52, 70);
    w.hovered.bg_stroke = Stroke::new(1.0, Color32::from_rgb(64, 82, 110));
    w.hovered.fg_stroke = Stroke::new(1.0, Color32::WHITE);
    w.hovered.corner_radius = CornerRadius::same(6);
    w.hovered.expansion = 0.0;

    w.active.bg_fill = Color32::from_rgb(48, 92, 156);
    w.active.weak_bg_fill = Color32::from_rgb(43, 82, 140);
    w.active.bg_stroke = Stroke::new(1.0, ACCENT);
    w.active.fg_stroke = Stroke::new(1.0, Color32::WHITE);
    w.active.corner_radius = CornerRadius::same(6);
    w.active.expansion = 0.0;

    w.open.bg_fill = Color32::from_rgb(28, 36, 49);
    w.open.weak_bg_fill = Color32::from_rgb(28, 36, 49);
    w.open.bg_stroke = Stroke::new(1.0, BORDER);
    w.open.fg_stroke = Stroke::new(1.0, TEXT);
    w.open.corner_radius = CornerRadius::same(6);

    ctx.set_theme(egui::Theme::Dark);
    ctx.set_visuals_of(egui::Theme::Dark, v);
    ctx.all_styles_mut(|s| {
        s.spacing.item_spacing = egui::vec2(8.0, 6.0);
        s.spacing.button_padding = egui::vec2(10.0, 5.0);
        s.spacing.interact_size = egui::vec2(34.0, 26.0);
        s.spacing.indent = 14.0;
        s.spacing.window_margin = egui::Margin::same(12);
        s.spacing.menu_margin = egui::Margin::same(8);
        s.spacing.combo_width = 150.0;
        use egui::{FontFamily, FontId, TextStyle};
        s.text_styles.insert(TextStyle::Heading, FontId::new(19.0, FontFamily::Proportional));
        s.text_styles.insert(TextStyle::Body, FontId::new(13.5, FontFamily::Proportional));
        s.text_styles.insert(TextStyle::Button, FontId::new(13.0, FontFamily::Proportional));
        s.text_styles.insert(TextStyle::Small, FontId::new(11.0, FontFamily::Proportional));
        s.text_styles.insert(TextStyle::Monospace, FontId::new(12.5, FontFamily::Monospace));
    });
}

/// Short protocol label and its accent colour for badges.
pub fn kind_badge(kind: SessionKind) -> (&'static str, Color32) {
    match kind {
        SessionKind::Ssh => ("SSH", ACCENT),
        SessionKind::Sftp => ("SFTP", TEAL),
        SessionKind::Vnc => ("VNC", PURPLE),
        SessionKind::Rdp => ("RDP", ORANGE),
        SessionKind::Telnet => ("TEL", CYAN),
        SessionKind::Serial => ("SER", GREEN),
        SessionKind::LocalShell => ("LOC", Color32::from_rgb(150, 165, 185)),
        SessionKind::Wsl => ("WSL", Color32::from_rgb(190, 150, 235)),
        SessionKind::Mosh => ("MOSH", Color32::from_rgb(230, 120, 180)),
        SessionKind::RawTcp => ("TCP", Color32::from_rgb(160, 170, 185)),
    }
}

/// Human-readable byte size for the SFTP file list.
pub fn format_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit = 0usize;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// Format a Unix timestamp (seconds) as `YYYY-MM-DD HH:MM` in UTC.
pub fn format_unix_time(secs: u32) -> String {
    match chrono::DateTime::from_timestamp(secs as i64, 0) {
        Some(dt) => dt.format("%Y-%m-%d %H:%M").to_string(),
        None => String::new(),
    }
}

fn split_host_port(s: &str, default: u16) -> Option<(String, u16)> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(rest) = s.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        if host.is_empty() {
            return None;
        }
        let port = tail
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(default);
        return Some((host.to_string(), port));
    }
    if let Some((host, port)) = s.rsplit_once(':') {
        if !host.is_empty() && !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) {
            return Some((host.to_string(), port.parse().ok()?));
        }
    }
    Some((s.to_string(), default))
}

/// Parse the quick-connect box: `[user@]host[:port]` plus optional
/// `ssh://`, `vnc://`, `rdp://`, `telnet://`, `serial://` or `local` prefixes.
pub fn parse_quick_connect(input: &str) -> Option<Session> {
    let raw = input.trim();
    if raw.is_empty() {
        return None;
    }
    let lower = raw.to_ascii_lowercase();
    let (scheme, rest): (String, String) = match raw.split_once("://") {
        Some((s, r)) => (s.to_ascii_lowercase(), r.trim().to_string()),
        None if lower.starts_with("serial:") || lower.starts_with("serial ") => {
            ("serial".into(), raw[6..].trim_start_matches(':').trim().to_string())
        }
        None if lower == "local" || lower.starts_with("local:") || lower.starts_with("local ") => {
            ("local".into(), raw.trim_start_matches("local").trim_start_matches(':').trim().to_string())
        }
        None => ("ssh".into(), raw.to_string()),
    };
    let kind = match scheme.as_str() {
        "ssh" | "sftp" | "mosh" => SessionKind::Ssh,
        "vnc" => SessionKind::Vnc,
        "rdp" => SessionKind::Rdp,
        "telnet" => SessionKind::Telnet,
        "serial" => SessionKind::Serial,
        "local" | "shell" => SessionKind::LocalShell,
        _ => return None,
    };
    let mut sess = Session::new("", kind);
    match kind {
        SessionKind::Serial => {
            if rest.is_empty() {
                return None;
            }
            sess.name = rest.clone();
            sess.host = rest;
            sess.port = 0;
        }
        SessionKind::LocalShell => {
            sess.host = rest.clone();
            sess.port = 0;
            sess.name = match rest.split_whitespace().next() {
                Some(shell) => format!("Local: {shell}"),
                None => "Local shell".into(),
            };
        }
        _ => {
            let (user, hostport) = match rest.rsplit_once('@') {
                Some((u, h)) => (Some(u.to_string()), h.to_string()),
                None => (None, rest),
            };
            let (host, port) = split_host_port(&hostport, default_port(kind))?;
            if host.is_empty() {
                return None;
            }
            sess.username = user.unwrap_or_default();
            sess.name = if sess.username.is_empty() {
                host.clone()
            } else {
                format!("{}@{}", sess.username, host)
            };
            sess.host = host;
            sess.port = port;
        }
    }
    Some(sess)
}

/// Case-insensitive match of a saved session against the sidebar filter.
pub fn session_matches(session: &Session, query: &str) -> bool {
    let q = query.trim().to_ascii_lowercase();
    if q.is_empty() {
        return true;
    }
    let hay = format!(
        "{} {} {} {} {}",
        session.name,
        session.host,
        session.username,
        session.folder,
        session.kind.as_moba_type()
    )
    .to_ascii_lowercase();
    q.split_whitespace().all(|token| hay.contains(token))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quick_connect_parses_targets() {
        let s = parse_quick_connect("alice@example.com:2222").unwrap();
        assert_eq!(s.kind, SessionKind::Ssh);
        assert_eq!(s.username, "alice");
        assert_eq!(s.host, "example.com");
        assert_eq!(s.port, 2222);

        let s = parse_quick_connect("vnc://10.0.0.5").unwrap();
        assert_eq!(s.kind, SessionKind::Vnc);
        assert_eq!(s.port, 5900);
        assert_eq!(s.host, "10.0.0.5");

        let s = parse_quick_connect("rdp://bob@winbox:3390").unwrap();
        assert_eq!(s.kind, SessionKind::Rdp);
        assert_eq!(s.port, 3390);
        assert_eq!(s.username, "bob");
        assert_eq!(s.name, "bob@winbox");

        let s = parse_quick_connect("serial COM7").unwrap();
        assert_eq!(s.kind, SessionKind::Serial);
        assert_eq!(s.host, "COM7");

        let s = parse_quick_connect("local").unwrap();
        assert_eq!(s.kind, SessionKind::LocalShell);

        assert!(parse_quick_connect("   ").is_none());
        assert!(parse_quick_connect("gopher://host").is_none());
        assert!(parse_quick_connect("ssh://").is_none());
    }

    #[test]
    fn size_and_filter_helpers() {
        assert_eq!(format_size(512), "512 B");
        assert_eq!(format_size(2048), "2.0 KB");
        assert_eq!(format_size(5 * 1024 * 1024), "5.0 MB");
        let mut s = Session::new("Web Server", SessionKind::Ssh);
        s.host = "web01.example.com".into();
        s.folder = "Prod/Linux".into();
        assert!(session_matches(&s, "web"));
        assert!(session_matches(&s, "prod ssh"));
        assert!(!session_matches(&s, "windows"));
    }
}
