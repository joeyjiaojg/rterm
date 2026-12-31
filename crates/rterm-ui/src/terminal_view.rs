//! egui terminal widget backed by `rterm_terminal::Screen`.
//!
//! Rendering matches the rterm palette (deep slate background, bright text),
//! with mouse selection + clipboard copy, wheel scrollback and key shortcuts.

use crate::theme;
use egui::{Color32, Event, FontId, Key, Modifiers, Pos2, Rect, Sense, Stroke};
use rterm_terminal::{Color, Screen};
use tokio::sync::mpsc::UnboundedSender;

const PALETTE: [Color; 16] = [
    Color::Rgb(24, 28, 38),    // 0 black
    Color::Rgb(224, 108, 117), // 1 red
    Color::Rgb(120, 200, 130), // 2 green
    Color::Rgb(229, 192, 123), // 3 yellow
    Color::Rgb(97, 175, 239),  // 4 blue
    Color::Rgb(198, 120, 221), // 5 magenta
    Color::Rgb(86, 182, 194),  // 6 cyan
    Color::Rgb(210, 216, 226), // 7 white
    Color::Rgb(92, 104, 124),  // 8 bright black
    Color::Rgb(240, 113, 120), // 9 bright red
    Color::Rgb(152, 195, 121), // 10 bright green
    Color::Rgb(229, 192, 123), // 11 bright yellow
    Color::Rgb(130, 190, 255), // 12 bright blue
    Color::Rgb(214, 150, 235), // 13 bright magenta
    Color::Rgb(110, 210, 220), // 14 bright cyan
    Color::Rgb(247, 249, 252), // 15 bright white
];

const PAD: f32 = 8.0;
const TERM_BG: (u8, u8, u8) = (14, 18, 26);
const DEFAULT_FG: (u8, u8, u8) = (222, 228, 236);

fn to_color32(c: Color, default: (u8, u8, u8)) -> Color32 {
    let (r, g, b) = c.to_rgba(&PALETTE, default);
    Color32::from_rgb(r, g, b)
}

/// Per-tab transient state for the terminal widget.
#[derive(Default)]
pub struct TerminalInteraction {
    /// Normalized selection in visible-row coordinates: (start, end), inclusive.
    pub selection: Option<((usize, usize), (usize, usize))>,
    /// Lines scrolled back from the live bottom (0 = live view).
    pub scroll_back: usize,
    drag_anchor: Option<(usize, usize)>,
}

fn view_row(screen: &Screen, scroll_back: usize, row: usize) -> &[rterm_terminal::Cell] {
    let s = screen.scrollback.len();
    let total = s + screen.cells.len();
    let start = total.saturating_sub(screen.cells.len() + scroll_back);
    let idx = (start + row).min(total.saturating_sub(1));
    if idx < s {
        &screen.scrollback[idx]
    } else {
        &screen.cells[(idx - s).min(screen.cells.len().saturating_sub(1))]
    }
}

/// Extract text from a selection in visible-row coordinates.
pub fn selection_text(
    screen: &Screen,
    scroll_back: usize,
    selection: Option<((usize, usize), (usize, usize))>,
) -> String {
    let Some(((sr, sc), (er, ec))) = selection else {
        return String::new();
    };
    let mut out = String::new();
    for r in sr..=er.min(screen.rows.saturating_sub(1)) {
        let row = view_row(screen, scroll_back, r);
        let c0 = if r == sr { sc } else { 0 };
        let c1 = if r == er { ec.min(row.len().saturating_sub(1)) } else { row.len().saturating_sub(1) };
        if c0 > c1 || row.is_empty() {
            continue;
        }
        for cell in &row[c0..=c1] {
            out.push(if cell.ch == '\0' { ' ' } else { cell.ch });
        }
        let trimmed = out.trim_end_matches(' ').len();
        out.truncate(trimmed);
        if r != er {
            out.push('\n');
        }
    }
    out
}

fn cell_at(rect: Rect, pos: Pos2, origin: Pos2, char_w: f32, line_h: f32, cols: usize, rows: usize) -> (usize, usize) {
    let c = ((pos.x - origin.x) / char_w).floor().max(0.0) as usize;
    let r = ((pos.y - origin.y) / line_h).floor().max(0.0) as usize;
    let _ = rect;
    (r.min(rows.saturating_sub(1)), c.min(cols.saturating_sub(1)))
}

pub fn draw_terminal(
    ui: &mut egui::Ui,
    screen: &mut Screen,
    input: &UnboundedSender<Vec<u8>>,
    font_size: f32,
    state: &mut TerminalInteraction,
) {
    let font = FontId::monospace(font_size);
    let char_w = ui.fonts_mut(|f| f.glyph_width(&font, 'M')).max(6.0);
    let line_h = (font_size * 1.32).max(12.0);
    let desired = egui::vec2(ui.available_width().max(160.0), ui.available_height().max(120.0));
    let response = ui.allocate_response(desired, Sense::click_and_drag());
    let rect = response.rect;
    let painter = ui.painter_at(rect);

    let focused = response.has_focus();
    painter.rect_filled(rect, 8.0, Color32::from_rgb(TERM_BG.0, TERM_BG.1, TERM_BG.2));
    let border = if focused { theme::ACCENT } else { theme::BORDER };
    painter.rect_stroke(rect, 8.0, Stroke::new(1.0, border), egui::StrokeKind::Inside);

    let cols = ((rect.width() - PAD * 2.0) / char_w).floor().max(20.0) as usize;
    let rows = ((rect.height() - PAD * 2.0) / line_h).floor().max(5.0) as usize;
    if cols != screen.cols || rows != screen.rows {
        screen.resize(cols, rows);
    }
    state.scroll_back = state.scroll_back.min(screen.scrollback.len());

    let origin = Pos2::new(rect.left() + PAD, rect.top() + PAD);

    // Wheel scrollback while hovering.
    if response.hovered() {
        let dy = ui.input(|i| i.smooth_scroll_delta.y);
        if dy != 0.0 {
            let step = (dy / line_h).round() as i32;
            let step = if step == 0 { dy.signum() as i32 } else { step };
            let new_back = (state.scroll_back as i32 + step).clamp(0, screen.scrollback.len() as i32) as usize;
            if new_back != state.scroll_back {
                state.scroll_back = new_back;
                state.selection = None;
            }
        }
    }

    // Backgrounds and text.
    for r in 0..rows {
        let y = origin.y + r as f32 * line_h;
        let row = view_row(screen, state.scroll_back, r);
        let mut c = 0usize;
        while c < row.len() {
            let cell = row[c];
            let mut run = String::new();
            let mut end = c;
            while end < row.len() && row[end].style == cell.style {
                if row[end].ch != '\0' {
                    run.push(row[end].ch);
                }
                end += 1;
            }
            let x = origin.x + c as f32 * char_w;
            let bg = if cell.style.inverse {
                to_color32(cell.style.fg, DEFAULT_FG)
            } else {
                to_color32(cell.style.bg, TERM_BG)
            };
            let mut fg = if cell.style.inverse {
                to_color32(cell.style.bg, TERM_BG)
            } else {
                to_color32(cell.style.fg, DEFAULT_FG)
            };
            if fg == Color32::from_rgb(TERM_BG.0, TERM_BG.1, TERM_BG.2) {
                fg = Color32::from_rgb(DEFAULT_FG.0, DEFAULT_FG.1, DEFAULT_FG.2);
            }
            if bg != Color32::from_rgb(TERM_BG.0, TERM_BG.1, TERM_BG.2) {
                painter.rect_filled(
                    Rect::from_min_size(Pos2::new(x, y), egui::vec2((end - c) as f32 * char_w, line_h)),
                    0.0,
                    bg,
                );
            }
            if !run.is_empty() {
                painter.text(Pos2::new(x, y), egui::Align2::LEFT_TOP, &run, font.clone(), fg);
                if cell.style.underline {
                    let uy = y + line_h - 2.0;
                    painter.line_segment(
                        [Pos2::new(x, uy), Pos2::new(x + (end - c) as f32 * char_w, uy)],
                        Stroke::new(1.0, fg),
                    );
                }
            }
            c = end;
        }
    }

    // Selection overlay.
    if let Some(((sr, sc), (er, ec))) = state.selection {
        for r in sr..=er.min(rows.saturating_sub(1)) {
            let c0 = if r == sr { sc } else { 0 };
            let c1 = if r == er { ec.min(cols.saturating_sub(1)) } else { cols.saturating_sub(1) };
            if c0 > c1 {
                continue;
            }
            let sel = Rect::from_min_size(
                Pos2::new(origin.x + c0 as f32 * char_w, origin.y + r as f32 * line_h),
                egui::vec2((c1 - c0 + 1) as f32 * char_w, line_h),
            );
            painter.rect_filled(sel, 0.0, Color32::from_rgba_unmultiplied(70, 130, 220, 110));
        }
    }

    // Cursor (blinks when focused; hollow when unfocused).
    if state.scroll_back == 0 {
        let (cr, cc) = screen.cursor_position();
        if cr < screen.rows && cc < screen.cols {
            let cursor_rect = Rect::from_min_size(
                Pos2::new(origin.x + cc as f32 * char_w, origin.y + cr as f32 * line_h),
                egui::vec2(char_w, line_h),
            );
            let blink_on = ((ui.input(|i| i.time) * 1.6) as i64) % 2 == 0;
            if focused && blink_on {
                painter.rect_filled(cursor_rect, 1.0, theme::ACCENT_SOFT);
            } else {
                painter.rect_stroke(cursor_rect, 1.0, Stroke::new(1.0, theme::TEXT_DIM), egui::StrokeKind::Inside);
            }
        }
    }

    // Scrollback indicator.
    if state.scroll_back > 0 {
        let label = format!("▲ {} lines back · scroll to bottom or press any key", state.scroll_back);
        let galley = painter.layout_no_wrap(label, FontId::proportional(11.5), theme::AMBER);
        let pos = Pos2::new(rect.right() - galley.size().x - 14.0, rect.top() + 8.0);
        painter.rect_filled(
            Rect::from_min_size(pos - egui::vec2(6.0, 2.0), galley.size() + egui::vec2(12.0, 4.0)),
            4.0,
            Color32::from_rgba_unmultiplied(30, 26, 10, 220),
        );
        painter.galley(pos, galley, theme::AMBER);
    }

    // ------- interaction -------
    if response.clicked() || response.drag_started() {
        response.request_focus();
    }
    if response.double_clicked() {
        if let Some(pos) = response.interact_pointer_pos() {
            let (r, c) = cell_at(rect, pos, origin, char_w, line_h, cols, rows);
            let row = view_row(screen, state.scroll_back, r);
            let is_word = |ch: char| !ch.is_whitespace() && ch != '\0';
            if let Some(&cell) = row.get(c) {
                if is_word(cell.ch) {
                    let mut a = c;
                    while a > 0 && row.get(a - 1).is_some_and(|x| is_word(x.ch)) {
                        a -= 1;
                    }
                    let mut b = c;
                    while b + 1 < row.len() && is_word(row[b + 1].ch) {
                        b += 1;
                    }
                    state.selection = Some(((r, a), (r, b)));
                    let text = selection_text(screen, state.scroll_back, state.selection);
                    if !text.is_empty() {
                        ui.ctx().copy_text(text);
                    }
                }
            }
        }
    }
    if response.drag_started() {
        if let Some(pos) = response.interact_pointer_pos() {
            let cell = cell_at(rect, pos, origin, char_w, line_h, cols, rows);
            state.drag_anchor = Some(cell);
            state.selection = Some((cell, cell));
        }
    }
    if response.dragged() {
        if let (Some(anchor), Some(pos)) = (state.drag_anchor, response.interact_pointer_pos()) {
            let cur = cell_at(rect, pos, origin, char_w, line_h, cols, rows);
            state.selection = Some(if anchor <= cur { (anchor, cur) } else { (cur, anchor) });
        }
    }
    if response.drag_stopped() || (state.drag_anchor.is_some() && ui.input(|i| i.pointer.any_released())) {
        if let Some(anchor) = state.drag_anchor.take() {
            let text = selection_text(screen, state.scroll_back, state.selection);
            if anchor != state.selection.unwrap_or((anchor, anchor)).1 && !text.is_empty() {
                ui.ctx().copy_text(text);
            } else if state.selection == Some((anchor, anchor)) {
                state.selection = None;
            }
        }
    }
    if response.clicked() && state.drag_anchor.is_none() && !response.double_clicked() {
        state.selection = None;
    }

    if response.has_focus() {
        let (copy_combo, paste_combo) = ui.input(|i| {
            (i.modifiers.command && i.modifiers.shift && i.key_pressed(Key::C), i.modifiers.command && i.modifiers.shift && i.key_pressed(Key::V))
        });
        if copy_combo {
            let text = selection_text(screen, state.scroll_back, state.selection);
            if !text.is_empty() {
                ui.ctx().copy_text(text);
            }
        }
        if paste_combo {
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::RequestPaste);
        }

        let events = ui.input(|i| i.events.clone());
        let mut bytes = Vec::new();
        for event in events {
            match event {
                Event::Text(text) => bytes.extend_from_slice(text.as_bytes()),
                Event::Paste(text) => bytes.extend_from_slice(text.as_bytes()),
                Event::Key { key, pressed: true, modifiers, .. } => {
                    if copy_combo || paste_combo {
                        continue;
                    }
                    bytes.extend_from_slice(key_bytes(key, modifiers));
                }
                _ => {}
            }
        }
        if !bytes.is_empty() {
            state.selection = None;
            state.scroll_back = 0;
            let _ = input.send(bytes);
        }
    }
}

fn key_bytes(key: Key, modifiers: Modifiers) -> &'static [u8] {
    match (modifiers.ctrl, key) {
        (true, Key::C) => &[0x03],
        (true, Key::D) => &[0x04],
        (true, Key::Z) => &[0x1a],
        (true, Key::L) => &[0x0c],
        (true, Key::A) => &[0x01],
        (true, Key::E) => &[0x05],
        (true, Key::U) => &[0x15],
        (true, Key::W) => &[0x17],
        (true, Key::ArrowLeft) => b"\x1b[1;5D",
        (true, Key::ArrowRight) => b"\x1b[1;5C",
        (true, Key::ArrowUp) => b"\x1b[1;5A",
        (true, Key::ArrowDown) => b"\x1b[1;5B",
        (false, Key::Enter) => b"\r",
        (false, Key::Backspace) => &[0x7f],
        (false, Key::Tab) => b"\t",
        (false, Key::Escape) => &[0x1b],
        (false, Key::ArrowUp) => b"\x1b[A",
        (false, Key::ArrowDown) => b"\x1b[B",
        (false, Key::ArrowRight) => b"\x1b[C",
        (false, Key::ArrowLeft) => b"\x1b[D",
        (false, Key::Home) => b"\x1b[H",
        (false, Key::End) => b"\x1b[F",
        (false, Key::Delete) => b"\x1b[3~",
        (false, Key::PageUp) => b"\x1b[5~",
        (false, Key::PageDown) => b"\x1b[6~",
        (false, Key::F1) => b"\x1bOP",
        (false, Key::F2) => b"\x1bOQ",
        (false, Key::F3) => b"\x1bOR",
        (false, Key::F4) => b"\x1bOS",
        (false, Key::F5) => b"\x1b[15~",
        (false, Key::F6) => b"\x1b[17~",
        (false, Key::F7) => b"\x1b[18~",
        (false, Key::F8) => b"\x1b[19~",
        (false, Key::F9) => b"\x1b[20~",
        (false, Key::F10) => b"\x1b[21~",
        (false, Key::F11) => b"\x1b[23~",
        (false, Key::F12) => b"\x1b[24~",
        _ => &[],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selection_extracts_text_across_rows() {
        let mut screen = Screen::new(20, 3, 10);
        screen.feed(b"hello world\r\nsecond line\r\nthird");
        let text = selection_text(&screen, 0, Some(((0, 0), (1, 5))));
        assert_eq!(text, "hello world\nsecond");
        let word = selection_text(&screen, 0, Some(((2, 0), (2, 4))));
        assert_eq!(word, "third");
        assert_eq!(selection_text(&screen, 0, None), "");
    }
}
