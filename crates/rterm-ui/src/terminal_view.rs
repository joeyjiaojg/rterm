//! egui terminal widget backed by `rterm_terminal::Screen`.

use egui::{Color32, Event, FontId, Key, Modifiers, Pos2, Sense, Stroke};
use rterm_terminal::{Color, Screen};
use tokio::sync::mpsc::UnboundedSender;

const PALETTE: [Color; 16] = [
    Color::Rgb(12, 12, 12),   // 0 black
    Color::Rgb(205, 49, 49),  // 1 red
    Color::Rgb(13, 188, 121), // 2 green
    Color::Rgb(229, 229, 16), // 3 yellow
    Color::Rgb(36, 114, 200), // 4 blue
    Color::Rgb(188, 63, 188), // 5 magenta
    Color::Rgb(17, 168, 205), // 6 cyan
    Color::Rgb(229, 229, 229),// 7 white
    Color::Rgb(102, 102, 102),// 8 bright black
    Color::Rgb(241, 76, 76),  // 9 bright red
    Color::Rgb(35, 209, 139), // 10 bright green
    Color::Rgb(245, 245, 67), // 11 bright yellow
    Color::Rgb(59, 142, 234), // 12 bright blue
    Color::Rgb(214, 112, 214),// 13 bright magenta
    Color::Rgb(41, 184, 219), // 14 bright cyan
    Color::Rgb(255, 255, 255),// 15 bright white
];

fn to_color32(c: Color, default: (u8, u8, u8)) -> Color32 {
    let (r, g, b) = c.to_rgba(&PALETTE, default);
    Color32::from_rgb(r, g, b)
}

pub fn draw_terminal(
    ui: &mut egui::Ui,
    screen: &mut Screen,
    input: &UnboundedSender<Vec<u8>>,
    font_size: f32,
) {
    let font = FontId::monospace(font_size);
    let char_w = ui.fonts_mut(|f| f.glyph_width(&font, 'M')).max(6.0);
    let line_h = (font_size * 1.3).max(12.0);
    let desired = egui::vec2(
        ui.available_width().max(160.0),
        ui.available_height().max(120.0),
    );
    let response = ui.allocate_response(desired, Sense::click_and_drag());
    let rect = response.rect;
    let painter = ui.painter();

    painter.rect_filled(rect, 4.0, Color32::from_rgb(18, 20, 24));
    if response.hovered() {
        painter.rect_stroke(rect, 4.0, Stroke::new(1.0, Color32::from_rgb(64, 80, 110)), egui::StrokeKind::Inside);
    }

    let cols = ((rect.width() - 8.0) / char_w).floor().max(20.0) as usize;
    let rows = ((rect.height() - 8.0) / line_h).floor().max(5.0) as usize;
    if cols != screen.cols || rows != screen.rows {
        screen.resize(cols, rows);
    }

    let origin = Pos2::new(rect.left() + 4.0, rect.top() + 4.0);
    let default_fg = (220, 224, 230);
    let default_bg = (18, 20, 24);

    for (r, row) in screen.cells.iter().enumerate() {
        let y = origin.y + r as f32 * line_h;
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
                to_color32(cell.style.fg, default_fg)
            } else {
                to_color32(cell.style.bg, default_bg)
            };
            let fg = if cell.style.inverse {
                to_color32(cell.style.bg, default_bg)
            } else {
                to_color32(cell.style.fg, default_fg)
            };
            if bg != Color32::from_rgb(default_bg.0, default_bg.1, default_bg.2) {
                painter.rect_filled(
                    egui::Rect::from_min_size(Pos2::new(x, y), egui::vec2((end - c) as f32 * char_w, line_h)),
                    0.0,
                    bg,
                );
            }
            if !run.is_empty() {
                painter.text(
                    Pos2::new(x, y),
                    egui::Align2::LEFT_TOP,
                    &run,
                    font.clone(),
                    fg,
                );
            }
            c = end;
        }
    }

    let (cr, cc) = screen.cursor_position();
    if cr < screen.rows && cc < screen.cols {
        let cursor_rect = egui::Rect::from_min_size(
            Pos2::new(origin.x + cc as f32 * char_w, origin.y + cr as f32 * line_h),
            egui::vec2(char_w, line_h),
        );
        painter.rect_filled(cursor_rect, 0.0, Color32::from_rgb(170, 190, 220));
    }

    if response.clicked() {
        response.request_focus();
    }
    if response.has_focus() {
        let events = ui.input(|i| i.events.clone());
        let mut bytes = Vec::new();
        for event in events {
            match event {
                Event::Text(text) => bytes.extend_from_slice(text.as_bytes()),
                Event::Paste(text) => bytes.extend_from_slice(text.as_bytes()),
                Event::Key { key, pressed: true, modifiers, .. } => {
                    bytes.extend_from_slice(key_bytes(key, modifiers));
                }
                _ => {}
            }
        }
        if !bytes.is_empty() {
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
        _ => &[],
    }
}
