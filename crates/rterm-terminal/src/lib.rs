//! xterm-compatible VT parser and screen model shared by the GUI and CLI.
//!
//! Supports 16/256/24-bit colours, scrollback, cursor movement, erase commands,
//! scroll regions, OSC title and OSC 52 clipboard writes.

use std::io::Write;
use vte::{Params, Parser, Perform};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Color {
    #[default]
    Default,
    Indexed(u8),
    Rgb(u8, u8, u8),
}

impl Color {
    pub fn to_rgba(self, palette: &[Color; 16], default_fg: (u8, u8, u8)) -> (u8, u8, u8) {
        match self {
            Color::Default => default_fg,
            Color::Indexed(i) => match i {
                0..=15 => palette[i as usize].to_rgba(palette, default_fg),
                16..=231 => {
                    let c = i - 16;
                    let level = |v: u8| if v == 0 { 0 } else { 55 + v * 40 };
                    (level(c / 36), level((c / 6) % 6), level(c % 6))
                }
                232..=255 => {
                    let v = 8 + (i - 232) * 10;
                    (v, v, v)
                }
            },
            Color::Rgb(r, g, b) => (r, g, b),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CellStyle {
    pub fg: Color,
    pub bg: Color,
    pub bold: bool,
    pub italic: bool,
    pub underline: bool,
    pub inverse: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cell {
    pub ch: char,
    pub style: CellStyle,
}

impl Default for Cell {
    fn default() -> Self {
        Self {
            ch: ' ',
            style: CellStyle::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TerminalEvent {
    Bell,
    Title(String),
    Clipboard(String),
    /// Bytes the emulator must write back to the application (DSR/DA replies).
    Reply(Vec<u8>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Cursor {
    row: usize,
    col: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ScrollRegion {
    top: usize,
    bottom: usize, // inclusive
}

pub struct Screen {
    pub cols: usize,
    pub rows: usize,
    pub scrollback_limit: usize,
    pub cells: Vec<Vec<Cell>>,
    pub scrollback: Vec<Vec<Cell>>,
    pub title: String,
    pub clipboard: Option<String>,
    pub events: Vec<TerminalEvent>,
    cursor: Cursor,
    saved_cursor: Option<Cursor>,
    saved_style: CellStyle,
    style: CellStyle,
    region: Option<ScrollRegion>,
    wrap_next: bool,
    parser: Parser,
    dcs: Vec<u8>,
    last_char_wide: bool,
}

impl Screen {
    pub fn new(cols: usize, rows: usize, scrollback_limit: usize) -> Self {
        let cols = cols.max(1);
        let rows = rows.max(1);
        Self {
            cols,
            rows,
            scrollback_limit,
            cells: vec![vec![Cell::default(); cols]; rows],
            scrollback: Vec::new(),
            title: String::new(),
            clipboard: None,
            events: Vec::new(),
            cursor: Cursor { row: 0, col: 0 },
            saved_cursor: None,
            saved_style: CellStyle::default(),
            style: CellStyle::default(),
            region: None,
            wrap_next: false,
            parser: Parser::new(),
            dcs: Vec::new(),
            last_char_wide: false,
        }
    }

    pub fn feed(&mut self, bytes: &[u8]) {
        let mut parser = std::mem::take(&mut self.parser);
        parser.advance(self, bytes);
        self.parser = parser;
    }

    pub fn take_events(&mut self) -> Vec<TerminalEvent> {
        std::mem::take(&mut self.events)
    }

    pub fn resize(&mut self, cols: usize, rows: usize) {
        let cols = cols.max(1);
        let rows = rows.max(1);
        if cols == self.cols && rows == self.rows {
            return;
        }
        // Reflow is deliberately simple: preserve rows, truncate or pad columns.
        for row in &mut self.cells {
            row.resize(cols, Cell::default());
        }
        while self.cells.len() < rows {
            self.cells.push(vec![Cell::default(); cols]);
        }
        self.cells.truncate(rows);
        self.cols = cols;
        self.rows = rows;
        self.cursor.row = self.cursor.row.min(rows - 1);
        self.cursor.col = self.cursor.col.min(cols - 1);
        self.region = None;
    }

    pub fn cursor_position(&self) -> (usize, usize) {
        (self.cursor.row, self.cursor.col)
    }

    pub fn plain_text(&self) -> String {
        let mut out = String::new();
        for row in &self.scrollback {
            push_row_text(row, &mut out);
        }
        for row in &self.cells {
            push_row_text(row, &mut out);
        }
        out
    }

    pub fn visible_lines(&self) -> Vec<String> {
        self.cells.iter().map(|row| row_to_string(row)).collect()
    }

    fn scroll_up(&mut self, count: usize, region: ScrollRegion) {
        for _ in 0..count {
            let line = self.cells.remove(region.top);
            self.scrollback.push(line);
            if self.scrollback.len() > self.scrollback_limit {
                self.scrollback.remove(0);
            }
            self.cells.insert(region.bottom, vec![Cell::default(); self.cols]);
        }
    }

    fn scroll_down(&mut self, count: usize, region: ScrollRegion) {
        for _ in 0..count {
            self.cells.remove(region.bottom);
            self.cells.insert(region.top, vec![Cell::default(); self.cols]);
        }
    }

    fn put_char(&mut self, ch: char) {
        let w = unicode_width::UnicodeWidthChar::width(ch).unwrap_or(0).max(1);
        if self.cursor.col + w > self.cols {
            if self.wrap_next {
                self.cursor.col = 0;
                self.line_feed();
            } else {
                self.cursor.col = self.cols - 1;
            }
            self.wrap_next = false;
        }
        let row = self.cursor.row;
        let col = self.cursor.col;
        self.cells[row][col] = Cell {
            ch,
            style: self.style,
        };
        if w > 1 && col + 1 < self.cols {
            self.cells[row][col + 1] = Cell {
                ch: '\0',
                style: self.style,
            };
        }
        self.cursor.col += w;
        self.last_char_wide = w > 1;
        if self.cursor.col >= self.cols {
            self.cursor.col = self.cols - 1;
            self.wrap_next = true;
        }
    }

    fn line_feed(&mut self) {
        let bottom = self.region.map(|r| r.bottom).unwrap_or(self.rows - 1);
        if self.cursor.row == bottom {
            let top = self.region.map(|r| r.top).unwrap_or(0);
            self.scroll_up(1, ScrollRegion { top, bottom });
        } else if self.cursor.row + 1 < self.rows {
            self.cursor.row += 1;
        }
        self.wrap_next = false;
    }

    fn reverse_index(&mut self) {
        let top = self.region.map(|r| r.top).unwrap_or(0);
        if self.cursor.row == top {
            let bottom = self.region.map(|r| r.bottom).unwrap_or(self.rows - 1);
            self.scroll_down(1, ScrollRegion { top, bottom });
        } else if self.cursor.row > 0 {
            self.cursor.row -= 1;
        }
    }

    fn clear_line(&mut self, mode: u16) {
        let row = self.cursor.row;
        match mode {
            0 => {
                for c in self.cursor.col..self.cols {
                    self.cells[row][c] = Cell::default();
                }
            }
            1 => {
                for c in 0..=self.cursor.col.min(self.cols - 1) {
                    self.cells[row][c] = Cell::default();
                }
            }
            2 => self.cells[row].fill(Cell::default()),
            _ => {}
        }
    }

    fn clear_screen(&mut self, mode: u16) {
        match mode {
            0 => {
                for c in self.cursor.col..self.cols {
                    self.cells[self.cursor.row][c] = Cell::default();
                }
                for r in self.cursor.row + 1..self.rows {
                    self.cells[r].fill(Cell::default());
                }
            }
            1 => {
                for r in 0..self.cursor.row {
                    self.cells[r].fill(Cell::default());
                }
                for c in 0..=self.cursor.col.min(self.cols - 1) {
                    self.cells[self.cursor.row][c] = Cell::default();
                }
            }
            2 | 3 => {
                for r in 0..self.rows {
                    self.cells[r].fill(Cell::default());
                }
                if mode == 3 {
                    self.scrollback.clear();
                }
            }
            _ => {}
        }
    }

    fn apply_sgr(&mut self, params: &Params) {
        if params.is_empty() {
            self.style = CellStyle::default();
            return;
        }
        let mut i = 0;
        while i < params.len() {
            let first = param(params, i).unwrap_or(0);
            match first {
                0 => self.style = CellStyle::default(),
                1 => self.style.bold = true,
                2 => self.style.italic = true, // faint approximated as dim/italic
                3 => self.style.italic = true,
                4 => self.style.underline = true,
                7 => self.style.inverse = true,
                22 => {
                    self.style.bold = false;
                    self.style.italic = false;
                }
                23 => self.style.italic = false,
                24 => self.style.underline = false,
                27 => self.style.inverse = false,
                30..=37 => self.style.fg = Color::Indexed((first - 30) as u8),
                38 => {
                    if let Some((color, step)) = parse_extended_color(params, i) {
                        self.style.fg = color;
                        i += step;
                    }
                }
                39 => self.style.fg = Color::Default,
                40..=47 => self.style.bg = Color::Indexed((first - 40) as u8),
                48 => {
                    if let Some((color, step)) = parse_extended_color(params, i) {
                        self.style.bg = color;
                        i += step;
                    }
                }
                49 => self.style.bg = Color::Default,
                90..=97 => self.style.fg = Color::Indexed((first - 90 + 8) as u8),
                100..=107 => self.style.bg = Color::Indexed((first - 100 + 8) as u8),
                _ => {}
            }
            i += 1;
        }
    }

    fn dsr(&mut self, params: &Params) {
        match param(params, 0).unwrap_or(0) {
            5 => self.events.push(TerminalEvent::Reply(b"\x1b[0n".to_vec())),
            6 => {
                // 1-based row;column, like every VT. ConPTY waits for this
                // reply before it emits anything, so skipping it freezes shells.
                let reply = format!("\x1b[{};{}R", self.cursor.row + 1, self.cursor.col + 1);
                self.events.push(TerminalEvent::Reply(reply.into_bytes()));
            }
            _ => {}
        }
    }
}

fn param(params: &Params, idx: usize) -> Option<u16> {
    params.iter().nth(idx)?.first().copied()
}

fn parse_extended_color(params: &Params, idx: usize) -> Option<(Color, usize)> {
    let mode = param(params, idx + 1)?;
    match mode {
        5 => Some((Color::Indexed(param(params, idx + 2)? as u8), 2)),
        2 => Some((
            Color::Rgb(
                param(params, idx + 2)? as u8,
                param(params, idx + 3)? as u8,
                param(params, idx + 4)? as u8,
            ),
            4,
        )),
        _ => None,
    }
}

fn row_to_string(row: &[Cell]) -> String {
    let mut s = String::new();
    for c in row {
        if c.ch != '\0' {
            s.push(c.ch);
        }
    }
    s.trim_end().to_string()
}

fn push_row_text(row: &[Cell], out: &mut String) {
    out.push_str(&row_to_string(row));
    out.push('\n');
}

impl Perform for Screen {
    fn print(&mut self, c: char) {
        if self.last_char_wide && self.cursor.col > 0 {
            self.last_char_wide = false;
        }
        self.put_char(c);
    }

    fn execute(&mut self, byte: u8) {
        match byte {
            0x07 => self.events.push(TerminalEvent::Bell),
            0x08 => self.cursor.col = self.cursor.col.saturating_sub(1),
            0x09 => {
                let next = ((self.cursor.col / 8) + 1) * 8;
                self.cursor.col = next.min(self.cols - 1);
            }
            0x0a | 0x0b | 0x0c => self.line_feed(),
            0x0d => {
                self.cursor.col = 0;
                self.wrap_next = false;
            }
            0x0e | 0x0f => {}
            _ => {}
        }
    }

    fn hook(&mut self, _params: &Params, _intermediates: &[u8], _ignore: bool, _action: char) {
        self.dcs.clear();
    }

    fn put(&mut self, byte: u8) {
        if self.dcs.len() < 4096 {
            self.dcs.push(byte);
        }
    }

    fn unhook(&mut self) {
        self.dcs.clear();
    }

    fn osc_dispatch(&mut self, params: &[&[u8]], _bell_terminated: bool) {
        let mut parts = params.iter().map(|p| String::from_utf8_lossy(p).into_owned());
        let Some(code) = parts.next() else { return };
        match code.as_str() {
            "0" | "2" => {
                if let Some(title) = parts.next() {
                    self.title = title.clone();
                    self.events.push(TerminalEvent::Title(title));
                }
            }
            "52" => {
                // OSC 52 ... ; <base64 clipboard>
                let payload = params.last().map(|p| String::from_utf8_lossy(p).into_owned());
                if let Some(b64) = payload {
                    if let Ok(bytes) = base64_decode(&b64) {
                        if let Ok(text) = String::from_utf8(bytes) {
                            self.clipboard = Some(text.clone());
                            self.events.push(TerminalEvent::Clipboard(text));
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fn csi_dispatch(&mut self, params: &Params, intermediates: &[u8], _ignore: bool, action: char) {
        let p = |i: usize, default: usize| -> usize {
            param(params, i).unwrap_or(default as u16) as usize
        };
        let private = intermediates.first().copied().unwrap_or(0);
        match (private, action) {
            (0, '@') => {
                let n = p(0, 1).max(1);
                for _ in 0..n {
                    let row = self.cursor.row;
                    self.cells[row].insert(self.cursor.col, Cell::default());
                    self.cells[row].pop();
                }
            }
            (0, 'A') => self.cursor.row = self.cursor.row.saturating_sub(p(0, 1).max(1)),
            (0, 'B') => self.cursor.row = (self.cursor.row + p(0, 1).max(1)).min(self.rows - 1),
            (0, 'C') => self.cursor.col = (self.cursor.col + p(0, 1).max(1)).min(self.cols - 1),
            (0, 'D') => self.cursor.col = self.cursor.col.saturating_sub(p(0, 1).max(1)),
            (0, 'E') => {
                self.cursor.row = (self.cursor.row + p(0, 1).max(1)).min(self.rows - 1);
                self.cursor.col = 0;
            }
            (0, 'F') => {
                self.cursor.row = self.cursor.row.saturating_sub(p(0, 1).max(1));
                self.cursor.col = 0;
            }
            (0, 'G') | (0, '`') => self.cursor.col = p(0, 1).saturating_sub(1).min(self.cols - 1),
            (0, 'H') | (0, 'f') => {
                self.cursor.row = p(0, 1).saturating_sub(1).min(self.rows - 1);
                self.cursor.col = p(1, 1).saturating_sub(1).min(self.cols - 1);
                self.wrap_next = false;
            }
            (0, 'J') => self.clear_screen(p(0, 0) as u16),
            (0, 'K') => self.clear_line(p(0, 0) as u16),
            (0, 'L') => {
                for _ in 0..p(0, 1).max(1) {
                    self.cells.remove(self.cursor.row);
                    self.cells.insert(self.cursor.row, vec![Cell::default(); self.cols]);
                }
            }
            (0, 'M') => {
                for _ in 0..p(0, 1).max(1) {
                    self.cells.remove(self.cursor.row);
                    if self.cursor.row + 1 < self.rows {
                        self.cells.insert(self.cursor.row, vec![Cell::default(); self.cols]);
                    } else {
                        self.cells.push(vec![Cell::default(); self.cols]);
                    }
                }
            }
            (0, 'P') => {
                let n = p(0, 1).max(1).min(self.cols - self.cursor.col);
                for _ in 0..n {
                    self.cells[self.cursor.row].remove(self.cursor.col);
                    self.cells[self.cursor.row].push(Cell::default());
                }
            }
            (0, 'S') => {
                let top = self.region.map(|r| r.top).unwrap_or(0);
                let bottom = self.region.map(|r| r.bottom).unwrap_or(self.rows - 1);
                self.scroll_up(p(0, 1).max(1), ScrollRegion { top, bottom });
            }
            (0, 'T') => {
                let top = self.region.map(|r| r.top).unwrap_or(0);
                let bottom = self.region.map(|r| r.bottom).unwrap_or(self.rows - 1);
                self.scroll_down(p(0, 1).max(1), ScrollRegion { top, bottom });
            }
            (0, 'X') => {
                let n = p(0, 1).max(1).min(self.cols - self.cursor.col);
                for c in self.cursor.col..self.cursor.col + n {
                    self.cells[self.cursor.row][c] = Cell::default();
                }
            }
            (0, 'd') => self.cursor.row = p(0, 1).saturating_sub(1).min(self.rows - 1),
            (0, 'm') => self.apply_sgr(params),
            (0, 'n') => self.dsr(params),
            (0, 'c') => self.events.push(TerminalEvent::Reply(b"\x1b[?62;22c".to_vec())),
            (b'>', 'c') => self.events.push(TerminalEvent::Reply(b"\x1b[>0;10;1c".to_vec())),
            (0, 'r') => {
                let top = p(0, 1).saturating_sub(1).min(self.rows - 1);
                let bottom = p(1, self.rows).saturating_sub(1).min(self.rows - 1);
                if bottom > top {
                    self.region = Some(ScrollRegion { top, bottom });
                    self.cursor.row = top;
                    self.cursor.col = 0;
                } else {
                    self.region = None;
                }
            }
            (0, 's') => self.saved_cursor = Some(self.cursor),
            (0, 'u') => {
                if let Some(c) = self.saved_cursor {
                    self.cursor = c;
                }
            }
            (0, 'h' | 'l') => {
                // DEC private modes (e.g. ?1049 alt screen, ?25 cursor) are
                // accepted without failing; alt-screen is approximated in place.
            }
            _ => {}
        }
    }

    fn esc_dispatch(&mut self, intermediates: &[u8], _ignore: bool, byte: u8) {
        match (intermediates.first().copied(), byte) {
            (None, b'7') => {
                self.saved_cursor = Some(self.cursor);
                self.saved_style = self.style;
            }
            (None, b'8') => {
                if let Some(c) = self.saved_cursor {
                    self.cursor = c;
                }
                self.style = self.saved_style;
            }
            (None, b'D') => self.reverse_index(),
            (None, b'E') => {
                self.cursor.col = 0;
                self.line_feed();
            }
            (None, b'M') => self.reverse_index(),
            (None, b'c') => {
                self.style = CellStyle::default();
                self.region = None;
            }
            _ => {}
        }
    }
}

fn base64_decode(input: &str) -> Result<Vec<u8>, ()> {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let clean: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace() && *b != b'=')
        .collect();
    if clean.len() % 4 == 1 {
        return Err(());
    }
    let mut out = Vec::with_capacity(clean.len() * 3 / 4);
    for chunk in clean.chunks(4) {
        let mut acc = 0u32;
        let mut bits = 0;
        for &b in chunk {
            let v = TABLE.iter().position(|&x| x == b).ok_or(())? as u32;
            acc = (acc << 6) | v;
            bits += 6;
        }
        let bytes = bits / 8;
        for i in 0..bytes {
            out.push((acc >> (bits - 8 * (i + 1))) as u8);
        }
    }
    Ok(out)
}

/// Encode clipboard content as OSC 52 payload to send to the remote terminal.
pub fn osc52_encode(text: &str) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let data = text.as_bytes();
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// Render the visible screen to an SVG-like ANSI text dump (useful for CLI/tests).
pub fn dump_ansi(screen: &Screen, writer: &mut impl Write) -> std::io::Result<()> {
    for row in &screen.cells {
        for cell in row {
            if cell.ch != '\0' {
                write!(writer, "{}", cell.ch)?;
            }
        }
        writeln!(writer)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_color_and_cursor_sequences() {
        let mut s = Screen::new(20, 5, 100);
        s.feed(b"\x1b[2J\x1b[1;1H\x1b[1;31mHello\x1b[0m \x1b[38;2;12;34;56mRGB\x1b[0m!\x1b[2;3HX");
        assert_eq!(s.cells[0][0].ch, 'H');
        assert_eq!(s.cells[0][0].style.fg, Color::Indexed(1));
        assert_eq!(s.cells[0][6].style.fg, Color::Rgb(12, 34, 56));
        assert_eq!(s.cells[1][2].ch, 'X');
        assert_eq!(s.cursor_position(), (1, 3));
        assert!(s.visible_lines()[0].starts_with("Hello RGB!"));
    }

    #[test]
    fn scrollback_and_osc52() {
        let mut s = Screen::new(10, 2, 10);
        s.feed(b"line1\r\nline2\r\nline3\r\n");
        assert_eq!(s.scrollback.len(), 2);
        assert_eq!(s.scrollback[0][0].ch, 'l');
        s.feed(b"\x1b]52;c;aGVsbG8=\x07");
        assert_eq!(s.clipboard.as_deref(), Some("hello"));
        assert_eq!(osc52_encode("hello"), "aGVsbG8=");
    }

    #[test]
    fn resize_preserves_content() {
        let mut s = Screen::new(10, 3, 10);
        s.feed(b"abc");
        s.resize(20, 6);
        assert_eq!(s.cols, 20);
        assert_eq!(s.cells.len(), 6);
        assert_eq!(s.cells[0][0].ch, 'a');
    }

    #[test]
    fn replies_to_cursor_position_and_device_attributes() {
        let mut s = Screen::new(10, 4, 10);
        s.feed(b"ab\x1b[6n");
        let events = s.take_events();
        assert_eq!(events, vec![TerminalEvent::Reply(b"\x1b[1;3R".to_vec())]);
        s.feed(b"\x1b[5n\x1b[c");
        let events = s.take_events();
        assert_eq!(events.len(), 2);
        assert!(matches!(&events[0], TerminalEvent::Reply(b) if b == b"\x1b[0n"));
        assert!(matches!(&events[1], TerminalEvent::Reply(b) if b.starts_with(b"\x1b[?")));
    }
}
