//! Pure-Rust VT100/ANSI/xterm cell grid, geometric Braille decoder, tmux DCS
//! passthrough unwrapper, and untrusted display-only `OSC 7701` extractor
//! (Stratum D28 / ADR-2046).
//!
//! Zero browser dependencies: runs natively under `cargo test` and compiles to
//! `wasm32-unknown-unknown` for `<canvas>` rendering.

use std::collections::VecDeque;

use base64::Engine as _;
use serde::{Deserialize, Serialize};

/// Private OSC namespace reserved for Stratum face, voice and telemetry
/// side-channel updates (D28 item 5).
pub const OSC_STRATUM_NAMESPACE: &str = "7701";

/// Maximum decoded UTF-8 payload accepted per `OSC 7701` sequence: 4 KiB.
pub const MAX_OSC_PAYLOAD_BYTES: usize = 4096;

/// Maximum number of host telemetry rows accepted in one `OSC 7701 ; telemetry`
/// update.
pub const MAX_TELEMETRY_HOSTS: usize = 16;

/// Capybara avatar pose names matching `stratum-animation::Pose`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VoicePose {
    /// Breathing quietly.
    Idle,
    /// Ears pricked forward.
    Listening,
    /// Paw on chin.
    Thinking,
    /// Moving jaw and sound waves.
    Speaking,
    /// Bouncing with raised paws.
    Delighted,
    /// Wide-eyed recoil.
    Startled,
    /// Hiding behind paws.
    Shy,
    /// Nodding off.
    Sleepy,
}

impl VoicePose {
    /// All eight poses in canonical presentation order.
    pub const ALL: [Self; 8] = [
        Self::Idle,
        Self::Listening,
        Self::Thinking,
        Self::Speaking,
        Self::Delighted,
        Self::Startled,
        Self::Shy,
        Self::Sleepy,
    ];

    /// Parses an `OSC 7701 ; pose ; <name>` value strictly.
    pub fn from_osc_name(name: &str) -> Option<Self> {
        match name.trim() {
            "idle" => Some(Self::Idle),
            "listening" => Some(Self::Listening),
            "thinking" => Some(Self::Thinking),
            "speaking" => Some(Self::Speaking),
            "delighted" => Some(Self::Delighted),
            "startled" => Some(Self::Startled),
            "shy" => Some(Self::Shy),
            "sleepy" => Some(Self::Sleepy),
            _ => None,
        }
    }

    /// Lowercase label.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Listening => "listening",
            Self::Thinking => "thinking",
            Self::Speaking => "speaking",
            Self::Delighted => "delighted",
            Self::Startled => "startled",
            Self::Shy => "shy",
            Self::Sleepy => "sleepy",
        }
    }
}

/// One federated host telemetry reading (either from `OSC 7701 ; telemetry` or
/// a browser reachability probe).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetryHost {
    /// Sanitised ASCII host alias.
    pub name: String,
    /// Sample age in seconds (samples > 150s stale, > 330s amber).
    #[serde(default)]
    pub age_secs: u64,
    /// CPU utilisation percentage (0..=100).
    #[serde(default)]
    pub cpu_pct: u8,
    /// RAM utilisation percentage (0..=100).
    #[serde(default)]
    pub ram_pct: u8,
    /// Optional reachability flag from a browser probe.
    #[serde(default)]
    pub reachable: Option<bool>,
    /// Optional round-trip probe latency in milliseconds.
    #[serde(default)]
    pub rtt_ms: Option<u32>,
}

/// Display-only events emitted by a workspace over `OSC 7701`.
///
/// Treated strictly as untrusted pane output: may only update the capybara
/// face, enqueue local TTS speech, or refresh graphical telemetry. Never
/// executes commands, opens URLs, or sends input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Osc7701Event {
    /// Change the capybara face pose.
    Pose(VoicePose),
    /// Speak sanitised UTF-8 text locally.
    Say(String),
    /// Refresh federated host telemetry snapshots.
    Telemetry(Vec<TelemetryHost>),
}

/// Terminal foreground/background colour.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TermColor {
    /// Use the active BBS phosphor foreground/background.
    #[default]
    Default,
    /// Standard 256-colour palette index.
    Indexed(u8),
    /// 24-bit truecolour RGB.
    Rgb(u8, u8, u8),
}

/// One character cell in the terminal grid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TermCell {
    /// Unicode scalar drawn in this cell.
    pub ch: char,
    /// Foreground colour.
    pub fg: TermColor,
    /// Background colour.
    pub bg: TermColor,
    /// Bold / bright intensity.
    pub bold: bool,
    /// Dimmed intensity.
    pub dim: bool,
    /// Reverse video.
    pub inverse: bool,
}

impl Default for TermCell {
    fn default() -> Self {
        Self {
            ch: ' ',
            fg: TermColor::Default,
            bg: TermColor::Default,
            bold: false,
            dim: false,
            inverse: false,
        }
    }
}

/// Decodes a Unicode Braille pattern (`U+2800..=U+28FF`) into its 8-bit dot
/// mask for crisp geometric 2×4 `<canvas>` rendering without font fallbacks.
///
/// Bit layout (standard Unicode Braille):
/// - Left column top-to-bottom: bits `0, 1, 2, 6`
/// - Right column top-to-bottom: bits `3, 4, 5, 7`
pub fn braille_dots(ch: char) -> Option<u8> {
    let code = ch as u32;
    if (0x2800..=0x28FF).contains(&code) {
        Some((code - 0x2800) as u8)
    } else {
        None
    }
}

/// Strips control characters and collapses stray whitespace from untrusted
/// display/speech strings.
pub fn sanitise_osc_text(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_control() || *c == ' ')
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Parses the body of an `OSC` sequence (`7701 ; <verb> ; <payload>`).
pub fn parse_osc_7701(body: &str) -> Option<Osc7701Event> {
    let mut parts = body.splitn(3, ';');
    let ns = parts.next()?.trim();
    if ns != OSC_STRATUM_NAMESPACE {
        return None;
    }
    let verb = parts.next()?.trim();
    let payload = parts.next().unwrap_or("").trim();
    match verb {
        "pose" => VoicePose::from_osc_name(payload).map(Osc7701Event::Pose),
        "say" => {
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(payload.as_bytes())
                .ok()?;
            if decoded.len() > MAX_OSC_PAYLOAD_BYTES {
                return None;
            }
            let text = std::str::from_utf8(&decoded).ok()?;
            let clean = sanitise_osc_text(text);
            if clean.is_empty() {
                None
            } else {
                Some(Osc7701Event::Say(clean))
            }
        }
        "telemetry" => {
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(payload.as_bytes())
                .ok()?;
            if decoded.len() > MAX_OSC_PAYLOAD_BYTES {
                return None;
            }
            let parsed: Vec<TelemetryHost> = serde_json::from_slice(&decoded).ok()?;
            let hosts: Vec<TelemetryHost> = parsed
                .into_iter()
                .take(MAX_TELEMETRY_HOSTS)
                .filter_map(|mut h| {
                    h.name = h
                        .name
                        .chars()
                        .filter(|c| c.is_ascii_graphic() || *c == ' ')
                        .take(32)
                        .collect::<String>()
                        .trim()
                        .to_owned();
                    if h.name.is_empty() {
                        return None;
                    }
                    h.cpu_pct = h.cpu_pct.min(100);
                    h.ram_pct = h.ram_pct.min(100);
                    Some(h)
                })
                .collect();
            if hosts.is_empty() {
                None
            } else {
                Some(Osc7701Event::Telemetry(hosts))
            }
        }
        _ => None,
    }
}

/// Unwraps tmux DCS passthrough (`tmux;<payload>` with doubled ESC `0x1b 0x1b`
/// collapsed to single `0x1b`) and checks for embedded `OSC 7701`.
fn parse_dcs_passthrough(raw: &[u8]) -> Option<Osc7701Event> {
    let payload = raw.strip_prefix(b"tmux;")?;
    let mut unescaped = Vec::with_capacity(payload.len());
    let mut i = 0;
    while i < payload.len() {
        if payload[i] == 0x1b && i + 1 < payload.len() && payload[i + 1] == 0x1b {
            unescaped.push(0x1b);
            i += 2;
        } else {
            unescaped.push(payload[i]);
            i += 1;
        }
    }
    // Expect ESC ] <body> (BEL | ESC \)
    let rest = unescaped.strip_prefix(b"\x1b]")?;
    let body = rest
        .strip_suffix(b"\x1b\\")
        .or_else(|| rest.strip_suffix(b"\x07"))
        .unwrap_or(rest);
    let text = std::str::from_utf8(body).ok()?;
    parse_osc_7701(text)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParseState {
    Ground,
    Escape,
    Csi,
    Osc,
    OscEsc,
    Dcs,
    DcsEsc,
    Utf8 { expected: u8 },
}

/// Pure-Rust VT100/ANSI/xterm terminal state with scrollback and `OSC 7701`
/// event extraction.
#[derive(Debug, Clone)]
pub struct VtTerminal {
    cols: usize,
    rows: usize,
    cells: Vec<TermCell>,
    scrollback: VecDeque<Vec<TermCell>>,
    max_scrollback: usize,
    cursor_x: usize,
    cursor_y: usize,
    saved_cursor: (usize, usize),
    fg: TermColor,
    bg: TermColor,
    bold: bool,
    dim: bool,
    inverse: bool,
    state: ParseState,
    buf: Vec<u8>,
    utf8_buf: [u8; 4],
    utf8_len: usize,
    events: VecDeque<Osc7701Event>,
}

impl VtTerminal {
    /// Creates a blank terminal of `cols × rows`.
    pub fn new(cols: usize, rows: usize) -> Self {
        let cols = cols.clamp(10, 240);
        let rows = rows.clamp(4, 100);
        Self {
            cols,
            rows,
            cells: vec![TermCell::default(); cols * rows],
            scrollback: VecDeque::new(),
            max_scrollback: 400,
            cursor_x: 0,
            cursor_y: 0,
            saved_cursor: (0, 0),
            fg: TermColor::Default,
            bg: TermColor::Default,
            bold: false,
            dim: false,
            inverse: false,
            state: ParseState::Ground,
            buf: Vec::with_capacity(256),
            utf8_buf: [0; 4],
            utf8_len: 0,
            events: VecDeque::new(),
        }
    }

    /// Current width in columns.
    pub fn cols(&self) -> usize {
        self.cols
    }

    /// Current height in rows.
    pub fn rows(&self) -> usize {
        self.rows
    }

    /// Current cursor `(col, row)`.
    pub fn cursor(&self) -> (usize, usize) {
        (self.cursor_x, self.cursor_y)
    }

    /// Cell at `(col, row)`.
    pub fn cell(&self, col: usize, row: usize) -> TermCell {
        if col < self.cols && row < self.rows {
            self.cells[row * self.cols + col]
        } else {
            TermCell::default()
        }
    }

    /// Number of scrollback lines retained above the viewport.
    pub fn scrollback_len(&self) -> usize {
        self.scrollback.len()
    }

    /// Returns a visible row taking `scroll_offset` lines back into scrollback
    /// (`0` = live bottom screen).
    pub fn visible_row(&self, row: usize, scroll_offset: usize) -> Vec<TermCell> {
        let sb_len = self.scrollback.len();
        let offset = scroll_offset.min(sb_len);
        if offset == 0 {
            let start = row * self.cols;
            if start + self.cols <= self.cells.len() {
                return self.cells[start..start + self.cols].to_vec();
            }
            return vec![TermCell::default(); self.cols];
        }
        let total_idx = sb_len - offset + row;
        if total_idx < sb_len {
            let mut line = self.scrollback[total_idx].clone();
            line.resize(self.cols, TermCell::default());
            line
        } else {
            let live_row = total_idx - sb_len;
            let start = live_row * self.cols;
            if start + self.cols <= self.cells.len() {
                self.cells[start..start + self.cols].to_vec()
            } else {
                vec![TermCell::default(); self.cols]
            }
        }
    }

    /// Drains any `OSC 7701` events extracted during [`feed`](Self::feed).
    pub fn drain_osc_events(&mut self) -> Vec<Osc7701Event> {
        self.events.drain(..).collect()
    }

    /// Resizes the grid, preserving top-left content cleanly.
    pub fn resize(&mut self, new_cols: usize, new_rows: usize) {
        let new_cols = new_cols.clamp(10, 240);
        let new_rows = new_rows.clamp(4, 100);
        if new_cols == self.cols && new_rows == self.rows {
            return;
        }
        let mut next = vec![TermCell::default(); new_cols * new_rows];
        let copy_rows = self.rows.min(new_rows);
        let copy_cols = self.cols.min(new_cols);
        for r in 0..copy_rows {
            for c in 0..copy_cols {
                next[r * new_cols + c] = self.cells[r * self.cols + c];
            }
        }
        self.cols = new_cols;
        self.rows = new_rows;
        self.cells = next;
        self.cursor_x = self.cursor_x.min(new_cols - 1);
        self.cursor_y = self.cursor_y.min(new_rows - 1);
    }

    /// Clears the screen and resets cursor to `(0, 0)`.
    pub fn clear(&mut self) {
        self.cells.fill(TermCell::default());
        self.cursor_x = 0;
        self.cursor_y = 0;
    }

    /// Feeds raw PTY bytes into the terminal.
    pub fn feed(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.step(b);
        }
    }

    /// Extracts plain UTF-8 lines of the active screen (handy for tests and accessibility).
    pub fn screen_text(&self) -> Vec<String> {
        (0..self.rows)
            .map(|r| {
                let start = r * self.cols;
                self.cells[start..start + self.cols]
                    .iter()
                    .map(|c| c.ch)
                    .collect::<String>()
                    .trim_end()
                    .to_owned()
            })
            .collect()
    }

    fn step(&mut self, b: u8) {
        match self.state {
            ParseState::Ground => self.step_ground(b),
            ParseState::Utf8 { expected } => {
                if (b & 0xC0) == 0x80 && self.utf8_len < 4 {
                    self.utf8_buf[self.utf8_len] = b;
                    self.utf8_len += 1;
                    if self.utf8_len == expected as usize {
                        if let Ok(s) = std::str::from_utf8(&self.utf8_buf[..self.utf8_len]) {
                            if let Some(ch) = s.chars().next() {
                                self.put_char(ch);
                            }
                        }
                        self.utf8_len = 0;
                        self.state = ParseState::Ground;
                    }
                } else {
                    self.utf8_len = 0;
                    self.state = ParseState::Ground;
                    self.step_ground(b);
                }
            }
            ParseState::Escape => match b {
                b'[' => {
                    self.buf.clear();
                    self.state = ParseState::Csi;
                }
                b']' => {
                    self.buf.clear();
                    self.state = ParseState::Osc;
                }
                b'P' => {
                    self.buf.clear();
                    self.state = ParseState::Dcs;
                }
                b'7' => {
                    self.saved_cursor = (self.cursor_x, self.cursor_y);
                    self.state = ParseState::Ground;
                }
                b'8' => {
                    self.cursor_x = self.saved_cursor.0.min(self.cols - 1);
                    self.cursor_y = self.saved_cursor.1.min(self.rows - 1);
                    self.state = ParseState::Ground;
                }
                b'c' => {
                    self.reset_attrs();
                    self.clear();
                    self.state = ParseState::Ground;
                }
                b'(' | b')' => {
                    // Charset designator — consume next byte cleanly via ground fallback.
                    self.state = ParseState::Ground;
                }
                _ => self.state = ParseState::Ground,
            },
            ParseState::Csi => {
                if (0x40..=0x7E).contains(&b) {
                    let params = std::mem::take(&mut self.buf);
                    self.exec_csi(&params, b);
                    self.state = ParseState::Ground;
                } else if self.buf.len() < 128 {
                    self.buf.push(b);
                }
            }
            ParseState::Osc => match b {
                0x07 => {
                    let body = std::mem::take(&mut self.buf);
                    if let Ok(text) = std::str::from_utf8(&body) {
                        if let Some(ev) = parse_osc_7701(text) {
                            self.events.push_back(ev);
                        }
                    }
                    self.state = ParseState::Ground;
                }
                0x1b => self.state = ParseState::OscEsc,
                _ => {
                    if self.buf.len() < MAX_OSC_PAYLOAD_BYTES * 2 {
                        self.buf.push(b);
                    }
                }
            },
            ParseState::OscEsc => {
                if b == b'\\' {
                    let body = std::mem::take(&mut self.buf);
                    if let Ok(text) = std::str::from_utf8(&body) {
                        if let Some(ev) = parse_osc_7701(text) {
                            self.events.push_back(ev);
                        }
                    }
                }
                self.state = ParseState::Ground;
            }
            ParseState::Dcs => match b {
                0x1b => self.state = ParseState::DcsEsc,
                _ => {
                    if self.buf.len() < MAX_OSC_PAYLOAD_BYTES * 2 {
                        self.buf.push(b);
                    }
                }
            },
            ParseState::DcsEsc => {
                if b == b'\\' {
                    let raw = std::mem::take(&mut self.buf);
                    if let Some(ev) = parse_dcs_passthrough(&raw) {
                        self.events.push_back(ev);
                    }
                    self.state = ParseState::Ground;
                } else {
                    // Doubled ESC inside tmux DCS passthrough stays inside DCS.
                    if self.buf.len() + 2 < MAX_OSC_PAYLOAD_BYTES * 2 {
                        self.buf.push(0x1b);
                        self.buf.push(b);
                    }
                    self.state = ParseState::Dcs;
                }
            }
        }
    }

    fn step_ground(&mut self, b: u8) {
        match b {
            0x1b => self.state = ParseState::Escape,
            b'\r' => self.cursor_x = 0,
            b'\n' => self.line_feed(),
            0x08 => self.cursor_x = self.cursor_x.saturating_sub(1),
            b'\t' => {
                let next_tab = ((self.cursor_x / 8) + 1) * 8;
                self.cursor_x = next_tab.min(self.cols - 1);
            }
            0x00..=0x1f | 0x7f => {}
            0x20..=0x7e => self.put_char(b as char),
            _ => {
                let expected = if (b & 0xE0) == 0xC0 {
                    2
                } else if (b & 0xF0) == 0xE0 {
                    3
                } else if (b & 0xF8) == 0xF0 {
                    4
                } else {
                    0
                };
                if expected >= 2 {
                    self.utf8_buf[0] = b;
                    self.utf8_len = 1;
                    self.state = ParseState::Utf8 { expected };
                }
            }
        }
    }

    fn put_char(&mut self, ch: char) {
        if self.cursor_x >= self.cols {
            self.cursor_x = 0;
            self.line_feed();
        }
        let idx = self.cursor_y * self.cols + self.cursor_x;
        if idx < self.cells.len() {
            self.cells[idx] = TermCell {
                ch,
                fg: self.fg,
                bg: self.bg,
                bold: self.bold,
                dim: self.dim,
                inverse: self.inverse,
            };
        }
        self.cursor_x += 1;
    }

    fn line_feed(&mut self) {
        if self.cursor_y + 1 < self.rows {
            self.cursor_y += 1;
        } else {
            let top = self.cells[..self.cols].to_vec();
            if self.scrollback.len() >= self.max_scrollback {
                self.scrollback.pop_front();
            }
            self.scrollback.push_back(top);
            self.cells.copy_within(self.cols.., 0);
            let last_start = (self.rows - 1) * self.cols;
            self.cells[last_start..].fill(TermCell::default());
        }
    }

    fn reset_attrs(&mut self) {
        self.fg = TermColor::Default;
        self.bg = TermColor::Default;
        self.bold = false;
        self.dim = false;
        self.inverse = false;
    }

    fn exec_csi(&mut self, raw_params: &[u8], cmd: u8) {
        let text = std::str::from_utf8(raw_params).unwrap_or("");
        if let Some(private) = text.strip_prefix('?') {
            let code: usize = private.parse().unwrap_or(0);
            if matches!(code, 1049 | 47 | 1047) && (cmd == b'h' || cmd == b'l') {
                self.clear();
            }
            return;
        }
        let nums: Vec<usize> = if text.is_empty() {
            Vec::new()
        } else {
            text.split(';')
                .map(|p| p.parse::<usize>().unwrap_or(0))
                .collect()
        };
        let p1 = nums.first().copied().unwrap_or(0);
        let p2 = nums.get(1).copied().unwrap_or(0);
        match cmd {
            b'H' | b'f' => {
                let row = p1.saturating_sub(1).min(self.rows - 1);
                let col = p2.saturating_sub(1).min(self.cols - 1);
                self.cursor_y = row;
                self.cursor_x = col;
            }
            b'A' => self.cursor_y = self.cursor_y.saturating_sub(p1.max(1)),
            b'B' => self.cursor_y = (self.cursor_y + p1.max(1)).min(self.rows - 1),
            b'C' => self.cursor_x = (self.cursor_x + p1.max(1)).min(self.cols - 1),
            b'D' => self.cursor_x = self.cursor_x.saturating_sub(p1.max(1)),
            b'G' => self.cursor_x = p1.saturating_sub(1).min(self.cols - 1),
            b'd' => self.cursor_y = p1.saturating_sub(1).min(self.rows - 1),
            b'J' => match p1 {
                2 | 3 => self.cells.fill(TermCell::default()),
                0 => {
                    let start = self.cursor_y * self.cols + self.cursor_x.min(self.cols);
                    if start < self.cells.len() {
                        self.cells[start..].fill(TermCell::default());
                    }
                }
                1 => {
                    let end = (self.cursor_y * self.cols + self.cursor_x + 1).min(self.cells.len());
                    self.cells[..end].fill(TermCell::default());
                }
                _ => {}
            },
            b'K' => {
                let row_start = self.cursor_y * self.cols;
                let row_end = row_start + self.cols;
                let cx = self.cursor_x.min(self.cols);
                match p1 {
                    0 => self.cells[row_start + cx..row_end].fill(TermCell::default()),
                    1 => self.cells[row_start..(row_start + cx + 1).min(row_end)]
                        .fill(TermCell::default()),
                    2 => self.cells[row_start..row_end].fill(TermCell::default()),
                    _ => {}
                }
            }
            b's' => self.saved_cursor = (self.cursor_x, self.cursor_y),
            b'u' => {
                self.cursor_x = self.saved_cursor.0.min(self.cols - 1);
                self.cursor_y = self.saved_cursor.1.min(self.rows - 1);
            }
            b'm' => self.apply_sgr(&nums),
            _ => {}
        }
    }

    fn apply_sgr(&mut self, nums: &[usize]) {
        if nums.is_empty() {
            self.reset_attrs();
            return;
        }
        let mut i = 0;
        while i < nums.len() {
            match nums[i] {
                0 => self.reset_attrs(),
                1 => self.bold = true,
                2 => self.dim = true,
                7 => self.inverse = true,
                22 => {
                    self.bold = false;
                    self.dim = false;
                }
                27 => self.inverse = false,
                30..=37 => self.fg = TermColor::Indexed((nums[i] - 30) as u8),
                39 => self.fg = TermColor::Default,
                40..=47 => self.bg = TermColor::Indexed((nums[i] - 40) as u8),
                49 => self.bg = TermColor::Default,
                90..=97 => self.fg = TermColor::Indexed((nums[i] - 90 + 8) as u8),
                100..=107 => self.bg = TermColor::Indexed((nums[i] - 100 + 8) as u8),
                38 | 48 => {
                    let is_fg = nums[i] == 38;
                    if i + 2 < nums.len() && nums[i + 1] == 5 {
                        let c = TermColor::Indexed(nums[i + 2].min(255) as u8);
                        if is_fg {
                            self.fg = c;
                        } else {
                            self.bg = c;
                        }
                        i += 2;
                    } else if i + 4 < nums.len() && nums[i + 1] == 2 {
                        let c = TermColor::Rgb(
                            nums[i + 2].min(255) as u8,
                            nums[i + 3].min(255) as u8,
                            nums[i + 4].min(255) as u8,
                        );
                        if is_fg {
                            self.fg = c;
                        } else {
                            self.bg = c;
                        }
                        i += 4;
                    }
                }
                _ => {}
            }
            i += 1;
        }
    }
}

/// Generates a synthetic BBS-styled Stratum demo PTY stream (including ANSI
/// status bar, Braille art, and `OSC 7701` `pose`/`say`/`telemetry` events) so
/// delegated users can verify rendering and voice offline.
pub fn demo_session_bytes(node_alias: &str) -> Vec<u8> {
    let say_b64 = base64::engine::general_purpose::STANDARD
        .encode(format!("Stratum mesh link ready on {node_alias}. Voice input is local; confirm before sending.").as_bytes());
    let tele_json = serde_json::json!([
        {"name": "hp-workhorse", "age_secs": 4, "cpu_pct": 24, "ram_pct": 41, "reachable": true, "rtt_ms": 18},
        {"name": "machinelearn", "age_secs": 9, "cpu_pct": 63, "ram_pct": 58, "reachable": true, "rtt_ms": 26},
        {"name": "vps-slim", "age_secs": 3, "cpu_pct": 11, "ram_pct": 29, "reachable": true, "rtt_ms": 34},
        {"name": "forum-tier", "age_secs": 6, "cpu_pct": 15, "ram_pct": 33, "reachable": true, "rtt_ms": 22}
    ]);
    let tele_b64 =
        base64::engine::general_purpose::STANDARD.encode(tele_json.to_string().as_bytes());
    format!(
        "\x1b[2J\x1b[H\x1b[1;36m[STRATUM MESH :: {node_alias}]\x1b[0m \x1b[32m● READY\x1b[0m\r\n\
         \x1b[2m────────────────────────────────────────────────────────────\x1b[0m\r\n\
         \x1b[33m0:claude  1:codex  2:agy  3:opencode  4:systemscape  5:animate\x1b[0m\r\n\r\n\
         stratum@{node_alias}:/workspace$ \x1b[1mstratum status\x1b[0m\r\n\
         node: active · federation peers: 4 · tmux: main (8 tabs)\r\n\
         braille test: ⢀⣠⣤⣶⣾⣿⣷⣶⣤⣄⡀  capybara hot-spring ready\r\n\r\n\
         stratum@{node_alias}:/workspace$ \
         \x1b]7701;pose;delighted\x07\
         \x1b]7701;say;{say_b64}\x07\
         \x1b]7701;telemetry;{tele_b64}\x07"
    )
    .into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ansi_utf8_braille_and_osc_7701() {
        let mut term = VtTerminal::new(80, 24);
        let say = base64::engine::general_purpose::STANDARD.encode("Hello from HP\x07\nworld");
        let seq = format!(
            "\x1b[1;32mHI\x1b[0m ⣿\r\n\x1b]7701;pose;listening\x07\x1b]7701;say;{say}\x1b\\"
        );
        term.feed(seq.as_bytes());
        assert_eq!(term.cell(0, 0).ch, 'H');
        assert!(term.cell(0, 0).bold);
        assert_eq!(term.cell(0, 0).fg, TermColor::Indexed(2));
        assert_eq!(term.cell(3, 0).ch, '⣿');
        assert_eq!(braille_dots('⣿'), Some(0xFF));
        assert_eq!(braille_dots('A'), None);

        let events = term.drain_osc_events();
        assert_eq!(
            events,
            vec![
                Osc7701Event::Pose(VoicePose::Listening),
                Osc7701Event::Say("Hello from HPworld".to_owned()),
            ]
        );
    }

    #[test]
    fn unwraps_tmux_dcs_passthrough_osc_7701() {
        let mut term = VtTerminal::new(80, 24);
        let dcs = b"\x1bPtmux;\x1b\x1b]7701;pose;thinking\x07\x1b\\";
        term.feed(dcs);
        assert_eq!(
            term.drain_osc_events(),
            vec![Osc7701Event::Pose(VoicePose::Thinking)]
        );
    }

    #[test]
    fn refuses_oversized_and_unknown_osc_7701() {
        let big = base64::engine::general_purpose::STANDARD.encode(vec![b'a'; 5000]);
        assert_eq!(parse_osc_7701(&format!("7701;say;{big}")), None);
        assert_eq!(parse_osc_7701("7701;exec;rm -rf /"), None);
        assert_eq!(parse_osc_7701("7701;pose;unknown"), None);
    }

    #[test]
    fn demo_stream_emits_pose_say_and_telemetry() {
        let mut term = VtTerminal::new(80, 24);
        term.feed(&demo_session_bytes("dreamlab"));
        let events = term.drain_osc_events();
        assert_eq!(events.len(), 3);
        assert!(matches!(
            events[0],
            Osc7701Event::Pose(VoicePose::Delighted)
        ));
        assert!(matches!(events[1], Osc7701Event::Say(_)));
        assert!(matches!(events[2], Osc7701Event::Telemetry(ref h) if h.len() == 4));
    }
}
