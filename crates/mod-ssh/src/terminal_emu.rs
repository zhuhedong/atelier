use crate::sftp_zmodem::{ZmodemTrigger, detect_zmodem_header};
use alacritty_terminal::event::{Event, EventListener};
use alacritty_terminal::grid::Dimensions;
use alacritty_terminal::index::{Column, Line};
use alacritty_terminal::term::cell::Flags as CellFlags;
use alacritty_terminal::term::{Config as TermConfig, Term, TermMode};
use alacritty_terminal::vte::ansi::{Color as AnsiColor, NamedColor, Processor};
use anyhow::{Context, Result};
use portable_pty::{CommandBuilder, MasterPty, PtySize, native_pty_system};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, Copy)]
struct TermDimensions {
    cols: usize,
    rows: usize,
}

impl Dimensions for TermDimensions {
    fn total_lines(&self) -> usize {
        self.rows
    }
    fn screen_lines(&self) -> usize {
        self.rows
    }
    fn columns(&self) -> usize {
        self.cols
    }
}

#[derive(Default, Clone)]
struct AtelierTermListener {
    title: Arc<Mutex<String>>,
    pty_writes: Arc<Mutex<Vec<String>>>,
}

impl EventListener for AtelierTermListener {
    fn send_event(&self, event: Event) {
        match event {
            Event::Title(t) => {
                if let Ok(mut guard) = self.title.lock() {
                    *guard = t;
                }
            }
            Event::ResetTitle => {
                if let Ok(mut guard) = self.title.lock() {
                    guard.clear();
                }
            }
            Event::PtyWrite(text) => {
                if !text.is_empty()
                    && let Ok(mut guard) = self.pty_writes.lock()
                {
                    guard.push(text);
                }
            }
            _ => {}
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TermColor {
    #[default]
    Default,
    Black,
    Red,
    Green,
    Yellow,
    Blue,
    Magenta,
    Cyan,
    White,
    BrightBlack,
    BrightRed,
    BrightGreen,
    BrightYellow,
    BrightBlue,
    BrightMagenta,
    BrightCyan,
    BrightWhite,
    Rgb(u8, u8, u8),
}

impl TermColor {
    fn from_ansi(color: AnsiColor) -> Self {
        match color {
            AnsiColor::Named(named) => match named {
                NamedColor::Black | NamedColor::DimBlack => Self::Black,
                NamedColor::Red | NamedColor::DimRed => Self::Red,
                NamedColor::Green | NamedColor::DimGreen => Self::Green,
                NamedColor::Yellow | NamedColor::DimYellow => Self::Yellow,
                NamedColor::Blue | NamedColor::DimBlue => Self::Blue,
                NamedColor::Magenta | NamedColor::DimMagenta => Self::Magenta,
                NamedColor::Cyan | NamedColor::DimCyan => Self::Cyan,
                NamedColor::White | NamedColor::DimWhite => Self::White,
                NamedColor::BrightBlack => Self::BrightBlack,
                NamedColor::BrightRed => Self::BrightRed,
                NamedColor::BrightGreen => Self::BrightGreen,
                NamedColor::BrightYellow => Self::BrightYellow,
                NamedColor::BrightBlue => Self::BrightBlue,
                NamedColor::BrightMagenta => Self::BrightMagenta,
                NamedColor::BrightCyan => Self::BrightCyan,
                NamedColor::BrightWhite => Self::BrightWhite,
                _ => Self::Default,
            },
            AnsiColor::Spec(rgb) => Self::Rgb(rgb.r, rgb.g, rgb.b),
            AnsiColor::Indexed(idx) => match idx {
                0 => Self::Black,
                1 => Self::Red,
                2 => Self::Green,
                3 => Self::Yellow,
                4 => Self::Blue,
                5 => Self::Magenta,
                6 => Self::Cyan,
                7 => Self::White,
                8 => Self::BrightBlack,
                9 => Self::BrightRed,
                10 => Self::BrightGreen,
                11 => Self::BrightYellow,
                12 => Self::BrightBlue,
                13 => Self::BrightMagenta,
                14 => Self::BrightCyan,
                15 => Self::BrightWhite,
                16..=231 => {
                    let n = idx - 16;
                    let r = n / 36;
                    let g = (n % 36) / 6;
                    let b = n % 6;
                    let lut = |v: u8| if v == 0 { 0 } else { 55 + v * 40 };
                    Self::Rgb(lut(r), lut(g), lut(b))
                }
                232..=255 => {
                    let gray = 8 + (idx - 232) * 10;
                    Self::Rgb(gray, gray, gray)
                }
            },
        }
    }
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TermSpan {
    pub text: String,
    #[serde(default)]
    pub fg: TermColor,
    #[serde(default)]
    pub bg: TermColor,
    #[serde(default)]
    pub bold: bool,
    #[serde(default)]
    pub dim: bool,
    #[serde(default)]
    pub inverse: bool,
    #[serde(default)]
    pub underline: bool,
}

/// Heuristic detector for interactive password / passphrase / OTP prompts on the active terminal line,
/// used to keep directly typed secrets out of `ssh_logs/*.log`.
pub fn looks_like_password_prompt(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    let ends_prompt = trimmed.ends_with(':')
        || trimmed.ends_with('：')
        || trimmed.ends_with('?')
        || trimmed.ends_with("password")
        || lower.contains("password for");
    if !ends_prompt {
        return false;
    }
    [
        "password",
        "passphrase",
        "passcode",
        "verification code",
        "otp",
        "pin",
        "sudo",
        "密码",
        "口令",
        "验证码",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TerminalSnapshot {
    pub cols: usize,
    pub rows: usize,
    pub cursor_row: usize,
    pub cursor_col: usize,
    pub title: String,
    pub cwd_osc7: Option<String>,
    pub lines: Vec<String>,
    #[serde(default)]
    pub styled_lines: Vec<Vec<TermSpan>>,
    /// Number of scrollback lines captured ahead of the live viewport in `lines`/`styled_lines`.
    #[serde(default)]
    pub history_lines: usize,
    pub last_zmodem: Option<ZmodemTrigger>,
    /// True when DECCKM (`ESC[?1h`) Application Cursor Keys mode is active.
    #[serde(default)]
    pub app_cursor: bool,
    /// True when Bracketed Paste Mode (`ESC[?2004h`) is active.
    #[serde(default)]
    pub bracketed_paste: bool,
    /// True when DECTCEM (`ESC[?25h`) cursor visibility is enabled.
    #[serde(default = "default_true")]
    pub show_cursor: bool,
    /// Exact UTF-8 byte start/end of the character under the cursor within `lines[cursor_row]`, if any.
    #[serde(default)]
    pub cursor_byte_start: Option<usize>,
    #[serde(default)]
    pub cursor_byte_end: Option<usize>,
    /// Exact visual spaces to pad after the trimmed `lines[cursor_row]` before drawing the cursor block.
    #[serde(default)]
    pub cursor_pad_spaces: usize,
}

/// Real VT100/xterm-256color terminal emulator powered by `alacritty_terminal`.
pub struct TerminalEmulator {
    term: Term<AtelierTermListener>,
    parser: Processor,
    listener: AtelierTermListener,
    cols: usize,
    rows: usize,
    cwd_osc7: Option<String>,
    last_zmodem: Option<ZmodemTrigger>,
    raw_osc_buf: String,
}

impl TerminalEmulator {
    pub fn new(cols: usize, rows: usize) -> Self {
        let cols = cols.max(20);
        let rows = rows.max(5);
        let listener = AtelierTermListener::default();
        let dims = TermDimensions { cols, rows };
        let term = Term::new(TermConfig::default(), &dims, listener.clone());
        Self {
            term,
            parser: Processor::new(),
            listener,
            cols,
            rows,
            cwd_osc7: None,
            last_zmodem: None,
            raw_osc_buf: String::new(),
        }
    }

    pub fn feed_bytes(&mut self, bytes: &[u8]) {
        if let Some(trig) = detect_zmodem_header(bytes) {
            self.last_zmodem = Some(trig);
        }
        // Detect OSC 7 (`\x1b]7;file://host/path\x07`) for SFTP sidebar cwd-follow (lossy for split chunks).
        let text = String::from_utf8_lossy(bytes);
        if !text.is_empty() {
            self.raw_osc_buf.push_str(&text);
            if self.raw_osc_buf.len() > 2048 {
                let start = self.raw_osc_buf.len() - 1024;
                let drain_to = self
                    .raw_osc_buf
                    .char_indices()
                    .find(|(idx, _)| *idx >= start)
                    .map(|(idx, _)| idx)
                    .unwrap_or(0);
                self.raw_osc_buf.drain(..drain_to);
            }
            if let Some(osc_start) = self.raw_osc_buf.rfind("\x1b]7;file://") {
                let tail = &self.raw_osc_buf[osc_start + 11..];
                if let Some(end) = tail.find('\x07').or_else(|| tail.find("\x1b\\")) {
                    let host_and_path = &tail[..end];
                    if let Some(slash) = host_and_path.find('/') {
                        self.cwd_osc7 = Some(host_and_path[slash..].to_string());
                    }
                    self.raw_osc_buf.clear();
                }
            }
        }
        self.parser.advance(&mut self.term, bytes);
    }

    pub fn resize(&mut self, cols: usize, rows: usize) {
        self.cols = cols.max(20);
        self.rows = rows.max(5);
        let dims = TermDimensions {
            cols: self.cols,
            rows: self.rows,
        };
        self.term.resize(dims);
    }

    pub fn take_zmodem_trigger(&mut self) -> Option<ZmodemTrigger> {
        self.last_zmodem.take()
    }

    /// Drains any pending terminal-to-PTY query responses emitted by `alacritty_terminal`
    /// (such as DSR cursor position `ESC[row;colR` or DA `ESC[?6c`).
    pub fn drain_pty_writes(&mut self) -> Vec<String> {
        self.listener
            .pty_writes
            .lock()
            .map(|mut g| std::mem::take(&mut *g))
            .unwrap_or_default()
    }

    pub fn app_cursor_mode(&self) -> bool {
        self.term.mode().contains(TermMode::APP_CURSOR)
    }

    pub fn bracketed_paste_mode(&self) -> bool {
        self.term.mode().contains(TermMode::BRACKETED_PASTE)
    }

    pub fn alt_screen_mode(&self) -> bool {
        self.term.mode().contains(TermMode::ALT_SCREEN)
    }

    pub fn snapshot(&self) -> TerminalSnapshot {
        self.snapshot_with_history(0)
    }

    /// Captures up to `max_history` scrollback lines from `alacritty_terminal`'s native ring buffer
    /// followed by the active viewport rows, skipping CJK wide-char spacer cells and preserving ANSI colors.
    pub fn snapshot_with_history(&self, max_history: usize) -> TerminalSnapshot {
        let grid = self.term.grid();
        let cursor = grid.cursor.point;
        let mode = *self.term.mode();
        let avail_history = grid.history_size().min(max_history);
        let total_rows = avail_history + self.rows;
        let mut lines = Vec::with_capacity(total_rows);
        let mut styled_lines = Vec::with_capacity(total_rows);
        let mut cursor_byte_start: Option<usize> = None;
        let mut cursor_byte_end: Option<usize> = None;
        let mut cursor_pad_spaces: usize = 0;

        let start_line = -(avail_history as i32);
        let end_line = self.rows as i32;
        for row_idx in start_line..end_line {
            let row = &grid[Line(row_idx)];
            let is_cursor_line = row_idx == cursor.line.0;
            let mut plain = String::with_capacity(self.cols);
            let mut spans: Vec<TermSpan> = Vec::new();
            let mut last_visible_byte = 0usize;
            let mut last_visible_end_col = 0usize;
            let mut cur_bs: Option<usize> = None;
            let mut cur_be: Option<usize> = None;

            for c in 0..self.cols {
                let cell = &row[Column(c)];
                // Skip CJK / emoji trailing wide-char spacer cells so "中文" renders as "中文" (not "中 文 ").
                if cell.flags.intersects(
                    CellFlags::WIDE_CHAR_SPACER | CellFlags::LEADING_WIDE_CHAR_SPACER,
                ) {
                    continue;
                }
                let ch = if cell.c == '\0' { ' ' } else { cell.c };
                let byte_start = plain.len();
                plain.push(ch);
                let byte_end = plain.len();

                let fg = TermColor::from_ansi(cell.fg);
                let bg = TermColor::from_ansi(cell.bg);
                let bold = cell.flags.contains(CellFlags::BOLD);
                let dim = cell.flags.contains(CellFlags::DIM)
                    || matches!(
                        cell.fg,
                        AnsiColor::Named(
                            NamedColor::DimBlack
                                | NamedColor::DimRed
                                | NamedColor::DimGreen
                                | NamedColor::DimYellow
                                | NamedColor::DimBlue
                                | NamedColor::DimMagenta
                                | NamedColor::DimCyan
                                | NamedColor::DimWhite
                                | NamedColor::DimForeground
                        )
                    );
                let inverse = cell.flags.contains(CellFlags::INVERSE);
                let underline = cell.flags.intersects(CellFlags::ALL_UNDERLINES);
                let cell_w = if cell.flags.contains(CellFlags::WIDE_CHAR) {
                    2
                } else {
                    1
                };
                if ch != ' ' || bg != TermColor::Default || inverse || underline {
                    last_visible_byte = byte_end;
                    last_visible_end_col = c + cell_w;
                }
                if is_cursor_line && (c == cursor.column.0 || (cell_w == 2 && c + 1 == cursor.column.0)) {
                    cur_bs = Some(byte_start);
                    cur_be = Some(byte_end);
                }

                if let Some(last) = spans.last_mut()
                    && last.fg == fg
                    && last.bg == bg
                    && last.bold == bold
                    && last.dim == dim
                    && last.inverse == inverse
                    && last.underline == underline
                {
                    last.text.push(ch);
                } else {
                    let mut s = String::with_capacity(16);
                    s.push(ch);
                    spans.push(TermSpan {
                        text: s,
                        fg,
                        bg,
                        bold,
                        dim,
                        inverse,
                        underline,
                    });
                }
            }

            // Trim invisible trailing spaces cleanly while preserving styled background/inverse fills.
            plain.truncate(last_visible_byte);
            let mut remaining_bytes = last_visible_byte;
            let mut trimmed_spans: Vec<TermSpan> = Vec::new();
            for mut span in spans {
                if remaining_bytes == 0 {
                    break;
                }
                if span.text.len() <= remaining_bytes {
                    remaining_bytes -= span.text.len();
                    trimmed_spans.push(span);
                } else {
                    let mut cut = remaining_bytes;
                    while cut > 0 && !span.text.is_char_boundary(cut) {
                        cut -= 1;
                    }
                    span.text.truncate(cut);
                    if !span.text.is_empty() {
                        trimmed_spans.push(span);
                    }
                    break;
                }
            }
            if is_cursor_line {
                if let (Some(bs), Some(be)) = (cur_bs, cur_be)
                    && be <= last_visible_byte
                {
                    cursor_byte_start = Some(bs);
                    cursor_byte_end = Some(be);
                    cursor_pad_spaces = 0;
                } else {
                    cursor_byte_start = None;
                    cursor_byte_end = None;
                    cursor_pad_spaces = cursor.column.0.saturating_sub(last_visible_end_col);
                }
            }
            lines.push(plain);
            styled_lines.push(trimmed_spans);
        }

        let title = self
            .listener
            .title
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        TerminalSnapshot {
            cols: self.cols,
            rows: self.rows,
            cursor_row: avail_history + (cursor.line.0.max(0) as usize),
            cursor_col: cursor.column.0,
            title,
            cwd_osc7: self.cwd_osc7.clone(),
            lines,
            styled_lines,
            history_lines: avail_history,
            last_zmodem: self.last_zmodem,
            app_cursor: mode.contains(TermMode::APP_CURSOR),
            bracketed_paste: mode.contains(TermMode::BRACKETED_PASTE),
            show_cursor: mode.contains(TermMode::SHOW_CURSOR),
            cursor_byte_start,
            cursor_byte_end,
            cursor_pad_spaces,
        }
    }
}

/// Real cross-platform local interactive shell powered by `portable-pty` + `alacritty_terminal`.
pub struct LocalTerminalSession {
    pub id: String,
    pub title: String,
    emu: Arc<Mutex<TerminalEmulator>>,
    writer: Arc<Mutex<Box<dyn Write + Send>>>,
    master: Arc<Mutex<Box<dyn MasterPty + Send>>>,
    alive: Arc<std::sync::atomic::AtomicBool>,
    bytes_received: Arc<std::sync::atomic::AtomicUsize>,
    child: Arc<Mutex<Box<dyn portable_pty::Child + Send + Sync>>>,
    _slave: Option<Box<dyn portable_pty::SlavePty + Send>>,
}

impl LocalTerminalSession {
    pub fn spawn_default(cols: u16, rows: u16) -> Result<Self> {
        Self::spawn_default_with_wake(cols, rows, None)
    }

    pub fn spawn_default_with_wake(
        cols: u16,
        rows: u16,
        on_output: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> Result<Self> {
        let (program, args, title): (String, Vec<&str>, String) = if cfg!(windows) {
            (
                "powershell.exe".into(),
                vec!["-NoLogo"],
                "Local PowerShell (ConPTY)".into(),
            )
        } else {
            let sh = std::env::var("SHELL").unwrap_or_else(|_| "/bin/zsh".into());
            let resolved = if std::path::Path::new(&sh).exists() {
                sh
            } else if std::path::Path::new("/bin/zsh").exists() {
                "/bin/zsh".into()
            } else {
                "/bin/sh".into()
            };
            if resolved.ends_with("bash") {
                (resolved, vec!["-i"], "Local Bash".into())
            } else if resolved.ends_with("zsh") {
                (resolved, vec!["-i"], "Local Zsh".into())
            } else if resolved.ends_with("fish") {
                (resolved, vec!["-i"], "Local Fish".into())
            } else {
                (resolved, vec!["-i"], "Local Shell".into())
            }
        };
        Self::spawn_command_with_wake(&program, &args, &title, cols, rows, on_output)
    }

    pub fn spawn_command(
        program: &str,
        args: &[&str],
        title: &str,
        cols: u16,
        rows: u16,
    ) -> Result<Self> {
        Self::spawn_command_with_wake(program, args, title, cols, rows, None)
    }

    pub fn spawn_command_with_wake(
        program: &str,
        args: &[&str],
        title: &str,
        cols: u16,
        rows: u16,
        on_output: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> Result<Self> {
        let pty_system = native_pty_system();
        let pair = pty_system
            .openpty(PtySize {
                rows: rows.max(5),
                cols: cols.max(20),
                pixel_width: 0,
                pixel_height: 0,
            })
            .context("open local PTY")?;

        let mut cmd = CommandBuilder::new(program);
        for arg in args {
            cmd.arg(arg);
        }
        // Always advertise xterm-256color/truecolor so interactive shells (zsh ZLE +
        // zsh-syntax-highlighting + zsh-autosuggestions, bash readline, vim, tmux, etc.)
        // emit cursor-movement escapes even when Atelier is launched from macOS Finder/GUI
        // with no inherited `TERM` (otherwise missing `cub1` causes `ls` -> `llsls`!).
        cmd.env("TERM", "xterm-256color");
        cmd.env("COLORTERM", "truecolor");
        cmd.env("TERM_PROGRAM", "Atelier");
        #[cfg(unix)]
        {
            let has_utf8_locale = ["LC_ALL", "LC_CTYPE", "LANG"].iter().any(|k| {
                std::env::var(k)
                    .map(|v| {
                        let up = v.to_ascii_uppercase();
                        up.contains("UTF-8") || up.contains("UTF8")
                    })
                    .unwrap_or(false)
            });
            if !has_utf8_locale {
                cmd.env("LANG", "en_US.UTF-8");
            }
        }
        if let Ok(cwd) = std::env::current_dir() {
            cmd.cwd(cwd);
        }

        let child = pair
            .slave
            .spawn_command(cmd)
            .with_context(|| format!("spawn local shell: {program}"))?;
        // On Unix, closing slave in parent avoids EOF hang; on Windows ConPTY keeping slave handle
        // alive prevents premature pipe teardown in some ConPTY builds.
        let kept_slave = if cfg!(windows) {
            Some(pair.slave)
        } else {
            drop(pair.slave);
            None
        };

        let mut reader = pair
            .master
            .try_clone_reader()
            .context("clone PTY reader")?;
        let writer = pair.master.take_writer().context("take PTY writer")?;

        let emu = Arc::new(Mutex::new(TerminalEmulator::new(
            cols as usize,
            rows as usize,
        )));
        let alive = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let bytes_received = Arc::new(std::sync::atomic::AtomicUsize::new(0));

        let emu_bg = emu.clone();
        let alive_bg = alive.clone();
        let bytes_bg = bytes_received.clone();
        let writer_arc: Arc<Mutex<Box<dyn Write + Send>>> = Arc::new(Mutex::new(writer));
        let writer_bg = writer_arc.clone();
        std::thread::Builder::new()
            .name("atelier-pty-reader".into())
            .spawn(move || {
                let mut buf = [0u8; 4096];
                loop {
                    match reader.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            let chunk = &buf[..n];
                            bytes_bg.fetch_add(n, std::sync::atomic::Ordering::Relaxed);
                            let pty_replies = if let Ok(mut guard) = emu_bg.lock() {
                                guard.feed_bytes(chunk);
                                guard.drain_pty_writes()
                            } else {
                                Vec::new()
                            };
                            // Write real alacritty_terminal query replies (e.g. DSR `ESC[row;colR`,
                            // DA `ESC[?6c`) back to the PTY without holding `emu_bg`.
                            if !pty_replies.is_empty()
                                && let Ok(mut w) = writer_bg.lock()
                            {
                                for reply in pty_replies {
                                    let _ = w.write_all(reply.as_bytes());
                                }
                                let _ = w.flush();
                            }
                            if let Some(cb) = &on_output {
                                cb();
                            }
                        }
                        Err(_) => break,
                    }
                }
                alive_bg.store(false, std::sync::atomic::Ordering::Relaxed);
                if let Some(cb) = &on_output {
                    cb();
                }
            })
            .context("spawn PTY reader thread")?;

        Ok(Self {
            id: uuid::Uuid::new_v4().to_string(),
            title: title.to_string(),
            emu,
            writer: writer_arc,
            master: Arc::new(Mutex::new(pair.master)),
            alive,
            bytes_received,
            child: Arc::new(Mutex::new(child)),
            _slave: kept_slave,
        })
    }

    pub fn app_cursor_mode(&self) -> bool {
        self.emu
            .lock()
            .map(|e| e.app_cursor_mode())
            .unwrap_or(false)
    }

    pub fn bracketed_paste_mode(&self) -> bool {
        self.emu
            .lock()
            .map(|e| e.bracketed_paste_mode())
            .unwrap_or(false)
    }

    pub fn alt_screen_mode(&self) -> bool {
        self.emu
            .lock()
            .map(|e| e.alt_screen_mode())
            .unwrap_or(false)
    }

    pub fn write_input(&self, text: &str) -> Result<()> {
        let mut w = self
            .writer
            .lock()
            .map_err(|_| anyhow::anyhow!("PTY writer lock poisoned"))?;
        w.write_all(text.as_bytes())?;
        w.flush()?;
        Ok(())
    }

    pub fn resize(&self, cols: u16, rows: u16) -> Result<()> {
        if let Ok(master) = self.master.lock() {
            let _ = master.resize(PtySize {
                rows: rows.max(5),
                cols: cols.max(20),
                pixel_width: 0,
                pixel_height: 0,
            });
        }
        if let Ok(mut emu) = self.emu.lock() {
            emu.resize(cols as usize, rows as usize);
        }
        Ok(())
    }

    pub fn snapshot(&self) -> TerminalSnapshot {
        self.snapshot_with_history(0)
    }

    pub fn snapshot_with_history(&self, max_history: usize) -> TerminalSnapshot {
        self.emu
            .lock()
            .map(|e| e.snapshot_with_history(max_history))
            .unwrap_or(TerminalSnapshot {
                cols: 80,
                rows: 24,
                cursor_row: 0,
                cursor_col: 0,
                title: self.title.clone(),
                cwd_osc7: None,
                lines: Vec::new(),
                styled_lines: Vec::new(),
                history_lines: 0,
                last_zmodem: None,
                app_cursor: false,
                bracketed_paste: false,
                show_cursor: true,
                cursor_byte_start: None,
                cursor_byte_end: None,
                cursor_pad_spaces: 0,
            })
    }

    pub fn is_alive(&self) -> bool {
        self.alive.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn bytes_received(&self) -> usize {
        self.bytes_received.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn kill(&self) {
        self.alive
            .store(false, std::sync::atomic::Ordering::Relaxed);
        if let Ok(mut child) = self.child.lock() {
            let _ = child.kill();
        }
    }
}

impl Drop for LocalTerminalSession {
    fn drop(&mut self) {
        self.kill();
    }
}
