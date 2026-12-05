use crate::sftp_zmodem::{ZmodemTrigger, detect_zmodem_header};
use alacritty_terminal::event::{Event, EventListener};
use alacritty_terminal::grid::Dimensions;
use alacritty_terminal::index::{Column, Line};
use alacritty_terminal::term::{Config as TermConfig, Term};
use alacritty_terminal::vte::ansi::Processor;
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
}

impl EventListener for AtelierTermListener {
    fn send_event(&self, event: Event) {
        if let Event::Title(t) = event
            && let Ok(mut guard) = self.title.lock()
        {
            *guard = t;
        }
    }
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
    pub last_zmodem: Option<ZmodemTrigger>,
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
        // Detect OSC 7 (`\x1b]7;file://host/path\x07`) for SFTP sidebar cwd-follow.
        if let Ok(text) = std::str::from_utf8(bytes) {
            self.raw_osc_buf.push_str(text);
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

    pub fn snapshot(&self) -> TerminalSnapshot {
        let grid = self.term.grid();
        let mut lines = Vec::with_capacity(self.rows);
        for r in 0..self.rows {
            let mut line = String::with_capacity(self.cols);
            for c in 0..self.cols {
                line.push(grid[Line(r as i32)][Column(c)].c);
            }
            lines.push(line.trim_end().to_string());
        }
        let cursor = grid.cursor.point;
        let title = self
            .listener
            .title
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        TerminalSnapshot {
            cols: self.cols,
            rows: self.rows,
            cursor_row: cursor.line.0.max(0) as usize,
            cursor_col: cursor.column.0,
            title,
            cwd_osc7: self.cwd_osc7.clone(),
            lines,
            last_zmodem: self.last_zmodem,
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
        let (program, args, title): (&str, Vec<&str>, &str) = if cfg!(windows) {
            ("powershell.exe", vec!["-NoLogo"], "Local PowerShell (ConPTY)")
        } else {
            let sh = std::env::var("SHELL").unwrap_or_else(|_| "/bin/zsh".into());
            if sh.ends_with("bash") {
                ("/bin/bash", vec!["-i"], "Local Bash")
            } else {
                ("/bin/zsh", vec!["-i"], "Local Zsh")
            }
        };
        Self::spawn_command(program, &args, title, cols, rows)
    }

    pub fn spawn_command(
        program: &str,
        args: &[&str],
        title: &str,
        cols: u16,
        rows: u16,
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
        if let Ok(cwd) = std::env::current_dir() {
            cmd.cwd(cwd);
        }

        let child = pair
            .slave
            .spawn_command(cmd)
            .with_context(|| format!("spawn local shell: {program}"))?;
        // On Unix, closing slave in parent avoids EOF hang; on Windows ConPTY keeping or dropping slave is fine after spawn,
        // wait: keeping slave handle alive on Windows prevents premature pipe teardown in some ConPTY builds.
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
                            // Respond to ConPTY / terminal DSR cursor position query (`ESC[6n`)
                            // so Windows ConPTY never stalls waiting for terminal cursor report!
                            if chunk.windows(4).any(|w| w == b"\x1b[6n")
                                && let Ok(mut w) = writer_bg.lock()
                            {
                                let _ = w.write_all(b"\x1b[1;1R");
                                let _ = w.flush();
                            }
                            if let Ok(mut guard) = emu_bg.lock() {
                                guard.feed_bytes(chunk);
                            }
                        }
                        Err(_) => break,
                    }
                }
                alive_bg.store(false, std::sync::atomic::Ordering::Relaxed);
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
        self.emu
            .lock()
            .map(|e| e.snapshot())
            .unwrap_or(TerminalSnapshot {
                cols: 80,
                rows: 24,
                cursor_row: 0,
                cursor_col: 0,
                title: self.title.clone(),
                cwd_osc7: None,
                lines: Vec::new(),
                last_zmodem: None,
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
