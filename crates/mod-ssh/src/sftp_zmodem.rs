use anyhow::{Context, Result, bail};
use chrono::{DateTime, Utc};
use russh_sftp::client::SftpSession;
use russh_sftp::protocol::FileAttributes;
use serde::{Deserialize, Serialize};
use std::path::{Component, Path, PathBuf};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use uuid::Uuid;

pub const MAX_REMOTE_EDIT_BYTES: u64 = 5 * 1024 * 1024;
const SFTP_STREAM_CHUNK_BYTES: usize = 64 * 1024;

pub const ZPAD: u8 = b'*';
pub const ZDLE: u8 = 0x18;
pub const ZBIN: u8 = b'A';
pub const ZHEX: u8 = b'B';
pub const ZBIN32: u8 = b'C';
pub const XON: u8 = 0x11;
pub const XOFF: u8 = 0x13;
const ZRUB0: u8 = b'l';
const ZRUB1: u8 = b'm';
const ZCRCE: u8 = b'h';
const ZCRCG: u8 = b'i';
const ZCRCQ: u8 = b'j';
const ZCRCW: u8 = b'k';

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ZmodemTrigger {
    /// Remote sent `sz` (ZRQINIT `**\x18B00`) -> local client should receive file.
    RemoteSendFile,
    /// Remote sent `rz` (ZRINIT `**\x18B01`) -> local client should upload file.
    RemoteReceiveFile,
}

/// Detect Zmodem (`rz`/`sz`) handshake markers in raw PTY byte stream.
/// Works seamlessly through 4A bastions even when SFTP subsystem is disabled.
pub fn detect_zmodem_header(bytes: &[u8]) -> Option<ZmodemTrigger> {
    const ZRQINIT_HEX: &[u8] = b"**\x18B00";
    const ZRINIT_HEX: &[u8] = b"**\x18B01";
    const ZBIN_INIT: &[u8] = b"*\x18A\x00";
    if bytes.windows(ZRQINIT_HEX.len()).any(|w| w == ZRQINIT_HEX)
        || bytes.windows(ZBIN_INIT.len()).any(|w| w == ZBIN_INIT)
    {
        return Some(ZmodemTrigger::RemoteSendFile);
    }
    if bytes.windows(ZRINIT_HEX.len()).any(|w| w == ZRINIT_HEX) {
        return Some(ZmodemTrigger::RemoteReceiveFile);
    }
    None
}

/// ZMODEM frame type identifiers (Chuck Forsberg ZMODEM protocol specification).
#[allow(clippy::upper_case_acronyms)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum ZmodemFrameType {
    ZRQINIT = 0,
    ZRINIT = 1,
    ZSINIT = 2,
    ZACK = 3,
    ZFILE = 4,
    ZSKIP = 5,
    ZNAK = 6,
    ZABORT = 7,
    ZFIN = 8,
    ZRPOS = 9,
    ZDATA = 10,
    ZEOF = 11,
    ZCAN = 16,
}

impl ZmodemFrameType {
    pub fn as_u8(self) -> u8 {
        self as u8
    }
}

impl TryFrom<u8> for ZmodemFrameType {
    type Error = anyhow::Error;

    fn try_from(value: u8) -> Result<Self> {
        match value {
            0 => Ok(Self::ZRQINIT),
            1 => Ok(Self::ZRINIT),
            2 => Ok(Self::ZSINIT),
            3 => Ok(Self::ZACK),
            4 => Ok(Self::ZFILE),
            5 => Ok(Self::ZSKIP),
            6 => Ok(Self::ZNAK),
            7 => Ok(Self::ZABORT),
            8 => Ok(Self::ZFIN),
            9 => Ok(Self::ZRPOS),
            10 => Ok(Self::ZDATA),
            11 => Ok(Self::ZEOF),
            16 => Ok(Self::ZCAN),
            other => bail!("unsupported ZMODEM frame type: 0x{other:02x}"),
        }
    }
}

/// Decoded ZMODEM header frame (`frame_type` + 4-byte `ZP0..ZP3` flags/position payload).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZmodemFrame {
    pub frame_type: ZmodemFrameType,
    pub data: [u8; 4],
}

impl ZmodemFrame {
    pub fn new(frame_type: ZmodemFrameType, data: [u8; 4]) -> Self {
        Self { frame_type, data }
    }

    pub fn with_position(frame_type: ZmodemFrameType, position: u32) -> Self {
        Self {
            frame_type,
            data: position.to_le_bytes(),
        }
    }

    pub fn position(&self) -> u32 {
        u32::from_le_bytes(self.data)
    }
}

/// Standard CRC-16/XMODEM checksum (polynomial `0x1021`, init `0x0000`, MSB-first, no final XOR).
/// Test vector: `crc16_xmodem(b"123456789") == 0x31C3`.
pub fn crc16_xmodem(data: &[u8]) -> u16 {
    let mut crc: u16 = 0x0000;
    for &byte in data {
        crc ^= (byte as u16) << 8;
        for _ in 0..8 {
            if (crc & 0x8000) != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

/// Standard IEEE 802.3 CRC-32 used by ZMODEM `ZBIN32` headers and 32-bit CRC data subpackets.
pub fn crc32_zmodem(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

/// Encodes a ZMODEM data/file subpacket with CRC-16 (`payload` ZDLE-escaped + `ZDLE` + `frame_end` + ZDLE-escaped CRC-16).
pub fn encode_subpacket_crc16(payload: &[u8], frame_end: u8) -> Vec<u8> {
    let mut crc_input = Vec::with_capacity(payload.len() + 1);
    crc_input.extend_from_slice(payload);
    crc_input.push(frame_end);
    let crc = crc16_xmodem(&crc_input).to_be_bytes();

    let mut out = zdle_escape(payload);
    out.push(ZDLE);
    out.push(frame_end);
    out.extend_from_slice(&zdle_escape(&crc));
    if frame_end == ZCRCW {
        out.push(XON);
    }
    out
}

/// Escapes raw data bytes using ZMODEM ZDLE (`0x18`) escaping rules.
pub fn zdle_escape(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() + input.len() / 8);
    let mut prev: u8 = 0;
    for &b in input {
        match b {
            ZDLE | 0x10 | XON | XOFF | 0x90 | 0x91 | 0x93 => {
                out.push(ZDLE);
                out.push(b ^ 0x40);
            }
            0x0D | 0x8D if (prev & 0x7F) == b'@' => {
                out.push(ZDLE);
                out.push(b ^ 0x40);
            }
            0x7F => {
                out.push(ZDLE);
                out.push(ZRUB0);
            }
            0xFF => {
                out.push(ZDLE);
                out.push(ZRUB1);
            }
            _ => out.push(b),
        }
        prev = b;
    }
    out
}

/// Unescapes ZMODEM ZDLE-escaped bytes back to raw payload bytes.
pub fn zdle_unescape(input: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0usize;
    let mut consecutive_can = 0usize;

    while i < input.len() {
        let b = input[i];
        if b == ZDLE {
            consecutive_can += 1;
            if consecutive_can >= 5 {
                bail!("received ZMODEM ZCAN abort sequence");
            }
            if i + 1 >= input.len() {
                bail!("truncated ZDLE escape sequence at end of buffer");
            }
            let next = input[i + 1];
            if next == ZDLE {
                i += 1;
                continue;
            }
            consecutive_can = 0;
            match next {
                ZRUB0 => out.push(0x7F),
                ZRUB1 => out.push(0xFF),
                x if (x & 0x60) == 0x40 => out.push(x ^ 0x40),
                other => bail!("invalid ZDLE escape byte: 0x{other:02x}"),
            }
            i += 2;
        } else {
            consecutive_can = 0;
            out.push(b);
            i += 1;
        }
    }
    Ok(out)
}

/// Encodes a ZMODEM HEX header frame: `**\x18B<10 hex header><4 hex CRC-16>\r\n[\x11]`.
pub fn encode_hex_frame(frame_type: ZmodemFrameType, data: [u8; 4]) -> Vec<u8> {
    let raw_hdr = [frame_type.as_u8(), data[0], data[1], data[2], data[3]];
    let crc = crc16_xmodem(&raw_hdr);
    let mut full = [0u8; 7];
    full[..5].copy_from_slice(&raw_hdr);
    full[5..7].copy_from_slice(&crc.to_be_bytes());

    let hex_str = hex::encode(full);
    let mut out = Vec::with_capacity(21);
    out.push(ZPAD);
    out.push(ZPAD);
    out.push(ZDLE);
    out.push(ZHEX);
    out.extend_from_slice(hex_str.as_bytes());
    out.extend_from_slice(b"\r\n");
    if !matches!(frame_type, ZmodemFrameType::ZFIN | ZmodemFrameType::ZACK) {
        out.push(XON);
    }
    out
}

/// Encodes the standard ZMODEM hard cancel sequence (`CAN` × 8 + `BS` × 10 + `NUL`).
pub fn encode_zcan_abort() -> Vec<u8> {
    let mut out = Vec::with_capacity(19);
    out.extend_from_slice(&[ZDLE; 8]);
    out.extend_from_slice(&[0x08; 10]);
    out.push(0x00);
    out
}

/// Parses and CRC-16 verifies a ZMODEM HEX header frame from `bytes`.
/// Also recognizes raw 5×`CAN` (`0x18`) abort sequences as `ZmodemFrameType::ZCAN`.
pub fn parse_hex_frame(bytes: &[u8]) -> Result<ZmodemFrame> {
    let header_start = bytes
        .windows(4)
        .position(|w| w == [ZPAD, ZPAD, ZDLE, ZHEX])
        .map(|p| p + 4)
        .or_else(|| {
            bytes
                .windows(3)
                .position(|w| w == [ZPAD, ZDLE, ZHEX])
                .map(|p| p + 3)
        });

    let Some(start) = header_start else {
        if bytes.windows(5).any(|w| w == [ZDLE; 5]) {
            return Ok(ZmodemFrame::new(ZmodemFrameType::ZCAN, [0; 4]));
        }
        bail!("no ZMODEM HEX header marker found");
    };

    if bytes.len() < start + 14 {
        bail!(
            "truncated ZMODEM HEX frame: need 14 hex chars after header, got {}",
            bytes.len() - start
        );
    }
    let hex_slice = std::str::from_utf8(&bytes[start..start + 14])
        .context("ZMODEM HEX frame contains non-UTF-8 bytes")?;
    let decoded = hex::decode(hex_slice).context("invalid hex digits in ZMODEM HEX frame")?;
    let expected_crc = crc16_xmodem(&decoded[..5]);
    let actual_crc = u16::from_be_bytes([decoded[5], decoded[6]]);
    if expected_crc != actual_crc {
        bail!(
            "ZMODEM HEX CRC-16 mismatch: expected 0x{expected_crc:04x}, got 0x{actual_crc:04x}"
        );
    }
    let frame_type = ZmodemFrameType::try_from(decoded[0])?;
    Ok(ZmodemFrame::new(
        frame_type,
        [decoded[1], decoded[2], decoded[3], decoded[4]],
    ))
}

/// Metadata extracted from a ZMODEM `ZFILE` data subpacket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZfileInfo {
    pub filename: String,
    pub size_bytes: Option<u64>,
    pub mtime_unix: Option<u64>,
    pub mode: Option<u32>,
}

/// Strict filename validation blocking path traversal (`..`, `/`, `\`, drive letters, NUL, control chars).
/// Used by both ZMODEM `ZFILE` parsing and SFTP download target resolution.
pub fn validate_safe_filename(name: &str) -> Result<()> {
    if name.is_empty() || name.trim().is_empty() {
        bail!("文件名不能为空");
    }
    if name == "." || name == ".." {
        bail!("非法文件名 '{name}'");
    }
    if name.contains('/')
        || name.contains('\\')
        || name.contains("..")
        || name.contains('\0')
        || name.contains(':')
        || name.chars().any(char::is_control)
    {
        bail!("已拦截危险文件名 '{name}'：包含路径穿越或非法字符");
    }
    let mut comps = Path::new(name).components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => Ok(()),
        _ => bail!("已拦截非法文件名 '{name}'：必须为单个纯文件名"),
    }
}

/// Resolves `filename` strictly inside `dir` without ever allowing traversal or silently overwriting
/// an existing local file (automatically suffixes ` (1)`, ` (2)`, ... if the target already exists).
pub fn unique_non_clobbering_path(dir: &Path, filename: &str) -> Result<PathBuf> {
    validate_safe_filename(filename)?;
    let initial = dir.join(filename);
    if initial.parent() != Some(dir) {
        bail!("目标路径逃逸出允许目录：{}", initial.display());
    }
    if !initial.exists() {
        return Ok(initial);
    }
    let path_obj = Path::new(filename);
    let stem = path_obj
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(filename);
    let ext = path_obj.extension().and_then(|e| e.to_str());
    for idx in 1..=9999usize {
        let candidate_name = match ext {
            Some(e) if !e.is_empty() => format!("{stem} ({idx}).{e}"),
            _ => format!("{stem} ({idx})"),
        };
        let candidate = dir.join(&candidate_name);
        if candidate.parent() == Some(dir) && !candidate.exists() {
            return Ok(candidate);
        }
    }
    bail!("无法在目标目录中为 '{filename}' 分配不冲突的文件名")
}

fn validate_safe_zmodem_filename(name: &str) -> Result<()> {
    validate_safe_filename(name)
}

/// Parses a ZMODEM `ZFILE` payload (`<filename>\0<size> <octal_mtime> <octal_mode>\0`)
/// and strictly rejects any path traversal (`..`, `/`, `\`, drive prefix, control chars).
pub fn parse_zfile_info(payload: &[u8]) -> Result<ZfileInfo> {
    let nul_pos = payload.iter().position(|&b| b == 0).unwrap_or(payload.len());
    let name_str =
        std::str::from_utf8(&payload[..nul_pos]).context("ZFILE filename is not valid UTF-8")?;
    validate_safe_zmodem_filename(name_str)?;

    let mut size_bytes = None;
    let mut mtime_unix = None;
    let mut mode = None;

    if nul_pos + 1 < payload.len() {
        let rest = &payload[nul_pos + 1..];
        let meta_end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
        let meta_str = std::str::from_utf8(&rest[..meta_end]).unwrap_or("");
        let mut parts = meta_str.split_whitespace();
        if let Some(sz) = parts.next() {
            size_bytes = sz.parse::<u64>().ok();
        }
        if let Some(mt) = parts.next() {
            mtime_unix = u64::from_str_radix(mt, 8).ok();
        }
        if let Some(md) = parts.next() {
            mode = u32::from_str_radix(md, 8).ok();
        }
    }

    Ok(ZfileInfo {
        filename: name_str.to_owned(),
        size_bytes,
        mtime_unix,
        mode,
    })
}

/// Transfer state for `ZmodemSession`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ZmodemState {
    Idle,
    ReceivingInit,
    ReceivingFile,
    ReceivingData,
    SendingInit,
    SendingFile,
    SendingData,
    Completed,
    Aborted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RxSubpacketExpect {
    ZFile { crc32: bool },
    ZData { crc32: bool },
}

/// Output from feeding raw SSH channel bytes into `ZmodemSession::feed_receive_stream` or `feed_send_stream`.
#[derive(Debug, Clone, Default)]
pub struct ZmodemStepOutput {
    pub reply_bytes: Vec<u8>,
    pub saved_files: Vec<PathBuf>,
    pub completed: bool,
    pub aborted: bool,
    pub status_note: Option<String>,
    pub active_filename: Option<String>,
    pub bytes_transferred: u64,
    pub total_bytes: Option<u64>,
}

/// Pure-Rust ZMODEM session state machine managing receive/send handshakes, safe target
/// directory confinement, ZDLE data accumulation, streaming wire parser, and HEX/BIN frame generation.
#[derive(Debug, Clone)]
pub struct ZmodemSession {
    state: ZmodemState,
    safe_target_dir: PathBuf,
    current_file: Option<ZfileInfo>,
    active_target_path: Option<PathBuf>,
    bytes_transferred: u64,
    buffer: Vec<u8>,
    rx_raw: Vec<u8>,
    rx_subpacket: Option<RxSubpacketExpect>,
    rx_temp_path: Option<PathBuf>,
    send_source_path: Option<PathBuf>,
    send_filename: Option<String>,
    send_total_bytes: u64,
    send_eof_sent: bool,
}

impl ZmodemSession {
    /// Creates a ZMODEM session initialized for receiving files (`sz`) into `safe_target_dir`.
    pub fn new_receiver(safe_target_dir: impl AsRef<Path>) -> Self {
        Self {
            state: ZmodemState::Idle,
            safe_target_dir: safe_target_dir.as_ref().to_path_buf(),
            current_file: None,
            active_target_path: None,
            bytes_transferred: 0,
            buffer: Vec::new(),
            rx_raw: Vec::new(),
            rx_subpacket: None,
            rx_temp_path: None,
            send_source_path: None,
            send_filename: None,
            send_total_bytes: 0,
            send_eof_sent: false,
        }
    }

    /// Creates a ZMODEM session initialized for sending files (`rz`) from `safe_target_dir`.
    pub fn new_sender(safe_target_dir: impl AsRef<Path>) -> Self {
        Self {
            state: ZmodemState::SendingInit,
            safe_target_dir: safe_target_dir.as_ref().to_path_buf(),
            current_file: None,
            active_target_path: None,
            bytes_transferred: 0,
            buffer: Vec::new(),
            rx_raw: Vec::new(),
            rx_subpacket: None,
            rx_temp_path: None,
            send_source_path: None,
            send_filename: None,
            send_total_bytes: 0,
            send_eof_sent: false,
        }
    }

    pub fn state(&self) -> ZmodemState {
        self.state
    }

    pub fn safe_target_dir(&self) -> &Path {
        &self.safe_target_dir
    }

    pub fn current_file(&self) -> Option<&ZfileInfo> {
        self.current_file.as_ref()
    }

    pub fn active_target_path(&self) -> Option<&Path> {
        self.active_target_path.as_deref()
    }

    pub fn bytes_transferred(&self) -> u64 {
        self.bytes_transferred
    }

    pub fn received_data(&self) -> &[u8] {
        &self.buffer
    }

    /// Resolves `filename` strictly inside `safe_target_dir`, blocking any path traversal.
    pub fn resolve_safe_path(&self, filename: &str) -> Result<PathBuf> {
        validate_safe_zmodem_filename(filename)?;
        let candidate = self.safe_target_dir.join(filename);
        if candidate.parent() != Some(self.safe_target_dir.as_path()) {
            bail!(
                "ZMODEM target path escaped safe directory: {}",
                candidate.display()
            );
        }
        Ok(candidate)
    }

    /// Encodes a safe `ZFILE` payload (`<filename>\0<size>\0`) for outbound uploads.
    pub fn build_zfile_payload(filename: &str, size_bytes: u64) -> Result<Vec<u8>> {
        validate_safe_zmodem_filename(filename)?;
        let mut out = Vec::new();
        out.extend_from_slice(filename.as_bytes());
        out.push(0);
        out.extend_from_slice(size_bytes.to_string().as_bytes());
        out.push(0);
        Ok(out)
    }

    /// Processes an incoming decoded ZMODEM frame and returns the reply frame bytes to transmit.
    pub fn handle_frame(&mut self, frame: &ZmodemFrame) -> Result<Vec<u8>> {
        match frame.frame_type {
            ZmodemFrameType::ZCAN | ZmodemFrameType::ZABORT => {
                self.state = ZmodemState::Aborted;
                Ok(Vec::new())
            }
            ZmodemFrameType::ZRQINIT => {
                self.state = ZmodemState::ReceivingInit;
                // Standard receiver capability flags: CANFDX (0x01) | CANOVIO (0x02) | CANFC32 (0x20) = 0x23
                Ok(encode_hex_frame(ZmodemFrameType::ZRINIT, [0, 0, 0, 0x23]))
            }
            ZmodemFrameType::ZSINIT => Ok(encode_hex_frame(ZmodemFrameType::ZACK, [0; 4])),
            ZmodemFrameType::ZFILE => {
                self.state = ZmodemState::ReceivingFile;
                Ok(encode_hex_frame(ZmodemFrameType::ZRPOS, [0; 4]))
            }
            ZmodemFrameType::ZDATA => {
                let offset = frame.position() as u64;
                if offset != self.bytes_transferred {
                    let pos = self.bytes_transferred.min(u32::MAX as u64) as u32;
                    return Ok(encode_hex_frame(ZmodemFrameType::ZRPOS, pos.to_le_bytes()));
                }
                self.state = ZmodemState::ReceivingData;
                Ok(Vec::new())
            }
            ZmodemFrameType::ZEOF => {
                let expected = frame.position() as u64;
                if expected != self.bytes_transferred {
                    let pos = self.bytes_transferred.min(u32::MAX as u64) as u32;
                    return Ok(encode_hex_frame(ZmodemFrameType::ZRPOS, pos.to_le_bytes()));
                }
                self.state = ZmodemState::ReceivingInit;
                Ok(encode_hex_frame(ZmodemFrameType::ZRINIT, [0, 0, 0, 0x23]))
            }
            ZmodemFrameType::ZFIN => {
                self.state = ZmodemState::Completed;
                Ok(encode_hex_frame(ZmodemFrameType::ZFIN, [0; 4]))
            }
            ZmodemFrameType::ZRINIT => {
                self.state = ZmodemState::SendingFile;
                Ok(encode_hex_frame(ZmodemFrameType::ZFILE, [0; 4]))
            }
            ZmodemFrameType::ZRPOS => {
                self.bytes_transferred = frame.position() as u64;
                self.state = ZmodemState::SendingData;
                Ok(encode_hex_frame(ZmodemFrameType::ZDATA, frame.data))
            }
            ZmodemFrameType::ZACK | ZmodemFrameType::ZSKIP | ZmodemFrameType::ZNAK => Ok(Vec::new()),
        }
    }

    /// Parses and validates a `ZFILE` payload, binds the confined target path, and emits `ZRPOS(0)`.
    pub fn accept_zfile_payload(&mut self, payload: &[u8]) -> Result<Vec<u8>> {
        let info = parse_zfile_info(payload)?;
        let target = self.resolve_safe_path(&info.filename)?;
        self.current_file = Some(info);
        self.active_target_path = Some(target);
        self.bytes_transferred = 0;
        self.buffer.clear();
        self.state = ZmodemState::ReceivingFile;
        Ok(encode_hex_frame(ZmodemFrameType::ZRPOS, [0; 4]))
    }

    /// Decodes a ZDLE-escaped `ZDATA` subpacket chunk and appends it to the receive buffer.
    pub fn receive_data_chunk(&mut self, escaped_chunk: &[u8]) -> Result<usize> {
        let raw = zdle_unescape(escaped_chunk)?;
        let n = raw.len();
        self.buffer.extend_from_slice(&raw);
        self.bytes_transferred += n as u64;
        self.state = ZmodemState::ReceivingData;
        Ok(n)
    }

    /// Atomically writes the accumulated received buffer into the confined `safe_target_dir`.
    pub fn flush_received_to_disk(&self) -> Result<PathBuf> {
        let info = self
            .current_file
            .as_ref()
            .context("no active ZFILE transfer to flush")?;
        let target = self.resolve_safe_path(&info.filename)?;
        std::fs::create_dir_all(&self.safe_target_dir)?;
        let tmp = self
            .safe_target_dir
            .join(format!(".{}.zmodem.tmp", info.filename));
        std::fs::write(&tmp, &self.buffer)?;
        std::fs::rename(&tmp, &target)?;
        Ok(target)
    }

    /// Aborts the session and produces a standard `ZCAN` abort sequence.
    pub fn abort(&mut self) -> Vec<u8> {
        self.state = ZmodemState::Aborted;
        if let Some(tmp) = self.rx_temp_path.take() {
            let _ = std::fs::remove_file(tmp);
        }
        self.rx_raw.clear();
        self.rx_subpacket = None;
        encode_zcan_abort()
    }

    /// Prepares a local file for outbound ZMODEM upload (`rz`) and returns the initial `ZRQINIT` frame.
    pub fn start_send_file(&mut self, local_path: &Path) -> Result<Vec<u8>> {
        let meta = std::fs::metadata(local_path)
            .with_context(|| format!("读取待发送本地文件失败：{}", local_path.display()))?;
        if !meta.is_file() {
            bail!("所选路径不是普通文件：{}", local_path.display());
        }
        let filename = local_path
            .file_name()
            .and_then(|s| s.to_str())
            .context("无法解析待发送文件名")?
            .to_string();
        validate_safe_filename(&filename)?;
        self.state = ZmodemState::SendingInit;
        self.send_source_path = Some(local_path.to_path_buf());
        self.send_filename = Some(filename);
        self.send_total_bytes = meta.len();
        self.bytes_transferred = 0;
        self.send_eof_sent = false;
        self.rx_raw.clear();
        Ok(encode_hex_frame(ZmodemFrameType::ZRQINIT, [0; 4]))
    }

    /// Feeds raw inbound bytes from an SSH channel while receiving files (`sz` -> local).
    /// Incrementally parses HEX / BIN / BIN32 headers and ZDLE subpackets, writing data directly
    /// into a confined temporary file and atomically committing non-clobbering targets on `ZEOF`.
    pub fn feed_receive_stream(&mut self, incoming: &[u8]) -> Result<ZmodemStepOutput> {
        let mut out = ZmodemStepOutput::default();
        self.rx_raw.extend_from_slice(incoming);

        loop {
            if let Some(expect) = self.rx_subpacket {
                match try_parse_subpacket(&self.rx_raw, expect_crc32(expect)) {
                    SubpacketParse::Incomplete => break,
                    SubpacketParse::Aborted(consumed) => {
                        self.rx_raw.drain(..consumed);
                        self.rx_subpacket = None;
                        if let Some(tmp) = self.rx_temp_path.take() {
                            let _ = std::fs::remove_file(tmp);
                        }
                        self.state = ZmodemState::Aborted;
                        out.aborted = true;
                        out.status_note = Some("远端取消了 ZMODEM 文件传输".into());
                        break;
                    }
                    SubpacketParse::InvalidCrc(consumed) => {
                        self.rx_raw.drain(..consumed);
                        self.rx_subpacket = None;
                        let pos = self.bytes_transferred.min(u32::MAX as u64) as u32;
                        out.reply_bytes
                            .extend_from_slice(&encode_hex_frame(ZmodemFrameType::ZRPOS, pos.to_le_bytes()));
                        out.status_note = Some("检测到校验误差，正在请求断点续传".into());
                        continue;
                    }
                    SubpacketParse::Complete {
                        payload,
                        frame_end,
                        consumed,
                    } => {
                        self.rx_raw.drain(..consumed);
                        match expect {
                            RxSubpacketExpect::ZFile { .. } => {
                                self.rx_subpacket = None;
                                match parse_zfile_info(&payload) {
                                    Ok(info) => {
                                        std::fs::create_dir_all(&self.safe_target_dir)?;
                                        let target = unique_non_clobbering_path(
                                            &self.safe_target_dir,
                                            &info.filename,
                                        )?;
                                        let tmp_name = format!(
                                            ".{}.{}.zmodem.part",
                                            info.filename,
                                            Uuid::new_v4().simple()
                                        );
                                        let tmp_path = self.safe_target_dir.join(tmp_name);
                                        std::fs::File::create(&tmp_path)?;
                                        out.active_filename = Some(info.filename.clone());
                                        out.total_bytes = info.size_bytes;
                                        out.status_note = Some(format!(
                                            "正在接收 {}",
                                            info.filename
                                        ));
                                        self.current_file = Some(info);
                                        self.active_target_path = Some(target);
                                        self.rx_temp_path = Some(tmp_path);
                                        self.bytes_transferred = 0;
                                        self.state = ZmodemState::ReceivingFile;
                                        out.reply_bytes.extend_from_slice(&encode_hex_frame(
                                            ZmodemFrameType::ZRPOS,
                                            [0; 4],
                                        ));
                                    }
                                    Err(err) => {
                                        self.state = ZmodemState::Aborted;
                                        out.aborted = true;
                                        out.reply_bytes.extend_from_slice(&encode_zcan_abort());
                                        out.status_note = Some(format!("拒绝危险 ZMODEM 文件：{err}"));
                                        break;
                                    }
                                }
                            }
                            RxSubpacketExpect::ZData { crc32 } => {
                                if let Some(tmp_path) = &self.rx_temp_path {
                                    use std::io::Write as _;
                                    let mut f = std::fs::OpenOptions::new()
                                        .create(true)
                                        .append(true)
                                        .open(tmp_path)?;
                                    f.write_all(&payload)?;
                                } else {
                                    self.buffer.extend_from_slice(&payload);
                                }
                                self.bytes_transferred += payload.len() as u64;
                                self.state = ZmodemState::ReceivingData;
                                let pos = self.bytes_transferred.min(u32::MAX as u64) as u32;
                                match frame_end {
                                    ZCRCG => {
                                        self.rx_subpacket = Some(RxSubpacketExpect::ZData { crc32 });
                                    }
                                    ZCRCQ => {
                                        out.reply_bytes.extend_from_slice(&encode_hex_frame(
                                            ZmodemFrameType::ZACK,
                                            pos.to_le_bytes(),
                                        ));
                                        self.rx_subpacket = Some(RxSubpacketExpect::ZData { crc32 });
                                    }
                                    ZCRCW => {
                                        out.reply_bytes.extend_from_slice(&encode_hex_frame(
                                            ZmodemFrameType::ZACK,
                                            pos.to_le_bytes(),
                                        ));
                                        self.rx_subpacket = None;
                                    }
                                    ZCRCE => {
                                        self.rx_subpacket = None;
                                    }
                                    _ => {
                                        self.rx_subpacket = None;
                                    }
                                }
                            }
                        }
                    }
                }
                continue;
            }

            match try_parse_next_header(&self.rx_raw) {
                HeaderParse::Incomplete => {
                    if self.rx_raw.len() > 4096 {
                        let drop_len = self.rx_raw.len() - 512;
                        self.rx_raw.drain(..drop_len);
                    }
                    break;
                }
                HeaderParse::Found {
                    frame,
                    is_crc32,
                    consumed,
                } => {
                    self.rx_raw.drain(..consumed);
                    match frame.frame_type {
                        ZmodemFrameType::ZCAN | ZmodemFrameType::ZABORT => {
                            if let Some(tmp) = self.rx_temp_path.take() {
                                let _ = std::fs::remove_file(tmp);
                            }
                            self.state = ZmodemState::Aborted;
                            out.aborted = true;
                            out.status_note = Some("ZMODEM 传输已取消".into());
                            break;
                        }
                        ZmodemFrameType::ZRQINIT => {
                            self.state = ZmodemState::ReceivingInit;
                            out.reply_bytes.extend_from_slice(&encode_hex_frame(
                                ZmodemFrameType::ZRINIT,
                                [0, 0, 0, 0x23],
                            ));
                        }
                        ZmodemFrameType::ZSINIT => {
                            out.reply_bytes.extend_from_slice(&encode_hex_frame(
                                ZmodemFrameType::ZACK,
                                [0; 4],
                            ));
                        }
                        ZmodemFrameType::ZFILE => {
                            self.state = ZmodemState::ReceivingFile;
                            self.rx_subpacket = Some(RxSubpacketExpect::ZFile { crc32: is_crc32 });
                        }
                        ZmodemFrameType::ZDATA => {
                            let offset = frame.position() as u64;
                            if offset != self.bytes_transferred {
                                let pos = self.bytes_transferred.min(u32::MAX as u64) as u32;
                                out.reply_bytes.extend_from_slice(&encode_hex_frame(
                                    ZmodemFrameType::ZRPOS,
                                    pos.to_le_bytes(),
                                ));
                            } else {
                                self.state = ZmodemState::ReceivingData;
                                self.rx_subpacket =
                                    Some(RxSubpacketExpect::ZData { crc32: is_crc32 });
                            }
                        }
                        ZmodemFrameType::ZEOF => {
                            let expected = frame.position() as u64;
                            if expected != self.bytes_transferred {
                                let pos = self.bytes_transferred.min(u32::MAX as u64) as u32;
                                out.reply_bytes.extend_from_slice(&encode_hex_frame(
                                    ZmodemFrameType::ZRPOS,
                                    pos.to_le_bytes(),
                                ));
                            } else {
                                if let (Some(tmp), Some(target)) =
                                    (self.rx_temp_path.take(), self.active_target_path.take())
                                {
                                    std::fs::rename(&tmp, &target)?;
                                    out.saved_files.push(target);
                                }
                                self.state = ZmodemState::ReceivingInit;
                                out.reply_bytes.extend_from_slice(&encode_hex_frame(
                                    ZmodemFrameType::ZRINIT,
                                    [0, 0, 0, 0x23],
                                ));
                            }
                        }
                        ZmodemFrameType::ZFIN => {
                            self.state = ZmodemState::Completed;
                            out.completed = true;
                            out.reply_bytes
                                .extend_from_slice(&encode_hex_frame(ZmodemFrameType::ZFIN, [0; 4]));
                            out.reply_bytes.extend_from_slice(b"OO");
                            out.status_note = Some("ZMODEM 接收完成".into());
                            break;
                        }
                        _ => {}
                    }
                }
            }
        }

        out.active_filename = self.current_file.as_ref().map(|f| f.filename.clone());
        out.total_bytes = self.current_file.as_ref().and_then(|f| f.size_bytes);
        out.bytes_transferred = self.bytes_transferred;
        Ok(out)
    }

    /// Feeds raw inbound bytes from an SSH channel while sending a local file (`rz` <- local).
    pub fn feed_send_stream(&mut self, incoming: &[u8]) -> Result<ZmodemStepOutput> {
        let mut out = ZmodemStepOutput::default();
        self.rx_raw.extend_from_slice(incoming);

        loop {
            match try_parse_next_header(&self.rx_raw) {
                HeaderParse::Incomplete => {
                    if self.rx_raw.len() > 4096 {
                        let drop_len = self.rx_raw.len() - 512;
                        self.rx_raw.drain(..drop_len);
                    }
                    break;
                }
                HeaderParse::Found { frame, consumed, .. } => {
                    self.rx_raw.drain(..consumed);
                    match frame.frame_type {
                        ZmodemFrameType::ZCAN | ZmodemFrameType::ZABORT => {
                            self.state = ZmodemState::Aborted;
                            out.aborted = true;
                            out.status_note = Some("远端取消了 ZMODEM 上传".into());
                            break;
                        }
                        ZmodemFrameType::ZRINIT => {
                            if self.send_eof_sent {
                                self.state = ZmodemState::Completed;
                                out.reply_bytes.extend_from_slice(&encode_hex_frame(
                                    ZmodemFrameType::ZFIN,
                                    [0; 4],
                                ));
                                out.status_note = Some("文件已上传，等待远端确认结束".into());
                            } else if let Some(filename) = self.send_filename.clone() {
                                self.state = ZmodemState::SendingFile;
                                let zfile_payload =
                                    Self::build_zfile_payload(&filename, self.send_total_bytes)?;
                                out.reply_bytes.extend_from_slice(&encode_hex_frame(
                                    ZmodemFrameType::ZFILE,
                                    [0; 4],
                                ));
                                out.reply_bytes
                                    .extend_from_slice(&encode_subpacket_crc16(&zfile_payload, ZCRCW));
                                out.status_note = Some(format!("已发送文件头：{filename}"));
                            }
                        }
                        ZmodemFrameType::ZRPOS => {
                            let offset = frame.position() as u64;
                            let Some(src_path) = self.send_source_path.clone() else {
                                bail!("未设置待发送的本地文件");
                            };
                            let data = std::fs::read(&src_path).with_context(|| {
                                format!("读取本地文件失败：{}", src_path.display())
                            })?;
                            let start = (offset as usize).min(data.len());
                            self.state = ZmodemState::SendingData;
                            out.reply_bytes.extend_from_slice(&encode_hex_frame(
                                ZmodemFrameType::ZDATA,
                                (start as u32).to_le_bytes(),
                            ));
                            let remaining = &data[start..];
                            const CHUNK: usize = 4096;
                            if remaining.is_empty() {
                                out.reply_bytes
                                    .extend_from_slice(&encode_subpacket_crc16(&[], ZCRCE));
                            } else {
                                let total_chunks = remaining.len().div_ceil(CHUNK);
                                for (idx, chunk) in remaining.chunks(CHUNK).enumerate() {
                                    let end_marker = if idx + 1 == total_chunks {
                                        ZCRCE
                                    } else {
                                        ZCRCG
                                    };
                                    out.reply_bytes.extend_from_slice(&encode_subpacket_crc16(
                                        chunk,
                                        end_marker,
                                    ));
                                }
                            }
                            self.bytes_transferred = data.len() as u64;
                            self.send_eof_sent = true;
                            out.reply_bytes.extend_from_slice(&encode_hex_frame(
                                ZmodemFrameType::ZEOF,
                                (data.len() as u32).to_le_bytes(),
                            ));
                            out.status_note = Some(format!(
                                "已发送数据（{} B），等待远端落盘确认",
                                data.len()
                            ));
                        }
                        ZmodemFrameType::ZSKIP => {
                            self.send_eof_sent = true;
                            out.reply_bytes
                                .extend_from_slice(&encode_hex_frame(ZmodemFrameType::ZFIN, [0; 4]));
                            out.status_note = Some("远端跳过该文件".into());
                        }
                        ZmodemFrameType::ZFIN => {
                            self.state = ZmodemState::Completed;
                            out.completed = true;
                            out.reply_bytes.extend_from_slice(b"OO");
                            out.status_note = Some("ZMODEM 上传完成".into());
                            break;
                        }
                        _ => {}
                    }
                }
            }
        }

        out.active_filename = self.send_filename.clone();
        out.total_bytes = Some(self.send_total_bytes);
        out.bytes_transferred = self.bytes_transferred;
        Ok(out)
    }
}

fn expect_crc32(expect: RxSubpacketExpect) -> bool {
    match expect {
        RxSubpacketExpect::ZFile { crc32 } | RxSubpacketExpect::ZData { crc32 } => crc32,
    }
}

enum HeaderParse {
    Incomplete,
    Found {
        frame: ZmodemFrame,
        is_crc32: bool,
        consumed: usize,
    },
}

fn decode_zdle_n_bytes(buf: &[u8], count: usize) -> Option<(Vec<u8>, usize)> {
    let mut out = Vec::with_capacity(count);
    let mut i = 0usize;
    while out.len() < count {
        if i >= buf.len() {
            return None;
        }
        let b = buf[i];
        if b == ZDLE {
            if i + 1 >= buf.len() {
                return None;
            }
            let next = buf[i + 1];
            match next {
                ZRUB0 => out.push(0x7F),
                ZRUB1 => out.push(0xFF),
                x if (x & 0x60) == 0x40 => out.push(x ^ 0x40),
                _ => out.push(next),
            }
            i += 2;
        } else {
            out.push(b);
            i += 1;
        }
    }
    Some((out, i))
}

fn try_parse_next_header(buf: &[u8]) -> HeaderParse {
    let mut i = 0usize;
    while i < buf.len() {
        // Detect 5×CAN abort sequence
        if i + 5 <= buf.len() && buf[i..i + 5] == [ZDLE; 5] {
            return HeaderParse::Found {
                frame: ZmodemFrame::new(ZmodemFrameType::ZCAN, [0; 4]),
                is_crc32: false,
                consumed: i + 5,
            };
        }
        if buf[i] == ZPAD {
            let mut j = i + 1;
            while j < buf.len() && buf[j] == ZPAD {
                j += 1;
            }
            if j + 1 >= buf.len() {
                return HeaderParse::Incomplete;
            }
            if buf[j] == ZDLE {
                let fmt = buf[j + 1];
                let body_start = j + 2;
                match fmt {
                    ZHEX => {
                        if body_start + 14 > buf.len() {
                            return HeaderParse::Incomplete;
                        }
                        if let Ok(hex_str) = std::str::from_utf8(&buf[body_start..body_start + 14])
                            && let Ok(decoded) = hex::decode(hex_str)
                            && decoded.len() == 7
                        {
                            let expected_crc = crc16_xmodem(&decoded[..5]);
                            let actual_crc = u16::from_be_bytes([decoded[5], decoded[6]]);
                            if expected_crc == actual_crc
                                && let Ok(ft) = ZmodemFrameType::try_from(decoded[0])
                            {
                                let mut end = body_start + 14;
                                while end < buf.len()
                                    && matches!(buf[end], b'\r' | b'\n' | XON | 0x8A)
                                {
                                    end += 1;
                                }
                                return HeaderParse::Found {
                                    frame: ZmodemFrame::new(
                                        ft,
                                        [decoded[1], decoded[2], decoded[3], decoded[4]],
                                    ),
                                    is_crc32: false,
                                    consumed: end,
                                };
                            }
                        }
                    }
                    ZBIN => {
                        let Some((decoded, used)) = decode_zdle_n_bytes(&buf[body_start..], 7)
                        else {
                            return HeaderParse::Incomplete;
                        };
                        let expected_crc = crc16_xmodem(&decoded[..5]);
                        let actual_crc = u16::from_be_bytes([decoded[5], decoded[6]]);
                        if expected_crc == actual_crc
                            && let Ok(ft) = ZmodemFrameType::try_from(decoded[0])
                        {
                            return HeaderParse::Found {
                                frame: ZmodemFrame::new(
                                    ft,
                                    [decoded[1], decoded[2], decoded[3], decoded[4]],
                                ),
                                is_crc32: false,
                                consumed: body_start + used,
                            };
                        }
                    }
                    ZBIN32 => {
                        let Some((decoded, used)) = decode_zdle_n_bytes(&buf[body_start..], 9)
                        else {
                            return HeaderParse::Incomplete;
                        };
                        let expected_crc = crc32_zmodem(&decoded[..5]);
                        let actual_crc = u32::from_le_bytes([
                            decoded[5], decoded[6], decoded[7], decoded[8],
                        ]);
                        if expected_crc == actual_crc
                            && let Ok(ft) = ZmodemFrameType::try_from(decoded[0])
                        {
                            return HeaderParse::Found {
                                frame: ZmodemFrame::new(
                                    ft,
                                    [decoded[1], decoded[2], decoded[3], decoded[4]],
                                ),
                                is_crc32: true,
                                consumed: body_start + used,
                            };
                        }
                    }
                    _ => {}
                }
            }
        }
        i += 1;
    }
    HeaderParse::Incomplete
}

enum SubpacketParse {
    Incomplete,
    Aborted(usize),
    InvalidCrc(usize),
    Complete {
        payload: Vec<u8>,
        frame_end: u8,
        consumed: usize,
    },
}

fn try_parse_subpacket(buf: &[u8], crc32: bool) -> SubpacketParse {
    let mut payload = Vec::new();
    let mut i = 0usize;
    let mut consecutive_can = 0usize;

    while i < buf.len() {
        let b = buf[i];
        if b == ZDLE {
            consecutive_can += 1;
            if consecutive_can >= 5 {
                return SubpacketParse::Aborted(i + 1);
            }
            if i + 1 >= buf.len() {
                return SubpacketParse::Incomplete;
            }
            let next = buf[i + 1];
            if next == ZDLE {
                i += 1;
                continue;
            }
            consecutive_can = 0;
            match next {
                ZCRCE | ZCRCG | ZCRCQ | ZCRCW => {
                    let crc_len = if crc32 { 4 } else { 2 };
                    let crc_start = i + 2;
                    let Some((crc_bytes, used)) = decode_zdle_n_bytes(&buf[crc_start..], crc_len)
                    else {
                        return SubpacketParse::Incomplete;
                    };
                    let mut consumed = crc_start + used;
                    if next == ZCRCW && consumed < buf.len() && buf[consumed] == XON {
                        consumed += 1;
                    }
                    let mut check_buf = Vec::with_capacity(payload.len() + 1);
                    check_buf.extend_from_slice(&payload);
                    check_buf.push(next);
                    let valid = if crc32 {
                        let expected = crc32_zmodem(&check_buf);
                        let actual = u32::from_le_bytes([
                            crc_bytes[0],
                            crc_bytes[1],
                            crc_bytes[2],
                            crc_bytes[3],
                        ]);
                        expected == actual
                    } else {
                        let expected = crc16_xmodem(&check_buf);
                        let actual = u16::from_be_bytes([crc_bytes[0], crc_bytes[1]]);
                        expected == actual
                    };
                    if valid {
                        return SubpacketParse::Complete {
                            payload,
                            frame_end: next,
                            consumed,
                        };
                    }
                    return SubpacketParse::InvalidCrc(consumed);
                }
                ZRUB0 => {
                    payload.push(0x7F);
                    i += 2;
                }
                ZRUB1 => {
                    payload.push(0xFF);
                    i += 2;
                }
                x if (x & 0x60) == 0x40 => {
                    payload.push(x ^ 0x40);
                    i += 2;
                }
                _ => {
                    i += 2;
                }
            }
        } else {
            consecutive_can = 0;
            if b != XON && b != XOFF {
                payload.push(b);
            }
            i += 1;
        }
    }
    SubpacketParse::Incomplete
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SftpEntry {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub size_bytes: u64,
    pub permissions: u32,
    pub modified_unix: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferDirection {
    Upload,
    Download,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferState {
    Queued,
    Running,
    Paused,
    Completed,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferTask {
    pub id: String,
    pub direction: TransferDirection,
    pub local_path: PathBuf,
    pub remote_path: String,
    pub total_bytes: u64,
    pub transferred_bytes: u64,
    pub state: TransferState,
    pub error: Option<String>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Default, Clone)]
pub struct TransferQueue {
    pub tasks: Vec<TransferTask>,
}

impl TransferQueue {
    pub fn enqueue(
        &mut self,
        direction: TransferDirection,
        local_path: PathBuf,
        remote_path: String,
        total_bytes: u64,
    ) -> String {
        let id = Uuid::new_v4().to_string();
        self.tasks.push(TransferTask {
            id: id.clone(),
            direction,
            local_path,
            remote_path,
            total_bytes,
            transferred_bytes: 0,
            state: TransferState::Queued,
            error: None,
            updated_at: Utc::now(),
        });
        id
    }

    pub fn update_progress(&mut self, id: &str, transferred: u64, state: TransferState) {
        if let Some(task) = self.tasks.iter_mut().find(|t| t.id == id) {
            task.transferred_bytes = transferred.min(task.total_bytes.max(transferred));
            task.state = state;
            task.updated_at = Utc::now();
        }
    }
}

/// Safe remote config file editing tracker (< 5 MiB guard + mtime optimistic lock).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteEditHandle {
    pub remote_path: String,
    pub original_mtime_unix: u64,
    pub size_bytes: u64,
    pub content: String,
}

impl RemoteEditHandle {
    pub fn validate_size(size_bytes: u64) -> Result<()> {
        if size_bytes > MAX_REMOTE_EDIT_BYTES {
            bail!(
                "remote file exceeds 5 MiB direct-edit limit ({} bytes); download via dual-pane SFTP instead",
                size_bytes
            );
        }
        Ok(())
    }

    pub fn verify_mtime_unchanged(&self, current_mtime_unix: u64) -> Result<()> {
        if current_mtime_unix != self.original_mtime_unix {
            bail!(
                "remote file {} changed on server (mtime {} -> {}); refresh before overwriting",
                self.remote_path,
                self.original_mtime_unix,
                current_mtime_unix
            );
        }
        Ok(())
    }
}

/// Async SFTP client backed by `russh-sftp` over any SSH subsystem channel stream.
pub struct SftpRemoteClient {
    session: SftpSession,
}

impl SftpRemoteClient {
    pub async fn from_stream<S>(stream: S) -> Result<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let session = SftpSession::new(stream)
            .await
            .context("initialize russh-sftp session")?;
        Ok(Self { session })
    }

    pub async fn list_dir(&self, remote_dir: &str) -> Result<Vec<SftpEntry>> {
        let dir = self
            .session
            .read_dir(remote_dir)
            .await
            .with_context(|| format!("sftp read_dir {remote_dir}"))?;
        let mut entries = Vec::new();
        for item in dir {
            let name = item.file_name();
            if name == "." || name == ".." {
                continue;
            }
            let meta = item.metadata();
            let path = if remote_dir.ends_with('/') {
                format!("{remote_dir}{name}")
            } else {
                format!("{remote_dir}/{name}")
            };
            entries.push(SftpEntry {
                name,
                path,
                is_dir: meta.is_dir(),
                size_bytes: meta.size.unwrap_or(0),
                permissions: meta.permissions.unwrap_or(0o644),
                modified_unix: meta.mtime.unwrap_or(0) as u64,
            });
        }
        entries.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.name.cmp(&b.name)));
        Ok(entries)
    }

    pub async fn open_text_for_edit(&self, remote_path: &str) -> Result<RemoteEditHandle> {
        let meta = self
            .session
            .metadata(remote_path)
            .await
            .with_context(|| format!("sftp stat {remote_path}"))?;
        let size = meta.size.unwrap_or(0);
        RemoteEditHandle::validate_size(size)?;
        let mut file = self.session.open(remote_path).await?;
        let mut buf = Vec::with_capacity(size as usize);
        file.read_to_end(&mut buf).await?;
        let content = String::from_utf8(buf)
            .with_context(|| format!("remote file {remote_path} is not UTF-8 text"))?;
        Ok(RemoteEditHandle {
            remote_path: remote_path.to_string(),
            original_mtime_unix: meta.mtime.unwrap_or(0) as u64,
            size_bytes: size,
            content,
        })
    }

    /// Saves edited remote text with mtime optimistic lock and rollback-safe backup rename:
    /// NEVER deletes the target file before the replacement succeeds.
    pub async fn save_edited_text(&self, handle: &RemoteEditHandle, new_text: &str) -> Result<()> {
        let meta = self.session.metadata(&handle.remote_path).await?;
        handle.verify_mtime_unchanged(meta.mtime.unwrap_or(0) as u64)?;
        let original_perms = meta.permissions;
        let nonce = &Uuid::new_v4().simple().to_string()[..8];
        let tmp_path = format!("{}.atelier.tmp.{nonce}", handle.remote_path);
        let bak_path = format!("{}.atelier.bak.{nonce}", handle.remote_path);

        let mut file = self
            .session
            .create(&tmp_path)
            .await
            .with_context(|| format!("创建远端临时文件失败：{tmp_path}"))?;
        if let Err(err) = file.write_all(new_text.as_bytes()).await {
            drop(file);
            let _ = self.session.remove_file(&tmp_path).await;
            return Err(err).context("写入远端临时文件失败");
        }
        if let Err(err) = file.flush().await {
            drop(file);
            let _ = self.session.remove_file(&tmp_path).await;
            return Err(err).context("刷盘远端临时文件失败");
        }
        drop(file);

        // Preserve original POSIX mode when available.
        if let Some(perms) = original_perms {
            let _ = self
                .session
                .set_metadata(
                    &tmp_path,
                    FileAttributes {
                        permissions: Some(perms),
                        ..Default::default()
                    },
                )
                .await;
        }

        // First try atomic overwrite rename (works on servers supporting POSIX rename).
        if self.session.rename(&tmp_path, &handle.remote_path).await.is_ok() {
            return Ok(());
        }

        // Fallback for strict SFTP v3 servers that refuse rename onto existing target:
        // move original -> .bak, move .tmp -> target, and restore .bak if the second step fails!
        self.session
            .rename(&handle.remote_path, &bak_path)
            .await
            .with_context(|| {
                format!(
                    "无法备份原文件 {}，已保留原文件未改动",
                    handle.remote_path
                )
            })?;
        match self.session.rename(&tmp_path, &handle.remote_path).await {
            Ok(()) => {
                let _ = self.session.remove_file(&bak_path).await;
                Ok(())
            }
            Err(err) => {
                // Roll back original file immediately so remote config is never lost!
                let _ = self.session.rename(&bak_path, &handle.remote_path).await;
                let _ = self.session.remove_file(&tmp_path).await;
                Err(err).context("替换远端文件失败，已自动回滚原文件")
            }
        }
    }

    /// Streams a remote file to `local_path` in 64 KiB chunks without loading the entire file into RAM.
    /// Writes into a `.part` temp file and atomically renames on completion.
    pub async fn download_to_file<F>(
        &self,
        remote_path: &str,
        local_path: &Path,
        mut on_progress: F,
    ) -> Result<u64>
    where
        F: FnMut(u64, u64),
    {
        let meta = self
            .session
            .metadata(remote_path)
            .await
            .with_context(|| format!("读取远端文件属性失败：{remote_path}"))?;
        let total_bytes = meta.size.unwrap_or(0);
        let mut remote_file = self
            .session
            .open(remote_path)
            .await
            .with_context(|| format!("打开远端文件失败：{remote_path}"))?;

        if let Some(parent) = local_path.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        let part_path = local_path.with_file_name(format!(
            ".{}.{}.part",
            local_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("download"),
            &Uuid::new_v4().simple().to_string()[..8]
        ));
        let mut local_file = tokio::fs::File::create(&part_path)
            .await
            .with_context(|| format!("创建本地临时文件失败：{}", part_path.display()))?;

        let mut buf = vec![0u8; SFTP_STREAM_CHUNK_BYTES];
        let mut transferred: u64 = 0;
        let stream_res: Result<()> = async {
            loop {
                let n = remote_file.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                local_file.write_all(&buf[..n]).await?;
                transferred += n as u64;
                on_progress(transferred, total_bytes);
            }
            local_file.flush().await?;
            Ok(())
        }
        .await;

        drop(local_file);
        if let Err(err) = stream_res {
            let _ = tokio::fs::remove_file(&part_path).await;
            return Err(err).with_context(|| format!("流式下载失败：{remote_path}"));
        }
        tokio::fs::rename(&part_path, local_path)
            .await
            .with_context(|| format!("提交下载文件失败：{}", local_path.display()))?;
        Ok(transferred)
    }

    /// Streams a local file to `remote_path` in 64 KiB chunks without loading the entire file into RAM.
    pub async fn upload_from_file<F>(
        &self,
        local_path: &Path,
        remote_path: &str,
        mut on_progress: F,
    ) -> Result<u64>
    where
        F: FnMut(u64, u64),
    {
        let meta = tokio::fs::metadata(local_path)
            .await
            .with_context(|| format!("读取本地文件属性失败：{}", local_path.display()))?;
        let total_bytes = meta.len();
        let mut local_file = tokio::fs::File::open(local_path)
            .await
            .with_context(|| format!("打开本地文件失败：{}", local_path.display()))?;
        let mut remote_file = self
            .session
            .create(remote_path)
            .await
            .with_context(|| format!("创建远端文件失败：{remote_path}"))?;

        let mut buf = vec![0u8; SFTP_STREAM_CHUNK_BYTES];
        let mut transferred: u64 = 0;
        loop {
            let n = local_file.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            remote_file.write_all(&buf[..n]).await?;
            transferred += n as u64;
            on_progress(transferred, total_bytes);
        }
        remote_file.flush().await?;
        Ok(transferred)
    }

    /// Uploads raw bytes to `remote_path`, creating or overwriting the remote file.
    pub async fn upload_bytes(&self, remote_path: &str, bytes: &[u8]) -> Result<usize> {
        let mut file = self
            .session
            .create(remote_path)
            .await
            .with_context(|| format!("sftp create {remote_path}"))?;
        file.write_all(bytes)
            .await
            .with_context(|| format!("sftp write {remote_path}"))?;
        file.flush()
            .await
            .with_context(|| format!("sftp flush {remote_path}"))?;
        Ok(bytes.len())
    }

    /// Downloads raw bytes from `remote_path`.
    pub async fn download_bytes(&self, remote_path: &str) -> Result<Vec<u8>> {
        let mut file = self
            .session
            .open(remote_path)
            .await
            .with_context(|| format!("sftp open {remote_path}"))?;
        let mut buf = Vec::new();
        file.read_to_end(&mut buf)
            .await
            .with_context(|| format!("sftp read {remote_path}"))?;
        Ok(buf)
    }

    /// Creates a remote directory at `remote_dir`.
    pub async fn create_dir(&self, remote_dir: &str) -> Result<()> {
        self.session
            .create_dir(remote_dir)
            .await
            .with_context(|| format!("sftp create_dir {remote_dir}"))?;
        Ok(())
    }

    /// Removes a remote file at `remote_path`.
    pub async fn remove_file(&self, remote_path: &str) -> Result<()> {
        self.session
            .remove_file(remote_path)
            .await
            .with_context(|| format!("sftp remove_file {remote_path}"))?;
        Ok(())
    }

    /// Removes an empty remote directory at `remote_dir`.
    pub async fn remove_dir(&self, remote_dir: &str) -> Result<()> {
        self.session
            .remove_dir(remote_dir)
            .await
            .with_context(|| format!("sftp remove_dir {remote_dir}"))?;
        Ok(())
    }

    /// Renames or moves a remote file or directory.
    pub async fn rename(&self, old_path: &str, new_path: &str) -> Result<()> {
        self.session
            .rename(old_path, new_path)
            .await
            .with_context(|| format!("sftp rename {old_path} -> {new_path}"))?;
        Ok(())
    }

    /// Updates POSIX permissions (`chmod`, e.g. `0o644` or `0o755`) on a remote path.
    pub async fn set_permissions(&self, remote_path: &str, mode: u32) -> Result<()> {
        self.session
            .set_metadata(
                remote_path,
                FileAttributes {
                    permissions: Some(mode & 0o7777),
                    ..Default::default()
                },
            )
            .await
            .with_context(|| format!("sftp chmod {mode:o} {remote_path}"))?;
        Ok(())
    }
}
