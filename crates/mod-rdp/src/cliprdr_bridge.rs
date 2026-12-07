use crate::channels::{ClipboardPayloadKind, ClipboardPolicy};
use ironrdp::cliprdr::backend::CliprdrBackend;
use ironrdp::cliprdr::pdu::{
    ClipboardFormat, ClipboardFormatId, ClipboardGeneralCapabilityFlags, FileContentsRequest,
    FileContentsResponse, FormatDataRequest, FormatDataResponse, LockDataId,
    OwnedFormatDataResponse,
};
use ironrdp::core::impl_as_any;
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

/// Commands emitted by `AtelierCliprdrBackend` (or local clipboard poller) to drive `CliprdrClient`.
#[derive(Debug)]
pub enum CliprdrCommand {
    InitiateCopy(Vec<ClipboardFormat>),
    InitiatePaste(ClipboardFormatId),
    SubmitFormatData(OwnedFormatDataResponse),
}

#[derive(Debug, Default)]
struct ClipboardSharedState {
    policy: ClipboardPolicy,
    channel_ready: bool,
    pending_paste_format: Option<ClipboardFormatId>,
    last_local_text: Option<String>,
    last_local_image: Option<(usize, usize, Vec<u8>)>, // (w, h, rgba)
    last_local_hash: Option<[u8; 32]>,
    last_remote_written_hash: Option<[u8; 32]>,
    last_os_seq: Option<u32>,
}

/// Windows `CF_DIBV5` format ID (17), commonly used by Snipping Tool / Edge / Office screenshots.
const CF_DIBV5: ClipboardFormatId = ClipboardFormatId(17);

/// Fast OS clipboard change sequence counter on Windows (O(1), zero allocations).
#[cfg(target_os = "windows")]
fn os_clipboard_sequence() -> Option<u32> {
    unsafe extern "system" {
        fn GetClipboardSequenceNumber() -> u32;
    }
    // SAFETY: Win32 `GetClipboardSequenceNumber` is a thread-safe kernel read with no pointer args.
    let seq = unsafe { GetClipboardSequenceNumber() };
    if seq != 0 { Some(seq) } else { None }
}

#[cfg(not(target_os = "windows"))]
fn os_clipboard_sequence() -> Option<u32> {
    None
}

/// Thread-safe handle shared between `AtelierCliprdrBackend` and the session's local clipboard poller.
#[derive(Debug, Clone)]
pub struct ClipboardBridgeHandle {
    state: Arc<Mutex<ClipboardSharedState>>,
    cmd_tx: mpsc::UnboundedSender<CliprdrCommand>,
}

impl ClipboardBridgeHandle {
    pub fn new(
        policy: ClipboardPolicy,
        cmd_tx: mpsc::UnboundedSender<CliprdrCommand>,
    ) -> Self {
        Self {
            state: Arc::new(Mutex::new(ClipboardSharedState {
                policy,
                ..Default::default()
            })),
            cmd_tx,
        }
    }

    pub fn set_policy(&self, policy: ClipboardPolicy) {
        if let Ok(mut s) = self.state.lock() {
            s.policy = policy;
        }
    }

    /// Poll the local OS clipboard (via `arboard`) for changes and announce new formats to remote Windows.
    /// Returns `true` if a brand-new local clipboard item was just announced to remote Windows.
    /// On Windows uses `GetClipboardSequenceNumber()` so idle polling costs 0 CPU / 0 allocations even with 4K screenshots!
    pub fn poll_local_os_clipboard(&self) -> bool {
        self.poll_local_os_clipboard_with_options(true)
    }

    /// Poll local OS clipboard with optional image scanning.
    /// Background ticks on platforms without a cheap sequence counter (macOS/Linux) pass
    /// `include_images = false` so 4K clipboard screenshots aren't decoded & hashed repeatedly,
    /// while `Cmd+V` / `Ctrl+V` and window-focus triggers pass `include_images = true`.
    pub fn poll_local_os_clipboard_with_options(&self, include_images: bool) -> bool {
        let cur_seq = os_clipboard_sequence();
        let (enabled, allow_text, allow_images, ready, unchanged) = match self.state.lock() {
            Ok(s) => (
                s.policy.enabled,
                s.policy.allow_text,
                s.policy.allow_images,
                s.channel_ready,
                cur_seq.is_some() && s.last_os_seq == cur_seq,
            ),
            Err(_) => return false,
        };
        if !enabled || !ready || unchanged {
            return false;
        }
        if let Some(seq) = cur_seq
            && let Ok(mut s) = self.state.lock()
        {
            s.last_os_seq = Some(seq);
        }

        let Ok(mut cb) = arboard::Clipboard::new() else {
            return false;
        };

        // 1. Check UTF-8 text first
        if allow_text
            && let Ok(text) = cb.get_text()
            && !text.is_empty()
        {
            let hash = sha256_text_normalized(&text);
            let mut should_announce = false;
            if let Ok(mut s) = self.state.lock()
                && s.policy
                    .validate_transfer(ClipboardPayloadKind::Utf8Text, text.len())
                    .is_ok()
                && s.last_local_hash != Some(hash)
                && s.last_remote_written_hash != Some(hash)
            {
                s.last_local_hash = Some(hash);
                s.last_local_text = Some(text);
                s.last_local_image = None;
                should_announce = true;
            }
            if should_announce {
                let _ = self.cmd_tx.send(CliprdrCommand::InitiateCopy(vec![
                    ClipboardFormat::new(ClipboardFormatId::CF_UNICODETEXT),
                    ClipboardFormat::new(ClipboardFormatId::CF_TEXT),
                ]));
                return true;
            }
            return false;
        }

        // 2. Fallback to RGBA image (screenshots copied on Host -> pasted into Remote!)
        if include_images
            && allow_images
            && let Ok(img) = cb.get_image()
            && img.width > 0
            && img.height > 0
        {
            let rgba = img.bytes.into_owned();
            let hash = sha256_bytes(&rgba);
            let mut should_announce = false;
            if let Ok(mut s) = self.state.lock()
                && s.policy
                    .validate_transfer(ClipboardPayloadKind::PngImage, rgba.len())
                    .is_ok()
                && s.last_local_hash != Some(hash)
                && s.last_remote_written_hash != Some(hash)
            {
                s.last_local_hash = Some(hash);
                s.last_local_text = None;
                s.last_local_image = Some((img.width, img.height, rgba));
                should_announce = true;
            }
            if should_announce {
                let _ = self.cmd_tx.send(CliprdrCommand::InitiateCopy(vec![
                    ClipboardFormat::new(ClipboardFormatId::CF_DIB),
                ]));
                return true;
            }
        }
        false
    }

    fn announce_initial_formats(&self) {
        let mut formats = Vec::new();
        if let Ok(mut cb) = arboard::Clipboard::new()
            && let Ok(text) = cb.get_text()
            && !text.is_empty()
            && let Ok(mut s) = self.state.lock()
            && s.policy.enabled
            && s.policy.allow_text
            && s.policy
                .validate_transfer(ClipboardPayloadKind::Utf8Text, text.len())
                .is_ok()
        {
            let h = sha256_text_normalized(&text);
            s.last_local_hash = Some(h);
            s.last_local_text = Some(text);
            formats.push(ClipboardFormat::new(ClipboardFormatId::CF_UNICODETEXT));
            formats.push(ClipboardFormat::new(ClipboardFormatId::CF_TEXT));
        }
        let _ = self.cmd_tx.send(CliprdrCommand::InitiateCopy(formats));
    }
}

/// Real cross-platform `ironrdp::cliprdr::backend::CliprdrBackend` bridging Windows RDP <-> OS Clipboard.
#[derive(Debug)]
pub struct AtelierCliprdrBackend {
    temp_dir: String,
    bridge: ClipboardBridgeHandle,
}

impl AtelierCliprdrBackend {
    pub fn new(temp_dir: impl Into<String>, bridge: ClipboardBridgeHandle) -> Self {
        Self {
            temp_dir: temp_dir.into(),
            bridge,
        }
    }
}

impl_as_any!(AtelierCliprdrBackend);

impl CliprdrBackend for AtelierCliprdrBackend {
    fn temporary_directory(&self) -> &str {
        &self.temp_dir
    }

    fn client_capabilities(&self) -> ClipboardGeneralCapabilityFlags {
        ClipboardGeneralCapabilityFlags::USE_LONG_FORMAT_NAMES
    }

    fn on_ready(&mut self) {
        if let Ok(mut s) = self.bridge.state.lock() {
            s.channel_ready = true;
        }
    }

    fn on_request_format_list(&mut self) {
        self.bridge.announce_initial_formats();
    }

    fn on_process_negotiated_capabilities(
        &mut self,
        _capabilities: ClipboardGeneralCapabilityFlags,
    ) {
    }

    fn on_remote_copy(&mut self, available_formats: &[ClipboardFormat]) {
        let (enabled, allow_text, allow_images) = match self.bridge.state.lock() {
            Ok(s) => (s.policy.enabled, s.policy.allow_text, s.policy.allow_images),
            Err(_) => return,
        };
        if !enabled {
            return;
        }

        // Prefer Unicode text > ANSI text > DIB bitmap image
        let chosen = if allow_text
            && available_formats
                .iter()
                .any(|f| f.id == ClipboardFormatId::CF_UNICODETEXT)
        {
            Some(ClipboardFormatId::CF_UNICODETEXT)
        } else if allow_text
            && available_formats
                .iter()
                .any(|f| f.id == ClipboardFormatId::CF_TEXT)
        {
            Some(ClipboardFormatId::CF_TEXT)
        } else if allow_images
            && available_formats
                .iter()
                .any(|f| f.id == ClipboardFormatId::CF_DIB)
        {
            Some(ClipboardFormatId::CF_DIB)
        } else if allow_images
            && available_formats.iter().any(|f| f.id == CF_DIBV5)
        {
            Some(CF_DIBV5)
        } else {
            None
        };

        if let Some(fmt_id) = chosen {
            if let Ok(mut s) = self.bridge.state.lock() {
                s.pending_paste_format = Some(fmt_id);
            }
            let _ = self.bridge.cmd_tx.send(CliprdrCommand::InitiatePaste(fmt_id));
        }
    }

    fn on_format_data_request(&mut self, request: FormatDataRequest) {
        let resp = match self.bridge.state.lock() {
            Ok(s) if s.policy.enabled => {
                if request.format == ClipboardFormatId::CF_UNICODETEXT && s.policy.allow_text {
                    if let Some(text) = &s.last_local_text {
                        let utf16 = encode_utf16le_crlf_nul(text);
                        if s.policy
                            .validate_transfer(ClipboardPayloadKind::Utf8Text, utf16.len())
                            .is_ok()
                        {
                            OwnedFormatDataResponse::new_data(utf16)
                        } else {
                            OwnedFormatDataResponse::new_error()
                        }
                    } else {
                        OwnedFormatDataResponse::new_error()
                    }
                } else if request.format == ClipboardFormatId::CF_TEXT && s.policy.allow_text {
                    if let Some(text) = &s.last_local_text {
                        let normalized = text.replace("\r\n", "\n").replace('\n', "\r\n");
                        let mut bytes = normalized.into_bytes();
                        bytes.push(0);
                        OwnedFormatDataResponse::new_data(bytes)
                    } else {
                        OwnedFormatDataResponse::new_error()
                    }
                } else if request.format == ClipboardFormatId::CF_DIB && s.policy.allow_images {
                    if let Some((w, h, rgba)) = &s.last_local_image {
                        let dib = encode_rgba_to_dib(*w, *h, rgba);
                        if s.policy
                            .validate_transfer(ClipboardPayloadKind::PngImage, dib.len())
                            .is_ok()
                        {
                            OwnedFormatDataResponse::new_data(dib)
                        } else {
                            OwnedFormatDataResponse::new_error()
                        }
                    } else {
                        OwnedFormatDataResponse::new_error()
                    }
                } else {
                    OwnedFormatDataResponse::new_error()
                }
            }
            _ => OwnedFormatDataResponse::new_error(),
        };

        let _ = self
            .bridge
            .cmd_tx
            .send(CliprdrCommand::SubmitFormatData(resp));
    }

    fn on_format_data_response(&mut self, response: FormatDataResponse<'_>) {
        if response.is_error() {
            return;
        }
        let data = response.data();
        let (fmt, policy) = match self.bridge.state.lock() {
            Ok(mut s) => (s.pending_paste_format.take(), s.policy.clone()),
            Err(_) => return,
        };
        let Some(fmt_id) = fmt else {
            return;
        };
        if !policy.enabled {
            return;
        }

        match fmt_id {
            ClipboardFormatId::CF_UNICODETEXT => {
                if policy
                    .validate_transfer(ClipboardPayloadKind::Utf8Text, data.len())
                    .is_err()
                {
                    return;
                }
                let text = decode_utf16le_nul(data);
                let hash = sha256_text_normalized(&text);
                if let Ok(mut s) = self.bridge.state.lock() {
                    s.last_remote_written_hash = Some(hash);
                    s.last_local_hash = Some(hash);
                }
                if let Ok(mut cb) = arboard::Clipboard::new() {
                    let _ = cb.set_text(text);
                }
                if let Some(seq) = os_clipboard_sequence()
                    && let Ok(mut s) = self.bridge.state.lock()
                {
                    s.last_os_seq = Some(seq);
                }
            }
            ClipboardFormatId::CF_TEXT => {
                if policy
                    .validate_transfer(ClipboardPayloadKind::Utf8Text, data.len())
                    .is_err()
                {
                    return;
                }
                let trimmed = data.split(|&b| b == 0).next().unwrap_or(data);
                let text = String::from_utf8_lossy(trimmed).into_owned();
                let hash = sha256_text_normalized(&text);
                if let Ok(mut s) = self.bridge.state.lock() {
                    s.last_remote_written_hash = Some(hash);
                    s.last_local_hash = Some(hash);
                }
                if let Ok(mut cb) = arboard::Clipboard::new() {
                    let _ = cb.set_text(text);
                }
                if let Some(seq) = os_clipboard_sequence()
                    && let Ok(mut s) = self.bridge.state.lock()
                {
                    s.last_os_seq = Some(seq);
                }
            }
            ClipboardFormatId::CF_DIB | CF_DIBV5 => {
                if policy
                    .validate_transfer(ClipboardPayloadKind::PngImage, data.len())
                    .is_err()
                {
                    return;
                }
                if let Some((w, h, rgba)) = decode_dib_to_rgba(data) {
                    let hash = sha256_bytes(&rgba);
                    if let Ok(mut s) = self.bridge.state.lock() {
                        s.last_remote_written_hash = Some(hash);
                        s.last_local_hash = Some(hash);
                    }
                    if let Ok(mut cb) = arboard::Clipboard::new() {
                        let _ = cb.set_image(arboard::ImageData {
                            width: w,
                            height: h,
                            bytes: Cow::Owned(rgba),
                        });
                    }
                    if let Some(seq) = os_clipboard_sequence()
                        && let Ok(mut s) = self.bridge.state.lock()
                    {
                        s.last_os_seq = Some(seq);
                    }
                }
            }
            _ => {}
        }
    }

    fn on_file_contents_request(&mut self, _request: FileContentsRequest) {}
    fn on_file_contents_response(&mut self, _response: FileContentsResponse<'_>) {}
    fn on_lock(&mut self, _data_id: LockDataId) {}
    fn on_unlock(&mut self, _data_id: LockDataId) {}
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

fn sha256_text_normalized(text: &str) -> [u8; 32] {
    let norm = text.replace("\r\n", "\n");
    sha256_bytes(norm.as_bytes())
}

/// Encode UTF-8 text into Windows `CF_UNICODETEXT` (UTF-16LE with CRLF + trailing NUL).
pub fn encode_utf16le_crlf_nul(text: &str) -> Vec<u8> {
    let normalized = text.replace("\r\n", "\n").replace('\n', "\r\n");
    let mut out = Vec::with_capacity((normalized.len() + 1) * 2);
    for unit in normalized.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out.extend_from_slice(&[0u8, 0u8]);
    out
}

/// Decode Windows `CF_UNICODETEXT` (UTF-16LE with optional trailing NUL) into UTF-8.
pub fn decode_utf16le_nul(bytes: &[u8]) -> String {
    let mut units = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let u = u16::from_le_bytes([pair[0], pair[1]]);
        if u == 0 {
            break;
        }
        units.push(u);
    }
    String::from_utf16_lossy(&units)
}

/// Encode RGBA8 pixels into a Windows `CF_DIB` (`BITMAPINFOHEADER` 40B + bottom-up 32bpp BGRA).
pub fn encode_rgba_to_dib(width: usize, height: usize, rgba: &[u8]) -> Vec<u8> {
    let img_bytes = width * height * 4;
    let mut dib = Vec::with_capacity(40 + img_bytes);
    dib.extend_from_slice(&40u32.to_le_bytes()); // biSize
    dib.extend_from_slice(&(width as i32).to_le_bytes()); // biWidth
    dib.extend_from_slice(&(height as i32).to_le_bytes()); // biHeight (positive = bottom-up)
    dib.extend_from_slice(&1u16.to_le_bytes()); // biPlanes
    dib.extend_from_slice(&32u16.to_le_bytes()); // biBitCount
    dib.extend_from_slice(&0u32.to_le_bytes()); // biCompression (BI_RGB)
    dib.extend_from_slice(&(img_bytes as u32).to_le_bytes()); // biSizeImage
    dib.extend_from_slice(&0i32.to_le_bytes()); // biXPelsPerMeter
    dib.extend_from_slice(&0i32.to_le_bytes()); // biYPelsPerMeter
    dib.extend_from_slice(&0u32.to_le_bytes()); // biClrUsed
    dib.extend_from_slice(&0u32.to_le_bytes()); // biClrImportant

    for y in (0..height).rev() {
        let row_off = y * width * 4;
        for x in 0..width {
            let p = row_off + x * 4;
            if p + 4 <= rgba.len() {
                dib.push(rgba[p + 2]); // B
                dib.push(rgba[p + 1]); // G
                dib.push(rgba[p]); // R
                dib.push(rgba[p + 3]); // A
            } else {
                dib.extend_from_slice(&[0, 0, 0, 255]);
            }
        }
    }
    dib
}

/// Decode a Windows `CF_DIB` (`BITMAPINFOHEADER`, 24bpp or 32bpp, bottom-up or top-down) into RGBA8.
pub fn decode_dib_to_rgba(dib: &[u8]) -> Option<(usize, usize, Vec<u8>)> {
    if dib.len() < 40 {
        return None;
    }
    let header_size = u32::from_le_bytes(dib[0..4].try_into().ok()?) as usize;
    if header_size < 40 || dib.len() < header_size {
        return None;
    }
    let width = i32::from_le_bytes(dib[4..8].try_into().ok()?);
    let raw_height = i32::from_le_bytes(dib[8..12].try_into().ok()?);
    let bpp = u16::from_le_bytes(dib[14..16].try_into().ok()?);
    let compression = u32::from_le_bytes(dib[16..20].try_into().ok()?);
    if width <= 0 || raw_height == 0 || (bpp != 24 && bpp != 32) {
        return None;
    }
    // Accept BI_RGB (0) and BI_BITFIELDS (3, with 12-byte color masks if header_size == 40)
    let mut pixel_offset = header_size;
    if compression == 3 && header_size == 40 {
        pixel_offset += 12;
    } else if compression != 0 && compression != 3 {
        return None;
    }

    let w = width as usize;
    let h = raw_height.unsigned_abs() as usize;
    let top_down = raw_height < 0;
    let bytes_per_px = (bpp / 8) as usize;
    let row_stride = (w * bytes_per_px).div_ceil(4) * 4;
    if dib.len() < pixel_offset + row_stride * h {
        return None;
    }

    let mut rgba = vec![0u8; w * h * 4];
    let mut any_nonzero_alpha = false;
    for row in 0..h {
        let src_row = if top_down { row } else { h - 1 - row };
        let src_base = pixel_offset + src_row * row_stride;
        let dst_base = row * w * 4;
        for x in 0..w {
            let s = src_base + x * bytes_per_px;
            let d = dst_base + x * 4;
            rgba[d] = dib[s + 2]; // R
            rgba[d + 1] = dib[s + 1]; // G
            rgba[d + 2] = dib[s]; // B
            let alpha = if bytes_per_px == 4 { dib[s + 3] } else { 255 };
            if alpha != 0 {
                any_nonzero_alpha = true;
            }
            rgba[d + 3] = alpha;
        }
    }
    // Windows 32bpp BGRX screenshots frequently leave the 4th byte as 0; treat all-zero alpha as opaque.
    if bytes_per_px == 4 && !any_nonzero_alpha {
        for px in rgba.as_chunks_mut::<4>().0 {
            px[3] = 255;
        }
    }
    Some((w, h, rgba))
}
