use anyhow::{Result, bail};
use atelier_ipc::ShmFrameBuffer;
use atelier_protocol::{DirtyRect, FrameReadySignal};
use std::path::Path;
use std::time::{Duration, Instant};

/// RFC-05 `MS-RDPEDISP` dynamic resize debouncer (default 300ms).
#[derive(Debug, Clone)]
pub struct ResizeDebouncer {
    debounce: Duration,
    pending: Option<(u16, u16, Instant)>,
    last_applied: (u16, u16),
}

impl ResizeDebouncer {
    pub fn new(initial_w: u16, initial_h: u16, debounce_ms: u64) -> Self {
        Self {
            debounce: Duration::from_millis(debounce_ms),
            pending: None,
            last_applied: (initial_w, initial_h),
        }
    }

    pub fn request_resize(&mut self, width: u16, height: u16, now: Instant) {
        let w = (width.clamp(640, 8192)) & !1; // RDP requires even width
        let h = height.clamp(480, 8192);
        if (w, h) == self.last_applied {
            self.pending = None;
            return;
        }
        self.pending = Some((w, h, now));
    }

    /// Returns `Some((w, h))` once the resize has settled for `debounce`.
    pub fn poll_ready(&mut self, now: Instant) -> Option<(u16, u16)> {
        let (w, h, since) = self.pending?;
        if now.duration_since(since) >= self.debounce {
            self.pending = None;
            self.last_applied = (w, h);
            return Some((w, h));
        }
        None
    }

    /// Remaining milliseconds until a pending resize settles, or `None` if no resize is pending.
    pub fn remaining_ms(&self, now: Instant) -> Option<u64> {
        let (_, _, since) = self.pending?;
        let elapsed = now.saturating_duration_since(since);
        Some(self.debounce.saturating_sub(elapsed).as_millis() as u64)
    }

    /// Mark `(width, height)` as already applied and cancel any pending debounced resize.
    pub fn mark_applied(&mut self, width: u16, height: u16) {
        self.pending = None;
        self.last_applied = ((width.clamp(640, 8192)) & !1, height.clamp(480, 8192));
    }
}

/// Zero-copy double-buffered Shared Memory frame publisher with dirty-rectangle tracking.
/// Maintains an RGBA8 staging canvas so partial RDP updates blit locally and flip atomically;
/// idle ticks produce 0 flips and 0 IPC signals.
pub struct RdpFramebufferPublisher {
    surface_id: String,
    shm: ShmFrameBuffer,
    width: u32,
    height: u32,
    staging_rgba: Vec<u8>,
    pending_dirty: Vec<DirtyRect>,
}

impl RdpFramebufferPublisher {
    pub fn create(
        surface_id: impl Into<String>,
        shm_path: impl AsRef<Path>,
        width: u32,
        height: u32,
    ) -> Result<Self> {
        let shm = ShmFrameBuffer::create(shm_path, width, height)?;
        let len = (width as usize) * (height as usize) * 4;
        Ok(Self {
            surface_id: surface_id.into(),
            shm,
            width,
            height,
            staging_rgba: vec![0u8; len],
            pending_dirty: Vec::new(),
        })
    }

    pub fn shm_path(&self) -> &Path {
        self.shm.path()
    }

    pub fn dimensions(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    pub fn staging_rgba(&self) -> &[u8] {
        &self.staging_rgba
    }

    /// Blit a tightly packed RGBA8 dirty rectangle `(x, y, rect_w, rect_h)` into the staging buffer.
    pub fn blit_dirty_rect(
        &mut self,
        x: u32,
        y: u32,
        rect_w: u32,
        rect_h: u32,
        rect_rgba: &[u8],
    ) -> Result<()> {
        if rect_w == 0 || rect_h == 0 {
            return Ok(());
        }
        let expected = (rect_w as usize) * (rect_h as usize) * 4;
        if rect_rgba.len() != expected {
            bail!(
                "dirty rect RGBA length mismatch: got {}, expected {} ({}x{}x4)",
                rect_rgba.len(),
                expected,
                rect_w,
                rect_h
            );
        }
        if x >= self.width || y >= self.height {
            return Ok(());
        }
        let copy_w = rect_w.min(self.width - x) as usize;
        let copy_h = rect_h.min(self.height - y) as usize;
        let src_stride = (rect_w as usize) * 4;
        let dst_stride = (self.width as usize) * 4;

        for row in 0..copy_h {
            let src_off = row * src_stride;
            let dst_off = ((y as usize + row) * dst_stride) + (x as usize) * 4;
            self.staging_rgba[dst_off..dst_off + copy_w * 4]
                .copy_from_slice(&rect_rgba[src_off..src_off + copy_w * 4]);
        }

        self.pending_dirty.push(DirtyRect {
            x,
            y,
            width: copy_w as u32,
            height: copy_h as u32,
        });
        Ok(())
    }

    /// Fill a solid RGBA rectangle (useful for diagnostic canvases & `env=prod` warning bars).
    pub fn fill_rect(&mut self, x: u32, y: u32, w: u32, h: u32, rgba: [u8; 4]) {
        if w == 0 || h == 0 || x >= self.width || y >= self.height {
            return;
        }
        let copy_w = w.min(self.width - x);
        let copy_h = h.min(self.height - y);
        for row in y..y + copy_h {
            for col in x..x + copy_w {
                let off = ((row * self.width + col) * 4) as usize;
                self.staging_rgba[off..off + 4].copy_from_slice(&rgba);
            }
        }
        self.pending_dirty.push(DirtyRect {
            x,
            y,
            width: copy_w,
            height: copy_h,
        });
    }

    /// Render a crisp diagnostic / standby preview frame into staging memory.
    /// For `env = prod`, paints a prominent crimson warning header strip at the top of the frame.
    pub fn render_status_canvas(&mut self, is_prod: bool, frame_tick: u32) {
        let w = self.width;
        let h = self.height;
        // Slate dark desktop background
        for row in 0..h {
            let grad = ((row * 30) / h.max(1)) as u8;
            for col in 0..w {
                let off = ((row * w + col) * 4) as usize;
                self.staging_rgba[off] = 18 + grad / 3;
                self.staging_rgba[off + 1] = 24 + grad / 2;
                self.staging_rgba[off + 2] = 38 + grad;
                self.staging_rgba[off + 3] = 255;
            }
        }
        // Top status bar: crimson alert band for prod, indigo accent for non-prod
        let bar_h = 28.min(h);
        let bar_color = if is_prod {
            [198, 40, 40, 255]
        } else {
            [45, 92, 180, 255]
        };
        for row in 0..bar_h {
            for col in 0..w {
                let off = ((row * w + col) * 4) as usize;
                self.staging_rgba[off..off + 4].copy_from_slice(&bar_color);
            }
        }
        // Subtle animated pulse block so Host FPS/frame-flip verification is observable
        let pulse_x = ((frame_tick * 12) % w.saturating_sub(48).max(1)).min(w.saturating_sub(1));
        let pulse_y = (bar_h + 16).min(h.saturating_sub(1));
        self.fill_rect(pulse_x, pulse_y, 36.min(w - pulse_x), 12.min(h - pulse_y), [80, 210, 145, 255]);
        self.pending_dirty.clear();
        self.pending_dirty.push(DirtyRect {
            x: 0,
            y: 0,
            width: w,
            height: h,
        });
    }

    /// Publish pending dirty updates into the Shared Memory back-buffer and atomically flip.
    /// Returns `None` when no dirty regions changed (0 CPU / 0 IPC when idle!).
    pub fn flush(&mut self) -> Option<FrameReadySignal> {
        if self.pending_dirty.is_empty() {
            return None;
        }
        let dirty_rects = std::mem::take(&mut self.pending_dirty);
        let staging = &self.staging_rgba;
        let frame_seq = self.shm.write_frame(|dst, _w, _h| {
            dst.copy_from_slice(staging);
        });
        Some(FrameReadySignal {
            surface_id: self.surface_id.clone(),
            frame_seq,
            width: self.width,
            height: self.height,
            dirty_rects,
        })
    }
}

/// Convert RGBA8 pixel bytes to BGRA8 in-place for GPUI `RenderImage` texture uploads.
pub fn swizzle_rgba_to_bgra_in_place(pixels: &mut [u8]) {
    for px in pixels.as_chunks_mut::<4>().0 {
        px.swap(0, 2);
    }
}
