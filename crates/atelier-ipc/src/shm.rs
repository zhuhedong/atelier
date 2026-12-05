//! Lock-free double-buffered Shared Memory RGBA8 framebuffer for `CanvasFrameSurface`.
//!
//! Layout:
//! - Bytes `0..64`: [`ShmHeader`] (magic, width, height, stride, active_idx, frame_seq)
//! - Buffer 0: `64 .. 64 + frame_bytes`
//! - Buffer 1: `64 + frame_bytes .. 64 + 2 * frame_bytes`
//!
//! Backed by a memory-mapped temporary file so it works identically across Windows and macOS
//! with zero kernel-namespace cleanup issues.

use anyhow::{Context, Result, bail};
use memmap2::MmapMut;
use std::fs::OpenOptions;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

const SHM_MAGIC: u32 = 0x4154_4C46; // "ATLF" (Atelier Frame)
pub const SHM_HEADER_SIZE: usize = 64;

#[repr(C, align(64))]
pub struct ShmHeader {
    pub magic: u32,
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub active_idx: AtomicU32,
    pub _pad: u32,
    pub frame_seq: AtomicU64,
}

const _: () = assert!(std::mem::size_of::<ShmHeader>() == SHM_HEADER_SIZE);

pub struct ShmFrameBuffer {
    path: PathBuf,
    owns_file: bool,
    mmap: MmapMut,
    width: u32,
    height: u32,
    frame_bytes: usize,
}

impl ShmFrameBuffer {
    /// Creates and initializes a new double-buffered RGBA8 shared memory framebuffer.
    pub fn create(path: impl AsRef<Path>, width: u32, height: u32) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let stride = width
            .checked_mul(4)
            .context("framebuffer stride overflow")?;
        let frame_bytes = (stride as usize)
            .checked_mul(height as usize)
            .context("framebuffer size overflow")?;
        let total_len = SHM_HEADER_SIZE + frame_bytes * 2;

        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)
            .with_context(|| format!("create shm file {}", path.display()))?;
        file.set_len(total_len as u64)?;

        // SAFETY: The file was sized to `total_len` and exclusively initialized before sharing.
        let mut mmap = unsafe { MmapMut::map_mut(&file)? };
        {
            let hdr = unsafe { &mut *(mmap.as_mut_ptr() as *mut ShmHeader) };
            hdr.magic = SHM_MAGIC;
            hdr.width = width;
            hdr.height = height;
            hdr.stride = stride;
            hdr.active_idx = AtomicU32::new(0);
            hdr._pad = 0;
            hdr.frame_seq = AtomicU64::new(0);
        }

        Ok(Self {
            path,
            owns_file: true,
            mmap,
            width,
            height,
            frame_bytes,
        })
    }

    /// Opens an existing double-buffered framebuffer created by a Sidecar.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .with_context(|| format!("open shm file {}", path.display()))?;
        let meta_len = file.metadata()?.len() as usize;
        if meta_len < SHM_HEADER_SIZE {
            bail!("shm file too small: {meta_len} bytes");
        }
        // SAFETY: Validated file size >= header size; header fields validated below.
        let mmap = unsafe { MmapMut::map_mut(&file)? };
        let (width, height, stride) = {
            let hdr = unsafe { &*(mmap.as_ptr() as *const ShmHeader) };
            if hdr.magic != SHM_MAGIC {
                bail!("invalid shm magic: 0x{:08x}", hdr.magic);
            }
            (hdr.width, hdr.height, hdr.stride)
        };
        let frame_bytes = (stride as usize)
            .checked_mul(height as usize)
            .context("shm frame_bytes overflow")?;
        if meta_len < SHM_HEADER_SIZE + frame_bytes * 2 {
            bail!("shm backing file truncated");
        }

        Ok(Self {
            path,
            owns_file: false,
            mmap,
            width,
            height,
            frame_bytes,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn dimensions(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    fn header(&self) -> &ShmHeader {
        // SAFETY: Backing mapping is aligned and larger than `SHM_HEADER_SIZE`.
        unsafe { &*(self.mmap.as_ptr() as *const ShmHeader) }
    }

    pub fn current_seq(&self) -> u64 {
        self.header().frame_seq.load(Ordering::Acquire)
    }

    /// Writes a new RGBA8 frame into the inactive back buffer, then atomically flips
    /// `active_idx` and increments `frame_seq`. Returns the newly published `frame_seq`.
    pub fn write_frame(&mut self, writer: impl FnOnce(&mut [u8], u32, u32)) -> u64 {
        let active = self.header().active_idx.load(Ordering::Acquire);
        let back_idx = if active == 0 { 1 } else { 0 };
        let offset = SHM_HEADER_SIZE + back_idx * self.frame_bytes;
        let width = self.width;
        let height = self.height;
        let slice = &mut self.mmap[offset..offset + self.frame_bytes];
        writer(slice, width, height);

        let hdr = self.header();
        hdr.active_idx.store(back_idx as u32, Ordering::Release);
        hdr.frame_seq.fetch_add(1, Ordering::AcqRel) + 1
    }

    /// Copies the currently active RGBA8 frame into `out` if `frame_seq > last_seq`.
    /// Returns `Some(new_seq)` when a fresh frame was copied.
    pub fn read_latest_rgba(&self, last_seq: u64, out: &mut Vec<u8>) -> Option<u64> {
        let hdr = self.header();
        let seq = hdr.frame_seq.load(Ordering::Acquire);
        if seq == 0 || seq <= last_seq {
            return None;
        }
        let active = (hdr.active_idx.load(Ordering::Acquire) as usize).min(1);
        let offset = SHM_HEADER_SIZE + active * self.frame_bytes;
        let src = &self.mmap[offset..offset + self.frame_bytes];
        out.clear();
        out.extend_from_slice(src);
        Some(seq)
    }
}

impl Drop for ShmFrameBuffer {
    fn drop(&mut self) {
        if self.owns_file {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}
