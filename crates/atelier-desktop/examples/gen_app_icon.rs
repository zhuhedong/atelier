//! Rasterizes the Atelier app icon into the binary assets shipped with the host shell.
//!
//! Sources are the SVGs written by `node docs/design/src/brand.mjs` into `docs/design/brand/`;
//! outputs land in `crates/atelier-desktop/assets/brand/`:
//! `Atelier.icns` (macOS bundle), `atelier.ico` (Windows resource) and `app-icon-512.png`
//! (Dock icon for unbundled macOS runs).
//!
//! ```bash
//! cargo run -p atelier-desktop --example gen_app_icon
//! ```

use anyhow::{Context as _, Result};
use resvg::{tiny_skia, usvg};
use std::fs;
use std::path::Path;

struct Master(usvg::Tree);

impl Master {
    fn load(path: &Path) -> Result<Self> {
        let data = fs::read(path).with_context(|| format!("read {}", path.display()))?;
        let tree = usvg::Tree::from_data(&data, &usvg::Options::default())
            .with_context(|| format!("parse {}", path.display()))?;
        Ok(Self(tree))
    }

    fn render(&self, px: u32) -> Result<tiny_skia::Pixmap> {
        let mut pixmap = tiny_skia::Pixmap::new(px, px).context("allocate pixmap")?;
        let scale = px as f32 / self.0.size().width();
        resvg::render(
            &self.0,
            tiny_skia::Transform::from_scale(scale, scale),
            &mut pixmap.as_mut(),
        );
        Ok(pixmap)
    }

    fn png(&self, px: u32) -> Result<Vec<u8>> {
        Ok(self.render(px)?.encode_png()?)
    }
}

/// ICNS run-length coding of one channel: a control byte `n < 128` copies the next `n + 1`
/// bytes, `n >= 128` repeats the next byte `n - 125` times.
fn icns_rle(plane: &[u8], out: &mut Vec<u8>) {
    let mut i = 0;
    while i < plane.len() {
        let mut run = 1;
        while run < 130 && i + run < plane.len() && plane[i + run] == plane[i] {
            run += 1;
        }
        if run >= 3 {
            out.extend_from_slice(&[(run + 125) as u8, plane[i]]);
            i += run;
            continue;
        }
        let start = i;
        while i < plane.len() && i - start < 128 {
            if i + 2 < plane.len() && plane[i] == plane[i + 1] && plane[i] == plane[i + 2] {
                break;
            }
            i += 1;
        }
        out.push((i - start - 1) as u8);
        out.extend_from_slice(&plane[start..i]);
    }
}

/// `ic04` / `ic05` payload: `ARGB` followed by the run-length coded A, R, G and B planes
/// (straight alpha). macOS decodes PNG data in the older `icp4` / `icp5` slots as garbage,
/// so the 16px and 32px slots have to use this format.
fn icns_argb(pixmap: &tiny_skia::Pixmap) -> Vec<u8> {
    let pixels: Vec<tiny_skia::ColorU8> = pixmap.pixels().iter().map(|p| p.demultiply()).collect();
    let channels: [fn(&tiny_skia::ColorU8) -> u8; 4] =
        [|c| c.alpha(), |c| c.red(), |c| c.green(), |c| c.blue()];
    let mut out = b"ARGB".to_vec();
    for channel in channels {
        let plane: Vec<u8> = pixels.iter().map(channel).collect();
        icns_rle(&plane, &mut out);
    }
    out
}

/// Apple Icon Image container.
fn icns(entries: &[([u8; 4], Vec<u8>)]) -> Vec<u8> {
    let total = 8 + entries.iter().map(|(_, d)| 8 + d.len()).sum::<usize>();
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(b"icns");
    out.extend_from_slice(&(total as u32).to_be_bytes());
    for (kind, data) in entries {
        out.extend_from_slice(kind);
        out.extend_from_slice(&((data.len() + 8) as u32).to_be_bytes());
        out.extend_from_slice(data);
    }
    out
}

/// 32-bit BGRA DIB with AND mask, the classic ICO payload every Windows icon loader accepts.
fn ico_dib(pixmap: &tiny_skia::Pixmap) -> Vec<u8> {
    let (w, h) = (pixmap.width() as usize, pixmap.height() as usize);
    let mask_row = w.div_ceil(32) * 4;
    let mut out = Vec::with_capacity(40 + w * h * 4 + mask_row * h);
    out.extend_from_slice(&40u32.to_le_bytes());
    out.extend_from_slice(&(w as i32).to_le_bytes());
    out.extend_from_slice(&((h * 2) as i32).to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&32u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&((w * h * 4 + mask_row * h) as u32).to_le_bytes());
    out.extend_from_slice(&[0u8; 16]);
    let pixels = pixmap.pixels();
    for y in (0..h).rev() {
        for px in &pixels[y * w..(y + 1) * w] {
            let c = px.demultiply();
            out.extend_from_slice(&[c.blue(), c.green(), c.red(), c.alpha()]);
        }
    }
    for y in (0..h).rev() {
        let mut row = vec![0u8; mask_row];
        for (x, px) in pixels[y * w..(y + 1) * w].iter().enumerate() {
            if px.alpha() == 0 {
                row[x / 8] |= 0x80 >> (x % 8);
            }
        }
        out.extend_from_slice(&row);
    }
    out
}

/// Windows ICO container; `images` are `(edge length, payload)` pairs.
fn ico(images: &[(u32, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&[0, 0, 1, 0]);
    out.extend_from_slice(&(images.len() as u16).to_le_bytes());
    let mut offset = 6 + 16 * images.len();
    for (size, data) in images {
        let edge = if *size >= 256 { 0 } else { *size as u8 };
        out.extend_from_slice(&[edge, edge, 0, 0]);
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&32u16.to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(offset as u32).to_le_bytes());
        offset += data.len();
    }
    for (_, data) in images {
        out.extend_from_slice(data);
    }
    out
}

fn main() -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let brand = root.join("../../docs/design/brand");
    let out = root.join("assets/brand");
    fs::create_dir_all(&out)?;

    let mac = Master::load(&brand.join("app-icon.svg"))?;
    let mac_small = Master::load(&brand.join("app-icon-small.svg"))?;
    let mac_tiny = Master::load(&brand.join("app-icon-tiny.svg"))?;
    let win = Master::load(&brand.join("app-icon-windows.svg"))?;
    let win_small = Master::load(&brand.join("app-icon-windows-small.svg"))?;
    let win_tiny = Master::load(&brand.join("app-icon-windows-tiny.svg"))?;

    // The 16pt slots (1x and 2x) use the tiny drawing, the 32pt slots the small one.
    let mut icns_entries = vec![
        (*b"ic04", icns_argb(&mac_tiny.render(16)?)),
        (*b"ic05", icns_argb(&mac_small.render(32)?)),
        (*b"ic11", mac_tiny.png(32)?),
        (*b"ic12", mac_small.png(64)?),
    ];
    for (kind, px) in [
        (b"ic07", 128),
        (b"ic13", 256),
        (b"ic08", 256),
        (b"ic14", 512),
        (b"ic09", 512),
        (b"ic10", 1024),
    ] {
        icns_entries.push((*kind, mac.png(px)?));
    }

    // Only the 256px frame may be PNG-compressed; smaller frames stay DIB for old loaders.
    let mut ico_images = Vec::new();
    for px in [16, 20] {
        ico_images.push((px, ico_dib(&win_tiny.render(px)?)));
    }
    for px in [24, 32, 40, 48] {
        ico_images.push((px, ico_dib(&win_small.render(px)?)));
    }
    ico_images.push((64, ico_dib(&win.render(64)?)));
    ico_images.push((256, win.png(256)?));

    let files = [
        ("Atelier.icns", icns(&icns_entries)),
        ("atelier.ico", ico(&ico_images)),
        ("app-icon-512.png", mac.png(512)?),
    ];
    for (name, bytes) in files {
        fs::write(out.join(name), &bytes)?;
        println!("assets/brand/{name}  {} bytes", bytes.len());
    }
    Ok(())
}
