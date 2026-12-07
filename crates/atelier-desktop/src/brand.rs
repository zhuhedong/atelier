//! Atelier app icon wiring.
//!
//! The icon is drawn in `docs/design/src/brand.mjs` and rasterized into `assets/brand/` by
//! `examples/gen_app_icon.rs`. A bundled macOS build reads `Atelier.icns` from its `.app` and a
//! Windows build carries the icon resource embedded by `build.rs`; a bare macOS binary
//! (`cargo run`, the release archive) has neither, so its Dock icon is set at runtime here.

#[cfg(target_os = "macos")]
const APP_ICON_PNG: &[u8] = include_bytes!("../assets/brand/app-icon-512.png");

/// Shows the Atelier icon in the Dock when the binary runs outside an `.app` bundle.
///
/// Call on the main thread once the application has finished launching.
#[cfg(target_os = "macos")]
pub fn apply_dock_icon() {
    let bundled = std::env::current_exe()
        .map(|exe| exe.to_string_lossy().contains(".app/Contents/MacOS/"))
        .unwrap_or(false);
    if bundled {
        return;
    }
    macos::set_application_icon(APP_ICON_PNG);
}

#[cfg(not(target_os = "macos"))]
pub fn apply_dock_icon() {}

#[cfg(target_os = "macos")]
#[allow(unexpected_cfgs)]
mod macos {
    use objc::runtime::{BOOL, NO, Object};
    use objc::{class, msg_send, sel, sel_impl};
    use std::ffi::c_void;

    /// Decodes `png` into a retained `NSImage`, or null when AppKit rejects the data.
    /// The bytes are borrowed, not copied, which is why they have to be `'static`.
    pub(super) fn image_from_png(png: &'static [u8]) -> *mut Object {
        unsafe {
            let bytes = png.as_ptr() as *mut c_void;
            let data: *mut Object = msg_send![class!(NSData), alloc];
            let data: *mut Object =
                msg_send![data, initWithBytesNoCopy: bytes length: png.len() freeWhenDone: NO];
            let image: *mut Object = msg_send![class!(NSImage), alloc];
            let image: *mut Object = msg_send![image, initWithData: data];
            let _: () = msg_send![data, release];
            if image.is_null() {
                return image;
            }
            let valid: BOOL = msg_send![image, isValid];
            if valid == NO {
                let _: () = msg_send![image, release];
                return std::ptr::null_mut();
            }
            image
        }
    }

    pub(super) fn set_application_icon(png: &'static [u8]) {
        let image = image_from_png(png);
        if image.is_null() {
            tracing::warn!("app icon PNG was rejected by AppKit; keeping the default Dock icon");
            return;
        }
        unsafe {
            let app: *mut Object = msg_send![class!(NSApplication), sharedApplication];
            let _: () = msg_send![app, setApplicationIconImage: image];
            let _: () = msg_send![image, release];
        }
    }

    #[cfg(test)]
    pub(super) fn release(image: *mut Object) {
        unsafe {
            let _: () = msg_send![image, release];
        }
    }
}

#[cfg(test)]
mod tests {
    const ICNS: &[u8] = include_bytes!("../assets/brand/Atelier.icns");
    const ICO: &[u8] = include_bytes!("../assets/brand/atelier.ico");
    const PNG: &[u8] = include_bytes!("../assets/brand/app-icon-512.png");

    #[test]
    fn icns_holds_every_macos_icon_slot() {
        assert_eq!(&ICNS[..4], b"icns");
        let declared = u32::from_be_bytes(ICNS[4..8].try_into().unwrap()) as usize;
        assert_eq!(declared, ICNS.len());

        let mut kinds = Vec::new();
        let mut at = 8;
        while at < ICNS.len() {
            let len = u32::from_be_bytes(ICNS[at + 4..at + 8].try_into().unwrap()) as usize;
            assert!(
                len >= 8 && at + len <= ICNS.len(),
                "broken icns entry at {at}"
            );
            kinds.push(std::str::from_utf8(&ICNS[at..at + 4]).unwrap());
            at += len;
        }
        assert_eq!(
            kinds,
            [
                "ic04", "ic05", "ic11", "ic12", "ic07", "ic13", "ic08", "ic14", "ic09", "ic10"
            ]
        );
    }

    #[test]
    fn ico_holds_every_windows_icon_size() {
        assert_eq!(&ICO[..4], [0, 0, 1, 0]);
        let count = u16::from_le_bytes(ICO[4..6].try_into().unwrap()) as usize;
        let mut sizes = Vec::new();
        let mut end = 6 + 16 * count;
        for entry in ICO[6..end].as_chunks::<16>().0 {
            sizes.push(if entry[0] == 0 { 256 } else { entry[0] as u32 });
            assert_eq!(u16::from_le_bytes(entry[6..8].try_into().unwrap()), 32);
            let len = u32::from_le_bytes(entry[8..12].try_into().unwrap()) as usize;
            let offset = u32::from_le_bytes(entry[12..16].try_into().unwrap()) as usize;
            assert_eq!(offset, end, "ico frames must be contiguous");
            end += len;
        }
        assert_eq!(end, ICO.len());
        assert_eq!(sizes, [16, 20, 24, 32, 40, 48, 64, 256]);
    }

    #[test]
    fn dock_icon_is_a_512px_png() {
        assert_eq!(&PNG[..8], b"\x89PNG\r\n\x1a\n");
        assert_eq!(&PNG[12..16], b"IHDR");
        assert_eq!(u32::from_be_bytes(PNG[16..20].try_into().unwrap()), 512);
        assert_eq!(u32::from_be_bytes(PNG[20..24].try_into().unwrap()), 512);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn dock_icon_decodes_in_appkit() {
        let image = super::macos::image_from_png(PNG);
        assert!(!image.is_null());
        super::macos::release(image);
    }
}
