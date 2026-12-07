//! Embeds the Atelier icon into the Windows executable.
//!
//! GPUI registers its window class with icon resource `1` of the running module, so this one
//! resource covers Explorer, the taskbar, Alt-Tab and the window itself.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=assets/brand/atelier.ico");
    #[cfg(windows)]
    embed_windows_icon();
}

#[cfg(windows)]
fn embed_windows_icon() {
    use std::path::PathBuf;
    use std::{env, fs};

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let ico = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"))
        .join("assets/brand/atelier.ico");
    let rc = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR")).join("atelier.rc");
    let ico_path = ico.to_string_lossy().replace('\\', "/");
    fs::write(&rc, format!("1 ICON \"{ico_path}\"\n")).expect("write atelier.rc");
    embed_resource::compile(&rc, embed_resource::NONE)
        .manifest_optional()
        .expect("compile the Windows icon resource");
}
