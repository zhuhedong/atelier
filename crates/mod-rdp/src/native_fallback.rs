use crate::assets::{RdpAsset, RdpDisplayMode};
use crate::channels::RdpdrFolderPolicy;
use anyhow::{Context, Result};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Generate a safe temporary `.rdp` configuration for OS native client fallback
/// (`mstsc.exe` on Windows, Windows App / FreeRDP on macOS/Linux).
/// Disk redirection (`drivestoredirect`) is strictly disabled unless explicitly granted.
pub fn generate_safe_rdp_file(
    asset: &RdpAsset,
    effective_host: &str,
    effective_port: u16,
    folder_policy: &RdpdrFolderPolicy,
) -> String {
    let mut lines = vec![
        format!("full address:s:{effective_host}:{effective_port}"),
        format!("username:s:{}", asset.display_user()),
        "authentication level:i:2".into(),
        "enablecredsspsupport:i:1".into(),
        format!(
            "redirectclipboard:i:{}",
            if asset.enable_clipboard { 1 } else { 0 }
        ),
        "redirectprinters:i:0".into(),
        "redirectcomports:i:0".into(),
        "redirectsmartcards:i:0".into(),
        "audiomode:i:0".into(),
    ];

    match asset.display_mode {
        RdpDisplayMode::DynamicResize => {
            lines.push("smart sizing:i:1".into());
            lines.push("dynamic resolution:i:1".into());
        }
        RdpDisplayMode::FixedScale { width, height } => {
            lines.push(format!("desktopwidth:i:{width}"));
            lines.push(format!("desktopheight:i:{height}"));
            lines.push("smart sizing:i:1".into());
        }
    }

    if let Some(gw) = asset.gateway_hostname.as_deref().filter(|s| !s.is_empty()) {
        lines.push(format!("gatewayhostname:s:{gw}"));
        lines.push("gatewayusagemethod:i:1".into());
    }

    // Strict RFC-05 safety policy: NEVER map entire local drives by default.
    if let Some(grant) = folder_policy.active_grant() {
        lines.push(format!(
            "drivestoredirect:s:{}",
            grant.host_root.display()
        ));
    } else {
        lines.push("drivestoredirect:s:".into());
    }

    lines.join("\r\n") + "\r\n"
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeLaunchPlan {
    pub program: String,
    pub args: Vec<String>,
    pub temp_rdp_path: PathBuf,
}

/// Write a temporary `.rdp` file in `temp_dir` and prepare the OS-native client launch command.
pub fn prepare_native_launch(
    asset: &RdpAsset,
    effective_host: &str,
    effective_port: u16,
    folder_policy: &RdpdrFolderPolicy,
    temp_dir: &Path,
) -> Result<NativeLaunchPlan> {
    std::fs::create_dir_all(temp_dir)?;
    let safe_id: String = asset
        .id
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .collect();
    let rdp_path = temp_dir.join(format!("atelier_{safe_id}_{}.rdp", uuid::Uuid::new_v4()));
    let content = generate_safe_rdp_file(asset, effective_host, effective_port, folder_policy);
    std::fs::write(&rdp_path, content)
        .with_context(|| format!("write temporary .rdp file {}", rdp_path.display()))?;

    let path_str = rdp_path.to_string_lossy().to_string();
    let (program, args) = if cfg!(target_os = "windows") {
        ("mstsc.exe".to_string(), vec![path_str])
    } else if cfg!(target_os = "macos") {
        (
            "open".to_string(),
            vec!["-a".into(), "Windows App".into(), path_str],
        )
    } else {
        ("xfreerdp".to_string(), vec![path_str])
    };

    Ok(NativeLaunchPlan {
        program,
        args,
        temp_rdp_path: rdp_path,
    })
}

/// Spawn the OS native RDP client using a prepared launch plan.
pub fn spawn_native_client(plan: &NativeLaunchPlan) -> Result<u32> {
    let child = Command::new(&plan.program)
        .args(&plan.args)
        .spawn()
        .with_context(|| {
            format!(
                "failed to launch OS native RDP client `{}` for {}",
                plan.program,
                plan.temp_rdp_path.display()
            )
        })?;
    Ok(child.id())
}
