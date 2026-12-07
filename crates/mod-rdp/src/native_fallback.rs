use crate::assets::{RdpAsset, RdpDisplayMode};
use crate::channels::RdpdrFolderPolicy;
use crate::ironrdp_session::format_socket_addr;
use anyhow::{Context, Result};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime};

/// Generate a safe temporary `.rdp` configuration for OS native client fallback
/// (`mstsc.exe` on Windows, Windows App / FreeRDP on macOS/Linux).
/// Disk redirection (`drivestoredirect`) is strictly disabled by default AND NEVER emitted for
/// read-only grants (because native RDP clients cannot enforce read-only folder sharing and
/// would silently escalate the grant to read-write!).
pub fn generate_safe_rdp_file(
    asset: &RdpAsset,
    effective_host: &str,
    effective_port: u16,
    folder_policy: &RdpdrFolderPolicy,
) -> String {
    let addr = format_socket_addr(effective_host, effective_port);
    let mut lines = vec![
        format!("full address:s:{addr}"),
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

    // Strict RFC-05 safety policy:
    // 1. NEVER map entire local drives by default.
    // 2. NEVER escalate a read-only grant into read-write in OS native clients (macOS Windows App /
    //    mstsc do not support read-only `drivestoredirect`).
    if let Some(grant) = folder_policy.active_grant()
        && !grant.read_only
    {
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
    /// `true` when an active read-only folder grant was intentionally omitted from the `.rdp`
    /// file to prevent native clients from mounting it read-write.
    pub folder_share_stripped_for_safety: bool,
}

/// Remove stale temporary `atelier_*.rdp` files older than `max_age` in `temp_dir`.
pub fn cleanup_stale_rdp_files(temp_dir: &Path, max_age: Duration) -> usize {
    let Ok(rd) = std::fs::read_dir(temp_dir) else {
        return 0;
    };
    let now = SystemTime::now();
    let mut removed = 0usize;
    for entry in rd.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.starts_with("atelier_") || !name.ends_with(".rdp") {
            continue;
        }
        let is_stale = entry
            .metadata()
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| now.duration_since(t).ok())
            .is_some_and(|age| age >= max_age);
        if is_stale && std::fs::remove_file(&path).is_ok() {
            removed += 1;
        }
    }
    removed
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
    let _ = cleanup_stale_rdp_files(temp_dir, Duration::from_secs(5 * 60));

    let safe_id: String = asset
        .id
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .collect();
    let rdp_path = temp_dir.join(format!("atelier_{safe_id}_{}.rdp", uuid::Uuid::new_v4()));
    let folder_share_stripped_for_safety = folder_policy
        .active_grant()
        .is_some_and(|g| g.read_only);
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
        folder_share_stripped_for_safety,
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
