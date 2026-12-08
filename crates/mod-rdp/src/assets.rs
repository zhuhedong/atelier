use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// RFC-05 quality presets for LAN sharp vs WAN/bastion low-bandwidth sessions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RdpQualityPreset {
    /// Crisp 32-bit LAN mode: full font smoothing & visual fidelity.
    LanSharp,
    /// Balanced 24/32-bit mode: disables wallpaper & full-window drag animations.
    #[default]
    Balanced,
    /// Low-bandwidth WAN / SSH-tunnel mode: minimal animations, high compression.
    LowBandwidth,
}

impl RdpQualityPreset {
    pub fn label(self) -> &'static str {
        match self {
            Self::LanSharp => "清晰优先 (局域网)",
            Self::Balanced => "平衡模式",
            Self::LowBandwidth => "省流优先 (跨公网/跳板机)",
        }
    }

    pub fn target_fps(self) -> u32 {
        match self {
            Self::LanSharp => 30,
            Self::Balanced => 24,
            Self::LowBandwidth => 15,
        }
    }
}

/// Resolution scaling mode: dynamic `MS-RDPEDISP` resize vs fixed resolution + sharp aspect scale.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum RdpDisplayMode {
    /// Dynamically notifies remote Windows via `MS-RDPEDISP` (300ms debounce).
    #[default]
    DynamicResize,
    /// Keeps fixed remote desktop resolution and scales cleanly in the Host Canvas.
    FixedScale { width: u16, height: u16 },
}

/// Per-session explicit single-folder share configuration (OFF by default per RFC-05).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RdpSharedFolderConfig {
    pub host_path: PathBuf,
    pub share_name: String,
    #[serde(default = "default_true")]
    pub read_only: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RdpAsset {
    pub id: String,
    pub name: String,
    #[serde(default = "default_group")]
    pub group: String,
    #[serde(default = "default_env")]
    pub env: String,
    #[serde(default)]
    pub project_id: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    pub hostname: String,
    #[serde(default = "default_rdp_port")]
    pub port: u16,
    #[serde(default)]
    pub domain: Option<String>,
    #[serde(default = "default_user")]
    pub username: String,
    /// Vault secret ID (`vault:rdp` scope). Plaintext password is NEVER persisted in TOML.
    pub auth_secret_id: Option<String>,
    /// Optional `mod-ssh` host/gateway ID to tunnel port 3389 through `SshOpenTunnel`.
    pub ssh_tunnel_host_id: Option<String>,
    /// Optional TOFU pinned server TLS certificate SHA-256 fingerprint (`SHA256:...`).
    pub server_cert_fingerprint_sha256: Option<String>,
    #[serde(default)]
    pub quality: RdpQualityPreset,
    #[serde(default)]
    pub display_mode: RdpDisplayMode,
    /// Bidirectional text & image clipboard (`CLIPRDR`) — ON by default.
    #[serde(default = "default_true")]
    pub enable_clipboard: bool,
    /// Safe single-folder `RDPDR` share — OFF (`None`) by default.
    #[serde(default)]
    pub shared_folder: Option<RdpSharedFolderConfig>,
    /// Fallback directly to OS native client (`mstsc.exe` / macOS Windows App).
    #[serde(default)]
    pub prefer_native_client: bool,
    #[serde(default)]
    pub gateway_hostname: Option<String>,
}

fn default_group() -> String {
    "windows/default".into()
}

fn default_env() -> String {
    "dev".into()
}

fn default_rdp_port() -> u16 {
    3389
}

fn default_user() -> String {
    "Administrator".into()
}

fn default_true() -> bool {
    true
}

impl RdpAsset {
    pub fn is_prod(&self) -> bool {
        self.env.eq_ignore_ascii_case("prod") || self.env.eq_ignore_ascii_case("production")
    }

    pub fn display_user(&self) -> String {
        match self.domain.as_deref().filter(|d| !d.is_empty()) {
            Some(dom) => format!("{dom}\\{}", self.username),
            None => self.username.clone(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RdpAssetStore {
    #[serde(default)]
    pub hosts: Vec<RdpAsset>,
}

impl RdpAssetStore {
    pub fn load_or_starter(path: &Path) -> Result<Self> {
        if path.exists() {
            let text = std::fs::read_to_string(path)
                .with_context(|| format!("read rdp assets from {}", path.display()))?;
            let store: Self = toml::from_str(&text)
                .with_context(|| format!("parse rdp assets TOML {}", path.display()))?;
            return Ok(store);
        }
        let store = Self::starter_assets();
        let _ = store.save(path);
        Ok(store)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let text = toml::to_string_pretty(self)?;
        let tmp = path.with_extension("toml.tmp");
        std::fs::write(&tmp, text)?;
        if path.exists() {
            let _ = std::fs::remove_file(path);
        }
        std::fs::rename(&tmp, path)?;
        Ok(())
    }

    pub fn starter_assets() -> Self {
        Self {
            hosts: vec![
                RdpAsset {
                    id: "rdp_prod_win_bastion".into(),
                    name: "生产 Windows 跳板运维机 (经 SSH 隧道)".into(),
                    group: "production/windows".into(),
                    env: "prod".into(),
                    project_id: Some("trade-core".into()),
                    tags: vec!["windows".into(), "prod".into(), "ssh-tunnel".into()],
                    hostname: "10.20.40.15".into(),
                    port: 3389,
                    domain: Some("CORP".into()),
                    username: "ops_admin".into(),
                    auth_secret_id: None,
                    ssh_tunnel_host_id: Some("host_prod_web_01".into()),
                    server_cert_fingerprint_sha256: None,
                    quality: RdpQualityPreset::LowBandwidth,
                    display_mode: RdpDisplayMode::DynamicResize,
                    enable_clipboard: true,
                    shared_folder: None,
                    prefer_native_client: false,
                    gateway_hostname: None,
                },
                RdpAsset {
                    id: "rdp_dev_win11".into(),
                    name: "研发测试机 Windows 11 (局域网)".into(),
                    group: "dev/workstations".into(),
                    env: "dev".into(),
                    project_id: Some("atelier".into()),
                    tags: vec!["win11".into(), "dev".into()],
                    hostname: "192.168.50.88".into(),
                    port: 3389,
                    domain: None,
                    username: "devuser".into(),
                    auth_secret_id: None,
                    ssh_tunnel_host_id: None,
                    server_cert_fingerprint_sha256: None,
                    quality: RdpQualityPreset::LanSharp,
                    display_mode: RdpDisplayMode::DynamicResize,
                    enable_clipboard: true,
                    shared_folder: None,
                    prefer_native_client: false,
                    gateway_hostname: None,
                },
            ],
        }
    }
}
