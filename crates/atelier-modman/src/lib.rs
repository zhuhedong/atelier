//! RFC-01 & RFC-06: `atelier-modman` — Dynamic Sidecar & Database Driver Module Manager.
//!
//! Features:
//! - Fetches static `registry.json` from GitHub Public Releases (supports HTTP/SOCKS5 proxy,
//!   custom CA PEMs, and optional GitHub Release mirror URL rewriting)
//! - Validates `host_api` semver compatibility against `HOST_API_MAJOR.HOST_API_MINOR`
//! - Resolves transitive `requires` dependencies (e.g. `drv-postgres` -> `mod-db`)
//! - Streams `.tar.zst` archives with real-time progress callbacks
//! - Verifies **SHA-256** digest AND **Ed25519** cryptographic signature BEFORE extracting
//! - Performs atomic versioned installation (`<modules_dir>/<id>/<version>/`), sets `+x`
//!   permissions on Unix/macOS, retains previous installed version, and supports instant rollback

use atelier_ai::NetworkClientConfig;
use atelier_protocol::{HOST_API_MAJOR, HOST_API_MINOR, PermissionScope};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use futures_util::StreamExt;
use reqwest::Client;
use semver::{Version, VersionReq};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ModManError {
    #[error("module not found in registry: {0}")]
    ModuleNotFound(String),
    #[error("no artifact available for current platform target '{target}' in module '{module_id}'")]
    UnsupportedPlatform { module_id: String, target: String },
    #[error("module '{module_id}' requires host_api '{required}', but current host is {current}")]
    IncompatibleHostApi {
        module_id: String,
        required: String,
        current: String,
    },
    #[error("SHA-256 mismatch for '{module_id}': expected {expected}, got {actual}")]
    Sha256Mismatch {
        module_id: String,
        expected: String,
        actual: String,
    },
    #[error("Ed25519 signature verification failed for '{module_id}'")]
    InvalidSignature { module_id: String },
    #[error("no previous version available to roll back for module '{0}'")]
    NoPreviousVersion(String),
    #[error("HTTP error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("invalid public key: {0}")]
    InvalidPublicKey(String),
    #[error("unsafe archive path detected: {0}")]
    UnsafeArchivePath(String),
}

/// Returns the compile-time target triple used to select artifacts in `registry.json`.
pub fn current_target_triple() -> &'static str {
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    {
        "x86_64-pc-windows-msvc"
    }
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        "aarch64-apple-darwin"
    }
    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    {
        "x86_64-apple-darwin"
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        "x86_64-unknown-linux-gnu"
    }
    #[cfg(not(any(
        all(target_os = "windows", target_arch = "x86_64"),
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "macos", target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "x86_64"),
    )))]
    {
        "unknown"
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModuleKind {
    App,
    DbDriver,
    Plugin,
}

impl ModuleKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::App => "核心 App 模块",
            Self::DbDriver => "数据库动态驱动",
            Self::Plugin => "轻量扩展",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformArtifact {
    pub url: String,
    pub size_bytes: u64,
    /// Lowercase hex SHA-256 digest of the `.tar.zst` archive.
    pub sha256: String,
    /// Base64-encoded Ed25519 signature over the raw 32-byte SHA-256 digest.
    pub signature: String,
    /// Executable filename inside the extracted archive (e.g. `mod-ssh.exe` or `mod-ssh`).
    pub binary_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryModule {
    pub id: String,
    pub kind: ModuleKind,
    pub name: String,
    pub version: String,
    /// SemVer requirement checked against Host API (e.g. `^1.0`).
    pub host_api: String,
    pub description: String,
    #[serde(default)]
    pub requires: Vec<String>,
    #[serde(default)]
    pub permissions: Vec<PermissionScope>,
    pub artifacts: BTreeMap<String, PlatformArtifact>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryManifest {
    pub schema_version: u32,
    pub updated_at: DateTime<Utc>,
    pub modules: Vec<RegistryModule>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledModuleRecord {
    pub id: String,
    pub kind: ModuleKind,
    pub version: String,
    pub previous_version: Option<String>,
    pub install_dir: PathBuf,
    pub binary_path: PathBuf,
    pub sha256: String,
    pub installed_at: DateTime<Utc>,
    pub approved_permissions: Vec<PermissionScope>,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct InstalledIndex {
    modules: BTreeMap<String, InstalledModuleRecord>,
}

#[derive(Debug, Clone, Copy)]
pub struct DownloadProgress {
    pub downloaded_bytes: u64,
    pub total_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModManConfig {
    pub registry_url: String,
    /// Optional GitHub Release mirror prefix (e.g. `https://gh-proxy.example.com/`).
    pub mirror_prefix: Option<String>,
    /// Base64-encoded 32-byte Ed25519 public verifying key for official releases.
    pub official_public_key_b64: Option<String>,
    #[serde(default)]
    pub network: NetworkClientConfig,
}

impl Default for ModManConfig {
    fn default() -> Self {
        Self {
            registry_url:
                "https://github.com/atelier-workbench/atelier/releases/latest/download/registry.json"
                    .into(),
            mirror_prefix: None,
            official_public_key_b64: None,
            network: NetworkClientConfig::default(),
        }
    }
}

pub struct ModuleManager {
    modules_root: PathBuf,
    index_path: PathBuf,
    config: ModManConfig,
    verifying_key: Option<VerifyingKey>,
    http: Client,
    installed: InstalledIndex,
}

impl ModuleManager {
    pub fn open(modules_root: impl AsRef<Path>, config: ModManConfig) -> Result<Self, ModManError> {
        let modules_root = modules_root.as_ref().to_path_buf();
        std::fs::create_dir_all(&modules_root)?;
        let index_path = modules_root.join("installed.json");

        let verifying_key = match config.official_public_key_b64.as_deref() {
            Some(b64) if !b64.trim().is_empty() => {
                let raw = B64
                    .decode(b64.trim())
                    .map_err(|e| ModManError::InvalidPublicKey(e.to_string()))?;
                let bytes: [u8; 32] = raw
                    .try_into()
                    .map_err(|_| ModManError::InvalidPublicKey("expected 32 bytes".into()))?;
                Some(
                    VerifyingKey::from_bytes(&bytes)
                        .map_err(|e| ModManError::InvalidPublicKey(e.to_string()))?,
                )
            }
            _ => None,
        };

        let mut builder = Client::builder().connect_timeout(Duration::from_secs(15));
        if let Some(proxy) = config
            .network
            .proxy_url
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            builder = builder.proxy(reqwest::Proxy::all(proxy)?);
        }
        for ca_path in &config.network.custom_ca_pem_paths {
            let pem = std::fs::read(ca_path)?;
            builder = builder.add_root_certificate(reqwest::Certificate::from_pem(&pem)?);
        }
        let http = builder.build()?;

        let installed = if index_path.is_file() {
            let raw = std::fs::read_to_string(&index_path)?;
            serde_json::from_str(&raw).unwrap_or_default()
        } else {
            InstalledIndex::default()
        };

        Ok(Self {
            modules_root,
            index_path,
            config,
            verifying_key,
            http,
            installed,
        })
    }

    pub fn modules_root(&self) -> &Path {
        &self.modules_root
    }

    pub fn config(&self) -> &ModManConfig {
        &self.config
    }

    pub fn installed_modules(&self) -> Vec<InstalledModuleRecord> {
        self.installed.modules.values().cloned().collect()
    }

    pub fn get_installed(&self, module_id: &str) -> Option<&InstalledModuleRecord> {
        self.installed.modules.get(module_id)
    }

    /// Rewrites a download URL with the configured mirror prefix if present.
    pub fn apply_mirror(&self, url: &str) -> String {
        match self
            .config
            .mirror_prefix
            .as_deref()
            .filter(|m| !m.trim().is_empty())
        {
            Some(prefix) if url.starts_with("https://github.com/") => {
                format!("{}/{url}", prefix.trim_end_matches('/'))
            }
            _ => url.to_owned(),
        }
    }

    /// Fetches the remote `registry.json` from GitHub Public Releases (or configured mirror).
    pub async fn fetch_registry(&self) -> Result<RegistryManifest, ModManError> {
        let url = self.apply_mirror(&self.config.registry_url);
        let resp = self.http.get(&url).send().await?.error_for_status()?;
        let manifest: RegistryManifest = resp.json().await?;
        Ok(manifest)
    }

    /// Checks whether a module's `host_api` semver requirement is compatible with this Host.
    pub fn check_host_api_compat(module: &RegistryModule) -> Result<(), ModManError> {
        let current = Version::new(u64::from(HOST_API_MAJOR), u64::from(HOST_API_MINOR), 0);
        let req = VersionReq::parse(&module.host_api).map_err(|_| {
            ModManError::IncompatibleHostApi {
                module_id: module.id.clone(),
                required: module.host_api.clone(),
                current: current.to_string(),
            }
        })?;
        if !req.matches(&current) {
            return Err(ModManError::IncompatibleHostApi {
                module_id: module.id.clone(),
                required: module.host_api.clone(),
                current: current.to_string(),
            });
        }
        Ok(())
    }

    /// Resolves installation order including transitive `requires` dependencies.
    pub fn resolve_install_plan<'a>(
        &self,
        registry: &'a RegistryManifest,
        target_id: &str,
    ) -> Result<Vec<&'a RegistryModule>, ModManError> {
        let mut order = Vec::new();
        let mut visited = HashSet::new();
        self.visit_dep(registry, target_id, &mut visited, &mut order)?;
        Ok(order)
    }

    fn visit_dep<'a>(
        &self,
        registry: &'a RegistryManifest,
        module_id: &str,
        visited: &mut HashSet<String>,
        order: &mut Vec<&'a RegistryModule>,
    ) -> Result<(), ModManError> {
        if !visited.insert(module_id.to_owned()) {
            return Ok(());
        }
        let module = registry
            .modules
            .iter()
            .find(|m| m.id == module_id)
            .ok_or_else(|| ModManError::ModuleNotFound(module_id.to_owned()))?;
        Self::check_host_api_compat(module)?;
        for dep in &module.requires {
            if !self.installed.modules.contains_key(dep) {
                self.visit_dep(registry, dep, visited, order)?;
            }
        }
        order.push(module);
        Ok(())
    }

    /// Downloads, verifies (SHA-256 + Ed25519), and atomically installs a module for the
    /// current OS/architecture target.
    pub async fn install_module(
        &mut self,
        module: &RegistryModule,
        target_override: Option<&str>,
        mut on_progress: impl FnMut(DownloadProgress),
    ) -> Result<InstalledModuleRecord, ModManError> {
        Self::check_host_api_compat(module)?;
        let target = target_override.unwrap_or(current_target_triple());
        let artifact = module.artifacts.get(target).ok_or_else(|| {
            ModManError::UnsupportedPlatform {
                module_id: module.id.clone(),
                target: target.to_owned(),
            }
        })?;

        // 1. Stream download into temporary file while hashing SHA-256
        let dl_url = self.apply_mirror(&artifact.url);
        let resp = self.http.get(&dl_url).send().await?.error_for_status()?;
        let total = resp.content_length().unwrap_or(artifact.size_bytes);

        let tmp_archive = self
            .modules_root
            .join(format!(".dl-{}-{}.tar.zst.tmp", module.id, module.version));
        let mut file = std::fs::File::create(&tmp_archive)?;
        let mut hasher = Sha256::new();
        let mut downloaded: u64 = 0;

        let mut stream = resp.bytes_stream();
        while let Some(chunk_res) = stream.next().await {
            let chunk = chunk_res?;
            file.write_all(&chunk)?;
            hasher.update(&chunk);
            downloaded += chunk.len() as u64;
            on_progress(DownloadProgress {
                downloaded_bytes: downloaded,
                total_bytes: total,
            });
        }
        file.flush()?;
        drop(file);

        let digest_bytes = hasher.finalize();
        let actual_hex = hex::encode(digest_bytes);
        if actual_hex != artifact.sha256.to_lowercase() {
            let _ = std::fs::remove_file(&tmp_archive);
            return Err(ModManError::Sha256Mismatch {
                module_id: module.id.clone(),
                expected: artifact.sha256.clone(),
                actual: actual_hex,
            });
        }

        // 2. Verify Ed25519 signature over the 32-byte SHA-256 digest (when public key configured)
        if let Some(vk) = &self.verifying_key {
            let sig_bytes = B64
                .decode(&artifact.signature)
                .map_err(|_| ModManError::InvalidSignature {
                    module_id: module.id.clone(),
                })?;
            let sig = Signature::from_slice(&sig_bytes).map_err(|_| {
                ModManError::InvalidSignature {
                    module_id: module.id.clone(),
                }
            })?;
            if vk.verify(&digest_bytes, &sig).is_err() {
                let _ = std::fs::remove_file(&tmp_archive);
                return Err(ModManError::InvalidSignature {
                    module_id: module.id.clone(),
                });
            }
        }

        // 3. Extract `.tar.zst` safely into staging dir, then atomically move to versioned dir
        let stage_dir = self
            .modules_root
            .join(format!(".stage-{}-{}", module.id, module.version));
        if stage_dir.exists() {
            let _ = std::fs::remove_dir_all(&stage_dir);
        }
        std::fs::create_dir_all(&stage_dir)?;
        extract_tar_zst_safely(&tmp_archive, &stage_dir)?;
        let _ = std::fs::remove_file(&tmp_archive);

        let mod_base = self.modules_root.join(&module.id);
        std::fs::create_dir_all(&mod_base)?;
        let version_dir = mod_base.join(&module.version);
        if version_dir.exists() {
            let _ = std::fs::remove_dir_all(&version_dir);
        }
        std::fs::rename(&stage_dir, &version_dir)?;

        let binary_path = version_dir.join(&artifact.binary_name);
        #[cfg(unix)]
        if binary_path.is_file() {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&binary_path)?.permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&binary_path, perms)?;
        }

        let previous_version = self
            .installed
            .modules
            .get(&module.id)
            .filter(|prev| prev.version != module.version)
            .map(|prev| prev.version.clone());

        let record = InstalledModuleRecord {
            id: module.id.clone(),
            kind: module.kind,
            version: module.version.clone(),
            previous_version,
            install_dir: version_dir,
            binary_path,
            sha256: actual_hex,
            installed_at: Utc::now(),
            approved_permissions: module.permissions.clone(),
        };
        self.installed.modules.insert(module.id.clone(), record.clone());
        self.persist_index()?;
        Ok(record)
    }

    /// Rolls back a module to its previously installed version (e.g. if new version fails handshake).
    pub fn rollback_module(&mut self, module_id: &str) -> Result<InstalledModuleRecord, ModManError> {
        let cur = self
            .installed
            .modules
            .get(module_id)
            .ok_or_else(|| ModManError::ModuleNotFound(module_id.to_owned()))?
            .clone();
        let prev_ver = cur
            .previous_version
            .ok_or_else(|| ModManError::NoPreviousVersion(module_id.to_owned()))?;
        let prev_dir = self.modules_root.join(module_id).join(&prev_ver);
        if !prev_dir.is_dir() {
            return Err(ModManError::NoPreviousVersion(module_id.to_owned()));
        }
        let bin_name = cur
            .binary_path
            .file_name()
            .map(|n| n.to_os_string())
            .unwrap_or_default();
        let rolled = InstalledModuleRecord {
            id: cur.id.clone(),
            kind: cur.kind,
            version: prev_ver,
            previous_version: None,
            binary_path: prev_dir.join(bin_name),
            install_dir: prev_dir,
            sha256: cur.sha256,
            installed_at: Utc::now(),
            approved_permissions: cur.approved_permissions,
        };
        self.installed.modules.insert(module_id.to_owned(), rolled.clone());
        self.persist_index()?;
        Ok(rolled)
    }

    pub fn uninstall_module(&mut self, module_id: &str) -> Result<(), ModManError> {
        self.installed
            .modules
            .remove(module_id)
            .ok_or_else(|| ModManError::ModuleNotFound(module_id.to_owned()))?;
        let mod_dir = self.modules_root.join(module_id);
        if mod_dir.exists() {
            let _ = std::fs::remove_dir_all(&mod_dir);
        }
        self.persist_index()?;
        Ok(())
    }

    fn persist_index(&self) -> Result<(), ModManError> {
        let tmp = self.index_path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(&self.installed)?)?;
        std::fs::rename(&tmp, &self.index_path)?;
        Ok(())
    }
}

/// Safely unpacks a `.tar.zst` archive, blocking Zip-Slip (`..` / absolute path traversal).
fn extract_tar_zst_safely(archive_path: &Path, dest_dir: &Path) -> Result<(), ModManError> {
    let file = std::fs::File::open(archive_path)?;
    let decoder = zstd::stream::read::Decoder::new(file)?;
    let mut archive = tar::Archive::new(decoder);
    for entry_res in archive.entries()? {
        let mut entry = entry_res?;
        let rel_path = entry.path()?.into_owned();
        if rel_path.is_absolute()
            || rel_path
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(ModManError::UnsafeArchivePath(
                rel_path.to_string_lossy().into_owned(),
            ));
        }
        let target = dest_dir.join(&rel_path);
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }
        entry.unpack(&target)?;
    }
    Ok(())
}

/// Built-in official Atelier module catalog preview (used offline or before GitHub Releases is published).
pub fn builtin_preview_registry() -> RegistryManifest {
    let dummy_artifacts = |bin_stem: &str, mb: u64| {
        let mut map = BTreeMap::new();
        map.insert(
            "x86_64-pc-windows-msvc".into(),
            PlatformArtifact {
                url: format!("https://github.com/atelier-workbench/atelier/releases/download/{bin_stem}-v0.1.0/{bin_stem}-win-x64.tar.zst"),
                size_bytes: mb * 1_000_000,
                sha256: "pending-release".into(),
                signature: "pending-release".into(),
                binary_name: format!("{bin_stem}.exe"),
            },
        );
        map.insert(
            "aarch64-apple-darwin".into(),
            PlatformArtifact {
                url: format!("https://github.com/atelier-workbench/atelier/releases/download/{bin_stem}-v0.1.0/{bin_stem}-darwin-arm64.tar.zst"),
                size_bytes: mb * 950_000,
                sha256: "pending-release".into(),
                signature: "pending-release".into(),
                binary_name: bin_stem.into(),
            },
        );
        map
    };

    RegistryManifest {
        schema_version: 1,
        updated_at: Utc::now(),
        modules: vec![
            RegistryModule {
                id: "mod-knowledge".into(),
                kind: ModuleKind::App,
                name: "知识聚合 (Knowledge Hub)".into(),
                version: "0.1.0".into(),
                host_api: "^1.0".into(),
                description: "多 Space Markdown 双链 / 微信·GitHub 采集 / RSS 全量落盘 / 5 色划线 / 远程 AI RAG".into(),
                requires: vec![],
                permissions: vec![
                    PermissionScope::KnowledgeDir,
                    PermissionScope::NetworkOutbound,
                    PermissionScope::RemoteAi,
                ],
                artifacts: dummy_artifacts("mod-knowledge", 5),
            },
            RegistryModule {
                id: "mod-ssh".into(),
                kind: ModuleKind::App,
                name: "SSH & 4A 跳板机终端".into(),
                version: "0.1.0".into(),
                host_api: "^1.0".into(),
                description: "平替 Xshell + FinalShell：4A/UGate Expect 穿透 / 多终端广播 / 双栏 SFTP / Zmodem / 隧道复用".into(),
                requires: vec![],
                permissions: vec![
                    PermissionScope::VaultSsh,
                    PermissionScope::NetworkOutbound,
                    PermissionScope::RemoteAi,
                ],
                artifacts: dummy_artifacts("mod-ssh", 4),
            },
            RegistryModule {
                id: "mod-db".into(),
                kind: ModuleKind::App,
                name: "数据库工作室 (DB Studio)".into(),
                version: "0.1.0".into(),
                host_api: "^1.0".into(),
                description: "融合 DBX + Navicat + DataGrip（零内置重驱动，驱动按需热下载）".into(),
                requires: vec![],
                permissions: vec![PermissionScope::VaultDb, PermissionScope::RemoteAi],
                artifacts: dummy_artifacts("mod-db", 4),
            },
            RegistryModule {
                id: "mod-rdp".into(),
                kind: ModuleKind::App,
                name: "RDP 远程桌面".into(),
                version: "0.1.0".into(),
                host_api: "^1.0".into(),
                description: "纯 Rust IronRDP + Shared Memory 零拷贝帧流 + 系统客户端兜底".into(),
                requires: vec![],
                permissions: vec![PermissionScope::VaultRdp, PermissionScope::LocalShm],
                artifacts: dummy_artifacts("mod-rdp", 4),
            },
            RegistryModule {
                id: "drv-postgres".into(),
                kind: ModuleKind::DbDriver,
                name: "PostgreSQL 驱动包".into(),
                version: "0.1.0".into(),
                host_api: "^1.0".into(),
                description: "PostgreSQL 12–17 异步驱动（游标分页 / 锁等待诊断 / 表设计器 DDL）".into(),
                requires: vec!["mod-db".into()],
                permissions: vec![PermissionScope::VaultDb, PermissionScope::NetworkOutbound],
                artifacts: dummy_artifacts("drv-postgres", 3),
            },
            RegistryModule {
                id: "drv-mysql".into(),
                kind: ModuleKind::DbDriver,
                name: "MySQL / MariaDB 驱动包".into(),
                version: "0.1.0".into(),
                host_api: "^1.0".into(),
                description: "MySQL / MariaDB / TiDB 异步驱动（InnoDB 锁诊断 / 结构同步）".into(),
                requires: vec!["mod-db".into()],
                permissions: vec![PermissionScope::VaultDb, PermissionScope::NetworkOutbound],
                artifacts: dummy_artifacts("drv-mysql", 3),
            },
            RegistryModule {
                id: "drv-sqlite".into(),
                kind: ModuleKind::DbDriver,
                name: "SQLite 驱动包".into(),
                version: "0.1.0".into(),
                host_api: "^1.0".into(),
                description: "本地 SQLite 零配置直连驱动".into(),
                requires: vec!["mod-db".into()],
                permissions: vec![PermissionScope::VaultDb],
                artifacts: dummy_artifacts("drv-sqlite", 2),
            },
            RegistryModule {
                id: "drv-redis".into(),
                kind: ModuleKind::DbDriver,
                name: "Redis 驱动包".into(),
                version: "0.1.0".into(),
                host_api: "^1.0".into(),
                description: "SCAN 游标 Key-Space 树浏览器 + SLOWLOG / 非阻塞 BigKeys 扫描".into(),
                requires: vec!["mod-db".into()],
                permissions: vec![PermissionScope::VaultDb, PermissionScope::NetworkOutbound],
                artifacts: dummy_artifacts("drv-redis", 2),
            },
            RegistryModule {
                id: "drv-clickhouse".into(),
                kind: ModuleKind::DbDriver,
                name: "ClickHouse 驱动包".into(),
                version: "0.1.0".into(),
                host_api: "^1.0".into(),
                description: "列存流式查询 + MergeTree 分区/压缩比元数据 + KILL QUERY".into(),
                requires: vec!["mod-db".into()],
                permissions: vec![PermissionScope::VaultDb, PermissionScope::NetworkOutbound],
                artifacts: dummy_artifacts("drv-clickhouse", 3),
            },
            RegistryModule {
                id: "drv-mongodb".into(),
                kind: ModuleKind::DbDriver,
                name: "MongoDB 驱动包".into(),
                version: "0.1.0".into(),
                host_api: "^1.0".into(),
                description: "三形态 BSON 文档视图 + 聚合管道分步预览 + 集合索引管理".into(),
                requires: vec!["mod-db".into()],
                permissions: vec![PermissionScope::VaultDb, PermissionScope::NetworkOutbound],
                artifacts: dummy_artifacts("drv-mongodb", 4),
            },
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn build_signed_tar_zst(
        bin_name: &str,
        bin_content: &[u8],
        signing_key: &SigningKey,
    ) -> (Vec<u8>, String, String) {
        let mut tar_buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_buf);
            let mut header = tar::Header::new_gnu();
            header.set_size(bin_content.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            builder.append_data(&mut header, bin_name, bin_content).unwrap();
            builder.finish().unwrap();
        }
        let compressed = zstd::stream::encode_all(tar_buf.as_slice(), 3).unwrap();
        let digest = Sha256::digest(&compressed);
        let sha_hex = hex::encode(digest);
        let sig_b64 = B64.encode(signing_key.sign(&digest).to_bytes());
        (compressed, sha_hex, sig_b64)
    }

    async fn serve_bytes_once(payload: Vec<u8>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req = [0u8; 2048];
            let _ = sock.read(&mut req).await;
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                payload.len()
            );
            sock.write_all(header.as_bytes()).await.unwrap();
            sock.write_all(&payload).await.unwrap();
        });
        format!("http://{addr}/module.tar.zst")
    }

    #[tokio::test]
    async fn signed_install_upgrade_and_rollback_succeeds() {
        let mut csprng = rand::rngs::OsRng;
        let signing_key = SigningKey::generate(&mut csprng);
        let pub_b64 = B64.encode(signing_key.verifying_key().to_bytes());

        let root = std::env::temp_dir().join(format!(
            "atelier-modman-test-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let mut mgr = ModuleManager::open(
            &root,
            ModManConfig {
                official_public_key_b64: Some(pub_b64),
                ..Default::default()
            },
        )
        .unwrap();

        let target = current_target_triple();
        let (v1_bytes, v1_sha, v1_sig) = build_signed_tar_zst("mod-ssh.bin", b"v1-binary", &signing_key);
        let v1_url = serve_bytes_once(v1_bytes).await;

        let mut artifacts_v1 = BTreeMap::new();
        artifacts_v1.insert(
            target.into(),
            PlatformArtifact {
                url: v1_url,
                size_bytes: 64,
                sha256: v1_sha,
                signature: v1_sig,
                binary_name: "mod-ssh.bin".into(),
            },
        );
        let mod_v1 = RegistryModule {
            id: "mod-ssh".into(),
            kind: ModuleKind::App,
            name: "SSH".into(),
            version: "0.1.0".into(),
            host_api: "^1.0".into(),
            description: "test".into(),
            requires: vec![],
            permissions: vec![PermissionScope::VaultSsh],
            artifacts: artifacts_v1,
        };

        let rec1 = mgr.install_module(&mod_v1, None, |_| {}).await.expect("install v1");
        assert_eq!(rec1.version, "0.1.0");
        assert_eq!(std::fs::read(&rec1.binary_path).unwrap(), b"v1-binary");

        // Upgrade to v0.2.0
        let (v2_bytes, v2_sha, v2_sig) = build_signed_tar_zst("mod-ssh.bin", b"v2-binary", &signing_key);
        let v2_url = serve_bytes_once(v2_bytes).await;
        let mut mod_v2 = mod_v1.clone();
        mod_v2.version = "0.2.0".into();
        mod_v2.artifacts.get_mut(target).unwrap().url = v2_url;
        mod_v2.artifacts.get_mut(target).unwrap().sha256 = v2_sha;
        mod_v2.artifacts.get_mut(target).unwrap().signature = v2_sig;

        let rec2 = mgr.install_module(&mod_v2, None, |_| {}).await.expect("upgrade v2");
        assert_eq!(rec2.version, "0.2.0");
        assert_eq!(rec2.previous_version.as_deref(), Some("0.1.0"));
        assert_eq!(std::fs::read(&rec2.binary_path).unwrap(), b"v2-binary");

        // Rollback to v0.1.0
        let rolled = mgr.rollback_module("mod-ssh").expect("rollback");
        assert_eq!(rolled.version, "0.1.0");
        assert_eq!(std::fs::read(&rolled.binary_path).unwrap(), b"v1-binary");

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn tampered_signature_and_incompatible_host_api_are_rejected() {
        let mut csprng = rand::rngs::OsRng;
        let signing_key = SigningKey::generate(&mut csprng);
        let wrong_key = SigningKey::generate(&mut csprng);
        let pub_b64 = B64.encode(signing_key.verifying_key().to_bytes());

        let root = std::env::temp_dir().join(format!(
            "atelier-modman-bad-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let mut mgr = ModuleManager::open(
            &root,
            ModManConfig {
                official_public_key_b64: Some(pub_b64),
                ..Default::default()
            },
        )
        .unwrap();

        let target = current_target_triple();
        let (bytes, sha, wrong_sig) = build_signed_tar_zst("bad.bin", b"evil", &wrong_key);
        let url = serve_bytes_once(bytes).await;
        let mut artifacts = BTreeMap::new();
        artifacts.insert(
            target.into(),
            PlatformArtifact {
                url,
                size_bytes: 64,
                sha256: sha,
                signature: wrong_sig,
                binary_name: "bad.bin".into(),
            },
        );
        let mut bad_mod = RegistryModule {
            id: "mod-bad".into(),
            kind: ModuleKind::App,
            name: "Bad".into(),
            version: "0.1.0".into(),
            host_api: "^1.0".into(),
            description: "forged".into(),
            requires: vec![],
            permissions: vec![],
            artifacts,
        };

        let err = mgr.install_module(&bad_mod, None, |_| {}).await.unwrap_err();
        assert!(matches!(err, ModManError::InvalidSignature { .. }));

        bad_mod.host_api = "^2.0".into();
        let compat_err = ModuleManager::check_host_api_compat(&bad_mod).unwrap_err();
        assert!(matches!(compat_err, ModManError::IncompatibleHostApi { .. }));

        let _ = std::fs::remove_dir_all(&root);
    }
}
