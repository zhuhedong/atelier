use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::path::{Component, Path, PathBuf};

pub const DEFAULT_MAX_CLIPBOARD_BYTES: usize = 16 * 1024 * 1024; // 16 MiB

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClipboardPayloadKind {
    Utf8Text,
    PngImage,
}

/// `CLIPRDR` virtual channel security & size policy (ON by default per RFC-05).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClipboardPolicy {
    pub enabled: bool,
    pub allow_text: bool,
    pub allow_images: bool,
    pub max_payload_bytes: usize,
}

impl Default for ClipboardPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            allow_text: true,
            allow_images: true,
            max_payload_bytes: DEFAULT_MAX_CLIPBOARD_BYTES,
        }
    }
}

impl ClipboardPolicy {
    pub fn validate_transfer(&self, kind: ClipboardPayloadKind, payload_len: usize) -> Result<()> {
        if !self.enabled {
            bail!("CLIPRDR 剪贴板同步已在当前会话关闭");
        }
        match kind {
            ClipboardPayloadKind::Utf8Text if !self.allow_text => {
                bail!("CLIPRDR 文本剪贴板同步已被策略禁止");
            }
            ClipboardPayloadKind::PngImage if !self.allow_images => {
                bail!("CLIPRDR 图片剪贴板同步已被策略禁止");
            }
            _ => {}
        }
        if payload_len > self.max_payload_bytes {
            bail!(
                "剪贴板内容超出单次同步上限 ({} > {} bytes)",
                payload_len,
                self.max_payload_bytes
            );
        }
        Ok(())
    }
}

/// Explicit single-directory `RDPDR` exchange share grant (strictly confined, never whole-disk).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SharedFolderGrant {
    pub host_root: PathBuf,
    pub share_name: String,
    pub read_only: bool,
}

/// RFC-05 `RDPDR` folder mapping security guard.
/// Default is **OFF (`None`)** to prevent a compromised remote host from reading or encrypting local disks.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RdpdrFolderPolicy {
    active_grant: Option<SharedFolderGrant>,
}

impl RdpdrFolderPolicy {
    pub fn disabled() -> Self {
        Self { active_grant: None }
    }

    pub fn active_grant(&self) -> Option<&SharedFolderGrant> {
        self.active_grant.as_ref()
    }

    pub fn is_enabled(&self) -> bool {
        self.active_grant.is_some()
    }

    /// Explicitly authorize a single local exchange directory for the current RDP session.
    /// Rejects non-existent paths, files, and root filesystem mounts (`/` or `C:\`).
    pub fn grant_single_folder(
        &mut self,
        host_dir: impl AsRef<Path>,
        share_name: impl Into<String>,
        read_only: bool,
    ) -> Result<&SharedFolderGrant> {
        let dir = host_dir.as_ref();
        if !dir.exists() || !dir.is_dir() {
            bail!(
                "RDPDR 目录授权失败：{} 不存在或不是文件夹",
                dir.display()
            );
        }
        let canonical = std::fs::canonicalize(dir)
            .with_context(|| format!("canonicalize shared folder {}", dir.display()))?;
        if is_filesystem_root(&canonical) {
            bail!(
                "安全护栏拒绝映射整盘/根目录（{}），仅允许授权单个专用交换文件夹",
                canonical.display()
            );
        }
        let clean_name: String = share_name
            .into()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
            .collect();
        if clean_name.is_empty() {
            bail!("RDPDR 共享名称不能为空");
        }
        self.active_grant = Some(SharedFolderGrant {
            host_root: canonical,
            share_name: clean_name,
            read_only,
        });
        Ok(self.active_grant.as_ref().expect("grant set"))
    }

    pub fn revoke(&mut self) {
        self.active_grant = None;
    }

    /// Resolve a remote `RDPDR` relative path strictly inside the single authorized folder,
    /// blocking directory traversal (`..`) and rejecting write operations when `read_only = true`.
    pub fn resolve_access(&self, remote_rel_path: &str, write: bool) -> Result<PathBuf> {
        let Some(grant) = &self.active_grant else {
            bail!("RDPDR 目录映射默认关闭：当前会话未授权任何本机共享文件夹");
        };
        if write && grant.read_only {
            bail!(
                "RDPDR 共享文件夹 `{}` 为只读模式，已拦截远端写入请求",
                grant.share_name
            );
        }
        let normalized = remote_rel_path.replace('\\', "/");
        let rel = Path::new(normalized.trim_start_matches('/'));
        let mut target = grant.host_root.clone();
        for comp in rel.components() {
            match comp {
                Component::Normal(seg) => target.push(seg),
                Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    bail!("RDPDR 安全护栏拦截越界路径访问: {remote_rel_path}");
                }
            }
        }
        if !target.starts_with(&grant.host_root) {
            bail!("RDPDR 安全护栏拦截逃逸共享根目录: {remote_rel_path}");
        }
        Ok(target)
    }
}

fn is_filesystem_root(canonical: &Path) -> bool {
    // On Unix `/` has parent() == None; on Windows `\\?\C:\` also has parent() == None.
    canonical.parent().is_none()
}
