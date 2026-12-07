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
    /// Rejects non-existent paths, files, root filesystem mounts (`/` or `C:\`),
    /// user home directories (`$HOME` / `USERPROFILE`), sensitive credential dirs, and OS system roots.
    pub fn grant_single_folder(
        &mut self,
        host_dir: impl AsRef<Path>,
        share_name: impl Into<String>,
        read_only: bool,
    ) -> Result<&SharedFolderGrant> {
        let dir = host_dir.as_ref();
        if !dir.exists() || !dir.is_dir() {
            bail!(
                "共享目录授权失败：{} 不存在或不是文件夹",
                dir.display()
            );
        }
        let canonical = std::fs::canonicalize(dir)
            .with_context(|| format!("canonicalize shared folder {}", dir.display()))?;
        if is_filesystem_root(&canonical) {
            bail!(
                "安全护栏拒绝映射整盘或根目录（{}），请改选单个专用交换文件夹",
                canonical.display()
            );
        }
        if let Some(reason) = forbidden_sensitive_dir_reason(&canonical) {
            bail!(
                "安全护栏拒绝共享敏感目录（{}）：{reason}，请改选专用交换文件夹",
                canonical.display()
            );
        }
        let clean_name: String = share_name
            .into()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
            .collect();
        if clean_name.is_empty() {
            bail!("共享名称不能为空，请仅使用字母、数字、下划线或连字符");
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

    /// Resolve a remote relative path strictly inside the single authorized folder,
    /// blocking directory traversal (`..`), symlink escapes outside `host_root`,
    /// and rejecting write operations when `read_only = true`.
    pub fn resolve_access(&self, remote_rel_path: &str, write: bool) -> Result<PathBuf> {
        let Some(grant) = &self.active_grant else {
            bail!("共享目录默认关闭：当前会话未授权任何本机共享文件夹");
        };
        if write && grant.read_only {
            bail!(
                "共享文件夹 `{}` 为只读模式，已拦截远端写入请求",
                grant.share_name
            );
        }
        let normalized = remote_rel_path.replace('\\', "/");
        let rel = Path::new(normalized.trim_start_matches('/'));
        let mut target = grant.host_root.clone();
        for comp in rel.components() {
            match comp {
                Component::Normal(seg) => {
                    target.push(seg);
                    // Inspect each existing path segment so symlinks pointing outside `host_root`
                    // (including broken symlinks or symlinked parent dirs for new files) are blocked!
                    if let Ok(meta) = std::fs::symlink_metadata(&target)
                        && meta.file_type().is_symlink()
                    {
                        let resolved_link = std::fs::canonicalize(&target).map_err(|_| {
                            anyhow::anyhow!(
                                "安全护栏拦截无效或越界符号链接访问: {remote_rel_path}"
                            )
                        })?;
                        if !resolved_link.starts_with(&grant.host_root) {
                            bail!(
                                "安全护栏拦截符号链接逃逸共享目录: {remote_rel_path}"
                            );
                        }
                    }
                }
                Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    bail!("安全护栏拦截越界路径访问: {remote_rel_path}");
                }
            }
        }
        if !target.starts_with(&grant.host_root) {
            bail!("安全护栏拦截逃逸共享根目录: {remote_rel_path}");
        }
        // Final defense-in-depth: canonicalize deepest existing ancestor and verify confinement.
        let mut probe = target.as_path();
        while !probe.exists() {
            let Some(parent) = probe.parent() else {
                break;
            };
            probe = parent;
        }
        if probe.exists() {
            let canon = std::fs::canonicalize(probe).map_err(|_| {
                anyhow::anyhow!("安全护栏无法校验目标路径: {remote_rel_path}")
            })?;
            if !canon.starts_with(&grant.host_root) {
                bail!("安全护栏拦截逃逸共享根目录: {remote_rel_path}");
            }
        }
        Ok(target)
    }

    /// Check whether an existing filesystem entry inside the shared folder stays confined
    /// inside `host_root` after resolving symlinks (used to hide escaping symlinks from dir listings).
    pub fn is_entry_confined(&self, entry_path: &Path) -> bool {
        let Some(grant) = &self.active_grant else {
            return false;
        };
        if let Ok(meta) = std::fs::symlink_metadata(entry_path)
            && meta.file_type().is_symlink()
        {
            return std::fs::canonicalize(entry_path)
                .is_ok_and(|c| c.starts_with(&grant.host_root));
        }
        entry_path.starts_with(&grant.host_root)
    }
}

fn is_filesystem_root(canonical: &Path) -> bool {
    // On Unix `/` has parent() == None; on Windows `\\?\C:\` also has parent() == None.
    canonical.parent().is_none()
}

fn home_dir_canonical() -> Option<PathBuf> {
    let raw = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))?;
    let p = PathBuf::from(raw);
    std::fs::canonicalize(&p).ok().or(Some(p))
}

/// Reject `$HOME` itself, credential/key directories under `$HOME`, and OS system directories.
fn forbidden_sensitive_dir_reason(canonical: &Path) -> Option<&'static str> {
    if let Some(home) = home_dir_canonical() {
        if canonical == home {
            return Some("不允许共享整个用户主目录");
        }
        const SENSITIVE_SUBDIRS: &[&str] = &[
            ".ssh",
            ".gnupg",
            ".aws",
            ".kube",
            ".docker",
            ".config",
            ".azure",
            ".gcloud",
            ".atelier",
            "Library/Keychains",
            "Library/Application Support",
            "AppData/Roaming",
            "AppData/Local",
        ];
        for rel in SENSITIVE_SUBDIRS {
            let candidate = home.join(rel);
            let check = std::fs::canonicalize(&candidate).unwrap_or(candidate);
            if canonical == check || canonical.starts_with(&check) {
                return Some("包含凭据或系统配置");
            }
        }
    }

    let path_str = canonical.to_string_lossy();
    #[cfg(unix)]
    {
        const EXACT_SYSTEM_DIRS: &[&str] = &[
            "/Users",
            "/home",
            "/root",
            "/etc",
            "/private/etc",
            "/var",
            "/private/var",
            "/System",
            "/usr",
            "/bin",
            "/sbin",
            "/Library",
            "/Applications",
            "/Volumes",
        ];
        for sys in EXACT_SYSTEM_DIRS {
            if path_str == *sys {
                return Some("不允许共享系统根目录");
            }
        }
        const PREFIX_SYSTEM_DIRS: &[&str] = &["/etc/", "/private/etc/", "/System/", "/usr/"];
        for prefix in PREFIX_SYSTEM_DIRS {
            if path_str.starts_with(prefix) {
                return Some("不允许共享系统核心目录");
            }
        }
    }

    #[cfg(windows)]
    {
        let stripped = path_str.strip_prefix(r"\\?\").unwrap_or(&path_str);
        let lower = stripped.to_ascii_lowercase().replace('/', "\\");
        let trimmed = lower.trim_end_matches('\\');
        if trimmed.ends_with(":\\windows")
            || trimmed.contains(":\\windows\\")
            || trimmed.ends_with(":\\program files")
            || trimmed.ends_with(":\\program files (x86)")
            || trimmed.ends_with(":\\programdata")
            || trimmed.ends_with(":\\users")
        {
            return Some("不允许共享系统核心目录");
        }
    }

    None
}
