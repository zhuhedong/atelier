//! RFC-06 Host Platform infrastructure:
//! - Standard macOS/Windows application paths (`AppPaths`)
//! - Unified Project & Environment taxonomy (`ProjectInfo`)
//! - Unified Network & Proxy split-routing (`NetworkProfile` with `NO_PROXY` rules)
//! - Unified Background Task Center (`TaskCenter`)
//! - Persisted `HostConfig` & Workspace Presets

use atelier_ai::{AiProviderProfile, NetworkClientConfig};
use atelier_modman::ModManConfig;
use atelier_protocol::EnvironmentLevel;
use chrono::{DateTime, Utc};
use directories::ProjectDirs;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

/// Cross-platform standard Atelier directories (RFC-01/02/06).
#[derive(Debug, Clone)]
pub struct AppPaths {
    pub data_dir: PathBuf,
    pub cache_dir: PathBuf,
    pub modules_dir: PathBuf,
    pub vault_path: PathBuf,
    pub config_path: PathBuf,
    pub logs_dir: PathBuf,
}

impl AppPaths {
    pub fn resolve() -> Self {
        let (data_dir, cache_dir) =
            if let Some(dirs) = ProjectDirs::from("io", "atelier", "Atelier") {
                (
                    dirs.data_local_dir().to_path_buf(),
                    dirs.cache_dir().to_path_buf(),
                )
            } else {
                let base = std::env::temp_dir().join("atelier-data");
                (base.clone(), base.join("cache"))
            };
        Self::from_roots(data_dir, cache_dir)
    }

    pub fn from_roots(data_dir: PathBuf, cache_dir: PathBuf) -> Self {
        let modules_dir = data_dir.join("modules");
        let vault_path = data_dir.join("vault.enc");
        let config_path = data_dir.join("config.json");
        let logs_dir = data_dir.join("logs");
        Self {
            data_dir,
            cache_dir,
            modules_dir,
            vault_path,
            config_path,
            logs_dir,
        }
    }

    pub fn ensure_dirs(&self) -> std::io::Result<()> {
        std::fs::create_dir_all(&self.data_dir)?;
        std::fs::create_dir_all(&self.cache_dir)?;
        std::fs::create_dir_all(&self.modules_dir)?;
        std::fs::create_dir_all(&self.logs_dir)?;
        Ok(())
    }
}

/// Shared cross-App Project metadata (RFC-06 Section 5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectInfo {
    pub id: String,
    pub name: String,
    pub description: String,
    pub env: EnvironmentLevel,
    #[serde(default)]
    pub tags: Vec<String>,
}

impl ProjectInfo {
    /// Human-readable display name, falling back to `id` when `name` is blank.
    pub fn display_name(&self) -> &str {
        let trimmed = self.name.trim();
        if trimmed.is_empty() {
            self.id.as_str()
        } else {
            trimmed
        }
    }
}

/// Validates and trims a project identifier used across notes, hosts, DBs, and RDP assets.
pub fn validate_project_id(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("请填写项目标识".into());
    }
    if trimmed.chars().count() > 64 {
        return Err("项目标识长度不能超过 64 个字符".into());
    }
    if trimmed.chars().any(|c| {
        c.is_control()
            || c.is_whitespace()
            || matches!(c, '/' | '\\' | ':' | '"' | '\'' | '?' | '*' | '<' | '>' | '|')
    }) {
        return Err("项目标识不能包含空格、引号或路径特殊字符".into());
    }
    Ok(trimmed.to_owned())
}

/// Generates a clean project identifier from a display name when the user leaves the ID blank.
pub fn suggest_project_id(name: &str) -> String {
    let mut out = String::new();
    let mut last_dash = false;
    for ch in name.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if !ch.is_ascii() && (ch.is_alphanumeric() || ch == '_' || ch == '-') {
            out.push(ch);
            last_dash = false;
        } else if matches!(ch, '-' | '_' | '.') {
            if !out.is_empty() && !last_dash {
                out.push(ch);
                last_dash = ch == '-';
            }
        } else if !out.is_empty() && !last_dash {
            out.push('-');
            last_dash = true;
        }
        if out.chars().count() >= 48 {
            break;
        }
    }
    out.trim_matches(|c| c == '-' || c == '_' || c == '.').to_owned()
}

/// Parses comma/semicolon/whitespace-separated project tags into a deduplicated list.
pub fn parse_project_tags(raw: &str) -> Vec<String> {
    let mut tags = Vec::new();
    for part in raw.split(|c: char| matches!(c, ',' | '，' | ';' | '；') || c.is_whitespace()) {
        let cleaned = part.trim().trim_start_matches('#').trim();
        if !cleaned.is_empty() && !tags.iter().any(|t: &String| t.eq_ignore_ascii_case(cleaned)) {
            tags.push(cleaned.to_owned());
        }
    }
    tags
}

/// Returns true if an asset's `project_id` matches the active global project filter (case-insensitive).
/// When `active_project` is `None` or blank, all assets match.
pub fn project_matches(asset_project: Option<&str>, active_project: Option<&str>) -> bool {
    match active_project.map(str::trim).filter(|s| !s.is_empty()) {
        None => true,
        Some(active) => asset_project
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .is_some_and(|p| p.eq_ignore_ascii_case(active)),
    }
}

/// Unified network & proxy split-routing profile propagated to all Sidecars (RFC-06 Section 6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkProfile {
    pub proxy_url: Option<String>,
    /// Domains / suffixes / prefixes that MUST bypass proxy (e.g. `*.corp.internal`, `10.`, `192.168.`).
    pub no_proxy_rules: Vec<String>,
    pub custom_ca_pem_paths: Vec<PathBuf>,
}

impl Default for NetworkProfile {
    fn default() -> Self {
        Self {
            proxy_url: None,
            no_proxy_rules: vec![
                "localhost".into(),
                "127.0.0.1".into(),
                "10.".into(),
                "172.16.".into(),
                "192.168.".into(),
                "*.corp.internal".into(),
            ],
            custom_ca_pem_paths: vec![],
        }
    }
}

impl NetworkProfile {
    /// Extracts a bare lowercase hostname from either a host, `host:port`, or full URL.
    pub fn extract_host(raw: &str) -> String {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return String::new();
        }
        if trimmed.contains("://")
            && let Ok(parsed) = url::Url::parse(trimmed)
            && let Some(h) = parsed.host_str()
        {
            return h.trim_matches(|c| c == '[' || c == ']').to_ascii_lowercase();
        }
        // Strip path/query if user pasted `host:port/path` without scheme
        let host_port = trimmed.split('/').next().unwrap_or(trimmed).trim();
        if let Some(bracketed) = host_port.strip_prefix('[')
            && let Some((v6, _)) = bracketed.split_once(']')
        {
            return v6.to_ascii_lowercase();
        }
        if let Some((host, port_part)) = host_port.rsplit_once(':')
            && !host.contains(':')
            && port_part.chars().all(|c| c.is_ascii_digit())
            && !port_part.is_empty()
        {
            return host.to_ascii_lowercase();
        }
        host_port.to_ascii_lowercase()
    }

    /// Validates a user-entered proxy URL before persisting to `config.json`.
    /// Rejects non-HTTP/SOCKS5 schemes, missing hosts, and embedded plaintext credentials.
    pub fn validate_proxy_url(raw: &str) -> Result<Option<String>, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        let parsed = url::Url::parse(trimmed)
            .map_err(|_| "代理地址格式无效，请使用 http://、https:// 或 socks5:// 地址".to_string())?;
        match parsed.scheme() {
            "http" | "https" | "socks5" | "socks5h" => {}
            other => {
                return Err(format!(
                    "不支持的代理协议 {other}://，仅支持 http / https / socks5 / socks5h"
                ));
            }
        }
        if parsed.host_str().is_none_or(|h| h.is_empty()) {
            return Err("代理地址缺少主机名".into());
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err("安全红线：代理地址中禁止包含明文账号或密码，请使用无凭据本地代理或系统隧道".into());
        }
        Ok(Some(trimmed.to_owned()))
    }

    /// Determines whether `host` (or a full URL / `host:port`) should bypass the configured proxy
    /// based on `no_proxy_rules`.
    pub fn should_bypass_proxy(&self, host: &str) -> bool {
        let h = Self::extract_host(host);
        atelier_ai::should_bypass_host(&self.no_proxy_rules, &h)
    }

    pub fn to_ai_client_config(&self) -> NetworkClientConfig {
        NetworkClientConfig {
            proxy_url: self.proxy_url.clone(),
            no_proxy_rules: self.no_proxy_rules.clone(),
            custom_ca_pem_paths: self.custom_ca_pem_paths.clone(),
        }
    }
}

/// Named Workspace Layout Preset (RFC-06 Section 3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspacePreset {
    pub id: String,
    pub name: String,
    pub active_section: String,
    pub active_project_id: Option<String>,
    #[serde(default)]
    pub split_left: Option<String>,
    #[serde(default)]
    pub split_right: Option<String>,
    #[serde(default)]
    pub description: String,
}

/// Persisted main window geometry, split-view layout & navigation state.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct WindowLayoutState {
    pub width: f32,
    pub height: f32,
    pub sidebar_collapsed: bool,
    pub last_section: String,
    pub open_tabs: Vec<String>,
    pub split_left: String,
    pub split_right: String,
    pub split_ratio_pct: u8,
    #[serde(default)]
    pub active_project_id: Option<String>,
}

impl Default for WindowLayoutState {
    fn default() -> Self {
        Self {
            width: 1380.0,
            height: 880.0,
            sidebar_collapsed: false,
            last_section: "launcher".into(),
            open_tabs: Vec::new(),
            split_left: "knowledge".into(),
            split_right: "ssh".into(),
            split_ratio_pct: 45,
            active_project_id: None,
        }
    }
}

/// Per-task AI provider routing (each role references an `AiProviderProfile::id`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AiRoleRouting {
    pub rag_provider_id: Option<String>,
    pub embedding_provider_id: Option<String>,
    pub sql_provider_id: Option<String>,
    pub ssh_diagnose_provider_id: Option<String>,
}

/// Local loopback MCP server settings (127.0.0.1 only; bearer token stored in `atelier-vault`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct McpSettings {
    pub knowledge_enabled: bool,
    pub knowledge_port: u16,
    pub db_enabled: bool,
    pub db_port: u16,
    pub token_secret_id: String,
}

impl Default for McpSettings {
    fn default() -> Self {
        Self {
            knowledge_enabled: false,
            knowledge_port: 17821,
            db_enabled: false,
            db_port: 17822,
            token_secret_id: "sec_mcp_local_token".into(),
        }
    }
}

/// Persisted E2E Sync & Encrypted Backup settings (strictly zero plaintext secrets;
/// passphrases / WebDAV passwords / RFC-07 server sessions are stored only by Vault Secret ID).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncProfile {
    pub device_id: String,
    /// `"local_folder"`, `"webdav"`, `"git_repo"`, `"s3"`, or `"atelier_server"`.
    pub backend: String,
    pub local_folder: String,
    pub webdav_url: String,
    pub webdav_username: String,
    #[serde(default)]
    pub webdav_password_secret_id: Option<String>,
    #[serde(default)]
    pub passphrase_secret_id: Option<String>,
    #[serde(default)]
    pub last_backup_path: String,
    #[serde(default)]
    pub last_synced_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub last_remote_device: Option<String>,
    #[serde(default)]
    pub auto_sync_interval_mins: u64,
    #[serde(default)]
    pub git_repo_dir: String,
    #[serde(default)]
    pub s3_endpoint: String,
    #[serde(default)]
    pub s3_bucket: String,
    #[serde(default)]
    pub s3_object_key: String,
    // RFC-07 multi-user zero-knowledge sync & retention server fields (zero plaintext secrets)
    #[serde(default)]
    pub server_url: String,
    #[serde(default)]
    pub server_email: String,
    #[serde(default)]
    pub server_user_id: Option<String>,
    #[serde(default)]
    pub server_device_id: Option<String>,
    #[serde(default)]
    pub active_scope_id: Option<String>,
    #[serde(default)]
    pub server_session_secret_id: Option<String>,
    #[serde(default)]
    pub share_base_url: String,
    #[serde(default = "default_true_flag")]
    pub auto_audit_sync: bool,
}

fn default_true_flag() -> bool {
    true
}

impl SyncProfile {
    /// Returns `true` when an RFC-07 zero-knowledge server account is bound to this workbench,
    /// unlocking multi-device retention, trash/revision recovery and safe share links.
    pub fn is_server_bound(&self) -> bool {
        !self.server_url.trim().is_empty()
            && self.server_session_secret_id.is_some()
            && self.active_scope_id.is_some()
    }
}

impl Default for SyncProfile {
    fn default() -> Self {
        let short = &uuid::Uuid::new_v4().simple().to_string()[..8];
        Self {
            device_id: format!("atelier-{}-{short}", std::env::consts::OS),
            backend: "local_folder".into(),
            local_folder: String::new(),
            webdav_url: String::new(),
            webdav_username: String::new(),
            webdav_password_secret_id: None,
            passphrase_secret_id: None,
            last_backup_path: String::new(),
            last_synced_at: None,
            last_remote_device: None,
            auto_sync_interval_mins: 0,
            git_repo_dir: String::new(),
            s3_endpoint: String::new(),
            s3_bucket: String::new(),
            s3_object_key: String::new(),
            server_url: String::new(),
            server_email: String::new(),
            server_user_id: None,
            server_device_id: None,
            active_scope_id: None,
            server_session_secret_id: None,
            share_base_url: String::new(),
            auto_audit_sync: true,
        }
    }
}

fn default_terminal_font_size() -> u16 {
    13
}

fn default_true() -> bool {
    true
}

/// Persisted Host Configuration (`config.json` — strictly zero plaintext secrets).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostConfig {
    pub dark_mode: bool,
    pub vault_idle_lock_mins: u64,
    #[serde(default = "default_true")]
    pub vault_keyring_enabled: bool,
    pub active_preset_id: String,
    pub presets: Vec<WorkspacePreset>,
    pub projects: Vec<ProjectInfo>,
    pub ai_providers: Vec<AiProviderProfile>,
    pub network: NetworkProfile,
    pub modman: ModManConfig,
    #[serde(default)]
    pub sync: SyncProfile,
    #[serde(default)]
    pub window_layout: WindowLayoutState,
    #[serde(default)]
    pub ai_routing: AiRoleRouting,
    #[serde(default)]
    pub mcp: McpSettings,
    #[serde(default)]
    pub onboarding_completed: bool,
    #[serde(default = "default_terminal_font_size")]
    pub terminal_font_size: u16,
    /// Optional Vault secret ID (`SecretScope::Knowledge`) holding a GitHub Personal Access Token
    /// used by Knowledge Base clipping/resync for private repos and 5,000 req/hr API rate limits.
    /// Zero plaintext tokens are ever stored in `config.json`.
    #[serde(default)]
    pub github_pat_secret_id: Option<String>,
}

impl Default for HostConfig {
    fn default() -> Self {
        Self {
            dark_mode: true,
            vault_idle_lock_mins: 15,
            vault_keyring_enabled: true,
            active_preset_id: "preset-dev".into(),
            presets: vec![
                WorkspacePreset {
                    id: "preset-dev".into(),
                    name: "日常研发".into(),
                    active_section: "launcher".into(),
                    active_project_id: None,
                    split_left: Some("knowledge".into()),
                    split_right: Some("ssh".into()),
                    description: "总启动台快速切换，默认分屏为左知识库 + 右 SSH 终端".into(),
                },
                WorkspacePreset {
                    id: "preset-oncall".into(),
                    name: "生产值班".into(),
                    active_section: "split".into(),
                    active_project_id: Some("trade-core".into()),
                    split_left: Some("knowledge".into()),
                    split_right: Some("ssh".into()),
                    description: "聚焦核心交易生产项目：左侧 Runbook 手册 + 右侧 4A SSH 终端联动排查".into(),
                },
                WorkspacePreset {
                    id: "preset-db-audit".into(),
                    name: "数据诊断".into(),
                    active_section: "split".into(),
                    active_project_id: Some("pay-gateway".into()),
                    split_left: Some("database".into()),
                    split_right: Some("knowledge".into()),
                    description: "支付网关数据库只读诊断与排查笔记双栏对照".into(),
                },
                WorkspacePreset {
                    id: "preset-reading".into(),
                    name: "沉浸阅读".into(),
                    active_section: "knowledge".into(),
                    active_project_id: None,
                    split_left: None,
                    split_right: None,
                    description: "专注知识聚合、划线批注与本地 RAG 问答空间".into(),
                },
            ],
            projects: vec![
                ProjectInfo {
                    id: "trade-core".into(),
                    name: "核心交易系统".into(),
                    description: "生产 4A 跳板主机 · trade_core PG/Redis · Nginx 502 Runbook · Windows 财务桌面".into(),
                    env: EnvironmentLevel::Prod,
                    tags: vec!["prod".into(), "trade".into(), "4a".into()],
                },
                ProjectInfo {
                    id: "atelier".into(),
                    name: "Atelier 工作台研发".into(),
                    description: "Rust 微内核 · GPUI 主壳 · 动态 Sidecar 模块设计文档".into(),
                    env: EnvironmentLevel::Dev,
                    tags: vec!["rust".into(), "gpui".into(), "microkernel".into()],
                },
                ProjectInfo {
                    id: "pay-gateway".into(),
                    name: "支付网关集群".into(),
                    description: "预发与生产多区域支付网关、ClickHouse 报表与排查手册".into(),
                    env: EnvironmentLevel::Staging,
                    tags: vec!["pay".into(), "clickhouse".into()],
                },
            ],
            ai_providers: vec![AiProviderProfile::default_openai_template()],
            network: NetworkProfile::default(),
            modman: ModManConfig::default(),
            sync: SyncProfile::default(),
            window_layout: WindowLayoutState::default(),
            ai_routing: AiRoleRouting::default(),
            mcp: McpSettings::default(),
            onboarding_completed: false,
            terminal_font_size: default_terminal_font_size(),
            github_pat_secret_id: None,
        }
    }
}

impl HostConfig {
    pub fn load_or_default(path: &Path) -> Self {
        if let Ok(raw) = std::fs::read_to_string(path)
            && let Ok(cfg) = serde_json::from_str::<Self>(&raw)
        {
            return cfg;
        }
        Self::default()
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("json.tmp");
        let bytes = serde_json::to_vec_pretty(self).unwrap_or_default();
        std::fs::write(&tmp, bytes)?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    }

    /// Finds a configured project by ID (case-insensitive).
    pub fn find_project(&self, id: &str) -> Option<&ProjectInfo> {
        let needle = id.trim();
        if needle.is_empty() {
            return None;
        }
        self.projects
            .iter()
            .find(|p| p.id.eq_ignore_ascii_case(needle))
    }

    /// Creates a new project (`editing_id == None`) or updates an existing project (`editing_id == Some(id)`).
    pub fn upsert_project(
        &mut self,
        mut info: ProjectInfo,
        editing_id: Option<&str>,
    ) -> Result<ProjectInfo, String> {
        let trimmed_name = info.name.trim().to_owned();
        let raw_id = if let Some(eid) = editing_id {
            eid.to_owned()
        } else if info.id.trim().is_empty() {
            suggest_project_id(&trimmed_name)
        } else {
            info.id.clone()
        };
        let valid_id = validate_project_id(&raw_id)?;

        info.id = valid_id;
        info.name = if trimmed_name.is_empty() {
            info.id.clone()
        } else {
            trimmed_name
        };
        info.description = info.description.trim().to_owned();
        let mut dedup_tags = Vec::new();
        for t in info.tags {
            let cleaned = t.trim().trim_start_matches('#').trim().to_owned();
            if !cleaned.is_empty()
                && !dedup_tags
                    .iter()
                    .any(|x: &String| x.eq_ignore_ascii_case(&cleaned))
            {
                dedup_tags.push(cleaned);
            }
        }
        info.tags = dedup_tags;

        if let Some(eid) = editing_id {
            let Some(slot) = self
                .projects
                .iter_mut()
                .find(|p| p.id.eq_ignore_ascii_case(eid))
            else {
                return Err(format!("未找到要编辑的项目：{eid}"));
            };
            info.id = slot.id.clone();
            *slot = info.clone();
            return Ok(info);
        }

        if self
            .projects
            .iter()
            .any(|p| p.id.eq_ignore_ascii_case(&info.id))
        {
            return Err(format!("项目标识「{}」已存在", info.id));
        }
        self.projects.push(info.clone());
        Ok(info)
    }

    /// Removes a configured project and clears dangling references in presets and window layout.
    pub fn delete_project(&mut self, id: &str) -> Option<ProjectInfo> {
        let pos = self
            .projects
            .iter()
            .position(|p| p.id.eq_ignore_ascii_case(id))?;
        let removed = self.projects.remove(pos);
        for preset in &mut self.presets {
            if preset
                .active_project_id
                .as_deref()
                .is_some_and(|pid| pid.eq_ignore_ascii_case(&removed.id))
            {
                preset.active_project_id = None;
            }
        }
        if self
            .window_layout
            .active_project_id
            .as_deref()
            .is_some_and(|pid| pid.eq_ignore_ascii_case(&removed.id))
        {
            self.window_layout.active_project_id = None;
        }
        Some(removed)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TaskStatus {
    Queued,
    Running { percent: u8 },
    Completed,
    Failed(String),
}

impl TaskStatus {
    pub fn label(&self) -> String {
        match self {
            Self::Queued => "排队中".into(),
            Self::Running { percent } => format!("运行中 {percent}%"),
            Self::Completed => "已完成".into(),
            Self::Failed(e) => format!("失败: {e}"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskRecord {
    pub id: String,
    pub module_id: String,
    pub title: String,
    pub detail: String,
    pub status: TaskStatus,
    pub updated_at: DateTime<Utc>,
}

/// Thread-safe unified background Task Center (RFC-06 Section 8).
#[derive(Clone, Default)]
pub struct TaskCenter {
    tasks: Arc<RwLock<VecDeque<TaskRecord>>>,
}

impl TaskCenter {
    pub fn push_task(
        &self,
        module_id: impl Into<String>,
        title: impl Into<String>,
        detail: impl Into<String>,
    ) -> String {
        let id = format!("task_{}", uuid::Uuid::new_v4().simple());
        let rec = TaskRecord {
            id: id.clone(),
            module_id: module_id.into(),
            title: title.into(),
            detail: detail.into(),
            status: TaskStatus::Queued,
            updated_at: Utc::now(),
        };
        if let Ok(mut list) = self.tasks.write() {
            if list.len() >= 100 {
                list.pop_back();
            }
            list.push_front(rec);
        }
        id
    }

    pub fn update_task(&self, id: &str, status: TaskStatus, detail: Option<String>) {
        if let Ok(mut list) = self.tasks.write()
            && let Some(rec) = list.iter_mut().find(|t| t.id == id)
        {
            rec.status = status;
            if let Some(d) = detail {
                rec.detail = d;
            }
            rec.updated_at = Utc::now();
        }
    }

    pub fn snapshot(&self) -> Vec<TaskRecord> {
        self.tasks
            .read()
            .map(|l| l.iter().cloned().collect())
            .unwrap_or_default()
    }

    pub fn active_count(&self) -> usize {
        self.tasks
            .read()
            .map(|l| {
                l.iter()
                    .filter(|t| matches!(t.status, TaskStatus::Queued | TaskStatus::Running { .. }))
                    .count()
            })
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_profile_bypass_rules_work() {
        let net = NetworkProfile::default();
        assert!(net.should_bypass_proxy("localhost"));
        assert!(net.should_bypass_proxy("10.20.30.41"));
        assert!(net.should_bypass_proxy("ugate.corp.internal"));
        assert!(!net.should_bypass_proxy("api.openai.com"));
        assert!(!net.should_bypass_proxy("github.com"));
    }

    #[test]
    fn legacy_host_config_deserializes_with_phase2_defaults() {
        // Simulates a Phase 1 `config.json` written before Phase 2 fields existed
        let legacy_json = r#"{
            "dark_mode": false,
            "vault_idle_lock_mins": 30,
            "active_preset_id": "preset-dev",
            "presets": [
                {
                    "id": "preset-dev",
                    "name": "旧预设",
                    "active_section": "launcher",
                    "active_project_id": null
                }
            ],
            "projects": [],
            "ai_providers": [],
            "network": {
                "proxy_url": null,
                "no_proxy_rules": ["localhost"],
                "custom_ca_pem_paths": []
            },
            "modman": {
                "registry_url": "https://example.com/registry.json",
                "mirror_prefix": null,
                "official_public_key_b64": null
            },
            "sync": {
                "device_id": "legacy-mac",
                "backend": "local_folder",
                "local_folder": "/tmp/sync",
                "webdav_url": "",
                "webdav_username": ""
            }
        }"#;

        let cfg: HostConfig = serde_json::from_str(legacy_json).expect("legacy config should parse");
        assert!(!cfg.dark_mode);
        assert_eq!(cfg.vault_idle_lock_mins, 30);

        // WindowLayoutState defaults
        assert_eq!(cfg.window_layout.width, 1380.0);
        assert_eq!(cfg.window_layout.height, 880.0);
        assert!(!cfg.window_layout.sidebar_collapsed);
        assert_eq!(cfg.window_layout.last_section, "launcher");
        assert!(cfg.window_layout.open_tabs.is_empty());
        assert_eq!(cfg.window_layout.split_left, "knowledge");
        assert_eq!(cfg.window_layout.split_right, "ssh");
        assert_eq!(cfg.window_layout.split_ratio_pct, 45);

        // AiRoleRouting defaults
        assert_eq!(cfg.ai_routing, AiRoleRouting::default());

        // McpSettings defaults
        assert!(!cfg.mcp.knowledge_enabled);
        assert_eq!(cfg.mcp.knowledge_port, 17821);
        assert!(!cfg.mcp.db_enabled);
        assert_eq!(cfg.mcp.db_port, 17822);
        assert_eq!(cfg.mcp.token_secret_id, "sec_mcp_local_token");

        // HostConfig Phase 2 defaults
        assert!(!cfg.onboarding_completed);
        assert_eq!(cfg.terminal_font_size, 13);

        // WorkspacePreset new defaults
        assert_eq!(cfg.presets.len(), 1);
        assert_eq!(cfg.presets[0].split_left, None);
        assert_eq!(cfg.presets[0].split_right, None);
        assert_eq!(cfg.presets[0].description, "");

        // SyncProfile new defaults
        assert_eq!(cfg.sync.device_id, "legacy-mac");
        assert_eq!(cfg.sync.auto_sync_interval_mins, 0);
        assert_eq!(cfg.sync.git_repo_dir, "");
        assert_eq!(cfg.sync.s3_endpoint, "");
        assert_eq!(cfg.sync.s3_bucket, "");
        assert_eq!(cfg.sync.s3_object_key, "");
    }

    #[test]
    fn partial_window_layout_and_mcp_retain_defaults() {
        let layout: WindowLayoutState = serde_json::from_str(r#"{"width": 1600}"#).unwrap();
        assert_eq!(layout.width, 1600.0);
        assert_eq!(layout.height, 880.0);
        assert_eq!(layout.split_left, "knowledge");
        assert_eq!(layout.split_right, "ssh");
        assert_eq!(layout.split_ratio_pct, 45);

        let mcp: McpSettings = serde_json::from_str(r#"{"knowledge_enabled": true}"#).unwrap();
        assert!(mcp.knowledge_enabled);
        assert_eq!(mcp.knowledge_port, 17821);
        assert!(!mcp.db_enabled);
        assert_eq!(mcp.db_port, 17822);
        assert_eq!(mcp.token_secret_id, "sec_mcp_local_token");
    }

    #[test]
    fn host_config_save_and_reload_round_trip() {
        let dir = std::env::temp_dir().join(format!(
            "atelier-config-test-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let path = dir.join("config.json");
        let mut cfg = HostConfig {
            onboarding_completed: true,
            terminal_font_size: 15,
            ..Default::default()
        };
        cfg.window_layout.sidebar_collapsed = true;
        cfg.window_layout.open_tabs = vec!["knowledge".into(), "ssh".into()];
        cfg.ai_routing.sql_provider_id = Some("ai-openai-default".into());
        cfg.mcp.db_enabled = true;
        cfg.sync.auto_sync_interval_mins = 30;
        cfg.sync.git_repo_dir = "/tmp/my-sync-repo".into();
        cfg.github_pat_secret_id = Some("sec_kn_github_pat".into());
        cfg.vault_keyring_enabled = false;

        cfg.save(&path).expect("save config");
        let reloaded = HostConfig::load_or_default(&path);
        assert!(reloaded.onboarding_completed);
        assert!(!reloaded.vault_keyring_enabled);
        assert_eq!(reloaded.terminal_font_size, 15);
        assert!(reloaded.window_layout.sidebar_collapsed);
        assert_eq!(reloaded.window_layout.open_tabs, vec!["knowledge", "ssh"]);
        assert_eq!(
            reloaded.ai_routing.sql_provider_id.as_deref(),
            Some("ai-openai-default")
        );
        assert!(reloaded.mcp.db_enabled);
        assert_eq!(reloaded.sync.auto_sync_interval_mins, 30);
        assert_eq!(reloaded.sync.git_repo_dir, "/tmp/my-sync-repo");
        assert_eq!(
            reloaded.github_pat_secret_id.as_deref(),
            Some("sec_kn_github_pat")
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn network_proxy_validation_and_url_host_extraction() {
        assert_eq!(NetworkProfile::validate_proxy_url("").unwrap(), None);
        assert_eq!(
            NetworkProfile::validate_proxy_url("http://127.0.0.1:7890").unwrap(),
            Some("http://127.0.0.1:7890".into())
        );
        assert_eq!(
            NetworkProfile::validate_proxy_url("socks5://127.0.0.1:1080").unwrap(),
            Some("socks5://127.0.0.1:1080".into())
        );
        assert!(NetworkProfile::validate_proxy_url("ftp://127.0.0.1:21").is_err());
        assert!(NetworkProfile::validate_proxy_url("http://user:secret@127.0.0.1:7890").is_err());

        let net = NetworkProfile::default();
        assert!(net.should_bypass_proxy("https://ugate.corp.internal:8443/login"));
        assert!(net.should_bypass_proxy("127.0.0.1:11434"));
        assert!(!net.should_bypass_proxy("https://api.openai.com/v1/chat"));
    }

    #[test]
    fn project_id_validation_slug_and_tags() {
        assert_eq!(validate_project_id("  trade-core  ").unwrap(), "trade-core");
        assert_eq!(validate_project_id("核心交易_v2").unwrap(), "核心交易_v2");
        assert!(validate_project_id("   ").is_err());
        assert!(validate_project_id("bad id").is_err());
        assert!(validate_project_id("a/b").is_err());
        assert!(validate_project_id("a\"b").is_err());
        assert!(validate_project_id(&"a".repeat(65)).is_err());

        assert_eq!(suggest_project_id("Order Service v2"), "order-service-v2");
        assert_eq!(suggest_project_id("核心交易系统"), "核心交易系统");
        assert_eq!(suggest_project_id("  !!!  "), "");

        assert_eq!(
            parse_project_tags("#prod, trade，TRADE; 4a  ops"),
            vec!["prod", "trade", "4a", "ops"]
        );
    }

    #[test]
    fn project_crud_cascade_cleanup_and_round_trip() {
        let mut cfg = HostConfig::default();
        cfg.window_layout.active_project_id = Some("trade-core".into());

        // Create with auto-suggested ID from name
        let created = cfg
            .upsert_project(
                ProjectInfo {
                    id: String::new(),
                    name: "Billing API".into(),
                    description: "计费服务".into(),
                    env: EnvironmentLevel::Staging,
                    tags: vec!["#billing".into(), "Billing".into(), "api".into()],
                },
                None,
            )
            .expect("create project");
        assert_eq!(created.id, "billing-api");
        assert_eq!(created.name, "Billing API");
        assert_eq!(created.tags, vec!["billing", "api"]);

        // Reject case-insensitive duplicate ID on create
        let dup = cfg.upsert_project(
            ProjectInfo {
                id: "BILLING-API".into(),
                name: "Duplicate".into(),
                description: String::new(),
                env: EnvironmentLevel::Dev,
                tags: vec![],
            },
            None,
        );
        assert!(dup.is_err());

        // Edit preserves original ID and updates fields
        let updated = cfg
            .upsert_project(
                ProjectInfo {
                    id: "ignored-new-id".into(),
                    name: "计费中心".into(),
                    description: "统一计费与对账".into(),
                    env: EnvironmentLevel::Prod,
                    tags: vec!["prod".into()],
                },
                Some("BILLING-API"),
            )
            .expect("edit project");
        assert_eq!(updated.id, "billing-api");
        assert_eq!(updated.display_name(), "计费中心");
        assert_eq!(updated.env, EnvironmentLevel::Prod);

        // Deleting `trade-core` clears dangling references in presets and window layout
        assert!(cfg.presets.iter().any(|p| p.active_project_id.as_deref() == Some("trade-core")));
        let removed = cfg.delete_project("TRADE-CORE").expect("delete trade-core");
        assert_eq!(removed.id, "trade-core");
        assert!(cfg.find_project("trade-core").is_none());
        assert!(cfg.presets.iter().all(|p| p.active_project_id.as_deref() != Some("trade-core")));
        assert_eq!(cfg.window_layout.active_project_id, None);

        // Save and reload preserves projects + active_project_id
        cfg.window_layout.active_project_id = Some("billing-api".into());
        let dir = std::env::temp_dir().join(format!(
            "atelier-proj-cfg-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let path = dir.join("config.json");
        cfg.save(&path).expect("save config");
        let reloaded = HostConfig::load_or_default(&path);
        assert_eq!(
            reloaded.window_layout.active_project_id.as_deref(),
            Some("billing-api")
        );
        assert_eq!(
            reloaded.find_project("billing-api").unwrap().display_name(),
            "计费中心"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn project_matching_is_case_insensitive_and_optional() {
        assert!(project_matches(None, None));
        assert!(project_matches(Some("trade-core"), None));
        assert!(project_matches(Some("trade-core"), Some("")));
        assert!(project_matches(Some("trade-core"), Some("TRADE-CORE")));
        assert!(!project_matches(None, Some("trade-core")));
        assert!(!project_matches(Some("   "), Some("trade-core")));
        assert!(!project_matches(Some("atelier"), Some("trade-core")));
    }
}
