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
    /// Determines whether `host` should bypass the configured proxy based on `no_proxy_rules`.
    pub fn should_bypass_proxy(&self, host: &str) -> bool {
        let h = host.trim().to_lowercase();
        if h.is_empty() {
            return true;
        }
        for rule in &self.no_proxy_rules {
            let r = rule.trim().to_lowercase();
            if r.is_empty() {
                continue;
            }
            if let Some(suffix) = r.strip_prefix("*.") {
                if h == suffix || h.ends_with(&format!(".{suffix}")) {
                    return true;
                }
            } else if r.ends_with('.') {
                if h.starts_with(&r) {
                    return true;
                }
            } else if h == r {
                return true;
            }
        }
        false
    }

    pub fn to_ai_client_config(&self) -> NetworkClientConfig {
        NetworkClientConfig {
            proxy_url: self.proxy_url.clone(),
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
}

/// Persisted Host Configuration (`config.json` — strictly zero plaintext secrets).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostConfig {
    pub dark_mode: bool,
    pub vault_idle_lock_mins: u64,
    pub active_preset_id: String,
    pub presets: Vec<WorkspacePreset>,
    pub projects: Vec<ProjectInfo>,
    pub ai_providers: Vec<AiProviderProfile>,
    pub network: NetworkProfile,
    pub modman: ModManConfig,
}

impl Default for HostConfig {
    fn default() -> Self {
        Self {
            dark_mode: true,
            vault_idle_lock_mins: 15,
            active_preset_id: "preset-dev".into(),
            presets: vec![
                WorkspacePreset {
                    id: "preset-dev".into(),
                    name: "日常研发".into(),
                    active_section: "launcher".into(),
                    active_project_id: None,
                },
                WorkspacePreset {
                    id: "preset-oncall".into(),
                    name: "生产值班".into(),
                    active_section: "launcher".into(),
                    active_project_id: Some("trade-core".into()),
                },
                WorkspacePreset {
                    id: "preset-reading".into(),
                    name: "沉浸阅读".into(),
                    active_section: "knowledge".into(),
                    active_project_id: None,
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
}
