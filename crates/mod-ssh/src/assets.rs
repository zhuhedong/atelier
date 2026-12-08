use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::path::Path;
use url::Url;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMethod {
    VaultPassword,
    VaultKey,
    SshAgent,
    KeyboardInteractive,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthProfile {
    pub id: String,
    pub name: String,
    pub username: String,
    pub method: AuthMethod,
    pub secret_id: Option<String>,
    pub totp_secret_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GatewayKind {
    StandardJump,
    Bastion4a,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExpectStep {
    pub expect: String,
    pub send: String,
    #[serde(default = "default_expect_timeout")]
    pub timeout_ms: u64,
    #[serde(default)]
    pub mask_log: bool,
}

fn default_expect_timeout() -> u64 {
    12_000
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayProfile {
    pub id: String,
    pub name: String,
    pub kind: GatewayKind,
    pub hostname: String,
    #[serde(default = "default_ssh_port")]
    pub port: u16,
    pub sftp_port: Option<u16>,
    #[serde(default = "default_username_tpl")]
    pub username_template: String,
    pub auth_profile_id: Option<String>,
    #[serde(default)]
    pub legacy_algorithms: bool,
    #[serde(default = "default_true")]
    pub disable_monitor_probe: bool,
    #[serde(default)]
    pub expect_steps: Vec<ExpectStep>,
}

fn default_ssh_port() -> u16 {
    22
}

fn default_username_tpl() -> String {
    "{{portal_user}}".to_string()
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostAsset {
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
    #[serde(default = "default_ssh_port")]
    pub port: u16,
    #[serde(default = "default_user")]
    pub username: String,
    pub auth_profile_id: Option<String>,
    pub gateway_id: Option<String>,
    pub target_ip: Option<String>,
    pub target_account: Option<String>,
    pub highlight_set: Option<String>,
    #[serde(default = "default_true")]
    pub auto_log: bool,
    #[serde(default)]
    pub enable_monitor: bool,
    #[serde(default)]
    pub identity_file: Option<String>,
    /// Per-host privacy guard: blocks sending terminal excerpts from this host to remote AI.
    #[serde(default)]
    pub ai_exclude: bool,
    /// OpenSSH `ProxyJump` target imported from `~/.ssh/config` (kept separate from 4A `gateway_id`).
    #[serde(default)]
    pub proxy_jump: Option<String>,
}

fn default_group() -> String {
    "default".to_string()
}

fn default_env() -> String {
    "dev".to_string()
}

fn default_user() -> String {
    "root".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortalProviderConfig {
    pub id: String,
    pub name: String,
    pub endpoint_url: String,
    pub auth_header_secret_id: Option<String>,
    pub local_script_cmd: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SshAssetStore {
    #[serde(default)]
    pub auth_profiles: Vec<AuthProfile>,
    #[serde(default)]
    pub gateways: Vec<GatewayProfile>,
    #[serde(default)]
    pub hosts: Vec<HostAsset>,
    #[serde(default)]
    pub portal_providers: Vec<PortalProviderConfig>,
}

impl SshAssetStore {
    pub fn load_or_starter(path: &Path) -> Result<Self> {
        if path.exists() {
            let text = std::fs::read_to_string(path)
                .with_context(|| format!("read ssh assets from {}", path.display()))?;
            let store: Self = toml::from_str(&text)
                .with_context(|| format!("parse ssh assets TOML {}", path.display()))?;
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

    pub fn find_gateway(&self, id: &str) -> Option<&GatewayProfile> {
        self.gateways.iter().find(|g| g.id == id)
    }

    pub fn find_auth(&self, id: &str) -> Option<&AuthProfile> {
        self.auth_profiles.iter().find(|a| a.id == id)
    }

    pub fn starter_assets() -> Self {
        Self {
            auth_profiles: vec![
                AuthProfile {
                    id: "auth_4a_portal".into(),
                    name: "企业 4A UGate 账号".into(),
                    username: "ops_zhang".into(),
                    method: AuthMethod::VaultPassword,
                    secret_id: Some("sec_4a_static_pass".into()),
                    totp_secret_id: Some("sec_4a_totp".into()),
                },
                AuthProfile {
                    id: "auth_dev_key".into(),
                    name: "研发测试机私钥 (SSH Agent)".into(),
                    username: "ubuntu".into(),
                    method: AuthMethod::SshAgent,
                    secret_id: None,
                    totp_secret_id: None,
                },
            ],
            gateways: vec![GatewayProfile {
                id: "gw_ugate_prod".into(),
                name: "生产 4A UGate Portal".into(),
                kind: GatewayKind::Bastion4a,
                hostname: "ugate.corp.internal".into(),
                port: 2222,
                sftp_port: Some(2223),
                username_template: "{{portal_user}}".into(),
                auth_profile_id: Some("auth_4a_portal".into()),
                legacy_algorithms: true,
                disable_monitor_probe: true,
                expect_steps: vec![
                    ExpectStep {
                        expect: "(OTP|动态口令|Verification):".into(),
                        send: "{{totp:sec_4a_totp}}\r".into(),
                        timeout_ms: 15_000,
                        mask_log: true,
                    },
                    ExpectStep {
                        expect: "(Opt>|请输入资产IP|>>)".into(),
                        send: "{{target_ip}}\r".into(),
                        timeout_ms: 10_000,
                        mask_log: false,
                    },
                    ExpectStep {
                        expect: "(Account|账号):".into(),
                        send: "{{target_account}}\r".into(),
                        timeout_ms: 10_000,
                        mask_log: false,
                    },
                ],
            }],
            hosts: vec![
                HostAsset {
                    id: "host_prod_web_01".into(),
                    name: "prod-web-01 (4A 虚拟主机)".into(),
                    group: "production/ugate-hz".into(),
                    env: "prod".into(),
                    project_id: Some("trade-core".into()),
                    tags: vec!["prod-web".into(), "nginx".into(), "4a".into()],
                    hostname: "10.20.30.41".into(),
                    port: 22,
                    username: "appuser".into(),
                    auth_profile_id: Some("auth_4a_portal".into()),
                    gateway_id: Some("gw_ugate_prod".into()),
                    target_ip: Some("10.20.30.41".into()),
                    target_account: Some("appuser".into()),
                    highlight_set: Some("nginx-ops".into()),
                    auto_log: true,
                    enable_monitor: false,
                    identity_file: None,
                    ai_exclude: false,
                    proxy_jump: None,
                },
                HostAsset {
                    id: "host_prod_web_02".into(),
                    name: "prod-web-02 (4A 虚拟主机)".into(),
                    group: "production/ugate-hz".into(),
                    env: "prod".into(),
                    project_id: Some("trade-core".into()),
                    tags: vec!["prod-web".into(), "nginx".into(), "4a".into()],
                    hostname: "10.20.30.42".into(),
                    port: 22,
                    username: "appuser".into(),
                    auth_profile_id: Some("auth_4a_portal".into()),
                    gateway_id: Some("gw_ugate_prod".into()),
                    target_ip: Some("10.20.30.42".into()),
                    target_account: Some("appuser".into()),
                    highlight_set: Some("nginx-ops".into()),
                    auto_log: true,
                    enable_monitor: false,
                    identity_file: None,
                    ai_exclude: false,
                    proxy_jump: None,
                },
                HostAsset {
                    id: "host_dev_k8s_01".into(),
                    name: "dev-k8s-worker-01".into(),
                    group: "dev/k8s".into(),
                    env: "dev".into(),
                    project_id: Some("atelier".into()),
                    tags: vec!["k8s".into(), "docker".into()],
                    hostname: "192.168.50.10".into(),
                    port: 22,
                    username: "ubuntu".into(),
                    auth_profile_id: Some("auth_dev_key".into()),
                    gateway_id: None,
                    target_ip: None,
                    target_account: None,
                    highlight_set: Some("linux-sys".into()),
                    auto_log: true,
                    enable_monitor: true,
                    identity_file: None,
                    ai_exclude: false,
                    proxy_jump: None,
                },
            ],
            portal_providers: vec![],
        }
    }
}

/// Read-only parser for OpenSSH `~/.ssh/config`.
pub fn parse_ssh_config(content: &str) -> Vec<HostAsset> {
    let mut hosts = Vec::new();
    let mut current_aliases: Vec<String> = Vec::new();
    let mut hostname: Option<String> = None;
    let mut user: Option<String> = None;
    let mut port: u16 = 22;
    let mut identity_file: Option<String> = None;
    let mut proxy_jump: Option<String> = None;

    let flush = |aliases: &mut Vec<String>,
                 hostname: &mut Option<String>,
                 user: &mut Option<String>,
                 port: &mut u16,
                 identity_file: &mut Option<String>,
                 proxy_jump: &mut Option<String>,
                 out: &mut Vec<HostAsset>| {
        for alias in aliases.drain(..) {
            if alias.contains('*') || alias.contains('?') || alias.starts_with('!') {
                continue;
            }
            let resolved_host = hostname.clone().unwrap_or_else(|| alias.clone());
            let mut tags = vec!["ssh-config".to_string()];
            if let Some(pj) = proxy_jump.as_ref() {
                tags.push(format!("jump:{pj}"));
            }
            let env = if alias.contains("prod") {
                "prod"
            } else if alias.contains("stage") || alias.contains("uat") {
                "staging"
            } else {
                "dev"
            };
            out.push(HostAsset {
                id: format!("sshcfg_{}", alias.replace(['.', '/', ' '], "_")),
                name: alias.clone(),
                group: "imported/ssh-config".into(),
                env: env.into(),
                project_id: None,
                tags,
                hostname: resolved_host,
                port: *port,
                username: user.clone().unwrap_or_else(|| "root".into()),
                auth_profile_id: None,
                gateway_id: None,
                target_ip: None,
                target_account: None,
                highlight_set: Some("linux-sys".into()),
                auto_log: true,
                enable_monitor: true,
                identity_file: identity_file.clone(),
                ai_exclude: env == "prod",
                proxy_jump: proxy_jump.clone(),
            });
        }
        *hostname = None;
        *user = None;
        *port = 22;
        *identity_file = None;
        *proxy_jump = None;
    };

    for raw in content.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.splitn(2, |c: char| c.is_whitespace() || c == '=');
        let key = parts.next().unwrap_or("").trim().to_ascii_lowercase();
        let val = parts.next().unwrap_or("").trim().trim_start_matches('=').trim();
        if val.is_empty() {
            continue;
        }
        match key.as_str() {
            "host" => {
                flush(
                    &mut current_aliases,
                    &mut hostname,
                    &mut user,
                    &mut port,
                    &mut identity_file,
                    &mut proxy_jump,
                    &mut hosts,
                );
                current_aliases = val.split_whitespace().map(|s| s.to_string()).collect();
            }
            "hostname" => hostname = Some(val.to_string()),
            "user" => user = Some(val.to_string()),
            "port" => {
                if let Ok(p) = val.parse::<u16>() {
                    port = p;
                }
            }
            "identityfile" => identity_file = Some(val.to_string()),
            "proxyjump" => proxy_jump = Some(val.to_string()),
            _ => {}
        }
    }
    flush(
        &mut current_aliases,
        &mut hostname,
        &mut user,
        &mut port,
        &mut identity_file,
        &mut proxy_jump,
        &mut hosts,
    );
    hosts
}

/// Mode 1: Parse 4A / UGate Web Portal launch URI (`ssh://`, `ugate://`, `xshell://`) or CLI `-url` arg.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortalLaunchTarget {
    pub scheme: String,
    pub hostname: String,
    pub port: u16,
    pub username: Option<String>,
    pub ephemeral_token: Option<String>,
}

pub fn parse_portal_launch_uri(raw: &str) -> Result<PortalLaunchTarget> {
    let trimmed = raw
        .trim()
        .strip_prefix("-url")
        .map(str::trim)
        .unwrap_or(raw.trim())
        .trim_matches('"');
    if trimmed.is_empty() {
        bail!("请输入有效的连接地址（支持 ssh://、ugate://、xshell://、sftp://）");
    }
    // Never include the raw URI in error messages because it may contain plaintext passwords/tokens.
    let parsed = Url::parse(trimmed)
        .map_err(|_| anyhow::anyhow!("连接地址格式无效，请检查协议头、主机名与端口（凭据内容已自动隐藏）"))?;
    let scheme = parsed.scheme().to_ascii_lowercase();
    if !matches!(scheme.as_str(), "ssh" | "ugate" | "xshell" | "sftp") {
        bail!("不支持的连接协议：{scheme}（仅支持 ssh / ugate / xshell / sftp）");
    }
    let hostname = parsed
        .host_str()
        .filter(|h| !h.trim().is_empty())
        .context("连接地址缺少主机名")?
        .to_string();
    let port = parsed.port().unwrap_or(22);
    if port == 0 {
        bail!("连接端口无效（不能为 0）");
    }
    let username = if parsed.username().is_empty() {
        None
    } else {
        Some(parsed.username().to_string())
    };
    let ephemeral_token = parsed.password().map(|s| s.to_string()).or_else(|| {
        parsed
            .query_pairs()
            .find(|(k, _)| k == "token" || k == "otp")
            .map(|(_, v)| v.to_string())
    });
    Ok(PortalLaunchTarget {
        scheme,
        hostname,
        port,
        username,
        ephemeral_token,
    })
}
