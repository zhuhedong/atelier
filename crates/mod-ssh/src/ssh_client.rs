use crate::assets::{GatewayProfile, HostAsset};
use crate::bastion::render_username_template;
use anyhow::{Context, Result, bail};
use base64::Engine as _;
use russh::client::{self, Handle, KeyboardInteractiveAuthResponse};
use russh::keys::agent::client::AgentClient;
use russh::keys::{
    HashAlg, PrivateKeyWithHashAlg, PublicKey, PublicKeyOrCertificate, decode_secret_key,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::copy_bidirectional;
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use zeroize::Zeroizing;

/// Compute OpenSSH-style `SHA256:...` host key fingerprint for TOFU verification.
pub fn public_key_fingerprint_sha256(key: &PublicKey) -> String {
    let raw = key.to_bytes().unwrap_or_default();
    let digest = Sha256::digest(&raw);
    format!(
        "SHA256:{}",
        base64::engine::general_purpose::STANDARD_NO_PAD.encode(digest)
    )
}

/// Build `russh::client::Config` honoring the per-gateway `legacy_algorithms` toggle for 4A bastions.
pub fn build_russh_config(legacy_algorithms: bool) -> Arc<client::Config> {
    let mut cfg = client::Config {
        inactivity_timeout: Some(Duration::from_secs(300)),
        keepalive_interval: Some(Duration::from_secs(20)),
        keepalive_max: 3,
        ..Default::default()
    };
    if legacy_algorithms {
        let mut preferred = russh::Preferred::DEFAULT;
        preferred.kex = Cow::Owned(vec![
            russh::kex::CURVE25519,
            russh::kex::DH_G14_SHA256,
            russh::kex::DH_G14_SHA1,
            russh::kex::DH_G1_SHA1,
        ]);
        preferred.cipher = Cow::Owned(vec![
            russh::cipher::CHACHA20_POLY1305,
            russh::cipher::AES_256_GCM,
            russh::cipher::AES_256_CTR,
            russh::cipher::AES_128_CTR,
            russh::cipher::AES_256_CBC,
            russh::cipher::AES_128_CBC,
        ]);
        cfg.preferred = preferred;
    }
    Arc::new(cfg)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KnownHostEntry {
    pub host_port: String,
    pub fingerprint_sha256: String,
}

/// Persisted TOFU known-hosts store (`ssh_known_hosts.toml`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct KnownHostsStore {
    #[serde(default)]
    pub entries: Vec<KnownHostEntry>,
}

impl KnownHostsStore {
    pub fn load(path: &Path) -> Self {
        if !path.exists() {
            return Self::default();
        }
        std::fs::read_to_string(path)
            .ok()
            .and_then(|s| toml::from_str(&s).ok())
            .unwrap_or_default()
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

    pub fn fingerprint_for(&self, host_port: &str) -> Option<&str> {
        self.entries
            .iter()
            .find(|e| e.host_port == host_port)
            .map(|e| e.fingerprint_sha256.as_str())
    }

    pub fn trust(&mut self, host_port: impl Into<String>, fingerprint_sha256: impl Into<String>) {
        let hp = host_port.into();
        let fp = fingerprint_sha256.into();
        if let Some(existing) = self.entries.iter_mut().find(|e| e.host_port == hp) {
            existing.fingerprint_sha256 = fp;
        } else {
            self.entries.push(KnownHostEntry {
                host_port: hp,
                fingerprint_sha256: fp,
            });
        }
    }
}

/// Host key verification policy for `AtelierSshHandler`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostKeyPolicy {
    /// Accept unknown host keys on first connect (when `expected_fingerprint` is `None`), reject mismatch.
    TrustOnFirstUse,
    /// Reject any unknown host key (returning the observed fingerprint for explicit user confirmation).
    RequireKnownOrConfirm,
}

/// TOFU (Trust On First Use) client handler for `russh`.
pub struct AtelierSshHandler {
    pub host_port: String,
    pub expected_fingerprint: Option<String>,
    pub observed_fingerprint: Arc<Mutex<Option<String>>>,
    pub policy: HostKeyPolicy,
}

impl client::Handler for AtelierSshHandler {
    type Error = anyhow::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> std::result::Result<bool, Self::Error> {
        let pk = server_public_key.public_key();
        let fp = public_key_fingerprint_sha256(&pk);
        *self.observed_fingerprint.lock().await = Some(fp.clone());
        match &self.expected_fingerprint {
            Some(expected) if expected != &fp => bail!(
                "HOST_KEY_MISMATCH|{}|{}|{}",
                self.host_port,
                expected,
                fp
            ),
            None if self.policy == HostKeyPolicy::RequireKnownOrConfirm => bail!(
                "HOST_KEY_UNKNOWN|{}|{}",
                self.host_port,
                fp
            ),
            _ => Ok(true),
        }
    }
}

pub enum SshAuthSecret {
    Password(Zeroizing<String>),
    PrivateKey {
        pem: Zeroizing<String>,
        passphrase: Option<Zeroizing<String>>,
    },
    /// Authenticate via local SSH Agent (`SSH_AUTH_SOCK` on Unix, OpenSSH Named Pipe / Pageant on Windows).
    SshAgent,
    /// Authenticate via SSH `keyboard-interactive` (falls back to password when server prompts for it).
    KeyboardInteractive {
        password: Option<Zeroizing<String>>,
    },
}

/// Live multiplexed `russh` session supporting shell channels, exec probes, SFTP, and TCP tunnels.
pub struct LiveSshSession {
    pub host_port: String,
    pub observed_fingerprint: Option<String>,
    handle: Arc<Handle<AtelierSshHandler>>,
}

impl LiveSshSession {
    pub async fn connect_host(
        host: &HostAsset,
        gateway: Option<&GatewayProfile>,
        auth: SshAuthSecret,
        expected_fingerprint: Option<String>,
    ) -> Result<Self> {
        Self::connect_host_with_policy(
            host,
            gateway,
            auth,
            expected_fingerprint,
            HostKeyPolicy::TrustOnFirstUse,
        )
        .await
    }

    pub async fn connect_host_with_policy(
        host: &HostAsset,
        gateway: Option<&GatewayProfile>,
        auth: SshAuthSecret,
        expected_fingerprint: Option<String>,
        policy: HostKeyPolicy,
    ) -> Result<Self> {
        // Refuse silent ProxyJump bypass if host specifies OpenSSH ProxyJump without a configured gateway.
        if gateway.is_none()
            && let Some(pj) = host.proxy_jump.as_deref().filter(|s| !s.trim().is_empty())
        {
            bail!(
                "该主机配置了跳板机（ProxyJump: {pj}），尚未绑定网关；请编辑主机关联对应网关后再连接，避免绕过跳板机直连"
            );
        }

        let (target_host, target_port, username, legacy) = if let Some(gw) = gateway {
            let rendered_user = render_username_template(
                &gw.username_template,
                &host.username,
                host.target_account.as_deref().unwrap_or(&host.username),
                host.target_ip.as_deref().unwrap_or(&host.hostname),
            );
            (
                gw.hostname.clone(),
                gw.port,
                rendered_user,
                gw.legacy_algorithms,
            )
        } else {
            (host.hostname.clone(), host.port, host.username.clone(), false)
        };

        let host_port = format!("{target_host}:{target_port}");
        let observed = Arc::new(Mutex::new(None));
        let handler = AtelierSshHandler {
            host_port: host_port.clone(),
            expected_fingerprint,
            observed_fingerprint: observed.clone(),
            policy,
        };
        let cfg = build_russh_config(legacy);
        let mut handle = client::connect(cfg, (target_host.as_str(), target_port), handler)
            .await
            .map_err(|e| {
                let chain = format!("{e:#}");
                if chain.contains("HOST_KEY_UNKNOWN|") || chain.contains("HOST_KEY_MISMATCH|") {
                    e
                } else {
                    e.context(format!("SSH TCP/handshake connect to {host_port}"))
                }
            })?;

        let authed = authenticate_handle(&mut handle, &username, auth).await?;
        if !authed {
            bail!("SSH 认证被拒绝：{username}@{host_port}");
        }
        let fp = observed.lock().await.clone();
        Ok(Self {
            host_port,
            observed_fingerprint: fp,
            handle: Arc::new(handle),
        })
    }

    pub fn handle(&self) -> Arc<Handle<AtelierSshHandler>> {
        self.handle.clone()
    }
}

async fn authenticate_handle(
    handle: &mut Handle<AtelierSshHandler>,
    username: &str,
    auth: SshAuthSecret,
) -> Result<bool> {
    match auth {
        SshAuthSecret::Password(pw) => {
            let res = handle.authenticate_password(username, pw.as_str()).await?;
            if res.success() {
                return Ok(true);
            }
            // Some servers (e.g. PAM-only SSH / 4A) accept passwords only via keyboard-interactive.
            authenticate_kbd_interactive(handle, username, Some(pw)).await
        }
        SshAuthSecret::PrivateKey { pem, passphrase } => {
            let key = decode_secret_key(
                pem.as_str(),
                passphrase.as_ref().map(|p| p.as_str()),
            )
            .context("解析 SSH 私钥失败（如私钥有口令保护，请提供私钥口令）")?;
            let hash_alg = handle.best_supported_rsa_hash().await?.flatten();
            let key_with_alg =
                PrivateKeyWithHashAlg::new(Arc::new(key), hash_alg.or(Some(HashAlg::Sha256)));
            Ok(handle.authenticate_publickey(username, key_with_alg).await?.success())
        }
        SshAuthSecret::SshAgent => authenticate_via_agent(handle, username).await,
        SshAuthSecret::KeyboardInteractive { password } => {
            authenticate_kbd_interactive(handle, username, password).await
        }
    }
}

async fn authenticate_kbd_interactive(
    handle: &mut Handle<AtelierSshHandler>,
    username: &str,
    password: Option<Zeroizing<String>>,
) -> Result<bool> {
    let mut resp = handle
        .authenticate_keyboard_interactive_start(username, None)
        .await?;
    for _ in 0..6 {
        match resp {
            KeyboardInteractiveAuthResponse::Success => return Ok(true),
            KeyboardInteractiveAuthResponse::Failure { .. } => return Ok(false),
            KeyboardInteractiveAuthResponse::InfoRequest { prompts, .. } => {
                let answers: Vec<String> = prompts
                    .iter()
                    .map(|_| {
                        password
                            .as_ref()
                            .map(|p| p.as_str().to_string())
                            .unwrap_or_default()
                    })
                    .collect();
                resp = handle
                    .authenticate_keyboard_interactive_respond(answers)
                    .await?;
            }
        }
    }
    Ok(false)
}

#[cfg(unix)]
async fn authenticate_via_agent(
    handle: &mut Handle<AtelierSshHandler>,
    username: &str,
) -> Result<bool> {
    let mut agent = AgentClient::connect_env().await.map_err(|e| {
        anyhow::anyhow!("连接本机 SSH Agent 失败（请确认 SSH_AUTH_SOCK 已启动并加载密钥）：{e}")
    })?;
    let identities = agent
        .request_identities()
        .await
        .context("从本机 SSH Agent 获取密钥列表失败")?;
    if identities.is_empty() {
        bail!("本机 SSH Agent 中尚未添加任何私钥（可先执行 ssh-add）");
    }
    let hash_alg = handle.best_supported_rsa_hash().await?.flatten();
    for id in identities {
        let pk: PublicKey = match id {
            russh::keys::agent::AgentIdentity::PublicKey { key, .. } => key,
            russh::keys::agent::AgentIdentity::Certificate { certificate, .. } => {
                certificate.public_key().clone().into()
            }
        };
        if let Ok(res) = handle
            .authenticate_publickey_with(username, pk, hash_alg, &mut agent)
            .await
            && res.success()
        {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(windows)]
async fn authenticate_via_agent(
    handle: &mut Handle<AtelierSshHandler>,
    username: &str,
) -> Result<bool> {
    let mut agent = AgentClient::connect_named_pipe(r"\\.\pipe\openssh-ssh-agent")
        .await
        .map_err(|e| {
            anyhow::anyhow!("连接 Windows OpenSSH Agent 失败（请确认 ssh-agent 服务已启动）：{e}")
        })?;
    let identities = agent
        .request_identities()
        .await
        .context("从 Windows SSH Agent 获取密钥列表失败")?;
    if identities.is_empty() {
        bail!("本机 SSH Agent 中尚未添加任何私钥（可先执行 ssh-add）");
    }
    let hash_alg = handle.best_supported_rsa_hash().await?.flatten();
    for id in identities {
        let pk: PublicKey = match id {
            russh::keys::agent::AgentIdentity::PublicKey { key, .. } => key,
            russh::keys::agent::AgentIdentity::Certificate { certificate, .. } => {
                certificate.public_key().clone().into()
            }
        };
        if let Ok(res) = handle
            .authenticate_publickey_with(username, pk, hash_alg, &mut agent)
            .await
            && res.success()
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Cross-module SSH tunnel broker (`SshOpenTunnel` / `SshCloseTunnel`) for `mod-db` and `mod-rdp`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActiveTunnelInfo {
    pub tunnel_id: String,
    pub requester_module: String,
    pub local_bind: String,
    pub remote_host: String,
    pub remote_port: u16,
}

struct ManagedTunnel {
    info: ActiveTunnelInfo,
    abort_handle: tokio::task::AbortHandle,
}

#[derive(Default)]
pub struct TunnelBroker {
    tunnels: Mutex<HashMap<String, ManagedTunnel>>,
}

impl TunnelBroker {
    pub async fn open_tunnel(
        &self,
        requester_module: impl Into<String>,
        ssh_handle: Arc<Handle<AtelierSshHandler>>,
        remote_host: String,
        remote_port: u16,
    ) -> Result<ActiveTunnelInfo> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .context("bind ephemeral local tunnel port")?;
        let local_addr = listener.local_addr()?;
        let tunnel_id = uuid::Uuid::new_v4().to_string();
        let info = ActiveTunnelInfo {
            tunnel_id: tunnel_id.clone(),
            requester_module: requester_module.into(),
            local_bind: local_addr.to_string(),
            remote_host: remote_host.clone(),
            remote_port,
        };

        let task = tokio::spawn(async move {
            loop {
                let Ok((mut inbound, peer)) = listener.accept().await else {
                    break;
                };
                let handle = ssh_handle.clone();
                let rhost = remote_host.clone();
                tokio::spawn(async move {
                    if let Ok(channel) = handle
                        .channel_open_direct_tcpip(
                            rhost,
                            remote_port as u32,
                            peer.ip().to_string(),
                            peer.port() as u32,
                        )
                        .await
                    {
                        let mut stream = channel.into_stream();
                        let _ = copy_bidirectional(&mut inbound, &mut stream).await;
                    }
                });
            }
        });

        let mut map = self.tunnels.lock().await;
        map.insert(
            tunnel_id,
            ManagedTunnel {
                info: info.clone(),
                abort_handle: task.abort_handle(),
            },
        );
        Ok(info)
    }

    pub async fn close_tunnel(&self, tunnel_id: &str) -> bool {
        let mut map = self.tunnels.lock().await;
        if let Some(t) = map.remove(tunnel_id) {
            t.abort_handle.abort();
            return true;
        }
        false
    }

    /// Automatically reclaim all tunnels owned by a crashed or closed requester module (`mod-db` / `mod-rdp`).
    pub async fn reclaim_for_module(&self, requester_module: &str) -> usize {
        let mut map = self.tunnels.lock().await;
        let ids: Vec<String> = map
            .iter()
            .filter(|(_, m)| m.info.requester_module == requester_module)
            .map(|(k, _)| k.clone())
            .collect();
        for id in &ids {
            if let Some(m) = map.remove(id) {
                m.abort_handle.abort();
            }
        }
        ids.len()
    }

    pub async fn list_tunnels(&self) -> Vec<ActiveTunnelInfo> {
        self.tunnels
            .lock()
            .await
            .values()
            .map(|m| m.info.clone())
            .collect()
    }
}
