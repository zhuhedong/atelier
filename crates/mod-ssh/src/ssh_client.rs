use crate::assets::{GatewayProfile, HostAsset};
use crate::bastion::render_username_template;
use anyhow::{Context, Result, bail};
use base64::Engine as _;
use russh::client::{self, Handle};
use russh::keys::{
    HashAlg, PrivateKeyWithHashAlg, PublicKey, PublicKeyOrCertificate, decode_secret_key,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::HashMap;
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

/// TOFU (Trust On First Use) client handler for `russh`.
pub struct AtelierSshHandler {
    pub host_port: String,
    pub expected_fingerprint: Option<String>,
    pub observed_fingerprint: Arc<Mutex<Option<String>>>,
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
        if let Some(expected) = &self.expected_fingerprint
            && expected != &fp
        {
            bail!(
                "SSH host key mismatch for {}! expected {}, got {}",
                self.host_port,
                expected,
                fp
            );
        }
        Ok(true)
    }
}

pub enum SshAuthSecret {
    Password(Zeroizing<String>),
    PrivateKey {
        pem: Zeroizing<String>,
        passphrase: Option<Zeroizing<String>>,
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
        };
        let cfg = build_russh_config(legacy);
        let mut handle = client::connect(cfg, (target_host.as_str(), target_port), handler)
            .await
            .with_context(|| format!("SSH TCP/handshake connect to {host_port}"))?;

        let auth_res = match auth {
            SshAuthSecret::Password(pw) => handle.authenticate_password(&username, pw.as_str()).await?,
            SshAuthSecret::PrivateKey { pem, passphrase } => {
                let key = decode_secret_key(
                    pem.as_str(),
                    passphrase.as_ref().map(|p| p.as_str()),
                )
                .context("decode SSH private key")?;
                let hash_alg = handle.best_supported_rsa_hash().await?.flatten();
                let key_with_alg =
                    PrivateKeyWithHashAlg::new(Arc::new(key), hash_alg.or(Some(HashAlg::Sha256)));
                handle.authenticate_publickey(&username, key_with_alg).await?
            }
        };
        if !auth_res.success() {
            bail!("SSH authentication rejected for {username}@{host_port}");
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
