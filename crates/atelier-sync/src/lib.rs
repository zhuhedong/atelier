//! RFC-06: `atelier-sync` — Zero-server End-to-End Encrypted Configuration & Vault Sync
//! (macOS <-> Windows) plus One-Click Full Encrypted Disaster-Recovery Backup.
//!
//! All structured workbench configs (HostConfig, Projects/Env taxonomy, SSH/4A gateways,
//! DB connections, RDP assets, and already-encrypted `vault.enc`) are compressed with zstd
//! and encrypted with Argon2id + ChaCha20-Poly1305 before leaving the local machine.

use argon2::{Algorithm, Argon2, Params, Version};
use atelier_ai::NetworkClientConfig;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use chrono::{DateTime, Utc};
use rand::RngCore;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;
use thiserror::Error;
use zeroize::Zeroize;

const SYNC_ENVELOPE_VERSION: u32 = 1;
const SNAPSHOT_FILENAME: &str = "atelier-state.atelier-sync";

#[derive(Debug, Error)]
pub enum SyncError {
    #[error("invalid sync passphrase or corrupted sync archive")]
    InvalidPassphraseOrCorrupted,
    #[error("sync snapshot not found at target")]
    RemoteNotFound,
    #[error("HTTP/WebDAV error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("WebDAV returned HTTP {status}: {body}")]
    WebDavStatus { status: u16, body: String },
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("git sync command failed: {0}")]
    GitFailed(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "backend", rename_all = "snake_case")]
pub enum SyncBackendConfig {
    /// Syncs encrypted archive into a folder synced by iCloud / OneDrive / Syncthing / Dropbox.
    LocalFolder { dir: PathBuf },
    /// Syncs encrypted archive to a private WebDAV endpoint (e.g. Nextcloud, Jianguoyun).
    WebDav {
        url: String,
        username: String,
        password_secret_id: String,
    },
    /// Syncs encrypted archive in a user-managed private Git repository directory.
    GitRepo { repo_dir: PathBuf, branch: String },
}

/// Logical workbench state snapshot captured before E2E encryption.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncSnapshot {
    pub schema_version: u32,
    pub device_id: String,
    pub device_os: String,
    pub updated_at: DateTime<Utc>,
    /// Keyed file blobs (e.g. `"config.json"`, `"vault.enc"`, `"ssh/hosts.toml"`, `"db/conns.json"`, `"rdp/hosts.toml"`).
    pub files: BTreeMap<String, Vec<u8>>,
}

impl SyncSnapshot {
    pub fn collect_from_data_dir(data_dir: &Path, device_id: impl Into<String>) -> std::io::Result<Self> {
        let mut files = BTreeMap::new();
        let candidates = [
            "config.json",
            "vault.enc",
            "ssh/hosts.toml",
            "db/connections.json",
            "rdp/hosts.toml",
            "knowledge/spaces.json",
        ];
        for rel in candidates {
            let full = data_dir.join(rel);
            if full.is_file() {
                files.insert(rel.to_owned(), std::fs::read(full)?);
            }
        }
        Ok(Self {
            schema_version: 1,
            device_id: device_id.into(),
            device_os: std::env::consts::OS.to_owned(),
            updated_at: Utc::now(),
            files,
        })
    }

    /// Restores captured files into `data_dir`, backing up any overwritten local file as `.bak`.
    pub fn apply_to_data_dir(&self, data_dir: &Path) -> std::io::Result<usize> {
        let mut count = 0;
        for (rel, bytes) in &self.files {
            if rel.contains("..") || Path::new(rel).is_absolute() {
                continue;
            }
            let target = data_dir.join(rel);
            if let Some(parent) = target.parent() {
                std::fs::create_dir_all(parent)?;
            }
            if target.is_file() {
                let bak = target.with_extension("bak");
                let _ = std::fs::copy(&target, &bak);
            }
            let tmp = target.with_extension("sync.tmp");
            std::fs::write(&tmp, bytes)?;
            std::fs::rename(&tmp, &target)?;
            count += 1;
        }
        Ok(count)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SyncEnvelope {
    version: u32,
    salt_b64: String,
    nonce_b64: String,
    ciphertext_b64: String,
    sha256_ciphertext: String,
    device_id: String,
    updated_at: DateTime<Utc>,
}

/// Encrypts a [`SyncSnapshot`] with Argon2id + zstd + ChaCha20-Poly1305.
pub fn encrypt_snapshot(snapshot: &SyncSnapshot, sync_passphrase: &str) -> Result<Vec<u8>, SyncError> {
    let mut raw_json = serde_json::to_vec(snapshot)?;
    let mut compressed = zstd::stream::encode_all(raw_json.as_slice(), 3)?;
    raw_json.zeroize();

    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut salt);
    rand::thread_rng().fill_bytes(&mut nonce_bytes);

    let mut key_bytes = derive_sync_key(sync_passphrase, &salt)?;
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&key_bytes));
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), compressed.as_slice())
        .map_err(|_| SyncError::InvalidPassphraseOrCorrupted)?;
    key_bytes.zeroize();
    compressed.zeroize();

    let sha_hex = hex::encode(Sha256::digest(&ciphertext));
    let env = SyncEnvelope {
        version: SYNC_ENVELOPE_VERSION,
        salt_b64: B64.encode(salt),
        nonce_b64: B64.encode(nonce_bytes),
        ciphertext_b64: B64.encode(ciphertext),
        sha256_ciphertext: sha_hex,
        device_id: snapshot.device_id.clone(),
        updated_at: snapshot.updated_at,
    };
    Ok(serde_json::to_vec_pretty(&env)?)
}

/// Decrypts and verifies an E2E `.atelier-sync` archive.
pub fn decrypt_snapshot(bytes: &[u8], sync_passphrase: &str) -> Result<SyncSnapshot, SyncError> {
    let env: SyncEnvelope =
        serde_json::from_slice(bytes).map_err(|_| SyncError::InvalidPassphraseOrCorrupted)?;
    if env.version != SYNC_ENVELOPE_VERSION {
        return Err(SyncError::InvalidPassphraseOrCorrupted);
    }
    let salt: [u8; 16] = B64
        .decode(&env.salt_b64)
        .map_err(|_| SyncError::InvalidPassphraseOrCorrupted)?
        .try_into()
        .map_err(|_| SyncError::InvalidPassphraseOrCorrupted)?;
    let nonce_bytes: [u8; 12] = B64
        .decode(&env.nonce_b64)
        .map_err(|_| SyncError::InvalidPassphraseOrCorrupted)?
        .try_into()
        .map_err(|_| SyncError::InvalidPassphraseOrCorrupted)?;
    let ciphertext = B64
        .decode(&env.ciphertext_b64)
        .map_err(|_| SyncError::InvalidPassphraseOrCorrupted)?;

    let actual_sha = hex::encode(Sha256::digest(&ciphertext));
    if actual_sha != env.sha256_ciphertext {
        return Err(SyncError::InvalidPassphraseOrCorrupted);
    }

    let mut key_bytes = derive_sync_key(sync_passphrase, &salt)?;
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&key_bytes));
    let mut compressed = cipher
        .decrypt(Nonce::from_slice(&nonce_bytes), ciphertext.as_slice())
        .map_err(|_| SyncError::InvalidPassphraseOrCorrupted)?;
    key_bytes.zeroize();

    let mut raw_json = zstd::stream::decode_all(compressed.as_slice())
        .map_err(|_| SyncError::InvalidPassphraseOrCorrupted)?;
    compressed.zeroize();
    let snapshot: SyncSnapshot = serde_json::from_slice(&raw_json)?;
    raw_json.zeroize();
    Ok(snapshot)
}

fn derive_sync_key(passphrase: &str, salt: &[u8; 16]) -> Result<[u8; 32], SyncError> {
    let params = Params::new(16 * 1024, 2, 1, Some(32))
        .map_err(|_| SyncError::InvalidPassphraseOrCorrupted)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; 32];
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, &mut out)
        .map_err(|_| SyncError::InvalidPassphraseOrCorrupted)?;
    Ok(out)
}

/// Result of a push/pull sync operation.
#[derive(Debug, Clone)]
pub struct SyncOutcome {
    pub bytes: usize,
    pub conflict_backup: Option<PathBuf>,
    pub timestamp: DateTime<Utc>,
}

/// Pushes an E2E encrypted snapshot to a local synced folder (iCloud / OneDrive / Syncthing).
/// If an existing snapshot was modified by another device newer than `last_synced_at`, preserves
/// a timestamped conflict backup file before writing.
pub fn push_to_local_folder(
    folder: &Path,
    snapshot: &SyncSnapshot,
    sync_passphrase: &str,
    last_synced_at: Option<DateTime<Utc>>,
) -> Result<SyncOutcome, SyncError> {
    std::fs::create_dir_all(folder)?;
    let target = folder.join(SNAPSHOT_FILENAME);
    let mut conflict_backup = None;

    if target.is_file()
        && let Ok(existing_raw) = std::fs::read(&target)
        && let Ok(existing_env) = serde_json::from_slice::<SyncEnvelope>(&existing_raw)
        && existing_env.device_id != snapshot.device_id
        && last_synced_at.is_some_and(|ls| existing_env.updated_at > ls)
    {
        let conflict_path = folder.join(format!(
            "atelier-conflict-{}-{}.atelier-sync",
            existing_env.device_id,
            existing_env.updated_at.format("%Y%m%d%H%M%S")
        ));
        std::fs::copy(&target, &conflict_path)?;
        conflict_backup = Some(conflict_path);
    }

    let encrypted = encrypt_snapshot(snapshot, sync_passphrase)?;
    let tmp = target.with_extension("tmp");
    std::fs::write(&tmp, &encrypted)?;
    std::fs::rename(&tmp, &target)?;
    Ok(SyncOutcome {
        bytes: encrypted.len(),
        conflict_backup,
        timestamp: snapshot.updated_at,
    })
}

pub fn pull_from_local_folder(
    folder: &Path,
    sync_passphrase: &str,
) -> Result<SyncSnapshot, SyncError> {
    let target = folder.join(SNAPSHOT_FILENAME);
    if !target.is_file() {
        return Err(SyncError::RemoteNotFound);
    }
    let raw = std::fs::read(&target)?;
    decrypt_snapshot(&raw, sync_passphrase)
}

/// Pushes an E2E encrypted snapshot to a WebDAV endpoint.
pub async fn push_to_webdav(
    url: &str,
    username: &str,
    password: &str,
    net: &NetworkClientConfig,
    snapshot: &SyncSnapshot,
    sync_passphrase: &str,
) -> Result<SyncOutcome, SyncError> {
    let client = build_http(net)?;
    let encrypted = encrypt_snapshot(snapshot, sync_passphrase)?;
    let target_url = format!("{}/{}", url.trim_end_matches('/'), SNAPSHOT_FILENAME);
    let resp = client
        .put(&target_url)
        .basic_auth(username, Some(password))
        .body(encrypted.clone())
        .send()
        .await?;
    if !resp.status().is_success() {
        return Err(SyncError::WebDavStatus {
            status: resp.status().as_u16(),
            body: resp.text().await.unwrap_or_default(),
        });
    }
    Ok(SyncOutcome {
        bytes: encrypted.len(),
        conflict_backup: None,
        timestamp: snapshot.updated_at,
    })
}

/// Pulls an E2E encrypted snapshot from a WebDAV endpoint.
pub async fn pull_from_webdav(
    url: &str,
    username: &str,
    password: &str,
    net: &NetworkClientConfig,
    sync_passphrase: &str,
) -> Result<SyncSnapshot, SyncError> {
    let client = build_http(net)?;
    let target_url = format!("{}/{}", url.trim_end_matches('/'), SNAPSHOT_FILENAME);
    let resp = client
        .get(&target_url)
        .basic_auth(username, Some(password))
        .send()
        .await?;
    if resp.status().as_u16() == 404 {
        return Err(SyncError::RemoteNotFound);
    }
    if !resp.status().is_success() {
        return Err(SyncError::WebDavStatus {
            status: resp.status().as_u16(),
            body: resp.text().await.unwrap_or_default(),
        });
    }
    let bytes = resp.bytes().await?;
    decrypt_snapshot(&bytes, sync_passphrase)
}

/// One-click full encrypted backup export (RFC-06 disaster recovery).
pub fn export_encrypted_backup(
    data_dir: &Path,
    dest_file: &Path,
    device_id: &str,
    passphrase: &str,
) -> Result<usize, SyncError> {
    let snap = SyncSnapshot::collect_from_data_dir(data_dir, device_id)?;
    let bytes = encrypt_snapshot(&snap, passphrase)?;
    if let Some(parent) = dest_file.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(dest_file, &bytes)?;
    Ok(bytes.len())
}

/// One-click restore from a full encrypted backup file.
pub fn restore_encrypted_backup(
    backup_file: &Path,
    data_dir: &Path,
    passphrase: &str,
) -> Result<usize, SyncError> {
    let raw = std::fs::read(backup_file)?;
    let snap = decrypt_snapshot(&raw, passphrase)?;
    Ok(snap.apply_to_data_dir(data_dir)?)
}

fn build_http(net: &NetworkClientConfig) -> Result<Client, SyncError> {
    let mut builder = Client::builder().connect_timeout(Duration::from_secs(15));
    if let Some(p) = net.proxy_url.as_deref().filter(|s| !s.trim().is_empty()) {
        builder = builder.proxy(reqwest::Proxy::all(p)?);
    }
    for ca in &net.custom_ca_pem_paths {
        let pem = std::fs::read(ca)?;
        builder = builder.add_root_certificate(reqwest::Certificate::from_pem(&pem)?);
    }
    Ok(builder.build()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn e2e_sync_round_trip_conflict_and_backup_restore() {
        let root = std::env::temp_dir().join(format!(
            "atelier-sync-test-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let data_a = root.join("data_mac");
        let data_b = root.join("data_win");
        let sync_dir = root.join("icloud_folder");
        std::fs::create_dir_all(&data_a).unwrap();
        std::fs::create_dir_all(&data_b).unwrap();

        std::fs::write(data_a.join("config.json"), br#"{"dark_mode":true}"#).unwrap();
        std::fs::write(data_a.join("vault.enc"), br#"{"ciphertext_b64":"opaque"}"#).unwrap();

        let snap_mac = SyncSnapshot::collect_from_data_dir(&data_a, "macbook-m4").unwrap();
        assert_eq!(snap_mac.files.len(), 2);

        let out1 = push_to_local_folder(&sync_dir, &snap_mac, "sync-pass-123", None).unwrap();
        assert!(out1.conflict_backup.is_none());

        // Wrong passphrase must fail
        assert!(matches!(
            pull_from_local_folder(&sync_dir, "wrong-pass"),
            Err(SyncError::InvalidPassphraseOrCorrupted)
        ));

        // Pull on Windows & restore
        let pulled = pull_from_local_folder(&sync_dir, "sync-pass-123").unwrap();
        let restored_count = pulled.apply_to_data_dir(&data_b).unwrap();
        assert_eq!(restored_count, 2);
        assert_eq!(
            std::fs::read_to_string(data_b.join("config.json")).unwrap(),
            r#"{"dark_mode":true}"#
        );

        // Simulate conflict: Windows pushes while claiming stale `last_synced_at`
        let stale = Utc::now() - chrono::Duration::hours(1);
        let snap_win = SyncSnapshot::collect_from_data_dir(&data_b, "win-desktop").unwrap();
        let out2 = push_to_local_folder(&sync_dir, &snap_win, "sync-pass-123", Some(stale)).unwrap();
        assert!(out2.conflict_backup.is_some());

        // Full backup export/restore
        let backup = root.join("full.atelier-sync");
        let sz = export_encrypted_backup(&data_a, &backup, "macbook-m4", "backup-key").unwrap();
        assert!(sz > 64);
        let restore_dir = root.join("restored");
        assert_eq!(
            restore_encrypted_backup(&backup, &restore_dir, "backup-key").unwrap(),
            2
        );

        let _ = std::fs::remove_dir_all(&root);
    }
}
