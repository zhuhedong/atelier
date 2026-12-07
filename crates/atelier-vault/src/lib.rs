//! RFC-01 & RFC-06: `atelier-vault` — Encrypted credential vault with strict per-module
//! permission scope isolation, OS Keyring master-key integration, Argon2id passphrase KDF,
//! ChaCha20-Poly1305 AEAD encrypted persistence, idle auto-lock, and `zeroize` memory wiping.

use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use chrono::{DateTime, Utc};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

const VAULT_FILE_VERSION: u32 = 1;
const KEYRING_SERVICE: &str = "atelier.workbench.vault";
const KEYRING_ACCOUNT: &str = "master-key-v1";

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("vault is locked; unlock before accessing secrets")]
    Locked,
    #[error("vault is not initialized at {0}")]
    NotInitialized(String),
    #[error("invalid passphrase or corrupted ciphertext")]
    InvalidKeyOrCorrupted,
    #[error("secret not found: {0}")]
    SecretNotFound(String),
    #[error("permission denied: module lacks scope {required:?} for secret {secret_id}")]
    PermissionDenied {
        secret_id: String,
        required: SecretScope,
    },
    #[error("OS keyring error: {0}")]
    Keyring(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
}

/// Least-privilege scope assigned to every secret stored in `atelier-vault`.
/// Sidecars may only retrieve secrets whose scope matches their approved `PermissionScope`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretScope {
    Ssh,
    Db,
    Rdp,
    RemoteAi,
    Sync,
    Proxy,
    Knowledge,
    LocalMcp,
}

impl SecretScope {
    pub fn label(self) -> &'static str {
        match self {
            Self::Ssh => "SSH / 4A",
            Self::Db => "Database",
            Self::Rdp => "RDP",
            Self::RemoteAi => "Remote AI",
            Self::Sync => "E2E Sync",
            Self::Proxy => "Network Proxy",
            Self::Knowledge => "Knowledge / GitHub",
            Self::LocalMcp => "Local MCP",
        }
    }

    /// Maps a `SecretScope` to the corresponding RFC-01 `PermissionScope` required by Sidecars.
    pub fn required_module_permission(self) -> Option<atelier_protocol::PermissionScope> {
        use atelier_protocol::PermissionScope as P;
        match self {
            Self::Ssh => Some(P::VaultSsh),
            Self::Db => Some(P::VaultDb),
            Self::Rdp => Some(P::VaultRdp),
            Self::RemoteAi => Some(P::RemoteAi),
            Self::Knowledge => Some(P::KnowledgeDir),
            Self::Sync | Self::Proxy | Self::LocalMcp => None, // Host-only scopes
        }
    }
}

/// Zeroizing wrapper for plaintext secret values in RAM.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretValue(String);

impl SecretValue {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretValue(***REDACTED***)")
    }
}

/// Non-sensitive metadata listed in the UI even without revealing secret payloads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretMetadata {
    pub id: String,
    pub label: String,
    pub scope: SecretScope,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct StoredSecret {
    id: String,
    label: String,
    #[zeroize(skip)]
    scope: SecretScope,
    value: String,
    #[zeroize(skip)]
    created_at: DateTime<Utc>,
    #[zeroize(skip)]
    updated_at: DateTime<Utc>,
}

#[derive(Default, Serialize, Deserialize)]
struct VaultPayload {
    secrets: BTreeMap<String, StoredSecret>,
}

/// On-disk AEAD envelope (`vault.enc`). Zero plaintext secrets are ever persisted.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct VaultEnvelope {
    version: u32,
    kdf_salt_b64: String,
    nonce_b64: String,
    ciphertext_b64: String,
    updated_at: DateTime<Utc>,
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct MasterKey([u8; 32]);

/// In-memory session state of the encrypted vault.
pub struct VaultManager {
    path: PathBuf,
    idle_timeout: Duration,
    os_keyring_enabled: bool,
    master_key: Option<MasterKey>,
    kdf_salt: [u8; 16],
    payload: Option<VaultPayload>,
    last_activity: Instant,
}

impl VaultManager {
    /// Creates a VaultManager bound to `path` (e.g. `<app_data>/vault.enc`).
    pub fn new(path: impl AsRef<Path>, idle_timeout: Duration) -> Self {
        Self {
            path: path.as_ref().to_path_buf(),
            idle_timeout,
            os_keyring_enabled: true,
            master_key: None,
            kdf_salt: [0u8; 16],
            payload: None,
            last_activity: Instant::now(),
        }
    }

    pub fn is_os_keyring_enabled(&self) -> bool {
        self.os_keyring_enabled
    }

    pub fn set_os_keyring_enabled(&mut self, enabled: bool) {
        self.os_keyring_enabled = enabled;
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn exists_on_disk(&self) -> bool {
        self.path.is_file()
    }

    pub fn is_locked(&self) -> bool {
        self.master_key.is_none() || self.payload.is_none()
    }

    pub fn idle_timeout(&self) -> Duration {
        self.idle_timeout
    }

    pub fn set_idle_timeout(&mut self, timeout: Duration) {
        self.idle_timeout = timeout;
    }

    /// Checks idle timeout and automatically locks & wipes the master key if expired.
    pub fn check_idle_lock(&mut self) -> bool {
        if !self.is_locked()
            && !self.idle_timeout.is_zero()
            && self.last_activity.elapsed() >= self.idle_timeout
        {
            self.lock();
            return true;
        }
        false
    }

    /// Immediately locks the vault and zeroizes the in-memory master key and decrypted secrets.
    pub fn lock(&mut self) {
        self.master_key = None;
        if let Some(mut payload) = self.payload.take() {
            for (_, mut s) in std::mem::take(&mut payload.secrets) {
                s.zeroize();
            }
        }
    }

    /// Initializes a brand-new encrypted vault with a user passphrase (Argon2id + ChaCha20-Poly1305).
    pub fn initialize_with_passphrase(&mut self, passphrase: &str) -> Result<(), VaultError> {
        let mut salt = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut salt);
        let key = derive_key_argon2id(passphrase, &salt)?;
        self.kdf_salt = salt;
        self.master_key = Some(key);
        self.payload = Some(VaultPayload::default());
        self.last_activity = Instant::now();
        self.persist()
    }

    /// Unlocks an existing vault using the user's passphrase.
    pub fn unlock_with_passphrase(&mut self, passphrase: &str) -> Result<(), VaultError> {
        if !self.exists_on_disk() {
            return Err(VaultError::NotInitialized(
                self.path.to_string_lossy().into_owned(),
            ));
        }
        let raw = std::fs::read_to_string(&self.path)?;
        let env: VaultEnvelope = serde_json::from_str(&raw)?;
        let salt_bytes = B64
            .decode(&env.kdf_salt_b64)
            .map_err(|_| VaultError::InvalidKeyOrCorrupted)?;
        let salt: [u8; 16] = salt_bytes
            .try_into()
            .map_err(|_| VaultError::InvalidKeyOrCorrupted)?;
        let key = derive_key_argon2id(passphrase, &salt)?;
        let payload = decrypt_envelope(&env, &key)?;
        self.kdf_salt = salt;
        self.master_key = Some(key);
        self.payload = Some(payload);
        self.last_activity = Instant::now();
        Ok(())
    }

    /// Initializes or unlocks the vault seamlessly using the OS Keyring (macOS Keychain /
    /// Windows Credential Manager). Generates a random 256-bit master key on first launch.
    pub fn unlock_or_init_with_os_keyring(&mut self) -> Result<(), VaultError> {
        let entry = keyring::Entry::new(KEYRING_SERVICE, KEYRING_ACCOUNT)
            .map_err(|e| VaultError::Keyring(e.to_string()))?;

        let raw_key_b64 = match entry.get_password() {
            Ok(existing) => existing,
            Err(_) => {
                let mut key_bytes = [0u8; 32];
                rand::thread_rng().fill_bytes(&mut key_bytes);
                let encoded = B64.encode(key_bytes);
                key_bytes.zeroize();
                entry
                    .set_password(&encoded)
                    .map_err(|e| VaultError::Keyring(e.to_string()))?;
                encoded
            }
        };

        let decoded = B64
            .decode(&raw_key_b64)
            .map_err(|_| VaultError::InvalidKeyOrCorrupted)?;
        let key_arr: [u8; 32] = decoded
            .try_into()
            .map_err(|_| VaultError::InvalidKeyOrCorrupted)?;
        let master = MasterKey(key_arr);

        if self.exists_on_disk() {
            let raw = std::fs::read_to_string(&self.path)?;
            let env: VaultEnvelope = serde_json::from_str(&raw)?;
            let payload = decrypt_envelope(&env, &master)?;
            self.master_key = Some(master);
            self.payload = Some(payload);
            self.last_activity = Instant::now();
            Ok(())
        } else {
            let mut salt = [0u8; 16];
            rand::thread_rng().fill_bytes(&mut salt);
            self.kdf_salt = salt;
            self.master_key = Some(master);
            self.payload = Some(VaultPayload::default());
            self.last_activity = Instant::now();
            self.persist()
        }
    }

    /// Attempts automatic OS Keyring unlock ONLY when the user has enabled `os_keyring_enabled`.
    /// Background module tasks MUST call this rather than `unlock_or_init_with_os_keyring`.
    pub fn try_auto_unlock_with_os_keyring(&mut self) -> Result<(), VaultError> {
        if !self.os_keyring_enabled {
            return Err(VaultError::Locked);
        }
        self.unlock_or_init_with_os_keyring()
    }

    /// Inserts or updates a secret and atomically persists the re-encrypted vault to disk.
    pub fn put_secret(
        &mut self,
        id: Option<String>,
        label: impl Into<String>,
        scope: SecretScope,
        value: SecretValue,
    ) -> Result<SecretMetadata, VaultError> {
        self.check_idle_lock();
        let now = Utc::now();
        let secret_id = id.unwrap_or_else(|| format!("sec_{}", uuid::Uuid::new_v4().simple()));
        let label = label.into();

        let meta = {
            let payload = self.payload.as_mut().ok_or(VaultError::Locked)?;
            let created_at = payload
                .secrets
                .get(&secret_id)
                .map(|s| s.created_at)
                .unwrap_or(now);
            payload.secrets.insert(
                secret_id.clone(),
                StoredSecret {
                    id: secret_id.clone(),
                    label: label.clone(),
                    scope,
                    value: value.expose().to_owned(),
                    created_at,
                    updated_at: now,
                },
            );
            SecretMetadata {
                id: secret_id,
                label,
                scope,
                created_at,
                updated_at: now,
            }
        };

        self.last_activity = Instant::now();
        self.persist()?;
        Ok(meta)
    }

    /// Deletes a secret by ID and re-encrypts the vault.
    pub fn delete_secret(&mut self, secret_id: &str) -> Result<(), VaultError> {
        self.check_idle_lock();
        let removed = {
            let payload = self.payload.as_mut().ok_or(VaultError::Locked)?;
            payload.secrets.remove(secret_id)
        };
        if let Some(mut s) = removed {
            s.zeroize();
            self.last_activity = Instant::now();
            self.persist()?;
            Ok(())
        } else {
            Err(VaultError::SecretNotFound(secret_id.to_owned()))
        }
    }

    /// Lists secret metadata (never exposes plaintext values).
    pub fn list_metadata(&mut self) -> Result<Vec<SecretMetadata>, VaultError> {
        self.check_idle_lock();
        let payload = self.payload.as_ref().ok_or(VaultError::Locked)?;
        self.last_activity = Instant::now();
        Ok(payload
            .secrets
            .values()
            .map(|s| SecretMetadata {
                id: s.id.clone(),
                label: s.label.clone(),
                scope: s.scope,
                created_at: s.created_at,
                updated_at: s.updated_at,
            })
            .collect())
    }

    /// Passively checks idle timeout and returns secret metadata WITHOUT resetting `last_activity`.
    /// Intended for periodic UI refresh loops so idle auto-lock is never defeated by keepalive polls.
    pub fn peek_metadata(&mut self) -> Result<Vec<SecretMetadata>, VaultError> {
        self.check_idle_lock();
        let payload = self.payload.as_ref().ok_or(VaultError::Locked)?;
        Ok(payload
            .secrets
            .values()
            .map(|s| SecretMetadata {
                id: s.id.clone(),
                label: s.label.clone(),
                scope: s.scope,
                created_at: s.created_at,
                updated_at: s.updated_at,
            })
            .collect())
    }

    /// Host-internal secret retrieval for trusted host services (e.g. `atelier-ai`, `atelier-sync`).
    pub fn get_secret_for_host(&mut self, secret_id: &str) -> Result<SecretValue, VaultError> {
        self.check_idle_lock();
        let payload = self.payload.as_ref().ok_or(VaultError::Locked)?;
        let secret = payload
            .secrets
            .get(secret_id)
            .ok_or_else(|| VaultError::SecretNotFound(secret_id.to_owned()))?;
        self.last_activity = Instant::now();
        Ok(SecretValue::new(secret.value.clone()))
    }

    /// Least-privilege secret grant for a dynamic Sidecar module (RFC-01 Section 3.5).
    /// Enforces that `granted_permissions` contains the exact scope required by the secret.
    pub fn get_secret_for_module(
        &mut self,
        secret_id: &str,
        granted_permissions: &[atelier_protocol::PermissionScope],
    ) -> Result<SecretValue, VaultError> {
        self.check_idle_lock();
        let payload = self.payload.as_ref().ok_or(VaultError::Locked)?;
        let secret = payload
            .secrets
            .get(secret_id)
            .ok_or_else(|| VaultError::SecretNotFound(secret_id.to_owned()))?;

        let allowed = secret
            .scope
            .required_module_permission()
            .is_some_and(|req| granted_permissions.contains(&req));
        if !allowed {
            return Err(VaultError::PermissionDenied {
                secret_id: secret_id.to_owned(),
                required: secret.scope,
            });
        }

        self.last_activity = Instant::now();
        Ok(SecretValue::new(secret.value.clone()))
    }

    fn persist(&self) -> Result<(), VaultError> {
        let key = self.master_key.as_ref().ok_or(VaultError::Locked)?;
        let payload = self.payload.as_ref().ok_or(VaultError::Locked)?;

        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let mut plaintext = serde_json::to_vec(payload)?;
        let mut nonce_bytes = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);

        let cipher = ChaCha20Poly1305::new(Key::from_slice(&key.0));
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), plaintext.as_slice())
            .map_err(|_| VaultError::InvalidKeyOrCorrupted)?;
        plaintext.zeroize();

        let envelope = VaultEnvelope {
            version: VAULT_FILE_VERSION,
            kdf_salt_b64: B64.encode(self.kdf_salt),
            nonce_b64: B64.encode(nonce_bytes),
            ciphertext_b64: B64.encode(ciphertext),
            updated_at: Utc::now(),
        };

        // Atomic write via temp sibling file
        let tmp = self.path.with_extension("enc.tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(&envelope)?)?;
        std::fs::rename(&tmp, &self.path)?;
        Ok(())
    }
}

fn derive_key_argon2id(passphrase: &str, salt: &[u8; 16]) -> Result<MasterKey, VaultError> {
    let params = Params::new(16 * 1024, 2, 1, Some(32))
        .map_err(|_| VaultError::InvalidKeyOrCorrupted)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; 32];
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, &mut out)
        .map_err(|_| VaultError::InvalidKeyOrCorrupted)?;
    Ok(MasterKey(out))
}

fn decrypt_envelope(env: &VaultEnvelope, key: &MasterKey) -> Result<VaultPayload, VaultError> {
    if env.version != VAULT_FILE_VERSION {
        return Err(VaultError::InvalidKeyOrCorrupted);
    }
    let nonce_bytes = B64
        .decode(&env.nonce_b64)
        .map_err(|_| VaultError::InvalidKeyOrCorrupted)?;
    if nonce_bytes.len() != 12 {
        return Err(VaultError::InvalidKeyOrCorrupted);
    }
    let ciphertext = B64
        .decode(&env.ciphertext_b64)
        .map_err(|_| VaultError::InvalidKeyOrCorrupted)?;
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&key.0));
    let mut plaintext = cipher
        .decrypt(Nonce::from_slice(&nonce_bytes), ciphertext.as_slice())
        .map_err(|_| VaultError::InvalidKeyOrCorrupted)?;
    let payload: VaultPayload = serde_json::from_slice(&plaintext)?;
    plaintext.zeroize();
    Ok(payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use atelier_protocol::PermissionScope;

    fn temp_vault_path(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "atelier-vault-test-{name}-{}.enc",
            uuid::Uuid::new_v4().simple()
        ))
    }

    #[test]
    fn aead_round_trip_scope_enforcement_and_lock() {
        let path = temp_vault_path("roundtrip");
        let mut vault = VaultManager::new(&path, Duration::from_secs(900));
        vault
            .initialize_with_passphrase("correct-horse-battery-staple")
            .expect("init");

        let ssh_meta = vault
            .put_secret(
                Some("sec_ssh_prod".into()),
                "生产 4A 私钥",
                SecretScope::Ssh,
                SecretValue::new("-----BEGIN OPENSSH PRIVATE KEY-----"),
            )
            .expect("put ssh");
        let ai_meta = vault
            .put_secret(
                Some("sec_ai_key".into()),
                "OpenAI Key",
                SecretScope::RemoteAi,
                SecretValue::new("sk-secret-12345"),
            )
            .expect("put ai");
        let gh_meta = vault
            .put_secret(
                Some("sec_kn_github_pat".into()),
                "GitHub PAT",
                SecretScope::Knowledge,
                SecretValue::new("ghp_test_token_987654"),
            )
            .expect("put github pat");

        // Verify raw file on disk contains zero plaintext secrets
        let disk = std::fs::read_to_string(&path).expect("read disk");
        assert!(!disk.contains("sk-secret-12345"));
        assert!(!disk.contains("OPENSSH PRIVATE KEY"));
        assert!(!disk.contains("ghp_test_token_987654"));

        // Least-privilege scope enforcement: mod-ssh can read SSH secret but NOT AI or Knowledge secret
        let ssh_perms = vec![PermissionScope::VaultSsh];
        let got = vault
            .get_secret_for_module(&ssh_meta.id, &ssh_perms)
            .expect("ssh allowed");
        assert!(got.expose().contains("OPENSSH"));
        assert!(matches!(
            vault.get_secret_for_module(&ai_meta.id, &ssh_perms),
            Err(VaultError::PermissionDenied { .. })
        ));
        assert!(matches!(
            vault.get_secret_for_module(&gh_meta.id, &ssh_perms),
            Err(VaultError::PermissionDenied { .. })
        ));

        // Knowledge module (`KnowledgeDir`) can read `SecretScope::Knowledge` but NOT SSH/AI secrets
        let kn_perms = vec![PermissionScope::KnowledgeDir];
        let got_gh = vault
            .get_secret_for_module(&gh_meta.id, &kn_perms)
            .expect("knowledge pat allowed");
        assert_eq!(got_gh.expose(), "ghp_test_token_987654");
        assert!(matches!(
            vault.get_secret_for_module(&ssh_meta.id, &kn_perms),
            Err(VaultError::PermissionDenied { .. })
        ));

        // Lock & reject access
        vault.lock();
        assert!(vault.is_locked());
        assert!(matches!(
            vault.get_secret_for_host(&ssh_meta.id),
            Err(VaultError::Locked)
        ));

        // Wrong passphrase fails cleanly
        assert!(matches!(
            vault.unlock_with_passphrase("wrong-passphrase"),
            Err(VaultError::InvalidKeyOrCorrupted)
        ));

        // Correct passphrase restores everything
        vault
            .unlock_with_passphrase("correct-horse-battery-staple")
            .expect("unlock");
        let restored = vault.get_secret_for_host(&ai_meta.id).expect("read ai");
        assert_eq!(restored.expose(), "sk-secret-12345");
        assert_eq!(vault.list_metadata().unwrap().len(), 3);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn tamper_detection_rejects_modified_ciphertext() {
        let path = temp_vault_path("tamper");
        let mut vault = VaultManager::new(&path, Duration::from_secs(900));
        vault.initialize_with_passphrase("master-pass").unwrap();
        vault
            .put_secret(None, "DB", SecretScope::Db, SecretValue::new("pg-pass"))
            .unwrap();
        vault.lock();

        // Corrupt a byte inside ciphertext_b64
        let raw = std::fs::read_to_string(&path).unwrap();
        let mut env: VaultEnvelope = serde_json::from_str(&raw).unwrap();
        let mut ct = B64.decode(&env.ciphertext_b64).unwrap();
        ct[0] ^= 0xFF;
        env.ciphertext_b64 = B64.encode(ct);
        std::fs::write(&path, serde_json::to_vec(&env).unwrap()).unwrap();

        assert!(matches!(
            vault.unlock_with_passphrase("master-pass"),
            Err(VaultError::InvalidKeyOrCorrupted)
        ));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn idle_timeout_locks_vault_during_passive_peek_and_respects_keyring_flag() {
        let path = temp_vault_path("idle");
        let mut vault = VaultManager::new(&path, Duration::from_millis(60));
        vault.initialize_with_passphrase("master-pass").unwrap();
        vault
            .put_secret(None, "K", SecretScope::Knowledge, SecretValue::new("ghp_1"))
            .unwrap();
        let mcp_meta = vault
            .put_secret(
                None,
                "MCP",
                SecretScope::LocalMcp,
                SecretValue::new("atl_mcp_secret"),
            )
            .unwrap();
        assert!(matches!(
            vault.get_secret_for_module(&mcp_meta.id, &[atelier_protocol::PermissionScope::RemoteAi]),
            Err(VaultError::PermissionDenied { .. })
        ));
        assert_eq!(
            vault.get_secret_for_host(&mcp_meta.id).unwrap().expose(),
            "atl_mcp_secret"
        );
        assert!(!vault.is_locked());

        // Polling `peek_metadata` must NOT reset `last_activity`
        for _ in 0..4 {
            std::thread::sleep(Duration::from_millis(25));
            let _ = vault.peek_metadata();
        }
        assert!(
            vault.is_locked(),
            "vault must auto-lock after idle timeout even under passive metadata polling"
        );
        assert!(matches!(vault.peek_metadata(), Err(VaultError::Locked)));

        // Disabling OS keyring prevents background auto-unlock
        vault.set_os_keyring_enabled(false);
        assert!(!vault.is_os_keyring_enabled());
        assert!(matches!(
            vault.try_auto_unlock_with_os_keyring(),
            Err(VaultError::Locked)
        ));

        let _ = std::fs::remove_file(&path);
    }
}
