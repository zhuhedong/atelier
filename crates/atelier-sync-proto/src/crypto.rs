//! Zero-knowledge cryptography for RFC-07 multi-user sync, retention & CAS deduplication.
//!
//! Cryptographic choices (all pure Rust, zero OpenSSL / zero `aws-lc-rs`):
//! - Password KDF: Argon2id (`m=64MiB, t=3, p=1` default, bounded against downgrade & DoS)
//! - Domain-separated key derivation: HKDF-SHA256
//! - Authenticated encryption: ChaCha20-Poly1305 (RFC 8439) with mandatory structured AAD
//! - Team key distribution: Ephemeral X25519 ECDH + Ed25519 grantor signatures
//! - Within-scope CAS chunk identity: `BLAKE3(HMAC-SHA256(ScopeDedupKey, plaintext_chunk))`

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;
use uuid::Uuid;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

type HmacSha256 = Hmac<Sha256>;

/// Fixed CAS chunk size (4 MiB).
pub const CAS_CHUNK_SIZE: usize = 4 * 1024 * 1024;
/// Inline ciphertext threshold in `sync_items` (256 KiB).
pub const INLINE_ENVELOPE_MAX_BYTES: usize = 256 * 1024;

const ENVELOPE_MAGIC: &[u8; 4] = b"ATE2";
const ENVELOPE_VERSION: u8 = 2;
const COMP_NONE: u8 = 0;
const COMP_ZSTD: u8 = 1;

const MIN_ARGON2_M_KIB: u32 = 4 * 1024;
const MAX_ARGON2_M_KIB: u32 = 256 * 1024;
const MIN_ARGON2_T_COST: u32 = 1;
const MAX_ARGON2_T_COST: u32 = 16;
const MIN_ARGON2_P_COST: u32 = 1;
const MAX_ARGON2_P_COST: u32 = 8;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("invalid Argon2id KDF parameters: {0}")]
    InvalidKdfParams(String),
    #[error("KDF derivation failed")]
    KdfFailed,
    #[error("AEAD encryption failed")]
    EncryptFailed,
    #[error("AEAD decryption failed (wrong key, tampered AAD, or corrupted ciphertext)")]
    DecryptFailed,
    #[error("invalid envelope framing or unsupported version")]
    InvalidEnvelope,
    #[error("compression/decompression error: {0}")]
    Compression(String),
    #[error("invalid cryptographic key length or encoding")]
    InvalidKey,
    #[error("invalid Ed25519 signature")]
    InvalidSignature,
    #[error("serialization error: {0}")]
    Serde(String),
}

/// 256-bit secret key that wipes itself on drop and never prints plaintext in `Debug`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Key32([u8; 32]);

impl Key32 {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn try_from_slice(slice: &[u8]) -> Result<Self, CryptoError> {
        let arr: [u8; 32] = slice.try_into().map_err(|_| CryptoError::InvalidKey)?;
        Ok(Self(arr))
    }

    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut bytes);
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl PartialEq for Key32 {
    fn eq(&self, other: &Self) -> bool {
        constant_time_eq(&self.0, &other.0)
    }
}

impl Eq for Key32 {}

impl std::fmt::Debug for Key32 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Key32(***REDACTED***)")
    }
}

/// Constant-time byte slice equality check.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    bool::from(a.ct_eq(b))
}

/// SHA-256 digest helper.
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// Bounded Argon2id KDF parameters (protects clients against server downgrade or OOM attacks).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Argon2Params {
    /// Memory cost in KiB (default 64 MiB = 65536 KiB).
    pub m_cost_kib: u32,
    /// Time cost / iterations (default 3).
    pub t_cost: u32,
    /// Parallelism lanes (default 1).
    pub p_cost: u32,
}

impl Default for Argon2Params {
    fn default() -> Self {
        Self {
            m_cost_kib: 64 * 1024,
            t_cost: 3,
            p_cost: 1,
        }
    }
}

impl Argon2Params {
    /// Fast but bounded parameters suitable for unit/integration tests and low-RAM dev setups.
    pub fn fast_for_tests() -> Self {
        Self {
            m_cost_kib: 4 * 1024,
            t_cost: 1,
            p_cost: 1,
        }
    }

    pub fn validate(&self) -> Result<(), CryptoError> {
        if !(MIN_ARGON2_M_KIB..=MAX_ARGON2_M_KIB).contains(&self.m_cost_kib) {
            return Err(CryptoError::InvalidKdfParams(format!(
                "m_cost_kib {} out of safe bounds [{}, {}]",
                self.m_cost_kib, MIN_ARGON2_M_KIB, MAX_ARGON2_M_KIB
            )));
        }
        if !(MIN_ARGON2_T_COST..=MAX_ARGON2_T_COST).contains(&self.t_cost) {
            return Err(CryptoError::InvalidKdfParams(format!(
                "t_cost {} out of safe bounds [{}, {}]",
                self.t_cost, MIN_ARGON2_T_COST, MAX_ARGON2_T_COST
            )));
        }
        if !(MIN_ARGON2_P_COST..=MAX_ARGON2_P_COST).contains(&self.p_cost) {
            return Err(CryptoError::InvalidKdfParams(format!(
                "p_cost {} out of safe bounds [{}, {}]",
                self.p_cost, MIN_ARGON2_P_COST, MAX_ARGON2_P_COST
            )));
        }
        Ok(())
    }
}

/// Derives the 32-byte `MasterSeed` from the user's passphrase and per-user salt.
pub fn derive_master_seed(
    passphrase: &str,
    salt: &[u8],
    params: Argon2Params,
) -> Result<Key32, CryptoError> {
    params.validate()?;
    if salt.len() < 16 {
        return Err(CryptoError::InvalidKdfParams(
            "salt must be at least 16 bytes".into(),
        ));
    }
    let p = Params::new(params.m_cost_kib, params.t_cost, params.p_cost, Some(32))
        .map_err(|e| CryptoError::InvalidKdfParams(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, p);
    let mut out = [0u8; 32];
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, &mut out)
        .map_err(|_| CryptoError::KdfFailed)?;
    Ok(Key32(out))
}

fn hkdf_expand_32(ikm: &[u8], info: &[u8]) -> Key32 {
    let hk = Hkdf::<Sha256>::new(None, ikm);
    let mut out = [0u8; 32];
    hk.expand(info, &mut out)
        .expect("32-byte HKDF-SHA256 output is always valid");
    Key32(out)
}

/// Domain-separated authentication key sent to server (never lets server derive KEK).
pub fn derive_auth_key(master_seed: &Key32) -> Key32 {
    hkdf_expand_32(master_seed.as_bytes(), b"atelier-auth-v1")
}

/// Domain-separated Key Encryption Key (never leaves client).
pub fn derive_kek(master_seed: &Key32) -> Key32 {
    hkdf_expand_32(master_seed.as_bytes(), b"atelier-kek-v1")
}

/// Domain-separated item encryption key derived from a `ScopeKey`.
pub fn derive_item_key(scope_key: &Key32) -> Key32 {
    hkdf_expand_32(scope_key.as_bytes(), b"atelier-item-v1")
}

/// Domain-separated deduplication key derived from a `ScopeKey` (within-scope CAS only).
pub fn derive_dedup_key(scope_key: &Key32) -> Key32 {
    hkdf_expand_32(scope_key.as_bytes(), b"atelier-dedup-v1")
}

/// Complete client-side secret identity material wrapped inside `user_key_bundles`.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct UserIdentityMaterial {
    pub root_key: [u8; 32],
    pub sign_secret: [u8; 32],
    pub box_secret: [u8; 32],
}

impl std::fmt::Debug for UserIdentityMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("UserIdentityMaterial(***REDACTED***)")
    }
}

impl UserIdentityMaterial {
    pub fn generate() -> Self {
        let mut root_key = [0u8; 32];
        let mut sign_secret = [0u8; 32];
        let mut box_secret = [0u8; 32];
        let mut rng = rand::thread_rng();
        rng.fill_bytes(&mut root_key);
        rng.fill_bytes(&mut sign_secret);
        rng.fill_bytes(&mut box_secret);
        Self {
            root_key,
            sign_secret,
            box_secret,
        }
    }

    pub fn root_key(&self) -> Key32 {
        Key32::from_bytes(self.root_key)
    }

    pub fn sign_pub_key(&self) -> [u8; 32] {
        SigningKey::from_bytes(&self.sign_secret)
            .verifying_key()
            .to_bytes()
    }

    pub fn box_pub_key(&self) -> [u8; 32] {
        let secret = X25519StaticSecret::from(self.box_secret);
        X25519PublicKey::from(&secret).to_bytes()
    }

    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        SigningKey::from_bytes(&self.sign_secret)
            .sign(message)
            .to_bytes()
    }

    pub fn verify_signature(
        pub_key: &[u8; 32],
        message: &[u8],
        signature: &[u8; 64],
    ) -> Result<(), CryptoError> {
        let vk = VerifyingKey::from_bytes(pub_key).map_err(|_| CryptoError::InvalidKey)?;
        let sig = Signature::from_bytes(signature);
        vk.verify(message, &sig)
            .map_err(|_| CryptoError::InvalidSignature)
    }
}

fn aead_seal_raw(key: &Key32, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key.as_bytes()));
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::EncryptFailed)?;
    let mut out = Vec::with_capacity(12 + ct.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

fn aead_open_raw(key: &Key32, aad: &[u8], blob: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if blob.len() < 12 + 16 {
        return Err(CryptoError::InvalidEnvelope);
    }
    let (nonce_bytes, ct) = blob.split_at(12);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key.as_bytes()));
    cipher
        .decrypt(Nonce::from_slice(nonce_bytes), Payload { msg: ct, aad })
        .map_err(|_| CryptoError::DecryptFailed)
}

/// Wraps `UserIdentityMaterial` under `KEK` bound to `user_id` via AAD.
pub fn wrap_user_bundle(
    material: &UserIdentityMaterial,
    kek: &Key32,
    user_id: Uuid,
) -> Result<Vec<u8>, CryptoError> {
    let mut raw = serde_json::to_vec(material).map_err(|e| CryptoError::Serde(e.to_string()))?;
    let aad = format!("atelier:root-bundle:v1|user={user_id}");
    let res = aead_seal_raw(kek, aad.as_bytes(), &raw);
    raw.zeroize();
    res
}

/// Unwraps `UserIdentityMaterial` under `KEK` verifying `user_id` AAD.
pub fn unwrap_user_bundle(
    bundle: &[u8],
    kek: &Key32,
    user_id: Uuid,
) -> Result<UserIdentityMaterial, CryptoError> {
    let aad = format!("atelier:root-bundle:v1|user={user_id}");
    let mut raw = aead_open_raw(kek, aad.as_bytes(), bundle)?;
    let material: UserIdentityMaterial =
        serde_json::from_slice(&raw).map_err(|e| CryptoError::Serde(e.to_string()))?;
    raw.zeroize();
    Ok(material)
}

/// Generates a random 256-bit recovery key and human-readable `ATEL-XXXX-...` representation.
pub fn generate_recovery_key() -> (Key32, String) {
    let key = Key32::generate();
    let hex_upper = hex::encode_upper(key.as_bytes());
    let mut formatted = String::from("ATEL");
    for chunk in hex_upper.as_bytes().chunks(8) {
        formatted.push('-');
        formatted.push_str(std::str::from_utf8(chunk).expect("ascii hex"));
    }
    (key, formatted)
}

/// Parses a human-readable `ATEL-XXXX-...` (or raw 64-hex) recovery key back to `Key32`.
pub fn parse_recovery_key(input: &str) -> Result<Key32, CryptoError> {
    let trimmed = input.trim();
    let stripped = trimmed
        .strip_prefix("ATEL-")
        .or_else(|| trimmed.strip_prefix("atel-"))
        .unwrap_or(trimmed);
    let compact: String = stripped
        .chars()
        .filter(|c| !matches!(c, '-' | ' ' | '\t' | '\n' | '\r'))
        .collect();
    let decoded = hex::decode(&compact).map_err(|_| CryptoError::InvalidKey)?;
    Key32::try_from_slice(&decoded)
}

/// Wraps `UserIdentityMaterial` under `RecoveryKey` for passphrase-loss recovery.
pub fn wrap_recovery_bundle(
    material: &UserIdentityMaterial,
    recovery_key: &Key32,
    user_id: Uuid,
) -> Result<Vec<u8>, CryptoError> {
    let mut raw = serde_json::to_vec(material).map_err(|e| CryptoError::Serde(e.to_string()))?;
    let aad = format!("atelier:recovery-bundle:v1|user={user_id}");
    let res = aead_seal_raw(recovery_key, aad.as_bytes(), &raw);
    raw.zeroize();
    res
}

/// Unwraps `UserIdentityMaterial` using a saved `RecoveryKey`.
pub fn unwrap_recovery_bundle(
    bundle: &[u8],
    recovery_key: &Key32,
    user_id: Uuid,
) -> Result<UserIdentityMaterial, CryptoError> {
    let aad = format!("atelier:recovery-bundle:v1|user={user_id}");
    let mut raw = aead_open_raw(recovery_key, aad.as_bytes(), bundle)?;
    let material: UserIdentityMaterial =
        serde_json::from_slice(&raw).map_err(|e| CryptoError::Serde(e.to_string()))?;
    raw.zeroize();
    Ok(material)
}

/// Signed asymmetric grant delivering `ScopeKey[epoch]` to a target user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeKeyGrantCrypto {
    pub ephemeral_pub: [u8; 32],
    pub wrapped_key: Vec<u8>,
    pub grant_sig: [u8; 64],
}

fn scope_grant_sig_digest(
    scope_id: Uuid,
    target_user_id: Uuid,
    key_epoch: u32,
    ephemeral_pub: &[u8; 32],
    wrapped_key: &[u8],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"atelier:scope-grant-sig:v1|");
    hasher.update(scope_id.as_bytes());
    hasher.update(target_user_id.as_bytes());
    hasher.update(key_epoch.to_be_bytes());
    hasher.update(ephemeral_pub);
    hasher.update(wrapped_key);
    hasher.finalize().into()
}

/// Wraps `scope_key` for `target_user_id` using ephemeral X25519 ECDH + ChaCha20-Poly1305
/// and signs the grant with `grantor`'s Ed25519 identity key.
pub fn wrap_scope_key(
    scope_id: Uuid,
    target_user_id: Uuid,
    key_epoch: u32,
    scope_key: &Key32,
    target_box_pub: &[u8; 32],
    grantor: &UserIdentityMaterial,
) -> Result<ScopeKeyGrantCrypto, CryptoError> {
    let mut eph_bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut eph_bytes);
    let eph_secret = X25519StaticSecret::from(eph_bytes);
    eph_bytes.zeroize();
    let ephemeral_pub = X25519PublicKey::from(&eph_secret).to_bytes();

    let recipient_pub = X25519PublicKey::from(*target_box_pub);
    let shared = eph_secret.diffie_hellman(&recipient_pub);
    let wrap_key = hkdf_expand_32(shared.as_bytes(), b"atelier-scope-wrap-v1");

    let aad = format!("atelier:scope-grant:v1|scope={scope_id}|user={target_user_id}|epoch={key_epoch}");
    let wrapped_key = aead_seal_raw(&wrap_key, aad.as_bytes(), scope_key.as_bytes())?;
    let digest = scope_grant_sig_digest(
        scope_id,
        target_user_id,
        key_epoch,
        &ephemeral_pub,
        &wrapped_key,
    );
    let grant_sig = grantor.sign(&digest);
    Ok(ScopeKeyGrantCrypto {
        ephemeral_pub,
        wrapped_key,
        grant_sig,
    })
}

/// Verifies `grantor_sign_pub`'s Ed25519 signature and unwraps `ScopeKey[epoch]` using
/// `recipient`'s X25519 private key.
pub fn unwrap_scope_key(
    scope_id: Uuid,
    my_user_id: Uuid,
    key_epoch: u32,
    grant: &ScopeKeyGrantCrypto,
    grantor_sign_pub: &[u8; 32],
    recipient: &UserIdentityMaterial,
) -> Result<Key32, CryptoError> {
    let digest = scope_grant_sig_digest(
        scope_id,
        my_user_id,
        key_epoch,
        &grant.ephemeral_pub,
        &grant.wrapped_key,
    );
    UserIdentityMaterial::verify_signature(grantor_sign_pub, &digest, &grant.grant_sig)?;

    let my_secret = X25519StaticSecret::from(recipient.box_secret);
    let sender_eph = X25519PublicKey::from(grant.ephemeral_pub);
    let shared = my_secret.diffie_hellman(&sender_eph);
    let wrap_key = hkdf_expand_32(shared.as_bytes(), b"atelier-scope-wrap-v1");

    let aad = format!("atelier:scope-grant:v1|scope={scope_id}|user={my_user_id}|epoch={key_epoch}");
    let mut raw = aead_open_raw(&wrap_key, aad.as_bytes(), &grant.wrapped_key)?;
    let key = Key32::try_from_slice(&raw)?;
    raw.zeroize();
    Ok(key)
}

/// Formats mandatory AAD for `sync_items` / `item_revisions`.
pub fn format_item_aad(
    scope_id: Uuid,
    namespace: &str,
    item_id: &str,
    rev: i64,
    key_epoch: u32,
) -> String {
    format!(
        "atelier:e2ee:v2|scope={scope_id}|ns={namespace}|id={item_id}|rev={rev}|epoch={key_epoch}"
    )
}

/// Formats mandatory AAD for CAS encrypted blob chunks.
pub fn format_blob_aad(scope_id: Uuid, chunk_id: &str, key_epoch: u32) -> String {
    format!("atelier:blob:v2|scope={scope_id}|chunk={chunk_id}|epoch={key_epoch}")
}

/// Formats mandatory AAD for L3 append-only audit segments.
pub fn format_audit_aad(
    scope_id: Uuid,
    segment_type: &str,
    segment_id: Uuid,
    key_epoch: u32,
) -> String {
    format!("atelier:audit:v2|scope={scope_id}|type={segment_type}|id={segment_id}|epoch={key_epoch}")
}

/// Wire envelope for all L1/L2/L3 zero-knowledge payloads (RFC-07 §3.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedEnvelopeV2 {
    pub version: u8,
    pub key_epoch: u32,
    pub compression: u8,
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
}

impl EncryptedEnvelopeV2 {
    /// Serializes to compact canonical binary: `ATE2 || ver(1) || epoch(4 BE) || comp(1) || nonce(12) || ct`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + 1 + 4 + 1 + 12 + self.ciphertext.len());
        out.extend_from_slice(ENVELOPE_MAGIC);
        out.push(self.version);
        out.extend_from_slice(&self.key_epoch.to_be_bytes());
        out.push(self.compression);
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.ciphertext);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() < 4 + 1 + 4 + 1 + 12 + 16 {
            return Err(CryptoError::InvalidEnvelope);
        }
        if &bytes[..4] != ENVELOPE_MAGIC {
            return Err(CryptoError::InvalidEnvelope);
        }
        let version = bytes[4];
        if version != ENVELOPE_VERSION {
            return Err(CryptoError::InvalidEnvelope);
        }
        let key_epoch = u32::from_be_bytes([bytes[5], bytes[6], bytes[7], bytes[8]]);
        let compression = bytes[9];
        if compression != COMP_NONE && compression != COMP_ZSTD {
            return Err(CryptoError::InvalidEnvelope);
        }
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&bytes[10..22]);
        let ciphertext = bytes[22..].to_vec();
        Ok(Self {
            version,
            key_epoch,
            compression,
            nonce,
            ciphertext,
        })
    }
}

/// Encrypts `plaintext` into `EncryptedEnvelopeV2` with mandatory AAD binding.
pub fn encrypt_envelope(
    plaintext: &[u8],
    item_key: &Key32,
    key_epoch: u32,
    aad: &[u8],
    compress_zstd: bool,
) -> Result<EncryptedEnvelopeV2, CryptoError> {
    let (compression, mut body) = if compress_zstd && plaintext.len() >= 128 {
        let encoded = zstd::stream::encode_all(plaintext, 3)
            .map_err(|e| CryptoError::Compression(e.to_string()))?;
        (COMP_ZSTD, encoded)
    } else {
        (COMP_NONE, plaintext.to_vec())
    };

    let mut nonce = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(item_key.as_bytes()));
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: body.as_slice(),
                aad,
            },
        )
        .map_err(|_| CryptoError::EncryptFailed)?;
    body.zeroize();

    Ok(EncryptedEnvelopeV2 {
        version: ENVELOPE_VERSION,
        key_epoch,
        compression,
        nonce,
        ciphertext,
    })
}

/// Decrypts `EncryptedEnvelopeV2`, verifying exact AAD and decompressing if needed.
pub fn decrypt_envelope(
    env: &EncryptedEnvelopeV2,
    item_key: &Key32,
    expected_aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if env.version != ENVELOPE_VERSION {
        return Err(CryptoError::InvalidEnvelope);
    }
    let cipher = ChaCha20Poly1305::new(Key::from_slice(item_key.as_bytes()));
    let mut body = cipher
        .decrypt(
            Nonce::from_slice(&env.nonce),
            Payload {
                msg: env.ciphertext.as_slice(),
                aad: expected_aad,
            },
        )
        .map_err(|_| CryptoError::DecryptFailed)?;

    match env.compression {
        COMP_NONE => Ok(body),
        COMP_ZSTD => {
            let decoded = zstd::stream::decode_all(body.as_slice())
                .map_err(|e| CryptoError::Compression(e.to_string()))?;
            body.zeroize();
            Ok(decoded)
        }
        _ => {
            body.zeroize();
            Err(CryptoError::InvalidEnvelope)
        }
    }
}

/// Computes within-scope CAS deduplication chunk ID:
/// `hex(BLAKE3(HMAC-SHA256(ScopeDedupKey, plaintext_chunk)))`.
///
/// Prevents cross-tenant confirmation attacks while preserving 100% deduplication within a Scope.
pub fn compute_scope_chunk_id(dedup_key: &Key32, plaintext_chunk: &[u8]) -> String {
    let mut mac =
        <HmacSha256 as Mac>::new_from_slice(dedup_key.as_bytes()).expect("HMAC accepts 32B key");
    mac.update(plaintext_chunk);
    let mac_bytes = mac.finalize().into_bytes();
    let hash = blake3::hash(&mac_bytes);
    hash.to_hex().to_string()
}

/// Splits raw bytes into fixed `CAS_CHUNK_SIZE` (4 MiB) slices.
pub fn split_into_chunks(data: &[u8]) -> Vec<&[u8]> {
    if data.is_empty() {
        return Vec::new();
    }
    data.chunks(CAS_CHUNK_SIZE).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_derivation_domain_separation_and_kdf_bounds() {
        let salt = [7u8; 16];
        let seed =
            derive_master_seed("correct-horse-battery", &salt, Argon2Params::fast_for_tests())
                .unwrap();
        let auth = derive_auth_key(&seed);
        let kek = derive_kek(&seed);
        assert_ne!(auth, kek);
        assert_ne!(auth, seed);
        assert_ne!(kek, seed);

        // Downgrade & DoS parameters must be rejected.
        let weak = Argon2Params {
            m_cost_kib: 64,
            t_cost: 1,
            p_cost: 1,
        };
        assert!(derive_master_seed("pw", &salt, weak).is_err());

        let oom = Argon2Params {
            m_cost_kib: 1024 * 1024,
            t_cost: 1,
            p_cost: 1,
        };
        assert!(derive_master_seed("pw", &salt, oom).is_err());
    }

    #[test]
    fn root_bundle_and_recovery_key_roundtrip_and_aad_isolation() {
        let user_id = Uuid::new_v4();
        let other_user = Uuid::new_v4();
        let material = UserIdentityMaterial::generate();
        let kek = Key32::generate();
        let wrong_kek = Key32::generate();

        let wrapped = wrap_user_bundle(&material, &kek, user_id).unwrap();
        let recovered = unwrap_user_bundle(&wrapped, &kek, user_id).unwrap();
        assert_eq!(recovered.root_key, material.root_key);
        assert_eq!(recovered.sign_pub_key(), material.sign_pub_key());
        assert_eq!(recovered.box_pub_key(), material.box_pub_key());

        // Wrong KEK or swapped user_id AAD must fail.
        assert!(unwrap_user_bundle(&wrapped, &wrong_kek, user_id).is_err());
        assert!(unwrap_user_bundle(&wrapped, &kek, other_user).is_err());

        // Recovery key format/parse/unwrap roundtrip.
        let (rec_key, human) = generate_recovery_key();
        assert!(human.starts_with("ATEL-"));
        let parsed = parse_recovery_key(&human).unwrap();
        assert_eq!(parsed, rec_key);
        let rec_bundle = wrap_recovery_bundle(&material, &rec_key, user_id).unwrap();
        let from_rec = unwrap_recovery_bundle(&rec_bundle, &parsed, user_id).unwrap();
        assert_eq!(from_rec.root_key, material.root_key);
    }

    #[test]
    fn team_scope_key_grant_and_forged_signature_rejection() {
        let admin = UserIdentityMaterial::generate();
        let member = UserIdentityMaterial::generate();
        let attacker = UserIdentityMaterial::generate();
        let scope_id = Uuid::new_v4();
        let member_uid = Uuid::new_v4();
        let scope_key = Key32::generate();

        let grant = wrap_scope_key(
            scope_id,
            member_uid,
            2,
            &scope_key,
            &member.box_pub_key(),
            &admin,
        )
        .unwrap();

        let unwrapped = unwrap_scope_key(
            scope_id,
            member_uid,
            2,
            &grant,
            &admin.sign_pub_key(),
            &member,
        )
        .unwrap();
        assert_eq!(unwrapped, scope_key);

        // Forged grantor pubkey fails signature check.
        assert!(matches!(
            unwrap_scope_key(
                scope_id,
                member_uid,
                2,
                &grant,
                &attacker.sign_pub_key(),
                &member,
            ),
            Err(CryptoError::InvalidSignature)
        ));

        // Wrong epoch or wrong recipient fails.
        assert!(unwrap_scope_key(
            scope_id,
            member_uid,
            3,
            &grant,
            &admin.sign_pub_key(),
            &member,
        )
        .is_err());
        assert!(unwrap_scope_key(
            scope_id,
            member_uid,
            2,
            &grant,
            &admin.sign_pub_key(),
            &attacker,
        )
        .is_err());
    }

    #[test]
    fn envelope_v2_roundtrip_and_aad_tamper_detection() {
        let scope_id = Uuid::new_v4();
        let scope_key = Key32::generate();
        let item_key = derive_item_key(&scope_key);

        let plaintext = "Atelier 零知识同步载荷 ".repeat(50);
        let aad = format_item_aad(scope_id, "kb_doc", "doc_1", 7, 2);
        let env = encrypt_envelope(plaintext.as_bytes(), &item_key, 2, aad.as_bytes(), true)
            .unwrap();
        assert_eq!(env.compression, COMP_ZSTD);

        let wire = env.to_bytes();
        let decoded = EncryptedEnvelopeV2::from_bytes(&wire).unwrap();
        let out = decrypt_envelope(&decoded, &item_key, aad.as_bytes()).unwrap();
        assert_eq!(out, plaintext.as_bytes());

        // Tampering any AAD field (rev / item_id / epoch / scope) must fail decryption.
        let wrong_rev_aad = format_item_aad(scope_id, "kb_doc", "doc_1", 8, 2);
        assert!(matches!(
            decrypt_envelope(&decoded, &item_key, wrong_rev_aad.as_bytes()),
            Err(CryptoError::DecryptFailed)
        ));
        let wrong_epoch_aad = format_item_aad(scope_id, "kb_doc", "doc_1", 7, 1);
        assert!(decrypt_envelope(&decoded, &item_key, wrong_epoch_aad.as_bytes()).is_err());
    }

    #[test]
    fn within_scope_cas_dedup_prevents_cross_scope_correlation() {
        let scope_a = Key32::generate();
        let scope_b = Key32::generate();
        let dedup_a = derive_dedup_key(&scope_a);
        let dedup_b = derive_dedup_key(&scope_b);
        let chunk = b"identical confidential architecture pdf bytes";

        let id_a1 = compute_scope_chunk_id(&dedup_a, chunk);
        let id_a2 = compute_scope_chunk_id(&dedup_a, chunk);
        let id_b = compute_scope_chunk_id(&dedup_b, chunk);
        assert_eq!(id_a1, id_a2);
        assert_ne!(id_a1, id_b);
    }
}
