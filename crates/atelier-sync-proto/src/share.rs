//! RFC-07 §5: Zero-knowledge Fragment E2EE Share links (`#k=...`), access-code key derivation,
//! browser-compatible manifest/asset encryption, internal X25519 grants & Runbook redaction.

use crate::crypto::{CryptoError, Key32, ScopeKeyGrantCrypto, UserIdentityMaterial, sha256_bytes};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64URL};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use chrono::{DateTime, Utc};
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use uuid::Uuid;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::Zeroize;

type HmacSha256 = Hmac<Sha256>;

/// OWASP-aligned browser-native PBKDF2-HMAC-SHA256 iteration default for share access codes.
pub const DEFAULT_SHARE_PBKDF2_ITERS: u32 = 310_000;
const MIN_SHARE_PBKDF2_ITERS: u32 = 1_000;
const MAX_SHARE_PBKDF2_ITERS: u32 = 2_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShareMode {
    /// Frozen snapshot at creation time; key carried in URL `#k=...`.
    PublicSnapshot,
    /// Updatable live share; key stored encrypted in creator's `share_registry`.
    PublicLive,
    /// Organization member targeted share; no `#k=...`, key wrapped with recipient X25519 pubkey.
    Internal,
}

impl ShareMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PublicSnapshot => "public_snapshot",
            Self::PublicLive => "public_live",
            Self::Internal => "internal",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "public_snapshot" => Some(Self::PublicSnapshot),
            "public_live" => Some(Self::PublicLive),
            "internal" => Some(Self::Internal),
            _ => None,
        }
    }
}

/// KDF descriptor stored with protected shares so the static browser viewer derives the exact key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareAccessKdfParams {
    pub kdf: String,
    pub iterations: u32,
}

impl Default for ShareAccessKdfParams {
    fn default() -> Self {
        Self {
            kdf: "pbkdf2-sha256".into(),
            iterations: DEFAULT_SHARE_PBKDF2_ITERS,
        }
    }
}

/// Highlight item optionally included in a shared knowledge bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareHighlight {
    pub quote: String,
    pub color: String,
    #[serde(default)]
    pub note: String,
}

/// Encrypted asset reference inside a shared document bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareAssetRef {
    pub rel_path: String,
    pub mime_type: String,
    pub blob_key: String,
    pub nonce_b64: String,
    pub size_bytes: u64,
    pub cipher_sha256_hex: String,
}

/// Plaintext bundle encrypted into `shares.encrypted_manifest` on the client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareBundlePayload {
    pub version: u32,
    pub title: String,
    pub markdown: String,
    #[serde(default)]
    pub tags: Vec<String>,
    pub updated_at: DateTime<Utc>,
    #[serde(default)]
    pub author_display: String,
    pub allow_download: bool,
    #[serde(default)]
    pub highlights: Vec<ShareHighlight>,
    #[serde(default)]
    pub assets: Vec<ShareAssetRef>,
}

/// Browser-friendly JSON AEAD envelope for zero-knowledge share manifests.
///
/// Decrypted directly in the browser viewer (`viewer.js`) using RFC 8439 ChaCha20-Poly1305
/// and native `DecompressionStream('gzip')` (zero third-party CDN dependencies).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareManifestEnvelope {
    pub v: u32,
    pub alg: String,
    pub comp: String,
    pub aad: String,
    pub nonce_b64: String,
    pub ct_b64: String,
}

/// Derives the final share `ContentKey` from `share_key` and optional visitor `access_code`.
///
/// - Without access code: returns `share_key` directly.
/// - With access code: `PBKDF2-HMAC-SHA256(share_key || 0x00 || access_code, salt, iterations)`.
pub fn derive_share_content_key(
    share_key: &Key32,
    access_code: Option<&str>,
    salt: Option<&[u8]>,
    iterations: u32,
) -> Result<Key32, CryptoError> {
    let Some(code) = access_code.filter(|c| !c.is_empty()) else {
        return Ok(share_key.clone());
    };
    let salt = salt.ok_or_else(|| CryptoError::InvalidKdfParams("missing access code salt".into()))?;
    if salt.len() < 16 {
        return Err(CryptoError::InvalidKdfParams(
            "access code salt must be >= 16 bytes".into(),
        ));
    }
    if !(MIN_SHARE_PBKDF2_ITERS..=MAX_SHARE_PBKDF2_ITERS).contains(&iterations) {
        return Err(CryptoError::InvalidKdfParams(format!(
            "iterations {iterations} out of safe bounds [{MIN_SHARE_PBKDF2_ITERS}, {MAX_SHARE_PBKDF2_ITERS}]"
        )));
    }
    let mut ikm = Vec::with_capacity(32 + 1 + code.len());
    ikm.extend_from_slice(share_key.as_bytes());
    ikm.push(0x00);
    ikm.extend_from_slice(code.as_bytes());
    let mut out = [0u8; 32];
    pbkdf2_hmac::<Sha256>(&ikm, salt, iterations, &mut out);
    ikm.zeroize();
    Ok(Key32::from_bytes(out))
}

/// Computes the anti-brute-force server proof for an access code without revealing the code or key.
///
/// `HMAC-SHA256(key = access_code, msg = "atelier-share-proof|" || share_id)`
pub fn compute_access_code_proof(share_id: &str, access_code: &str) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(access_code.as_bytes())
        .expect("HMAC accepts arbitrary key length");
    mac.update(b"atelier-share-proof|");
    mac.update(share_id.as_bytes());
    mac.finalize().into_bytes().into()
}

pub fn format_share_manifest_aad(share_id: &str) -> String {
    format!("atelier:share-manifest:v1|id={share_id}")
}

pub fn format_share_asset_aad(share_id: &str, blob_key: &str) -> String {
    format!("atelier:share-asset:v1|id={share_id}|blob={blob_key}")
}

/// Encrypts a [`ShareBundlePayload`] into a browser-decryptable [`ShareManifestEnvelope`].
pub fn encrypt_share_manifest(
    bundle: &ShareBundlePayload,
    share_id: &str,
    content_key: &Key32,
    use_gzip: bool,
) -> Result<Vec<u8>, CryptoError> {
    let mut raw = serde_json::to_vec(bundle).map_err(|e| CryptoError::Serde(e.to_string()))?;
    let (comp, mut payload_bytes) = if use_gzip && raw.len() >= 256 {
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&raw)
            .map_err(|e| CryptoError::Compression(e.to_string()))?;
        let gz = enc
            .finish()
            .map_err(|e| CryptoError::Compression(e.to_string()))?;
        ("gzip".to_string(), gz)
    } else {
        ("none".to_string(), raw.clone())
    };
    raw.zeroize();

    let aad = format_share_manifest_aad(share_id);
    let mut nonce = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(content_key.as_bytes()));
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: payload_bytes.as_slice(),
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| CryptoError::EncryptFailed)?;
    payload_bytes.zeroize();

    let env = ShareManifestEnvelope {
        v: 1,
        alg: "chacha20-poly1305".into(),
        comp,
        aad,
        nonce_b64: B64.encode(nonce),
        ct_b64: B64.encode(ct),
    };
    serde_json::to_vec(&env).map_err(|e| CryptoError::Serde(e.to_string()))
}

/// Decrypts a serialized [`ShareManifestEnvelope`] verifying exact `share_id` AAD.
pub fn decrypt_share_manifest(
    envelope_bytes: &[u8],
    share_id: &str,
    content_key: &Key32,
) -> Result<ShareBundlePayload, CryptoError> {
    let env: ShareManifestEnvelope =
        serde_json::from_slice(envelope_bytes).map_err(|_| CryptoError::InvalidEnvelope)?;
    if env.v != 1 || env.alg != "chacha20-poly1305" {
        return Err(CryptoError::InvalidEnvelope);
    }
    let expected_aad = format_share_manifest_aad(share_id);
    if env.aad != expected_aad {
        return Err(CryptoError::DecryptFailed);
    }
    let nonce_vec = B64
        .decode(&env.nonce_b64)
        .map_err(|_| CryptoError::InvalidEnvelope)?;
    let nonce: [u8; 12] = nonce_vec
        .try_into()
        .map_err(|_| CryptoError::InvalidEnvelope)?;
    let ct = B64
        .decode(&env.ct_b64)
        .map_err(|_| CryptoError::InvalidEnvelope)?;

    let cipher = ChaCha20Poly1305::new(Key::from_slice(content_key.as_bytes()));
    let mut plain = cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: ct.as_slice(),
                aad: expected_aad.as_bytes(),
            },
        )
        .map_err(|_| CryptoError::DecryptFailed)?;

    let mut json_bytes = match env.comp.as_str() {
        "none" => plain,
        "gzip" => {
            let mut dec = GzDecoder::new(plain.as_slice());
            let mut out = Vec::new();
            dec.read_to_end(&mut out)
                .map_err(|e| CryptoError::Compression(e.to_string()))?;
            plain.zeroize();
            out
        }
        _ => {
            plain.zeroize();
            return Err(CryptoError::InvalidEnvelope);
        }
    };
    let bundle: ShareBundlePayload =
        serde_json::from_slice(&json_bytes).map_err(|e| CryptoError::Serde(e.to_string()))?;
    json_bytes.zeroize();
    Ok(bundle)
}

/// Encrypts a share attachment blob with AAD bound to `(share_id, blob_key)`.
/// Returns `(nonce, ciphertext, cipher_sha256_hex)`.
pub fn encrypt_share_asset(
    raw_bytes: &[u8],
    share_id: &str,
    blob_key: &str,
    content_key: &Key32,
) -> Result<([u8; 12], Vec<u8>, String), CryptoError> {
    let mut nonce = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce);
    let aad = format_share_asset_aad(share_id, blob_key);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(content_key.as_bytes()));
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: raw_bytes,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| CryptoError::EncryptFailed)?;
    let digest_hex = hex::encode(sha256_bytes(&ct));
    Ok((nonce, ct, digest_hex))
}

/// Decrypts a share attachment blob verifying exact `(share_id, blob_key)` AAD.
pub fn decrypt_share_asset(
    nonce: &[u8; 12],
    ciphertext: &[u8],
    share_id: &str,
    blob_key: &str,
    content_key: &Key32,
) -> Result<Vec<u8>, CryptoError> {
    let aad = format_share_asset_aad(share_id, blob_key);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(content_key.as_bytes()));
    cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| CryptoError::DecryptFailed)
}

/// Builds a zero-knowledge public share URL whose secret key lives strictly in `#k=...`.
pub fn build_public_share_url(base_url: &str, share_id: &str, share_key: &Key32) -> String {
    let base = base_url.trim_end_matches('/');
    let key_b64 = B64URL.encode(share_key.as_bytes());
    format!("{base}/s/{share_id}#k={key_b64}")
}

/// Parses `https://host/s/{share_id}#k={base64url}` back into `(share_id, ShareKey)`.
pub fn parse_public_share_url(url: &str) -> Result<(String, Key32), CryptoError> {
    let (before_hash, frag) = url.split_once('#').ok_or(CryptoError::InvalidKey)?;
    let share_id = before_hash
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
        .ok_or(CryptoError::InvalidKey)?
        .to_string();

    let key_param = frag
        .split('&')
        .find_map(|kv| kv.strip_prefix("k="))
        .ok_or(CryptoError::InvalidKey)?;
    let raw = B64URL
        .decode(key_param)
        .map_err(|_| CryptoError::InvalidKey)?;
    let key = Key32::try_from_slice(&raw)?;
    Ok((share_id, key))
}

fn internal_share_sig_digest(
    share_id: &str,
    target_user_id: Uuid,
    ephemeral_pub: &[u8; 32],
    wrapped_key: &[u8],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"atelier:share-internal-sig:v1|");
    h.update(share_id.as_bytes());
    h.update(target_user_id.as_bytes());
    h.update(ephemeral_pub);
    h.update(wrapped_key);
    h.finalize().into()
}

/// Wraps `ShareKey` for an organization member in `ShareMode::Internal` (no `#k=...` needed).
pub fn wrap_internal_share_key(
    share_id: &str,
    target_user_id: Uuid,
    share_key: &Key32,
    target_box_pub: &[u8; 32],
    creator: &UserIdentityMaterial,
) -> Result<ScopeKeyGrantCrypto, CryptoError> {
    let mut eph_bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut eph_bytes);
    let eph_secret = X25519StaticSecret::from(eph_bytes);
    eph_bytes.zeroize();
    let eph_pub = X25519PublicKey::from(&eph_secret).to_bytes();

    let shared = eph_secret.diffie_hellman(&X25519PublicKey::from(*target_box_pub));
    let hk = Hkdf::<Sha256>::new(None, shared.as_bytes());
    let mut wrap_bytes = [0u8; 32];
    hk.expand(b"atelier-internal-share-wrap-v1", &mut wrap_bytes)
        .expect("32B HKDF");
    let wrap_key = Key32::from_bytes(wrap_bytes);

    let aad = format!("atelier:share-internal:v1|id={share_id}|user={target_user_id}");
    let mut nonce = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(wrap_key.as_bytes()));
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: share_key.as_bytes(),
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| CryptoError::EncryptFailed)?;
    let mut wrapped = Vec::with_capacity(12 + ct.len());
    wrapped.extend_from_slice(&nonce);
    wrapped.extend_from_slice(&ct);

    let digest = internal_share_sig_digest(share_id, target_user_id, &eph_pub, &wrapped);
    let sig = creator.sign(&digest);
    Ok(ScopeKeyGrantCrypto {
        ephemeral_pub: eph_pub,
        wrapped_key: wrapped,
        grant_sig: sig,
    })
}

/// Unwraps `ShareKey` for `ShareMode::Internal` after verifying creator Ed25519 signature.
pub fn unwrap_internal_share_key(
    share_id: &str,
    my_user_id: Uuid,
    grant: &ScopeKeyGrantCrypto,
    creator_sign_pub: &[u8; 32],
    recipient: &UserIdentityMaterial,
) -> Result<Key32, CryptoError> {
    let digest = internal_share_sig_digest(
        share_id,
        my_user_id,
        &grant.ephemeral_pub,
        &grant.wrapped_key,
    );
    UserIdentityMaterial::verify_signature(creator_sign_pub, &digest, &grant.grant_sig)?;
    if grant.wrapped_key.len() < 12 + 16 {
        return Err(CryptoError::InvalidEnvelope);
    }
    let my_secret = X25519StaticSecret::from(recipient.box_secret);
    let shared = my_secret.diffie_hellman(&X25519PublicKey::from(grant.ephemeral_pub));
    let hk = Hkdf::<Sha256>::new(None, shared.as_bytes());
    let mut wrap_bytes = [0u8; 32];
    hk.expand(b"atelier-internal-share-wrap-v1", &mut wrap_bytes)
        .expect("32B HKDF");
    let wrap_key = Key32::from_bytes(wrap_bytes);

    let aad = format!("atelier:share-internal:v1|id={share_id}|user={my_user_id}");
    let (nonce, ct) = grant.wrapped_key.split_at(12);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(wrap_key.as_bytes()));
    let mut raw = cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ct,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| CryptoError::DecryptFailed)?;
    let key = Key32::try_from_slice(&raw)?;
    raw.zeroize();
    Ok(key)
}

/// Sanitizes private RFC1918 IPv4 addresses, `.internal`/`.corp`/`.local` hostnames,
/// and inline password/token literals inside Runbook markdown before external sharing.
/// Returns `(redacted_markdown, replacement_count)`.
pub fn redact_runbook_markdown(markdown: &str) -> (String, usize) {
    let mut count = 0usize;
    let mut out_lines = Vec::new();
    for line in markdown.lines() {
        let mut cur = line.to_string();
        cur = redact_private_ipv4_tokens(&cur, &mut count);
        cur = redact_internal_domains(&cur, &mut count);
        cur = redact_secret_assignments(&cur, &mut count);
        out_lines.push(cur);
    }
    let mut out = out_lines.join("\n");
    if markdown.ends_with('\n') {
        out.push('\n');
    }
    (out, count)
}

fn is_private_ipv4(token: &str) -> bool {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 4 {
        return false;
    }
    let Ok(a) = parts[0].parse::<u8>() else {
        return false;
    };
    let Ok(b) = parts[1].parse::<u8>() else {
        return false;
    };
    let Ok(_) = parts[2].parse::<u8>() else {
        return false;
    };
    let Ok(_) = parts[3].parse::<u8>() else {
        return false;
    };
    a == 10 || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168)
}

fn redact_private_ipv4_tokens(line: &str, count: &mut usize) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
                i += 1;
            }
            let tok = &line[start..i];
            let prev_ok = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
            let next_ok = i == bytes.len() || !bytes[i].is_ascii_alphanumeric();
            if prev_ok && next_ok && is_private_ipv4(tok) {
                out.push_str("<INTERNAL_IP>");
                *count += 1;
            } else {
                out.push_str(tok);
            }
        } else {
            let ch = line[i..].chars().next().expect("valid utf8");
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn redact_internal_domains(line: &str, count: &mut usize) -> String {
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    let bytes = line.as_bytes();
    while i < bytes.len() {
        if bytes[i].is_ascii_alphanumeric() {
            let start = i;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'.' || bytes[i] == b'-')
            {
                i += 1;
            }
            let tok = &line[start..i];
            let lower = tok.to_ascii_lowercase();
            if lower.contains('.')
                && (lower.ends_with(".internal")
                    || lower.ends_with(".corp")
                    || lower.ends_with(".lan")
                    || lower.ends_with(".local"))
            {
                out.push_str("<INTERNAL_HOST>");
                *count += 1;
            } else {
                out.push_str(tok);
            }
        } else {
            let ch = line[i..].chars().next().expect("valid utf8");
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn redact_secret_assignments(line: &str, count: &mut usize) -> String {
    let lower = line.to_ascii_lowercase();
    for key in ["password=", "passwd=", "token=", "api_key=", "secret="] {
        if let Some(pos) = lower.find(key) {
            let val_start = pos + key.len();
            let rest = &line[val_start..];
            let val_end = rest
                .find(|c: char| c.is_whitespace() || matches!(c, '&' | ';' | ',' | ')' | '}'))
                .unwrap_or(rest.len());
            if val_end > 0 && &rest[..val_end] != "<REDACTED>" {
                let mut rebuilt = String::with_capacity(line.len());
                rebuilt.push_str(&line[..val_start]);
                rebuilt.push_str("<REDACTED>");
                rebuilt.push_str(&rest[val_end..]);
                *count += 1;
                return redact_secret_assignments(&rebuilt, count);
            }
        }
    }
    line.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_share_manifest_and_access_code_roundtrip() {
        let share_id = "shr_AbCdEf0123456789";
        let share_key = Key32::generate();
        let url = build_public_share_url("https://sync.atelier.dev/", share_id, &share_key);
        assert!(url.starts_with("https://sync.atelier.dev/s/shr_AbCdEf0123456789#k="));
        let (parsed_id, parsed_key) = parse_public_share_url(&url).unwrap();
        assert_eq!(parsed_id, share_id);
        assert_eq!(parsed_key, share_key);

        let salt = [42u8; 16];
        let content_key =
            derive_share_content_key(&share_key, Some("849201"), Some(&salt), 5_000).unwrap();
        let wrong_code_key =
            derive_share_content_key(&share_key, Some("000000"), Some(&salt), 5_000).unwrap();
        assert_ne!(content_key, wrong_code_key);

        let bundle = ShareBundlePayload {
            version: 1,
            title: "线上故障排查指南".into(),
            markdown: "# 排查步骤\n\n".repeat(40),
            tags: vec!["ops".into(), "runbook".into()],
            updated_at: Utc::now(),
            author_display: "Alice".into(),
            allow_download: true,
            highlights: vec![ShareHighlight {
                quote: "排查步骤".into(),
                color: "yellow".into(),
                note: "关键".into(),
            }],
            assets: vec![],
        };

        let wire = encrypt_share_manifest(&bundle, share_id, &content_key, true).unwrap();
        // Zero-knowledge check: plaintext title/markdown must not appear in wire envelope.
        let wire_str = String::from_utf8_lossy(&wire);
        assert!(!wire_str.contains("线上故障排查指南"));

        let decoded = decrypt_share_manifest(&wire, share_id, &content_key).unwrap();
        assert_eq!(decoded, bundle);

        // Wrong access code or mismatched share_id must fail decryption.
        assert!(decrypt_share_manifest(&wire, share_id, &wrong_code_key).is_err());
        assert!(decrypt_share_manifest(&wire, "other_share_id", &content_key).is_err());

        // Asset blob encryption roundtrip.
        let raw_img = b"\x89PNG\r\n\x1a\nfake-png-bytes";
        let (nonce, ct, sha) = encrypt_share_asset(raw_img, share_id, "img1", &content_key).unwrap();
        assert_eq!(sha.len(), 64);
        let dec_img = decrypt_share_asset(&nonce, &ct, share_id, "img1", &content_key).unwrap();
        assert_eq!(dec_img, raw_img);
        assert!(decrypt_share_asset(&nonce, &ct, share_id, "img2", &content_key).is_err());
    }

    #[test]
    fn internal_share_key_wrap_unwrap_and_runbook_redaction() {
        let creator = UserIdentityMaterial::generate();
        let colleague = UserIdentityMaterial::generate();
        let share_key = Key32::generate();
        let uid = Uuid::new_v4();

        let grant = wrap_internal_share_key(
            "shr_team_1",
            uid,
            &share_key,
            &colleague.box_pub_key(),
            &creator,
        )
        .unwrap();
        let opened = unwrap_internal_share_key(
            "shr_team_1",
            uid,
            &grant,
            &creator.sign_pub_key(),
            &colleague,
        )
        .unwrap();
        assert_eq!(opened, share_key);

        let raw_md = "ssh ops@10.24.8.12\ncurl https://db.prod.corp.internal?token=abc123&password=secret99\n";
        let (redacted, count) = redact_runbook_markdown(raw_md);
        assert!(count >= 4);
        assert!(!redacted.contains("10.24.8.12"));
        assert!(!redacted.contains("db.prod.corp.internal"));
        assert!(!redacted.contains("abc123"));
        assert!(!redacted.contains("secret99"));
        assert!(redacted.contains("<INTERNAL_IP>"));
        assert!(redacted.contains("<INTERNAL_HOST>"));
        assert!(redacted.contains("<REDACTED>"));
    }
}
