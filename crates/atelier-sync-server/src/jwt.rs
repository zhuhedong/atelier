//! Pure-Rust HS256 JWT (RFC 7519), Argon2id server-side auth verifiers,
//! deterministic anti-enumeration fake salts & random high-entropy tokens.

use argon2::{Algorithm, Argon2, Params, Version};
use atelier_sync_proto::constant_time_eq;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use chrono::Utc;
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

const JWT_HEADER_B64: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"; // {"alg":"HS256","typ":"JWT"}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwtClaims {
    pub sub: Uuid,
    pub dev: Uuid,
    pub iat: i64,
    pub exp: i64,
    pub jti: Uuid,
}

pub fn issue_jwt(secret: &[u8], user_id: Uuid, device_id: Uuid, ttl_secs: u64) -> String {
    let now = Utc::now().timestamp();
    let claims = JwtClaims {
        sub: user_id,
        dev: device_id,
        iat: now,
        exp: now + ttl_secs as i64,
        jti: Uuid::new_v4(),
    };
    let payload_json = serde_json::to_vec(&claims).expect("jwt claims serialize");
    let payload_b64 = B64URL.encode(payload_json);
    let signing_input = format!("{JWT_HEADER_B64}.{payload_b64}");

    let mut mac = <HmacSha256 as Mac>::new_from_slice(secret).expect("HMAC accepts any key");
    mac.update(signing_input.as_bytes());
    let sig_b64 = B64URL.encode(mac.finalize().into_bytes());
    format!("{signing_input}.{sig_b64}")
}

pub fn verify_jwt(secret: &[u8], token: &str) -> Option<JwtClaims> {
    let mut parts = token.split('.');
    let header_b64 = parts.next()?;
    let payload_b64 = parts.next()?;
    let sig_b64 = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    // Strictly reject any non-HS256 header (blocks `alg: none` and algorithm confusion).
    if header_b64 != JWT_HEADER_B64 {
        return None;
    }
    let given_sig = B64URL.decode(sig_b64).ok()?;
    let signing_input = format!("{header_b64}.{payload_b64}");
    let mut mac = <HmacSha256 as Mac>::new_from_slice(secret).ok()?;
    mac.update(signing_input.as_bytes());
    let expected_sig = mac.finalize().into_bytes();
    if !constant_time_eq(&given_sig, &expected_sig) {
        return None;
    }
    let payload_raw = B64URL.decode(payload_b64).ok()?;
    let claims: JwtClaims = serde_json::from_slice(&payload_raw).ok()?;
    let now = Utc::now().timestamp();
    if claims.exp <= now || claims.iat > now + 60 {
        return None;
    }
    Some(claims)
}

/// Server-side Argon2id hashing of client `AuthKey` or share `access_code_proof`.
pub fn hash_server_verifier(secret_bytes: &[u8], salt: &[u8], fast_for_tests: bool) -> Vec<u8> {
    let (m, t) = if fast_for_tests {
        (4 * 1024, 1)
    } else {
        (16 * 1024, 2)
    };
    let params = Params::new(m, t, 1, Some(32)).expect("valid argon2 params");
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; 32];
    argon2
        .hash_password_into(secret_bytes, salt, &mut out)
        .expect("argon2 hash");
    out.to_vec()
}

pub fn verify_server_verifier(
    secret_bytes: &[u8],
    salt: &[u8],
    expected_hash: &[u8],
    fast_for_tests: bool,
) -> bool {
    let actual = hash_server_verifier(secret_bytes, salt, fast_for_tests);
    constant_time_eq(&actual, expected_hash)
}

/// Deterministic pseudo-salt for unknown emails to prevent account enumeration on `/v1/auth/kdf-params`.
pub fn deterministic_fake_salt(email: &str, server_secret: &[u8]) -> [u8; 16] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(server_secret).expect("HMAC key");
    mac.update(b"atelier:fake-kdf-salt:v1|");
    mac.update(email.trim().to_ascii_lowercase().as_bytes());
    let digest = mac.finalize().into_bytes();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

pub fn random_bytes_16() -> [u8; 16] {
    let mut b = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut b);
    b
}

pub fn random_token_b64url(len: usize) -> String {
    let mut b = vec![0u8; len];
    rand::thread_rng().fill_bytes(&mut b);
    B64URL.encode(b)
}

pub fn sha256_vec(bytes: &[u8]) -> Vec<u8> {
    Sha256::digest(bytes).to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jwt_roundtrip_and_tamper_rejection() {
        let secret = b"super-secret-signing-key-32bytes!";
        let uid = Uuid::new_v4();
        let did = Uuid::new_v4();
        let tok = issue_jwt(secret, uid, did, 600);
        let claims = verify_jwt(secret, &tok).unwrap();
        assert_eq!(claims.sub, uid);
        assert_eq!(claims.dev, did);

        // Wrong secret or tampered signature rejected.
        assert!(verify_jwt(b"wrong-secret-signing-key-32bytes!", &tok).is_none());
        let tampered = format!("{tok}x");
        assert!(verify_jwt(secret, &tampered).is_none());
    }
}
