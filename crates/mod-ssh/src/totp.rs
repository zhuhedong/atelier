use anyhow::{Result, bail};
use hmac::{Hmac, Mac};
use sha1::Sha1;
use std::time::{SystemTime, UNIX_EPOCH};

type HmacSha1 = Hmac<Sha1>;

/// RFC 4648 Base32 decoder (case-insensitive, ignores spaces, hyphens, and `=` padding).
pub fn decode_base32(input: &str) -> Result<Vec<u8>> {
    let mut buffer: u64 = 0;
    let mut bits_left: u32 = 0;
    let mut out = Vec::new();

    for ch in input.chars() {
        if ch.is_ascii_whitespace() || ch == '-' || ch == '=' {
            continue;
        }
        let val: u8 = match ch.to_ascii_uppercase() {
            'A'..='Z' => (ch.to_ascii_uppercase() as u8) - b'A',
            '2'..='7' => (ch as u8) - b'2' + 26,
            _ => bail!("invalid Base32 character: {ch}"),
        };
        buffer = (buffer << 5) | (val as u64);
        bits_left += 5;
        if bits_left >= 8 {
            bits_left -= 8;
            out.push(((buffer >> bits_left) & 0xff) as u8);
        }
    }
    Ok(out)
}

/// RFC 6238 TOTP (HMAC-SHA1) from raw secret bytes.
pub fn generate_totp_raw(
    secret: &[u8],
    unix_secs: u64,
    period_secs: u64,
    digits: u32,
) -> Result<String> {
    if secret.is_empty() {
        bail!("TOTP secret cannot be empty");
    }
    if period_secs == 0 || !(6..=8).contains(&digits) {
        bail!("invalid TOTP parameters");
    }
    let counter = unix_secs / period_secs;
    let mut mac = HmacSha1::new_from_slice(secret)?;
    mac.update(&counter.to_be_bytes());
    let hash = mac.finalize().into_bytes();
    let offset = (hash[19] & 0x0f) as usize;
    let binary = (((hash[offset] & 0x7f) as u32) << 24)
        | ((hash[offset + 1] as u32) << 16)
        | ((hash[offset + 2] as u32) << 8)
        | (hash[offset + 3] as u32);
    let modulo = 10_u32.pow(digits);
    let code = binary % modulo;
    Ok(format!("{code:0width$}", width = digits as usize))
}

/// RFC 6238 TOTP from a Base32-encoded secret (standard Google Authenticator / 4A OTP format).
pub fn generate_totp_base32(base32_secret: &str, unix_secs: u64) -> Result<String> {
    let raw = decode_base32(base32_secret)?;
    generate_totp_raw(&raw, unix_secs, 30, 6)
}

pub fn generate_totp_now(base32_secret: &str) -> Result<String> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    generate_totp_base32(base32_secret, now)
}
