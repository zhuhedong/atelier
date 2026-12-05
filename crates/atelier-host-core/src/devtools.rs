//! RFC-06 Built-in Zero-Latency Dev Micro-Tools:
//! JSON formatter/minifier, Unix sec/ms timestamp converter, JWT decoder, Base64, UUID v4.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use chrono::{DateTime, Local, TimeZone, Utc};

pub fn format_json(input: &str, pretty: bool) -> Result<String, String> {
    let val: serde_json::Value =
        serde_json::from_str(input.trim()).map_err(|e| format!("JSON 语法错误: {e}"))?;
    let out = if pretty {
        serde_json::to_string_pretty(&val)
    } else {
        serde_json::to_string(&val)
    };
    out.map_err(|e| e.to_string())
}

/// Converts a Unix timestamp (auto-detecting seconds vs milliseconds) or RFC3339 string
/// into both UTC and Local human-readable representations + numeric epochs.
pub fn convert_timestamp(input: &str) -> Result<String, String> {
    let s = input.trim();
    if s.is_empty() {
        let now_utc = Utc::now();
        let now_local = now_utc.with_timezone(&Local);
        return Ok(format!(
            "当前时间:\n  Local: {}\n  UTC:   {}\n  Unix(s):  {}\n  Unix(ms): {}",
            now_local.format("%Y-%m-%d %H:%M:%S %:z"),
            now_utc.format("%Y-%m-%d %H:%M:%S UTC"),
            now_utc.timestamp(),
            now_utc.timestamp_millis(),
        ));
    }

    if let Ok(num) = s.parse::<i64>() {
        let dt_utc = if num.abs() >= 100_000_000_000 {
            Utc.timestamp_millis_opt(num)
                .single()
                .ok_or_else(|| "毫秒时间戳超出范围".to_owned())?
        } else {
            Utc.timestamp_opt(num, 0)
                .single()
                .ok_or_else(|| "秒级时间戳超出范围".to_owned())?
        };
        let dt_local = dt_utc.with_timezone(&Local);
        return Ok(format!(
            "识别为{}时间戳:\n  Local: {}\n  UTC:   {}\n  Unix(s):  {}\n  Unix(ms): {}",
            if num.abs() >= 100_000_000_000 {
                "毫秒"
            } else {
                "秒级"
            },
            dt_local.format("%Y-%m-%d %H:%M:%S %:z"),
            dt_utc.format("%Y-%m-%d %H:%M:%S UTC"),
            dt_utc.timestamp(),
            dt_utc.timestamp_millis(),
        ));
    }

    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        let dt_utc = dt.with_timezone(&Utc);
        let dt_local = dt.with_timezone(&Local);
        return Ok(format!(
            "解析 RFC3339 成功:\n  Local: {}\n  UTC:   {}\n  Unix(s):  {}\n  Unix(ms): {}",
            dt_local.format("%Y-%m-%d %H:%M:%S %:z"),
            dt_utc.format("%Y-%m-%d %H:%M:%S UTC"),
            dt_utc.timestamp(),
            dt_utc.timestamp_millis(),
        ));
    }

    Err("请输入 10 位秒级 / 13 位毫秒级时间戳，或 RFC3339 时间字符串（如 2026-12-05T20:00:00+08:00）".into())
}

/// Decodes a JWT's Header & Payload locally (without signature verification).
pub fn decode_jwt(token: &str) -> Result<String, String> {
    let parts: Vec<&str> = token.trim().split('.').collect();
    if parts.len() < 2 {
        return Err("无效 JWT：至少需要 header.payload 两段".into());
    }
    let header_bytes = B64_URL
        .decode(parts[0])
        .map_err(|e| format!("Header Base64URL 解码失败: {e}"))?;
    let payload_bytes = B64_URL
        .decode(parts[1])
        .map_err(|e| format!("Payload Base64URL 解码失败: {e}"))?;

    let header_val: serde_json::Value =
        serde_json::from_slice(&header_bytes).map_err(|e| format!("Header JSON 无效: {e}"))?;
    let payload_val: serde_json::Value =
        serde_json::from_slice(&payload_bytes).map_err(|e| format!("Payload JSON 无效: {e}"))?;

    let exp_note = payload_val
        .get("exp")
        .and_then(|v| v.as_i64())
        .and_then(|ts| Utc.timestamp_opt(ts, 0).single())
        .map(|dt| {
            let local = dt.with_timezone(&Local);
            let expired = if dt < Utc::now() { "已过期" } else { "有效" };
            format!("\n--- EXP 过期时间 ---\n{} ({expired})", local.format("%Y-%m-%d %H:%M:%S %:z"))
        })
        .unwrap_or_default();

    Ok(format!(
        "--- HEADER ---\n{}\n\n--- PAYLOAD ---\n{}{exp_note}",
        serde_json::to_string_pretty(&header_val).unwrap_or_default(),
        serde_json::to_string_pretty(&payload_val).unwrap_or_default(),
    ))
}

pub fn base64_encode(input: &str) -> String {
    B64_STD.encode(input.as_bytes())
}

pub fn base64_decode(input: &str) -> Result<String, String> {
    let bytes = B64_STD
        .decode(input.trim())
        .map_err(|e| format!("Base64 解码失败: {e}"))?;
    String::from_utf8(bytes).map_err(|e| format!("解码结果非合法 UTF-8: {e}"))
}

pub fn generate_uuids(count: usize) -> String {
    (0..count.clamp(1, 20))
        .map(|_| uuid::Uuid::new_v4().to_string())
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn micro_tools_work_accurately() {
        let pretty = format_json(r#"{"a":1,"b":"ok"}"#, true).unwrap();
        assert!(pretty.contains('\n'));
        assert!(convert_timestamp("1764900000").unwrap().contains("秒级"));
        assert!(convert_timestamp("1764900000123").unwrap().contains("毫秒"));

        let enc = base64_encode("Atelier 工作台");
        assert_eq!(base64_decode(&enc).unwrap(), "Atelier 工作台");

        // Standard test JWT: {"alg":"HS256","typ":"JWT"}.{"sub":"zhuhd","exp":1900000000}.sig
        let h = B64_URL.encode(r#"{"alg":"HS256","typ":"JWT"}"#);
        let p = B64_URL.encode(r#"{"sub":"zhuhd","exp":1900000000}"#);
        let jwt = format!("{h}.{p}.dummy");
        let decoded = decode_jwt(&jwt).unwrap();
        assert!(decoded.contains("zhuhd"));
        assert!(decoded.contains("HS256"));
    }
}
