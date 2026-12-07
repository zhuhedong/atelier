//! Sensitive-data masking: column-name detection, demo-mode partial masks and value-pattern
//! fallback (emails, CN mobile numbers, CN id-card numbers, JWTs, long hex / base64 tokens).

use atelier_db_proto::{DbValue, KvEntryDetail, QueryResultPage};
use std::sync::LazyLock;

pub const MASK: &str = "***";

const SENSITIVE_MARKERS: [&str; 22] = [
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "apikey",
    "accesskey",
    "privatekey",
    "credential",
    "salt",
    "phone",
    "mobile",
    "telephone",
    "idcard",
    "idno",
    "ssn",
    "email",
    "mail",
    "bankcard",
    "cardno",
    "address",
    "creditcard",
];

/// Normalised (lower-case, `_`/`-`/space removed) column name contains a sensitive marker.
pub fn is_sensitive_column(name: &str) -> bool {
    let n: String = name
        .chars()
        .filter(|c| !matches!(c, '_' | '-' | ' ' | '.'))
        .flat_map(char::to_lowercase)
        .collect();
    SENSITIVE_MARKERS.iter().any(|m| n.contains(m))
}

static EMAIL_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}").unwrap()
});
static EMAIL_FULL_RE: LazyLock<regex::Regex> =
    LazyLock::new(|| regex::Regex::new(r"^([^@\s]+)@([^@\s]+)$").unwrap());
static PHONE_RE: LazyLock<regex::Regex> =
    LazyLock::new(|| regex::Regex::new(r"(?:^|\D)(?:\+?86[- ]?)?1[3-9]\d{9}(?:\D|$)").unwrap());
static PHONE_FULL_RE: LazyLock<regex::Regex> =
    LazyLock::new(|| regex::Regex::new(r"^(\+?86[- ]?)?(1[3-9]\d)(\d{4})(\d{4})$").unwrap());
static ID_CARD_RE: LazyLock<regex::Regex> =
    LazyLock::new(|| regex::Regex::new(r"(?:^|\D)\d{17}[\dXx](?:\D|$)").unwrap());
static JWT_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r"eyJ[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]*").unwrap()
});
static LONG_HEX_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r"(?:^|[^0-9A-Fa-f])[0-9A-Fa-f]{32,}(?:[^0-9A-Fa-f]|$)").unwrap()
});
static LONG_B64_RE: LazyLock<regex::Regex> =
    LazyLock::new(|| regex::Regex::new(r"[A-Za-z0-9+/_\-]{40,}={0,2}").unwrap());

fn text_is_sensitive(s: &str) -> bool {
    EMAIL_RE.is_match(s)
        || PHONE_RE.is_match(s)
        || ID_CARD_RE.is_match(s)
        || JWT_RE.is_match(s)
        || LONG_HEX_RE.is_match(s)
        || LONG_B64_RE.is_match(s)
}

/// Masks a JSON document recursively: values under sensitive key names (any depth) and string /
/// number values that look sensitive become `"***"`.
pub fn mask_json(v: &serde_json::Value) -> serde_json::Value {
    use serde_json::Value as J;
    let masked = || J::String(MASK.into());
    match v {
        J::Object(m) => J::Object(
            m.iter()
                .map(|(k, x)| {
                    let x = if is_sensitive_column(k) && !x.is_null() {
                        masked()
                    } else {
                        mask_json(x)
                    };
                    (k.clone(), x)
                })
                .collect(),
        ),
        J::Array(items) => J::Array(items.iter().map(mask_json).collect()),
        J::String(s) if text_is_sensitive(s) => masked(),
        J::Number(n) if text_is_sensitive(&n.to_string()) => masked(),
        x => x.clone(),
    }
}

fn json_document(s: &str) -> Option<serde_json::Value> {
    let t = s.trim_start();
    if !t.starts_with(['{', '[']) {
        return None;
    }
    serde_json::from_str(s).ok()
}

/// Value-pattern fallback: JSON documents (`Json`, or `Text` holding an object / array) are
/// masked per key with [`mask_json`]; other values are masked whole when they contain
/// sensitive-looking data.
pub fn mask_sensitive_values(v: &DbValue) -> DbValue {
    match v {
        DbValue::Json(s) => {
            if let Some(doc) = json_document(s) {
                return DbValue::Json(mask_json(&doc).to_string());
            }
        }
        DbValue::Text(s) => {
            if let Some(doc) = json_document(s) {
                return DbValue::Text(mask_json(&doc).to_string());
            }
        }
        _ => {}
    }
    let sensitive = match v {
        DbValue::Text(s) | DbValue::Json(s) | DbValue::Decimal(s) => text_is_sensitive(s),
        DbValue::Int64(i) => text_is_sensitive(&i.to_string()),
        DbValue::UInt64(u) => text_is_sensitive(&u.to_string()),
        DbValue::Array(items) => {
            return DbValue::Array(items.iter().map(mask_sensitive_values).collect());
        }
        _ => false,
    };
    if sensitive {
        DbValue::Text(MASK.into())
    } else {
        v.clone()
    }
}

/// Partial mask keeping a hint of the shape: `138****1234`, `a***@x.com`, otherwise `***`.
pub fn partial_mask(s: &str) -> String {
    let t = s.trim();
    if let Some(c) = PHONE_FULL_RE.captures(t) {
        return format!(
            "{}{}****{}",
            c.get(1).map_or("", |m| m.as_str()),
            &c[2],
            &c[4]
        );
    }
    if let Some(c) = EMAIL_FULL_RE.captures(t) {
        let first: String = c[1].chars().take(1).collect();
        return format!("{first}***@{}", &c[2]);
    }
    MASK.into()
}

#[derive(Clone, Debug, Default)]
pub struct MaskingPolicy {
    pub enabled: bool,
    /// Extra column-name patterns treated as sensitive.
    pub extra_patterns: Vec<regex::Regex>,
}

impl MaskingPolicy {
    pub fn enabled() -> Self {
        Self {
            enabled: true,
            extra_patterns: Vec::new(),
        }
    }

    pub fn is_sensitive(&self, column: &str) -> bool {
        is_sensitive_column(column) || self.extra_patterns.iter().any(|r| r.is_match(column))
    }

    /// Demo-mode display mask. Disabled policies return the value unchanged; `NULL` stays `NULL`.
    pub fn mask_for_display(&self, column: &str, v: &DbValue) -> DbValue {
        if !self.enabled || matches!(v, DbValue::Null) {
            return v.clone();
        }
        if self.is_sensitive(column) {
            return DbValue::Text(match v {
                DbValue::Text(s) => partial_mask(s),
                DbValue::Int64(_) | DbValue::UInt64(_) | DbValue::Decimal(_) => {
                    partial_mask(&v.to_display_string())
                }
                _ => MASK.into(),
            });
        }
        mask_sensitive_values(v)
    }

    /// Masks every cell of a `QueryResultPage` in place when demo masking is enabled.
    pub fn mask_page(&self, page: &mut QueryResultPage) {
        if !self.enabled {
            return;
        }
        for row in &mut page.rows {
            for (v, c) in row.iter_mut().zip(&page.columns) {
                *v = self.mask_for_display(&c.name, v);
            }
        }
    }

    /// Masks a Redis / KV entry preview in place when demo masking is enabled.
    pub fn mask_kv_detail(&self, detail: &mut KvEntryDetail) {
        if !self.enabled {
            return;
        }
        let val = DbValue::Text(detail.value_preview.clone());
        let masked = self.mask_for_display(&detail.key, &val);
        detail.value_preview = masked.to_display_string();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sensitive_column_names() {
        for c in [
            "password_hash",
            "PassWord",
            "api_key",
            "apiKey",
            "access-key",
            "id_card",
            "ID_NO",
            "user_email",
            "mobile",
            "home_address",
            "salt",
            "refresh_token",
            "bank_card",
        ] {
            assert!(is_sensitive_column(c), "{c}");
        }
        for c in ["id", "name", "created_at", "status", "amount"] {
            assert!(!is_sensitive_column(c), "{c}");
        }
    }

    #[test]
    fn partial_masks_in_demo_mode() {
        let p = MaskingPolicy::enabled();
        assert_eq!(
            p.mask_for_display("phone", &DbValue::Text("13812341234".into())),
            DbValue::Text("138****1234".into())
        );
        assert_eq!(
            p.mask_for_display("phone", &DbValue::Int64(13812341234)),
            DbValue::Text("138****1234".into())
        );
        assert_eq!(
            p.mask_for_display("email", &DbValue::Text("alice@example.com".into())),
            DbValue::Text("a***@example.com".into())
        );
        assert_eq!(
            p.mask_for_display("password_hash", &DbValue::Text("$2b$12$abc".into())),
            DbValue::Text("***".into())
        );
        assert_eq!(
            p.mask_for_display("id_card", &DbValue::Bytes(vec![1])),
            DbValue::Text("***".into())
        );
        assert_eq!(p.mask_for_display("email", &DbValue::Null), DbValue::Null);
        assert_eq!(
            p.mask_for_display("name", &DbValue::Text("Bob".into())),
            DbValue::Text("Bob".into())
        );
        // Value fallback in non-sensitive columns.
        assert_eq!(
            p.mask_for_display("note", &DbValue::Text("call 13900001111".into())),
            DbValue::Text("***".into())
        );
        let off = MaskingPolicy::default();
        assert_eq!(
            off.mask_for_display("email", &DbValue::Text("a@b.co".into())),
            DbValue::Text("a@b.co".into())
        );
        let extra = MaskingPolicy {
            enabled: true,
            extra_patterns: vec![regex::Regex::new("(?i)^vip").unwrap()],
        };
        assert_eq!(
            extra.mask_for_display("vip_level", &DbValue::Int64(3)),
            DbValue::Text("***".into())
        );
    }

    #[test]
    fn value_pattern_fallback() {
        for s in [
            "contact: bob@corp.io",
            "13912345678",
            "11010519491231002X",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.c2lnbmF0dXJl",
            "d41d8cd98f00b204e9800998ecf8427e",
            "QWxhZGRpbjpvcGVuIHNlc2FtZQQWxhZGRpbjpvcGVuIHNlc2FtZQ==",
        ] {
            assert_eq!(
                mask_sensitive_values(&DbValue::Text(s.into())),
                DbValue::Text(MASK.into()),
                "{s}"
            );
        }
        assert_eq!(
            mask_sensitive_values(&DbValue::Int64(13912345678)),
            DbValue::Text(MASK.into())
        );
        for s in [
            "hello world",
            "2024-01-01T10:00:00",
            "order #12345",
            "1234567890",
        ] {
            assert_eq!(
                mask_sensitive_values(&DbValue::Text(s.into())),
                DbValue::Text(s.into()),
                "{s}"
            );
        }
        assert_eq!(
            mask_sensitive_values(&DbValue::Int64(42)),
            DbValue::Int64(42)
        );
        assert_eq!(
            mask_sensitive_values(&DbValue::Array(vec![
                DbValue::Text("x@y.zz".into()),
                DbValue::Int64(1)
            ])),
            DbValue::Array(vec![DbValue::Text(MASK.into()), DbValue::Int64(1)])
        );
    }

    #[test]
    fn json_documents_are_masked_by_key_at_any_depth() {
        let doc = r#"{"name":"ann","password":"short","nested":{"api_key":"k1","list":[{"token":"t"},{"ok":"x@y.io"}]},"n":1}"#;
        for v in [DbValue::Json(doc.into()), DbValue::Text(doc.into())] {
            let out = mask_sensitive_values(&v).to_display_string();
            for secret in ["short", "k1", "\"t\"", "x@y.io"] {
                assert!(!out.contains(secret), "{out}");
            }
            assert!(out.contains("\"name\":\"ann\"") && out.contains("\"n\":1"), "{out}");
        }
        assert_eq!(
            mask_sensitive_values(&DbValue::Json(r#"{"password":null}"#.into())),
            DbValue::Json(r#"{"password":null}"#.into())
        );
        assert_eq!(
            mask_sensitive_values(&DbValue::Text("{not json".into())),
            DbValue::Text("{not json".into())
        );
    }
}
