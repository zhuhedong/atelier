//! `ConnectionConfig.params` accessors. Errors are `invalid_request` [`DriverError`]s that never
//! echo parameter values.

use crate::{DriverError, DriverResult, codes};
use atelier_db_proto::ConnectionConfig;
use std::collections::BTreeMap;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::str::FromStr;
use zeroize::{Zeroize, Zeroizing};

/// Non-blank value of `key`, or an `invalid_request` error.
pub fn required<'a>(p: &'a BTreeMap<String, String>, key: &str) -> DriverResult<&'a str> {
    optional(p, key).ok_or_else(|| {
        DriverError::new(
            codes::INVALID_REQUEST,
            format!("missing required connection parameter `{key}`"),
        )
    })
}

/// Value of `key`; `None` when absent or blank (whitespace only).
pub fn optional<'a>(p: &'a BTreeMap<String, String>, key: &str) -> Option<&'a str> {
    p.get(key)
        .map(String::as_str)
        .filter(|v| !v.trim().is_empty())
}

/// Parses `key` (trimmed) or returns `default` when absent/blank.
pub fn parse_or<T: FromStr>(
    p: &BTreeMap<String, String>,
    key: &str,
    default: T,
) -> DriverResult<T> {
    match optional(p, key) {
        None => Ok(default),
        Some(v) => v.trim().parse().map_err(|_| {
            DriverError::new(
                codes::INVALID_REQUEST,
                format!("invalid value for connection parameter `{key}`"),
            )
        }),
    }
}

/// `1` / `true` / `yes` / `on` (case-insensitive) → `true`; anything else, or absent → `false`.
pub fn flag(p: &BTreeMap<String, String>, key: &str) -> bool {
    p.get(key).is_some_and(|v| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

/// Moves a credential out of the map. The returned value is wiped on drop; an empty value is
/// wiped immediately and reported as `None`. The key is always removed.
pub fn take_secret(p: &mut BTreeMap<String, String>, key: &str) -> Option<Zeroizing<String>> {
    let mut v = p.remove(key)?;
    if v.is_empty() {
        v.zeroize();
        return None;
    }
    Some(Zeroizing::new(v))
}

/// In-memory connection cache key over `id`, `driver_id` and every param (including credentials,
/// so rotation invalidates the cached connection). Call it **before** [`take_secret`].
/// Never log it.
pub fn cache_key(cfg: &ConnectionConfig) -> u64 {
    let mut h = DefaultHasher::new();
    cfg.id.hash(&mut h);
    cfg.driver_id.hash(&mut h);
    cfg.params.hash(&mut h);
    h.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit;

    fn map(kv: &[(&str, &str)]) -> BTreeMap<String, String> {
        kv.iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn code(e: DriverError) -> &'static str {
        e.code
    }

    #[test]
    fn required_optional_parse_flag() {
        let p = map(&[
            ("host", "db"),
            ("blank", "  "),
            ("port", " 5432 "),
            ("bad", "x"),
            ("on", "TRUE"),
        ]);
        assert_eq!(required(&p, "host").unwrap(), "db");
        assert_eq!(
            code(required(&p, "blank").unwrap_err()),
            codes::INVALID_REQUEST
        );
        assert_eq!(
            code(required(&p, "missing").unwrap_err()),
            codes::INVALID_REQUEST
        );
        assert_eq!(optional(&p, "blank"), None);
        assert_eq!(parse_or(&p, "port", 1u16).unwrap(), 5432);
        assert_eq!(parse_or(&p, "missing", 7u16).unwrap(), 7);
        let e = parse_or(&p, "bad", 1u16).unwrap_err();
        assert_eq!(e.code, codes::INVALID_REQUEST);
        assert!(e.message.contains("`bad`") && !e.message.contains('x'));
        assert!(flag(&p, "on"));
        assert!(!flag(&p, "host"));
        assert!(!flag(&p, "missing"));
    }

    #[test]
    fn take_secret_removes_credential_from_map() {
        let mut p = map(&[
            ("user", "app"),
            ("password", " pw with spaces "),
            ("empty", ""),
        ]);
        let secret = take_secret(&mut p, "password").unwrap();
        assert_eq!(secret.as_str(), " pw with spaces ");
        assert!(!p.contains_key("password"));
        assert!(take_secret(&mut p, "password").is_none());
        assert!(take_secret(&mut p, "empty").is_none());
        assert!(!p.contains_key("empty"));
        assert_eq!(p.len(), 1);
    }

    #[test]
    fn cache_key_tracks_params() {
        let a = testkit::config("drv-x", &[("host", "a"), ("password", "1")]);
        let mut b = a.clone();
        assert_eq!(cache_key(&a), cache_key(&b));
        b.params.insert("password".into(), "2".into());
        assert_ne!(cache_key(&a), cache_key(&b));
        let mut c = a.clone();
        c.id = "other".into();
        assert_ne!(cache_key(&a), cache_key(&c));
    }
}
