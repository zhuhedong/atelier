//! `ConnectionConfig.params` accessors. Errors are `invalid_request` [`DriverError`]s that never
//! echo parameter values.

use crate::{DriverError, DriverResult, codes};
use atelier_db_proto::ConnectionConfig;
use std::collections::BTreeMap;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::str::FromStr;
use zeroize::Zeroizing;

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
/// wiped immediately and reported as `None`. The key is always removed. [`crate::serve`] already
/// does this for every credential via [`Secrets`], so drivers normally never see one in `params`.
pub fn take_secret(p: &mut BTreeMap<String, String>, key: &str) -> Option<Zeroizing<String>> {
    let v = Zeroizing::new(p.remove(key)?);
    (!v.is_empty()).then_some(v)
}

/// Param keys treated as credentials even when a driver does not declare them `secret`
/// (ASCII case-insensitive substring match; mirrors the `redact` key list).
const SECRET_MARKERS: [&str; 5] = ["password", "passwd", "pwd", "secret", "token"];

/// `true` when `key` is one of the driver's declared secret fields or looks like a credential.
pub fn is_secret_key(key: &str, declared: &[String]) -> bool {
    let lower = key.to_ascii_lowercase();
    declared.iter().any(|d| d == key) || SECRET_MARKERS.iter().any(|m| lower.contains(m))
}

/// Credentials of one request, moved out of `ConnectionConfig.params` by [`crate::serve`] before
/// dispatch. The decoded strings themselves are moved (not copied) into [`Zeroizing`], so they
/// are wiped when the request finishes on every path (cache hit, error, early return); the
/// config handed to the driver no longer contains any credential and may be cloned freely.
#[derive(Default)]
pub struct Secrets {
    values: BTreeMap<String, Zeroizing<String>>,
}

impl Secrets {
    /// Moves every secret param (see [`is_secret_key`]) out of `cfg.params`.
    pub fn extract(cfg: &mut ConnectionConfig, declared: &[String]) -> Self {
        let keys: Vec<String> = cfg
            .params
            .keys()
            .filter(|k| is_secret_key(k, declared))
            .cloned()
            .collect();
        let values = keys
            .into_iter()
            .filter_map(|k| Some((k.clone(), take_secret(&mut cfg.params, &k)?)))
            .collect();
        Self { values }
    }

    /// Non-empty value of `key`. Never log it; copies handed to client libraries are theirs.
    pub fn get(&self, key: &str) -> Option<&str> {
        self.values
            .get(key)
            .map(|v| v.as_str())
            .filter(|v| !v.is_empty())
    }

    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }
}

/// In-memory connection cache key over `id`, `driver_id`, every param and every credential
/// (so rotation invalidates the cached connection). Never log it.
pub fn cache_key(cfg: &ConnectionConfig, secrets: &Secrets) -> u64 {
    let mut h = DefaultHasher::new();
    cfg.id.hash(&mut h);
    cfg.driver_id.hash(&mut h);
    cfg.params.hash(&mut h);
    for (k, v) in &secrets.values {
        k.hash(&mut h);
        v.as_str().hash(&mut h);
    }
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
    fn secrets_are_moved_out_of_the_config_without_copying() {
        let mut cfg = testkit::config(
            "drv-x",
            &[
                ("user", "app"),
                ("password", " pw with spaces "),
                ("api_token", "t"),
                ("empty_secret", ""),
                ("tlsCertificateKeyFilePassword", "k"),
            ],
        );
        let heap = cfg.params["password"].as_ptr();
        let s = Secrets::extract(&mut cfg, &["custom".to_string()]);
        assert_eq!(s.get("password"), Some(" pw with spaces "));
        assert_eq!(
            s.values["password"].as_ptr(),
            heap,
            "the decoded allocation itself is what gets zeroized"
        );
        assert_eq!(s.get("api_token"), Some("t"));
        assert_eq!(s.get("tlsCertificateKeyFilePassword"), Some("k"));
        assert_eq!(s.get("empty_secret"), None);
        assert_eq!(cfg.params.keys().collect::<Vec<_>>(), ["user"]);
        let mut declared = testkit::config("drv-x", &[("custom", "c"), ("host", "h")]);
        let s = Secrets::extract(&mut declared, &["custom".to_string()]);
        assert_eq!(s.get("custom"), Some("c"));
        assert_eq!(declared.params.keys().collect::<Vec<_>>(), ["host"]);
        assert!(Secrets::extract(&mut declared, &[]).is_empty());
    }

    #[test]
    fn cache_key_tracks_params_and_secrets() {
        let key = |kv: &[(&str, &str)], id: &str| {
            let mut cfg = testkit::config("drv-x", kv);
            cfg.id = id.into();
            let s = Secrets::extract(&mut cfg, &[]);
            cache_key(&cfg, &s)
        };
        let a = key(&[("host", "a"), ("password", "1")], "x");
        assert_eq!(a, key(&[("host", "a"), ("password", "1")], "x"));
        assert_ne!(a, key(&[("host", "a"), ("password", "2")], "x"));
        assert_ne!(a, key(&[("host", "a")], "x"));
        assert_ne!(a, key(&[("host", "b"), ("password", "1")], "x"));
        assert_ne!(a, key(&[("host", "a"), ("password", "1")], "y"));
    }
}
