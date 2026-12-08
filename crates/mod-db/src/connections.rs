//! Connection catalogue (`<data_dir>/db/connections.json`): `DbConnectionEntry`,
//! `ConnectionStore` (atomic writes, starter demo connection, plaintext-credential rejection)
//! and `env_level`.

use crate::error::DbError;
use crate::secrets::SECRET_REF_SUFFIX;
use atelier_db_proto::ConnectionConfig;
use atelier_protocol::{CatalogKind, CatalogSearchEntry, EnvironmentLevel};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

/// Id of the starter SQLite demo connection.
pub const DEMO_CONNECTION_ID: &str = "db_demo_sqlite";
/// Module id used in catalog entries.
pub const MODULE_ID: &str = "mod-db";

/// Fallback credential key names rejected in plaintext even when the driver's capabilities are
/// not known yet (matched against the lower-cased key).
const FALLBACK_SECRET_MARKERS: [&str; 13] = [
    "password",
    "passwd",
    "pwd",
    "passphrase",
    "secret",
    "token",
    "private_key",
    "privatekey",
    "credential",
    "apikey",
    "api_key",
    "accesskey",
    "access_key",
];

static URL_RE: LazyLock<regex::Regex> =
    LazyLock::new(|| regex::Regex::new(r"(?i)^[a-z][a-z0-9+.\-]*://").expect("url regex"));
/// libpq / ODBC style `key=value` connection strings embedding a password.
static DSN_PASSWORD_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r"(?i)(^|[\s;&?])(password|passwd|pwd|sslpassword)\s*=").expect("dsn regex")
});

fn credential_like(key_lower: &str) -> bool {
    FALLBACK_SECRET_MARKERS
        .iter()
        .any(|m| key_lower.contains(m))
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = |c: u8| (c as char).to_digit(16);
        match (
            b[i],
            b.get(i + 1).copied().and_then(hex),
            b.get(i + 2).copied().and_then(hex),
        ) {
            (b'%', Some(h), Some(l)) => {
                out.push((h * 16 + l) as u8);
                i += 3;
            }
            (b'+', ..) => {
                out.push(b' ');
                i += 1;
            }
            (c, ..) => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Credential-carrying query option of a connection URI (`?password=…`,
/// `tlsCertificateKeyFilePassword=…`, `authMechanismProperties=AWS_SESSION_TOKEN:…`), by name.
pub fn url_credential_option(value: &str) -> Option<String> {
    let v = value.trim();
    if !URL_RE.is_match(v) {
        return None;
    }
    let query = v.split_once('?')?.1;
    let query = query.split('#').next().unwrap_or("");
    query.split(['&', ';']).find_map(|pair| {
        let (k, val) = pair.split_once('=').unwrap_or((pair, ""));
        let key = percent_decode(k).trim().to_ascii_lowercase();
        let val = percent_decode(val).to_ascii_lowercase();
        let props = key == "authmechanismproperties"
            && ["token", "secret", "password", "key"]
                .iter()
                .any(|m| val.contains(m));
        (credential_like(&key) || props).then_some(key)
    })
}

/// `true` when `value` looks like a URL that embeds credentials (`scheme://user[:pw]@host`).
pub fn url_has_userinfo(value: &str) -> bool {
    value.trim().split_once("://").is_some_and(|(_, rest)| {
        rest.split(['/', '?', '#'])
            .next()
            .is_some_and(|authority| authority.contains('@'))
    })
}

/// Recognise the driver-supported subset before the untrusted string can enter the catalogue.
/// SQL drivers take separate host/port fields; ClickHouse and MongoDB take URLs, and Redis also
/// accepts scheme-prefixed `redis://` / `rediss://` hosts (single `host[:port]`, no userinfo,
/// path, query, or fragment).
fn valid_connection_url(driver: &str, key: &str, value: &str) -> bool {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum UrlKind {
        Mongo,
        ClickHouse,
        RedisHost,
    }

    let Some((scheme, rest)) = value.split_once("://") else {
        return false;
    };
    let scheme_lower = scheme.to_ascii_lowercase();
    let kind = match (driver, key, scheme_lower.as_str()) {
        ("drv-mongodb", "uri", "mongodb" | "mongodb+srv") => UrlKind::Mongo,
        ("drv-clickhouse", "url", "http" | "https") => UrlKind::ClickHouse,
        ("drv-redis", "host", "redis" | "rediss") => UrlKind::RedisHost,
        _ => return false,
    };
    if value.bytes().any(|b| {
        !b.is_ascii_graphic()
            || matches!(
                b,
                b'\\' | b'#' | b'"' | b'<' | b'>' | b'{' | b'}' | b'|' | b'^' | b'`'
            )
    }) || value.match_indices('%').any(|(i, _)| {
        !value
            .as_bytes()
            .get(i + 1..i + 3)
            .is_some_and(|s| s.iter().all(u8::is_ascii_hexdigit))
    }) {
        return false;
    }
    let (location, query) = rest
        .split_once('?')
        .map_or((rest, None), |(l, q)| (l, Some(q)));
    let (authority, path) = location.split_once('/').unwrap_or((location, ""));
    let srv = scheme_lower == "mongodb+srv";
    let mongo = kind == UrlKind::Mongo;
    if (!mongo || srv) && authority.contains(',') || mongo && path.contains('/') {
        return false;
    }
    if kind == UrlKind::RedisHost && !path.is_empty() {
        return false;
    }
    if !authority.split(',').all(|host| valid_host_port(host, srv)) {
        return false;
    }
    let Some(query) = query else { return true };
    mongo
        && query.split('&').all(|item| {
            let Some((name, value)) = item.split_once('=') else {
                return false;
            };
            if value.is_empty() || value.contains([';', '?', '=']) {
                return false;
            }
            match name.to_ascii_lowercase().as_str() {
                "tls" | "retrywrites" | "retryreads" | "directconnection" => {
                    matches!(value, "true" | "false")
                }
                "serverselectiontimeoutms" | "connecttimeoutms" => value.parse::<u32>().is_ok(),
                "authsource" | "replicaset" | "appname" | "tlscafile" => true,
                _ => false,
            }
        })
}

fn valid_host_port(endpoint: &str, srv: bool) -> bool {
    let port = if let Some(v6) = endpoint.strip_prefix('[') {
        let Some((addr, suffix)) = v6.split_once(']') else {
            return false;
        };
        if srv || addr.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        if suffix.is_empty() {
            return true;
        }
        let Some(port) = suffix.strip_prefix(':') else {
            return false;
        };
        Some(port)
    } else {
        let (name, port) = endpoint
            .split_once(':')
            .map_or((endpoint, None), |(n, p)| (n, Some(p)));
        let name = name.strip_suffix('.').unwrap_or(name);
        if name.len() > 253
            || !name.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        {
            return false;
        }
        if name
            .rsplit('.')
            .next()
            .is_some_and(|s| s.bytes().all(|b| b.is_ascii_digit()))
        {
            if srv || name.parse::<std::net::Ipv4Addr>().is_err() {
                return false;
            }
        } else if srv && !name.contains('.') {
            return false;
        }
        port
    };
    port.is_none_or(|p| {
        !srv && p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u16>().is_ok_and(|n| n > 0)
    })
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AiSampleMode {
    /// DDL plus a few masked sample rows.
    #[default]
    MaskedSamples,
    /// DDL only; no row is ever read for AI context.
    DdlOnly,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct DbConnectionEntry {
    #[serde(flatten)]
    pub config: ConnectionConfig,
    #[serde(default)]
    pub group: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub ai_samples: AiSampleMode,
    /// Explicit opt-in to using this connection identity for local MCP requests.
    #[serde(default)]
    pub mcp_enabled: bool,
}

impl DbConnectionEntry {
    pub fn new(config: ConnectionConfig) -> Self {
        Self {
            config,
            group: None,
            tags: Vec::new(),
            mcp_enabled: false,
            ai_samples: AiSampleMode::default(),
        }
    }
}

/// `prod|production|prd` → Prod; `staging|stage|uat|pre|preprod|test` → Staging; else Dev.
pub fn env_level(env: &str) -> EnvironmentLevel {
    match env.trim().to_ascii_lowercase().as_str() {
        "prod" | "production" | "prd" => EnvironmentLevel::Prod,
        "staging" | "stage" | "uat" | "pre" | "preprod" | "pre-prod" => EnvironmentLevel::Staging,
        _ => EnvironmentLevel::Dev,
    }
}

#[derive(Serialize, Deserialize)]
struct StoreFile {
    version: u32,
    #[serde(default)]
    connections: Vec<DbConnectionEntry>,
}

/// A stored entry that failed [`validate_entry`] on load (e.g. a plaintext password written by
/// an older version or by hand). It is not loaded, so it is never sent to a driver nor written
/// back by the next save; only its id, name and the reason (key names only) are kept.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantinedConnection {
    pub id: String,
    pub name: String,
    pub reason: String,
}

#[derive(Clone)]
pub struct ConnectionStore {
    path: PathBuf,
    entries: BTreeMap<String, DbConnectionEntry>,
    quarantined: Vec<QuarantinedConnection>,
}

/// `<data_dir>/db`.
pub fn db_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("db")
}

/// `<data_dir>/db/connections.json`.
pub fn connections_path(data_dir: &Path) -> PathBuf {
    db_dir(data_dir).join("connections.json")
}

/// `<data_dir>/db/demo/atelier_demo.sqlite`.
pub fn demo_db_path(data_dir: &Path) -> PathBuf {
    db_dir(data_dir).join("demo").join("atelier_demo.sqlite")
}

impl ConnectionStore {
    /// Loads `path`, or creates (and persists) the starter catalogue when it does not exist.
    pub fn load_or_starter(path: &Path, data_dir: &Path) -> Result<Self, DbError> {
        if path.exists() {
            let text = std::fs::read_to_string(path)?;
            let file: StoreFile = serde_json::from_str(&text)?;
            let mut entries = BTreeMap::new();
            let mut quarantined = Vec::new();
            for e in file.connections {
                match validate_entry(&e.config, &[]) {
                    Ok(()) => {
                        entries.insert(e.config.id.clone(), e);
                    }
                    Err(err) => {
                        tracing::warn!(id = %e.config.id, "connection quarantined: {err}");
                        quarantined.push(QuarantinedConnection {
                            id: e.config.id.clone(),
                            name: e.config.name.clone(),
                            reason: err.to_string(),
                        });
                    }
                }
            }
            return Ok(Self {
                path: path.to_path_buf(),
                entries,
                quarantined,
            });
        }
        let mut store = Self::starter(data_dir);
        store.path = path.to_path_buf();
        store.save()?;
        Ok(store)
    }

    /// One demo SQLite connection (seeded by `drv-sqlite`), stored at the default path.
    pub fn starter(data_dir: &Path) -> Self {
        let params = BTreeMap::from([
            (
                "path".to_string(),
                demo_db_path(data_dir).to_string_lossy().into_owned(),
            ),
            ("create_if_missing".to_string(), "true".to_string()),
            ("demo_seed".to_string(), "true".to_string()),
        ]);
        let entry = DbConnectionEntry {
            config: ConnectionConfig {
                id: DEMO_CONNECTION_ID.into(),
                name: "Atelier Demo (SQLite)".into(),
                driver_id: "drv-sqlite".into(),
                env: "dev".into(),
                project_id: Some("atelier".into()),
                params,
                ssh_tunnel_host_id: None,
                read_only: false,
                ai_exclude: false,
            },
            group: Some("Demo".into()),
            tags: vec!["demo".into(), "sqlite".into()],
            mcp_enabled: false,
            ai_samples: AiSampleMode::MaskedSamples,
        };
        Self {
            path: connections_path(data_dir),
            entries: BTreeMap::from([(entry.config.id.clone(), entry)]),
            quarantined: Vec::new(),
        }
    }

    /// Entries refused on load (see [`QuarantinedConnection`]).
    pub fn quarantined(&self) -> &[QuarantinedConnection] {
        &self.quarantined
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn list(&self) -> impl Iterator<Item = &DbConnectionEntry> {
        self.entries.values()
    }

    pub fn get(&self, id: &str) -> Option<&DbConnectionEntry> {
        self.entries.get(id)
    }

    /// Inserts or replaces an entry (in memory; call [`save`](Self::save) to persist).
    ///
    /// `secret_keys` are the `secret: true` connection fields of the driver. Any of them, or a
    /// fallback credential-like key, carrying a non-empty plaintext value is rejected; use
    /// `<key>_secret_id` instead. URLs embedding `user:password@` are rejected as well.
    pub fn upsert(&mut self, e: DbConnectionEntry, secret_keys: &[String]) -> Result<(), DbError> {
        validate_entry(&e.config, secret_keys)?;
        self.entries.insert(e.config.id.clone(), e);
        Ok(())
    }

    pub fn remove(&mut self, id: &str) -> bool {
        self.entries.remove(id).is_some()
    }

    /// Atomic write: a freshly created (`create_new`) uniquely named temp file next to the
    /// target, synced, then renamed over it. Every entry is validated again first.
    pub fn save(&self) -> Result<(), DbError> {
        use std::io::Write;
        for e in self.entries.values() {
            validate_entry(&e.config, &[])?;
        }
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let file = StoreFile {
            version: 1,
            connections: self.entries.values().cloned().collect(),
        };
        let json = serde_json::to_vec_pretty(&file)?;
        let tmp = self
            .path
            .with_extension(format!("json.{}.tmp", uuid::Uuid::new_v4().simple()));
        let written = (|| {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp)?;
            f.write_all(&json)?;
            f.sync_all()?;
            drop(f);
            std::fs::rename(&tmp, &self.path)
        })();
        if written.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        written?;
        Ok(())
    }

    /// Stage-1 launcher entries (`kind = Database`, route `db/connect/{id}`).
    pub fn catalog_entries(&self) -> Vec<CatalogSearchEntry> {
        self.entries.values().map(catalog_entry).collect()
    }
}

pub fn catalog_entry(e: &DbConnectionEntry) -> CatalogSearchEntry {
    let c = &e.config;
    let level = env_level(&c.env);
    let engine = c.driver_id.strip_prefix("drv-").unwrap_or(&c.driver_id);
    let mut subtitle = format!("{engine} · {}", level.label());
    if let Some(g) = e.group.as_deref().filter(|g| !g.is_empty()) {
        subtitle.push_str(" · ");
        subtitle.push_str(g);
    }
    let mut tags = e.tags.clone();
    for t in [engine.to_string(), c.env.to_ascii_lowercase()] {
        if !tags.contains(&t) {
            tags.push(t);
        }
    }
    CatalogSearchEntry {
        id: c.id.clone(),
        module_id: MODULE_ID.into(),
        kind: CatalogKind::Database,
        title: c.name.clone(),
        subtitle,
        tags,
        project_id: c.project_id.clone(),
        env: level,
        action_route: format!("db/connect/{}", c.id),
    }
}

fn is_credential_key(key: &str, secret_keys: &[String]) -> bool {
    if key.ends_with(SECRET_REF_SUFFIX) {
        return false;
    }
    secret_keys.iter().any(|k| k.eq_ignore_ascii_case(key))
        || credential_like(&key.to_ascii_lowercase())
}

/// The one Vault-boundary check shared by loading, saving and the Hub: no plaintext
/// credential parameter (driver `secret` fields and credential-like names), no URL with
/// userinfo, no credential query option in a connection URI and no `password=` connection
/// string. Errors name the offending key, never its value.
pub fn validate_entry(c: &ConnectionConfig, secret_keys: &[String]) -> Result<(), DbError> {
    if c.id.trim().is_empty() {
        return Err(DbError::InvalidConnection("id must not be empty".into()));
    }
    if !c.driver_id.starts_with("drv-") {
        return Err(DbError::InvalidConnection(format!(
            "driver_id `{}` must name a drv-* driver",
            c.driver_id
        )));
    }
    for (k, v) in &c.params {
        if !v.is_empty() && is_credential_key(k, secret_keys) {
            return Err(DbError::PlaintextSecret(k.clone()));
        }
        if (matches!(k.as_str(), "uri" | "url") || v.contains("://"))
            && !valid_connection_url(&c.driver_id, k, v)
        {
            return Err(DbError::InvalidConnection(format!(
                "invalid or unsupported connection URL in `{k}`; use separate credential fields"
            )));
        }
        if DSN_PASSWORD_RE.is_match(v) {
            return Err(DbError::InvalidConnection(format!(
                "`{k}` must not embed a password; use the password field"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn temp_dir() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("atelier-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    pub(crate) fn config(id: &str, driver: &str, env: &str) -> ConnectionConfig {
        ConnectionConfig {
            id: id.into(),
            name: format!("{id} name"),
            driver_id: driver.into(),
            env: env.into(),
            project_id: None,
            params: BTreeMap::new(),
            ssh_tunnel_host_id: None,
            read_only: false,
            ai_exclude: false,
        }
    }

    #[test]
    fn old_entries_default_to_mcp_disabled() {
        let old = serde_json::to_value(config("old", "drv-sqlite", "dev")).unwrap();
        let entry: DbConnectionEntry = serde_json::from_value(old).unwrap();
        assert!(!entry.mcp_enabled);
    }

    #[test]
    fn env_levels() {
        assert_eq!(env_level("PROD"), EnvironmentLevel::Prod);
        assert_eq!(env_level("production"), EnvironmentLevel::Prod);
        assert_eq!(env_level("prd"), EnvironmentLevel::Prod);
        assert_eq!(env_level("uat"), EnvironmentLevel::Staging);
        assert_eq!(env_level("preprod"), EnvironmentLevel::Staging);
        assert_eq!(env_level("dev"), EnvironmentLevel::Dev);
        assert_eq!(env_level("whatever"), EnvironmentLevel::Dev);
    }

    #[test]
    fn starter_connection_points_at_demo_db() {
        let dir = temp_dir();
        let path = connections_path(&dir);
        let store = ConnectionStore::load_or_starter(&path, &dir).unwrap();
        assert!(path.exists(), "starter must be persisted");
        let demo = store.get(DEMO_CONNECTION_ID).unwrap();
        assert_eq!(demo.config.driver_id, "drv-sqlite");
        assert_eq!(demo.config.env, "dev");
        assert_eq!(demo.config.params["create_if_missing"], "true");
        assert_eq!(demo.config.params["demo_seed"], "true");
        assert!(demo.config.params["path"].ends_with("atelier_demo.sqlite"));
        assert!(Path::new(&demo.config.params["path"]).starts_with(dir.join("db").join("demo")));
        let cat = store.catalog_entries();
        assert_eq!(cat.len(), 1);
        assert_eq!(cat[0].kind, CatalogKind::Database);
        assert_eq!(cat[0].action_route, "db/connect/db_demo_sqlite");
        assert_eq!(cat[0].module_id, "mod-db");
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn upsert_rejects_plaintext_credentials() {
        let mut store = ConnectionStore::starter(&temp_dir());
        let mut c = config("pg", "drv-postgres", "prod");
        c.params.insert("password".into(), "hunter2".into());
        let err = store
            .upsert(DbConnectionEntry::new(c.clone()), &[])
            .unwrap_err();
        assert!(matches!(err, DbError::PlaintextSecret(ref k) if k == "password"));
        assert!(!err.to_string().contains("hunter2"));

        // Driver-declared secret field with an unusual name.
        let mut c2 = config("ch", "drv-clickhouse", "dev");
        c2.params.insert("auth".into(), "xyz".into());
        assert!(
            store
                .upsert(DbConnectionEntry::new(c2.clone()), &["auth".into()])
                .is_err()
        );
        assert!(store.upsert(DbConnectionEntry::new(c2), &[]).is_ok());

        // URL userinfo.
        let mut m = config("mg", "drv-mongodb", "dev");
        m.params
            .insert("uri".into(), "mongodb://root:pw@127.0.0.1:27017".into());
        let err = store.upsert(DbConnectionEntry::new(m), &[]).unwrap_err();
        assert!(!err.to_string().contains("pw@"));

        // Vault reference and empty values are fine.
        c.params.remove("password");
        c.params.insert("password_secret_id".into(), "sec_1".into());
        c.params.insert("token".into(), String::new());
        store.upsert(DbConnectionEntry::new(c), &[]).unwrap();
        assert!(store.get("pg").is_some());
        assert!(store.remove("pg"));
        assert!(!store.remove("pg"));
    }

    #[test]
    fn save_is_atomic_and_round_trips() {
        let dir = temp_dir();
        let path = connections_path(&dir);
        let mut store = ConnectionStore::load_or_starter(&path, &dir).unwrap();
        let mut e = DbConnectionEntry::new(config("my", "drv-mysql", "staging"));
        e.tags = vec!["orders".into()];
        e.ai_samples = AiSampleMode::DdlOnly;
        e.config.ai_exclude = true;
        store.upsert(e, &[]).unwrap();
        store.save().unwrap();
        assert!(!path.with_extension("json.tmp").exists());
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("\"ai_samples\": \"ddl_only\""));
        let back = ConnectionStore::load_or_starter(&path, &dir).unwrap();
        assert_eq!(back.list().count(), 2);
        let my = back.get("my").unwrap();
        assert!(my.config.ai_exclude);
        assert_eq!(my.ai_samples, AiSampleMode::DdlOnly);
        assert_eq!(my.tags, vec!["orders".to_string()]);
        std::fs::remove_dir_all(dir).ok();
    }

    fn with_param(k: &str, v: &str) -> ConnectionConfig {
        let mut c = config("c", "drv-mongodb", "dev");
        c.params.insert(k.into(), v.into());
        c
    }

    #[test]
    fn connection_uris_and_dsns_must_not_carry_credentials() {
        for v in [
            "mongodb://db.example/?tls=true&tlsCertificateKeyFilePassword=s3cret",
            "mongodb://db.example/?tlsCertificateKeyFile%50assword=s3cret",
            "mongodb://h/?authMechanism=MONGODB-AWS&authMechanismProperties=AWS_SESSION_TOKEN:abc",
            "postgres://h:5432/app?sslmode=require&sslpassword=s3cret",
            "mysql://h/app?password=s3cret",
            "http://ch.example:8123/?user=a&password=s3cret#frag",
            "redis://h:6379/0?token=s3cret",
            "host=db.internal port=5432 password=s3cret",
            "Server=h;Uid=a;Pwd=s3cret;",
        ] {
            let err = validate_entry(&with_param("uri", v), &[]).unwrap_err();
            assert!(!err.to_string().contains("s3cret"), "{err}");
            assert!(!err.to_string().contains("abc"), "{err}");
        }
        for v in [
            "mongodb://db.example/?tls=true&authSource=admin&tlsCAFile=/etc/ca.pem",
            "mongodb://h1:123,h2:456/db?replicaSet=rs",
            "mongodb+srv://cluster0.example.net/?retryWrites=true",
        ] {
            assert!(validate_entry(&with_param("uri", v), &[]).is_ok());
        }
        assert!(validate_entry(&with_param("tls_key_passphrase", "x"), &[]).is_err());
        assert!(validate_entry(&with_param("password_secret_id", "vault-1"), &[]).is_ok());
    }

    #[test]
    fn invalid_urls_never_reach_connections_json() {
        let dir = temp_dir();
        let path = connections_path(&dir);
        let mut store = ConnectionStore::load_or_starter(&path, &dir).unwrap();
        for (driver, key, value) in [
            ("drv-clickhouse", "url", "http://user:synthetic marker@host"),
            ("drv-clickhouse", "url", "http://host/?database=synthetic"),
            ("drv-clickhouse", "url", "http://[bad]/synthetic"),
            ("drv-mongodb", "uri", "mongodb://host:bad/synthetic"),
            ("drv-mongodb", "uri", "mongodb://host/?unknown=synthetic"),
            ("drv-mongodb", "uri", "mongodb+srv://host:123/synthetic"),
            ("drv-mongodb", "uri", "synthetic"),
        ] {
            let mut cfg = config("invalid", driver, "dev");
            cfg.params.insert(key.into(), value.into());
            assert!(store.upsert(DbConnectionEntry::new(cfg), &[]).is_err());
            store.save().unwrap();
            assert!(
                !std::fs::read_to_string(&path)
                    .unwrap()
                    .contains("synthetic")
            );
        }
    }

    #[test]
    fn plaintext_credentials_on_disk_are_quarantined_not_rewritten() {
        let dir = temp_dir();
        let path = connections_path(&dir);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let entry = |c: ConnectionConfig| serde_json::to_value(DbConnectionEntry::new(c)).unwrap();
        let mut pw = config("pw", "drv-postgres", "prod");
        pw.params.insert("password".into(), "hunter2-disk".into());
        let uri = with_param(
            "uri",
            "mongodb://h/?tlsCertificateKeyFilePassword=hunter2-uri",
        );
        let mut uri = uri;
        uri.id = "uri".into();
        let ok = config("ok", "drv-sqlite", "dev");
        let file =
            serde_json::json!({ "version": 1, "connections": [entry(pw), entry(uri), entry(ok)] });
        std::fs::write(&path, serde_json::to_vec(&file).unwrap()).unwrap();

        let mut store = ConnectionStore::load_or_starter(&path, &dir).unwrap();
        assert!(store.get("pw").is_none() && store.get("uri").is_none());
        assert!(store.get("ok").is_some());
        let q = store.quarantined();
        assert_eq!(
            q.iter().map(|q| q.id.as_str()).collect::<Vec<_>>(),
            ["pw", "uri"]
        );
        assert!(q.iter().all(|q| !q.reason.contains("hunter2")));
        assert!(q[0].reason.contains("password"));

        store
            .upsert(
                DbConnectionEntry::new(config("new", "drv-sqlite", "dev")),
                &[],
            )
            .unwrap();
        store.save().unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains("hunter2"), "plaintext written back");
        assert!(text.contains("\"new\"") && text.contains("\"ok\""));
        let leftovers: Vec<_> = std::fs::read_dir(path.parent().unwrap())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty());
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn postgres_and_redis_tls_params_and_rediss_hosts_are_validated() {
        // PostgreSQL TLS params: all sslmodes + sslrootcert are allowed.
        for mode in ["disable", "prefer", "require", "verify-ca", "verify-full"] {
            let mut pg = config("pg", "drv-postgres", "prod");
            pg.params.insert("host".into(), "db.internal".into());
            pg.params.insert("port".into(), "5432".into());
            pg.params.insert("user".into(), "app".into());
            pg.params.insert("sslmode".into(), mode.into());
            pg.params
                .insert("sslrootcert".into(), "/etc/ssl/pg-ca.pem".into());
            pg.params
                .insert("password_secret_id".into(), "sec_pg".into());
            assert!(validate_entry(&pg, &["password".into()]).is_ok(), "{mode}");
        }

        // PostgreSQL must still reject URLs and embedded sslpassword.
        for (k, v) in [
            ("host", "postgres://db.internal:5432/app"),
            ("sslrootcert", "sslpassword=s3cret"),
        ] {
            let mut pg = config("pg", "drv-postgres", "dev");
            pg.params.insert(k.into(), v.into());
            let err = validate_entry(&pg, &[]).unwrap_err();
            assert!(!err.to_string().contains("s3cret"), "{err}");
        }

        // Redis TLS params and scheme-prefixed hosts without credentials/query/path are allowed.
        for host in [
            "cache.internal",
            "rediss://cache.internal:6380",
            "rediss://cache.internal",
            "rediss://cache.internal:6380/",
            "redis://127.0.0.1:6379",
            "rediss://[::1]:6380",
        ] {
            let mut rd = config("rd", "drv-redis", "prod");
            rd.params.insert("host".into(), host.into());
            rd.params.insert("tls".into(), "true".into());
            rd.params.insert("tls_insecure".into(), "false".into());
            rd.params
                .insert("tls_ca_file".into(), "/etc/ssl/redis-ca.pem".into());
            rd.params
                .insert("sslrootcert".into(), "/etc/ssl/root.pem".into());
            rd.params
                .insert("password_secret_id".into(), "sec_rd".into());
            assert!(validate_entry(&rd, &["password".into()]).is_ok(), "{host}");
        }

        // Redis URLs with userinfo, query options, fragments, paths, or wrong schemes stay blocked.
        for bad_host in [
            "rediss://user:s3cret@cache.internal:6380",
            "rediss://:s3cret@cache.internal:6380",
            "redis://user:s3cret@cache.internal:6379",
            "rediss://cache.internal:6380/?password=s3cret",
            "rediss://cache.internal:6380/?token=s3cret",
            "rediss://cache.internal:6380/#insecure",
            "rediss://cache.internal:6380/0",
            "rediss://h1:6380,h2:6380",
            "http://cache.internal:6380",
        ] {
            let mut rd = config("rd", "drv-redis", "dev");
            rd.params.insert("host".into(), bad_host.into());
            let err = validate_entry(&rd, &[]).unwrap_err();
            assert!(!err.to_string().contains("s3cret"), "{bad_host}: {err}");
        }
    }
}
