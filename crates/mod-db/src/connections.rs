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
const FALLBACK_SECRET_MARKERS: [&str; 6] = [
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "private_key",
];

static URL_USERINFO_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r"(?i)^[a-z][a-z0-9+.\-]*://[^/?#\s]*@").expect("userinfo regex")
});

/// `true` when `value` looks like a URL that embeds credentials (`scheme://user[:pw]@host`).
pub fn url_has_userinfo(value: &str) -> bool {
    URL_USERINFO_RE.is_match(value.trim())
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
}

impl DbConnectionEntry {
    pub fn new(config: ConnectionConfig) -> Self {
        Self {
            config,
            group: None,
            tags: Vec::new(),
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

pub struct ConnectionStore {
    path: PathBuf,
    entries: BTreeMap<String, DbConnectionEntry>,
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
            let entries = file
                .connections
                .into_iter()
                .map(|e| (e.config.id.clone(), e))
                .collect();
            return Ok(Self {
                path: path.to_path_buf(),
                entries,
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
                project_id: None,
                params,
                ssh_tunnel_host_id: None,
                read_only: false,
                ai_exclude: false,
            },
            group: Some("Demo".into()),
            tags: vec!["demo".into(), "sqlite".into()],
            ai_samples: AiSampleMode::MaskedSamples,
        };
        Self {
            path: connections_path(data_dir),
            entries: BTreeMap::from([(entry.config.id.clone(), entry)]),
        }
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

    /// Atomic write: `connections.json.tmp` then rename over the target.
    pub fn save(&self) -> Result<(), DbError> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let file = StoreFile {
            version: 1,
            connections: self.entries.values().cloned().collect(),
        };
        let json = serde_json::to_vec_pretty(&file)?;
        let tmp = self.path.with_extension("json.tmp");
        std::fs::write(&tmp, json)?;
        std::fs::rename(&tmp, &self.path)?;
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
    let lower = key.to_ascii_lowercase();
    secret_keys.iter().any(|k| k.eq_ignore_ascii_case(key))
        || FALLBACK_SECRET_MARKERS.iter().any(|m| lower.contains(m))
}

pub(crate) fn validate_entry(c: &ConnectionConfig, secret_keys: &[String]) -> Result<(), DbError> {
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
        if url_has_userinfo(v) {
            return Err(DbError::InvalidConnection(format!(
                "`{k}` must not embed credentials; use the password field"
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
}
