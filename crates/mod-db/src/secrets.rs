//! Credential flow (plan §2.6): `SecretSource` (vault-backed in library mode, `NoSecrets` in
//! Sidecar mode), `MaterializedConfig` / `SealedRequest` (credentials injected only for the
//! duration of one driver request, zeroized on drop, redacted `Debug`) and `redacted`.

use crate::error::DbError;
use atelier_db_proto::{ConnectionConfig, DbDriverRequest};
use atelier_protocol::PermissionScope;
use atelier_vault::{SecretValue, VaultManager};
use std::sync::{Arc, Mutex};
use zeroize::Zeroize;

/// `params["<key>_secret_id"]` references a vault secret materialized into `params["<key>"]`.
pub const SECRET_REF_SUFFIX: &str = "_secret_id";
/// `params` keys with this prefix are private to `mod-db` and never sent to a driver.
pub const PRIVATE_PARAM_PREFIX: &str = "atelier.";

pub trait SecretSource: Send + Sync {
    fn fetch_db_secret(&self, secret_id: &str) -> Result<SecretValue, DbError>;
}

/// Library-mode source: `VaultManager::get_secret_for_module` with exactly `[VaultDb]`.
pub struct VaultSecretSource {
    vault: Arc<Mutex<VaultManager>>,
}

impl VaultSecretSource {
    pub fn new(vault: Arc<Mutex<VaultManager>>) -> Self {
        Self { vault }
    }
}

impl SecretSource for VaultSecretSource {
    fn fetch_db_secret(&self, secret_id: &str) -> Result<SecretValue, DbError> {
        let mut vault = self
            .vault
            .lock()
            .map_err(|_| DbError::Secret("vault mutex poisoned".into()))?;
        vault
            .get_secret_for_module(secret_id, &[PermissionScope::VaultDb])
            .map_err(|e| DbError::Secret(e.to_string()))
    }
}

/// Sidecar-mode source: there is no Host→Module secret channel yet (plan §8 D5).
pub struct NoSecrets;

impl SecretSource for NoSecrets {
    fn fetch_db_secret(&self, _secret_id: &str) -> Result<SecretValue, DbError> {
        Err(DbError::Secret(
            "secret channel unavailable in sidecar mode".into(),
        ))
    }
}

/// JSON view of a config for logs/UI: every `params` value is replaced by `***`.
pub fn redacted(cfg: &ConnectionConfig) -> serde_json::Value {
    let mut v = serde_json::to_value(cfg).unwrap_or(serde_json::Value::Null);
    if let Some(params) = v.get_mut("params").and_then(|p| p.as_object_mut()) {
        for value in params.values_mut() {
            *value = serde_json::Value::String("***".into());
        }
    }
    v
}

pub(crate) fn request_config(req: &DbDriverRequest) -> Option<&ConnectionConfig> {
    use DbDriverRequest::*;
    match req {
        TestConnection { config }
        | ListSchemas { config }
        | DescribeTable { config, .. }
        | ExecuteQuery { config, .. }
        | ApplyStagedEdits { config, .. }
        | InspectSessions { config }
        | KillSession { config, .. }
        | ScanKeys { config, .. }
        | GetKeyDetail { config, .. }
        | FindDocuments { config, .. }
        | AggregatePipeline { config, .. } => Some(config),
        Capabilities | Shutdown => None,
    }
}

pub(crate) fn request_config_mut(req: &mut DbDriverRequest) -> Option<&mut ConnectionConfig> {
    use DbDriverRequest::*;
    match req {
        TestConnection { config }
        | ListSchemas { config }
        | DescribeTable { config, .. }
        | ExecuteQuery { config, .. }
        | ApplyStagedEdits { config, .. }
        | InspectSessions { config }
        | KillSession { config, .. }
        | ScanKeys { config, .. }
        | GetKeyDetail { config, .. }
        | FindDocuments { config, .. }
        | AggregatePipeline { config, .. } => Some(config),
        Capabilities | Shutdown => None,
    }
}

fn wipe_params(cfg: &mut ConnectionConfig) {
    for v in cfg.params.values_mut() {
        v.zeroize();
    }
}

fn redacted_debug(cfg: &ConnectionConfig, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("ConnectionConfig")
        .field("id", &cfg.id)
        .field("driver_id", &cfg.driver_id)
        .field("env", &cfg.env)
        .field("params", &format_args!("<{} redacted>", cfg.params.len()))
        .finish()
}

/// A config whose `<key>_secret_id` references were resolved into plaintext `<key>` params.
/// Zeroized on drop; `Debug` never prints a param value.
pub(crate) struct MaterializedConfig(ConnectionConfig);

impl MaterializedConfig {
    /// Clones `cfg`, strips `atelier.*` keys and resolves every non-empty `<key>_secret_id`.
    pub(crate) fn materialize(
        cfg: &ConnectionConfig,
        secrets: &dyn SecretSource,
    ) -> Result<Self, DbError> {
        let mut out = Self(cfg.clone());
        out.0
            .params
            .retain(|k, _| !k.starts_with(PRIVATE_PARAM_PREFIX));
        let refs: Vec<String> = out
            .0
            .params
            .keys()
            .filter(|k| k.ends_with(SECRET_REF_SUFFIX))
            .cloned()
            .collect();
        for ref_key in refs {
            let Some(id) = out.0.params.remove(&ref_key) else {
                continue;
            };
            if id.trim().is_empty() {
                continue;
            }
            let key = ref_key.trim_end_matches(SECRET_REF_SUFFIX).to_string();
            let secret = secrets.fetch_db_secret(&id)?;
            if let Some(mut old) = out.0.params.insert(key, secret.expose().to_owned()) {
                old.zeroize();
            }
        }
        Ok(out)
    }

    pub(crate) fn config(&self) -> &ConnectionConfig {
        &self.0
    }

    pub(crate) fn config_mut(&mut self) -> &mut ConnectionConfig {
        &mut self.0
    }

    /// Injects an ephemeral in-memory secret (e.g. unsaved Connection Drawer password test);
    /// dropped and zeroized along with `MaterializedConfig` / `SealedRequest`.
    pub(crate) fn inject_secret(&mut self, key: &str, secret: &SecretValue) {
        if key.trim().is_empty() || secret.expose().is_empty() {
            return;
        }
        if let Some(mut old) = self
            .0
            .params
            .insert(key.to_string(), secret.expose().to_owned())
        {
            old.zeroize();
        }
    }

    /// Moves the materialized config into `req` (replacing its config) without copying secrets.
    pub(crate) fn seal(mut self, mut req: DbDriverRequest) -> SealedRequest {
        if let Some(slot) = request_config_mut(&mut req) {
            std::mem::swap(slot, &mut self.0);
        }
        SealedRequest(req)
    }
}

impl Drop for MaterializedConfig {
    fn drop(&mut self) {
        wipe_params(&mut self.0);
    }
}

impl std::fmt::Debug for MaterializedConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        redacted_debug(&self.0, f)
    }
}

/// A driver request that may carry materialized credentials; params are zeroized on drop.
pub(crate) struct SealedRequest(pub(crate) DbDriverRequest);

impl SealedRequest {
    pub(crate) fn wipe(&mut self) {
        if let Some(cfg) = request_config_mut(&mut self.0) {
            wipe_params(cfg);
        }
    }
}

impl Drop for SealedRequest {
    fn drop(&mut self) {
        self.wipe();
    }
}

impl std::fmt::Debug for SealedRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match request_config(&self.0) {
            Some(cfg) => {
                f.write_str("SealedRequest(")?;
                redacted_debug(cfg, f)?;
                f.write_str(")")
            }
            None => f.write_str("SealedRequest(<no config>)"),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::connections::tests::{config, temp_dir};
    use std::collections::HashMap;
    use std::time::Duration;

    /// In-memory secret source for tests.
    pub(crate) struct MapSecrets(pub HashMap<String, String>);

    impl SecretSource for MapSecrets {
        fn fetch_db_secret(&self, secret_id: &str) -> Result<SecretValue, DbError> {
            self.0
                .get(secret_id)
                .map(|v| SecretValue::new(v.clone()))
                .ok_or_else(|| DbError::Secret(format!("secret not found: {secret_id}")))
        }
    }

    #[test]
    fn materialize_resolves_refs_strips_private_keys_and_redacts_debug() {
        let mut c = config("pg", "drv-postgres", "prod");
        c.params.insert("host".into(), "db".into());
        c.params
            .insert("password_secret_id".into(), "sec_pg".into());
        c.params.insert("atelier.note".into(), "private".into());
        let src = MapSecrets(HashMap::from([("sec_pg".into(), "hunter2".into())]));
        let m = MaterializedConfig::materialize(&c, &src).unwrap();
        assert_eq!(m.config().params["password"], "hunter2");
        assert!(!m.config().params.contains_key("password_secret_id"));
        assert!(!m.config().params.contains_key("atelier.note"));
        let dbg = format!("{m:?}");
        assert!(!dbg.contains("hunter2") && !dbg.contains("\"db\""), "{dbg}");

        let mut sealed = m.seal(DbDriverRequest::TestConnection { config: c.clone() });
        let dbg = format!("{sealed:?}");
        assert!(!dbg.contains("hunter2"), "{dbg}");
        assert_eq!(
            request_config(&sealed.0).unwrap().params["password"],
            "hunter2"
        );
        sealed.wipe();
        assert!(
            request_config(&sealed.0)
                .unwrap()
                .params
                .values()
                .all(String::is_empty),
            "wipe must zeroize every param value"
        );
        // The source config is untouched.
        assert_eq!(c.params["password_secret_id"], "sec_pg");
    }

    #[test]
    fn no_secrets_reports_sidecar_mode() {
        let mut c = config("pg", "drv-postgres", "dev");
        c.params.insert("password_secret_id".into(), "x".into());
        let err = MaterializedConfig::materialize(&c, &NoSecrets).unwrap_err();
        assert!(err.to_string().contains("sidecar mode"));
        // No reference: nothing to fetch.
        c.params.clear();
        assert!(MaterializedConfig::materialize(&c, &NoSecrets).is_ok());
    }

    #[test]
    fn redacted_masks_all_params() {
        let mut c = config("pg", "drv-postgres", "dev");
        c.params.insert("password".into(), "hunter2".into());
        c.params.insert("host".into(), "10.0.0.1".into());
        let v = redacted(&c);
        assert_eq!(v["params"]["password"], "***");
        assert_eq!(v["params"]["host"], "***");
        assert_eq!(v["driver_id"], "drv-postgres");
        assert!(!v.to_string().contains("hunter2"));
    }

    #[test]
    fn vault_source_requires_db_scope() {
        let dir = temp_dir();
        let mut vault = VaultManager::new(dir.join("vault.json"), Duration::from_secs(600));
        vault.initialize_with_passphrase("pass phrase").unwrap();
        let db = vault
            .put_secret(
                Some("sec_db".into()),
                "pg",
                atelier_vault::SecretScope::Db,
                SecretValue::new("pg-pw"),
            )
            .unwrap();
        vault
            .put_secret(
                Some("sec_ssh".into()),
                "ssh",
                atelier_vault::SecretScope::Ssh,
                SecretValue::new("ssh-pw"),
            )
            .unwrap();
        let src = VaultSecretSource::new(Arc::new(Mutex::new(vault)));
        assert_eq!(src.fetch_db_secret(&db.id).unwrap().expose(), "pg-pw");
        let err = src.fetch_db_secret("sec_ssh").unwrap_err();
        assert!(!err.to_string().contains("ssh-pw"));
        std::fs::remove_dir_all(dir).ok();
    }
}
