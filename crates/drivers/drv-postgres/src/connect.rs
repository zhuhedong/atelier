//! Connection parameters, credential handling and the per-process connection cache.

use atelier_db_proto::ConnectionConfig;
use drv_common::{DriverError, DriverResult, codes, params};
use std::collections::{BTreeMap, HashMap};
use std::time::Duration;
use tokio_postgres::error::SqlState;
use tokio_postgres::{Client, NoTls};

/// Cached connections beyond this count are all dropped before a new one is added.
const MAX_CACHED: usize = 8;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PgParams {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub dbname: String,
    pub statement_timeout_ms: u64,
    pub connect_timeout_s: u64,
}

/// Validates connection params (never echoes values). Only `sslmode=disable` is supported in v1
/// (plan D6); anything else fails with `connection_failed`.
pub fn parse(p: &BTreeMap<String, String>) -> DriverResult<PgParams> {
    let sslmode = params::optional(p, "sslmode").unwrap_or("disable").trim();
    if !sslmode.eq_ignore_ascii_case("disable") {
        return Err(DriverError::new(
            codes::CONNECTION_FAILED,
            "TLS not supported in v1: drv-postgres only accepts sslmode=disable",
        ));
    }
    Ok(PgParams {
        host: params::optional(p, "host")
            .unwrap_or("127.0.0.1")
            .trim()
            .to_string(),
        port: params::parse_or(p, "port", 5432u16)?,
        user: params::required(p, "user")?.trim().to_string(),
        dbname: params::optional(p, "dbname")
            .unwrap_or("postgres")
            .trim()
            .to_string(),
        statement_timeout_ms: params::parse_or(p, "statement_timeout_ms", 0u64)?,
        connect_timeout_s: params::parse_or(p, "connect_timeout_s", 10u64)?.max(1),
    })
}

pub fn build_config(p: &PgParams, password: Option<&str>) -> tokio_postgres::Config {
    let mut c = tokio_postgres::Config::new();
    c.host(&p.host)
        .port(p.port)
        .user(&p.user)
        .dbname(&p.dbname)
        .application_name("atelier")
        .connect_timeout(Duration::from_secs(p.connect_timeout_s));
    if let Some(pw) = password {
        c.password(pw);
    }
    c
}

/// Engine error → driver error. Auth and read-only violations get their own codes; errors
/// without a server-side SQLSTATE use `fallback`.
pub fn pg_error(e: &tokio_postgres::Error, fallback: &'static str) -> DriverError {
    let code = match e.code() {
        Some(c)
            if *c == SqlState::INVALID_PASSWORD
                || *c == SqlState::INVALID_AUTHORIZATION_SPECIFICATION =>
        {
            codes::AUTH_FAILED
        }
        Some(c) if *c == SqlState::READ_ONLY_SQL_TRANSACTION => codes::READ_ONLY_VIOLATION,
        Some(_) if fallback == codes::CONNECTION_FAILED => codes::CONNECTION_FAILED,
        Some(_) => codes::QUERY_FAILED,
        None => fallback,
    };
    DriverError::new(code, pg_message(e))
}

/// Human-readable engine message: `SQLSTATE: message (detail; hint)` for server errors, the error
/// chain otherwise.
pub fn pg_message(e: &tokio_postgres::Error) -> String {
    if let Some(db) = e.as_db_error() {
        let mut m = format!("{}: {}", db.code().code(), db.message());
        let extra: Vec<&str> = [db.detail(), db.hint()].into_iter().flatten().collect();
        if !extra.is_empty() {
            m.push_str(&format!(" ({})", extra.join("; ")));
        }
        return m;
    }
    let mut m = e.to_string();
    let mut src = std::error::Error::source(e);
    while let Some(s) = src {
        m.push_str(&format!(": {s}"));
        src = s.source();
    }
    m
}

#[derive(Default)]
pub struct Pool {
    conns: HashMap<u64, Client>,
}

impl Pool {
    /// Cached (or new) client for `cfg`. The password is moved out of `cfg.params` and wiped.
    pub async fn get(&mut self, mut cfg: ConnectionConfig) -> DriverResult<&mut Client> {
        let key = params::cache_key(&cfg);
        let password = params::take_secret(&mut cfg.params, "password");
        self.conns.retain(|_, c| !c.is_closed());
        if !self.conns.contains_key(&key) {
            let p = parse(&cfg.params)?;
            let client = connect(&p, password.as_deref().map(String::as_str)).await?;
            if self.conns.len() >= MAX_CACHED {
                self.conns.clear();
            }
            self.conns.insert(key, client);
        }
        drop(password);
        Ok(self.conns.get_mut(&key).expect("inserted above"))
    }

    pub fn clear(&mut self) {
        self.conns.clear();
    }
}

async fn connect(p: &PgParams, password: Option<&str>) -> DriverResult<Client> {
    let cfg = build_config(p, password);
    let timeout = Duration::from_secs(p.connect_timeout_s + 1);
    let (client, connection) = tokio::time::timeout(timeout, cfg.connect(NoTls))
        .await
        .map_err(|_| DriverError::new(codes::CONNECTION_FAILED, "connect timed out"))?
        .map_err(|e| pg_error(&e, codes::CONNECTION_FAILED))?;
    tokio::spawn(async move {
        if connection.await.is_err() {
            tracing::debug!("postgres connection closed with an error");
        }
    });
    if p.statement_timeout_ms > 0 {
        client
            .batch_execute(&format!(
                "SET statement_timeout = {}",
                p.statement_timeout_ms
            ))
            .await
            .map_err(|e| pg_error(&e, codes::CONNECTION_FAILED))?;
    }
    Ok(client)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(kv: &[(&str, &str)]) -> BTreeMap<String, String> {
        kv.iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn parse_defaults_and_overrides() {
        let p = parse(&map(&[("user", "app")])).unwrap();
        assert_eq!(
            p,
            PgParams {
                host: "127.0.0.1".into(),
                port: 5432,
                user: "app".into(),
                dbname: "postgres".into(),
                statement_timeout_ms: 0,
                connect_timeout_s: 10,
            }
        );
        let p = parse(&map(&[
            ("host", " db.internal "),
            ("port", "6543"),
            ("user", "u"),
            ("dbname", "shop"),
            ("sslmode", "DISABLE"),
            ("statement_timeout_ms", "1500"),
            ("connect_timeout_s", "0"),
        ]))
        .unwrap();
        assert_eq!(p.host, "db.internal");
        assert_eq!(p.port, 6543);
        assert_eq!(p.dbname, "shop");
        assert_eq!(p.statement_timeout_ms, 1500);
        assert_eq!(p.connect_timeout_s, 1, "clamped to at least 1s");
    }

    #[test]
    fn parse_rejects_tls_and_bad_values_without_echoing() {
        for mode in ["require", "prefer", "verify-full"] {
            let e = parse(&map(&[("user", "u"), ("sslmode", mode)])).unwrap_err();
            assert_eq!(e.code, codes::CONNECTION_FAILED);
            assert!(e.message.contains("TLS not supported in v1"));
        }
        let e = parse(&map(&[("user", "u"), ("port", "secret-port")])).unwrap_err();
        assert_eq!(e.code, codes::INVALID_REQUEST);
        assert!(!e.message.contains("secret-port"));
        assert_eq!(parse(&map(&[])).unwrap_err().code, codes::INVALID_REQUEST);
    }

    #[test]
    fn build_config_sets_application_name_and_password() {
        let p = parse(&map(&[("user", "u"), ("dbname", "d")])).unwrap();
        let c = build_config(&p, Some("pw"));
        assert_eq!(c.get_application_name(), Some("atelier"));
        assert_eq!(c.get_password(), Some(&b"pw"[..]));
        assert_eq!(c.get_ports(), &[5432]);
        assert_eq!(c.get_connect_timeout(), Some(&Duration::from_secs(10)));
        assert!(build_config(&p, None).get_password().is_none());
    }
}
