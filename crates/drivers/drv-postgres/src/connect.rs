//! Connection parameters, credential handling, TLS negotiation and the per-process connection
//! cache.

pub use crate::tls::PgSslMode;
use crate::tls::MakeRustlsConnect;
use atelier_db_proto::ConnectionConfig;
use drv_common::{DriverError, DriverResult, Secrets, codes, params};
use std::collections::{BTreeMap, HashMap};
use std::time::Duration;
use tokio_postgres::error::SqlState;
use tokio_postgres::tls::MakeTlsConnect;
use tokio_postgres::{Client, NoTls, Socket};

/// Cached connections beyond this count are all dropped before a new one is added.
const MAX_CACHED: usize = 8;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PgParams {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub dbname: String,
    pub sslmode: PgSslMode,
    pub sslrootcert: Option<String>,
    pub statement_timeout_ms: u64,
    pub connect_timeout_s: u64,
}

/// Validates connection params (never echoes values).
pub fn parse(p: &BTreeMap<String, String>) -> DriverResult<PgParams> {
    let sslmode = match params::optional(p, "sslmode") {
        None => PgSslMode::Disable,
        Some(raw) => PgSslMode::parse(raw)?,
    };
    let sslrootcert = params::optional(p, "sslrootcert").map(|s| s.trim().to_string());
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
        sslmode,
        sslrootcert,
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
        .ssl_mode(p.sslmode.to_tokio_ssl_mode())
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
    /// Cached (or new) client for `cfg`; the password comes from the request's [`Secrets`].
    /// `params::cache_key` hashes all connection params (including `sslmode` / `sslrootcert`)
    /// and all secrets.
    pub async fn get(
        &mut self,
        cfg: &ConnectionConfig,
        secrets: &Secrets,
    ) -> DriverResult<&mut Client> {
        let key = params::cache_key(cfg, secrets);
        self.conns.retain(|_, c| !c.is_closed());
        if !self.conns.contains_key(&key) {
            let p = parse(&cfg.params)?;
            let client = connect(&p, secrets.get("password")).await?;
            if self.conns.len() >= MAX_CACHED {
                self.conns.clear();
            }
            self.conns.insert(key, client);
        }
        Ok(self.conns.get_mut(&key).expect("inserted above"))
    }

    pub fn clear(&mut self) {
        self.conns.clear();
    }
}

enum ConnectFailure {
    Timeout,
    Pg(tokio_postgres::Error),
}

impl ConnectFailure {
    fn into_driver_error(self) -> DriverError {
        match self {
            Self::Timeout => DriverError::new(codes::CONNECTION_FAILED, "connect timed out"),
            Self::Pg(e) => pg_error(&e, codes::CONNECTION_FAILED),
        }
    }

    fn should_fallback_prefer(&self) -> bool {
        match self {
            Self::Timeout => false,
            Self::Pg(e) => e.as_db_error().is_none() && !is_connection_refused(e),
        }
    }
}

fn is_connection_refused(e: &tokio_postgres::Error) -> bool {
    let mut src = std::error::Error::source(e);
    while let Some(s) = src {
        if let Some(io_err) = s.downcast_ref::<std::io::Error>()
            && io_err.kind() == std::io::ErrorKind::ConnectionRefused
        {
            return true;
        }
        src = s.source();
    }
    false
}

async fn spawn_connect<T>(
    cfg: &tokio_postgres::Config,
    tls: T,
    timeout: Duration,
) -> Result<Client, ConnectFailure>
where
    T: MakeTlsConnect<Socket>,
    T::Stream: Send + 'static,
{
    let (client, connection) = tokio::time::timeout(timeout, cfg.connect(tls))
        .await
        .map_err(|_| ConnectFailure::Timeout)?
        .map_err(ConnectFailure::Pg)?;
    tokio::spawn(async move {
        if connection.await.is_err() {
            tracing::debug!("postgres connection closed with an error");
        }
    });
    Ok(client)
}

async fn connect(p: &PgParams, password: Option<&str>) -> DriverResult<Client> {
    let cfg = build_config(p, password);
    let timeout = Duration::from_secs(p.connect_timeout_s + 1);
    let client = match p.sslmode {
        PgSslMode::Disable => spawn_connect(&cfg, NoTls, timeout)
            .await
            .map_err(ConnectFailure::into_driver_error)?,
        PgSslMode::Prefer => {
            let tls = MakeRustlsConnect::new(PgSslMode::Prefer, None)?;
            match spawn_connect(&cfg, tls, timeout).await {
                Ok(client) => client,
                Err(first_err) if first_err.should_fallback_prefer() => {
                    tracing::debug!(
                        "postgres TLS negotiation failed under sslmode=prefer; falling back to NoTls"
                    );
                    let mut plain_cfg = build_config(p, password);
                    plain_cfg.ssl_mode(tokio_postgres::config::SslMode::Disable);
                    spawn_connect(&plain_cfg, NoTls, timeout)
                        .await
                        .map_err(ConnectFailure::into_driver_error)?
                }
                Err(err) => return Err(err.into_driver_error()),
            }
        }
        PgSslMode::Require | PgSslMode::VerifyCa | PgSslMode::VerifyFull => {
            let tls = MakeRustlsConnect::new(p.sslmode, p.sslrootcert.as_deref())?;
            spawn_connect(&cfg, tls, timeout)
                .await
                .map_err(ConnectFailure::into_driver_error)?
        }
    };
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
    use drv_common::testkit;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_postgres::config::SslMode;

    const PG_SSL_REQUEST: [u8; 8] = [0, 0, 0, 8, 4, 210, 22, 47];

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
                sslmode: PgSslMode::Disable,
                sslrootcert: None,
                statement_timeout_ms: 0,
                connect_timeout_s: 10,
            }
        );
        let p = parse(&map(&[
            ("host", " db.internal "),
            ("port", "6543"),
            ("user", "u"),
            ("dbname", "shop"),
            ("sslmode", "VERIFY-FULL"),
            ("sslrootcert", " /etc/ssl/pg-ca.pem "),
            ("statement_timeout_ms", "1500"),
            ("connect_timeout_s", "0"),
        ]))
        .unwrap();
        assert_eq!(p.host, "db.internal");
        assert_eq!(p.port, 6543);
        assert_eq!(p.dbname, "shop");
        assert_eq!(p.sslmode, PgSslMode::VerifyFull);
        assert_eq!(p.sslrootcert.as_deref(), Some("/etc/ssl/pg-ca.pem"));
        assert_eq!(p.statement_timeout_ms, 1500);
        assert_eq!(p.connect_timeout_s, 1, "clamped to at least 1s");

        for (raw, expected) in [
            ("disable", PgSslMode::Disable),
            ("prefer", PgSslMode::Prefer),
            ("require", PgSslMode::Require),
            ("verify-ca", PgSslMode::VerifyCa),
            ("verify-full", PgSslMode::VerifyFull),
        ] {
            let p = parse(&map(&[("user", "u"), ("sslmode", raw)])).unwrap();
            assert_eq!(p.sslmode, expected, "{raw}");
        }
    }

    #[test]
    fn parse_rejects_bad_sslmode_and_values_without_echoing() {
        for mode in ["allow", "verify", "secret-sslmode-val"] {
            let e = parse(&map(&[("user", "u"), ("sslmode", mode)])).unwrap_err();
            assert_eq!(e.code, codes::INVALID_REQUEST, "{mode}");
            assert!(!e.message.contains("secret-sslmode-val"), "{}", e.message);
        }
        let e = parse(&map(&[("user", "u"), ("port", "secret-port")])).unwrap_err();
        assert_eq!(e.code, codes::INVALID_REQUEST);
        assert!(!e.message.contains("secret-port"));
        assert_eq!(parse(&map(&[])).unwrap_err().code, codes::INVALID_REQUEST);
    }

    #[test]
    fn build_config_sets_sslmode_application_name_and_password() {
        let p = parse(&map(&[("user", "u"), ("dbname", "d")])).unwrap();
        let c = build_config(&p, Some("pw"));
        assert_eq!(c.get_application_name(), Some("atelier"));
        assert_eq!(c.get_password(), Some(&b"pw"[..]));
        assert_eq!(c.get_ports(), &[5432]);
        assert_eq!(c.get_connect_timeout(), Some(&Duration::from_secs(10)));
        assert_eq!(c.get_ssl_mode(), SslMode::Disable);
        assert!(build_config(&p, None).get_password().is_none());

        for (raw, expected) in [
            ("disable", SslMode::Disable),
            ("prefer", SslMode::Prefer),
            ("require", SslMode::Require),
            ("verify-ca", SslMode::Require),
            ("verify-full", SslMode::Require),
        ] {
            let p = parse(&map(&[("user", "u"), ("sslmode", raw)])).unwrap();
            assert_eq!(build_config(&p, None).get_ssl_mode(), expected, "{raw}");
        }
    }

    #[test]
    fn pool_cache_key_includes_tls_parameters() {
        let key_for = |extra: &[(&str, &str)]| {
            let mut kv = vec![("host", "127.0.0.1"), ("port", "5432"), ("user", "u")];
            kv.extend_from_slice(extra);
            let mut cfg = testkit::config(crate::DRIVER_ID, &kv);
            let secrets = Secrets::extract(&mut cfg, &["password".into()]);
            params::cache_key(&cfg, &secrets)
        };
        let disable = key_for(&[("sslmode", "disable")]);
        let prefer = key_for(&[("sslmode", "prefer")]);
        let require = key_for(&[("sslmode", "require")]);
        let require_ca = key_for(&[("sslmode", "require"), ("sslrootcert", "/a.pem")]);
        let require_ca_b = key_for(&[("sslmode", "require"), ("sslrootcert", "/b.pem")]);
        assert_ne!(disable, prefer);
        assert_ne!(prefer, require);
        assert_ne!(require, require_ca);
        assert_ne!(require_ca, require_ca_b);
    }

    #[tokio::test]
    async fn prefer_falls_back_to_no_tls_when_server_drops_ssl_request() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen_ssl = Arc::new(AtomicUsize::new(0));
        let seen_plain = Arc::new(AtomicUsize::new(0));
        let s_ssl = Arc::clone(&seen_ssl);
        let s_plain = Arc::clone(&seen_plain);

        let server = tokio::spawn(async move {
            // Connection 1: client sends SSLRequest; close immediately to simulate SSL error.
            let (mut sock1, _) = listener.accept().await.unwrap();
            let mut hdr = [0u8; 8];
            sock1.read_exact(&mut hdr).await.unwrap();
            if hdr == PG_SSL_REQUEST {
                s_ssl.fetch_add(1, Ordering::SeqCst);
            }
            drop(sock1);

            // Connection 2: fallback connection must send plain StartupMessage (not SSLRequest).
            let (mut sock2, _) = listener.accept().await.unwrap();
            let mut hdr2 = [0u8; 8];
            sock2.read_exact(&mut hdr2).await.unwrap();
            if hdr2 != PG_SSL_REQUEST {
                s_plain.fetch_add(1, Ordering::SeqCst);
            }
            // Reply with a minimal AuthenticationOk + ReadyForQuery? Or close cleanly:
            // closing here returns a connection error after proving plain StartupMessage was sent.
            drop(sock2);
        });

        let p = parse(&map(&[
            ("host", "127.0.0.1"),
            ("port", &port.to_string()),
            ("user", "u"),
            ("sslmode", "prefer"),
            ("connect_timeout_s", "2"),
        ]))
        .unwrap();
        let _ = connect(&p, None).await;
        server.await.unwrap();
        assert_eq!(seen_ssl.load(Ordering::SeqCst), 1);
        assert_eq!(seen_plain.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn require_fails_when_server_refuses_ssl() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let conns = Arc::new(AtomicUsize::new(0));
        let c_count = Arc::clone(&conns);

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            c_count.fetch_add(1, Ordering::SeqCst);
            let mut hdr = [0u8; 8];
            sock.read_exact(&mut hdr).await.unwrap();
            assert_eq!(hdr, PG_SSL_REQUEST);
            sock.write_all(b"N").await.unwrap();
        });

        let p = parse(&map(&[
            ("host", "127.0.0.1"),
            ("port", &port.to_string()),
            ("user", "u"),
            ("sslmode", "require"),
            ("connect_timeout_s", "2"),
        ]))
        .unwrap();
        let err = connect(&p, None).await.unwrap_err();
        server.await.unwrap();
        assert_eq!(err.code, codes::CONNECTION_FAILED);
        assert_eq!(conns.load(Ordering::SeqCst), 1, "must not fall back");
    }
}
