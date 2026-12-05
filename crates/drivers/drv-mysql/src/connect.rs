//! Connection parameters, TLS mode, server flavor detection and the connection cache.

use atelier_db_proto::ConnectionConfig;
use drv_common::{DriverError, DriverResult, codes, params};
use mysql_async::prelude::Queryable;
use mysql_async::{Conn, Opts, OptsBuilder, SslOpts};
use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

const MAX_CACHED: usize = 8;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SslMode {
    Disabled,
    Preferred,
    Required,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServerFlavor {
    MySql,
    MariaDb,
    TiDb,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MyParams {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub database: Option<String>,
    pub ssl: SslMode,
    /// `None` = auto-detect from `VERSION()`.
    pub flavor: Option<ServerFlavor>,
}

pub fn parse(p: &BTreeMap<String, String>) -> DriverResult<MyParams> {
    let ssl = match params::optional(p, "ssl_mode")
        .unwrap_or("disabled")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "disabled" | "disable" => SslMode::Disabled,
        "preferred" | "prefer" => SslMode::Preferred,
        "required" | "require" => SslMode::Required,
        _ => {
            return Err(DriverError::new(
                codes::INVALID_REQUEST,
                "ssl_mode must be disabled, preferred or required",
            ));
        }
    };
    let flavor = match params::optional(p, "flavor")
        .unwrap_or("auto")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "auto" => None,
        "mysql" => Some(ServerFlavor::MySql),
        "mariadb" => Some(ServerFlavor::MariaDb),
        "tidb" => Some(ServerFlavor::TiDb),
        _ => {
            return Err(DriverError::new(
                codes::INVALID_REQUEST,
                "flavor must be auto, mysql, mariadb or tidb",
            ));
        }
    };
    Ok(MyParams {
        host: params::required(p, "host")?.trim().to_string(),
        port: params::parse_or(p, "port", 3306u16)?,
        user: params::required(p, "user")?.trim().to_string(),
        database: params::optional(p, "database").map(|d| d.trim().to_string()),
        ssl,
        flavor,
    })
}

/// `VERSION()` text → server flavor.
pub fn detect_flavor(version: &str) -> ServerFlavor {
    let v = version.to_ascii_lowercase();
    if v.contains("tidb") {
        ServerFlavor::TiDb
    } else if v.contains("mariadb") {
        ServerFlavor::MariaDb
    } else {
        ServerFlavor::MySql
    }
}

/// TLS uses mysql_async's rustls + ring backend. Like the MySQL client's `REQUIRED` mode the
/// channel is encrypted but the certificate is not verified (servers ship self-signed certs).
pub fn build_opts(p: &MyParams, password: Option<&str>, tls: bool) -> Opts {
    let ssl = tls.then(|| {
        SslOpts::default()
            .with_danger_accept_invalid_certs(true)
            .with_danger_skip_domain_validation(true)
    });
    OptsBuilder::default()
        .ip_or_hostname(p.host.clone())
        .tcp_port(p.port)
        .user(Some(p.user.clone()))
        .pass(password.map(str::to_string))
        .db_name(p.database.clone())
        .prefer_socket(false)
        .ssl_opts(ssl)
        .into()
}

/// Server error codes with dedicated driver codes.
pub mod er {
    pub const DBACCESS_DENIED: u16 = 1044;
    pub const ACCESS_DENIED: u16 = 1045;
    pub const NO_SUCH_THREAD: u16 = 1094;
    pub const NO_SUCH_TABLE: u16 = 1146;
    pub const UNSUPPORTED_PS: u16 = 1295;
    pub const ACCESS_DENIED_NO_PASSWORD: u16 = 1698;
    pub const READ_ONLY_TRANSACTION: u16 = 1792;
}

pub fn my_error(e: &mysql_async::Error, fallback: &'static str) -> DriverError {
    match e {
        mysql_async::Error::Server(s) => {
            let code = match s.code {
                er::ACCESS_DENIED | er::ACCESS_DENIED_NO_PASSWORD | er::DBACCESS_DENIED => {
                    codes::AUTH_FAILED
                }
                er::READ_ONLY_TRANSACTION => codes::READ_ONLY_VIOLATION,
                er::NO_SUCH_THREAD => codes::NOT_FOUND,
                _ if fallback == codes::CONNECTION_FAILED => codes::CONNECTION_FAILED,
                _ => codes::QUERY_FAILED,
            };
            DriverError::new(code, s)
        }
        other => DriverError::new(fallback, other),
    }
}

pub struct Session {
    pub conn: Conn,
    pub flavor: ServerFlavor,
}

#[derive(Default)]
pub struct Pool {
    conns: HashMap<u64, Session>,
}

impl Pool {
    /// Cached (pinged) or new session for `cfg`. The password is moved out and wiped.
    pub async fn get(&mut self, mut cfg: ConnectionConfig) -> DriverResult<&mut Session> {
        let key = params::cache_key(&cfg);
        let password = params::take_secret(&mut cfg.params, "password");
        if let Some(s) = self.conns.get_mut(&key)
            && s.conn.ping().await.is_err()
        {
            self.conns.remove(&key);
        }
        if !self.conns.contains_key(&key) {
            let p = parse(&cfg.params)?;
            let session = connect(&p, password.as_deref().map(String::as_str)).await?;
            if self.conns.len() >= MAX_CACHED {
                self.conns.clear();
            }
            self.conns.insert(key, session);
        }
        drop(password);
        Ok(self.conns.get_mut(&key).expect("inserted above"))
    }

    pub async fn clear(&mut self) {
        for (_, s) in self.conns.drain() {
            let _ = s.conn.disconnect().await;
        }
    }
}

/// rustls only negotiates ECDHE key exchange with AEAD ciphers; servers linked against old
/// OpenSSL (typical MySQL 5.7 builds) offer only DHE / RSA and fail with `HandshakeFailure`.
pub const TLS_HANDSHAKE_HINT: &str = "TLS handshake failed: the server offers no cipher suite \
     supported by rustls (needs TLS 1.2+ with ECDHE and AES-GCM or ChaCha20; MySQL 5.7 builds \
     linked against OpenSSL 1.0.x only offer DHE/RSA). Use ssl_mode=preferred or disabled, or \
     upgrade the server's TLS stack";

pub fn tls_error(e: DriverError) -> DriverError {
    if e.message.contains("HandshakeFailure") || e.message.contains("handshake failure") {
        DriverError::new(e.code, format!("{TLS_HANDSHAKE_HINT} ({})", e.message))
    } else {
        e
    }
}

async fn open(p: &MyParams, password: Option<&str>, tls: bool) -> DriverResult<Conn> {
    let r = tokio::time::timeout(CONNECT_TIMEOUT, Conn::new(build_opts(p, password, tls)))
        .await
        .map_err(|_| DriverError::new(codes::CONNECTION_FAILED, "connect timed out"))?
        .map_err(|e| my_error(&e, codes::CONNECTION_FAILED));
    if tls { r.map_err(tls_error) } else { r }
}

async fn connect(p: &MyParams, password: Option<&str>) -> DriverResult<Session> {
    let mut conn = match p.ssl {
        SslMode::Disabled => open(p, password, false).await?,
        SslMode::Required => open(p, password, true).await?,
        SslMode::Preferred => match open(p, password, true).await {
            Ok(c) => c,
            Err(e) if e.code == codes::AUTH_FAILED => return Err(e),
            Err(_) => open(p, password, false).await?,
        },
    };
    let flavor = match p.flavor {
        Some(f) => f,
        None => {
            let version: Option<String> = conn
                .query_first("SELECT VERSION()")
                .await
                .map_err(|e| my_error(&e, codes::CONNECTION_FAILED))?;
            detect_flavor(version.as_deref().unwrap_or_default())
        }
    };
    Ok(Session { conn, flavor })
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
    fn parse_params() {
        let p = parse(&map(&[("host", "db"), ("user", "root")])).unwrap();
        assert_eq!(
            p,
            MyParams {
                host: "db".into(),
                port: 3306,
                user: "root".into(),
                database: None,
                ssl: SslMode::Disabled,
                flavor: None,
            }
        );
        let p = parse(&map(&[
            ("host", "db"),
            ("user", "u"),
            ("port", "4000"),
            ("database", "app"),
            ("ssl_mode", "REQUIRED"),
            ("flavor", "tidb"),
        ]))
        .unwrap();
        assert_eq!(p.port, 4000);
        assert_eq!(p.database.as_deref(), Some("app"));
        assert_eq!(p.ssl, SslMode::Required);
        assert_eq!(p.flavor, Some(ServerFlavor::TiDb));
        for bad in [("ssl_mode", "verify"), ("flavor", "oracle"), ("port", "x")] {
            let e = parse(&map(&[("host", "h"), ("user", "u"), bad])).unwrap_err();
            assert_eq!(e.code, codes::INVALID_REQUEST, "{bad:?}");
        }
        assert_eq!(
            parse(&map(&[("user", "u")])).unwrap_err().code,
            codes::INVALID_REQUEST
        );
    }

    #[test]
    fn flavor_detection() {
        assert_eq!(detect_flavor("8.4.3"), ServerFlavor::MySql);
        assert_eq!(
            detect_flavor("11.4.2-MariaDB-ubu2404"),
            ServerFlavor::MariaDb
        );
        assert_eq!(detect_flavor("8.0.11-TiDB-v7.5.1"), ServerFlavor::TiDb);
    }

    #[test]
    fn opts_carry_tls_and_no_socket() {
        let p = parse(&map(&[("host", "db"), ("user", "u"), ("database", "app")])).unwrap();
        let o = build_opts(&p, Some("pw"), true);
        assert!(o.ssl_opts().is_some());
        assert!(!o.prefer_socket());
        assert_eq!(o.db_name(), Some("app"));
        assert_eq!(o.pass(), Some("pw"));
        assert!(build_opts(&p, None, false).ssl_opts().is_none());
    }

    #[test]
    fn tls_handshake_failure_gets_a_hint() {
        let e = tls_error(DriverError::new(
            codes::CONNECTION_FAILED,
            "Input/output error: received fatal alert: HandshakeFailure",
        ));
        assert_eq!(e.code, codes::CONNECTION_FAILED);
        assert!(
            e.message.starts_with("TLS handshake failed")
                && e.message.ends_with("HandshakeFailure)")
        );
        let other = tls_error(DriverError::new(
            codes::CONNECTION_FAILED,
            "Connection refused",
        ));
        assert_eq!(other.message, "Connection refused");
    }

    #[test]
    fn server_errors_map_to_codes() {
        let server = |code| {
            mysql_async::Error::Server(mysql_async::ServerError {
                code,
                message: "m".into(),
                state: "HY000".into(),
            })
        };
        assert_eq!(
            my_error(&server(1045), codes::CONNECTION_FAILED).code,
            codes::AUTH_FAILED
        );
        assert_eq!(
            my_error(&server(1792), codes::QUERY_FAILED).code,
            codes::READ_ONLY_VIOLATION
        );
        assert_eq!(
            my_error(&server(1094), codes::QUERY_FAILED).code,
            codes::NOT_FOUND
        );
        assert_eq!(
            my_error(&server(1064), codes::QUERY_FAILED).code,
            codes::QUERY_FAILED
        );
        assert_eq!(
            my_error(&server(1049), codes::CONNECTION_FAILED).code,
            codes::CONNECTION_FAILED
        );
    }
}
