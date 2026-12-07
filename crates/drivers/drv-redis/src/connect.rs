//! Connection parameters, credential handling, pure-Rust TLS (`rustls` + `ring`) and the
//! multiplexed-connection cache.

use atelier_db_proto::ConnectionConfig;
use drv_common::{DriverError, DriverResult, Secrets, codes, params};
use redis::aio::MultiplexedConnection;
use redis::{
    AsyncConnectionConfig, ConnectionAddr, ConnectionInfo, ErrorKind, ProtocolVersion,
    RedisConnectionInfo, RedisError, TlsCertificates, TlsMode,
};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use std::collections::HashMap;
use std::net::Ipv6Addr;
use std::time::Duration;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(30);

/// Non-secret connection target parsed from `params`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub db: i64,
    pub tls: bool,
    pub tls_insecure: bool,
    pub tls_ca_file: Option<String>,
}

impl Target {
    /// Effective [`TlsMode`] when TLS is enabled, or `None` for plain TCP.
    pub fn tls_mode(&self) -> Option<TlsMode> {
        self.tls.then_some(if self.tls_insecure {
            TlsMode::Insecure
        } else {
            TlsMode::Secure
        })
    }
}

fn invalid_host() -> DriverError {
    DriverError::new(
        codes::INVALID_REQUEST,
        "invalid value for connection parameter `host`",
    )
}

fn parse_host_spec(raw: &str) -> DriverResult<(String, Option<u16>, bool)> {
    if let Some((scheme, rest)) = raw.split_once("://") {
        let scheme_tls = match scheme.to_ascii_lowercase().as_str() {
            "rediss" => true,
            "redis" => false,
            _ => {
                return Err(DriverError::new(
                    codes::INVALID_REQUEST,
                    "unsupported scheme in connection parameter `host`; use redis:// or rediss://",
                ));
            }
        };
        if rest.contains('@') {
            return Err(DriverError::new(
                codes::INVALID_REQUEST,
                "connection parameter `host` must not contain credentials or userinfo; use separate username/password fields",
            ));
        }
        if rest.contains('?') || rest.contains('#') || rest.bytes().any(|b| !b.is_ascii_graphic()) {
            return Err(invalid_host());
        }
        let authority = rest.strip_suffix('/').unwrap_or(rest);
        if authority.is_empty() || authority.contains('/') {
            return Err(invalid_host());
        }
        let (host, url_port) = if let Some(after_open) = authority.strip_prefix('[') {
            let Some((addr, suffix)) = after_open.split_once(']') else {
                return Err(invalid_host());
            };
            if addr.parse::<Ipv6Addr>().is_err() {
                return Err(invalid_host());
            }
            let port = if suffix.is_empty() {
                None
            } else if let Some(p_str) = suffix.strip_prefix(':') {
                let p: u16 = p_str
                    .parse()
                    .ok()
                    .filter(|&n| n > 0)
                    .ok_or_else(invalid_host)?;
                Some(p)
            } else {
                return Err(invalid_host());
            };
            (addr.to_string(), port)
        } else if let Some((h, p_str)) = authority.split_once(':') {
            if h.is_empty() || p_str.contains(':') {
                return Err(invalid_host());
            }
            let p: u16 = p_str
                .parse()
                .ok()
                .filter(|&n| n > 0)
                .ok_or_else(invalid_host)?;
            (h.to_string(), Some(p))
        } else {
            (authority.to_string(), None)
        };
        Ok((host, url_port, scheme_tls))
    } else {
        if raw.contains('@') {
            return Err(DriverError::new(
                codes::INVALID_REQUEST,
                "connection parameter `host` must not contain credentials or userinfo; use separate username/password fields",
            ));
        }
        if raw.bytes().any(|b| !b.is_ascii_graphic()) {
            return Err(invalid_host());
        }
        Ok((raw.to_string(), None, false))
    }
}

pub fn parse_target(p: &std::collections::BTreeMap<String, String>) -> DriverResult<Target> {
    let raw_host = params::required(p, "host")?.trim();
    let (host, url_port, scheme_tls) = parse_host_spec(raw_host)?;
    let explicit_port = params::optional(p, "port")
        .map(|_| params::parse_or(p, "port", 6379u16))
        .transpose()?;
    let port = url_port.or(explicit_port).unwrap_or(6379);
    if port == 0 {
        return Err(DriverError::new(
            codes::INVALID_REQUEST,
            "invalid value for connection parameter `port`",
        ));
    }
    let db = params::parse_or(p, "db", 0i64)?;
    if db < 0 {
        return Err(DriverError::new(
            codes::INVALID_REQUEST,
            "invalid value for connection parameter `db`",
        ));
    }
    let sslmode_tls = match params::optional(p, "sslmode") {
        None => false,
        Some(raw) => match raw.trim().to_ascii_lowercase().as_str() {
            "disable" | "disabled" => false,
            "require" | "verify-ca" | "verify-full" => true,
            _ => {
                return Err(DriverError::new(
                    codes::INVALID_REQUEST,
                    "sslmode must be disable, require, verify-ca, or verify-full",
                ));
            }
        },
    };
    let tls = scheme_tls || params::flag(p, "tls") || params::flag(p, "ssl") || sslmode_tls;
    let tls_insecure = params::flag(p, "tls_insecure");
    let tls_ca_file = params::optional(p, "tls_ca_file")
        .or_else(|| params::optional(p, "sslrootcert"))
        .map(|s| s.trim().to_string());
    Ok(Target {
        host,
        port,
        username: params::optional(p, "username").map(|u| u.trim().to_string()),
        db,
        tls,
        tls_insecure,
        tls_ca_file,
    })
}

/// Maps a redis-rs error; `connecting` distinguishes connect-time I/O failures.
pub fn map_err(e: &RedisError, connecting: bool) -> DriverError {
    let code = match e.kind() {
        ErrorKind::AuthenticationFailed => codes::AUTH_FAILED,
        _ if matches!(e.code(), Some("WRONGPASS" | "NOAUTH")) => codes::AUTH_FAILED,
        _ if e.is_io_error()
            || e.is_connection_refusal()
            || e.is_timeout()
            || e.is_connection_dropped() =>
        {
            codes::CONNECTION_FAILED
        }
        ErrorKind::InvalidClientConfig => codes::INVALID_REQUEST,
        _ if connecting => codes::CONNECTION_FAILED,
        _ => codes::QUERY_FAILED,
    };
    DriverError::new(code, e)
}

/// Errors after which the cached connection must be dropped.
pub fn is_fatal(e: &RedisError) -> bool {
    e.is_io_error() || e.is_connection_dropped() || e.is_timeout() || e.is_connection_refusal()
}

/// Idempotently installs rustls's pure-Rust `ring` crypto provider for `redis`'s TLS stack.
fn ensure_rustls_provider() {
    // Atelier intentionally uses `ring` (zero aws-lc-rs / zero openssl-sys for cross-platform builds).
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Reads and validates a PEM CA certificate bundle without echoing file paths or contents.
fn load_ca_pem(path: &str) -> DriverResult<Vec<u8>> {
    let pem = std::fs::read(path).map_err(|e| {
        DriverError::new(
            codes::CONNECTION_FAILED,
            format!("failed to read TLS CA file ({})", e.kind()),
        )
    })?;
    let mut store = rustls::RootCertStore::empty();
    let mut count = 0usize;
    for item in CertificateDer::pem_slice_iter(&pem) {
        let cert = item.map_err(|_| {
            DriverError::new(
                codes::CONNECTION_FAILED,
                "failed to parse PEM certificates from TLS CA file",
            )
        })?;
        store.add(cert).map_err(|_| {
            DriverError::new(
                codes::CONNECTION_FAILED,
                "TLS CA file contains an invalid X.509 certificate",
            )
        })?;
        count += 1;
    }
    if count == 0 {
        return Err(DriverError::new(
            codes::CONNECTION_FAILED,
            "TLS CA file contains no valid PEM certificates",
        ));
    }
    Ok(pem)
}

/// Builds a `redis::Client` for `target`, configuring `TcpTls` and custom CA roots when enabled.
pub fn build_client(
    target: &Target,
    password: Option<&str>,
    protocol: ProtocolVersion,
) -> DriverResult<redis::Client> {
    if target.tls {
        ensure_rustls_provider();
    }
    let addr = match target.tls_mode() {
        Some(mode) => ConnectionAddr::TcpTls {
            host: target.host.clone(),
            port: target.port,
            insecure: mode == TlsMode::Insecure,
            tls_params: None,
        },
        None => ConnectionAddr::Tcp(target.host.clone(), target.port),
    };
    let info = ConnectionInfo {
        addr,
        redis: RedisConnectionInfo {
            db: target.db,
            username: target.username.clone(),
            password: password.map(str::to_string),
            protocol,
        },
    };
    if target.tls
        && let Some(ca_path) = target.tls_ca_file.as_deref()
    {
        let pem = load_ca_pem(ca_path)?;
        let certs = TlsCertificates {
            client_tls: None,
            root_cert: Some(pem),
        };
        redis::Client::build_with_tls(info, certs).map_err(|e| map_err(&e, true))
    } else {
        redis::Client::open(info).map_err(|e| map_err(&e, true))
    }
}

async fn open(
    target: &Target,
    password: Option<&str>,
    protocol: ProtocolVersion,
) -> Outcome<MultiplexedConnection> {
    let client = build_client(target, password, protocol)?;
    let conn = client
        .get_multiplexed_async_connection_with_config(
            &AsyncConnectionConfig::new()
                .set_connection_timeout(CONNECT_TIMEOUT)
                .set_response_timeout(RESPONSE_TIMEOUT),
        )
        .await?;
    Ok(conn)
}

fn resp3_unsupported(e: &RedisError) -> bool {
    e.kind() == ErrorKind::RESP3NotSupported
        || e.to_string()
            .to_ascii_lowercase()
            .contains("unknown command")
}

/// Failure inside a request: redis errors keep their kind so the pool can evict broken
/// connections; driver errors (parsing, policy) pass through.
#[derive(Debug)]
pub enum Fail {
    Redis(RedisError),
    Driver(DriverError),
}

impl From<RedisError> for Fail {
    fn from(e: RedisError) -> Self {
        Fail::Redis(e)
    }
}

impl From<DriverError> for Fail {
    fn from(e: DriverError) -> Self {
        Fail::Driver(e)
    }
}

pub type Outcome<T> = Result<T, Fail>;

/// Cached multiplexed connections keyed by [`params::cache_key`] (never logged).
#[derive(Default)]
pub struct Pool {
    conns: HashMap<u64, MultiplexedConnection>,
}

impl Pool {
    /// Returns a (cached) connection. The password comes from the request's [`Secrets`] and is
    /// only used for the handshake (RESP3 first, RESP2 fallback for servers without `HELLO`).
    pub async fn get(
        &mut self,
        cfg: &ConnectionConfig,
        secrets: &Secrets,
    ) -> DriverResult<(u64, MultiplexedConnection)> {
        let key = params::cache_key(cfg, secrets);
        if let Some(c) = self.conns.get(&key) {
            return Ok((key, c.clone()));
        }
        let password = secrets.get("password");
        let target = parse_target(&cfg.params)?;
        let conn = match open(&target, password, ProtocolVersion::RESP3).await {
            Ok(c) => c,
            Err(Fail::Redis(e)) if resp3_unsupported(&e) => {
                match open(&target, password, ProtocolVersion::RESP2).await {
                    Ok(c) => c,
                    Err(Fail::Redis(e)) => return Err(map_err(&e, true)),
                    Err(Fail::Driver(e)) => return Err(e),
                }
            }
            Err(Fail::Redis(e)) => return Err(map_err(&e, true)),
            Err(Fail::Driver(e)) => return Err(e),
        };
        self.conns.insert(key, conn.clone());
        Ok((key, conn))
    }

    /// Drops the cached connection after a fatal error so the next request reconnects.
    pub fn evict_on(&mut self, key: u64, e: &RedisError) {
        if is_fatal(e) {
            self.conns.remove(&key);
        }
    }

    /// Converts a request failure, evicting the connection when it is broken.
    pub fn settle<T>(&mut self, key: u64, r: Outcome<T>) -> DriverResult<T> {
        r.map_err(|f| match f {
            Fail::Redis(e) => {
                self.evict_on(key, &e);
                map_err(&e, false)
            }
            Fail::Driver(e) => e,
        })
    }

    pub fn clear(&mut self) {
        self.conns.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    /// Public ISRG Root X2 root certificate (non-secret standard test trust anchor).
    const TEST_CA_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIICGzCCAaGgAwIBAgIQQdKd0XLq7qeAwSxs6S+HUjAKBggqhkjOPQQDAzBPMQsw
CQYDVQQGEwJVUzEpMCcGA1UEChMgSW50ZXJuZXQgU2VjdXJpdHkgUmVzZWFyY2gg
R3JvdXAxFTATBgNVBAMTDElTUkcgUm9vdCBYMjAeFw0yMDA5MDQwMDAwMDBaFw00
MDA5MTcxNjAwMDBaME8xCzAJBgNVBAYTAlVTMSkwJwYDVQQKEyBJbnRlcm5ldCBT
ZWN1cml0eSBSZXNlYXJjaCBHcm91cDEVMBMGA1UEAxMMSVNSRyBSb290IFgyMHYw
EAYHKoZIzj0CAQYFK4EEACIDYgAEzZvVn4CDCuwJSvMWSj5cz3es3mcFDR0HttwW
+1qLFNvicWDEukWVEYmO6gbf9yoWHKS5xcUy4APgHoIYOIvXRdgKam7mAHf7AlF9
ItgKbppbd9/w+kHsOdx1ymgHDB/qo0IwQDAOBgNVHQ8BAf8EBAMCAQYwDwYDVR0T
AQH/BAUwAwEB/zAdBgNVHQ4EFgQUfEKWrt5LSDv6kviejM9ti6lyN5UwCgYIKoZI
zj0EAwMDaAAwZQIwe3lORlCEwkSHRhtFcP9Ymd70/aTSVaYgLXTWNLxBo1BfASdW
tL4ndQavEi51mI38AjEAi/V3bNTIZargCyzuFJ0nN6T5U6VR5CmD1/iQMVtCnwr1
/q4AaOeMSQ+2b1tbFfLn
-----END CERTIFICATE-----
";

    fn map(kv: &[(&str, &str)]) -> BTreeMap<String, String> {
        kv.iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn write_temp_ca(name: &str, body: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "atelier-redis-tls-{name}-{}-{nanos}.pem",
            std::process::id()
        ));
        std::fs::write(&path, body).unwrap();
        path
    }

    #[tokio::test]
    async fn credential_arguments_are_masked_in_protocol_responses() {
        use atelier_db_proto::{DbDriverRequest, DbDriverResponse};
        use drv_common::testkit;
        use tokio::io::AsyncWriteExt;

        // Answer each RESP command over an in-memory stream, including redis-rs setup.
        let (client, mut server) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let mut decoder = Default::default();
            while redis::parse_redis_value_async(&mut decoder, &mut server)
                .await
                .is_ok()
            {
                if server.write_all(b"+OK\r\n").await.is_err() {
                    break;
                }
            }
        });
        let (conn, io) = MultiplexedConnection::new(&Default::default(), client)
            .await
            .unwrap();
        tokio::spawn(io);
        let cfg = testkit::config(crate::DRIVER_ID, &[]);
        let mut driver = crate::RedisDriver::new();
        driver
            .pool
            .conns
            .insert(params::cache_key(&cfg, &Secrets::default()), conn);
        let (served, ()) = testkit::with_driver(driver, |mut c| async move {
            for sql in [
                "CONFIG SET masterauth marker-a requirepass marker-b masteruser marker-c",
                "CONFIG SET tls-key marker-d client-token marker-e shared-secret marker-f",
                "MIGRATE h 6379 k 0 5000 AUTH marker-g",
                "MIGRATE h 6379 k 0 5000 AUTH2 marker-h marker-i",
                "ACL SETUSER bob >marker-j #marker-k",
            ] {
                let req = DbDriverRequest::ExecuteQuery {
                    config: cfg.clone(),
                    sql: sql.into(),
                    limit: 1,
                    offset: 0,
                    read_only: false,
                };
                let DbDriverResponse::QueryResult(result) = c.call(&req).await.unwrap() else {
                    panic!("expected successful command response");
                };
                assert!(!result.executed_sql.contains("marker-"));
            }
        })
        .await;
        served.unwrap();
    }

    #[test]
    fn target_parsing() {
        assert_eq!(
            parse_target(&map(&[
                ("host", " 10.0.0.1 "),
                ("db", "3"),
                ("username", "app")
            ]))
            .unwrap(),
            Target {
                host: "10.0.0.1".into(),
                port: 6379,
                username: Some("app".into()),
                db: 3,
                tls: false,
                tls_insecure: false,
                tls_ca_file: None,
            }
        );
        let t = parse_target(&map(&[("host", "h"), ("port", "7000"), ("username", "")])).unwrap();
        assert_eq!((t.port, t.username, t.db, t.tls), (7000, None, 0, false));
        assert_eq!(
            parse_target(&map(&[])).unwrap_err().code,
            codes::INVALID_REQUEST
        );
        assert_eq!(
            parse_target(&map(&[("host", "h"), ("port", "x")]))
                .unwrap_err()
                .code,
            codes::INVALID_REQUEST
        );
        assert_eq!(
            parse_target(&map(&[("host", "h"), ("db", "-1")]))
                .unwrap_err()
                .code,
            codes::INVALID_REQUEST
        );
    }

    #[test]
    fn tls_target_parsing_and_security_checks() {
        let t = parse_target(&map(&[("host", "rediss://cache.internal:6380")])).unwrap();
        assert_eq!(t.host, "cache.internal");
        assert_eq!(t.port, 6380);
        assert!(t.tls);
        assert!(!t.tls_insecure);
        assert!(t.tls_mode() == Some(TlsMode::Secure));

        let t = parse_target(&map(&[("host", "rediss://[::1]:6380/")])).unwrap();
        assert_eq!(t.host, "::1");
        assert_eq!(t.port, 6380);
        assert!(t.tls);

        let t = parse_target(&map(&[("host", "redis://127.0.0.1:6381")])).unwrap();
        assert_eq!(t.host, "127.0.0.1");
        assert_eq!(t.port, 6381);
        assert!(!t.tls);
        assert!(t.tls_mode().is_none());

        for extra in [
            ("tls", "true"),
            ("tls", "1"),
            ("ssl", "true"),
            ("ssl", "1"),
            ("sslmode", "require"),
            ("sslmode", "verify-ca"),
            ("sslmode", "verify-full"),
        ] {
            let t = parse_target(&map(&[("host", "cache.internal"), extra])).unwrap();
            assert!(t.tls, "{extra:?}");
            assert!(t.tls_mode() == Some(TlsMode::Secure), "{extra:?}");
        }

        let t = parse_target(&map(&[("host", "cache.internal"), ("sslmode", "disable")])).unwrap();
        assert!(!t.tls);

        let t = parse_target(&map(&[
            ("host", "cache.internal"),
            ("tls", "true"),
            ("tls_insecure", "true"),
            ("tls_ca_file", " /etc/ssl/redis-ca.pem "),
        ]))
        .unwrap();
        assert!(t.tls);
        assert!(t.tls_insecure);
        assert!(t.tls_mode() == Some(TlsMode::Insecure));
        assert_eq!(t.tls_ca_file.as_deref(), Some("/etc/ssl/redis-ca.pem"));

        let t = parse_target(&map(&[
            ("host", "cache.internal"),
            ("sslmode", "verify-full"),
            ("sslrootcert", "/etc/ssl/root.pem"),
        ]))
        .unwrap();
        assert!(t.tls);
        assert_eq!(t.tls_ca_file.as_deref(), Some("/etc/ssl/root.pem"));

        // Security red lines: reject embedded userinfo/credentials, queries, fragments, paths,
        // unknown schemes, and invalid sslmode without echoing values.
        for bad in [
            map(&[("host", "rediss://user:s3cret-pw@cache.internal:6380")]),
            map(&[("host", "rediss://:s3cret-pw@cache.internal:6380")]),
            map(&[("host", "redis://user:s3cret-pw@cache.internal:6379")]),
            map(&[("host", "user:s3cret-pw@cache.internal")]),
            map(&[("host", "rediss://cache.internal:6380/?password=s3cret-pw")]),
            map(&[("host", "rediss://cache.internal:6380/#insecure")]),
            map(&[("host", "rediss://cache.internal:6380/0")]),
            map(&[("host", "http://cache.internal:6379")]),
            map(&[("host", "https://cache.internal:6379")]),
            map(&[("host", "postgres://cache.internal:5432")]),
            map(&[("host", "rediss://:6380")]),
            map(&[("host", "rediss://cache.internal:0")]),
            map(&[("host", "rediss://cache.internal:bad")]),
            map(&[("host", "cache.internal"), ("sslmode", "s3cret-mode")]),
        ] {
            let err = parse_target(&bad).unwrap_err();
            assert_eq!(err.code, codes::INVALID_REQUEST, "{bad:?}");
            assert!(!err.message.contains("s3cret"), "leaked: {}", err.message);
        }
    }

    #[test]
    fn build_client_handles_tls_modes_and_bad_ca_files() {
        let plain = parse_target(&map(&[("host", "127.0.0.1"), ("port", "6379")])).unwrap();
        let client = build_client(&plain, None, ProtocolVersion::RESP3).unwrap();
        assert!(matches!(
            client.get_connection_info().addr,
            ConnectionAddr::Tcp(ref h, 6379) if h == "127.0.0.1"
        ));

        let secure = parse_target(&map(&[("host", "rediss://cache.internal:6380")])).unwrap();
        let client = build_client(&secure, Some("pw"), ProtocolVersion::RESP3).unwrap();
        assert!(matches!(
            client.get_connection_info().addr,
            ConnectionAddr::TcpTls {
                ref host,
                port: 6380,
                insecure: false,
                tls_params: None,
            } if host == "cache.internal"
        ));

        let insecure = parse_target(&map(&[
            ("host", "cache.internal"),
            ("tls", "true"),
            ("tls_insecure", "true"),
        ]))
        .unwrap();
        let client = build_client(&insecure, None, ProtocolVersion::RESP3).unwrap();
        assert!(matches!(
            client.get_connection_info().addr,
            ConnectionAddr::TcpTls {
                insecure: true,
                tls_params: None,
                ..
            }
        ));

        let valid_ca = write_temp_ca("valid", TEST_CA_PEM);
        let with_ca = parse_target(&map(&[
            ("host", "cache.internal"),
            ("tls", "true"),
            ("tls_ca_file", valid_ca.to_str().unwrap()),
        ]))
        .unwrap();
        let client = build_client(&with_ca, None, ProtocolVersion::RESP3).unwrap();
        assert!(matches!(
            client.get_connection_info().addr,
            ConnectionAddr::TcpTls {
                insecure: false,
                tls_params: Some(_),
                ..
            }
        ));
        std::fs::remove_file(valid_ca).ok();

        for (name, body) in [
            ("empty", ""),
            ("plain", "SECRET_CA_BODY_1 not a pem"),
            (
                "bad-b64",
                "-----BEGIN CERTIFICATE-----\nSECRET_CA_BODY_2!!!\n-----END CERTIFICATE-----\n",
            ),
            (
                "bad-der",
                "-----BEGIN CERTIFICATE-----\nU0VDUkVUX0NBX0JPRFlfMw==\n-----END CERTIFICATE-----\n",
            ),
        ] {
            let bad_ca = write_temp_ca(name, body);
            let target = parse_target(&map(&[
                ("host", "cache.internal"),
                ("tls", "true"),
                ("tls_ca_file", bad_ca.to_str().unwrap()),
            ]))
            .unwrap();
            let err = build_client(&target, None, ProtocolVersion::RESP3).unwrap_err();
            assert_eq!(err.code, codes::CONNECTION_FAILED, "{name}");
            assert!(!err.message.contains("SECRET_CA_BODY"), "{}", err.message);
            assert!(!err.message.contains("U0VDUkVU"), "{}", err.message);
            std::fs::remove_file(bad_ca).ok();
        }

        let missing_ca = std::env::temp_dir().join(format!(
            "atelier-missing-redis-ca-secret-{}.pem",
            std::process::id()
        ));
        let target = parse_target(&map(&[
            ("host", "cache.internal"),
            ("tls", "true"),
            ("tls_ca_file", missing_ca.to_str().unwrap()),
        ]))
        .unwrap();
        let err = build_client(&target, None, ProtocolVersion::RESP3).unwrap_err();
        assert_eq!(err.code, codes::CONNECTION_FAILED);
        assert!(!err.message.contains("missing-redis-ca-secret"));
    }

    #[test]
    fn pool_cache_key_distinguishes_tls_parameters() {
        let key_for = |extra: &[(&str, &str)]| {
            let mut kv = vec![("host", "127.0.0.1"), ("port", "6379")];
            kv.extend_from_slice(extra);
            let mut cfg = drv_common::testkit::config(crate::DRIVER_ID, &kv);
            let secrets = Secrets::extract(&mut cfg, &["password".into()]);
            params::cache_key(&cfg, &secrets)
        };
        let plain = key_for(&[]);
        let tls = key_for(&[("tls", "true")]);
        let insecure = key_for(&[("tls", "true"), ("tls_insecure", "true")]);
        let with_ca = key_for(&[("tls", "true"), ("tls_ca_file", "/a.pem")]);
        assert_ne!(plain, tls);
        assert_ne!(tls, insecure);
        assert_ne!(tls, with_ca);
    }

    #[test]
    fn error_mapping() {
        let auth: RedisError = (ErrorKind::AuthenticationFailed, "invalid password").into();
        assert_eq!(map_err(&auth, true).code, codes::AUTH_FAILED);
        let io: RedisError =
            std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "refused").into();
        assert_eq!(map_err(&io, false).code, codes::CONNECTION_FAILED);
        assert!(is_fatal(&io));
        let resp: RedisError = (ErrorKind::ResponseError, "WRONGTYPE").into();
        assert_eq!(map_err(&resp, false).code, codes::QUERY_FAILED);
        assert!(!is_fatal(&resp));
    }
}
