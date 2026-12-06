//! Connection parameters, credential handling and the multiplexed-connection cache.
//!
//! v1 speaks plain TCP only (plan D6): `tls`/`ssl` params or a `rediss://` host are rejected with
//! `unsupported` instead of silently connecting without encryption.

use atelier_db_proto::ConnectionConfig;
use drv_common::{DriverError, DriverResult, Secrets, codes, params};
use redis::aio::MultiplexedConnection;
use redis::{
    AsyncConnectionConfig, ConnectionAddr, ConnectionInfo, ErrorKind, ProtocolVersion,
    RedisConnectionInfo, RedisError,
};
use std::collections::HashMap;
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
}

pub fn parse_target(p: &std::collections::BTreeMap<String, String>) -> DriverResult<Target> {
    let host = params::required(p, "host")?.trim();
    if host.contains("://") || params::flag(p, "tls") || params::flag(p, "ssl") {
        return Err(DriverError::new(
            codes::UNSUPPORTED,
            "drv-redis v1 supports plain TCP only (no TLS / URLs); set `host` to a host name or IP",
        ));
    }
    let db = params::parse_or(p, "db", 0i64)?;
    if db < 0 {
        return Err(DriverError::new(
            codes::INVALID_REQUEST,
            "invalid value for connection parameter `db`",
        ));
    }
    Ok(Target {
        host: host.to_string(),
        port: params::parse_or(p, "port", 6379u16)?,
        username: params::optional(p, "username").map(|u| u.trim().to_string()),
        db,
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

async fn open(
    target: &Target,
    password: Option<&str>,
    protocol: ProtocolVersion,
) -> Result<MultiplexedConnection, RedisError> {
    let info = ConnectionInfo {
        addr: ConnectionAddr::Tcp(target.host.clone(), target.port),
        redis: RedisConnectionInfo {
            db: target.db,
            username: target.username.clone(),
            password: password.map(str::to_string),
            protocol,
        },
    };
    let client = redis::Client::open(info)?;
    client
        .get_multiplexed_async_connection_with_config(
            &AsyncConnectionConfig::new()
                .set_connection_timeout(CONNECT_TIMEOUT)
                .set_response_timeout(RESPONSE_TIMEOUT),
        )
        .await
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
            Err(e) if resp3_unsupported(&e) => open(&target, password, ProtocolVersion::RESP2)
                .await
                .map_err(|e| map_err(&e, true))?,
            Err(e) => return Err(map_err(&e, true)),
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

    fn map(kv: &[(&str, &str)]) -> BTreeMap<String, String> {
        kv.iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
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
                db: 3
            }
        );
        let t = parse_target(&map(&[("host", "h"), ("port", "7000"), ("username", "")])).unwrap();
        assert_eq!((t.port, t.username, t.db), (7000, None, 0));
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
    fn tls_is_rejected_in_v1() {
        for p in [
            map(&[("host", "rediss://h:6380")]),
            map(&[("host", "h"), ("tls", "true")]),
            map(&[("host", "h"), ("ssl", "1")]),
        ] {
            assert_eq!(parse_target(&p).unwrap_err().code, codes::UNSUPPORTED);
        }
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
