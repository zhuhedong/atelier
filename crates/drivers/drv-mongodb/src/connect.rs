//! Connection parameters and the client cache. The URI must not carry credentials (red line):
//! `username` / `password` / `auth_source` are separate params, the password is moved out of the
//! params by `drv_common::serve` (see `Secrets`) and only handed to the driver's `Credential`.

use atelier_db_proto::ConnectionConfig;
use drv_common::{DriverError, DriverResult, Secrets, codes, params};
use mongodb::Client;
use mongodb::error::{Error, ErrorKind};
use mongodb::options::{ClientOptions, Credential};
use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

const SERVER_SELECTION_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
pub const APP_NAME: &str = "atelier";

/// Rejects URIs with userinfo (`mongodb://user:pw@host`) or a non-MongoDB scheme.
pub fn check_uri(uri: &str) -> DriverResult<()> {
    let rest = uri
        .strip_prefix("mongodb://")
        .or_else(|| uri.strip_prefix("mongodb+srv://"))
        .ok_or_else(|| {
            DriverError::new(
                codes::INVALID_REQUEST,
                "`uri` must start with mongodb:// or mongodb+srv://",
            )
        })?;
    let authority = rest.split(['/', '?']).next().unwrap_or("");
    if authority.contains('@') {
        return Err(DriverError::new(
            codes::INVALID_REQUEST,
            "`uri` must not contain credentials; use the username / password fields",
        ));
    }
    Ok(())
}

/// Non-secret connection settings parsed from `params`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    pub uri: String,
    pub username: Option<String>,
    pub auth_source: String,
    pub database: Option<String>,
}

pub fn parse_target(p: &BTreeMap<String, String>) -> DriverResult<Target> {
    let uri = params::optional(p, "uri")
        .unwrap_or("mongodb://127.0.0.1:27017")
        .trim()
        .to_string();
    check_uri(&uri)?;
    Ok(Target {
        uri,
        username: params::optional(p, "username").map(|s| s.trim().to_string()),
        auth_source: params::optional(p, "auth_source")
            .unwrap_or("admin")
            .trim()
            .to_string(),
        database: database_param(p),
    })
}

/// The `database` param (default database for unqualified collection names and commands).
pub fn database_param(p: &BTreeMap<String, String>) -> Option<String> {
    params::optional(p, "database").map(|s| s.trim().to_string())
}

pub fn map_err(e: &Error) -> DriverError {
    let code = match &*e.kind {
        ErrorKind::Authentication { .. } => codes::AUTH_FAILED,
        ErrorKind::Command(c) if c.code == 18 => codes::AUTH_FAILED,
        ErrorKind::Command(c) if c.code == 26 => codes::NOT_FOUND,
        ErrorKind::ServerSelection { .. }
        | ErrorKind::Io(_)
        | ErrorKind::DnsResolve { .. }
        | ErrorKind::ConnectionPoolCleared { .. } => codes::CONNECTION_FAILED,
        ErrorKind::InvalidArgument { .. } => codes::INVALID_REQUEST,
        _ => codes::QUERY_FAILED,
    };
    DriverError::new(code, e)
}

/// Errors after which the cached client is dropped (rebuilt on the next request).
pub fn is_fatal(e: &Error) -> bool {
    matches!(
        &*e.kind,
        ErrorKind::Authentication { .. }
            | ErrorKind::ServerSelection { .. }
            | ErrorKind::DnsResolve { .. }
            | ErrorKind::InvalidTlsConfig { .. }
    )
}

/// Request failure: mongo errors keep their kind (cache eviction), driver errors pass through.
#[derive(Debug)]
pub enum Fail {
    Mongo(Error),
    Driver(DriverError),
}

impl From<Error> for Fail {
    fn from(e: Error) -> Self {
        Fail::Mongo(e)
    }
}

impl From<DriverError> for Fail {
    fn from(e: DriverError) -> Self {
        Fail::Driver(e)
    }
}

pub type Outcome<T> = Result<T, Fail>;

/// Cached clients keyed by [`params::cache_key`] (never logged).
#[derive(Default)]
pub struct Pool {
    clients: HashMap<u64, Client>,
}

impl Pool {
    /// Cached (or new) client; the password comes from the request's [`Secrets`].
    pub async fn get(
        &mut self,
        cfg: &ConnectionConfig,
        secrets: &Secrets,
    ) -> DriverResult<(u64, Client)> {
        let key = params::cache_key(cfg, secrets);
        if let Some(c) = self.clients.get(&key) {
            return Ok((key, c.clone()));
        }
        let password = secrets.get("password");
        let target = parse_target(&cfg.params)?;
        let mut opts = ClientOptions::parse(target.uri.as_str())
            .await
            .map_err(|e| map_err(&e))?;
        opts.app_name = Some(APP_NAME.into());
        // Defaults only: explicit URI options (e.g. `serverSelectionTimeoutMS`) win.
        opts.server_selection_timeout
            .get_or_insert(SERVER_SELECTION_TIMEOUT);
        opts.connect_timeout.get_or_insert(CONNECT_TIMEOUT);
        match (&target.username, password) {
            (Some(user), pw) => {
                opts.credential = Some(
                    Credential::builder()
                        .username(user.clone())
                        .password(pw.map(str::to_string))
                        .source(target.auth_source.clone())
                        .build(),
                );
            }
            (None, Some(_)) => {
                return Err(DriverError::new(
                    codes::INVALID_REQUEST,
                    "`password` requires `username`",
                ));
            }
            (None, None) => {}
        }
        let client = Client::with_options(opts).map_err(|e| map_err(&e))?;
        self.clients.insert(key, client.clone());
        Ok((key, client))
    }

    pub fn settle<T>(&mut self, key: u64, r: Outcome<T>) -> DriverResult<T> {
        r.map_err(|f| match f {
            Fail::Mongo(e) => {
                if is_fatal(&e) {
                    self.clients.remove(&key);
                }
                map_err(&e)
            }
            Fail::Driver(e) => e,
        })
    }

    pub fn drain(&mut self) -> Vec<Client> {
        self.clients.drain().map(|(_, c)| c).collect()
    }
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
    fn uri_must_not_contain_credentials() {
        for ok in [
            "mongodb://127.0.0.1:27017",
            "mongodb://h1:27017,h2:27017/app?replicaSet=rs0",
            "mongodb+srv://cluster0.example.net/?retryWrites=true",
            "mongodb://h/db?appName=a@b",
        ] {
            assert!(check_uri(ok).is_ok(), "{ok}");
        }
        for bad in [
            "mongodb://user:pw@127.0.0.1:27017",
            "mongodb://user@127.0.0.1",
            "mongodb+srv://u:p%40ss@cluster0.example.net/",
            "postgres://127.0.0.1",
            "127.0.0.1:27017",
        ] {
            let e = check_uri(bad).unwrap_err();
            assert_eq!(e.code, codes::INVALID_REQUEST, "{bad}");
            assert!(!e.message.contains("pw") && !e.message.contains("p%40ss"));
        }
    }

    #[test]
    fn target_parsing() {
        let t = parse_target(&map(&[("username", " app "), ("database", "shop")])).unwrap();
        assert_eq!(
            t,
            Target {
                uri: "mongodb://127.0.0.1:27017".into(),
                username: Some("app".into()),
                auth_source: "admin".into(),
                database: Some("shop".into()),
            }
        );
        let t = parse_target(&map(&[("uri", "mongodb://h"), ("auth_source", "shop")])).unwrap();
        assert_eq!(
            (t.username, t.auth_source.as_str(), t.database),
            (None, "shop", None)
        );
    }

    #[test]
    fn error_mapping() {
        let auth = Error::custom("x");
        assert_eq!(map_err(&auth).code, codes::QUERY_FAILED);
        let io: Error =
            std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "refused").into();
        assert_eq!(map_err(&io).code, codes::CONNECTION_FAILED);
    }
}
