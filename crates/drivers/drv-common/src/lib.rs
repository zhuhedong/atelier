//! Shared runtime for Atelier dynamic database driver Sidecars (`drv-*`).
//!
//! Every driver binary is `fn main() -> ExitCode { drv_common::run_main(XDriver::new) }`: this crate
//! owns the stdio `atelier-db-proto` loop, error-code vocabulary, credential handling helpers,
//! a lightweight SQL lexer, paging rewrites, message redaction and canonical value formatting.
//!
//! Frozen during the Track A parallel phase: changes go through the integration branch.

pub mod codes;
pub mod paging;
pub mod params;
pub mod redact;
mod serve;
pub mod sqltext;
pub mod testkit;
pub mod values;

use atelier_db_proto::{
    ConnectionConfig, ConnectionFieldSchema, DbDriverRequest, DbDriverResponse, DriverCapabilities,
};
use std::future::Future;
use std::time::Instant;

pub use params::Secrets;
pub use redact::redact;
pub use serve::{run_main, serve, serve_stdio};

/// A database engine adapter driven by [`serve`].
///
/// The loop is strictly serial: one request in, exactly one response out. `Capabilities` and
/// `Shutdown` are answered by the loop itself; every other request is passed to [`DbDriver::handle`].
pub trait DbDriver {
    fn capabilities(&self) -> DriverCapabilities;
    /// `req`'s `ConnectionConfig.params` no longer carries credentials: the loop has moved them
    /// into `secrets` (wiped once this future completes). Read them with [`Secrets::get`] only
    /// where a client library needs them, and include `secrets` in [`params::cache_key`].
    fn handle(
        &mut self,
        req: DbDriverRequest,
        secrets: &Secrets,
    ) -> impl Future<Output = DbDriverResponse>;
    /// Called once when the loop ends (stdin EOF or `Shutdown`): close pooled connections here.
    fn shutdown(&mut self) -> impl Future<Output = ()> {
        async {}
    }
}

/// Wire-level op name (identical to the serde `op` tag), safe to log.
pub fn op_name(req: &DbDriverRequest) -> &'static str {
    match req {
        DbDriverRequest::Capabilities => "capabilities",
        DbDriverRequest::TestConnection { .. } => "test_connection",
        DbDriverRequest::ListSchemas { .. } => "list_schemas",
        DbDriverRequest::DescribeTable { .. } => "describe_table",
        DbDriverRequest::ExecuteQuery { .. } => "execute_query",
        DbDriverRequest::ApplyStagedEdits { .. } => "apply_staged_edits",
        DbDriverRequest::InspectSessions { .. } => "inspect_sessions",
        DbDriverRequest::KillSession { .. } => "kill_session",
        DbDriverRequest::ScanKeys { .. } => "scan_keys",
        DbDriverRequest::GetKeyDetail { .. } => "get_key_detail",
        DbDriverRequest::FindDocuments { .. } => "find_documents",
        DbDriverRequest::AggregatePipeline { .. } => "aggregate_pipeline",
        DbDriverRequest::Shutdown => "shutdown",
    }
}

/// The request's connection config (`None` for `Capabilities` / `Shutdown`).
pub fn config_mut(req: &mut DbDriverRequest) -> Option<&mut ConnectionConfig> {
    match req {
        DbDriverRequest::Capabilities | DbDriverRequest::Shutdown => None,
        DbDriverRequest::TestConnection { config }
        | DbDriverRequest::ListSchemas { config }
        | DbDriverRequest::DescribeTable { config, .. }
        | DbDriverRequest::ExecuteQuery { config, .. }
        | DbDriverRequest::ApplyStagedEdits { config, .. }
        | DbDriverRequest::InspectSessions { config }
        | DbDriverRequest::KillSession { config, .. }
        | DbDriverRequest::ScanKeys { config, .. }
        | DbDriverRequest::GetKeyDetail { config, .. }
        | DbDriverRequest::FindDocuments { config, .. }
        | DbDriverRequest::AggregatePipeline { config, .. } => Some(config),
    }
}

/// `DbDriverResponse::Error` with the message passed through [`redact()`].
pub fn err(code: &str, msg: impl std::fmt::Display) -> DbDriverResponse {
    DbDriverResponse::Error {
        code: code.to_string(),
        message: redact(&msg.to_string()),
    }
}

/// Compact driver-side error (code from [`codes`] + message), convertible into
/// `DbDriverResponse::Error`; the message is redacted during conversion.
///
/// Use `DriverResult<T>` for internal helpers and `?`, then `.unwrap_or_else(Into::into)` at the
/// `handle` boundary (keeps `Result` small, unlike `Result<T, DbDriverResponse>`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DriverError {
    pub code: &'static str,
    pub message: String,
}

pub type DriverResult<T> = Result<T, DriverError>;

impl DriverError {
    pub fn new(code: &'static str, msg: impl std::fmt::Display) -> Self {
        Self {
            code,
            message: msg.to_string(),
        }
    }

    pub fn into_response(self) -> DbDriverResponse {
        err(self.code, self.message)
    }
}

impl std::fmt::Display for DriverError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, redact(&self.message))
    }
}

impl From<DriverError> for DbDriverResponse {
    fn from(e: DriverError) -> Self {
        e.into_response()
    }
}

/// Standard `unsupported` response for an op this driver does not implement.
pub fn unsupported(driver_id: &str, req: &DbDriverRequest) -> DbDriverResponse {
    err(
        codes::UNSUPPORTED,
        format!("{driver_id} does not support {}", op_name(req)),
    )
}

/// `DbDriverResponse::Ok` with `latency_ms` measured from `started`.
pub fn ok(message: impl Into<String>, started: Instant) -> DbDriverResponse {
    DbDriverResponse::Ok {
        message: message.into(),
        latency_ms: elapsed_ms(started),
    }
}

/// Milliseconds elapsed since `started`, saturating.
pub fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Shorthand for one `connection_fields` entry in `capabilities()`.
pub fn field(
    key: &str,
    label: &str,
    required: bool,
    secret: bool,
    default_value: Option<&str>,
    placeholder: &str,
) -> ConnectionFieldSchema {
    ConnectionFieldSchema {
        key: key.to_string(),
        label: label.to_string(),
        required,
        secret,
        default_value: default_value.map(str::to_string),
        placeholder: placeholder.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn op_names_match_serde_tags() {
        let cfg = testkit::config("drv-x", &[]);
        let reqs = [
            DbDriverRequest::Capabilities,
            DbDriverRequest::TestConnection {
                config: cfg.clone(),
            },
            DbDriverRequest::ListSchemas {
                config: cfg.clone(),
            },
            DbDriverRequest::DescribeTable {
                config: cfg.clone(),
                table: "t".into(),
            },
            DbDriverRequest::ExecuteQuery {
                config: cfg.clone(),
                sql: "SELECT 1".into(),
                limit: 0,
                offset: 0,
                read_only: true,
            },
            DbDriverRequest::ApplyStagedEdits {
                config: cfg.clone(),
                edits: vec![],
                dry_run: true,
            },
            DbDriverRequest::InspectSessions {
                config: cfg.clone(),
            },
            DbDriverRequest::KillSession {
                config: cfg.clone(),
                session_id: "1".into(),
            },
            DbDriverRequest::ScanKeys {
                config: cfg.clone(),
                pattern: "*".into(),
                cursor: 0,
                count: 10,
            },
            DbDriverRequest::GetKeyDetail {
                config: cfg.clone(),
                key: "k".into(),
            },
            DbDriverRequest::FindDocuments {
                config: cfg.clone(),
                collection: "c".into(),
                filter_json: "{}".into(),
                limit: 1,
            },
            DbDriverRequest::AggregatePipeline {
                config: cfg.clone(),
                collection: "c".into(),
                pipeline_json: "[]".into(),
            },
            DbDriverRequest::Shutdown,
        ];
        for req in &reqs {
            let v = serde_json::to_value(req).unwrap();
            assert_eq!(v["op"], op_name(req));
            let mut req = req.clone();
            let has_config = !matches!(
                req,
                DbDriverRequest::Capabilities | DbDriverRequest::Shutdown
            );
            assert_eq!(config_mut(&mut req).is_some(), has_config);
        }
    }

    #[test]
    fn driver_error_converts_with_redaction() {
        let e = DriverError::new(codes::AUTH_FAILED, "login failed: password=hunter2");
        assert!(!e.to_string().contains("hunter2"));
        let r: DriverResult<()> = Err(e);
        match r
            .map(|_| ok("x", Instant::now()))
            .unwrap_or_else(Into::into)
        {
            DbDriverResponse::Error { code, message } => {
                assert_eq!(code, codes::AUTH_FAILED);
                assert_eq!(message, "login failed: password=***");
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn err_redacts_and_unsupported_names_op() {
        match err(codes::QUERY_FAILED, "bad dsn postgres://bob:hunter2@db/x") {
            DbDriverResponse::Error { code, message } => {
                assert_eq!(code, "query_failed");
                assert!(!message.contains("hunter2"));
            }
            other => panic!("unexpected {other:?}"),
        }
        match unsupported(
            "drv-x",
            &DbDriverRequest::ScanKeys {
                config: testkit::config("drv-x", &[]),
                pattern: "*".into(),
                cursor: 0,
                count: 10,
            },
        ) {
            DbDriverResponse::Error { code, message } => {
                assert_eq!(code, codes::UNSUPPORTED);
                assert_eq!(message, "drv-x does not support scan_keys");
            }
            other => panic!("unexpected {other:?}"),
        }
    }
}
