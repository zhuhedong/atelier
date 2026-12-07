//! PostgreSQL driver Sidecar (tokio-postgres + pure-Rust rustls/ring TLS). Plan §3.6.
//!
//! Supported ops: `TestConnection`, `ListSchemas`, `DescribeTable`, `ExecuteQuery` (EXPLAIN is a
//! plain query), `ApplyStagedEdits`, `InspectSessions`, `KillSession`.
//!
//! TLS supports all five libpq `sslmode` values (`disable`, `prefer`, `require`, `verify-ca`,
//! `verify-full`) and optional `sslrootcert` PEM CA files via `rustls` + `ring`.

pub mod connect;
pub mod introspect;
pub mod query;
pub mod sessions;
pub mod staged;
pub mod tls;
pub mod value;

use atelier_db_proto::{
    ConnectionConfig, DbDriverRequest, DbDriverResponse, DriverCapabilities, EngineFamily,
};
use drv_common::{DbDriver, DriverError, DriverResult, Secrets, codes, field};
use std::time::Instant;

pub const DRIVER_ID: &str = "drv-postgres";

pub fn capabilities() -> DriverCapabilities {
    DriverCapabilities {
        driver_id: DRIVER_ID.into(),
        display_name: "PostgreSQL".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        engine_family: EngineFamily::Relational,
        supports_sql: true,
        supports_table_designer: true,
        supports_structure_diff: true,
        supports_transactions: true,
        supports_streaming_cursor: true,
        supports_explain: true,
        supports_foreign_keys: true,
        supports_process_monitor: true,
        supports_kv_browser: false,
        supports_document_view: false,
        supports_local_files: false,
        connection_fields: vec![
            field(
                "host",
                "主机 (Host)",
                true,
                false,
                Some("127.0.0.1"),
                "127.0.0.1",
            ),
            field("port", "端口 (Port)", true, false, Some("5432"), "5432"),
            field("user", "用户名 (User)", true, false, None, "postgres"),
            field("password", "密码 (Password)", false, true, None, ""),
            field(
                "dbname",
                "数据库 (Database)",
                true,
                false,
                Some("postgres"),
                "postgres",
            ),
            field(
                "sslmode",
                "SSL 模式 (disable|prefer|require|verify-ca|verify-full)",
                false,
                false,
                Some("disable"),
                "disable",
            ),
            field(
                "sslrootcert",
                "CA 根证书路径 (PEM, 可选)",
                false,
                false,
                None,
                "/path/to/ca.pem",
            ),
            field(
                "statement_timeout_ms",
                "语句超时毫秒 (statement_timeout ms, 0=不限)",
                false,
                false,
                Some("0"),
                "0",
            ),
            field(
                "connect_timeout_s",
                "连接超时秒 (Connect timeout s)",
                false,
                false,
                Some("10"),
                "10",
            ),
        ],
    }
}

#[derive(Default)]
pub struct PostgresDriver {
    pool: connect::Pool,
}

impl PostgresDriver {
    pub fn new() -> Self {
        Self::default()
    }

    async fn dispatch(
        &mut self,
        req: DbDriverRequest,
        secrets: &Secrets,
    ) -> DriverResult<DbDriverResponse> {
        let started = Instant::now();
        Ok(match req {
            DbDriverRequest::TestConnection { config } => {
                let client = self.pool.get(&config, secrets).await?;
                let row = client
                    .query_one("SELECT version()", &[])
                    .await
                    .map_err(|e| connect::pg_error(&e, codes::CONNECTION_FAILED))?;
                let version: String = row.get(0);
                drv_common::ok(version, started)
            }
            DbDriverRequest::ListSchemas { config } => {
                let client = self.pool.get(&config, secrets).await?;
                let (databases, tables) = introspect::list_schemas(client).await?;
                DbDriverResponse::Schemas { databases, tables }
            }
            DbDriverRequest::DescribeTable { config, table } => {
                let client = self.pool.get(&config, secrets).await?;
                DbDriverResponse::TableDetail(introspect::describe_table(client, &table).await?)
            }
            DbDriverRequest::ExecuteQuery {
                config,
                sql,
                limit,
                offset,
                read_only,
            } => {
                query::plan(&sql, limit, offset)?;
                let read_only = read_only || config.read_only;
                let client = self.pool.get(&config, secrets).await?;
                DbDriverResponse::QueryResult(
                    query::execute(client, &sql, limit, offset, read_only).await?,
                )
            }
            DbDriverRequest::ApplyStagedEdits {
                config,
                edits,
                dry_run,
            } => {
                reject_read_only(&config, "staged edits")?;
                staged::validate(&edits)?;
                let client = self.pool.get(&config, secrets).await?;
                staged::apply(client, &edits, dry_run).await?
            }
            DbDriverRequest::InspectSessions { config } => {
                let client = self.pool.get(&config, secrets).await?;
                DbDriverResponse::Sessions {
                    sessions: sessions::inspect(client).await?,
                }
            }
            DbDriverRequest::KillSession { config, session_id } => {
                reject_read_only(&config, "session kills")?;
                sessions::parse_session_id(&session_id)?;
                let client = self.pool.get(&config, secrets).await?;
                drv_common::ok(sessions::kill(client, &session_id).await?, started)
            }
            other => drv_common::unsupported(DRIVER_ID, &other),
        })
    }
}

/// Staged edits and session kills on a `read_only` connection are refused before connecting
/// (plan §2.4).
fn reject_read_only(config: &ConnectionConfig, what: &str) -> DriverResult<()> {
    if config.read_only {
        return Err(DriverError::new(
            codes::READ_ONLY_VIOLATION,
            format!("connection is read-only: {what} are not allowed"),
        ));
    }
    Ok(())
}

impl DbDriver for PostgresDriver {
    fn capabilities(&self) -> DriverCapabilities {
        capabilities()
    }

    async fn handle(&mut self, req: DbDriverRequest, secrets: &Secrets) -> DbDriverResponse {
        self.dispatch(req, secrets).await.unwrap_or_else(Into::into)
    }

    async fn shutdown(&mut self) {
        self.pool.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use atelier_db_proto::{DbValue, StagedRowEdit};
    use drv_common::testkit;

    fn cfg(extra: &[(&str, &str)]) -> ConnectionConfig {
        let mut base = vec![
            ("host", "127.0.0.1"),
            ("port", "1"),
            ("user", "u"),
            ("password", "hunter2-secret"),
            ("connect_timeout_s", "2"),
        ];
        base.extend_from_slice(extra);
        testkit::config(DRIVER_ID, &base)
    }

    fn error_code(resp: DbDriverResponse) -> (String, String) {
        match resp {
            DbDriverResponse::Error { code, message } => (code, message),
            other => panic!("expected error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn offline_errors_are_mapped_without_leaking_credentials() {
        let (served, ()) = testkit::with_driver(PostgresDriver::new(), |mut c| async move {
            let multi = DbDriverRequest::ExecuteQuery {
                config: cfg(&[]),
                sql: "SELECT 1; SELECT 2".into(),
                limit: 0,
                offset: 0,
                read_only: true,
            };
            assert_eq!(
                error_code(c.call(&multi).await.unwrap()).0,
                codes::INVALID_REQUEST
            );

            let bad_ssl = DbDriverRequest::TestConnection {
                config: cfg(&[("sslmode", "bogus-secret-mode")]),
            };
            let (code, msg) = error_code(c.call(&bad_ssl).await.unwrap());
            assert_eq!(code, codes::INVALID_REQUEST);
            assert!(!msg.contains("bogus-secret-mode"), "{msg}");

            let tls = DbDriverRequest::TestConnection {
                config: cfg(&[("sslmode", "require")]),
            };
            let (code, msg) = error_code(c.call(&tls).await.unwrap());
            assert_eq!(code, codes::CONNECTION_FAILED);
            assert!(!msg.contains("hunter2"), "{msg}");

            let refused = DbDriverRequest::TestConnection { config: cfg(&[]) };
            let (code, msg) = error_code(c.call(&refused).await.unwrap());
            assert_eq!(code, codes::CONNECTION_FAILED);
            assert!(!msg.contains("hunter2"), "{msg}");

            let mut ro = cfg(&[]);
            ro.read_only = true;
            let staged = DbDriverRequest::ApplyStagedEdits {
                config: ro,
                edits: vec![StagedRowEdit {
                    table: "t".into(),
                    pk_column: "id".into(),
                    pk_value: DbValue::Int64(1),
                    column: "c".into(),
                    old_value: DbValue::Null,
                    new_value: DbValue::Int64(2),
                }],
                dry_run: false,
            };
            assert_eq!(
                error_code(c.call(&staged).await.unwrap()).0,
                codes::READ_ONLY_VIOLATION
            );

            let mut ro_kill = cfg(&[]);
            ro_kill.read_only = true;
            for id in ["1", "cancel:1"] {
                let kill = DbDriverRequest::KillSession {
                    config: ro_kill.clone(),
                    session_id: id.into(),
                };
                assert_eq!(
                    error_code(c.call(&kill).await.unwrap()).0,
                    codes::READ_ONLY_VIOLATION,
                    "read-only connections refuse KillSession before connecting"
                );
            }
            let kill = DbDriverRequest::KillSession {
                config: cfg(&[]),
                session_id: "1 OR 1=1".into(),
            };
            assert_eq!(
                error_code(c.call(&kill).await.unwrap()).0,
                codes::INVALID_REQUEST
            );

            let scan = DbDriverRequest::ScanKeys {
                config: cfg(&[]),
                pattern: "*".into(),
                cursor: 0,
                count: 1,
            };
            assert_eq!(
                error_code(c.call(&scan).await.unwrap()).0,
                codes::UNSUPPORTED
            );
        })
        .await;
        served.unwrap();
    }

    #[test]
    fn capabilities_contract() {
        let caps = capabilities();
        assert_eq!(caps.driver_id, env!("CARGO_PKG_NAME"));
        assert_eq!(caps.version, env!("CARGO_PKG_VERSION"));
        assert_eq!(caps.engine_family, EngineFamily::Relational);
        for (name, actual, expected) in [
            ("supports_sql", caps.supports_sql, true),
            (
                "supports_table_designer",
                caps.supports_table_designer,
                true,
            ),
            (
                "supports_structure_diff",
                caps.supports_structure_diff,
                true,
            ),
            ("supports_transactions", caps.supports_transactions, true),
            (
                "supports_streaming_cursor",
                caps.supports_streaming_cursor,
                true,
            ),
            ("supports_explain", caps.supports_explain, true),
            ("supports_foreign_keys", caps.supports_foreign_keys, true),
            (
                "supports_process_monitor",
                caps.supports_process_monitor,
                true,
            ),
            ("supports_kv_browser", caps.supports_kv_browser, false),
            ("supports_document_view", caps.supports_document_view, false),
            ("supports_local_files", caps.supports_local_files, false),
        ] {
            assert_eq!(actual, expected, "{name}");
        }
        let keys: Vec<&str> = caps
            .connection_fields
            .iter()
            .map(|f| f.key.as_str())
            .collect();
        assert_eq!(
            keys,
            [
                "host",
                "port",
                "user",
                "password",
                "dbname",
                "sslmode",
                "sslrootcert",
                "statement_timeout_ms",
                "connect_timeout_s"
            ]
        );
        let secrets: Vec<&str> = caps
            .connection_fields
            .iter()
            .filter(|f| f.secret)
            .map(|f| f.key.as_str())
            .collect();
        assert_eq!(secrets, ["password"]);
        assert!(caps.connection_fields.iter().all(|f| !f.label.is_empty()));
    }
}
