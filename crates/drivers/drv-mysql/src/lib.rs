//! MySQL / MariaDB / TiDB driver Sidecar (mysql_async, rustls + ring). Plan §3.7.
//!
//! Supported ops: `TestConnection`, `ListSchemas`, `DescribeTable`, `ExecuteQuery` (EXPLAIN is a
//! plain query), `ApplyStagedEdits`, `InspectSessions`, `KillSession` (`cancel:<id>` kills only
//! the running query).
//!
//! `ssl_mode=required/preferred` encrypts with rustls (ring) without certificate verification,
//! like the MySQL client's `REQUIRED` mode.

pub mod connect;
pub mod introspect;
pub mod query;
pub mod sessions;
pub mod staged;
pub mod value;

use atelier_db_proto::{
    ConnectionConfig, DbDriverRequest, DbDriverResponse, DriverCapabilities, EngineFamily,
};
use drv_common::{DbDriver, DriverError, DriverResult, Secrets, codes, field};
use mysql_async::prelude::Queryable;
use std::time::Instant;

pub const DRIVER_ID: &str = "drv-mysql";

pub fn capabilities() -> DriverCapabilities {
    DriverCapabilities {
        driver_id: DRIVER_ID.into(),
        display_name: "MySQL / MariaDB / TiDB".into(),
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
            field("host", "主机 (Host)", true, false, None, "127.0.0.1"),
            field("port", "端口 (Port)", true, false, Some("3306"), "3306"),
            field("user", "用户名 (User)", true, false, None, "root"),
            field("password", "密码 (Password)", false, true, None, ""),
            field(
                "database",
                "默认数据库 (Database)",
                false,
                false,
                None,
                "app",
            ),
            field(
                "ssl_mode",
                "SSL 模式 (disabled / preferred / required)",
                false,
                false,
                Some("disabled"),
                "disabled",
            ),
            field(
                "flavor",
                "服务端类型 (auto / mysql / mariadb / tidb)",
                false,
                false,
                Some("auto"),
                "auto",
            ),
        ],
    }
}

#[derive(Default)]
pub struct MySqlDriver {
    pool: connect::Pool,
}

impl MySqlDriver {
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
                let s = self.pool.get(&config, secrets).await?;
                let version: Option<String> = s
                    .conn
                    .query_first("SELECT VERSION()")
                    .await
                    .map_err(|e| connect::my_error(&e, codes::CONNECTION_FAILED))?;
                let flavor = match s.flavor {
                    connect::ServerFlavor::MySql => "MySQL",
                    connect::ServerFlavor::MariaDb => "MariaDB",
                    connect::ServerFlavor::TiDb => "TiDB",
                };
                drv_common::ok(format!("{flavor} {}", version.unwrap_or_default()), started)
            }
            DbDriverRequest::ListSchemas { config } => {
                let s = self.pool.get(&config, secrets).await?;
                let (databases, tables) = introspect::list_schemas(&mut s.conn).await?;
                DbDriverResponse::Schemas { databases, tables }
            }
            DbDriverRequest::DescribeTable { config, table } => {
                let s = self.pool.get(&config, secrets).await?;
                DbDriverResponse::TableDetail(
                    introspect::describe_table(&mut s.conn, &table).await?,
                )
            }
            DbDriverRequest::ExecuteQuery {
                config,
                sql,
                limit,
                offset,
                read_only,
            } => {
                let read_only = read_only || config.read_only;
                let (exec_sql, _) = query::plan(&sql, limit, offset)?;
                if read_only {
                    query::check_read_only(&exec_sql)?;
                }
                let s = self.pool.get(&config, secrets).await?;
                DbDriverResponse::QueryResult(
                    query::execute(&mut s.conn, &sql, limit, offset, read_only).await?,
                )
            }
            DbDriverRequest::ApplyStagedEdits {
                config,
                edits,
                dry_run,
            } => {
                reject_read_only(&config, "staged edits")?;
                staged::validate(&edits)?;
                let s = self.pool.get(&config, secrets).await?;
                staged::apply(&mut s.conn, &edits, dry_run).await?
            }
            DbDriverRequest::InspectSessions { config } => {
                let s = self.pool.get(&config, secrets).await?;
                DbDriverResponse::Sessions {
                    sessions: sessions::inspect(s).await?,
                }
            }
            DbDriverRequest::KillSession { config, session_id } => {
                reject_read_only(&config, "session kills")?;
                sessions::parse_session_id(&session_id)?;
                let s = self.pool.get(&config, secrets).await?;
                drv_common::ok(sessions::kill(s, &session_id).await?, started)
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

impl DbDriver for MySqlDriver {
    fn capabilities(&self) -> DriverCapabilities {
        capabilities()
    }

    async fn handle(&mut self, req: DbDriverRequest, secrets: &Secrets) -> DbDriverResponse {
        self.dispatch(req, secrets).await.unwrap_or_else(Into::into)
    }

    async fn shutdown(&mut self) {
        self.pool.clear().await;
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
            ("user", "root"),
            ("password", "hunter2-secret"),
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

    fn exec(config: ConnectionConfig, sql: &str, read_only: bool) -> DbDriverRequest {
        DbDriverRequest::ExecuteQuery {
            config,
            sql: sql.into(),
            limit: 0,
            offset: 0,
            read_only,
        }
    }

    #[tokio::test]
    async fn offline_validation_happens_before_connecting() {
        let (served, ()) = testkit::with_driver(MySqlDriver::new(), |mut c| async move {
            let r = c
                .call(&exec(cfg(&[]), "SELECT 1; DROP TABLE t", false))
                .await
                .unwrap();
            assert_eq!(error_code(r).0, codes::INVALID_REQUEST);
            let r = c
                .call(&exec(cfg(&[]), "DELETE FROM t WHERE id = 1", true))
                .await
                .unwrap();
            assert_eq!(error_code(r).0, codes::READ_ONLY_VIOLATION);
            let mut ro = cfg(&[]);
            ro.read_only = true;
            let r = c
                .call(&exec(ro.clone(), "INSERT INTO t VALUES (1)", false))
                .await
                .unwrap();
            assert_eq!(
                error_code(r).0,
                codes::READ_ONLY_VIOLATION,
                "config.read_only is enforced too"
            );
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
                dry_run: true,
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
                session_id: "1 OR 1".into(),
            };
            assert_eq!(
                error_code(c.call(&kill).await.unwrap()).0,
                codes::INVALID_REQUEST
            );
            let bad_ssl = DbDriverRequest::TestConnection {
                config: cfg(&[("ssl_mode", "verify_ca")]),
            };
            assert_eq!(
                error_code(c.call(&bad_ssl).await.unwrap()).0,
                codes::INVALID_REQUEST
            );
            let refused = DbDriverRequest::TestConnection { config: cfg(&[]) };
            let (code, msg) = error_code(c.call(&refused).await.unwrap());
            assert_eq!(code, codes::CONNECTION_FAILED);
            assert!(!msg.contains("hunter2"), "{msg}");
            let find = DbDriverRequest::FindDocuments {
                config: cfg(&[]),
                collection: "c".into(),
                filter_json: "{}".into(),
                limit: 1,
            };
            assert_eq!(
                error_code(c.call(&find).await.unwrap()).0,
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
                "host", "port", "user", "password", "database", "ssl_mode", "flavor"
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
