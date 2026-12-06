//! ClickHouse driver Sidecar (HTTP interface over workspace reqwest + rustls). Plan §3.8.
//!
//! Supported ops: `TestConnection`, `ListSchemas`, `DescribeTable`, `ExecuteQuery` (EXPLAIN is a
//! plain query; read-only uses `readonly=2`), `ApplyStagedEdits` (non-atomic mutations, plan
//! D11), `InspectSessions`, `KillSession` (session id = `query_id`).
//!
//! Each cached reqwest client retains its own authentication header values until eviction or
//! shutdown. Marking headers sensitive suppresses debug output but does not zeroize that copy.

#[cfg(test)]
mod fake_http;
pub mod http;
pub mod introspect;
pub mod query;
#[cfg(test)]
mod replay_tests;
pub mod sessions;
pub mod staged;
pub mod value;

use atelier_db_proto::{
    ConnectionConfig, DbDriverRequest, DbDriverResponse, DriverCapabilities, EngineFamily,
};
use drv_common::{DbDriver, DriverError, DriverResult, Secrets, codes, field};
use std::time::Instant;

pub const DRIVER_ID: &str = "drv-clickhouse";

pub fn capabilities() -> DriverCapabilities {
    DriverCapabilities {
        driver_id: DRIVER_ID.into(),
        display_name: "ClickHouse".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        engine_family: EngineFamily::Analytical,
        supports_sql: true,
        supports_table_designer: true,
        supports_structure_diff: true,
        supports_transactions: false,
        supports_streaming_cursor: true,
        supports_explain: true,
        supports_foreign_keys: false,
        supports_process_monitor: true,
        supports_kv_browser: false,
        supports_document_view: false,
        supports_local_files: false,
        connection_fields: vec![
            field(
                "url",
                "HTTP 地址 (URL)",
                true,
                false,
                Some("http://127.0.0.1:8123"),
                "http://127.0.0.1:8123",
            ),
            field(
                "user",
                "用户名 (User)",
                true,
                false,
                Some("default"),
                "default",
            ),
            field("password", "密码 (Password)", false, true, None, ""),
            field(
                "database",
                "数据库 (Database)",
                true,
                false,
                Some("default"),
                "default",
            ),
            field(
                "max_execution_time_s",
                "最长执行秒 (max_execution_time s)",
                false,
                false,
                Some("60"),
                "60",
            ),
        ],
    }
}

#[derive(Default)]
pub struct ClickHouseDriver {
    pool: http::Pool,
}

impl ClickHouseDriver {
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
                let c = self.pool.get(&config, secrets)?;
                let rows = c
                    .query_rows(
                        "SELECT version()",
                        &http::Req {
                            read_only: true,
                            ..Default::default()
                        },
                    )
                    .await?;
                let version = rows
                    .first()
                    .and_then(|r| r.first())
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string();
                drv_common::ok(format!("ClickHouse {version}"), started)
            }
            DbDriverRequest::ListSchemas { config } => {
                let (databases, tables) =
                    introspect::list_schemas(self.pool.get(&config, secrets)?).await?;
                DbDriverResponse::Schemas { databases, tables }
            }
            DbDriverRequest::DescribeTable { config, table } => DbDriverResponse::TableDetail(
                introspect::describe_table(self.pool.get(&config, secrets)?, &table).await?,
            ),
            DbDriverRequest::ExecuteQuery {
                config,
                sql,
                limit,
                offset,
                read_only,
            } => {
                query::plan(&sql, limit, offset)?;
                let read_only = read_only || config.read_only;
                let c = self.pool.get(&config, secrets)?;
                DbDriverResponse::QueryResult(
                    query::execute(c, &sql, limit, offset, read_only).await?,
                )
            }
            DbDriverRequest::ApplyStagedEdits {
                config,
                edits,
                dry_run,
            } => {
                reject_read_only(&config, "staged edits")?;
                staged::validate(&edits)?;
                staged::apply(self.pool.get(&config, secrets)?, &edits, dry_run).await?
            }
            DbDriverRequest::InspectSessions { config } => DbDriverResponse::Sessions {
                sessions: sessions::inspect(self.pool.get(&config, secrets)?).await?,
            },
            DbDriverRequest::KillSession { config, session_id } => {
                reject_read_only(&config, "session kills")?;
                drv_common::ok(
                    sessions::kill(self.pool.get(&config, secrets)?, &session_id).await?,
                    started,
                )
            }
            other => drv_common::unsupported(DRIVER_ID, &other),
        })
    }
}

/// Staged edits and session kills on a `read_only` connection are refused before any request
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

impl DbDriver for ClickHouseDriver {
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

    #[test]
    fn capabilities_contract() {
        let caps = capabilities();
        assert_eq!(caps.driver_id, env!("CARGO_PKG_NAME"));
        assert_eq!(caps.version, env!("CARGO_PKG_VERSION"));
        assert_eq!(caps.engine_family, EngineFamily::Analytical);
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
            ("supports_transactions", caps.supports_transactions, false),
            (
                "supports_streaming_cursor",
                caps.supports_streaming_cursor,
                true,
            ),
            ("supports_explain", caps.supports_explain, true),
            ("supports_foreign_keys", caps.supports_foreign_keys, false),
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
                "url",
                "user",
                "password",
                "database",
                "max_execution_time_s"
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
