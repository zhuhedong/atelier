//! SQLite driver Sidecar (rusqlite, bundled). Plan §3.5.
//!
//! Supported ops: `TestConnection`, `ListSchemas`, `DescribeTable`, `ExecuteQuery`,
//! `ApplyStagedEdits` (plus `Capabilities` / `Shutdown`, answered by `drv_common::serve`).
//! Everything else answers `unsupported`.

mod connect;
pub mod demo;
mod introspect;
mod query;
mod staged;
#[cfg(test)]
mod testutil;
mod value;

use atelier_db_proto::{
    ConnectionConfig, DbDriverRequest, DbDriverResponse, DriverCapabilities, EngineFamily,
};
use connect::ConnCache;
use drv_common::{DbDriver, DriverError, DriverResult, Secrets, codes, field};
use std::time::Instant;

pub const DRIVER_ID: &str = "drv-sqlite";

pub fn capabilities() -> DriverCapabilities {
    DriverCapabilities {
        driver_id: DRIVER_ID.into(),
        display_name: "SQLite".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        engine_family: EngineFamily::Relational,
        supports_sql: true,
        supports_table_designer: true,
        supports_structure_diff: true,
        supports_transactions: true,
        supports_streaming_cursor: true,
        supports_explain: true,
        supports_foreign_keys: true,
        supports_process_monitor: false,
        supports_kv_browser: false,
        supports_document_view: false,
        supports_local_files: true,
        connection_fields: vec![
            field(
                "path",
                "数据库文件 (Path)",
                true,
                false,
                None,
                "/path/to/app.sqlite 或 :memory:",
            ),
            field(
                "create_if_missing",
                "文件不存在时创建 (Create if missing)",
                false,
                false,
                Some("false"),
                "false",
            ),
            field(
                "demo_seed",
                "生成演示数据 (Demo seed)",
                false,
                false,
                Some("false"),
                "false",
            ),
            field(
                "busy_timeout_ms",
                "忙等待超时毫秒 (Busy timeout ms)",
                false,
                false,
                Some("5000"),
                "5000",
            ),
        ],
    }
}

/// One driver process; connections are opened lazily on the first request that needs them.
#[derive(Default)]
pub struct SqliteDriver {
    conns: ConnCache,
}

impl SqliteDriver {
    pub fn new() -> Self {
        Self::default()
    }

    fn dispatch(
        &mut self,
        req: DbDriverRequest,
        started: Instant,
    ) -> DriverResult<DbDriverResponse> {
        match req {
            DbDriverRequest::TestConnection { config } => self.test_connection(&config, started),
            DbDriverRequest::ListSchemas { config } => {
                introspect::list_schemas(self.conns.get(&config, true)?)
            }
            DbDriverRequest::DescribeTable { config, table } => {
                let conn = self.conns.get(&config, true)?;
                Ok(DbDriverResponse::TableDetail(introspect::describe(
                    conn, &table,
                )?))
            }
            DbDriverRequest::ExecuteQuery {
                config,
                sql,
                limit,
                offset,
                read_only,
            } => {
                let read_only = read_only || config.read_only;
                let conn = self.conns.get(&config, read_only)?;
                let page = query::execute(conn, &sql, limit, offset, read_only)?;
                Ok(DbDriverResponse::QueryResult(page))
            }
            DbDriverRequest::ApplyStagedEdits {
                config,
                edits,
                dry_run,
            } => {
                if config.read_only {
                    return Err(DriverError::new(
                        codes::READ_ONLY_VIOLATION,
                        "connection is read-only; staged edits are disabled",
                    ));
                }
                staged::apply(self.conns.get(&config, false)?, &edits, dry_run)
            }
            other => Ok(drv_common::unsupported(DRIVER_ID, &other)),
        }
    }

    fn test_connection(
        &mut self,
        config: &ConnectionConfig,
        started: Instant,
    ) -> DriverResult<DbDriverResponse> {
        let seed = !config.read_only && drv_common::params::flag(&config.params, "demo_seed");
        let conn = self.conns.get(config, false)?;
        if seed {
            demo::seed_if_empty(conn).map_err(connect::query_failed)?;
        }
        let version: String = conn
            .query_row("SELECT sqlite_version()", [], |r| r.get(0))
            .map_err(connect::query_failed)?;
        Ok(drv_common::ok(format!("SQLite {version}"), started))
    }
}

impl DbDriver for SqliteDriver {
    fn capabilities(&self) -> DriverCapabilities {
        capabilities()
    }

    /// SQLite takes no credentials, so `_secrets` is ignored.
    async fn handle(&mut self, req: DbDriverRequest, _secrets: &Secrets) -> DbDriverResponse {
        self.dispatch(req, Instant::now())
            .unwrap_or_else(Into::into)
    }

    async fn shutdown(&mut self) {
        self.conns.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::*;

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
                false,
            ),
            ("supports_kv_browser", caps.supports_kv_browser, false),
            ("supports_document_view", caps.supports_document_view, false),
            ("supports_local_files", caps.supports_local_files, true),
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
            ["path", "create_if_missing", "demo_seed", "busy_timeout_ms"]
        );
        let secrets: Vec<&str> = caps
            .connection_fields
            .iter()
            .filter(|f| f.secret)
            .map(|f| f.key.as_str())
            .collect();
        assert!(
            secrets.is_empty(),
            "sqlite has no credential fields: {secrets:?}"
        );
        assert!(caps.connection_fields.iter().all(|f| !f.label.is_empty()));
    }

    #[tokio::test]
    async fn test_connection_memory_and_file_rules() {
        let dir = TempDir::new();
        let missing = dir.file("missing.sqlite");
        let nested = dir.file("a/b/new.sqlite");
        let junk = dir.file("junk.sqlite");
        std::fs::write(
            &junk,
            b"definitely not a sqlite database file, just some text....",
        )
        .unwrap();
        run(|mut c| async move {
            let ok = c.call(&test_conn(&[("path", ":memory:")])).await.unwrap();
            match ok {
                DbDriverResponse::Ok { message, .. } => assert!(message.starts_with("SQLite 3.")),
                other => panic!("unexpected {other:?}"),
            }
            let resp = c.call(&test_conn(&[("path", &missing)])).await.unwrap();
            assert_eq!(err_code(&resp), codes::CONNECTION_FAILED);
            assert!(
                !std::path::Path::new(&missing).exists(),
                "must not create the file"
            );

            let resp = c
                .call(&test_conn(&[
                    ("path", &nested),
                    ("create_if_missing", "true"),
                ]))
                .await
                .unwrap();
            assert!(matches!(resp, DbDriverResponse::Ok { .. }), "{resp:?}");
            assert!(std::path::Path::new(&nested).exists());

            let resp = c.call(&test_conn(&[("path", &junk)])).await.unwrap();
            assert_eq!(err_code(&resp), codes::CONNECTION_FAILED);

            let resp = c.call(&test_conn(&[])).await.unwrap();
            assert_eq!(err_code(&resp), codes::INVALID_REQUEST);
            let resp = c
                .call(&test_conn(&[
                    ("path", ":memory:"),
                    ("busy_timeout_ms", "soon"),
                ]))
                .await
                .unwrap();
            assert_eq!(err_code(&resp), codes::INVALID_REQUEST);
        })
        .await;
    }

    #[tokio::test]
    async fn memory_databases_are_per_config_and_persist_across_requests() {
        run(|mut c| async move {
            let mem = cfg(&[("path", ":memory:")]);
            let mut other = mem.clone();
            other.id = "another".into();
            let p = page(
                c.call(&exec(&mem, "CREATE TABLE t(x)", false))
                    .await
                    .unwrap(),
            );
            assert!(p.columns.is_empty());
            c.call(&exec(&mem, "INSERT INTO t VALUES (1), (2)", false))
                .await
                .unwrap();
            let p = page(
                c.call(&exec(&mem, "SELECT count(*) FROM t", true))
                    .await
                    .unwrap(),
            );
            assert_eq!(p.rows, vec![vec![atelier_db_proto::DbValue::Int64(2)]]);
            let resp = c
                .call(&exec(&other, "SELECT count(*) FROM t", true))
                .await
                .unwrap();
            assert_eq!(err_code(&resp), codes::QUERY_FAILED);
        })
        .await;
    }

    #[tokio::test]
    async fn other_ops_are_unsupported() {
        run(|mut c| async move {
            let config = cfg(&[("path", ":memory:")]);
            for req in [
                DbDriverRequest::InspectSessions {
                    config: config.clone(),
                },
                DbDriverRequest::KillSession {
                    config: config.clone(),
                    session_id: "1".into(),
                },
                DbDriverRequest::ScanKeys {
                    config: config.clone(),
                    pattern: "*".into(),
                    cursor: 0,
                    count: 10,
                },
                DbDriverRequest::GetKeyDetail {
                    config: config.clone(),
                    key: "k".into(),
                },
                DbDriverRequest::FindDocuments {
                    config: config.clone(),
                    collection: "c".into(),
                    filter_json: "{}".into(),
                    limit: 1,
                },
                DbDriverRequest::AggregatePipeline {
                    config: config.clone(),
                    collection: "c".into(),
                    pipeline_json: "[]".into(),
                },
            ] {
                let resp = c.call(&req).await.unwrap();
                assert_eq!(
                    err_code(&resp),
                    codes::UNSUPPORTED,
                    "{}",
                    drv_common::op_name(&req)
                );
            }
            let caps = c.call(&DbDriverRequest::Capabilities).await.unwrap();
            assert!(matches!(caps, DbDriverResponse::Capabilities(c) if c.driver_id == DRIVER_ID));
        })
        .await;
    }
}
