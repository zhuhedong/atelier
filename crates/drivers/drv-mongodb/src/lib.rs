//! MongoDB driver Sidecar (official driver 3.x, rustls/ring). Plan §3.10.
//!
//! - The `uri` param must not contain credentials; `username` / `password` / `auth_source` are
//!   separate params and the password only reaches the driver's `Credential`.
//! - Ops: `TestConnection`, `ListSchemas`, `DescribeTable`, `ExecuteQuery` (one JSON command
//!   document), `FindDocuments`, `AggregatePipeline`, `InspectSessions`, `KillSession`.
//!   `ApplyStagedEdits` is `unsupported` in v1 (plan D7).
//! - Hard blocks: `dropDatabase` (and `shutdown`), `$out` / `$merge` at any pipeline depth.
//! - Values are mapped losslessly (see [`value`]); every row carries a `$doc` canonical EJSON
//!   column.

pub mod connect;
pub mod introspect;
pub mod policy;
pub mod query;
pub mod sessions;
pub mod value;

use atelier_db_proto::{
    ConnectionConfig, DbDriverRequest, DbDriverResponse, DriverCapabilities, EngineFamily,
};
use connect::{Outcome, Pool};
use drv_common::{DbDriver, DriverError, DriverResult, Secrets, codes, elapsed_ms, field};
use mongodb::Client;
use std::future::Future;
use std::time::{Duration, Instant};

pub const DRIVER_ID: &str = "drv-mongodb";

pub fn capabilities() -> DriverCapabilities {
    DriverCapabilities {
        driver_id: DRIVER_ID.into(),
        display_name: "MongoDB".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        engine_family: EngineFamily::Document,
        supports_sql: false,
        supports_table_designer: false,
        supports_structure_diff: false,
        supports_transactions: false,
        supports_streaming_cursor: true,
        supports_explain: true,
        supports_foreign_keys: false,
        supports_process_monitor: true,
        supports_kv_browser: false,
        supports_document_view: true,
        supports_local_files: false,
        connection_fields: vec![
            field(
                "uri",
                "连接 URI (不得含凭据)",
                true,
                false,
                Some("mongodb://127.0.0.1:27017"),
                "mongodb://127.0.0.1:27017",
            ),
            field("username", "用户名 (Username)", false, false, None, ""),
            field("password", "密码 (Password)", false, true, None, ""),
            field(
                "auth_source",
                "认证库 (authSource)",
                false,
                false,
                Some("admin"),
                "admin",
            ),
            field(
                "database",
                "默认数据库 (Database)",
                false,
                false,
                None,
                "app",
            ),
        ],
    }
}

#[derive(Default)]
pub struct MongoDbDriver {
    pool: Pool,
}

fn default_db(cfg: &ConnectionConfig) -> Option<String> {
    connect::database_param(&cfg.params)
}

impl MongoDbDriver {
    pub fn new() -> Self {
        Self::default()
    }

    async fn with_client<T, F, Fut>(
        &mut self,
        cfg: &ConnectionConfig,
        secrets: &Secrets,
        f: F,
    ) -> DriverResult<T>
    where
        F: FnOnce(Client) -> Fut,
        Fut: Future<Output = Outcome<T>>,
    {
        let (key, client) = self.pool.get(cfg, secrets).await?;
        let r = f(client).await;
        self.pool.settle(key, r)
    }

    async fn dispatch(
        &mut self,
        req: DbDriverRequest,
        secrets: &Secrets,
    ) -> DriverResult<DbDriverResponse> {
        let started = Instant::now();
        Ok(match req {
            DbDriverRequest::TestConnection { config } => {
                let msg = self
                    .with_client(
                        &config,
                        secrets,
                        |c| async move { introspect::ping(&c).await },
                    )
                    .await?;
                drv_common::ok(msg, started)
            }
            DbDriverRequest::ListSchemas { config } => {
                let db = default_db(&config);
                let db = db.as_deref();
                let (databases, tables) = self
                    .with_client(&config, secrets, |c| async move {
                        introspect::list_schemas(&c, db).await
                    })
                    .await?;
                DbDriverResponse::Schemas { databases, tables }
            }
            DbDriverRequest::DescribeTable { config, table } => {
                let db = default_db(&config);
                let (db, coll) = policy::split_namespace(&table, db.as_deref())?;
                DbDriverResponse::TableDetail(
                    self.with_client(&config, secrets, |c| async move {
                        introspect::describe(&c, db, coll).await
                    })
                    .await?,
                )
            }
            DbDriverRequest::ExecuteQuery {
                config,
                sql,
                limit,
                offset,
                read_only,
            } => {
                let spec = policy::parse_command(
                    &sql,
                    default_db(&config).as_deref(),
                    read_only || config.read_only,
                )?;
                let s = &spec;
                let (docs, more) = self
                    .with_client(&config, secrets, |c| async move {
                        query::execute(&c, s, limit, offset).await
                    })
                    .await?;
                DbDriverResponse::QueryResult(query::result_page(
                    &docs,
                    more,
                    query::render_command(&spec),
                    elapsed_ms(started),
                ))
            }
            DbDriverRequest::FindDocuments {
                config,
                collection,
                filter_json,
                limit,
            } => {
                let db = default_db(&config);
                let (db, coll) = policy::split_namespace(&collection, db.as_deref())?;
                let spec = policy::parse_find(&filter_json)?;
                let s = &spec;
                let (docs, more) = self
                    .with_client(&config, secrets, |c| async move {
                        query::find(&c, db, coll, s, limit).await
                    })
                    .await?;
                DbDriverResponse::QueryResult(query::result_page(
                    &docs,
                    more,
                    query::render_find(db, coll, &spec, drv_common::paging::effective_limit(limit)),
                    elapsed_ms(started),
                ))
            }
            DbDriverRequest::AggregatePipeline {
                config,
                collection,
                pipeline_json,
            } => {
                let db = default_db(&config);
                let (db, coll) = policy::split_namespace(&collection, db.as_deref())?;
                let stages = policy::parse_pipeline(&pipeline_json)?;
                let executed = query::render_aggregate(db, coll, &stages);
                let (docs, more) = self
                    .with_client(&config, secrets, |c| async move {
                        query::aggregate(&c, db, coll, stages).await
                    })
                    .await?;
                DbDriverResponse::QueryResult(query::result_page(
                    &docs,
                    more,
                    executed,
                    elapsed_ms(started),
                ))
            }
            DbDriverRequest::InspectSessions { config } => DbDriverResponse::Sessions {
                sessions: self
                    .with_client(
                        &config,
                        secrets,
                        |c| async move { sessions::inspect(&c).await },
                    )
                    .await?,
            },
            DbDriverRequest::KillSession { config, session_id } => {
                if config.read_only {
                    return Err(DriverError::new(
                        codes::READ_ONLY_VIOLATION,
                        "KillSession is not allowed on a read-only connection",
                    ));
                }
                let opid = sessions::parse_opid(&session_id)?;
                self.with_client(&config, secrets, |c| async move {
                    sessions::kill(&c, opid).await
                })
                .await?;
                drv_common::ok(format!("killOp sent for {}", session_id.trim()), started)
            }
            other => drv_common::unsupported(DRIVER_ID, &other),
        })
    }
}

impl DbDriver for MongoDbDriver {
    fn capabilities(&self) -> DriverCapabilities {
        capabilities()
    }

    async fn handle(&mut self, req: DbDriverRequest, secrets: &Secrets) -> DbDriverResponse {
        self.dispatch(req, secrets).await.unwrap_or_else(Into::into)
    }

    async fn shutdown(&mut self) {
        for client in self.pool.drain() {
            let _ = tokio::time::timeout(Duration::from_secs(2), client.shutdown()).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use drv_common::testkit;

    fn cfg(extra: &[(&str, &str)]) -> ConnectionConfig {
        // Nothing listens on port 1: policy failures must surface before any connection.
        let mut p = vec![
            ("uri", "mongodb://127.0.0.1:1/?serverSelectionTimeoutMS=500"),
            ("username", "app"),
            ("password", "hunter2"),
            ("database", "shop"),
        ];
        p.extend_from_slice(extra);
        testkit::config(DRIVER_ID, &p)
    }

    fn error_code(resp: DbDriverResponse) -> String {
        match resp {
            DbDriverResponse::Error { code, message } => {
                assert!(!message.contains("hunter2"), "credential leaked: {message}");
                code
            }
            other => panic!("expected error, got {other:?}"),
        }
    }

    fn exec(sql: &str, read_only: bool) -> DbDriverRequest {
        DbDriverRequest::ExecuteQuery {
            config: cfg(&[]),
            sql: sql.into(),
            limit: 0,
            offset: 0,
            read_only,
        }
    }

    fn aggregate(pipeline: &str) -> DbDriverRequest {
        DbDriverRequest::AggregatePipeline {
            config: cfg(&[]),
            collection: "orders".into(),
            pipeline_json: pipeline.into(),
        }
    }

    fn find(collection: &str, filter: &str, config: ConnectionConfig) -> DbDriverRequest {
        DbDriverRequest::FindDocuments {
            config,
            collection: collection.into(),
            filter_json: filter.into(),
            limit: 10,
        }
    }

    #[tokio::test]
    async fn policy_is_enforced_before_connecting() {
        let (served, ()) = testkit::with_driver(MongoDbDriver::new(), |mut c| async move {
            let cases = [
                (
                    exec(r#"{"dropDatabase": 1}"#, false),
                    codes::BLOCKED_BY_POLICY,
                ),
                (
                    exec(r#"{"$db": "x", "dropDatabase": 1}"#, false),
                    codes::BLOCKED_BY_POLICY,
                ),
                (
                    exec(
                        r#"{"aggregate": "o", "pipeline": [{"$out": "c"}], "cursor": {}}"#,
                        false,
                    ),
                    codes::BLOCKED_BY_POLICY,
                ),
                (
                    exec(r#"{"insert": "o", "documents": [{}]}"#, true),
                    codes::READ_ONLY_VIOLATION,
                ),
                (exec("not json", false), codes::INVALID_REQUEST),
                (
                    aggregate(r#"[{"$match": {}}, {"$out": "copy"}]"#),
                    codes::BLOCKED_BY_POLICY,
                ),
                (
                    aggregate(r#"[{"$facet": {"a": [{"$merge": "m"}]}}]"#),
                    codes::BLOCKED_BY_POLICY,
                ),
                (aggregate(r#"{"$match": {}}"#), codes::INVALID_REQUEST),
                (
                    find("orders", r#"{"$atelier": {"limit": 1}}"#, cfg(&[])),
                    codes::INVALID_REQUEST,
                ),
                (
                    find(
                        "orders",
                        "{}",
                        testkit::config(DRIVER_ID, &[("uri", "mongodb://127.0.0.1:1")]),
                    ),
                    codes::INVALID_REQUEST,
                ),
            ];
            for (req, code) in cases {
                assert_eq!(
                    error_code(c.call(&req).await.unwrap()),
                    code,
                    "{}",
                    drv_common::op_name(&req)
                );
            }
            let mut ro_cfg = cfg(&[]);
            ro_cfg.read_only = true;
            let req = DbDriverRequest::ExecuteQuery {
                config: ro_cfg,
                sql: r#"{"delete": "o", "deletes": []}"#.into(),
                limit: 0,
                offset: 0,
                read_only: false,
            };
            assert_eq!(
                error_code(c.call(&req).await.unwrap()),
                codes::READ_ONLY_VIOLATION
            );
        })
        .await;
        served.unwrap();
    }

    #[tokio::test]
    async fn unsupported_ops_and_param_errors() {
        let (served, ()) = testkit::with_driver(MongoDbDriver::new(), |mut c| async move {
            for req in [
                DbDriverRequest::ApplyStagedEdits {
                    config: cfg(&[]),
                    edits: vec![],
                    dry_run: true,
                },
                DbDriverRequest::ScanKeys {
                    config: cfg(&[]),
                    pattern: "*".into(),
                    cursor: 0,
                    count: 10,
                },
                DbDriverRequest::GetKeyDetail {
                    config: cfg(&[]),
                    key: "k".into(),
                },
            ] {
                assert_eq!(error_code(c.call(&req).await.unwrap()), codes::UNSUPPORTED);
            }
            let creds_in_uri = DbDriverRequest::TestConnection {
                config: cfg(&[("uri", "mongodb://app:hunter2@127.0.0.1:1")]),
            };
            assert_eq!(
                error_code(c.call(&creds_in_uri).await.unwrap()),
                codes::INVALID_REQUEST
            );
            let pw_only = DbDriverRequest::TestConnection {
                config: testkit::config(DRIVER_ID, &[("password", "hunter2")]),
            };
            assert_eq!(
                error_code(c.call(&pw_only).await.unwrap()),
                codes::INVALID_REQUEST
            );
            let bad_id = DbDriverRequest::KillSession {
                config: cfg(&[]),
                session_id: "1; db.dropDatabase()".into(),
            };
            assert_eq!(
                error_code(c.call(&bad_id).await.unwrap()),
                codes::INVALID_REQUEST
            );
            let mut ro_cfg = cfg(&[]);
            ro_cfg.read_only = true;
            let ro_kill = DbDriverRequest::KillSession {
                config: ro_cfg,
                session_id: "7".into(),
            };
            assert_eq!(
                error_code(c.call(&ro_kill).await.unwrap()),
                codes::READ_ONLY_VIOLATION
            );
            let bad_ns = DbDriverRequest::DescribeTable {
                config: cfg(&[]),
                table: ".orders".into(),
            };
            assert_eq!(
                error_code(c.call(&bad_ns).await.unwrap()),
                codes::INVALID_REQUEST
            );
        })
        .await;
        served.unwrap();
    }

    #[tokio::test]
    async fn unreachable_server_is_connection_failed() {
        let (served, ()) = testkit::with_driver(MongoDbDriver::new(), |mut c| async move {
            let req = DbDriverRequest::TestConnection { config: cfg(&[]) };
            assert_eq!(
                error_code(c.call(&req).await.unwrap()),
                codes::CONNECTION_FAILED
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
        assert_eq!(caps.engine_family, EngineFamily::Document);
        for (name, actual, expected) in [
            ("supports_sql", caps.supports_sql, false),
            (
                "supports_table_designer",
                caps.supports_table_designer,
                false,
            ),
            (
                "supports_structure_diff",
                caps.supports_structure_diff,
                false,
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
            ("supports_document_view", caps.supports_document_view, true),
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
            ["uri", "username", "password", "auth_source", "database"]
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
