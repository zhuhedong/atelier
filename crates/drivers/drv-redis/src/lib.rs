//! Redis driver Sidecar (redis-rs, tokio-comp + pure-Rust rustls/ring TLS). Plan §3.9.
//!
//! - **Pure-Rust TLS** (`rustls` + `ring`): supports plain TCP and TLS via `rediss://host[:port]`,
//!   `tls=true` / `ssl=true`, or `sslmode=require|verify-ca|verify-full`, plus optional
//!   `tls_insecure=true` and custom `tls_ca_file` / `sslrootcert` PEM CA files. URLs carrying
//!   `@` userinfo or embedded credentials are always rejected.
//! - Keys are enumerated with SCAN only; the KEYS command is never issued and is hard-blocked
//!   (together with FLUSHALL/FLUSHDB and the other commands in [`command`]) for `ExecuteQuery`.
//! - Ops: `TestConnection`, `ListSchemas`, `ExecuteQuery` (one redis-cli style command line,
//!   plus the `ATELIER.BIGKEYS` pseudo command), `InspectSessions`, `KillSession`, `ScanKeys`,
//!   `GetKeyDetail`. Everything else answers `unsupported`.
//! - Scripts and functions (`EVAL*`, `FCALL*`, `SCRIPT`, `FUNCTION`) are refused on read-only
//!   requests and on prod connections (`env` = `prod` / `production` / `prd`), because the
//!   driver cannot review the commands they run. On prod only the commands listed in
//!   [`command`] are accepted; unknown commands are refused (`blocked_by_policy`).
//! - Credential-bearing CONFIG values are masked in GET results and SET command displays
//!   (see [`value::is_sensitive_config`]).
//!
//! These checks only cover what the driver sends. **For production, also restrict the driver's
//! account with a Redis ACL** (e.g. `ACL SETUSER atelier on >… ~* &* +@all -@admin -@dangerous
//! -@scripting`, or `+@read` for read-only use) so that the server enforces the same limits.

pub mod command;
pub mod connect;
pub mod introspect;
pub mod keys;
pub mod query;
pub mod sessions;
pub mod value;

use atelier_db_proto::{
    ConnectionConfig, DbDriverRequest, DbDriverResponse, DriverCapabilities, EngineFamily,
};
use connect::{Outcome, Pool};
use drv_common::{DbDriver, DriverError, DriverResult, Secrets, codes, elapsed_ms, field};
use redis::aio::MultiplexedConnection;
use std::future::Future;
use std::time::Instant;

pub const DRIVER_ID: &str = "drv-redis";

pub fn capabilities() -> DriverCapabilities {
    DriverCapabilities {
        driver_id: DRIVER_ID.into(),
        display_name: "Redis".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        engine_family: EngineFamily::KeyValue,
        supports_sql: false,
        supports_table_designer: false,
        supports_structure_diff: false,
        supports_transactions: false,
        supports_streaming_cursor: false,
        supports_explain: false,
        supports_foreign_keys: false,
        supports_process_monitor: true,
        supports_kv_browser: true,
        supports_document_view: false,
        supports_local_files: false,
        connection_fields: vec![
            field("host", "主机 (Host)", true, false, None, "127.0.0.1"),
            field("port", "端口 (Port)", true, false, Some("6379"), "6379"),
            field(
                "username",
                "ACL 用户名 (Username, 可空)",
                false,
                false,
                None,
                "",
            ),
            field("password", "密码 (Password)", false, true, None, ""),
            field("db", "数据库编号 (DB index)", false, false, Some("0"), "0"),
            field(
                "tls",
                "启用 TLS (true/false)",
                false,
                false,
                Some("false"),
                "false",
            ),
            field(
                "tls_insecure",
                "跳过证书校验 (tls_insecure)",
                false,
                false,
                Some("false"),
                "false",
            ),
            field(
                "tls_ca_file",
                "CA 根证书路径 (PEM, 可选)",
                false,
                false,
                None,
                "/path/to/ca.pem",
            ),
        ],
    }
}

#[derive(Default)]
pub struct RedisDriver {
    pool: Pool,
}

impl RedisDriver {
    pub fn new() -> Self {
        Self::default()
    }

    /// Runs `f` on a (cached) connection; broken connections are evicted on failure.
    async fn with_conn<T, F, Fut>(
        &mut self,
        cfg: &ConnectionConfig,
        secrets: &Secrets,
        f: F,
    ) -> DriverResult<T>
    where
        F: FnOnce(MultiplexedConnection) -> Fut,
        Fut: Future<Output = Outcome<T>>,
    {
        let (key, conn) = self.pool.get(cfg, secrets).await?;
        let r = f(conn).await;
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
                    .with_conn(&config, secrets, |mut c| async move {
                        introspect::ping(&mut c).await
                    })
                    .await?;
                drv_common::ok(msg, started)
            }
            DbDriverRequest::ListSchemas { config } => {
                let db = u32::try_from(connect::parse_target(&config.params)?.db).unwrap_or(0);
                let (databases, tables) = self
                    .with_conn(&config, secrets, |mut c| async move {
                        introspect::list(&mut c, db).await
                    })
                    .await?;
                DbDriverResponse::Schemas { databases, tables }
            }
            DbDriverRequest::ExecuteQuery {
                config,
                sql,
                limit,
                offset,
                read_only,
            } => {
                let prepared = query::prepare(
                    &sql,
                    read_only || config.read_only,
                    command::is_prod_env(&config.env),
                )?;
                let p = &prepared;
                let (table, affected, note) = self
                    .with_conn(&config, secrets, |mut c| async move {
                        query::run(&mut c, p).await
                    })
                    .await?;
                let executed = match note {
                    Some(n) => format!("{} {n}", prepared.display),
                    None => prepared.display.clone(),
                };
                DbDriverResponse::QueryResult(query::page(
                    table,
                    limit,
                    offset,
                    affected,
                    executed,
                    elapsed_ms(started),
                ))
            }
            DbDriverRequest::InspectSessions { config } => DbDriverResponse::Sessions {
                sessions: self
                    .with_conn(&config, secrets, |mut c| async move {
                        sessions::inspect(&mut c).await
                    })
                    .await?,
            },
            DbDriverRequest::KillSession { config, session_id } => {
                if config.read_only {
                    return Err(DriverError::new(
                        codes::READ_ONLY_VIOLATION,
                        "KillSession is not allowed on a read-only connection",
                    ));
                }
                let id = sessions::parse_client_id(&session_id)?;
                self.with_conn(&config, secrets, |mut c| async move {
                    sessions::kill(&mut c, id).await
                })
                .await?;
                drv_common::ok(format!("killed client {id}"), started)
            }
            DbDriverRequest::ScanKeys {
                config,
                pattern,
                cursor,
                count,
            } => {
                let pattern = &pattern;
                let (next_cursor, keys) = self
                    .with_conn(&config, secrets, |mut c| async move {
                        keys::scan_keys(&mut c, pattern, cursor, count).await
                    })
                    .await?;
                DbDriverResponse::KeysPage { next_cursor, keys }
            }
            DbDriverRequest::GetKeyDetail { config, key } => {
                let key = &key;
                DbDriverResponse::KeyDetail(
                    self.with_conn(&config, secrets, |mut c| async move {
                        keys::key_detail(&mut c, key).await
                    })
                    .await?,
                )
            }
            other => drv_common::unsupported(DRIVER_ID, &other),
        })
    }
}

impl DbDriver for RedisDriver {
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
    use drv_common::testkit;

    fn cfg(extra: &[(&str, &str)]) -> ConnectionConfig {
        // Port 1 on loopback: nothing listens, so any accidental connection fails fast.
        let mut p = vec![
            ("host", "127.0.0.1"),
            ("port", "1"),
            ("password", "hunter2"),
        ];
        p.extend_from_slice(extra);
        testkit::config(DRIVER_ID, &p)
    }

    fn exec(line: &str, read_only: bool) -> DbDriverRequest {
        DbDriverRequest::ExecuteQuery {
            config: cfg(&[]),
            sql: line.into(),
            limit: 0,
            offset: 0,
            read_only,
        }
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

    #[tokio::test]
    async fn policy_is_enforced_before_connecting() {
        let (served, ()) = testkit::with_driver(RedisDriver::new(), |mut c| async move {
            for (line, ro, code) in [
                ("KEYS *", false, codes::BLOCKED_BY_POLICY),
                ("FLUSHALL", false, codes::BLOCKED_BY_POLICY),
                ("flushdb", true, codes::BLOCKED_BY_POLICY),
                ("BLPOP q 0", false, codes::BLOCKED_BY_POLICY),
                ("SET a b", true, codes::READ_ONLY_VIOLATION),
                ("", false, codes::INVALID_REQUEST),
                ("GET a\nGET b", false, codes::INVALID_REQUEST),
                ("GET \"open", true, codes::INVALID_REQUEST),
            ] {
                assert_eq!(
                    error_code(c.call(&exec(line, ro)).await.unwrap()),
                    code,
                    "{line}"
                );
            }
            // config.read_only forces the allow list even when the request says otherwise.
            let mut ro_cfg = cfg(&[]);
            ro_cfg.read_only = true;
            let req = DbDriverRequest::ExecuteQuery {
                config: ro_cfg,
                sql: "DEL k".into(),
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
        let (served, ()) = testkit::with_driver(RedisDriver::new(), |mut c| async move {
            for req in [
                DbDriverRequest::DescribeTable {
                    config: cfg(&[]),
                    table: "t".into(),
                },
                DbDriverRequest::ApplyStagedEdits {
                    config: cfg(&[]),
                    edits: vec![],
                    dry_run: true,
                },
                DbDriverRequest::FindDocuments {
                    config: cfg(&[]),
                    collection: "c".into(),
                    filter_json: "{}".into(),
                    limit: 1,
                },
                DbDriverRequest::AggregatePipeline {
                    config: cfg(&[]),
                    collection: "c".into(),
                    pipeline_json: "[]".into(),
                },
            ] {
                assert_eq!(error_code(c.call(&req).await.unwrap()), codes::UNSUPPORTED);
            }
            let tls = DbDriverRequest::TestConnection {
                config: cfg(&[("tls", "true")]),
            };
            assert_eq!(
                error_code(c.call(&tls).await.unwrap()),
                codes::CONNECTION_FAILED
            );
            let bad_scheme = DbDriverRequest::TestConnection {
                config: cfg(&[("host", "http://127.0.0.1:1")]),
            };
            assert_eq!(
                error_code(c.call(&bad_scheme).await.unwrap()),
                codes::INVALID_REQUEST
            );
            let embedded_creds = DbDriverRequest::TestConnection {
                config: cfg(&[("host", "rediss://user:hunter2@127.0.0.1:6380")]),
            };
            assert_eq!(
                error_code(c.call(&embedded_creds).await.unwrap()),
                codes::INVALID_REQUEST
            );
            let no_host = DbDriverRequest::TestConnection {
                config: testkit::config(DRIVER_ID, &[]),
            };
            assert_eq!(
                error_code(c.call(&no_host).await.unwrap()),
                codes::INVALID_REQUEST
            );
            let refused = DbDriverRequest::TestConnection { config: cfg(&[]) };
            assert_eq!(
                error_code(c.call(&refused).await.unwrap()),
                codes::CONNECTION_FAILED
            );
            let bad_id = DbDriverRequest::KillSession {
                config: cfg(&[]),
                session_id: "1 OR 1".into(),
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
        })
        .await;
        served.unwrap();
    }

    #[test]
    fn capabilities_contract() {
        let caps = capabilities();
        assert_eq!(caps.driver_id, env!("CARGO_PKG_NAME"));
        assert_eq!(caps.version, env!("CARGO_PKG_VERSION"));
        assert_eq!(caps.engine_family, EngineFamily::KeyValue);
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
                false,
            ),
            ("supports_explain", caps.supports_explain, false),
            ("supports_foreign_keys", caps.supports_foreign_keys, false),
            (
                "supports_process_monitor",
                caps.supports_process_monitor,
                true,
            ),
            ("supports_kv_browser", caps.supports_kv_browser, true),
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
                "username",
                "password",
                "db",
                "tls",
                "tls_insecure",
                "tls_ca_file",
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
