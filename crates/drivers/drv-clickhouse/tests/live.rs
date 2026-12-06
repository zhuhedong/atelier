//! Real-server tests (plan §6.2). Ignored by default; run with
//! `ATELIER_TEST_CLICKHOUSE_URL=http://127.0.0.1:8123 ATELIER_TEST_CLICKHOUSE_USER=default \
//!  ATELIER_TEST_CLICKHOUSE_PASSWORD= cargo test -p drv-clickhouse -- --ignored`.
//! Connection values are never printed.

use atelier_db_proto::{
    ConnectionConfig, DbDriverRequest, DbDriverResponse, DbValue, QueryResultPage, StagedRowEdit,
};
use drv_clickhouse::{ClickHouseDriver, DRIVER_ID};
use drv_common::codes;
use drv_common::testkit::{self, DriverClient};

fn live_config() -> Option<ConnectionConfig> {
    let Ok(url) = std::env::var("ATELIER_TEST_CLICKHOUSE_URL") else {
        eprintln!("skipped: ATELIER_TEST_CLICKHOUSE_URL not set");
        return None;
    };
    let user = std::env::var("ATELIER_TEST_CLICKHOUSE_USER").unwrap_or_else(|_| "default".into());
    let password = std::env::var("ATELIER_TEST_CLICKHOUSE_PASSWORD").unwrap_or_default();
    Some(testkit::config(
        DRIVER_ID,
        &[
            ("url", &url),
            ("user", &user),
            ("password", &password),
            ("database", "default"),
        ],
    ))
}

/// Drops the temporary database even when an assertion panics.
struct DropDatabase(String, ConnectionConfig);

impl Drop for DropDatabase {
    fn drop(&mut self) {
        let (db, mut cfg) = (self.0.clone(), self.1.clone());
        let _ = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async {
                let mut pool = drv_clickhouse::http::Pool::default();
                let secrets = drv_common::Secrets::extract(&mut cfg, &[]);
                if let Ok(c) = pool.get(&cfg, &secrets) {
                    let _ = c
                        .query_rows(
                            &format!("DROP DATABASE IF EXISTS {db}"),
                            &Default::default(),
                        )
                        .await;
                }
            });
        })
        .join();
    }
}

async fn exec(
    c: &mut DriverClient,
    cfg: &ConnectionConfig,
    sql: &str,
    limit: usize,
    offset: usize,
    read_only: bool,
) -> DbDriverResponse {
    c.call(&DbDriverRequest::ExecuteQuery {
        config: cfg.clone(),
        sql: sql.into(),
        limit,
        offset,
        read_only,
    })
    .await
    .unwrap()
}

fn page(r: DbDriverResponse) -> QueryResultPage {
    match r {
        DbDriverResponse::QueryResult(p) => p,
        other => panic!("expected rows, got {other:?}"),
    }
}

fn code(r: DbDriverResponse) -> String {
    match r {
        DbDriverResponse::Error { code, .. } => code,
        other => panic!("expected error, got {other:?}"),
    }
}

#[tokio::test]
#[ignore = "needs ATELIER_TEST_CLICKHOUSE_URL"]
async fn live_clickhouse_end_to_end() {
    let Some(cfg) = live_config() else { return };
    let db = format!("atelier_t_{}", uuid::Uuid::new_v4().simple());
    let _cleanup = DropDatabase(db.clone(), cfg.clone());
    let (served, ()) = testkit::with_driver(ClickHouseDriver::new(), |mut c| async move {
        let ok = c.call(&DbDriverRequest::TestConnection { config: cfg.clone() }).await.unwrap();
        assert!(matches!(ok, DbDriverResponse::Ok { ref message, .. } if message.starts_with("ClickHouse")), "{ok:?}");

        for sql in [
            format!("CREATE DATABASE {db}"),
            format!(
                "CREATE TABLE {db}.hits (id UInt64, title Nullable(String), price Decimal(10, 2), \
                 tags Array(LowCardinality(String)), at DateTime64(3), \
                 INDEX idx_title title TYPE bloom_filter GRANULARITY 1) \
                 ENGINE = MergeTree ORDER BY id COMMENT 'test hits'"
            ),
            format!(
                "INSERT INTO {db}.hits SELECT number + 1, concat('t', toString(number + 1)), 10.5, ['a', 'b'], \
                 toDateTime64('2024-03-09 07:05:03.120', 3) FROM numbers(1200)"
            ),
        ] {
            let p = page(exec(&mut c, &cfg, &sql, 0, 0, false).await);
            assert!(p.columns.is_empty());
        }

        let d = c.call(&DbDriverRequest::DescribeTable { config: cfg.clone(), table: format!("{db}.hits") }).await.unwrap();
        let DbDriverResponse::TableDetail(t) = d else { panic!("{d:?}") };
        assert!(t.engine.as_deref().is_some_and(|e| e.starts_with("MergeTree")));
        assert_eq!(t.comment.as_deref(), Some("test hits"));
        assert!(t.columns.iter().find(|c| c.name == "id").unwrap().primary_key);
        assert!(t.columns.iter().find(|c| c.name == "title").unwrap().nullable);
        assert_eq!(t.indexes.len(), 1);

        let s = c.call(&DbDriverRequest::ListSchemas { config: cfg.clone() }).await.unwrap();
        let DbDriverResponse::Schemas { databases, tables } = s else { panic!("{s:?}") };
        assert!(databases.contains(&db));
        assert!(tables.iter().any(|t| t.database == db && t.name == "hits"));

        let sql = format!("SELECT id, price, tags, at FROM {db}.hits ORDER BY id");
        let p = page(exec(&mut c, &cfg, &sql, 500, 1000, true).await);
        assert_eq!((p.rows.len(), p.has_more), (200, false));
        assert_eq!(p.rows[0][0], DbValue::UInt64(1001));
        assert_eq!(p.rows[0][1], DbValue::Decimal("10.50".into()));
        assert_eq!(p.rows[0][2], DbValue::Array(vec![DbValue::Text("a".into()), DbValue::Text("b".into())]));
        assert_eq!(p.rows[0][3], DbValue::Timestamp("2024-03-09T07:05:03.120000".into()));
        let p = page(exec(&mut c, &cfg, &format!("SELECT id FROM {db}.hits ORDER BY id LIMIT 30"), 20, 0, true).await);
        assert_eq!((p.rows.len(), p.has_more), (20, true));
        page(exec(&mut c, &cfg, &format!("EXPLAIN SELECT * FROM {db}.hits"), 0, 0, true).await);

        let r = exec(&mut c, &cfg, &format!("INSERT INTO {db}.hits (id) VALUES (99999)"), 0, 0, true).await;
        assert_eq!(code(r), codes::READ_ONLY_VIOLATION);

        let edit = |old: &str| StagedRowEdit {
            table: format!("{db}.hits"),
            pk_column: "id".into(),
            pk_value: DbValue::UInt64(1),
            column: "title".into(),
            old_value: DbValue::Text(old.into()),
            new_value: DbValue::Text("renamed".into()),
        };
        let r = c.call(&DbDriverRequest::ApplyStagedEdits { config: cfg.clone(), edits: vec![edit("t1")], dry_run: false }).await.unwrap();
        assert!(matches!(r, DbDriverResponse::StagedSqlPreview { applied: true, affected_rows: 1, .. }), "{r:?}");
        let r = c.call(&DbDriverRequest::ApplyStagedEdits { config: cfg.clone(), edits: vec![edit("t1")], dry_run: false }).await.unwrap();
        assert_eq!(code(r), codes::CONFLICT);
        let p = page(exec(&mut c, &cfg, &format!("SELECT title FROM {db}.hits WHERE id = 1"), 0, 0, true).await);
        assert_eq!(p.rows[0][0], DbValue::Text("renamed".into()));

        let r = c.call(&DbDriverRequest::KillSession { config: cfg.clone(), session_id: "no-such-query".into() }).await.unwrap();
        assert_eq!(code(r), codes::NOT_FOUND);

        page(exec(&mut c, &cfg, &format!("DROP DATABASE {db}"), 0, 0, false).await);

        let r = c.call(&DbDriverRequest::InspectSessions { config: cfg.clone() }).await.unwrap();
        assert!(matches!(r, DbDriverResponse::Sessions { .. }), "{r:?}");
    })
    .await;
    served.unwrap();
}

/// Module-level: a running query appears in `system.processes` and `KillSession` cancels it.
#[tokio::test]
#[ignore = "needs ATELIER_TEST_CLICKHOUSE_URL"]
async fn live_clickhouse_sessions_and_kill() {
    let Some(cfg) = live_config() else { return };
    let mut pool = drv_clickhouse::http::Pool::default();
    let mut pool_cfg = cfg.clone();
    let secrets = drv_common::Secrets::extract(&mut pool_cfg, &[]);
    let client = pool.get(&pool_cfg, &secrets).unwrap();
    let qid = format!("atelier-live-{}", uuid::Uuid::new_v4().simple());
    let long_sql = "SELECT count() FROM numbers(1000000000000) WHERE NOT ignore(sipHash64(number))";
    let req = drv_clickhouse::http::Req {
        read_only: true,
        query_id: Some(&qid),
        ..Default::default()
    };
    let long = client.query_rows(long_sql, &req);
    let watcher = async {
        let mut found = None;
        for _ in 0..50 {
            let sessions = drv_clickhouse::sessions::inspect(client).await.unwrap();
            found = sessions.into_iter().find(|s| s.id == qid);
            if found.is_some() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        let s = found.expect("long query visible in system.processes");
        assert_eq!(s.state, "running");
        assert!(s.query_preview.contains("numbers(1000000000000)"));
        let msg = drv_clickhouse::sessions::kill(client, &qid).await.unwrap();
        assert!(msg.contains(&qid));
    };
    let (long_result, ()) = tokio::join!(long, watcher);
    let err = long_result.unwrap_err();
    assert_eq!(err.code, codes::QUERY_FAILED);
    assert!(
        err.message.contains("QUERY_WAS_CANCELLED") || err.message.contains("Code: 394"),
        "{}",
        err.message
    );
    let gone = drv_clickhouse::sessions::kill(client, &qid)
        .await
        .unwrap_err();
    assert_eq!(gone.code, codes::NOT_FOUND);
}
