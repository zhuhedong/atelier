//! Real-server tests (plan §6.2). Ignored by default; run with
//! `ATELIER_TEST_MYSQL_URL=mysql://root:atelier@127.0.0.1:3306/mysql \
//!  cargo test -p drv-mysql -- --ignored`.
//! The URL is parsed into params here and never printed.

use atelier_db_proto::{
    ConnectionConfig, DbDriverRequest, DbDriverResponse, DbValue, QueryResultPage, StagedRowEdit,
};
use drv_common::codes;
use drv_common::testkit::{self, DriverClient};
use drv_mysql::{DRIVER_ID, MySqlDriver};

/// Drops the temporary database even when an assertion panics.
struct DropDatabase(String);

impl Drop for DropDatabase {
    fn drop(&mut self) {
        let db = self.0.clone();
        let _ = std::thread::spawn(move || {
            let Ok(url) = std::env::var("ATELIER_TEST_MYSQL_URL") else {
                return;
            };
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async {
                use mysql_async::prelude::Queryable;
                if let Ok(mut c) =
                    mysql_async::Conn::new(mysql_async::Opts::from_url(&url).unwrap()).await
                {
                    let _ = c
                        .query_drop(format!("DROP DATABASE IF EXISTS `{db}`"))
                        .await;
                    let _ = c.disconnect().await;
                }
            });
        })
        .join();
    }
}

/// Ten-row derived table without CTEs (MySQL 5.7 has no `WITH`).
const DIGITS: &str = "(SELECT 0 d UNION ALL SELECT 1 UNION ALL SELECT 2 UNION ALL SELECT 3 UNION ALL SELECT 4 \
     UNION ALL SELECT 5 UNION ALL SELECT 6 UNION ALL SELECT 7 UNION ALL SELECT 8 UNION ALL SELECT 9)";

fn live_config() -> Option<ConnectionConfig> {
    let Ok(url) = std::env::var("ATELIER_TEST_MYSQL_URL") else {
        eprintln!("skipped: ATELIER_TEST_MYSQL_URL not set");
        return None;
    };
    let opts = mysql_async::Opts::from_url(&url)
        .expect("ATELIER_TEST_MYSQL_URL must be a valid mysql URL");
    let port = opts.tcp_port().to_string();
    Some(testkit::config(
        DRIVER_ID,
        &[
            ("host", opts.ip_or_hostname()),
            ("port", &port),
            ("user", opts.user().unwrap_or("root")),
            ("password", opts.pass().unwrap_or_default()),
            ("database", opts.db_name().unwrap_or("mysql")),
        ],
    ))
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
#[ignore = "needs ATELIER_TEST_MYSQL_URL"]
async fn live_mysql_end_to_end() {
    let Some(cfg) = live_config() else { return };
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let db = format!("atelier_t_{}_{nanos}", std::process::id());
    let _cleanup = DropDatabase(db.clone());
    let (served, ()) = testkit::with_driver(MySqlDriver::new(), |mut c| async move {
        let ok = c.call(&DbDriverRequest::TestConnection { config: cfg.clone() }).await.unwrap();
        assert!(matches!(ok, DbDriverResponse::Ok { .. }), "{ok:?}");

        for sql in [
            format!("CREATE DATABASE `{db}`"),
            format!("CREATE TABLE `{db}`.parent (a INT, b INT, PRIMARY KEY (a, b)) ENGINE=InnoDB"),
            format!(
                "CREATE TABLE `{db}`.items (id BIGINT UNSIGNED PRIMARY KEY, name VARCHAR(40) NOT NULL DEFAULT 'x', \
                 price DECIMAL(10,2), raw VARBINARY(8), meta JSON, born DATETIME(6), pa INT, pb INT, \
                 UNIQUE KEY items_name (name), \
                 CONSTRAINT fk_parent FOREIGN KEY (pa, pb) REFERENCES `{db}`.parent (a, b)) COMMENT 'test items'"
            ),
            format!(
                "INSERT INTO `{db}`.items (id, name, price, raw, meta, born) \
                 SELECT n, CONCAT('n', n), 10.50, X'00FF', JSON_OBJECT('k', 1), '2024-03-09 07:05:03.000120' FROM \
                 (SELECT a.d + b.d * 10 + c.d * 100 + e.d * 1000 + 1 AS n FROM {DIGITS} a, {DIGITS} b, {DIGITS} c, {DIGITS} e) g \
                 WHERE n <= 1200"
            ),
        ] {
            let p = page(exec(&mut c, &cfg, &sql, 0, 0, false).await);
            assert!(p.columns.is_empty());
        }

        let d = c.call(&DbDriverRequest::DescribeTable { config: cfg.clone(), table: format!("{db}.items") }).await.unwrap();
        let DbDriverResponse::TableDetail(t) = d else { panic!("{d:?}") };
        assert_eq!(t.engine.as_deref(), Some("InnoDB"));
        assert_eq!(t.comment.as_deref(), Some("test items"));
        assert!(t.columns.iter().find(|c| c.name == "id").unwrap().primary_key);
        // 8.0.19+ drops integer display widths: `bigint unsigned` vs 5.7 `bigint(20) unsigned`.
        let id_type = &t.columns.iter().find(|c| c.name == "id").unwrap().data_type;
        assert!(id_type.starts_with("bigint") && id_type.ends_with("unsigned"), "{id_type}");
        assert!(t.indexes.iter().any(|i| i.name == "items_name" && i.unique));
        let fks: Vec<_> = t.foreign_keys.iter().map(|f| (f.name.as_str(), f.column.as_str(), f.ref_column.as_str())).collect();
        assert_eq!(fks, [("fk_parent", "pa", "a"), ("fk_parent", "pb", "b")]);

        let s = c.call(&DbDriverRequest::ListSchemas { config: cfg.clone() }).await.unwrap();
        let DbDriverResponse::Schemas { databases, tables } = s else { panic!("{s:?}") };
        assert!(databases.contains(&db));
        assert!(tables.iter().any(|t| t.database == db && t.name == "parent"));

        let sql = format!("SELECT id, price, raw, meta, born FROM `{db}`.items ORDER BY id");
        let p = page(exec(&mut c, &cfg, &sql, 500, 1000, true).await);
        assert_eq!((p.rows.len(), p.has_more), (200, false));
        assert_eq!(p.rows[0][0], DbValue::UInt64(1001));
        assert_eq!(p.rows[0][1], DbValue::Decimal("10.50".into()));
        assert_eq!(p.rows[0][2], DbValue::Bytes(vec![0, 255]));
        assert!(matches!(&p.rows[0][3], DbValue::Json(j) if j.contains("\"k\"")));
        assert_eq!(p.rows[0][4], DbValue::Timestamp("2024-03-09T07:05:03.000120".into()));
        let p = page(exec(&mut c, &cfg, &format!("SELECT id FROM `{db}`.items ORDER BY id LIMIT 30"), 20, 0, true).await);
        assert_eq!((p.rows.len(), p.has_more), (20, true));
        let p = page(exec(&mut c, &cfg, &format!("SHOW COLUMNS FROM `{db}`.items"), 3, 2, true).await);
        assert_eq!((p.rows.len(), p.has_more), (3, true));
        page(exec(&mut c, &cfg, &format!("EXPLAIN SELECT * FROM `{db}`.items"), 0, 0, true).await);

        assert_eq!(code(exec(&mut c, &cfg, &format!("DELETE FROM `{db}`.items WHERE id = 1"), 0, 0, true).await), codes::READ_ONLY_VIOLATION);
        assert_eq!(code(exec(&mut c, &cfg, "SELECT 1; SELECT 2", 0, 0, false).await), codes::INVALID_REQUEST);

        let edit = |old: &str| StagedRowEdit {
            table: format!("{db}.items"),
            pk_column: "id".into(),
            pk_value: DbValue::UInt64(1),
            column: "name".into(),
            old_value: DbValue::Text(old.into()),
            new_value: DbValue::Text("renamed".into()),
        };
        let r = c.call(&DbDriverRequest::ApplyStagedEdits { config: cfg.clone(), edits: vec![edit("n1")], dry_run: true }).await.unwrap();
        assert!(matches!(r, DbDriverResponse::StagedSqlPreview { applied: false, .. }), "{r:?}");
        let r = c.call(&DbDriverRequest::ApplyStagedEdits { config: cfg.clone(), edits: vec![edit("n1")], dry_run: false }).await.unwrap();
        assert!(matches!(r, DbDriverResponse::StagedSqlPreview { applied: true, affected_rows: 1, .. }), "{r:?}");
        let r = c.call(&DbDriverRequest::ApplyStagedEdits { config: cfg.clone(), edits: vec![edit("renamed"), edit("stale")], dry_run: false }).await.unwrap();
        assert_eq!(code(r), codes::CONFLICT);

        let r = c.call(&DbDriverRequest::KillSession { config: cfg.clone(), session_id: "4294967295".into() }).await.unwrap();
        assert_eq!(code(r), codes::NOT_FOUND);

        page(exec(&mut c, &cfg, &format!("DROP DATABASE `{db}`"), 0, 0, false).await);

        // Last: needs the atelier-db-proto fix for `DbDriverResponse::Sessions` encoding.
        let r = c.call(&DbDriverRequest::InspectSessions { config: cfg.clone() }).await.unwrap();
        assert!(matches!(r, DbDriverResponse::Sessions(_)), "{r:?}");
    })
    .await;
    served.unwrap();
}

/// Module-level (bypasses the wire encoding blocked on `DbDriverResponse::Sessions`): a real
/// InnoDB lock wait shows up in `blocked_by`; `cancel:<id>` kills the query, `<id>` the connection.
#[tokio::test]
#[ignore = "needs ATELIER_TEST_MYSQL_URL"]
async fn live_mysql_sessions_and_kill() {
    use mysql_async::prelude::Queryable;
    let Some(cfg) = live_config() else { return };
    let url = std::env::var("ATELIER_TEST_MYSQL_URL").unwrap();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let db = format!("atelier_t_lock_{}_{nanos}", std::process::id());
    let _cleanup = DropDatabase(db.clone());
    let open = || async {
        mysql_async::Conn::new(mysql_async::Opts::from_url(&url).unwrap())
            .await
            .unwrap()
    };
    let mut holder = open().await;
    let mut waiter = open().await;
    holder
        .query_drop(format!("CREATE DATABASE `{db}`"))
        .await
        .unwrap();
    holder
        .query_drop(format!(
            "CREATE TABLE `{db}`.t (id INT PRIMARY KEY, v INT) ENGINE=InnoDB"
        ))
        .await
        .unwrap();
    holder
        .query_drop(format!("INSERT INTO `{db}`.t VALUES (1, 0)"))
        .await
        .unwrap();
    holder.query_drop("START TRANSACTION").await.unwrap();
    holder
        .query_drop(format!("SELECT * FROM `{db}`.t WHERE id = 1 FOR UPDATE"))
        .await
        .unwrap();
    let (holder_id, waiter_id) = (holder.id(), waiter.id());
    let sql = format!("UPDATE `{db}`.t SET v = 1 WHERE id = 1");
    let blocked = tokio::spawn(async move { waiter.query_drop(sql).await });

    let mut pool = drv_mysql::connect::Pool::default();
    let mut found = None;
    for _ in 0..50 {
        let s = pool.get(cfg.clone()).await.unwrap();
        let sessions = drv_mysql::sessions::inspect(s).await.unwrap();
        found = sessions
            .into_iter()
            .find(|p| p.id == waiter_id.to_string() && p.blocked_by.is_some());
        if found.is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let p = found.expect("waiting connection with blocked_by");
    assert_eq!(
        p.blocked_by.as_deref(),
        Some(holder_id.to_string().as_str())
    );
    assert!(p.query_preview.starts_with("UPDATE"), "{}", p.query_preview);
    assert!(p.state.starts_with("Query"), "{}", p.state);

    let s = pool.get(cfg.clone()).await.unwrap();
    drv_mysql::sessions::kill(s, &format!("cancel:{waiter_id}"))
        .await
        .unwrap();
    match blocked.await.unwrap() {
        Err(mysql_async::Error::Server(e)) => assert_eq!(e.code, 1317, "query interrupted: {e}"),
        other => panic!("expected ER_QUERY_INTERRUPTED, got {other:?}"),
    }
    let msg = drv_mysql::sessions::kill(s, &holder_id.to_string())
        .await
        .unwrap();
    assert!(msg.contains(&holder_id.to_string()));
    assert!(
        holder.query_drop("SELECT 1").await.is_err(),
        "holder connection is gone"
    );
    let gone = drv_mysql::sessions::kill(s, "4294967295")
        .await
        .unwrap_err();
    assert_eq!(gone.code, codes::NOT_FOUND);
}

/// `ssl_mode=required/preferred` go through mysql_async's rustls (ring) backend. `preferred` must
/// always connect (encrypted when possible, else plaintext); `required` must either be encrypted or
/// fail with the cipher-suite hint (servers offering only DHE/RSA, e.g. MySQL 5.7 + OpenSSL 1.0.x).
#[tokio::test]
#[ignore = "needs ATELIER_TEST_MYSQL_URL"]
async fn live_mysql_tls_modes() {
    let Some(base) = live_config() else { return };
    let (served, ()) = testkit::with_driver(MySqlDriver::new(), |mut c| async move {
        let cipher = |p: QueryResultPage| match p.rows.first().and_then(|r| r.get(1)) {
            Some(DbValue::Text(s)) => s.clone(),
            other => panic!("{other:?}"),
        };
        let status = "SHOW SESSION STATUS LIKE 'Ssl_cipher'";
        let with_mode = |mode: &str| {
            let mut cfg = base.clone();
            cfg.params.insert("ssl_mode".into(), mode.into());
            cfg
        };

        let required = with_mode("required");
        let tls_ok = match c.call(&DbDriverRequest::TestConnection { config: required.clone() }).await.unwrap() {
            DbDriverResponse::Ok { .. } => {
                assert!(!cipher(page(exec(&mut c, &required, status, 0, 0, true).await)).is_empty());
                true
            }
            DbDriverResponse::Error { code, message } => {
                assert_eq!(code, codes::CONNECTION_FAILED);
                assert!(message.starts_with("TLS handshake failed"), "{message}");
                eprintln!("note: server offers no rustls-compatible cipher suite; required mode refused as expected");
                false
            }
            other => panic!("{other:?}"),
        };

        let preferred = with_mode("preferred");
        let p = page(exec(&mut c, &preferred, status, 0, 0, true).await);
        assert_eq!(!cipher(p).is_empty(), tls_ok, "preferred encrypts exactly when TLS is possible");

        let p = page(exec(&mut c, &base, status, 0, 0, true).await);
        assert_eq!(cipher(p), "", "ssl_mode=disabled stays plaintext");
    })
    .await;
    served.unwrap();
}
