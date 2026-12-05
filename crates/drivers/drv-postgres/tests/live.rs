//! Real-server tests (plan §6.2). Ignored by default; run with
//! `ATELIER_TEST_PG_URL=postgres://postgres:atelier@127.0.0.1:5432/postgres \
//!  cargo test -p drv-postgres -- --ignored`.
//! The URL is parsed into params here and never printed.

use atelier_db_proto::{
    ConnectionConfig, DbDriverRequest, DbDriverResponse, DbValue, QueryResultPage, StagedRowEdit,
};
use drv_common::codes;
use drv_common::testkit::{self, DriverClient};
use drv_postgres::{DRIVER_ID, PostgresDriver};
use std::str::FromStr;
use tokio_postgres::config::Host;

fn live_config() -> Option<ConnectionConfig> {
    let Ok(url) = std::env::var("ATELIER_TEST_PG_URL") else {
        eprintln!("skipped: ATELIER_TEST_PG_URL not set");
        return None;
    };
    let parsed = tokio_postgres::Config::from_str(&url)
        .expect("ATELIER_TEST_PG_URL must be a valid postgres URL");
    let host = match parsed.get_hosts().first() {
        Some(Host::Tcp(h)) => h.clone(),
        _ => "127.0.0.1".into(),
    };
    let port = parsed
        .get_ports()
        .first()
        .copied()
        .unwrap_or(5432)
        .to_string();
    let password = parsed
        .get_password()
        .map(|p| String::from_utf8_lossy(p).into_owned())
        .unwrap_or_default();
    Some(testkit::config(
        DRIVER_ID,
        &[
            ("host", &host),
            ("port", &port),
            ("user", parsed.get_user().unwrap_or("postgres")),
            ("password", &password),
            ("dbname", parsed.get_dbname().unwrap_or("postgres")),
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
#[ignore = "needs ATELIER_TEST_PG_URL"]
async fn live_postgres_end_to_end() {
    let Some(cfg) = live_config() else { return };
    let schema = format!("atelier_t_{}", uuid::Uuid::new_v4().simple());
    let (served, ()) = testkit::with_driver(PostgresDriver::new(), |mut c| async move {
        let ok = c.call(&DbDriverRequest::TestConnection { config: cfg.clone() }).await.unwrap();
        assert!(matches!(ok, DbDriverResponse::Ok { ref message, .. } if message.contains("PostgreSQL")), "{ok:?}");

        for sql in [
            format!("CREATE SCHEMA {schema}"),
            format!("CREATE TABLE {schema}.parent (a int, b int, PRIMARY KEY (a, b))"),
            format!(
                "CREATE TABLE {schema}.items (id bigint PRIMARY KEY, name varchar(40) NOT NULL DEFAULT 'x', \
                 price numeric(10,2), tags text[], meta jsonb, pa int, pb int, \
                 CONSTRAINT fk_parent FOREIGN KEY (pa, pb) REFERENCES {schema}.parent (a, b))"
            ),
            format!("CREATE UNIQUE INDEX items_name_idx ON {schema}.items (name)"),
            format!("COMMENT ON TABLE {schema}.items IS 'test items'"),
            format!(
                "INSERT INTO {schema}.items (id, name, price, tags, meta) \
                 SELECT g, 'n' || g, 10.50, ARRAY['a','b'], '{{\"k\": 1}}' FROM generate_series(1, 1200) g"
            ),
        ] {
            let p = page(exec(&mut c, &cfg, &sql, 0, 0, false).await);
            assert!(p.columns.is_empty());
        }

        let d = c.call(&DbDriverRequest::DescribeTable { config: cfg.clone(), table: format!("{schema}.items") }).await.unwrap();
        let DbDriverResponse::TableDetail(t) = d else { panic!("{d:?}") };
        assert_eq!(t.comment.as_deref(), Some("test items"));
        assert!(t.columns.iter().find(|c| c.name == "id").unwrap().primary_key);
        assert_eq!(t.columns.iter().find(|c| c.name == "name").unwrap().data_type, "character varying(40)");
        assert_eq!(t.indexes.len(), 1);
        assert!(t.indexes[0].unique && t.indexes[0].columns == ["name"]);
        let fks: Vec<_> = t.foreign_keys.iter().map(|f| (f.name.as_str(), f.column.as_str(), f.ref_column.as_str())).collect();
        assert_eq!(fks, [("fk_parent", "pa", "a"), ("fk_parent", "pb", "b")]);

        let s = c.call(&DbDriverRequest::ListSchemas { config: cfg.clone() }).await.unwrap();
        let DbDriverResponse::Schemas { databases, tables } = s else { panic!("{s:?}") };
        assert!(databases.contains(&schema));
        assert!(tables.iter().any(|t| t.database == schema && t.name == "parent"));

        let p = page(exec(&mut c, &cfg, &format!("SELECT id, price, tags, meta FROM {schema}.items ORDER BY id"), 500, 1000, true).await);
        assert_eq!(p.rows.len(), 200);
        assert!(!p.has_more);
        assert_eq!(p.rows[0][0], DbValue::Int64(1001));
        assert_eq!(p.rows[0][1], DbValue::Decimal("10.50".into()));
        assert_eq!(p.rows[0][2], DbValue::Array(vec![DbValue::Text("a".into()), DbValue::Text("b".into())]));
        assert_eq!(p.rows[0][3], DbValue::Json("{\"k\": 1}".into()));
        let p = page(exec(&mut c, &cfg, &format!("SELECT id FROM {schema}.items ORDER BY id LIMIT 30"), 20, 0, true).await);
        assert_eq!((p.rows.len(), p.has_more), (20, true));
        let p = page(exec(&mut c, &cfg, &format!("EXPLAIN (FORMAT JSON) SELECT * FROM {schema}.items"), 0, 0, true).await);
        assert_eq!(p.rows.len(), 1);

        let r = exec(&mut c, &cfg, &format!("DELETE FROM {schema}.items WHERE id = 1"), 0, 0, true).await;
        assert_eq!(code(r), codes::READ_ONLY_VIOLATION);

        let edit = |old: &str| StagedRowEdit {
            table: format!("{schema}.items"),
            pk_column: "id".into(),
            pk_value: DbValue::Int64(1),
            column: "name".into(),
            old_value: DbValue::Text(old.into()),
            new_value: DbValue::Text("renamed".into()),
        };
        let r = c.call(&DbDriverRequest::ApplyStagedEdits { config: cfg.clone(), edits: vec![edit("n1")], dry_run: true }).await.unwrap();
        assert!(matches!(r, DbDriverResponse::StagedSqlPreview { applied: false, .. }), "{r:?}");
        let r = c.call(&DbDriverRequest::ApplyStagedEdits { config: cfg.clone(), edits: vec![edit("n1")], dry_run: false }).await.unwrap();
        assert!(matches!(r, DbDriverResponse::StagedSqlPreview { applied: true, affected_rows: 1, .. }), "{r:?}");
        let r = c.call(&DbDriverRequest::ApplyStagedEdits { config: cfg.clone(), edits: vec![edit("stale")], dry_run: false }).await.unwrap();
        assert_eq!(code(r), codes::CONFLICT);

        let r = c.call(&DbDriverRequest::KillSession { config: cfg.clone(), session_id: "cancel:2147483647".into() }).await.unwrap();
        assert_eq!(code(r), codes::NOT_FOUND);

        page(exec(&mut c, &cfg, &format!("DROP SCHEMA {schema} CASCADE"), 0, 0, false).await);

        // Last: needs the atelier-db-proto fix for `DbDriverResponse::Sessions` encoding.
        let r = c.call(&DbDriverRequest::InspectSessions { config: cfg.clone() }).await.unwrap();
        assert!(matches!(r, DbDriverResponse::Sessions(_)), "{r:?}");
    })
    .await;
    served.unwrap();
}
