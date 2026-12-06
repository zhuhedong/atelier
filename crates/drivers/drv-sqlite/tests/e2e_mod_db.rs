//! End-to-end acceptance for Track A (plan §6.3): `mod-db` (`DbWorkbench` + `DriverHub`) drives
//! the real `drv-sqlite` binary as a child process over `atelier-db-proto` frames.

use atelier_db_proto::{ConnectionConfig, DbValue, QueryResultPage, StagedRowEdit, TableSchema};
use mod_db::ai_sql::{AiSqlError, AiSqlOptions};
use mod_db::connections::{DEMO_CONNECTION_ID, demo_db_path};
use mod_db::devkit::codegen::{CodegenOptions, CodegenTarget, generate_entity};
use mod_db::devkit::export::{ExportFormat, Exporter, copy_as_insert};
use mod_db::devkit::faker::{FakerLocale, FakerSpec, generate_rows};
use mod_db::devkit::mcp::{DbMcpHandler, ERR_NOT_FOUND, ERR_READ_ONLY, McpConfig, serve_mcp_http};
use mod_db::safety::audit::AuditOutcome;
use mod_db::safety::guard::SafetyReason;
use mod_db::schema_diff::data_diff::{DataDiffOptions, diff_table_data, plan_data_sync};
use mod_db::schema_diff::ddl::group_foreign_keys;
use mod_db::schema_diff::structure::{DiffOptions, TableDiff, diff_schemas, plan_structure_sync};
use mod_db::schema_diff::transfer::TransferJob;
use mod_db::{
    DbConnectionEntry, DbError, DbWorkbench, Dialect, DriverHub, DriverHubConfig, DriverInstaller,
    HubError, NoSecrets, Page, RequestOptions, RunOptions, ScriptRun, StatementOutcome,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const BIN: &str = env!("CARGO_BIN_EXE_drv-sqlite");
const DEMO: &str = DEMO_CONNECTION_ID;
const DEMO_TABLES: [(&str, i64); 5] = [
    ("categories", 6),
    ("products", 40),
    ("customers", 50),
    ("orders", 80),
    ("order_items", 127),
];

struct Env {
    dir: PathBuf,
    hub: Arc<DriverHub>,
    wb: Arc<DbWorkbench>,
}

impl Env {
    fn new() -> Self {
        Self::with_hub(|cfg| DriverHub::new(cfg, Arc::new(NoSecrets)))
    }

    fn with_hub(make: impl FnOnce(DriverHubConfig) -> DriverHub) -> Self {
        let dir = std::env::temp_dir().join(format!("atelier-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut cfg = DriverHubConfig::default();
        cfg.overrides.insert("drv-sqlite".into(), BIN.into());
        let hub = Arc::new(make(cfg));
        let wb = Arc::new(DbWorkbench::open(&dir, hub.clone()).unwrap());
        Self { dir, hub, wb }
    }

    fn config(&self, id: &str, env: &str, params: &[(&str, &str)]) -> ConnectionConfig {
        ConnectionConfig {
            id: id.into(),
            name: format!("e2e {id}"),
            driver_id: "drv-sqlite".into(),
            env: env.into(),
            project_id: None,
            params: params
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            ssh_tunnel_host_id: None,
            read_only: false,
            ai_exclude: false,
        }
    }

    fn add_file(&self, id: &str, env: &str) -> ConnectionConfig {
        let path = self.dir.join(format!("{id}.sqlite"));
        let cfg = self.config(
            id,
            env,
            &[
                ("path", path.to_str().unwrap()),
                ("create_if_missing", "true"),
            ],
        );
        self.add(cfg)
    }

    fn add_demo_copy(&self, id: &str, env: &str) -> ConnectionConfig {
        let path = self.dir.join(format!("{id}.sqlite"));
        let cfg = self.config(
            id,
            env,
            &[("path", path.to_str().unwrap()), ("demo_seed", "true")],
        );
        self.add(cfg)
    }

    fn add(&self, cfg: ConnectionConfig) -> ConnectionConfig {
        self.wb
            .upsert_connection(DbConnectionEntry::new(cfg.clone()))
            .unwrap();
        cfg
    }

    fn demo_config(&self) -> ConnectionConfig {
        self.wb.connection(DEMO).unwrap().config
    }

    async fn run(&self, id: &str, sql: &str, confirmed: bool) -> ScriptRun {
        self.wb
            .run_script(
                id,
                sql,
                RunOptions {
                    confirmed,
                    ..Default::default()
                },
            )
            .await
            .unwrap()
    }

    async fn exec(&self, id: &str, sql: &str) -> ScriptRun {
        let run = self.run(id, sql, true).await;
        assert!(
            run.succeeded(),
            "script failed: {sql}\n{:#?}",
            outcomes(&run)
        );
        run
    }

    async fn query(&self, id: &str, sql: &str) -> QueryResultPage {
        self.wb
            .fetch_page(
                id,
                sql,
                Page {
                    limit: 10_000,
                    offset: 0,
                },
            )
            .await
            .unwrap()
    }

    async fn scalar(&self, id: &str, sql: &str) -> DbValue {
        self.query(id, sql).await.rows[0][0].clone()
    }

    async fn tables(&self, id: &str) -> Vec<TableSchema> {
        self.wb.schema(id, true).await.unwrap().tables
    }

    async fn close(self) {
        self.hub.shutdown_all().await;
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn outcomes(run: &ScriptRun) -> Vec<(String, String)> {
    run.runs
        .iter()
        .map(|r| (r.statement.text.clone(), format!("{:?}", r.outcome)))
        .collect()
}

fn names(tables: &[TableSchema]) -> Vec<&str> {
    tables.iter().map(|t| t.name.as_str()).collect()
}

fn table<'a>(tables: &'a [TableSchema], name: &str) -> &'a TableSchema {
    tables
        .iter()
        .find(|t| t.name == name)
        .unwrap_or_else(|| panic!("table {name} missing from {:?}", names(tables)))
}

fn bare(t: &str) -> &str {
    t.rsplit('.').next().unwrap_or(t)
}

fn pk(t: &TableSchema) -> Vec<&str> {
    t.columns
        .iter()
        .filter(|c| c.primary_key)
        .map(|c| c.name.as_str())
        .collect()
}

fn text(v: &DbValue) -> String {
    v.to_display_string()
}

fn driver_code(e: &DbError) -> Option<&str> {
    match e {
        DbError::Hub(HubError::Driver { code, .. }) => Some(code),
        _ => None,
    }
}

const LIBRARY_SCRIPT: &str = r#"
CREATE TABLE authors (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  bio TEXT
);
CREATE TABLE books (
  id INTEGER PRIMARY KEY,
  author_id INTEGER NOT NULL REFERENCES authors(id),
  title TEXT NOT NULL,
  isbn TEXT NOT NULL,
  UNIQUE (id, isbn)
);
CREATE INDEX idx_books_author ON books(author_id);
CREATE TABLE editions (
  book_id INTEGER NOT NULL,
  book_isbn TEXT NOT NULL,
  edition_no INTEGER NOT NULL,
  note TEXT,
  PRIMARY KEY (book_id, edition_no),
  FOREIGN KEY (book_id, book_isbn) REFERENCES books(id, isbn)
);
CREATE TABLE book_events (
  id INTEGER PRIMARY KEY,
  book_id INTEGER NOT NULL REFERENCES books(id),
  msg TEXT NOT NULL
);
CREATE TRIGGER trg_books_event AFTER INSERT ON books
BEGIN
  INSERT INTO book_events (book_id, msg) VALUES (NEW.id, 'created; ok');
  UPDATE authors SET bio = coalesce(bio, '') || 'wrote;' WHERE id = NEW.author_id;
END;
INSERT INTO authors (id, name, bio) VALUES (1, 'semi;colon', NULL), (2, 'Plain', 'bio');
INSERT INTO books (id, author_id, title, isbn) VALUES (1, 1, 'T; with semicolon', '978-1'), (2, 2, 'Second', '978-2');
INSERT INTO editions (book_id, book_isbn, edition_no, note) VALUES (1, '978-1', 1, 'first; edition'), (1, '978-1', 2, NULL);
"#;

async fn create_library(env: &Env, id: &str) -> ScriptRun {
    env.run(id, LIBRARY_SCRIPT, false).await
}

#[tokio::test]
async fn s01_handshake_capabilities_and_pid() {
    let env = Env::new();
    let caps = env.hub.capabilities("drv-sqlite").await.unwrap();
    let expected = drv_sqlite::capabilities();
    assert_eq!(caps.driver_id, "drv-sqlite");
    assert_eq!(caps.version, env!("CARGO_PKG_VERSION"));
    assert_eq!(
        serde_json::to_value(&caps).unwrap(),
        serde_json::to_value(&expected).unwrap()
    );
    assert!(caps.supports_sql && caps.supports_local_files && caps.supports_foreign_keys);
    assert!(!caps.supports_process_monitor && !caps.supports_kv_browser);
    assert!(!caps.supports_document_view);
    let running = env.hub.running().await;
    assert_eq!(running.len(), 1);
    assert_eq!(running[0].driver_id, "drv-sqlite");
    assert!(running[0].pid.is_some_and(|p| p > 0));
    assert_eq!(running[0].path, PathBuf::from(BIN));
    env.close().await;
}

#[tokio::test]
async fn s02_demo_connection_and_schema() {
    let env = Env::new();
    let demo = env.demo_config();
    assert_eq!(
        demo.params["path"],
        demo_db_path(&env.dir).to_string_lossy()
    );
    let (message, _) = env.hub.test_connection(&demo).await.unwrap();
    assert!(!message.is_empty());
    assert!(demo_db_path(&env.dir).is_file());

    let snap = env.wb.schema(DEMO, true).await.unwrap();
    assert!(snap.databases.iter().any(|d| d == "main"));
    for (name, rows) in DEMO_TABLES {
        let t = table(&snap.tables, name);
        assert_eq!(t.database, "main");
        assert_eq!(
            env.scalar(DEMO, &format!("SELECT count(*) FROM {name}"))
                .await,
            DbValue::Int64(rows),
            "{name}"
        );
    }
    let fk_targets = |name: &str| -> Vec<String> {
        group_foreign_keys(table(&snap.tables, name))
            .into_iter()
            .map(|g| bare(&g.ref_table).to_string())
            .collect()
    };
    assert_eq!(fk_targets("products"), ["categories"]);
    assert_eq!(fk_targets("orders"), ["customers"]);
    let mut items = fk_targets("order_items");
    items.sort();
    assert_eq!(items, ["orders", "products"]);
    assert!(
        snap.tables
            .iter()
            .any(|t| t.name == "v_order_summary" && t.engine.as_deref() == Some("view"))
    );
    env.close().await;
}

#[tokio::test]
async fn s03_run_script_with_semicolons() {
    let env = Env::new();
    env.add_file("lib", "dev");
    let run = create_library(&env, "lib").await;
    assert!(run.succeeded(), "{:#?}", outcomes(&run));
    assert_eq!(run.runs.len(), 9, "{:#?}", outcomes(&run));
    assert!(run.runs[5].statement.text.contains("END"));
    let names_now = names(&env.tables("lib").await)
        .into_iter()
        .map(String::from)
        .collect::<Vec<_>>();
    for t in ["authors", "books", "editions", "book_events"] {
        assert!(names_now.iter().any(|n| n == t), "{t} in {names_now:?}");
    }
    let ev = env
        .query("lib", "SELECT msg FROM book_events ORDER BY id")
        .await;
    assert_eq!(ev.rows.len(), 2);
    assert!(ev.rows.iter().all(|r| text(&r[0]) == "created; ok"));
    assert_eq!(
        env.scalar("lib", "SELECT name FROM authors WHERE id = 1")
            .await,
        DbValue::Text("semi;colon".into())
    );
    assert_eq!(
        env.scalar("lib", "SELECT bio FROM authors WHERE id = 1")
            .await,
        DbValue::Text("wrote;".into())
    );
    assert_eq!(
        env.scalar("lib", "SELECT title FROM books WHERE id = 1")
            .await,
        DbValue::Text("T; with semicolon".into())
    );
    env.close().await;
}

#[tokio::test]
async fn s04_introspection() {
    let env = Env::new();
    env.add_file("lib", "dev");
    assert!(create_library(&env, "lib").await.succeeded());

    let editions = env.wb.describe("lib", "editions").await.unwrap();
    assert_eq!(pk(&editions), ["book_id", "edition_no"]);
    let groups = group_foreign_keys(&editions);
    assert_eq!(groups.len(), 1, "{groups:?}");
    assert_eq!(groups[0].columns, ["book_id", "book_isbn"]);
    assert_eq!(bare(&groups[0].ref_table), "books");
    assert_eq!(groups[0].ref_columns, ["id", "isbn"]);

    let books = env.wb.describe("lib", "main.books").await.unwrap();
    assert_eq!(pk(&books), ["id"]);
    let idx = books
        .indexes
        .iter()
        .find(|i| i.name == "idx_books_author")
        .expect("idx_books_author");
    assert_eq!(idx.columns, ["author_id"]);
    assert!(!idx.unique);
    assert!(
        books
            .indexes
            .iter()
            .any(|i| i.unique && i.columns == ["id", "isbn"])
    );
    let fks = group_foreign_keys(&books);
    assert_eq!(fks.len(), 1);
    assert_eq!(
        (fks[0].columns.clone(), fks[0].ref_columns.clone()),
        (vec!["author_id".to_string()], vec!["id".to_string()])
    );

    let items = env.wb.describe(DEMO, "order_items").await.unwrap();
    assert_eq!(pk(&items), ["order_id", "line_no"]);
    let mut groups = group_foreign_keys(&items);
    groups.sort_by(|a, b| a.ref_table.cmp(&b.ref_table));
    assert_eq!(groups.len(), 2);
    assert_eq!(groups[0].columns, ["order_id"]);
    assert_eq!(groups[1].columns, ["product_id", "product_sku"]);
    assert_eq!(groups[1].ref_columns, ["id", "sku"]);
    let orders = env.wb.describe(DEMO, "orders").await.unwrap();
    assert!(
        orders
            .indexes
            .iter()
            .any(|i| i.name == "idx_orders_customer_created"
                && i.columns == ["customer_id", "created_at_ms"])
    );
    env.close().await;
}

#[tokio::test]
async fn s05_paging() {
    let env = Env::new();
    env.add_file("pg", "dev");
    env.exec(
        "pg",
        "CREATE TABLE nums (id INTEGER PRIMARY KEY, v TEXT NOT NULL);
         INSERT INTO nums (id, v)
           WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 1200)
           SELECT x, 'row-' || x FROM c;",
    )
    .await;
    let sql = "SELECT id, v FROM nums ORDER BY id";
    let first = env
        .wb
        .fetch_page(
            "pg",
            sql,
            Page {
                limit: 500,
                offset: 0,
            },
        )
        .await
        .unwrap();
    assert_eq!((first.rows.len(), first.has_more), (500, true));
    let last = env
        .wb
        .fetch_page(
            "pg",
            sql,
            Page {
                limit: 500,
                offset: 1000,
            },
        )
        .await
        .unwrap();
    assert_eq!((last.rows.len(), last.has_more), (200, false));
    assert_eq!(last.rows[0][0], DbValue::Int64(1001));
    assert_eq!(last.rows[199][1], DbValue::Text("row-1200".into()));
    env.close().await;
}

#[tokio::test]
async fn s06_staged_edits() {
    let env = Env::new();
    let name_of = |id: i64| format!("SELECT name FROM customers WHERE id = {id}");
    let old1 = env.scalar(DEMO, &name_of(1)).await;
    let old2 = env.scalar(DEMO, &name_of(2)).await;
    let edit = |id: i64, old: DbValue, new: &str| StagedRowEdit {
        table: "customers".into(),
        pk_column: "id".into(),
        pk_value: DbValue::Int64(id),
        column: "name".into(),
        old_value: old,
        new_value: DbValue::Text(new.into()),
    };

    let preview = env
        .wb
        .preview_staged(DEMO, vec![edit(1, old1.clone(), "Renamed One")])
        .await
        .unwrap();
    assert!(!preview.applied);
    assert_eq!(preview.statements.len(), 1);
    assert!(preview.statements[0].to_uppercase().starts_with("UPDATE"));
    assert!(preview.statements[0].contains("Renamed One"));
    assert_eq!(env.scalar(DEMO, &name_of(1)).await, old1);

    let done = env
        .wb
        .commit_staged(DEMO, vec![edit(1, old1.clone(), "Renamed One")], false)
        .await
        .unwrap();
    assert!(done.applied);
    assert_eq!(done.affected_rows, 1);
    assert_eq!(
        env.scalar(DEMO, &name_of(1)).await,
        DbValue::Text("Renamed One".into())
    );

    let stale = vec![
        edit(2, old2.clone(), "Should Roll Back"),
        edit(1, old1.clone(), "Stale Write"),
    ];
    let err = env.wb.commit_staged(DEMO, stale, false).await.unwrap_err();
    assert_eq!(driver_code(&err), Some("conflict"), "{err:?}");
    assert_eq!(env.scalar(DEMO, &name_of(2)).await, old2);
    assert_eq!(
        env.scalar(DEMO, &name_of(1)).await,
        DbValue::Text("Renamed One".into())
    );
    env.close().await;
}

#[tokio::test]
async fn s07_structure_diff_and_sync() {
    let env = Env::new();
    env.add_file("src", "dev");
    env.add_file("dst", "dev");
    env.exec(
        "src",
        "CREATE TABLE authors (id INTEGER PRIMARY KEY, name TEXT NOT NULL, country TEXT);
         CREATE TABLE books (id INTEGER PRIMARY KEY, author_id INTEGER NOT NULL REFERENCES authors(id), title TEXT NOT NULL);
         CREATE INDEX idx_books_title ON books(title);
         CREATE TABLE reviews (id INTEGER PRIMARY KEY, book_id INTEGER NOT NULL REFERENCES books(id), stars INTEGER NOT NULL);
         CREATE TABLE shelves (id INTEGER PRIMARY KEY, label TEXT NOT NULL);",
    )
    .await;
    env.exec(
        "dst",
        "CREATE TABLE authors (id INTEGER PRIMARY KEY, name TEXT NOT NULL);
         CREATE TABLE books (id INTEGER PRIMARY KEY, author_id INTEGER NOT NULL, title TEXT NOT NULL);
         INSERT INTO authors (id, name) VALUES (1, 'A');
         INSERT INTO books (id, author_id, title) VALUES (1, 1, 'kept');",
    )
    .await;

    let o = DiffOptions::between(Dialect::Sqlite, Dialect::Sqlite);
    let src = env.tables("src").await;
    let dst = env.tables("dst").await;
    let diff = diff_schemas(&src, &dst, &o);
    let mut kinds: Vec<(String, &str)> = diff
        .tables
        .iter()
        .map(|t| {
            let k = match t {
                TableDiff::Create(_) => "create",
                TableDiff::Drop(_) => "drop",
                TableDiff::Alter(_) => "alter",
            };
            (t.table_name().to_string(), k)
        })
        .collect();
    kinds.sort();
    assert_eq!(
        kinds,
        [
            ("authors".to_string(), "alter"),
            ("books".to_string(), "alter"),
            ("reviews".to_string(), "create"),
            ("shelves".to_string(), "create"),
        ]
    );

    let plan = plan_structure_sync(&diff, Dialect::Sqlite);
    let pos = |needle: &str| {
        plan.statements
            .iter()
            .position(|s| s.contains(needle))
            .unwrap_or_else(|| panic!("`{needle}` not in plan {:#?}", plan.statements))
    };
    assert!(pos("ADD COLUMN \"country\"") < pos("CREATE INDEX \"idx_books_title\""));
    assert!(pos("CREATE TABLE \"reviews\"") < pos("CREATE INDEX \"idx_books_title\""));
    assert!(plan.destructive, "adding a FK rebuilds `books`");
    assert!(plan.statements.iter().any(|s| s.starts_with("DROP TABLE")));
    let refused = env.wb.apply_sync_plan("dst", &plan, false).await.unwrap();
    assert!(!refused.succeeded());
    assert!(refused.runs.iter().all(|r| matches!(
        r.outcome,
        StatementOutcome::NeedsConfirmation(_) | StatementOutcome::Skipped
    )));
    assert_eq!(
        diff_schemas(&src, &env.tables("dst").await, &o)
            .tables
            .len(),
        4
    );
    let run = env.wb.apply_sync_plan("dst", &plan, true).await.unwrap();
    assert!(run.succeeded(), "{:#?}", outcomes(&run));

    let dst = env.tables("dst").await;
    let again = diff_schemas(&src, &dst, &o);
    assert!(again.is_empty(), "{:#?}", again.tables);
    assert_eq!(
        env.scalar("dst", "SELECT title FROM books WHERE id = 1")
            .await,
        DbValue::Text("kept".into())
    );
    let books = table(&dst, "books");
    assert_eq!(group_foreign_keys(books).len(), 1);
    env.close().await;
}

#[tokio::test]
async fn s08_data_diff_and_sync() {
    let env = Env::new();
    let src = env.add_file("src", "dev");
    let dst = env.add_file("dst", "dev");
    let ddl = "CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT NOT NULL, qty INTEGER, price NUMERIC(10,2));";
    env.exec(
        "src",
        &format!(
            "{ddl} INSERT INTO t VALUES (1, 'a', 1, 1.5), (2, 'b', 2, 2.25), (3, 'c', NULL, 3), (4, 'd', 4, NULL), (5, 'e''s', 5, 5.5);"
        ),
    )
    .await;
    env.exec(
        "dst",
        &format!(
            "{ddl} INSERT INTO t VALUES (1, 'a', 1, 1.5), (2, 'B!', 2, 2.25), (4, 'd', 4, NULL), (5, 'e''s', 5, 5.5), (6, 'extra', 6, 6);"
        ),
    )
    .await;

    let o = DataDiffOptions::default();
    let diff = diff_table_data(env.wb.hub(), &src, "t", &dst, "t", &o)
        .await
        .unwrap();
    assert_eq!(diff.key_columns, ["id"]);
    assert_eq!(diff.only_in_source.len(), 1);
    assert_eq!(diff.only_in_source[0][0], DbValue::Int64(3));
    assert_eq!(diff.only_in_target, vec![vec![DbValue::Int64(6)]]);
    assert_eq!(diff.changed.len(), 1);
    assert_eq!(diff.changed[0].key, [DbValue::Int64(2)]);
    assert_eq!(diff.changed[0].changes.len(), 1);
    assert_eq!(diff.changed[0].changes[0].0, "name");
    assert_eq!(diff.identical, 3);

    let plan = plan_data_sync(&diff, Dialect::Sqlite, "t", true);
    assert!(plan.destructive);
    let run = env.wb.apply_sync_plan("dst", &plan, true).await.unwrap();
    assert!(run.succeeded(), "{:#?}", outcomes(&run));
    let again = diff_table_data(env.wb.hub(), &src, "t", &dst, "t", &o)
        .await
        .unwrap();
    assert!(again.is_identical(), "{again:#?}");
    assert_eq!(again.identical, 5);
    env.close().await;
}

#[tokio::test]
async fn s09_transfer_lossless() {
    let env = Env::new();
    let src = env.add_file("src", "dev");
    let dst = env.add_file("dst", "dev");
    env.exec(
        "src",
        "CREATE TABLE payloads (id INTEGER PRIMARY KEY, data BLOB, amount TEXT, doc JSON, note TEXT);
         INSERT INTO payloads VALUES
           (1, X'00FF10', '12345678901234567890.123450', '{\"a\": [1, 2, {\"b\": null}]}', NULL),
           (2, X'', '-0.000100', '[]', 'it''s; \\ fine'),
           (3, NULL, NULL, NULL, NULL);
         INSERT INTO payloads (id, data, amount, doc, note)
           WITH RECURSIVE c(x) AS (SELECT 4 UNION ALL SELECT x + 1 FROM c WHERE x < 1200)
           SELECT x, randomblob(16), printf('%d.50', x), json_object('n', x), 'r' || x FROM c;",
    )
    .await;

    let mut job = TransferJob::new(src.clone(), "payloads", dst.clone(), "payloads");
    job.create_target = true;
    job.batch_rows = 250;
    let mut ticks = 0;
    let report = env
        .wb
        .transfer(job, false, Arc::new(AtomicBool::new(false)), |_| ticks += 1)
        .await
        .unwrap();
    assert!(report.created_table);
    assert_eq!(report.progress.rows_read, 1200);
    assert_eq!(report.progress.rows_written, 1200);
    assert!(report.progress.batches >= 5);
    assert!(ticks >= 1);

    let sql = "SELECT id, data, amount, doc, note FROM payloads ORDER BY id";
    let a = env.query("src", sql).await;
    let b = env.query("dst", sql).await;
    assert_eq!(a.rows.len(), 1200);
    assert_eq!(a.rows, b.rows);
    assert_eq!(a.rows[0][1], DbValue::Bytes(vec![0, 255, 16]));
    assert_eq!(
        a.rows[0][2],
        DbValue::Text("12345678901234567890.123450".into())
    );
    assert_eq!(
        a.rows[0][3],
        DbValue::Json(r#"{"a":[1,2,{"b":null}]}"#.into())
    );
    assert_eq!(a.rows[0][4], DbValue::Null);
    assert_eq!(a.rows[1][1], DbValue::Bytes(vec![]));
    assert_eq!(a.rows[1][4], DbValue::Text("it's; \\ fine".into()));
    assert!(a.rows[2][1..].iter().all(|v| *v == DbValue::Null));
    env.close().await;
}

#[tokio::test]
async fn s10_codegen() {
    let env = Env::new();
    let products = env.wb.describe(DEMO, "products").await.unwrap();
    let o = CodegenOptions::default();
    for (target, needle) in [
        (CodegenTarget::RustSerde, "pub struct Product"),
        (CodegenTarget::GoGorm, "gorm:\"column:id;primaryKey"),
        (CodegenTarget::JavaJpa, "@Entity"),
        (CodegenTarget::TypeScript, "export interface Product"),
        (CodegenTarget::PythonPydantic, "class Product(BaseModel)"),
    ] {
        let code = generate_entity(&products, Dialect::Sqlite, target, &o);
        assert!(
            code.contains(needle),
            "{target:?} lacks `{needle}`:\n{code}"
        );
    }
    let sqlx = generate_entity(&products, Dialect::Sqlite, CodegenTarget::RustSqlx, &o);
    assert!(sqlx.contains("pub struct Product"));
    env.close().await;
}

#[tokio::test]
async fn s11_faker_rows_respect_foreign_keys() {
    let env = Env::new();
    let orders = env.wb.describe(DEMO, "orders").await.unwrap();
    let ids: Vec<DbValue> = env
        .query(DEMO, "SELECT id FROM customers ORDER BY id")
        .await
        .rows
        .into_iter()
        .map(|mut r| r.remove(0))
        .collect();
    assert_eq!(ids.len(), 50);
    let spec = FakerSpec {
        table: &orders,
        rows: 50,
        seed: 20_261_206,
        locale: FakerLocale::EnUs,
        fk_pools: BTreeMap::from([("customer_id".to_string(), ids.clone())]),
        skip_auto_pk: true,
    };
    let (cols, rows) = generate_rows(&spec, Dialect::Sqlite);
    assert_eq!(
        generate_rows(&spec, Dialect::Sqlite),
        (cols.clone(), rows.clone())
    );
    assert_eq!(rows.len(), 50);
    assert!(!cols.iter().any(|c| c == "id"), "{cols:?}");
    let fk = cols.iter().position(|c| c == "customer_id").unwrap();
    assert!(rows.iter().all(|r| ids.contains(&r[fk])));

    env.exec(
        DEMO,
        &copy_as_insert(Dialect::Sqlite, "orders", &cols, &rows),
    )
    .await;
    assert_eq!(
        env.scalar(DEMO, "SELECT count(*) FROM orders").await,
        DbValue::Int64(130)
    );
    let check = env.run(DEMO, "PRAGMA foreign_key_check", false).await;
    match &check.runs[0].outcome {
        StatementOutcome::Rows(p) => assert!(p.rows.is_empty(), "{:?}", p.rows),
        other => panic!("{other:?}"),
    }
    env.close().await;
}

#[tokio::test]
async fn s12_export_formats_and_reimport() {
    let env = Env::new();
    let page = env
        .query(
            DEMO,
            "SELECT id, name, description FROM categories ORDER BY id",
        )
        .await;
    assert_eq!(page.rows.len(), 6);
    let export = |format: ExportFormat| -> String {
        let mut ex = Exporter::new(format, &page.columns, Vec::new(), None).unwrap();
        ex.write_rows(&page.rows).unwrap();
        assert_eq!(ex.rows_written(), 6);
        String::from_utf8(ex.finish().unwrap()).unwrap()
    };

    let csv = export(ExportFormat::Csv);
    let lines: Vec<&str> = csv.lines().collect();
    assert_eq!(lines.len(), 7, "{csv}");
    assert_eq!(lines[0], "id,name,description");
    assert!(lines[1].starts_with("1,Electronics,"));

    let parsed: Value = serde_json::from_str(&export(ExportFormat::Json)).unwrap();
    let arr = parsed.as_array().expect("JSON export is an array");
    assert_eq!(arr.len(), 6);
    assert_eq!(arr[0]["name"], "Electronics");

    let jsonl = export(ExportFormat::Jsonl);
    let objs: Vec<Value> = jsonl
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(objs.len(), 6);
    assert_eq!(objs[5]["id"], arr[5]["id"]);

    let md = export(ExportFormat::Markdown);
    let md_lines: Vec<&str> = md.lines().collect();
    assert!(md_lines[0].contains("id") && md_lines[0].contains("description"));
    assert!(md_lines[1].contains("---"));
    assert_eq!(md_lines.len(), 8);

    let sql = export(ExportFormat::SqlInsert {
        dialect: Dialect::Sqlite,
        table: "categories_copy".into(),
        batch_rows: 4,
    });
    assert!(sql.contains("INSERT INTO"));
    env.exec(
        DEMO,
        "CREATE TABLE categories_copy (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, description TEXT)",
    )
    .await;
    env.exec(DEMO, &sql).await;
    let copy = env
        .query(
            DEMO,
            "SELECT id, name, description FROM categories_copy ORDER BY id",
        )
        .await;
    assert_eq!(copy.rows, page.rows);
    env.close().await;
}

#[tokio::test]
async fn s13_ai_context_masking_and_exclusion() {
    let env = Env::new();
    let ctx = env
        .wb
        .ai_sql_context(
            DEMO,
            "top customers by order total",
            &["customers".to_string()],
            &AiSqlOptions::default(),
        )
        .await
        .unwrap();
    assert!((3..=15).contains(&ctx.ddl.len()), "{}", ctx.ddl.len());
    assert!(
        ctx.ddl
            .iter()
            .any(|(t, ddl)| t == "customers" && ddl.contains("CREATE TABLE"))
    );
    let sample = ctx
        .samples
        .iter()
        .find(|s| s.table == "customers")
        .expect("customers sample");
    assert!((1..=5).contains(&sample.rows.len()));
    for col in ["email", "phone", "password_hash", "id_card"] {
        let i = sample.columns.iter().position(|c| c == col).unwrap();
        assert!(sample.masked_columns.iter().any(|c| c == col), "{col}");
        assert!(
            sample.rows.iter().all(|r| r[i] == "***"),
            "{col}: {:?}",
            sample.rows
        );
    }
    let raw_email = text(
        &env.scalar(DEMO, "SELECT email FROM customers WHERE id = 1")
            .await,
    );
    assert!(!format!("{:?}", ctx.samples).contains(&raw_email));

    let mut secret = env.config(
        "private",
        "dev",
        &[
            ("path", env.dir.join("private.sqlite").to_str().unwrap()),
            ("demo_seed", "true"),
        ],
    );
    secret.ai_exclude = true;
    env.add(secret);
    let before = env.wb.hub().total_requests();
    let err = env
        .wb
        .ai_sql_context("private", "customers", &[], &AiSqlOptions::default())
        .await
        .unwrap_err();
    assert!(
        matches!(err, AiSqlError::ExcludedByPrivacy { ref connection_id } if connection_id == "private"),
        "{err:?}"
    );
    assert_eq!(env.wb.hub().total_requests(), before);
    assert!(!env.dir.join("private.sqlite").exists());
    env.close().await;
}

#[tokio::test]
async fn s14_prod_guard_rails_and_audit() {
    let env = Env::new();
    let prod = env.add_demo_copy("prod", "prod");
    env.hub.test_connection(&prod).await.unwrap();

    for sql in ["DELETE FROM customers", "DROP TABLE customers"] {
        let run = env.run("prod", sql, true).await;
        assert!(
            matches!(run.runs[0].outcome, StatementOutcome::Blocked(_)),
            "{sql}: {:?}",
            run.runs[0].outcome
        );
    }
    let upd = "UPDATE customers SET name = 'Prod Fix' WHERE id = 1";
    let run = env.run("prod", upd, false).await;
    assert!(
        matches!(run.runs[0].outcome, StatementOutcome::NeedsConfirmation(ref r) if r.contains(&SafetyReason::ProdWrite)),
        "{:?}",
        run.runs[0].outcome
    );
    assert_ne!(
        env.scalar("prod", "SELECT name FROM customers WHERE id = 1")
            .await,
        DbValue::Text("Prod Fix".into())
    );
    let run = env.run("prod", upd, true).await;
    assert!(
        matches!(
            run.runs[0].outcome,
            StatementOutcome::Affected { rows: 1, .. }
        ),
        "{:?}",
        run.runs[0].outcome
    );
    assert_eq!(
        env.scalar("prod", "SELECT name FROM customers WHERE id = 1")
            .await,
        DbValue::Text("Prod Fix".into())
    );

    env.wb.set_read_only_lock("prod", true);
    let ins = "INSERT INTO categories (id, name) VALUES (99, 'locked')";
    let run = env.run("prod", ins, true).await;
    assert!(
        matches!(run.runs[0].outcome, StatementOutcome::Blocked(ref r) if r.contains(&SafetyReason::ReadOnlyLocked)),
        "{:?}",
        run.runs[0].outcome
    );
    env.wb.set_read_only_lock("prod", false);

    let err = env
        .hub
        .execute(
            &prod,
            "DELETE FROM customers WHERE id = 1",
            Page::default(),
            true,
            RequestOptions::default(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, HubError::Driver { ref code, .. } if code == "read_only_violation"),
        "{err:?}"
    );
    assert_eq!(
        env.scalar("prod", "SELECT count(*) FROM customers WHERE id = 1")
            .await,
        DbValue::Int64(1)
    );

    let leak = "SELECT 'password=hunter2-leak' AS note";
    assert!(env.run("prod", leak, true).await.succeeded());

    let audit = env.wb.audit().search("", Some("prod"), 1000).unwrap();
    let find = |stmt: &str, status: fn(&AuditOutcome) -> bool| {
        audit
            .iter()
            .any(|e| e.statement == stmt && status(&e.outcome))
    };
    assert!(find("DELETE FROM customers", |o| matches!(
        o,
        AuditOutcome::Blocked { .. }
    )));
    assert!(find("DROP TABLE customers", |o| matches!(
        o,
        AuditOutcome::Blocked { .. }
    )));
    assert!(find(upd, |o| matches!(
        o,
        AuditOutcome::NeedsConfirmation { .. }
    )));
    assert!(find(upd, |o| matches!(
        o,
        AuditOutcome::Ok {
            affected_rows: 1,
            ..
        }
    )));
    assert!(find(ins, |o| matches!(o, AuditOutcome::Blocked { .. })));
    assert!(
        audit
            .iter()
            .all(|e| e.env == "prod" && e.driver_id == "drv-sqlite")
    );

    let mut jsonl = String::new();
    for f in std::fs::read_dir(env.wb.audit().dir()).unwrap() {
        jsonl.push_str(&std::fs::read_to_string(f.unwrap().path()).unwrap());
    }
    assert!(jsonl.contains("DROP TABLE customers"));
    assert!(
        !jsonl.contains("hunter2"),
        "credential literal leaked into audit"
    );
    env.close().await;
}

async fn http(addr: std::net::SocketAddr, body: &Value, token: Option<&str>) -> (u16, Value) {
    let body = body.to_string();
    let auth = token
        .map(|t| format!("Authorization: Bearer {t}\r\n"))
        .unwrap_or_default();
    let req = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n{auth}Content-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    let status = out.split_whitespace().nth(1).unwrap().parse().unwrap();
    let json = out
        .split_once("\r\n\r\n")
        .map(|(_, b)| b)
        .filter(|b| !b.is_empty())
        .map(|b| serde_json::from_str(b).unwrap())
        .unwrap_or(Value::Null);
    (status, json)
}

fn tool_call(id: u64, name: &str, args: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "method": "tools/call", "params": { "name": name, "arguments": args } })
}

#[tokio::test]
async fn mcp_metadata_does_not_create_missing_sqlite_file() {
    let env = Env::new();
    let path = env.dir.join("missing.sqlite");
    let config = env.config(
        "missing",
        "dev",
        &[
            ("path", path.to_str().unwrap()),
            ("create_if_missing", "true"),
        ],
    );
    let mut entry = DbConnectionEntry::new(config);
    entry.mcp_enabled = true;
    env.wb.upsert_connection(entry).unwrap();
    let handler =
        DbMcpHandler::new(env.wb.clone(), McpConfig::new("readonly-metadata-test")).unwrap();
    for tool in ["list_tables", "describe_table"] {
        let request = tool_call(
            1,
            tool,
            json!({"connection_id": "missing", "table": "missing"}),
        );
        let reply = handler.handle_jsonrpc(&request).await.unwrap();
        assert!(
            reply["error"].is_object()
                || reply["result"]["structuredContent"]["tables"]
                    .as_array()
                    .is_some_and(Vec::is_empty)
        );
        assert!(!path.exists(), "{tool} created a database");
    }
    env.close().await;
}

#[tokio::test]
async fn s15_readonly_mcp() {
    let env = Env::new();
    let mut hidden = env.config(
        "hidden",
        "dev",
        &[
            ("path", env.dir.join("hidden.sqlite").to_str().unwrap()),
            ("demo_seed", "true"),
        ],
    );
    hidden.ai_exclude = true;
    env.add(hidden);

    env.add_file("disabled", "dev");
    let mut demo = env.wb.connection(DEMO).unwrap();
    env.hub.test_connection(&demo.config).await.unwrap();
    demo.mcp_enabled = true;
    env.wb.upsert_connection(demo).unwrap();
    let mut excluded = env.wb.connection("hidden").unwrap();
    excluded.mcp_enabled = true;
    env.wb.upsert_connection(excluded).unwrap();

    let token = "e2e-token-0123456789abcdef0123456789";
    let mut cfg = McpConfig::new(token);
    cfg.max_rows = 5;
    let handler = Arc::new(DbMcpHandler::new(env.wb.clone(), cfg).unwrap());
    let (tx, rx) = tokio::sync::watch::channel(false);
    let addr = serve_mcp_http(handler, rx).await.unwrap();
    assert!(addr.ip().is_loopback());

    let list = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" });
    assert_eq!(http(addr, &list, None).await.0, 401);
    assert_eq!(
        http(addr, &list, Some("wrong-token-wrong-token-wrong"))
            .await
            .0,
        401
    );
    let (status, v) = http(addr, &list, Some(token)).await;
    assert_eq!(status, 200);
    let tools: Vec<&str> = v["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        tools,
        [
            "list_connections",
            "list_tables",
            "describe_table",
            "run_readonly_query"
        ]
    );

    let (_, v) = http(
        addr,
        &tool_call(2, "list_connections", json!({})),
        Some(token),
    )
    .await;
    let conns = v["result"]["structuredContent"]["connections"]
        .as_array()
        .unwrap();
    assert!(conns.iter().any(|c| c["id"] == DEMO));
    assert!(
        !conns
            .iter()
            .any(|c| c["id"] == "hidden" || c["id"] == "disabled")
    );
    for id in ["disabled", "absent"] {
        let (_, denied) = http(
            addr,
            &tool_call(2, "list_tables", json!({"connection_id":id})),
            Some(token),
        )
        .await;
        assert_eq!(denied["error"]["code"], ERR_NOT_FOUND);
    }

    let q = json!({ "connection_id": DEMO, "sql": "SELECT id, name, email, phone, password_hash FROM customers ORDER BY id", "limit": 100 });
    let (status, v) = http(addr, &tool_call(3, "run_readonly_query", q), Some(token)).await;
    assert_eq!(status, 200);
    let res = &v["result"]["structuredContent"];
    assert_eq!(res["row_count"], 5, "{v}");
    assert_eq!(res["has_more"], true);
    let rows = res["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 5);
    for r in rows {
        assert_eq!(r[2], "***");
        assert_eq!(r[3], "***");
        assert_eq!(r[4], "***");
        assert!(r[1].as_str().is_some_and(|n| n != "***"));
    }

    let del = json!({ "connection_id": DEMO, "sql": "DELETE FROM customers WHERE id = 1" });
    let (_, v) = http(addr, &tool_call(4, "run_readonly_query", del), Some(token)).await;
    assert_eq!(v["error"]["code"], ERR_READ_ONLY, "{v}");
    assert_eq!(
        env.scalar(DEMO, "SELECT count(*) FROM customers").await,
        DbValue::Int64(50)
    );

    let before = env.hub.total_requests();
    let ex = json!({ "connection_id": "hidden", "sql": "SELECT 1" });
    let (_, v) = http(addr, &tool_call(5, "run_readonly_query", ex), Some(token)).await;
    assert_eq!(v["error"]["code"], ERR_NOT_FOUND, "{v}");
    let (_, v) = http(
        addr,
        &tool_call(6, "list_tables", json!({ "connection_id": "hidden" })),
        Some(token),
    )
    .await;
    assert_eq!(v["error"]["code"], ERR_NOT_FOUND, "{v}");
    assert_eq!(env.hub.total_requests(), before);

    let mut open = McpConfig::new(token);
    open.bind = "0.0.0.0:0".parse().unwrap();
    assert!(DbMcpHandler::new(env.wb.clone(), open).is_err());

    tx.send(true).unwrap();
    env.close().await;
}

#[cfg(unix)]
fn process_alive(pid: u32) -> bool {
    std::process::Command::new("kill")
        .args(["-0", &pid.to_string()])
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

#[tokio::test]
async fn s16_cancel_respawn_and_shutdown() {
    let env = Env::new();
    env.hub.test_connection(&env.demo_config()).await.unwrap();
    let pid1 = env.hub.running().await[0].pid.unwrap();

    let wb = env.wb.clone();
    let runaway = tokio::spawn(async move {
        wb.fetch_page(
            DEMO,
            "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c) SELECT count(*) FROM c",
            Page::default(),
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!runaway.is_finished(), "query should still be running");
    let started = Instant::now();
    assert!(env.hub.cancel("drv-sqlite").await);
    let res = tokio::time::timeout(Duration::from_secs(2), runaway)
        .await
        .expect("cancel returns within 2 s")
        .unwrap();
    assert!(started.elapsed() < Duration::from_secs(2));
    assert!(
        matches!(res, Err(DbError::Hub(HubError::Cancelled { .. }))),
        "{res:?}"
    );

    assert_eq!(
        env.scalar(DEMO, "SELECT count(*) FROM categories").await,
        DbValue::Int64(6)
    );
    let running = env.hub.running().await;
    assert_eq!(running.len(), 1);
    let pid2 = running[0].pid.unwrap();
    assert_ne!(pid1, pid2);

    env.hub.shutdown_all().await;
    assert!(env.hub.running().await.is_empty());
    #[cfg(unix)]
    {
        assert!(!process_alive(pid1), "cancelled driver {pid1} still alive");
        assert!(!process_alive(pid2), "driver {pid2} survived shutdown_all");
    }
    env.close().await;
}

struct FakeInstaller {
    calls: AtomicUsize,
    path: PathBuf,
}

impl DriverInstaller for FakeInstaller {
    fn installed_path(&self, _driver_id: &str) -> Option<PathBuf> {
        None
    }

    fn install(
        &self,
        _driver_id: &str,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<PathBuf>> + Send + 'static>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let path = self.path.clone();
        Box::pin(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            Ok(path)
        })
    }
}

#[tokio::test]
async fn s17_missing_driver_and_hot_install() {
    let plain = Env::new();
    let err = plain.hub.locate("drv-nonexistent").unwrap_err();
    assert!(
        matches!(err, HubError::DriverMissing { ref driver_id } if driver_id == "drv-nonexistent"),
        "{err:?}"
    );
    assert!(matches!(
        plain.hub.ensure_installed("drv-nonexistent").await,
        Err(HubError::DriverMissing { .. })
    ));
    plain.close().await;

    let installer = Arc::new(FakeInstaller {
        calls: AtomicUsize::new(0),
        path: PathBuf::from(BIN),
    });
    let inst = installer.clone();
    let env = Env::with_hub(move |mut cfg| {
        cfg.include_exe_dir = false;
        DriverHub::new(cfg, Arc::new(NoSecrets)).with_installer(inst)
    });
    assert!(matches!(
        env.hub.locate("drv-nonexistent"),
        Err(HubError::DriverMissing { .. })
    ));
    let (a, b) = tokio::join!(
        env.hub.ensure_installed("drv-nonexistent"),
        env.hub.ensure_installed("drv-nonexistent")
    );
    assert_eq!(a.unwrap(), Path::new(BIN));
    assert_eq!(b.unwrap(), Path::new(BIN));
    assert_eq!(
        env.hub.ensure_installed("drv-nonexistent").await.unwrap(),
        Path::new(BIN)
    );
    assert_eq!(installer.calls.load(Ordering::SeqCst), 1);
    assert_eq!(env.hub.locate("drv-nonexistent").unwrap(), Path::new(BIN));
    let err = env.hub.capabilities("drv-nonexistent").await.unwrap_err();
    assert!(matches!(err, HubError::Handshake { .. }), "{err:?}");
    assert!(env.hub.running().await.is_empty());
    env.close().await;
}

#[test]
fn s18_error_codes_match_drv_common() {
    assert_eq!(mod_db::driver_hub::codes::ALL, drv_common::codes::ALL);
    let mut sorted = drv_common::codes::ALL.to_vec();
    sorted.sort();
    sorted.dedup();
    assert_eq!(sorted.len(), drv_common::codes::ALL.len());
}

#[tokio::test]
async fn s19_read_only_requests_never_create_or_seed_the_demo() {
    let env = Env::new();
    let demo_file = demo_db_path(&env.dir);
    assert!(!demo_file.exists());
    let first = env
        .wb
        .fetch_page(DEMO, "SELECT count(*) FROM customers", Page::default())
        .await
        .unwrap();
    assert_eq!(first.rows[0][0], DbValue::Int64(50), "lazily initialised");
    assert!(demo_file.is_file());

    let missing = env.dir.join("never").join("ro_demo.sqlite");
    let mut ro = env.config(
        "ro_demo",
        "dev",
        &[("path", missing.to_str().unwrap()), ("demo_seed", "true")],
    );
    ro.read_only = true;
    env.add(ro.clone());
    let err = env
        .wb
        .fetch_page("ro_demo", "SELECT 1", Page::default())
        .await
        .unwrap_err();
    assert_eq!(driver_code(&err), Some("connection_failed"), "{err:?}");
    assert!(env.hub.test_connection(&ro).await.is_err());
    assert!(!missing.exists() && !missing.parent().unwrap().exists());
    env.close().await;
}

async fn rebuild_plan(env: &Env) -> mod_db::schema_diff::structure::SyncPlan {
    let o = DiffOptions::between(Dialect::Sqlite, Dialect::Sqlite);
    let diff = diff_schemas(&env.tables("src").await, &env.tables("dst").await, &o);
    let plan = plan_structure_sync(&diff, Dialect::Sqlite);
    assert!(!plan.rebuilt_tables.is_empty(), "{plan:?}");
    plan
}

async fn foreign_keys_on(env: &Env) -> DbValue {
    env.scalar("dst", "PRAGMA foreign_keys").await
}

async fn leftover_tmp_tables(env: &Env) -> usize {
    env.query(
        "dst",
        "SELECT name FROM sqlite_master WHERE substr(name, 1, 13) = '_atelier_new_'",
    )
    .await
    .rows
    .len()
}

#[tokio::test]
async fn s20_sqlite_rebuild_copy_failure_rolls_back_and_restores_fks() {
    let env = Env::new();
    env.add_file("src", "dev");
    env.add_file("dst", "dev");
    env.exec(
        "src",
        "CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT NOT NULL)",
    )
    .await;
    env.exec(
        "dst",
        "CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT); INSERT INTO t VALUES (1, NULL)",
    )
    .await;
    let run = env
        .wb
        .apply_sync_plan("dst", &rebuild_plan(&env).await, true)
        .await
        .unwrap();
    assert!(!run.succeeded());
    assert!(
        run.runs
            .iter()
            .any(|r| matches!(r.outcome, StatementOutcome::Failed { .. })),
        "{:#?}",
        outcomes(&run)
    );
    assert_eq!(foreign_keys_on(&env).await, DbValue::Int64(1));
    assert_eq!(leftover_tmp_tables(&env).await, 0);
    assert_eq!(
        env.scalar("dst", "SELECT count(*) FROM t WHERE v IS NULL")
            .await,
        DbValue::Int64(1)
    );
    env.close().await;
}

#[tokio::test]
async fn s21_sqlite_rebuild_fk_violation_rolls_back() {
    let env = Env::new();
    env.add_file("src", "dev");
    env.add_file("dst", "dev");
    env.exec(
        "src",
        "CREATE TABLE parent (id INTEGER PRIMARY KEY);
         CREATE TABLE child (id INTEGER PRIMARY KEY, pid INTEGER REFERENCES parent(id))",
    )
    .await;
    env.exec(
        "dst",
        "CREATE TABLE parent (id INTEGER PRIMARY KEY);
         CREATE TABLE child (id INTEGER PRIMARY KEY, pid INTEGER);
         INSERT INTO parent VALUES (1);
         INSERT INTO child VALUES (1, 99)",
    )
    .await;
    let err = env
        .wb
        .apply_sync_plan("dst", &rebuild_plan(&env).await, true)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("foreign_key_check"), "{err}");
    assert_eq!(foreign_keys_on(&env).await, DbValue::Int64(1));
    assert_eq!(leftover_tmp_tables(&env).await, 0);
    let child = env.wb.describe("dst", "child").await.unwrap();
    assert!(child.foreign_keys.is_empty(), "the rebuild was rolled back");
    assert_eq!(
        env.scalar("dst", "SELECT pid FROM child WHERE id = 1")
            .await,
        DbValue::Int64(99)
    );
    env.close().await;
}

#[tokio::test]
async fn s22_sqlite_rebuild_refuses_tables_with_triggers() {
    let env = Env::new();
    env.add_file("src", "dev");
    env.add_file("dst", "dev");
    env.exec(
        "src",
        "CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT NOT NULL DEFAULT 'x'); CREATE TABLE log (m TEXT)",
    )
    .await;
    env.exec(
        "dst",
        "CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT);
         CREATE TABLE log (m TEXT);
         CREATE TRIGGER trg AFTER INSERT ON t BEGIN INSERT INTO log VALUES ('x'); END;
         INSERT INTO t VALUES (1, 'a')",
    )
    .await;
    let err = env
        .wb
        .apply_sync_plan("dst", &rebuild_plan(&env).await, true)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("trigger"), "{err}");
    assert_eq!(
        env.scalar(
            "dst",
            "SELECT count(*) FROM sqlite_master WHERE type = 'trigger'"
        )
        .await,
        DbValue::Int64(1)
    );
    assert_eq!(foreign_keys_on(&env).await, DbValue::Int64(1));
    assert_eq!(
        env.scalar("dst", "SELECT count(*) FROM log").await,
        DbValue::Int64(1)
    );
    env.close().await;
}

#[tokio::test]
async fn s23_sqlite_rebuild_success_is_atomic_and_converges() {
    let env = Env::new();
    env.add_file("src", "dev");
    env.add_file("dst", "dev");
    env.exec(
        "src",
        "CREATE TABLE parent (id INTEGER PRIMARY KEY);
         CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT NOT NULL DEFAULT 'x', pid INTEGER REFERENCES parent(id))",
    )
    .await;
    env.exec(
        "dst",
        "CREATE TABLE parent (id INTEGER PRIMARY KEY);
         CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT, pid INTEGER);
         INSERT INTO parent VALUES (1);
         INSERT INTO t VALUES (1, 'a', 1), (2, 'b', NULL)",
    )
    .await;
    let plan = rebuild_plan(&env).await;
    assert_eq!(&plan.statements[..2], ["PRAGMA foreign_keys=OFF", "BEGIN"]);
    assert_eq!(
        &plan.statements[plan.statements.len() - 2..],
        ["COMMIT", "PRAGMA foreign_keys=ON"]
    );
    let run = env.wb.apply_sync_plan("dst", &plan, true).await.unwrap();
    assert!(run.succeeded(), "{:#?}", outcomes(&run));
    assert_eq!(foreign_keys_on(&env).await, DbValue::Int64(1));
    assert_eq!(leftover_tmp_tables(&env).await, 0);
    assert_eq!(
        env.scalar("dst", "SELECT count(*) FROM t").await,
        DbValue::Int64(2)
    );
    let o = DiffOptions::between(Dialect::Sqlite, Dialect::Sqlite);
    let again = diff_schemas(&env.tables("src").await, &env.tables("dst").await, &o);
    assert!(again.is_empty(), "{:#?}", again.tables);
    let bad = env
        .run(
            "dst",
            "INSERT INTO t (id, v, pid) VALUES (3, 'c', 42)",
            true,
        )
        .await;
    assert!(
        matches!(bad.runs[0].outcome, StatementOutcome::Failed { .. }),
        "foreign keys are enforced again"
    );
    env.close().await;
}

#[tokio::test]
async fn s24_sqlite_rebuild_leaves_callers_transaction_open() {
    let env = Env::new();
    env.add_file("src", "dev");
    env.add_file("dst", "dev");
    env.exec("src", "CREATE TABLE t (v TEXT NOT NULL)").await;
    env.exec("dst", "CREATE TABLE t (v TEXT)").await;
    let plan = rebuild_plan(&env).await;
    env.exec("dst", "BEGIN; INSERT INTO t VALUES ('pending')")
        .await;
    assert!(env.wb.apply_sync_plan("dst", &plan, true).await.is_err());
    env.exec("dst", "COMMIT").await;
    assert_eq!(
        env.scalar("dst", "SELECT count(*) FROM t").await,
        DbValue::Int64(1)
    );
    assert_eq!(foreign_keys_on(&env).await, DbValue::Int64(1));
    env.close().await;
}

#[tokio::test]
async fn s25_sqlite_rebuild_preserves_composite_unique() {
    let env = Env::new();
    env.add_file("src", "dev");
    env.add_file("dst", "dev");
    env.exec(
        "src",
        "CREATE TABLE t (a TEXT, b TEXT, c TEXT NOT NULL, UNIQUE(a,b))",
    )
    .await;
    env.exec("dst", "CREATE TABLE t (a TEXT, b TEXT, c TEXT, UNIQUE(a,b)); INSERT INTO t VALUES ('one','two','ok')").await;
    let plan = rebuild_plan(&env).await;
    assert!(
        env.wb
            .apply_sync_plan("dst", &plan, true)
            .await
            .unwrap()
            .succeeded()
    );
    assert!(
        !env.run("dst", "INSERT INTO t VALUES ('one','two','other')", true)
            .await
            .succeeded()
    );
    env.exec("dst", "INSERT INTO t VALUES ('one','three','other')")
        .await;
    env.exec(
        "src",
        "DROP TABLE t; CREATE TABLE t (a TEXT, b TEXT, c TEXT)",
    )
    .await;
    let different = rebuild_plan(&env).await;
    assert!(different.errors.iter().any(|msg| msg.contains("UNIQUE")));
    assert!(
        env.wb
            .apply_sync_plan("dst", &different, true)
            .await
            .is_err()
    );
    assert_eq!(foreign_keys_on(&env).await, DbValue::Int64(1));
    env.close().await;
}

#[tokio::test]
async fn s26_sqlite_rebuild_refuses_check_before_drop() {
    let env = Env::new();
    env.add_file("src", "dev");
    env.add_file("dst", "dev");
    env.exec("src", "CREATE TABLE t (v INTEGER NOT NULL)").await;
    env.exec(
        "dst",
        "CREATE TABLE t (v INTEGER CHECK(v > 0)); INSERT INTO t VALUES (1)",
    )
    .await;
    let plan = rebuild_plan(&env).await;
    let err = env
        .wb
        .apply_sync_plan("dst", &plan, true)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("cannot preserve"));
    assert!(
        !env.run("dst", "INSERT INTO t VALUES (-1)", true)
            .await
            .succeeded()
    );
    assert_eq!(
        env.scalar("dst", "SELECT count(*) FROM t").await,
        DbValue::Int64(1)
    );
    assert_eq!(leftover_tmp_tables(&env).await, 0);
    assert_eq!(foreign_keys_on(&env).await, DbValue::Int64(1));
    env.close().await;
}
