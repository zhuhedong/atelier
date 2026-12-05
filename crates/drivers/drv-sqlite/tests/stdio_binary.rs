//! Spawns the real `drv-sqlite` binary and talks `atelier-db-proto` frames over its stdio,
//! the way `mod-db`'s DriverHub does (plan §2.2).

use atelier_db_proto::{
    ConnectionConfig, DbDriverRequest, DbDriverResponse, DbValue, DriverCapabilities,
    QueryResultPage, StagedRowEdit, read_driver_msg, write_driver_msg,
};
use std::path::PathBuf;
use std::process::{Command as StdCommand, Stdio};
use std::time::{Duration, Instant};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::time::timeout;

const BIN: &str = env!("CARGO_BIN_EXE_drv-sqlite");
const STEP: Duration = Duration::from_secs(20);

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!("atelier-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }

    fn file(&self, name: &str) -> String {
        self.0.join(name).to_string_lossy().into_owned()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Driver {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: ChildStdout,
}

impl Driver {
    fn spawn() -> Self {
        let mut child = Command::new(BIN)
            .env("ATELIER_DRIVER_PROTO", "1")
            .env("ATELIER_DRIVER_LOG", "warn")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .expect("spawn drv-sqlite");
        let stdin = child.stdin.take();
        let stdout = child.stdout.take().unwrap();
        Self {
            child,
            stdin,
            stdout,
        }
    }

    async fn send(&mut self, req: &DbDriverRequest) {
        write_driver_msg(self.stdin.as_mut().unwrap(), req)
            .await
            .unwrap();
    }

    async fn recv(&mut self) -> Option<DbDriverResponse> {
        timeout(STEP, read_driver_msg(&mut self.stdout))
            .await
            .expect("driver response timed out")
            .unwrap()
    }

    async fn call(&mut self, req: &DbDriverRequest) -> DbDriverResponse {
        self.send(req).await;
        self.recv().await.expect("driver exited before responding")
    }

    async fn handshake(&mut self) -> DriverCapabilities {
        self.send(&DbDriverRequest::Capabilities).await;
        let resp = timeout(Duration::from_secs(5), read_driver_msg(&mut self.stdout))
            .await
            .expect("capabilities within 5 s")
            .unwrap();
        match resp {
            Some(DbDriverResponse::Capabilities(caps)) => caps,
            other => panic!("unexpected handshake reply {other:?}"),
        }
    }

    async fn exit_code(&mut self, within: Duration) -> i32 {
        timeout(within, self.child.wait())
            .await
            .expect("driver did not exit in time")
            .unwrap()
            .code()
            .expect("exit code")
    }
}

fn config(params: &[(&str, &str)]) -> ConnectionConfig {
    drv_common::testkit::config("drv-sqlite", params)
}

fn exec(
    config: &ConnectionConfig,
    sql: &str,
    limit: usize,
    offset: usize,
    read_only: bool,
) -> DbDriverRequest {
    DbDriverRequest::ExecuteQuery {
        config: config.clone(),
        sql: sql.into(),
        limit,
        offset,
        read_only,
    }
}

fn page(resp: DbDriverResponse) -> QueryResultPage {
    match resp {
        DbDriverResponse::QueryResult(p) => p,
        other => panic!("expected a query result, got {other:?}"),
    }
}

fn code(resp: &DbDriverResponse) -> &str {
    match resp {
        DbDriverResponse::Error { code, .. } => code,
        other => panic!("expected an error, got {other:?}"),
    }
}

#[test]
fn cli_flags() {
    let out = StdCommand::new(BIN).arg("--version").output().unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8(out.stdout).unwrap().trim(),
        format!("drv-sqlite {}", env!("CARGO_PKG_VERSION"))
    );
    let out = StdCommand::new(BIN).arg("--capabilities").output().unwrap();
    assert!(out.status.success());
    let caps: DriverCapabilities = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        serde_json::to_value(&caps).unwrap(),
        serde_json::to_value(drv_sqlite::capabilities()).unwrap()
    );
}

#[tokio::test]
async fn full_session_over_stdio() {
    let dir = TempDir::new();
    let demo_path = dir.file("db/demo/atelier_demo.sqlite");
    let mut d = Driver::spawn();
    let caps = d.handshake().await;
    assert_eq!(caps.driver_id, "drv-sqlite");
    assert!(caps.supports_sql && caps.supports_local_files && !caps.supports_process_monitor);

    let demo = config(&[("path", &demo_path), ("demo_seed", "true")]);
    let resp = d
        .call(&DbDriverRequest::TestConnection {
            config: demo.clone(),
        })
        .await;
    assert!(matches!(resp, DbDriverResponse::Ok { .. }), "{resp:?}");
    assert!(std::path::Path::new(&demo_path).exists());

    let DbDriverResponse::Schemas { databases, tables } = d
        .call(&DbDriverRequest::ListSchemas {
            config: demo.clone(),
        })
        .await
    else {
        panic!("expected schemas")
    };
    assert_eq!(databases, ["main"]);
    for t in [
        "categories",
        "products",
        "customers",
        "orders",
        "order_items",
    ] {
        let table = tables
            .iter()
            .find(|x| x.name == t)
            .unwrap_or_else(|| panic!("{t}"));
        assert_eq!(table.engine.as_deref(), Some("table"));
    }
    let items = tables.iter().find(|t| t.name == "order_items").unwrap();
    assert_eq!(items.foreign_keys.len(), 3);

    let DbDriverResponse::TableDetail(customers) = d
        .call(&DbDriverRequest::DescribeTable {
            config: demo.clone(),
            table: "main.customers".into(),
        })
        .await
    else {
        panic!("expected table detail")
    };
    assert!(customers.columns.iter().any(|c| c.name == "password_hash"));

    // Paging: 1200 rows, offset 1000 / limit 500 → 200 rows, no more.
    page(
        d.call(&exec(
            &demo,
            "CREATE TABLE nums(i INTEGER PRIMARY KEY)",
            0,
            0,
            false,
        ))
        .await,
    );
    let ins = page(
        d.call(&exec(
            &demo,
            "WITH RECURSIVE s(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM s WHERE i < 1200) \
             INSERT INTO nums SELECT i FROM s",
            0,
            0,
            false,
        ))
        .await,
    );
    assert_eq!(ins.affected_rows, 1200);
    let p = page(
        d.call(&exec(
            &demo,
            "SELECT i FROM nums ORDER BY i",
            500,
            1000,
            true,
        ))
        .await,
    );
    assert_eq!((p.rows.len(), p.has_more), (200, false));
    assert_eq!(p.rows[0], vec![DbValue::Int64(1001)]);

    // Engine-level read-only and statement shape.
    let resp = d
        .call(&exec(
            &demo,
            "DELETE FROM customers WHERE id = 1",
            0,
            0,
            true,
        ))
        .await;
    assert_eq!(code(&resp), "read_only_violation");
    let resp = d
        .call(&exec(&demo, "SELECT 1; SELECT 2", 0, 0, false))
        .await;
    assert_eq!(code(&resp), "invalid_request");

    // Staged edits: commit, then a stale batch conflicts and rolls back.
    let name = page(
        d.call(&exec(
            &demo,
            "SELECT name FROM customers WHERE id = 1",
            0,
            0,
            true,
        ))
        .await,
    )
    .rows
    .remove(0)
    .remove(0);
    let edit = |old: DbValue, new: &str| StagedRowEdit {
        table: "customers".into(),
        pk_column: "id".into(),
        pk_value: DbValue::Int64(1),
        column: "name".into(),
        old_value: old,
        new_value: DbValue::Text(new.into()),
    };
    let resp = d
        .call(&DbDriverRequest::ApplyStagedEdits {
            config: demo.clone(),
            edits: vec![edit(name.clone(), "Renamed")],
            dry_run: false,
        })
        .await;
    assert!(
        matches!(
            resp,
            DbDriverResponse::StagedSqlPreview {
                applied: true,
                affected_rows: 1,
                ..
            }
        ),
        "{resp:?}"
    );
    let resp = d
        .call(&DbDriverRequest::ApplyStagedEdits {
            config: demo.clone(),
            edits: vec![
                edit(DbValue::Text("Renamed".into()), "Again"),
                edit(name, "Stale"),
            ],
            dry_run: false,
        })
        .await;
    assert_eq!(code(&resp), "conflict");
    let now = page(
        d.call(&exec(
            &demo,
            "SELECT name FROM customers WHERE id = 1",
            0,
            0,
            true,
        ))
        .await,
    );
    assert_eq!(now.rows[0][0], DbValue::Text("Renamed".into()));

    let resp = d
        .call(&DbDriverRequest::InspectSessions {
            config: demo.clone(),
        })
        .await;
    assert_eq!(code(&resp), "unsupported");

    // Shutdown: replies first, then exits 0 and closes stdout.
    let resp = d.call(&DbDriverRequest::Shutdown).await;
    assert!(matches!(resp, DbDriverResponse::Ok { ref message, .. } if message == "bye"));
    assert!(d.recv().await.is_none());
    assert_eq!(d.exit_code(Duration::from_secs(5)).await, 0);

    // A new process reopens the demo file without reseeding (edit survives).
    let mut d = Driver::spawn();
    d.handshake().await;
    let again = page(
        d.call(&exec(
            &demo,
            "SELECT name FROM customers WHERE id = 1",
            0,
            0,
            true,
        ))
        .await,
    );
    assert_eq!(again.rows[0][0], DbValue::Text("Renamed".into()));
}

#[tokio::test]
async fn exits_on_stdin_eof() {
    let mut d = Driver::spawn();
    d.handshake().await;
    let started = Instant::now();
    d.stdin = None;
    assert_eq!(d.exit_code(Duration::from_secs(5)).await, 0);
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn long_query_can_be_cancelled_by_killing_the_process() {
    let mut d = Driver::spawn();
    d.handshake().await;
    let mem = config(&[("path", ":memory:")]);
    d.send(&exec(
        &mem,
        "WITH RECURSIVE s(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM s) \
         SELECT count(*) FROM s",
        0,
        0,
        true,
    ))
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        d.child.try_wait().unwrap().is_none(),
        "query should still be running"
    );
    let started = Instant::now();
    d.child.start_kill().unwrap();
    timeout(Duration::from_secs(2), d.child.wait())
        .await
        .expect("killed within 2 s")
        .unwrap();
    assert!(started.elapsed() < Duration::from_secs(2));
}
