//! Driver-level tests against the local fake ClickHouse HTTP server (`fake_http`): requests go
//! through `drv_common::serve`, responses are replayed, and every captured request is checked for
//! credential placement and settings.

use crate::fake_http::{self, Captured, FakeServer, Reply, rows};
use crate::{ClickHouseDriver, DRIVER_ID};
use atelier_db_proto::{
    ConnectionConfig, DbDriverRequest, DbDriverResponse, DbValue, QueryResultPage, StagedRowEdit,
};
use drv_common::codes;
use drv_common::testkit::{self, DriverClient};
use serde_json::json;

const PASSWORD: &str = "pa55-w0rd-secret";

fn cfg(server: &FakeServer) -> ConnectionConfig {
    testkit::config(
        DRIVER_ID,
        &[
            ("url", &server.url),
            ("user", "alice"),
            ("password", PASSWORD),
            ("database", "web"),
        ],
    )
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

fn page(r: DbDriverResponse) -> QueryResultPage {
    match r {
        DbDriverResponse::QueryResult(p) => p,
        other => panic!("expected rows, got {other:?}"),
    }
}

fn error(r: DbDriverResponse) -> (String, String) {
    match r {
        DbDriverResponse::Error { code, message } => (code, message),
        other => panic!("expected error, got {other:?}"),
    }
}

/// Every request: credentials only in headers, never in the URL or body.
fn assert_credentials_in_headers_only(reqs: &[Captured]) {
    assert!(!reqs.is_empty());
    for r in reqs {
        assert_eq!(r.method, "POST");
        assert!(
            !r.target.contains(PASSWORD) && !r.target.contains("alice"),
            "{}",
            r.target
        );
        assert!(!r.body.contains(PASSWORD));
        assert_eq!(r.header("x-clickhouse-user"), Some("alice"));
        assert_eq!(r.header("x-clickhouse-key"), Some(PASSWORD));
        assert!(r.header("authorization").is_none());
        assert_eq!(r.param("database").as_deref(), Some("web"));
        assert!(r.param("query_id").is_some_and(|q| !q.is_empty()));
    }
}

async fn run<F, Fut>(server: &FakeServer, f: F)
where
    F: FnOnce(DriverClient, ConnectionConfig) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let config = cfg(server);
    let (served, ()) = testkit::with_driver(ClickHouseDriver::new(), |c| f(c, config)).await;
    served.unwrap();
}

#[tokio::test]
async fn execute_query_pages_with_readonly_2() {
    let server = fake_http::start(|r| {
        assert!(r.body.starts_with("SELECT n, s FROM t"));
        Reply::ok(rows(
            &["n", "s"],
            &["UInt64", "Nullable(String)"],
            &[json!(["1", "a"]), json!(["2", null]), json!(["3", "c"])],
        ))
    })
    .await;
    run(&server, |mut c, config| async move {
        let p = page(
            c.call(&exec(&config, "SELECT n, s FROM t;", 2, 4, true))
                .await
                .unwrap(),
        );
        assert_eq!(p.executed_sql, "SELECT n, s FROM t LIMIT 3 OFFSET 4");
        assert_eq!(
            p.columns
                .iter()
                .map(|c| c.type_name.as_str())
                .collect::<Vec<_>>(),
            ["UInt64", "Nullable(String)"]
        );
        assert_eq!(
            p.rows,
            vec![
                vec![DbValue::UInt64(1), DbValue::Text("a".into())],
                vec![DbValue::UInt64(2), DbValue::Null]
            ]
        );
        assert!(p.has_more);
        let p = page(
            c.call(&exec(&config, "SELECT n, s FROM t", 10, 0, false))
                .await
                .unwrap(),
        );
        assert_eq!((p.rows.len(), p.has_more), (3, false));
    })
    .await;
    let reqs = server.captured();
    assert_credentials_in_headers_only(&reqs);
    assert_eq!(reqs[0].body, "SELECT n, s FROM t LIMIT 3 OFFSET 4");
    assert_eq!(reqs[0].param("readonly").as_deref(), Some("2"));
    assert_eq!(
        reqs[0].param("default_format").as_deref(),
        Some(crate::http::FORMAT)
    );
    assert_eq!(
        reqs[1].param("readonly"),
        None,
        "write-capable request has no readonly"
    );
}

#[tokio::test]
async fn stream_skip_stops_after_limit_plus_one() {
    let many: Vec<_> = (0..1000).map(|i| json!([format!("t{i}")])).collect();
    let server = fake_http::start(move |_| Reply::ok(rows(&["name"], &["String"], &many))).await;
    run(&server, |mut c, config| async move {
        let p = page(
            c.call(&exec(&config, "SHOW TABLES", 2, 3, true))
                .await
                .unwrap(),
        );
        assert_eq!(p.executed_sql, "SHOW TABLES");
        assert_eq!(
            p.rows,
            vec![
                vec![DbValue::Text("t3".into())],
                vec![DbValue::Text("t4".into())]
            ]
        );
        assert!(p.has_more);
        let p = page(
            c.call(&exec(&config, "SHOW TABLES", 10, 995, true))
                .await
                .unwrap(),
        );
        assert_eq!((p.rows.len(), p.has_more), (5, false));
    })
    .await;
}

#[tokio::test]
async fn non_result_statements_and_user_format() {
    let server = fake_http::start(|r| {
        if r.body.contains("FORMAT CSV") {
            Reply::ok("1,\"a\"\n2,\"b\"\n")
        } else {
            Reply::ok("").with_header(
                "X-ClickHouse-Summary",
                r#"{"read_rows":"0","written_rows":"3"}"#,
            )
        }
    })
    .await;
    run(&server, |mut c, config| async move {
        let p = page(
            c.call(&exec(
                &config,
                "INSERT INTO t VALUES (1), (2), (3)",
                0,
                0,
                false,
            ))
            .await
            .unwrap(),
        );
        assert!(p.columns.is_empty() && p.rows.is_empty());
        assert_eq!(p.affected_rows, 3);
        let p = page(
            c.call(&exec(&config, "SELECT * FROM t FORMAT CSV", 1, 0, true))
                .await
                .unwrap(),
        );
        assert_eq!(p.columns[0].name, "output");
        assert_eq!(p.rows, vec![vec![DbValue::Text("1,\"a\"".into())]]);
        assert!(p.has_more);
    })
    .await;
}

#[tokio::test]
async fn error_bodies_map_to_codes() {
    let server = fake_http::start(|r| match r.body.as_str() {
        b if b.contains("missing") => {
            Reply::exception(404, 60, "Table web.missing does not exist (UNKNOWN_TABLE)")
        }
        b if b.contains("auth") => Reply::exception(
            516,
            516,
            "alice: Authentication failed: password is incorrect",
        ),
        b if b.contains("ro") => {
            Reply::exception(500, 164, "Cannot execute query in readonly mode (READONLY)")
        }
        b if b.contains("midstream") => Reply::ok(format!(
            "{}Code: 241. DB::Exception: Memory limit (total) exceeded. (MEMORY_LIMIT_EXCEEDED)\n",
            rows(&["x"], &["UInt8"], &[json!([1])])
        )),
        _ => Reply {
            status: 502,
            headers: Vec::new(),
            body: String::new(),
        },
    })
    .await;
    run(&server, |mut c, config| async move {
        let cases = [
            ("SELECT * FROM missing", codes::NOT_FOUND),
            ("SELECT auth", codes::AUTH_FAILED),
            ("INSERT INTO ro VALUES (1)", codes::READ_ONLY_VIOLATION),
            ("SELECT midstream", codes::QUERY_FAILED),
            ("SELECT empty", codes::QUERY_FAILED),
        ];
        for (sql, expected) in cases {
            let (code, msg) = error(c.call(&exec(&config, sql, 10, 0, false)).await.unwrap());
            assert_eq!(code, expected, "{sql}: {msg}");
            assert!(!msg.contains(PASSWORD));
        }
        let (_, msg) = error(
            c.call(&exec(&config, "SELECT * FROM missing", 10, 0, false))
                .await
                .unwrap(),
        );
        assert!(
            msg.contains("Code: 60") && msg.contains("UNKNOWN_TABLE"),
            "{msg}"
        );
        let (code, _) = error(
            c.call(&exec(&config, "SELECT 1; SELECT 2", 10, 0, false))
                .await
                .unwrap(),
        );
        assert_eq!(code, codes::INVALID_REQUEST);
    })
    .await;
    assert_eq!(
        server.captured().len(),
        6,
        "multi-statement input never reaches the server"
    );
}

#[tokio::test]
async fn connection_refused_and_embedded_credentials() {
    let refused = testkit::config(
        DRIVER_ID,
        &[("url", "http://127.0.0.1:1"), ("password", PASSWORD)],
    );
    let embedded = testkit::config(DRIVER_ID, &[("url", "http://alice:pw@127.0.0.1:1")]);
    let (served, ()) = testkit::with_driver(ClickHouseDriver::new(), |mut c| async move {
        let (code, msg) = error(
            c.call(&DbDriverRequest::TestConnection { config: refused })
                .await
                .unwrap(),
        );
        assert_eq!(code, codes::CONNECTION_FAILED);
        assert!(!msg.contains(PASSWORD));
        let (code, msg) = error(
            c.call(&DbDriverRequest::TestConnection { config: embedded })
                .await
                .unwrap(),
        );
        assert_eq!(code, codes::INVALID_REQUEST);
        assert!(!msg.contains("pw@"));
    })
    .await;
    served.unwrap();
}

#[tokio::test]
async fn introspection_from_system_tables() {
    let server = fake_http::start(|r| {
        let b = r.body.as_str();
        if b.contains("system.databases") {
            Reply::ok(rows(
                &["name"],
                &["String"],
                &[json!(["default"]), json!(["web"])],
            ))
        } else if b.contains("system.tables") {
            Reply::ok(rows(
                &[
                    "database",
                    "name",
                    "engine",
                    "engine_full",
                    "total_rows",
                    "comment",
                ],
                &[
                    "String",
                    "String",
                    "String",
                    "String",
                    "Nullable(UInt64)",
                    "String",
                ],
                &[json!([
                    "web",
                    "hits",
                    "MergeTree",
                    "MergeTree ORDER BY id",
                    "42",
                    "page hits"
                ])],
            ))
        } else if b.contains("system.columns") {
            Reply::ok(rows(
                &[
                    "database",
                    "table",
                    "name",
                    "type",
                    "default_kind",
                    "default_expression",
                    "comment",
                    "is_in_primary_key",
                ],
                &[
                    "String", "String", "String", "String", "String", "String", "String", "UInt8",
                ],
                &[
                    json!(["web", "hits", "id", "UInt64", "", "", "", 1]),
                    json!([
                        "web",
                        "hits",
                        "url",
                        "Nullable(String)",
                        "DEFAULT",
                        "''",
                        "page",
                        0
                    ]),
                ],
            ))
        } else {
            Reply::ok(rows(
                &["database", "table", "name", "expr"],
                &["String", "String", "String", "String"],
                &[json!(["web", "hits", "idx_url", "url"])],
            ))
        }
    })
    .await;
    run(&server, |mut c, config| async move {
        let r = c
            .call(&DbDriverRequest::ListSchemas {
                config: config.clone(),
            })
            .await
            .unwrap();
        let DbDriverResponse::Schemas { databases, tables } = r else {
            panic!("{r:?}")
        };
        assert_eq!(databases, ["default", "web"]);
        assert_eq!(tables.len(), 1);
        let t = &tables[0];
        assert_eq!(
            (t.engine.as_deref(), t.row_estimate, t.comment.as_deref()),
            (Some("MergeTree ORDER BY id"), Some(42), Some("page hits"))
        );
        assert!(t.columns[0].primary_key && !t.columns[0].nullable);
        assert!(t.columns[1].nullable);
        assert_eq!(t.columns[1].default_expr.as_deref(), Some("''"));
        assert_eq!(
            (t.indexes[0].name.as_str(), t.indexes[0].unique),
            ("idx_url", false)
        );
        assert!(t.foreign_keys.is_empty());
        let r = c
            .call(&DbDriverRequest::DescribeTable {
                config: config.clone(),
                table: "hits".into(),
            })
            .await
            .unwrap();
        let DbDriverResponse::TableDetail(t) = r else {
            panic!("{r:?}")
        };
        assert_eq!(t.columns.len(), 2);
    })
    .await;
    let reqs = server.captured();
    assert_credentials_in_headers_only(&reqs);
    assert!(
        reqs.iter()
            .all(|r| r.param("readonly").as_deref() == Some("2"))
    );
    let describe: Vec<_> = reqs
        .iter()
        .filter(|r| r.param("param_tbl").is_some())
        .collect();
    assert_eq!(describe.len(), 3);
    assert!(
        describe
            .iter()
            .all(|r| r.param("param_db").as_deref() == Some("web")
                && r.param("param_tbl").as_deref() == Some("hits"))
    );
}

fn sessions_server() -> impl Fn(&Captured) -> Reply + Send + Sync + 'static {
    |r: &Captured| {
        let kill_cols = ["kill_status", "query_id", "user", "query"];
        let kill_types = ["String", "String", "String", "String"];
        if r.body.contains("system.processes") {
            Reply::ok(rows(
                &["query_id", "user", "addr", "db", "state", "ms", "q"],
                &[
                    "String", "String", "String", "String", "String", "UInt64", "String",
                ],
                &[json!([
                    "q-1",
                    "default",
                    "::1",
                    "web",
                    "running",
                    "1500",
                    "SELECT sleep(3)"
                ])],
            ))
        } else if r.body.contains("'gone'") {
            Reply::ok(rows(&kill_cols, &kill_types, &[]))
        } else {
            Reply::ok(rows(
                &kill_cols,
                &kill_types,
                &[json!(["waiting", "q-1", "default", "SELECT sleep(3)"])],
            ))
        }
    }
}

#[tokio::test]
async fn sessions_from_system_processes() {
    let server = fake_http::start(sessions_server()).await;
    let mut pool = crate::http::Pool::default();
    let mut config = cfg(&server);
    let secrets = drv_common::Secrets::extract(&mut config, &[]);
    let client = pool.get(&config, &secrets).unwrap();
    let s = crate::sessions::inspect(client).await.unwrap();
    assert_eq!(
        (s[0].id.as_str(), s[0].duration_ms, s[0].database.as_str()),
        ("q-1", 1500, "web")
    );
    assert_eq!(
        (s[0].host.as_str(), s[0].state.as_str()),
        ("::1", "running")
    );
    let reqs = server.captured();
    assert_credentials_in_headers_only(&reqs);
    assert_eq!(
        reqs[0].param("param_self_id"),
        reqs[0].param("query_id"),
        "own query is excluded"
    );
    assert_eq!(reqs[0].param("readonly").as_deref(), Some("2"));
}

#[tokio::test]
async fn inspect_sessions_over_the_wire() {
    let server = fake_http::start(sessions_server()).await;
    run(&server, |mut c, config| async move {
        let r = c
            .call(&DbDriverRequest::InspectSessions { config })
            .await
            .unwrap();
        assert!(
            matches!(r, DbDriverResponse::Sessions { ref sessions } if sessions.len() == 1),
            "{r:?}"
        );
    })
    .await;
}

#[tokio::test]
async fn kill_session_quotes_query_id() {
    let server = fake_http::start(sessions_server()).await;
    run(&server, |mut c, config| async move {
        let kill = |id: &str| DbDriverRequest::KillSession {
            config: config.clone(),
            session_id: id.into(),
        };
        let r = c.call(&kill("q-1")).await.unwrap();
        assert!(matches!(r, DbDriverResponse::Ok { .. }), "{r:?}");
        assert_eq!(
            error(c.call(&kill("gone")).await.unwrap()).0,
            codes::NOT_FOUND
        );
        let r = c.call(&kill("it's")).await.unwrap();
        assert!(matches!(r, DbDriverResponse::Ok { .. }), "{r:?}");
        assert_eq!(
            error(c.call(&kill("  ")).await.unwrap()).0,
            codes::INVALID_REQUEST
        );
        let mut ro = config.clone();
        ro.read_only = true;
        let r = c
            .call(&DbDriverRequest::KillSession {
                config: ro,
                session_id: "q-1".into(),
            })
            .await
            .unwrap();
        assert_eq!(error(r).0, codes::READ_ONLY_VIOLATION);
    })
    .await;
    let reqs = server.captured();
    assert_credentials_in_headers_only(&reqs);
    assert_eq!(reqs.len(), 3);
    assert_eq!(reqs[0].body, "KILL QUERY WHERE query_id = 'q-1' ASYNC");
    assert_eq!(reqs[2].body, "KILL QUERY WHERE query_id = 'it\\'s' ASYNC");
    assert_eq!(reqs[0].param("readonly"), None);
}

fn edit(old: &str) -> StagedRowEdit {
    StagedRowEdit {
        table: "hits".into(),
        pk_column: "id".into(),
        pk_value: DbValue::UInt64(7),
        column: "title".into(),
        old_value: DbValue::Text(old.into()),
        new_value: DbValue::Text("new".into()),
    }
}

#[tokio::test]
async fn staged_mutations_precheck_then_apply() {
    let server = fake_http::start(|r| {
        if r.body.starts_with("SELECT count()") {
            let n = if r.body.contains("'stale'") { "0" } else { "1" };
            Reply::ok(rows(&["count()"], &["UInt64"], &[json!([n])]))
        } else {
            Reply::ok("")
        }
    })
    .await;
    run(&server, |mut c, config| async move {
        let r = c
            .call(&DbDriverRequest::ApplyStagedEdits { config: config.clone(), edits: vec![edit("old")], dry_run: true })
            .await
            .unwrap();
        let DbDriverResponse::StagedSqlPreview { statements, applied, affected_rows } = r else { panic!("{r:?}") };
        assert!(!applied && affected_rows == 0);
        assert_eq!(
            statements,
            [format!("ALTER TABLE `web`.`hits` UPDATE `title` = 'new' WHERE `id` = 7 AND `title` = 'old' {}", crate::staged::NON_ATOMIC_NOTE)]
        );
        let r = c
            .call(&DbDriverRequest::ApplyStagedEdits { config: config.clone(), edits: vec![edit("old")], dry_run: false })
            .await
            .unwrap();
        assert!(matches!(r, DbDriverResponse::StagedSqlPreview { applied: true, affected_rows: 1, .. }), "{r:?}");
        let r = c
            .call(&DbDriverRequest::ApplyStagedEdits { config: config.clone(), edits: vec![edit("old"), edit("stale")], dry_run: false })
            .await
            .unwrap();
        assert_eq!(error(r).0, codes::CONFLICT);
        let mut ro = config.clone();
        ro.read_only = true;
        let r = c.call(&DbDriverRequest::ApplyStagedEdits { config: ro, edits: vec![edit("old")], dry_run: true }).await.unwrap();
        assert_eq!(error(r).0, codes::READ_ONLY_VIOLATION);
    })
    .await;
    let reqs = server.captured();
    assert_credentials_in_headers_only(&reqs);
    let bodies: Vec<&str> = reqs.iter().map(|r| r.body.as_str()).collect();
    assert_eq!(
        bodies.len(),
        4,
        "dry run sends nothing; conflict batch sends only its two pre-checks: {bodies:?}"
    );
    assert!(
        bodies[0].starts_with("SELECT count()")
            && reqs[0].param("readonly").as_deref() == Some("2")
    );
    assert!(bodies[1].starts_with("ALTER TABLE"));
    assert_eq!(reqs[1].param("mutations_sync").as_deref(), Some("2"));
    assert_eq!(reqs[1].param("readonly"), None);
    assert!(bodies[2..].iter().all(|b| b.starts_with("SELECT count()")));
}

#[tokio::test]
async fn redirects_are_not_followed_and_credentials_stay_put() {
    let other = fake_http::start(|_| Reply::ok(rows(&["v"], &["String"], &[json!(["x"])]))).await;
    for status in [301u16, 302, 303, 307, 308] {
        let target = format!("{}/elsewhere", other.url);
        let server = fake_http::start(move |_| Reply {
            status,
            headers: vec![("Location".into(), target.clone())],
            body: String::new(),
        })
        .await;
        run(&server, |mut c, config| async move {
            let (code, message) = error(
                c.call(&exec(&config, "SELECT 1", 10, 0, true))
                    .await
                    .unwrap(),
            );
            assert_eq!(code, codes::CONNECTION_FAILED, "{status}");
            assert!(message.contains("redirect"), "{message}");
            assert!(!message.contains(PASSWORD));
            let (code, _) = error(
                c.call(&DbDriverRequest::TestConnection { config })
                    .await
                    .unwrap(),
            );
            assert_eq!(code, codes::CONNECTION_FAILED);
        })
        .await;
        assert_eq!(server.captured().len(), 2, "{status}");
    }
    assert!(
        other.captured().is_empty(),
        "the redirect target must never receive a request (or the credential headers)"
    );
}

#[tokio::test]
async fn credential_literals_are_redacted_in_executed_sql_and_errors() {
    let server = fake_http::start(|r| {
        if r.body.contains("bad") {
            Reply::exception(
                400,
                62,
                &format!("Syntax error: failed at position 1 in {}", r.body),
            )
        } else {
            Reply::ok("")
        }
    })
    .await;
    run(&server, |mut c, config| async move {
        let sql = r#"ALTER USER u IDENTIFIED WITH plaintext_password BY "hunter2""#;
        let p = page(c.call(&exec(&config, sql, 0, 0, false)).await.unwrap());
        assert_eq!(
            p.executed_sql,
            r#"ALTER USER u IDENTIFIED WITH plaintext_password BY "***""#
        );
        let (code, message) = error(
            c.call(&exec(
                &config,
                "CREATE USER bad IDENTIFIED BY `hunter2`",
                0,
                0,
                false,
            ))
            .await
            .unwrap(),
        );
        assert_eq!(code, codes::QUERY_FAILED);
        assert!(message.contains("IDENTIFIED BY `***`"), "{message}");
        assert!(!message.contains("hunter2"));
    })
    .await;
}

#[tokio::test]
async fn line_reader_stops_at_the_line_limit() {
    let mut body = String::from("[1]\n");
    body.push_str(&"x".repeat(5000));
    body.push_str("\n[2]\n");
    let server = fake_http::start(move |_| Reply::ok(body.clone())).await;
    let resp = reqwest::Client::new()
        .post(&server.url)
        .send()
        .await
        .unwrap();
    let mut lines = crate::http::LineReader::with_max_line(resp, 1024);
    assert_eq!(lines.next_line().await.unwrap().unwrap(), b"[1]");
    let e = lines.next_line().await.unwrap_err();
    assert_eq!(e.code, codes::FRAME_TOO_LARGE);
    assert!(lines.next_line().await.unwrap().is_none(), "reader stops");
}

#[tokio::test]
async fn oversized_row_is_frame_too_large() {
    let huge = format!(
        "{}{}\"]\n",
        rows(&["s"], &["String"], &[]),
        format_args!("[\"{}", "x".repeat(crate::http::MAX_LINE_BYTES))
    );
    let server = fake_http::start(move |_| Reply::ok(huge.clone())).await;
    run(&server, |mut c, config| async move {
        let (code, _) = error(
            c.call(&exec(&config, "SELECT s FROM t", 10, 0, true))
                .await
                .unwrap(),
        );
        assert_eq!(code, codes::FRAME_TOO_LARGE);
        // The driver keeps serving.
        let (code, _) = error(
            c.call(&exec(&config, "SELECT 1; SELECT 2", 10, 0, true))
                .await
                .unwrap(),
        );
        assert_eq!(code, codes::INVALID_REQUEST);
    })
    .await;
}

#[tokio::test]
async fn metadata_total_is_bounded_across_valid_rows() {
    let line = format!("[\"{}\"]\n", "x".repeat(64 * 1024));
    let count = drv_common::paging::PAGE_BYTE_BUDGET / line.len() + 1;
    let server = fake_http::start(move |_| {
        Reply::ok(format!("[\"name\"]\n[\"String\"]\n{}", line.repeat(count)))
    })
    .await;
    run(&server, |mut c, config| async move {
        let (code, message) = error(
            c.call(&DbDriverRequest::ListSchemas { config })
                .await
                .unwrap(),
        );
        assert_eq!(code, codes::FRAME_TOO_LARGE);
        assert!(message.contains("cumulative byte budget"));
    })
    .await;
}

#[tokio::test]
async fn list_schemas_degrades_materialized_table_and_describe_rejects_it() {
    let server = fake_http::start(|req| {
        if req.body.contains("FROM system.databases") {
            Reply::ok(rows(&["name"], &["String"], &[json!(["web"])]))
        } else if req.body.contains("FROM system.tables") {
            let tbls = if req.target.contains("param_tbl=gen_tbl") {
                vec![json!(["web", "gen_tbl", "MergeTree", 5, ""])]
            } else {
                vec![
                    json!(["web", "ok_tbl", "MergeTree", 10, ""]),
                    json!(["web", "gen_tbl", "MergeTree", 5, ""]),
                ]
            };
            Reply::ok(rows(
                &["database", "name", "engine", "total_rows", "comment"],
                &["String", "String", "String", "Nullable(UInt64)", "String"],
                &tbls,
            ))
        } else if req.body.contains("FROM system.columns") {
            let cols = if req.target.contains("param_tbl=gen_tbl") {
                vec![
                    json!(["web", "gen_tbl", "id", "UInt64", "", "", "", 1]),
                    json!([
                        "web",
                        "gen_tbl",
                        "norm",
                        "String",
                        "MATERIALIZED",
                        "lower(x)",
                        "",
                        0
                    ]),
                ]
            } else {
                vec![
                    json!(["web", "ok_tbl", "id", "UInt64", "", "", "", 1]),
                    json!(["web", "gen_tbl", "id", "UInt64", "", "", "", 1]),
                    json!([
                        "web",
                        "gen_tbl",
                        "norm",
                        "String",
                        "MATERIALIZED",
                        "lower(x)",
                        "",
                        0
                    ]),
                ]
            };
            Reply::ok(rows(
                &[
                    "database",
                    "table",
                    "name",
                    "type",
                    "default_kind",
                    "default_expression",
                    "comment",
                    "is_in_primary_key",
                ],
                &[
                    "String", "String", "String", "String", "String", "String", "String", "UInt8",
                ],
                &cols,
            ))
        } else {
            Reply::ok(rows(
                &["database", "table", "name", "expr"],
                &["String", "String", "String", "String"],
                &[],
            ))
        }
    })
    .await;
    run(&server, |mut c, config| async move {
        let DbDriverResponse::Schemas { tables, .. } = c
            .call(&DbDriverRequest::ListSchemas {
                config: config.clone(),
            })
            .await
            .unwrap()
        else {
            panic!("expected Schemas");
        };
        let ok = tables.iter().find(|t| t.name == "ok_tbl").unwrap();
        let generated = tables.iter().find(|t| t.name == "gen_tbl").unwrap();
        assert_eq!(ok.columns.len(), 1);
        assert!(generated.columns.is_empty());
        let (code, _) = error(
            c.call(&DbDriverRequest::DescribeTable {
                config,
                table: "web.gen_tbl".into(),
            })
            .await
            .unwrap(),
        );
        assert_eq!(code, codes::UNSUPPORTED);
    })
    .await;
}
