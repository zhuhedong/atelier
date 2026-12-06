//! `ExecuteQuery` (plan §2.4, §3.5): one statement per request, statement stepping for paging,
//! engine-level read-only enforcement.
//!
//! Paging: skip `offset` rows, read at most `fetch_count(limit)` rows, keep `effective_limit`;
//! the page is also cut once it would exceed `PAGE_BYTE_BUDGET` (`has_more = true`), so the next
//! offset is always `offset + rows.len()`.
//!
//! Read-only (`read_only` or `config.read_only`): `ATTACH` / `DETACH` / `VACUUM` (incl.
//! `VACUUM INTO`) and setting/side-effect `PRAGMA`s are rejected lexically **before** prepare
//! (some PRAGMAs take effect while being prepared), and an SQLite authorizer installed for the
//! duration of the request denies the same actions plus every write during prepare; then any
//! statement for which `sqlite3_stmt_readonly` is false is rejected, and the statement runs under
//! `PRAGMA query_only = ON`.

use crate::connect::query_failed;
use crate::value::{self, DeclKind};
use atelier_db_proto::{DbValue, MAX_DRIVER_FRAME_BYTES, QueryColumn, QueryResultPage};
use drv_common::paging::{self, PAGE_BYTE_BUDGET};
use drv_common::sqltext::{self, Flavor, TokenKind};
use drv_common::{DriverError, DriverResult, codes, elapsed_ms, redact};
use rusqlite::fallible_iterator::FallibleIterator;
use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
use rusqlite::{Batch, Connection, Statement};
use std::time::Instant;

const F: Flavor = Flavor::Sqlite;

/// PRAGMAs that take a table/index argument but only read.
const READ_PRAGMAS_WITH_ARG: [&str; 10] = [
    "table_info",
    "table_xinfo",
    "table_list",
    "index_list",
    "index_info",
    "index_xinfo",
    "foreign_key_list",
    "foreign_key_check",
    "integrity_check",
    "quick_check",
];
/// Argument-less PRAGMAs that still write or have side effects.
const SIDE_EFFECT_PRAGMAS: [&str; 4] = [
    "optimize",
    "incremental_vacuum",
    "wal_checkpoint",
    "shrink_memory",
];

fn invalid(msg: &str) -> DriverError {
    DriverError::new(codes::INVALID_REQUEST, msg)
}

fn violation(msg: &str) -> DriverError {
    DriverError::new(codes::READ_ONLY_VIOLATION, msg)
}

/// Restores `query_only` to its previous value on drop.
struct QueryOnly<'c> {
    conn: &'c Connection,
    previous: bool,
}

impl<'c> QueryOnly<'c> {
    fn enable(conn: &'c Connection) -> DriverResult<Self> {
        let previous = conn
            .query_row("PRAGMA query_only", [], |r| r.get::<_, bool>(0))
            .map_err(query_failed)?;
        conn.execute_batch("PRAGMA query_only = ON")
            .map_err(query_failed)?;
        Ok(Self { conn, previous })
    }
}

impl Drop for QueryOnly<'_> {
    fn drop(&mut self) {
        let sql = if self.previous {
            "PRAGMA query_only = ON"
        } else {
            "PRAGMA query_only = OFF"
        };
        if let Err(e) = self.conn.execute_batch(sql) {
            tracing::warn!(error = %redact(&e.to_string()), "failed to restore query_only");
        }
    }
}

/// Read-only authorizer (installed for one request, removed on drop): denies writes, schema
/// changes, `ATTACH` / `DETACH` and PRAGMAs that are not plain reads, at prepare time.
struct ReadOnlyAuthorizer<'c> {
    conn: &'c Connection,
}

impl<'c> ReadOnlyAuthorizer<'c> {
    fn install(conn: &'c Connection) -> Self {
        conn.authorizer(Some(|ctx: AuthContext<'_>| match ctx.action {
            AuthAction::Select
            | AuthAction::Read { .. }
            | AuthAction::Function { .. }
            | AuthAction::Recursive => Authorization::Allow,
            AuthAction::Pragma {
                pragma_name,
                pragma_value,
            } if pragma_allowed_read_only(pragma_name, pragma_value.is_some()) => {
                Authorization::Allow
            }
            _ => Authorization::Deny,
        }));
        Self { conn }
    }
}

impl Drop for ReadOnlyAuthorizer<'_> {
    fn drop(&mut self) {
        self.conn
            .authorizer(None::<fn(AuthContext<'_>) -> Authorization>);
    }
}

/// `true` for PRAGMAs that only read: bare names except side-effect ones, and the table
/// argument pragmas (`PRAGMA x = v` and `PRAGMA x(v)` look the same to the authorizer).
fn pragma_allowed_read_only(name: &str, has_arg: bool) -> bool {
    let name = name.to_ascii_lowercase();
    if has_arg {
        READ_PRAGMAS_WITH_ARG.contains(&name.as_str())
    } else {
        !SIDE_EFFECT_PRAGMAS.contains(&name.as_str())
    }
}

/// Prepares exactly one statement from `sql`; a second statement (even one that fails to
/// prepare) is `invalid_request`.
fn prepare_single<'c>(conn: &'c Connection, sql: &str) -> DriverResult<Statement<'c>> {
    const MULTI: &str = "ExecuteQuery accepts exactly one statement; split scripts before sending";
    if sqltext::is_multi_statement(sql, F) {
        return Err(invalid(MULTI));
    }
    let mut batch = Batch::new(conn, sql);
    let stmt = batch
        .next()
        .map_err(query_failed)?
        .ok_or_else(|| invalid("empty statement"))?;
    if !matches!(batch.next(), Ok(None)) {
        return Err(invalid(MULTI));
    }
    Ok(stmt)
}

/// `PRAGMA [schema.]name [= v | (arg)]`: reads are bare names and the table-argument pragmas.
fn pragma_is_read(body: &str) -> bool {
    let toks: Vec<_> = sqltext::tokenize(body, F).collect();
    if toks.iter().any(|t| t.kind == TokenKind::Punct(b'=')) {
        return false;
    }
    let name_at = if toks
        .get(2)
        .is_some_and(|t| t.kind == TokenKind::Punct(b'.'))
    {
        3
    } else {
        1
    };
    let Some(name) = toks.get(name_at).map(|t| {
        t.text(body)
            .trim_matches(['"', '`', '[', ']', '\''])
            .to_ascii_lowercase()
    }) else {
        return true;
    };
    let has_arg = toks
        .get(name_at + 1)
        .is_some_and(|t| t.kind == TokenKind::Punct(b'('));
    pragma_allowed_read_only(&name, has_arg)
}

/// Lexical read-only checks that must happen before the statement is prepared.
fn check_read_only_text(body: &str) -> DriverResult<()> {
    match sqltext::first_keyword(body, F).as_deref() {
        Some(kw @ ("ATTACH" | "DETACH" | "VACUUM")) => {
            return Err(violation(&format!("{kw} is not allowed in read-only mode")));
        }
        Some("PRAGMA") if !pragma_is_read(body) => {
            return Err(violation(
                "PRAGMA assignments and side-effect PRAGMAs are not allowed in read-only mode",
            ));
        }
        _ => {}
    }
    Ok(())
}

fn check_read_only(stmt: &Statement<'_>) -> DriverResult<()> {
    if !stmt.readonly() {
        return Err(violation(
            "statement writes to the database (read-only mode)",
        ));
    }
    Ok(())
}

fn storage_type_name(v: &DbValue) -> Option<&'static str> {
    Some(match v {
        DbValue::Int64(_) => "INTEGER",
        DbValue::Float64(_) => "REAL",
        DbValue::Text(_) => "TEXT",
        DbValue::Bytes(_) => "BLOB",
        _ => return None,
    })
}

pub fn execute(
    conn: &Connection,
    sql: &str,
    limit: usize,
    offset: usize,
    read_only: bool,
) -> DriverResult<QueryResultPage> {
    let started = Instant::now();
    let body = sqltext::trim_statement(sql, F);
    if body.is_empty() {
        return Err(invalid("empty statement"));
    }
    if read_only {
        check_read_only_text(body)?;
    }
    // Declared before the statement so they are dropped (authorizer removed, then query_only
    // restored) after it.
    let _query_only = if read_only {
        Some(QueryOnly::enable(conn)?)
    } else {
        None
    };
    let _authorizer = read_only.then(|| ReadOnlyAuthorizer::install(conn));
    let mut stmt = prepare_single(conn, body).map_err(|e| {
        if read_only && e.message.contains("not authorized") {
            violation("statement is not allowed in read-only mode")
        } else {
            e
        }
    })?;
    if stmt.parameter_count() > 0 {
        return Err(invalid(
            "bound parameters are not supported by ExecuteQuery",
        ));
    }
    if read_only {
        check_read_only(&stmt)?;
    }
    let before = conn.total_changes();
    let mut page = QueryResultPage {
        columns: Vec::new(),
        rows: Vec::new(),
        affected_rows: 0,
        elapsed_ms: 0,
        has_more: false,
        executed_sql: redact(body),
    };
    if stmt.column_count() == 0 {
        stmt.raw_execute().map_err(query_failed)?;
    } else {
        let (columns, kinds): (Vec<_>, Vec<_>) = stmt
            .columns()
            .iter()
            .map(|c| {
                let col = QueryColumn {
                    name: c.name().to_string(),
                    type_name: c.decl_type().unwrap_or_default().to_string(),
                    comment: None,
                };
                (col, value::decl_kind(c.decl_type()))
            })
            .unzip();
        page.columns = columns;
        collect_rows(
            &mut stmt,
            &kinds,
            paging::effective_limit(limit),
            offset,
            &mut page,
        )?;
        for (i, col) in page.columns.iter_mut().enumerate() {
            if col.type_name.is_empty() {
                let inferred = page.rows.iter().find_map(|r| storage_type_name(&r[i]));
                col.type_name = inferred.unwrap_or_default().to_string();
            }
        }
    }
    if conn.total_changes() > before {
        page.affected_rows = conn.changes();
    }
    page.elapsed_ms = elapsed_ms(started);
    Ok(page)
}

fn collect_rows(
    stmt: &mut Statement<'_>,
    kinds: &[DeclKind],
    limit: usize,
    offset: usize,
    page: &mut QueryResultPage,
) -> DriverResult<()> {
    let mut rows = stmt.raw_query();
    for _ in 0..offset {
        if rows.next().map_err(query_failed)?.is_none() {
            return Ok(());
        }
    }
    let mut bytes = 0usize;
    while let Some(row) = rows.next().map_err(query_failed)? {
        if page.rows.len() == limit {
            page.has_more = true;
            break;
        }
        let values = kinds
            .iter()
            .enumerate()
            .map(|(i, kind)| row.get_ref(i).map(|v| value::to_db_value(v, *kind)))
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(query_failed)?;
        let size = paging::approx_row_size(&values);
        if size > MAX_DRIVER_FRAME_BYTES {
            return Err(DriverError::new(
                codes::FRAME_TOO_LARGE,
                format!(
                    "row {} is about {size} bytes, over the {MAX_DRIVER_FRAME_BYTES}-byte frame limit",
                    offset + page.rows.len()
                ),
            ));
        }
        if !page.rows.is_empty() && bytes + size > PAGE_BYTE_BUDGET {
            page.has_more = true;
            break;
        }
        bytes += size;
        page.rows.push(values);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::testutil::*;
    use atelier_db_proto::{DbDriverRequest, DbDriverResponse, DbValue};
    use drv_common::codes;

    const SETUP: &str = "CREATE TABLE items(id INTEGER PRIMARY KEY, name TEXT, flag BOOLEAN, \
                         meta JSON, at DATETIME, d DATE, t TIME, blob BLOB, score REAL)";

    #[tokio::test]
    async fn type_mapping_by_decltype() {
        run(|mut c| async move {
            let m = cfg(&[("path", ":memory:")]);
            sql_ok(&mut c, &m, SETUP).await;
            let ins = sql_ok(
                &mut c,
                &m,
                "INSERT INTO items VALUES (1, 'a', 1, '{ \"k\": [1, 2] }', '2024-01-15 10:23:45', \
                 '2024-01-15', '10:23:45', x'00ff', 1.5), \
                 (2, NULL, 0, 'oops', 'later', 'x', 'y', NULL, NULL)",
            )
            .await;
            assert_eq!(ins.affected_rows, 2);
            assert!(ins.columns.is_empty() && ins.rows.is_empty());
            let p = sql_ok(&mut c, &m, "SELECT * FROM items ORDER BY id").await;
            let types: Vec<_> = p.columns.iter().map(|c| c.type_name.as_str()).collect();
            assert_eq!(
                types,
                [
                    "INTEGER", "TEXT", "BOOLEAN", "JSON", "DATETIME", "DATE", "TIME", "BLOB",
                    "REAL"
                ]
            );
            assert_eq!(
                p.rows[0],
                vec![
                    DbValue::Int64(1),
                    DbValue::Text("a".into()),
                    DbValue::Bool(true),
                    DbValue::Json(r#"{"k":[1,2]}"#.into()),
                    DbValue::Timestamp("2024-01-15T10:23:45".into()),
                    DbValue::Date("2024-01-15".into()),
                    DbValue::Time("10:23:45".into()),
                    DbValue::Bytes(vec![0, 255]),
                    DbValue::Float64(1.5),
                ]
            );
            assert_eq!(p.rows[1][2], DbValue::Bool(false));
            assert_eq!(p.rows[1][3], DbValue::Text("oops".into()));
            assert_eq!(p.rows[1][4], DbValue::Text("later".into()));
            assert_eq!(p.rows[1][1], DbValue::Null);
            // Expression columns have no declared type: inferred from the storage class.
            let p = sql_ok(&mut c, &m, "SELECT 1 + 1 AS two, 'x' || 'y', NULL").await;
            let types: Vec<_> = p.columns.iter().map(|c| c.type_name.as_str()).collect();
            assert_eq!(types, ["INTEGER", "TEXT", ""]);
            assert_eq!(p.columns[0].name, "two");
            assert!(!p.has_more);
            assert_eq!(p.executed_sql, "SELECT 1 + 1 AS two, 'x' || 'y', NULL");
        })
        .await;
    }

    #[tokio::test]
    async fn paging_and_has_more() {
        run(|mut c| async move {
            let m = cfg(&[("path", ":memory:")]);
            sql_ok(&mut c, &m, "CREATE TABLE n(i INTEGER)").await;
            sql_ok(
                &mut c,
                &m,
                "WITH RECURSIVE s(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM s WHERE i < 1200) \
                 INSERT INTO n SELECT i FROM s",
            )
            .await;
            let q = "SELECT i FROM n ORDER BY i;";
            let p = page(c.call(&exec_page(&m, q, 500, 1000, true)).await.unwrap());
            assert_eq!(p.rows.len(), 200);
            assert!(!p.has_more);
            assert_eq!(p.rows[0], vec![DbValue::Int64(1001)]);
            assert_eq!(p.executed_sql, "SELECT i FROM n ORDER BY i");
            let p = page(c.call(&exec_page(&m, q, 500, 500, true)).await.unwrap());
            assert_eq!(p.rows.len(), 500);
            assert!(p.has_more);
            let p = page(c.call(&exec_page(&m, q, 0, 0, true)).await.unwrap());
            assert_eq!(p.rows.len(), 500, "limit 0 means 500");
            assert!(p.has_more);
            let p = page(c.call(&exec_page(&m, q, 50_000, 0, true)).await.unwrap());
            assert_eq!(p.rows.len(), 1200, "clamped to 10k, fewer rows exist");
            assert!(!p.has_more);
            let p = page(c.call(&exec_page(&m, q, 10, 5000, true)).await.unwrap());
            assert!(p.rows.is_empty() && !p.has_more);
            // An existing LIMIT is respected; stepping pages within it.
            let p = page(
                c.call(&exec_page(
                    &m,
                    "SELECT i FROM n ORDER BY i LIMIT 7",
                    5,
                    5,
                    true,
                ))
                .await
                .unwrap(),
            );
            assert_eq!(p.rows.len(), 2);
            assert!(!p.has_more);
        })
        .await;
    }

    #[tokio::test]
    async fn page_is_cut_at_16_mib() {
        run(|mut c| async move {
            let m = cfg(&[("path", ":memory:")]);
            sql_ok(
                &mut c,
                &m,
                "CREATE TABLE big(id INTEGER PRIMARY KEY, b BLOB)",
            )
            .await;
            sql_ok(
                &mut c,
                &m,
                "WITH RECURSIVE s(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM s WHERE i < 24) \
                 INSERT INTO big SELECT i, zeroblob(1048576) FROM s",
            )
            .await;
            let q = "SELECT id, b FROM big ORDER BY id";
            let first = page(c.call(&exec_page(&m, q, 100, 0, true)).await.unwrap());
            assert!(first.has_more);
            assert!(
                first.rows.len() >= 10 && first.rows.len() < 16,
                "{}",
                first.rows.len()
            );
            let next = first.rows.len();
            let second = page(c.call(&exec_page(&m, q, 100, next, true)).await.unwrap());
            assert!(!second.has_more);
            assert_eq!(first.rows.len() + second.rows.len(), 24);
            assert_eq!(second.rows[0][0], DbValue::Int64(next as i64 + 1));
        })
        .await;
    }

    #[tokio::test]
    async fn read_only_rejects_writes_attach_and_vacuum_into() {
        let dir = TempDir::new();
        let path = dir.file("ro.sqlite");
        let attached = dir.file("other.sqlite");
        let vacuumed = dir.file("copy.sqlite");
        run(|mut c| async move {
            let f = cfg(&[("path", &path), ("create_if_missing", "1")]);
            sql_ok(&mut c, &f, "CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)").await;
            sql_ok(&mut c, &f, "INSERT INTO t VALUES (1, 'a')").await;
            for sql in [
                "UPDATE t SET v = 'b' WHERE id = 1".to_string(),
                "DELETE FROM t WHERE id = 1".to_string(),
                "INSERT INTO t VALUES (2, 'x') RETURNING id".to_string(),
                "CREATE TABLE u(x)".to_string(),
                "DROP TABLE t".to_string(),
                format!("ATTACH DATABASE '{attached}' AS other"),
                "DETACH DATABASE other".to_string(),
                format!("VACUUM INTO '{vacuumed}'"),
                "VACUUM".to_string(),
                "PRAGMA query_only = OFF".to_string(),
                "PRAGMA foreign_keys = OFF".to_string(),
                "PRAGMA user_version(5)".to_string(),
                "PRAGMA optimize".to_string(),
                "WITH x AS (SELECT 1) DELETE FROM t".to_string(),
            ] {
                let resp = c.call(&exec(&f, &sql, true)).await.unwrap();
                assert_eq!(err_code(&resp), codes::READ_ONLY_VIOLATION, "{sql}");
            }
            assert!(!std::path::Path::new(&attached).exists());
            assert!(!std::path::Path::new(&vacuumed).exists());
            // Reads still work, and read PRAGMAs are allowed.
            for sql in [
                "SELECT v FROM t",
                "PRAGMA table_info(t)",
                "PRAGMA main.index_list('t')",
                "PRAGMA user_version",
                "EXPLAIN QUERY PLAN SELECT * FROM t",
                "WITH x AS (SELECT 1 AS a) SELECT a FROM x",
            ] {
                let p = page(c.call(&exec(&f, sql, true)).await.unwrap());
                assert!(!p.columns.is_empty(), "{sql}");
            }
            let p = sql_ok(&mut c, &f, "SELECT v FROM t").await;
            assert_eq!(p.rows, vec![vec![DbValue::Text("a".into())]]);
            // query_only is restored after a read-only call: writes work again.
            let p = sql_ok(&mut c, &f, "UPDATE t SET v = 'c'").await;
            assert_eq!(p.affected_rows, 1);
            // config.read_only forces read-only even if the request does not ask for it.
            let mut locked = f.clone();
            locked.read_only = true;
            let resp = c
                .call(&exec(&locked, "DELETE FROM t", false))
                .await
                .unwrap();
            assert_eq!(err_code(&resp), codes::READ_ONLY_VIOLATION);
        })
        .await;
    }

    #[tokio::test]
    async fn statement_shape_errors() {
        run(|mut c| async move {
            let m = cfg(&[("path", ":memory:")]);
            sql_ok(&mut c, &m, "CREATE TABLE t(x)").await;
            for sql in [
                "SELECT 1; SELECT 2",
                "INSERT INTO t VALUES (1); DROP TABLE t",
                "CREATE TABLE z(a); INSERT INTO z VALUES (1)",
                "SELECT 1; garbage here",
            ] {
                let resp = c.call(&exec(&m, sql, false)).await.unwrap();
                assert_eq!(err_code(&resp), codes::INVALID_REQUEST, "{sql}");
            }
            let p = sql_ok(&mut c, &m, "SELECT count(*) FROM t").await;
            assert_eq!(
                p.rows[0][0],
                DbValue::Int64(0),
                "nothing from a rejected script ran"
            );
            for sql in ["", "  ;  ", "-- just a comment", "SELECT ?1"] {
                let resp = c.call(&exec(&m, sql, false)).await.unwrap();
                assert_eq!(err_code(&resp), codes::INVALID_REQUEST, "{sql:?}");
            }
            let resp = c
                .call(&exec(&m, "SELECT * FROM missing", false))
                .await
                .unwrap();
            assert_eq!(err_code(&resp), codes::QUERY_FAILED);
            // Trailing semicolons and comments are fine; triggers with `;` are one statement.
            sql_ok(&mut c, &m, "SELECT 1; -- done\n;").await;
            sql_ok(
                &mut c,
                &m,
                "CREATE TRIGGER trg AFTER INSERT ON t BEGIN SELECT 1; SELECT ';'; END;",
            )
            .await;
            let p = sql_ok(&mut c, &m, "INSERT INTO t VALUES (';')").await;
            assert_eq!(p.affected_rows, 1);
            // DDL after DML reports 0 affected rows, not the stale change count.
            let p = sql_ok(&mut c, &m, "CREATE TABLE u(y)").await;
            assert_eq!(p.affected_rows, 0);
        })
        .await;
    }

    #[tokio::test]
    async fn credentials_in_executed_sql_and_errors_are_redacted() {
        run(|mut c| async move {
            let m = cfg(&[("path", ":memory:")]);
            let p = sql_ok(
                &mut c,
                &m,
                "SELECT 'ALTER ROLE app PASSWORD $pw$hunter2$pw$' AS a, 'CREATE USER u IDENTIFIED BY `hunter2`' AS b",
            )
            .await;
            assert!(!p.executed_sql.contains("hunter2"), "{}", p.executed_sql);
            assert!(p.executed_sql.contains("PASSWORD $pw$***$pw$"));
            assert!(p.executed_sql.contains("IDENTIFIED BY `***`"));
            let resp = c
                .call(&exec(&m, "SELECT * FROM \"PASSWORD hunter2\"", false))
                .await
                .unwrap();
            let DbDriverResponse::Error { code, message } = resp else {
                panic!("expected an error")
            };
            assert_eq!(code, codes::QUERY_FAILED);
            assert!(!message.contains("hunter2"), "{message}");
        })
        .await;
    }

    fn scalar(resp: DbDriverResponse) -> DbValue {
        page(resp).rows.remove(0).remove(0)
    }

    #[tokio::test]
    async fn read_only_pragma_assignments_do_not_change_the_cached_connection() {
        let dir = TempDir::new();
        let path = dir.file("pragma.sqlite");
        run(|mut c| async move {
            let f = cfg(&[("path", &path), ("create_if_missing", "1")]);
            sql_ok(&mut c, &f, "CREATE TABLE t(id INTEGER PRIMARY KEY)").await;
            let read = |name: &str| exec(&f, &format!("PRAGMA {name}"), true);
            assert_eq!(
                scalar(c.call(&read("foreign_keys")).await.unwrap()),
                DbValue::Int64(1)
            );
            assert_eq!(
                scalar(c.call(&read("recursive_triggers")).await.unwrap()),
                DbValue::Int64(0)
            );
            for sql in [
                "PRAGMA foreign_keys = OFF",
                "PRAGMA main.foreign_keys = 0",
                "PRAGMA \"foreign_keys\" = false",
                "PRAGMA foreign_keys(0)",
                "pragma Foreign_Keys=off",
                "PRAGMA recursive_triggers = ON",
                "PRAGMA ignore_check_constraints = ON",
            ] {
                let resp = c.call(&exec(&f, sql, true)).await.unwrap();
                assert_eq!(err_code(&resp), codes::READ_ONLY_VIOLATION, "{sql}");
                assert_eq!(
                    scalar(c.call(&read("foreign_keys")).await.unwrap()),
                    DbValue::Int64(1),
                    "{sql} changed foreign_keys on the cached connection"
                );
                assert_eq!(
                    scalar(c.call(&read("recursive_triggers")).await.unwrap()),
                    DbValue::Int64(0),
                    "{sql}"
                );
                assert_eq!(
                    scalar(c.call(&read("ignore_check_constraints")).await.unwrap()),
                    DbValue::Int64(0),
                    "{sql}"
                );
            }
            // The same connection still accepts writes and read PRAGMAs afterwards.
            sql_ok(&mut c, &f, "INSERT INTO t VALUES (1)").await;
            let p = page(
                c.call(&exec(&f, "PRAGMA table_info(t)", true))
                    .await
                    .unwrap(),
            );
            assert_eq!(p.rows.len(), 1);
        })
        .await;
    }

    fn file_state(path: &str) -> Option<Vec<u8>> {
        std::fs::read(path).ok()
    }

    #[tokio::test]
    async fn read_only_requests_never_create_or_seed_files() {
        let dir = TempDir::new();
        let missing = dir.file("sub/missing.sqlite");
        let empty = dir.file("empty.sqlite");
        rusqlite::Connection::open(&empty)
            .unwrap()
            .execute_batch("PRAGMA user_version = 0")
            .unwrap();
        let empty_before = file_state(&empty);
        run(|mut c| async move {
            // A read-only request never creates the file of a create_if_missing config.
            let f = cfg(&[("path", &missing), ("create_if_missing", "1")]);
            let resp = c.call(&exec(&f, "SELECT 1", true)).await.unwrap();
            assert_eq!(err_code(&resp), codes::CONNECTION_FAILED);
            // Neither does any request on a read-only connection, demo or not.
            for extra in [("create_if_missing", "1"), ("demo_seed", "1")] {
                let mut locked = cfg(&[("path", &missing), extra]);
                locked.read_only = true;
                for req in [
                    DbDriverRequest::TestConnection {
                        config: locked.clone(),
                    },
                    DbDriverRequest::ListSchemas {
                        config: locked.clone(),
                    },
                    exec(&locked, "SELECT 1", false),
                ] {
                    let resp = c.call(&req).await.unwrap();
                    assert_eq!(err_code(&resp), codes::CONNECTION_FAILED, "{extra:?}");
                }
            }
            assert!(!std::path::Path::new(&missing).exists());
            assert!(!std::path::Path::new(&missing).parent().unwrap().exists());

            // An existing empty database behind a read-only demo connection is opened with
            // SQLITE_OPEN_READ_ONLY: not seeded, writes fail, file untouched.
            let mut locked = cfg(&[("path", &empty), ("demo_seed", "1")]);
            locked.read_only = true;
            match c
                .call(&DbDriverRequest::ListSchemas {
                    config: locked.clone(),
                })
                .await
                .unwrap()
            {
                DbDriverResponse::Schemas { tables, .. } => assert!(tables.is_empty()),
                other => panic!("unexpected {other:?}"),
            }
            let p = page(
                c.call(&exec(&locked, "SELECT count(*) FROM sqlite_schema", false))
                    .await
                    .unwrap(),
            );
            assert_eq!(p.rows[0][0], DbValue::Int64(0));
            let resp = c
                .call(&exec(&locked, "CREATE TABLE x(a)", false))
                .await
                .unwrap();
            assert_eq!(err_code(&resp), codes::READ_ONLY_VIOLATION);
            // A read-only request on a plain write-capable config does not touch it either.
            let plain = cfg(&[("path", &empty)]);
            let p = page(
                c.call(&exec(&plain, "SELECT count(*) FROM sqlite_schema", true))
                    .await
                    .unwrap(),
            );
            assert_eq!(p.rows[0][0], DbValue::Int64(0));
            assert_eq!(
                file_state(&empty),
                empty_before,
                "read-only access modified the file"
            );

            // A read-only first request never creates or seeds a write-capable demo config.
            let fresh = cfg(&[("path", &missing), ("demo_seed", "1")]);
            let resp = c.call(&exec(&fresh, "SELECT 1", true)).await.unwrap();
            assert_eq!(err_code(&resp), codes::CONNECTION_FAILED);
            assert!(!std::path::Path::new(&missing).exists());
            let demo = cfg(&[("path", &empty), ("demo_seed", "1")]);
            let resp = c
                .call(&exec(&demo, "SELECT count(*) FROM customers", true))
                .await
                .unwrap();
            assert_eq!(err_code(&resp), codes::QUERY_FAILED, "not seeded yet");
            assert_eq!(file_state(&empty), empty_before);
            // A write-capable request seeds it; read-only queries then see the data.
            assert!(matches!(
                c.call(&DbDriverRequest::TestConnection {
                    config: demo.clone()
                })
                .await
                .unwrap(),
                DbDriverResponse::Ok { .. }
            ));
            let p = page(
                c.call(&exec(&demo, "SELECT count(*) FROM customers", true))
                    .await
                    .unwrap(),
            );
            assert!(matches!(p.rows[0][0], DbValue::Int64(n) if n > 0));
            let resp = c
                .call(&exec(&demo, "DELETE FROM customers", true))
                .await
                .unwrap();
            assert_eq!(err_code(&resp), codes::READ_ONLY_VIOLATION);
        })
        .await;
    }

    #[tokio::test]
    async fn writable_metadata_never_creates_or_seeds() {
        let dir = TempDir::new();
        let missing = dir.file("sub/missing.db");
        run(|mut c| async move {
            for option in [("create_if_missing", "true"), ("demo_seed", "true")] {
                let cfg = cfg(&[("path", &missing), option]);
                for req in [
                    DbDriverRequest::ListSchemas {
                        config: cfg.clone(),
                    },
                    describe(&cfg, "customers"),
                ] {
                    assert_eq!(
                        err_code(&c.call(&req).await.unwrap()),
                        codes::CONNECTION_FAILED
                    );
                    assert!(!std::path::Path::new(&missing).parent().unwrap().exists());
                }
            }
            let demo = cfg(&[("path", ":memory:"), ("demo_seed", "true")]);
            let count = "SELECT count(*) FROM sqlite_schema";
            assert_eq!(
                sql_ok(&mut c, &demo, count).await.rows[0][0],
                DbValue::Int64(0)
            );
            let result = c
                .call(&DbDriverRequest::ListSchemas {
                    config: demo.clone(),
                })
                .await
                .unwrap();
            assert!(
                matches!(result, DbDriverResponse::Schemas { tables, .. } if tables.is_empty())
            );
            assert!(matches!(
                c.call(&DbDriverRequest::TestConnection {
                    config: demo.clone()
                })
                .await
                .unwrap(),
                DbDriverResponse::Ok { .. }
            ));
            assert_eq!(
                sql_ok(&mut c, &demo, "SELECT count(*) FROM customers")
                    .await
                    .rows[0][0],
                DbValue::Int64(50)
            );
        })
        .await;
    }

    #[test]
    fn read_only_transaction_control_preserves_active_transaction() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch("BEGIN; SAVEPOINT pending").unwrap();
        for sql in [
            "COMMIT",
            "ROLLBACK",
            "SAVEPOINT other",
            "RELEASE pending",
            "ROLLBACK TO pending",
        ] {
            let err = super::execute(&conn, sql, 1, 0, true).unwrap_err();
            assert_eq!(err.code, codes::READ_ONLY_VIOLATION);
            assert!(!conn.is_autocommit());
        }
        conn.execute_batch("RELEASE pending; ROLLBACK").unwrap();
    }

    #[test]
    fn authorizer_denies_state_changes_at_prepare_time_and_is_removed() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys = ON; CREATE TABLE t(a)")
            .unwrap();
        let fk = |c: &rusqlite::Connection| {
            c.query_row("PRAGMA foreign_keys", [], |r| r.get::<_, i64>(0))
                .unwrap()
        };
        {
            let _guard = super::ReadOnlyAuthorizer::install(&conn);
            for sql in [
                "PRAGMA foreign_keys = OFF",
                "PRAGMA foreign_keys(0)",
                "PRAGMA optimize",
                "INSERT INTO t VALUES (1)",
                "CREATE TEMP TABLE x(a)",
                "ATTACH ':memory:' AS other",
                "DROP TABLE t",
            ] {
                let e = conn.prepare(sql).err().unwrap_or_else(|| panic!("{sql}"));
                assert!(e.to_string().contains("not authorized"), "{sql}: {e}");
            }
            assert_eq!(fk(&conn), 1);
            for sql in [
                "SELECT a FROM t",
                "PRAGMA table_info(t)",
                "PRAGMA user_version",
            ] {
                conn.prepare(sql).unwrap_or_else(|e| panic!("{sql}: {e}"));
            }
        }
        conn.execute_batch("PRAGMA foreign_keys = OFF").unwrap();
        assert_eq!(fk(&conn), 0, "authorizer removed after the request");
    }

    #[test]
    fn open_disables_dqs_dml_double_quoted_string_fallback() {
        let opts = crate::connect::OpenOptions {
            path: crate::connect::MEMORY_PATH.into(),
            create_if_missing: false,
            demo_seed: false,
            busy_timeout_ms: 5000,
            read_only: false,
        };
        let conn = crate::connect::open(&opts).unwrap();
        conn.execute_batch("CREATE TABLE t (id INTEGER PRIMARY KEY); INSERT INTO t VALUES (1)")
            .unwrap();
        let err = super::execute(
            &conn,
            "DELETE FROM t WHERE \"missing\" = 'missing'",
            1,
            0,
            false,
        )
        .unwrap_err();
        assert_eq!(err.code, codes::QUERY_FAILED);
        let count: i64 = conn
            .query_row("SELECT count(*) FROM t", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 1);
    }
}
