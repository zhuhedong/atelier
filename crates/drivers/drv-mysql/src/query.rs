//! `ExecuteQuery` (plan §2.4 / §3.7): one statement only (the client enables
//! `CLIENT_MULTI_STATEMENTS`), first-keyword whitelist + `START TRANSACTION READ ONLY` in
//! read-only mode, prepared statements with a text-protocol fallback.

use crate::connect::{er, my_error};
use crate::value::{to_db_value, type_name};
use atelier_db_proto::{DbValue, QueryColumn, QueryResultPage};
use drv_common::paging::{self, PagePlan};
use drv_common::sqltext::{self, Flavor, TokenKind};
use drv_common::{DriverError, DriverResult, codes, elapsed_ms};
use mysql_async::prelude::{Protocol, Queryable};
use mysql_async::{Conn, QueryResult};
use std::time::Instant;

/// Collects one page: skips `skip` rows, keeps at most `fetch_count(limit)`, cuts at the byte budget.
pub struct PageCollector {
    skip: usize,
    limit: usize,
    bytes: usize,
    rows: Vec<Vec<DbValue>>,
    truncated: bool,
}

impl PageCollector {
    pub fn new(skip: usize, limit: usize) -> Self {
        Self {
            skip,
            limit: paging::effective_limit(limit),
            bytes: 0,
            rows: Vec::new(),
            truncated: false,
        }
    }

    /// Offers one row; returns `false` once the page is complete and reading must stop.
    pub fn push(&mut self, row: Vec<DbValue>) -> bool {
        if self.skip > 0 {
            self.skip -= 1;
            return true;
        }
        let size = paging::approx_row_size(&row);
        if !self.rows.is_empty() && self.bytes + size > paging::PAGE_BYTE_BUDGET {
            self.truncated = true;
            return false;
        }
        self.bytes += size;
        self.rows.push(row);
        self.rows.len() <= self.limit
    }

    pub fn finish(mut self) -> (Vec<Vec<DbValue>>, bool) {
        let more = self.truncated || self.rows.len() > self.limit;
        self.rows.truncate(self.limit);
        (self.rows, more)
    }
}

const READ_ONLY_FIRST: [&str; 6] = ["SELECT", "WITH", "SHOW", "DESC", "DESCRIBE", "EXPLAIN"];
const WITH_MAIN: [&str; 5] = ["SELECT", "UPDATE", "DELETE", "INSERT", "REPLACE"];

/// Read-only whitelist (plan §2.4): the first keyword must be SELECT / WITH (whose main
/// statement is SELECT) / SHOW / DESC / DESCRIBE / EXPLAIN; `EXPLAIN ANALYZE` (executes the
/// statement) and top-level `INTO` (`INTO OUTFILE` writes files) are rejected.
pub fn check_read_only(sql: &str) -> DriverResult<()> {
    let deny = |why: &str| {
        Err(DriverError::new(
            codes::READ_ONLY_VIOLATION,
            format!("read-only mode: {why}"),
        ))
    };
    let first = sqltext::first_keyword(sql, Flavor::MySql).unwrap_or_default();
    if !READ_ONLY_FIRST.contains(&first.as_str()) {
        return deny("only SELECT, WITH … SELECT, SHOW, DESCRIBE and EXPLAIN are allowed");
    }
    let top: Vec<String> = sqltext::tokenize(sql, Flavor::MySql)
        .filter(|t| t.depth == 0 && t.kind == TokenKind::Word)
        .map(|t| t.text(sql).to_ascii_uppercase())
        .collect();
    if matches!(first.as_str(), "EXPLAIN" | "DESC" | "DESCRIBE")
        && top.iter().any(|w| w == "ANALYZE")
    {
        return deny("EXPLAIN ANALYZE executes the statement");
    }
    if top.iter().any(|w| w == "INTO") {
        return deny("SELECT … INTO is a write");
    }
    if first == "WITH"
        && top
            .iter()
            .skip(1)
            .find(|w| WITH_MAIN.contains(&w.as_str()))
            .is_some_and(|w| w != "SELECT")
    {
        return deny("WITH … must end in a SELECT");
    }
    Ok(())
}

/// Rejects empty / multi-statement input; returns the statement to run and the rows to skip.
pub fn plan(sql: &str, limit: usize, offset: usize) -> DriverResult<(String, usize)> {
    let body = sqltext::trim_statement(sql, Flavor::MySql);
    if body.is_empty() {
        return Err(DriverError::new(codes::INVALID_REQUEST, "empty statement"));
    }
    if sqltext::is_multi_statement(sql, Flavor::MySql) {
        return Err(DriverError::new(
            codes::INVALID_REQUEST,
            "multiple statements are not allowed in one ExecuteQuery",
        ));
    }
    Ok(match paging::plan_page(sql, limit, offset, Flavor::MySql) {
        PagePlan::Rewritten(s) => (s, 0),
        PagePlan::StreamSkip => (body.to_string(), offset),
    })
}

struct Outcome {
    columns: Vec<QueryColumn>,
    rows: Vec<Vec<DbValue>>,
    has_more: bool,
    affected: u64,
}

async fn collect<P: Protocol>(
    mut result: QueryResult<'_, 'static, P>,
    skip: usize,
    limit: usize,
) -> DriverResult<Outcome> {
    let q = |e: mysql_async::Error| my_error(&e, codes::QUERY_FAILED);
    let cols = result.columns().unwrap_or_else(|| Vec::new().into());
    if cols.is_empty() {
        let affected = result.affected_rows();
        result.drop_result().await.map_err(q)?;
        return Ok(Outcome {
            columns: Vec::new(),
            rows: Vec::new(),
            has_more: false,
            affected,
        });
    }
    let mut pc = PageCollector::new(skip, limit);
    while let Some(row) = result.next().await.map_err(q)? {
        let vals = row
            .unwrap()
            .into_iter()
            .zip(cols.iter())
            .map(|(v, c)| to_db_value(c, v))
            .collect();
        if !pc.push(vals) {
            break;
        }
    }
    // Any unread remainder is drained by mysql_async before the next command.
    drop(result);
    let (rows, has_more) = pc.finish();
    Ok(Outcome {
        columns: cols
            .iter()
            .map(|c| QueryColumn {
                name: c.name_str().into_owned(),
                type_name: type_name(c),
                comment: None,
            })
            .collect(),
        rows,
        has_more,
        affected: 0,
    })
}

async fn run(conn: &mut Conn, sql: &str, skip: usize, limit: usize) -> DriverResult<Outcome> {
    match conn.exec_iter(sql, ()).await {
        Ok(r) => collect(r, skip, limit).await,
        Err(mysql_async::Error::Server(e)) if e.code == er::UNSUPPORTED_PS => {
            let r = conn
                .query_iter(sql)
                .await
                .map_err(|e| my_error(&e, codes::QUERY_FAILED))?;
            collect(r, skip, limit).await
        }
        Err(e) => Err(my_error(&e, codes::QUERY_FAILED)),
    }
}

pub async fn execute(
    conn: &mut Conn,
    sql: &str,
    limit: usize,
    offset: usize,
    read_only: bool,
) -> DriverResult<QueryResultPage> {
    let started = Instant::now();
    let (exec_sql, skip) = plan(sql, limit, offset)?;
    let out = if read_only {
        check_read_only(&exec_sql)?;
        conn.query_drop("START TRANSACTION READ ONLY")
            .await
            .map_err(|e| my_error(&e, codes::QUERY_FAILED))?;
        let out = run(conn, &exec_sql, skip, limit).await;
        let rollback = conn.query_drop("ROLLBACK").await;
        let out = out?;
        rollback.map_err(|e| my_error(&e, codes::QUERY_FAILED))?;
        out
    } else {
        run(conn, &exec_sql, skip, limit).await?
    };
    Ok(QueryResultPage {
        columns: out.columns,
        rows: out.rows,
        affected_rows: out.affected,
        elapsed_ms: elapsed_ms(started),
        has_more: out.has_more,
        executed_sql: exec_sql,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_only_whitelist() {
        for ok in [
            "SELECT * FROM t",
            "  /* c */ select 1",
            "(SELECT 1) UNION (SELECT 2)",
            "WITH x AS (SELECT 1) SELECT * FROM x",
            "WITH x AS (DELETE FROM t) SELECT 1",
            "SHOW FULL PROCESSLIST",
            "DESC t",
            "DESCRIBE t",
            "EXPLAIN SELECT 1",
            "EXPLAIN FORMAT=JSON SELECT * FROM t",
            "SELECT * FROM t FOR UPDATE",
            "SELECT 'INTO' AS x",
        ] {
            assert!(check_read_only(ok).is_ok(), "{ok}");
        }
        for bad in [
            "UPDATE t SET a = 1",
            "DELETE FROM t",
            "INSERT INTO t VALUES (1)",
            "TABLE t",
            "VALUES ROW(1)",
            "CREATE TABLE t (a int)",
            "DROP TABLE t",
            "SET @a = 1",
            "CALL p()",
            "DO SLEEP(1)",
            "EXPLAIN ANALYZE SELECT * FROM t",
            "SELECT * FROM t INTO OUTFILE '/tmp/x'",
            "SELECT 1 INTO @v",
            "WITH x AS (SELECT 1) DELETE FROM t",
            "WITH x AS (SELECT 1) UPDATE t SET a = 1",
            "LOCK TABLES t WRITE",
            "/*!40101 DELETE FROM t */",
            "",
        ] {
            assert_eq!(
                check_read_only(bad).unwrap_err().code,
                codes::READ_ONLY_VIOLATION,
                "{bad}"
            );
        }
    }

    #[test]
    fn multi_statement_rejected() {
        for bad in [
            "SELECT 1; SELECT 2",
            "SELECT 1; DROP TABLE t",
            "SELECT 1 # c\n; DELETE FROM t",
            "SELECT 'a\\';' ; DELETE FROM t",
        ] {
            assert_eq!(
                plan(bad, 10, 0).unwrap_err().code,
                codes::INVALID_REQUEST,
                "{bad}"
            );
        }
        for ok in [
            "SELECT 1;",
            "SELECT ';'",
            "SELECT 'a\\'; b'",
            "SELECT 1 -- ; x",
        ] {
            assert!(plan(ok, 10, 0).is_ok(), "{ok}");
        }
        assert_eq!(plan("  ;", 10, 0).unwrap_err().code, codes::INVALID_REQUEST);
    }

    #[test]
    fn plan_rewrites_or_streams() {
        assert_eq!(
            plan("SELECT * FROM t", 10, 5).unwrap(),
            ("SELECT * FROM t LIMIT 11 OFFSET 5".to_string(), 0)
        );
        assert_eq!(
            plan("SELECT * FROM t LIMIT 3;", 10, 5).unwrap(),
            ("SELECT * FROM t LIMIT 3".to_string(), 5)
        );
        assert_eq!(
            plan("SHOW TABLES", 10, 2).unwrap(),
            ("SHOW TABLES".to_string(), 2)
        );
    }

    #[test]
    fn collector_pages() {
        let mut pc = PageCollector::new(1, 2);
        let mut fed = 0;
        for i in 0..10 {
            fed += 1;
            if !pc.push(vec![DbValue::Int64(i)]) {
                break;
            }
        }
        assert_eq!(fed, 4);
        let (rows, more) = pc.finish();
        assert_eq!(rows, vec![vec![DbValue::Int64(1)], vec![DbValue::Int64(2)]]);
        assert!(more);
    }
}
