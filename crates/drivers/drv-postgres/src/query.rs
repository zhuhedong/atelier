//! `ExecuteQuery`: single statement, paging, engine-level read-only (plan §2.4 / §3.6).

use crate::connect::pg_error;
use crate::value::RawValue;
use atelier_db_proto::{DbValue, QueryColumn, QueryResultPage};
use drv_common::paging::{self, PagePlan};
use drv_common::sqltext::{self, Flavor};
use drv_common::{DriverError, DriverResult, codes, elapsed_ms};
use futures_util::TryStreamExt;
use std::time::Instant;
use tokio_postgres::types::ToSql;
use tokio_postgres::{Client, RowStream, Statement};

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

    /// `(rows, has_more)`.
    pub fn finish(mut self) -> (Vec<Vec<DbValue>>, bool) {
        let more = self.truncated || self.rows.len() > self.limit;
        self.rows.truncate(self.limit);
        (self.rows, more)
    }
}

/// Rejects empty / multi-statement input; returns the statement to run and the rows to skip.
pub fn plan(sql: &str, limit: usize, offset: usize) -> DriverResult<(String, usize)> {
    let body = sqltext::trim_statement(sql, Flavor::Postgres);
    if body.is_empty() {
        return Err(DriverError::new(codes::INVALID_REQUEST, "empty statement"));
    }
    if sqltext::is_multi_statement(sql, Flavor::Postgres) {
        return Err(DriverError::new(
            codes::INVALID_REQUEST,
            "multiple statements are not allowed in one ExecuteQuery",
        ));
    }
    Ok(
        match paging::plan_page(sql, limit, offset, Flavor::Postgres) {
            PagePlan::Rewritten(s) => (s, 0),
            PagePlan::StreamSkip => (body.to_string(), offset),
        },
    )
}

fn no_params() -> std::iter::Empty<&'static dyn ToSql> {
    std::iter::empty()
}

fn columns(stmt: &Statement) -> Vec<QueryColumn> {
    stmt.columns()
        .iter()
        .map(|c| QueryColumn {
            name: c.name().to_string(),
            type_name: c.type_().name().to_string(),
            comment: None,
        })
        .collect()
}

/// Streams rows into `pc`; returns `rows_affected` when the stream was exhausted.
async fn collect(
    stream: RowStream,
    ncols: usize,
    pc: &mut PageCollector,
) -> DriverResult<Option<u64>> {
    let mut stream = std::pin::pin!(stream);
    while let Some(row) = stream
        .try_next()
        .await
        .map_err(|e| pg_error(&e, codes::QUERY_FAILED))?
    {
        let vals = (0..ncols)
            .map(|i| row.try_get::<_, RawValue>(i).map(|v| v.0))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| DriverError::new(codes::INTERNAL, e))?;
        if !pc.push(vals) {
            return Ok(None);
        }
    }
    Ok(stream.rows_affected())
}

pub async fn execute(
    client: &mut Client,
    sql: &str,
    limit: usize,
    offset: usize,
    read_only: bool,
) -> DriverResult<QueryResultPage> {
    let started = Instant::now();
    let (exec_sql, skip) = plan(sql, limit, offset)?;
    let q = |e: tokio_postgres::Error| pg_error(&e, codes::QUERY_FAILED);
    let mut pc = PageCollector::new(skip, limit);
    let (cols, affected) = if read_only {
        let tx = client
            .build_transaction()
            .read_only(true)
            .start()
            .await
            .map_err(q)?;
        let stmt = tx.prepare(&exec_sql).await.map_err(q)?;
        let cols = columns(&stmt);
        let affected = if cols.is_empty() {
            collect(
                tx.query_raw(&stmt, no_params()).await.map_err(q)?,
                0,
                &mut pc,
            )
            .await?
        } else {
            // A bounded portal: the server never produces more than skip + fetch rows.
            let max_rows = (skip + paging::fetch_count(limit)).min(i32::MAX as usize) as i32;
            let portal = tx.bind(&stmt, &[]).await.map_err(q)?;
            let stream = tx.query_portal_raw(&portal, max_rows).await.map_err(q)?;
            collect(stream, cols.len(), &mut pc).await?;
            None
        };
        tx.rollback().await.map_err(q)?;
        (cols, affected)
    } else {
        let stmt = client.prepare(&exec_sql).await.map_err(q)?;
        let cols = columns(&stmt);
        let stream = client.query_raw(&stmt, no_params()).await.map_err(q)?;
        let affected = collect(stream, cols.len(), &mut pc).await?;
        (cols, affected)
    };
    let (rows, has_more) = pc.finish();
    Ok(QueryResultPage {
        affected_rows: if cols.is_empty() {
            affected.unwrap_or(0)
        } else {
            0
        },
        columns: cols,
        rows,
        elapsed_ms: elapsed_ms(started),
        has_more,
        executed_sql: exec_sql,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(i: i64) -> Vec<DbValue> {
        vec![DbValue::Int64(i)]
    }

    #[test]
    fn plan_rewrites_or_streams() {
        assert_eq!(
            plan("SELECT * FROM t;", 10, 20).unwrap(),
            ("SELECT * FROM t LIMIT 11 OFFSET 20".to_string(), 0)
        );
        assert_eq!(
            plan(" EXPLAIN (FORMAT JSON) SELECT 1 ; -- x", 10, 3).unwrap(),
            ("EXPLAIN (FORMAT JSON) SELECT 1".to_string(), 3)
        );
        let e = plan("SELECT 1; DELETE FROM t", 10, 0).unwrap_err();
        assert_eq!(e.code, codes::INVALID_REQUEST);
        assert_eq!(
            plan(" ; -- c", 10, 0).unwrap_err().code,
            codes::INVALID_REQUEST
        );
        assert!(plan("SELECT $$a;b$$", 1, 0).is_ok());
    }

    #[test]
    fn collector_pages_and_flags_more() {
        let mut pc = PageCollector::new(2, 3);
        let mut fed = 0;
        for i in 0..100 {
            fed += 1;
            if !pc.push(row(i)) {
                break;
            }
        }
        assert_eq!(fed, 6, "2 skipped + limit + 1");
        let (rows, more) = pc.finish();
        assert_eq!(rows, vec![row(2), row(3), row(4)]);
        assert!(more);

        let mut pc = PageCollector::new(0, 5);
        assert!(pc.push(row(1)));
        let (rows, more) = pc.finish();
        assert_eq!(rows.len(), 1);
        assert!(!more);
    }

    #[test]
    fn collector_cuts_at_byte_budget() {
        let big = || vec![DbValue::Text("x".repeat(6 << 20))];
        let mut pc = PageCollector::new(0, 100);
        assert!(pc.push(big()));
        assert!(pc.push(big()));
        assert!(!pc.push(big()), "third 6 MiB row exceeds 16 MiB");
        let (rows, more) = pc.finish();
        assert_eq!(rows.len(), 2);
        assert!(more);
    }
}
