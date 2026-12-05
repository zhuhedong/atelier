//! `ExecuteQuery` over HTTP (plan §2.4 / §3.8): one statement, paging, `readonly=2`.

use crate::http::{ChClient, LineReader, Req, parse_json_row, written_rows};
use crate::value::{parse_type, to_db_value};
use atelier_db_proto::{DbValue, QueryColumn, QueryResultPage};
use drv_common::paging::{self, PagePlan};
use drv_common::sqltext::{self, Flavor};
use drv_common::{DriverError, DriverResult, codes, elapsed_ms};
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Planned {
    pub sql: String,
    pub skip: usize,
    /// The statement has its own top-level `FORMAT`: rows are returned as raw text lines.
    pub user_format: bool,
}

pub fn plan(sql: &str, limit: usize, offset: usize) -> DriverResult<Planned> {
    let body = sqltext::trim_statement(sql, Flavor::ClickHouse);
    if body.is_empty() {
        return Err(DriverError::new(codes::INVALID_REQUEST, "empty statement"));
    }
    if sqltext::is_multi_statement(sql, Flavor::ClickHouse) {
        return Err(DriverError::new(
            codes::INVALID_REQUEST,
            "multiple statements are not allowed in one ExecuteQuery",
        ));
    }
    let user_format = sqltext::has_top_level_keyword(body, "FORMAT", Flavor::ClickHouse);
    let (sql, skip) = match paging::plan_page(sql, limit, offset, Flavor::ClickHouse) {
        PagePlan::Rewritten(s) => (s, 0),
        PagePlan::StreamSkip => (body.to_string(), offset),
    };
    Ok(Planned {
        sql,
        skip,
        user_format,
    })
}

fn string_list(line: &[u8]) -> DriverResult<Vec<String>> {
    Ok(parse_json_row(line)?
        .into_iter()
        .map(|v| match v {
            serde_json::Value::String(s) => s,
            other => other.to_string(),
        })
        .collect())
}

pub async fn execute(
    c: &ChClient,
    sql: &str,
    limit: usize,
    offset: usize,
    read_only: bool,
) -> DriverResult<QueryResultPage> {
    let started = Instant::now();
    let p = plan(sql, limit, offset)?;
    let resp = c
        .send(
            &p.sql,
            &Req {
                read_only,
                ..Req::default()
            },
        )
        .await?;
    let mut lines = LineReader::new(resp);
    let mut pc = PageCollector::new(p.skip, limit);
    let mut columns = Vec::new();
    let mut affected = 0;
    if p.user_format {
        columns.push(QueryColumn {
            name: "output".into(),
            type_name: "String".into(),
            comment: None,
        });
        while let Some(line) = lines.next_line().await? {
            if !pc.push(vec![DbValue::Text(
                String::from_utf8_lossy(&line).into_owned(),
            )]) {
                break;
            }
        }
    } else if let Some(first) = lines.next_line().await? {
        let names = string_list(&first)?;
        let types = match lines.next_line().await? {
            Some(l) => string_list(&l)?,
            None => vec!["String".to_string(); names.len()],
        };
        let parsed: Vec<_> = types.iter().map(|t| parse_type(t)).collect();
        columns = names
            .into_iter()
            .zip(types)
            .map(|(name, type_name)| QueryColumn {
                name,
                type_name,
                comment: None,
            })
            .collect();
        while let Some(line) = lines.next_line().await? {
            let row = parse_json_row(&line)?
                .into_iter()
                .zip(parsed.iter())
                .map(|(v, t)| to_db_value(t, v))
                .collect();
            if !pc.push(row) {
                break;
            }
        }
    } else {
        affected = written_rows(lines.header("X-ClickHouse-Summary").as_deref());
    }
    // Dropping the response closes the connection; the server cancels the rest of the query.
    drop(lines);
    let (rows, has_more) = pc.finish();
    Ok(QueryResultPage {
        columns,
        rows,
        affected_rows: affected,
        elapsed_ms: elapsed_ms(started),
        has_more,
        executed_sql: p.sql,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plans() {
        assert_eq!(
            plan("SELECT * FROM t;", 10, 20).unwrap(),
            Planned {
                sql: "SELECT * FROM t LIMIT 11 OFFSET 20".into(),
                skip: 0,
                user_format: false
            }
        );
        assert_eq!(
            plan("SELECT 1 FORMAT CSV", 10, 2).unwrap(),
            Planned {
                sql: "SELECT 1 FORMAT CSV".into(),
                skip: 2,
                user_format: true
            }
        );
        assert_eq!(
            plan("SELECT 1; SELECT 2", 1, 0).unwrap_err().code,
            codes::INVALID_REQUEST
        );
        assert_eq!(
            plan("SELECT 1 # c\n; DROP TABLE t", 1, 0).unwrap_err().code,
            codes::INVALID_REQUEST
        );
        assert_eq!(plan("  ", 1, 0).unwrap_err().code, codes::INVALID_REQUEST);
        assert!(plan("SELECT 'a\\';b'", 1, 0).is_ok());
    }
}
