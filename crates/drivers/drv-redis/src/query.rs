//! `ExecuteQuery`: one redis-cli style command line → result table (plan §3.9).
//!
//! Order: tokenize → hard block list / read-only allow list (before any connection) → execute.
//! `SLOWLOG GET`, `CLIENT LIST`, `INFO` and `ATELIER.BIGKEYS` get dedicated table shapes; every
//! other reply goes through [`crate::value::reply_table`].

use crate::command::{self, BIGKEYS, upper};
use crate::connect::{Fail, Outcome};
use crate::keys;
use crate::value::{self, Table, text_of};
use atelier_db_proto::{DbValue, QueryResultPage};
use drv_common::{DriverError, codes, paging};
use redis::Value;
use redis::aio::MultiplexedConnection;

/// A command line that passed policy checks.
pub struct Prepared {
    pub args: Vec<Vec<u8>>,
    pub display: String,
}

pub fn prepare(line: &str, read_only: bool, prod: bool) -> drv_common::DriverResult<Prepared> {
    let args = command::tokenize(line)?;
    command::check_policy(&args, read_only, prod)?;
    if upper(&args, 0) == BIGKEYS {
        command::parse_bigkeys(&args)?;
    }
    let display = command::display_command(&args);
    Ok(Prepared { args, display })
}

/// Executes a prepared command; returns the table, `affected_rows` and a note appended to
/// `executed_sql` (BIGKEYS progress).
pub async fn run(
    conn: &mut MultiplexedConnection,
    p: &Prepared,
) -> Outcome<(Table, u64, Option<String>)> {
    let name = upper(&p.args, 0);
    let sub = upper(&p.args, 1);
    if name == BIGKEYS {
        let a = command::parse_bigkeys(&p.args)?;
        let (top, scanned, stop) = keys::bigkeys(conn, &a).await?;
        let note = format!("-- scanned {scanned} keys ({})", stop.label());
        return Ok((keys::bigkeys_table(&top), scanned as u64, Some(note)));
    }
    let mut c = redis::cmd(&name);
    for a in &p.args[1..] {
        c.arg(a.as_slice());
    }
    let reply: Value = c.query_async(conn).await?;
    value::check_error(&reply)?;
    let table = match (name.as_str(), sub.as_str()) {
        ("SLOWLOG", "GET") => value::slowlog_table(&value::parse_slowlog(&reply)?),
        ("CLIENT", "LIST") => value::client_list_table(&text_or_err(&reply, "CLIENT LIST")?),
        ("INFO", _) => value::info_table(&text_or_err(&reply, "INFO")?),
        ("CONFIG", "GET") => value::config_get_table(&reply)?,
        _ => value::reply_table(&reply)?,
    };
    Ok((table, 0, None))
}

fn text_or_err(v: &Value, what: &str) -> Outcome<String> {
    text_of(v).ok_or_else(|| {
        Fail::Driver(DriverError::new(
            codes::QUERY_FAILED,
            format!("unexpected {what} reply shape"),
        ))
    })
}

/// Applies `offset`/`limit` (0 → 500, max 10 000) and the 16 MiB byte budget to in-memory rows.
pub fn page_rows(
    rows: Vec<Vec<DbValue>>,
    limit: usize,
    offset: usize,
) -> (Vec<Vec<DbValue>>, bool) {
    let limit = paging::effective_limit(limit);
    let total = rows.len();
    let mut out = Vec::new();
    let mut bytes = 0usize;
    for row in rows.into_iter().skip(offset) {
        if out.len() == limit {
            return (out, true);
        }
        bytes += value::row_size(&row);
        if bytes > paging::PAGE_BYTE_BUDGET && !out.is_empty() {
            return (out, true);
        }
        out.push(row);
    }
    let has_more = offset.saturating_add(out.len()) < total;
    (out, has_more)
}

pub fn page(
    table: Table,
    limit: usize,
    offset: usize,
    affected_rows: u64,
    executed_sql: String,
    elapsed_ms: u64,
) -> QueryResultPage {
    let (rows, has_more) = page_rows(table.rows, limit, offset);
    QueryResultPage {
        columns: table.columns,
        rows,
        affected_rows,
        elapsed_ms,
        has_more,
        executed_sql,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rows(n: usize) -> Vec<Vec<DbValue>> {
        (0..n).map(|i| vec![DbValue::Int64(i as i64)]).collect()
    }

    #[test]
    fn paging_in_memory() {
        let (r, more) = page_rows(rows(1200), 500, 1000);
        assert_eq!((r.len(), more), (200, false));
        assert_eq!(r[0][0], DbValue::Int64(1000));
        let (r, more) = page_rows(rows(1200), 0, 0);
        assert_eq!((r.len(), more), (500, true));
        let (r, more) = page_rows(rows(3), 3, 0);
        assert_eq!((r.len(), more), (3, false));
        let (r, more) = page_rows(rows(3), 20_000, 5);
        assert_eq!((r.len(), more), (0, false));
        let (r, more) = page_rows(rows(20_000), 50_000, 0);
        assert_eq!((r.len(), more), (paging::MAX_LIMIT, true));
    }

    #[test]
    fn paging_byte_budget() {
        let big = vec![vec![DbValue::Text("x".repeat(6 << 20))]; 4];
        let (r, more) = page_rows(big, 10, 0);
        assert_eq!((r.len(), more), (2, true));
    }

    #[test]
    fn prepare_checks_policy_before_connecting() {
        assert_eq!(
            prepare("KEYS *", false, false).err().unwrap().code,
            codes::BLOCKED_BY_POLICY
        );
        assert_eq!(
            prepare("SET a b", true, false).err().unwrap().code,
            codes::READ_ONLY_VIOLATION
        );
        assert_eq!(
            prepare("ATELIER.BIGKEYS * 0", true, false)
                .err()
                .unwrap()
                .code,
            codes::INVALID_REQUEST
        );
        let p = prepare("GET \"a b\"", true, false).unwrap();
        assert_eq!(p.display, "GET \"a b\"");
    }
}
