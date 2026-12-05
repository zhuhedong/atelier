//! Result paging rules shared by SQL drivers (plan §2.4).

use crate::sqltext::{self, Flavor, TokenKind};
use atelier_db_proto::DbValue;

/// `limit == 0` means this many rows.
pub const DEFAULT_LIMIT: usize = 500;
/// Upper bound for one page.
pub const MAX_LIMIT: usize = 10_000;
/// Approximate encoded size after which a page is cut short (`has_more = true`); half of
/// `MAX_DRIVER_FRAME_BYTES` leaves room for encoding overhead.
pub const PAGE_BYTE_BUDGET: usize = 16 << 20;

/// `0` → [`DEFAULT_LIMIT`], otherwise clamped to [`MAX_LIMIT`].
pub fn effective_limit(limit: usize) -> usize {
    if limit == 0 {
        DEFAULT_LIMIT
    } else {
        limit.min(MAX_LIMIT)
    }
}

/// Rows to fetch for one page: `effective_limit + 1` (the extra row decides `has_more`).
pub fn fetch_count(limit: usize) -> usize {
    effective_limit(limit) + 1
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PagePlan {
    /// Execute this SQL instead; it already asks for `fetch_count(limit)` rows at `offset`.
    Rewritten(String),
    /// Execute the original statement unchanged, skip `offset` rows while streaming, then take
    /// `fetch_count(limit)` rows.
    StreamSkip,
}

const PAGEABLE: [&str; 4] = ["SELECT", "WITH", "VALUES", "TABLE"];
const WITH_MAIN: [&str; 8] = [
    "SELECT", "VALUES", "TABLE", "INSERT", "UPDATE", "DELETE", "MERGE", "REPLACE",
];
const HAS_LIMIT: [&str; 3] = ["LIMIT", "OFFSET", "FETCH"];
const NOT_REWRITABLE: [&str; 5] = ["FOR", "INTO", "FORMAT", "SETTINGS", "LOCK"];
const SET_OPS: [&str; 3] = ["UNION", "EXCEPT", "INTERSECT"];

/// Decides how to page one statement (call after rejecting multi-statement input).
///
/// - SQLite: always [`PagePlan::StreamSkip`] (statement stepping);
/// - top-level `SELECT` / `WITH … SELECT` / `VALUES` / `TABLE` without LIMIT/OFFSET/FETCH:
///   append ` LIMIT n+1 OFFSET o`; ClickHouse set operations are wrapped instead because their
///   trailing LIMIT binds to the last SELECT only;
/// - with a top-level LIMIT/OFFSET/FETCH: PG/ClickHouse wrap in
///   `SELECT * FROM (…) AS _atelier_page`; MySQL streams (derived tables reject duplicate names);
/// - FOR/INTO/FORMAT/SETTINGS/LOCK at top level, MySQL `VALUES`, and every other statement
///   (SHOW, EXPLAIN, PRAGMA, DESCRIBE, DML, …): stream.
///
/// Drivers must still stop reading after `fetch_count(limit)` rows regardless of the plan.
pub fn plan_page(sql: &str, limit: usize, offset: usize, f: Flavor) -> PagePlan {
    if f == Flavor::Sqlite {
        return PagePlan::StreamSkip;
    }
    let body = sqltext::trim_statement(sql, f);
    let Some(first) = sqltext::first_keyword(body, f) else {
        return PagePlan::StreamSkip;
    };
    if !PAGEABLE.contains(&first.as_str()) || (f == Flavor::MySql && first == "VALUES") {
        return PagePlan::StreamSkip;
    }
    let words: Vec<String> = sqltext::tokenize(body, f)
        .filter(|t| t.depth == 0 && t.kind == TokenKind::Word)
        .map(|t| t.text(body).to_ascii_uppercase())
        .collect();
    let any = |set: &[&str]| words.iter().any(|w| set.contains(&w.as_str()));
    if first == "WITH" {
        let main = words
            .iter()
            .skip(1)
            .find(|w| WITH_MAIN.contains(&w.as_str()));
        if !matches!(
            main.map(String::as_str),
            Some("SELECT" | "VALUES" | "TABLE")
        ) {
            return PagePlan::StreamSkip;
        }
    }
    if any(&NOT_REWRITABLE) {
        return PagePlan::StreamSkip;
    }
    let fetch = fetch_count(limit);
    let wrap = any(&HAS_LIMIT) || (f == Flavor::ClickHouse && any(&SET_OPS));
    if !wrap {
        return PagePlan::Rewritten(format!("{body} LIMIT {fetch} OFFSET {offset}"));
    }
    if f == Flavor::MySql {
        return PagePlan::StreamSkip;
    }
    PagePlan::Rewritten(format!(
        "SELECT * FROM ({body}) AS _atelier_page LIMIT {fetch} OFFSET {offset}"
    ))
}

/// Rough MessagePack size of one value (tag map overhead included), for [`PAGE_BYTE_BUDGET`].
pub fn approx_value_size(v: &DbValue) -> usize {
    const OVERHEAD: usize = 16;
    OVERHEAD
        + match v {
            DbValue::Null | DbValue::Bool(_) => 1,
            DbValue::Int64(_) | DbValue::UInt64(_) | DbValue::Float64(_) => 9,
            DbValue::Decimal(s)
            | DbValue::Text(s)
            | DbValue::Date(s)
            | DbValue::Time(s)
            | DbValue::Timestamp(s)
            | DbValue::Uuid(s)
            | DbValue::Json(s)
            | DbValue::BsonObjectId(s) => s.len() + 5,
            DbValue::Bytes(b) => b.len() + 5,
            DbValue::Array(items) => 5 + items.iter().map(approx_value_size).sum::<usize>(),
        }
}

/// Sum of [`approx_value_size`] over a row plus array framing.
pub fn approx_row_size(row: &[DbValue]) -> usize {
    5 + row.iter().map(approx_value_size).sum::<usize>()
}

#[cfg(test)]
mod tests {
    use super::*;
    use Flavor::*;

    fn rw(s: &str) -> PagePlan {
        PagePlan::Rewritten(s.to_string())
    }

    #[test]
    fn limits() {
        assert_eq!(effective_limit(0), 500);
        assert_eq!(effective_limit(20), 20);
        assert_eq!(effective_limit(50_000), 10_000);
        assert_eq!(fetch_count(0), 501);
    }

    #[test]
    fn append_branch() {
        assert_eq!(
            plan_page("SELECT * FROM t;", 10, 20, Postgres),
            rw("SELECT * FROM t LIMIT 11 OFFSET 20")
        );
        assert_eq!(
            plan_page("  select 1 -- note", 0, 0, MySql),
            rw("select 1 LIMIT 501 OFFSET 0")
        );
        assert_eq!(
            plan_page(
                "WITH x AS (SELECT 1 LIMIT 1) SELECT * FROM x",
                5,
                0,
                Postgres
            ),
            rw("WITH x AS (SELECT 1 LIMIT 1) SELECT * FROM x LIMIT 6 OFFSET 0")
        );
        assert_eq!(
            plan_page(
                "SELECT * FROM (SELECT * FROM t LIMIT 3) s",
                2,
                1,
                ClickHouse
            ),
            rw("SELECT * FROM (SELECT * FROM t LIMIT 3) s LIMIT 3 OFFSET 1")
        );
        assert_eq!(
            plan_page("VALUES (1), (2)", 1, 0, Postgres),
            rw("VALUES (1), (2) LIMIT 2 OFFSET 0")
        );
        assert_eq!(
            plan_page("TABLE t", 1, 0, MySql),
            rw("TABLE t LIMIT 2 OFFSET 0")
        );
        assert_eq!(
            plan_page("SELECT a FROM t UNION SELECT b FROM u", 1, 0, Postgres),
            rw("SELECT a FROM t UNION SELECT b FROM u LIMIT 2 OFFSET 0")
        );
    }

    #[test]
    fn wrap_branch() {
        assert_eq!(
            plan_page("SELECT * FROM t ORDER BY id LIMIT 5;", 10, 0, Postgres),
            rw(
                "SELECT * FROM (SELECT * FROM t ORDER BY id LIMIT 5) AS _atelier_page LIMIT 11 OFFSET 0"
            )
        );
        assert_eq!(
            plan_page("SELECT * FROM t FETCH FIRST 3 ROWS ONLY", 10, 0, Postgres),
            rw(
                "SELECT * FROM (SELECT * FROM t FETCH FIRST 3 ROWS ONLY) AS _atelier_page LIMIT 11 OFFSET 0"
            )
        );
        assert_eq!(
            plan_page("SELECT * FROM t LIMIT 2 BY k", 10, 5, ClickHouse),
            rw("SELECT * FROM (SELECT * FROM t LIMIT 2 BY k) AS _atelier_page LIMIT 11 OFFSET 5")
        );
        assert_eq!(
            plan_page("SELECT 1 UNION ALL SELECT 2", 10, 0, ClickHouse),
            rw("SELECT * FROM (SELECT 1 UNION ALL SELECT 2) AS _atelier_page LIMIT 11 OFFSET 0")
        );
    }

    #[test]
    fn mysql_existing_limit_streams() {
        assert_eq!(
            plan_page("SELECT * FROM t LIMIT 5", 10, 0, MySql),
            PagePlan::StreamSkip
        );
        assert_eq!(
            plan_page("SELECT * FROM t LIMIT 5 OFFSET 2", 10, 0, MySql),
            PagePlan::StreamSkip
        );
        assert_eq!(
            plan_page("VALUES ROW(1), ROW(2)", 10, 0, MySql),
            PagePlan::StreamSkip
        );
    }

    #[test]
    fn stream_skip_branch() {
        for (sql, f) in [
            ("SHOW TABLES", MySql),
            ("EXPLAIN SELECT 1", Postgres),
            ("DESCRIBE TABLE t", ClickHouse),
            ("INSERT INTO t VALUES (1)", Postgres),
            ("WITH d AS (SELECT 1) DELETE FROM t", Postgres),
            ("SELECT * FROM t FOR UPDATE", Postgres),
            ("SELECT * FROM t LOCK IN SHARE MODE", MySql),
            ("SELECT a INTO b FROM t", Postgres),
            ("SELECT 1 FORMAT JSON", ClickHouse),
            ("SELECT 1 SETTINGS max_threads = 1", ClickHouse),
            ("SELECT * FROM t", Sqlite),
            ("PRAGMA table_info(t)", Sqlite),
            ("-- nothing", Postgres),
        ] {
            assert_eq!(
                plan_page(sql, 10, 0, f),
                PagePlan::StreamSkip,
                "{sql} / {f:?}"
            );
        }
    }

    #[test]
    fn approx_sizes() {
        assert!(approx_value_size(&DbValue::Text("x".repeat(1000))) >= 1000);
        assert!(approx_value_size(&DbValue::Bytes(vec![0; 64])) >= 64);
        let row = vec![
            DbValue::Null,
            DbValue::Int64(1),
            DbValue::Array(vec![DbValue::Bool(true)]),
        ];
        assert!(approx_row_size(&row) > approx_value_size(&row[2]));
    }
}
