//! `ApplyStagedEdits` as mutations (plan D11): every edit is pre-checked with the old value
//! (`SELECT count()`), then applied one by one as `ALTER TABLE … UPDATE` with
//! `mutations_sync=2`. ClickHouse mutations are **not atomic**: a failure part-way leaves earlier
//! edits applied, which the error message states.

use crate::http::{ChClient, Req};
use crate::introspect::split_table;
use atelier_db_proto::{DbDriverResponse, DbValue, StagedRowEdit};
use drv_common::{DriverError, DriverResult, codes};
use std::fmt::Write;

pub const NON_ATOMIC_NOTE: &str = "/* non-atomic mutation, mutations_sync=2 */";

/// `'…'` with backslash escapes (`\\`, `\'`), as ClickHouse parses string literals.
pub fn quote_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            '\0' => out.push_str("\\0"),
            '\n' => out.push_str("\\n"),
            c => out.push(c),
        }
    }
    out.push('\'');
    out
}

/// `` `x` `` with backslash escapes.
pub fn quote_ident(s: &str) -> String {
    format!("`{}`", s.replace('\\', "\\\\").replace('`', "\\`"))
}

fn is_number(s: &str) -> bool {
    let s = s.strip_prefix('-').unwrap_or(s);
    !s.is_empty()
        && s.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        && s.bytes().filter(|&b| b == b'.').count() <= 1
        && s.bytes().any(|b| b.is_ascii_digit())
}

/// ClickHouse literal with dialect escaping (never `DbValue::to_sql_literal`).
pub fn literal(v: &DbValue) -> String {
    match v {
        DbValue::Null => "NULL".into(),
        DbValue::Bool(b) => if *b { "true" } else { "false" }.into(),
        DbValue::Int64(i) => i.to_string(),
        DbValue::UInt64(u) => u.to_string(),
        DbValue::Float64(f) if f.is_nan() => "nan".into(),
        DbValue::Float64(f) if f.is_infinite() => if *f > 0.0 { "inf" } else { "-inf" }.into(),
        DbValue::Float64(f) => f.to_string(),
        DbValue::Decimal(s) if is_number(s) => s.clone(),
        DbValue::Bytes(b) => {
            let mut s = String::from("unhex('");
            for x in b {
                let _ = write!(s, "{x:02X}");
            }
            s.push_str("')");
            s
        }
        DbValue::Timestamp(s) => {
            let s = s.replacen('T', " ", 1);
            quote_string(s.strip_suffix('Z').unwrap_or(&s))
        }
        DbValue::Array(items) => format!(
            "[{}]",
            items.iter().map(literal).collect::<Vec<_>>().join(", ")
        ),
        DbValue::Decimal(s)
        | DbValue::Text(s)
        | DbValue::Date(s)
        | DbValue::Time(s)
        | DbValue::Uuid(s)
        | DbValue::Json(s)
        | DbValue::BsonObjectId(s) => quote_string(s),
    }
}

/// `` `c` = <old> `` or `isNull(`c`)``.
fn old_value_condition(col: &str, old: &DbValue) -> String {
    match old {
        DbValue::Null => format!("isNull({col})"),
        DbValue::Float64(f) if f.is_nan() => format!("isNaN({col})"),
        v => format!("{col} = {}", literal(v)),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuiltEdit {
    pub check: String,
    pub mutation: String,
}

pub fn build_edit(e: &StagedRowEdit, default_db: &str) -> BuiltEdit {
    let (db, table) = split_table(&e.table, default_db);
    let target = format!("{}.{}", quote_ident(db), quote_ident(table));
    let (c, pk) = (quote_ident(&e.column), quote_ident(&e.pk_column));
    let filter = format!(
        "{pk} = {} AND {}",
        literal(&e.pk_value),
        old_value_condition(&c, &e.old_value)
    );
    BuiltEdit {
        check: format!("SELECT count() FROM {target} WHERE {filter}"),
        mutation: format!(
            "ALTER TABLE {target} UPDATE {c} = {} WHERE {filter}",
            literal(&e.new_value)
        ),
    }
}

pub fn validate(edits: &[StagedRowEdit]) -> DriverResult<()> {
    for (i, e) in edits.iter().enumerate() {
        if e.table.trim().is_empty() || e.pk_column.is_empty() || e.column.is_empty() {
            return Err(DriverError::new(
                codes::INVALID_REQUEST,
                format!("edit #{i}: table, pk_column and column are required"),
            ));
        }
    }
    Ok(())
}

pub fn statements(built: &[BuiltEdit]) -> Vec<String> {
    built
        .iter()
        .map(|b| format!("{} {NON_ATOMIC_NOTE}", b.mutation))
        .collect()
}

pub async fn apply(
    c: &ChClient,
    edits: &[StagedRowEdit],
    dry_run: bool,
) -> DriverResult<DbDriverResponse> {
    let built: Vec<BuiltEdit> = edits.iter().map(|e| build_edit(e, &c.database)).collect();
    let statements = statements(&built);
    if dry_run {
        return Ok(DbDriverResponse::StagedSqlPreview {
            statements,
            applied: false,
            affected_rows: 0,
        });
    }
    let mut total = 0u64;
    for (i, b) in built.iter().enumerate() {
        let rows = c
            .query_rows(
                &b.check,
                &Req {
                    read_only: true,
                    ..Req::default()
                },
            )
            .await?;
        let n: u64 = rows
            .first()
            .and_then(|r| r.first())
            .and_then(|v| match v {
                serde_json::Value::String(s) => s.parse().ok(),
                other => other.as_u64(),
            })
            .unwrap_or(0);
        if n == 0 {
            return Err(DriverError::new(
                codes::CONFLICT,
                format!(
                    "edit #{i} ({}.{}) matches 0 rows: the row changed or was deleted; nothing was applied",
                    edits[i].table, edits[i].column
                ),
            ));
        }
        total += n;
    }
    for (i, b) in built.iter().enumerate() {
        let req = Req {
            extra: vec![("mutations_sync", "2".to_string())],
            ..Req::default()
        };
        if let Err(e) = c.query_rows(&b.mutation, &req).await {
            return Err(DriverError::new(
                e.code,
                format!(
                    "edit #{i} failed after {i} of {} mutations were applied (ClickHouse mutations are not atomic): {}",
                    built.len(),
                    e.message
                ),
            ));
        }
    }
    Ok(DbDriverResponse::StagedSqlPreview {
        statements,
        applied: true,
        affected_rows: total,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literals_escape_for_clickhouse() {
        assert_eq!(
            literal(&DbValue::Text("it's a \\ path".into())),
            "'it\\'s a \\\\ path'"
        );
        assert_eq!(literal(&DbValue::Bytes(vec![0xab, 1])), "unhex('AB01')");
        assert_eq!(literal(&DbValue::Decimal("-10.50".into())), "-10.50");
        assert_eq!(literal(&DbValue::Decimal("1); DROP".into())), "'1); DROP'");
        assert_eq!(
            literal(&DbValue::Timestamp("2024-03-09T07:05:03.5Z".into())),
            "'2024-03-09 07:05:03.5'"
        );
        assert_eq!(
            literal(&DbValue::Array(vec![DbValue::Int64(1), DbValue::Null])),
            "[1, NULL]"
        );
        assert_eq!(literal(&DbValue::Float64(f64::INFINITY)), "inf");
        assert_eq!(quote_ident("we`ird\\"), "`we\\`ird\\\\`");
    }

    #[test]
    fn staged_sql_snapshot() {
        let e = StagedRowEdit {
            table: "hits".into(),
            pk_column: "id".into(),
            pk_value: DbValue::UInt64(7),
            column: "title".into(),
            old_value: DbValue::Text("old".into()),
            new_value: DbValue::Text("new 'one'".into()),
        };
        let b = build_edit(&e, "web");
        assert_eq!(
            b.check,
            "SELECT count() FROM `web`.`hits` WHERE `id` = 7 AND `title` = 'old'"
        );
        assert_eq!(
            b.mutation,
            "ALTER TABLE `web`.`hits` UPDATE `title` = 'new \\'one\\'' WHERE `id` = 7 AND `title` = 'old'"
        );
        let mut n = e.clone();
        n.table = "logs.events".into();
        n.old_value = DbValue::Null;
        assert!(
            build_edit(&n, "web")
                .mutation
                .ends_with("WHERE `id` = 7 AND isNull(`title`)")
        );
        assert!(
            build_edit(&n, "web")
                .mutation
                .starts_with("ALTER TABLE `logs`.`events`")
        );
        assert!(statements(&[b])[0].ends_with(NON_ATOMIC_NOTE));
    }
}
