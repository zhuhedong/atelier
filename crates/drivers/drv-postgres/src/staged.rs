//! `ApplyStagedEdits`: optimistic single-cell UPDATEs in one transaction (plan §2.4 / §3.6).

use crate::connect::pg_error;
use crate::introspect;
use crate::value::pg_text;
use atelier_db_proto::{DbDriverResponse, DbValue, StagedRowEdit};
use drv_common::{DriverError, DriverResult, codes};
use std::collections::HashMap;
use tokio_postgres::Client;

pub fn quote_ident(s: &str) -> String {
    format!("\"{}\"", s.replace('"', "\"\""))
}

/// Display-only literal (`standard_conforming_strings=on`: only `'` is doubled).
pub fn display_literal(v: &DbValue) -> String {
    match pg_text(v) {
        None => "NULL".into(),
        Some(s) => format!("'{}'", s.replace('\'', "''")),
    }
}

/// One edit rendered twice: the bound statement and its display form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuiltUpdate {
    pub sql: String,
    pub display: String,
    pub params: [Option<String>; 3],
}

/// `UPDATE "ns"."t" SET "c" = CAST($1::text AS <type>) WHERE "pk" = CAST($2::text AS <pk type>)
/// AND "c" IS NOT DISTINCT FROM CAST($3::text AS <type>)`. Types come from `format_type`.
pub fn build_update(
    ns: &str,
    table: &str,
    e: &StagedRowEdit,
    col_type: &str,
    pk_type: &str,
) -> BuiltUpdate {
    let target = format!("{}.{}", quote_ident(ns), quote_ident(table));
    let (c, pk) = (quote_ident(&e.column), quote_ident(&e.pk_column));
    let render = |a: &str, b: &str, z: &str| {
        format!(
            "UPDATE {target} SET {c} = CAST({a} AS {col_type}) WHERE {pk} = CAST({b} AS {pk_type}) \
             AND {c} IS NOT DISTINCT FROM CAST({z} AS {col_type})"
        )
    };
    BuiltUpdate {
        sql: render("$1::text", "$2::text", "$3::text"),
        display: render(
            &display_literal(&e.new_value),
            &display_literal(&e.pk_value),
            &display_literal(&e.old_value),
        ),
        params: [
            pg_text(&e.new_value),
            pg_text(&e.pk_value),
            pg_text(&e.old_value),
        ],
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

async fn build_all(client: &Client, edits: &[StagedRowEdit]) -> DriverResult<Vec<BuiltUpdate>> {
    let mut tables = HashMap::new();
    let mut out = Vec::with_capacity(edits.len());
    for e in edits {
        if !tables.contains_key(&e.table) {
            let t = introspect::describe_table(client, &e.table).await?;
            tables.insert(e.table.clone(), t);
        }
        let t = &tables[&e.table];
        let ty = |col: &str| {
            t.columns
                .iter()
                .find(|c| c.name == col)
                .map(|c| c.data_type.clone())
                .ok_or_else(|| {
                    DriverError::new(
                        codes::NOT_FOUND,
                        format!("column `{col}` not found in `{}`", e.table),
                    )
                })
        };
        out.push(build_update(
            &t.database,
            &t.name,
            e,
            &ty(&e.column)?,
            &ty(&e.pk_column)?,
        ));
    }
    Ok(out)
}

pub async fn apply(
    client: &mut Client,
    edits: &[StagedRowEdit],
    dry_run: bool,
) -> DriverResult<DbDriverResponse> {
    let built = build_all(client, edits).await?;
    let statements: Vec<String> = built.iter().map(|b| b.display.clone()).collect();
    if dry_run {
        return Ok(DbDriverResponse::StagedSqlPreview {
            statements,
            applied: false,
            affected_rows: 0,
        });
    }
    let q = |e: tokio_postgres::Error| pg_error(&e, codes::QUERY_FAILED);
    let tx = client.transaction().await.map_err(q)?;
    let mut total = 0u64;
    for (i, b) in built.iter().enumerate() {
        let [p1, p2, p3] = &b.params;
        let n = tx.execute(&b.sql, &[p1, p2, p3]).await.map_err(q)?;
        if n == 0 {
            tx.rollback().await.map_err(q)?;
            return Err(DriverError::new(
                codes::CONFLICT,
                format!(
                    "edit #{i} ({}.{}) matched 0 rows: the row changed or was deleted; batch rolled back",
                    edits[i].table, edits[i].column
                ),
            ));
        }
        total += n;
    }
    tx.commit().await.map_err(q)?;
    Ok(DbDriverResponse::StagedSqlPreview {
        statements,
        applied: true,
        affected_rows: total,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn edit() -> StagedRowEdit {
        StagedRowEdit {
            table: "public.users".into(),
            pk_column: "id".into(),
            pk_value: DbValue::Int64(7),
            column: "nick\"name".into(),
            old_value: DbValue::Null,
            new_value: DbValue::Text("O'Brien \\ x".into()),
        }
    }

    #[test]
    fn staged_sql_snapshot() {
        let b = build_update(
            "public",
            "users",
            &edit(),
            "character varying(64)",
            "bigint",
        );
        assert_eq!(
            b.sql,
            "UPDATE \"public\".\"users\" SET \"nick\"\"name\" = CAST($1::text AS character varying(64)) \
             WHERE \"id\" = CAST($2::text AS bigint) \
             AND \"nick\"\"name\" IS NOT DISTINCT FROM CAST($3::text AS character varying(64))"
        );
        assert_eq!(
            b.display,
            "UPDATE \"public\".\"users\" SET \"nick\"\"name\" = CAST('O''Brien \\ x' AS character varying(64)) \
             WHERE \"id\" = CAST('7' AS bigint) \
             AND \"nick\"\"name\" IS NOT DISTINCT FROM CAST(NULL AS character varying(64))"
        );
        assert_eq!(
            b.params,
            [Some("O'Brien \\ x".into()), Some("7".into()), None]
        );
    }

    #[test]
    fn bytea_and_array_params() {
        let mut e = edit();
        e.new_value = DbValue::Bytes(vec![0xde, 0xad]);
        e.old_value = DbValue::Array(vec![DbValue::Text("a".into())]);
        let b = build_update("s", "t", &e, "bytea", "integer");
        assert_eq!(b.params[0].as_deref(), Some("\\xdead"));
        assert_eq!(b.params[2].as_deref(), Some("{\"a\"}"));
        assert!(b.display.contains("CAST('\\xdead' AS bytea)"));
    }

    #[test]
    fn validate_requires_names() {
        let mut e = edit();
        assert!(validate(std::slice::from_ref(&e)).is_ok());
        e.column.clear();
        assert_eq!(validate(&[e]).unwrap_err().code, codes::INVALID_REQUEST);
    }
}
