//! `ListSchemas` / `DescribeTable` from `information_schema` (plan §3.7). Works on MySQL,
//! MariaDB and TiDB; `performance_schema` is not used.

use crate::connect::my_error;
use crate::value::{value_str, value_u64};
use atelier_db_proto::{ColumnDef, ForeignKeyDef, IndexDef, TableSchema};
use drv_common::{DriverError, DriverResult, codes};
use mysql_async::prelude::Queryable;
use mysql_async::{Conn, Row, Value};
use std::collections::BTreeMap;

pub const FULL_DETAIL_MAX_TABLES: usize = 300;

const SYSTEM_SCHEMAS: &str =
    "'mysql','information_schema','performance_schema','sys','metrics_schema','inspection_schema'";

/// Binds: schema, schema, table, table (`NULL` = no filter; a NULL schema hides system schemas).
fn filter(schema_col: &str, table_col: &str) -> String {
    format!(
        "(CASE WHEN ? IS NULL THEN LOWER({schema_col}) NOT IN ({SYSTEM_SCHEMAS}) ELSE {schema_col} = ? END) \
         AND (? IS NULL OR {table_col} = ?)"
    )
}

fn schemas_sql() -> String {
    format!(
        "SELECT SCHEMA_NAME FROM information_schema.SCHEMATA \
         WHERE LOWER(SCHEMA_NAME) NOT IN ({SYSTEM_SCHEMAS}) ORDER BY SCHEMA_NAME"
    )
}

fn tables_sql() -> String {
    format!(
        "SELECT TABLE_SCHEMA, TABLE_NAME, TABLE_TYPE, ENGINE, TABLE_ROWS, TABLE_COMMENT, \
         TABLE_SCHEMA = DATABASE() FROM information_schema.TABLES WHERE {} \
         ORDER BY TABLE_SCHEMA, TABLE_NAME",
        filter("TABLE_SCHEMA", "TABLE_NAME")
    )
}

fn columns_sql() -> String {
    format!(
        "SELECT TABLE_SCHEMA, TABLE_NAME, COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE, COLUMN_DEFAULT, \
         COLUMN_COMMENT FROM information_schema.COLUMNS WHERE {} \
         ORDER BY TABLE_SCHEMA, TABLE_NAME, ORDINAL_POSITION",
        filter("TABLE_SCHEMA", "TABLE_NAME")
    )
}

fn statistics_sql() -> String {
    format!(
        "SELECT TABLE_SCHEMA, TABLE_NAME, INDEX_NAME, NON_UNIQUE, COLUMN_NAME \
         FROM information_schema.STATISTICS WHERE {} \
         ORDER BY TABLE_SCHEMA, TABLE_NAME, INDEX_NAME, SEQ_IN_INDEX",
        filter("TABLE_SCHEMA", "TABLE_NAME")
    )
}

fn fk_sql() -> String {
    format!(
        "SELECT TABLE_SCHEMA, TABLE_NAME, CONSTRAINT_NAME, COLUMN_NAME, REFERENCED_TABLE_SCHEMA, \
         REFERENCED_TABLE_NAME, REFERENCED_COLUMN_NAME FROM information_schema.KEY_COLUMN_USAGE \
         WHERE REFERENCED_TABLE_NAME IS NOT NULL AND {} \
         ORDER BY TABLE_SCHEMA, TABLE_NAME, CONSTRAINT_NAME, ORDINAL_POSITION",
        filter("TABLE_SCHEMA", "TABLE_NAME")
    )
}

fn binds(ns: Option<&str>, name: Option<&str>) -> Vec<Value> {
    let v = |s: Option<&str>| s.map_or(Value::NULL, |s| Value::Bytes(s.as_bytes().to_vec()));
    vec![v(ns), v(ns), v(name), v(name)]
}

/// `db.t` → (`Some(db)`, `t`); `t` → (`None`, `t`).
pub fn split_table(table: &str) -> (Option<&str>, &str) {
    match table.split_once('.') {
        Some((db, t)) => (Some(db), t),
        None => (None, table),
    }
}

/// Builds a `TableSchema` header from one `tables_sql` row (+ "is current database" flag).
pub fn table_from_row(v: &[Value]) -> (TableSchema, bool) {
    let s = |i: usize| v.get(i).and_then(value_str);
    let is_view = s(2).is_some_and(|t| t.eq_ignore_ascii_case("VIEW"));
    let engine = s(3)
        .filter(|e| !e.is_empty())
        .or_else(|| is_view.then(|| "VIEW".to_string()));
    let comment = s(5).filter(|c| !c.is_empty() && !(is_view && c.eq_ignore_ascii_case("VIEW")));
    (
        TableSchema {
            database: s(0).unwrap_or_default(),
            name: s(1).unwrap_or_default(),
            engine,
            row_estimate: if is_view {
                None
            } else {
                v.get(4).and_then(value_u64)
            },
            comment,
            columns: Vec::new(),
            indexes: Vec::new(),
            foreign_keys: Vec::new(),
        },
        v.get(6).and_then(value_u64) == Some(1),
    )
}

/// FK targets in another database are qualified as `db.name`.
pub fn ref_table_name(table_db: &str, ref_db: Option<&str>, ref_name: &str) -> String {
    match ref_db {
        Some(db) if db != table_db => format!("{db}.{ref_name}"),
        _ => ref_name.to_string(),
    }
}

type Key = (String, String);

async fn rows(conn: &mut Conn, sql: &str, b: Vec<Value>) -> DriverResult<Vec<Vec<Value>>> {
    let rows: Vec<Row> = conn
        .exec(sql, b)
        .await
        .map_err(|e| my_error(&e, codes::QUERY_FAILED))?;
    Ok(rows.into_iter().map(Row::unwrap).collect())
}

async fn tables(
    conn: &mut Conn,
    ns: Option<&str>,
    name: Option<&str>,
) -> DriverResult<Vec<(TableSchema, bool)>> {
    Ok(rows(conn, &tables_sql(), binds(ns, name))
        .await?
        .iter()
        .map(|v| table_from_row(v))
        .collect())
}

async fn fill_details(
    conn: &mut Conn,
    ns: Option<&str>,
    name: Option<&str>,
    out: &mut BTreeMap<Key, TableSchema>,
) -> DriverResult<()> {
    let s = |v: &[Value], i: usize| v.get(i).and_then(value_str);
    let key = |v: &[Value]| -> Key { (s(v, 0).unwrap_or_default(), s(v, 1).unwrap_or_default()) };
    for v in rows(conn, &columns_sql(), binds(ns, name)).await? {
        if let Some(t) = out.get_mut(&key(&v)) {
            t.columns.push(ColumnDef {
                name: s(&v, 2).unwrap_or_default(),
                data_type: s(&v, 3).unwrap_or_default(),
                nullable: s(&v, 4).is_some_and(|n| n.eq_ignore_ascii_case("YES")),
                primary_key: false,
                default_expr: s(&v, 5),
                comment: s(&v, 6).filter(|c| !c.is_empty()),
            });
        }
    }
    for v in rows(conn, &statistics_sql(), binds(ns, name)).await? {
        let Some(t) = out.get_mut(&key(&v)) else {
            continue;
        };
        let index = s(&v, 2).unwrap_or_default();
        let column = s(&v, 4).unwrap_or_else(|| "<expr>".into());
        if index == "PRIMARY" {
            if let Some(c) = t.columns.iter_mut().find(|c| c.name == column) {
                c.primary_key = true;
            }
            continue;
        }
        let unique = v.get(3).and_then(value_u64) == Some(0);
        match t.indexes.last_mut() {
            Some(last) if last.name == index => last.columns.push(column),
            _ => t.indexes.push(IndexDef {
                name: index,
                columns: vec![column],
                unique,
            }),
        }
    }
    for v in rows(conn, &fk_sql(), binds(ns, name)).await? {
        if let Some(t) = out.get_mut(&key(&v)) {
            let ref_db = s(&v, 4);
            t.foreign_keys.push(ForeignKeyDef {
                name: s(&v, 2).unwrap_or_default(),
                column: s(&v, 3).unwrap_or_default(),
                ref_table: ref_table_name(
                    &t.database,
                    ref_db.as_deref(),
                    &s(&v, 5).unwrap_or_default(),
                ),
                ref_column: s(&v, 6).unwrap_or_default(),
            });
        }
    }
    Ok(())
}

pub async fn list_schemas(conn: &mut Conn) -> DriverResult<(Vec<String>, Vec<TableSchema>)> {
    let databases = rows(conn, &schemas_sql(), Vec::new())
        .await?
        .iter()
        .filter_map(|v| v.first().and_then(value_str))
        .collect();
    let mut map: BTreeMap<Key, TableSchema> = tables(conn, None, None)
        .await?
        .into_iter()
        .map(|(t, _)| ((t.database.clone(), t.name.clone()), t))
        .collect();
    if map.len() <= FULL_DETAIL_MAX_TABLES {
        fill_details(conn, None, None, &mut map).await?;
    }
    Ok((databases, map.into_values().collect()))
}

pub async fn describe_table(conn: &mut Conn, table: &str) -> DriverResult<TableSchema> {
    let (ns, name) = split_table(table.trim());
    if name.is_empty() {
        return Err(DriverError::new(codes::INVALID_REQUEST, "empty table name"));
    }
    let mut found = tables(conn, ns, Some(name)).await?;
    if found.is_empty() {
        return Err(DriverError::new(
            codes::NOT_FOUND,
            format!("table `{table}` not found"),
        ));
    }
    let idx = found.iter().position(|(_, current)| *current).unwrap_or(0);
    let t = found.swap_remove(idx).0;
    let (db, tn) = (t.database.clone(), t.name.clone());
    let mut map = BTreeMap::from([((db.clone(), tn.clone()), t)]);
    fill_details(conn, Some(&db), Some(&tn), &mut map).await?;
    Ok(map.into_values().next().expect("one table"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b(s: &str) -> Value {
        Value::Bytes(s.as_bytes().to_vec())
    }

    #[test]
    fn table_rows() {
        let (t, current) = table_from_row(&[
            b("shop"),
            b("orders"),
            b("BASE TABLE"),
            b("InnoDB"),
            Value::UInt(42),
            b("order headers"),
            Value::Int(1),
        ]);
        assert_eq!((t.database.as_str(), t.name.as_str()), ("shop", "orders"));
        assert_eq!(t.engine.as_deref(), Some("InnoDB"));
        assert_eq!(t.row_estimate, Some(42));
        assert_eq!(t.comment.as_deref(), Some("order headers"));
        assert!(current);
        let (v, current) = table_from_row(&[
            b("shop"),
            b("v"),
            b("VIEW"),
            Value::NULL,
            Value::NULL,
            b("VIEW"),
            Value::Int(0),
        ]);
        assert_eq!(v.engine.as_deref(), Some("VIEW"));
        assert_eq!((v.row_estimate, v.comment), (None, None));
        assert!(!current);
    }

    #[test]
    fn helpers() {
        assert_eq!(split_table("db.t"), (Some("db"), "t"));
        assert_eq!(split_table("t"), (None, "t"));
        assert_eq!(ref_table_name("a", Some("a"), "t"), "t");
        assert_eq!(ref_table_name("a", Some("b"), "t"), "b.t");
        assert_eq!(
            binds(None, Some("t")),
            vec![Value::NULL, Value::NULL, b("t"), b("t")]
        );
        for sql in [tables_sql(), columns_sql(), statistics_sql(), fk_sql()] {
            assert_eq!(sql.matches('?').count(), 4, "{sql}");
        }
    }
}
