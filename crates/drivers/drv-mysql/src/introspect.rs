//! `ListSchemas` / `DescribeTable` from `information_schema` (plan §3.7). Works on MySQL,
//! MariaDB and TiDB; `performance_schema` is not used.

use crate::connect::{ServerFlavor, Session, my_error};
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
         COLUMN_COMMENT, EXTRA FROM information_schema.COLUMNS WHERE {} \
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

/// MySQL reports SQL NULL for both DEFAULT NULL and an omitted DEFAULT clause.
/// A nullable ordinary column has an effective default of NULL in either case, except
/// BLOB/TEXT/JSON/GEOMETRY columns where MySQL 5.7 forbids a DEFAULT clause.
fn default_expr(
    raw: Option<String>,
    column_type: &str,
    nullable: bool,
    extra: &str,
    quoted_defaults: bool,
) -> Option<String> {
    if quoted_defaults {
        // MariaDB 10.2.7+ already distinguishes quoted literals from expressions.
        return raw;
    }
    let ty = column_type
        .split(['(', ' '])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    let Some(value) = raw else {
        let forbids_default = matches!(
            ty.as_str(),
            "tinytext"
                | "text"
                | "mediumtext"
                | "longtext"
                | "tinyblob"
                | "blob"
                | "mediumblob"
                | "longblob"
                | "json"
                | "geometry"
                | "point"
                | "linestring"
                | "polygon"
                | "multipoint"
                | "multilinestring"
                | "multipolygon"
                | "geometrycollection"
        );
        return (nullable
            && !forbids_default
            && !extra.split_ascii_whitespace().any(|word| {
                word.eq_ignore_ascii_case("generated")
                    || word.eq_ignore_ascii_case("auto_increment")
            }))
        .then(|| "NULL".into());
    };
    let generated = extra
        .split_ascii_whitespace()
        .any(|flag| flag.eq_ignore_ascii_case("DEFAULT_GENERATED"));
    let upper = value.to_ascii_uppercase();
    let timestamp = matches!(ty.as_str(), "datetime" | "timestamp")
        && upper
            .strip_prefix("CURRENT_TIMESTAMP")
            .is_some_and(|suffix| {
                suffix.is_empty()
                    || suffix == "()"
                    || matches!(suffix.as_bytes(), [b'(', b'0'..=b'6', b')'])
            });
    let number = matches!(
        ty.as_str(),
        "tinyint"
            | "smallint"
            | "mediumint"
            | "int"
            | "bigint"
            | "decimal"
            | "float"
            | "double"
            | "year"
    ) && value.parse::<f64>().is_ok()
        && value.bytes().any(|b| b.is_ascii_digit());
    let bit_literal = ty == "bit"
        && upper
            .strip_prefix("B'")
            .and_then(|v| v.strip_suffix('\''))
            .is_some_and(|bits| !bits.is_empty() && bits.bytes().all(|b| matches!(b, b'0' | b'1')));
    if generated || timestamp || number || bit_literal {
        Some(value)
    } else {
        Some(format!(
            "'{}'",
            value
                .replace('\\', "\\\\")
                .replace('\'', "''")
                .replace('\n', "\\n")
                .replace('\r', "\\r")
                .replace('\0', "\\0")
        ))
    }
}

async fn fill_details(
    session: &mut Session,
    ns: Option<&str>,
    name: Option<&str>,
    out: &mut BTreeMap<Key, TableSchema>,
) -> DriverResult<()> {
    let s = |v: &[Value], i: usize| v.get(i).and_then(value_str);
    let key = |v: &[Value]| -> Key { (s(v, 0).unwrap_or_default(), s(v, 1).unwrap_or_default()) };
    let quoted_defaults =
        session.flavor == ServerFlavor::MariaDb && session.conn.server_version() >= (10, 2, 7);
    let conn = &mut session.conn;
    for v in rows(conn, &columns_sql(), binds(ns, name)).await? {
        if let Some(t) = out.get_mut(&key(&v)) {
            let data_type = s(&v, 3).unwrap_or_default();
            let nullable = s(&v, 4).is_some_and(|n| n.eq_ignore_ascii_case("YES"));
            let default_expr = default_expr(
                s(&v, 5),
                &data_type,
                nullable,
                &s(&v, 7).unwrap_or_default(),
                quoted_defaults,
            );
            t.columns.push(ColumnDef {
                name: s(&v, 2).unwrap_or_default(),
                data_type,
                nullable,
                primary_key: false,
                default_expr,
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

pub async fn list_schemas(session: &mut Session) -> DriverResult<(Vec<String>, Vec<TableSchema>)> {
    let databases = rows(&mut session.conn, &schemas_sql(), Vec::new())
        .await?
        .iter()
        .filter_map(|v| v.first().and_then(value_str))
        .collect();
    let mut map: BTreeMap<Key, TableSchema> = tables(&mut session.conn, None, None)
        .await?
        .into_iter()
        .map(|(t, _)| ((t.database.clone(), t.name.clone()), t))
        .collect();
    if map.len() <= FULL_DETAIL_MAX_TABLES {
        fill_details(session, None, None, &mut map).await?;
    }
    Ok((databases, map.into_values().collect()))
}

pub async fn describe_table(session: &mut Session, table: &str) -> DriverResult<TableSchema> {
    let (ns, name) = split_table(table.trim());
    if name.is_empty() {
        return Err(DriverError::new(codes::INVALID_REQUEST, "empty table name"));
    }
    let mut found = tables(&mut session.conn, ns, Some(name)).await?;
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
    fill_details(session, Some(&db), Some(&tn), &mut map).await?;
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
    fn column_defaults_are_source_expressions() {
        for (raw, ty, extra, expected) in [
            ("NULL", "varchar(12)", "", "'NULL'"),
            ("word", "text", "", "'word'"),
            ("", "varchar(10)", "", "''"),
            (r"a\b'c", "varchar(10)", "", r"'a\\b''c'"),
            ("line1\nline2\r", "varchar(20)", "", r"'line1\nline2\r'"),
            ("2001-01-01", "date", "", "'2001-01-01'"),
            ("-12.30", "decimal(6,2)", "", "-12.30"),
            (
                "CURRENT_TIMESTAMP",
                "varchar(20)",
                "",
                "'CURRENT_TIMESTAMP'",
            ),
            (
                "CURRENT_TIMESTAMP(6)",
                "timestamp(6)",
                "on update CURRENT_TIMESTAMP(6)",
                "CURRENT_TIMESTAMP(6)",
            ),
            ("(uuid())", "varchar(40)", "DEFAULT_GENERATED", "(uuid())"),
            ("b'101'", "bit(3)", "", "b'101'"),
        ] {
            assert_eq!(
                default_expr(Some(raw.into()), ty, false, extra, false).as_deref(),
                Some(expected)
            );
        }
        assert_eq!(
            default_expr(None, "int", true, "", false).as_deref(),
            Some("NULL")
        );
        assert_eq!(default_expr(None, "int", false, "", false), None);
        assert_eq!(default_expr(None, "text", true, "", false), None);
        assert_eq!(default_expr(None, "json", true, "", false), None);
        assert_eq!(
            default_expr(None, "int", true, "VIRTUAL GENERATED", false),
            None
        );
        assert_eq!(
            default_expr(Some("'NULL'".into()), "text", true, "", true).as_deref(),
            Some("'NULL'")
        );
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
