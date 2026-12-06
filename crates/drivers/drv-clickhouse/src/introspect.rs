//! `ListSchemas` / `DescribeTable` from `system.*` tables (plan §3.8). ClickHouse has no foreign
//! keys; data-skipping indexes map to `IndexDef` (non-unique, one expression each). Partition and
//! compression stats are left to `ExecuteQuery` on `system.parts`.

use crate::http::{ChClient, Req};
use atelier_db_proto::{ColumnDef, IndexDef, TableSchema};
use drv_common::{DriverError, DriverResult, codes};
use serde_json::Value as Json;
use std::collections::{BTreeMap, BTreeSet};

pub const FULL_DETAIL_MAX_TABLES: usize = 300;
const SYSTEM_DBS: &str = "'system','INFORMATION_SCHEMA','information_schema'";

/// Describe filters bind `{db:String}` / `{tbl:String}` as HTTP query parameters.
fn where_clause(table_col: &str, describe: bool) -> String {
    if describe {
        format!("database = {{db:String}} AND {table_col} = {{tbl:String}}")
    } else {
        format!("database NOT IN ({SYSTEM_DBS})")
    }
}

pub fn databases_sql() -> String {
    format!("SELECT name FROM system.databases WHERE name NOT IN ({SYSTEM_DBS}) ORDER BY name")
}

pub fn tables_sql(describe: bool) -> String {
    format!(
        "SELECT database, name, engine, engine_full, total_rows, comment FROM system.tables \
         WHERE NOT is_temporary AND {} ORDER BY database, name",
        where_clause("name", describe)
    )
}

pub fn columns_sql(describe: bool) -> String {
    format!(
        "SELECT database, table, name, type, default_kind, default_expression, comment, \
         is_in_primary_key FROM system.columns WHERE {} ORDER BY database, table, position",
        where_clause("table", describe)
    )
}

pub fn indices_sql(describe: bool) -> String {
    format!(
        "SELECT database, table, name, expr FROM system.data_skipping_indices WHERE {} \
         ORDER BY database, table, name",
        where_clause("table", describe)
    )
}

fn text(v: Option<&Json>) -> String {
    match v {
        None | Some(Json::Null) => String::new(),
        Some(Json::String(s)) => s.clone(),
        Some(other) => other.to_string(),
    }
}

fn opt_text(v: Option<&Json>) -> Option<String> {
    Some(text(v)).filter(|s| !s.is_empty())
}

fn number(v: Option<&Json>) -> Option<u64> {
    match v? {
        Json::Number(n) => n.as_u64(),
        Json::String(s) => s.parse().ok(),
        _ => None,
    }
}

pub fn table_from_row(r: &[Json]) -> TableSchema {
    TableSchema {
        database: text(r.first()),
        name: text(r.get(1)),
        engine: opt_text(r.get(3)).or_else(|| opt_text(r.get(2))),
        row_estimate: number(r.get(4)),
        comment: opt_text(r.get(5)),
        columns: Vec::new(),
        indexes: Vec::new(),
        foreign_keys: Vec::new(),
    }
}

fn column_from_row(r: &[Json]) -> DriverResult<ColumnDef> {
    let data_type = text(r.get(3));
    let kind = text(r.get(4));
    // ColumnDef has no generation-kind field. Treating ALIAS / MATERIALIZED as
    // ordinary defaults would change which values callers may insert.
    if !matches!(kind.as_str(), "" | "DEFAULT") {
        return Err(DriverError::new(
            codes::UNSUPPORTED,
            format!("cannot represent ClickHouse {kind} column in TableSchema"),
        ));
    }
    Ok(ColumnDef {
        name: text(r.get(2)),
        nullable: crate::value::is_nullable(&data_type),
        data_type,
        primary_key: number(r.get(7)) == Some(1),
        default_expr: opt_text(r.get(5)),
        comment: opt_text(r.get(6)),
    })
}

type Key = (String, String);

fn key(r: &[Json]) -> Key {
    (text(r.first()), text(r.get(1)))
}

async fn fill(
    c: &ChClient,
    describe: Option<(&str, &str)>,
    out: &mut BTreeMap<Key, TableSchema>,
) -> DriverResult<()> {
    let req = request(describe);
    let mut names_only = BTreeSet::new();
    for r in c.query_rows(&columns_sql(describe.is_some()), &req).await? {
        if let Some(t) = out.get_mut(&key(&r)) {
            match column_from_row(&r) {
                Ok(col) => t.columns.push(col),
                Err(e) if describe.is_some() => return Err(e),
                Err(_) => {
                    names_only.insert(key(&r));
                }
            }
        }
    }
    for r in c.query_rows(&indices_sql(describe.is_some()), &req).await? {
        if let Some(t) = out.get_mut(&key(&r)) {
            t.indexes.push(IndexDef {
                name: text(r.get(2)),
                columns: vec![text(r.get(3))],
                unique: false,
            });
        }
    }
    // ListSchemas supports lazy detail; keep unrelated tables fully described.
    for k in names_only {
        if let Some(t) = out.get_mut(&k) {
            t.columns.clear();
            t.indexes.clear();
        }
    }
    Ok(())
}

fn request(describe: Option<(&str, &str)>) -> Req<'static> {
    Req {
        read_only: true,
        query_id: None,
        extra: describe
            .map(|(db, t)| vec![("param_db", db.to_string()), ("param_tbl", t.to_string())])
            .unwrap_or_default(),
    }
}

pub async fn list_schemas(c: &ChClient) -> DriverResult<(Vec<String>, Vec<TableSchema>)> {
    let req = request(None);
    let databases = c
        .query_rows(&databases_sql(), &req)
        .await?
        .iter()
        .map(|r| text(r.first()))
        .collect();
    let mut map: BTreeMap<Key, TableSchema> = c
        .query_rows(&tables_sql(false), &req)
        .await?
        .iter()
        .map(|r| (key(r), table_from_row(r)))
        .collect();
    if map.len() <= FULL_DETAIL_MAX_TABLES {
        fill(c, None, &mut map).await?;
    }
    Ok((databases, map.into_values().collect()))
}

/// `db.t` or `t` (connection database).
pub fn split_table<'a>(table: &'a str, default_db: &'a str) -> (&'a str, &'a str) {
    table
        .trim()
        .split_once('.')
        .unwrap_or((default_db, table.trim()))
}

pub async fn describe_table(c: &ChClient, table: &str) -> DriverResult<TableSchema> {
    let (db, name) = split_table(table, &c.database);
    if name.is_empty() {
        return Err(DriverError::new(codes::INVALID_REQUEST, "empty table name"));
    }
    let rows = c
        .query_rows(&tables_sql(true), &request(Some((db, name))))
        .await?;
    let Some(r) = rows.first() else {
        return Err(DriverError::new(
            codes::NOT_FOUND,
            format!("table `{db}.{name}` not found"),
        ));
    };
    let mut map = BTreeMap::from([(key(r), table_from_row(r))]);
    fill(c, Some((db, name)), &mut map).await?;
    Ok(map.into_values().next().expect("one table"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn rows_to_schema() {
        let t = table_from_row(&[
            json!("web"),
            json!("hits"),
            json!("MergeTree"),
            json!("MergeTree ORDER BY id SETTINGS index_granularity = 8192"),
            json!("1200"),
            json!(""),
        ]);
        assert_eq!(
            t.engine.as_deref(),
            Some("MergeTree ORDER BY id SETTINGS index_granularity = 8192")
        );
        assert_eq!((t.row_estimate, t.comment), (Some(1200), None));
        let v = table_from_row(&[
            json!("web"),
            json!("v"),
            json!("View"),
            json!(""),
            json!(null),
            json!("a view"),
        ]);
        assert_eq!(
            (v.engine.as_deref(), v.row_estimate, v.comment.as_deref()),
            (Some("View"), None, Some("a view"))
        );

        let c = column_from_row(&[
            json!("web"),
            json!("hits"),
            json!("id"),
            json!("UInt64"),
            json!(""),
            json!(""),
            json!("pk"),
            json!(1),
        ])
        .unwrap();
        assert!(c.primary_key && !c.nullable);
        assert_eq!((c.default_expr, c.comment.as_deref()), (None, Some("pk")));
        let c = column_from_row(&[
            json!("web"),
            json!("hits"),
            json!("d"),
            json!("LowCardinality(Nullable(String))"),
            json!("MATERIALIZED"),
            json!("lower(x)"),
            json!(""),
            json!(0),
        ]);
        assert_eq!(c.unwrap_err().code, codes::UNSUPPORTED);
        let c = column_from_row(&[
            json!("web"),
            json!("hits"),
            json!("n"),
            json!("Int32"),
            json!("DEFAULT"),
            json!("0"),
            json!(""),
            json!(0),
        ])
        .unwrap();
        assert_eq!(c.default_expr.as_deref(), Some("0"));
    }

    #[test]
    fn describe_uses_query_parameters() {
        assert_eq!(split_table("web.hits", "default"), ("web", "hits"));
        assert_eq!(split_table("hits", "default"), ("default", "hits"));
        for sql in [tables_sql(true), columns_sql(true), indices_sql(true)] {
            assert!(
                sql.contains("{db:String}") && sql.contains("{tbl:String}"),
                "{sql}"
            );
        }
        let req = request(Some(("web", "h'its")));
        assert_eq!(
            req.extra,
            vec![
                ("param_db", "web".to_string()),
                ("param_tbl", "h'its".to_string())
            ]
        );
        assert!(req.read_only);
        assert!(tables_sql(false).contains("NOT IN ('system'"));
    }
}
