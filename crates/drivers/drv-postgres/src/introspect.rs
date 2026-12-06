//! `ListSchemas` / `DescribeTable` from `pg_catalog` (plan §3.6).
//!
//! Columns come from `pg_attribute` + `format_type` rather than `information_schema.columns`, so
//! materialized views are covered and privileges do not hide columns of visible tables.

use crate::connect::pg_error;
use atelier_db_proto::{ColumnDef, ForeignKeyDef, IndexDef, TableSchema};
use drv_common::{DriverError, DriverResult, codes};
use std::collections::BTreeMap;
use tokio_postgres::Client;

/// Full column/index/FK detail is returned only up to this many tables (plan §2.4).
pub const FULL_DETAIL_MAX_TABLES: usize = 300;

/// `$1` = schema (NULL → every non-system schema), `$2` = relation name (NULL → all).
const FILTER: &str = "(CASE WHEN $1::text IS NULL \
     THEN n.nspname NOT LIKE 'pg\\_%' AND n.nspname <> 'information_schema' \
     ELSE n.nspname = $1::text END) \
     AND ($2::text IS NULL OR c.relname = $2::text)";

const SCHEMAS_SQL: &str = "SELECT n.nspname FROM pg_namespace n \
     WHERE n.nspname NOT LIKE 'pg\\_%' AND n.nspname <> 'information_schema' ORDER BY 1";

fn tables_sql() -> String {
    format!(
        "SELECT n.nspname, c.relname, c.relkind::text, c.reltuples::float8, \
         obj_description(c.oid, 'pg_class'), n.nspname = current_schema() \
         FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
         WHERE c.relkind IN ('r','v','m','p','f') \
         AND ($2::text IS NOT NULL OR NOT c.relispartition) AND {FILTER} \
         ORDER BY n.nspname, c.relname"
    )
}

fn columns_sql() -> String {
    format!(
        "SELECT n.nspname, c.relname, a.attname, format_type(a.atttypid, a.atttypmod), \
         NOT a.attnotnull, pg_get_expr(d.adbin, d.adrelid), col_description(c.oid, a.attnum) \
         FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid \
         JOIN pg_namespace n ON n.oid = c.relnamespace \
         LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum \
         WHERE a.attnum > 0 AND NOT a.attisdropped AND c.relkind IN ('r','v','m','p','f') \
         AND {FILTER} ORDER BY n.nspname, c.relname, a.attnum"
    )
}

fn pk_sql() -> String {
    format!(
        "SELECT n.nspname, c.relname, a.attname \
         FROM pg_constraint con JOIN pg_class c ON c.oid = con.conrelid \
         JOIN pg_namespace n ON n.oid = c.relnamespace \
         CROSS JOIN LATERAL unnest(con.conkey) AS k(attnum) \
         JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum = k.attnum \
         WHERE con.contype = 'p' AND {FILTER}"
    )
}

fn fk_sql() -> String {
    format!(
        "SELECT n.nspname, c.relname, con.conname, a.attname, rn.nspname, rc.relname, ra.attname \
         FROM pg_constraint con \
         JOIN pg_class c ON c.oid = con.conrelid JOIN pg_namespace n ON n.oid = c.relnamespace \
         JOIN pg_class rc ON rc.oid = con.confrelid JOIN pg_namespace rn ON rn.oid = rc.relnamespace \
         CROSS JOIN LATERAL unnest(con.conkey, con.confkey) WITH ORDINALITY AS k(attnum, refnum, ord) \
         JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum = k.attnum \
         JOIN pg_attribute ra ON ra.attrelid = rc.oid AND ra.attnum = k.refnum \
         WHERE con.contype = 'f' AND {FILTER} \
         ORDER BY n.nspname, c.relname, con.conname, k.ord"
    )
}

fn index_sql() -> String {
    format!(
        "SELECT n.nspname, c.relname, i.relname, ix.indisunique, \
         ARRAY(SELECT pg_get_indexdef(ix.indexrelid, k, true) \
               FROM generate_series(1, ix.indnkeyatts::int) AS k ORDER BY k) \
         FROM pg_index ix JOIN pg_class i ON i.oid = ix.indexrelid \
         JOIN pg_class c ON c.oid = ix.indrelid JOIN pg_namespace n ON n.oid = c.relnamespace \
         WHERE NOT ix.indisprimary AND {FILTER} ORDER BY n.nspname, c.relname, i.relname"
    )
}

/// `pg_class.relkind` → `TableSchema.engine` (plan §2.4).
pub fn engine_for_relkind(kind: &str) -> &'static str {
    match kind {
        "v" => "view",
        "m" => "matview",
        "p" => "partitioned",
        "f" => "foreign",
        _ => "table",
    }
}

/// `pg_class.reltuples` → estimate; negative means "never analyzed" (PG 14+).
pub fn row_estimate(reltuples: f64) -> Option<u64> {
    (reltuples >= 0.0).then(|| reltuples.round() as u64)
}

/// `ns.name` → (`Some(ns)`, `name`); `name` → (`None`, `name`). Splits on the first `.`.
pub fn split_table(table: &str) -> (Option<&str>, &str) {
    match table.split_once('.') {
        Some((ns, name)) => (Some(ns), name),
        None => (None, table),
    }
}

/// FK targets in another schema are qualified as `ns.name`; same-schema targets are bare.
pub fn ref_table_name(table_ns: &str, ref_ns: &str, ref_name: &str) -> String {
    if table_ns == ref_ns {
        ref_name.to_string()
    } else {
        format!("{ref_ns}.{ref_name}")
    }
}

type Key = (String, String);

async fn tables(
    client: &Client,
    ns: Option<&str>,
    name: Option<&str>,
) -> DriverResult<Vec<(TableSchema, bool)>> {
    let rows = client
        .query(&tables_sql(), &[&ns, &name])
        .await
        .map_err(|e| pg_error(&e, codes::QUERY_FAILED))?;
    Ok(rows
        .iter()
        .map(|r| {
            let kind: String = r.get(2);
            (
                TableSchema {
                    database: r.get(0),
                    name: r.get(1),
                    engine: Some(engine_for_relkind(&kind).to_string()),
                    row_estimate: r.get::<_, Option<f64>>(3).and_then(row_estimate),
                    comment: r.get(4),
                    columns: Vec::new(),
                    indexes: Vec::new(),
                    foreign_keys: Vec::new(),
                },
                r.get::<_, Option<bool>>(5).unwrap_or(false),
            )
        })
        .collect())
}

/// Fills columns, PK flags, indexes and FKs of every table in `out` matching the filter.
async fn fill_details(
    client: &Client,
    ns: Option<&str>,
    name: Option<&str>,
    out: &mut BTreeMap<Key, TableSchema>,
) -> DriverResult<()> {
    let q = |e: tokio_postgres::Error| pg_error(&e, codes::QUERY_FAILED);
    let key = |r: &tokio_postgres::Row| -> Key { (r.get(0), r.get(1)) };
    for r in client
        .query(&columns_sql(), &[&ns, &name])
        .await
        .map_err(q)?
    {
        if let Some(t) = out.get_mut(&key(&r)) {
            t.columns.push(ColumnDef {
                name: r.get(2),
                data_type: r.get(3),
                nullable: r.get(4),
                primary_key: false,
                default_expr: r.get(5),
                comment: r.get(6),
            });
        }
    }
    for r in client.query(&pk_sql(), &[&ns, &name]).await.map_err(q)? {
        if let Some(t) = out.get_mut(&key(&r)) {
            let col: String = r.get(2);
            if let Some(c) = t.columns.iter_mut().find(|c| c.name == col) {
                c.primary_key = true;
            }
        }
    }
    for r in client.query(&index_sql(), &[&ns, &name]).await.map_err(q)? {
        if let Some(t) = out.get_mut(&key(&r)) {
            t.indexes.push(IndexDef {
                name: r.get(2),
                unique: r.get(3),
                columns: r.get(4),
            });
        }
    }
    for r in client.query(&fk_sql(), &[&ns, &name]).await.map_err(q)? {
        if let Some(t) = out.get_mut(&key(&r)) {
            let ref_ns: String = r.get(4);
            let ref_name: String = r.get(5);
            t.foreign_keys.push(ForeignKeyDef {
                name: r.get(2),
                column: r.get(3),
                ref_table: ref_table_name(&t.database, &ref_ns, &ref_name),
                ref_column: r.get(6),
            });
        }
    }
    Ok(())
}

pub async fn list_schemas(client: &Client) -> DriverResult<(Vec<String>, Vec<TableSchema>)> {
    let databases = client
        .query(SCHEMAS_SQL, &[])
        .await
        .map_err(|e| pg_error(&e, codes::QUERY_FAILED))?
        .iter()
        .map(|r| r.get(0))
        .collect();
    let mut map: BTreeMap<Key, TableSchema> = tables(client, None, None)
        .await?
        .into_iter()
        .map(|(t, _)| ((t.database.clone(), t.name.clone()), t))
        .collect();
    if map.len() <= FULL_DETAIL_MAX_TABLES {
        fill_details(client, None, None, &mut map).await?;
    }
    Ok((databases, map.into_values().collect()))
}

/// Resolves `name` / `ns.name`. Without a schema, prefers `current_schema()`, then the first
/// schema alphabetically.
pub async fn resolve(client: &Client, table: &str) -> DriverResult<TableSchema> {
    let (ns, name) = split_table(table.trim());
    if name.is_empty() {
        return Err(DriverError::new(codes::INVALID_REQUEST, "empty table name"));
    }
    let mut found = tables(client, ns, Some(name)).await?;
    let idx = found.iter().position(|(_, current)| *current).unwrap_or(0);
    if found.is_empty() {
        return Err(DriverError::new(
            codes::NOT_FOUND,
            format!("table `{table}` not found"),
        ));
    }
    Ok(found.swap_remove(idx).0)
}

pub async fn describe_table(client: &Client, table: &str) -> DriverResult<TableSchema> {
    let t = resolve(client, table).await?;
    let (ns, name) = (t.database.clone(), t.name.clone());
    let mut map = BTreeMap::from([((ns.clone(), name.clone()), t)]);
    fill_details(client, Some(&ns), Some(&name), &mut map).await?;
    Ok(map.into_values().next().expect("one table"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helpers() {
        assert_eq!(split_table("public.users"), (Some("public"), "users"));
        assert_eq!(split_table("a.b.c"), (Some("a"), "b.c"));
        assert_eq!(split_table("users"), (None, "users"));
        assert_eq!(engine_for_relkind("r"), "table");
        assert_eq!(engine_for_relkind("m"), "matview");
        assert_eq!(engine_for_relkind("p"), "partitioned");
        assert_eq!(row_estimate(-1.0), None);
        assert_eq!(row_estimate(41.6), Some(42));
        assert_eq!(ref_table_name("public", "public", "t"), "t");
        assert_eq!(ref_table_name("app", "public", "t"), "public.t");
    }

    #[test]
    fn sql_uses_binds_not_names() {
        for sql in [tables_sql(), columns_sql(), pk_sql(), fk_sql(), index_sql()] {
            assert!(
                sql.contains("$1::text") && sql.contains("$2::text"),
                "{sql}"
            );
            assert!(sql.contains("NOT LIKE 'pg\\_%'"), "{sql}");
        }
    }
}
