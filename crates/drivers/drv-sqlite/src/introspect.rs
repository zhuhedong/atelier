//! `ListSchemas` / `DescribeTable` (plan §2.4, §3.5).
//!
//! - namespaces come from `PRAGMA database_list` (`temp` only when it holds tables);
//! - objects from `pragma_table_list` (`engine` = `table` / `view` / `virtual`; shadow and
//!   `sqlite_*` tables are hidden);
//! - columns from `pragma_table_xinfo` (hidden virtual-table columns skipped, `pk > 0` = PK);
//! - indexes from `pragma_index_list` + `pragma_index_info`, excluding `origin = 'pk'`;
//! - foreign keys from `pragma_foreign_key_list`; composite keys become several entries named
//!   `fk_<table>_<id>` in column order; an implicit parent key resolves to the parent's PK;
//! - `row_estimate` from `sqlite_stat1`, else `COUNT(*)` when the table has ≤ 100k rows.

use crate::connect::query_failed;
use crate::value::quote_ident;
use atelier_db_proto::{ColumnDef, DbDriverResponse, ForeignKeyDef, IndexDef, TableSchema};
use drv_common::{DriverError, DriverResult, codes};
use rusqlite::{Connection, OptionalExtension};

/// Above this many objects `ListSchemas` returns names only (callers lazy-load via DescribeTable).
pub const FULL_DETAIL_MAX_TABLES: usize = 300;
const COUNT_CAP: u64 = 100_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TableEntry {
    pub db: String,
    pub name: String,
    /// `table`, `view` or `virtual`.
    pub kind: String,
}

impl TableEntry {
    /// `"db"."name"`.
    pub fn qualified(&self) -> String {
        format!("{}.{}", quote_ident(&self.db), quote_ident(&self.name))
    }
}

fn databases(conn: &Connection) -> DriverResult<Vec<String>> {
    let mut stmt = conn
        .prepare("SELECT name FROM pragma_database_list ORDER BY seq")
        .map_err(query_failed)?;
    let names = stmt
        .query_map([], |r| r.get::<_, String>(0))
        .and_then(|rows| rows.collect::<rusqlite::Result<Vec<_>>>())
        .map_err(query_failed)?;
    Ok(names)
}

/// Every user object, ordered by namespace (database_list order) then name.
pub fn list_tables(conn: &Connection) -> DriverResult<(Vec<String>, Vec<TableEntry>)> {
    let dbs = databases(conn)?;
    let mut stmt = conn
        .prepare(
            "SELECT schema, name, type FROM pragma_table_list \
             WHERE type IN ('table', 'view', 'virtual') AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\' \
             ORDER BY name",
        )
        .map_err(query_failed)?;
    let mut entries = stmt
        .query_map([], |r| {
            Ok(TableEntry {
                db: r.get(0)?,
                name: r.get(1)?,
                kind: r.get(2)?,
            })
        })
        .and_then(|rows| rows.collect::<rusqlite::Result<Vec<_>>>())
        .map_err(query_failed)?;
    let rank = |db: &str| dbs.iter().position(|d| d == db).unwrap_or(usize::MAX);
    entries.sort_by_key(|e| rank(&e.db));
    let dbs = dbs
        .into_iter()
        .filter(|d| d != "temp" || entries.iter().any(|e| e.db == "temp"))
        .collect();
    Ok((dbs, entries))
}

/// Resolves `name` or `ns.name` (split at the first `.`; falls back to the whole string as a
/// name, searched across namespaces in order). Matching is ASCII case-insensitive, like SQLite.
pub fn resolve(conn: &Connection, table: &str) -> DriverResult<TableEntry> {
    let (_, entries) = list_tables(conn)?;
    let qualified = table.split_once('.').and_then(|(ns, name)| {
        entries
            .iter()
            .find(|e| e.db.eq_ignore_ascii_case(ns) && e.name.eq_ignore_ascii_case(name))
    });
    qualified
        .or_else(|| entries.iter().find(|e| e.name.eq_ignore_ascii_case(table)))
        .cloned()
        .ok_or_else(|| DriverError::new(codes::NOT_FOUND, format!("no such table: {table}")))
}

pub fn list_schemas(conn: &Connection) -> DriverResult<DbDriverResponse> {
    let (databases, entries) = list_tables(conn)?;
    let full = entries.len() <= FULL_DETAIL_MAX_TABLES;
    let tables = entries
        .iter()
        .map(|e| {
            if full {
                describe_entry(conn, e)
            } else {
                Ok(shell(e, stat1_rows(conn, e)?))
            }
        })
        .collect::<DriverResult<Vec<_>>>()?;
    Ok(DbDriverResponse::Schemas { databases, tables })
}

pub fn describe(conn: &Connection, table: &str) -> DriverResult<TableSchema> {
    describe_entry(conn, &resolve(conn, table)?)
}

fn shell(e: &TableEntry, row_estimate: Option<u64>) -> TableSchema {
    TableSchema {
        database: e.db.clone(),
        name: e.name.clone(),
        engine: Some(e.kind.clone()),
        row_estimate,
        comment: None,
        columns: Vec::new(),
        indexes: Vec::new(),
        foreign_keys: Vec::new(),
    }
}

fn describe_entry(conn: &Connection, e: &TableEntry) -> DriverResult<TableSchema> {
    let mut t = shell(e, row_estimate(conn, e)?);
    t.columns = columns(conn, &e.db, &e.name)?;
    if e.kind == "table" {
        t.indexes = indexes(conn, e)?;
        t.foreign_keys = foreign_keys(conn, e)?;
    }
    Ok(t)
}

fn columns(conn: &Connection, db: &str, name: &str) -> DriverResult<Vec<ColumnDef>> {
    let mut stmt = conn
        .prepare(
            "SELECT name, type, \"notnull\", dflt_value, pk FROM pragma_table_xinfo(?1, ?2) \
             WHERE hidden <> 1 ORDER BY cid",
        )
        .map_err(query_failed)?;
    stmt.query_map([name, db], |r| {
        let pk: i64 = r.get(4)?;
        Ok(ColumnDef {
            name: r.get(0)?,
            data_type: r.get(1)?,
            nullable: r.get::<_, i64>(2)? == 0 && pk == 0,
            primary_key: pk > 0,
            default_expr: r.get(3)?,
            comment: None,
        })
    })
    .and_then(|rows| rows.collect())
    .map_err(query_failed)
}

/// PK column names in key order (for implicit FK parents).
fn pk_columns(conn: &Connection, db: &str, name: &str) -> DriverResult<Vec<String>> {
    let mut stmt = conn
        .prepare("SELECT name FROM pragma_table_xinfo(?1, ?2) WHERE pk > 0 ORDER BY pk")
        .map_err(query_failed)?;
    stmt.query_map([name, db], |r| r.get(0))
        .and_then(|rows| rows.collect())
        .map_err(query_failed)
}

fn indexes(conn: &Connection, e: &TableEntry) -> DriverResult<Vec<IndexDef>> {
    let mut list = conn
        .prepare(
            "SELECT name, \"unique\" FROM pragma_index_list(?1, ?2) \
             WHERE origin <> 'pk' ORDER BY name",
        )
        .map_err(query_failed)?;
    let found: Vec<(String, bool)> = list
        .query_map([&e.name, &e.db], |r| Ok((r.get(0)?, r.get(1)?)))
        .and_then(|rows| rows.collect::<rusqlite::Result<_>>())
        .map_err(query_failed)?;
    let mut info = conn
        .prepare("SELECT cid, name FROM pragma_index_info(?1, ?2) ORDER BY seqno")
        .map_err(query_failed)?;
    found
        .into_iter()
        .map(|(name, unique)| {
            let columns = info
                .query_map([&name, &e.db], |r| {
                    let cid: i64 = r.get(0)?;
                    let col: Option<String> = r.get(1)?;
                    Ok(col
                        .unwrap_or_else(|| if cid == -1 { "rowid" } else { "<expr>" }.to_string()))
                })
                .and_then(|rows| rows.collect::<rusqlite::Result<_>>())
                .map_err(query_failed)?;
            Ok(IndexDef {
                name,
                columns,
                unique,
            })
        })
        .collect()
}

fn foreign_keys(conn: &Connection, e: &TableEntry) -> DriverResult<Vec<ForeignKeyDef>> {
    let mut stmt = conn
        .prepare(
            "SELECT id, seq, \"table\", \"from\", \"to\" FROM pragma_foreign_key_list(?1, ?2) \
             ORDER BY id, seq",
        )
        .map_err(query_failed)?;
    let rows: Vec<(i64, i64, String, String, Option<String>)> = stmt
        .query_map([&e.name, &e.db], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        })
        .and_then(|rows| rows.collect::<rusqlite::Result<_>>())
        .map_err(query_failed)?;
    let mut out = Vec::with_capacity(rows.len());
    let mut parent_pk: Option<(String, Vec<String>)> = None;
    for (id, seq, parent, from, to) in rows {
        let ref_column = match to {
            Some(to) => to,
            None => {
                if parent_pk.as_ref().is_none_or(|(p, _)| *p != parent) {
                    parent_pk = Some((parent.clone(), pk_columns(conn, &e.db, &parent)?));
                }
                let pks = parent_pk.as_ref().map(|(_, cols)| cols);
                let pk = pks.and_then(|cols| cols.get(usize::try_from(seq).unwrap_or(usize::MAX)));
                pk.cloned().unwrap_or_default()
            }
        };
        out.push(ForeignKeyDef {
            name: format!("fk_{}_{id}", e.name),
            column: from,
            ref_table: parent,
            ref_column,
        });
    }
    Ok(out)
}

fn stat1_rows(conn: &Connection, e: &TableEntry) -> DriverResult<Option<u64>> {
    let schema = quote_ident(&e.db);
    let has_stat1: bool = conn
        .query_row(
            &format!(
                "SELECT EXISTS (SELECT 1 FROM {schema}.sqlite_schema \
                 WHERE type = 'table' AND name = 'sqlite_stat1')"
            ),
            [],
            |r| r.get(0),
        )
        .map_err(query_failed)?;
    if !has_stat1 {
        return Ok(None);
    }
    let stat: Option<String> = conn
        .query_row(
            &format!("SELECT stat FROM {schema}.sqlite_stat1 WHERE tbl = ?1 LIMIT 1"),
            [&e.name],
            |r| r.get(0),
        )
        .optional()
        .map_err(query_failed)?;
    Ok(stat.and_then(|s| s.split_whitespace().next()?.parse().ok()))
}

fn row_estimate(conn: &Connection, e: &TableEntry) -> DriverResult<Option<u64>> {
    if e.kind != "table" {
        return Ok(None);
    }
    if let Some(n) = stat1_rows(conn, e)? {
        return Ok(Some(n));
    }
    let n: u64 = conn
        .query_row(
            &format!(
                "SELECT count(*) FROM (SELECT 1 FROM {} LIMIT {})",
                e.qualified(),
                COUNT_CAP + 1
            ),
            [],
            |r| r.get(0),
        )
        .map_err(query_failed)?;
    Ok((n <= COUNT_CAP).then_some(n))
}

#[cfg(test)]
mod tests {
    use crate::testutil::*;
    use atelier_db_proto::{DbDriverRequest, DbDriverResponse, ForeignKeyDef};
    use drv_common::codes;

    const SCHEMA: &str = "CREATE TABLE parent(a INTEGER NOT NULL, b TEXT NOT NULL, label TEXT DEFAULT 'x', PRIMARY KEY (a, b));
CREATE TABLE child(
  id INTEGER PRIMARY KEY,
  pa INTEGER, pb TEXT,
  other_id INTEGER REFERENCES other,
  note TEXT UNIQUE,
  FOREIGN KEY (pa, pb) REFERENCES parent(a, b)
);
CREATE TABLE other(oid INTEGER PRIMARY KEY);
CREATE INDEX idx_child_pb ON child(pb, pa);
CREATE INDEX idx_child_expr ON child(lower(note));
CREATE VIEW v_child AS SELECT id, note FROM child;
CREATE VIRTUAL TABLE fts USING fts5(body);";

    #[tokio::test]
    async fn describe_pk_composite_fk_indexes_and_views() {
        run(|mut c| async move {
            let m = cfg(&[("path", ":memory:")]);
            for stmt in SCHEMA.split(";\n") {
                sql_ok(&mut c, &m, stmt).await;
            }
            sql_ok(&mut c, &m, "INSERT INTO other VALUES (1), (2)").await;

            let parent = table(c.call(&describe(&m, "parent")).await.unwrap());
            assert_eq!(parent.database, "main");
            assert_eq!(parent.engine.as_deref(), Some("table"));
            let pks: Vec<_> = parent
                .columns
                .iter()
                .filter(|c| c.primary_key)
                .map(|c| c.name.as_str())
                .collect();
            assert_eq!(pks, ["a", "b"]);
            assert!(parent.indexes.is_empty(), "implicit PK index excluded");
            assert_eq!(parent.columns[2].default_expr.as_deref(), Some("'x'"));
            assert!(parent.columns[2].nullable && !parent.columns[0].nullable);
            assert_eq!(parent.row_estimate, Some(0));

            let child = table(c.call(&describe(&m, "main.child")).await.unwrap());
            let fk = |name: &str, column: &str, ref_table: &str, ref_column: &str| ForeignKeyDef {
                name: name.into(),
                column: column.into(),
                ref_table: ref_table.into(),
                ref_column: ref_column.into(),
            };
            let mut fks = child.foreign_keys.clone();
            fks.sort_by(|x, y| x.name.cmp(&y.name));
            assert_eq!(fks.len(), 3);
            // Composite FK: same name, column order preserved; implicit parent key → parent PK.
            let composite: Vec<_> = fks
                .iter()
                .filter(|f| f.ref_table == "parent")
                .cloned()
                .collect();
            assert_eq!(composite.len(), 2);
            assert_eq!(composite[0].name, composite[1].name);
            assert_eq!(
                composite,
                vec![
                    fk(&composite[0].name, "pa", "parent", "a"),
                    fk(&composite[0].name, "pb", "parent", "b")
                ]
            );
            assert!(fks.contains(&fk(
                &fks.iter().find(|f| f.ref_table == "other").unwrap().name,
                "other_id",
                "other",
                "oid"
            )));
            assert!(fks.iter().all(|f| f.name.starts_with("fk_child_")));
            let idx: Vec<_> = child
                .indexes
                .iter()
                .map(|i| (i.name.as_str(), i.columns.join(","), i.unique))
                .collect();
            assert!(
                idx.contains(&("idx_child_pb", "pb,pa".into(), false)),
                "{idx:?}"
            );
            assert!(
                idx.contains(&("idx_child_expr", "<expr>".into(), false)),
                "{idx:?}"
            );
            assert!(
                idx.iter()
                    .any(|(n, cols, u)| n.starts_with("sqlite_autoindex_child")
                        && cols == "note"
                        && *u),
                "{idx:?}"
            );
            assert!(
                child
                    .columns
                    .iter()
                    .find(|c| c.name == "id")
                    .unwrap()
                    .primary_key
            );

            let view = table(c.call(&describe(&m, "V_CHILD")).await.unwrap());
            assert_eq!(view.engine.as_deref(), Some("view"));
            assert_eq!(view.row_estimate, None);
            let cols: Vec<_> = view.columns.iter().map(|c| c.name.as_str()).collect();
            assert_eq!(cols, ["id", "note"]);

            let fts = table(c.call(&describe(&m, "fts")).await.unwrap());
            assert_eq!(fts.engine.as_deref(), Some("virtual"));

            let other = table(c.call(&describe(&m, "other")).await.unwrap());
            assert_eq!(other.row_estimate, Some(2));
            sql_ok(&mut c, &m, "ANALYZE").await;
            sql_ok(&mut c, &m, "INSERT INTO other VALUES (3)").await;
            let other = table(c.call(&describe(&m, "other")).await.unwrap());
            assert_eq!(
                other.row_estimate,
                Some(2),
                "sqlite_stat1 wins once analyzed"
            );

            let resp = c.call(&describe(&m, "nope")).await.unwrap();
            assert_eq!(err_code(&resp), codes::NOT_FOUND);
            let resp = c.call(&describe(&m, "main.nope")).await.unwrap();
            assert_eq!(err_code(&resp), codes::NOT_FOUND);

            let resp = c
                .call(&DbDriverRequest::ListSchemas { config: m.clone() })
                .await
                .unwrap();
            let DbDriverResponse::Schemas { databases, tables } = resp else {
                panic!("expected schemas");
            };
            assert_eq!(databases, ["main"]);
            let names: Vec<_> = tables.iter().map(|t| t.name.as_str()).collect();
            assert_eq!(
                names,
                ["child", "fts", "other", "parent", "v_child"],
                "no shadow/sqlite_ tables"
            );
            let child = tables.iter().find(|t| t.name == "child").unwrap();
            assert_eq!(child.foreign_keys.len(), 3, "full detail under 300 tables");
        })
        .await;
    }

    #[tokio::test]
    async fn attached_and_temp_namespaces_and_lazy_listing() {
        let dir = TempDir::new();
        let main = dir.file("main.sqlite");
        let extra = dir.file("extra.sqlite");
        run(|mut c| async move {
            let f = cfg(&[("path", &main), ("create_if_missing", "true")]);
            sql_ok(&mut c, &f, "CREATE TABLE t(x)").await;
            sql_ok(&mut c, &f, &format!("ATTACH DATABASE '{extra}' AS extra")).await;
            sql_ok(&mut c, &f, "CREATE TABLE extra.t(y INTEGER PRIMARY KEY)").await;
            sql_ok(&mut c, &f, "CREATE TEMP TABLE scratch(z)").await;
            let resp = c
                .call(&DbDriverRequest::ListSchemas { config: f.clone() })
                .await
                .unwrap();
            let DbDriverResponse::Schemas { databases, tables } = resp else {
                panic!("expected schemas");
            };
            assert_eq!(databases, ["main", "temp", "extra"]);
            let names: Vec<_> = tables
                .iter()
                .map(|t| format!("{}.{}", t.database, t.name))
                .collect();
            assert_eq!(names, ["main.t", "temp.scratch", "extra.t"]);
            let t = table(c.call(&describe(&f, "extra.t")).await.unwrap());
            assert_eq!(
                (t.database.as_str(), t.columns[0].name.as_str()),
                ("extra", "y")
            );
            let t = table(c.call(&describe(&f, "t")).await.unwrap());
            assert_eq!(t.database, "main");

            for i in 0..301 {
                sql_ok(
                    &mut c,
                    &f,
                    &format!("CREATE TABLE extra.many_{i:03}(id INTEGER PRIMARY KEY)"),
                )
                .await;
            }
            let resp = c
                .call(&DbDriverRequest::ListSchemas { config: f.clone() })
                .await
                .unwrap();
            let DbDriverResponse::Schemas { tables, .. } = resp else {
                panic!("expected schemas");
            };
            assert_eq!(tables.len(), 304);
            assert!(
                tables
                    .iter()
                    .all(|t| t.columns.is_empty() && t.engine.is_some())
            );
            let lazy = table(c.call(&describe(&f, "extra.many_300")).await.unwrap());
            assert!(lazy.columns[0].primary_key);
        })
        .await;
    }
}
