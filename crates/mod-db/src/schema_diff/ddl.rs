//! DDL rendering: `CREATE TABLE` (+ indexes, PG comments), composite foreign-key grouping,
//! `DROP TABLE` and FK / index ALTER helpers used by the structure sync planner.

use super::types::parse_type;
use crate::dialect::Dialect;
use crate::safety::splitter::{Tok, tokens};
use atelier_db_proto::{ColumnDef, IndexDef, TableSchema};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FkGroup {
    pub name: String,
    pub table: String,
    pub columns: Vec<String>,
    pub ref_table: String,
    pub ref_columns: Vec<String>,
}

impl FkGroup {
    /// Name-independent identity (SQLite FK names are synthetic).
    pub fn signature(&self) -> (Vec<String>, String, Vec<String>) {
        let lower = |v: &[String]| v.iter().map(|s| s.to_lowercase()).collect::<Vec<_>>();
        (
            lower(&self.columns),
            bare_name(&self.ref_table).to_lowercase(),
            lower(&self.ref_columns),
        )
    }
}

/// `ns.name` → `name`.
pub(crate) fn bare_name(t: &str) -> &str {
    t.rsplit_once('.').map_or(t, |(_, n)| n)
}

/// Groups same-named `ForeignKeyDef`s (one per column, in column order) into composite FKs.
pub fn group_foreign_keys(t: &TableSchema) -> Vec<FkGroup> {
    let mut out: Vec<FkGroup> = Vec::new();
    for (i, fk) in t.foreign_keys.iter().enumerate() {
        let name = if fk.name.is_empty() {
            format!("fk_{}_{i}", t.name)
        } else {
            fk.name.clone()
        };
        match out
            .iter_mut()
            .find(|g| g.name == name && !fk.name.is_empty())
        {
            Some(g) => {
                g.columns.push(fk.column.clone());
                g.ref_columns.push(fk.ref_column.clone());
            }
            None => out.push(FkGroup {
                name,
                table: t.name.clone(),
                columns: vec![fk.column.clone()],
                ref_table: fk.ref_table.clone(),
                ref_columns: vec![fk.ref_column.clone()],
            }),
        }
    }
    out
}

pub(crate) fn pk_columns(t: &TableSchema) -> Vec<String> {
    t.columns
        .iter()
        .filter(|c| c.primary_key)
        .map(|c| c.name.clone())
        .collect()
}

fn ident_list(d: Dialect, cols: &[String]) -> String {
    cols.iter()
        .map(|c| d.quote_ident(c))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Column types and default expressions come from introspection and are rendered verbatim;
/// they must lex as one self-contained fragment: no `;`, no comments or executable comments,
/// nothing unclosed and balanced parentheses.
pub fn check_fragment(s: &str, d: Dialect) -> Result<(), String> {
    let bad = |why: &str| Err(format!("`{s}` is not a plain DDL fragment ({why})"));
    let (toks, unclosed) = tokens(s, d);
    if unclosed {
        return bad("unclosed quote or comment");
    }
    let (mut prev, mut depth) = (0usize, 0i32);
    for t in &toks {
        if !s[prev..t.start].trim().is_empty() {
            return bad("comment");
        }
        match t.kind {
            Tok::Punct(b';') => return bad("statement separator"),
            Tok::ExecMarker => return bad("executable comment"),
            Tok::Punct(b'(') => depth += 1,
            Tok::Punct(b')') => depth -= 1,
            _ => {}
        }
        if depth < 0 {
            return bad("unbalanced parentheses");
        }
        prev = t.end;
    }
    if !s[prev..].trim().is_empty() {
        return bad("comment");
    }
    if depth != 0 {
        return bad("unbalanced parentheses");
    }
    Ok(())
}

/// [`check_fragment`] for every column type and default of `t`.
pub fn validate_table_ddl(t: &TableSchema, d: Dialect) -> Result<(), String> {
    for c in &t.columns {
        check_fragment(&c.data_type, d)
            .and_then(|()| {
                c.default_expr
                    .as_deref()
                    .map(|e| super::types::validate_default(e, d, &c.data_type))
                    .transpose()
            })
            .map_err(|e| format!("column `{}`.`{}`: {e}", t.name, c.name))?;
    }
    Ok(())
}

/// `"col" type [NOT NULL] [DEFAULT x] [COMMENT '..']`.
pub fn column_sql(c: &ColumnDef, d: Dialect) -> String {
    let mut s = format!("{} {}", d.quote_ident(&c.name), c.data_type);
    if !c.nullable && d != Dialect::ClickHouse {
        s.push_str(" NOT NULL");
    }
    if let Some(def) = c.default_expr.as_deref().filter(|e| !e.trim().is_empty()) {
        s.push_str(" DEFAULT ");
        s.push_str(&super::types::native_default(def, d));
    }
    if let Some(comment) = c.comment.as_deref().filter(|c| !c.is_empty())
        && matches!(d, Dialect::MySql | Dialect::ClickHouse)
    {
        s.push_str(" COMMENT ");
        s.push_str(&d.string_literal(comment));
    }
    s
}

pub fn fk_clause(g: &FkGroup, d: Dialect) -> String {
    format!(
        "CONSTRAINT {} FOREIGN KEY ({}) REFERENCES {} ({})",
        d.quote_ident(&g.name),
        ident_list(d, &g.columns),
        d.quote_ident(bare_name(&g.ref_table)),
        ident_list(d, &g.ref_columns)
    )
}

pub fn add_fk_sql(table: &str, g: &FkGroup, d: Dialect) -> Option<String> {
    matches!(d, Dialect::Postgres | Dialect::MySql).then(|| {
        format!(
            "ALTER TABLE {} ADD {}",
            d.quote_ident(table),
            fk_clause(g, d)
        )
    })
}

pub fn drop_fk_sql(table: &str, g: &FkGroup, d: Dialect) -> Option<String> {
    let t = d.quote_ident(table);
    let n = d.quote_ident(&g.name);
    match d {
        Dialect::Postgres => Some(format!("ALTER TABLE {t} DROP CONSTRAINT {n}")),
        Dialect::MySql => Some(format!("ALTER TABLE {t} DROP FOREIGN KEY {n}")),
        _ => None,
    }
}

pub fn create_index_sql(table: &str, idx: &IndexDef, d: Dialect) -> Option<String> {
    (d != Dialect::ClickHouse && !idx.columns.is_empty()).then(|| {
        format!(
            "CREATE {}INDEX {} ON {} ({})",
            if idx.unique { "UNIQUE " } else { "" },
            d.quote_ident(&idx.name),
            d.quote_ident(table),
            ident_list(d, &idx.columns)
        )
    })
}

pub fn drop_index_sql(table: &str, idx: &IndexDef, d: Dialect) -> Option<String> {
    match d {
        Dialect::MySql => Some(format!(
            "DROP INDEX {} ON {}",
            d.quote_ident(&idx.name),
            d.quote_ident(table)
        )),
        Dialect::Postgres | Dialect::Sqlite => {
            Some(format!("DROP INDEX {}", d.quote_ident(&idx.name)))
        }
        Dialect::ClickHouse => None,
    }
}

fn clickhouse_engine(t: &TableSchema) -> String {
    if let Some(e) = t.engine.as_deref().map(str::trim)
        && (e.contains("MergeTree")
            || ["Log", "TinyLog", "StripeLog", "Memory"]
                .iter()
                .any(|p| e.starts_with(p)))
    {
        return e.to_string();
    }
    let pk = pk_columns(t);
    let order = if pk.is_empty() {
        "tuple()".to_string()
    } else {
        format!("({})", ident_list(Dialect::ClickHouse, &pk))
    };
    format!("MergeTree ORDER BY {order}")
}

/// `CREATE TABLE` for `t` (name unqualified: created in the target's default namespace) plus
/// `CREATE INDEX` statements and PG `COMMENT ON`. SQLite always inlines FKs; ClickHouse has none.
pub fn create_table_sql(t: &TableSchema, d: Dialect, inline_fks: bool) -> Vec<String> {
    let table = d.quote_ident(&t.name);
    let mut parts: Vec<String> = t.columns.iter().map(|c| column_sql(c, d)).collect();
    let pk = pk_columns(t);
    if !pk.is_empty() && d != Dialect::ClickHouse {
        parts.push(format!("PRIMARY KEY ({})", ident_list(d, &pk)));
    }
    if d == Dialect::Sqlite {
        parts.extend(
            t.indexes
                .iter()
                .filter(|i| i.unique && i.name.starts_with("sqlite_autoindex_"))
                .map(|i| format!("UNIQUE ({})", ident_list(d, &i.columns))),
        );
    }
    if (inline_fks || d == Dialect::Sqlite) && d != Dialect::ClickHouse {
        parts.extend(group_foreign_keys(t).iter().map(|g| fk_clause(g, d)));
    }
    let mut create = format!("CREATE TABLE {table} (\n  {}\n)", parts.join(",\n  "));
    match d {
        Dialect::ClickHouse => {
            create.push_str(" ENGINE = ");
            create.push_str(&clickhouse_engine(t));
            if let Some(c) = t.comment.as_deref().filter(|c| !c.is_empty()) {
                create.push_str(" COMMENT ");
                create.push_str(&d.string_literal(c));
            }
        }
        Dialect::MySql => {
            if let Some(e) = t
                .engine
                .as_deref()
                .filter(|e| !e.is_empty() && e.bytes().all(|b| b.is_ascii_alphanumeric()))
            {
                create.push_str(" ENGINE=");
                create.push_str(e);
            }
            if let Some(c) = t.comment.as_deref().filter(|c| !c.is_empty()) {
                create.push_str(" COMMENT=");
                create.push_str(&d.string_literal(c));
            }
        }
        _ => {}
    }
    let mut out = vec![create];
    out.extend(
        t.indexes
            .iter()
            .filter(|i| d != Dialect::Sqlite || !i.name.starts_with("sqlite_autoindex_"))
            .filter_map(|i| create_index_sql(&t.name, i, d)),
    );
    if d == Dialect::Postgres {
        if let Some(c) = t.comment.as_deref().filter(|c| !c.is_empty()) {
            out.push(format!(
                "COMMENT ON TABLE {table} IS {}",
                d.string_literal(c)
            ));
        }
        for c in &t.columns {
            if let Some(cm) = c.comment.as_deref().filter(|c| !c.is_empty()) {
                out.push(format!(
                    "COMMENT ON COLUMN {table}.{} IS {}",
                    d.quote_ident(&c.name),
                    d.string_literal(cm)
                ));
            }
        }
    }
    out
}

pub fn drop_table_sql(t: &str, d: Dialect) -> String {
    format!("DROP TABLE {}", d.quote_table_ref(t))
}

/// Heuristic: a single-column integer (or sequence-defaulted) PK generated by the engine.
pub(crate) fn is_auto_pk(t: &TableSchema, d: Dialect) -> bool {
    let pk: Vec<&ColumnDef> = t.columns.iter().filter(|c| c.primary_key).collect();
    let [only] = pk.as_slice() else {
        return false;
    };
    parse_type(d, &only.data_type).is_integer()
        || only
            .default_expr
            .as_deref()
            .is_some_and(|e| e.to_lowercase().contains("nextval"))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use atelier_db_proto::ForeignKeyDef;

    pub(crate) fn col(name: &str, ty: &str, nullable: bool, pk: bool) -> ColumnDef {
        ColumnDef {
            name: name.into(),
            data_type: ty.into(),
            nullable,
            primary_key: pk,
            default_expr: None,
            comment: None,
        }
    }

    pub(crate) fn table(name: &str, columns: Vec<ColumnDef>) -> TableSchema {
        TableSchema {
            database: "main".into(),
            name: name.into(),
            engine: None,
            row_estimate: None,
            comment: None,
            columns,
            indexes: vec![],
            foreign_keys: vec![],
        }
    }

    pub(crate) fn fk(name: &str, column: &str, ref_table: &str, ref_column: &str) -> ForeignKeyDef {
        ForeignKeyDef {
            name: name.into(),
            column: column.into(),
            ref_table: ref_table.into(),
            ref_column: ref_column.into(),
        }
    }

    pub(crate) fn order_items() -> TableSchema {
        let mut t = table(
            "order_items",
            vec![
                col("order_id", "INTEGER", false, true),
                col("line_no", "INTEGER", false, true),
                col("product_id", "INTEGER", false, false),
                col("qty", "INTEGER", false, false),
            ],
        );
        t.columns[3].default_expr = Some("1".into());
        t.columns[3].comment = Some("数量".into());
        t.comment = Some("Order's lines".into());
        t.indexes.push(IndexDef {
            name: "ix_items_product".into(),
            columns: vec!["product_id".into()],
            unique: false,
        });
        t.foreign_keys = vec![
            fk("fk_items_order", "order_id", "orders", "id"),
            fk("fk_items_order", "line_no", "orders", "line"),
            fk("fk_items_product", "product_id", "main.products", "id"),
        ];
        t
    }

    #[test]
    fn groups_composite_foreign_keys() {
        let g = group_foreign_keys(&order_items());
        assert_eq!(g.len(), 2);
        assert_eq!(g[0].columns, ["order_id", "line_no"]);
        assert_eq!(g[0].ref_columns, ["id", "line"]);
        assert_eq!(g[1].ref_table, "main.products");
        let mut anon = order_items();
        for f in &mut anon.foreign_keys {
            f.name.clear();
        }
        assert_eq!(
            group_foreign_keys(&anon).len(),
            3,
            "unnamed FKs are never merged"
        );
    }

    #[test]
    fn ddl_snapshots_per_dialect() {
        let t = order_items();
        assert_eq!(
            create_table_sql(&t, Dialect::Sqlite, false),
            vec![
                "CREATE TABLE \"order_items\" (\n  \"order_id\" INTEGER NOT NULL,\n  \"line_no\" INTEGER NOT NULL,\n  \"product_id\" INTEGER NOT NULL,\n  \"qty\" INTEGER NOT NULL DEFAULT 1,\n  PRIMARY KEY (\"order_id\", \"line_no\"),\n  CONSTRAINT \"fk_items_order\" FOREIGN KEY (\"order_id\", \"line_no\") REFERENCES \"orders\" (\"id\", \"line\"),\n  CONSTRAINT \"fk_items_product\" FOREIGN KEY (\"product_id\") REFERENCES \"products\" (\"id\")\n)".to_string(),
                "CREATE INDEX \"ix_items_product\" ON \"order_items\" (\"product_id\")".to_string(),
            ]
        );
        assert_eq!(
            create_table_sql(&t, Dialect::Postgres, false),
            vec![
                "CREATE TABLE \"order_items\" (\n  \"order_id\" INTEGER NOT NULL,\n  \"line_no\" INTEGER NOT NULL,\n  \"product_id\" INTEGER NOT NULL,\n  \"qty\" INTEGER NOT NULL DEFAULT 1,\n  PRIMARY KEY (\"order_id\", \"line_no\")\n)".to_string(),
                "CREATE INDEX \"ix_items_product\" ON \"order_items\" (\"product_id\")".to_string(),
                "COMMENT ON TABLE \"order_items\" IS 'Order''s lines'".to_string(),
                "COMMENT ON COLUMN \"order_items\".\"qty\" IS '数量'".to_string(),
            ]
        );
        let mut my = t.clone();
        my.engine = Some("InnoDB".into());
        assert_eq!(
            create_table_sql(&my, Dialect::MySql, true),
            vec![
                "CREATE TABLE `order_items` (\n  `order_id` INTEGER NOT NULL,\n  `line_no` INTEGER NOT NULL,\n  `product_id` INTEGER NOT NULL,\n  `qty` INTEGER NOT NULL DEFAULT 1 COMMENT '数量',\n  PRIMARY KEY (`order_id`, `line_no`),\n  CONSTRAINT `fk_items_order` FOREIGN KEY (`order_id`, `line_no`) REFERENCES `orders` (`id`, `line`),\n  CONSTRAINT `fk_items_product` FOREIGN KEY (`product_id`) REFERENCES `products` (`id`)\n) ENGINE=InnoDB COMMENT='Order''s lines'".to_string(),
                "CREATE INDEX `ix_items_product` ON `order_items` (`product_id`)".to_string(),
            ]
        );
        assert_eq!(
            create_table_sql(&t, Dialect::ClickHouse, true),
            vec!["CREATE TABLE `order_items` (\n  `order_id` INTEGER,\n  `line_no` INTEGER,\n  `product_id` INTEGER,\n  `qty` INTEGER DEFAULT 1 COMMENT '数量'\n) ENGINE = MergeTree ORDER BY (`order_id`, `line_no`) COMMENT 'Order\\'s lines'".to_string()]
        );
        let no_pk = table("events", vec![col("ts", "DateTime", false, false)]);
        assert!(
            create_table_sql(&no_pk, Dialect::ClickHouse, false)[0]
                .ends_with("ENGINE = MergeTree ORDER BY tuple()")
        );
        assert_eq!(
            drop_table_sql("main.t", Dialect::Sqlite),
            "DROP TABLE \"main\".\"t\""
        );
        assert_eq!(drop_table_sql("t", Dialect::MySql), "DROP TABLE `t`");
        let g = &group_foreign_keys(&t)[0];
        assert_eq!(
            add_fk_sql("order_items", g, Dialect::Postgres).unwrap(),
            "ALTER TABLE \"order_items\" ADD CONSTRAINT \"fk_items_order\" FOREIGN KEY (\"order_id\", \"line_no\") REFERENCES \"orders\" (\"id\", \"line\")"
        );
        assert_eq!(
            drop_fk_sql("order_items", g, Dialect::MySql).unwrap(),
            "ALTER TABLE `order_items` DROP FOREIGN KEY `fk_items_order`"
        );
        assert!(add_fk_sql("x", g, Dialect::Sqlite).is_none());
    }

    #[test]
    fn ddl_fragments_must_be_self_contained() {
        for (frag, d) in [
            ("INTEGER", Dialect::Sqlite),
            ("numeric(10,2)", Dialect::Postgres),
            ("character varying(255)", Dialect::Postgres),
            ("integer[]", Dialect::Postgres),
            ("enum('a','b;c')", Dialect::MySql),
            ("DateTime64(3, 'Asia/Shanghai')", Dialect::ClickHouse),
            ("nextval('s'::regclass)", Dialect::Postgres),
            ("'it''s'", Dialect::Sqlite),
            ("", Dialect::Sqlite),
        ] {
            assert!(check_fragment(frag, d).is_ok(), "{frag}");
        }
        for (frag, d) in [
            ("INT); DROP TABLE users; --", Dialect::Sqlite),
            ("text -- trailing", Dialect::Postgres),
            ("int /* c */", Dialect::MySql),
            ("int /*!50000 , x int */", Dialect::MySql),
            ("varchar(10", Dialect::MySql),
            ("int)", Dialect::Postgres),
            ("'open", Dialect::Postgres),
            ("0; DELETE FROM t", Dialect::Postgres),
        ] {
            assert!(check_fragment(frag, d).is_err(), "{frag}");
        }
        let mut t = table("t", vec![col("a", "INTEGER", true, false)]);
        assert!(validate_table_ddl(&t, Dialect::Sqlite).is_ok());
        t.columns[0].default_expr = Some("1); DROP TABLE x; --".into());
        assert!(validate_table_ddl(&t, Dialect::Sqlite).is_err());
    }
}
