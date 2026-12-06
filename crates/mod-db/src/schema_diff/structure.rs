//! Structure diff (`diff_schemas`: make *target* look like *source*), FK topological ordering
//! and dialect-specific sync plans (including SQLite table rebuilds).

use super::ddl::{
    FkGroup, add_fk_sql, bare_name, column_sql, create_index_sql, create_table_sql, drop_fk_sql,
    drop_index_sql, drop_table_sql, group_foreign_keys, pk_columns, validate_table_ddl,
};
use super::types::{column_nullable, convert_schema, parse_type};
use crate::dialect::Dialect;
use atelier_db_proto::{ColumnDef, IndexDef, TableSchema};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DiffOptions {
    pub case_insensitive: bool,
    pub allow_drop_tables: bool,
    pub allow_drop_columns: bool,
    pub compare_comments: bool,
    /// Restrict to these (source) table names.
    pub only_tables: Option<Vec<String>>,
    /// Dialects enable logical type comparison and cross-engine conversion of created tables;
    /// without them native type strings are compared textually.
    pub source_dialect: Option<Dialect>,
    pub target_dialect: Option<Dialect>,
}

impl Default for DiffOptions {
    fn default() -> Self {
        Self {
            case_insensitive: true,
            allow_drop_tables: false,
            allow_drop_columns: false,
            compare_comments: false,
            only_tables: None,
            source_dialect: None,
            target_dialect: None,
        }
    }
}

impl DiffOptions {
    pub fn between(source: Dialect, target: Dialect) -> Self {
        Self {
            source_dialect: Some(source),
            target_dialect: Some(target),
            ..Self::default()
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColumnChange {
    /// Current (target) definition.
    pub before: ColumnDef,
    /// Desired (source, converted to the target dialect) definition.
    pub after: ColumnDef,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableAlter {
    pub table: String,
    pub source: TableSchema,
    pub target: TableSchema,
    pub add_columns: Vec<ColumnDef>,
    pub drop_columns: Vec<ColumnDef>,
    pub modify_columns: Vec<ColumnChange>,
    pub add_indexes: Vec<IndexDef>,
    pub drop_indexes: Vec<IndexDef>,
    pub add_fks: Vec<FkGroup>,
    pub drop_fks: Vec<FkGroup>,
    pub pk_changed: bool,
}

impl TableAlter {
    fn is_empty(&self) -> bool {
        self.add_columns.is_empty()
            && self.drop_columns.is_empty()
            && self.modify_columns.is_empty()
            && self.add_indexes.is_empty()
            && self.drop_indexes.is_empty()
            && self.add_fks.is_empty()
            && self.drop_fks.is_empty()
            && !self.pk_changed
    }
}

// Kept unboxed to match the plan's public API; diffs are small, short-lived collections.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum TableDiff {
    Create(TableSchema),
    Drop(TableSchema),
    Alter(TableAlter),
}

impl TableDiff {
    pub fn table_name(&self) -> &str {
        match self {
            Self::Create(t) | Self::Drop(t) => &t.name,
            Self::Alter(a) => &a.table,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaDiff {
    pub tables: Vec<TableDiff>,
    /// Source tables that could not be converted to the target engine (skipped above).
    #[serde(default)]
    pub errors: Vec<String>,
}

impl SchemaDiff {
    pub fn is_empty(&self) -> bool {
        self.tables.is_empty() && self.errors.is_empty()
    }
}

struct Cmp<'a> {
    o: &'a DiffOptions,
}

impl Cmp<'_> {
    fn key(&self, s: &str) -> String {
        if self.o.case_insensitive {
            s.to_lowercase()
        } else {
            s.to_string()
        }
    }

    fn same_type(&self, a: &str, b: &str) -> bool {
        match self.o.target_dialect {
            Some(d) => parse_type(d, a) == parse_type(d, b),
            None => normalize(a) == normalize(b),
        }
    }

    fn same_nullable(&self, a: &ColumnDef, b: &ColumnDef) -> bool {
        match self.o.target_dialect {
            Some(d) => column_nullable(d, a) == column_nullable(d, b),
            None => a.nullable == b.nullable,
        }
    }

    fn compare_defaults(&self) -> bool {
        self.o.source_dialect == self.o.target_dialect
    }

    fn cmp_default(&self, expr: &str) -> String {
        match self.o.target_dialect {
            Some(d) => normalize_default(&super::types::native_default(expr, d)),
            None => normalize_default(expr),
        }
    }

    fn column_differs(&self, s: &ColumnDef, t: &ColumnDef) -> bool {
        !self.same_type(&s.data_type, &t.data_type)
            || !self.same_nullable(s, t)
            || (self.compare_defaults()
                && s.default_expr.as_deref().map(|e| self.cmp_default(e))
                    != t.default_expr.as_deref().map(|e| self.cmp_default(e)))
            || (self.o.compare_comments
                && s.comment.as_deref().unwrap_or("") != t.comment.as_deref().unwrap_or(""))
    }
}

fn normalize(s: &str) -> String {
    s.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

fn normalize_default(s: &str) -> String {
    let mut t = s.trim();
    while t.starts_with('(') && t.ends_with(')') && t.len() >= 2 {
        t = t[1..t.len() - 1].trim();
    }
    t.to_string()
}

fn diff_table(src: &TableSchema, dst: &TableSchema, cmp: &Cmp<'_>) -> TableAlter {
    let o = cmp.o;
    let find = |cols: &[ColumnDef], name: &str| {
        cols.iter()
            .find(|c| cmp.key(&c.name) == cmp.key(name))
            .cloned()
    };
    let mut alter = TableAlter {
        table: dst.name.clone(),
        source: src.clone(),
        target: dst.clone(),
        add_columns: vec![],
        drop_columns: vec![],
        modify_columns: vec![],
        add_indexes: vec![],
        drop_indexes: vec![],
        add_fks: vec![],
        drop_fks: vec![],
        pk_changed: false,
    };
    for c in &src.columns {
        match find(&dst.columns, &c.name) {
            None => alter.add_columns.push(c.clone()),
            Some(t) if cmp.column_differs(c, &t) => alter.modify_columns.push(ColumnChange {
                before: t,
                after: c.clone(),
            }),
            Some(_) => {}
        }
    }
    if o.allow_drop_columns {
        alter.drop_columns = dst
            .columns
            .iter()
            .filter(|c| find(&src.columns, &c.name).is_none())
            .cloned()
            .collect();
    }
    let keys = |v: Vec<String>| v.into_iter().map(|c| cmp.key(&c)).collect::<Vec<_>>();
    alter.pk_changed = keys(pk_columns(src)) != keys(pk_columns(dst));

    let clickhouse = o.target_dialect == Some(Dialect::ClickHouse);
    if !clickhouse {
        let real = |i: &&IndexDef| !i.name.starts_with("sqlite_autoindex");
        let same_index = |a: &IndexDef, b: &IndexDef| {
            a.unique == b.unique && keys(a.columns.clone()) == keys(b.columns.clone())
        };
        for i in src.indexes.iter().filter(real) {
            match dst
                .indexes
                .iter()
                .find(|t| cmp.key(&t.name) == cmp.key(&i.name))
            {
                None => alter.add_indexes.push(i.clone()),
                Some(t) if !same_index(i, t) => {
                    alter.drop_indexes.push(t.clone());
                    alter.add_indexes.push(i.clone());
                }
                Some(_) => {}
            }
        }
        for t in dst.indexes.iter().filter(real) {
            if !src
                .indexes
                .iter()
                .any(|i| cmp.key(&i.name) == cmp.key(&t.name))
            {
                alter.drop_indexes.push(t.clone());
            }
        }
        let sf = group_foreign_keys(src);
        let df = group_foreign_keys(dst);
        alter.add_fks = sf
            .iter()
            .filter(|g| !df.iter().any(|d| d.signature() == g.signature()))
            .cloned()
            .map(|mut g| {
                g.table = dst.name.clone();
                g
            })
            .collect();
        alter.drop_fks = df
            .iter()
            .filter(|g| !sf.iter().any(|s| s.signature() == g.signature()))
            .cloned()
            .collect();
    }
    alter
}

/// Changes that make `target` structurally equal to `source`.
pub fn diff_schemas(source: &[TableSchema], target: &[TableSchema], o: &DiffOptions) -> SchemaDiff {
    let cmp = Cmp { o };
    let wanted = |name: &str| {
        o.only_tables.as_ref().is_none_or(|only| {
            only.iter()
                .any(|n| cmp.key(bare_name(n)) == cmp.key(bare_name(name)))
        })
    };
    let convert = |t: &TableSchema| match (o.source_dialect, o.target_dialect) {
        (Some(f), Some(to)) => convert_schema(t, f, to),
        _ => Ok(t.clone()),
    };
    let mut tables = Vec::new();
    let mut errors = Vec::new();
    for s in source.iter().filter(|t| wanted(&t.name)) {
        let s = match convert(s) {
            Ok(s) => s,
            Err(e) => {
                errors.push(e.to_string());
                continue;
            }
        };
        match target.iter().find(|t| cmp.key(&t.name) == cmp.key(&s.name)) {
            None => tables.push(TableDiff::Create(s)),
            Some(t) => {
                let a = diff_table(&s, t, &cmp);
                if !a.is_empty() {
                    tables.push(TableDiff::Alter(a));
                }
            }
        }
    }
    if o.allow_drop_tables {
        for t in target.iter().filter(|t| wanted(&t.name)) {
            if !source.iter().any(|s| cmp.key(&s.name) == cmp.key(&t.name)) {
                tables.push(TableDiff::Drop(t.clone()));
            }
        }
    }
    SchemaDiff { tables, errors }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopoOrder {
    /// Parents before children.
    pub order: Vec<String>,
    /// FKs on dependency cycles: create the tables first, then `ALTER … ADD` these.
    pub deferred_fks: Vec<FkGroup>,
}

/// Kahn's algorithm with a `BTreeSet` ready queue (stable, case-insensitive names); self
/// references and references outside `tables` are ignored; cycles are broken at the smallest
/// remaining table, deferring its FKs.
pub fn topo_sort_tables(tables: &[TableSchema]) -> TopoOrder {
    let key = |s: &str| bare_name(s).to_lowercase();
    let by_key: BTreeMap<String, &TableSchema> = tables.iter().map(|t| (key(&t.name), t)).collect();
    let mut parents: BTreeMap<String, BTreeSet<String>> = by_key
        .iter()
        .map(|(k, t)| {
            let ps = t
                .foreign_keys
                .iter()
                .map(|f| key(&f.ref_table))
                .filter(|p| p != k && by_key.contains_key(p))
                .collect();
            (k.clone(), ps)
        })
        .collect();
    let mut ready: BTreeSet<String> = parents
        .iter()
        .filter(|(_, p)| p.is_empty())
        .map(|(k, _)| k.clone())
        .collect();
    let mut done: BTreeSet<String> = BTreeSet::new();
    let mut out = TopoOrder::default();
    while done.len() < by_key.len() {
        let Some(n) = ready.pop_first() else {
            // Cycle: defer the FKs of the smallest remaining table.
            let m = by_key
                .keys()
                .find(|k| !done.contains(*k))
                .cloned()
                .expect("remaining table");
            let pending = std::mem::take(parents.get_mut(&m).expect("known table"));
            out.deferred_fks.extend(
                group_foreign_keys(by_key[&m])
                    .into_iter()
                    .filter(|g| pending.contains(&key(&g.ref_table))),
            );
            ready.insert(m);
            continue;
        };
        if !done.insert(n.clone()) {
            continue;
        }
        out.order.push(by_key[&n].name.clone());
        for (child, ps) in parents.iter_mut() {
            if ps.remove(&n) && ps.is_empty() && !done.contains(child) {
                ready.insert(child.clone());
            }
        }
    }
    out
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncPlan {
    pub statements: Vec<String>,
    pub warnings: Vec<String>,
    /// Drops tables / columns or rebuilds tables (data may be lost).
    pub destructive: bool,
    /// SQLite tables rebuilt by this plan. Such a plan is
    /// `PRAGMA foreign_keys=OFF; BEGIN; …; COMMIT; PRAGMA foreign_keys=ON` and must be applied
    /// with `DbWorkbench::apply_sync_plan` (trigger check, rollback, `foreign_key_check`).
    #[serde(default)]
    pub rebuilt_tables: Vec<String>,
    /// Problems that make the plan unsafe to apply (unconvertible or non-plain column types /
    /// defaults); `DbWorkbench::apply_sync_plan` refuses plans with errors.
    #[serde(default)]
    pub errors: Vec<String>,
}

pub const SQLITE_FK_OFF: &str = "PRAGMA foreign_keys=OFF";
pub const SQLITE_FK_ON: &str = "PRAGMA foreign_keys=ON";

#[derive(Default)]
struct Phases {
    drop_fk: Vec<String>,
    drop_idx: Vec<String>,
    drop_tables: Vec<String>,
    create: Vec<String>,
    alter: Vec<String>,
    rebuild: Vec<String>,
    create_idx: Vec<String>,
    add_fk: Vec<String>,
}

fn needs_sqlite_rebuild(a: &TableAlter) -> bool {
    !a.modify_columns.is_empty()
        || !a.drop_columns.is_empty()
        || a.pk_changed
        || !a.add_fks.is_empty()
        || !a.drop_fks.is_empty()
        || a.add_columns
            .iter()
            .any(|c| c.primary_key || (!c.nullable && c.default_expr.is_none()))
}

fn sqlite_rebuild(a: &TableAlter, ph: &mut Phases, plan: &mut SyncPlan) {
    let d = Dialect::Sqlite;
    let tmp = format!("_atelier_new_{}", a.table);
    let mut new = a.source.clone();
    new.name = tmp.clone();
    new.indexes
        .retain(|i| i.name.starts_with("sqlite_autoindex_"));
    // Autoindexes are not standalone schema objects. Do not silently remove a target
    // UNIQUE constraint that the desired table does not reproduce during another change.
    for constraint in a
        .target
        .indexes
        .iter()
        .filter(|i| i.unique && i.name.starts_with("sqlite_autoindex_"))
    {
        let reproduced = new.indexes.iter().any(|i| {
            i.unique
                && i.columns.len() == constraint.columns.len()
                && i.columns
                    .iter()
                    .zip(&constraint.columns)
                    .all(|(s, t)| s.eq_ignore_ascii_case(t))
        });
        if !reproduced {
            plan.errors.push(format!(
                "rebuild of `{}` would remove UNIQUE constraint `{}`",
                a.table, constraint.name
            ));
        }
    }
    ph.rebuild.push(create_table_sql(&new, d, true).remove(0));
    let common: Vec<String> = a
        .source
        .columns
        .iter()
        .filter(|c| {
            a.target
                .columns
                .iter()
                .any(|t| t.name.eq_ignore_ascii_case(&c.name))
        })
        .map(|c| d.quote_ident(&c.name))
        .collect();
    if !common.is_empty() {
        let cols = common.join(", ");
        ph.rebuild.push(format!(
            "INSERT INTO {} ({cols}) SELECT {cols} FROM {}",
            d.quote_ident(&tmp),
            d.quote_ident(&a.table)
        ));
    }
    ph.rebuild.push(drop_table_sql(&a.table, d));
    ph.rebuild.push(format!(
        "ALTER TABLE {} RENAME TO {}",
        d.quote_ident(&tmp),
        d.quote_ident(&a.table)
    ));
    ph.rebuild.extend(
        a.source
            .indexes
            .iter()
            .filter(|i| !i.name.starts_with("sqlite_autoindex"))
            .filter_map(|i| create_index_sql(&a.table, i, d)),
    );
    plan.destructive = true;
    plan.rebuilt_tables.push(a.table.clone());
    plan.warnings.push(format!(
        "table `{}` is rebuilt (create copy, INSERT … SELECT, drop, rename)",
        a.table
    ));
    for c in a.source.columns.iter().filter(|c| {
        !c.nullable
            && c.default_expr.is_none()
            && !a
                .target
                .columns
                .iter()
                .any(|t| t.name.eq_ignore_ascii_case(&c.name))
    }) {
        plan.warnings.push(format!(
            "new NOT NULL column `{}`.`{}` has no default; the copy fails if `{}` has rows",
            a.table, c.name, a.table
        ));
    }
}

fn alter_columns(a: &TableAlter, d: Dialect, ph: &mut Phases, plan: &mut SyncPlan) {
    let t = d.quote_ident(&a.table);
    for c in &a.add_columns {
        if !c.nullable && c.default_expr.is_none() && d == Dialect::Postgres {
            plan.warnings.push(format!(
                "adding NOT NULL column `{}`.`{}` without default fails on non-empty tables",
                a.table, c.name
            ));
        }
        ph.alter
            .push(format!("ALTER TABLE {t} ADD COLUMN {}", column_sql(c, d)));
    }
    for ch in &a.modify_columns {
        let (b, n) = (&ch.before, &ch.after);
        let col = d.quote_ident(&n.name);
        match d {
            Dialect::Postgres => {
                if parse_type(d, &b.data_type) != parse_type(d, &n.data_type) {
                    ph.alter.push(format!(
                        "ALTER TABLE {t} ALTER COLUMN {col} TYPE {ty} USING {col}::{ty}",
                        ty = n.data_type
                    ));
                }
                if b.nullable != n.nullable {
                    let op = if n.nullable { "DROP" } else { "SET" };
                    ph.alter
                        .push(format!("ALTER TABLE {t} ALTER COLUMN {col} {op} NOT NULL"));
                }
                if b.default_expr != n.default_expr {
                    ph.alter.push(match &n.default_expr {
                        Some(e) => format!("ALTER TABLE {t} ALTER COLUMN {col} SET DEFAULT {e}"),
                        None => format!("ALTER TABLE {t} ALTER COLUMN {col} DROP DEFAULT"),
                    });
                }
            }
            Dialect::MySql | Dialect::ClickHouse => {
                ph.alter.push(format!(
                    "ALTER TABLE {t} MODIFY COLUMN {}",
                    column_sql(n, d)
                ));
            }
            Dialect::Sqlite => {}
        }
    }
    if a.pk_changed {
        let new_pk = pk_columns(&a.source);
        let cols = new_pk
            .iter()
            .map(|c| d.quote_ident(c))
            .collect::<Vec<_>>()
            .join(", ");
        let had_pk = !pk_columns(&a.target).is_empty();
        match d {
            Dialect::Postgres => {
                if had_pk {
                    ph.alter.push(format!(
                        "ALTER TABLE {t} DROP CONSTRAINT {}",
                        d.quote_ident(&format!("{}_pkey", a.table))
                    ));
                    plan.warnings.push(format!(
                        "assumes the primary key constraint of `{}` is named `{}_pkey`",
                        a.table, a.table
                    ));
                }
                if !new_pk.is_empty() {
                    ph.alter
                        .push(format!("ALTER TABLE {t} ADD PRIMARY KEY ({cols})"));
                }
            }
            Dialect::MySql => {
                let mut parts = Vec::new();
                if had_pk {
                    parts.push("DROP PRIMARY KEY".to_string());
                }
                if !new_pk.is_empty() {
                    parts.push(format!("ADD PRIMARY KEY ({cols})"));
                }
                ph.alter
                    .push(format!("ALTER TABLE {t} {}", parts.join(", ")));
            }
            _ => plan.warnings.push(format!(
                "primary key / ORDER BY of `{}` cannot be changed in place on ClickHouse",
                a.table
            )),
        }
    }
    for c in &a.drop_columns {
        plan.destructive = true;
        ph.alter.push(format!(
            "ALTER TABLE {t} DROP COLUMN {}",
            d.quote_ident(&c.name)
        ));
    }
}

/// Orders: drop FKs/indexes → drop tables (children first) → create tables (parents first) →
/// alter columns / SQLite rebuilds → create indexes → add FKs (incl. cycle-deferred ones).
pub fn plan_structure_sync(diff: &SchemaDiff, target: Dialect) -> SyncPlan {
    let d = target;
    let mut plan = SyncPlan {
        errors: diff.errors.clone(),
        ..SyncPlan::default()
    };
    for td in &diff.tables {
        let rendered = match td {
            TableDiff::Create(t) => t,
            TableDiff::Alter(a) => &a.source,
            TableDiff::Drop(_) => continue,
        };
        if let Err(e) = validate_table_ddl(rendered, d) {
            plan.errors.push(e);
        }
    }
    let mut ph = Phases::default();

    let dropped: Vec<TableSchema> = diff
        .tables
        .iter()
        .filter_map(|t| match t {
            TableDiff::Drop(s) => Some(s.clone()),
            _ => None,
        })
        .collect();
    for name in topo_sort_tables(&dropped).order.iter().rev() {
        plan.destructive = true;
        ph.drop_tables.push(drop_table_sql(name, d));
    }

    let created: Vec<TableSchema> = diff
        .tables
        .iter()
        .filter_map(|t| match t {
            TableDiff::Create(s) => Some(s.clone()),
            _ => None,
        })
        .collect();
    let topo = topo_sort_tables(&created);
    for name in &topo.order {
        let t = created.iter().find(|t| &t.name == name).expect("topo name");
        let mut stmts = create_table_sql(t, d, d == Dialect::Sqlite).into_iter();
        ph.create.extend(stmts.next());
        for s in stmts {
            if s.starts_with("COMMENT ON") {
                ph.create.push(s);
            } else {
                ph.create_idx.push(s);
            }
        }
        ph.add_fk.extend(
            group_foreign_keys(t)
                .iter()
                .filter_map(|g| add_fk_sql(&t.name, g, d)),
        );
        if d == Dialect::ClickHouse && !t.foreign_keys.is_empty() {
            plan.warnings.push(format!(
                "ClickHouse has no foreign keys; FKs of `{}` skipped",
                t.name
            ));
        }
    }

    for td in &diff.tables {
        let TableDiff::Alter(a) = td else { continue };
        if d == Dialect::Sqlite && needs_sqlite_rebuild(a) {
            sqlite_rebuild(a, &mut ph, &mut plan);
            continue;
        }
        ph.drop_fk.extend(
            a.drop_fks
                .iter()
                .filter_map(|g| drop_fk_sql(&a.table, g, d)),
        );
        ph.drop_idx.extend(
            a.drop_indexes
                .iter()
                .filter_map(|i| drop_index_sql(&a.table, i, d)),
        );
        alter_columns(a, d, &mut ph, &mut plan);
        ph.create_idx.extend(
            a.add_indexes
                .iter()
                .filter_map(|i| create_index_sql(&a.table, i, d)),
        );
        ph.add_fk
            .extend(a.add_fks.iter().filter_map(|g| add_fk_sql(&a.table, g, d)));
    }

    let Phases {
        drop_fk,
        drop_idx,
        drop_tables,
        create,
        alter,
        rebuild,
        create_idx,
        add_fk,
    } = ph;
    let wrap = !rebuild.is_empty();
    let mut statements: Vec<String> = Vec::new();
    if wrap {
        statements.push(SQLITE_FK_OFF.into());
        statements.push("BEGIN".into());
    }
    statements.extend(drop_fk);
    statements.extend(drop_idx);
    statements.extend(drop_tables);
    statements.extend(create);
    statements.extend(alter);
    statements.extend(rebuild);
    statements.extend(create_idx);
    statements.extend(add_fk);
    if wrap {
        statements.push("COMMIT".into());
        statements.push(SQLITE_FK_ON.into());
    }
    plan.statements = statements;
    plan
}

/// The plan is a wrapped SQLite rebuild (see [`SyncPlan::rebuilt_tables`]).
pub fn is_sqlite_rebuild_plan(plan: &SyncPlan) -> bool {
    let s = &plan.statements;
    s.len() >= 4
        && s[0] == SQLITE_FK_OFF
        && s[1] == "BEGIN"
        && s[s.len() - 2] == "COMMIT"
        && s[s.len() - 1] == SQLITE_FK_ON
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema_diff::ddl::tests::{col, fk, order_items, table};

    fn customers() -> TableSchema {
        table(
            "customers",
            vec![
                col("id", "INTEGER", false, true),
                col("email", "TEXT", true, false),
            ],
        )
    }

    fn orders() -> TableSchema {
        let mut t = table(
            "orders",
            vec![
                col("id", "INTEGER", false, true),
                col("line", "INTEGER", false, false),
                col("customer_id", "INTEGER", false, false),
            ],
        );
        t.foreign_keys
            .push(fk("fk_orders_customer", "customer_id", "customers", "id"));
        t
    }

    #[test]
    fn topo_handles_cycles_and_self_references() {
        let mut emp = table(
            "employees",
            vec![
                col("id", "INTEGER", false, true),
                col("manager_id", "INTEGER", true, false),
            ],
        );
        emp.foreign_keys
            .push(fk("fk_mgr", "manager_id", "employees", "id"));
        let mut a = table(
            "a",
            vec![
                col("id", "INTEGER", false, true),
                col("b_id", "INTEGER", true, false),
            ],
        );
        a.foreign_keys.push(fk("fk_a_b", "b_id", "b", "id"));
        let mut b = table(
            "b",
            vec![
                col("id", "INTEGER", false, true),
                col("a_id", "INTEGER", true, false),
            ],
        );
        b.foreign_keys.push(fk("fk_b_a", "a_id", "a", "id"));
        let topo = topo_sort_tables(&[order_items(), orders(), customers(), emp, b, a]);
        assert_eq!(
            topo.order,
            ["customers", "employees", "orders", "order_items", "a", "b"]
        );
        assert_eq!(topo.deferred_fks.len(), 1);
        assert_eq!(topo.deferred_fks[0].name, "fk_a_b");
        // order_items also references `main.products`, which is not in the set: ignored.
    }

    #[test]
    fn diff_detects_creates_alters_and_drops() {
        let mut src_orders = orders();
        src_orders.columns.push(col("note", "TEXT", true, false));
        src_orders.columns[1].data_type = "BIGINT".into();
        src_orders.indexes.push(IndexDef {
            name: "ix_orders_customer".into(),
            columns: vec!["customer_id".into()],
            unique: false,
        });
        let source = vec![customers(), src_orders];
        let mut dst_orders = orders();
        dst_orders.columns.push(col("legacy", "TEXT", true, false));
        dst_orders.foreign_keys[0].name = "fk_orders_1".into(); // renamed only: no change
        let target = vec![
            dst_orders,
            table("old_stuff", vec![col("id", "INTEGER", false, true)]),
        ];

        let o = DiffOptions {
            allow_drop_tables: true,
            allow_drop_columns: true,
            ..DiffOptions::between(Dialect::Sqlite, Dialect::Sqlite)
        };
        let diff = diff_schemas(&source, &target, &o);
        assert_eq!(diff.tables.len(), 3);
        assert!(matches!(&diff.tables[0], TableDiff::Create(t) if t.name == "customers"));
        let TableDiff::Alter(a) = &diff.tables[1] else {
            panic!("{:?}", diff.tables[1])
        };
        assert_eq!(a.add_columns.len(), 1);
        assert_eq!(a.drop_columns[0].name, "legacy");
        assert!(
            a.modify_columns.is_empty(),
            "INTEGER vs BIGINT are both Int64 on SQLite"
        );
        assert_eq!(a.add_indexes.len(), 1);
        assert!(a.add_fks.is_empty() && a.drop_fks.is_empty());
        assert!(!a.pk_changed);
        assert!(matches!(&diff.tables[2], TableDiff::Drop(t) if t.name == "old_stuff"));

        // Without drop permissions nothing is dropped; identical schemas diff to nothing.
        let diff = diff_schemas(
            &source,
            &target,
            &DiffOptions::between(Dialect::Sqlite, Dialect::Sqlite),
        );
        assert_eq!(diff.tables.len(), 2);
        assert!(diff_schemas(&source, &source, &DiffOptions::default()).is_empty());
        let only = DiffOptions {
            only_tables: Some(vec!["customers".into()]),
            ..DiffOptions::default()
        };
        assert_eq!(diff_schemas(&source, &target, &only).tables.len(), 1);
    }

    #[test]
    fn sqlite_plan_rebuilds_and_orders_by_fk() {
        let mut src_orders = orders();
        src_orders.columns[1].nullable = true; // modify -> rebuild
        src_orders.indexes.push(IndexDef {
            name: "ix_orders_customer".into(),
            columns: vec!["customer_id".into()],
            unique: false,
        });
        let mut src_items = order_items();
        src_items.foreign_keys.truncate(2);
        let source = vec![src_items, src_orders, customers()];
        let target = vec![
            orders(),
            table("customers", vec![col("id", "INTEGER", false, true)]),
        ];
        let diff = diff_schemas(
            &source,
            &target,
            &DiffOptions::between(Dialect::Sqlite, Dialect::Sqlite),
        );
        let plan = plan_structure_sync(&diff, Dialect::Sqlite);
        let s = &plan.statements;
        assert!(plan.destructive);
        assert!(s[2].starts_with("CREATE TABLE \"order_items\""), "{s:#?}");
        let pos = |p: &str| {
            s.iter()
                .position(|x| x.starts_with(p))
                .unwrap_or_else(|| panic!("{p} missing in {s:#?}"))
        };
        assert_eq!(&s[..2], ["PRAGMA foreign_keys=OFF", "BEGIN"]);
        assert_eq!(&s[s.len() - 2..], ["COMMIT", "PRAGMA foreign_keys=ON"]);
        assert!(is_sqlite_rebuild_plan(&plan));
        assert_eq!(plan.rebuilt_tables, ["orders"]);
        assert!(
            pos("ALTER TABLE \"customers\" ADD COLUMN \"email\" TEXT")
                < pos("CREATE TABLE \"_atelier_new_orders\"")
        );
        let off = pos("CREATE TABLE \"_atelier_new_orders\"") - 1;
        assert_eq!(&s[off + 1..off + 6], [
            "CREATE TABLE \"_atelier_new_orders\" (\n  \"id\" INTEGER NOT NULL,\n  \"line\" INTEGER,\n  \"customer_id\" INTEGER NOT NULL,\n  PRIMARY KEY (\"id\"),\n  CONSTRAINT \"fk_orders_customer\" FOREIGN KEY (\"customer_id\") REFERENCES \"customers\" (\"id\")\n)".to_string(),
            "INSERT INTO \"_atelier_new_orders\" (\"id\", \"line\", \"customer_id\") SELECT \"id\", \"line\", \"customer_id\" FROM \"orders\"".to_string(),
            "DROP TABLE \"orders\"".to_string(),
            "ALTER TABLE \"_atelier_new_orders\" RENAME TO \"orders\"".to_string(),
            "CREATE INDEX \"ix_orders_customer\" ON \"orders\" (\"customer_id\")".to_string(),
        ]);
        assert!(pos("CREATE INDEX \"ix_items_product\"") > off + 5);
        assert!(pos("CREATE INDEX \"ix_items_product\"") < pos("COMMIT"));
    }

    #[test]
    fn postgres_and_mysql_plans() {
        let mut src = orders();
        src.columns[1].data_type = "bigint".into();
        src.columns[1].nullable = true;
        src.columns.push(col("note", "text", true, false));
        let mut dst = orders();
        dst.columns[1].data_type = "integer".into();
        dst.foreign_keys.clear();
        dst.indexes.push(IndexDef {
            name: "ix_old".into(),
            columns: vec!["line".into()],
            unique: false,
        });
        let diff = diff_schemas(
            &[src, customers()],
            &[dst],
            &DiffOptions::between(Dialect::Postgres, Dialect::Postgres),
        );
        let pg = plan_structure_sync(&diff, Dialect::Postgres);
        assert_eq!(
            pg.statements,
            vec![
                "DROP INDEX \"ix_old\"",
                "CREATE TABLE \"customers\" (\n  \"id\" INTEGER NOT NULL,\n  \"email\" TEXT,\n  PRIMARY KEY (\"id\")\n)",
                "ALTER TABLE \"orders\" ADD COLUMN \"note\" text",
                "ALTER TABLE \"orders\" ALTER COLUMN \"line\" TYPE bigint USING \"line\"::bigint",
                "ALTER TABLE \"orders\" ALTER COLUMN \"line\" DROP NOT NULL",
                "ALTER TABLE \"orders\" ADD CONSTRAINT \"fk_orders_customer\" FOREIGN KEY (\"customer_id\") REFERENCES \"customers\" (\"id\")",
            ]
        );
        assert!(!pg.destructive);
        let my = plan_structure_sync(&diff, Dialect::MySql);
        assert!(
            my.statements
                .contains(&"ALTER TABLE `orders` MODIFY COLUMN `line` bigint".to_string()),
            "{:#?}",
            my.statements
        );
        assert!(
            my.statements
                .contains(&"DROP INDEX `ix_old` ON `orders`".to_string())
        );

        let mut pk_src = customers();
        pk_src.columns[1].primary_key = true;
        let d2 = diff_schemas(&[pk_src], &[customers()], &DiffOptions::default());
        assert_eq!(
            plan_structure_sync(&d2, Dialect::MySql).statements,
            ["ALTER TABLE `customers` DROP PRIMARY KEY, ADD PRIMARY KEY (`id`, `email`)"]
        );
        let pgp = plan_structure_sync(&d2, Dialect::Postgres);
        assert_eq!(
            pgp.statements[0],
            "ALTER TABLE \"customers\" DROP CONSTRAINT \"customers_pkey\""
        );
        assert_eq!(pgp.warnings.len(), 1);
    }

    #[test]
    fn cross_dialect_create_is_converted() {
        let pg = table(
            "t",
            vec![
                col("id", "bigint", false, true),
                col("price", "numeric(10,2)", true, false),
            ],
        );
        let diff = diff_schemas(
            &[pg],
            &[],
            &DiffOptions::between(Dialect::Postgres, Dialect::ClickHouse),
        );
        let plan = plan_structure_sync(&diff, Dialect::ClickHouse);
        assert_eq!(
            plan.statements,
            [
                "CREATE TABLE `t` (\n  `id` Int64,\n  `price` Nullable(Decimal(10,2))\n) ENGINE = MergeTree ORDER BY (`id`)"
            ]
        );
    }

    #[test]
    fn unsafe_or_unconvertible_columns_become_plan_errors() {
        let mut evil = customers();
        evil.columns[1].data_type = "TEXT); DROP TABLE customers; --".into();
        let diff = diff_schemas(
            &[evil],
            &[],
            &DiffOptions::between(Dialect::Sqlite, Dialect::Sqlite),
        );
        let plan = plan_structure_sync(&diff, Dialect::Sqlite);
        assert_eq!(plan.errors.len(), 1, "{plan:?}");
        assert!(plan.errors[0].contains("email"));

        let mut pg = customers();
        pg.columns[1].data_type = "tsvector".into();
        let diff = diff_schemas(
            &[pg, orders()],
            &[],
            &DiffOptions::between(Dialect::Postgres, Dialect::MySql),
        );
        assert_eq!(diff.tables.len(), 1, "orders still diffs");
        assert_eq!(diff.errors.len(), 1);
        assert!(!diff.is_empty());
        let plan = plan_structure_sync(&diff, Dialect::MySql);
        assert!(plan.errors[0].contains("tsvector"), "{:?}", plan.errors);
    }

    #[test]
    fn mysql_same_dialect_diff_converges_on_escaped_and_parenthesized_defaults() {
        let mut t = table(
            "settings",
            vec![
                col("id", "bigint", false, true),
                col("path", "varchar(64)", false, false),
                col("note", "text", true, false),
            ],
        );
        t.columns[1].default_expr = Some(r"'C:\\root'".into());
        t.columns[2].default_expr = Some("('word')".into());
        let diff = diff_schemas(
            &[t.clone()],
            &[t],
            &DiffOptions::between(Dialect::MySql, Dialect::MySql),
        );
        assert!(diff.is_empty(), "{diff:?}");
    }
}
