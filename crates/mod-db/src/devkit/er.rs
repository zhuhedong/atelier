//! ER graph for the Host `Graph` surface (`atelier-protocol` only has a `SurfaceKind::Graph`
//! placeholder, so the data contract lives here). Layout: columns by FK depth (parents left),
//! deterministic coordinates.

use crate::schema_diff::ddl::{bare_name, group_foreign_keys};
use crate::schema_diff::structure::topo_sort_tables;
use atelier_db_proto::TableSchema;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub const COLUMN_WIDTH: f32 = 320.0;
pub const HEADER_HEIGHT: f32 = 40.0;
pub const FIELD_HEIGHT: f32 = 22.0;
pub const NODE_GAP: f32 = 40.0;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ErGraph {
    pub nodes: Vec<ErNode>,
    pub edges: Vec<ErEdge>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ErNode {
    pub id: String,
    pub title: String,
    pub subtitle: Option<String>,
    pub fields: Vec<ErField>,
    pub x: f32,
    pub y: f32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErField {
    pub name: String,
    pub data_type: String,
    pub primary_key: bool,
    pub foreign_key: bool,
    pub nullable: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErEdge {
    pub id: String,
    pub from: String,
    pub from_fields: Vec<String>,
    pub to: String,
    pub to_fields: Vec<String>,
    pub label: String,
}

fn key(s: &str) -> String {
    bare_name(s).to_lowercase()
}

/// All tables, or the FK neighbourhood (`depth` hops, both directions) of `focus`.
pub fn build_er_graph(tables: &[TableSchema], focus: Option<&str>, depth: usize) -> ErGraph {
    let by_key: BTreeMap<String, &TableSchema> = tables.iter().map(|t| (key(&t.name), t)).collect();
    let mut adj: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for t in tables {
        for f in &t.foreign_keys {
            let (a, b) = (key(&t.name), key(&f.ref_table));
            if by_key.contains_key(&b) {
                adj.entry(a.clone()).or_default().insert(b.clone());
                adj.entry(b).or_default().insert(a);
            }
        }
    }
    let selected: BTreeSet<String> = match focus.map(key).filter(|f| by_key.contains_key(f)) {
        None => by_key.keys().cloned().collect(),
        Some(f) => {
            let mut seen = BTreeSet::from([f.clone()]);
            let mut queue = VecDeque::from([(f, 0usize)]);
            while let Some((n, d)) = queue.pop_front() {
                if d >= depth {
                    continue;
                }
                for m in adj.get(&n).into_iter().flatten() {
                    if seen.insert(m.clone()) {
                        queue.push_back((m.clone(), d + 1));
                    }
                }
            }
            seen
        }
    };
    let subset: Vec<TableSchema> = selected.iter().map(|k| by_key[k].clone()).collect();
    let topo = topo_sort_tables(&subset);
    let deferred: BTreeSet<String> = topo
        .deferred_fks
        .iter()
        .map(|g| format!("{}.{}", key(&g.table), g.name))
        .collect();
    let mut layer: BTreeMap<String, usize> = BTreeMap::new();
    for name in &topo.order {
        let t = by_key[&key(name)];
        let l = group_foreign_keys(t)
            .iter()
            .filter(|g| !deferred.contains(&format!("{}.{}", key(&t.name), g.name)))
            .filter_map(|g| {
                layer
                    .get(&key(&g.ref_table))
                    .filter(|_| key(&g.ref_table) != key(&t.name))
            })
            .map(|l| l + 1)
            .max()
            .unwrap_or(0);
        layer.insert(key(name), l);
    }
    let mut columns: BTreeMap<usize, Vec<&TableSchema>> = BTreeMap::new();
    for (k, l) in &layer {
        columns.entry(*l).or_default().push(by_key[k]);
    }
    let mut nodes = Vec::new();
    for (l, ts) in columns {
        let mut y = 0.0f32;
        for t in ts {
            let fk_cols: BTreeSet<String> = t
                .foreign_keys
                .iter()
                .map(|f| f.column.to_lowercase())
                .collect();
            nodes.push(ErNode {
                id: t.name.clone(),
                title: t.name.clone(),
                subtitle: t
                    .comment
                    .clone()
                    .filter(|c| !c.is_empty())
                    .or_else(|| t.engine.clone()),
                fields: t
                    .columns
                    .iter()
                    .map(|c| ErField {
                        name: c.name.clone(),
                        data_type: c.data_type.clone(),
                        primary_key: c.primary_key,
                        foreign_key: fk_cols.contains(&c.name.to_lowercase()),
                        nullable: c.nullable,
                    })
                    .collect(),
                x: l as f32 * COLUMN_WIDTH,
                y,
            });
            y += HEADER_HEIGHT + t.columns.len() as f32 * FIELD_HEIGHT + NODE_GAP;
        }
    }
    let mut edges = Vec::new();
    for t in &subset {
        for g in group_foreign_keys(t) {
            let Some(target) = by_key
                .get(&key(&g.ref_table))
                .filter(|_| selected.contains(&key(&g.ref_table)))
            else {
                continue;
            };
            edges.push(ErEdge {
                id: format!("{}.{}", t.name, g.name),
                from: t.name.clone(),
                from_fields: g.columns.clone(),
                to: target.name.clone(),
                to_fields: g.ref_columns.clone(),
                label: g.name.clone(),
            });
        }
    }
    ErGraph { nodes, edges }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema_diff::ddl::tests::{col, fk, order_items, table};

    fn schema() -> Vec<TableSchema> {
        let orders = {
            let mut t = table(
                "orders",
                vec![
                    col("id", "INTEGER", false, true),
                    col("line", "INTEGER", false, true),
                    col("customer_id", "INTEGER", false, false),
                ],
            );
            t.foreign_keys
                .push(fk("fk_oc", "customer_id", "customers", "id"));
            t
        };
        let products = table("products", vec![col("id", "INTEGER", false, true)]);
        let customers = table("customers", vec![col("id", "INTEGER", false, true)]);
        let mut emp = table(
            "employees",
            vec![
                col("id", "INTEGER", false, true),
                col("boss", "INTEGER", true, false),
            ],
        );
        emp.foreign_keys
            .push(fk("fk_boss", "boss", "employees", "id"));
        vec![order_items(), orders, products, customers, emp]
    }

    #[test]
    fn composite_fk_edges_and_layers() {
        let g = build_er_graph(&schema(), None, 0);
        assert_eq!(g.nodes.len(), 5);
        let items_edge = g
            .edges
            .iter()
            .find(|e| e.label == "fk_items_order")
            .unwrap();
        assert_eq!(items_edge.from_fields, ["order_id", "line_no"]);
        assert_eq!(items_edge.to_fields, ["id", "line"]);
        assert_eq!(items_edge.to, "orders");
        assert_eq!(
            g.edges.len(),
            4,
            "composite FK is one edge; self reference kept"
        );
        let x = |n: &str| g.nodes.iter().find(|x| x.id == n).unwrap().x;
        assert_eq!(
            (x("customers"), x("orders"), x("order_items")),
            (0.0, COLUMN_WIDTH, 2.0 * COLUMN_WIDTH)
        );
        assert_eq!(x("employees"), 0.0);
        let items = g.nodes.iter().find(|n| n.id == "order_items").unwrap();
        assert!(
            items
                .fields
                .iter()
                .find(|f| f.name == "product_id")
                .unwrap()
                .foreign_key
        );
        assert!(items.fields[0].primary_key);
        // Column 0 stacks customers, employees, products in name order.
        let ys: Vec<(String, f32)> = g
            .nodes
            .iter()
            .filter(|n| n.x == 0.0)
            .map(|n| (n.id.clone(), n.y))
            .collect();
        assert_eq!(
            ys,
            [
                ("customers".to_string(), 0.0),
                ("employees".to_string(), 102.0),
                ("products".to_string(), 226.0)
            ]
        );
    }

    #[test]
    fn focus_and_reproducible_layout() {
        let mut shuffled = schema();
        shuffled.reverse();
        assert_eq!(
            build_er_graph(&schema(), None, 0),
            build_er_graph(&shuffled, None, 0)
        );
        let g = build_er_graph(&schema(), Some("orders"), 1);
        let ids: BTreeSet<&str> = g.nodes.iter().map(|n| n.id.as_str()).collect();
        assert_eq!(ids, BTreeSet::from(["customers", "order_items", "orders"]));
        assert!(
            g.edges
                .iter()
                .all(|e| ids.contains(e.from.as_str()) && ids.contains(e.to.as_str()))
        );
        let json = serde_json::to_value(&g).unwrap();
        assert!(json["nodes"][0]["fields"].is_array());
        assert_eq!(build_er_graph(&schema(), Some("orders"), 0).nodes.len(), 1);
    }
}
