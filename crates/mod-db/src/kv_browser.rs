//! Redis helpers: SCAN-page key prefix tree, BigKeys sampling via the driver-side
//! `ATELIER.BIGKEYS` pseudo command (plan §8 D10) and `SLOWLOG GET` result parsing.

use crate::driver_hub::{DriverHub, HubError, Page, RequestOptions};
use atelier_db_proto::{ConnectionConfig, DbValue, QueryResultPage};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

#[derive(Default)]
struct Node {
    children: BTreeMap<String, Node>,
    leaf: bool,
    descendants: u64,
}

/// Prefix tree over keys split by `delimiter`; pages may overlap (SCAN can repeat keys).
pub struct KeyTree {
    delimiter: char,
    root: Node,
    seen: HashSet<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyTreeNodeSummary {
    pub segment: String,
    pub full_prefix: String,
    /// The full prefix is itself a key.
    pub is_leaf: bool,
    pub key: Option<String>,
    /// Keys at or below this node.
    pub descendant_keys: u64,
}

impl KeyTree {
    pub fn new(delimiter: char) -> Self {
        Self {
            delimiter,
            root: Node::default(),
            seen: HashSet::new(),
        }
    }

    pub fn total(&self) -> u64 {
        self.seen.len() as u64
    }

    pub fn insert_page(&mut self, keys: &[String]) {
        for k in keys {
            if !self.seen.insert(k.clone()) {
                continue;
            }
            let mut node = &mut self.root;
            node.descendants += 1;
            for seg in k.split(self.delimiter) {
                node = node.children.entry(seg.to_string()).or_default();
                node.descendants += 1;
            }
            node.leaf = true;
        }
    }

    /// Children of `prefix` (`""` = top level; a trailing delimiter is ignored).
    pub fn children(&self, prefix: &str) -> Vec<KeyTreeNodeSummary> {
        let prefix = prefix.strip_suffix(self.delimiter).unwrap_or(prefix);
        let mut node = &self.root;
        if !prefix.is_empty() {
            for seg in prefix.split(self.delimiter) {
                match node.children.get(seg) {
                    Some(n) => node = n,
                    None => return Vec::new(),
                }
            }
        }
        node.children
            .iter()
            .map(|(seg, n)| {
                let full = if prefix.is_empty() {
                    seg.clone()
                } else {
                    format!("{prefix}{}{seg}", self.delimiter)
                };
                KeyTreeNodeSummary {
                    segment: seg.clone(),
                    is_leaf: n.leaf,
                    key: n.leaf.then(|| full.clone()),
                    full_prefix: full,
                    descendant_keys: n.descendants,
                }
            })
            .collect()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BigKeyEntry {
    pub key: String,
    pub key_type: String,
    pub memory_bytes: u64,
    pub ttl_secs: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BigKeysOptions {
    pub pattern: String,
    pub max_keys: usize,
    pub top_n: usize,
}

impl Default for BigKeysOptions {
    fn default() -> Self {
        Self {
            pattern: "*".into(),
            max_keys: 2000,
            top_n: 20,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlowlogEntry {
    pub id: i64,
    /// Unix seconds.
    pub timestamp: i64,
    pub duration_us: i64,
    pub command: String,
    pub client: String,
}

fn quote_arg(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

fn as_i64(v: &DbValue) -> Option<i64> {
    match v {
        DbValue::Int64(i) => Some(*i),
        DbValue::UInt64(u) => i64::try_from(*u).ok(),
        DbValue::Float64(f) => Some(*f as i64),
        DbValue::Text(s) | DbValue::Decimal(s) => s.trim().parse().ok(),
        _ => None,
    }
}

fn as_text(v: &DbValue) -> String {
    match v {
        DbValue::Null => String::new(),
        DbValue::Bytes(b) => String::from_utf8_lossy(b).into_owned(),
        v => v.to_display_string(),
    }
}

fn col(page: &QueryResultPage, name: &str) -> Option<usize> {
    page.columns
        .iter()
        .position(|c| c.name.eq_ignore_ascii_case(name))
}

/// `ATELIER.BIGKEYS "<pattern>" <max_keys> <top_n>` (read-only); result columns
/// `key/type/memory_bytes/ttl`, sorted by memory descending.
pub async fn sample_bigkeys(
    hub: &DriverHub,
    c: &ConnectionConfig,
    o: &BigKeysOptions,
) -> Result<Vec<BigKeyEntry>, HubError> {
    let top_n = o.top_n.clamp(1, 1000);
    let pattern = if o.pattern.is_empty() {
        "*"
    } else {
        &o.pattern
    };
    let cmd = format!(
        "ATELIER.BIGKEYS {} {} {top_n}",
        quote_arg(pattern),
        o.max_keys.clamp(1, 100_000)
    );
    let page = hub
        .execute(
            c,
            &cmd,
            Page {
                limit: top_n,
                offset: 0,
            },
            true,
            RequestOptions::default(),
        )
        .await?;
    let (Some(k), Some(t), Some(m)) = (
        col(&page, "key"),
        col(&page, "type"),
        col(&page, "memory_bytes"),
    ) else {
        return Err(HubError::Protocol(
            "ATELIER.BIGKEYS result lacks key/type/memory_bytes".into(),
        ));
    };
    let ttl = col(&page, "ttl");
    let mut out: Vec<BigKeyEntry> = page
        .rows
        .iter()
        .map(|r| BigKeyEntry {
            key: as_text(&r[k]),
            key_type: as_text(&r[t]),
            memory_bytes: as_i64(&r[m]).unwrap_or(0).max(0) as u64,
            ttl_secs: ttl.and_then(|i| as_i64(&r[i])).unwrap_or(-1),
        })
        .collect();
    out.sort_by(|a, b| {
        b.memory_bytes
            .cmp(&a.memory_bytes)
            .then_with(|| a.key.cmp(&b.key))
    });
    out.truncate(top_n);
    Ok(out)
}

/// Parses the `id/timestamp/duration_us/command/client` result of `SLOWLOG GET`.
pub fn parse_slowlog(page: &QueryResultPage) -> Vec<SlowlogEntry> {
    let idx = |n| col(page, n);
    let (id, ts, dur, cmd, client) = (
        idx("id"),
        idx("timestamp"),
        idx("duration_us"),
        idx("command"),
        idx("client"),
    );
    page.rows
        .iter()
        .map(|r| {
            let get = |i: Option<usize>| i.and_then(|i| r.get(i));
            SlowlogEntry {
                id: get(id).and_then(as_i64).unwrap_or(0),
                timestamp: get(ts).and_then(as_i64).unwrap_or(0),
                duration_us: get(dur).and_then(as_i64).unwrap_or(0),
                command: get(cmd).map(as_text).unwrap_or_default(),
                client: get(client).map(as_text).unwrap_or_default(),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connections::tests::config;
    use crate::driver_hub::InMemorySpawner;
    use crate::driver_hub::tests::{caps, test_cfg};
    use crate::secrets::NoSecrets;
    use atelier_db_proto::{
        DbDriverRequest, DbDriverResponse, QueryColumn, read_driver_msg, write_driver_msg,
    };
    use std::sync::{Arc, Mutex};

    fn qc(names: &[&str]) -> Vec<QueryColumn> {
        names
            .iter()
            .map(|n| QueryColumn {
                name: (*n).into(),
                type_name: String::new(),
                comment: None,
            })
            .collect()
    }

    #[test]
    fn key_tree_groups_prefixes() {
        let mut t = KeyTree::new(':');
        t.insert_page(&[
            "user:1".into(),
            "user:2".into(),
            "user:1:profile".into(),
            "session:abc".into(),
            "plain".into(),
        ]);
        t.insert_page(&["user:1".into(), "user:3".into()]);
        assert_eq!(t.total(), 6);
        let top = t.children("");
        assert_eq!(
            top.iter()
                .map(|n| (n.segment.as_str(), n.descendant_keys, n.is_leaf))
                .collect::<Vec<_>>(),
            [
                ("plain", 1, true),
                ("session", 1, false),
                ("user", 4, false)
            ]
        );
        assert_eq!(top[0].key.as_deref(), Some("plain"));
        let users = t.children("user:");
        assert_eq!(users.len(), 3);
        assert_eq!(users[0].full_prefix, "user:1");
        assert!(users[0].is_leaf && users[0].descendant_keys == 2);
        assert_eq!(
            t.children("user:1")[0].key.as_deref(),
            Some("user:1:profile")
        );
        assert!(t.children("nope").is_empty());
    }

    #[test]
    fn slowlog_parsing() {
        let page = QueryResultPage {
            columns: qc(&["id", "timestamp", "duration_us", "command", "client"]),
            rows: vec![vec![
                DbValue::Int64(7),
                DbValue::Int64(1_700_000_000),
                DbValue::Int64(15_000),
                DbValue::Text("HGETALL big".into()),
                DbValue::Text("10.0.0.1:5000".into()),
            ]],
            affected_rows: 0,
            elapsed_ms: 0,
            has_more: false,
            executed_sql: "SLOWLOG GET 10".into(),
        };
        assert_eq!(
            parse_slowlog(&page),
            vec![SlowlogEntry {
                id: 7,
                timestamp: 1_700_000_000,
                duration_us: 15_000,
                command: "HGETALL big".into(),
                client: "10.0.0.1:5000".into()
            }]
        );
    }

    #[tokio::test]
    async fn bigkeys_via_pseudo_command() {
        let seen: Arc<Mutex<Vec<(String, bool)>>> = Arc::default();
        let s2 = seen.clone();
        let spawner = Arc::new(InMemorySpawner::new(move |id, stream| {
            let caps = caps(id);
            let seen = s2.clone();
            tokio::spawn(async move {
                let (mut r, mut w) = tokio::io::split(stream);
                while let Ok(Some(req)) = read_driver_msg::<_, DbDriverRequest>(&mut r).await {
                    let resp = match req {
                        DbDriverRequest::Capabilities => {
                            DbDriverResponse::Capabilities(caps.clone())
                        }
                        DbDriverRequest::ExecuteQuery { sql, read_only, .. } => {
                            seen.lock().unwrap().push((sql.clone(), read_only));
                            DbDriverResponse::QueryResult(QueryResultPage {
                                columns: qc(&["key", "type", "memory_bytes", "ttl"]),
                                rows: vec![
                                    vec![
                                        DbValue::Text("small".into()),
                                        DbValue::Text("string".into()),
                                        DbValue::Int64(10),
                                        DbValue::Int64(-1),
                                    ],
                                    vec![
                                        DbValue::Text("big".into()),
                                        DbValue::Text("hash".into()),
                                        DbValue::Int64(9000),
                                        DbValue::Int64(60),
                                    ],
                                ],
                                affected_rows: 0,
                                elapsed_ms: 0,
                                has_more: false,
                                executed_sql: sql,
                            })
                        }
                        _ => DbDriverResponse::Error {
                            code: "unsupported".into(),
                            message: String::new(),
                        },
                    };
                    if write_driver_msg(&mut w, &resp).await.is_err() {
                        return;
                    }
                }
            });
        }));
        let hub = DriverHub::new(test_cfg(), Arc::new(NoSecrets)).with_spawner(spawner);
        let c = config("r", "drv-redis", "prod");
        let o = BigKeysOptions {
            pattern: "user:\"x\"*".into(),
            max_keys: 500,
            top_n: 1,
        };
        let top = sample_bigkeys(&hub, &c, &o).await.unwrap();
        assert_eq!(
            top,
            vec![BigKeyEntry {
                key: "big".into(),
                key_type: "hash".into(),
                memory_bytes: 9000,
                ttl_secs: 60
            }]
        );
        assert_eq!(
            seen.lock().unwrap().as_slice(),
            [(r#"ATELIER.BIGKEYS "user:\"x\"*" 500 1"#.to_string(), true)]
        );
    }
}
