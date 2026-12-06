//! `redis::Value` → `DbValue` / result tables, plus parsers for `CLIENT LIST`, `SLOWLOG GET` and
//! `INFO` replies (plan §3.9).

use crate::command::escape_bytes;
use atelier_db_proto::{DbValue, QueryColumn};
use drv_common::{DriverError, DriverResult, codes, values};
use redis::Value;

/// A result table before paging.
#[derive(Clone, Debug)]
pub struct Table {
    pub columns: Vec<QueryColumn>,
    pub rows: Vec<Vec<DbValue>>,
}

pub fn col(name: &str, type_name: &str) -> QueryColumn {
    QueryColumn {
        name: name.to_string(),
        type_name: type_name.to_string(),
        comment: None,
    }
}

/// Lossy UTF-8 text of a scalar reply (bulk/simple/verbatim strings and numbers).
pub fn text_of(v: &Value) -> Option<String> {
    match v {
        Value::BulkString(b) => Some(String::from_utf8_lossy(b).into_owned()),
        Value::SimpleString(s) => Some(s.clone()),
        Value::VerbatimString { text, .. } => Some(text.clone()),
        Value::Okay => Some("OK".into()),
        Value::Int(i) => Some(i.to_string()),
        Value::Double(d) => Some(d.to_string()),
        Value::BigNumber(n) => Some(n.to_string()),
        Value::Boolean(b) => Some(b.to_string()),
        _ => None,
    }
}

pub fn int_of(v: &Value) -> Option<i64> {
    match v {
        Value::Int(i) => Some(*i),
        other => text_of(other)?.trim().parse().ok(),
    }
}

/// Fails with `query_failed` when the reply is (or contains, at the top level) a server error.
pub fn check_error(v: &Value) -> DriverResult<()> {
    if let Value::ServerError(e) = v {
        let msg = match e.details() {
            Some(d) => format!("{} {d}", e.code()),
            None => e.code().to_string(),
        };
        return Err(DriverError::new(codes::QUERY_FAILED, msg));
    }
    Ok(())
}

/// Scalar mapping: Nil→Null, Int→Int64, BulkString→Text (UTF-8) or Bytes, Double→Float64,
/// Boolean→Bool, BigNumber→Decimal, status strings→Text; nested Array/Set/Push→Array and
/// Map/Attribute→Json (keys as text).
pub fn to_db_value(v: &Value) -> DbValue {
    match v {
        Value::Nil => DbValue::Null,
        Value::Int(i) => DbValue::Int64(*i),
        Value::BulkString(b) => match std::str::from_utf8(b) {
            Ok(s) => DbValue::Text(s.to_string()),
            Err(_) => DbValue::Bytes(b.clone()),
        },
        Value::SimpleString(s) => DbValue::Text(s.clone()),
        Value::Okay => DbValue::Text("OK".into()),
        Value::VerbatimString { text, .. } => DbValue::Text(text.clone()),
        Value::Double(d) => DbValue::Float64(*d),
        Value::Boolean(b) => DbValue::Bool(*b),
        Value::BigNumber(n) => DbValue::Decimal(n.to_string()),
        Value::Array(items) | Value::Set(items) | Value::Push { data: items, .. } => {
            DbValue::Array(items.iter().map(to_db_value).collect())
        }
        Value::Map(_) | Value::Attribute { .. } => DbValue::Json(to_json(v).to_string()),
        Value::ServerError(e) => DbValue::Text(format!("(error) {}", e.code())),
    }
}

/// JSON view of a reply (used for nested maps and key previews); binary-unsafe bytes are
/// escaped redis-cli style (`\xHH`).
pub fn to_json(v: &Value) -> serde_json::Value {
    use serde_json::Value as J;
    match v {
        Value::Nil => J::Null,
        Value::Int(i) => J::from(*i),
        Value::Double(d) => serde_json::Number::from_f64(*d)
            .map(J::Number)
            .unwrap_or_else(|| J::String(d.to_string())),
        Value::Boolean(b) => J::Bool(*b),
        Value::BulkString(b) => J::String(bytes_text(b)),
        Value::Array(items) | Value::Set(items) | Value::Push { data: items, .. } => {
            J::Array(items.iter().map(to_json).collect())
        }
        Value::Map(pairs) => J::Object(pairs_to_object(pairs)),
        Value::Attribute { data, .. } => to_json(data),
        other => J::String(text_of(other).unwrap_or_default()),
    }
}

fn pairs_to_object(pairs: &[(Value, Value)]) -> serde_json::Map<String, serde_json::Value> {
    pairs
        .iter()
        .map(|(k, v)| (key_text(k), to_json(v)))
        .collect()
}

fn key_text(k: &Value) -> String {
    match k {
        Value::BulkString(b) => bytes_text(b),
        other => text_of(other).unwrap_or_default(),
    }
}

/// UTF-8 text as is; invalid bytes as `\xHH` (backslashes are escaped only then, to stay
/// unambiguous).
pub fn bytes_text(b: &[u8]) -> String {
    match std::str::from_utf8(b) {
        Ok(s) => s.to_string(),
        Err(_) => escape_bytes(b, false),
    }
}

/// Generic reply → table: Array/Set/Push → `#`/`value` rows, Map → `field`/`value` rows,
/// anything else → one `value` row.
pub fn reply_table(v: &Value) -> DriverResult<Table> {
    check_error(v)?;
    Ok(match v {
        Value::Array(items) | Value::Set(items) | Value::Push { data: items, .. } => {
            for item in items {
                check_error(item)?;
            }
            Table {
                columns: vec![col("#", "integer"), col("value", "redis")],
                rows: items
                    .iter()
                    .enumerate()
                    .map(|(i, item)| vec![DbValue::Int64(i as i64), to_db_value(item)])
                    .collect(),
            }
        }
        Value::Map(pairs) => Table {
            columns: vec![col("field", "redis"), col("value", "redis")],
            rows: pairs
                .iter()
                .map(|(k, v)| vec![to_db_value(k), to_db_value(v)])
                .collect(),
        },
        Value::Attribute { data, .. } => return reply_table(data),
        other => Table {
            columns: vec![col("value", "redis")],
            rows: vec![vec![to_db_value(other)]],
        },
    })
}

/// `CONFIG GET` parameters whose value is replaced by `***`: `requirepass`, `masterauth` and
/// every name containing `pass`, `secret` or `key` (ASCII case-insensitive).
pub fn is_sensitive_config(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n == "requirepass"
        || n == "masterauth"
        || ["pass", "secret", "key"].iter().any(|m| n.contains(m))
}

/// `CONFIG GET` reply (RESP3 map or RESP2 flat name/value array) → `field`/`value` table with
/// sensitive values masked, whatever pattern (`*`, `*pass*`, …) was requested.
pub fn config_get_table(v: &Value) -> DriverResult<Table> {
    check_error(v)?;
    let pairs: Vec<(&Value, &Value)> = match v {
        Value::Map(pairs) => pairs.iter().map(|(k, v)| (k, v)).collect(),
        Value::Array(items) if items.len() % 2 == 0 => items
            .as_chunks::<2>()
            .0
            .iter()
            .map(|[k, v]| (k, v))
            .collect(),
        Value::Attribute { data, .. } => return config_get_table(data),
        _ => {
            return Err(DriverError::new(
                codes::QUERY_FAILED,
                "unexpected CONFIG GET reply shape",
            ));
        }
    };
    Ok(Table {
        columns: vec![col("field", "redis"), col("value", "redis")],
        rows: pairs
            .into_iter()
            .map(|(k, v)| {
                let sensitive = text_of(k).is_none_or(|name| is_sensitive_config(&name));
                let value = if sensitive {
                    DbValue::Text("***".into())
                } else {
                    to_db_value(v)
                };
                vec![to_db_value(k), value]
            })
            .collect(),
    })
}

/// One `CLIENT LIST` line as ordered `field=value` pairs.
pub type ClientEntry = Vec<(String, String)>;

/// Parses `CLIENT LIST` output: one client per line, space-separated `field=value` pairs
/// (`cmd`/`name` never contain spaces).
pub fn parse_client_list(text: &str) -> Vec<ClientEntry> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(|line| {
            line.split(' ')
                .filter_map(|kv| {
                    let (k, v) = kv.split_once('=')?;
                    Some((k.to_string(), v.to_string()))
                })
                .collect()
        })
        .collect()
}

pub fn client_field<'a>(entry: &'a ClientEntry, key: &str) -> Option<&'a str> {
    entry
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

/// `CLIENT LIST` as a table: columns are the union of fields in first-seen order; numeric
/// fields (`id`, `age`, `idle`, `db`, …) become Int64.
pub fn client_list_table(text: &str) -> Table {
    let entries = parse_client_list(text);
    let mut names: Vec<String> = Vec::new();
    for e in &entries {
        for (k, _) in e {
            if !names.contains(k) {
                names.push(k.clone());
            }
        }
    }
    let rows = entries
        .iter()
        .map(|e| {
            names
                .iter()
                .map(|n| match client_field(e, n) {
                    None => DbValue::Null,
                    Some(v) => match v.parse::<i64>() {
                        Ok(i) if n != "name" && n != "addr" && n != "laddr" => DbValue::Int64(i),
                        _ => DbValue::Text(v.to_string()),
                    },
                })
                .collect()
        })
        .collect();
    Table {
        columns: names.iter().map(|n| col(n, "text")).collect(),
        rows,
    }
}

/// One `SLOWLOG GET` entry.
#[derive(Clone, Debug, PartialEq)]
pub struct SlowlogEntry {
    pub id: i64,
    pub timestamp_secs: i64,
    pub duration_us: i64,
    pub command: String,
    pub client: String,
}

/// Parses `SLOWLOG GET`: `[id, unix_ts, micros, [args…], client_addr?, client_name?]` per entry
/// (Redis ≥ 4 adds the two client fields).
pub fn parse_slowlog(v: &Value) -> DriverResult<Vec<SlowlogEntry>> {
    check_error(v)?;
    let bad = || DriverError::new(codes::QUERY_FAILED, "unexpected SLOWLOG GET reply shape");
    let Value::Array(entries) = v else {
        return Err(bad());
    };
    entries
        .iter()
        .map(|e| {
            let Value::Array(f) = e else {
                return Err(bad());
            };
            if f.len() < 4 {
                return Err(bad());
            }
            let args: Vec<String> = match &f[3] {
                Value::Array(a) => a
                    .iter()
                    .map(|x| match x {
                        Value::BulkString(b) => crate::command::quote_arg(b),
                        other => text_of(other).unwrap_or_default(),
                    })
                    .collect(),
                _ => return Err(bad()),
            };
            let addr = f.get(4).and_then(text_of).unwrap_or_default();
            let name = f.get(5).and_then(text_of).unwrap_or_default();
            let client = match (addr.is_empty(), name.is_empty()) {
                (_, true) => addr,
                (true, false) => name,
                (false, false) => format!("{addr} ({name})"),
            };
            Ok(SlowlogEntry {
                id: int_of(&f[0]).ok_or_else(bad)?,
                timestamp_secs: int_of(&f[1]).ok_or_else(bad)?,
                duration_us: int_of(&f[2]).ok_or_else(bad)?,
                command: drv_common::redact(&args.join(" ")),
                client,
            })
        })
        .collect()
}

/// `id/timestamp/duration_us/command/client` table.
pub fn slowlog_table(entries: &[SlowlogEntry]) -> Table {
    Table {
        columns: vec![
            col("id", "integer"),
            col("timestamp", "timestamp"),
            col("duration_us", "integer"),
            col("command", "text"),
            col("client", "text"),
        ],
        rows: entries
            .iter()
            .map(|e| {
                vec![
                    DbValue::Int64(e.id),
                    values::fmt_timestamp_utc_millis(e.timestamp_secs.saturating_mul(1000))
                        .map(DbValue::Timestamp)
                        .unwrap_or(DbValue::Int64(e.timestamp_secs)),
                    DbValue::Int64(e.duration_us),
                    DbValue::Text(e.command.clone()),
                    DbValue::Text(e.client.clone()),
                ]
            })
            .collect(),
    }
}

/// `INFO` text → `(section, field, value)` triples (`# Section` headers, `field:value` lines).
pub fn parse_info(text: &str) -> Vec<(String, String, String)> {
    let mut section = String::new();
    let mut out = Vec::new();
    for line in text.lines().map(str::trim) {
        if let Some(s) = line.strip_prefix('#') {
            section = s.trim().to_ascii_lowercase();
        } else if let Some((k, v)) = line.split_once(':') {
            out.push((section.clone(), k.to_string(), v.to_string()));
        }
    }
    out
}

pub fn info_table(text: &str) -> Table {
    Table {
        columns: vec![
            col("section", "text"),
            col("field", "text"),
            col("value", "text"),
        ],
        rows: parse_info(text)
            .into_iter()
            .map(|(s, k, v)| vec![DbValue::Text(s), DbValue::Text(k), DbValue::Text(v)])
            .collect(),
    }
}

/// `INFO keyspace` → `(db index, keys)` pairs, e.g. `db0:keys=12,expires=0,avg_ttl=0`.
pub fn parse_keyspace(text: &str) -> Vec<(u32, u64)> {
    let mut out: Vec<(u32, u64)> = parse_info(text)
        .into_iter()
        .filter_map(|(_, k, v)| {
            let idx = k.strip_prefix("db")?.parse().ok()?;
            let keys = v
                .split(',')
                .find_map(|kv| kv.strip_prefix("keys="))?
                .parse()
                .ok()?;
            Some((idx, keys))
        })
        .collect();
    out.sort_unstable();
    out
}

/// Approximate encoded size of a row, for the page byte budget.
pub fn row_size(row: &[DbValue]) -> usize {
    row.iter().map(value_size).sum::<usize>() + 8
}

fn value_size(v: &DbValue) -> usize {
    match v {
        DbValue::Text(s)
        | DbValue::Decimal(s)
        | DbValue::Json(s)
        | DbValue::Date(s)
        | DbValue::Time(s)
        | DbValue::Timestamp(s)
        | DbValue::Uuid(s)
        | DbValue::BsonObjectId(s) => s.len() + 8,
        DbValue::Bytes(b) => b.len() + 8,
        DbValue::Array(a) => a.iter().map(value_size).sum::<usize>() + 8,
        _ => 12,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use redis::VerbatimFormat;

    fn bulk(s: &str) -> Value {
        Value::BulkString(s.as_bytes().to_vec())
    }

    #[test]
    fn value_mapping() {
        assert_eq!(to_db_value(&Value::Nil), DbValue::Null);
        assert_eq!(to_db_value(&Value::Int(-7)), DbValue::Int64(-7));
        assert_eq!(to_db_value(&bulk("héllo")), DbValue::Text("héllo".into()));
        assert_eq!(
            to_db_value(&Value::BulkString(vec![0xff, 0x00])),
            DbValue::Bytes(vec![0xff, 0x00])
        );
        assert_eq!(to_db_value(&Value::Double(1.5)), DbValue::Float64(1.5));
        assert_eq!(to_db_value(&Value::Boolean(true)), DbValue::Bool(true));
        assert_eq!(
            to_db_value(&Value::BigNumber(
                "123456789012345678901234567890".parse().unwrap()
            )),
            DbValue::Decimal("123456789012345678901234567890".into())
        );
        assert_eq!(to_db_value(&Value::Okay), DbValue::Text("OK".into()));
        assert_eq!(
            to_db_value(&Value::SimpleString("PONG".into())),
            DbValue::Text("PONG".into())
        );
        assert_eq!(
            to_db_value(&Value::VerbatimString {
                format: VerbatimFormat::Text,
                text: "txt".into()
            }),
            DbValue::Text("txt".into())
        );
        assert_eq!(
            to_db_value(&Value::Array(vec![Value::Int(1), bulk("a")])),
            DbValue::Array(vec![DbValue::Int64(1), DbValue::Text("a".into())])
        );
        assert_eq!(
            to_db_value(&Value::Map(vec![(bulk("f"), Value::Int(2))])),
            DbValue::Json(r#"{"f":2}"#.into())
        );
    }

    #[test]
    fn reply_tables() {
        let arr = reply_table(&Value::Array(vec![bulk("a"), Value::Nil])).unwrap();
        assert_eq!(
            arr.columns
                .iter()
                .map(|c| c.name.as_str())
                .collect::<Vec<_>>(),
            ["#", "value"]
        );
        assert_eq!(
            arr.rows,
            vec![
                vec![DbValue::Int64(0), DbValue::Text("a".into())],
                vec![DbValue::Int64(1), DbValue::Null]
            ]
        );
        let map = reply_table(&Value::Map(vec![(bulk("f1"), bulk("v1"))])).unwrap();
        assert_eq!(map.columns[0].name, "field");
        assert_eq!(
            map.rows,
            vec![vec![DbValue::Text("f1".into()), DbValue::Text("v1".into())]]
        );
        let scalar = reply_table(&Value::Int(3)).unwrap();
        assert_eq!(scalar.columns[0].name, "value");
        assert_eq!(scalar.rows, vec![vec![DbValue::Int64(3)]]);
        let err = redis::parse_redis_value(b"-NOPERM no permission\r\n").unwrap();
        assert!(matches!(err, Value::ServerError(_)));
        assert_eq!(reply_table(&err).unwrap_err().code, codes::QUERY_FAILED);
        assert_eq!(
            reply_table(&Value::Array(vec![err])).unwrap_err().code,
            codes::QUERY_FAILED
        );
    }

    const CLIENT_LIST: &str = "id=3 addr=127.0.0.1:52555 laddr=127.0.0.1:6379 fd=8 name= age=855 idle=0 flags=N db=0 sub=0 psub=0 multi=-1 qbuf=26 cmd=client|list user=default resp=2\n\
id=4 addr=10.0.0.5:40112 laddr=127.0.0.1:6379 fd=9 name=worker age=12 idle=3 flags=b db=2 sub=0 psub=0 multi=-1 qbuf=0 cmd=blpop user=app resp=3\n";

    #[test]
    fn client_list_parsing() {
        let entries = parse_client_list(CLIENT_LIST);
        assert_eq!(entries.len(), 2);
        assert_eq!(client_field(&entries[0], "id"), Some("3"));
        assert_eq!(client_field(&entries[0], "name"), Some(""));
        assert_eq!(client_field(&entries[0], "cmd"), Some("client|list"));
        assert_eq!(client_field(&entries[1], "user"), Some("app"));
        assert_eq!(client_field(&entries[1], "missing"), None);
        let t = client_list_table(CLIENT_LIST);
        assert_eq!(t.columns[0].name, "id");
        assert_eq!(t.columns[1].name, "addr");
        assert_eq!(t.rows[1][0], DbValue::Int64(4));
        assert_eq!(t.rows[1][1], DbValue::Text("10.0.0.5:40112".into()));
        let name_idx = t.columns.iter().position(|c| c.name == "name").unwrap();
        assert_eq!(t.rows[1][name_idx], DbValue::Text("worker".into()));
        assert!(parse_client_list("\n\n").is_empty());
    }

    #[test]
    fn slowlog_parsing() {
        let reply = Value::Array(vec![
            Value::Array(vec![
                Value::Int(14),
                Value::Int(1_700_000_000),
                Value::Int(15_000),
                Value::Array(vec![
                    bulk("CONFIG"),
                    bulk("SET"),
                    bulk("requirepass"),
                    bulk("x y"),
                ]),
                bulk("127.0.0.1:58217"),
                bulk("worker"),
            ]),
            Value::Array(vec![
                Value::Int(13),
                Value::Int(1_700_000_001),
                Value::Int(20),
                Value::Array(vec![bulk("GET"), bulk("k")]),
            ]),
        ]);
        let entries = parse_slowlog(&reply).unwrap();
        assert_eq!(
            entries[0],
            SlowlogEntry {
                id: 14,
                timestamp_secs: 1_700_000_000,
                duration_us: 15_000,
                command: "CONFIG SET requirepass \"x y\"".into(),
                client: "127.0.0.1:58217 (worker)".into(),
            }
        );
        assert_eq!(entries[1].client, "");
        let t = slowlog_table(&entries);
        assert_eq!(
            t.columns
                .iter()
                .map(|c| c.name.as_str())
                .collect::<Vec<_>>(),
            ["id", "timestamp", "duration_us", "command", "client"]
        );
        assert_eq!(
            t.rows[0][1],
            DbValue::Timestamp("2023-11-14T22:13:20Z".into())
        );
        assert_eq!(parse_slowlog(&Value::Array(vec![])).unwrap(), vec![]);
        assert_eq!(
            parse_slowlog(&Value::Array(vec![Value::Int(1)]))
                .unwrap_err()
                .code,
            codes::QUERY_FAILED
        );
    }

    #[test]
    fn info_and_keyspace() {
        let text = "# Server\r\nredis_version:7.2.4\r\n\r\n# Keyspace\r\ndb0:keys=12,expires=1,avg_ttl=0\r\ndb15:keys=3,expires=0,avg_ttl=0\r\n";
        let info = parse_info(text);
        assert_eq!(
            info[0],
            ("server".into(), "redis_version".into(), "7.2.4".into())
        );
        assert_eq!(parse_keyspace(text), vec![(0, 12), (15, 3)]);
        assert_eq!(info_table(text).rows.len(), 3);
        assert!(parse_keyspace("# Keyspace\r\n").is_empty());
    }

    #[test]
    fn json_view_escapes_binary() {
        assert_eq!(
            to_json(&Value::Array(vec![
                Value::BulkString(vec![b'a', 0xff]),
                Value::Double(0.5)
            ])),
            serde_json::json!(["a\\xff", 0.5])
        );
        assert_eq!(bytes_text("a\\b".as_bytes()), "a\\b");
    }

    #[test]
    fn config_get_masks_sensitive_values_in_both_reply_shapes() {
        let b = |s: &str| Value::BulkString(s.as_bytes().to_vec());
        let resp2 = Value::Array(vec![
            b("requirepass"),
            b("hunter2"),
            b("maxmemory"),
            b("0"),
            b("masterauth"),
            b("m-pw"),
            b("tls-key-file-pass"),
            b("k-pw"),
            b("masteruser"),
            b("repl"),
        ]);
        let resp3 = Value::Map(vec![
            (b("requirepass"), b("hunter2")),
            (b("maxmemory"), b("0")),
            (b("masterauth"), b("m-pw")),
            (b("tls-key-file-pass"), b("k-pw")),
            (b("masteruser"), b("repl")),
        ]);
        for reply in [resp2, resp3] {
            let t = config_get_table(&reply).unwrap();
            let names: Vec<&str> = t.columns.iter().map(|c| c.name.as_str()).collect();
            assert_eq!(names, ["field", "value"]);
            let shown: Vec<(String, String)> = t
                .rows
                .iter()
                .map(|r| match (&r[0], &r[1]) {
                    (DbValue::Text(k), DbValue::Text(v)) => (k.clone(), v.clone()),
                    other => panic!("{other:?}"),
                })
                .collect();
            let text = format!("{shown:?}");
            for secret in ["hunter2", "m-pw", "k-pw"] {
                assert!(!text.contains(secret), "{text}");
            }
            assert!(shown.contains(&("maxmemory".into(), "0".into())));
            assert!(shown.contains(&("masteruser".into(), "repl".into())));
            assert!(shown.contains(&("requirepass".into(), "***".into())));
        }
        assert!(is_sensitive_config("REQUIREPASS"));
        assert!(is_sensitive_config("some-secret-thing"));
        assert!(!is_sensitive_config("databases"));
        assert_eq!(
            config_get_table(&Value::Array(vec![b("odd")]))
                .unwrap_err()
                .code,
            codes::QUERY_FAILED
        );
    }
}
