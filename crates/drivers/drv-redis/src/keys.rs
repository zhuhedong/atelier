//! KV browser ops: `ScanKeys` (one SCAN round), `GetKeyDetail` (type/TTL/memory + typed
//! preview) and the `ATELIER.BIGKEYS` pseudo command (plan §3.9, D10).
//!
//! Keys are only ever enumerated with SCAN; the colon-separated prefix tree is built by the
//! caller from the returned pages.

use crate::command::BigKeysArgs;
use crate::connect::{Fail, Outcome};
use crate::value::{Table, bytes_text, col, int_of, text_of, to_json};
use atelier_db_proto::{DbValue, KvEntryDetail};
use drv_common::{DriverError, codes};
use redis::aio::MultiplexedConnection;
use redis::{Value, cmd, pipe};
use std::time::{Duration, Instant};

pub const SCAN_COUNT_MIN: usize = 10;
pub const SCAN_COUNT_MAX: usize = 1_000;
/// Upper bound of `KvEntryDetail.value_preview`.
pub const PREVIEW_MAX_BYTES: usize = 64 * 1024;
const STRING_PREVIEW_BYTES: i64 = 1024;
const COLLECTION_PREVIEW: i64 = 50;
const STREAM_PREVIEW: i64 = 20;
const BIGKEYS_BATCH: usize = 500;
const BIGKEYS_PAUSE: Duration = Duration::from_millis(5);
/// Stays well under the hub's 60 s request timeout.
const BIGKEYS_TIME_BUDGET: Duration = Duration::from_secs(25);

pub fn clamp_scan_count(count: usize) -> usize {
    count.clamp(SCAN_COUNT_MIN, SCAN_COUNT_MAX)
}

fn pattern_or_all(pattern: &str) -> &str {
    if pattern.trim().is_empty() {
        "*"
    } else {
        pattern
    }
}

/// Parses a `SCAN`-family reply `[cursor, [items…]]`.
pub fn parse_scan_reply(v: &Value) -> Option<(u64, Vec<Value>)> {
    let Value::Array(parts) = v else { return None };
    let cursor = text_of(parts.first()?)?.parse().ok()?;
    match parts.get(1)? {
        Value::Array(items) | Value::Set(items) => Some((cursor, items.clone())),
        _ => None,
    }
}

fn shape_error(what: &str) -> Fail {
    Fail::Driver(DriverError::new(
        codes::QUERY_FAILED,
        format!("unexpected {what} reply shape"),
    ))
}

/// One `SCAN cursor MATCH pattern COUNT n` round.
pub async fn scan_keys(
    conn: &mut MultiplexedConnection,
    pattern: &str,
    cursor: u64,
    count: usize,
) -> Outcome<(u64, Vec<String>)> {
    let reply: Value = cmd("SCAN")
        .arg(cursor)
        .arg("MATCH")
        .arg(pattern_or_all(pattern))
        .arg("COUNT")
        .arg(clamp_scan_count(count))
        .query_async(conn)
        .await?;
    let (next, items) = parse_scan_reply(&reply).ok_or_else(|| shape_error("SCAN"))?;
    let keys = items
        .iter()
        .map(|k| match k {
            Value::BulkString(b) => String::from_utf8_lossy(b).into_owned(),
            other => text_of(other).unwrap_or_default(),
        })
        .collect();
    Ok((next, keys))
}

/// PTTL milliseconds → whole seconds rounded up; `-1` (no expiry) / `-2` (missing) unchanged.
pub fn ttl_secs_from_pttl(pttl: i64) -> i64 {
    if pttl >= 0 { (pttl + 999) / 1000 } else { pttl }
}

/// Appends a note and cuts the text to [`PREVIEW_MAX_BYTES`] on a char boundary.
pub fn finish_preview(mut body: String, note: Option<String>) -> String {
    if let Some(n) = note {
        body.push_str("\n… ");
        body.push_str(&n);
    }
    if body.len() <= PREVIEW_MAX_BYTES {
        return body;
    }
    const MARK: &str = "\n… (truncated)";
    let mut cut = PREVIEW_MAX_BYTES - MARK.len();
    while !body.is_char_boundary(cut) {
        cut -= 1;
    }
    body.truncate(cut);
    body.push_str(MARK);
    body
}

fn count_note(shown: usize, total: Option<i64>, unit: &str) -> Option<String> {
    match total {
        Some(t) if t > shown as i64 => Some(format!("(showing {shown} of {t} {unit})")),
        _ => None,
    }
}

fn pretty(v: &serde_json::Value) -> String {
    serde_json::to_string_pretty(v).unwrap_or_default()
}

/// Flat `[k1, v1, k2, v2, …]` or a map → ordered pairs.
fn pairs_of(v: &Value) -> Vec<(Value, Value)> {
    match v {
        Value::Map(m) => m.clone(),
        Value::Array(a) => a
            .chunks(2)
            .filter(|c| c.len() == 2)
            .map(|c| (c[0].clone(), c[1].clone()))
            .collect(),
        _ => Vec::new(),
    }
}

fn pairs_object(pairs: &[(Value, Value)]) -> serde_json::Value {
    serde_json::Value::Object(
        pairs
            .iter()
            .map(|(k, v)| {
                let key = match k {
                    Value::BulkString(b) => bytes_text(b),
                    other => text_of(other).unwrap_or_default(),
                };
                (key, to_json(v))
            })
            .collect(),
    )
}

/// Renders the typed preview from the length reply (`STRLEN`/`HLEN`/…) and the preview reply.
pub fn render_preview(key_type: &str, total: Option<i64>, reply: &Value) -> String {
    match key_type {
        "string" => {
            let bytes: &[u8] = match reply {
                Value::BulkString(b) => b,
                _ => &[],
            };
            finish_preview(bytes_text(bytes), count_note(bytes.len(), total, "bytes"))
        }
        "hash" => {
            let pairs = parse_scan_reply(reply)
                .map(|(_, items)| pairs_of(&Value::Array(items)))
                .unwrap_or_default();
            finish_preview(
                pretty(&pairs_object(&pairs)),
                count_note(pairs.len(), total, "fields"),
            )
        }
        "set" => {
            let items = parse_scan_reply(reply).map(|(_, i)| i).unwrap_or_default();
            finish_preview(
                pretty(&to_json(&Value::Array(items.clone()))),
                count_note(items.len(), total, "members"),
            )
        }
        "list" => {
            let items = match reply {
                Value::Array(a) => a.clone(),
                _ => Vec::new(),
            };
            finish_preview(
                pretty(&to_json(&Value::Array(items.clone()))),
                count_note(items.len(), total, "elements"),
            )
        }
        "zset" => {
            // RESP3: [[member, score], …]; RESP2: [member, score, member, score, …].
            let pairs: Vec<(Value, Value)> = match reply {
                Value::Array(a)
                    if a.iter()
                        .all(|x| matches!(x, Value::Array(p) if p.len() == 2)) =>
                {
                    a.iter()
                        .filter_map(|x| match x {
                            Value::Array(p) => Some((p[0].clone(), p[1].clone())),
                            _ => None,
                        })
                        .collect()
                }
                other => pairs_of(other),
            };
            let arr: Vec<serde_json::Value> = pairs
                .iter()
                .map(|(m, s)| {
                    let score = match s {
                        Value::Double(d) => serde_json::json!(d),
                        other => text_of(other)
                            .and_then(|t| t.parse::<f64>().ok())
                            .map(|d| serde_json::json!(d))
                            .unwrap_or_else(|| to_json(other)),
                    };
                    serde_json::json!({ "member": to_json(m), "score": score })
                })
                .collect();
            finish_preview(
                pretty(&serde_json::Value::Array(arr)),
                count_note(pairs.len(), total, "members"),
            )
        }
        "stream" => {
            let entries = match reply {
                Value::Array(a) => a.clone(),
                _ => Vec::new(),
            };
            let arr: Vec<serde_json::Value> = entries
                .iter()
                .filter_map(|e| match e {
                    Value::Array(p) if p.len() == 2 => Some(serde_json::json!({
                        "id": text_of(&p[0]).unwrap_or_default(),
                        "fields": pairs_object(&pairs_of(&p[1])),
                    })),
                    _ => None,
                })
                .collect();
            finish_preview(
                pretty(&serde_json::Value::Array(arr)),
                count_note(entries.len(), total, "entries"),
            )
        }
        other => format!("(no preview for type `{other}`)"),
    }
}

/// `(length command, preview command)` for a key type, or `None` when not previewable.
fn preview_cmds(key_type: &str, key: &str) -> Option<(redis::Cmd, redis::Cmd)> {
    let one = |name: &str| {
        let mut c = cmd(name);
        c.arg(key);
        c
    };
    let mut preview = match key_type {
        "string" => one("GETRANGE"),
        "hash" => one("HSCAN"),
        "list" => one("LRANGE"),
        "set" => one("SSCAN"),
        "zset" => one("ZRANGE"),
        "stream" => one("XRANGE"),
        _ => return None,
    };
    let len = match key_type {
        "string" => one("STRLEN"),
        "hash" => one("HLEN"),
        "list" => one("LLEN"),
        "set" => one("SCARD"),
        "zset" => one("ZCARD"),
        _ => one("XLEN"),
    };
    match key_type {
        "string" => preview.arg(0).arg(STRING_PREVIEW_BYTES - 1),
        "hash" | "set" => preview.arg(0).arg("COUNT").arg(COLLECTION_PREVIEW),
        "list" => preview.arg(0).arg(COLLECTION_PREVIEW - 1),
        "zset" => preview.arg(0).arg(COLLECTION_PREVIEW - 1).arg("WITHSCORES"),
        _ => preview.arg("-").arg("+").arg("COUNT").arg(STREAM_PREVIEW),
    };
    Some((len, preview))
}

/// `TYPE` + `PTTL` + `MEMORY USAGE … SAMPLES 0` in one pipeline; when MEMORY USAGE is disabled
/// (ACL / renamed command) the pipeline is retried without it and `memory_bytes` is `None`.
async fn type_ttl_memory(
    conn: &mut MultiplexedConnection,
    key: &str,
) -> Outcome<(String, i64, Option<u64>)> {
    let with_mem: Result<Vec<Value>, _> = pipe()
        .cmd("TYPE")
        .arg(key)
        .cmd("PTTL")
        .arg(key)
        .cmd("MEMORY")
        .arg("USAGE")
        .arg(key)
        .arg("SAMPLES")
        .arg(0)
        .query_async(conn)
        .await;
    let replies = match with_mem {
        Ok(r) => r,
        Err(e) if crate::connect::is_fatal(&e) => return Err(e.into()),
        Err(_) => {
            let r: Vec<Value> = pipe()
                .cmd("TYPE")
                .arg(key)
                .cmd("PTTL")
                .arg(key)
                .query_async(conn)
                .await?;
            r
        }
    };
    let key_type = replies
        .first()
        .and_then(text_of)
        .ok_or_else(|| shape_error("TYPE"))?;
    let pttl = replies.get(1).and_then(int_of).unwrap_or(-1);
    let memory = replies
        .get(2)
        .and_then(int_of)
        .and_then(|m| u64::try_from(m).ok());
    Ok((key_type, pttl, memory))
}

pub async fn key_detail(conn: &mut MultiplexedConnection, key: &str) -> Outcome<KvEntryDetail> {
    let (key_type, pttl, memory_bytes) = type_ttl_memory(conn, key).await?;
    if key_type == "none" {
        return Err(Fail::Driver(DriverError::new(
            codes::NOT_FOUND,
            "key does not exist",
        )));
    }
    let value_preview = match preview_cmds(&key_type, key) {
        Some((len, preview)) => {
            let r: Vec<Value> = pipe()
                .add_command(len)
                .add_command(preview)
                .query_async(conn)
                .await?;
            let total = r.first().and_then(int_of);
            render_preview(&key_type, total, r.get(1).unwrap_or(&Value::Nil))
        }
        None => render_preview(&key_type, None, &Value::Nil),
    };
    Ok(KvEntryDetail {
        key: key.to_string(),
        key_type,
        ttl_secs: ttl_secs_from_pttl(pttl),
        memory_bytes,
        value_preview,
    })
}

/// One BIGKEYS candidate.
#[derive(Clone, Debug, PartialEq)]
pub struct BigKey {
    pub key: Vec<u8>,
    pub key_type: String,
    pub memory_bytes: i64,
    pub ttl: i64,
}

/// Keeps the `top_n` largest entries, largest first (ties by key for determinism).
pub fn keep_top(top: &mut Vec<BigKey>, top_n: usize) {
    top.sort_by(|a, b| {
        b.memory_bytes
            .cmp(&a.memory_bytes)
            .then_with(|| a.key.cmp(&b.key))
    });
    top.truncate(top_n);
}

pub fn bigkeys_table(top: &[BigKey]) -> Table {
    Table {
        columns: vec![
            col("key", "text"),
            col("type", "text"),
            col("memory_bytes", "integer"),
            col("ttl", "integer"),
        ],
        rows: top
            .iter()
            .map(|b| {
                vec![
                    DbValue::Text(bytes_text(&b.key)),
                    DbValue::Text(b.key_type.clone()),
                    DbValue::Int64(b.memory_bytes),
                    DbValue::Int64(b.ttl),
                ]
            })
            .collect(),
    }
}

/// How a BIGKEYS run ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BigKeysStop {
    Complete,
    MaxKeys,
    TimeBudget,
}

impl BigKeysStop {
    pub fn label(self) -> &'static str {
        match self {
            BigKeysStop::Complete => "complete",
            BigKeysStop::MaxKeys => "stopped at max_keys",
            BigKeysStop::TimeBudget => "stopped at time budget",
        }
    }
}

/// SCAN loop with one pipeline (`TYPE`, `MEMORY USAGE`, `TTL`) per batch and a short pause
/// between batches; returns the top keys, the number of keys inspected and why it stopped.
pub async fn bigkeys(
    conn: &mut MultiplexedConnection,
    args: &BigKeysArgs,
) -> Outcome<(Vec<BigKey>, usize, BigKeysStop)> {
    let started = Instant::now();
    let mut cursor = 0u64;
    let mut scanned = 0usize;
    let mut top: Vec<BigKey> = Vec::new();
    loop {
        let reply: Value = cmd("SCAN")
            .arg(cursor)
            .arg("MATCH")
            .arg(&args.pattern)
            .arg("COUNT")
            .arg(BIGKEYS_BATCH)
            .query_async(conn)
            .await?;
        let (next, items) = parse_scan_reply(&reply).ok_or_else(|| shape_error("SCAN"))?;
        let keys: Vec<Vec<u8>> = items
            .into_iter()
            .filter_map(|k| match k {
                Value::BulkString(b) => Some(b),
                _ => None,
            })
            .take(args.max_keys - scanned)
            .collect();
        if !keys.is_empty() {
            scanned += keys.len();
            let mut p = pipe();
            for k in &keys {
                p.cmd("TYPE").arg(k);
                p.cmd("MEMORY").arg("USAGE").arg(k).arg("SAMPLES").arg(0);
                p.cmd("TTL").arg(k);
            }
            let r: Vec<Value> = match p.query_async(conn).await {
                Ok(r) => r,
                Err(e) if crate::connect::is_fatal(&e) => return Err(e.into()),
                Err(e) => {
                    return Err(Fail::Driver(DriverError::new(
                        codes::QUERY_FAILED,
                        format!("ATELIER.BIGKEYS requires MEMORY USAGE: {e}"),
                    )));
                }
            };
            for (k, chunk) in keys.into_iter().zip(r.chunks(3)) {
                let key_type = chunk.first().and_then(text_of).unwrap_or_default();
                // Keys deleted between SCAN and the pipeline report `none` / nil.
                let Some(memory_bytes) = chunk.get(1).and_then(int_of) else {
                    continue;
                };
                if key_type == "none" {
                    continue;
                }
                top.push(BigKey {
                    key: k,
                    key_type,
                    memory_bytes,
                    ttl: chunk.get(2).and_then(int_of).unwrap_or(-1),
                });
            }
            keep_top(&mut top, args.top_n);
        }
        cursor = next;
        let stop = if cursor == 0 {
            Some(BigKeysStop::Complete)
        } else if scanned >= args.max_keys {
            Some(BigKeysStop::MaxKeys)
        } else if started.elapsed() >= BIGKEYS_TIME_BUDGET {
            Some(BigKeysStop::TimeBudget)
        } else {
            None
        };
        if let Some(stop) = stop {
            return Ok((top, scanned, stop));
        }
        tokio::time::sleep(BIGKEYS_PAUSE).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bulk(s: &str) -> Value {
        Value::BulkString(s.as_bytes().to_vec())
    }

    #[test]
    fn scan_count_and_reply() {
        assert_eq!(clamp_scan_count(0), 10);
        assert_eq!(clamp_scan_count(200), 200);
        assert_eq!(clamp_scan_count(1_000_000), 1000);
        assert_eq!(pattern_or_all(" "), "*");
        let (c, items) = parse_scan_reply(&Value::Array(vec![
            bulk("17"),
            Value::Array(vec![bulk("a:1")]),
        ]))
        .unwrap();
        assert_eq!((c, items), (17, vec![bulk("a:1")]));
        assert!(parse_scan_reply(&Value::Int(1)).is_none());
    }

    #[test]
    fn ttl_rounding() {
        assert_eq!(ttl_secs_from_pttl(-1), -1);
        assert_eq!(ttl_secs_from_pttl(-2), -2);
        assert_eq!(ttl_secs_from_pttl(0), 0);
        assert_eq!(ttl_secs_from_pttl(1), 1);
        assert_eq!(ttl_secs_from_pttl(1000), 1);
        assert_eq!(ttl_secs_from_pttl(1001), 2);
    }

    #[test]
    fn preview_truncation() {
        let small = finish_preview("abc".into(), None);
        assert_eq!(small, "abc");
        let big = finish_preview("界".repeat(40_000), None);
        assert!(big.len() <= PREVIEW_MAX_BYTES);
        assert!(big.ends_with("(truncated)"));
        let s = render_preview("string", Some(5000), &Value::BulkString(vec![b'x'; 1024]));
        assert!(s.ends_with("(showing 1024 of 5000 bytes)"));
        assert_eq!(render_preview("string", Some(2), &bulk("hi")), "hi");
        assert_eq!(
            render_preview("string", Some(2), &Value::BulkString(vec![0xff, b'a'])),
            "\\xffa"
        );
        let huge_list = Value::Array(vec![Value::BulkString(vec![b'y'; 4096]); 50]);
        let s = render_preview("list", Some(10_000), &huge_list);
        assert!(s.len() <= PREVIEW_MAX_BYTES && s.ends_with("(truncated)"));
    }

    #[test]
    fn typed_previews() {
        let hash = Value::Array(vec![
            bulk("0"),
            Value::Array(vec![bulk("name"), bulk("Ada"), bulk("age"), bulk("36")]),
        ]);
        let s = render_preview("hash", Some(2), &hash);
        let v: serde_json::Value = serde_json::from_str(&s).unwrap();
        assert_eq!(v, serde_json::json!({"name": "Ada", "age": "36"}));
        let s = render_preview("hash", Some(80), &hash);
        assert!(s.ends_with("(showing 2 of 80 fields)"));

        let list = Value::Array(vec![bulk("a"), bulk("b")]);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&render_preview("list", Some(2), &list))
                .unwrap(),
            serde_json::json!(["a", "b"])
        );
        let set = Value::Array(vec![bulk("0"), Value::Array(vec![bulk("m1")])]);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&render_preview("set", Some(1), &set))
                .unwrap(),
            serde_json::json!(["m1"])
        );
        let expected =
            serde_json::json!([{"member": "a", "score": 1.5}, {"member": "b", "score": 2.0}]);
        let resp2 = Value::Array(vec![bulk("a"), bulk("1.5"), bulk("b"), bulk("2")]);
        let resp3 = Value::Array(vec![
            Value::Array(vec![bulk("a"), Value::Double(1.5)]),
            Value::Array(vec![bulk("b"), Value::Double(2.0)]),
        ]);
        for z in [resp2, resp3] {
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(&render_preview("zset", Some(2), &z))
                    .unwrap(),
                expected
            );
        }
        let stream = Value::Array(vec![Value::Array(vec![
            bulk("1700000000000-0"),
            Value::Array(vec![bulk("event"), bulk("login")]),
        ])]);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&render_preview("stream", Some(1), &stream))
                .unwrap(),
            serde_json::json!([{"id": "1700000000000-0", "fields": {"event": "login"}}])
        );
        assert!(render_preview("ReJSON-RL", None, &Value::Nil).contains("no preview"));
    }

    #[test]
    fn bigkeys_top_ordering() {
        let bk = |k: &str, m: i64| BigKey {
            key: k.as_bytes().to_vec(),
            key_type: "string".into(),
            memory_bytes: m,
            ttl: -1,
        };
        let mut top = vec![bk("a", 10), bk("b", 300), bk("c", 300), bk("d", 50)];
        keep_top(&mut top, 3);
        let keys: Vec<&[u8]> = top.iter().map(|b| b.key.as_slice()).collect();
        assert_eq!(keys, [b"b".as_slice(), b"c", b"d"]);
        let t = bigkeys_table(&top);
        assert_eq!(
            t.columns
                .iter()
                .map(|c| c.name.as_str())
                .collect::<Vec<_>>(),
            ["key", "type", "memory_bytes", "ttl"]
        );
        assert_eq!(t.rows[0][2], DbValue::Int64(300));
    }
}
