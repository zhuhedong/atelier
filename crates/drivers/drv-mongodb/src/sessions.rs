//! `InspectSessions` (`currentOp`) and `KillSession` (`killOp`).

use crate::connect::Outcome;
use crate::value::doc_relaxed;
use atelier_db_proto::SessionProcessInfo;
use drv_common::{DriverError, DriverResult, codes};
use mongodb::Client;
use mongodb::bson::{Bson, Document, doc};

const PREVIEW_CHARS: usize = 512;

fn int_of(b: Option<&Bson>) -> Option<i64> {
    match b? {
        Bson::Int32(i) => Some(i64::from(*i)),
        Bson::Int64(i) => Some(*i),
        Bson::Double(f) => Some(*f as i64),
        _ => None,
    }
}

fn str_of<'a>(d: &'a Document, key: &str) -> &'a str {
    d.get_str(key).unwrap_or("")
}

/// Maps `currentOp.inprog`: `opid/client/ns/op/microsecs_running`; `waitingForLock` →
/// `blocked_by = "lock"`; inactive entries get `state = "idle"`.
pub fn sessions_from_current_op(reply: &Document) -> Vec<SessionProcessInfo> {
    let Ok(ops) = reply.get_array("inprog") else {
        return Vec::new();
    };
    ops.iter()
        .filter_map(|op| match op {
            Bson::Document(d) => Some(d),
            _ => None,
        })
        .map(|d| {
            let id = match d.get("opid") {
                Some(Bson::String(s)) => s.clone(),
                other => int_of(other).map(|i| i.to_string()).unwrap_or_default(),
            };
            let user = d
                .get_array("effectiveUsers")
                .ok()
                .and_then(|u| u.first())
                .and_then(|u| u.as_document())
                .map(|u| str_of(u, "user").to_string())
                .unwrap_or_default();
            let host = match str_of(d, "client") {
                "" => str_of(d, "client_s").to_string(),
                c => c.to_string(),
            };
            let active = d.get_bool("active").unwrap_or(true);
            let state = if active {
                str_of(d, "op").to_string()
            } else {
                "idle".to_string()
            };
            let preview = match d.get_document("command") {
                Ok(c) => doc_relaxed(c),
                Err(_) => str_of(d, "desc").to_string(),
            };
            SessionProcessInfo {
                id,
                user,
                host,
                database: str_of(d, "ns").to_string(),
                state,
                duration_ms: int_of(d.get("microsecs_running"))
                    .map(|us| u64::try_from(us / 1000).unwrap_or(0))
                    .unwrap_or(0),
                blocked_by: d
                    .get_bool("waitingForLock")
                    .unwrap_or(false)
                    .then(|| "lock".to_string()),
                query_preview: drv_common::redact(
                    &preview.chars().take(PREVIEW_CHARS).collect::<String>(),
                ),
            }
        })
        .collect()
}

pub async fn inspect(client: &Client) -> Outcome<Vec<SessionProcessInfo>> {
    let reply = client
        .database("admin")
        .run_command(doc! {"currentOp": 1})
        .await?;
    Ok(sessions_from_current_op(&reply))
}

/// `opid` as sent to `killOp`: a number (Int32 when it fits) or, on mongos, `"shard:opid"`.
pub fn parse_opid(id: &str) -> DriverResult<Bson> {
    let id = id.trim();
    if let Ok(n) = id.parse::<i64>() {
        return Ok(i32::try_from(n).map(Bson::Int32).unwrap_or(Bson::Int64(n)));
    }
    match id.split_once(':') {
        Some((shard, n))
            if !shard.is_empty()
                && shard
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                && n.parse::<u64>().is_ok() =>
        {
            Ok(Bson::String(id.to_string()))
        }
        _ => Err(DriverError::new(
            codes::INVALID_REQUEST,
            "session id must be a numeric opid or `shard:opid`",
        )),
    }
}

pub async fn kill(client: &Client, opid: Bson) -> Outcome<()> {
    client
        .database("admin")
        .run_command(doc! {"killOp": 1, "op": opid})
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn current_op_sample() {
        let reply = doc! {
            "inprog": [
                {
                    "type": "op", "host": "db:27017", "desc": "conn42", "connectionId": 42,
                    "client": "10.0.0.7:51234", "active": true, "opid": 1234i32,
                    "secs_running": 3i64, "microsecs_running": 3_500_000i64,
                    "op": "query", "ns": "shop.orders",
                    "command": {"find": "orders", "filter": {"status": "open"}, "$db": "shop"},
                    "waitingForLock": true,
                    "effectiveUsers": [{"user": "app", "db": "admin"}],
                },
                {
                    "type": "op", "desc": "conn7", "client_s": "10.0.0.8:1", "active": false,
                    "opid": "shard01:99", "op": "none", "ns": "",
                    "command": {"createUser": "x", "pwd": "hunter2"},
                },
            ],
            "ok": 1.0,
        };
        let s = sessions_from_current_op(&reply);
        assert_eq!(s.len(), 2);
        assert_eq!(s[0].id, "1234");
        assert_eq!(s[0].user, "app");
        assert_eq!(s[0].host, "10.0.0.7:51234");
        assert_eq!(s[0].database, "shop.orders");
        assert_eq!(s[0].state, "query");
        assert_eq!(s[0].duration_ms, 3500);
        assert_eq!(s[0].blocked_by.as_deref(), Some("lock"));
        assert!(s[0].query_preview.contains(r#""find":"orders""#));
        assert_eq!(s[1].id, "shard01:99");
        assert_eq!(s[1].host, "10.0.0.8:1");
        assert_eq!(s[1].state, "idle");
        assert_eq!(s[1].blocked_by, None);
        assert!(!s[1].query_preview.contains("hunter2"));
        assert!(sessions_from_current_op(&doc! {"ok": 1}).is_empty());
    }

    #[test]
    fn opid_parsing() {
        assert_eq!(parse_opid("1234").unwrap(), Bson::Int32(1234));
        assert_eq!(
            parse_opid("5000000000").unwrap(),
            Bson::Int64(5_000_000_000)
        );
        assert_eq!(
            parse_opid("shard01:99").unwrap(),
            Bson::String("shard01:99".into())
        );
        for bad in ["", "abc", "a b:1", "shard:x", "1; drop"] {
            assert_eq!(
                parse_opid(bad).unwrap_err().code,
                codes::INVALID_REQUEST,
                "{bad}"
            );
        }
    }
}
