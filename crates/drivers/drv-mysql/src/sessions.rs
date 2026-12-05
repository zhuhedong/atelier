//! `InspectSessions` (`SHOW FULL PROCESSLIST` + best-effort InnoDB lock waits) and `KillSession`.

use crate::connect::{ServerFlavor, Session, my_error};
use crate::value::{value_str, value_u64};
use atelier_db_proto::SessionProcessInfo;
use drv_common::{DriverError, DriverResult, codes};
use mysql_async::prelude::Queryable;
use mysql_async::{Row, Value};
use std::collections::BTreeMap;

const PREVIEW_CHARS: usize = 1000;

const LOCK_WAITS_SQL: [&str; 2] = [
    "SELECT waiting_pid, blocking_pid FROM sys.innodb_lock_waits",
    "SELECT r.trx_mysql_thread_id, b.trx_mysql_thread_id \
     FROM information_schema.INNODB_LOCK_WAITS w \
     JOIN information_schema.INNODB_TRX b ON b.trx_id = w.blocking_trx_id \
     JOIN information_schema.INNODB_TRX r ON r.trx_id = w.requesting_trx_id",
];

/// One PROCESSLIST row by column name (MySQL, MariaDB and TiDB layouts; extra columns ignored).
pub fn parse_processlist_row(names: &[String], values: &[Value]) -> SessionProcessInfo {
    let get = |col: &str| {
        names
            .iter()
            .position(|n| n.eq_ignore_ascii_case(col))
            .and_then(|i| values.get(i))
            .and_then(value_str)
    };
    let command = get("Command").unwrap_or_default();
    let state = get("State").filter(|s| !s.is_empty());
    let duration_ms = match get("Time_ms").and_then(|v| v.parse::<f64>().ok()) {
        Some(ms) => ms.max(0.0) as u64,
        None => names
            .iter()
            .position(|n| n.eq_ignore_ascii_case("Time"))
            .and_then(|i| values.get(i))
            .and_then(value_u64)
            .unwrap_or(0)
            .saturating_mul(1000),
    };
    SessionProcessInfo {
        id: get("Id").unwrap_or_default(),
        user: get("User").unwrap_or_default(),
        host: get("Host").unwrap_or_default(),
        database: get("db").unwrap_or_default(),
        state: match state {
            Some(s) if !command.is_empty() => format!("{command}: {s}"),
            Some(s) => s,
            None => command,
        },
        duration_ms,
        blocked_by: None,
        query_preview: get("Info")
            .unwrap_or_default()
            .chars()
            .take(PREVIEW_CHARS)
            .collect(),
    }
}

async fn lock_waits(s: &mut Session) -> BTreeMap<String, Vec<String>> {
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for sql in LOCK_WAITS_SQL {
        if let Ok(rows) = s.conn.query::<Row, _>(sql).await {
            for r in rows {
                let v = r.unwrap();
                if let (Some(w), Some(b)) =
                    (v.first().and_then(value_str), v.get(1).and_then(value_str))
                {
                    let list = out.entry(w).or_default();
                    if !list.contains(&b) {
                        list.push(b);
                    }
                }
            }
            return out;
        }
    }
    out
}

pub async fn inspect(s: &mut Session) -> DriverResult<Vec<SessionProcessInfo>> {
    let rows: Vec<Row> = s
        .conn
        .query("SHOW FULL PROCESSLIST")
        .await
        .map_err(|e| my_error(&e, codes::QUERY_FAILED))?;
    let own = s.conn.id().to_string();
    let waits = lock_waits(s).await;
    Ok(rows
        .into_iter()
        .map(|r| {
            let names: Vec<String> = r
                .columns_ref()
                .iter()
                .map(|c| c.name_str().into_owned())
                .collect();
            parse_processlist_row(&names, &r.unwrap())
        })
        .filter(|p| p.id != own)
        .map(|mut p| {
            p.blocked_by = waits.get(&p.id).map(|b| b.join(","));
            p
        })
        .collect())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KillAction {
    Connection(u64),
    Query(u64),
}

/// `"<id>"` → `KILL <id>`; `"cancel:<id>"` → `KILL QUERY <id>`. Ids must be decimal digits.
pub fn parse_session_id(id: &str) -> DriverResult<KillAction> {
    let id = id.trim();
    let (query, raw) = match id.strip_prefix("cancel:") {
        Some(rest) => (true, rest.trim()),
        None => (false, id),
    };
    let n: u64 = Some(raw)
        .filter(|r| !r.is_empty() && r.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|r| r.parse().ok())
        .ok_or_else(|| {
            DriverError::new(
                codes::INVALID_REQUEST,
                "session id must be a numeric processlist id",
            )
        })?;
    Ok(if query {
        KillAction::Query(n)
    } else {
        KillAction::Connection(n)
    })
}

pub fn kill_sql(action: KillAction, tidb_legacy: bool) -> String {
    let prefix = if tidb_legacy { "KILL TIDB" } else { "KILL" };
    match action {
        KillAction::Connection(n) => format!("{prefix} {n}"),
        KillAction::Query(n) => format!("{prefix} QUERY {n}"),
    }
}

pub async fn kill(s: &mut Session, session_id: &str) -> DriverResult<String> {
    let action = parse_session_id(session_id)?;
    let first = s.conn.query_drop(kill_sql(action, false)).await;
    match first {
        Ok(()) => {}
        Err(_) if s.flavor == ServerFlavor::TiDb => s
            .conn
            .query_drop(kill_sql(action, true))
            .await
            .map_err(|e| my_error(&e, codes::QUERY_FAILED))?,
        Err(e) => return Err(my_error(&e, codes::QUERY_FAILED)),
    }
    Ok(match action {
        KillAction::Connection(n) => format!("killed connection {n}"),
        KillAction::Query(n) => format!("killed query on connection {n}"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b(s: &str) -> Value {
        Value::Bytes(s.as_bytes().to_vec())
    }

    fn names(cols: &[&str]) -> Vec<String> {
        cols.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn processlist_rows() {
        let cols = names(&[
            "Id", "User", "Host", "db", "Command", "Time", "State", "Info",
        ]);
        let p = parse_processlist_row(
            &cols,
            &[
                b("12"),
                b("app"),
                b("10.0.0.5:51234"),
                b("shop"),
                b("Query"),
                b("3"),
                b("Sending data"),
                b("SELECT * FROM t"),
            ],
        );
        assert_eq!(p.id, "12");
        assert_eq!(p.user, "app");
        assert_eq!(p.host, "10.0.0.5:51234");
        assert_eq!(p.database, "shop");
        assert_eq!(p.state, "Query: Sending data");
        assert_eq!(p.duration_ms, 3000);
        assert_eq!(p.query_preview, "SELECT * FROM t");
        assert!(p.blocked_by.is_none());

        let idle = parse_processlist_row(
            &cols,
            &[
                Value::UInt(7),
                b("root"),
                b("localhost"),
                Value::NULL,
                b("Sleep"),
                Value::Int(120),
                b(""),
                Value::NULL,
            ],
        );
        assert_eq!(
            (
                idle.id.as_str(),
                idle.database.as_str(),
                idle.state.as_str()
            ),
            ("7", "", "Sleep")
        );
        assert_eq!(idle.duration_ms, 120_000);
        assert_eq!(idle.query_preview, "");

        // MariaDB adds Time_ms / Progress; TiDB adds Digest / Mem.
        let cols = names(&[
            "Id", "User", "Host", "db", "Command", "Time", "State", "Info", "Progress", "Time_ms",
        ]);
        let long = "x".repeat(5000);
        let m = parse_processlist_row(
            &cols,
            &[
                b("3"),
                b("u"),
                b("h"),
                b("d"),
                b("Query"),
                b("1"),
                b("executing"),
                b(&long),
                b("0.000"),
                b("1534.250"),
            ],
        );
        assert_eq!(m.duration_ms, 1534);
        assert_eq!(m.query_preview.len(), PREVIEW_CHARS);
    }

    #[test]
    fn session_ids_and_kill_sql() {
        assert_eq!(parse_session_id("42").unwrap(), KillAction::Connection(42));
        assert_eq!(
            parse_session_id("cancel:42").unwrap(),
            KillAction::Query(42)
        );
        for bad in ["", "abc", "-1", "4 2", "1;DROP TABLE t", "cancel:", "+5"] {
            assert_eq!(
                parse_session_id(bad).unwrap_err().code,
                codes::INVALID_REQUEST,
                "{bad}"
            );
        }
        assert_eq!(kill_sql(KillAction::Connection(5), false), "KILL 5");
        assert_eq!(kill_sql(KillAction::Query(5), false), "KILL QUERY 5");
        assert_eq!(kill_sql(KillAction::Connection(5), true), "KILL TIDB 5");
    }
}
