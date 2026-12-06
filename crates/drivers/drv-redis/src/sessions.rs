//! `InspectSessions` (`CLIENT LIST`) and `KillSession` (`CLIENT KILL ID <id>`).

use crate::connect::{Fail, Outcome};
use crate::value::{self, client_field, int_of, text_of};
use atelier_db_proto::SessionProcessInfo;
use drv_common::{DriverError, DriverResult, codes};
use redis::aio::MultiplexedConnection;
use redis::{Value, cmd};

/// Maps `CLIENT LIST` text: `id/user/addr/db/cmd/age*1000`; `state` is `active` when the client
/// was idle for less than a second, else `idle`; clients flagged `b` (blocked) get
/// `blocked_by = "blocked"`.
pub fn sessions_from_client_list(text: &str) -> Vec<SessionProcessInfo> {
    value::parse_client_list(text)
        .iter()
        .map(|e| {
            let f = |k: &str| client_field(e, k).unwrap_or("").to_string();
            let num = |k: &str| {
                client_field(e, k)
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(0)
            };
            let idle = num("idle");
            SessionProcessInfo {
                id: f("id"),
                user: f("user"),
                host: f("addr"),
                database: format!("db{}", num("db")),
                state: if idle == 0 { "active" } else { "idle" }.to_string(),
                duration_ms: num("age").saturating_mul(1000),
                blocked_by: f("flags").contains('b').then(|| "blocked".to_string()),
                query_preview: f("cmd"),
            }
        })
        .collect()
}

pub async fn inspect(conn: &mut MultiplexedConnection) -> Outcome<Vec<SessionProcessInfo>> {
    let reply: Value = cmd("CLIENT").arg("LIST").query_async(conn).await?;
    value::check_error(&reply)?;
    let text = text_of(&reply).ok_or_else(|| {
        Fail::Driver(DriverError::new(
            codes::QUERY_FAILED,
            "unexpected CLIENT LIST reply shape",
        ))
    })?;
    Ok(sessions_from_client_list(&text))
}

/// Client ids are unsigned integers; anything else is rejected before reaching the server.
pub fn parse_client_id(id: &str) -> DriverResult<u64> {
    id.trim().parse().map_err(|_| {
        DriverError::new(
            codes::INVALID_REQUEST,
            "session id must be a numeric Redis client id",
        )
    })
}

pub async fn kill(conn: &mut MultiplexedConnection, id: u64) -> Outcome<()> {
    let reply: Value = cmd("CLIENT")
        .arg("KILL")
        .arg("ID")
        .arg(id)
        .query_async(conn)
        .await?;
    value::check_error(&reply)?;
    match int_of(&reply) {
        Some(n) if n > 0 => Ok(()),
        _ => Err(Fail::Driver(DriverError::new(
            codes::NOT_FOUND,
            format!("no client with id {id}"),
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_list_to_sessions() {
        let text = "id=3 addr=127.0.0.1:52555 laddr=127.0.0.1:6379 fd=8 name= age=855 idle=0 flags=N db=0 cmd=client|list user=default\n\
id=9 addr=10.0.0.5:40112 fd=9 name=w age=12 idle=3 flags=b db=2 cmd=blpop user=app\n";
        let s = sessions_from_client_list(text);
        assert_eq!(s.len(), 2);
        assert_eq!(s[0].id, "3");
        assert_eq!(s[0].user, "default");
        assert_eq!(s[0].host, "127.0.0.1:52555");
        assert_eq!(s[0].database, "db0");
        assert_eq!(s[0].state, "active");
        assert_eq!(s[0].duration_ms, 855_000);
        assert_eq!(s[0].blocked_by, None);
        assert_eq!(s[0].query_preview, "client|list");
        assert_eq!(s[1].database, "db2");
        assert_eq!(s[1].state, "idle");
        assert_eq!(s[1].blocked_by.as_deref(), Some("blocked"));
    }

    #[test]
    fn client_id_validation() {
        assert_eq!(parse_client_id(" 42 ").unwrap(), 42);
        for bad in ["", "abc", "-1", "1 2", "1; FLUSHALL"] {
            assert_eq!(
                parse_client_id(bad).unwrap_err().code,
                codes::INVALID_REQUEST
            );
        }
    }
}
