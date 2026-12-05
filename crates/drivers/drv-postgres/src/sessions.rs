//! `InspectSessions` (`pg_stat_activity` + `pg_blocking_pids`) and `KillSession` (plan §3.6).

use crate::connect::pg_error;
use atelier_db_proto::SessionProcessInfo;
use drv_common::{DriverError, DriverResult, codes};
use tokio_postgres::Client;

const SESSIONS_SQL: &str = "SELECT a.pid::text, coalesce(a.usename, ''), \
     coalesce(host(a.client_addr), a.client_hostname, ''), coalesce(a.datname, ''), \
     coalesce(a.state, a.backend_type, ''), \
     GREATEST(coalesce((EXTRACT(EPOCH FROM (clock_timestamp() - coalesce(a.query_start, a.backend_start))) * 1000)::int8, 0), 0), \
     nullif(array_to_string(pg_blocking_pids(a.pid), ','), ''), left(coalesce(a.query, ''), 1000) \
     FROM pg_stat_activity a WHERE a.pid <> pg_backend_pid() ORDER BY a.pid";

pub async fn inspect(client: &Client) -> DriverResult<Vec<SessionProcessInfo>> {
    let rows = client
        .query(SESSIONS_SQL, &[])
        .await
        .map_err(|e| pg_error(&e, codes::QUERY_FAILED))?;
    Ok(rows
        .iter()
        .map(|r| SessionProcessInfo {
            id: r.get(0),
            user: r.get(1),
            host: r.get(2),
            database: r.get(3),
            state: r.get(4),
            duration_ms: u64::try_from(r.get::<_, i64>(5)).unwrap_or(0),
            blocked_by: r.get(6),
            query_preview: r.get(7),
        })
        .collect())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KillAction {
    Terminate(i32),
    Cancel(i32),
}

/// `"<pid>"` → terminate the backend; `"cancel:<pid>"` → cancel its current query.
pub fn parse_session_id(id: &str) -> DriverResult<KillAction> {
    let id = id.trim();
    let (cancel, pid) = match id.strip_prefix("cancel:") {
        Some(p) => (true, p.trim()),
        None => (false, id),
    };
    let pid: i32 = pid.parse().ok().filter(|p| *p > 0).ok_or_else(|| {
        DriverError::new(codes::INVALID_REQUEST, "session id must be a backend pid")
    })?;
    Ok(if cancel {
        KillAction::Cancel(pid)
    } else {
        KillAction::Terminate(pid)
    })
}

pub async fn kill(client: &Client, session_id: &str) -> DriverResult<String> {
    let action = parse_session_id(session_id)?;
    let (sql, pid, verb) = match action {
        KillAction::Terminate(p) => ("SELECT pg_terminate_backend($1::int)", p, "terminated"),
        KillAction::Cancel(p) => (
            "SELECT pg_cancel_backend($1::int)",
            p,
            "cancel requested for",
        ),
    };
    let row = client
        .query_one(sql, &[&pid])
        .await
        .map_err(|e| pg_error(&e, codes::QUERY_FAILED))?;
    if row.get::<_, bool>(0) {
        Ok(format!("{verb} backend {pid}"))
    } else {
        Err(DriverError::new(
            codes::NOT_FOUND,
            format!("backend {pid} not found or not signalled"),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_ids() {
        assert_eq!(parse_session_id("123").unwrap(), KillAction::Terminate(123));
        assert_eq!(
            parse_session_id(" cancel:45 ").unwrap(),
            KillAction::Cancel(45)
        );
        for bad in ["", "abc", "-1", "0", "cancel:", "1; SELECT 1"] {
            assert_eq!(
                parse_session_id(bad).unwrap_err().code,
                codes::INVALID_REQUEST,
                "{bad}"
            );
        }
    }
}
