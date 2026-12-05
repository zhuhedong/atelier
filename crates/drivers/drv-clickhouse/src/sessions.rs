//! `InspectSessions` (`system.processes`) and `KillSession` (`KILL QUERY … ASYNC`).

use crate::http::{ChClient, Req};
use crate::staged::quote_string;
use atelier_db_proto::SessionProcessInfo;
use drv_common::{DriverError, DriverResult, codes};
use serde_json::Value as Json;

pub const SESSIONS_SQL: &str = "SELECT query_id, user, toString(address), current_database, \
     if(is_cancelled, 'cancelled', 'running'), toUInt64(elapsed * 1000), substring(query, 1, 1000) \
     FROM system.processes WHERE query_id != {self_id:String} ORDER BY elapsed DESC";

fn text(v: Option<&Json>) -> String {
    match v {
        None | Some(Json::Null) => String::new(),
        Some(Json::String(s)) => s.clone(),
        Some(other) => other.to_string(),
    }
}

pub fn session_from_row(r: &[Json]) -> SessionProcessInfo {
    SessionProcessInfo {
        id: text(r.first()),
        user: text(r.get(1)),
        host: text(r.get(2)),
        database: text(r.get(3)),
        state: text(r.get(4)),
        duration_ms: text(r.get(5)).parse().unwrap_or(0),
        blocked_by: None,
        query_preview: text(r.get(6)),
    }
}

pub async fn inspect(c: &ChClient) -> DriverResult<Vec<SessionProcessInfo>> {
    let self_id = uuid::Uuid::new_v4().to_string();
    let req = Req {
        read_only: true,
        query_id: Some(&self_id),
        extra: vec![("param_self_id", self_id.clone())],
    };
    Ok(c.query_rows(SESSIONS_SQL, &req)
        .await?
        .iter()
        .map(|r| session_from_row(r))
        .collect())
}

pub fn kill_sql(query_id: &str) -> String {
    format!(
        "KILL QUERY WHERE query_id = {} ASYNC",
        quote_string(query_id)
    )
}

pub async fn kill(c: &ChClient, session_id: &str) -> DriverResult<String> {
    let id = session_id.trim();
    if id.is_empty() {
        return Err(DriverError::new(codes::INVALID_REQUEST, "empty query id"));
    }
    let rows = c.query_rows(&kill_sql(id), &Req::default()).await?;
    if rows.is_empty() {
        return Err(DriverError::new(
            codes::NOT_FOUND,
            "no running query with that id",
        ));
    }
    Ok(format!("kill requested for query {id}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn kill_quotes_query_id() {
        assert_eq!(
            kill_sql("abc-1"),
            "KILL QUERY WHERE query_id = 'abc-1' ASYNC"
        );
        assert_eq!(
            kill_sql("x' OR 1=1 --\\"),
            "KILL QUERY WHERE query_id = 'x\\' OR 1=1 --\\\\' ASYNC"
        );
    }

    #[test]
    fn process_rows() {
        let s = session_from_row(&[
            json!("q1"),
            json!("default"),
            json!("::ffff:10.0.0.5"),
            json!("web"),
            json!("running"),
            json!("1534"),
            json!("SELECT sleep(3)"),
        ]);
        assert_eq!(
            (
                s.id.as_str(),
                s.user.as_str(),
                s.host.as_str(),
                s.database.as_str()
            ),
            ("q1", "default", "::ffff:10.0.0.5", "web")
        );
        assert_eq!(
            (s.state.as_str(), s.duration_ms, s.query_preview.as_str()),
            ("running", 1534, "SELECT sleep(3)")
        );
        assert!(s.blocked_by.is_none());
        assert!(SESSIONS_SQL.contains("{self_id:String}"));
    }
}
