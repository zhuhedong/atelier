//! `ListSchemas` / `TestConnection` helpers: logical databases from `INFO keyspace`.

use crate::connect::Outcome;
use crate::value::{self, text_of};
use atelier_db_proto::TableSchema;
use redis::aio::MultiplexedConnection;
use redis::{Value, cmd};

/// `databases` = `db0..db{n-1}` when `CONFIG GET databases` is readable, otherwise the
/// keyspace entries plus the connected db; one `TableSchema{name: "dbN", row_estimate: keys}`
/// per database, without columns.
pub fn keyspace_schemas(
    keyspace: &[(u32, u64)],
    configured: Option<u32>,
    current_db: u32,
) -> (Vec<String>, Vec<TableSchema>) {
    let mut ids: Vec<u32> = match configured {
        Some(n) if n > 0 => (0..n).collect(),
        _ => keyspace.iter().map(|(i, _)| *i).collect(),
    };
    if !ids.contains(&current_db) {
        ids.push(current_db);
    }
    ids.sort_unstable();
    ids.dedup();
    let tables = ids
        .iter()
        .map(|&i| {
            let keys = keyspace
                .iter()
                .find(|(k, _)| *k == i)
                .map(|(_, n)| *n)
                .unwrap_or(0);
            TableSchema {
                database: format!("db{i}"),
                name: format!("db{i}"),
                engine: Some("keyspace".into()),
                row_estimate: Some(keys),
                comment: None,
                columns: vec![],
                indexes: vec![],
                foreign_keys: vec![],
            }
        })
        .collect();
    (ids.iter().map(|i| format!("db{i}")).collect(), tables)
}

/// `CONFIG GET databases` reply (RESP2 flat array or RESP3 map) → count.
pub fn parse_config_databases(v: &Value) -> Option<u32> {
    let value = match v {
        Value::Array(a) if a.len() >= 2 => &a[1],
        Value::Map(m) => &m.first()?.1,
        _ => return None,
    };
    text_of(value)?.parse().ok()
}

pub async fn list(
    conn: &mut MultiplexedConnection,
    current_db: u32,
) -> Outcome<(Vec<String>, Vec<TableSchema>)> {
    let info: Value = cmd("INFO").arg("keyspace").query_async(conn).await?;
    value::check_error(&info)?;
    let keyspace = value::parse_keyspace(&text_of(&info).unwrap_or_default());
    // CONFIG may be disabled or ACL-restricted: only connection failures abort.
    let configured = match cmd("CONFIG")
        .arg("GET")
        .arg("databases")
        .query_async::<Value>(conn)
        .await
    {
        Ok(v) => parse_config_databases(&v),
        Err(e) if crate::connect::is_fatal(&e) => return Err(e.into()),
        Err(_) => None,
    };
    Ok(keyspace_schemas(&keyspace, configured, current_db))
}

/// `PING` + server version for `TestConnection`.
pub async fn ping(conn: &mut MultiplexedConnection) -> Outcome<String> {
    let pong: Value = cmd("PING").query_async(conn).await?;
    value::check_error(&pong)?;
    let info: Value = cmd("INFO").arg("server").query_async(conn).await?;
    let version = value::parse_info(&text_of(&info).unwrap_or_default())
        .into_iter()
        .find(|(_, k, _)| k == "redis_version")
        .map(|(_, _, v)| v);
    Ok(match version {
        Some(v) => format!("{} (Redis {v})", text_of(&pong).unwrap_or_default()),
        None => text_of(&pong).unwrap_or_default(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schemas_from_keyspace() {
        let (dbs, tables) = keyspace_schemas(&[(0, 12), (5, 3)], None, 2);
        assert_eq!(dbs, ["db0", "db2", "db5"]);
        assert_eq!(tables[0].row_estimate, Some(12));
        assert_eq!(tables[1].row_estimate, Some(0));
        assert!(
            tables
                .iter()
                .all(|t| t.columns.is_empty() && t.name == t.database)
        );
        let (dbs, tables) = keyspace_schemas(&[(1, 7)], Some(4), 0);
        assert_eq!(dbs, ["db0", "db1", "db2", "db3"]);
        assert_eq!(tables[1].row_estimate, Some(7));
    }

    #[test]
    fn config_databases_reply() {
        let b = |s: &str| Value::BulkString(s.as_bytes().to_vec());
        assert_eq!(
            parse_config_databases(&Value::Array(vec![b("databases"), b("16")])),
            Some(16)
        );
        assert_eq!(
            parse_config_databases(&Value::Map(vec![(b("databases"), b("32"))])),
            Some(32)
        );
        assert_eq!(parse_config_databases(&Value::Array(vec![])), None);
    }
}
