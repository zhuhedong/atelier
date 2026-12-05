//! Redis driver Sidecar (redis-rs, tokio-comp; no TLS in v1). Plan §3.9.
//!
//! Skeleton: capabilities are final (frozen in plan §3.3); every op still answers `unsupported`.

use atelier_db_proto::{DbDriverRequest, DbDriverResponse, DriverCapabilities, EngineFamily};
use drv_common::{DbDriver, field};

pub const DRIVER_ID: &str = "drv-redis";

pub fn capabilities() -> DriverCapabilities {
    DriverCapabilities {
        driver_id: DRIVER_ID.into(),
        display_name: "Redis".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        engine_family: EngineFamily::KeyValue,
        supports_sql: false,
        supports_table_designer: false,
        supports_structure_diff: false,
        supports_transactions: false,
        supports_streaming_cursor: false,
        supports_explain: false,
        supports_foreign_keys: false,
        supports_process_monitor: true,
        supports_kv_browser: true,
        supports_document_view: false,
        supports_local_files: false,
        connection_fields: vec![
            field("host", "主机 (Host)", true, false, None, "127.0.0.1"),
            field("port", "端口 (Port)", true, false, Some("6379"), "6379"),
            field(
                "username",
                "ACL 用户名 (Username, 可空)",
                false,
                false,
                None,
                "",
            ),
            field("password", "密码 (Password)", false, true, None, ""),
            field("db", "数据库编号 (DB index)", false, false, Some("0"), "0"),
        ],
    }
}

#[derive(Default)]
pub struct RedisDriver {}

impl RedisDriver {
    pub fn new() -> Self {
        Self::default()
    }
}

impl DbDriver for RedisDriver {
    fn capabilities(&self) -> DriverCapabilities {
        capabilities()
    }

    async fn handle(&mut self, req: DbDriverRequest) -> DbDriverResponse {
        drv_common::unsupported(DRIVER_ID, &req)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capabilities_contract() {
        let caps = capabilities();
        assert_eq!(caps.driver_id, env!("CARGO_PKG_NAME"));
        assert_eq!(caps.version, env!("CARGO_PKG_VERSION"));
        assert_eq!(caps.engine_family, EngineFamily::KeyValue);
        for (name, actual, expected) in [
            ("supports_sql", caps.supports_sql, false),
            (
                "supports_table_designer",
                caps.supports_table_designer,
                false,
            ),
            (
                "supports_structure_diff",
                caps.supports_structure_diff,
                false,
            ),
            ("supports_transactions", caps.supports_transactions, false),
            (
                "supports_streaming_cursor",
                caps.supports_streaming_cursor,
                false,
            ),
            ("supports_explain", caps.supports_explain, false),
            ("supports_foreign_keys", caps.supports_foreign_keys, false),
            (
                "supports_process_monitor",
                caps.supports_process_monitor,
                true,
            ),
            ("supports_kv_browser", caps.supports_kv_browser, true),
            ("supports_document_view", caps.supports_document_view, false),
            ("supports_local_files", caps.supports_local_files, false),
        ] {
            assert_eq!(actual, expected, "{name}");
        }
        let keys: Vec<&str> = caps
            .connection_fields
            .iter()
            .map(|f| f.key.as_str())
            .collect();
        assert_eq!(keys, ["host", "port", "username", "password", "db"]);
        let secrets: Vec<&str> = caps
            .connection_fields
            .iter()
            .filter(|f| f.secret)
            .map(|f| f.key.as_str())
            .collect();
        assert_eq!(secrets, ["password"]);
        assert!(caps.connection_fields.iter().all(|f| !f.label.is_empty()));
    }
}
