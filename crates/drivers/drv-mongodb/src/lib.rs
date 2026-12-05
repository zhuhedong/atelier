//! MongoDB driver Sidecar (official driver 3.x, rustls/ring). Plan §3.10.
//!
//! Skeleton: capabilities are final (frozen in plan §3.3); every op still answers `unsupported`.

use atelier_db_proto::{DbDriverRequest, DbDriverResponse, DriverCapabilities, EngineFamily};
use drv_common::{DbDriver, field};

pub const DRIVER_ID: &str = "drv-mongodb";

pub fn capabilities() -> DriverCapabilities {
    DriverCapabilities {
        driver_id: DRIVER_ID.into(),
        display_name: "MongoDB".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        engine_family: EngineFamily::Document,
        supports_sql: false,
        supports_table_designer: false,
        supports_structure_diff: false,
        supports_transactions: false,
        supports_streaming_cursor: true,
        supports_explain: true,
        supports_foreign_keys: false,
        supports_process_monitor: true,
        supports_kv_browser: false,
        supports_document_view: true,
        supports_local_files: false,
        connection_fields: vec![
            field(
                "uri",
                "连接 URI (不得含凭据)",
                true,
                false,
                Some("mongodb://127.0.0.1:27017"),
                "mongodb://127.0.0.1:27017",
            ),
            field("username", "用户名 (Username)", false, false, None, ""),
            field("password", "密码 (Password)", false, true, None, ""),
            field(
                "auth_source",
                "认证库 (authSource)",
                false,
                false,
                Some("admin"),
                "admin",
            ),
            field(
                "database",
                "默认数据库 (Database)",
                false,
                false,
                None,
                "app",
            ),
        ],
    }
}

#[derive(Default)]
pub struct MongoDbDriver {}

impl MongoDbDriver {
    pub fn new() -> Self {
        Self::default()
    }
}

impl DbDriver for MongoDbDriver {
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
        assert_eq!(caps.engine_family, EngineFamily::Document);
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
                true,
            ),
            ("supports_explain", caps.supports_explain, true),
            ("supports_foreign_keys", caps.supports_foreign_keys, false),
            (
                "supports_process_monitor",
                caps.supports_process_monitor,
                true,
            ),
            ("supports_kv_browser", caps.supports_kv_browser, false),
            ("supports_document_view", caps.supports_document_view, true),
            ("supports_local_files", caps.supports_local_files, false),
        ] {
            assert_eq!(actual, expected, "{name}");
        }
        let keys: Vec<&str> = caps
            .connection_fields
            .iter()
            .map(|f| f.key.as_str())
            .collect();
        assert_eq!(
            keys,
            ["uri", "username", "password", "auth_source", "database"]
        );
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
