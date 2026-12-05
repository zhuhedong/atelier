//! ClickHouse driver Sidecar (HTTP interface over workspace reqwest + rustls). Plan §3.8.
//!
//! Skeleton: capabilities are final (frozen in plan §3.3); every op still answers `unsupported`.

use atelier_db_proto::{DbDriverRequest, DbDriverResponse, DriverCapabilities, EngineFamily};
use drv_common::{DbDriver, field};

pub const DRIVER_ID: &str = "drv-clickhouse";

pub fn capabilities() -> DriverCapabilities {
    DriverCapabilities {
        driver_id: DRIVER_ID.into(),
        display_name: "ClickHouse".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        engine_family: EngineFamily::Analytical,
        supports_sql: true,
        supports_table_designer: true,
        supports_structure_diff: true,
        supports_transactions: false,
        supports_streaming_cursor: true,
        supports_explain: true,
        supports_foreign_keys: false,
        supports_process_monitor: true,
        supports_kv_browser: false,
        supports_document_view: false,
        supports_local_files: false,
        connection_fields: vec![
            field(
                "url",
                "HTTP 地址 (URL)",
                true,
                false,
                Some("http://127.0.0.1:8123"),
                "http://127.0.0.1:8123",
            ),
            field(
                "user",
                "用户名 (User)",
                true,
                false,
                Some("default"),
                "default",
            ),
            field("password", "密码 (Password)", false, true, None, ""),
            field(
                "database",
                "数据库 (Database)",
                true,
                false,
                Some("default"),
                "default",
            ),
            field(
                "max_execution_time_s",
                "最长执行秒 (max_execution_time s)",
                false,
                false,
                Some("60"),
                "60",
            ),
        ],
    }
}

#[derive(Default)]
pub struct ClickHouseDriver {}

impl ClickHouseDriver {
    pub fn new() -> Self {
        Self::default()
    }
}

impl DbDriver for ClickHouseDriver {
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
        assert_eq!(caps.engine_family, EngineFamily::Analytical);
        for (name, actual, expected) in [
            ("supports_sql", caps.supports_sql, true),
            (
                "supports_table_designer",
                caps.supports_table_designer,
                true,
            ),
            (
                "supports_structure_diff",
                caps.supports_structure_diff,
                true,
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
        assert_eq!(
            keys,
            [
                "url",
                "user",
                "password",
                "database",
                "max_execution_time_s"
            ]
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
