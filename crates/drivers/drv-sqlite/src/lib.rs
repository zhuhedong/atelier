//! SQLite driver Sidecar (rusqlite, bundled). Plan §3.5.
//!
//! Skeleton: capabilities are final (frozen in plan §3.3); every op still answers `unsupported`.

use atelier_db_proto::{DbDriverRequest, DbDriverResponse, DriverCapabilities, EngineFamily};
use drv_common::{DbDriver, field};

pub const DRIVER_ID: &str = "drv-sqlite";

pub fn capabilities() -> DriverCapabilities {
    DriverCapabilities {
        driver_id: DRIVER_ID.into(),
        display_name: "SQLite".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        engine_family: EngineFamily::Relational,
        supports_sql: true,
        supports_table_designer: true,
        supports_structure_diff: true,
        supports_transactions: true,
        supports_streaming_cursor: true,
        supports_explain: true,
        supports_foreign_keys: true,
        supports_process_monitor: false,
        supports_kv_browser: false,
        supports_document_view: false,
        supports_local_files: true,
        connection_fields: vec![
            field(
                "path",
                "数据库文件 (Path)",
                true,
                false,
                None,
                "/path/to/app.sqlite 或 :memory:",
            ),
            field(
                "create_if_missing",
                "文件不存在时创建 (Create if missing)",
                false,
                false,
                Some("false"),
                "false",
            ),
            field(
                "demo_seed",
                "生成演示数据 (Demo seed)",
                false,
                false,
                Some("false"),
                "false",
            ),
            field(
                "busy_timeout_ms",
                "忙等待超时毫秒 (Busy timeout ms)",
                false,
                false,
                Some("5000"),
                "5000",
            ),
        ],
    }
}

#[derive(Default)]
pub struct SqliteDriver {}

impl SqliteDriver {
    pub fn new() -> Self {
        Self::default()
    }
}

impl DbDriver for SqliteDriver {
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
        assert_eq!(caps.engine_family, EngineFamily::Relational);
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
            ("supports_transactions", caps.supports_transactions, true),
            (
                "supports_streaming_cursor",
                caps.supports_streaming_cursor,
                true,
            ),
            ("supports_explain", caps.supports_explain, true),
            ("supports_foreign_keys", caps.supports_foreign_keys, true),
            (
                "supports_process_monitor",
                caps.supports_process_monitor,
                false,
            ),
            ("supports_kv_browser", caps.supports_kv_browser, false),
            ("supports_document_view", caps.supports_document_view, false),
            ("supports_local_files", caps.supports_local_files, true),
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
            ["path", "create_if_missing", "demo_seed", "busy_timeout_ms"]
        );
        let secrets: Vec<&str> = caps
            .connection_fields
            .iter()
            .filter(|f| f.secret)
            .map(|f| f.key.as_str())
            .collect();
        assert!(
            secrets.is_empty(),
            "sqlite has no credential fields: {secrets:?}"
        );
        assert!(caps.connection_fields.iter().all(|f| !f.label.is_empty()));
    }
}
