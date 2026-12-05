//! PostgreSQL driver Sidecar (tokio-postgres, NoTls in v1: only `sslmode=disable`). Plan §3.6.
//!
//! Skeleton: capabilities are final (frozen in plan §3.3); every op still answers `unsupported`.

use atelier_db_proto::{DbDriverRequest, DbDriverResponse, DriverCapabilities, EngineFamily};
use drv_common::{DbDriver, field};

pub const DRIVER_ID: &str = "drv-postgres";

pub fn capabilities() -> DriverCapabilities {
    DriverCapabilities {
        driver_id: DRIVER_ID.into(),
        display_name: "PostgreSQL".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        engine_family: EngineFamily::Relational,
        supports_sql: true,
        supports_table_designer: true,
        supports_structure_diff: true,
        supports_transactions: true,
        supports_streaming_cursor: true,
        supports_explain: true,
        supports_foreign_keys: true,
        supports_process_monitor: true,
        supports_kv_browser: false,
        supports_document_view: false,
        supports_local_files: false,
        connection_fields: vec![
            field(
                "host",
                "主机 (Host)",
                true,
                false,
                Some("127.0.0.1"),
                "127.0.0.1",
            ),
            field("port", "端口 (Port)", true, false, Some("5432"), "5432"),
            field("user", "用户名 (User)", true, false, None, "postgres"),
            field("password", "密码 (Password)", false, true, None, ""),
            field(
                "dbname",
                "数据库 (Database)",
                true,
                false,
                Some("postgres"),
                "postgres",
            ),
            field(
                "sslmode",
                "SSL 模式 (sslmode, v1 仅 disable)",
                false,
                false,
                Some("disable"),
                "disable",
            ),
            field(
                "statement_timeout_ms",
                "语句超时毫秒 (statement_timeout ms, 0=不限)",
                false,
                false,
                Some("0"),
                "0",
            ),
            field(
                "connect_timeout_s",
                "连接超时秒 (Connect timeout s)",
                false,
                false,
                Some("10"),
                "10",
            ),
        ],
    }
}

#[derive(Default)]
pub struct PostgresDriver {}

impl PostgresDriver {
    pub fn new() -> Self {
        Self::default()
    }
}

impl DbDriver for PostgresDriver {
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
                "host",
                "port",
                "user",
                "password",
                "dbname",
                "sslmode",
                "statement_timeout_ms",
                "connect_timeout_s"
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
