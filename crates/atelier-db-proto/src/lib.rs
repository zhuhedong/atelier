use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

pub const MAX_DRIVER_FRAME_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineFamily {
    Relational,
    Analytical,
    KeyValue,
    Document,
    Search,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionFieldSchema {
    pub key: String,
    pub label: String,
    pub required: bool,
    pub secret: bool,
    pub default_value: Option<String>,
    pub placeholder: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriverCapabilities {
    pub driver_id: String,
    pub display_name: String,
    pub version: String,
    pub engine_family: EngineFamily,
    pub supports_sql: bool,
    pub supports_table_designer: bool,
    pub supports_structure_diff: bool,
    pub supports_transactions: bool,
    pub supports_streaming_cursor: bool,
    pub supports_explain: bool,
    pub supports_foreign_keys: bool,
    pub supports_process_monitor: bool,
    pub supports_kv_browser: bool,
    pub supports_document_view: bool,
    pub supports_local_files: bool,
    pub connection_fields: Vec<ConnectionFieldSchema>,
}

/// Lossless strongly-typed database value serialized over MessagePack.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "t", content = "v", rename_all = "snake_case")]
pub enum DbValue {
    Null,
    Bool(bool),
    Int64(i64),
    UInt64(u64),
    Float64(f64),
    Decimal(String),
    Text(String),
    Bytes(Vec<u8>),
    Date(String),
    Time(String),
    Timestamp(String),
    Uuid(String),
    Json(String),
    BsonObjectId(String),
    Array(Vec<DbValue>),
}

impl DbValue {
    pub fn to_display_string(&self) -> String {
        match self {
            DbValue::Null => "NULL".into(),
            DbValue::Bool(b) => b.to_string(),
            DbValue::Int64(i) => i.to_string(),
            DbValue::UInt64(u) => u.to_string(),
            DbValue::Float64(f) => format!("{f}"),
            DbValue::Decimal(s)
            | DbValue::Text(s)
            | DbValue::Date(s)
            | DbValue::Time(s)
            | DbValue::Timestamp(s)
            | DbValue::Uuid(s)
            | DbValue::Json(s) => s.clone(),
            DbValue::BsonObjectId(oid) => format!("ObjectId(\"{oid}\")"),
            DbValue::Bytes(b) => format!("<{} bytes>", b.len()),
            DbValue::Array(items) => {
                let inner: Vec<String> = items.iter().map(Self::to_display_string).collect();
                format!("[{}]", inner.join(", "))
            }
        }
    }

    /// Renders a generic SQL-ish literal **for display only**.
    ///
    /// Must never be spliced into executable SQL: it does not escape backslashes (MySQL and
    /// ClickHouse treat `\\` as an escape by default) and renders bytes as `X'..'`, which
    /// PostgreSQL `bytea` does not accept. Drivers bind parameters; `mod-db` uses its own
    /// dialect-aware literal renderer.
    pub fn to_sql_literal(&self) -> String {
        match self {
            DbValue::Null => "NULL".into(),
            DbValue::Bool(b) => if *b { "TRUE" } else { "FALSE" }.into(),
            DbValue::Int64(i) => i.to_string(),
            DbValue::UInt64(u) => u.to_string(),
            DbValue::Float64(f) => format!("{f}"),
            DbValue::Decimal(s) => s.clone(),
            DbValue::Text(s)
            | DbValue::Date(s)
            | DbValue::Time(s)
            | DbValue::Timestamp(s)
            | DbValue::Uuid(s)
            | DbValue::Json(s)
            | DbValue::BsonObjectId(s) => format!("'{}'", s.replace('\'', "''")),
            DbValue::Bytes(b) => {
                let mut hex_str = String::with_capacity(b.len() * 2 + 3);
                hex_str.push_str("X'");
                for byte in b {
                    hex_str.push_str(&format!("{byte:02x}"));
                }
                hex_str.push('\'');
                hex_str
            }
            DbValue::Array(items) => {
                let inner: Vec<String> = items.iter().map(Self::to_sql_literal).collect();
                format!("ARRAY[{}]", inner.join(", "))
            }
        }
    }

    pub fn to_json_value(&self) -> serde_json::Value {
        match self {
            DbValue::Null => serde_json::Value::Null,
            DbValue::Bool(b) => serde_json::Value::Bool(*b),
            DbValue::Int64(i) => serde_json::json!(i),
            DbValue::UInt64(u) => serde_json::json!(u),
            DbValue::Float64(f) => serde_json::json!(f),
            DbValue::Decimal(s)
            | DbValue::Text(s)
            | DbValue::Date(s)
            | DbValue::Time(s)
            | DbValue::Timestamp(s)
            | DbValue::Uuid(s)
            | DbValue::BsonObjectId(s) => serde_json::Value::String(s.clone()),
            DbValue::Json(s) => {
                serde_json::from_str(s).unwrap_or_else(|_| serde_json::Value::String(s.clone()))
            }
            DbValue::Bytes(b) => serde_json::Value::String(format!("<{} bytes>", b.len())),
            DbValue::Array(items) => {
                serde_json::Value::Array(items.iter().map(Self::to_json_value).collect())
            }
        }
    }
}

/// `Debug` is implemented by hand: values of credential-like `params` keys are printed as `***`.
#[derive(Clone, Serialize, Deserialize)]
pub struct ConnectionConfig {
    pub id: String,
    pub name: String,
    pub driver_id: String,
    #[serde(default = "default_env")]
    pub env: String,
    pub project_id: Option<String>,
    #[serde(default)]
    pub params: BTreeMap<String, String>,
    pub ssh_tunnel_host_id: Option<String>,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default)]
    pub ai_exclude: bool,
}

fn default_env() -> String {
    "dev".into()
}

const REDACTED_PARAM_MARKERS: [&str; 5] = ["password", "pwd", "secret", "token", "key"];

fn is_credential_param_key(key: &str) -> bool {
    let key = key.to_ascii_lowercase();
    REDACTED_PARAM_MARKERS.iter().any(|m| key.contains(m))
}

struct RedactedParams<'a>(&'a BTreeMap<String, String>);

impl std::fmt::Debug for RedactedParams<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_map()
            .entries(self.0.iter().map(|(k, v)| {
                let shown: &dyn std::fmt::Debug = if is_credential_param_key(k) {
                    &"***"
                } else {
                    v
                };
                (k, shown)
            }))
            .finish()
    }
}

impl std::fmt::Debug for ConnectionConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectionConfig")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("driver_id", &self.driver_id)
            .field("env", &self.env)
            .field("project_id", &self.project_id)
            .field("params", &RedactedParams(&self.params))
            .field("ssh_tunnel_host_id", &self.ssh_tunnel_host_id)
            .field("read_only", &self.read_only)
            .field("ai_exclude", &self.ai_exclude)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColumnDef {
    pub name: String,
    pub data_type: String,
    pub nullable: bool,
    pub primary_key: bool,
    pub default_expr: Option<String>,
    pub comment: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexDef {
    pub name: String,
    pub columns: Vec<String>,
    pub unique: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForeignKeyDef {
    pub name: String,
    pub column: String,
    pub ref_table: String,
    pub ref_column: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableSchema {
    pub database: String,
    pub name: String,
    pub engine: Option<String>,
    pub row_estimate: Option<u64>,
    pub comment: Option<String>,
    pub columns: Vec<ColumnDef>,
    pub indexes: Vec<IndexDef>,
    pub foreign_keys: Vec<ForeignKeyDef>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueryColumn {
    pub name: String,
    pub type_name: String,
    pub comment: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueryResultPage {
    pub columns: Vec<QueryColumn>,
    pub rows: Vec<Vec<DbValue>>,
    pub affected_rows: u64,
    pub elapsed_ms: u64,
    pub has_more: bool,
    pub executed_sql: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StagedRowEdit {
    pub table: String,
    pub pk_column: String,
    pub pk_value: DbValue,
    pub column: String,
    pub old_value: DbValue,
    pub new_value: DbValue,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionProcessInfo {
    pub id: String,
    pub user: String,
    pub host: String,
    pub database: String,
    pub state: String,
    pub duration_ms: u64,
    pub blocked_by: Option<String>,
    pub query_preview: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KvEntryDetail {
    pub key: String,
    pub key_type: String,
    pub ttl_secs: i64,
    pub memory_bytes: Option<u64>,
    pub value_preview: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum DbDriverRequest {
    Capabilities,
    TestConnection {
        config: ConnectionConfig,
    },
    ListSchemas {
        config: ConnectionConfig,
    },
    DescribeTable {
        config: ConnectionConfig,
        table: String,
    },
    ExecuteQuery {
        config: ConnectionConfig,
        sql: String,
        limit: usize,
        offset: usize,
        read_only: bool,
    },
    ApplyStagedEdits {
        config: ConnectionConfig,
        edits: Vec<StagedRowEdit>,
        dry_run: bool,
    },
    InspectSessions {
        config: ConnectionConfig,
    },
    KillSession {
        config: ConnectionConfig,
        session_id: String,
    },
    ScanKeys {
        config: ConnectionConfig,
        pattern: String,
        cursor: u64,
        count: usize,
    },
    GetKeyDetail {
        config: ConnectionConfig,
        key: String,
    },
    FindDocuments {
        config: ConnectionConfig,
        collection: String,
        filter_json: String,
        limit: usize,
    },
    AggregatePipeline {
        config: ConnectionConfig,
        collection: String,
        pipeline_json: String,
    },
    Shutdown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DbDriverResponse {
    Capabilities(DriverCapabilities),
    Ok {
        message: String,
        latency_ms: u64,
    },
    Schemas {
        databases: Vec<String>,
        tables: Vec<TableSchema>,
    },
    TableDetail(TableSchema),
    QueryResult(QueryResultPage),
    StagedSqlPreview {
        statements: Vec<String>,
        applied: bool,
        affected_rows: u64,
    },
    Sessions {
        sessions: Vec<SessionProcessInfo>,
    },
    KeysPage {
        next_cursor: u64,
        keys: Vec<String>,
    },
    KeyDetail(KvEntryDetail),
    Error {
        code: String,
        message: String,
    },
}

/// Write a 4-byte BE length-prefixed MessagePack frame (used between `mod-db` and dynamic `drv-*` Sidecars).
///
/// The encode buffer may carry materialized credentials, so it is zeroized on drop.
pub async fn write_driver_msg<W, T>(writer: &mut W, msg: &T) -> Result<()>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let bytes = Zeroizing::new(
        rmp_serde::to_vec_named(msg).context("encode driver MessagePack frame")?,
    );
    if bytes.len() > MAX_DRIVER_FRAME_BYTES {
        bail!("driver frame too large: {} bytes", bytes.len());
    }
    let len = bytes.len() as u32;
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(&bytes).await?;
    writer.flush().await?;
    Ok(())
}

/// Read a 4-byte BE length-prefixed MessagePack frame. Returns `Ok(None)` on clean EOF.
pub async fn read_driver_msg<R, T>(reader: &mut R) -> Result<Option<T>>
where
    R: AsyncRead + Unpin,
    T: for<'de> Deserialize<'de>,
{
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_DRIVER_FRAME_BYTES {
        bail!("incoming driver frame exceeds max size: {len}");
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    let val = rmp_serde::from_slice(&buf).context("decode driver MessagePack frame")?;
    Ok(Some(val))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connection_config_debug_redacts_credential_params() {
        let mut params = BTreeMap::new();
        params.insert("host".to_string(), "db.internal".to_string());
        params.insert("user".to_string(), "app".to_string());
        params.insert("password".to_string(), "hunter2-pw".to_string());
        params.insert("PWD".to_string(), "upper-pwd".to_string());
        params.insert("client_secret".to_string(), "s3cr3t".to_string());
        params.insert("Api_Token".to_string(), "tok-123".to_string());
        params.insert("private_key".to_string(), "-----BEGIN KEY-----".to_string());
        params.insert("password_secret_id".to_string(), "vault-id-9".to_string());
        let cfg = ConnectionConfig {
            id: "c1".into(),
            name: "demo".into(),
            driver_id: "drv-postgres".into(),
            env: "prod".into(),
            project_id: None,
            params,
            ssh_tunnel_host_id: None,
            read_only: true,
            ai_exclude: false,
        };
        let debug = format!("{cfg:?}");
        let pretty = format!("{cfg:#?}");
        for out in [&debug, &pretty] {
            for secret in [
                "hunter2-pw",
                "upper-pwd",
                "s3cr3t",
                "tok-123",
                "BEGIN KEY",
                "vault-id-9",
            ] {
                assert!(!out.contains(secret), "leaked {secret} in {out}");
            }
            assert!(out.contains("db.internal"));
            assert!(out.contains("\"app\""));
            assert!(out.contains("\"password\": \"***\""));
            assert!(out.contains("drv-postgres"));
        }
        assert!(debug.starts_with("ConnectionConfig {"));

        let req = DbDriverRequest::TestConnection { config: cfg.clone() };
        assert!(!format!("{req:?}").contains("hunter2-pw"));

        // Wire format is unaffected: the real value still round-trips.
        let bytes = rmp_serde::to_vec_named(&cfg).unwrap();
        let back: ConnectionConfig = rmp_serde::from_slice(&bytes).unwrap();
        assert_eq!(back.params["password"], "hunter2-pw");
    }

    #[tokio::test]
    async fn driver_protocol_messagepack_roundtrip_and_lossless_values() {
        let req = DbDriverRequest::ApplyStagedEdits {
            config: ConnectionConfig {
                id: "c1".into(),
                name: "demo".into(),
                driver_id: "drv-sqlite".into(),
                env: "prod".into(),
                project_id: None,
                params: BTreeMap::new(),
                ssh_tunnel_host_id: None,
                read_only: false,
                ai_exclude: false,
            },
            edits: vec![StagedRowEdit {
                table: "users".into(),
                pk_column: "id".into(),
                pk_value: DbValue::Int64(42),
                column: "balance".into(),
                old_value: DbValue::Decimal("10.50".into()),
                new_value: DbValue::Decimal("99.95".into()),
            }],
            dry_run: true,
        };
        let (mut client, mut server) = tokio::io::duplex(4096);
        write_driver_msg(&mut client, &req).await.unwrap();
        let decoded: DbDriverRequest = read_driver_msg(&mut server).await.unwrap().unwrap();
        match decoded {
            DbDriverRequest::ApplyStagedEdits { edits, dry_run, .. } => {
                assert!(dry_run);
                assert_eq!(edits[0].new_value, DbValue::Decimal("99.95".into()));
                assert_eq!(edits[0].new_value.to_sql_literal(), "99.95");
            }
            _ => panic!("wrong request variant"),
        }
        assert_eq!(
            DbValue::BsonObjectId("65a1b2c3d4e5f6a7b8c9d0e1".into()).to_display_string(),
            "ObjectId(\"65a1b2c3d4e5f6a7b8c9d0e1\")"
        );
    }

    fn sample_config() -> ConnectionConfig {
        let mut params = BTreeMap::new();
        params.insert("path".to_string(), "/tmp/demo.sqlite".to_string());
        params.insert("password".to_string(), "pw".to_string());
        ConnectionConfig {
            id: "c1".into(),
            name: "demo".into(),
            driver_id: "drv-postgres".into(),
            env: "prod".into(),
            project_id: Some("p1".into()),
            params,
            ssh_tunnel_host_id: Some("h1".into()),
            read_only: true,
            ai_exclude: true,
        }
    }

    fn sample_table() -> TableSchema {
        TableSchema {
            database: "main".into(),
            name: "orders".into(),
            engine: Some("table".into()),
            row_estimate: Some(80),
            comment: None,
            columns: vec![ColumnDef {
                name: "id".into(),
                data_type: "INTEGER".into(),
                nullable: false,
                primary_key: true,
                default_expr: Some("0".into()),
                comment: Some("pk".into()),
            }],
            indexes: vec![IndexDef {
                name: "idx_orders".into(),
                columns: vec!["customer_id".into(), "created_at".into()],
                unique: false,
            }],
            foreign_keys: vec![ForeignKeyDef {
                name: "fk_customer".into(),
                column: "customer_id".into(),
                ref_table: "customers".into(),
                ref_column: "id".into(),
            }],
        }
    }

    fn all_values() -> Vec<DbValue> {
        vec![
            DbValue::Null,
            DbValue::Bool(true),
            DbValue::Int64(-7),
            DbValue::UInt64(u64::MAX),
            DbValue::Float64(1.5),
            DbValue::Decimal("10.50".into()),
            DbValue::Text("a'b\\c".into()),
            DbValue::Bytes(vec![0, 255, 1]),
            DbValue::Date("2024-01-02".into()),
            DbValue::Time("03:04:05.123456".into()),
            DbValue::Timestamp("2024-01-02T03:04:05+08:00".into()),
            DbValue::Uuid("67e55044-10b1-426f-9247-bb680e5fe0c8".into()),
            DbValue::Json("{\"a\":[1,2]}".into()),
            DbValue::BsonObjectId("65a1b2c3d4e5f6a7b8c9d0e1".into()),
            DbValue::Array(vec![DbValue::Int64(1), DbValue::Array(vec![DbValue::Null])]),
        ]
    }

    fn request_index(req: &DbDriverRequest) -> usize {
        match req {
            DbDriverRequest::Capabilities => 0,
            DbDriverRequest::TestConnection { .. } => 1,
            DbDriverRequest::ListSchemas { .. } => 2,
            DbDriverRequest::DescribeTable { .. } => 3,
            DbDriverRequest::ExecuteQuery { .. } => 4,
            DbDriverRequest::ApplyStagedEdits { .. } => 5,
            DbDriverRequest::InspectSessions { .. } => 6,
            DbDriverRequest::KillSession { .. } => 7,
            DbDriverRequest::ScanKeys { .. } => 8,
            DbDriverRequest::GetKeyDetail { .. } => 9,
            DbDriverRequest::FindDocuments { .. } => 10,
            DbDriverRequest::AggregatePipeline { .. } => 11,
            DbDriverRequest::Shutdown => 12,
        }
    }
    const REQUEST_VARIANTS: usize = 13;

    fn response_index(resp: &DbDriverResponse) -> usize {
        match resp {
            DbDriverResponse::Capabilities(_) => 0,
            DbDriverResponse::Ok { .. } => 1,
            DbDriverResponse::Schemas { .. } => 2,
            DbDriverResponse::TableDetail(_) => 3,
            DbDriverResponse::QueryResult(_) => 4,
            DbDriverResponse::StagedSqlPreview { .. } => 5,
            DbDriverResponse::Sessions { .. } => 6,
            DbDriverResponse::KeysPage { .. } => 7,
            DbDriverResponse::KeyDetail(_) => 8,
            DbDriverResponse::Error { .. } => 9,
        }
    }
    const RESPONSE_VARIANTS: usize = 10;

    fn sample_requests() -> Vec<DbDriverRequest> {
        let config = sample_config();
        let edit = |old_value: DbValue, new_value: DbValue| StagedRowEdit {
            table: "main.orders".into(),
            pk_column: "id".into(),
            pk_value: DbValue::Int64(1),
            column: "note".into(),
            old_value,
            new_value,
        };
        vec![
            DbDriverRequest::Capabilities,
            DbDriverRequest::TestConnection {
                config: config.clone(),
            },
            DbDriverRequest::ListSchemas {
                config: config.clone(),
            },
            DbDriverRequest::DescribeTable {
                config: config.clone(),
                table: "main.orders".into(),
            },
            DbDriverRequest::ExecuteQuery {
                config: config.clone(),
                sql: "SELECT 1".into(),
                limit: 500,
                offset: 1000,
                read_only: true,
            },
            DbDriverRequest::ApplyStagedEdits {
                config: config.clone(),
                edits: all_values()
                    .into_iter()
                    .map(|v| edit(v.clone(), v))
                    .collect(),
                dry_run: false,
            },
            DbDriverRequest::InspectSessions {
                config: config.clone(),
            },
            DbDriverRequest::KillSession {
                config: config.clone(),
                session_id: "42".into(),
            },
            DbDriverRequest::ScanKeys {
                config: config.clone(),
                pattern: "user:*".into(),
                cursor: u64::MAX,
                count: 100,
            },
            DbDriverRequest::GetKeyDetail {
                config: config.clone(),
                key: "user:1".into(),
            },
            DbDriverRequest::FindDocuments {
                config: config.clone(),
                collection: "orders".into(),
                filter_json: "{\"a\":1}".into(),
                limit: 50,
            },
            DbDriverRequest::AggregatePipeline {
                config,
                collection: "orders".into(),
                pipeline_json: "[{\"$match\":{}}]".into(),
            },
            DbDriverRequest::Shutdown,
        ]
    }

    fn sample_responses() -> Vec<DbDriverResponse> {
        let session = |blocked_by: Option<String>| SessionProcessInfo {
            id: "7".into(),
            user: "app".into(),
            host: "127.0.0.1:5000".into(),
            database: "postgres".into(),
            state: "active".into(),
            duration_ms: 1200,
            blocked_by,
            query_preview: "UPDATE t SET a = 1".into(),
        };
        vec![
            DbDriverResponse::Capabilities(DriverCapabilities {
                driver_id: "drv-postgres".into(),
                display_name: "PostgreSQL".into(),
                version: "0.1.0".into(),
                engine_family: EngineFamily::Relational,
                supports_sql: true,
                supports_table_designer: true,
                supports_structure_diff: true,
                supports_transactions: true,
                supports_streaming_cursor: false,
                supports_explain: true,
                supports_foreign_keys: true,
                supports_process_monitor: true,
                supports_kv_browser: false,
                supports_document_view: false,
                supports_local_files: false,
                connection_fields: vec![ConnectionFieldSchema {
                    key: "password".into(),
                    label: "Password".into(),
                    required: false,
                    secret: true,
                    default_value: None,
                    placeholder: String::new(),
                }],
            }),
            DbDriverResponse::Ok {
                message: "bye".into(),
                latency_ms: 3,
            },
            DbDriverResponse::Schemas {
                databases: vec!["main".into(), "temp".into()],
                tables: vec![sample_table()],
            },
            DbDriverResponse::TableDetail(sample_table()),
            DbDriverResponse::QueryResult(QueryResultPage {
                columns: vec![QueryColumn {
                    name: "v".into(),
                    type_name: "ANY".into(),
                    comment: Some("c".into()),
                }],
                rows: all_values().into_iter().map(|v| vec![v]).collect(),
                affected_rows: 0,
                elapsed_ms: 9,
                has_more: true,
                executed_sql: "SELECT v FROM t LIMIT 501 OFFSET 0".into(),
            }),
            DbDriverResponse::StagedSqlPreview {
                statements: vec!["UPDATE t SET a = 1 WHERE id = 1".into()],
                applied: true,
                affected_rows: 1,
            },
            DbDriverResponse::Sessions {
                sessions: vec![session(None), session(Some("9".into()))],
            },
            DbDriverResponse::KeysPage {
                next_cursor: 17,
                keys: vec!["a".into(), "b".into()],
            },
            DbDriverResponse::KeyDetail(KvEntryDetail {
                key: "user:1".into(),
                key_type: "hash".into(),
                ttl_secs: -1,
                memory_bytes: Some(64),
                value_preview: "{\"name\":\"x\"}".into(),
            }),
            DbDriverResponse::Error {
                code: "conflict".into(),
                message: "0 rows".into(),
            },
        ]
    }

    async fn frame_roundtrip<T: Serialize + for<'de> Deserialize<'de>>(msg: &T) -> T {
        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        write_driver_msg(&mut client, msg)
            .await
            .expect("encode frame");
        drop(client);
        let back: T = read_driver_msg(&mut server)
            .await
            .expect("decode frame")
            .expect("one frame");
        assert!(
            read_driver_msg::<_, T>(&mut server)
                .await
                .unwrap()
                .is_none()
        );
        back
    }

    #[tokio::test]
    async fn every_request_variant_survives_frame_roundtrip() {
        let samples = sample_requests();
        let mut seen = [false; REQUEST_VARIANTS];
        for req in &samples {
            let back = frame_roundtrip(req).await;
            assert_eq!(request_index(req), request_index(&back));
            assert_eq!(
                rmp_serde::to_vec_named(req).unwrap(),
                rmp_serde::to_vec_named(&back).unwrap(),
                "request {} changed across the wire",
                request_index(req)
            );
            seen[request_index(req)] = true;
        }
        assert!(seen.iter().all(|s| *s), "missing request samples: {seen:?}");
    }

    #[tokio::test]
    async fn every_response_variant_survives_frame_roundtrip() {
        let samples = sample_responses();
        let mut seen = [false; RESPONSE_VARIANTS];
        for resp in &samples {
            let back = frame_roundtrip(resp).await;
            assert_eq!(response_index(resp), response_index(&back));
            assert_eq!(
                rmp_serde::to_vec_named(resp).unwrap(),
                rmp_serde::to_vec_named(&back).unwrap(),
                "response {} changed across the wire",
                response_index(resp)
            );
            seen[response_index(resp)] = true;
        }
        assert!(
            seen.iter().all(|s| *s),
            "missing response samples: {seen:?}"
        );
    }

    #[tokio::test]
    async fn sessions_response_keeps_rows_across_the_wire() {
        let resp = DbDriverResponse::Sessions {
            sessions: vec![SessionProcessInfo {
                id: "1".into(),
                user: "u".into(),
                host: "h".into(),
                database: "d".into(),
                state: "idle in transaction".into(),
                duration_ms: 5,
                blocked_by: Some("2".into()),
                query_preview: "SELECT 1".into(),
            }],
        };
        match frame_roundtrip(&resp).await {
            DbDriverResponse::Sessions { sessions } => {
                assert_eq!(sessions.len(), 1);
                assert_eq!(sessions[0].blocked_by.as_deref(), Some("2"));
                assert_eq!(sessions[0].state, "idle in transaction");
            }
            other => panic!("wrong variant: {other:?}"),
        }
        let empty = DbDriverResponse::Sessions { sessions: vec![] };
        assert!(matches!(
            frame_roundtrip(&empty).await,
            DbDriverResponse::Sessions { sessions } if sessions.is_empty()
        ));
    }
}
