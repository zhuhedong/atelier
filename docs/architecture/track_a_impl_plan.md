> **批准记录（2026-12-05）**：用户回复「按建议批准」，本方案定为 Track A 实施依据，所有决策按方案建议执行：
> - **PC-1 批准**：`ConnectionConfig` 改为手写 `Debug`，`params` 中键名命中 password/pwd/secret/token/key 的值输出 `***`（线上格式不变）。由骨架步骤完成。
> - **PC-4 批准**：`write_driver_msg` 编码缓冲改用 `Zeroizing<Vec<u8>>`。同时在 proto 文档注明 `DbValue::to_sql_literal` 仅供展示。由骨架步骤完成。
> - **PC-2 / PC-3 推迟到 v2**。
> - **D1–D13 全部按建议**。其中 D6：v1 的 PG 只支持 `sslmode=disable`，Redis 不支持 TLS；D11：ClickHouse `ApplyStagedEdits` 用 mutation（`mutations_sync=2`）实现，非原子，`supports_transactions=false`，Prod 写入须确认。
> - clippy 基线为现有 3 条警告（`atelier-ipc` 测试 2 条、`poc-gpui` 1 条），Track A 要求不新增警告。

# Atelier Track A（mod-db + 6 个动态驱动）落地方案 v1

> 第 1 步只读交付。我没有修改、创建或提交仓库内的任何东西（仓库仍是 `main @ a9d93b9`，工作区干净）。仅有的写入是在 `/tmp/atelier-probe` 建了一个独立探针项目，用来验证依赖解析；它不在仓库内，可随时删除。

## 0. 结论速览

**现状基线（本机实测）**
- 工具链为 `rustc 1.99.1`。`cargo test --workspace --locked` 共 23 个测试全部通过。
- `cargo clippy --workspace --all-targets` 退出码为 0，但已有 3 条历史警告：新版 clippy 的 `chunks_exact` 常量块长度提示，两条在 `atelier-ipc/src/transport.rs:251,264`（测试代码），一条在 `poc-gpui/src/main.rs:965`。它们不属于 Track A，「0 新增警告」以这 3 条为基线。

**依赖探针结论**
- 我在 `/tmp/atelier-probe` 建了独立项目，依赖下文第 4 节的全部驱动依赖，`cargo check` 通过。
- macOS 和 `x86_64-pc-windows-msvc` 两个目标下，`cargo tree -i` 都找不到 `aws-lc-rs`、`aws-lc-sys`、`openssl-sys`、`native-tls`，TLS 只走 `ring 0.17.14`。
- 解析出的版本：tokio-postgres 0.7.19、postgres-protocol 0.6.13、mysql_async 0.37.1、redis 0.29.5、mongodb 3.10.2（附带 bson 2.15.0）、csv 1.4.0、rustls 0.23.48。
- 依赖树中最高的 `rust-version` 是 1.89，没有超过 MSRV。

**结论**
- 现有 `atelier-db-proto` 足以支撑 v1，不强制修改 proto。缺口都用第 2 节的「驱动契约约定」补齐。可选的 proto 改进单列在 §8.1，等你批准。

**调研中发现的关键坑（方案已规避）**
1. **rusqlite 0.34 没有任何默认 feature。** `Column::decl_type()` 需要显式开启 `column_decltype`。
2. **`DbValue::to_sql_literal` 不能用于可执行 SQL。** 它不转义反斜杠，MySQL 和 ClickHouse 默认会把反斜杠当转义符，存在注入或数据损坏风险。它把 Bytes 输出成 `X'..'`，PG 的 bytea 不认。mod-db 必须用自己的方言字面量函数，驱动执行时一律用参数绑定。
3. **`ConnectionConfig` 和 `DbDriverRequest` 都是 `#[derive(Debug)]`。** 凭据注入 `params` 后，任何 `{:?}` 日志都会泄露密码。
4. **Host 与 Module 之间没有取密消息。** `get_secret_for_module` 在仓库里没有任何调用方。所以 Sidecar 模式下 mod-db 拿不到 Vault 凭据，只有库模式（Track D 把 mod-db 当库链接进 desktop）能用 `VaultManager`。
5. **`atelier-protocol` 只有 `SurfaceKind::Graph` 这个占位，没有节点和边的类型。** ER 图的数据结构需要由 mod-db 自己定义。
6. **MySQL 的 `START TRANSACTION READ ONLY` 拦不住 DDL。** DDL 会隐式提交后照常执行。
7. **SQLite 的 `sqlite3_stmt_readonly` 对 ATTACH/DETACH 返回 true。** ATTACH 可以创建新文件。
8. **ClickHouse 的 `readonly=1` 会禁止修改 URL 里的其他 settings。** 必须用 `readonly=2`。
9. **`csv` 尚未进入 Cargo.lock，网络驱动 crate 本机也没有缓存。** 骨架步骤需要联网。

**两项需要你批准的结构性建议**
- **新增共享 crate `crates/drivers/drv-common`**（§8 D1），位置在 PLAN 列出的独占目录之外。
- **端到端验收测试放在 `crates/drivers/drv-sqlite/tests/e2e_mod_db.rs`**（§8 D8）。这样 mod-db 的正常依赖图里永远没有 rusqlite。

---

## 1. 现状摘要：Track A 会用到的现有 API

### 1.1 `atelier-db-proto`（封版）

文件：[lib.rs](file:///Users/only/develop/code/rust/atelier/crates/atelier-db-proto/src/lib.rs)

| 符号 | 签名或要点 | 能否覆盖需求 |
|---|---|---|
| `MAX_DRIVER_FRAME_BYTES` | `32 * 1024 * 1024` | 能。约定驱动单页按 16 MiB 预算截行（§2.4） |
| `EngineFamily` | `Relational \| Analytical \| KeyValue \| Document \| Search` | 能 |
| `ConnectionFieldSchema` | `{ key, label, required, secret, default_value: Option<String>, placeholder }` | 能。`secret: true` 就是凭据字段的唯一判定来源 |
| `DriverCapabilities` | `driver_id, display_name, version, engine_family, supports_{sql, table_designer, structure_diff, transactions, streaming_cursor, explain, foreign_keys, process_monitor, kv_browser, document_view, local_files}, connection_fields` [lib.rs:28-46](file:///Users/only/develop/code/rust/atelier/crates/atelier-db-proto/src/lib.rs) | 能。缺 `supports_staged_edits` 和方言字段，由 mod-db 按 `driver_id` 查表补上 |
| `DbValue` | `Null, Bool, Int64, UInt64, Float64, Decimal(String), Text, Bytes(Vec<u8>), Date, Time, Timestamp, Uuid, Json, BsonObjectId, Array` 及 `to_display_string / to_sql_literal / to_json_value` [lib.rs:49-147](file:///Users/only/develop/code/rust/atelier/crates/atelier-db-proto/src/lib.rs) | 能。格式规范见 §2.5。`to_sql_literal` 只用于展示 |
| `ConnectionConfig` | `{ id, name, driver_id, env: String (默认 "dev"), project_id, params: BTreeMap<String,String>, ssh_tunnel_host_id, read_only, ai_exclude }` [lib.rs:149-168](file:///Users/only/develop/code/rust/atelier/crates/atelier-db-proto/src/lib.rs) | 能。凭据只在发送瞬间注入 `params`（§2.6） |
| `ColumnDef / IndexDef / ForeignKeyDef / TableSchema` | FK 只能表示单列 `{name, column, ref_table, ref_column}`。PK 只是 `ColumnDef.primary_key: bool` | 基本能。复合 FK 按同名多条表达，复合 PK 的顺序取列序号（§2.4） |
| `QueryColumn / QueryResultPage` | `{columns, rows: Vec<Vec<DbValue>>, affected_rows, elapsed_ms, has_more, executed_sql}` | 能 |
| `StagedRowEdit` | `{table, pk_column, pk_value, column, old_value, new_value}`，只支持单单元格 UPDATE | v1 只做 UPDATE。INSERT/DELETE 行是可选 proto 变更 PC-2 |
| `SessionProcessInfo` | `{id, user, host, database, state, duration_ms, blocked_by: Option<String>, query_preview}` | 能。mod-db 依据 `blocked_by` 构造锁阻塞树 |
| `KvEntryDetail` | `{key, key_type, ttl_secs, memory_bytes: Option<u64>, value_preview}` | 能 |
| `DbDriverRequest` | `Capabilities, TestConnection, ListSchemas, DescribeTable, ExecuteQuery{sql,limit,offset,read_only}, ApplyStagedEdits{edits,dry_run}, InspectSessions, KillSession, ScanKeys{pattern,cursor,count}, GetKeyDetail, FindDocuments{collection,filter_json,limit}, AggregatePipeline{collection,pipeline_json}, Shutdown` [lib.rs:255-310](file:///Users/only/develop/code/rust/atelier/crates/atelier-db-proto/src/lib.rs) | 能。缺少 request id、Cancel、EXPLAIN、批量参数写入，分别用「单进程串行」「杀进程取消」「EXPLAIN 走 ExecuteQuery」「方言字面量多行 INSERT」解决 |
| `DbDriverResponse` | `Capabilities, Ok{message,latency_ms}, Schemas{databases,tables}, TableDetail, QueryResult, StagedSqlPreview{statements,applied,affected_rows}, Sessions, KeysPage{next_cursor,keys}, KeyDetail, Error{code,message}` [lib.rs:312-341](file:///Users/only/develop/code/rust/atelier/crates/atelier-db-proto/src/lib.rs) | 能 |
| `write_driver_msg / read_driver_msg` | `async fn write_driver_msg<W: AsyncWrite+Unpin, T: Serialize>(&mut W, &T) -> Result<()>`；`async fn read_driver_msg<R, T: DeserializeOwned>(&mut R) -> Result<Option<T>>`（干净 EOF 时返回 `None`）。帧格式为 4 字节大端长度 + named MessagePack [lib.rs:343-380](file:///Users/only/develop/code/rust/atelier/crates/atelier-db-proto/src/lib.rs) | 能。双方直接在 stdio 上复用 |

### 1.2 `atelier-ipc`

| 符号 | 签名 | 用途 |
|---|---|---|
| `SidecarProcessGuard` | `pub fn attach(child: std::process::Child) -> Self; pub fn pid(&self) -> u32; pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>>`。Drop 时 kill + wait；Windows 下用 Job Object `KILL_ON_JOB_CLOSE` [process_guard.rs:8-63](file:///Users/only/develop/code/rust/atelier/crates/atelier-ipc/src/process_guard.rs) | DriverHub 托管每个 drv-* 子进程。它接收的是 std 的 `Child`，所以 stdio 必须先 `take()`，再用 `tokio::process::ChildStdin/ChildStdout::from_std` 转换（tokio 1.54 已确认有这两个方法） |
| `ENV_IPC_ENDPOINT / ENV_SESSION_TOKEN` | `"ATELIER_IPC_ENDPOINT" / "ATELIER_SESSION_TOKEN"` | `mod-db` 自身 Sidecar 的入口使用 |
| `LocalIpcClient::connect(&str) -> Result<LocalIpcStream>`；`LocalIpcStream::into_split() -> (LocalIpcReader, LocalIpcWriter)`；`recv()/send(&IpcFrame)` | 同 mod-ssh 用法 | `run_db_sidecar` |
| `IpcFrame::{control, control_high_priority, decode_payload}` | 8 字节头帧 | 与 Host 通信 |
| `LocalIpcServer::bind / generate_endpoint_name / generate_session_token` | — | sidecar 单测，以及 MCP Token 生成（复用 256-bit 随机串） |

### 1.3 `atelier-protocol`

- `HostToModule` 的变体：`Handshake{session_token, host_api_major, host_api_minor, capabilities, data_dir, locale}`、`Heartbeat{seq, sent_at_us}`、`OpenView{view_id, route, params}`、`CloseView`、`UiEvent`、`SurfaceInput{view_id, surface_id, input}`、`SearchQuery{req_id, query, limit}`、`InvokeAction{req_id, action}`、`Shutdown`。
- `ModuleToHost` 的变体：`Register{session_token, manifest}`、`HeartbeatAck`、`UpsertSearchCatalog{items, removed_ids}`、`UiPatch`、`SurfaceUpdate`、`SearchResults`、`LogLine`。
- `CatalogSearchEntry{id, module_id, kind: CatalogKind::Database, title, subtitle, tags, project_id, env: EnvironmentLevel, action_route}`。
- `EnvironmentLevel{Dev, Staging, Prod}`、`PermissionScope::{VaultDb, RemoteAi, NetworkOutbound…}`。
- `WorkbenchAction::OpenInDb{connection_id, sql}`。
- `SurfaceKind::{DataGrid{query_id,total_rows,columns,editable}, Editor{language,read_only}, Graph}`。
- `SurfaceInputKind::DataGridFetchWindow{req_id, query_id, offset, limit}` 对应 `SurfaceUpdateKind::DataGridRows{…rows: Vec<Vec<String>>}`。
- `UiNodeKind` 共 18 个原语。

**缺口：**
- `Graph` 没有节点和边的数据类型。mod-db 自定义 `ErGraph`（§3.6），通过 `UiPatchOp::UpdateProps` 用 JSON 下发。
- 没有 Module 向 Host 发起「请求安装模块」或「请求密钥」的消息（§8 D5）。

### 1.4 `atelier-ai` / `atelier-vault` / `atelier-modman`

- **`atelier-ai`**：`ChatRequest{messages, temperature, max_tokens, ai_exclude: bool}`；`RemoteAiClient::chat(&self, &AiProviderProfile, &SecretValue, &ChatRequest) -> Result<ChatResponse, AiError>`。`ai_exclude == true` 时在本地直接返回 `AiError::BlockedByPrivacyGuard` [lib.rs:170-185](file:///Users/only/develop/code/rust/atelier/crates/atelier-ai/src/lib.rs)。mod-db 在采样之前还要再加一道拦截（§3.5）。
- **`atelier-vault`**：
  - `SecretScope::Db` 映射到 `PermissionScope::VaultDb`。
  - `SecretValue`（`Zeroize + ZeroizeOnDrop`，Debug 输出 `***REDACTED***`），`expose(&self) -> &str`。
  - `VaultManager::get_secret_for_module(&mut self, secret_id, granted: &[PermissionScope]) -> Result<SecretValue, VaultError>` [lib.rs:385-410](file:///Users/only/develop/code/rust/atelier/crates/atelier-vault/src/lib.rs)。
  - 方法需要 `&mut self`，所以 mod-db 用 `Arc<std::sync::Mutex<VaultManager>>` 包一层。
- **`atelier-modman`**：
  - `ModuleManager::get_installed(&self, id) -> Option<&InstalledModuleRecord>`（含 `binary_path`）。
  - `install_module(&mut self, &RegistryModule, target_override, on_progress) -> Result<InstalledModuleRecord>`。
  - 预览目录里已有 `drv-*` 条目（`ModuleKind::DbDriver`，`requires: ["mod-db"]`，二进制名 `{id}` 或 `{id}.exe`）。
  - 结论：**mod-db 不依赖 modman**（PLAN 的依赖白名单里没有它，而且它会带入 reqwest、ed25519 和 tar）。改为由 mod-db 定义 `DriverInstaller` trait，Track D 用 modman 实现。

### 1.5 现有 Sidecar 入口写法（照抄）

`main.rs` 的流程：读 `ATELIER_IPC_ENDPOINT/TOKEN`，非 Windows 下开一个监听 stdin EOF 的任务（收到 EOF 就 `exit(0)`），然后 `LocalIpcClient::connect`、`into_split`，最后调用 `run_*_sidecar(reader, writer, token)`。

`lib.rs` 中 sidecar 的流程：校验 Handshake 的 token，发 `Register{manifest}`，再发 `UpsertSearchCatalog`，然后进入循环：`Heartbeat` 回复 `HeartbeatAck(control_high_priority)`，`Shutdown` 则 break [lib.rs:65-147](file:///Users/only/develop/code/rust/atelier/crates/mod-ssh/src/lib.rs)。

本地 MCP 的风格参照 `mod_knowledge::mcp::handle_mcp_jsonrpc(&mut KnowledgeIndex, &Value) -> Value`，错误码 `-32003` 表示 ai_exclude，`-32004` 表示 not found [mcp.rs](file:///Users/only/develop/code/rust/atelier/crates/mod-knowledge/src/mcp.rs)。Host 定位同目录二进制的写法参照 `locate_mod_demo_binary`：先找 exe 同目录，再找上一级目录（兼容 `target/debug/deps`） [engine.rs:310-332](file:///Users/only/develop/code/rust/atelier/crates/atelier-host-core/src/engine.rs)。

---

## 2. 驱动契约（骨架阶段冻结，四路共同遵守）

```mermaid
flowchart LR
  UI["atelier-desktop (Track D, 库模式)\n或 Host (Sidecar 模式)"] --> WB["mod_db::DbWorkbench\n(safety 护栏 + 审计 + 缓存)"]
  WB --> HUB["mod_db::DriverHub"]
  HUB -->|SecretSource| V["atelier-vault (VaultDb)"]
  HUB -->|DriverInstaller 回调| MM["atelier-modman (Track D 实现)"]
  HUB -->|"spawn + SidecarProcessGuard\nstdin/stdout: write/read_driver_msg"| D1["drv-sqlite"]
  HUB --> D2["drv-postgres / drv-mysql / drv-clickhouse"]
  HUB --> D3["drv-redis / drv-mongodb"]
  WB --> AI["ai_sql -> atelier-ai (ai_exclude 双重拦截)"]
  WB --> MCP["devkit::mcp (127.0.0.1 + Bearer, 强制只读)"]
```

### 2.1 二进制命名与定位
- `driver_id`、crate 包名和二进制名三者一致：`drv-sqlite`、`drv-postgres`、`drv-mysql`、`drv-clickhouse`、`drv-redis`、`drv-mongodb`。文件名为 `format!("{driver_id}{}", std::env::consts::EXE_SUFFIX)`。
- `DriverHub::locate` 的查找顺序：
  1. `DriverHubConfig.overrides[driver_id]`（测试或开发用的精确路径）；
  2. 环境变量 `ATELIER_DRIVER_DIR`，用 `std::env::split_paths` 拆分多个目录；
  3. `DriverHubConfig.search_dirs`；
  4. `current_exe()` 同目录及其上一级（与 `locate_mod_demo_binary` 一致，`cargo build --workspace` 后开发态直接可用）；
  5. `DriverInstaller::installed_path(driver_id)`（Track D 用 `ModuleManager::get_installed(id).binary_path` 实现）。
- 全部找不到时返回 `HubError::DriverMissing{driver_id}`。调用方再调用 `ensure_installed()`，它会触发 `DriverInstaller::install()`，即热下载。

### 2.2 启动与传输
- 子进程配置：`Command::new(path).stdin(piped).stdout(piped).stderr(piped)`，环境变量 `ATELIER_DRIVER_PROTO=1`、`ATELIER_DRIVER_LOG=<level，默认 warn>`。Windows 下额外设置 `creation_flags(CREATE_NO_WINDOW = 0x0800_0000)`，避免 GUI 主壳拉起控制台驱动时弹出黑框。
- spawn 之后先 `take()` 出 stdin 和 stdout，再执行 `SidecarProcessGuard::attach(child)`，然后用 `tokio::process::ChildStdin::from_std` 和 `ChildStdout::from_std` 转换（这两个调用必须在 tokio runtime 内）。
- **stdout 只走协议帧。** 驱动日志一律通过 `tracing` 写到 stderr。Hub 用后台任务逐行读 stderr，存入每个驱动 200 行的环形缓冲，供 `running()` 诊断查看。
- **握手**：Hub 的第一帧必须是 `Capabilities`，驱动须在 5 秒内回复 `Capabilities(caps)`，并且 `caps.driver_id` 必须等于期望值，否则杀掉进程并返回 `HubError::Handshake`。驱动启动阶段不得建立任何数据库连接。
- **生命周期**：
  - stdin EOF 时驱动在 200ms 内以 0 退出，作为 macOS 的父进程死亡信号。
  - 收到 `Shutdown` 时先回复 `Ok{message:"bye"}` 再退出。
  - 空闲超过 10 分钟（可配置）由 Hub 主动 `Shutdown` 并回收。
- **严格串行**：一个驱动进程同一时刻只处理一个请求，每个请求恰好对应一个响应（proto 里没有 request id）。
- **取消与超时**：proto 没有 Cancel。`DriverHub::cancel(driver_id)` 或请求超时（默认 60 秒）时直接 drop guard，即杀掉进程，在途请求返回 `HubError::Cancelled` 或 `Timeout`，下一次请求自动重新拉起进程。

### 2.3 错误码（`DbDriverResponse::Error.code`）

| code | 含义 |
|---|---|
| `unsupported` | 驱动不支持该 op |
| `invalid_request` | 参数缺失、多语句等 |
| `connection_failed` / `auth_failed` | 连接失败 / 认证失败 |
| `query_failed` | 执行失败（message 为引擎原始错误，须先脱敏） |
| `read_only_violation` | `read_only=true` 时出现写操作 |
| `blocked_by_policy` | 驱动级硬拦截：KEYS、FLUSHALL、`$out`、dropDatabase 等 |
| `conflict` | Staged Edit 乐观锁冲突，整批回滚 |
| `not_found` | 表或集合不存在 |
| `frame_too_large` | 单行超过帧上限 |
| `internal` | 其他内部错误 |

`message` 必须先经过 `drv_common::redact()`：去掉 URL 里的 userinfo，并把 `password=…`、`pwd=…`、`IDENTIFIED BY '…'`、`PASSWORD '…'` 替换为 `***`。mod-db 侧在 `driver_hub::codes` 里放一份同名常量，e2e 测试校验两边一致。

### 2.4 各请求的语义约定

- **命名空间**
  - `TableSchema.database` 表示表所在的命名空间：SQLite 是 attach 名（`main`），PG 是 schema（`public`），MySQL、ClickHouse 是 database，Mongo 是 db。
  - `Schemas.databases` 是可浏览的命名空间列表。
  - `DescribeTable.table` 和 `StagedRowEdit.table` 取值为 `name` 或 `ns.name`，按第一个 `.` 切分。
- **`ListSchemas`**：表总数不超过 300 时返回完整的列、索引和 FK；超过时只返回名称、`engine`、`row_estimate`、`comment`，mod-db 再按需调用 `DescribeTable` 懒加载。
- **`TableSchema.engine` 的取值约定**
  - SQLite：`table`、`view`、`virtual`
  - PG：`table`、`view`、`matview`、`partitioned`
  - MySQL：`InnoDB` 等存储引擎名
  - ClickHouse：`engine_full`，如 `MergeTree PARTITION BY … ORDER BY …`
  - Mongo：`collection`、`view`、`timeseries`
- **`ColumnDef.data_type`** 填引擎原生的类型串，如 `character varying(255)`、`int unsigned`、`Nullable(String)`。复合 PK 按列序号排序。`indexes` 不包含 PK 自身的隐式索引。**复合 FK 拆成多条同名 `ForeignKeyDef`，按列顺序排列**，mod-db 按 `name` 分组还原。
- **`ExecuteQuery`**
  - 一次只接收**一条**语句，多语句返回 `invalid_request`。拆分由 mod-db 负责。
  - `limit == 0` 时按 500 处理，上限截到 10,000。驱动取 `limit+1` 行来判断 `has_more`。
  - 序列化后的估算大小超过 16 MiB 时提前截断并置 `has_more=true`。下一页的 offset 必须按 `offset + rows.len()` 计算，**不能**按 `offset + limit`。
  - 非结果集语句：`columns` 为空，`affected_rows` 填受影响行数。
  - `executed_sql` 填改写分页后实际发出的 SQL，其中不得含任何凭据。
- **分页改写规则（`drv_common::paging::plan_page`）**：
  - 顶层是 SELECT、WITH…SELECT、VALUES 或 TABLE，且顶层没有 LIMIT/OFFSET/FETCH/FOR/INTO/FORMAT 时，在末尾追加 ` LIMIT {l+1} OFFSET {o}`。
  - 顶层已有 LIMIT 时：PG、SQLite、ClickHouse 包成子查询 `SELECT * FROM (<sql>) AS _atelier_page LIMIT … OFFSET …`；MySQL 原样执行后流式跳过 offset，因为派生表遇到重复列名会报错。
  - SHOW、EXPLAIN、PRAGMA、DESCRIBE 等语句原样执行，流式跳过 offset 后取 `limit+1` 行。
  - SQLite 始终用 statement stepping，不改写 SQL。
- **`read_only=true` 必须在引擎层强制执行**（与 mod-db 静态护栏形成双保险）：

| 驱动 | 引擎级只读手段 |
|---|---|
| sqlite | 执行前检查 `Statement::readonly()`，另外拒绝 ATTACH、DETACH、`VACUUM INTO`，并在调用期间设置 `PRAGMA query_only=ON` |
| postgres | `build_transaction().read_only(true)`，执行完 ROLLBACK |
| mysql | 首关键字白名单（SELECT/WITH/SHOW/DESC/DESCRIBE/EXPLAIN 但不含 ANALYZE/TABLE/VALUES），再加 `START TRANSACTION READ ONLY` 后 ROLLBACK，因为 DDL 会隐式提交 |
| clickhouse | URL 设置 `readonly=2`，不能用 1 |
| redis | 只读命令白名单（§3.9） |
| mongodb | `run_command` 白名单（§3.10） |

- **`ApplyStagedEdits`**
  - 执行时一律参数绑定，并带乐观锁条件：`… WHERE pk = ? AND col IS NOT DISTINCT FROM ?`，即旧值必须一致。任一条匹配 0 行就整批回滚并返回 `conflict`。
  - `dry_run=true` 时只返回用于展示的语句（字面量渲染），`applied=false`。
  - `config.read_only == true` 时驱动直接返回 `read_only_violation`。
- **`params` 中的保留键**：
  - 以 `atelier.` 开头的键是 mod-db 私有字段，Hub 发送前会剥离。
  - `<key>_secret_id` 由 Hub 解析成 `<key>` 之后剥离（§2.6）。

### 2.5 `DbValue` 规范格式（所有驱动统一）

| 变体 | 规范 |
|---|---|
| `Date` | `YYYY-MM-DD` |
| `Time` | `HH:MM:SS[.ffffff]` |
| `Timestamp` | `YYYY-MM-DDTHH:MM:SS[.ffffff]`；有时区时追加 `Z` 或 `±HH:MM`，无时区不加 |
| `Decimal` | 不用科学计数法，保留原有小数位数（`10.50` 不能变成 `10.5`）；超过 64 位的整数（CH 的 Int128/256、UInt128/256）也用 Decimal |
| `Uuid` | 小写，带连字符 |
| `Json` | 紧凑文本 |
| `Bytes` | 原始字节 |
| `BsonObjectId` | 24 位 hex |
| `UInt64` | 只用于无符号 64 位整数 |

各引擎的具体映射见 §3.7 到 §3.10。

### 2.6 凭据流（库模式）
- `db_connections.json` 里**永不存明文**。凭据字段由 `caps.connection_fields` 中 `secret: true` 的项决定，存成 `"<key>_secret_id": "<vault id>"`。`ConnectionStore::upsert` 遇到明文凭据键时直接拒绝，凭据键包括 caps 中声明的 secret 键，以及兜底名单 `password/pwd/secret/token/private_key`。
- Hub 每次请求的流程：
  1. 克隆 config 得到 `MaterializedConfig`；
  2. 通过 `SecretSource::fetch_db_secret(id)` 取到 `SecretValue`；
  3. 写入 `params[key]`；
  4. 组成请求，调用 `write_driver_msg`；
  5. `MaterializedConfig` 在 Drop 时对所有 param 值执行 `zeroize()`，其 Debug 输出全部打码。
- 驱动侧一收到请求就用 `drv_common::params::take_secret(&mut params, "password") -> Option<Zeroizing<String>>` 把凭据移出 map，建连后丢弃。连接缓存键是 `config.id` 加全部 params 的内存哈希，哈希值不记日志。
- **任何代码不得对 `ConnectionConfig`、`DbDriverRequest` 或 `params` 使用 `{:?}` 记日志。** 需要排查时用 `mod_db::secrets::redacted(&ConnectionConfig)`。
- Sidecar 模式使用 `NoSecrets`，遇到需要凭据的连接返回 `HubError::Secret("secret channel unavailable in sidecar mode")`（§8 D5）。
- SSH 隧道：`config.ssh_tunnel_host_id` 非空时调用 `TunnelProvider::open(host_id, host, port)`，用返回的 `127.0.0.1:<port>` 改写 `params.host/port`。没有配置 provider 时返回 `HubError::Tunnel`。Track D 用 `mod_ssh::TunnelBroker` 实现它。

---

## 3. 各 crate 设计

### 3.1 `crates/drivers/drv-common`（建议新增，骨架阶段写完并冻结）

```rust
pub trait DbDriver {
    fn capabilities(&self) -> DriverCapabilities;
    fn handle(&mut self, req: DbDriverRequest) -> impl Future<Output = DbDriverResponse>;
    fn shutdown(&mut self) -> impl Future<Output = ()> { async {} }
}
pub async fn serve<R: AsyncRead + Unpin, W: AsyncWrite + Unpin, D: DbDriver>(r: R, w: W, d: D) -> anyhow::Result<()>;
pub async fn serve_stdio<D: DbDriver>(d: D) -> anyhow::Result<()>;
/// 处理 --capabilities(打印 JSON 后退出, 供 Track E 打包) / --version；初始化 stderr tracing；current_thread runtime
pub fn run_main<D: DbDriver>(make: impl FnOnce() -> D) -> std::process::ExitCode;
pub fn op_name(req: &DbDriverRequest) -> &'static str;
pub fn err(code: &str, msg: impl std::fmt::Display) -> DbDriverResponse;   // 内部自动 redact
pub fn unsupported(driver_id: &str, req: &DbDriverRequest) -> DbDriverResponse;
pub fn ok(message: impl Into<String>, started: std::time::Instant) -> DbDriverResponse;
pub mod codes { pub const UNSUPPORTED: &str = "unsupported"; /* …§2.3 全部 */ }
pub mod params {
    pub fn required<'a>(p: &'a BTreeMap<String, String>, key: &str) -> Result<&'a str, DbDriverResponse>;
    pub fn optional<'a>(p: &'a BTreeMap<String, String>, key: &str) -> Option<&'a str>;
    pub fn parse_or<T: FromStr>(p: &BTreeMap<String, String>, key: &str, default: T) -> Result<T, DbDriverResponse>;
    pub fn flag(p: &BTreeMap<String, String>, key: &str) -> bool; // "1"/"true"/"yes"
    pub fn take_secret(p: &mut BTreeMap<String, String>, key: &str) -> Option<zeroize::Zeroizing<String>>;
    pub fn cache_key(cfg: &ConnectionConfig) -> u64;
}
pub mod sqltext {  // 轻量词法：引号/反引号/$tag$/注释(--, #, /* */, MySQL /*! */)/反斜杠转义(按 Flavor)
    pub enum Flavor { Postgres, MySql, Sqlite, ClickHouse }
    pub fn first_keyword(sql: &str, f: Flavor) -> Option<String>;          // 跳过注释与 '('，大写
    pub fn is_multi_statement(sql: &str, f: Flavor) -> bool;
    pub fn has_top_level_keyword(sql: &str, kw: &str, f: Flavor) -> bool;
    pub fn strip_trailing_semicolon(sql: &str) -> &str;
}
pub mod paging {
    pub const DEFAULT_LIMIT: usize = 500; pub const MAX_LIMIT: usize = 10_000; pub const PAGE_BYTE_BUDGET: usize = 16 << 20;
    pub fn effective_limit(limit: usize) -> usize;
    pub enum PagePlan { Rewritten(String), StreamSkip }
    pub fn plan_page(sql: &str, limit: usize, offset: usize, f: Flavor) -> PagePlan;
    pub fn approx_value_size(v: &DbValue) -> usize;
}
pub mod redact { pub fn redact(msg: &str) -> String; }
pub mod values { pub fn fmt_date(..); pub fn fmt_time(..); pub fn fmt_timestamp(naive_or_tz) -> String; } // chrono
```

`serve` 循环：读到 `None`（EOF）就调用 `shutdown` 后返回；`Capabilities` 直接回 caps；`Shutdown` 回 `Ok` 后返回；其他请求交给 `handle`。循环内**不记录任何请求内容**。

### 3.2 `crates/mod-db` 文件结构

```
crates/mod-db/
  Cargo.toml
  src/main.rs                 # 照抄 mod-ssh/main.rs 结构 -> mod_db::run_db_sidecar
  src/lib.rs                  # pub mod + 关键 re-export
  src/error.rs                # DbError (thiserror)
  src/dialect.rs              # Dialect、quote_ident、literal
  src/connections.rs          # DbConnectionEntry、ConnectionStore、env_level
  src/secrets.rs              # SecretSource、VaultSecretSource、NoSecrets、MaterializedConfig、redacted
  src/driver_hub.rs           # DriverHub、DriverHubConfig、DriverInstaller、TunnelProvider、DriverSpawner、HubError、codes
  src/workbench.rs            # DbWorkbench：护栏、审计、缓存的统一门面（Track D 主要调用它）
  src/safety/{mod,splitter,guard,audit,inspector,masking}.rs
  src/schema_diff/{mod,types,ddl,structure,data_diff,transfer}.rs
  src/ai_sql.rs
  src/devkit/{mod,codegen,faker,export,er,mcp}.rs
  src/kv_browser.rs           # Redis 前缀树与 BigKeys 结果解析
  src/doc_tools.rs            # Mongo find 信封与 pipeline 分步预览
  src/sidecar.rs              # db_manifest()、run_db_sidecar()
  tests/redline.rs            # 依赖红线测试（读取自身 Cargo.toml）
```

> PLAN 中的 `safety.rs`、`schema_diff.rs`、`devkit.rs` 改成同名目录模块，公开路径 `mod_db::safety::*` 等保持不变，只是避免单文件过大。

**依赖清单（全部是 workspace 已有依赖，第三方只新增 `csv`；`csv` 已在 `[workspace.dependencies]` 中，但还没有任何 crate 用过）**：`atelier-db-proto, atelier-ipc, atelier-protocol, atelier-ai, atelier-vault, anyhow, thiserror, serde, serde_json, tokio, futures-util, tracing, tracing-subscriber, chrono, uuid, zeroize, csv, regex`。

**逐条说明为什么不引入任何重型驱动：**
1. 所有引擎访问都只经过 `DriverHub` 的 stdio 协议，mod-db 源码里不存在任何驱动类型。
2. SQL 拆分、分类、DDL、Diff、Faker 和导出全部是纯文本或纯数据计算，输入输出只有 `TableSchema` 和 `DbValue`。
3. 审计用 JSONL，不用 SQLite，因此不需要 rusqlite（§8 D4）。
4. 演示库由 drv-sqlite 生成（`demo_seed=true`），mod-db 只写入一条连接配置。
5. e2e 测试放在 drv-sqlite 包里，mod-db 连 dev-dependency 都不需要驱动。
6. `tests/redline.rs` 用 `include_str!("../Cargo.toml")` 断言 `[dependencies]` 和 `[dev-dependencies]` 中没有 `rusqlite|libsqlite3-sys|tokio-postgres|postgres|mysql_async|mysql_common|redis|mongodb|bson|clickhouse|drv-`。骨架和集成阶段再人工执行 `cargo tree -p mod-db -e normal | rg -i "rusqlite|libsqlite3|postgres|mysql|redis|mongodb"`，结果必须为空。

#### 3.2.1 `dialect.rs` / `connections.rs` / `secrets.rs`

```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Dialect { Postgres, MySql, Sqlite, ClickHouse }
impl Dialect {
    pub fn from_driver_id(id: &str) -> Option<Self>;              // drv-postgres/drv-mysql/drv-sqlite/drv-clickhouse
    pub fn quote_ident(self, ident: &str) -> String;              // PG/SQLite "x" 双写 "；MySQL/CH `x` 双写 `
    pub fn qualify(self, ns: Option<&str>, name: &str) -> String;
    pub fn string_literal(self, s: &str) -> String;               // MySQL/CH 额外转义 '\' ；PG 用 E'' 仅当含 '\'? 否：PG standard_conforming_strings=on 只双写 '
    pub fn literal(self, v: &DbValue) -> String;                  // Bytes: PG '\x..'::bytea, MySQL/SQLite X'..', CH unhex('..')；
                                                                  // Bool: SQLite 1/0；Array: PG ARRAY[..], CH [..], 其余转 JSON 文本；Float NaN/Inf 按方言
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AiSampleMode { #[default] MaskedSamples, DdlOnly }
#[derive(Clone, Serialize, Deserialize)]
pub struct DbConnectionEntry {
    #[serde(flatten)] pub config: ConnectionConfig,
    #[serde(default)] pub group: Option<String>,
    #[serde(default)] pub tags: Vec<String>,
    #[serde(default)] pub ai_samples: AiSampleMode,
}
pub struct ConnectionStore { /* path, entries: BTreeMap<String, DbConnectionEntry> */ }
impl ConnectionStore {
    pub fn load_or_starter(path: &Path, data_dir: &Path) -> Result<Self, DbError>;   // <data_dir>/db/connections.json
    pub fn starter(data_dir: &Path) -> Self;   // id=db_demo_sqlite, driver=drv-sqlite, env=dev,
                                               // params{path=<data_dir>/db/demo/atelier_demo.sqlite, create_if_missing=true, demo_seed=true}
    pub fn list(&self) -> impl Iterator<Item = &DbConnectionEntry>;
    pub fn get(&self, id: &str) -> Option<&DbConnectionEntry>;
    pub fn upsert(&mut self, e: DbConnectionEntry, secret_keys: &[String]) -> Result<(), DbError>; // 拒绝明文凭据
    pub fn remove(&mut self, id: &str) -> bool;
    pub fn save(&self) -> Result<(), DbError>;                     // tmp + rename 原子写
    pub fn catalog_entries(&self) -> Vec<CatalogSearchEntry>;      // kind=Database, route=db/connect/{id}
}
pub fn env_level(env: &str) -> EnvironmentLevel;  // prod|production|prd -> Prod；staging|uat|pre|preprod -> Staging；其余 Dev

pub trait SecretSource: Send + Sync { fn fetch_db_secret(&self, secret_id: &str) -> Result<SecretValue, DbError>; }
pub struct VaultSecretSource { /* vault: Arc<Mutex<VaultManager>> */ }
impl VaultSecretSource { pub fn new(vault: Arc<std::sync::Mutex<VaultManager>>) -> Self; } // 内部固定 granted=[PermissionScope::VaultDb]
pub struct NoSecrets;
pub const SECRET_REF_SUFFIX: &str = "_secret_id";
pub fn redacted(cfg: &ConnectionConfig) -> serde_json::Value;     // params 值全部替换为 *** 后返回（可用于日志/UI）
pub(crate) struct MaterializedConfig(ConnectionConfig);           // Drop 时 zeroize；Debug 打码
```

#### 3.2.2 `driver_hub.rs`

```rust
pub struct DriverHubConfig {
    pub overrides: BTreeMap<String, PathBuf>,
    pub search_dirs: Vec<PathBuf>,
    pub include_exe_dir: bool,                 // 默认 true
    pub handshake_timeout: Duration,           // 5s
    pub default_request_timeout: Duration,     // 60s
    pub idle_shutdown_after: Option<Duration>, // Some(10min)
    pub stderr_tail_lines: usize,              // 200
}
pub trait DriverInstaller: Send + Sync {
    fn installed_path(&self, driver_id: &str) -> Option<PathBuf>;
    fn install(&self, driver_id: &str) -> BoxFuture<'static, anyhow::Result<PathBuf>>;
}
pub trait TunnelProvider: Send + Sync {
    fn open(&self, ssh_host_id: &str, host: &str, port: u16) -> BoxFuture<'static, anyhow::Result<(String, u16)>>;
}
/// 测试/开发注入点：默认 ProcessSpawner；单测用 InMemorySpawner(duplex + 假驱动)
pub trait DriverSpawner: Send + Sync { fn spawn(&self, driver_id: &str, path: &Path) -> std::io::Result<SpawnedDriver>; }
pub struct SpawnedDriver {
    pub reader: Box<dyn AsyncRead + Send + Unpin>, pub writer: Box<dyn AsyncWrite + Send + Unpin>,
    pub stderr: Option<Box<dyn AsyncRead + Send + Unpin>>, pub guard: Option<SidecarProcessGuard>,
}
#[derive(Debug, thiserror::Error)]
pub enum HubError {
    DriverMissing { driver_id: String }, Spawn { driver_id: String, source: std::io::Error },
    Handshake { driver_id: String, reason: String }, Timeout { driver_id: String, after: Duration },
    Cancelled { driver_id: String }, DriverExited { driver_id: String, stderr_tail: String },
    Unsupported { driver_id: String, op: &'static str }, Driver { code: String, message: String },
    Protocol(String), Secret(String), Tunnel(String),
}
pub struct Page { pub limit: usize, pub offset: usize }
pub struct RequestOptions { pub timeout: Option<Duration> }
pub struct SchemaSnapshot { pub databases: Vec<String>, pub tables: Vec<TableSchema> }
pub struct DriverProcessInfo { pub driver_id: String, pub pid: Option<u32>, pub path: PathBuf, pub started_at: chrono::DateTime<chrono::Utc>, pub requests: u64, pub stderr_tail: Vec<String> }

pub struct DriverHub { /* cfg, spawner, secrets, installer, tunnels, slots: Mutex<HashMap<String, Arc<DriverSlot>>> */ }
impl DriverHub {
    pub fn new(cfg: DriverHubConfig, secrets: Arc<dyn SecretSource>) -> Self;
    pub fn with_installer(self, i: Arc<dyn DriverInstaller>) -> Self;
    pub fn with_tunnels(self, t: Arc<dyn TunnelProvider>) -> Self;
    pub fn with_spawner(self, s: Arc<dyn DriverSpawner>) -> Self;
    pub fn locate(&self, driver_id: &str) -> Result<PathBuf, HubError>;
    pub async fn ensure_installed(&self, driver_id: &str) -> Result<PathBuf, HubError>;
    pub async fn capabilities(&self, driver_id: &str) -> Result<DriverCapabilities, HubError>; // 握手后缓存
    pub async fn request(&self, req: DbDriverRequest, opts: RequestOptions) -> Result<DbDriverResponse, HubError>; // 原始通道：解析凭据/隧道/能力预检
    pub async fn test_connection(&self, c: &ConnectionConfig) -> Result<(String, u64), HubError>;
    pub async fn list_schemas(&self, c: &ConnectionConfig) -> Result<SchemaSnapshot, HubError>;
    pub async fn describe_table(&self, c: &ConnectionConfig, table: &str) -> Result<TableSchema, HubError>;
    pub async fn execute(&self, c: &ConnectionConfig, sql: &str, page: Page, read_only: bool, o: RequestOptions) -> Result<QueryResultPage, HubError>;
    pub async fn apply_staged(&self, c: &ConnectionConfig, edits: Vec<StagedRowEdit>, dry_run: bool) -> Result<(Vec<String>, bool, u64), HubError>;
    pub async fn sessions(&self, c: &ConnectionConfig) -> Result<Vec<SessionProcessInfo>, HubError>;
    pub async fn kill_session(&self, c: &ConnectionConfig, id: &str) -> Result<String, HubError>;
    pub async fn scan_keys(&self, c: &ConnectionConfig, pattern: &str, cursor: u64, count: usize) -> Result<(u64, Vec<String>), HubError>;
    pub async fn key_detail(&self, c: &ConnectionConfig, key: &str) -> Result<KvEntryDetail, HubError>;
    pub async fn find_documents(&self, c: &ConnectionConfig, coll: &str, filter_json: &str, limit: usize) -> Result<QueryResultPage, HubError>;
    pub async fn aggregate(&self, c: &ConnectionConfig, coll: &str, pipeline_json: &str) -> Result<QueryResultPage, HubError>;
    pub async fn cancel(&self, driver_id: &str) -> bool;
    pub async fn running(&self) -> Vec<DriverProcessInfo>;
    pub async fn shutdown_all(&self);
}
pub mod codes { /* 与 §2.3 同名常量 */ }
```

**能力预检**：请求发出前先按能力位拦截，避免把不支持的请求送到驱动。对应关系：
- `InspectSessions` / `KillSession` 需要 `supports_process_monitor`；
- `ScanKeys` / `GetKeyDetail` 需要 `supports_kv_browser`；
- `FindDocuments` / `AggregatePipeline` 需要 `supports_document_view`。

不满足时直接返回 `HubError::Unsupported`。

**进程异常**：读到 EOF 返回 `DriverExited{stderr_tail}`，槽位标记为 dead，下一次请求自动重新 spawn。

#### 3.2.3 `workbench.rs`（统一门面：先过护栏，再执行，最后审计）

```rust
pub struct DbWorkbench { /* hub: Arc<DriverHub>, store: RwLock<ConnectionStore>, audit: AuditLog, guard: SafetyGuard,
                            toggles: RwLock<HashMap<String, SessionToggles>>, schema_cache: RwLock<HashMap<String, SchemaSnapshot>> */ }
pub struct SessionToggles { pub read_only_lock: bool, pub demo_masking: bool }
pub struct RunOptions { pub page: Page, pub confirmed: bool, pub timeout: Option<Duration> }
pub enum StatementOutcome { Rows(QueryResultPage), Affected { rows: u64, elapsed_ms: u64 }, Blocked(Vec<SafetyReason>),
                            NeedsConfirmation(Vec<SafetyReason>), Failed { code: String, message: String }, Skipped }
pub struct StatementRun { pub statement: SqlStatement, pub info: StatementInfo, pub outcome: StatementOutcome }
pub struct ScriptRun { pub verdict: ScriptVerdict, pub runs: Vec<StatementRun> }
impl DbWorkbench {
    pub fn open(data_dir: &Path, hub: Arc<DriverHub>) -> Result<Self, DbError>;
    pub fn hub(&self) -> &Arc<DriverHub>;
    pub fn connections(&self) -> Vec<DbConnectionEntry>;
    pub fn upsert_connection(&self, e: DbConnectionEntry) -> Result<(), DbError>;
    pub fn set_read_only_lock(&self, conn_id: &str, on: bool);
    pub fn set_demo_masking(&self, conn_id: &str, on: bool);
    pub fn policy(&self, conn_id: &str) -> Result<SafetyPolicy, DbError>;
    pub async fn run_script(&self, conn_id: &str, sql: &str, o: RunOptions) -> Result<ScriptRun, DbError>;
    pub async fn fetch_page(&self, conn_id: &str, sql: &str, page: Page) -> Result<QueryResultPage, DbError>; // 只读重查(DataGrid 窗口)
    pub async fn preview_staged(&self, conn_id: &str, edits: Vec<StagedRowEdit>) -> Result<StagedPreview, DbError>;
    pub async fn commit_staged(&self, conn_id: &str, edits: Vec<StagedRowEdit>, confirmed: bool) -> Result<StagedPreview, DbError>;
    pub async fn schema(&self, conn_id: &str, refresh: bool) -> Result<SchemaSnapshot, DbError>;
    pub async fn describe(&self, conn_id: &str, table: &str) -> Result<TableSchema, DbError>;
    pub fn find_in_db(&self, query: &str, limit: usize) -> Vec<ObjectHit>;   // 只在缓存中搜表/列/注释
    pub fn inspect_row(&self, conn_id: &str, cols: &[QueryColumn], row: &[DbValue], table: Option<&TableSchema>) -> Vec<InspectorField>;
    pub async fn apply_sync_plan(&self, conn_id: &str, plan: &SyncPlan, confirmed: bool) -> Result<ScriptRun, DbError>;
    pub async fn transfer(&self, job: TransferJob, confirmed: bool, cancel: Arc<AtomicBool>,
                          progress: impl FnMut(&TransferProgress) + Send) -> Result<TransferReport, DbError>;
    pub async fn ai_sql_context(&self, conn_id: &str, question: &str, targets: &[String], o: &AiSqlOptions) -> Result<AiSqlContext, AiSqlError>;
    pub fn audit(&self) -> &AuditLog;
}
```

`run_script` 的语义：
1. 拆分整个脚本并逐句评估。只要有一条是 Block，整个脚本都不执行，全部计入审计。
2. 有 RequireConfirm 且 `!confirmed` 时返回 NeedsConfirmation，不执行任何语句。
3. 否则按顺序执行，遇到第一个失败就停止，后续语句标记为 Skipped。
4. 每条语句发送时 `read_only = 只读锁 || config.read_only || policy.is_read_only`。

`commit_staged` 会先用 `describe` 校验 `pk_column` 确实是该表的主键。

#### 3.2.4 `safety/`

```rust
// splitter.rs
pub struct SqlStatement { pub text: String, pub start: usize, pub end: usize }
pub fn split_sql(sql: &str, d: Dialect) -> Vec<SqlStatement>;
// 处理：'..'(双写转义)/"..."/`..`/MySQL·CH 反斜杠/--、#(MySQL)、/* */(PG 可嵌套)/PG $tag$…$tag$/
//       MySQL DELIMITER 指令/SQLite·MySQL CREATE TRIGGER…BEGIN…END/PG BEGIN ATOMIC；丢弃空语句
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum StatementKind { Select, Insert, Update, Delete, Merge, Create, Alter, Drop, Truncate, Rename, Grant,
                         Transaction, Explain { analyze: bool }, Show, Pragma, Set, Use, Call, Other }
pub struct StatementInfo { pub kind: StatementKind, pub effective: StatementKind /* WITH…DELETE / EXPLAIN ANALYZE 取内层 */,
                           pub is_write: bool, pub has_where: bool, pub trivial_where: bool /* 1=1, true, 'a'='a' */, pub targets: Vec<String> }
pub fn classify(stmt: &str, d: Dialect) -> StatementInfo;   // SELECT…INTO / FOR UPDATE 视为写
// guard.rs
pub struct SafetyPolicy { pub env: EnvironmentLevel, pub read_only: bool, pub block_unbounded_dml: bool, pub block_destructive: bool }
impl SafetyPolicy { pub fn for_connection(c: &ConnectionConfig, lock: bool) -> Self; }
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SafetyReason { ReadOnlyLocked, UnboundedUpdate, UnboundedDelete, DropObject, Truncate, ProdWrite, ProdDdl,
                        RedisDangerous(String), RedisKeysForbidden, MongoDropDatabase, MongoUnboundedWrite, MongoWriteStage, MultiStatementInMcp }
pub enum SafetyVerdict { Allow, RequireConfirm(Vec<SafetyReason>), Block(Vec<SafetyReason>) }
pub struct ScriptVerdict { pub statements: Vec<(SqlStatement, StatementInfo, SafetyVerdict)>, pub overall: SafetyVerdict }
#[derive(Default)] pub struct SafetyGuard;
impl SafetyGuard {
    pub fn evaluate_sql(&self, p: &SafetyPolicy, d: Dialect, script: &str) -> ScriptVerdict;
    pub fn evaluate_redis(&self, p: &SafetyPolicy, command_line: &str) -> SafetyVerdict;
    pub fn evaluate_mongo_command(&self, p: &SafetyPolicy, command_json: &str) -> SafetyVerdict;
    pub fn evaluate_mongo_pipeline(&self, pipeline_json: &str) -> SafetyVerdict;   // $out/$merge 一律 Block
}
```

**规则矩阵**（Prod 一栏括号内为 Dev/Staging 的处理）：

| 情形 | Prod（Dev/Staging） |
|---|---|
| 只读锁或 `config.read_only` 下出现任何写 | Block（任意环境都 Block） |
| UPDATE/DELETE 没有 WHERE，或 WHERE 是恒真式 | Block（RequireConfirm） |
| DROP、TRUNCATE、Redis 的 FLUSHALL/FLUSHDB、Mongo 的 dropDatabase | Block（RequireConfirm） |
| Redis 的 `KEYS` | 任意环境 Block（改用 SCAN） |
| 其他 DDL 或写操作 | RequireConfirm（Allow） |

```rust
// audit.rs  —— <data_dir>/db/audit/audit-YYYYMM.jsonl，单文件 >20 MiB 追加序号切分
#[derive(Serialize, Deserialize)]
pub struct AuditEntry { pub id: String, pub ts: String /* RFC3339 UTC */, pub connection_id: String, pub connection_name: String,
                        pub env: String, pub driver_id: String, pub statement: String /* 已 redact 凭据字面量 */,
                        pub read_only: bool, pub verdict: String, pub outcome: AuditOutcome, pub elapsed_ms: u64 }
#[derive(Serialize, Deserialize)] #[serde(tag = "status", rename_all = "snake_case")]
pub enum AuditOutcome { Ok { affected_rows: u64, rows_returned: u64 }, Error { code: String, message: String },
                        Blocked { reasons: Vec<SafetyReason> }, NeedsConfirmation { reasons: Vec<SafetyReason> } }
pub struct AuditLog { /* dir, Mutex<File> */ }
impl AuditLog {
    pub fn open(dir: &Path) -> Result<Self, DbError>;
    pub fn append(&self, e: &AuditEntry) -> Result<(), DbError>;         // 一行一条，写完 flush
    pub fn search(&self, query: &str, connection_id: Option<&str>, limit: usize) -> Result<Vec<AuditEntry>, DbError>; // 新到旧
}
pub fn redact_sql_secrets(sql: &str) -> String;   // PASSWORD '..' / IDENTIFIED BY '..' / AUTH <pwd> (Redis)
// masking.rs
pub fn is_sensitive_column(name: &str) -> bool;   // 归一化(小写去 _-)后包含：password passwd pwd secret token apikey accesskey privatekey
                                                  // credential salt phone mobile telephone idcard idno ssn email mail bankcard cardno address
pub struct MaskingPolicy { pub enabled: bool, pub extra_patterns: Vec<regex::Regex> }
impl MaskingPolicy { pub fn mask_for_display(&self, column: &str, v: &DbValue) -> DbValue; } // 演示模式：138****1234 / a***@x.com / 其余 ***
pub fn mask_sensitive_values(v: &DbValue) -> DbValue;  // 值模式兜底：邮箱/1[3-9]\d{9}/\d{17}[\dXx]/JWT/长 hex·base64 -> ***
// inspector.rs
pub enum DecodedView { UnixTimestamp { unit: TsUnit, utc: String, local: String }, Json { pretty: String },
                       Xml { pretty: String }, Base64Text { text: String }, Uuid }
pub enum TsUnit { Seconds, Millis }
pub struct FkJump { pub ref_table: String, pub ref_column: String, pub value: DbValue }
pub struct InspectorField { pub column: String, pub type_name: String, pub comment: Option<String>,
                            pub display: String, pub decoded: Vec<DecodedView>, pub fk: Option<FkJump>, pub masked: bool }
pub fn detect_unix_timestamp(v: &DbValue) -> Option<(TsUnit, i64)>;  // 10 位：1_000_000_000..=9_999_999_999；13 位毫秒同理；Text 纯数字也识别
pub fn pretty_json(s: &str) -> Option<String>;
pub fn pretty_xml(s: &str) -> Option<String>;      // 手写小型 tokenizer：标签/文本/注释/CDATA/PI，失败返回 None
pub fn inspect_row(cols: &[QueryColumn], row: &[DbValue], table: Option<&TableSchema>, masking: &MaskingPolicy) -> Vec<InspectorField>;
```

#### 3.2.5 `ai_sql.rs`

```rust
pub struct AiSqlOptions { pub max_tables: usize /* clamp 3..=15, 默认 8 */, pub sample_rows: usize /* clamp 3..=5, 默认 3 */, pub include_samples: bool }
pub struct MaskedSample { pub table: String, pub columns: Vec<String>, pub rows: Vec<Vec<String>>, pub masked_columns: Vec<String> }
pub struct AiSqlContext { pub connection_id: String, pub dialect: Dialect, pub ddl: Vec<(String, String)>, pub samples: Vec<MaskedSample>, pub omitted_tables: usize }
#[derive(Debug, thiserror::Error)]
pub enum AiSqlError { ExcludedByPrivacy { connection_id: String }, NoTables, Hub(#[from] HubError), Ai(#[from] atelier_ai::AiError) }
pub fn ensure_ai_allowed(c: &ConnectionConfig) -> Result<(), AiSqlError>;   // 第 1 道：ai_exclude 时直接 Err，不发任何驱动请求
pub fn select_tables<'a>(question: &str, targets: &[String], all: &'a [TableSchema], max: usize) -> Vec<&'a TableSchema>;
       // 顺序：targets -> 1 跳 FK 邻居 -> 问题词命中的表名/列名 -> 补足到 min(3, all)
pub fn mask_sample(table: &str, cols: &[QueryColumn], rows: &[Vec<DbValue>]) -> MaskedSample; // 敏感列名->***；值模式兜底；单元格截断 200 字符；Bytes-> <n bytes>
pub async fn build_context(hub: &DriverHub, c: &ConnectionConfig, mode: AiSampleMode, schema: &[TableSchema],
                           question: &str, targets: &[String], o: &AiSqlOptions) -> Result<AiSqlContext, AiSqlError>;
       // 采样 SQL：SELECT * FROM <t> LIMIT n，read_only=true；DdlOnly 或 include_samples=false 时不采样
pub fn build_chat_request(ctx: &AiSqlContext, question: &str, c: &ConnectionConfig) -> Result<ChatRequest, AiSqlError>;
       // 第 2 道：再次 ensure_ai_allowed；ChatRequest.ai_exclude = c.ai_exclude（第 3 道由 atelier-ai 本地阻断）
pub async fn ask(client: &RemoteAiClient, profile: &AiProviderProfile, key: &SecretValue, req: &ChatRequest) -> Result<AiSqlAnswer, AiSqlError>;
pub struct AiSqlAnswer { pub raw: String, pub sql_blocks: Vec<String> }
pub fn extract_sql_blocks(markdown: &str) -> Vec<String>;   // AI 生成的 SQL 只回填编辑器，执行仍走 run_script 护栏
```

#### 3.2.6 `schema_diff/`

```rust
// types.rs
pub enum LogicalType { Bool, Int16, Int32, Int64, UInt64, Float32, Float64, Decimal { precision: Option<u8>, scale: Option<u8> },
                       Char(Option<u32>), Varchar(Option<u32>), Text, Bytes, Date, Time, Timestamp { tz: bool }, Uuid, Json,
                       Array(Box<LogicalType>), Other(String) }
pub fn parse_type(d: Dialect, native: &str) -> LogicalType;          // 处理 CH Nullable()/LowCardinality()、MySQL unsigned/tinyint(1)
pub fn render_type(d: Dialect, t: &LogicalType, nullable: bool) -> String;
pub fn convert_schema(t: &TableSchema, from: Dialect, to: Dialect) -> TableSchema;
// ddl.rs
pub struct FkGroup { pub name: String, pub table: String, pub columns: Vec<String>, pub ref_table: String, pub ref_columns: Vec<String> }
pub fn group_foreign_keys(t: &TableSchema) -> Vec<FkGroup>;
pub fn create_table_sql(t: &TableSchema, d: Dialect, inline_fks: bool) -> Vec<String>; // CREATE TABLE + CREATE INDEX + PG COMMENT ON；
       // SQLite FK 只能内联；CH 无 FK，ENGINE 取 t.engine 否则 MergeTree ORDER BY (pk…) / tuple()
pub fn drop_table_sql(t: &str, d: Dialect) -> String;
// structure.rs
pub struct DiffOptions { pub case_insensitive: bool, pub allow_drop_tables: bool, pub allow_drop_columns: bool, pub compare_comments: bool, pub only_tables: Option<Vec<String>> }
pub struct ColumnChange { pub before: ColumnDef, pub after: ColumnDef }
pub struct TableAlter { pub table: String, pub source: TableSchema, pub target: TableSchema, pub add_columns: Vec<ColumnDef>,
                        pub drop_columns: Vec<ColumnDef>, pub modify_columns: Vec<ColumnChange>, pub add_indexes: Vec<IndexDef>,
                        pub drop_indexes: Vec<IndexDef>, pub add_fks: Vec<FkGroup>, pub drop_fks: Vec<FkGroup>, pub pk_changed: bool }
pub enum TableDiff { Create(TableSchema), Drop(TableSchema), Alter(TableAlter) }
pub struct SchemaDiff { pub tables: Vec<TableDiff> }
pub fn diff_schemas(source: &[TableSchema], target: &[TableSchema], o: &DiffOptions) -> SchemaDiff; // 目标 -> 与源一致；类型按 LogicalType 归一比较
pub struct TopoOrder { pub order: Vec<String>, pub deferred_fks: Vec<FkGroup> /* 环上的 FK，建表后再 ALTER ADD */ }
pub fn topo_sort_tables(tables: &[TableSchema]) -> TopoOrder;   // Kahn + BTreeMap 稳定序；自引用忽略
pub struct SyncPlan { pub statements: Vec<String>, pub warnings: Vec<String>, pub destructive: bool }
pub fn plan_structure_sync(diff: &SchemaDiff, target: Dialect) -> SyncPlan;
// 顺序：drop 受影响 FK -> drop 表(子先父后) -> create 表(父先子后) -> alter 列 -> create 索引 -> add FK(含 deferred)
// PG: ALTER COLUMN TYPE … USING …::type / SET|DROP NOT NULL / SET DEFAULT；MySQL: MODIFY COLUMN；CH: MODIFY COLUMN；
// SQLite 改列/改 PK：PRAGMA foreign_keys=OFF; CREATE new; INSERT…SELECT; DROP; ALTER RENAME; 重建索引; PRAGMA foreign_keys=ON
// data_diff.rs
pub struct DataDiffOptions { pub key_columns: Vec<String>, pub columns: Option<Vec<String>>, pub page_size: usize /* 1000 */, pub max_in_memory_rows: usize /* 200_000 */ }
pub struct RowDelta { pub key: Vec<DbValue>, pub changes: Vec<(String, DbValue /* target */, DbValue /* source */)> }
pub struct DataDiff { pub table: String, pub columns: Vec<String>, pub key_columns: Vec<String>, pub only_in_source: Vec<Vec<DbValue>>,
                      pub only_in_target: Vec<Vec<DbValue>> /* 仅 key */, pub changed: Vec<RowDelta>, pub identical: u64 }
pub fn cmp_db_values(a: &DbValue, b: &DbValue) -> std::cmp::Ordering;   // 全序：Null < Bool < 数值(Int/UInt/Float/Decimal 数值比较) < 文本类 < Bytes < Array
pub fn values_equivalent(a: &DbValue, b: &DbValue) -> bool;             // 1 vs true(SQLite)、"10.50" vs "10.5"、时间戳格式差异
pub fn diff_rows(cols: &[String], key_idx: &[usize], src: &[Vec<DbValue>], dst: &[Vec<DbValue>]) -> DataDiff; // 纯函数
pub async fn diff_table_data(hub: &DriverHub, src: &ConnectionConfig, src_table: &str, dst: &ConnectionConfig, dst_table: &str, o: &DataDiffOptions) -> Result<DataDiff, DbError>;
// 两侧 ORDER BY key 分页只读拉取；行数 <= max_in_memory_rows 用哈希对比；超过时仅当 key 为单列数值/UUID 才走归并，否则返回错误（异库文本排序规则不一致）
pub fn plan_data_sync(diff: &DataDiff, target: Dialect, table: &str, allow_delete: bool) -> SyncPlan;
// transfer.rs
pub enum TransferMode { Append, TruncateFirst }
pub struct TransferJob { pub source: ConnectionConfig, pub source_table: String, pub source_sql: Option<String>, pub target: ConnectionConfig,
                         pub target_table: String, pub create_target: bool, pub mode: TransferMode, pub order_by: Vec<String>,
                         pub batch_rows: usize /* 500 */, pub max_statement_bytes: usize /* 1 MiB */ }
pub struct TransferProgress { pub rows_read: u64, pub rows_written: u64, pub batches: u64, pub elapsed_ms: u64 }
pub struct TransferReport { pub progress: TransferProgress, pub created_table: bool, pub warnings: Vec<String> }
pub fn render_insert_batches(d: Dialect, table: &str, cols: &[String], rows: &[Vec<DbValue>], max_bytes: usize) -> Vec<String>;
pub async fn run_transfer(hub: &DriverHub, job: &TransferJob, cancel: &AtomicBool, progress: impl FnMut(&TransferProgress) + Send) -> Result<TransferReport, DbError>;
```

`DbWorkbench::transfer` 在调用 `run_transfer` 之前先判定目标库策略：目标只读时 Block；目标是 Prod 时，`TruncateFirst` 直接 Block，其他写入要求 `confirmed`。每次传输写一条汇总审计。

#### 3.2.7 `devkit/`

```rust
// codegen.rs
pub enum CodegenTarget { RustSerde, RustSqlx, GoGorm, JavaJpa, TypeScript, PythonPydantic }
pub struct CodegenOptions { pub type_name: Option<String>, pub singularize: bool /* 默认 true */, pub package: Option<String> }
pub fn generate_entity(t: &TableSchema, d: Dialect, target: CodegenTarget, o: &CodegenOptions) -> String;
pub fn to_pascal_case(s: &str) -> String; pub fn to_camel_case(s: &str) -> String; pub fn to_snake_case(s: &str) -> String; pub fn singularize(s: &str) -> String;
// 可空列：Option<T> / *T / T | null / Optional[T] = None
// Rust 输出 #[derive(Debug, Clone, Serialize, Deserialize)]（sqlx 版再加 sqlx::FromRow 与 #[sqlx(rename)]）；
// Go 输出 gorm:"column:id;primaryKey" json:"id"；Java 输出 jakarta.persistence @Entity/@Table/@Id/@Column；Pydantic 输出 BaseModel
// faker.rs（自写 SplitMix64，可复现）
pub struct FakerSpec<'a> { pub table: &'a TableSchema, pub rows: usize, pub seed: u64, pub locale: FakerLocale, pub fk_pools: BTreeMap<String, Vec<DbValue>>, pub skip_auto_pk: bool }
pub enum FakerLocale { ZhCn, EnUs }
pub fn infer_generator(col: &ColumnDef, d: Dialect) -> FakeKind; // 按列名/类型推断：email/phone/name/username/url/ip/uuid/*_at/status/amount/bool/text…
pub fn generate_rows(spec: &FakerSpec, d: Dialect) -> (Vec<String> /* columns */, Vec<Vec<DbValue>>); // 唯一索引列追加序号保证唯一
// export.rs
pub enum ExportFormat { Csv, Json, Jsonl, SqlInsert { dialect: Dialect, table: String, batch_rows: usize }, Markdown }
pub struct Exporter<W: std::io::Write> { /* … */ }
impl<W: std::io::Write> Exporter<W> {
    pub fn new(format: ExportFormat, columns: &[QueryColumn], out: W, masking: Option<&MaskingPolicy>) -> Result<Self, DbError>;
    pub fn write_rows(&mut self, rows: &[Vec<DbValue>]) -> Result<(), DbError>;   // 流式写出
    pub fn finish(self) -> Result<W, DbError>;
}
// CSV 中 Null 输出为空，Bytes 输出 0x<hex>，显式设置行终止符；JSON 中 Bytes 也输出 "0x.."；Markdown 转义 | 与换行
pub fn copy_as_insert(d: Dialect, table: &str, cols: &[String], rows: &[Vec<DbValue>]) -> String;
pub fn copy_as_in_list(d: Dialect, values: &[DbValue]) -> String;
// er.rs —— GraphSurface 数据契约（日后可上移到 atelier-protocol）
#[derive(Serialize, Deserialize)] pub struct ErGraph { pub nodes: Vec<ErNode>, pub edges: Vec<ErEdge> }
#[derive(Serialize, Deserialize)] pub struct ErNode { pub id: String, pub title: String, pub subtitle: Option<String>, pub fields: Vec<ErField>, pub x: f32, pub y: f32 }
#[derive(Serialize, Deserialize)] pub struct ErField { pub name: String, pub data_type: String, pub primary_key: bool, pub foreign_key: bool, pub nullable: bool }
#[derive(Serialize, Deserialize)] pub struct ErEdge { pub id: String, pub from: String, pub from_fields: Vec<String>, pub to: String, pub to_fields: Vec<String>, pub label: String }
pub fn build_er_graph(tables: &[TableSchema], focus: Option<&str>, depth: usize) -> ErGraph; // 按拓扑层分列布局，坐标确定可复现
// mcp.rs
pub struct McpConfig { pub bind: std::net::SocketAddr /* 必须 127.0.0.1 */, pub token: String, pub max_rows: usize /* 200 */, pub timeout: Duration }
pub struct DbMcpHandler { /* workbench: Arc<DbWorkbench>, cfg */ }
impl DbMcpHandler {
    pub fn new(wb: Arc<DbWorkbench>, cfg: McpConfig) -> Result<Self, DbError>;    // 非 127.0.0.1 直接报错
    pub fn authorize(&self, authorization: Option<&str>) -> bool;                // 校验 "Bearer <token>"，常量时间比较
    pub async fn handle_jsonrpc(&self, req: &serde_json::Value) -> Option<serde_json::Value>; // notification 返回 None
}
pub async fn serve_mcp_http(h: Arc<DbMcpHandler>, shutdown: tokio::sync::watch::Receiver<bool>) -> Result<std::net::SocketAddr, DbError>;
```

MCP 的细节：
- **HTTP 层**：手写最小 HTTP/1.1（tokio `TcpListener`）。只接受 `POST /mcp`，`Content-Length` 不超过 1 MiB；鉴权失败返回 401，notification 返回 202。
- **JSON-RPC 方法**：`initialize`（返回 `protocolVersion`、`serverInfo`、`capabilities.tools`）、`notifications/initialized`、`tools/list`、`tools/call`。
- **结果格式**：`{content:[{type:"text",text}], structuredContent, isError}`。
- **工具**：
  - `list_connections`：只返回 id/name/driver/env，过滤掉 ai_exclude 的连接；
  - `list_tables{connection_id}`；
  - `describe_table{connection_id, table}`；
  - `run_readonly_query{connection_id, sql, limit}`：只接受单条语句，`classify` 必须是 Select/Show/Explain（不含 ANALYZE）；以 `read_only=true` 发送，`limit` 不超过 `max_rows`；结果对敏感列和敏感值做掩码。
- **错误码**：`-32001` 未授权，`-32002` 被只读策略拦截，`-32003` ai_exclude，`-32004` 未找到，`-32602` 参数错误。
- **绝不暴露任何 vault 内容。**

#### 3.2.8 `kv_browser.rs` / `doc_tools.rs` / `sidecar.rs`

```rust
pub struct KeyTree { /* delimiter, root, total */ }
pub struct KeyTreeNodeSummary { pub segment: String, pub full_prefix: String, pub is_leaf: bool, pub key: Option<String>, pub descendant_keys: u64 }
impl KeyTree { pub fn new(delimiter: char) -> Self; pub fn insert_page(&mut self, keys: &[String]); pub fn children(&self, prefix: &str) -> Vec<KeyTreeNodeSummary>; }
pub struct BigKeyEntry { pub key: String, pub key_type: String, pub memory_bytes: u64, pub ttl_secs: i64 }
pub struct BigKeysOptions { pub pattern: String, pub max_keys: usize /* 2000 */, pub top_n: usize /* 20 */ }
pub async fn sample_bigkeys(hub: &DriverHub, c: &ConnectionConfig, o: &BigKeysOptions) -> Result<Vec<BigKeyEntry>, HubError>; // ExecuteQuery "ATELIER.BIGKEYS …"
pub fn parse_slowlog(page: &QueryResultPage) -> Vec<SlowlogEntry>;

pub fn find_envelope(filter: &serde_json::Value, sort: Option<&serde_json::Value>, projection: Option<&serde_json::Value>, skip: Option<u64>) -> String; // {"$atelier":{…}, …filter}
pub fn pipeline_step_previews(pipeline_json: &str, preview_limit: usize) -> Result<Vec<String>, DbError>; // 第 k 步 = 前 k 个 stage + {"$limit":n}
pub fn contains_write_stage(pipeline_json: &str) -> bool;

pub fn db_manifest() -> ModuleManifest; // id "mod-db"，capabilities GRAPH_SURFACE，permissions [VaultDb, RemoteAi]（与 modman 预览目录一致）
pub async fn run_db_sidecar(reader: LocalIpcReader, writer: LocalIpcWriter, expected_token: String) -> anyhow::Result<()>;
```

`run_db_sidecar` 的流程：
1. 校验 Handshake 的 token，取出 `data_dir`，回 `Register`；
2. `DbWorkbench::open(data_dir, DriverHub::new(default, Arc::new(NoSecrets)))`；
3. 发 `UpsertSearchCatalog(store.catalog_entries())`；
4. 进入循环，按消息类型处理：

| 消息 | 处理 |
|---|---|
| `Heartbeat` | 回 `HeartbeatAck` |
| `SearchQuery` | 用连接加 `find_in_db` 结果回复 `SearchResults` |
| `OpenView{route:"db/connect/{id}"}` | 回 `UiPatch::ReplaceRoot`：Panel，加 env Badge（Prod 用 `Tone::Danger`），加表 Tree，再加 `SurfaceSlot{Editor{language:"sql"}}` 和 `SurfaceSlot{DataGrid}` |
| `InvokeAction{OpenInDb{connection_id, sql}}` | **只把 SQL 填入编辑器（`UpdateProps`），绝不自动执行** |
| `SurfaceInput{DataGridFetchWindow}` | 调 `fetch_page`，回 `SurfaceUpdate::DataGridRows`，演示脱敏模式下先做掩码 |
| `Shutdown` | 调 `hub.shutdown_all()` 后 break |

### 3.3 能力矩阵（骨架阶段写死在各驱动的 `capabilities()` 里）

| 字段 | sqlite | postgres | mysql | clickhouse | redis | mongodb |
|---|:-:|:-:|:-:|:-:|:-:|:-:|
| engine_family | Relational | Relational | Relational | Analytical | KeyValue | Document |
| supports_sql | ✓ | ✓ | ✓ | ✓ | ✗ | ✗ |
| supports_table_designer | ✓ | ✓ | ✓ | ✓ | ✗ | ✗ |
| supports_structure_diff | ✓ | ✓ | ✓ | ✓ | ✗ | ✗ |
| supports_transactions | ✓ | ✓ | ✓ | ✗ | ✗ | ✗（依赖副本集，静态视为不支持） |
| supports_streaming_cursor | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ |
| supports_explain | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ |
| supports_foreign_keys | ✓ | ✓ | ✓ | ✗ | ✗ | ✗ |
| supports_process_monitor | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ |
| supports_kv_browser | ✗ | ✗ | ✗ | ✗ | ✓ | ✗ |
| supports_document_view | ✗ | ✗ | ✗ | ✗ | ✗ | ✓ |
| supports_local_files | ✓ | ✗ | ✗ | ✗ | ✗ | ✗ |

**各 op 的支持情况**（不支持的一律返回 `unsupported`）：
- 所有驱动都支持 `Capabilities`、`TestConnection`、`ListSchemas`、`Shutdown`。
- `DescribeTable`：除 redis 外都支持。
- `ExecuteQuery`：全部支持。语义上 SQL 引擎接收 SQL，redis 接收命令行，mongodb 接收 JSON 命令文档。
- `ApplyStagedEdits`：sqlite、postgres、mysql 支持；clickhouse 用 mutation 实现，非原子（§8 D11）。
- `InspectSessions` / `KillSession`：postgres、mysql、clickhouse、redis、mongodb 支持。
- `ScanKeys` / `GetKeyDetail`：只有 redis。
- `FindDocuments` / `AggregatePipeline`：只有 mongodb。

**connection_fields**（★ 表示 `secret: true`）：

| 驱动 | 字段（key=默认值） |
|---|---|
| sqlite | `path`（必填，可为 `:memory:`）、`create_if_missing=false`、`demo_seed=false`、`busy_timeout_ms=5000` |
| postgres | `host=127.0.0.1`、`port=5432`、`user`、`password`★、`dbname=postgres`、`sslmode=disable`、`statement_timeout_ms=0`、`connect_timeout_s=10` |
| mysql | `host`、`port=3306`、`user`、`password`★、`database`、`ssl_mode=disabled`（disabled/preferred/required，走 rustls ring）、`flavor=auto`（auto/mysql/mariadb/tidb） |
| clickhouse | `url=http://127.0.0.1:8123`、`user=default`、`password`★、`database=default`、`max_execution_time_s=60` |
| redis | `host`、`port=6379`、`username`（ACL，可空）、`password`★、`db=0` |
| mongodb | `uri=mongodb://127.0.0.1:27017`（**不得含凭据**，Hub 会校验）、`username`、`password`★、`auth_source=admin`、`database` |

### 3.4 驱动通用结构

每个驱动 crate 的文件布局：

```
crates/drivers/drv-<x>/
  Cargo.toml
  src/main.rs      // fn main() -> ExitCode { drv_common::run_main(drv_<x>::<X>Driver::new) }
  src/lib.rs       // pub const DRIVER_ID；pub fn capabilities()；pub struct <X>Driver（实现 DbDriver，在 handle 里 match 分发到各模块）
  src/connect.rs   // 解析参数、take_secret 取凭据、连接缓存 HashMap<u64, Conn>
  src/value.rs     // 引擎值与 DbValue 互转
  src/introspect.rs
  src/query.rs     // ExecuteQuery：只读、分页、限额
  src/staged.rs    // ApplyStagedEdits（如支持）
  src/sessions.rs  // InspectSessions / KillSession（如支持）
```

分发方式：`handle(req)` 里 `match req { … }`，未实现的分支返回 `drv_common::unsupported(DRIVER_ID, &req)`。runtime 一律用 `current_thread`，降低 RSS。

### 3.5 `drv-sqlite`（rusqlite 0.34，开启 `column_decltype`）
- 文件：通用结构加上 `src/demo.rs`。`connect.rs` 打开连接后执行 `PRAGMA foreign_keys=ON` 和 busy_timeout。
- `value.rs`：Null 转 Null；Integer 转 Int64，decltype 为 BOOL/BOOLEAN 时转 Bool；Real 转 Float64；Text 按 decltype 分别转 Json/Date/Timestamp/Text；Blob 转 Bytes。反向转换生成 `rusqlite::types::Value`，用于绑定参数。
- `introspect.rs`：
  - `PRAGMA database_list` 列出命名空间；`sqlite_schema` 区分 table、view 和 virtual；
  - `pragma_table_xinfo` 取列（`pk>0` 表示主键）；
  - `pragma_index_list` + `pragma_index_info` 取索引，排除 `origin='pk'`；
  - `pragma_foreign_key_list` 取外键，复合 FK 按 id 分组后编号命名 `fk_<table>_<id>`；
  - `row_estimate` 优先用 `sqlite_stat1`，没有统计信息且表不超过 10 万行时用 `COUNT(*)`。
- `query.rs`：rusqlite 遇到多语句时返回 `MultipleStatement` 错误，转成 `invalid_request`；只读按 §2.4；分页用 stepping 跳过 offset、取 `limit+1`；`column_count()==0` 时走 execute 路径，`affected_rows` 取 `changes()`。
- `staged.rs`：在事务中执行 `UPDATE "t" SET "c"=?1 WHERE "pk"=?2 AND "c" IS ?3`，0 行匹配则回滚并返回 `conflict`。
- `demo.rs`（`demo_seed=true` 且库为空时生成）：
  - 表：`categories`、`products`（FK）、`customers`（含 email、phone、password_hash、id_card 这类敏感列，以及 JSON 格式的 profile 列）、`orders`（FK，含 13 位毫秒时间戳列 `created_at_ms` 和 10 位秒时间戳列）、`order_items`（指向 orders 和 products 的复合外键）。
  - 外加一个视图、一个索引、一个触发器。
  - 共约 300 行确定性数据。
- 不支持的 op：InspectSessions、KillSession、ScanKeys、GetKeyDetail、Find、Aggregate。

### 3.6 `drv-postgres`（tokio-postgres 0.7 + postgres-protocol 0.6）
- `connect.rs`：用 `tokio_postgres::Config` 建连，`application_name=atelier`，`NoTls`。`sslmode` 不是 disable 时返回 `connection_failed: TLS not supported in v1`（§8 D6）。`connection` future 用 `tokio::spawn` 托管。
- `value.rs`：自定义一个接受所有类型的 `FromSql` 包装 `RawValue(Option<Vec<u8>>, Type)`，再按 OID 解码：

| PG 类型 | DbValue |
|---|---|
| bool | Bool |
| int2 / int4 / int8 | Int64 |
| float4 / float8 | Float64 |
| numeric | Decimal（手写 base-10000 二进制解码，保留 scale，NaN 记为 Text） |
| text / varchar / bpchar / name / citext | Text |
| bytea | Bytes |
| date / time / timestamp / timestamptz | 用 chrono 解码，按 §2.5 格式化 |
| uuid | Uuid |
| json | Json |
| jsonb | Json（去掉首字节版本号） |
| 数组 | Array（`postgres_protocol::types::array_from_sql` 递归） |
| 其他 | 能按 UTF-8 解码就 Text，否则 Bytes |

  `QueryColumn.type_name` 取 `Type::name()`。
- `introspect.rs`：
  - `databases` 来自 `pg_namespace`，排除 `pg_*` 和 `information_schema`；
  - 列来自 `information_schema.columns`，加 `format_type(atttypid, atttypmod)`；
  - 注释来自 `pg_description`；PK、FK、索引来自 `pg_constraint` 和 `pg_index`；
  - `row_estimate` 用 `pg_class.reltuples`；`engine` 由 `relkind` 映射。
- `query.rs`：用 `client.prepare` 加 `query_raw`。只读时 `build_transaction().read_only(true)`。`statement_timeout` 在会话层 SET。分页按 `paging::plan_page(Flavor::Postgres)`。
- `staged.rs`：所有值先转成 PG 文本表示，Bytes 写成 `\x..`，数组写成 `{..}`。执行 `UPDATE … SET "c" = CAST($1 AS <format_type>) WHERE "pk" = CAST($2 AS …) AND "c" IS NOT DISTINCT FROM CAST($3 AS …)`，在事务中执行，冲突时回滚。
- `sessions.rs`：查询 `pg_stat_activity`，并对每个 pid 取 `pg_blocking_pids(pid)` 填入 `blocked_by`（多个 pid 用逗号拼接）。`KillSession` 调用 `pg_terminate_backend($1::int)`；`session_id` 以 `cancel:` 为前缀时改用 `pg_cancel_backend`。
- EXPLAIN 不需要驱动特殊处理，mod-db 发 `EXPLAIN (FORMAT JSON) …`。

### 3.7 `drv-mysql`（mysql_async 0.37，`default-features=false, features=["default-rustls-ring"]`）
- `connect.rs`：`OptsBuilder` 配置 host/port/user/pass/db_name，`prefer_socket(false)`。`ssl_mode=required/preferred` 时用 `SslOpts` 走 rustls ring。建连后执行 `SELECT VERSION()`，识别 MariaDB / TiDB。
- `value.rs`：

| mysql_async::Value | DbValue |
|---|---|
| NULL | Null |
| Int | Int64 |
| UInt | UInt64 |
| Float / Double | Float64 |
| Date(y,m,d,h,i,s,us) | 按列类型转 Date 或 Timestamp |
| Time | Time（负值和天数换算成小时） |
| Bytes | 按 `column_type` 区分：NEWDECIMAL 转 Decimal，JSON 转 Json，BLOB 且 charset=63 转 Bytes，BIT 转 UInt64，其余转 Text |

- `introspect.rs`：查询 `information_schema.TABLES / COLUMNS / STATISTICS / KEY_COLUMN_USAGE`，兼容 MariaDB/TiDB，不依赖 `performance_schema`。
- `query.rs`：
  - 先用 `drv_common::sqltext::is_multi_statement(Flavor::MySql)` 拒绝多语句（mysql_async 可能开启 `CLIENT_MULTI_STATEMENTS`，这是 §2.4 白名单的前提）。
  - 优先走预处理语句 `exec_iter`；遇到 ER 1295（不支持预处理）回退到文本协议 `query_iter`。
  - 只读按 §2.4 白名单加 `START TRANSACTION READ ONLY`。
- `staged.rs`：在 `start_transaction` 中执行 ``UPDATE `t` SET `c`=? WHERE `pk`=? AND `c` <=> ?``。
- `sessions.rs`：执行 `SHOW FULL PROCESSLIST`。`blocked_by` 尽力获取：优先查 `sys.innodb_lock_waits`，失败再查 `information_schema.INNODB_LOCK_WAITS`，都失败则为 None。`KillSession` 执行 `KILL <id>`，id 必须是纯数字；TiDB 旧版本改用 `KILL TIDB <id>`。

### 3.8 `drv-clickhouse`（复用 workspace reqwest）
- `src/http.rs`：
  - `ChClient{base: Url, user, password: Zeroizing<String>, database}`。
  - 凭据只放在 `X-ClickHouse-User` / `X-ClickHouse-Key` 请求头里，**不放进 URL**。
  - 构建客户端时调用 `.no_proxy()`，因为 RFC-06 要求 DB 默认直连。
  - 每次请求带 `query_id` 请求头（uuid）。URL 参数：`database`、`default_format=JSONCompactEachRowWithNamesAndTypes`（JSONEachRow 家族，自带列名和类型行）、`output_format_json_quote_64bit_integers=1`、`output_format_json_quote_decimals=1`、`max_execution_time`，只读时加 `readonly=2`。
  - 对 `bytes_stream` 逐行解析，取够 `limit+1` 行后丢弃响应，连接关闭后服务端会取消查询。
- `value.rs`：CH 类型串解析器，先剥 `Nullable` 和 `LowCardinality`，再按下表映射：

| CH 类型 | DbValue |
|---|---|
| Int8..64 | Int64 |
| UInt8..32 | Int64 |
| UInt64 | UInt64 |
| (U)Int128 / (U)Int256 | Decimal |
| Float32 / Float64 | Float64 |
| Decimal(P,S) | Decimal |
| String / FixedString | Text |
| Date / Date32 | Date |
| DateTime / DateTime64 | Timestamp |
| UUID | Uuid |
| Bool | Bool |
| Enum | Text |
| Array(T) | Array |
| Map / Tuple / JSON / Object | Json |
| IPv4 / IPv6 | Text |

- `introspect.rs`：
  - `system.databases`；`system.tables` 取 engine_full、total_rows、comment；`system.columns` 取 type、default、comment、is_in_primary_key（`primary_key = is_in_primary_key`）；`system.data_skipping_indices` 取跳数索引，映射为 IndexDef。
  - 分区和压缩比不放进 `TableSchema`，由 mod-db 通过 ExecuteQuery 查询 `system.parts`（在 `dialect` 中提供 `clickhouse_table_stats_sql(db, table)`）。
- `sessions.rs`：查询 `system.processes`；`KillSession` 执行 `KILL QUERY WHERE query_id = '<转义后>' ASYNC`。
- `staged.rs`：生成 `ALTER TABLE … UPDATE c = <literal> WHERE pk = <literal>`，并设置 `mutations_sync=2`。逐条执行，**非原子**，在返回的 message 中注明（§8 D11）。

### 3.9 `drv-redis`（redis 0.29，`tokio-comp`，v1 不支持 TLS）
- `connect.rs`：`redis::Client::open(ConnectionInfo{addr: Tcp, redis: RedisConnectionInfo{db, username, password}})`，再调用 `get_multiplexed_async_connection`。
- `ScanKeys`：只发一轮 `SCAN cursor MATCH pattern COUNT count`，count 截到 10..=1000。**全文件不得出现 `KEYS` 命令调用。**
- `GetKeyDetail`：用 pipeline 一次取 `TYPE`、`PTTL` 和 `MEMORY USAGE key SAMPLES 0`（被禁用时 `memory_bytes` 为 None），再按类型取预览：

| 类型 | 预览命令 |
|---|---|
| string | `GETRANGE 0 1023` |
| hash | `HSCAN 0 COUNT 50` |
| list | `LRANGE 0 49` |
| set | `SSCAN` |
| zset | `ZRANGE 0 49 WITHSCORES` |
| stream | `XRANGE - + COUNT 20` |

  预览总长截到 64 KiB。
- `ExecuteQuery`（命令行）：
  - 用支持引号和转义的 shell 风格分词器解析。
  - **无论 `read_only` 取值，以下命令一律拒绝（`blocked_by_policy`）**：KEYS、FLUSHALL、FLUSHDB、SHUTDOWN、DEBUG、MONITOR、SYNC、PSYNC、REPLICAOF、SLAVEOF、SCRIPT FLUSH、FUNCTION FLUSH、CLUSTER RESET/FAILOVER，以及会阻塞串行进程的 BLPOP、BRPOP、BLMOVE、BZPOP*、XREAD/XREADGROUP BLOCK、SUBSCRIBE、PSUBSCRIBE、WAIT。
  - `read_only=true` 时只允许：GET、MGET、STRLEN、GETRANGE、HGET、HMGET、HGETALL、HLEN、HSCAN、LRANGE、LLEN、LINDEX、SMEMBERS、SCARD、SSCAN、SISMEMBER、ZRANGE、ZCARD、ZSCORE、ZSCAN、XRANGE、XLEN、TYPE、TTL、PTTL、EXISTS、SCAN、DBSIZE、INFO、PING、SLOWLOG GET/LEN、CLIENT LIST、MEMORY USAGE、OBJECT ENCODING、CONFIG GET，以及 `ATELIER.BIGKEYS`。
  - `redis::Value` 到结果集的映射：Nil 转 Null，Int 转 Int64，BulkString 是 UTF-8 时转 Text、否则转 Bytes，Double 转 Float64，Boolean 转 Bool，BigNumber 转 Decimal；Array 展开为 `#/value` 两列的多行，Map 展开为 `field/value`，SLOWLOG 展开为 `id/timestamp/duration_us/command/client`。
- 扩展伪命令 `ATELIER.BIGKEYS <pattern> <max_keys> <top_n>`：循环 SCAN，每批用 pipeline 取 TYPE 和 MEMORY USAGE，批与批之间 `sleep(5ms)`，返回 `key/type/memory_bytes/ttl` 结果集。
- `InspectSessions`：解析 `CLIENT LIST`，映射为 `id/user/addr/db/cmd/age*1000`。`KillSession` 执行 `CLIENT KILL ID <id>`。
- `ListSchemas`：`databases` 由 `INFO keyspace` 得到（`db0..dbN`）；每个 db 对应一个 `TableSchema{name: "db0", row_estimate: keys}`，`columns` 为空。

### 3.10 `drv-mongodb`（mongodb 3，默认 rustls/ring + hickory DNS，使用 `mongodb::bson`，不单独引入 bson）
- `connect.rs`：`ClientOptions::parse(uri)` 后设置 `credential{username, password, source}`，`app_name=atelier`。
- `value.rs`：

| BSON 类型 | DbValue |
|---|---|
| ObjectId | BsonObjectId(hex) |
| DateTime | Timestamp（RFC 3339 毫秒精度，带 `Z`） |
| Decimal128 | Decimal（用 `to_string()` 保留精度） |
| Int32 / Int64 | Int64 |
| Double | Float64 |
| String | Text |
| Boolean | Bool |
| Null | Null |
| Binary | Bytes；subtype 4 转 Uuid |
| Array | Array |
| Document | Json（relaxed EJSON） |
| Timestamp / Regex / JS / MinKey / MaxKey | Json（canonical EJSON） |

  每行末尾追加一列 `$doc`（type_name 为 `ejson`），值是整份文档的 canonical EJSON，供 JSON 树和原始视图无损展示。
- `FindDocuments`：`filter_json` 按扩展 JSON 解析（`Bson::try_from(serde_json::Value)`）。可选的顶层 `$atelier` 键里放 `{sort, projection, skip}`，不会与合法的 Mongo 操作符冲突。列取所有文档顶层键的并集，按首次出现顺序排列，`_id` 放第一列。`limit` 截到 10,000。
- `AggregatePipeline`：只接受 JSON 数组；遇到 `$out` 或 `$merge` 返回 `blocked_by_policy`；没有 `$limit` 时追加 `{"$limit":1001}`，用于判断 `has_more`。
- `ExecuteQuery`：JSON 命令文档交给 `db(params.database).run_command`。
  - `dropDatabase` 一律拒绝。
  - `read_only=true` 时只允许：find、aggregate（不含写 stage）、count、distinct、listCollections、listIndexes、dbStats、collStats、serverStatus、currentOp、explain、buildInfo、ping、hello。
- `introspect.rs`：
  - `list_database_names` 列出数据库，`list_collections` 列出集合，`engine` 取自 type；
  - `row_estimate` 用 `estimated_document_count`；
  - 列用 `$sample` 抽 20 条推断，`_id` 标为 `primary_key`；
  - 索引来自 `list_indexes`；
  - 集合超过 300 个时不做列推断。
- `sessions.rs`：执行 `currentOp`，映射 `opid/client/ns/op/microsecs_running`；`waitingForLock` 为真时 `blocked_by` 置为 `"lock"`。`KillSession` 执行 `killOp{op}`。
- `ApplyStagedEdits`：v1 返回 `unsupported`（§8 D7）。

---

## 4. 根 `Cargo.toml` 追加内容（可直接粘贴）

**`members` 数组末尾（`"crates/poc-gpui",` 之后）追加：**
```toml
    "crates/mod-db",
    "crates/drivers/drv-common",
    "crates/drivers/drv-sqlite",
    "crates/drivers/drv-postgres",
    "crates/drivers/drv-mysql",
    "crates/drivers/drv-clickhouse",
    "crates/drivers/drv-redis",
    "crates/drivers/drv-mongodb",
```

**`[workspace.dependencies]` 末尾（`mod-ssh = …` 之后）追加：**
```toml

# Track A: heavy DB drivers — ONLY crates/drivers/drv-* may depend on these (never mod-db)
tokio-postgres = { version = "0.7", features = ["with-chrono-0_4", "with-serde_json-1", "with-uuid-1"] }
postgres-protocol = "0.6"
mysql_async = { version = "0.37", default-features = false, features = ["default-rustls-ring"] }
redis = { version = "0.29", features = ["tokio-comp"] }
mongodb = "3"

# Internal crates (Track A)
mod-db = { path = "crates/mod-db" }
drv-common = { path = "crates/drivers/drv-common" }
```

**各 crate 的 `Cargo.toml`**（`[package]` 部分统一用 `version/edition/rust-version/license.workspace = true` 和 `publish = false`）：

| crate | `[dependencies]` | `[dev-dependencies]` |
|---|---|---|
| mod-db | `atelier-db-proto, atelier-ipc, atelier-protocol, atelier-ai, atelier-vault, anyhow, thiserror, serde, serde_json, tokio, futures-util, tracing, tracing-subscriber, chrono, uuid, zeroize, csv, regex`（全部 `.workspace = true`） | — |
| drv-common | `atelier-db-proto, anyhow, serde_json, tokio, tracing, tracing-subscriber, chrono, zeroize` | — |
| drv-sqlite | `atelier-db-proto, drv-common, anyhow, tokio, serde_json, tracing`，以及 `rusqlite = { workspace = true, features = ["column_decltype"] }` | `mod-db, uuid`（e2e 用） |
| drv-postgres | 公共 4 项 + `tokio-postgres, postgres-protocol, futures-util, chrono, uuid, serde_json` | — |
| drv-mysql | 公共 4 项 + `mysql_async, chrono, serde_json` | — |
| drv-clickhouse | 公共 4 项 + `reqwest, url, futures-util, uuid, serde_json` | — |
| drv-redis | 公共 4 项 + `redis, serde_json` | — |
| drv-mongodb | 公共 4 项 + `mongodb, futures-util, chrono, serde_json` | — |

「公共 4 项」指 `atelier-db-proto, drv-common, anyhow, tokio`，按需再加 `tracing`。

---

## 5. 执行编排

### 5.1 骨架步骤（单会话；分支 `feat/track-a`，从 `main` 切出，骨架直接提交在这里）

1. 执行 `git switch -c feat/track-a main`。
2. 按 §4 追加根 `Cargo.toml`。
3. **完整实现 `drv-common`**（§3.1），包括单测：
   - 用 `tokio::io::duplex` 跑一个回声驱动，覆盖 `Capabilities`、`unsupported`、`Shutdown`（回复后退出）、EOF（直接退出）；
   - `plan_page` 的各分支：追加、包子查询、StreamSkip、MySQL 已有 LIMIT；
   - `is_multi_statement`：引号或注释里的 `;`、`$tag$`、MySQL 的 `#` 注释和反斜杠；
   - `redact`：URL userinfo、`password=`、`IDENTIFIED BY`；
   - `take_secret` 会把凭据从 map 中移除。
4. 6 个驱动 crate：
   - `Cargo.toml` 写入最终依赖；
   - `main.rs` 调用 `run_main`；
   - `lib.rs` 包含 `DRIVER_ID`、按 §3.3 写全的 `capabilities()`（含 connection_fields）、`XDriver::new()`，以及一个 handle 全部返回 `unsupported` 的 `DbDriver` 实现；
   - 单测 `capabilities_contract`：`driver_id == env!("CARGO_PKG_NAME")`，`version == CARGO_PKG_VERSION`，password 字段的 `secret == true`，能力位与本表一致。
5. `mod-db` 空壳：
   - `Cargo.toml` 写入最终依赖；
   - `lib.rs` 声明 §3.2 列出的全部模块，模块文件只放 `//!` 文档注释；
   - `sidecar.rs` 写最小可运行版本（握手、Register、Heartbeat、Shutdown，照抄 mod-ssh）；
   - `main.rs` 照抄 mod-ssh 的结构；
   - 写入 `tests/redline.rs`。
6. 验证：
   - `cargo build --workspace`、`cargo test --workspace`、`cargo clippy --workspace --all-targets`，警告数仍为基线的 3 条；
   - `cargo tree -p mod-db -e normal | rg -i "rusqlite|libsqlite3|postgres|mysql|redis|mongodb"` 结果为空；
   - 在 `aarch64-apple-darwin` 和 `x86_64-pc-windows-msvc` 两个目标下，`cargo tree --workspace --target <t> -i aws-lc-rs` 和 `-i openssl-sys` 都应报 not found。
7. 提交 `chore(track-a): workspace skeleton for mod-db and 6 drv-* sidecars`，这次提交带上完整的 Cargo.lock。
8. 创建 4 个 worktree：
   ```bash
   git worktree add ../atelier-wt/a1-mod-db      -b feat/track-a-mod-db      feat/track-a
   git worktree add ../atelier-wt/a2-drv-sqlite  -b feat/track-a-drv-sqlite  feat/track-a
   git worktree add ../atelier-wt/a3-drv-sql-net -b feat/track-a-drv-sql-net feat/track-a
   git worktree add ../atelier-wt/a4-drv-nosql   -b feat/track-a-drv-nosql   feat/track-a
   ```

**并行期公共规则：**
- 各路**不得修改**根 `Cargo.toml`、`Cargo.lock`、`drv-common`、`PLAN.md`，也不得改动 `capabilities()` 里的能力位。
- 确需新增依赖时，先报告协调者，由集成阶段统一添加。
- Cargo.lock 一旦冲突，以 `feat/track-a` 的版本为准，再执行 `cargo check` 增量补齐。**禁止** `cargo update` 或 `generate-lockfile`。

### 5.2 四路并行

| 路 | 分支 | 独占目录 | 实现内容 | 单元测试清单（全部离线） |
|---|---|---|---|---|
| ① mod-db | `feat/track-a-mod-db` | `crates/mod-db/**` | §3.2 的全部文件和函数 | **splitter**：PG `$tag$`、嵌套注释、MySQL 反斜杠/`#`/`DELIMITER //`、SQLite 触发器 BEGIN…END、字符串里的 `;`<br>**classify**：`WITH…DELETE`、`EXPLAIN ANALYZE DELETE`、`SELECT INTO`、`FOR UPDATE`、`WHERE 1=1`<br>**guard**：dev/staging/prod × 只读锁 × Redis/Mongo 规则的完整矩阵<br>**audit**：追加、切分、搜索、凭据字面量 redact<br>**inspector**：`1700000000` 换算为 `2023-11-14T22:13:20Z`；13 位毫秒；12 位不识别；JSON/XML 美化；XML 非法时返回 None<br>**masking**：部分遮罩；值模式兜底<br>**dialect**：标识符引号；MySQL/CH 反斜杠转义；Bytes 和 Bool 各方言字面量<br>**types**：四方言解析与渲染往返<br>**ddl**：四方言快照<br>**topo**：含环和自引用<br>**structure diff/plan**：含 SQLite 重建表<br>**data diff**：哈希对比与等价判定<br>**transfer**：按字节切批（用假驱动）<br>**ai_sql**：选表规则、采样行数截断、ai_exclude 时不发任何驱动请求、ChatRequest.ai_exclude 透传<br>**codegen**：命名转换、单数化、5 种目标快照<br>**faker**：同种子可复现、唯一列<br>**export**：5 种格式的转义<br>**er**：复合 FK 分组、布局可复现<br>**mcp**：handler 鉴权、只读、limit、ai_exclude、绑定非 127.0.0.1 报错；真实 TCP 127.0.0.1:0 下 401/200<br>**hub**（`InMemorySpawner` + 假驱动）：握手 id 不符、超时后重新拉起、cancel、错误映射、能力预检、凭据注入后 zeroize、Debug 打码<br>**connections**：拒绝明文凭据、原子写、starter 连接<br>**sidecar**：真实 LocalIpcServer 往返（Handshake → Register → Catalog 含 demo 连接 → HeartbeatAck → Shutdown）<br>**redline** |
| ② drv-sqlite | `feat/track-a-drv-sqlite` | `crates/drivers/drv-sqlite/**`（`tests/e2e_mod_db.rs` 不在内，留给集成） | §3.5 | 通过 `drv_common::serve` + duplex 驱动 `SqliteDriver`：<br>demo 库生成且可重复打开；ListSchemas/Describe 的 PK、复合 FK、索引、视图<br>类型映射（Bool/Json/Timestamp decltype）；分页与 `has_more`；16 MiB 截断<br>只读：拒绝 UPDATE、ATTACH、VACUUM INTO；多语句返回 `invalid_request`<br>staged：dry_run、提交、冲突回滚；`config.read_only` 时拒绝<br>`:memory:` 与 `create_if_missing=false` 时文件不存在报错<br>其余 op 返回 `unsupported` |
| ③ SQL 网络驱动 | `feat/track-a-drv-sql-net` | `crates/drivers/drv-postgres/**`、`drv-mysql/**`、`drv-clickhouse/**` | §3.6–3.8 | **离线**：<br>PG numeric 二进制向量（`0`、`-1.50`、`123456789.000100`、NaN）、jsonb 去版本字节、数组解码、staged SQL 快照、连接参数解析<br>MySQL：Value×column_type 映射表、只读白名单、多语句拒绝、PROCESSLIST 行解析<br>CH：类型串解析（Nullable/LowCardinality/Array/Decimal/DateTime64）、行解析、URL 不含凭据（断言）、readonly=2、KILL 引号转义；**用本地 tokio TcpListener 假 HTTP 服务回放响应**，测试 ExecuteQuery、分页、错误体映射<br>**真机**（`#[ignore]`）：见 §6 |
| ④ NoSQL 驱动 | `feat/track-a-drv-nosql` | `crates/drivers/drv-redis/**`、`drv-mongodb/**` | §3.9–3.10 | **离线**：<br>Redis：命令分词（引号、转义）、黑名单与只读白名单、`CLIENT LIST` 和 `SLOWLOG` 解析、`redis::Value` 映射、预览截断、BIGKEYS 参数解析；静态测试断言源码中没有 `"KEYS"` 命令调用（`include_str!` 扫描）<br>Mongo：BSON→DbValue 往返（ObjectId、DateTime、Decimal128 `"123.4500"` 保留 scale、Binary UUID）、EJSON 过滤与 `$atelier` 信封、`$out`/`$merge` 拒绝、只读命令白名单、`currentOp` 样例解析、列并集顺序<br>**真机**（`#[ignore]`）：见 §6 |

### 5.3 集成（分支 `feat/track-a`，不 push）
1. 依次合并 ② → ③ → ④ → ①。各路互不重叠，预期只有 Cargo.lock 可能冲突，按 §5.1 的规则处理。
2. 新建 `crates/drivers/drv-sqlite/tests/e2e_mod_db.rs`，覆盖 §6.3 的全部场景。
3. 全量验证：`cargo test --workspace`、`cargo clippy --workspace --all-targets`（仍为基线 3 条警告），以及 redline / cargo tree / aws-lc 检查。
4. 更新 `PLAN.md` 中 Track A 的勾选项，注明测试数和结果，然后提交。

---

## 6. 测试策略

### 6.1 离线测试（默认执行，`cargo test --workspace` 必须全绿）
即 §5.2 表中各路列出的测试，加上 drv-common 测试和 redline 测试。所有临时文件放在 `std::env::temp_dir()/atelier-<uuid>/`，测试结束后清理。不使用 `.db` 后缀，因为 `.gitignore` 忽略了 `*.db`，统一用 `.sqlite`。

### 6.2 真机测试（默认 `#[ignore]`；环境变量缺失时 `eprintln!("skipped")` 后直接返回）

| 驱动 | 环境变量 | 参考启动命令 |
|---|---|---|
| postgres | `ATELIER_TEST_PG_URL=postgres://postgres:atelier@127.0.0.1:5432/postgres` | `docker run -e POSTGRES_PASSWORD=atelier -p 5432:5432 postgres:16` |
| mysql | `ATELIER_TEST_MYSQL_URL=mysql://root:atelier@127.0.0.1:3306/mysql` | `docker run -e MYSQL_ROOT_PASSWORD=atelier -p 3306:3306 mysql:8.4` |
| clickhouse | `ATELIER_TEST_CLICKHOUSE_URL=http://127.0.0.1:8123`，`ATELIER_TEST_CLICKHOUSE_USER` / `_PASSWORD` | `docker run -p 8123:8123 clickhouse/clickhouse-server:24.8` |
| redis | `ATELIER_TEST_REDIS_URL=redis://:atelier@127.0.0.1:6379/15` | `docker run -p 6379:6379 redis:7 --requirepass atelier` |
| mongodb | `ATELIER_TEST_MONGO_URI=mongodb://127.0.0.1:27017`，`ATELIER_TEST_MONGO_USER` / `_PASSWORD` | `docker run -p 27017:27017 mongo:7` |

运行方式：`cargo test -p drv-postgres -- --ignored`。每个驱动都覆盖：建临时对象（库或表名带 uuid 后缀）、内省、分页、只读拒写、staged（如支持）、sessions/kill，最后清理。URL 只在测试辅助代码中解析成 params，不打印。

### 6.3 端到端验收（`crates/drivers/drv-sqlite/tests/e2e_mod_db.rs`，真实子进程）

测试用 `DriverHubConfig.overrides["drv-sqlite"] = env!("CARGO_BIN_EXE_drv-sqlite")`。cargo 保证同包集成测试前先构建该 bin，Windows 上路径自带 `.exe`。所有场景走 `DbWorkbench`。

1. **握手**：`capabilities("drv-sqlite")` 返回的 id 和能力位正确，`running()` 能看到 pid。
2. **demo 连接**：`TestConnection` 成功，`schema()` 包含 5 张 demo 表及其 FK。
3. **建表**：`run_script` 执行多语句脚本，内容包括带 FK 的 4 张表、一个含 `;` 的触发器、一个含 `;` 的字符串，全部执行成功。
4. **内省**：PK、复合 FK 分组、索引都正确。
5. **分页**：插入 1200 行后，`offset=1000, limit=500` 返回 200 行且 `has_more=false`。
6. **Staged Diff**：`preview_staged` 返回语句；`commit_staged` 后数据生效；旧值不符时返回 `conflict` 且整批回滚。
7. **Structure Diff & Sync**：对第二个 sqlite 文件做 diff，生成的 plan 按 FK 拓扑顺序执行（建表、加列、建索引）；`apply_sync_plan` 之后再 diff 结果为空。
8. **Data Diff**：目标库改 1 行、删 1 行、多 1 行，diff 的计数正确；同步后再 diff 全部一致。
9. **Data Transfer**：传输到新库并 `create_target`，Bytes、Decimal 文本、Json、NULL 无损往返。
10. **实体代码生成**：5 种目标都含关键片段：`pub struct Product`、`gorm:"column:id;primaryKey"`、`@Entity`、`export interface Product`、`class Product(BaseModel)`。
11. **Faker**：给 orders 生成 50 行（FK 池取自 customers），写入后 `PRAGMA foreign_key_check` 为空；同一种子生成结果一致。
12. **导出**：CSV、JSON、JSONL、SQL INSERT、Markdown 五种格式；把导出的 SQL INSERT 回灌到另一张表后数据一致。
13. **脱敏采样**：`ai_sql_context` 的 DDL 表数在 3..=15 之间，customers 采样中的 email、phone、password_hash、id_card 都是 `***`；`ai_exclude` 连接返回 `ExcludedByPrivacy`，且 Hub 请求计数没有增加。
14. **生产拦截**：`env=prod` 连接上：
    - `DELETE FROM customers` 和 `DROP TABLE customers` 返回 Blocked；
    - `UPDATE … WHERE id=1` 返回 NeedsConfirmation，`confirmed=true` 后执行成功；
    - 开启只读锁后 INSERT 返回 Blocked；
    - 绕过护栏直接调用 `hub.execute(read_only=true, "DELETE … WHERE id=1")`，驱动返回 `read_only_violation`；
    - 审计 JSONL 包含以上全部记录（含被拦截的），且没有任何凭据。
15. **只读 MCP**：在 `127.0.0.1:0` 上启动：
    - 无 token 返回 401；
    - `tools/list` 返回 4 个工具；
    - `run_readonly_query` 的行数不超过 max_rows，敏感列被掩码；
    - DELETE 返回 `-32002`；
    - ai_exclude 连接不出现在列表中，调用时返回 `-32003`；
    - 绑定 `0.0.0.0` 时 `new()` 报错。
16. **进程健壮性**：跑一个超长 `WITH RECURSIVE` 查询，期间 `cancel()`，2 秒内返回 Cancelled；下一次请求自动重新拉起，pid 发生变化；`shutdown_all()` 后子进程退出。
17. **缺驱动**：`locate("drv-nonexistent")` 返回 DriverMissing；注入一个假 `DriverInstaller`（返回 drv-sqlite 路径）后 `ensure_installed` 成功，且 installer 只被调用一次。

另外 5 个驱动的验收依据是 §5.2 中的能力矩阵契约测试和方言、编解码单测，与 PLAN 一致。

---

## 7. 数据流小结

UI 或 Host 调用 `DbWorkbench`，依次经过：
1. `safety::split_sql`、`classify` 和 `SafetyGuard` 评估；
2. 结果为 Block 或未确认时写审计并返回；
3. 否则交给 `DriverHub`：定位或热下载驱动、按需 spawn 加握手、注入凭据和隧道；
4. 通过 stdio 与 `drv-*` 收发 `DbDriverRequest` / `DbDriverResponse`；
5. 驱动在引擎层再执行一次只读约束；
6. 返回 `QueryResultPage`，写审计，演示模式下做掩码。

AI 路径：`ensure_ai_allowed` → 选表、生成 DDL、只读采样 → `mask_sample` → `ChatRequest{ai_exclude}` → `atelier-ai`（本地再判一次 ai_exclude）。

MCP 路径：Bearer 鉴权 → 单条只读语句 → 掩码 → 返回。

---

## 8. 风险与待你决策的问题

### 8.1 Proto 变更（v1 一条都不强制，以下均为可选，等你批准）

| 编号 | 改动 | 理由 | 对现有测试的影响 | 建议 |
|---|---|---|---|---|
| PC-1 | 去掉 `ConnectionConfig` 的 derive Debug，手写 Debug：凡键名命中 password/pwd/secret/token/key 的 `params` 值输出 `***` | 防止凭据随 `{:?}` 进入日志，这是红线的纵深防御 | 线上格式不变，现有测试不读 Debug 输出，**无影响** | **建议批准**，由骨架会话完成 |
| PC-2 | `StagedRowEdit` 加 `#[serde(default)] kind: StagedEditKind{Update, Insert{row}, Delete}` | 让 Staged Diff 支持插行和删行（RFC-01 §3.3） | 现有测试的结构体字面量需要补字段（**要改测试**）；线上格式向后兼容 | 推迟到 v2，v1 只做 UPDATE |
| PC-3 | 增加 `ExecuteBatch{sql_template, rows}` / `Cancel` / request id | 参数化批量写入、原生取消、并发请求 | 只是新增变体，无影响 | 推迟。v1 用方言字面量 INSERT 加杀进程取消 |
| PC-4 | `write_driver_msg` 的编码缓冲改用 `Zeroizing<Vec<u8>>` | 帧缓冲里残留的明文凭据不会被擦除 | proto 要新增 zeroize 依赖，测试无影响 | 可选，风险低，建议随 PC-1 一起做 |

### 8.2 其他决策

| 编号 | 问题 | 建议 |
|---|---|---|
| D1 | 是否新增 `crates/drivers/drv-common`（位于 PLAN 列出的独占目录之外） | **新增**。它消除 6 份重复的 serve、分页、脱敏、只读词法代码，由骨架一次写完并冻结。不批准的话，骨架会把同一份 `src/serve.rs` 复制到每个驱动里 |
| D2 | SQL 解析：手写词法还是用 `sqlparser` | **手写**。护栏只需要语句边界、首关键字、顶层 WHERE/LIMIT，`sqlparser` 遇到厂商方言（DELIMITER、`$tag$`、CH 的 SETTINGS/FORMAT）解析失败时，会误拦合法 SQL |
| D3 | Faker：手写还是用 `fake` crate | **手写**（SplitMix64 加词表）。零新依赖，跨版本可复现，便于做快照测试 |
| D4 | 审计存储用 JSONL 还是 SQLite | **JSONL**（按月加 20 MiB 切分）。SQLite 意味着 mod-db 要引入 rusqlite，违反零重驱动红线 |
| D5 | Sidecar 模式下没有取密通道 | v1 的 Sidecar 模式只支持无凭据连接（本地 SQLite 演示库）。完整功能走库模式（Track D 注入 `VaultSecretSource`）。后续由协议负责人给 atelier-protocol 加 `RequestSecret`/`SecretGrant`（minor 版本升级），不在 Track A 范围 |
| D6 | PG 和 Redis 的 TLS | v1：PG 只支持 `sslmode=disable`，Redis 不支持 TLS，并在能力说明里写明。v1.1 给 PG 手写 `MakeTlsConnect`（`tokio-rustls` + `default-features=false, features=["ring"]` + webpki-roots）。**不要用默认 feature 的 `tokio-postgres-rustls` 或 redis 的 `tls-rustls`**：前者可能把 aws-lc 带进来，后者在单独 `cargo build -p drv-redis` 时 rustls 没有 provider，运行时会 panic。如果生产 PG（如 RDS）必须用 TLS，这项要提前到 ③ 里一起做 |
| D7 | MongoDB 的 Staged 编辑 | v1 返回 `unsupported`。需要时再做 `updateOne({_id, field: old}, {$set})` 的非原子实现 |
| D8 | e2e 测试放在哪 | 放 **`drv-sqlite/tests/e2e_mod_db.rs`**（`CARGO_BIN_EXE_drv-sqlite` 有构建保证，mod-db 零驱动依赖）。不能放在 mod-db：`cargo test` 不保证先构建其他包的 bin，测试里再嵌套调用 cargo 会卡在构建锁上 |
| D9 | mod-db 依赖白名单之外的通用库（anyhow、thiserror、serde、serde_json、tokio、futures-util、tracing、tracing-subscriber、chrono、uuid、zeroize） | 允许。它们都已在 workspace 中，不是数据库驱动 |
| D10 | Redis BigKeys 的实现位置 | 在**驱动侧**实现伪命令 `ATELIER.BIGKEYS`（pipeline 加节流）。逐 key 调用 GetKeyDetail 会对生产 Redis 产生 N 次网络往返 |
| D11 | ClickHouse 的 ApplyStagedEdits | 用 mutation（`mutations_sync=2`）实现，非原子。`supports_transactions=false`，UI 必须提示；Prod 环境按写操作要求确认。如果你认为风险太高，可改为 v1 只允许 dry_run |
| D12 | 大表 Data Diff | 不超过 20 万行时用内存哈希对比；更大时只支持单列数值或 UUID 主键的归并对比，否则报错。不同引擎的文本排序规则不一致，归并对比会给出错误结果 |
| D13 | 演示库和配置的位置 | `<data_dir>/db/connections.json`、`<data_dir>/db/audit/`、`<data_dir>/db/demo/atelier_demo.sqlite` |

### 8.3 Windows 兼容风险
- **控制台弹窗**：GUI 主壳拉起驱动时会弹出控制台窗口，用 `CREATE_NO_WINDOW` 规避（§2.2）。
- **管道与进程托管**：`tokio::process::ChildStdin/Stdout::from_std` 在 Windows 上可用（tokio 1.54 已确认有这些 API）。Job Object 在嵌套 job 环境中会失败，已有代码会回退为 Drop 时 kill。
- **C 编译依赖**：`ring` 和 bundled SQLite 需要 MSVC 的 cc，与现有 russh、mod-knowledge 一样，已在 Windows 验证过。mongodb 的 hickory DNS 在 Windows 上读取系统 DNS 配置，探针 `cargo tree` 未发现平台相关的 TLS 依赖。
- **路径与文件**：SQLite 路径可能含反斜杠或中文，rusqlite 按 UTF-8 处理即可。原子写用 `fs::rename` 覆盖已存在文件，在 Windows 上可行。
- **未在 Windows 上实测**：本机是 macOS，无法跑 Windows。建议集成完成后、合入 main 之前，在你的 Windows MSVC 机器上执行一次 `cargo test --workspace` 和 `clippy`，或等 Track E 的 CI。

### 8.4 其他风险
- **骨架需要联网**：首次拉取 mongodb、hickory、mysql_common 等，探针下载顺利。编译量会明显增加，mongodb 约多几十秒。
- **库模式与 Sidecar 模式同时运行**：两者会同时写 `connections.json` 和审计文件。建议运行时只启用一种模式（库模式），由 Track D 决定。
- **MySQL 和 ClickHouse 的反斜杠转义**：`DbValue::to_sql_literal` 的转义缺陷只在 mod-db 里规避，proto 本身不修。建议在 proto 文档里补一句「仅供展示」（属于 PC 类改动，可与 PC-1 一起做）。
