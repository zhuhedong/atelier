# Atelier 完整开发计划与多智能体协同任务书 (`PLAN.md`)

> **仓库地址**：`https://github.com/zhuhedong/atelier`
> **最后更新**：2026-12-08
> **目标**：打造 **macOS + Windows 双端原生 Rust 微内核个人工作台**（基于 **GPUI**），通过统一主壳聚合可按需动态下载的 Sidecar 应用（知识聚合 / SSH & 4A 终端 / 数据库工作室 + 6 大动态驱动 / RDP 远程桌面），保持零重型依赖膨胀、离线可用与企业级安全隐私边界。
> **状态**：✅ **Phase 1（Tracks A–F）+ Phase 2（2.1–2.3）+ Phase 3（Tracks G–J：多人零知识服务端数据保留、增量同步与安全分享链接）全部完成**（25 个 Crate 全量通过 `cargo test --workspace --locked` **539 passed / 0 failed / 10 ignored**、`cargo clippy --workspace --all-targets --locked -- -D warnings` **0 警告**、依赖树红线 100% CLEAN、`scripts/package_module.py` 10/10 通过、`atelier-sync-server` Release 单二进制 9.2 MiB）。

---

## 1. 架构文档总索引（全部已封版 v1.1）

所有智能体在开工前应先阅读本文件、`AGENTS.md` 以及对应模块的封版 RFC：

| 文档 | 路径 | 说明 |
| :--- | :--- | :--- |
| **总体架构蓝图 (v1.1)** | [`docs/architecture/implementation_plan.md`](docs/architecture/implementation_plan.md) | 微内核总架构、阶段路线图、跨模块闭环 |
| **ADR-001 UI 框架选型** | [`docs/adr/001-ui-framework.md`](docs/adr/001-ui-framework.md) | **已定案：官方 GPUI (`0.2.2`) + `gpui-component (0.5.1)`** |
| **RFC-01 微内核协议** | [`docs/architecture/rfc_01_protocol.md`](docs/architecture/rfc_01_protocol.md) | 8 字节多路复用帧、Named MessagePack、18 原语 `SchemaUI`、Tier-2 Surface |
| **RFC-02 知识聚合** | [`docs/architecture/rfc_02_knowledge.md`](docs/architecture/rfc_02_knowledge.md) | 多 Space Markdown 双链、微信/GitHub/网页/RSS 采集、5 色划线、Runbook、RAG、MCP |
| **RFC-03 SSH & 4A 终端** | [`docs/architecture/rfc_03_ssh.md`](docs/architecture/rfc_03_ssh.md) | `russh`、4A/UGate Expect+TOTP 穿透、Compose Bar、多机广播、SFTP/Zmodem、隧道 |
| **RFC-04 数据库工作室** | [`docs/architecture/rfc_04_db.md`](docs/architecture/rfc_04_db.md) | 二级微内核（`mod-db` 零重驱动）+ 6 大动态驱动 + Navicat/DBX/DataGrip 全能力 |
| **RFC-05 RDP 远程桌面** | [`docs/architecture/rfc_05_rdp.md`](docs/architecture/rfc_05_rdp.md) | 纯 Rust `IronRDP` + SHM 脏矩形流 + macOS 键位映射 + 本机客户端兜底 |
| **RFC-06 主壳平台底座** | [`docs/architecture/rfc_06_host_platform.md`](docs/architecture/rfc_06_host_platform.md) | Vault、远程 AI、模块市场、双端 E2E 同步、Project/Env、网络分流、任务中心 |
| **RFC-07 服务端数据保留与分享** | [`docs/architecture/rfc_07_sync_service.md`](docs/architecture/rfc_07_sync_service.md) | **已定稿 v1.0**：多人/多租户零知识 E2EE 增量同步、L1/L2/L3 数据保留引擎、CAS 去重、不可服务端搜索、URL Fragment 安全分享链接 |
| **界面设计规范 v3** | [`docs/design/README.md`](docs/design/README.md) | **已定稿并全量落地到 `atelier-desktop`**：`theme.rs`、`icons.rs`（Kubai 线性图标）、`ui.rs`、主壳与全部 10 个视图均已按 v3 规范重构，零硬编码色彩 |

---

## 2. 不可违背的架构红线与已冻结决策

1. **纯微内核与二级微内核原则**：
   - `atelier-desktop` 主壳只承载 UI 渲染原语、全局搜索/命令面板、Vault、AI 网关、模块管理器、同步与系统设置，不耦合具体业务协议实现。
   - **`mod-db` 禁止编译任何重型数据库驱动**（不得直接依赖 `tokio-postgres`/`mysql_async`/`redis`/`mongodb`/`rusqlite` 作为业务驱动）；所有数据库引擎必须是 `crates/drivers/drv-*` 下的独立动态 Sidecar，通过 `atelier-db-proto`（4 字节长度前缀 + Named MessagePack）通信。
2. **UI 框架锁定**：
   - 必须使用官方 **`gpui = "0.2.2"` + `gpui-component = "0.5.1"` + `gpui-component-assets = "0.5.1"`**。
   - 严禁切换回 `gpui-kit 0.12`（其依赖 `gpui-pre-macros` 使用不稳定特性 `str::trim_prefix`，在 `rustc 1.97` 上无法编译）。
   - 渲染动态帧（如 RDP 30fps `Arc<RenderImage>`）时，替换旧帧前**必须**调用 `window.drop_image(old_img)` 防止显存纹理图集泄漏，且按 GPUI 要求将 RGBA8 转为 BGRA8。
3. **安全与隐私红线**：
   - **`ai_exclude` 硬隔离**：标记 `ai_exclude: true` 的知识文档或数据库连接，绝对禁止进入远程 Embedding 或 LLM 请求（代码层强制拦截，不仅是前端隐藏）。
   - **凭据最小权限**：明文密码/私钥/API Key/TOTP Secret 仅存 `atelier-vault`（Argon2id + ChaCha20-Poly1305 AEAD），Sidecar 仅能按 `SecretScope` 取密并在使用后 `zeroize` 擦除。
   - **SSRF / Zip-Slip / 僵尸进程防护**：网页/RSS 采集必须阻断内网/环回/元数据 IP；模块解压必须校验 SHA-256 + Ed25519 并防路径穿越；所有子进程统一由 `atelier-ipc::SidecarProcessGuard` 托管（Windows Job Object `KILL_ON_JOB_CLOSE`）。
   - **运维防呆红线**：知识库派发 SSH 命令默认**仅填入输入行/Compose Bar 不自动回车**；4A 堡垒机会话自动禁后台 `/proc` 探针，广播必须等待 `ShellReady`；DB 生产环境强制红标 + 只读锁 + 拦截无 `WHERE` 的 `UPDATE/DELETE` 与 `DROP/TRUNCATE/FLUSHALL`；RDP `CLIPRDR` 默认开启、`RDPDR` 磁盘映射默认关闭（按会话单目录显式授权），macOS 默认开启 `Cmd→Ctrl` 键位映射。
   - **AI SQL 采样脱敏**：允许发送裁剪后 DDL + 目标表 3–5 行采样数据，但必须对敏感列名（`password/token/secret/phone/id_card/email` 等）自动掩码为 `***`，并支持关闭采样或 `ai_exclude`。
4. **工程质量基线**：
   - Rust Edition `2024`，MSRV `1.89`（本地已验证 `rustc 1.97.0` Windows MSVC）。
   - 所有新增/修改必须保证 `cargo test --workspace` 全绿、`cargo clippy --workspace --all-targets` **0 警告**。

---

## 3. 当前已完成进度总览（25 个 Crate 已构建并全绿通过）

| 状态 | Crate 路径 | 职责与核心已实现能力 | 测试状态 |
| :---: | :--- | :--- | :---: |
| ✅ | `crates/atelier-protocol` | 8 字节多路复用帧、Named MessagePack、18 原语 `SchemaUI`、`UiPatchOp`、Surface 与目录契约 | 已通过 |
| ✅ | `crates/atelier-ipc` | Windows Named Pipe / macOS UDS、`session_token` 鉴权、`SidecarProcessGuard`（Windows Job Object）、`ShmFrameBuffer` 零拷贝双缓冲 | 已通过 |
| ✅ | `crates/atelier-vault` | OS Keyring + Argon2id + ChaCha20-Poly1305 原子 `vault.enc`、`zeroize`、空闲自动锁定、`SecretScope` 隔离 | 已通过 |
| ✅ | `crates/atelier-ai` | 统一远程 AI 网关（OpenAI 兼容 / Claude / Gemini Chat + Embeddings）、代理与私有 CA、`ai_exclude` 硬阻断 | 已通过 |
| ✅ | `crates/atelier-modman` | GitHub Public Releases (`zhuhedong/atelier`) `registry.json`、镜像前缀改写、`semver` 兼容检查、依赖解析、SHA-256 + Ed25519 验签、防 Zip-Slip `.tar.zst` 原子安装与回滚、10 模块全平台预览目录 | 已通过 |
| ✅ | `crates/atelier-sync-proto` | RFC-07 零知识同步与分享共享协议底座：Argon2id + HKDF-SHA256 密钥派生链、`UserIdentityMaterial` + `RecoveryKey` 包装、`ScopeKey` X25519 分发与 Ed25519 签名、`EncryptedEnvelopeV2`（zstd + ChaCha20-Poly1305 + 强制结构化 AAD）、4 MiB 域内 CAS 去重、`ShareBundle`（URL Fragment `#k=` / PBKDF2-SHA256 提取码 / Runbook 内网脱敏）与全量 REST/WS DTO | 已通过 (7/7) |
| ✅ | `crates/atelier-sync-server` | RFC-07 多人零知识数据保留服务端与内嵌静态 Web Viewer（`rust-embed`）：SQLite WAL + PostgreSQL 16 双引擎（含 18 表迁移与 RLS）、本地与纯 Rust AWS SigV4 S3/R2/MinIO 块存储、RBAC / 设备吊销 / `rotate-key` 世代轮换、乐观锁 `409` + 误删 `428` 熔断、GFS 版本压缩 + 30 天回收站 + 延迟物理 GC、L3 审计链、SSE/WS 实时通知（Redis Pub/Sub 可选）、零依赖浏览器本地解密安全分享 Viewer（强 CSP / `no-referrer` / `noindex` / 5 次锁定 / 原子阅后即焚 / `410 Gone`）与多阶段 `Dockerfile` | 已通过 (4 单测 + 1 全链路含 Node Viewer 验解 E2E) |
| ✅ | `crates/atelier-sync` | Mac ↔ Windows 端到端加密同步引擎：兼容网盘目录 / WebDAV / 私有 Git 目录 / 离线灾备快照，并新增 RFC-07 `RemoteSyncClient` + 本地 SQLite Outbox（L1 逐条目零知识增量同步、L2 4 MiB CAS 分块、L3 SQL/SSH 加密审计链、SSE 实时通知、回收站/版本管理与安全分享打包/更新/吊销） | 已通过 (3 单测 + 1 双设备 Client-Server E2E) |
| ✅ | `crates/atelier-host-core` | `HostEngine`（Sidecar 托管与 IPC 调度）、Stage-1 10k 模糊搜索（`/` `@` `#` `>`）、进程 RSS 指标、Project/Env 词表、`NetworkProfile` (`NO_PROXY`)、`SyncProfile`（零明文持久化）、任务中心、场景预设、本地开发微工具（JSON/时间戳/JWT/Base64/UUID） | 已通过 |
| ✅ | `crates/atelier-db-proto` | RFC-04 统一动态驱动协议：`DriverCapabilities`、无损 `DbValue`、`TableSchema`/`StagedRowEdit`/`SessionProcessInfo`/`KvEntryDetail`、`DbDriverRequest`/`DbDriverResponse` 帧编解码（Track A：`Sessions` 改为结构体变体 `Sessions { sessions }`，全部 13 个请求 + 10 个响应变体帧往返测试） | 已通过 |
| ✅ | `crates/mod-knowledge` | 多 Space 文件优先 `.md` + 内嵌 `rusqlite` FTS5 CJK 一元/二元分词索引 + 字段加权 + RRF 混合检索、5 色 Text-Quote 划线、`atelier:ssh`/`atelier:db` Runbook 解析、SSRF 防护网页采集（微信/GitHub API/通用正文）、`roxmltree` RSS/OPML 与 `primed` 防洪峰、RAG、本地 MCP、Sidecar 入口 | 已通过 |
| ✅ | `crates/mod-ssh` | `SshAssetStore` + 只读 `~/.ssh/config` 解析 + 4A Web Portal URI 解析、RFC 6238 TOTP、ANSI 剥离 4A Expect 自动应答状态机、高危命令 `SafetyGuard`、Xshell Highlight Sets、3 层防护多终端广播、`russh-sftp` + `<5MiB` mtime 校验 + Zmodem (`rz`/`sz`) 探测、`/proc` 监控解析（4A 自动静默）+ 脱敏日志、真实 `portable-pty` + `alacritty_terminal` 本地终端、真实 `russh 0.66` (`ring` + Legacy 算法开关 + TOFU) 与 `TunnelBroker` | 已通过 |
| ✅ | `crates/mod-rdp` | 纯 Rust `IronRDP 0.13`（TLS `rustls-ring` + CredSSP/NLA + TOFU 证书指纹 + Fast-Path 输入）、`CLIPRDR` 双向文本/截图剪贴板（`arboard` + 防回声哈希）、`MS-RDPEDISP` 动态窗口分辨率调整 + 300ms 防抖、`RDPDR` + `RDPSND` 单目录安全共享隔离（`\\tsclient\atelier_share`）、修饰键同步 + 中文/Unicode 直输 + macOS `Cmd→Ctrl`、`ShmFrameBuffer` 零拷贝脏矩形帧流、4A `.rdp`/`rdp://` 解析、本机 `mstsc`/Windows App 兜底与完整 IPC Sidecar | 已通过 (6/6) |
| ✅ | `crates/atelier-desktop` | GPUI 正式主壳（Top Bar / Activity Rail / 总启动台 + 项目卡片 / `Ctrl+Shift+K` & `Cmd+K` 命令面板 / **Track C 知识聚合正式视图 + SSH & 4A 终端正式视图 + Runbook 跨模块联动** / **Track D 数据库工作室正式视图 (`views/database.rs`，零重驱动经 `mod-db` + `drv-*` Sidecar) + RDP 独立原生窗口远程桌面 (`views/rdp.rs`) + E2E 双端同步与备份 (`views/settings_sync.rs`)** / 开发微工具 / 模块市场 / 设置：Vault·Sync·AI·网络·进程诊断与任务中心） | 已通过（11 单测含真实 `drv-sqlite` E2E + Release 构建） |
| ✅ | `crates/mod-db` | Track A 数据库工作室主控（零重驱动）：`DriverHub`（定位 / `DriverInstaller` 热安装 / `SidecarProcessGuard` 拉起 / 握手 / 串行请求 / 超时与杀进程取消 / 凭据与隧道注入 / 能力预检）、`DbWorkbench` 门面、`safety`（拆分器 / 分类 / 护栏 / JSONL 审计 / 脱敏 / Row Inspector）、`schema_diff`（类型 / DDL / Structure Diff & Sync / Data Diff / Transfer）、`ai_sql`、`devkit`（代码生成 / Faker / 导出 / ER 图 / 只读 MCP）、KV 与文档工具、Sidecar 入口 | 已通过 |
| ✅ | `crates/drivers/drv-common` | 驱动共享层：`DbDriver::handle(req, &Secrets)`：serve 把凭据移入 Secrets、对 executed_sql 与错误做 redact、响应编码按帧上限截止；另有 `run_main`、错误码 `codes`、`params`、`sqltext` 词法、`paging::plan_page`、`redact`、`testkit` | 已通过 |
| ✅ | `crates/drivers/drv-sqlite` | `rusqlite 0.34`（bundled + `column_decltype`）：执行 / 分页 / 引擎级只读（只读打开 + prepare 前 authorizer）、PK/复合 FK/索引/视图内省、Staged 乐观锁提交、确定性 Demo 库（5 表 303 行） | 已通过（含 `tests/e2e_mod_db.rs` 端到端验收） |
| ✅ | `crates/drivers/drv-postgres` | `tokio-postgres 0.7`：内省、分页、`read_only` 事务、Staged、`pg_stat_activity` + `pg_blocking_pids`、cancel / terminate | 已通过（真机测试默认 ignored） |
| ✅ | `crates/drivers/drv-mysql` | `mysql_async 0.37`（rustls/ring）：内省、分页、只读白名单 + `READ ONLY` 事务、Staged、`PROCESSLIST` + InnoDB 锁等待、`KILL [QUERY]` | 已通过（真机测试默认 ignored） |
| ✅ | `crates/drivers/drv-clickhouse` | workspace `reqwest` HTTP JSONEachRow：类型解析、`readonly=2`、`system.tables` 元数据、mutation 版 Staged、`system.processes` + `KILL QUERY` | 已通过（真机测试默认 ignored） |
| ✅ | `crates/drivers/drv-redis` | `redis 0.29`：`SCAN` 浏览（禁止 `KEYS`）、命令黑名单与只读白名单、按类型预览、`CLIENT LIST` / `SLOWLOG` / BigKeys 采样 | 已通过（真机测试默认 ignored） |
| ✅ | `crates/drivers/drv-mongodb` | `mongodb 3`（rustls/ring）：库/集合/索引、`find` / `aggregate`（拒绝 `$out`/`$merge`）、命令白名单、BSON 无损映射、`currentOp` / `killOp` | 已通过（真机测试默认 ignored） |
| ✅ | `crates/mod-demo` | Phase 0 压测参考 Sidecar（10k 目录 + 50k 表 + 30fps SHM + PTY） | 已通过 |
| ✅ | `crates/poc-cpui` / `crates/poc-gpui` | Phase 0 UI 框架对比原型归档（保留可编译参考） | 已构建 |

---

## 4. 剩余开发任务拆解（多智能体并行协同分工表）

> **并行原则**：以下 6 条 Track 按目录与文件边界严格解耦，**Track A / Track B / Track E 可立即由 3 个智能体完全并行开发**；Track C 可立即并行开发（依赖已完成的 `mod-knowledge` 与 `mod-ssh`）；Track D 在 Track A & Track B 的库接口稳定后衔接；Track F 做最终收口验收。

### Track A：数据库工作室主控 (`mod-db`) + 6 大动态驱动 (`crates/drivers/drv-*`)
- **依赖**：`crates/atelier-db-proto`（✅ 已就绪）
- **独占目录**：
  - `crates/mod-db/**`
  - `crates/drivers/drv-sqlite/**`
  - `crates/drivers/drv-postgres/**`
  - `crates/drivers/drv-mysql/**`
  - `crates/drivers/drv-redis/**`
  - `crates/drivers/drv-clickhouse/**`
  - `crates/drivers/drv-mongodb/**`
- **共享文件改动**：仅向根 `Cargo.toml` 的 `members` 与 `[workspace.dependencies]` 追加新 crate 条目。
- **核心任务清单（对标 RFC-04 V3）**：
  - [x] **`crates/mod-db`**（严格零内置重型 DB 驱动，仅依赖 `atelier-db-proto`、`atelier-ipc`、`atelier-protocol`、`atelier-ai`、`atelier-vault`、`csv`、`regex`、`sql` 纯文本工具）：
    - [x] `driver_hub.rs`：通过 `atelier-ipc::SidecarProcessGuard` 按需拉起 `drv-*` 子进程，使用 `atelier-db-proto::{write_driver_msg, read_driver_msg}` 通信（支持同目录发现或回调 `atelier-modman` 触发热下载）；
    - [x] `schema_diff.rs`：可视化表设计器 DDL 生成器（PG / MySQL / SQLite / ClickHouse 方言）、按外键拓扑排序的 **Structure Diff & Sync**、基于主键的 **Data Diff**、跨库无损 `DbValue` 流式 **Data Transfer**；
    - [x] `safety.rs`：生产安全护栏（顶部只读锁、静态拦截无 `WHERE` 的 `UPDATE`/`DELETE`、阻断 `DROP`/`TRUNCATE`/`FLUSHALL`/`dropDatabase`）、多语句 SQL 拆分器、SQL 执行审计历史（可序列化到本地 JSONL/SQLite，注：审计存储如需 SQLite 仅限轻量本地记录或由主壳/JSONL 承载以保持 `mod-db` 轻量零重驱动）、Row Inspector 辅助（10/13 位 Unix 时间戳自动换算、JSON/XML 美化）、演示脱敏模式（敏感列值渲染遮罩）；
    - [x] `ai_sql.rs`：DDL 裁剪（3–15 张表）+ 目标表 3–5 行自动脱敏采样（敏感列名掩码 `***`）+ 强校验 `ai_exclude`；
    - [x] `devkit.rs`：DDL 实体代码生成器（**Rust `serde`/`sqlx`、Go `gorm`、Java JPA、TypeScript、Python Pydantic**）、Faker 测试数据生成器、CSV / JSON / JSONL / SQL `INSERT` / Markdown 导出器、外键 ER 图（`GraphSurface` 节点与边）生成器、本地只读 MCP Server Handler（绑定 `127.0.0.1` + Token + 强制只读）；
    - [x] `main.rs`：`mod-db` 独立 Sidecar 入口（`run_db_sidecar` 上报 DB 连接目录与处理 `HostToModule`）。
  - [x] **6 大独立动态驱动 Sidecar（全部实现 `DbDriverRequest` -> `DbDriverResponse`）**：
    - [x] `crates/drivers/drv-sqlite`：`rusqlite`（workspace bundled），100% 真机可用本地 SQLite（SQL 执行、Schema/PK/FK/索引内省、Staged Diff 事务预览与提交、内置可快速生成 Demo 库供开箱测试）；
    - [x] `crates/drivers/drv-postgres`：`tokio-postgres = "0.7"`（`information_schema`、`pg_stat_activity` + 锁阻塞树、`EXPLAIN`、分页 SQL、Staged Diff）；
    - [x] `crates/drivers/drv-mysql`：`mysql_async = { version = "0.37", default-features = false, features = ["default-rustls-ring"] }`（兼容 MariaDB/TiDB、`information_schema`、`SHOW FULL PROCESSLIST`、分页 SQL、Staged Diff）；
    - [x] `crates/drivers/drv-redis`：`redis = { version = "0.29", features = ["tokio-comp"] }`（强制 `SCAN` 构造 `:` 前缀树严禁 `KEYS *`、`TYPE`/`TTL`/按类型读取、`SLOWLOG`/`CLIENT LIST`/非阻塞 `BigKeys` 采样、`FLUSHALL` 阻断）；
    - [x] `crates/drivers/drv-clickhouse`：复用 workspace `reqwest` HTTP JSONEachRow 协议（`system.tables` MergeTree 分区/压缩比元数据、`system.processes`、`KILL QUERY`、分页查询）；
    - [x] `crates/drivers/drv-mongodb`：`mongodb = "3"`（默认已走 `rustls/ring`；列出库/集合/索引、`find`、`aggregate` 管道分步预览、无损保留 `ObjectId`/`DateTime`/`Decimal128`）。
  - [x] **验收测试**：真实拉起 `drv-sqlite` 子进程通过 `mod-db::DriverHub` 跑通建表/外键/查询/Staged Diff/Structure Diff/Data Diff/实体代码生成/Faker/导出/脱敏采样/生产拦截/只读 MCP，且其余 5 个驱动具备能力矩阵与方言单测。
  - **Track A 集成结果（分支 `feat/track-a`，2026-12-06，macOS x86_64 (Intel) + rustc 1.99.1；以下为交叉评审第 3 轮复审及回归修复后的结果）**：
    - `cargo test --workspace --locked`：**421 passed / 0 failed / 10 ignored**（10 个 ignored 均为需真实数据库的 live 测试）。其中 `mod-db` 161（159 单测 + 2 红线）、`drv-common` 39、`drv-sqlite` 58（27 单测 + 27 端到端验收 + 4 stdio 二进制测试）、`drv-postgres` 20 + 2 ignored、`drv-mysql` 22 + 3 ignored、`drv-clickhouse` 31 + 2 ignored、`drv-redis` 39 + 2 ignored、`drv-mongodb` 24 + 1 ignored、`atelier-db-proto` 5。（评审前为 342 passed，第 1 轮修复后为 401 passed，第 2 轮修复后为 417 passed。）
    - 端到端验收 `crates/drivers/drv-sqlite/tests/e2e_mod_db.rs`：真实拉起 `drv-sqlite` 子进程，27/27 通过，覆盖实施方案 §6.3 全部 17 个场景、错误码一致性（s18）、内置 Demo 懒初始化与只读配置不建库（s19）、MCP 元数据不建 SQLite 文件、MCP 显式 `mcp_enabled` 开关与不可见连接隔离（s15），以及 SQLite 重建表的复制失败 / 外键违规 / 触发器拒绝 / 成功 / 不回滚调用方活跃事务 / 保留复合 `UNIQUE` 且拒绝静默丢弃 / 删表前拒绝 `CHECK` 七个场景（s20–s26，均断言 `PRAGMA foreign_keys` 恢复为 1）。
    - `cargo clippy --workspace --all-targets --locked`：仅基线 3 条警告（`atelier-ipc/src/transport.rs` 2 条、`poc-gpui/src/main.rs` 1 条），Track A 无新增。
    - 红线：`cargo tree -p mod-db -e normal | rg -i "rusqlite|libsqlite3|postgres|mysql|redis|mongodb"` 无输出；`aarch64-apple-darwin` 与 `x86_64-pc-windows-msvc` 下 `cargo tree --workspace -i aws-lc-rs / openssl-sys` 均报 not found。
    - 真机：PostgreSQL 16.2、MySQL 5.7.44、ClickHouse 25.12 / 26.8 LTS 的 live 测试在 proto 修复前除 InspectSessions 外全部通过（锁等待 `blocked_by`、cancel、kill 已真机验证）。
    - **未验证项**：Windows 实机未跑（只做了 `x86_64-pc-windows-msvc` 依赖树检查）；proto 修复后 pg / mysql / clickhouse 走帧编码的 InspectSessions 未重跑真机；Redis、MongoDB 真机测试未跑。
    - 实施依据：[`docs/architecture/track_a_impl_plan.md`](docs/architecture/track_a_impl_plan.md)。

---

### Track B：RDP 远程桌面模块 (`mod-rdp`) — ✅ 已完成
- **依赖**：`atelier-protocol`、`atelier-ipc`、`atelier-vault`（✅ 已就绪）
- **独占目录**：
  - `crates/mod-rdp/**`
- **共享文件改动**：仅向根 `Cargo.toml` 追加 `crates/mod-rdp`。
- **核心任务清单（对标 RFC-05）**：
  - [x] `Cargo.toml`：引入 `ironrdp = "0.13"`、`ironrdp-tokio = "0.7"`、`ironrdp-tls = { version = "0.3", features = ["rustls-ring"] }`、`picky = "=7.0.0-rc.17"`（详见第 5 节兼容备忘）。
  - [x] `assets.rs`：RDP 连接资产模型（`env=prod` 警示色带、NLA 域账号 `DOMAIN\user`、画质档位：清晰/平衡/省流、固定分辨率或 `MS-RDPEDISP` 动态分辨率、SSH 隧道关联 `ssh_tunnel_host_id`、服务器证书指纹 TOFU）。
  - [x] `portal_rdp.rs`：解析 4A / UGate Web Portal 导出的 `.rdp` 文本文件与 `rdp://` URI（提取地址、端口、用户名、临时凭据/网关字段，并强制剥离不可信整盘映射）。
  - [x] `keymap.rs`：macOS ↔ Windows 键位映射引擎（macOS 默认开启 `Cmd+C/V/X/A/Z/S/F` -> `Ctrl+...`、`Option` -> `Alt`，可一键切回原始键位，提供快捷发送 `Ctrl+Alt+Del` 与 `Win` 扫描码序列）。
  - [x] `channels.rs`：虚拟通道策略控制（`CLIPRDR` 双向文本/图片剪贴板默认开启；`RDPDR` 本地目录映射默认**关闭**，仅允许按会话显式授权单个共享交换目录且阻断整盘与 `..` 路径穿越、支持只读模式）。
  - [x] `framebuffer.rs`：基于 `atelier_ipc::ShmFrameBuffer` 的双缓冲脏矩形（`DirtyRect`）帧发布器与 300ms `ResizeDebouncer`，空闲 0 流量、含 `env=prod` 红色警戒栏预览帧与 GPUI `RGBA->BGRA` 转换工具。
  - [x] `cliprdr_bridge.rs` + `rdpdr_bridge.rs`：完整实现 `CLIPRDR`（`AtelierCliprdrBackend` 双向 `CF_UNICODETEXT`/`CF_TEXT`/`CF_DIB` 截图同步、`arboard` 轮询与 SHA-256 防回声）及 `RDPDR` + `RDPSND`（`AtelierRdpdrBackend` 按 `RdpdrFolderPolicy` 严控单目录读写、通配符列目录、阻断 `..` 穿越与整盘映射，满足 Windows `[MS-RDPEFS] Appendix A<1>` 依赖 `RDPSND` 约束）。
  - [x] `ironrdp_session.rs`：纯 Rust `IronRDP` 连接与解码封装（TLS + CredSSP/NLA 握手状态机、TOFU 证书指纹校验、Fast-Path 键盘修饰键精准同步与中文/Unicode 直输、`DrdynvcClient(DisplayControlClient)` `MS-RDPEDISP` 动态分辨率调整、Bitmap 脏矩形写入 `ShmFrameBuffer`、支持 SSH 隧道 `127.0.0.1:<port>` 目标）。
  - [x] `native_fallback.rs`：一键兜底拉起系统原生客户端（Windows 生成临时受保护 `.rdp` 拉起 `mstsc.exe`；macOS 拉起 Windows App / Linux `xfreerdp`）。
  - [x] `main.rs`：`mod-rdp` 独立 Sidecar 入口（`run_rdp_sidecar`）。
  - [x] **验收测试**：6/6 单元与 IPC 端到端集成测试全部通过（`.rdp`/`rdp://` 解析、macOS `Cmd→Ctrl` & Fast-Path 编码、`CLIPRDR` UTF-16LE/DIB 图像编解码与 `RDPDR` 通配符、`RDPDR` 默认拒绝与单目录隔离、`ShmFrameBuffer` 脏矩形读写与空闲 0 流量、`LocalIpcServer <-> mod-rdp` 完整握手/目录上报/心跳/关闭 E2E）。

---

### Track C：`atelier-desktop` UI 集成 — 知识聚合 & SSH 终端（含跨模块联动） — ✅ 已完成（分支 `feat/track-c-ui-knowledge-ssh`）
- **依赖**：`mod-knowledge`、`mod-ssh`（✅ 均已就绪）
- **独占文件**：
  - `crates/atelier-desktop/src/views/knowledge.rs`
  - `crates/atelier-desktop/src/views/ssh.rs`
- **协调文件**（状态已封装在 `KnowledgeViewState` / `SshViewState`）：
  - `crates/atelier-desktop/Cargo.toml`（添加 `mod-knowledge`、`mod-ssh` 及纯 Rust `russh` `ring` 特性）
  - `crates/atelier-desktop/src/app.rs` & `crates/atelier-desktop/src/views/mod.rs` & `crates/atelier-desktop/src/views/launcher.rs`（移除占位槽位）
- **核心任务清单**：
  - [x] **知识聚合正式视图 (`views/knowledge.rs`)**：
    - [x] 接入真实 `mod_knowledge::KnowledgeIndex`（首次启动自动初始化 starter Space 含 Runbook 与 `ai_exclude` 示例笔记，派生 SQLite 索引独立存放在 `cache_dir/knowledge/<id>.db`）；
    - [x] 仿 `zhi-stack` 经典三栏布局：左栏多 Space 切换/新建与类型/标签/项目筛选 + 中栏 CJK 加权秒搜与文档卡片列表 + 右栏实时 Markdown 阅读/编辑、5 色 Text-Quote Anchoring 划线面板、版本历史、双向链接与 `.zip` 导出；
    - [x] URL 一键采集抽屉（调用 `IngestEngine` / `SourceExtractor` 支持微信/GitHub/网页，含 SSRF 守卫 + 剪贴板 HTML 兜底）与 RSS/OPML 订阅源管理（展示 `primed` 防洪峰状态，HTTP 重定向逐跳 SSRF 校验）；
    - [x] **可执行 Runbook 跨模块派发**：点击 `atelier:ssh` 代码块「▶ 发往 SSH」直接切换到 SSH 视图并**仅填入底部 Compose Bar（绝不自动回车）**；点击 `atelier:db` 代码块「▶ 在 DB 打开」暂存 SQL (`pending_db_sql`) 并复制到剪贴板待 Track D 数据库工作台打开；
    - [x] 远程 AI RAG 问答抽屉（显式红条标识已硬过滤 `ai_exclude` 隐私文档、全空间隐私文档时禁止出网、通过 Vault `PermissionScope::RemoteAi` 最小权限取密，展示 `[cite:doc_id:line]` 可跳转引用来源与离线 RRF 预览）。
  - [x] **SSH & 4A 终端正式视图 (`views/ssh.rs`)**：
    - [x] 左侧分组资产树（接入 `SshAssetStore` 持久化至 `ssh_assets.toml`：4A UGate 网关模板、虚拟目标主机卡片、`env=prod` 红色警戒色带、内联新增主机、4A Portal URI 拉起且临时 token 仅驻内存 `Zeroizing` 不落盘、一键只读去重导入本机 `~/.ssh/config`）；
    - [x] 中央真实交互式终端渲染区：开箱即用的**本地 Shell（`LocalTerminalSession`：`portable-pty` + `alacritty_terminal` 按字节增量低开销刷新渲染）** + 纯 Rust `russh` 远程 SSH / 4A Expect+TOTP+MFA 交互会话 Tab（TOFU 指纹校验 + 脱敏日志 `SessionLogger`）+ 实时 Highlight Set 日志着色；
    - [x] 底部 **Xshell Compose Bar**（多行输入 + 发送当前/广播组 + 高危命令与 `prod` 广播 `SafetyGuard` 红条二次确认栏）；
    - [x] **多终端同步广播开关与顶部醒目横幅**（3 层 `BroadcastCoordinator` 护栏：混入 `prod` 变红强确认、4A 未 `ShellReady` 自动跳过、单 Tab 静默、总闸急停）；
    - [x] **Quick Command Bar**（直接从 `app.knowledge.ssh_quick_commands()` 同源读取 `atelier:ssh` Runbook，点击仅填入 Compose Bar 不自动回车）；
    - [x] 轻量服务器监控状态条（4A 主机经 `should_enable_monitor_probe` 显式展示「4A 防审计静默：已禁后台 `/proc` 探针」，普通主机支持手动低频 `/proc` 探针）+ SFTP 侧栏（OSC 7 跟随）/ 双栏切换面板（`SftpRemoteClient` 列目录、`< 5 MiB` 在线配置编辑与 `mtime` 乐观锁回写、`TransferQueue`）+ Zmodem (`rz`/`sz`) 触发横幅。
- **验收结果（2026-12-06，`aarch64-apple-darwin`）**：
  - `cargo test --workspace --locked`：**428 passed / 0 failed / 10 ignored**（含 `atelier-desktop` 新增 7 项 Track C 单测：Runbook 参数/代码块解析、CJK Text-Quote 划线重锚、多 Space/RSS 持久化与隐私筛选、`~/.ssh/config` 去重导入、Highlight Set UTF-8 切片、`SafetyGuard` + 3 层广播红线、4A `/proc` 静默 + 真实本地 PTY 回显）；
  - `cargo clippy --workspace --all-targets --locked`：`atelier-desktop` **0 警告**（仅保留历史 `atelier-ipc` 2 条与 `poc-gpui` 1 条 `chunks_exact` 基线警告）；
  - `cargo build -p atelier-desktop --locked`：通过；跨目标依赖核查（`aarch64-apple-darwin` 与 `x86_64-pc-windows-msvc`）均 **0 `aws-lc-rs` / 0 `openssl-sys`**。
  - **未覆盖项（留待桌面手工实机验证）**：本轮在无头 CLI 环境完成编译与单测，尚未在桌面 GUI 窗口中目视核验 GPUI 排版细节，也未对真实远端 4A UGate 服务器/远程 SFTP 主机执行联调。

---

### Track D：`atelier-desktop` UI 集成 — 数据库工作室、RDP 远程桌面 & E2E 同步设置 — ✅ 已完成
- **依赖**：Track A (`mod-db` + `drv-sqlite`)、Track B (`mod-rdp`)、`atelier-sync`（✅ 已就绪）
- **独占文件**：
  - `crates/atelier-desktop/src/views/database.rs`
  - `crates/atelier-desktop/src/views/rdp.rs`
  - `crates/atelier-desktop/src/views/settings_sync.rs`
- **协调文件**：
  - `crates/atelier-desktop/Cargo.toml`（添加 `atelier-sync`、`atelier-db-proto`、`mod-db`、`mod-rdp`、`anyhow`、`futures-util`；严格零重型远端 DB 驱动入主壳）
  - `crates/atelier-desktop/src/app.rs` & `crates/atelier-desktop/src/views/mod.rs` & `crates/atelier-desktop/src/views/settings.rs`（Activity Rail 新增 `Database` 入口；`SettingsTab` 新增 `Sync`；`dispatch_runbook_to_db` 升级为自动跳转数据库工作室并以铅笔稿草稿填入 SQL 编辑器、绝不自动执行；`CatalogKind::Database` 路由至数据库视图）
- **核心任务清单**：
  - [x] **数据库工作室视图 (`views/database.rs`)**：
    - [x] 左侧连接树（预置开箱可用的本地 Demo SQLite 库通过真实 `drv-sqlite` Sidecar 运行；支持新建/删除 PG/MySQL/SQLite/Redis/ClickHouse/MongoDB 连接，密码走 `atelier-vault` `SecretScope::Db` 零明文落盘，支持关联 `mod-ssh::TunnelBroker` SSH 跳板机隧道，缺驱动时提供一键跳转「模块市场」）；
    - [x] Schema 对象树 + 全局对象搜索（`workbench.find_in_db` 按表/列/注释秒搜并跳转）；
    - [x] SQL 编辑器（运行全部/首条、顶部一键「只读」锁、「脱敏」模式开关、生产连接 2px 红色标识与二次确认栏、知识库 Runbook / AI 生成的 SQL 以黄铜色铅笔稿来源提示填入）；
    - [x] 虚拟化结果网格（`uniform_list` 分页）+ Navicat 积木筛选条 + 一键复制为 `INSERT` / `IN (...)` + Staged Diff 暂存编辑与事务预览/提交；
    - [x] **右侧竖排 Row Inspector 抽屉**（自动换算 10/13 位 Unix 时间戳、美化 JSON/XML、Base64/UUID 解码、脱敏标记、外键一键穿透查询与单元格改值暂存）；
    - [x] 功能子页签：表设计器（列增删改与 DDL/同步计划预览）/ Structure Diff（跨库拓扑对比与应用）/ ER 图画布（`build_er_graph` 外键拓扑布局）/ 实体代码生成（Rust serde·sqlx / Go GORM / Java JPA / TS / Python Pydantic）/ Faker & 导出（CSV/JSON/JSONL/SQL/MD，自动遵守脱敏）/ SQL 审计历史 / AI SQL 助手（`ai_exclude` 硬拦截 + DDL 与脱敏采样预览 + SQL 草稿回填）/ 会话诊断 & Redis SCAN 前缀树 & Mongo 管道预览。
  - [x] **RDP 远程桌面视图 (`views/rdp.rs`)**（✅ 全部核心能力已补齐并实测真机连通）：
    - [x] 主窗口 RDP 资产与多会话控制台 + `.rdp` / `rdp://` 导入 + `atelier-vault` 加密记密（`SecretScope::Rdp`）与留空自动取密登录 + `mod-ssh` 3389 跳板机隧道（支持密码与私钥、`TunnelBroker` 断开自动回收）+ `RDPDR` 单目录安全授权；
    - [x] 每次连接弹出独立原生系统窗口 `RdpSessionWindowView`（全画幅 `CanvasFrameSurface` + `ShmFrameBuffer` + `window.drop_image` 释放显存 + `MS-RDPEDISP` 拖拽窗口自适应分辨率 + `CLIPRDR` 双向文本/截图剪贴板 + `on_modifiers_changed` 全修饰键精准同步 + 可折叠「中文直输」条 + `DeactivateAll` 登录/改分辨率重激活）；
    - [x] 独立窗口顶部紧凑工具栏：自适应分辨率开关、macOS `Cmd→Ctrl` 映射开关、剪贴板实时开关、「中文直输」条、`Ctrl+Alt+Del` / `Win` 快捷发送、`\\tsclient\atelier_share` / SSH 隧道 / TOFU 指纹徽章、一键断开并关闭；主窗口支持分辨率档位、画质档位与一键本机 `mstsc` / Windows App 兜底。
  - [x] **E2E 双端加密同步与备份 (`views/settings_sync.rs` + `HostConfig::sync`)**：
    - [x] 接入真实 `atelier-sync`：设备 ID 持久化、同步口令与 WebDAV 密码严禁明文落盘（支持 `SecretScope::Sync` 存取 Vault）、本地同步目录（iCloud/OneDrive/Syncthing）与 WebDAV（复用统一代理/CA）一键推送与拉取恢复、冲突副本路径醒目提示、一键整库加密备份导出与两步确认恢复、实时预览纳入同步的本机资产清单与 `TaskCenter` 联动。
- **验收结果（2026-12-07）**：
  - `atelier-desktop` 新增 4 项 Track D 单测与端到端测试（`filter_builder_generates_safe_quoted_sql`、`vault_secret_source_and_ai_exclude_enforced_in_workbench`、`desktop_db_workbench_e2e_with_real_drv_sqlite`、`sync_vault_scope_isolation_and_local_roundtrip`），全套 11/11 通过；其中 `desktop_db_workbench_e2e_with_real_drv_sqlite` 真实拉起 `drv-sqlite` 子进程跑通 Demo 库自动建库、5 表内省、Find in DB、查询与演示脱敏、Row Inspector、Rust 代码生成、ER 图、Faker、只读锁拦截与审计落盘。

---

### Track E：GitHub Actions CI 与 Public Releases 自动化流水线 — ✅ 已完成
- **独占文件**：
  - `.github/workflows/ci.yml`
  - `.github/workflows/release-host.yml`
  - `.github/workflows/release-modules.yml`
  - `scripts/package_module.py`
  - `scripts/test_package_module.py`
- **核心任务清单**：
  - [x] `ci.yml`：在 `windows-latest` 与 `macos-14` 双端执行架构红线检查（`mod-db`/`atelier-desktop` 零重型 DB 驱动、全工作区零 `openssl-sys`、非 RDP 全 Crate 零 `aws-lc-rs`）、`cargo clippy --workspace --all-targets --locked -- -D warnings`、构建 `drv-sqlite` + `cargo test --workspace --locked`，并在双端运行 `scripts/test_package_module.py`；
  - [x] `release-host.yml`：tag `v*` 与 `workflow_dispatch` 触发，构建 `x86_64-pc-windows-msvc`、`aarch64-apple-darwin`、`x86_64-apple-darwin` 三目标 `atelier-desktop` Release 产物，打包 `.tar.zst`（Windows 另附 `.zip`）、输出体积预算审计与 `SHA256SUMS-host.txt` 并发布至 GitHub Releases（预留 macOS `APPLE_DEVELOPER_ID_APPLICATION` 签名钩子）；
  - [x] `release-modules.yml` + `scripts/package_module.py`：零额外 pip 依赖（内置纯 Python RFC 8032 Ed25519 与 Zstd 自动后端），矩阵构建全部 10 个 Sidecar（`mod-knowledge`/`mod-ssh`/`mod-db`/`mod-rdp` 及 6 个 `drv-*`），打包为扁平根安全 `.tar.zst`、计算 SHA-256、使用 `secrets.ATELIER_ED25519_PRIVATE_KEY_B64` 对原始 32 字节摘要进行 Ed25519 签名（100% 匹配 `atelier-modman` `vk.verify(&digest_bytes, &sig)`）、生成符合 `atelier_modman::RegistryManifest` 精确 Schema 的静态 `registry.json` 并先执行 `verify` 自检后再上传 GitHub Releases。
- **验收结果（2026-12-07）**：
  - `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s scripts -p "test_*.py" -v`：**10/10 通过**（含 RFC 8032 §7.1 测试向量、OpenSSL 4.1.0 `pkeyutl -verify -rawin` 交叉验签、Zip-Slip/symlink/权限拒绝、10 模块×3 平台共 30 个归档全流程签名验签、`Cargo.toml` 成员一致性校验）；
  - 3 份 YAML 流水线均经 `YAML.load_file` 校验通过，并用本机真实 Release 编译产物实测跑通 `pack-host` + 10 个 Sidecar `pack` -> `build-registry` -> `verify` 100% 通过。

---

### Track F：全局收口联调、零警告 Clippy 与 Release 构建验收 — ✅ 已完成（2026-12-07）
- **依赖**：Track A–E 全部完成并集成
- **核心任务清单**：
  - [x] 全工作区 `cargo test --workspace --locked` **100% 通过**：**440 passed / 0 failed / 10 ignored**（10 个 ignored 为需真实远端数据库的 live 测试）；
  - [x] 全工作区 `cargo clippy --workspace --all-targets --locked -- -D warnings` **0 警告**（已彻底清理 `mod-rdp`、`atelier-ipc`、`poc-gpui` 全部 9 处 `chunks_exact` 历史警告并升级为兼容 MSRV 1.89 的 `as_chunks` / `as_chunks_mut`）；
  - [x] 全工作区 `cargo build --release --workspace --locked` 成功并实测记录主壳与全部 Sidecar 二进制体积（实测环境：macOS `x86_64-apple-darwin` + `rustc 1.99.1`，默认 release 未开 strip/LTO）：
    | 二进制 | 原始 Release 体积 | `.tar.zst` 压缩体积 | 说明 |
    | :--- | ---: | ---: | :--- |
    | `atelier-desktop` | 50.09 MiB | **12.69 MiB** | GPUI 主壳（集成 4 大业务视图） |
    | `mod-knowledge` | 7.69 MiB | **2.13 MiB** | 知识聚合 Sidecar |
    | `mod-ssh` | 2.40 MiB | **0.67 MiB** | SSH & 4A 终端 Sidecar |
    | `mod-db` | 7.11 MiB | **1.54 MiB** | 数据库主控 Sidecar（零重驱动） |
    | `mod-rdp` | 4.53 MiB | **1.10 MiB** | RDP 远程桌面 Sidecar |
    | `mod-demo` | 1.92 MiB | — | Phase 0 压测参考 Sidecar |
    | `drv-sqlite` | 5.15 MiB | **1.69 MiB** | SQLite 动态驱动 |
    | `drv-postgres` | 4.43 MiB | **1.16 MiB** | PostgreSQL 动态驱动 |
    | `drv-mysql` | 8.62 MiB | **2.05 MiB** | MySQL / MariaDB 动态驱动 |
    | `drv-redis` | 4.14 MiB | **1.07 MiB** | Redis 动态驱动 |
    | `drv-clickhouse` | 9.46 MiB | **2.38 MiB** | ClickHouse 动态驱动 |
    | `drv-mongodb` | 16.31 MiB | **3.78 MiB** | MongoDB 动态驱动 |
  - [x] 验证跨模块端到端闭环：知识库 Runbook (`atelier:ssh` / `atelier:db`) -> SSH Compose Bar / DB SQL 铅笔稿草稿（绝不自动执行）；SSH 隧道桥接 (`mod-ssh::TunnelBroker`) -> DB (`TunnelProvider`) & RDP；Vault 最小权限 Scope 隔离（`VaultSsh` / `VaultDb` / `VaultRdp` / `RemoteAi` / `Sync`）；`ai_exclude` 硬隔离；真实 `drv-sqlite` 子进程从 `atelier-desktop` 端到端跑通；
  - [x] 对齐 `atelier-modman` 默认 `registry_url` 至 `https://github.com/zhuhedong/atelier/releases/latest/download/registry.json` 并更新 `README.md` 与 `PLAN.md` 最终状态。

---

### Phase 2：生产可用闭环、主力体验深化与分发强化 — ✅ 已完成（2026-12-07）
- **Phase 2.1（生产闭环 & 前后端接实）**：
  - [x] **数据库纯 Rust TLS（零 `openssl-sys` / 零 `aws-lc-rs`）**：`drv-postgres` 实现 5 档 `sslmode`（`disable`/`prefer`/`require`/`verify-ca`/`verify-full`）+ `sslrootcert` 自定义 CA；`drv-redis` 实现 `rediss://` / `tls=true` / `tls_insecure` / `tls_ca_file` 且严守无 userinfo 红线；`mod-db` 连接校验放行对应参数。
  - [x] **AI 服务可视化管理与角色路由（`views/settings_ai.rs`）**：Provider 完整增删改、DeepSeek/Claude/Gemini/Ollama 模板填充、按场景（RAG / Embedding / SQL / SSH 诊断）路由模型、异步连通性测试。
  - [x] **本地 MCP 控制面板（`views/settings_mcp.rs` + `mod-knowledge::mcp::KnowledgeMcpServer` + `mod-db::devkit::mcp`）**：一键启停 `127.0.0.1` 知识库与数据库只读 MCP 服务、常量时间 Bearer Token 校验与轮换（Vault 存储）、逐数据库连接 `mcp_enabled` 开关、一键复制 Claude Code / Cursor / Codex 配置。
  - [x] **模块市场真实热下载、回滚、卸载与主程序自更新检查（`atelier-modman` + `views/store.rs`）**：接入流式下载、`TaskCenter` 进度条、SHA-256 + Ed25519 验签、原子安装/升级/回滚/卸载，以及数据库视图缺驱动一键热装。
  - [x] **数据对比（DataDiff）与跨库迁移（DataTransfer）入 UI（`views/database.rs`）**：完整接入主键差异对比（生成铅笔稿同步 DML）与跨引擎无损流式迁移。
- **Phase 2.2（主力工具级体验）**：
  - [x] **数据库工作室增强**：连接编辑与一键测试连接、PG/Redis/MySQL TLS 配置、多查询 Tab、SQL 格式化、基于内省 Schema 的表名/列名自动补全、SQL 语法预览条与只读 `EXPLAIN` 执行计划。
  - [x] **SSH 终端增强（`mod-ssh` + `views/ssh.rs`）**：字号调节持久化、历史滚屏回溯（scrollback + 滚轮）、终端内关键字搜索高亮、一键复制输出、双终端并排对比、SFTP 上传/新建目录/删除与进度队列、Zmodem 完整协议帧编解码与 `ZmodemSession` 交互横幅、AI 终端报错脱敏诊断抽屉（建议命令仅填草稿，支持一键存为知识库 Runbook）。
  - [x] **知识库增强（`mod-knowledge` + `views/knowledge.rs`）**：实时双栏编辑预览、H1–H4 TOC 大纲、本地图片安全内联渲染（严禁越界与外链）、`notify` 外部修改监听与一键磁盘热同步、增量分块语义向量表（`chunk_embeddings`）+ RRF 混合检索、双链关系图谱抽屉、RSS 未读/已读管理与全部刷新。
  - [x] **通用分屏、真实场景持久化、Stage-2 搜索与 9 合 1 微工具（`atelier-host-core` + `views/split.rs` / `launcher.rs` / `devtools.rs` / `app.rs`）**：左右任意模块分屏与比例调节、窗口尺寸/标签/场景预设持久化、首启引导提示条、命令面板 Stage-2 全文 FTS5 与库表列命中、新增 Cron 表达式预览 / URL 编解码 / 正则测试 / 复用代理分流的 HTTP API 调试器（支持脱敏 curl 导出）。
- **Phase 2.3（微内核监控、同步扩展与双端分发强化）**：
  - [x] **Sidecar 进程状态诊断与休眠（`atelier-host-core::engine` + `views/settings.rs`）**：跨平台进程 RSS 监控、诊断页展示各托管模块 PID/内存/空闲时长与休眠控制。
  - [x] **同步引擎扩展（`atelier-sync` + `views/settings_sync.rs`）**：新增私有 Git 仓库目录加密同步、定时自动同步间隔与快照摘要。
  - [x] **Release 瘦身与 macOS `.dmg` 分发**：根 `Cargo.toml` 配置 `[profile.release]`（`lto = "thin"`, `strip = "symbols"`, `codegen-units = 1`），`.github/workflows/release-host.yml` 增加 macOS `.app` Bundle + `.dmg` 镜像打包与签名钩子。
  - [x] **应用图标与单色字形（`docs/design/src/brand.mjs` + `crates/atelier-desktop/{examples/gen_app_icon.rs, src/brand.rs, build.rs, assets/brand/}`）**：定稿为「两脚规」方案（字母 A、黄铜铰链与手柄、虚线弧横梁、石墨底），按完整 / 简化 / 微型三档细节为 macOS 与 Windows 各出一组 SVG 源（`docs/design/brand/`）；`gen_app_icon` 用 gpui 已锁定的 `resvg` 光栅化出 `Atelier.icns`、`atelier.ico`、`app-icon-512.png`（未新增任何包）；`release-host.yml` 的 `.app` 带上 `Atelier.icns` 与 `CFBundleIconFile`，Windows 由 `build.rs` 嵌入图标资源，macOS 未打包直接运行时由 `brand::apply_dock_icon` 设置 Dock 图标；单色字形 `Icon::Atelier` 用在设置页状态栏，设计规范与 `system.html` 已补「应用图标」。验证（macOS x86_64，2026-12-07）：`cargo test --workspace --locked` **494 passed / 0 failed / 10 ignored**（+4 图标资源测试）、`cargo clippy --workspace --all-targets --locked -- -D warnings` **0 警告**、本地 `.app` 经 `NSWorkspace` 确认能取到图标、隔离数据目录启动主壳 7 秒无崩溃；**Windows 图标资源尚未在真机或 CI 上验证**。
- **Phase 2 全量验收结果（2026-12-07）**：
  - `cargo test --workspace --locked`：**490 passed / 0 failed / 10 ignored**（+50 新测试，涵盖 TLS、Cron/URL/Regex/HTTP、配置兼容、ModMan 卸载/更新、Sync Git/自动同步、向量/RRF/磁盘同步/TOC/图谱/MCP HTTP、Zmodem 帧/AI 诊断、数据库/知识库/SSH 桌面单测）；
  - `cargo clippy --workspace --all-targets --locked -- -D warnings`：**0 警告**；
  - 架构红线（`mod-db`/`atelier-desktop` 零重驱动、全工作区零 `openssl-sys`、非 RDP 全 Crate 零 `aws-lc-rs`）全部通过；
  - `python3 -m unittest discover -s scripts -p "test_*.py" -v`：**10/10 通过**，3 份 CI/Release YAML 语法校验通过。

---

### Phase 3：多人零知识服务端数据保留、增量同步与安全分享链接（Tracks G–J） — ✅ 已完成（2026-12-08，依据 [`docs/architecture/rfc_07_sync_service.md`](docs/architecture/rfc_07_sync_service.md)）

> **并行原则**：Track G 冻结协议与密码学原语后，**Track H（服务端）** 与 **Track I（客户端同步引擎前置改造）** 独立解耦实现，Track J 收口桌面端 UI。全程严守仓库红线：`atelier-desktop` 与 `mod-db` 绝不依赖 `atelier-sync-server` 或重型 DB 驱动，全工作区保持 0 `openssl-sys`、非 RDP 0 `aws-lc-rs`。

#### Track G：共享协议与零知识密码学底座 (`atelier-sync-proto`) — ✅ 已完成
- **独占目录**：`crates/atelier-sync-proto/**`
- **共享文件改动**：根 `Cargo.toml` 追加成员与 `x25519-dalek`、`hkdf`、`pbkdf2`、`blake3`、`subtle`、`flate2`、`axum`、`tower-http`、`rust-embed` 纯 Rust 依赖。
- **核心任务清单**：
  - [x] 密钥派生链：`Argon2id` + `HKDF-SHA256` 域分离派生 `AuthKey` / `KEK` / `ItemKey` / `ScopeDedupKey`，`UserIdentityMaterial`（`UserRootKey` + `Ed25519`/`X25519` 密钥包）与 `RecoveryKey` 容灾包装；
  - [x] 团队密钥分发与轮换：`ScopeKey[epoch]` X25519 非对称包装与 Admin Ed25519 签名验证（`ScopeKeyGrantCrypto`）；
  - [x] 统一密文信封 `EncryptedEnvelopeV2`（zstd + ChaCha20-Poly1305 + 强制结构化 AAD 绑定）与域内 4 MiB CAS `chunk_id` 计算；
  - [x] `ShareBundle` 编解码、Fragment `#k=...` 密钥解析、提取码 `ContentKey`（浏览器原生零依赖 `PBKDF2-HMAC-SHA256`）与 `access_code_proof`、Runbook 内网 IP/域名/敏感字面量自动脱敏、全部 REST/WS DTO 类型；
  - [x] 密码学测试向量与负向测试（篡改 AAD / 错口令 / 错 `key_epoch` / 伪造 `grant_sig` 全部拒绝，7/7 通过）。

#### Track H：多人服务端与零知识 Web Viewer (`atelier-sync-server`) — ✅ 已完成
- **依赖**：Track G (`atelier-sync-proto`)
- **独占目录**：`crates/atelier-sync-server/**`（含 `migrations/`、`viewer/`、`Dockerfile`）
- **核心任务清单**：
  - [x] PostgreSQL 16 迁移脚本（`0001_init.sql` 全量 18 表 + `0002_rls.sql` RLS 隔离策略）与双后端 `Store`（生产 PostgreSQL 16 经纯 Rust `tokio-postgres` + `tokio-rustls` ring-only，及单机/测试 SQLite WAL）；
  - [x] 认证与多租户接口：登录防枚举 `kdf-params`、注册/登录/Refresh、设备列表与一键远程吊销、Org 与 Scope RBAC 鉴权、成员管理与 `rotate-key`；
  - [x] 增量同步账本与实时推送：`GET /v1/scopes/{id}/changes`、`POST /v1/scopes/{id}/push`（乐观锁 `409`、旧世代拒写、批量误删 `428` 熔断、幂等键）、`GET /v1/events` SSE 与 `GET /v1/ws` WebSocket（支持内存单机与 Redis Pub/Sub 多副本双模）；
  - [x] CAS 块存储与 L3 审计接口：统一 `BlobStore` 适配本地目录与纯 Rust AWS SigV4 S3/R2/MinIO（附 AWS 官方测试向量单测）、Pre-signed / 中转上传下载、配额校验、L3 `audit_segments` `prev_hash` 链校验与 S3 Object Lock 兼容；
  - [x] 后台 `RetentionWorker`（PG `pg_try_advisory_xact_lock`）：软删除回收站过期清理、GFS 阶梯版本压缩（保留 `pinned`）、两阶段延迟物理 GC 与 Prometheus `/metrics`；
  - [x] 零知识安全分享接口与 `rust-embed` 内嵌静态只读 Web Viewer（`/s/{id}` 强 CSP / `no-referrer` / `noindex` / `no-store`、纯 JS RFC 8439 ChaCha20-Poly1305 + PBKDF2-SHA256 + gzip 浏览器本地解密与白名单 XSS 净化 Markdown 渲染、提取码 5 次 IP 锁定 + 30 次自动暂停、`max_views` 原子自增与 `410 Gone` 吊销）；
  - [x] 端到端集成测试（`tests/e2e_server.rs`：零知识落库检查、多人密钥轮换前向隔离、冲突/428 熔断/回收站/回滚/GFS 保留、并发阅后即焚、安全响应头校验，以及真实 Node.js 运行 `viewer/viewer.js` 跨语言解密与 XSS 防御校验）。

#### Track I：客户端引擎与前置改造 (`atelier-vault` / `mod-knowledge` / `atelier-sync`) — ✅ 已完成
- **依赖**：Track G (`atelier-sync-proto`)
- **主要改动目录**：`crates/atelier-vault/**`、`crates/mod-knowledge/**`、`crates/atelier-sync/**`、`crates/atelier-host-core/src/platform.rs`
- **核心任务清单**：
  - [x] `atelier-vault` 升级：新增 `unlock_or_init_with_raw_key`、`rekey_with_raw_key`、`SyncedSecretRecord` 与逐条目 `export_syncable_secrets` / `merge_synced_secret` / `delete_synced_secret_if_present`，保持本机 OS Keyring 免密体验（4/4 单测通过）；
  - [x] `mod-knowledge` 剥离非派生状态：新增 `LogicalSpaceMeta`、`LocalSpaceMounts`（`<data_dir>/knowledge/local_mounts.json` 解耦各机绝对路径）、`SyncedItemState`、`SyncedDocReadState` 及划线/状态/文档资产导出合并接口（14/14 单测通过）；
  - [x] `atelier-sync` 新增 `RemoteSyncClient` 与 `SyncStateStore`（本地 SQLite Outbox、同步游标与审计水位）：L1 全对象同步、L2 4 MiB 分块 CAS 上传下载、409 冲突合并与 `.conflict-*.md` 保底副本、L3 SQL/SSH 审计分段加密上传与解密、SSE 实时通知订阅；
  - [x] 分享打包器：安全预检（硬禁 Vault、拦截 `ai_exclude`、Runbook 内网脱敏）、生成 `public_snapshot` / `public_live` / `internal` 密文包与本地更新/吊销管理（双设备 Client-Server E2E `tests/e2e_client_server.rs` 通过）；
  - [x] `HostConfig::sync` 扩展服务端绑定配置（`is_server_bound()`，零明文凭据，会话 Token 与 RootKey 仅入 Vault `SecretScope::Sync`）。

#### Track J：桌面端 UI 闭环 (`atelier-desktop`) — ✅ 已完成
- **依赖**：Track I
- **主要改动文件**：`crates/atelier-desktop/src/views/settings_sync_server.rs`、`crates/atelier-desktop/src/views/settings_sync.rs`、`crates/atelier-desktop/src/views/knowledge/{share_drawer.rs,drawers.rs,reader_editor.rs,mod.rs}`、`crates/atelier-desktop/src/app.rs`
- **核心任务清单**：
  - [x] 「设置 → 同步与备份」新增「服务端保留」后端与管理视图（`settings_sync_server.rs`）：账号注册/登录与自动 Vault 密钥对齐、一次性 Recovery Key 导出横幅、个人/团队空间创建与 X25519 成员邀请、设备列表与远程吊销、保留策略配置与回收站一键恢复、`428` 批量误删熔断红色确认横幅与定时自动同步支持；
  - [x] 「知识聚合」在绑定服务端后解锁「安全分享」工具栏按钮与右侧抽屉（`share_drawer.rs`）：支持静态快照 / 跟随更新 / 组织定向分享、提取码、有效期、阅后即焚、Runbook 自动脱敏、`ai_exclude` 隐私二次确认拦截、一键复制含 `#k=...` 链接、跟随分享一键推送更新与外链一键吊销（严格遵循设计系统 v3，零硬编码色彩）；
  - [x] 全量回归验收（2026-12-08，`x86_64-apple-darwin` + `rustc 1.99.1`）：
    - `cargo test --workspace --locked`：**539 passed / 0 failed / 10 ignored**（+45 新测试覆盖 Track G–J 密码学、双后端服务端、Node Viewer 交叉验解、双设备同步 E2E 与桌面端 Vault 零明文单测）；
    - `cargo clippy --workspace --all-targets --locked -- -D warnings`：**0 警告**；
    - CI 依赖树红线（`mod-db` 与 `atelier-desktop` 零重型 DB 驱动与 `atelier-sync-server`/`sqlx`、全工作区零 `openssl-sys`、非 RDP 含 `atelier-sync-proto`/`atelier-sync-server` 零 `aws-lc-rs`）**100% CLEAN**；
    - `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s scripts -p "test_*.py" -v`：**10/10 通过**；
    - `cargo build --release -p atelier-sync-server --locked`：**通过**（单二进制 **9.2 MiB**）。
    - **未覆盖项**：本机无 `psql`/`docker` 环境，PostgreSQL 16 运行时路径与 `Dockerfile` 容器构建尚未在真实 PostgreSQL 实例中实跑（当前已通过全量 Rust 编译/Clippy 检查与 SQLite WAL 全链路 E2E 验证，桌面端界面亦留待窗口实机目视复核）。

---

## 5. 已踩坑与已验证技术备忘（所有智能体必读！）

以下坑已在本机 `Windows x64 + rustc 1.97.0 (stable-x86_64-pc-windows-msvc)` 上实测解决，**请直接复用不要重复踩坑**：

1. **`russh 0.66` Windows 编译与 Trait 签名**：
   - 默认 features 启用 `aws-lc-rs`，在未装 CMake/NASM 的 Windows 机器上会编译失败；**务必**配置 `default-features = false, features = ["ring", "flate2", "cipher-aes-cbc", "cipher-aes-ctr", "cipher-aes-gcm", "kex-dh", "kex-ecdh", "key-ecdsa", "key-rsa", "key-encryption", "hash-sha1"]`。
   - `russh::client::Handler::check_server_key` 参数类型是 `&russh::keys::PublicKeyOrCertificate`（不是 `&PublicKey`），调用 `.public_key()` 即可同时兼容普通主机公钥与 SSH 证书。
2. **Windows ConPTY (`portable-pty` + `alacritty_terminal`) 防卡死**：
   - Windows ConPTY 启动后会向终端发送 DSR 光标查询 `\x1b[6n]`，若未回复 `\x1b[1;1R`，子进程输出会卡住为空；并且 Windows 下需保留 `SlavePty` 句柄避免管道提前关闭。`crates/mod-ssh/src/terminal_emu.rs` 已内置完整修复并通过真实 PTY 单测。
3. **数据库驱动纯 Rust / `ring` 特性选择（避免 OpenSSL / `aws-lc-rs` 依赖）**：
   - `tokio-postgres = "0.7"`（纯 Rust）
   - `mysql_async = { version = "0.37", default-features = false, features = ["default-rustls-ring"] }`
   - `redis = { version = "0.29", features = ["tokio-comp"] }`
   - `mongodb = "3"`（默认已使用 `rustls/ring`）
   - `rusqlite = { version = "0.34", features = ["bundled"] }`（已在 workspace 中验证通过）
4. **GPUI `0.2.2` + `gpui-component 0.5.1` API 细节**：
   - 多行文本输入同样用 `InputState::new(window, cx).multi_line(true)`；
   - 窗口根节点必须用 `gpui_component::Root::new(view, window, cx)` 包裹；
   - 替换动态 `Arc<RenderImage>` 必须先 `window.drop_image(old_img)`。
5. **跨平台 Local IPC (`interprocess 2.4`)**：
   - `interprocess::local_socket::tokio::{RecvHalf, SendHalf}` 已废弃，统一按 `crates/atelier-ipc` 的 `Arc<Stream>` 方案收发。
6. **Track A 数据库驱动与协议（macOS x86_64 (Intel) + rustc 1.99.1 实测）**：
   - **serde 内部标记枚举不能包含包着序列的 newtype 变体**：`#[serde(tag = "kind")]` 下 `Sessions(Vec<_>)` 编码时报 `cannot serialize tagged newtype variant ... containing a sequence`，驱动主循环随之退出。已改为结构体变体 `Sessions { sessions }`；`atelier-db-proto` 现有覆盖全部变体的帧往返测试，新增变体前先跑它。
   - **`rusqlite 0.34` 没有默认 feature**：`Column::decl_type()` 需开启 `column_decltype`；`prepare` 会静默忽略第二条语句，多语句必须由调用方拆分或检测。
   - **`DbValue::to_sql_literal` 只能用于展示**：它不转义反斜杠，Bytes 渲染成 `X'..'`（PG `bytea` 不认）。可执行 SQL 一律用 `mod_db::Dialect::literal` 或参数绑定。
   - **ClickHouse 只读必须用 `readonly=2`**：`readonly=1` 会禁止修改 URL 中的其他 settings。
   - **`mysql_async` 预处理语句下 `BIGINT UNSIGNED` 以有符号整数返回**：需按列类型映射为 `DbValue::UInt64`。
   - **rustls 只支持 ECDHE**：用老 OpenSSL 构建的 MySQL 5.7 只提供 DHE/RSA 密钥交换，`ssl_mode=required` 会握手失败（驱动错误信息已给出提示）。
   - **macOS Unix socket 路径上限 104 字节**：`generate_endpoint_name` 前缀过长会 bind 失败，测试里用不超过 12 个字符的前缀。
   - **reqwest 默认跟随重定向**：跨主机重定向只清理标准认证头，自定义认证头（如 `X-ClickHouse-Key`）会被带到新主机；drv-clickhouse 已改为 `redirect::Policy::none()`。
   - **SQLite 的配置型 PRAGMA 在 prepare 时就会生效**：只读检查必须在 prepare 之前（文本检查 + authorizer），不能 prepare 后再看 `Statement::readonly()`。
   - **SQLite 的 `PRAGMA foreign_keys` 在事务内不生效**：重建表必须在 `BEGIN` 之前关、`COMMIT` 之后开，失败路径也要恢复。
   - **通用 `PASSWORD '…'` 脱敏正则会误把 JSON 键的结束引号当成字面量开头**：要求 `PASSWORD` 后跟空白、`=` 或 `(`；能拿到结构时优先按 token / 参数 / 键脱敏（`mod_db::safety::audit::safe_statement`）。
   - **字面量含义依赖会话设置**：MySQL `NO_BACKSLASH_ESCAPES`、PG `standard_conforming_strings` 都会改变 `'…\…'` 的值；`Dialect::string_literal` 对含反斜杠 / 控制字符的文本改用 `_utf8mb4 X'…'`（MySQL）和 `E'…'`（PG）。MySQL `information_schema.COLUMNS.COLUMN_DEFAULT` 对普通文本默认值不加引号（易与 SQL `NULL` 混淆），且 MySQL 5.7 禁止对 `TEXT`/`BLOB`/`JSON`/`GEOMETRY` 生成 `DEFAULT NULL`；`drv-mysql` 现按源方言合法 SQL 表达式输出 `ColumnDef.default_expr`，与 PG / SQLite / ClickHouse 对齐。
   - **SQLite 整数除法 `1/2=0` 为真、PG 允许在 `FROM` 子句给表列改名（`FROM t AS u(a, b)`）**：静态护栏不能按浮点算术证明常量条件为假，无列引用或涉及方言/类型转换/运算的 `WHERE` 条件默认按无限定拦截（仅对可证明为假的字面量白名单如 `1=0`、`NULL` 及非 SQLite 的 `FALSE` 例外）；MCP 投影分析只对能证明未改名的单一基础关系放行按列名掩码，其余来源默认整列遮蔽。
   - **v1 已知限制**：
     - MongoDB 不支持 Staged Edit；ClickHouse Staged 是非原子 mutation（`mutations_sync=2`），Prod 写入需确认；Sidecar 模式没有取密通道（`NoSecrets`，需要凭据的连接返回 `HubError::Secret`），凭据连接只能在库模式下用。（注：PG 5 档 `sslmode` + `sslrootcert` 与 Redis `rediss://` TLS 已在 Phase 2 补齐。）
     - SQLite 结构同步重建按独占驱动租约执行（开始前确认无活跃事务、绝不回滚他人事务、取消或清理失败时销毁子进程），保留 `sqlite_autoindex_*` 对应的表级 `UNIQUE` 约束；对含触发器、临时同名对象、`CHECK`、带 `ON DELETE/UPDATE` 等动作的 FK、生成列、`COLLATE`、`WITHOUT ROWID`/`STRICT`/`AUTOINCREMENT`、部分/表达式/排序索引或非声明序复合主键的表在删表前拒绝重建；引用被重建表的视图不做检查。
     - `TruncateFirst` 仅在可证明源/目标不重叠时放行；当连接物理身份无法确定（含不同主机名/端口/隧道别名可能指向同一实例）时一律拒绝，提示改用 `Append` 或指向明确不同的库。
     - 跨引擎建表遇到未知类型（enum、tsvector、SQLite 无声明类型列等）或无法转换的默认值直接报错；PG `nextval()` 默认值被丢弃；ClickHouse `ALIAS`/`MATERIALIZED` 列因 `TableSchema` 无法表达生成列语义，在 `DescribeTable` 返回 `unsupported`（`ListSchemas` 降级为仅表名）。
     - MCP 需按连接显式开启 `mcp_enabled: true`（默认关闭，兼容旧配置反序列化）；未开启或 `ai_exclude` 的连接对列表和调用均不可见且与不存在连接返回一致的 `ERR_NOT_FOUND`。MCP 只对能证明未改名的单一基础关系放行按列名掩码，别名 / 计算列、PostgreSQL 整行引用（如 `SELECT u FROM users AS u`）及非目标表前缀均整列遮蔽（且 `drv-postgres` 对 `Kind::Composite` / `RECORD` 统一按不透明 `DbValue::Bytes` 返回），`FROM t AS u(a,b)` 列别名列表 / `JOIN` / 函数表 / `UNION` / CTE / 派生表等全部遮蔽；服务端视图改名的列无法识别。推荐给 MCP 启用的连接单独配置只读、最小权限数据库账号。
     - 已知副作用函数（`pg_terminate_backend`、`SLEEP`、`url()`、`load_extension` 等）使语句按写操作处理，名单不可能完整；生产护栏对复杂 `WHERE` 条件采用保守白名单（列比较字面量、`IS NULL`、`IN (字面量列表 / SELECT ... FROM ...)` 及白名单恒假字面量；SQLite 未限定双引号列按 DQS 精确放行等值数字/非同名字符串并拦截不等于/范围比较，同时 `drv-sqlite` 在打开连接时关闭 `SQLITE_DBCONFIG_DQS_DML`），无法静态证明受限的表达式在 Prod 下按全表写拦截。
     - Redis：Prod 下未知命令与脚本命令（EVAL / FCALL / SCRIPT / FUNCTION 等）拦截，驱动 Prod 使用命令白名单，`CONFIG GET` 敏感项拦截（驱动侧对值掩码）；审计、`drv-redis` `executed_sql` 与 `SLOWLOG` 共用敏感参数规则（`masteruser` 及含 `pass`/`auth`/`secret`/`key`/`token` 的 `CONFIG SET`、`AUTH`、`HELLO ... AUTH`、`MIGRATE ... AUTH/AUTH2`、`ACL SETUSER`），stderr 截断行整体替换为 `[redacted] [truncated]`；建议给驱动账号配 Redis ACL。
     - 保存、加载与 Hub 物化均按驱动严格校验连接 URL（拒绝非法格式、userinfo 及未允许查询项）；含明文凭据或非法 URL 的已存连接在加载时被隔离（`DbWorkbench::quarantined_connections()`），不会被发送或回写，需改为 Vault 引用后重新添加。
     - ClickHouse 不跟随 HTTP 重定向（遇到 3xx 直接报错）；元数据 `query_rows` 按累计字节预算与单行上限（`PAGE_BYTE_BUDGET`）限流，超限返回 `frame_too_large`。
     - SQLite 只读语义：在驱动层，`config.read_only` 连接用 `SQLITE_OPEN_READ_ONLY` 打开，只读 `ExecuteQuery` 在 prepare 前经文本检查与 authorizer（含拒绝事务控制 `Transaction`/`Savepoint`），所有 `ListSchemas`/`DescribeTable` 元数据请求以只读方式打开，在任何情况下都不建文件、不写库；在 `mod-db` 层，MCP 与只读锁均以 `read_only=true` 发送元数据请求并拦截事务控制语句；对非只读配置的内置 `db_demo_sqlite` 连接，在首个非 `TestConnection` 请求前发一次可写 `TestConnection` 懒初始化（当连接 `read_only=true`、开启只读锁或经 MCP 访问时不触发，其他连接不自动触发）。
   - **已知残留**：
     - redis-rs / mongodb / tokio-postgres / mysql_async 内部各自保留密码的普通 `String` 副本，驱动无法擦除；ClickHouse 缓存的 `reqwest::Client` 持有默认认证头（`X-ClickHouse-Key`）副本直至缓存淘汰或进程退出（标记为 sensitive 仅抑制 Debug 输出，未 zeroize）。
     - Redis 大回复（如 `LRANGE big 0 -1`）会先整体读入内存，redis-rs 不支持流式。
     - MCP Token 比较采用 256 字节定长循环（不含额外密码学依赖）；MCP 的副作用函数名单与列来源掩码只是缓解措施，生产（尤其开启 `mcp_enabled` 的连接）必须配只读、最小权限的数据库账号。
7. **IronRDP 与 `russh 0.66` 共存版本锁定 (`mod-rdp`)**：
   - `ironrdp 0.14–0.17` 依赖 `picky 7.0.0-rc.20..26`，后者锁死 `ecdsa@=0.17.0-rc.*` / `rsa@=0.10.0-rc.*`，与 `russh 0.66` 的正式版 `ecdsa 0.17.0` / `rsa 0.10.0` 在同一 workspace 内不可共存；而 `picky 7.0.0-rc.18` 会因 `picky-asn1-x509 0.15.6` 新增 `Mldsa` 变体而编译失败。
   - 已验证无冲突黄金组合：**`ironrdp = "0.13"` + `ironrdp-tokio = "0.7"` + `ironrdp-tls = { version = "0.3", features = ["rustls-ring"] }` + `picky = "=7.0.0-rc.17"`**，全工作区零冲突、零警告编译通过！
8. **`rustls 0.23` 进程级 `CryptoProvider` 与 `sspi` 上游 `aws-lc-rs` 说明**：
   - 上游 `ironrdp-connector 0.7.1` 无条件依赖 `sspi 0.16` 的默认 feature（携带 `aws-lc-rs`），因此在含 `mod-rdp` 的 workspace 中 `rustls 0.23` 同时统一了 `ring` 与 `aws-lc-rs` 特性；进程启动或 TLS 握手前必须调用 `mod_rdp::ensure_rustls_crypto_provider()` 显式锁定 `ring` 后端。除 `mod-rdp` 外，全部 12 个核心与数据库驱动 Crate 均严格保持 0 `aws-lc-rs`，全工作区严格保持 0 `openssl-sys`（已纳入 `.github/workflows/ci.yml` 强制门禁）。
9. **桌面端驱动 `mod-db::DriverHub` 必须使用持久 Tokio Runtime**：
   - `DriverHub` 在内存中缓存已拉起的 `drv-*` 子进程及其 `tokio::process::ChildStdin/ChildStdout` 句柄；桌面 UI（`views/database.rs`）必须持有持久化的 `Arc<tokio::runtime::Runtime>` 派发数据库异步任务，绝不能为每次查询创建短命 Runtime 后丢弃，否则缓存的驱动管道会在下一次查询时失效。
10. **GPUI 视图文件内的单元测试宏**：
   - `use gpui::*;` 会将 `gpui::test` 宏引入作用域，与 Rust 内置 `#[test]` 冲突并触发宏递归上限错误；在 `atelier-desktop` 视图模块的 `mod tests` 中统一使用 `#[::core::prelude::v1::test]`。
11. **应用图标的生成与接线（macOS 14.8 实测）**：
   - `.icns` 的 16px / 32px 槽位必须用 `ic04` / `ic05`（`ARGB` 头 + A、R、G、B 四个通道各自游程编码，非预乘 alpha）；把 PNG 放进旧的 `icp4` / `icp5` 槽位会被 macOS 当成游程数据解出花屏。其余槽位（`ic07`–`ic14`）直接放 PNG。
   - GPUI `0.2.2` 在 Windows 上用可执行文件里编号为 `1` 的图标资源注册窗口类，所以 `crates/atelier-desktop/build.rs` 写的是 `1 ICON "…"`；`embed-resource` 本来就是 gpui 的构建依赖。
   - macOS 上没打包直接运行的二进制没有 `Info.plist`，Dock 图标要在运行时用 `NSApplication.setApplicationIconImage` 设置（`brand::apply_dock_icon`，在 `.app` 包内运行时跳过）。
   - 改图标后依次运行 `node docs/design/src/brand.mjs` 和 `cargo run -p atelier-desktop --example gen_app_icon`，两步的产物都要提交。

---

## 6. 常用验证命令

```bash
# 运行当前全部 Workspace 测试
cargo test --workspace

# 单测指定模块
cargo test -p mod-knowledge -p mod-ssh -p atelier-sync -p atelier-db-proto

# 全工作区静态检查（目标 0 警告）
cargo clippy --workspace --all-targets

# Release 构建桌面主壳与 Sidecar
cargo build --release --workspace
```
