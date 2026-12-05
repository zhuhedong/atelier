# RFC-04：`mod-db`（融合 DBX + Navicat + DataGrip 优势）与全动态 `DbDriverProtocol` 详细设计（V3 定稿）

> [!NOTE]
> 本文档属于 **`Atelier`** 架构设计套件的第 4 份深度专题（返回总览：[implementation_plan.md](./implementation_plan.md)，依赖协议：[rfc_01_protocol.md](./rfc_01_protocol.md)）。
> 本 V3 版本已完整吸收 **DBX + Navicat Premium + DataGrip/TablePlus** 的全套主力能力，贯彻**二级微内核原则**（主控零内置重驱动，全部引擎通过 GitHub Releases 动态按需下载），并已确认定稿。

---

## 1. 全景能力对标矩阵

| 能力域 | 核心特性 | 落地方式 |
| :--- | :--- | :--- |
| **二级微内核与驱动生态** | 主控零内置重驱动 + 首批 6 大动态驱动 | `drv-postgres` / `drv-mysql`(MariaDB/TiDB) / `drv-sqlite` / `drv-redis` / `drv-clickhouse` / `drv-mongodb` 缺驱动秒级热下载；扩展期追加 DuckDB / MSSQL / ES / Oracle |
| **Navicat 经典 DBA 套件** | 可视化表设计器、结构同步、数据同步、跨库数据传输、导入导出向导、大 SQL 流式执行、定时批处理 | 图形化表设计预览 DDL；跨环境结构/数据 Diff 生成按外键排序部署脚本；基于无损 `DbValue` 跨同构/异构库流式搬表；Excel/CSV/JSON/SQL/Markdown 流式导入导出；超大库支持桥接本机 `pg_dump`/`mysqldump`/`mongodump` |
| **DataGrip / TablePlus 查数手感** | 外键穿透、单行竖排抽屉、跨库对象与数据搜索、积木筛选条、多结果集 Pin | 点击外键一键穿透父/子表行；宽表右侧竖排抽屉（**自动换算 Unix 时间戳、格式化 JSON/XML、显示列注释**）；全局秒搜元数据 + 限流跨表搜值；无 SQL 积木筛选、多结果 Tab 固定 Pin、右键复制为 `INSERT`/`IN (...)` |
| **线上救火与安全护栏** | 实时进程/锁阻塞/慢查询/BigKeys 诊断 + 生产三重防呆 + 演示脱敏 | 专属诊断页查看活跃会话、锁等待树、Redis `SLOWLOG`/`BigKeys`、一键 `KILL` 并扔给 AI 给索引建议；生产红标 + 顶部一键只读锁 + 阻断无 `WHERE` 的 `UPDATE/DELETE`；全自动 SQL 执行审计历史 + 一键「演示/截屏脱敏模式」 |
| **DBX 现代 AI 与研发提效** | AI SQL 助手（DDL + 脱敏采样）、可视化 ER 图、本地只读 MCP、代码生成、Mock 数据、Quick Chart | DDL 裁剪 + 3~5 行自动脱敏采样（支持 `ai_exclude`）；基于 `GraphSurface` 绘制外键 ER 图；本地只读 MCP 暴露给外部 AI Agent；一键生成 Rust/Go/Java/TS 实体代码、Faker 测试数据、聚合 SQL 快速图表（可插入知识库） |
| **Atelier 跨模块协同** | SSH 隧道复用 + 知识库 SQL 模板双向打通 | 复用 `mod-ssh` 跳板机隧道（含 4A 场景）；常用排查 SQL 与 `mod-knowledge` `atelier:db` 代码块双向互通 |

---

## 2. 二级微内核总体架构

```mermaid
flowchart TD
    subgraph Host["Atelier 主壳"]
        Ed["EditorSurface (SQL 补全 / 格式化 / 选中运行 / 多句拆分)"]
        Grid["DataGridSurface (积木筛选 / 多结果 Pin / Staged Diff / 演示脱敏)"]
        Inspector["SchemaUI (竖排 Row Inspector / 表设计器 / Diff / 导入向导 / 救火面板)"]
        Graph["GraphSurface (可视化 ER 图 / Quick Chart)"]
        ModMan["atelier-modman (缺驱动秒下 drv-*)"]
        AIGw["atelier-ai (远程 API)"]
        Vault["atelier-vault (vault:db 最小权限)"]
        TaskCtr["统一后台任务中心 (Data Transfer / 大 SQL / Dump)"]
    end

    subgraph SshMod["mod-ssh Sidecar"]
        Tunnel["SshOpenTunnel (复用跳板机/隧道)"]
    end

    subgraph ModDb["mod-db 主控 Sidecar (零内置重驱动)"]
        ConnMgr["连接资产 & 驱动调度器"]
        Meta["Schema 缓存 / 全局对象搜索 / 结构 & 数据 Diff"]
        Transfer["跨库流式传输 / Excel-CSV-JSON 向导 / Native Dump 桥接"]
        Guard["生产防呆护栏 (只读锁 / 无 WHERE 拦截 / 执行审计日志)"]
        AiSql["AI SQL 助手 (DDL 裁剪 + 3-5 行自动脱敏采样)"]
        DevKit["代码生成器 (Rust/Go/Java/TS) + Faker 测试数据 + 本地只读 MCP"]
    end

    subgraph Tier1["Phase 2 首批 6 大动态驱动包 (统一 DbDriverProtocol)"]
        PG["drv-postgres"]
        MY["drv-mysql (MariaDB/TiDB)"]
        LITE["drv-sqlite"]
        RD["drv-redis"]
        CH["drv-clickhouse"]
        MG["drv-mongodb"]
    end

    subgraph Tier2["Phase 2.5+ 扩展驱动包"]
        EXT["drv-duckdb / drv-mssql / drv-elasticsearch / drv-oracle ..."]
    end

    Host <-->|"atelier-ipc"| ModDb
    ModDb <-->|"复用隧道"| Tunnel
    ModDb <-->|"按需热安装"| ModMan
    ModDb <-->|"DbDriverProtocol"| Tier1
    ModDb -.->|"按需动态加载"| Tier2
```

---

## 3. 统一动态驱动协议：`DbDriverProtocol`

采用 **公共核心协议 + 声明式能力矩阵（`DriverCapabilities`）**，未来发布新驱动包无需修改 `mod-db` 主控：

```rust
pub struct DriverCapabilities {
    pub driver_id: String,               // "drv-postgres" | "drv-clickhouse" | "drv-mongodb" | "drv-redis"
    pub display_name: String,
    pub engine_family: EngineFamily,     // Relational | Analytical | KeyValue | Document | Search
    pub supports_sql: bool,
    pub supports_table_designer: bool,   // 可视化表设计器 & 方言 DDL 生成
    pub supports_structure_diff: bool,   // 结构对比同步
    pub supports_transactions: bool,     // 事务原子提交与回滚
    pub supports_streaming_cursor: bool, // 服务端游标分页
    pub supports_explain: bool,          // EXPLAIN / EXPLAIN ANALYZE
    pub supports_foreign_keys: bool,     // 外键跳转 & ER 图
    pub supports_process_monitor: bool,  // 活跃会话 / 锁阻塞 / 慢查询诊断
    pub supports_kv_browser: bool,       // Redis Key-Space 前缀树 + BigKeys
    pub supports_document_view: bool,    // MongoDB BSON 三形态视图 & 聚合管道
    pub supports_local_files: bool,      // SQLite / DuckDB 本地文件直查
    pub connection_fields: Vec<ConnectionFieldSchema>,
}
```

### 核心扩展协议面
1. **关系型与列存 SQL 面（PG / MySQL / SQLite / ClickHouse）**：
   - 对象树懒加载、表元数据与 **ClickHouse MergeTree/分区/压缩比** 描述、`BuildDdlDiff`（服务表设计器与 Structure Sync）、多语句拆分与选中执行、游标分页、`CancelRequest`（原生存活取消）、方言级 Staged Diff 事务生成、`StreamReadRows / StreamBatchWrite`（支撑 Data Transfer / Data Diff / 导入导出 / Faker 写入）；
   - `InspectSessionsAndLocks`（PG `pg_stat_activity`/锁树、MySQL `PROCESSLIST`/InnoDB 锁、ClickHouse `system.processes`）与 `KillSession`。
2. **KV / Redis 面（`drv-redis`）**：
   - 强制 `SCAN` 渐进游标构造 `:` 层级前缀树（严禁 `KEYS *`）、按类型展示值与 TTL、支持 `SLOWLOG` / `CLIENT LIST` / 非阻塞限速 `BigKeys` 扫描。
3. **Document / MongoDB 面（`drv-mongodb`）**：
   - `FindDocuments` + `AggregatePipeline`（聚合管道分步预览）、集合索引管理、三形态视图切换（JSON 树 / 扁平表 / 原始 EJSON），无损保留 `ObjectId` / `ISODate` / `Decimal128`。
4. **强类型无损值模型（`DbValue`）**：
   - `Null | Bool | Int64 | UInt64 | Float64 | Decimal(String) | Text | Bytes | Date | Time | Timestamp | Uuid | Json(String) | BsonObjectId(String) | Array(Vec<DbValue>)`，经 `MessagePack` 无损传输。

---

## 4. 关键高级工作流设计

### 4.1 Row Inspector（单行竖排详情抽屉）与外键穿透
- 选中网格任意行，右侧竖排以 `Key-Value` 展现全部字段与列注释：
  - 智能识别 Unix 10 位/13 位整数时间戳，悬停/副行自动展示本地时区与 UTC 可读时间；
  - 自动检测 JSON/XML/Base64/UUID 字段并提供展开美化视图；
  - 对存在外键（或用户配置逻辑外键）的列渲染可点击跳转徽标，一键穿透查看父表记录或反向查引用子表行。

### 4.2 安全与隐私闭环（已定稿）
- **生产三重防呆**：`env = prod` 默认红标警戒条 + 顶部一键「只读模式锁」+ 静态拦截无 `WHERE` 的 `UPDATE/DELETE` 与 `DROP/TRUNCATE/FLUSHALL` + DDL/DML 强制 `ConfirmDialog`；
- **执行审计与演示脱敏**：本地 SQLite 自动留存每次 SQL 执行历史（语句、耗时、影响行数、报错，可秒搜重跑）；工具栏一键切换「演示脱敏模式」，渲染层实时遮罩敏感列值防截屏/投屏泄密；
- **AI SQL 助手采样与脱敏**：发送裁剪后的 3–15 张表 DDL + 目标表最多 3–5 行采样数据给主壳 `atelier-ai`；内置敏感列名自动掩码（`password/token/secret/phone/id_card/email` → `***`），支持按连接切换「仅发 DDL」或 `ai_exclude = true` 彻底禁用；
- **本地只读 MCP Server**：仅绑定 `127.0.0.1` + Token 鉴权 + 强制 `READ ONLY` 事务与返回行数上限，绝不暴露 `atelier-vault` 凭据。
- **主壳系统协同（见 [rfc_06_host_platform.md](./rfc_06_host_platform.md)）**：连接资产接入主壳统一 `Project / Env` 视图、遵守 `NetworkProfile`（含企业私有 CA 信任库）、大表迁移与导入导出上报主壳「任务中心」，连接配置随 `atelier-sync` 双端加密同步。

---

## 5. Phase 2 交付节奏（已确认定稿）

| 批次 | 正式交付清单 |
| :--- | :--- |
| **Phase 2 首发（主力全量平替 Navicat + DBX）** | 1. 二级微内核主控 + **首批 6 大动态驱动包**（`drv-postgres`、`drv-mysql`、`drv-sqlite`、`drv-redis`、`drv-clickhouse`、`drv-mongodb`）<br>2. 生产安全护栏 + 一键只读锁 + 复用 `mod-ssh` 隧道 + **全自动 SQL 执行审计历史 & 演示脱敏模式**<br>3. **可视化表结构设计器** + **结构对比与同步（Structure Diff & Sync）** + **数据对比同步（Data Diff）** + **跨库流式数据传输（Data Transfer）**<br>4. SQL 编辑器（补全、格式化、多句选中运行、多结果集 Pin）+ **积木式无 SQL 筛选条** + **外键穿透 & 竖排 Row Inspector（时间戳自动换算/JSON 美化）** + **跨库对象与数据全局搜索（Find in DB）**<br>5. 单元格 Staged Diff 安全编辑 + **Excel/CSV/JSON/SQL 导入导出向导** + 大 SQL 流式执行 + **超大库原生 Dump 桥接**<br>6. **实时会话/锁阻塞/慢查询 & Redis BigKeys 救火诊断面板**<br>7. **可视化 ER 图（`GraphSurface`）** + **AI SQL 助手（DDL + 3~5 行脱敏采样）** + **本地只读 MCP Server** + 知识库双向联动 |
| **Phase 2.5 研发增强与扩展驱动** | 1. **DDL 一键生成实体代码（Rust / Go / Java / TS / Python）** + **Faker 测试数据生成器**<br>2. **聚合结果快速图表（Quick Chart，可插图至知识库）** + **定时备份/巡检任务计划（Automation）**<br>3. 扩展动态驱动上架：`drv-duckdb`（本地 CSV/Parquet/JSON 零导入查询）、`drv-mssql`、`drv-elasticsearch`、`drv-oracle` 等 |
