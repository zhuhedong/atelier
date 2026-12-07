# Atelier — Rust 原生微内核个人工作台总体架构蓝图（v1.1 终极封版）

> [!TIP]
> **方案状态：v1.1 终极封版（待命启动 Phase 0）**。项目定名为 **`Atelier`**（Crate 前缀 `atelier-*`），经过端到端完整性复盘后，全套 6 份核心 RFC 均已定稿归档：
> - **RFC-01（已定稿）**：[rfc_01_protocol.md](./rfc_01_protocol.md) — `atelier-protocol` 与 `atelier-ipc`（SchemaUI 18 语义原语、Tier-2 高频 Surface、背压流控、Shared Memory 与 `GraphSurface`）
> - **RFC-02（已定稿）**：[rfc_02_knowledge.md](./rfc_02_knowledge.md) — `mod-knowledge` 知识聚合（融合 `zhi-stack` 实战基因 + 多 Space + RSS 全量落盘 + 远程 RAG + 可执行 Runbook）
> - **RFC-03（已定稿）**：[rfc_03_ssh.md](./rfc_03_ssh.md) — `mod-ssh` 远程终端（平替 Xshell + FinalShell/Electerm + 4A/UGate 交互穿透 P0 + 多终端广播 + 隧道服务）
> - **RFC-04（已定稿）**：[rfc_04_db.md](./rfc_04_db.md) — `mod-db` 数据库工作室（融合 DBX + Navicat + DataGrip + 首批 6 大全动态驱动包）
> - **RFC-05（已定稿）**：[rfc_05_rdp.md](./rfc_05_rdp.md) — `mod-rdp` 远程桌面（IronRDP + Shared Memory 零拷贝帧流 + 系统客户端兜底）
> - **RFC-06（已定稿）**：[rfc_06_host_platform.md](./rfc_06_host_platform.md) — `atelier-host-core` 主壳系统级闭环（自更新/首启引导、Vault 生物识别锁屏、布局持久化与场景预设、多进程诊断日志台、跨 App 统一项目视图、代理分流与私有 CA、E2E 同步、终端防抢占快捷键）
> - **RFC-07（已定稿）**：[rfc_07_sync_service.md](./rfc_07_sync_service.md) — `atelier-sync-server` 多人零知识数据保留、L1/L2/L3 全量增量同步、不可变审计留存与 URL Fragment 安全分享链接服务

---

## 1. 已对齐的核心设计决策

| 决策维度 | 最终确定方向 |
| :--- | :--- |
| **项目名称** | **`Atelier`**（Crate 前缀 `atelier-*`） |
| **目标平台** | **Phase 1 起同步支持 macOS（Apple Silicon / Intel）+ Windows（x64）**，双端均有真机实测条件 |
| **UI 框架策略** | **Phase 0 先做 GPUI vs CPUI 最小 PoC 对比**，在 macOS + Windows 真机实测后定型 |
| **整体架构路线** | **路线 A：彻底微内核**——主壳仅含启动台、通用原生 UI 视图原语、凭据库、AI 网关与模块管理器；**所有业务 App 均作为按需动态下载的 Sidecar 模块运行**，同时保留单一主窗口 Tab/Dock 分屏 + 独立弹窗聚合体验 |
| **模块分发体系** | **GitHub 公开仓库（Public）Releases 静态清单**（`registry.json` + 平台产物 `.tar.zst` + `SHA-256` + `Ed25519` 签名校验 + 内置 HTTP 代理/自定义镜像加速） |
| **Phase 1 首发闭环** | 微内核主壳 + 模块动态下载管理器 + **`mod-knowledge`（知识聚合）** + **`mod-ssh`（SSH 终端）** |
| **Phase 2 扩展规划** | **`mod-db`（对标 DBX，且所有数据库驱动全部做成按需动态下载包）** + **`mod-rdp`（原生内嵌 + 系统客户端兜底）** |
| **AI / RAG 引擎** | **远程 API 模式**（统一兼容 OpenAI / Claude / Gemini 协议，供知识聚合 RAG、SSH 报错诊断与 DB AI SQL 助手共用） |
| **全局横切底座能力** | **Mac ↔ Windows 端到端加密配置/凭据同步（`atelier-sync`）** + **统一后台任务中心（Task Center）** + **启动台轻量开发微工具（JSON/时间戳/JWT/Base64/Cron/UUID）** |

---

## 2. 彻底微内核总体架构（Host Primitives + Dynamic Sidecars）

### 2.1 为什么用「统一原生 UI 原语 + Sidecar」而非 `.dll/.dylib`？
1. **规避 Rust 无稳定 ABI 的致命坑**：不同时期编译的 Rust 动态库无法跨版本安全共享 GPUI/CPUI 组件树，且 macOS Gatekeeper 对动态加载第三方 `.dylib` 审查苛刻。
2. **同时获得“统一聚合体验”与“动态按需下载”**：主壳使用原生 UI 渲染所有视图（主窗口内自由分屏、Tab 切换、拖拽弹出独立窗口），所有重型业务协议与驱动运行在独立下载的 Sidecar 子进程中——**既能热更新、零主包膨胀，又能实现进程级崩溃隔离**。

### 2.2 系统分层架构图

```mermaid
flowchart TD
    subgraph Host["Atelier Host 主壳 (轻量安装体 ~15-25MB, 零重型业务依赖)"]
        direction TB
        subgraph UILayer["原生 UI 渲染层 (Phase 0 对比后定型: GPUI 或 CPUI)"]
            Launcher["总启动台 / 全局搜索 / 开发微工具 (Cmd/Ctrl+K)"]
            Workspace["Dock / Tab 分屏 & 多窗口管理器"]
            StoreUI["模块市场 & 统一后台任务中心 (Task Center)"]
            Primitives["通用高性能 UI 原语: Editor / Terminal / DataGrid / CanvasFrame / Graph / SchemaUI"]
        end

        subgraph Kernel["微内核基础服务 (atelier-host-core)"]
            ModMan["atelier-modman (GitHub Releases 拉取/验签/热管理)"]
            Broker["IPC & Action Broker (UDS / Named Pipe + 共享内存)"]
            SearchIdx["轻量本地目录索引 (Stage-1 毫秒级检索缓存)"]
            Vault["atelier-vault (macOS Keychain / Windows Credential Manager + 密文库)"]
            Sync["atelier-sync (Mac<->Win 零明文 E2E 加密同步)"]
            AIGw["atelier-ai (远程 API 网关: OpenAI / Claude / Gemini)"]
        end
    end

    subgraph Modules["动态下载的 Sidecar 模块 (Atelier/modules/)"]
        ModKnow["mod-knowledge (笔记/双链/RSS剪藏/速查/RAG)"]
        ModSsh["mod-ssh (russh + 跳板机 + SFTP + 本地PTY)"]
        ModDb["mod-db (DBX风格主控: SQL历史/AI助手/Diff/ER/MCP)"]
        ModRdp["mod-rdp (IronRDP 解码 -> 共享内存帧流)"]
    end

    subgraph DbDrivers["动态下载的数据库驱动包 (二级微内核)"]
        DrvPg["drv-postgres"]
        DrvMy["drv-mysql"]
        DrvLite["drv-sqlite"]
        DrvRedis["drv-redis"]
        DrvDuck["drv-duckdb / clickhouse / mongo ..."]
    end

    UILayer --> Kernel
    Broker <-->|"本地 IPC (MsgPack)"| ModKnow
    Broker <-->|"本地 IPC + Raw PTY Stream"| ModSsh
    Broker <-->|"本地 IPC (分页数据窗口)"| ModDb
    Broker <-->|"本地 IPC + Shared Memory 帧缓冲"| ModRdp

    ModDb <-->|"统一 DbDriverProtocol"| DrvPg
    ModDb <-->|"统一 DbDriverProtocol"| DrvMy
    ModDb <-->|"统一 DbDriverProtocol"| DrvLite
    ModDb <-->|"统一 DbDriverProtocol"| DrvRedis
    ModDb <-->|"统一 DbDriverProtocol"| DrvDuck
```

---

## 3. 核心协议与低延迟交互设计（`atelier-protocol`）

彻底微内核成败的关键，在于**既不让 IPC 拖慢原生交互手感，又不让主壳被具体业务写死**。我们采用「两层视图协议 + 本地高频托管」方案：

### 3.1 两层 UI 协议设计

| 协议层级 | 承载组件 | 交互延迟机制 | 适用场景 |
| :--- | :--- | :--- | :--- |
| **Tier 1：声明式控件树 (`SchemaUI`)** | 侧边树（目录/资产/DB Schema）、表单、工具栏、列表、弹窗、通知、卡片 | Sidecar 发送轻量增量 Patch，主壳按原生主题渲染并回传用户事件 | 设置页、连接配置表单、侧边资产树、模块市场、知识图谱控制栏 |
| **Tier 2A：`EditorSurface`** | 代码 / Markdown 编辑器（Rope + Tree-sitter + Markdown 预览） | **按键编辑 100% 在主壳本地 0 延迟执行**；Sidecar 仅处理读写盘、双链解析、补全候选项 | 知识库 Markdown 写作、SQL 编辑器、Runbook 编辑 |
| **Tier 2B：`TerminalSurface`** | 终端仿真网格（主壳内嵌 `alacritty_terminal` 状态机） | **`mod-ssh` 仅转发原始字节流**，ANSI 解析、滚动缓冲、选区复制均在主壳 120fps 本地执行 | SSH 会话、本地 Shell，未来直接复用于 Docker / K8s Exec |
| **Tier 2C：`DataGridSurface`** | 百万行虚拟化数据表格 | 主壳仅按可视区域向 `mod-db` 请求窗口切片（`FetchWindow`），内联编辑先在本地暂存 Diff | SQL 查询结果集、Redis Key 浏览器、CSV/Parquet 预览 |
| **Tier 2D：`CanvasFrameSurface`** | 实时像素/纹理画布 | **Shared Memory 环形缓冲 + IPC 脏矩形通知**，避免跨进程序列化拷贝像素 | `mod-rdp` 远程桌面（30–60 FPS）、未来 VNC |

### 3.2 核心协议契约草案（`atelier-protocol`）

为防止后期模块增多导致协议膨胀，主壳与所有 Sidecar 统一使用一套强类型、版本化（`host_api: u16`）的双向消息模型：

```rust
/// Host -> Sidecar 指令
pub enum HostToModule {
    /// 启动握手：通告主壳 API 版本、数据目录、平台信息
    Handshake { host_api: u16, data_dir: String, locale: String },
    /// 生命周期与视图挂载
    OpenView { view_id: ViewId, route: String, params: serde_json::Value },
    CloseView { view_id: ViewId },
    /// Tier-1 控件交互事件回传
    UiEvent { view_id: ViewId, node_id: String, event: UiEventKind },
    /// Tier-2 高频 Surface 回传（例如终端键入字节、表格分页请求、编辑器保存/补全请求）
    SurfaceInput { view_id: ViewId, surface_id: String, input: SurfaceInputKind },
    /// Stage-2 深度搜索请求与跨 App 联动动作
    SearchQuery { req_id: u64, query: String, limit: usize },
    InvokeAction { req_id: u64, action: WorkbenchAction },
    /// 主壳异步响应（凭据授权结果、远程 AI API 响应等）
    HostResponse { req_id: u64, result: HostResponsePayload },
}

/// Sidecar -> Host 上报与渲染指令
pub enum ModuleToHost {
    /// 注册模块元信息、命令、支持联动动作与权限声明（如仅请求 ssh 凭据）
    Register(ModuleManifest),
    /// 向主壳 Stage-1 本地搜索索引推送增量目录项（保证未启动时也能秒搜）
    UpsertSearchCatalog { items: Vec<CatalogSearchEntry>, removed_ids: Vec<String> },
    /// Tier-1 增量更新界面节点树（Patch 模型，避免整树重传）
    UiPatch { view_id: ViewId, ops: Vec<UiPatchOp> },
    /// Tier-2 专用高速流（原始 PTY 输出、表格切片、共享内存 RDP 脏矩形坐标）
    SurfaceUpdate { view_id: ViewId, surface_id: String, update: SurfaceUpdateKind },
    /// 向主壳申请能力：查授权凭据、调用远程 AI API、向其他模块派发联动动作
    HostRequest { req_id: u64, request: HostRequestKind },
}
```

### 3.3 IPC 传输与开发态双模式
- **传输层**：基于跨平台本地通信（macOS 为 Unix Domain Socket，Windows 为 Named Pipe），避免监听 TCP 端口引发冲突或触发 Windows 防火墙拦截；消息帧采用长度前缀 + `MessagePack`（或 `postcard`）全双工多路复用（支持 Request/Response 与流式 Push）。
- **开发调试友好机制**：定义统一 `ModuleTransport` Trait——**发布态**走 `SidecarIpcTransport`，**本地开发态**可通过 Feature Flag 切换为 `InProcessTransport`（内存通道直连），方便单进程断点联调。

### 3.4 毫秒级全局搜索（解决 Sidecar 懒加载痛点）
未打开的模块默认**懒加载（不启动进程、0 内存占用）**。为确保按下 `Cmd/Ctrl + K` 时仍能秒搜所有模块资产，采用**两阶段搜索架构**：
- **Stage 1（< 10ms，主壳本地零 IPC）**：主壳维护极轻量本地目录缓存（已安装/可下载模块、SSH/RDP 主机名与标签、DB 连接名与高频表缓存、知识标题/标签/速查命令名），按键即刻出结果。
- **Stage 2（异步流式追加，50~300ms）**：并发向已激活的 Sidecar（如 `mod-knowledge` 正文 FTS5 全文搜索、或远程 AI 语义召回）查询并流式合并结果。

### 3.5 最小权限凭据机制（`atelier-vault`）
- 主密钥托管在操作系统原生安全区（**macOS Keychain** / **Windows Credential Manager**），主壳本地以 AEAD（`ChaCha20-Poly1305`）加密存储各类凭据。
- Sidecar **禁止遍历整个保险箱**，仅能按声明的 Scope 按需请求已授权凭据（例如 `mod-ssh` 只能获取绑定给 SSH 资产的密钥/口令，无权读取远程 AI API Key 或数据库密码）。

### 3.6 全局横切底座能力（主壳内置，所有模块共享）
1. **`atelier-sync`（Mac ↔ Windows 端到端加密同步）**：
   - 将 SSH 主机清单、4A 网关模板、DB 连接资产、工作区快捷键/主题以及经加密的 `atelier-vault` 凭据库，使用用户主同步口令经 **Argon2id + ChaCha20-Poly1305** 封装为纯密文快照（支持冲突三方合并与版本保留）；
   - 支持用户自行对接任意同步后端：**私有 Git 仓库 / WebDAV / S3(Cloudflare R2) / 本地网盘同步文件夹（iCloud / OneDrive）**，零自建服务端、零明文外泄。
2. **统一后台任务中心（Task Center）**：
   - 启动台顶栏常驻轻量进度胶囊，通过 `atelier-protocol` 统一汇报所有模块的后台长任务（模块下载、RSS 抓取、远程 Embedding 增量索引、SFTP/Zmodem 传输、跨库 Data Transfer、大 SQL 导入导出、E2E 同步），支持查看实时日志、暂停与取消。
3. **启动台内置轻量开发微工具（Dev Micro-Tools）**：
   - 零外部依赖纯 Rust 实现，在 `Cmd/Ctrl+K` 面板一键即用：JSON 格式化与校验、Unix 秒/毫秒时间戳互转、JWT Payload 解码、Base64/URL 编解码、Cron 表达式下 N 次触发预览、UUID/ULID 批量生成。

---

## 4. 模块动态下载与分发体系（`atelier-modman` + GitHub Releases）

### 4.1 模块目录与清单规范
通过 GitHub Actions 自动构建并发布各模块产物，同时自动生成托管于 Release/Pages 的 `registry.json`：

```json
{
  "schema_version": 1,
  "updated_at": "2026-12-05T12:00:00Z",
  "modules": [
    {
      "id": "mod-ssh",
      "kind": "app",
      "name": "SSH & Terminal",
      "version": "0.1.0",
      "host_api": "^1.0",
      "description": "SSH2 客户端、跳板机、端口转发与 SFTP 文件浏览",
      "requires": [],
      "artifacts": {
        "aarch64-apple-darwin": {
          "url": "https://github.com/<owner>/<repo>/releases/download/mod-ssh-v0.1.0/mod-ssh-darwin-arm64.tar.zst",
          "size_bytes": 4210000,
          "sha256": "<hex>",
          "signature": "<ed25519-base64>"
        },
        "x86_64-pc-windows-msvc": {
          "url": "https://github.com/<owner>/<repo>/releases/download/mod-ssh-v0.1.0/mod-ssh-win-x64.tar.zst",
          "size_bytes": 4580000,
          "sha256": "<hex>",
          "signature": "<ed25519-base64>"
        }
      }
    }
  ]
}
```

### 4.2 下载、校验、安装与跨平台落地细节
```mermaid
sequenceDiagram
    participant U as 用户 (模块市场)
    participant M as atelier-modman
    participant GH as GitHub Releases (支持代理/镜像)
    participant FS as 本地模块目录

    U->>M: 点击安装 mod-ssh (或 drv-postgres)
    M->>M: 校验 host_api 版本兼容 & 自动解析前置依赖
    M->>GH: 流式下载对应架构 .tar.zst (实时回报进度)
    M->>M: 校验 SHA-256 哈希 + 内置公钥验证 Ed25519 签名
    M->>FS: 原子解压至 modules/<id>/<version>/ 并设置执行权限
    M->>M: 启动子进程完成 Handshake (超时则自动回滚上一版本)
    M-->>U: 模块就绪，立即注册入口与命令 (无需重启主壳)
```

- **双端本地存储规范**：
  - **macOS**：`~/Library/Application Support/Atelier/modules/<id>/<version>/`（安装后自动 `chmod +x`；若自编译自用需注意 Gatekeeper quarantine 属性处理，正式公开发布则接入 Apple Developer ID 签名与公证）。
  - **Windows**：`%LOCALAPPDATA%\Atelier\modules\<id>\<version>\`（通过 Job Object 托管子进程，确保主壳退出时不会残留孤儿 Sidecar 进程）。
- **公开仓库 + 网络容灾**：托管于 GitHub Public 仓库零门槛下载；同时内置 HTTP/SOCKS5 代理配置与自定义 Release Mirror 前缀，兼顾国内外网络环境；保留上一个稳定版本目录，新版本握手失败自动秒级回滚。

---

## 5. 各业务模块详细设计

### 5.1 Phase 1 首发模块一：`mod-knowledge`（四位一体知识聚合）
所有内容统一纳入 `KnowledgeItem` 模型，消除信息孤岛：
1. **本地 Markdown 双链笔记**：
   - 以用户指定文件夹的纯 `.md` 文件为单一事实源（兼容 Git / iCloud / Obsidian 等外部工具）；通过 `notify` 监听变更自动解析 Frontmatter、`#tag` 与 `[[双链]]` 关系图。
2. **多源信息采集聚合**：
   - RSS / Atom 订阅定时后台拉取；URL 网页正文抽取转存本地 Markdown（离线可读防 404）；书签归档与本地 PDF/文档文本提取。
3. **开发与运维速查库（与 SSH / DB 深度联动）**：
   - 结构化存储命令片段、SQL 模板、故障排查 Runbook；支持 `{{host}}` / `{{env}}` 参数占位符，点击按钮经由主壳 Action Broker 直接派发到 `mod-ssh` 或 `mod-db`（高危命令强制二次确认）。
4. **混合检索 + 远程 AI RAG 管线**：
   - **词法层**：SQLite FTS5（配合中文分词预处理）精准命中报错栈、命令与术语。
   - **语义层**：文档按标题/段落分块 → 计算内容 Hash 去重增量调用主壳 `atelier-ai` 远程 Embedding API → 存入本地向量表（如 `sqlite-vec`）→ 与词法结果做 **RRF 混合重排**。
   - **问答与隐私护栏**：将 Top-K 切片送入远程 Chat API 生成带精确出处引用的回答（点击跳转原笔记行）；支持在 Frontmatter 标记 `ai_exclude: true`，严禁敏感笔记/内网机密外发至远程 API。

### 5.2 Phase 1 首发模块二：`mod-ssh`（SSH & 本地终端 / SFTP）
- **核心能力**：基于纯 Rust 异步 `russh` 实现 SSH2 连接（密码、私钥/Passphrase、SSH Agent、ProxyJump 多级跳板机、Local/Remote/Dynamic 端口转发）+ `russh-sftp` 侧边文件管理器 + `portable-pty` 本地终端（macOS zsh / Windows PowerShell）。
- **与知识库联动**：终端侧边栏一键召回关联当前主机标签的 Runbook 与速查命令；支持将常用排查命令一键反向沉淀回知识库。
- **为数据库模块赋能**：暴露内部 `CreateTunnel` 能力，Phase 2 的 `mod-db` 可直接复用已有 SSH 资产作为数据库跳板隧道，无需重复配 SSH 密码。

### 5.3 Phase 2 核心模块三：`mod-db` + 全动态数据库驱动（对标 DBX）
参考 **DBX** 的轻量化全能数据库工作室体验，采用 **二级微内核（主控 + 全动态驱动包）**：
- **`mod-db` 主控引擎（零内置重驱动）**：
  - 统一连接与分组管理、自动复用 `mod-ssh` 跳板隧道、SQL 历史与收藏（与知识库 SQL 模板互通）；
  - **AI SQL 助手**（复用主壳 `atelier-ai` 远程 API）：自动提取当前选中表的精简 DDL Schema 作为上下文，支持自然语言生成 SQL、执行计划/报错一键诊断、查询优化；
  - **数据安全编辑**：单元格内联修改先进入本地 Staged Diff 列表（颜色高亮增删改），用户预览生成的事务 SQL 确认后统一提交；
  - **结构可视化与生态扩展**：自动基于主外键生成 ER 图；预留可选的本地 **MCP Server** 接口，便于把选定库只读安全暴露给外部 AI Agent。
- **全动态按需下载驱动家族（`drv-*`）**：
  - 新建某类数据库连接时，若本地尚未安装对应驱动包，自动唤起 `atelier-modman` 几秒下载并热挂载：
    - **第一梯队（高频核心）**：`drv-postgres`、`drv-mysql`（兼 MariaDB）、`drv-sqlite`、`drv-redis`（含专用 Key-Space 树形浏览）
    - **第二梯队（分析/NoSQL）**：`drv-duckdb`（支持拖放本地 CSV / Parquet / JSON 直接 SQL 查询）、`drv-clickhouse`、`drv-mongodb`、`drv-mssql`
    - **第三梯队（按需扩展）**：`drv-elasticsearch`、`drv-oracle` 等。

### 5.4 Phase 2 核心模块四：`mod-rdp`（远程桌面）
- 共享主壳资产管理与 `atelier-vault` 凭据。
- **双模式兼容**：
  - **原生内嵌模式（主力）**：基于纯 Rust `IronRDP`（TLS + CredSSP/NLA + 脏矩形解码 + 键鼠/剪贴板同步），经由 **Shared Memory + `CanvasFrameSurface`** 无缝绘制在工作台 Tab 或独立副屏窗口中。
  - **原生客户端桥接（兜底）**：支持一键调起 Windows `mstsc` 或 macOS Microsoft Remote Desktop / FreeRDP 处理极端兼容场景。

---

## 6. Cargo Workspace 目录规划

```text
atelier/
├── Cargo.toml                        # Workspace 根配置
├── .github/workflows/
│   ├── release-host.yml              # macOS (arm64/x64) + Windows (x64) 主壳构建
│   └── release-module.yml            # 按模块独立构建 Sidecar 产物并自动更新 registry.json
├── crates/
│   ├── atelier-protocol/             # 跨进程 RPC 协议、SchemaUI 定义、Surface 流、DbDriverProtocol
│   ├── atelier-ipc/                  # 跨平台 UDS / Named Pipe + Shared Memory 传输层（含 InProcess 开发态）
│   ├── atelier-vault/                # macOS Keychain / Windows Credential Manager + AEAD 密文库
│   ├── atelier-sync/                 # Mac <-> Windows 端到端加密配置与凭据同步引擎
│   ├── atelier-ai/                   # 远程 AI API 统一客户端（OpenAI / Claude / Gemini + Embedding）
│   ├── atelier-modman/               # GitHub Public Releases 清单拉取、验签、热启停与回滚
│   ├── atelier-host-core/            # 启动台核心、两阶段搜索、任务中心、微工具、Action Broker、布局状态机
│   │
│   ├── poc-gpui/                     # [Phase 0] GPUI + gpui-component 双端 PoC 壳
│   ├── poc-cpui/                     # [Phase 0] CPUI 双端 PoC 壳
│   ├── atelier-desktop/              # [Phase 1+] 定型后的正式主壳桌面程序
│   │
│   ├── mod-knowledge/                # [Phase 1] 动态 Sidecar：知识聚合引擎
│   ├── mod-ssh/                      # [Phase 1] 动态 Sidecar：SSH / SFTP / 本地 PTY 引擎
│   ├── mod-db/                       # [Phase 2] 动态 Sidecar：DBX 风格数据库主控引擎
│   ├── mod-rdp/                      # [Phase 2] 动态 Sidecar：IronRDP 引擎
│   └── drivers/                      # [Phase 2] 全动态数据库驱动 Sidecar 集合（首批 6 引擎）
│       ├── drv-postgres/
│       ├── drv-mysql/
│       ├── drv-sqlite/
│       ├── drv-redis/
│       ├── drv-clickhouse/
│       └── drv-mongodb/
└── docs/
    └── adr/                          # 架构决策记录（含 Phase 0 GPUI vs CPUI 双端评测报告）
```

---

## 7. Phase 0：GPUI vs CPUI 双端最小 PoC 评测方案

在投入正式主壳开发前，用同一套 `atelier-host-core` + `atelier-ipc` + 一个轻量 `mod-demo`（模拟 10,000 条搜索记录、50,000 行表格与 30fps 位图流）分别驱动 `poc-gpui` 和 `poc-cpui`，在 **macOS + Windows 双端** 完成 6 项硬指标打分：

| 评测维度 | 具体验证内容 | 关键淘汰线 |
| :--- | :--- | :--- |
| **1. 双端启动台与搜索** | macOS + Windows 快捷键唤起命令面板，模糊过滤 10,000 条记录 | 输入响应无明显掉帧，双端快捷键行为自然 |
| **2. Dock / Tab 与独立弹窗** | 同窗口分屏挂载多个模拟模块 + 任意面板弹出独立 OS 窗口并实时同步 Sidecar 推送状态 | 双端多窗口事件循环稳定、无死锁或焦点丢失 |
| **3. 中文排版与 IME（重中之重）** | macOS 简体拼音 + Windows 微软拼音/搜狗输入法，在多行编辑器和搜索框中测试选词框跟随、退格、剪贴板、Retina/HiDPI 缩放 | **一票否决项**：若某框架在任一平台中文 IME 严重错位或不可用则直接淘汰 |
| **4. 虚拟表格与终端高频刷新** | 50,000 行 × 20 列表格滚动 + 高频模拟终端日志输出 | 流畅 60fps、内存增长可控 |
| **5. 共享内存帧画布** | 接收 `mod-demo` 通过 Shared Memory 推送的 1280×720 @ 30fps 动态像素帧 | CPU 占用合理，为 Phase 2 RDP 扫清风险 |
| **6. 工程与分发体积** | 主壳二进制体积、空窗/负载内存、双端编译速度、组件生态节省的开发周期 | 形成书面决策报告 `docs/adr/001-ui-framework.md` |

---

## 8. 分阶段里程碑路线图

```mermaid
flowchart LR
    P0["Phase 0: atelier-protocol + atelier-ipc + GPUI/CPUI 双端 PoC 定型"] --> P1["Phase 1: 正式主壳 + GitHub Releases 动态下载 + mod-knowledge + mod-ssh"]
    P1 --> P2["Phase 2: mod-db (对标 DBX) + 全动态 DB 驱动包 + mod-rdp"]
    P2 --> P3["Phase 3: 主题/快捷键/数据同步 + WASM 轻量插件生态"]
```

- **Phase 0（协议与 UI 定型）**：落地 `atelier-protocol` + `atelier-ipc` + `atelier-host-core` 最小骨架 → 完成 `poc-gpui` 与 `poc-cpui` 双端评测 → 锁定唯一主力 UI 框架。
- **Phase 1（双端可日常使用的 MVP 闭环）**：
  - 正式主壳（启动台首页、两阶段全局搜索、Dock/Tab 分屏与弹窗、`atelier-vault`、`atelier-ai` 远程网关、`atelier-modman` 模块市场与 GitHub Releases 动态下载）；
  - 首发并验证动态安装 **`mod-knowledge`**（Markdown 双链、RSS/网页采集、速查库、FTS5 + 远程 Embedding RAG 问答）与 **`mod-ssh`**（SSH/跳板机/SFTP/本地终端 + 知识速查一键联动）。
- **Phase 2（DBX 级数据库工作室 + RDP）**：
  - 发布 **`mod-db`** 主控与第一批全动态驱动包（`drv-postgres` / `drv-mysql` / `drv-sqlite` / `drv-redis`，随后补齐 `drv-duckdb` / `drv-clickhouse` / `drv-mongodb`）；打通 AI SQL 助手、内联 Diff 编辑、SSH 隧道复用与 ER 图；
  - 发布 **`mod-rdp`**（IronRDP + Shared Memory 帧流 + 系统客户端兜底）。
- **Phase 3（打磨与开放扩展）**：
  - 自定义主题/快捷键、配置与知识库加密同步、可选叠加 WASM Component 运行时支持跨平台轻量采集/转换脚本。

---

## 9. 架构设计封版索引（v1.1 Frozen）

> [!TIP]
> 整套 **`Atelier`** 架构蓝图已通过完整性复盘并正式封版（总方案 + 6 份子模块 RFC）。当前保持纯设计状态，等待用户明确指令后再初始化工程并启动 **Phase 0（GPUI vs CPUI 双端 PoC 对比）**。

- [x] **RFC-01**：`atelier-protocol` & `atelier-ipc` 详细设计（[rfc_01_protocol.md](./rfc_01_protocol.md)）— 已定稿
- [x] **RFC-02**：`mod-knowledge` 知识聚合模块（融合 `zhi-stack`）（[rfc_02_knowledge.md](./rfc_02_knowledge.md)）— 已定稿
- [x] **RFC-03**：`mod-ssh` 终端、4A/UGate 跳板机穿透、SFTP/Zmodem 与多终端广播（[rfc_03_ssh.md](./rfc_03_ssh.md)）— 已定稿
- [x] **RFC-04**：`mod-db`（融合 DBX + Navicat + DataGrip）与全动态驱动协议（[rfc_04_db.md](./rfc_04_db.md)）— 已定稿
- [x] **RFC-05**：`mod-rdp` 远程桌面与 Shared Memory 零拷贝帧流（[rfc_05_rdp.md](./rfc_05_rdp.md)）— 已定稿
- [x] **RFC-06**：`atelier-host-core` 主壳系统级能力与完整生命周期（[rfc_06_host_platform.md](./rfc_06_host_platform.md)）— 已定稿

---

## 10. 后续阶段验收标准（进入开发后执行）

- **自动化单测与协议测试**：`atelier-protocol` 编解码与版本兼容测试、`atelier-ipc` 双端并发压测与断线重连测试、`atelier-vault` 加解密 round-trip、`atelier-modman` 验签/损坏包拒绝/自动回滚测试，以及各 Sidecar 引擎独立集成测试（`cargo test --workspace`）。
- **Phase 0 双端实测报告**：产出包含真实数据（冷启动、内存、帧率、中文 IME 截屏/记录）的 GPUI vs CPUI 对比文档。
- **Phase 1 端到端验收**：在干净环境仅安装轻量主壳 → 通过模块市场从 GitHub Releases 动态下载并热加载 `mod-knowledge` 与 `mod-ssh` → 完成「新建笔记/Runbook → 远程 AI RAG 检索 → 一键发往 SSH 终端执行 → 弹窗分屏」完整闭环。
