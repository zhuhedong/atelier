<img src="docs/design/brand/app-icon.svg" width="96" alt="Atelier 应用图标">

# Atelier

> Rust 原生微内核个人工作台（macOS + Windows 双端，基于 **GPUI**，全动态按需下载 Sidecar 应用与数据库驱动）

[![Architecture](https://img.shields.io/badge/Arch-Microkernel%20%2B%20Sidecars-blue)](docs/architecture/implementation_plan.md)
[![UI](https://img.shields.io/badge/UI-GPUI%200.2.2-orange)](docs/adr/001-ui-framework.md)
[![Tracks](https://img.shields.io/badge/Phase%201%20%26%202-All%20Completed-brightgreen)](PLAN.md)
[![CI](https://img.shields.io/badge/CI-Windows%20%2B%20macOS-informational)](.github/workflows/ci.yml)

## 项目概览

**Atelier** 将日常高频研发运维工具聚合在统一的原生桌面启动台下，并通过**动态 Sidecar 进程隔离 + 按需从 GitHub Public Releases 下载安装**保持极低常驻内存与跨平台一致性：

1. **知识聚合 (`mod-knowledge` + `views/knowledge.rs`)**：多 Space 本地 Markdown 双链、实时双栏编辑预览、TOC 目录大纲、本地图片防越界渲染、外部文件变更监听与一键磁盘热同步、微信/GitHub/博客/RSS 全量采集与未读流（SSRF 防护 + 防洪峰）、5 色 Text-Quote 划线、双链关系图谱、可执行 `atelier:ssh` / `atelier:db` Runbook 派发、CJK FTS5 + 语义向量 RRF 混合检索与远程 AI RAG（`ai_exclude` 隐私硬隔离）、本地异步 HTTP MCP Server。
2. **SSH & 4A 终端 (`mod-ssh` + `views/ssh.rs`)**：纯 Rust `russh` + `russh-sftp` + `portable-pty` / `alacritty_terminal` 本地 Shell、企业级 **4A / UGate Portal 交互式菜单 Expect + 内置 RFC 6238 TOTP 自动穿透**、字号调节/历史滚屏/终端内搜索/双终端并排对比、Compose Bar、多机同步广播（三重防呆）、Highlight Sets、双形态 SFTP（上传/下载/新建目录/删除/在线编辑）+ 完整 Zmodem (`rz`/`sz`) 协议状态机、AI 脱敏报错诊断（一键转 Runbook）、轻量 `/proc` 监控（4A 自动静默）与跨模块隧道服务 (`TunnelBroker`)。
3. **数据库工作室 (`mod-db` + 6 大动态驱动 `drv-*` + `views/database.rs`)**：二级微内核（`mod-db` 与主壳严格零重型远端 DB 驱动），通过 stdio 协议按需拉起独立动态驱动包（SQLite / PostgreSQL + 纯 Rust TLS / MySQL / Redis + `rediss://` TLS / ClickHouse / MongoDB）；提供连接编辑与测试（Vault 加密凭据 + SSH 隧道 + 缺驱动一键热装）、多查询 Tab、SQL 格式化与 Schema 智能补全、只读 `EXPLAIN`、只读锁与演示脱敏、生产防呆护栏、虚拟化结果网格与积木筛选、Staged Diff 事务预览与提交、竖排 Row Inspector、表设计器、结构对比、数据对比（DataDiff）与跨库迁移（DataTransfer）、ER 关系图、6 语言实体代码生成、Faker / 多格式导出、JSONL 审计历史、AI SQL 助手与本地只读 DB MCP Server。
4. **RDP 远程桌面 (`mod-rdp` + `views/rdp.rs`)**：纯 Rust `IronRDP` + Shared Memory 零拷贝双缓冲脏矩形流 + 独立原生系统窗口 + `CLIPRDR` 双向图文剪贴板 + `MS-RDPEDISP` 动态分辨率 + `RDPDR` 单目录安全隔离 + macOS `Cmd→Ctrl` 映射 + SSH 3389 隧道 + 本机 `mstsc`/Windows App 兜底。
5. **主壳平台底座 (`atelier-desktop` + 平台 Crates)**：通用双视图分屏引擎与真实场景预设持久化、Vault 凭据保险箱（Argon2id + ChaCha20-Poly1305 + 最小权限 Scope）、可编辑远程 AI 网关与按场景模型路由、本地 MCP 控制面板、GitHub Public Releases 动态模块热装/回滚/卸载与主程序更新检查（SHA-256 + Ed25519 验签）、Mac ↔ Windows 端到端加密同步（网盘目录/WebDAV/私有 Git 目录 + 定时自动同步 + 一键加密灾备）、Stage-1 + Stage-2 全局命令面板、网络分流、Sidecar 进程诊断与任务中心、9 合 1 开发微工具（JSON/时间戳/JWT/Base64/UUID/Cron/URL/正则/HTTP 调试器）。

## 完整工作区结构（23 个 Crate · Phase 1 & 2 全部完成）

- **底座与协议（8）**：`atelier-protocol`、`atelier-ipc`、`atelier-vault`、`atelier-ai`、`atelier-modman`、`atelier-sync`、`atelier-host-core`、`atelier-db-proto`
- **核心 Sidecar 模块（5）**：`mod-knowledge`、`mod-ssh`、`mod-db`、`mod-rdp`、`mod-demo`
- **数据库动态驱动 Sidecar（7）**：`drv-common`、`drv-sqlite`、`drv-postgres`、`drv-mysql`、`drv-redis`、`drv-clickhouse`、`drv-mongodb`
- **桌面主壳与原型参考（3）**：`atelier-desktop`（正式 GPUI 主壳）、`poc-gpui`、`poc-cpui`
- **CI / Public Releases 自动化**：`.github/workflows/ci.yml`、`.github/workflows/release-host.yml`、`.github/workflows/release-modules.yml`、`scripts/package_module.py`

## 快速构建与验证（Windows & macOS 通用）

```bash
# 1. 全工作区零警告静态检查
cargo clippy --workspace --all-targets --locked -- -D warnings

# 2. 构建内置 Demo SQLite 驱动并运行全部 23 个 Crate 测试（494 passed）
cargo build -p drv-sqlite --locked
cargo test --workspace --locked

# 3. 验证 CI 打包与 Ed25519 签名脚本（零额外 Python 依赖）
python3 -m unittest discover -s scripts -p "test_*.py" -v

# 4. Release 构建桌面主壳与全部 Sidecar / 驱动
cargo build --release --workspace --locked
./target/release/atelier-desktop      # Windows: .\target\release\atelier-desktop.exe
```

## 架构与设计文档

- 工程总计划与协作规范：[`PLAN.md`](PLAN.md) · [`AGENTS.md`](AGENTS.md)
- 封版架构文档（v1.1，[`docs/architecture/`](docs/architecture/)）：
  - [总体架构蓝图 (`implementation_plan.md`)](docs/architecture/implementation_plan.md)
  - [RFC-01：微内核通信与 UI 协议](docs/architecture/rfc_01_protocol.md)
  - [RFC-02：`mod-knowledge` 知识聚合](docs/architecture/rfc_02_knowledge.md)
  - [RFC-03：`mod-ssh` 远程终端与 4A 穿透](docs/architecture/rfc_03_ssh.md)
  - [RFC-04：`mod-db` 数据库工作室与动态驱动](docs/architecture/rfc_04_db.md)
  - [RFC-05：`mod-rdp` 远程桌面](docs/architecture/rfc_05_rdp.md)
  - [RFC-06：主壳系统级能力闭环](docs/architecture/rfc_06_host_platform.md)
  - [ADR-001：GPUI 正式选型决策](docs/adr/001-ui-framework.md)
- 界面设计规范 v3（已定稿并全量落地至 `atelier-desktop`）：[`docs/design/README.md`](docs/design/README.md)
