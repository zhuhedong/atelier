# Atelier

> Rust 原生微内核个人工作台（macOS + Windows 双端，基于 **GPUI**，全动态按需下载 Sidecar 应用与数据库驱动）

[![Architecture](https://img.shields.io/badge/Arch-Microkernel%20%2B%20Sidecars-blue)](docs/architecture/implementation_plan.md)
[![UI](https://img.shields.io/badge/UI-GPUI%200.2.2-orange)](docs/adr/001-ui-framework.md)
[![Multi-Agent Plan](https://img.shields.io/badge/Plan-PLAN.md%20%2B%20AGENTS.md-green)](PLAN.md)

## 项目概览

**Atelier** 将日常高频研发运维工具聚合在统一的原生桌面启动台下，并通过**动态 Sidecar 进程隔离 + 按需从 GitHub Public Releases 下载安装**保持极低常驻内存与跨平台一致性：

1. **知识聚合 (`mod-knowledge`)**：多 Space 本地 Markdown 双链、微信/GitHub/博客/RSS 全量采集（防洪峰 `primed` 守卫）、5 色 Text-Quote 划线、可执行 `atelier:ssh` / `atelier:db` Runbook、CJK 一元+二元 FTS5 + 远程 AI RAG（`ai_exclude` 隐私硬隔离）、本地 MCP Server。
2. **SSH & 4A 终端 (`mod-ssh`)**：纯 Rust `russh` + `russh-sftp` + `portable-pty` / `alacritty_terminal` 本地 Shell、企业级 **4A / UGate Portal 交互式菜单 Expect + 内置 RFC 6238 TOTP 自动穿透**、Compose Bar、多机同步广播（三重防呆）、Highlight Sets、双形态 SFTP + Zmodem (`rz`/`sz`)、轻量 `/proc` 监控（4A 自动静默）与跨模块隧道服务。
3. **数据库工作室 (`mod-db` + 6 大动态驱动 `drv-*`)**：二级微内核（主控零内置重驱动），融合 DBX + Navicat + DataGrip 核心能力（PG / MySQL / SQLite / Redis / ClickHouse / MongoDB 独立动态驱动包）。
4. **RDP 远程桌面 (`mod-rdp`)**：纯 Rust `IronRDP` + Shared Memory 零拷贝双缓冲脏矩形流 + macOS `Cmd→Ctrl` 映射 + 本机客户端一键兜底。
5. **主壳底座 (`atelier-desktop` + 平台 Crates)**：Vault 凭据保险箱、远程 AI 网关、GitHub Releases 动态模块管理器（SHA-256 + Ed25519 + 回滚）、Mac ↔ Windows 端到端加密同步（`atelier-sync`）、毫秒级全局搜索、Project/Env 视图、网络分流、任务中心与纯本地开发微工具。

## 多智能体协同与完整开发计划

> 完整进度、剩余并行任务拆解（Tracks A–F）、目录边界与已踩坑备忘全部维护在仓库根目录：
> - **[`PLAN.md`](PLAN.md)** — 完整工程开发计划与任务看板
> - **[`AGENTS.md`](AGENTS.md)** — 多智能体（Antigravity / Claude Code / Codex / Cursor 等）防冲突协作规范

## 当前已完成 Crates（15 个 Crate，全工作区测试通过）

- **底座与协议**：`atelier-protocol`、`atelier-ipc`、`atelier-vault`、`atelier-ai`、`atelier-modman`、`atelier-sync`、`atelier-host-core`、`atelier-db-proto`
- **核心 Sidecar 引擎**：`mod-knowledge`、`mod-ssh`、`mod-rdp`、`mod-demo`
- **桌面主壳与原型参考**：`atelier-desktop`（正式 GPUI 主壳）、`poc-gpui`、`poc-cpui`

## 快速运行（Windows & macOS 通用）

```bash
# 运行全部 15 个 Crate 的自动化测试
cargo test --workspace

# 静态检查（零警告目标）
cargo clippy --workspace --all-targets

# 构建并启动正式 GPUI 主壳与 Sidecar
cargo build --release -p mod-demo -p mod-knowledge -p mod-ssh -p mod-rdp -p atelier-desktop
./target/release/atelier-desktop      # Windows: .\target\release\atelier-desktop.exe
```

## 封版架构文档（v1.1）

所有详细架构设计位于 [`docs/architecture/`](docs/architecture/)：
- [总体架构蓝图 (`implementation_plan.md`)](docs/architecture/implementation_plan.md)
- [RFC-01：微内核通信与 UI 协议](docs/architecture/rfc_01_protocol.md)
- [RFC-02：`mod-knowledge` 知识聚合](docs/architecture/rfc_02_knowledge.md)
- [RFC-03：`mod-ssh` 远程终端与 4A 穿透](docs/architecture/rfc_03_ssh.md)
- [RFC-04：`mod-db` 数据库工作室与动态驱动](docs/architecture/rfc_04_db.md)
- [RFC-05：`mod-rdp` 远程桌面](docs/architecture/rfc_05_rdp.md)
- [RFC-06：主壳系统级能力闭环](docs/architecture/rfc_06_host_platform.md)
- [ADR-001：GPUI 正式选型决策](docs/adr/001-ui-framework.md)
