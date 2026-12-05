# AGENTS.md — Atelier 多智能体协作指南

欢迎参与 **Atelier**（macOS + Windows 双端原生 Rust 微内核个人工作台）协同开发。无论你是 **Antigravity、Claude Code、Codex、Cursor 还是 Gemini CLI**，在修改代码前请遵守以下约定：

## 1. 必读上下文（按顺序）
1. [`PLAN.md`](PLAN.md) — 全局开发计划、当前已完成 Crate 清单、**并行分工表（Tracks A–F）** 与 **已踩坑技术备忘**。
2. [`docs/adr/001-ui-framework.md`](docs/adr/001-ui-framework.md) — 已冻结的 UI 框架选型（官方 GPUI `0.2.2` + `gpui-component 0.5.1`）。
3. 你所认领 Track 对应的封版 RFC（位于 [`docs/architecture/`](docs/architecture/)）。

## 2. 多智能体防冲突协作规范
- **按 Track 认领边界**：优先从 `PLAN.md` 第 4 节选择一个尚未完成的 Track（`A` / `B` / `C` / `D` / `E` / `F`），尽量只在对应 Track 的**独占目录/文件**内开发。
- **使用独立分支开发**：每个智能体/任务从 `main` 切出清晰分支（如 `feat/track-a-mod-db`、`feat/track-b-mod-rdp`、`feat/track-c-ui-knowledge-ssh`、`feat/track-e-ci`），完成后再合并回 `main`。
- **最小化公共文件改动**：
  - 编辑根 [`Cargo.toml`](Cargo.toml) 时只做追加行，不要随意重排或升级已验证的 workspace 依赖版本；
  - 扩展 `atelier-desktop` UI 时，将各模块状态封装到独立视图模块（`views/*.rs`），减少对 `crates/atelier-desktop/src/app.rs` 的大面积修改。
- **完成后同步更新 `PLAN.md`**：勾选你在 `PLAN.md` 中完成的 `[x]` 项并注明测试结果，方便下一个智能体无缝接力。

## 3. 不可破坏的工程与安全红线
- **零重驱动入主控**：`crates/mod-db` 不得直接编译 PostgreSQL / MySQL / Redis / MongoDB / ClickHouse 等重型驱动；所有引擎必须作为独立动态 Sidecar 放在 `crates/drivers/drv-*` 并实现 `atelier-db-proto`。
- **隐私与安全不可妥协**：
  - `ai_exclude: true` 的笔记与数据库连接严禁流向远程 AI API；
  - 凭据只能通过 `atelier-vault` 按最小权限 `SecretScope` 读取，严禁明文落盘或写日志；
  - 知识库派发到 SSH 的命令默认只填入输入行/Compose Bar，绝不静默自动执行高危指令；
  - RDP `RDPDR` 磁盘映射默认关闭，动态帧渲染必须调用 `window.drop_image` 释放旧纹理。
- **跨平台（macOS + Windows）编译兼容**：避免引入强依赖 OpenSSL 或 `aws-lc-rs` 的 crate 特性，优先使用纯 Rust + `ring` + `rustls`（详见 `PLAN.md` 第 5 节）。

## 4. 提交前必跑检查清单
每次提交或 PR 前**必须**本地验证全部通过：
```bash
cargo test --workspace
cargo clippy --workspace --all-targets
```
保证 **100% 测试通过** 且 **0 新增编译/Clippy 警告**。
