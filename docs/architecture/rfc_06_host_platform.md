# RFC-06：`atelier-host-core` 主壳系统级能力与完整生命周期设计（定稿）

> [!NOTE]
> 本文档属于 **`Atelier`** 架构设计套件的第 6 份专题，补齐彻底微内核工作台在 **macOS + Windows 双端长期日常使用** 所需的全部系统级闭环能力（返回总览：[implementation_plan.md](./implementation_plan.md)）。

---

## 1. 首次启动引导（Onboarding）与主壳/模块协同升级

### 1.1 轻量 3 步首启向导（化解微内核“空壳感”）
首次安装并打开 `atelier-desktop` 时，展示 3 步可跳过引导：
1. **选择首批模块**：默认预勾 Phase 1 主力组合（`mod-knowledge` + `mod-ssh`），并行从 GitHub Public Releases 下载并验签热安装（实时展示进度与镜像/代理入口）；
2. **初始化首个知识 Space**：选择或新建本地目录（如 `~/AtelierKnowledge`）；
3. **配置安全与扩展**：设置 Vault 解锁方式（系统生物识别 / 主口令），远程 AI API 与 E2E 双端同步可先跳过，随时在设置中开启。

### 1.2 主壳自更新与 `host_api` 兼容性预检
```mermaid
flowchart LR
    Check["检测主壳新 Release"] --> Compat{"校验新主壳 host_api vs 已装模块"}
    Compat -->|"minor 兼容"| UpHost["下载主壳安装包并提示重启生效"]
    Compat -->|"major 跨代变更"| Plan["预检 registry.json 列出需联动升级的模块清单"]
    Plan --> Confirm["用户确认后联动更新主壳 + 对应兼容模块"]
```
- **防升级断链**：绝不出现“主壳升完级，已装的 SSH/知识库全因 API 不兼容打不开”的事故；升级前自动做依赖矩阵预检。
- **macOS 签名实践说明**：由主壳 `atelier-modman` 经 HTTP 自主下载的 Sidecar 二进制不会像浏览器下载那样被打上 `com.apple.quarantine` 标记，设置 `chmod +x` 即可直接执行；GitHub Actions CI 预留 Apple Developer ID 签名与公证环境变量，后续随时一行开启。

---

## 2. Vault 锁屏生命周期与生物识别（Touch ID / Windows Hello）

沿用你在 `zhi-stack` 中验证过的「**知识与凭据分级安全边界**」：
- **锁定策略**：支持配置「空闲 N 分钟自动锁定（默认 15 分钟）」「监听 OS 锁屏/休眠事件立即锁定」以及顶栏手动一键加锁。
- **双端原生生物识别解锁**：
  - **macOS**：接入 `LocalAuthentication`（Touch ID / Apple Watch），失败优雅回退主口令；
  - **Windows**：接入 `Windows Hello`（`UserConsentVerifier`），失败优雅回退主口令。
- **锁定时无缝降级体验**：
  - 本地知识库 `.md` 浏览、编辑与本机 FTS5 全文检索 **完全不受 Vault 锁定影响**；
  - 当新发起 SSH / DB / RDP 建连或调用远程 AI API 需要取密时，原地弹出轻量解锁模态框，通过后**自动续跑原请求不丢上下文**。

---

## 3. 工作区布局持久化、草稿防丢与场景预设

- **连续状态快照（1s 防抖节流落盘）**：
  - 持久化主窗口与全部弹出副屏窗口的坐标、尺寸、Dock/Split 树比例、各 Tab 路由，以及 `EditorSurface` 未保存草稿和 `Compose Bar` 历史。
- **安全重启恢复原则**：
  - **本地内容类 Tab**（知识笔记、SQL 编辑器草稿）：重启后 100% 原样还原；
  - **远程连接类 Tab**（SSH / DB / RDP）：重启后以「**占位未连接态**」保留在原分屏位置，点击「一键连接」才发起网络握手——彻底防止重启软件瞬间误连或批量冲击生产环境！
- **场景预设（Workspace Presets）**：
  - 支持将当前多窗/分屏组合保存为命名场景（例如「生产值班布局」「日常研发布局」「沉浸阅读布局」），通过 `Cmd/Ctrl+Shift+P` 一键切换。

---

## 4. 多进程可观测性：内置模块诊断与统一日志台

彻底微内核 + 二级微内核运行时可能同时托管 6~8 个子进程，内置观测台是保障可维护性的生命线：
- **实时进程健康表**：展示主壳 + 每个活跃 Sidecar 与 `drv-*` 数据库驱动的 `PID`、状态、运行时长、RSS 内存、CPU%、最近心跳/IPC RTT、关联活跃会话数；支持一键「优雅重启 / 强制停止 / 打开实时 stderr 视图」。
- **统一结构化日志汇流**：所有 Sidecar 通过 `tracing` 输出结构化 JSON 日志经主壳汇总写入本机滚动日志文件（默认按大小滚动保留最近 7 天 / 50 MiB），提供按模块/级别搜索界面。
- **一键脱敏诊断包**：排障或提 Issue 时一键打包最近日志与版本矩阵，导出前自动正则脱敏密码、Token、私钥、Authorization 头与自定义敏感词。

---

## 5. 跨 App 统一项目与环境资产视图（防资产割裂）

```mermaid
flowchart TD
    Proj["主壳统一 Project 卡片: 核心交易系统 (env: prod)"]
    Proj --> K["mod-knowledge: 交易系统架构文档 & 线上排查 Runbook"]
    Proj --> S["mod-ssh: prod-trade-01..03 (经 4A UGate)"]
    Proj --> D["mod-db: trade_pg_ro / trade_redis / trade_ch"]
    Proj --> R["mod-rdp: prod-win-ops-01"]
```

- **共享顶层词表**：主壳维护统一的 `Project`（id / name / icon / color）、`Env`（`dev / staging / prod` 统一警戒色带与安全护栏等级）与 `Tags` 词表；各模块在各自配置中仅引用 `project_id` 与 `env`，并经 Stage-1 Catalog 同步给主壳。
- **一屏聚合工作流**：在总启动台点击任意 Project 卡片，即可在同一视图看到该项目下的全部知识文档、Runbook、SSH 主机、数据库连接与 RDP 桌面，支持一键拉起关联排障工作区。

---

## 6. 统一网络代理分流与企业私有 CA 证书库

解决“公网下载/AI 要代理，内网 4A/数据库必须直连，内网服务带私有证书”的真实冲突：
- **统一 `NetworkProfile`（握手下发全量 Sidecar）**：
  - 全局代理配置（直连 / 跟随系统代理 / 手动 HTTP·HTTPS·SOCKS5 代理，凭据存 `atelier-vault`）；
  - **`NO_PROXY` 智能直连规则**：支持域名后缀（`*.corp.internal`）与内网 CIDR（`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`）；
  - **按模块独立覆写**：如强制 `atelier-modman` / `atelier-ai` / `mod-knowledge` 走代理，而 `mod-ssh` / `mod-db` / `mod-rdp` 默认直连；
  - **企业私有 CA 信任库**：允许用户导入 `.pem/.crt` 根证书，主壳自动下发给各 Sidecar 的 `rustls` 客户端，免去内网自签证书报错。

---

## 7. 双端 E2E 加密同步（`atelier-sync`）与整机备份

- **同步范围分离**：
  - **知识库纯 `.md` 与 `assets/`**：留在用户本地目录，由用户自由选择 Git / iCloud / OneDrive / Syncthing 同步；
  - **工作台结构化资产与凭据**（主机清单、4A 网关、DB/RDP 连接、Project 词表、主题快捷键、布局预设、以及加密后的 `atelier-vault`）：由 `atelier-sync` 统一管理。
- **零信任加密架构**：使用独立同步主口令经 **Argon2id** 派生密钥、**ChaCha20-Poly1305** 封装纯密文快照；支持任意用户自有后端（**私有 Git 仓库 / WebDAV / S3(Cloudflare R2) / 本地同步文件夹**），采用字段级时间戳合并并保留冲突历史版本；同时支持一键导出/恢复整机加密备份归档。

---

## 8. 双端快捷键规范（Terminal Passthrough）与任务中心/微工具

- **终端防抢占键位规范（解决 Windows 经典痛点）**：
  - **macOS**：主壳与工作区快捷键以 `Cmd` 主导（如 `Cmd+K` 全局启动台、`Cmd+W` 关 Tab、`Cmd+Shift+P` 场景切换），与终端 `Ctrl+A..Z` 零冲突；
  - **Windows**：主壳默认采用 `Ctrl+Shift+...` / `Alt+...`（如 `Alt+Space` 或 `Ctrl+Shift+K` 全局启动台、`Ctrl+Shift+W` 关 Tab）；**当 `TerminalSurface` 聚焦时，原始 `Ctrl+A..Z` 100% 透传给远端 Shell**；所有键位支持全量自定义与冲突高亮提示。
- **统一后台任务中心（Task Center）**：顶栏常驻进度胶囊，统一展示并控制各模块的后台长任务（模块下载、RSS 拉取、Embedding 增量构建、SFTP/Zmodem 传输、跨库 Data Transfer、大 SQL 导入导出、E2E 同步）。
- **启动台内置开发微工具**：在 `Cmd/Ctrl+Shift+K` 面板零依赖即用（JSON 格式化校验、Unix 秒/毫秒时间戳互转、JWT 解析、Base64/URL 编解码、Cron 触发时间预览、UUID/ULID 生成）。
