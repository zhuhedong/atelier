# RFC-03：`mod-ssh` 远程终端、SFTP、4A 堡垒机与隧道服务详细设计（V3）

> [!NOTE]
> 本文档属于 **`Atelier`** 架构设计套件的第 3 份深度专题（返回总览：[implementation_plan.md](./implementation_plan.md)，依赖协议：[rfc_01_protocol.md](./rfc_01_protocol.md)）。
> 本 V3 版本将 **轻量服务器监控条、Zmodem (`rz`/`sz`)、双栏 SFTP、会话自动日志归档、多终端广播** 全部纳入 **Phase 1 首发**（一步到位平替 Xshell + FinalShell/Electerm），并专门补齐了企业级 **4A 堡垒机 / UGate Portal 适配架构**。

---

## 1. 对标吸收矩阵（Xshell + 开源标杆 + 企业 4A 能力）

| 来源标杆 / 场景 | 核心能力 | 在 Atelier `mod-ssh` 中的落地方式 |
| :--- | :--- | :--- |
| **Xshell** | **Compose Bar（底部多行撰写栏）** | 编写/审查多行命令再发送，杜绝误粘贴回车；原生联动「单窗 / 广播组」发送目标 |
| **Xshell** | **Highlight Sets（关键词正则高亮集）** | 按会话/日志类型下发规则集（`ERROR/WARN/5xx/IP`）至主壳 `TerminalSurface` 0 延迟着色 |
| **Xshell** | **Quick Command Bar（快捷命令栏）** | 底部/侧栏快捷按钮组，**与 `mod-knowledge` 速查库单一数据源打通** |
| **Xshell** | **Auth Profiles + 批量会话管理 + 日志归档** | 可复用认证模板（引用 Vault）、分组一键全开、脱敏带时间戳纯文本会话自动留痕 |
| **Xshell** | **Zmodem (`rz` / `sz`)** | 拦截 PTY 流 Zmodem 握手序列自动弹窗传文件（完美应对禁 SFTP 的 4A 堡垒机） |
| **WindTerm / FinalShell** | **轻量实时服务器监控条** | 复用当前 SSH 连接低频只读采集 CPU/内存/磁盘/网速（可按主机开关，4A 场景自动静默防干扰审计） |
| **Electerm / NyaTerm** | **双形态 SFTP（侧栏跟随 + 双栏文件管理）** | 侧栏 OSC 7 跟随终端路径 + 远端文本配置直连 `EditorSurface`；一键切双栏（左本地/右远程）拖拽续传与 `chmod` |
| **企业 4A / UGate Portal** | **全场景堡垒机适配引擎** | 支持 Web Portal 拉起、交互式菜单 Expect + TOTP/MFA 弹窗、复合用户名直连、独立 SFTP 端口、老旧算法兼容与可插拔 Portal 同步 |
| **Atelier 独家能力** | **知识库联动 + 选中报错 AI 诊断 + 隧道复用** | 选中终端报错右键直连知识库 RAG + 远程 AI 诊断；对外暴露 `SshOpenTunnel` 给 `mod-db` 复用 |

---

## 2. 企业 4A 跳板机 / UGate Portal 专项适配引擎

针对企业 4A 统一管控平台 / UGate Portal（以及 JumpServer、齐治、启明星辰、云堡垒机等）的 4 种主流接入形态，`mod-ssh` 内置统一的 **`Bastion / Portal Adapter` 引擎**，让连 4A 后端服务器像直连普通主机一样丝滑：

```mermaid
flowchart TD
    subgraph Entry["4 种 4A / UGate Portal 接入入口"]
        M1["模式 1: Web Portal 唤起 (自定义 URI / 替代 Xshell 启动器参数)"]
        M2["模式 2: SSH 交互菜单 (Expect 自动应答 + 内置 TOTP / MFA 弹窗)"]
        M3["模式 3: 复合用户名直连 (user@target_user@ip + 独立 SFTP 端口)"]
        M4["模式 4: PortalProvider 扩展 (HTTP/脚本拉取 UGate 资产列表与临时令牌)"]
    end

    subgraph Engine["mod-ssh 4A 适配引擎"]
        Gateway["GatewayProfile (网关模板 + Legacy 老旧算法开关)"]
        Expect["Rust 原生 Expect 状态机 (regex -> vault/totp/prompt)"]
        VirtHost["虚拟目标资产卡片 (50 台内网机独立分组/标签/环境色带)"]
        AuditSafe["4A 审计防干扰护栏 (自动禁探针 / 菜单态禁广播 / SFTP 降级 Zmodem)"]
    end

    M1 --> Gateway
    M2 --> Expect --> Gateway
    M3 --> Gateway
    M4 --> VirtHost --> Gateway
    Gateway --> AuditSafe --> Session["复用 russh Session -> TerminalSurface"]
```

### 2.1 四大接入模式详解
1. **模式 1：Web 4A / UGate Portal 拉起本地客户端适配**
   - 许多 UGate / 4A Portal 在浏览器点击资产后，通过自定义协议（如 `ssh://`、`ugate://`、`xshell://`）或调用本机配置的客户端可执行文件（传入主机、端口、临时账号与一次性 Token）拉起本地终端。
   - **Atelier 实现**：主壳注册系统 URI Scheme，并提供极轻量的**命令行启动桥接器**（`atelier-launcher`，可在 4A Portal 客户端设置里直接替代 Xshell 路径），支持通过可配置参数模板（解析 `-url`、`user:pass@host:port` 等格式）自动路由到正在运行的 Atelier 主窗口打开新 SSH Tab（Phase 2 同理可路由 RDP 链接至 `mod-rdp`！）。
2. **模式 2：原生 Rust Expect 状态机 + 内置 TOTP / 动态 MFA 弹窗**
   - 登录 4A 跳板机后遇到多次密码/动态口令与数字菜单选择时，无需依赖外部 `expect` 或 `oathtool`：
     - 内置多步自动应答规则：`[{ expect_regex, send_template, timeout_ms, mask_log }]`；
     - 模板支持：`{{vault:pass}}`（取密）、**`{{totp:sec_key}}`**（内置 RFC 6238 自动算 6 位动态码）、**`{{prompt:"请输入 4A 短信验证码"}}`**（无法自动计算时自动弹出干净的原生输入弹窗，不再手忙脚乱盲打）、`{{target_ip}}`、`{{target_account}}`；
     - **虚拟目标资产卡片**：配置一次 `UGate 网关模板`，再把后端几十台机存为独立资产（各自带 `env=prod/dev`、`tags`、`target_ip`/`menu_id`），双击即自动穿透菜单直达目标机 Shell！
3. **模式 3：复合用户名模板 + 独立 SFTP 网关 / Zmodem 降级**
   - 支持在 `GatewayProfile` 配置用户名拼装公式（如 `{{portal_user}}@{{target_user}}@{{target_ip}}` 或 `#` 分隔格式）；
   - 支持为 4A 单独配置 **SFTP 专用地址/端口与用户名模板**；若堡垒机禁用 SFTP 子系统，自动优雅提示并无缝回退到 **Zmodem (`rz`/`sz`)** 传文件，绝不卡死。
4. **模式 4：可插拔 `PortalProvider`（面向私有 UGate Portal API）**
   - 预留声明式 HTTP/本地脚本扩展口，用户可按自家公司 UGate Portal 接口规范配置资产拉取与一次性临时凭证换取，直接同步进 Session Manager 资产树，不把特定企业私有逻辑硬编码进开源主干。

### 2.2 企业 4A 专属避坑护栏（极其关键）
- **Legacy 老旧加密算法开关**：部分存量 4A 堡垒机仅支持 `ssh-rsa`、`diffie-hellman-group14-sha1`、`aes128-cbc` 等传统算法，支持按网关单独开启「Legacy 算法兼容模式」（默认关闭保安全）。
- **Expect 匹配前自动剥离 ANSI 转义序列**：匹配 4A 菜单提示符前自动剔除颜色/光标控制码，防止带色彩的提示符导致正则失效。
- **审计防干扰机制**：凡标记为 `bastion_4a = true` 的会话，**默认禁用后台 `/proc` 状态监控探针**（防止多开 `exec` 通道被 4A 拒绝或产生异常审计记录），仅当用户确认网关允许时才手动开启。
- **广播安全联动**：经由 Expect 穿透 4A 菜单的会话，**严格等待状态机进入 `ShellReady` 后才允许接收广播输入**，防止在堡垒机菜单界面误发广播指令。
- **主壳系统协同（见 [rfc_06_host_platform.md](./rfc_06_host_platform.md)）**：主机资产对接主壳统一 `Project / Env` 视图、遵循 `NetworkProfile` 直连/代理规则、受主壳 Terminal Passthrough 防抢占快捷键保护，且资产清单随 `atelier-sync` 双端加密同步。

---

## 3. 资产模型、多终端广播与安全边界

### 3.1 资产与网关配置模型（明文可同步，机密全在 `atelier-vault`）

```toml
# 可复用认证模板
[[auth_profiles]]
id = "auth_4a_portal"
name = "公司 4A UGate 账号"
method = "vault_password"            # vault_password | vault_key | ssh_agent | keyboard_interactive
secret_id = "sec_4a_static_pass"
totp_secret_id = "sec_4a_totp"       # 可选：内置 TOTP 密钥引用

# 4A / UGate 网关模板
[[gateways]]
id = "gw_ugate_prod"
name = "生产 4A UGate Portal"
kind = "bastion_4a"                  # standard_jump | bastion_4a
hostname = "ugate.corp.internal"
port = 2222
sftp_port = 2223                     # 可选：独立 SFTP 端口
username_template = "{{portal_user}}" # 或复合直连 "{{portal_user}}@{{target_user}}@{{target_ip}}"
auth_profile_id = "auth_4a_portal"
legacy_algorithms = true             # 兼容老旧 4A 加密算法
disable_monitor_probe = true         # 防干扰 4A 审计
expect_steps = [
  { expect = "(OTP|动态口令|Verification):", send = "{{totp:sec_4a_totp}}\r" },
  { expect = "(Opt>|请输入资产IP|>>)", send = "{{target_ip}}\r" },
  { expect = "(Account|账号):", send = "{{target_account}}\r" }
]

# 虚拟目标主机（双击自动穿透 4A 直达目标机）
[[hosts]]
id = "host_prod_web_01"
name = "prod-web-01"
group = "production/ugate-hz"
env = "prod"
tags = ["prod-web", "nginx"]
gateway_id = "gw_ugate_prod"
target_ip = "10.20.30.41"
target_account = "appuser"
highlight_set = "nginx-ops"
auto_log = true                      # 自动脱敏归档会话日志
```

### 3.2 多终端同步广播防呆设计（Phase 1 首发）
- **双模式广播**：支持「实时按键广播」与「底部 Compose Bar 批量草稿广播」（推荐日常使用）。
- **三重防呆**：广播组成员 `TerminalSurface` 全亮醒目边框与 `BROADCASTING (N 台)` 横幅（支持单窗静音/移出）→ 混入 `prod` 主机时横幅变红并强弹 `ConfirmDialog` 列全量受影响主机 → 全局快捷键一键总闸关闭广播。

### 3.3 高危命令 Safety Guard 与凭据最小权限
- `mod-ssh` 仅获 `vault:ssh` 权限，认证瞬间取密后立即 `zeroize` 擦除内存明文；支持 TOFU 主机指纹校验与双端本机 SSH Agent（macOS `SSH_AUTH_SOCK` / Windows `\\.\pipe\openssh-ssh-agent`）。
- 知识库派发命令默认**仅填入终端输入行 / Compose Bar 不自动回车**（`auto_run=true` 非高危只读命令例外）；任何生产环境高危命令（`rm -rf`/`mkfs`/`reboot`/`DROP` 等，规则可自定义）强制弹 `ConfirmDialog`。

---

## 4. 连接多路复用、SFTP / Zmodem 与跨模块协同

- **单连接多通道复用**：同一普通主机（或支持多通道的网关）复用单一 `russh` Session 同时承载多终端 Tab、SFTP、监控探针与端口转发隧道。
- **闪断不丢屏**：断网或合盖恢复后完整保留 `TerminalSurface` 滚屏历史，自动指数退避重连（如遇 4A 动态口令过期则弹 MFA 输入框无缝续连）。
- **双形态 SFTP + 远端直编 + Zmodem**：
  - 侧栏模式支持 OSC 7 跟随终端 `cd` 路径，双击 `< 5 MiB` 文本配置文件直连主壳 `EditorSurface` 编辑并在 `Cmd/Ctrl+S` 时校验 `mtime` 原子回传；
  - 一键切换**双栏 SFTP 文件管理器**（左本地 / 右远程、拖拽批量上传下载、断点续传队列、`chmod` 权限编辑）；
  - 终端字节流层原生拦截 **Zmodem (`rz`/`sz`)** 握手序列，自动弹出系统文件选择/保存对话并渲染传输进度。
- **会话自动文本日志归档**：支持按主机/全局自动写入带时间戳的去 ANSI 纯文本日志（归档于用户本地日志目录，支持与 `mod-knowledge` 联查复盘，自动屏蔽密码回显与 Expect 密文步骤）。
- **选中报错一键 AI / 知识库诊断**：拖选终端异常堆栈右键触发 `mod-knowledge` 历史排障检索 + `atelier-ai` 远程诊断，结果附带可执行命令一键回填 Compose Bar。
- **跨模块隧道服务**：向 Phase 2 `mod-db` / `mod-rdp` 暴露 `SshOpenTunnel / SshCloseTunnel`（绑定请求方生命周期自动回收端口）。

---

## 5. Phase 1 完整首发清单（一步到位主力形态）

已将你的全部需求整合为 **Phase 1 `mod-ssh` 完整首发范围**：
1. 分组资产管理器 + 可复用 `AuthProfile` + 环境警戒色带 + 只读挂载/导入 `~/.ssh/config` + 分组一键批量连接；
2. **4A 堡垒机 / UGate Portal 适配引擎**（Web Portal 拉起桥接、Expect 自动应答 + TOTP/MFA 弹窗、复合用户名与独立 SFTP 端口、Legacy 算法兼容、审计防干扰护栏、`PortalProvider` 扩展口）；
3. 纯 Rust `russh` 多路复用（跳板机、端口转发、跨模块隧道服务）+ 本地 Shell（macOS zsh / Windows ConPTY & WSL2）；
4. **Compose Bar + 多终端同步广播输入**（含广播视觉边框、单窗静音、生产防呆确认）；
5. **Highlight Sets（关键字正则高亮）+ Scrollback 搜索 + 选中即复制/右键粘贴 + 选中报错 AI 诊断**；
6. **Quick Command Bar（与 `mod-knowledge` 速查同源）+ 高危命令 Safety Guard**；
7. **双形态 SFTP（侧栏 OSC 7 跟随 + 双栏文件管理器 + 远端直编）+ Zmodem (`rz`/`sz`)**；
8. **轻量实时服务器状态监控条**（按主机开关，4A 自动退避）+ **会话自动文本日志归档**。

*(注：Serial 串口 / Telnet 等非 SSH 协议预留接口，放 Phase 2+ 按需扩充。)*

---

## 6. RFC-03 V3 已确认定稿项

> [!TIP]
> RFC-03 全部能力范围与优先级已定稿，作为 Phase 1 `mod-ssh` 的正式设计基线：

1. **4A / UGate Portal P0 主路径**：✅ **SSH 连上 4A 网关后的交互式数字/搜索菜单 + 密码/OTP 动态口令（内置 Rust Expect 自动穿透 + TOTP/MFA 弹窗 + 虚拟主机卡片）**列为 Phase 1 P0 最高优先级；Web Portal 拉起、复合用户名直连与可插拔 `PortalProvider` 保留标准扩展架构。
2. **Phase 1 全量主力首发**：✅ 确认将轻量服务器监控条、Zmodem (`rz`/`sz`)、双栏 SFTP、会话自动日志归档与多终端广播全部纳入 Phase 1 首发，直接平替 Xshell + FinalShell/Electerm。
3. **日常操作习惯**：✅ 知识库派发默认填入输入行/Compose Bar 不自动回车；兼容只读挂载与导入 `~/.ssh/config`。
