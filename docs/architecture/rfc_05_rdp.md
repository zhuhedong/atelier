# RFC-05：`mod-rdp` 远程桌面模块详细设计（定稿）

> [!NOTE]
> 本文档属于 **`Atelier`** 架构设计套件的第 5 份（最后一份核心 App）深度专题，已确认定稿（返回总览：[implementation_plan.md](./implementation_plan.md)，依赖协议：[rfc_01_protocol.md](./rfc_01_protocol.md)）。

---

## 1. 设计目标与双模式策略

Windows 远程桌面（RDP）协议细节极其庞杂，为了兼顾 **“主工作台内无缝原生聚合体验”** 与 **“企业复杂环境 100% 兜底可用”**，`mod-rdp` 采用 **原生内嵌为主 + 系统客户端桥接兜底** 的双模式架构：

| 模式 | 底层实现 | 适用场景 |
| :--- | :--- | :--- |
| **原生内嵌模式（主力）** | 纯 Rust **`IronRDP`**（TLS + CredSSP/NLA + Fast-Path/GFX 脏矩形解码）+ **Shared Memory 双缓冲** → 主壳 `CanvasFrameSurface` | 90% 日常运维与开发机远程桌面：无缝作为主工作台 Tab、与 SSH/知识库分屏并排，或一键 `Pop-out` 弹到副屏全屏 |
| **原生桥接模式（兜底）** | 动态生成临时受保护配置并拉起本机原生客户端（Windows `mstsc.exe` / macOS Windows App 或 FreeRDP） | 极端老旧 Windows Server、重度音频/摄像头/USB 硬件重定向、或强依赖企业专用网关插件场景 |

---

## 2. 零拷贝 Shared Memory 帧流与输入管线

```mermaid
flowchart LR
    subgraph Host["Atelier 主壳 (GPUI / CPUI)"]
        Canvas["CanvasFrameSurface (Tab 内嵌 / 副屏独立全屏窗)"]
        KeyMap["双端键位与 HiDPI 映射层 (macOS Cmd->Ctrl 智能映射)"]
        Clip["系统剪贴板监听器"]
    end

    subgraph IPC["混合通道"]
        Ctrl["Control Channel (键鼠扫描码 / 脏矩形 Rect / 剪贴板 / 分辨率)"]
        Shm["Shared Memory 双缓冲 (BGRA8 零拷贝)"]
    end

    subgraph ModRdp["mod-rdp Sidecar"]
        Iron["IronRDP Session (TLS + NLA + GFX/Bitmap 解码)"]
        Chans["虚拟通道: CLIPRDR (剪贴板) / DISP (动态分辨率) / RDPDR (受限目录映射)"]
    end

    subgraph SshMod["mod-ssh (可选隧道)"]
        Tunnel["SshOpenTunnel -> 127.0.0.1:ephemeral -> 内网 3389"]
    end

    KeyMap -->|"Scancode / Mouse"| Ctrl --> Iron
    Clip <-->|"双向文本/图片"| Ctrl <--> Chans
    Iron -->|"写非活动缓冲"| Shm -->|"原子翻转读取"| Canvas
    Iron -->|"32B FrameReady(dirty_rects)"| Ctrl --> Canvas
    Iron -.->|"内网穿透"| Tunnel
```

### 高帧率与低带宽关键优化
1. **脏矩形（Dirty Rectangles）局部刷新**：`IronRDP` 解码单次屏幕局部变化时，仅更新 Shared Memory 对应矩形区域并在 `FrameReady` 携带 `dirty_rects: Vec<Rect>`；主壳仅上传或重绘脏区域，空闲画面 **0 CPU / 0 IPC 流量**。
2. **动态分辨率自适应（`MS-RDPEDISP`）**：拖拽主工作台分屏边界或弹出副屏全屏时（300ms 防抖），自动通知远端 Windows 动态调整桌面分辨率匹配窗口大小（同时提供「固定分辨率 + 等比清晰缩放」开关适配老系统）。
3. **画质档位调节**：内置「清晰优先（局域网）」「平衡」「省流优先（跨公网/跳板机）」三档位图压缩与色彩深度配置。

---

## 3. macOS + Windows 双端高频痛点与安全设计

1. **macOS 连 Windows RDP 键位痛点根治**：
   - 在 macOS 主壳侧提供一键开关 **「Mac 习惯键位映射」**：开启后 `Cmd+C / V / X / A / Z / S / F` 自动翻译为远端 Windows 的 `Ctrl+...`，`Option` 映射为 `Alt`，同时保留快捷键发送 `Win` 键与 `Ctrl+Alt+Del` 顶部按钮。
2. **安全虚拟通道与最小权限**：
   - 凭据全托管于主壳 `atelier-vault`（`vault:rdp` 权限范围，认证后立即 `zeroize` 擦除），支持 NLA 域账号（`DOMAIN\user`）与服务器证书指纹 TOFU 校验；
   - **生产环境警示**：`env = prod` 的 RDP 会话在窗口顶部常驻可半透明/置顶的红色主机警戒条（展示主机名与 IP），防误关生产机或看错桌面；
   - **安全目录映射（`RDPDR`）**：默认关闭本机磁盘映射（防范远端受感染主机反向访问本机硬盘）；仅允许用户按会话**显式挂载单个共享交换文件夹**（且可选只读）。
3. **跨模块与 4A 联动**：
   - **复用 `mod-ssh` 隧道**：连接内网 Windows 时直接下拉勾选 `mod-ssh` 已有跳板机，自动打通 `3389` 转发隧道，断连自动回收；
   - **兼容 4A / UGate Web Portal 拉起**：主壳统一启动桥接器支持解析 4A Portal 生成的 `rdp://` 或临时 `.rdp` 文件，自动路由至 `mod-rdp` 打开新会话。

---

## 4. RFC-05 已确认定稿项

> [!TIP]
> RFC-05 已确认定稿，至此 **`Atelier` 全套 5 份核心 RFC 架构设计全部正式封版**：

1. **macOS 连接 Windows 键位映射**：✅ macOS 下默认开启 `Cmd+C/V/A/Z/S/F` 自动映射为远端 `Ctrl+...`，工具栏提供一键切回原始键位及快捷发送 `Ctrl+Alt+Del` / `Win`。
2. **剪贴板与本地目录映射安全策略**：✅ 默认开启双向文本与图片剪贴板；本地文件夹映射（`RDPDR`）默认关闭，按会话显式授权共享单个交换目录（防范远端勒索风险）。
