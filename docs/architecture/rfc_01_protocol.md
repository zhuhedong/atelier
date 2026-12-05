# RFC-01：`atelier-protocol` 与 `atelier-ipc` 详细设计

> [!NOTE]
> 本文档属于 **`Atelier`** 架构设计套件的第 1 份深度专题（返回总览：[implementation_plan.md](./implementation_plan.md)）。它定义了主壳（Host）与所有动态下载 Sidecar 模块之间的一切通信契约，也是 Phase 0 双框架 PoC 的共同底座。

---

## 1. 设计原则（防止“过度设计”的 4 条红线）

在彻底微内核架构下，协议层最容易犯的错是“试图在 IPC 上重新发明一个远程浏览器 DOM”。为此制定 4 条铁律：

1. **语义化 UI，严禁像素级 CSS**：Sidecar 只声明控件意图与语义令牌（如 `Tone::Danger`、`Layout::SidebarDetail`），绝不传 `margin: 13px` 或 `#3b82f6`。保证所有动态模块视觉天然统一，一键换肤全自动生效，同时让 **GPUI / CPUI 双端映射成本降到最低**。
2. **高频交互 100% 主壳本地化**：凡是 60~120 FPS 或对按键延迟敏感的交互（打字编辑、终端滚屏与选区、百万行表格滚动、RDP 画面刷新），全部交给主壳内置的 **Tier-2 Surface** 本地消化，IPC 只传增量数据流或低频语义命令。
3. **协议向前/向后可演进**：所有控制面消息必须支持新增可选字段而不破坏旧版 Sidecar，确保“主壳升级后，已下载的旧模块仍能直接运行”。
4. **开发态与发布态同一套抽象**：通过 `ModuleTransport` Trait 屏蔽进程边界——开发期可一键切换内存通道单进程断点调试，发布期走真实 Sidecar 进程隔离。

---

## 2. Tier-1：`SchemaUI` 最小完备原语集（仅 18 个核心节点）

我们刻意将 `SchemaUI` 控制在 **18 个语义控件** 内，足以覆盖知识库、SSH、DBX 级数据库、RDP 资产管理以及未来 90% 的开发工具界面：

| 分类 | 节点类型 | 核心职责与防 IPC 风暴设计 |
| :--- | :--- | :--- |
| **布局容器 (5)** | `Split` / `Stack` / `Tabs` / `ScrollArea` / `Panel` | 负责工作区内部排布（如左树右编辑器、上 SQL 下结果集）；拖拽分栏比例纯主壳本地维护，松手后可选同步偏好。 |
| **数据与导航 (6)** | `Tree` / `List` / `Text` / `Badge` / `MarkdownBlock` / `KeyValue` | **`Tree` 和 `List` 原生虚拟化 + 懒展开**：点击展开节点时触发 `OnExpand(node_id)`，Sidecar 仅增量下发子节点（解决数千张数据库表/大文件树卡顿）。`MarkdownBlock` 支持代码一键复制与引用链接点击（适配 AI RAG 回答卡片）。 |
| **表单与操作 (6)** | `Button` / `TextInput` / `Select` / `Toggle` / `Toolbar` / `Form` | **`Form` 批量提交模型**：表单填写全程在主壳本地状态完成，仅在点击提交（或搜索框防抖 200ms 后）一次性回传 `Map<FieldId, Value>`，彻底杜绝每次敲键盘走 IPC。 |
| **浮层与反馈 (1)** | `Dialog`（含 Confirm / Modal）+ 全局 `Toast` | 删除确认、SSH 高危命令拦截、数据库 Staged Diff 事务 SQL 预览确认。 |
| **高频挂载槽** | `SurfaceSlot` | 将 **Tier-2 原生 Surface** 像普通节点一样嵌入任意 `Split` / `Tabs` 布局中。 |

### 2.1 增量 UI Patch 协议

避免每次微小状态变更重传整棵界面树，所有节点拥有稳定 `NodeId(String)`，支持 4 种原子 Patch：

```rust
pub enum UiPatchOp {
    /// 首次渲染或彻底切换页面
    ReplaceRoot { root: UiNode },
    /// 局部替换指定节点及其子树（例如切换当前查看的笔记详情）
    ReplaceNode { target: NodeId, node: UiNode },
    /// 仅更新属性（如按钮进入 loading、更新进度条、变更徽标计数），不重建子树
    UpdateProps { target: NodeId, props: NodePropPatch },
    /// 局部增删改树/列表子节点（如数据库展开某张表的字段列表）
    UpdateChildren { target: NodeId, ops: Vec<ChildDiffOp> },
}

pub enum ChildDiffOp {
    Append(Vec<UiNode>),
    Insert { index: usize, node: UiNode },
    Remove { node_id: NodeId },
    Clear,
}
```

---

## 3. Tier-2：四大高性能原生 Surface 通道设计

```mermaid
flowchart LR
    subgraph Host["Atelier 主壳 (60-120fps 本地渲染)"]
        Ed["EditorSurface (Rope + Tree-sitter + MD 预览)"]
        Term["TerminalSurface (alacritty_terminal 状态机)"]
        Grid["DataGridSurface (虚拟表格 + 本地 Staged Diff)"]
        Canvas["CanvasFrameSurface (双缓冲纹理/像素绘制)"]
    end

    subgraph IPC["混合传输通道"]
        Ctrl["Control Channel (MessagePack)"]
        Stream["Binary Stream Channel (裸字节 + 信用流控)"]
        Shm["Shared Memory (零拷贝双缓冲帧)"]
    end

    subgraph Sidecars["动态 Sidecar 模块"]
        MK["mod-knowledge"]
        MS["mod-ssh"]
        MD["mod-db"]
        MR["mod-rdp"]
    end

    Ed <-->|"低频保存/补全/大纲"| Ctrl
    Grid <-->|"窗口切片 FetchWindow & 提交 Diff"| Ctrl
    Term <-->|"原始 PTY 字节 + Credit 流控"| Stream
    Canvas <-->|"零拷贝 BGRA 像素"| Shm
    Canvas <-->|"脏矩形 Rect 通知 + 键鼠事件"| Ctrl

    Ctrl <--> MK
    Ctrl <--> MD
    Ctrl <--> MR
    Stream <--> MS
    Shm <--> MR
```

### 3.1 `TerminalSurface`：裸字节流 + 信用背压 + 运维增强原语
- **状态机归属（已定稿）**：主壳内置轻量 `alacritty_terminal` 解析终端网格，`mod-ssh` 只专注 SSH2 协议、跳板机与原始字节转发。
- **主壳本地 0 延迟运维原语**（所有终端类模块均可免费复用）：
  - **`HighlightRules`（对标 Xshell Highlight Sets）**：支持由模块下发关键词/正则着色规则集（如 `ERROR/WARN/5xx/IP`），主壳在渲染终端单元格时 0 延迟叠加高亮；
  - **`ScrollbackSearch`**：主壳本地支持 `Cmd/Ctrl+F` 对终端历史缓冲做关键字/正则搜索与上下跳转；
  - **`SelectionActions` & 经典交互开关**：支持「鼠标选中即复制 / 右键粘贴」开关，以及选中终端文本触发自定义右键菜单回传（如「发往 AI/知识库诊断报错」「存为知识片段」）；
  - **`BroadcastIndicator`**：支持由模块声明当前终端的广播组状态（顶部警戒色带 + 醒目边框 + 单窗静音开关）。
- **防刷屏雪崩机制**：
  - 远端如果执行 `cat big.log` 狂吐百兆日志，主壳给每个终端流分配接收窗口信用（如初始 `256 KiB`）；
  - `mod-ssh` 消耗完信用即自动暂停从 SSH Channel 读取（TCP 窗口自然背压到远端服务器），待主壳消费并归还 `PtyCredit(n)` 后继续；
  - 用户的 `Ctrl+C` (`0x03`) 走 **高优先级控制帧插队**，保证即使日志疯狂刷屏也能瞬间打断远端进程！

### 3.2 `EditorSurface`：本地优先（Local-First）+ 阅读高亮叠加层
- 文本缓冲（Rope）、光标、选区、撤销栈、语法高亮、Markdown 源码/流式阅读双模式（支持 `narrow/standard/wide` 阅读宽度）全部在主壳本地执行。
- **文本高亮叠加层（Highlight Overlay）**：支持渲染多色区间高亮（`yellow/green/blue/pink/purple`）并在用户选中文本时触发轻量浮动工具条回传 `CreateHighlight { quote, prefix, suffix, start_offset, color }` 事件（精准支撑 `mod-knowledge` 的文章划线批注）。
- 仅在以下时机经 Control 通道与 Sidecar 通信：
  - `EditorOpen { doc_id, initial_text, rev, highlights }`（打开文档及高亮区间）
  - `EditorSave { doc_id, rev, content }`（手动保存或停顿 800ms 自动防抖落盘，携带乐观锁 `rev` 防覆盖）
  - `EditorComplete { doc_id, rev, cursor, trigger }`（触发 `[[` 双链、`.` SQL 字段补全、`{{` 模板变量时异步拉取候选列表；若返回时 `rev` 已过期则主壳静默丢弃）。
- **崩溃保护**：即使 `mod-knowledge` 或 `mod-db` 意外崩溃，用户正在编辑的草稿仍完好留在主壳 `EditorSurface` 内存/临时恢复区中，重启模块后一键续存，**绝不丢稿**。

### 3.3 `DataGridSurface`：窗口分页 + 本地 Staged Diff
- **虚拟窗口拉取**：无论查询返回多少行，主壳只维护当前滚动可视区附近约 500–1,000 行 LRU 缓存，滚动越界时发送 `FetchWindow { query_id, offset, limit: 200, sort }`。
- **安全编辑闭环（对标 DBX）**：用户在网格里改了 5 个单元格、删了 1 行、插了 1 行，全部暂存在主壳本地 `PendingEdits` 中并用颜色标记；点击「预览并提交」时一次性把 `PendingEdits` 发给 `mod-db`，由驱动生成参数化事务 SQL 弹窗确认后再执行。

### 3.4 `CanvasFrameSurface`：Shared Memory 零拷贝双缓冲（专供 RDP / VNC）
- 避免将 1080p/4K 位图（每帧 8~32 MB）反复通过管道序列化拷贝。
- 双方映射同一块 OS 匿名共享内存（macOS `shm_open` / Windows `CreateFileMapping`），布局如下：
  - **Header**（64 字节原子头）：`width`, `height`, `stride`, `pixel_format (BGRA8)`, `active_index (0 | 1)`, `frame_seq`。
  - **Buffer[0]** 与 **Buffer[1]**：交替写入与读取。
- `mod-rdp` 解码脏矩形写入后台缓冲 → 原子翻转 `active_index` → 通过 Control 通道发仅 32 字节的 `FrameReady { seq, dirty_rects }` → 主壳直接把脏区上传 GPU 纹理（GPUI）或局部 Blit（CPUI）。

### 3.5 Phase 2 预留原语：`GraphSurface`（通用节点-连线交互画布）
- 面向 Phase 2 扩展预留一个轻量的声明式节点-连线画布（支持缩放、平移、卡片节点、带标签有向边与点击/双击回传事件），**一物两用**：同时承载 `mod-knowledge` 的双向链接知识图谱与 `mod-db` 的表外键可视化 ER 图。

---

## 4. `atelier-ipc` 传输帧、安全鉴权与防僵尸机制

### 4.1 统一多路复用帧格式
所有跨进程流共用同一条本地连接（macOS: Unix Domain Socket；Windows: Named Pipe），每帧固定 8 字节头：

```text
+-------------------+--------+-----------+---------------+-------------------------+
| Payload Len (u32) | Flags  | ChanKind  | StreamId (u16)| Payload Bytes           |
| 4 bytes (LE)      | 1 byte | 1 byte    | 2 bytes (LE)  | N bytes                 |
+-------------------+--------+-----------+---------------+-------------------------+
```
- `Flags`：高优先级插队标记（如 `Ctrl+C`、心跳、取消查询）、可选 zstd 压缩（仅大载荷触发）。
- `ChanKind`：`0x01 = Control (MessagePack)`、`0x02 = BinaryStream (PTY/SFTP 字节块)`、`0x03 = FrameSignal (SHM 脏矩形通知)`。

### 4.2 安全边界与生命周期护栏
1. **防本机非法进程劫持 IPC**：Host 为每个启动的 Sidecar 创建独立路径并生成一次性 256-bit `session_token`（通过仅子进程继承的管道/环境变量传入）；macOS 设置 UDS 文件权限 `0600`，Windows Named Pipe 绑定当前用户 DACL；握手首帧必须验证 `session_token`。
2. **双端 0 孤儿进程保障**：
   - **Windows**：将全部 Sidecar 句柄加入绑定 `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` 的 Job Object；主壳无论正常退出还是被强杀，OS 内核自动清理所有 Sidecar。
   - **macOS**：保留一条专用的 Parent-Death Pipe（标准输入或独立匿名管道），Sidecar 监听其 `EOF` 并在 200ms 内优雅退出；同时主壳每隔 5s 发轻心跳，失联自动回收。
3. **版本协商（永不因小升级破坏旧模块）**：
   - 握手交换 `host_api_major` + `host_api_minor` + `capabilities: u64`（特性位图）；
   - `major` 相同即兼容，新增 UI 控件或能力通过 `capabilities` 按位协商降级。

---

## 5. 已确认的 3 项核心决策

> [!TIP]
> 以下 3 项权衡已全部拍板定稿，将直接作为 `atelier-protocol` 首批实现基线：

1. **`alacritty_terminal`（终端 VT 状态机）归属**：✅ **内置在主壳 `TerminalSurface`**——`mod-ssh` 仅负责协议连接与裸字节流转发，确保主壳 120fps 零延迟滚屏/选区，且未来 K8s/Docker/串口模块直接复用。
2. **Control 通道序列化格式**：✅ **`MessagePack`（`rmp-serde` 命名字段模式）+ 裸二进制帧传 PTY 流 + Shared Memory 传 RDP 帧**——兼顾性能与跨版本向前/向后演进。
3. **动态模块权限授权体验**：✅ **官方验签模块在安装页透明展示权限清单、一键确认授权**；未来如加载第三方/未签名自定义模块，首次调用敏感权限时弹出运行时二次确认。
