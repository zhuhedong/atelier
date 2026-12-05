# RFC-02：`mod-knowledge` 知识聚合模块详细设计（V2 — 深度融合 `zhi-stack` 实战架构）

> [!NOTE]
> 本文档属于 **`Atelier`** 架构设计套件的第 2 份深度专题（返回总览：[implementation_plan.md](./implementation_plan.md)，依赖协议：[rfc_01_protocol.md](./rfc_01_protocol.md)）。
> 本 V2 版本充分吸收了你在 **`zhi-stack`（InfoHub v0.3.0）** 中已验证成熟的知识库 Rust 后端与阅读整理体系，并将其演进为 **Local-First（零 PostgreSQL 运维）+ 远程 AI RAG + 跨 SSH/DB 可执行联动** 的微内核模块。

---

## 1. 从 `zhi-stack`（InfoHub）到 `Atelier` 的演进映射

| 维度 | `zhi-stack` (InfoHub v0.3.0) 已有优秀实践 | `Atelier` `mod-knowledge` 的继承与升级 |
| :--- | :--- | :--- |
| **存储底座** | PostgreSQL（`JSONB`）+ 外部对象存储（Local / Cloudflare R2） | **Local-First 双层架构**：用户目录纯 `.md` + `assets/` 为单一事实源（支持**多 Space**），本机独立 SQLite 派生索引（零服务端部署、天然适配 Git / iCloud / Syncthing 同步） |
| **网页剪藏与安全** | SSRF 防护 + 重定向复检 + 微信/博客正文选择器 + 媒体去重归档 + **Re-sync 刷新保留本地元数据** + 自动提取 GitHub Repo 链接 | **100% 继承 Rust 采集管线**（`reqwest` + `scraper` + `html2md` + SSRF 守卫 + `scrape_blocked` 探测），图片默认本地化至 `assets/`（支持单次保留外链开关） |
| **RSS / Atom 订阅** | `roxmltree`（RSS 2.0/1.0/Atom）+ OPML 导入导出 + **`primed = false` 首次订阅防洪** + 持久化 Job Queue | **完整继承并适配你的选择**：首次订阅仍用 `primed` 基线防历史刷屏；此后拉取的新文章**全部自动全量转 `.md` 落盘**到 `feeds/` |
| **深度阅读与批注** | 阅读进度/稍后读/归档/独立 `annotation` + **5 色 Text-Quote Anchoring 划线高亮** + 阅读宽度/时长 + 版本历史 Diff 回滚 + 软删回收站 | **完整继承**，并已同步在 [rfc_01_protocol.md](./rfc_01_protocol.md) 的 `EditorSurface` 中新增原生 Highlight Overlay 原语支持 |
| **组织与多源导入** | Projects + 双向 `item_relations` + 标签合并 + 持久化 `saved_views` + Pocket/Omnivore/Wallabag/书签导入 + 便携 `.zip` 导出 | **完整继承**，并融合 Markdown `[[双链]]` 解析与重命名自动回写 |
| **检索与 AI** | CJK unigram+bigram 索引 + 字段加权打分（覆盖高亮与批注）+ **对外 MCP Server**（无内置 AI/RAG） | **保留 CJK bigram + 精确字段加权 + 本地 MCP 暴露**，同时**新增远程 AI Embedding + RRF 混合检索 + 带引用 RAG 问答**（含 `ai_exclude` 隐私护栏） |
| **工作台联动** | 独立资产库（knowledge / repo / credential） | **跨模块闭环**：除自动识别文章内 GitHub Repo 外，新增可执行 `atelier:ssh` / `atelier:db` Runbook 代码块，一键派发至 `mod-ssh` / `mod-db` |

---

## 2. 已确认的 3 项产品边界与多 Space 目录规范

已锁定你的 3 项核心偏好：
1. **多 Space 切换**：支持创建多个独立知识空间（如「个人知识」「工作机密」），各自独立目录与独立默认 `ai_exclude` 策略，首次启动默认自带 1 个 Space 开箱即用。
2. **RSS 全量转 `.md` 落盘**：新拉取的 RSS 文章全部经正文抓取/规范化后自动转为 `.md` 落盘（配合 `primed = false` 首次建源基线机制，避免刚导入 OPML 时瞬间拉爆历史几千篇）。
3. **图片默认本地化**：剪藏与 RSS 落盘时默认自动下载去重正文图片到 `assets/`（防防盗链与外链失效，离线可读），支持单次开关保留外链。

### 推荐 Space 目录布局（兼容外部编辑器与网盘同步）

```text
<KnowledgeSpace>/
├── notes/                  # 手写 Markdown 笔记与双链知识（支持任意多级子目录）
├── clips/                  # 网页剪藏与书签导入全文归档（按 YYYY-MM/ 自动组织）
├── feeds/                  # RSS/Atom 全量自动落盘目录（按 <feed_slug>/YYYY-MM/ 组织）
├── runbooks/               # 运维 Runbook、SSH 命令片段、SQL 模板库
├── docs/                   # 本地 PDF / 文档原件（索引抽取纯文本）
├── assets/                 # 去重本地图片与附件（按 YYYY-MM/<sha256_16>.<ext> 存放）
└── .atelier/
    ├── space.toml          # 空间配置（名称、默认 ai_exclude、向量化策略、忽略规则）
    ├── feeds.toml          # RSS/Atom 订阅源清单（含拉取间隔，随目录同步，支持 OPML 导入导出）
    └── projects.toml       # 项目/合集定义与 Saved Views 筛选视图配置
```

> [!IMPORTANT]
> **跨端防损坏红线**：SQLite 派生索引（含全文索引、向量表、Job Queue、历史版本快照缓存）**严禁放进同步目录**，统一存放在本机缓存路径（macOS `~/Library/Caches/Atelier/knowledge/<space_hash>.db`，Windows `%LOCALAPPDATA%\Atelier\cache\knowledge\<space_hash>.db`）。而用户手创的高价值元数据（高亮批注、阅读状态、双向关联）除写入本机 SQLite 加速查询外，以轻量 sidecar JSON（`.atelier/meta/<doc_id>.json`）或 Frontmatter 随 Space 同步，确保换电脑同步目录后**文章、图片、划线高亮、批注、标签 100% 不丢失**！

---

## 3. 统一内容模型、划线锚定与可执行 Runbook

### 3.1 统一 Frontmatter 规范
每篇 `.md` 拥有全局不变的 ULID，确保重命名或移动目录不破坏双链、高亮锚点与外部引用：

```yaml
---
id: "kn_01J9X4M8Q2..."
kind: note | clip | feed | runbook | snippet | doc
category: wechat | blog | forum | note | doc
title: "Nginx 502 线上排查手册"
author: ""
source_name: ""
source_url: "https://..."         # 唯一规范化 URL（微信自动剥离无用 query/fragment）
project: "prod-infra"             # 所属项目维度
tags: [ops, nginx, prod]
favorite: false
later: false                      # 稍后读
archived: false                   # 归档状态
ai_exclude: false                 # true = 严禁发往远程 Embedding/LLM API
target_app: ssh | db              # 可选：速查/Runbook 默认联动模块
target_tags: [prod-web]           # 自动匹配关联 SSH 主机 / DB 连接
revision: 3                       # 乐观锁版本号
created_at: 2026-12-05T10:00:00Z
updated_at: 2026-12-05T11:30:00Z
---
```

### 3.2 5 色划线高亮与 Text-Quote Anchoring（直接沿用 `zhi-stack` 精髓）
- 支持 `yellow / green / blue / pink / purple` 5 种高亮色 + 最长 20,000 字符批注。
- 采用 **Text-Quote Anchoring** 存储定位信息：`quote`（高亮原文）+ 前后 32 字符 `prefix` / `suffix` + `start_offset`。
- 当文章执行 **Re-sync（重新从原 URL 刷新）** 或小幅手动编辑时：
  1. 保留用户的 `project`、`tags`、`favorite`、`later`、`annotation` 与全部 `highlights`；
  2. 原正文与图片引用自动保存为一条 **历史版本快照**（支持 Diff 对比与一键恢复）；
  3. 重新渲染时通过 `prefix + quote + suffix` 模糊重锚定，最大程度保住划线位置。

### 3.3 可执行 Runbook / 速查代码块（Atelier 跨模块特色）
````markdown
```bash atelier:ssh name="查看 Nginx 502 错误日志" confirm=false
tail -n {{lines:100}} /var/log/nginx/error.log | grep -i "502"
```

```sql atelier:db name="排查长事务锁阻塞" confirm=false
SELECT pid, now() - query_start AS duration, query
FROM pg_stat_activity
WHERE state != 'idle' AND now() - query_start > interval '{{seconds:5}} seconds';
```
````
- 解析器自动提取至 `snippets` 表并推送到主壳 **Stage-1 全局搜索**；点击代码块动作按钮，若含 `{{param:default}}` 弹出参数表单，若标注 `confirm=true` 或命中高危命令规则强制二次确认后派发到 `mod-ssh` / `mod-db`。
- 同时继承 `zhi-stack` 的 **GitHub Repo 自动发现**：剪藏或落盘文章时自动扫描正文 GitHub 仓库链接，在侧栏关联展示或收藏到项目雷达。

---

## 4. 采集、`SourceExtractor` 分层提取与持久化队列管线

```mermaid
flowchart TD
    subgraph IngestInput["多源入口"]
        Clip["URL 剪藏 / 书签与 Pocket·Omnivore·Wallabag 导入"]
        DomPush["浏览器剪藏插件·Bookmarklet / 剪贴板富文本 HTML 导入 (SPA 与需登录站点)"]
        Rss["RSS 2.0 / 1.0 / Atom 定时巡检 (primed 防洪基线)"]
        LocalFS["本地目录 notify 监听 (200ms 防抖) + docs/ PDF"]
    end

    subgraph DurableQueue["持久化任务队列 (SQLite jobs 表, 崩溃重启续跑不重复)"]
        Router["SourceExtractor 路由分发 (遵守主壳 NetworkProfile 代理/CA + SSRF 守卫)"]
        ExGh["GitHubApiExtractor (Repo/README/Issue/PR/Gist, 可选 Vault PAT)"]
        ExWx["WeChatExtractor (mp.weixin.qq.com #js_content + data-src 图片)"]
        ExWeb["GenericReadabilityExtractor (静态/SSR 博客·文档·论坛 + html2md)"]
        Media["正文图片下载去重 (默认落盘 assets/<hash>, 支持单次外链开关)"]
    end

    subgraph Persist["双层落盘与引用计数 GC"]
        MdFile["写入 clips/ 或 feeds/ 纯 .md 文件 + 更新版本快照"]
        AssetGC["后台资产引用清理 (删除/清空回收站后异步清理无引用图片)"]
    end

    subgraph Index["本机 SQLite 派生索引"]
        Meta["documents / item_state / highlights / links / relations / snippets"]
        Lex["item_search_cjk (CJK unigram+bigram + FTS5)"]
        Vec["chunks_vec (sqlite-vec, 按规则增量调用远程 Embedding)"]
    end

    Clip --> Router
    Rss -->|"新条目 (每次上限 20 篇)"| Router
    Router --> ExGh --> Media
    Router --> ExWx --> Media
    Router --> ExWeb --> Media
    DomPush -->|"已渲染 HTML 清洗转 MD"| Media
    Media --> MdFile --> LocalFS
    MdFile --> AssetGC
    LocalFS --> Meta
    Meta --> Lex
    Meta -->|"ai_exclude=false 且符合向量化范围"| Vec
    Meta -->|"增量同步标题/标签/速查"| HostStage1["主壳 Stage-1 全局搜索"]
```

### 4.1 `SourceExtractor` 四类站点覆盖策略
1. **微信公众号（`WeChatExtractor`）**：
   - 规范化 `mp.weixin.qq.com` URL 剥离多余追踪参数防重复收录；定向抓取 `#js_content` 正文与公众号/标题元信息；
   - 专门解析微信懒加载图片的 `data-src` 真实链接并下载至 `assets/` 本地化，彻底规避外链防盗链与失效问题；
   - 若遇到高频风控验证页（`scrape_blocked`），明确提示而不尝试绕过验证，由下述浏览器剪藏/剪贴板富文本入口无痛兜底。
2. **GitHub 生态（`GitHubApiExtractor`）**：
   - 直走 GitHub REST / Raw API，免去 HTML 网页杂质：
     - **仓库页**：直接拉取 Stars / 语言 / Topics / License / 最新 Release 与**原始 `README.md`**（零转换损耗，自动重写并本地化相对图片路径）；
     - **Issue / PR / Discussion / Gist**：结构化提取主楼正文与高价值评论线程归档为 `.md`；
   - 支持在 `atelier-vault` 可选配置只读 GitHub PAT（将 API 限额从 60 次/小时提升至 5,000 次/小时，并支持收录个人私有仓库文档）；
   - 同步保留文章正文 GitHub 仓库链接自动发现，沉淀为关联项目资产。
3. **普通网站（`GenericReadabilityExtractor`）**：
   - 覆盖 90% 静态/SSR 技术博客、文档站与论坛，全程经 SSRF 防护（DNS Pinning / 禁内网 / 重定向复检 / 8MB & 30s 限额）并遵守主壳统一 `NetworkProfile`（代理与企业私有 CA）。
4. **强 JS SPA 与需登录站点兜底（零 Chromium 膨胀）**：
   - **轻量浏览器剪藏插件 / Bookmarklet**：直接读取浏览器中**已登录、JS 已渲染完毕的页面 DOM 正文**，推送至 `mod-knowledge` 仅监听 `127.0.0.1` 的 Token 鉴权本地剪藏端点，自动清洗转 `.md` 并本地化图片（完美覆盖飞书、语雀、Notion、付费专栏、内网 Wiki 等）；
   - **剪贴板富文本一键入库（`Paste HTML → Markdown`）**：任意页面选中复制后在 Atelier 一键从剪贴板导入，自动将 `text/html` 转为干净 Markdown 并拉取图片落盘。

### 4.2 针对「RSS 全量转 `.md` 落盘」的 3 项防膨胀工程护栏
由于你选择将拉取的 RSS 全部自动转 `.md` 落盘，我们专门加入 3 条防爆措施：
1. **首次订阅 `primed = false` 防洪（继承 `zhi-stack`）**：新增 RSS 或 OPML 导入几十个源时，首次检查仅记录现有 `entry_key` 基线，不狂抓历史旧文；仅后续新发布文章才入队落盘（也允许用户对单个源手动点「回溯抓取最近 N 篇」）。
2. **目录隔离**：RSS 落盘在独立的 `feeds/<feed_slug>/YYYY-MM/` 下，默认在左侧文件树中折叠独立展示，不打扰手写 `notes/`；支持一键「移入 `notes/`」升格为常青笔记。
3. **RSS 向量化成本阀门（关键！）**：虽然 RSS 全量落盘 `.md` 并 100% 立即进入**本机零成本全文搜索**，但对于**远程 AI Embedding API**，默认提供可切换策略：
   - 选项 1（推荐默认）：`notes/ + clips/ + runbooks/` 自动增量向量化；`feeds/` 仅在「标星 / 划线 / 移入笔记 / 手动触发」时向量化，防止高频 RSS 自动烧远程 Embedding Token；
   - 选项 2：包含 `feeds/` 在内全量自动增量向量化（可在 `space.toml` 一键开启）。

---

## 5. 检索、远程 AI RAG 与本地 MCP 暴露

### 5.1 零重依赖高精度中文检索 + 混合 RAG
直接吸纳 `zhi-stack` 验证过的中文检索与字段加权策略，并叠加远程语义向量：
1. **词法召回（0 延迟、离线可用、覆盖全量文档与批注高亮）**：
   - 采用 `zhi-stack` 同款 **CJK 单字 + 重叠二元字（unigram + bigram）索引** + SQLite FTS5，解决纯英文分词器搜 1–2 个汉字召回差的问题；
   - 搜索范围涵盖：正文、`title`、`tags`、`project`、`summary`、`annotation` 以及 **`highlights`（划线原文 + 批注）**；
   - 应用层沿用验证有效的字段权重打分：`title(80) > tags(50) > project(40) > summary(35) > annotation/highlights(25) > url/category(20) > content(10)`，精确短语命中加权 `+40`。
2. **远程 AI 语义召回 + RRF 重排**：
   - 标题感知分块（Heading-Aware Chunking，300~600 tokens，块首带 `[标题 > 章节]` 面包屑）+ **BLAKE3 内容 Hash 差量去重**（修改单段只重算 1 块向量，省 90%+ 费用）；
   - 提问时并行走 **词法 Top 25 + 远程 Embedding 向量 Top 25**，经 RRF 重排取 Top 6~8 切片送入 `atelier-ai` 远程 Chat API 流式生成；
   - **硬隐私红线**：`ai_exclude: true` 的笔记与 Space 照常参与本机词法搜索，但在向量化与 RAG Prompt 组装前被硬过滤，绝不出本机。
   - **精确引用 + 动作闭环**：LLM 按 `[cite:doc_id:start_line]` 标注出处，点击直接在主壳 `EditorSurface` 跳转对应行；若命中 Runbook 代码块直接展示「▶ 发往 SSH / DB」按钮。

### 5.2 本地 MCP Server 能力（继承 `zhi-stack` `mcp.rs`）
`mod-knowledge` 可按需开启本机受保护的 **Local MCP Server**（仅绑定 `127.0.0.1` + Token 鉴权，严格遵守 `ai_exclude` 且绝不触碰 `atelier-vault` 凭据），暴露工具：
- `search_knowledge`（混合检索，支持过滤 Space / Project / Tag）
- `get_document`（返回 Markdown 正文、高亮与批注）
- `clip_url`（触发 SSRF 安全网页剪藏）
- `create_note`（写入新笔记或 Runbook）
让外部 AI 编码工具（Claude Code / Cursor / Antigravity 等）也能无缝调用你的 Atelier 个人知识库！

---

## 6. 主壳三栏布局映射（延续 `zhi-stack` 经典手感）

基于 RFC-01 的 `SchemaUI` + `EditorSurface`，默认呈现象 `zhi-stack` 一样干净克制的**三栏工作台布局**（并可随主壳自由分屏或弹窗）：
- **左栏（导航）**：Space 切换器 + `Tabs`（目录与项目 / RSS 订阅 / 稍后读与高亮汇总 / 速查库 / 回收站）+ `Tree`（懒加载）+ Saved Views。
- **中栏（列表）**：过滤栏（标签/项目/状态）+ 虚拟化 `List`（展示标题、来源图标、阅读进度条、高亮数、标签）。
- **右栏（阅读/编辑与助手）**：顶部 `Toolbar`（阅读/源码切换、阅读宽度 `narrow/standard/wide`、Re-sync 刷新、历史版本 Diff、导出 `.zip`、AI 开关）+ `EditorSurface`（支持 5 色划线高亮与 `[[` 双链补全）+ 可折叠抽屉（大纲/反链/划线批注列表/远程 AI RAG 对话）。

- **与主壳系统能力协同（见 [rfc_06_host_platform.md](./rfc_06_host_platform.md)）**：项目字段对接主壳统一 `Project` 词表；网页剪藏与 RSS 拉取遵守主壳统一 `NetworkProfile`（代理与私有 CA 信任库）；抓取与增量向量化长任务统一上报至主壳「任务中心」；Vault 锁定时本机笔记读写与 FTS5 全文搜索照常可用。

---

## 7. RFC-02 V2 已确认定稿项

> [!TIP]
> RFC-02 全部产品边界与架构权衡已确认定稿，将作为 Phase 1 `mod-knowledge` 的正式设计基线：

1. **多空间模型**：✅ 支持多 Space 切换（各自独立目录与独立默认 `ai_exclude` 策略，默认自带 1 个开箱即用）。
2. **RSS 落盘与远程向量化策略**：✅ 首次建源采用 `primed = false` 防洪，此后新拉取 RSS **全量自动转 `.md` 落盘**（立即进入本机免费全文搜索）；远程 AI Embedding 默认对 `notes/ + clips/ + runbooks/` 自动增量执行，`feeds/` 仅在标星/划线/移入笔记或手动勾选源时才触发向量化。
3. **网页剪藏图片**：✅ 默认自动下载去重到本地 `assets/`（支持单次开关保留外链）。
4. **旧数据迁移**：✅ 暂不开发 `zhi-stack` 历史数据迁移导入器，全新轻装启动。
