# RFC-07：`atelier-sync-server` 多人零知识数据保留、增量同步与安全分享服务（定稿 v1.0）

> [!NOTE]
> 本文档属于 **`Atelier`** 架构设计套件的第 7 份专题，将 [RFC-06](./rfc_06_host_platform.md) 的无服务端 E2E 快照同步升级为**企业/团队级多人服务端数据保留、全量增量同步、不可变审计留存与零知识安全分享链接服务**（返回总览：[implementation_plan.md](./implementation_plan.md)）。

---

## 0. 已冻结的核心设计决策

| 维度 | 冻结决策 |
| :--- | :--- |
| **用户与部署模型** | **多人 / 多租户（Org + Team Scope + Personal Scope）**；生产采用 **PostgreSQL 16 + S3/R2/MinIO + Redis**，同时支持单机轻量降级（本地目录对象存储 + PG `LISTEN/NOTIFY` + 进程内限流） |
| **覆盖数据范围** | **一次性全量到位**：L1 结构化资产与 Vault 条目 + L2 知识库 `.md` 与 `assets/` 大附件 + L3 SQL/SSH 脱敏审计日志只追加留存；严格排除 L4 本机派生缓存与设备私有路径 |
| **加密与检索红线** | **100% 服务端零知识（E2EE）**：服务端永不持有明文与解密密钥，**严禁在服务端构建明文全文索引或提供服务端明文搜索** |
| **分享链接能力** | 绑定服务端后支持安全分享链接：外链采用 **URL Fragment（`#k=...`）零知识加密分享**，服务端仅下发静态只读 Web Viewer 与密文载荷，浏览器本地解密渲染；同时支持团队登录态定向分享、提取码、有效期、阅后即焚与一键吊销 |
| **工程与依赖红线** | 新增纯协议 Crate `atelier-sync-proto` 与独立部署 Crate `atelier-sync-server`；**`atelier-desktop` 与 `mod-db` 严禁依赖 `atelier-sync-server` 或任何重型 DB 驱动**；服务端数据库与 TLS 锁定纯 Rust `rustls + ring`，全工作区保持 **0 `openssl-sys`**、非 RDP 全工作区 **0 `aws-lc-rs`** |

---

## 1. 现状诊断与客户端前置改造（消除 3 大架构断层）

现有 `crates/atelier-sync` 为无服务端单文件整包覆盖模式（`atelier-state.atelier-sync`），仍将保留作为**离线/无服务端兜底方案**（本地同步目录 / WebDAV / 私有 Git / 一键离线灾备）。在接入服务端保留体系前，必须先解决以下 3 个既有代码断层：

1. **`vault.enc` 跨设备不可解断层**：
   - 现状：`crates/atelier-vault/src/lib.rs` 的 `unlock_or_init_with_os_keyring()` 为当前设备随机生成 256-bit `MasterKey` 存入本机 OS Keychain / Credential Manager。直接同步 `vault.enc` 到另一台电脑后无法解密。
   - 改造：引入 **KEK/DEK 两层密钥信封** 与 **按 Secret 条目（`vault_secret`）粒度同步**。新设备凭主口令解出 `UserRootKey` 后再存入本机 OS Keyring，日常 Touch ID / Windows Hello 免密体验保持不变。
2. **知识库真数据混存于缓存库与绝对路径耦合断层**：
   - 现状：`crates/mod-knowledge/src/index.rs` 将**派生索引**（`documents`、`links`、`snippets`、`doc_chunks`、`chunks_fts`、`chunk_embeddings`）与**用户真实原创状态**（`highlights`、`item_state`、`doc_read_state`、`feed_entries`、`versions`）混存于 `cache_dir/knowledge/<id>.db`，且 `spaces.toml` 持久化了本机绝对目录（macOS `/Users/...` 与 Windows `C:\Users\...` 不可互通）。
   - 改造：为 `mod-knowledge` 提供用户状态的增量变更捕获/导入导出接口，将非派生用户状态纳入 L1 同步；拆分全局逻辑空间定义（`kb_space`，不含本机绝对路径）与本机私有挂载表（`<data_dir>/knowledge/local_mounts.json`，严禁上传）。
3. **整文件覆盖无法满足多人并发与长期保留**：
   - 现状：任何字段修改都触发整包覆盖，无法去重、无精细冲突合并、无历史版本裁剪与误删熔断。
   - 改造：所有同步对象按 `(scope_id, namespace, item_id)` 独立版本化，小对象内联密文，大对象按 4 MiB 分块存入域内内容寻址存储（CAS）。

---

## 2. 总体架构与多节点部署拓扑

### 2.1 系统分层与数据流

```mermaid
flowchart LR
    subgraph Clients["客户端层 (macOS / Windows / Browser)"]
        Desktop["atelier-desktop 主壳"]
        SyncLib["atelier-sync (Outbox + E2EE + CAS)"]
        Viewer["静态只读 Web Viewer (/s/:id)"]
        Desktop --> SyncLib
    end

    subgraph Edge["边缘接入层"]
        LB["TLS 1.3 反向代理 (Nginx / Caddy / Cloudflare)"]
    end

    subgraph Server["atelier-sync-server 无状态集群 (Rust Axum)"]
        Auth["Auth / Org RBAC / Device 管理"]
        Ledger["Sync Ledger API (Cursor + 乐观锁)"]
        BlobAPI["CAS Blob 预签名与配额服务"]
        ShareAPI["零知识 Share API & 内嵌静态资源"]
        AuditAPI["L3 Append-Only 审计接收服务"]
        Notify["WS / SSE 实时变更推送"]
        Worker["Retention & GC Worker (PG Advisory Lock)"]
    end

    subgraph Infra["持久化与基础组件"]
        PG[("PostgreSQL 16 (主从 + WAL PITR)")]
        S3[("S3 / Cloudflare R2 / MinIO (Versioning + Object Lock)")]
        Redis[("Redis (WS Pub/Sub + 防爆破限流)")]
    end

    SyncLib -->|"HTTPS REST / WS"| LB
    Viewer -->|"HTTPS GET (不含 #fragment)"| LB
    SyncLib -.->|"5m Pre-signed URL 直传加密块"| S3
    Viewer -.->|"5m Pre-signed URL 拉取分享块"| S3

    LB --> Auth
    LB --> Ledger
    LB --> BlobAPI
    LB --> ShareAPI
    LB --> AuditAPI
    LB --> Notify

    Auth --> PG
    Ledger --> PG
    Ledger --> Redis
    BlobAPI --> PG
    BlobAPI --> S3
    ShareAPI --> PG
    ShareAPI --> S3
    ShareAPI --> Redis
    AuditAPI --> PG
    AuditAPI --> S3
    Notify --> Redis
    Worker --> PG
    Worker --> S3
```

### 2.2 服务端技术栈与双部署档位

| 模块 | 技术选型（严守纯 Rust `rustls + ring`） | 说明 |
| :--- | :--- | :--- |
| **HTTP / WS 框架** | `axum 0.8` + `tower-http` + `tokio` | 统一承载 REST API、WebSocket 实时推送、请求体限额、安全响应头与 Tracing |
| **元数据与账本库** | `sqlx`（`default-features = false`, `runtime-tokio`, `tls-rustls-ring`, `postgres`, `migrate`, `chrono`, `uuid`, `json`） | 强类型迁移与事务乐观锁，零 `openssl-sys` / 零 `aws-lc-rs` |
| **对象存储抽象** | `object_store`（支持 S3 / R2 / MinIO / 本地文件系统） | 大文件与审计分片走 Pre-signed URL 直传直下，API 节点零大流量瓶颈 |
| **多节点事件与限流** | 生产：`redis`（workspace 既有 `tokio-rustls-comp`）；单机：`PG LISTEN/NOTIFY` + 内存令牌桶 | 通过 `EventBus` / `RateLimiter` Trait 切换，零代码分叉 |
| **内嵌 Web Viewer** | `rust-embed` 打包零依赖纯静态前端（JS/WASM 解密 + DOMPurify + Markdown 渲染） | 单二进制交付，无需额外维护独立前端服务 |

---

## 3. 多人多租户与零知识密码学体系

### 3.1 组织、域（Scope）与 RBAC 隔离

一切同步、保留与审计均挂载在 **`Scope`（隔离域）** 下，而非孤立用户下：
- **Personal Scope（个人私密域）**：每个用户注册自动创建，归属唯一用户（`org_id = NULL`），承载个人 Vault、个人资产、个人知识库与个人审计。
- **Team Scope（团队协作域）**：归属某组织 `org_id`（如“核心交易运维组”“后端研发知识库”），成员拥有严格角色权限：

| 角色 | 读密文 / 解密 | 写入 / 修改条目 | 创建外链分享 | 管理成员与轮换密钥 | 配置保留策略 / 查看安全审计 |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **`owner`** | 是 | 是 | 受组织策略约束 | 是 | 是 |
| **`admin`** | 是 | 是 | 受组织策略约束 | 是 | 是 |
| **`editor`** | 是 | 是 | 受组织策略约束 | 否 | 仅本人操作 |
| **`viewer`** | 是 | 否（服务端拒写 `403`） | 否（默认禁止） | 否 | 否 |

> **纵深隔离**：服务端数据库层按 `(user_id, scope_id, role)` 强制鉴权（可开启 PostgreSQL RLS）；密码学层非域成员即便拿到密文也无 `ScopeKey` 无法解密。

### 3.2 零知识密钥派生树

复用 workspace 既有 `argon2`、`chacha20poly1305`、`ed25519-dalek`、`sha2`、`zeroize`，新增纯 Rust `x25519-dalek`、`hkdf`、`blake3`：

```mermaid
flowchart TD
    Pass["用户主口令 MasterPassphrase + user_salt"] -->|"Argon2id (m=64MiB, t=3, p=1)"| Seed["32B MasterSeed (仅驻客户端 RAM)"]
    Seed -->|"HKDF-SHA256 info='atelier-auth-v1'"| AuthKey["AuthKey (发往服务端二次哈希登录校验)"]
    Seed -->|"HKDF-SHA256 info='atelier-kek-v1'"| KEK["KEK (永不离开客户端)"]

    Root["256-bit UserRootKey + IdentitySignKey(Ed25519) + IdentityBoxKey(X25519)"]
    KEK -->|"ChaCha20-Poly1305 包装"| Bundle["encrypted_root_bundle (存服务端)"]
    RecKey["一次性 32B RecoveryKey (用户离线抄录)"] -->|"ChaCha20-Poly1305 包装"| RecBundle["recovery_bundle (存服务端防遗忘)"]
    Root --> Bundle
    Root --> RecBundle
    Root -->|"解出后写入本机"| Keyring["本机 OS Keyring (Touch ID / Windows Hello 免密)"]

    Root -->|"包装个人域密钥"| PScope["Personal ScopeKey[epoch]"]
    BoxPub["成员 X25519 公钥 + Admin Ed25519 签名"] -->|"非对称包装分发"| TScope["Team ScopeKey[epoch]"]

    TScope -->|"HKDF info='atelier-item-v1'"| ItemKey["对象加密密钥 (L1 / L2 / L3 业务密文)"]
    TScope -->|"HKDF info='atelier-dedup-v1'"| DedupKey["ScopeDedupKey (仅限同域 CAS 去重)"]
```

#### 关键安全约束
1. **认证与解密严格域分离**：服务端数据库仅存 `Argon2id(AuthKey, server_salt)`；即便服务端数据库全量泄露，攻击者也无法反推 `MasterSeed` 或 `KEK`。
2. **改主口令零重加密**：修改登录/主口令仅需用新 `KEK` 重新包装 `encrypted_root_bundle` 并更新 `AuthKey`，无需重加密任何业务对象或历史 Blob。
3. **成员变更与密钥轮换（Key Rotation）**：
   - **邀请成员**：`Admin` 客户端获取被邀成员的 `box_pub_key`（客户端展示并校验组织内公钥指纹，或经组织根签名验证，防服务端中间人替换公钥），使用临时 X25519 ECDH + ChaCha20-Poly1305 包装 `ScopeKey[epoch]`，并对 `scope_id || target_user_id || key_epoch || wrapped_key` 附 `Admin` 的 Ed25519 签名后写入 `scope_key_grants`。
   - **移出成员（前向隔离）**：`Admin` 客户端生成全新世代 `ScopeKey[epoch + 1]`，仅分发给剩余活跃成员并原子更新 `scopes.current_epoch = epoch + 1` 且置位被移出者的 `scope_members.revoked_at`。此后该域所有新增/修改强制使用 `epoch + 1` 加密，离职成员彻底无法解密后续数据（高敏域可一键触发后台客户端重加密当前有效 `sync_items`）。
   - **密钥轮换事务防并发写入旧世代**：服务端 `POST /v1/scopes/{id}/push` 拒绝 `key_epoch < scopes.current_epoch` 的写入（返回 `409 ERR_STALE_KEY_EPOCH`），强制客户端先拉取新世代密钥再重签重推。

### 3.3 统一密文信封（`EncryptedEnvelopeV2`）与强制 AAD 绑定

所有 L1/L2/L3 密文统一使用 **ChaCha20-Poly1305** 封装，且**强制绑定结构化 AAD**，防止服务端移花接木、跨租户替换或跨条目重放：

```text
AAD = UTF-8("atelier:e2ee:v2"
      + "|scope="  + scope_id_uuid
      + "|ns="     + namespace
      + "|id="     + item_id
      + "|rev="    + rev_decimal
      + "|epoch="  + key_epoch_decimal)
```

明文结构先经 `zstd`（level 3，小载荷 `< 128B` 跳过压缩标记 `flags = 0`）再以随机 96-bit Nonce 加密：

```rust
/// 位于 `crates/atelier-sync-proto`（客户端与服务端共享，服务端仅校验外层元数据，永不解密）
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedEnvelopeV2 {
    pub version: u8,         // 固定为 2
    pub key_epoch: u32,
    pub compression: u8,     // 0 = none, 1 = zstd
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>, // 含 16B Poly1305 Tag
}
```

### 3.4 域内安全内容寻址去重（CAS Chunking）

对 L2 大文件（`assets/` 图片/PDF、大 Markdown 附件）采用 **4 MiB 固定分块**（单块明文上限 4 MiB）：
- **防跨租户确认攻击（Confirmation Attack）**：严禁全局按明文哈希去重，避免攻击者通过“秒传”探测其他租户是否持有某份敏感文件。
- **域内去重公式**：
  - `chunk_id = hex(BLAKE3(HMAC-SHA256(ScopeDedupKey, plaintext_chunk)))`；
  - 同一 `scope_id` 内，不同设备或重复附件上传相同分块 100% 命中秒传；跨 `scope_id` 的相同明文块产生完全不可关联的 `chunk_id`。
  - 每块使用独立随机 Nonce + `AAD = "atelier:blob:v2|scope={scope_id}|chunk={chunk_id}|epoch={key_epoch}"` 加密上传 S3，客户端在元信息中记录每块的 `chunk_id` 与 `cipher_sha256` 校验完整性。

---

## 4. 全量数据域同步映射（L1 / L2 / L3 / L4）

### 4.1 全模块数据分级清单

| 层级 | `namespace` | 对应本机数据源 | `item_id` 规范 | 存储形态 | 保留策略 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **L1 凭据** | `vault_secret` | `atelier-vault`（拆为单条目） | `sec_<uuid>` | 内联密文 | 版本历史 + 回收站 |
| **L1 SSH 资产** | `ssh_host` / `ssh_gateway` | `mod-ssh` `ssh_assets.toml` | `<host_id>` / `<gw_id>` | 内联密文 | 版本历史 + 回收站 |
| **L1 DB 资产** | `db_conn` | `mod-db` `db/connections.json`（仅元信息，凭据引 `sec_*`） | `<conn_id>` | 内联密文 | 版本历史 + 回收站 |
| **L1 RDP 资产** | `rdp_host` | `mod-rdp` `rdp_assets.toml` | `<rdp_id>` | 内联密文 | 版本历史 + 回收站 |
| **L1 主壳配置** | `project` / `preset` / `ai_profile` / `host_settings` | `atelier-host-core` `config.json`（剥离本机路径与窗口坐标） | `<id>` / `singleton` | 内联密文 | 版本历史 + 回收站 |
| **L1 知识状态** | `kb_space` / `kb_highlight` / `kb_item_state` / `kb_read_state` / `kb_feed` | `mod-knowledge` 非派生状态（从缓存 DB 剥离） | `<space_id>` / `<hl_id>` / `<doc_id>` / `<feed_id>` | 内联密文 | 版本历史 + 回收站 |
| **L1 分享注册表** | `share_registry` | Live Share 句柄（含 `share_id`、`ShareKey`、`doc_id`） | `<share_id>` | 内联密文 | 随分享吊销软删 |
| **L2 知识正文** | `kb_doc` | Space 下 `.md` 文件（逻辑路径 `space_id + rel_path`） | `<doc_id>` | `<= 256 KiB` 内联；超出走 CAS `blob_chunks` | GFS 版本历史 + 回收站 |
| **L2 知识附件** | `kb_asset` | Space 下 `assets/*`（图片/PDF/附件） | `<space_id>/<rel_path_hash>` | 元信息内联 + 4 MiB CAS `blob_chunks` | 延迟 30 天物理 GC |
| **L3 SQL 审计** | `audit_db_sql` | `mod-db` `<data_dir>/db/audit/audit-YYYYMM[-N].jsonl` | `seg_<ulid>` | Append-Only 加密分段包（S3 `audit/`） | 按策略 90–365 天 + Object Lock |
| **L3 SSH 日志** | `audit_ssh_log` | `mod-ssh` `SessionLogger` 脱敏会话日志 | `seg_<ulid>` | Append-Only 加密分段包（S3 `audit/`） | 按策略 90–365 天 + Object Lock |
| **L4 禁传本地数据** | — | `chunks_fts`、`chunk_embeddings`、`modules/` 二进制、`<data_dir>/knowledge/local_mounts.json`、窗口坐标、OS Keyring、未脱敏 PTY 原始缓冲 | — | **严禁上传** | 本机缓存或换机重建 |

### 4.2 跨操作系统路径解耦（macOS ↔ Windows）
- 同步对象 `kb_space` 仅存 `space_id`、`name`、`icon`、`default_ai_exclude`、`retention_override`；
- 本机路径映射固定写入 `<data_dir>/knowledge/local_mounts.json`（格式：`{ "<space_id>": "/Users/.../AtelierKnowledge/work" }`），属于 L4 永不上传；
- 新设备拉取到一个尚未挂载的 `kb_space` 时，默认自动挂载到 `<default_spaces_root>/<space_slug>`，并允许用户随时在 UI 重新绑定本地目录。

### 4.3 离线 Outbox 与冲突解决规范
- **客户端持久化队列**：`atelier-sync` 在本机维护轻量 SQLite Outbox（`<data_dir>/sync_state.db`），记录各 Scope 的 `last_cursor_seq`、每条目已知 `base_rev` 及待推送变更，断网离线工作不受任何影响，联网后自动批量合并推送。
- **按类型确定性冲突解决（绝不静默丢数据）**：
  1. `push` 带 `base_rev`；若服务端 `current_rev != base_rev`，该条返回 `409 Conflict` 并附带服务端最新密文；
  2. **结构化条目（L1）**：客户端解密双方后，按字段三方合并（若本机有 `base` 快照）或保留高时间戳版本并自动把冲突版本另存为 `conflict` 副本（附带设备名与时间）供用户在冲突面板一键对比择优；
  3. **Markdown 文档（`kb_doc`）**：若两台设备并发修改同一文档，客户端保留服务端最新版为原路径，同时在同目录生成 `<title>.conflict-<device>-<YYYYMMDDHHMM>.md`（并同样入同步队列），在知识库顶部弹出醒目提示条。

---

## 5. 零知识安全分享链接（Fragment E2EE Share）

### 5.1 核心安全红线
1. **服务端 100% 不可见、不可搜索**：分享链接的解密密钥放在 URL Fragment（`#k=...`）中，依据 RFC 3986 **永远不会随 HTTP 请求发送给服务端**。服务端、CDN、Nginx 访问日志、数据库全量均无密钥、无明文、无全文索引。
2. **硬性禁发资产**：`vault_secret`、SSH/DB/RDP 凭据原文、私钥、TOTP Secret **代码层硬禁止**创建分享链接。
3. **`ai_exclude` 与运维脱敏保护**：
   - 标记 `ai_exclude: true` 的文档默认禁止分享；组织级策略 `orgs.allow_ai_exclude_share = false` 时不可绕过；个人空间需显式勾选高危二次确认；
   - 含 `atelier:ssh` / `atelier:db` Runbook 代码块的文档在打包分享前，自动检测内网 IP / 域名 / 主机别名并弹出脱敏预览开关（默认展示脱敏占位符或由用户显式确认保留）。

### 5.2 分享创建与访客解密时序图

```mermaid
sequenceDiagram
    participant C as Atelier 客户端
    participant S as atelier-sync-server
    participant O as S3 / R2 对象存储
    participant B as 访客浏览器 (/s/:share_id)

    Note over C: 1. 安全预检 (禁 Vault / 检 ai_exclude / Runbook 脱敏)
    Note over C: 2. 组装 ShareBundle (Markdown + 引用的 assets 块 + 可选划线)
    Note over C: 3. 随机生成 32B ShareKey (与 ScopeKey 零关联)
    Note over C: 4. 若设提取码: ContentKey = KDF(ShareKey || code, pw_salt)
    Note over C: 5. ChaCha20-Poly1305 加密 manifest 与资产块
    C->>S: POST /v1/shares (密文 manifest + 策略 + 可选 access_code_verifier)
    S-->>C: 返回 share_id 与附件块预签名上传 URL
    C->>O: PUT 加密附件块 (Pre-signed URL)
    C->>S: POST /v1/shares/{share_id}/commit
    Note over C: 6. 客户端本地拼装链接: https://host/s/{share_id}#k={base64url(ShareKey)}

    B->>S: GET /s/{share_id} (浏览器自动剥离 #k=...)
    S-->>B: 200 OK 静态只读 Web Viewer (强 CSP / no-referrer / noindex)
    Note over B: 7. JS 从 window.location.hash 读取 ShareKey (若有提取码则提示输入)
    B->>S: POST /v1/public/shares/{share_id}/fetch (可选带 access_code_proof)
    S-->>B: 校验限流/有效期/原子 view_count 后返回密文 manifest 与附件下载 URL
    B->>O: GET 加密附件块 (Pre-signed URL)
    Note over B: 8. 浏览器内存 WASM/JS 解密 -> DOMPurify 净化 -> 渲染文档与 Blob 图片
```

### 5.3 三种分享模式

| 模式 (`mode`) | 密钥传递方式 | 适用场景 | 更新与吊销行为 |
| :--- | :--- | :--- | :--- |
| **`public_snapshot`**（默认） | URL `#k=<base64url(ShareKey)>` | 对外发给外部合作方/访客的定格文档 | 生成时刻内容冻结，本地继续改稿不外泄；吊销即 `410 Gone` |
| **`public_live`** | URL `#k=<base64url(ShareKey)>`（客户端加密存 `share_registry`） | 持续维护的对外文档/SOP/说明页 | 原链接不变，用户修改后点击「推送更新到分享」用原 `ShareKey` 重加密覆盖 |
| **`internal`** | **无 `#fragment`**；用目标成员 `X25519` 公钥包装 `ShareKey` 存 `share_grants` | 组织内部定向共享单篇文档给指定同事 | 访客必须登录目标 Atelier 账号（客户端或登录态 Web）才可解密，审计精确记录到人 |

### 5.4 访问口令（提取码）与防爆破规范
当用户启用提取码（支持 4–32 位自定义口令或系统生成的 6 位字母数字码）时：
- **内容加密密钥**：默认采用浏览器原生 `SubtleCrypto` 加速且零外部 WASM 依赖的 `PBKDF2-HMAC-SHA256`（`ContentKey = PBKDF2-HMAC-SHA256(ShareKey || 0x00 || access_code, access_code_salt, 310_000)`，并在 HTTP 局域网无 `crypto.subtle` 场景自动回退纯 JS 实现），同时 `access_code_params_json` 显式记录算法与迭代参数并兼容扩展 `argon2id`；
- **服务端防爆破校验值**：`code_proof = HMAC-SHA256(access_code, "atelier-share-proof|" || share_id)`，服务端存 `Argon2id(code_proof, verifier_salt)`；
- **限流熔断**：同一 `(share_id, client_ip)` 连续输错 5 次锁定 15 分钟；同一 `share_id` 全网累计输错 30 次自动暂停分享并通知创建者。

### 5.5 静态只读 Web Viewer 安全规范
- 由 `atelier-sync-server` 通过 `rust-embed` 内嵌提供 `/s/{share_id}` 与 `/s/assets/*`，**零外部 CDN / 字体 / 统计脚本依赖**；
- 强制返回以下安全 HTTP 响应头：
  - `Content-Security-Policy: default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' blob:; connect-src 'self' <configured-s3-public-origin>; frame-ancestors 'none'; base-uri 'none'; form-action 'none'`
  - `Referrer-Policy: no-referrer`
  - `X-Robots-Tag: noindex, nofollow, noarchive`
  - `Cache-Control: no-store, private`
  - `X-Content-Type-Options: nosniff`
- Markdown 渲染必须经严格白名单 HTML 净化（禁用内联脚本、事件属性、`javascript:`/`data:text/html` URI），解密后的图片通过 `URL.createObjectURL(blob)` 挂载并在页面卸载时释放。

### 5.6 阅后即焚与并发原子计数
- `POST /v1/public/shares/{share_id}/fetch` 在单条 PostgreSQL 原子更新语句中完成校验与计数：
  ```sql
  UPDATE shares
  SET view_count = view_count + 1
  WHERE id = $1
    AND revoked_at IS NULL
    AND (expires_at IS NULL OR expires_at > NOW())
    AND (max_views IS NULL OR view_count < max_views)
  RETURNING *;
  ```
- 若返回空行，立刻响应 `410 Gone`（不区分“已吊销/过期/超次”，减少侧信道探测）；当 `max_views = 1` 且成功返回后，后台异步将密文块转入物理清理队列。

---

## 6. 服务端数据保留引擎（Retention Engine）与容灾体系

### 6.1 四层数据防丢护栏

1. **软删除回收站（Tombstone Grace Period）**：
   - 客户端删除条目仅写入 `deleted_at = NOW()` 并生成一条 `deleted = true` 的 `item_revisions` 记录，在 `soft_delete_days`（默认 **30 天**，组织可配 7–365 天）内支持任意时间一键恢复。
2. **GFS 阶梯式历史版本压缩**：
   - 每次修改均在 `item_revisions` 留存快照；后台 `RetentionWorker`（经 `pg_try_advisory_lock` 多副本单点抢锁，每日 UTC 03:00 执行）按 `retention_policies` 自动裁剪旧版本：
     - `pinned = true`：永久保留，永不裁剪；
     - 最近 `full_revision_days`（默认 **7 天**）：保留每一次修改版本；
     - `7–30 天`（`daily_revision_days`）：每天保留最后 1 个版本；
     - `30–365 天`（`weekly_revision_days`）：每周保留最后 1 个版本；
     - 超过最大保留期的非 pinned 版本清理，并原子扣减对应 `blobs.ref_count`。
3. **批量误删 / 异常客户端熔断（Circuit Breaker）**：
   - 单次 `push` 或 5 分钟滑动窗口内同一设备发起的删除条目数超过该 Scope 活跃条目总数的 `bulk_delete_ratio_pct`（默认 **30%**）且绝对数量 `>= bulk_delete_min_items`（默认 **20 条**）时，服务端拒绝整批写入并返回 `428 Precondition Required` + 一次性 `confirm_challenge`（有效期 5 分钟）；
   - 客户端收到 `428` 后必须弹出高危红色确认框（列出受影响命名空间与条数），经用户显式确认并附带 `confirm_challenge` 签名重试后才放行，同时写入 `security_audit_logs`。
4. **两阶段延迟物理 GC**：
   - `blobs.ref_count` 降至 0 时绝不立即删对象存储文件，仅置 `unreferenced_since = NOW()`；
   - 仅当 `NOW() - unreferenced_since >= soft_delete_days` 且复查仍为 `ref_count = 0` 时，Worker 才先删 S3 对象再删 `blobs` 记录，彻底杜绝并发上传/恢复误删块。

### 6.2 L3 审计分片不可变留存
- `mod-db` SQL 审计 JSONL 与 `mod-ssh` 脱敏会话日志按“每小时或每 500 条/2 MiB”在客户端打包压缩加密，形成不可变 `audit_segment`；
- 每段携带前一段的 `prev_hash`（按 `(scope_id, segment_type, device_id)` 形成防删改哈希链）及设备 Ed25519 签名；
- 服务端将审计分段写入对象存储独立前缀 `audit/<scope_id>/...`，生产环境强烈建议开启 **S3 Object Lock（Governance / Compliance Mode）** 至 `retain_until`，在合规保留期内连数据库超级管理员也无法物理抹除。

### 6.3 服务端底层高可用与运维指标
- **数据库容灾**：PostgreSQL 16 主从异步/半同步复制 + 持续 WAL 归档（`pgBackRest` / `WAL-G` 归档至独立容灾桶），实现任意秒级 PITR 恢复；
- **对象存储容灾**：主桶开启 Versioning + 跨区域复制（CRR）；
- **可观测性**：暴露 `/metrics`（Prometheus：推送 QPS、冲突率、熔断触发次数、各组织存储配额占比、GC 回收字节数、分享限流命中数）与 `/healthz` / `/readyz` 探针。

---

## 7. PostgreSQL 完整数据库 Schema（DDL 规范）

所有业务表均以 `org_id` / `scope_id` 强隔离，生产环境可在应用层连接池会话设置 `SET LOCAL app.current_user_id = ...` 配合 PostgreSQL RLS 实现双保险。

```sql
-- ============================================================
-- 1. 组织、用户、密钥包与多设备管理
-- ============================================================
CREATE TABLE orgs (
    id                      UUID PRIMARY KEY,
    name                    TEXT NOT NULL,
    allow_public_share      BOOLEAN NOT NULL DEFAULT TRUE,
    allow_ai_exclude_share  BOOLEAN NOT NULL DEFAULT FALSE,
    storage_quota_bytes     BIGINT NOT NULL DEFAULT 10737418240, -- 10 GiB
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE users (
    id                      UUID PRIMARY KEY,
    email                   TEXT UNIQUE NOT NULL,
    display_name            TEXT NOT NULL DEFAULT '',
    auth_verifier           BYTEA NOT NULL, -- Argon2id(AuthKey, server_salt)
    server_auth_salt        BYTEA NOT NULL,
    client_kdf_salt         BYTEA NOT NULL, -- 客户端派生 MasterSeed 用盐
    client_kdf_params_json  JSONB NOT NULL,
    storage_quota_bytes     BIGINT NOT NULL DEFAULT 2147483648, -- 个人默认 2 GiB
    status                  TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE org_members (
    org_id      UUID NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    user_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role        TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'member')),
    joined_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at  TIMESTAMPTZ,
    PRIMARY KEY (org_id, user_id)
);

CREATE TABLE user_key_bundles (
    user_id                 UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    encrypted_root_bundle   BYTEA NOT NULL, -- KEK(UserRootKey + SignPriv + BoxPriv)
    recovery_bundle         BYTEA NOT NULL, -- RecoveryKey(UserRootKey + SignPriv + BoxPriv)
    sign_pub_key            BYTEA NOT NULL, -- Ed25519 公钥 (32B)
    box_pub_key             BYTEA NOT NULL, -- X25519 公钥 (32B)
    key_version             INT NOT NULL DEFAULT 1,
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE devices (
    id                  UUID PRIMARY KEY,
    user_id             UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_name         TEXT NOT NULL,
    device_os           TEXT NOT NULL CHECK (device_os IN ('macos', 'windows', 'linux')),
    app_version         TEXT NOT NULL DEFAULT '',
    device_pub_key      BYTEA NOT NULL,     -- Ed25519 设备公钥 (32B)
    refresh_token_hash  BYTEA NOT NULL,
    last_seen_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at          TIMESTAMPTZ
);
CREATE INDEX idx_devices_user_active ON devices (user_id) WHERE revoked_at IS NULL;

-- ============================================================
-- 2. 隔离域 (Scopes) 与多世代密钥分发
-- ============================================================
CREATE TABLE scopes (
    id              UUID PRIMARY KEY,
    org_id          UUID REFERENCES orgs(id) ON DELETE CASCADE, -- NULL = 个人域
    owner_user_id   UUID NOT NULL REFERENCES users(id),
    kind            TEXT NOT NULL CHECK (kind IN ('personal', 'team')),
    name_ciphertext BYTEA NOT NULL,         -- 域名称同样由 ScopeKey 加密或个人域由 RootKey 加密
    head_seq        BIGINT NOT NULL DEFAULT 0,
    current_epoch   INT NOT NULL DEFAULT 1,
    used_bytes      BIGINT NOT NULL DEFAULT 0,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_scopes_org ON scopes (org_id) WHERE org_id IS NOT NULL;

CREATE TABLE scope_members (
    scope_id    UUID NOT NULL REFERENCES scopes(id) ON DELETE CASCADE,
    user_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role        TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'editor', 'viewer')),
    joined_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at  TIMESTAMPTZ,
    PRIMARY KEY (scope_id, user_id)
);
CREATE INDEX idx_scope_members_user ON scope_members (user_id) WHERE revoked_at IS NULL;

CREATE TABLE scope_key_grants (
    scope_id        UUID NOT NULL REFERENCES scopes(id) ON DELETE CASCADE,
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    key_epoch       INT NOT NULL,
    ephemeral_pub   BYTEA NOT NULL,         -- X25519 临时公钥 (32B)
    wrapped_key     BYTEA NOT NULL,         -- ChaCha20-Poly1305 加密的 ScopeKey[epoch]
    granted_by      UUID NOT NULL REFERENCES users(id),
    grant_sig       BYTEA NOT NULL,         -- granted_by Ed25519 签名 (64B)
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (scope_id, user_id, key_epoch)
);

-- ============================================================
-- 3. L1/L2 核心同步账本、历史版本与 CAS 块存储
-- ============================================================
CREATE TABLE sync_items (
    scope_id        UUID NOT NULL REFERENCES scopes(id) ON DELETE CASCADE,
    namespace       TEXT NOT NULL,
    item_id         TEXT NOT NULL,
    rev             BIGINT NOT NULL,
    seq             BIGINT NOT NULL,
    key_epoch       INT NOT NULL,
    envelope        BYTEA,                  -- 小对象内联 EncryptedEnvelopeV2 (<= 256 KiB)
    blob_chunks     TEXT[] NOT NULL DEFAULT '{}',
    payload_bytes   BIGINT NOT NULL,
    deleted_at      TIMESTAMPTZ,
    updated_by_user UUID NOT NULL REFERENCES users(id),
    updated_by_dev  UUID NOT NULL REFERENCES devices(id),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (scope_id, namespace, item_id)
);
CREATE INDEX idx_sync_items_seq ON sync_items (scope_id, seq);
CREATE INDEX idx_sync_items_trash ON sync_items (scope_id, deleted_at) WHERE deleted_at IS NOT NULL;

CREATE TABLE item_revisions (
    scope_id        UUID NOT NULL REFERENCES scopes(id) ON DELETE CASCADE,
    namespace       TEXT NOT NULL,
    item_id         TEXT NOT NULL,
    rev             BIGINT NOT NULL,
    seq             BIGINT NOT NULL,
    key_epoch       INT NOT NULL,
    envelope        BYTEA,
    blob_chunks     TEXT[] NOT NULL DEFAULT '{}',
    payload_bytes   BIGINT NOT NULL,
    deleted         BOOLEAN NOT NULL DEFAULT FALSE,
    pinned          BOOLEAN NOT NULL DEFAULT FALSE,
    updated_by_user UUID NOT NULL REFERENCES users(id),
    updated_by_dev  UUID NOT NULL REFERENCES devices(id),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (scope_id, namespace, item_id, rev)
);
CREATE INDEX idx_item_revisions_gc ON item_revisions (scope_id, created_at) WHERE pinned = FALSE;

CREATE TABLE blobs (
    scope_id            UUID NOT NULL REFERENCES scopes(id) ON DELETE CASCADE,
    chunk_id            TEXT NOT NULL,      -- hex(BLAKE3(HMAC(ScopeDedupKey, plaintext)))
    storage_key         TEXT NOT NULL UNIQUE,
    cipher_sha256       BYTEA NOT NULL,     -- 32B
    size_bytes          BIGINT NOT NULL,
    ref_count           INT NOT NULL DEFAULT 0 CHECK (ref_count >= 0),
    committed           BOOLEAN NOT NULL DEFAULT FALSE,
    unreferenced_since  TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (scope_id, chunk_id)
);
CREATE INDEX idx_blobs_gc ON blobs (unreferenced_since) WHERE ref_count = 0 AND unreferenced_since IS NOT NULL;

-- ============================================================
-- 4. L3 Append-Only 加密审计分片
-- ============================================================
CREATE TABLE audit_segments (
    id              UUID PRIMARY KEY,
    scope_id        UUID NOT NULL REFERENCES scopes(id) ON DELETE CASCADE,
    segment_type    TEXT NOT NULL CHECK (segment_type IN ('db_sql', 'ssh_session')),
    key_epoch       INT NOT NULL,
    time_from       TIMESTAMPTZ NOT NULL,
    time_to         TIMESTAMPTZ NOT NULL,
    entry_count     INT NOT NULL,
    prev_hash       BYTEA NOT NULL,         -- 链式防篡改前驱哈希 (32B)
    segment_hash    BYTEA NOT NULL,         -- 本段密文 SHA-256 (32B)
    device_sig      BYTEA NOT NULL,         -- 上传设备 Ed25519 签名 (64B)
    storage_key     TEXT NOT NULL UNIQUE,
    size_bytes      BIGINT NOT NULL,
    retain_until    TIMESTAMPTZ NOT NULL,
    uploaded_by     UUID NOT NULL REFERENCES users(id),
    uploaded_dev    UUID NOT NULL REFERENCES devices(id),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_audit_segments_scope_time ON audit_segments (scope_id, segment_type, time_from DESC);

-- ============================================================
-- 5. 零知识安全分享链接
-- ============================================================
CREATE TABLE shares (
    id                      TEXT PRIMARY KEY, -- 22 字符高熵 Base62
    scope_id                UUID NOT NULL REFERENCES scopes(id) ON DELETE CASCADE,
    creator_user_id         UUID NOT NULL REFERENCES users(id),
    mode                    TEXT NOT NULL CHECK (mode IN ('public_snapshot', 'public_live', 'internal')),
    encrypted_manifest      BYTEA NOT NULL,   -- ShareKey 加密的 ShareBundle 清单与正文
    blob_keys               TEXT[] NOT NULL DEFAULT '{}',
    total_bytes             BIGINT NOT NULL,
    access_code_salt        BYTEA,            -- 客户端 ContentKey 派生盐 (仅设提取码时非空)
    access_code_verifier    BYTEA,            -- 服务端防爆破 Argon2id(code_proof)
    access_code_params_json JSONB,
    max_views               INT CHECK (max_views IS NULL OR max_views >= 1),
    view_count              INT NOT NULL DEFAULT 0,
    expires_at              TIMESTAMPTZ,
    revoked_at              TIMESTAMPTZ,
    allow_download          BOOLEAN NOT NULL DEFAULT TRUE,
    committed               BOOLEAN NOT NULL DEFAULT FALSE,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_shares_creator ON shares (creator_user_id, created_at DESC);
CREATE INDEX idx_shares_cleanup ON shares (expires_at, revoked_at);

CREATE TABLE share_grants (
    share_id        TEXT NOT NULL REFERENCES shares(id) ON DELETE CASCADE,
    target_user_id  UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    ephemeral_pub   BYTEA NOT NULL,         -- X25519 临时公钥
    wrapped_key     BYTEA NOT NULL,         -- 包装后的 ShareKey
    grant_sig       BYTEA NOT NULL,         -- 创建者 Ed25519 签名
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (share_id, target_user_id)
);

-- ============================================================
-- 6. 保留策略、幂等缓存与服务端安全审计
-- ============================================================
CREATE TABLE retention_policies (
    scope_id                UUID PRIMARY KEY REFERENCES scopes(id) ON DELETE CASCADE,
    soft_delete_days        INT NOT NULL DEFAULT 30 CHECK (soft_delete_days BETWEEN 7 AND 3650),
    full_revision_days      INT NOT NULL DEFAULT 7,
    daily_revision_days     INT NOT NULL DEFAULT 30,
    weekly_revision_days    INT NOT NULL DEFAULT 365,
    audit_retain_days       INT NOT NULL DEFAULT 180 CHECK (audit_retain_days BETWEEN 30 AND 3650),
    bulk_delete_ratio_pct   INT NOT NULL DEFAULT 30 CHECK (bulk_delete_ratio_pct BETWEEN 5 AND 100),
    bulk_delete_min_items   INT NOT NULL DEFAULT 20
);

CREATE TABLE idempotency_keys (
    scope_id        UUID NOT NULL,
    idem_key        TEXT NOT NULL,
    response_status SMALLINT NOT NULL,
    response_body   JSONB NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (scope_id, idem_key)
);

CREATE TABLE security_audit_logs (
    id          BIGSERIAL PRIMARY KEY,
    org_id      UUID,
    scope_id    UUID,
    actor_user  UUID,
    actor_dev   UUID,
    action      TEXT NOT NULL,
    target_id   TEXT,
    client_ip   INET,
    meta_json   JSONB NOT NULL DEFAULT '{}',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_sec_audit_scope_time ON security_audit_logs (scope_id, created_at DESC);
```

---

## 8. REST + WebSocket 完整 API 契约

### 8.1 通用约定与标准错误码
- **传输要求**：生产强制 HTTPS（TLS 1.3）；客户端复用 `atelier-host-core::NetworkProfile`（代理分流 + 企业私有 CA）；
- **鉴权与幂等**：受保护接口携带 `Authorization: Bearer <jwt>`（短期 15 分钟）；所有写请求携带 `Idempotency-Key: <uuid>`；
- **标准错误响应**：`{ "code": "ERR_*", "message": "...", "details": { ... } }`：
  - `401 ERR_UNAUTHORIZED` / `ERR_DEVICE_REVOKED`
  - `403 ERR_FORBIDDEN` / `ERR_SHARE_POLICY_DENIED`
  - `409 ERR_REV_CONFLICT` / `ERR_STALE_KEY_EPOCH`
  - `410 ERR_SHARE_GONE`（分享链接已过期、已吊销或已达浏览上限）
  - `413 ERR_QUOTA_EXCEEDED`
  - `428 ERR_BULK_DELETE_CONFIRM_REQUIRED`
  - `429 ERR_RATE_LIMITED`

### 8.2 全量接口矩阵

| 分组 | 方法与路径 | 核心能力 |
| :--- | :--- | :--- |
| **认证与密钥** | `POST /v1/auth/kdf-params` | 按邮箱查询登录前 `client_kdf_salt` 与 `client_kdf_params_json`（不存在返回确定性伪盐防账号枚举） |
| | `POST /v1/auth/register` / `login` / `refresh` / `logout` | 注册（上传 `user_key_bundles` 与个人域初始化）、登录签发 JWT+Refresh、刷新与登出 |
| | `GET/PUT /v1/keys/bundle` | 读取/改口令轮换 `encrypted_root_bundle` 与 `recovery_bundle` |
| | `GET /v1/devices` · `DELETE /v1/devices/{device_id}` | 列出已绑定设备并支持一键远程吊销 |
| **组织与多人域** | `POST /v1/orgs` · `GET/PATCH /v1/orgs/{org_id}` | 创建组织、配置外发分享开关、配额与成员管理 |
| | `POST /v1/scopes` · `GET /v1/scopes` | 创建/列出当前用户所属的个人与团队域及最新 `head_seq` |
| | `GET /v1/scopes/{id}/keys` | 拉取当前用户在该域所有 `key_epoch` 的 `scope_key_grants` |
| | `POST /v1/scopes/{id}/members` · `DELETE .../members/{uid}` | 增删域成员（含下发包装密钥） |
| | `POST /v1/scopes/{id}/rotate-key` | 原子升 `current_epoch + 1` 并批量提交剩余成员的新 `scope_key_grants` |
| **核心增量同步** | `GET /v1/scopes/{id}/changes?since_seq=N&limit=200` | 拉取 `seq > N` 的新增/更新/软删除条目、`head_seq` 与 `has_more` |
| | `POST /v1/scopes/{id}/push` | 批量增量推送（事务乐观锁、`item_revisions` 留存、409 冲突详情、428 误删熔断） |
| | `GET /v1/ws`（以及 `GET /v1/events` SSE 降级） | 实时订阅有权限的 `scope_id`，接收 `{ "type": "scope_updated", "scope_id", "head_seq" }` 与 `{ "type": "device_revoked" }` |
| **CAS 块存储** | `POST /v1/scopes/{id}/blobs/check` | 批量提交 `chunk_id[]`，返回 `missing: string[]` 实现域内秒传 |
| | `POST /v1/scopes/{id}/blobs/presign-upload` | 校验配额并签发 5 分钟 S3 直传 URL |
| | `POST /v1/scopes/{id}/blobs/commit` | 校验对象大小与 `cipher_sha256`，置 `committed = true` |
| | `POST /v1/scopes/{id}/blobs/presign-download` | 批量换取 5 分钟下载 URL |
| **保留、回收站与回滚** | `GET/PUT /v1/scopes/{id}/retention-policy` | 查询/调整保留天数、GFS 策略与误删熔断阈值 |
| | `GET /v1/scopes/{id}/trash?cursor=...` | 分页查看回收站内软删除条目 |
| | `GET /v1/scopes/{id}/items/{ns}/{item_id}/revisions` | 列出对象历史版本元信息（`rev`、`created_at`、`updated_by_dev`、`pinned`、`payload_bytes`） |
| | `GET /v1/scopes/{id}/items/{ns}/{item_id}/revisions/{rev}` | 拉取指定历史版本密文供客户端预览对比 |
| | `POST /v1/scopes/{id}/items/{ns}/{item_id}/restore` | 从回收站或指定 `rev` 恢复为新版本；`PATCH .../revisions/{rev}/pin` 切换永久保留 |
| **L3 审计留存** | `POST /v1/scopes/{id}/audit/presign` & `commit` | 上传不可变 SQL/SSH 审计分段包，校验 `prev_hash` 连续性与设备签名 |
| | `GET /v1/scopes/{id}/audit/segments?type=...&from=...&to=...` | 按类型与时间区间列出并签发下载 URL 供客户端解密回溯 |
| | `GET /v1/scopes/{id}/security-audit` | 查看服务端安全审计日志（登录、设备吊销、成员变动、分享访问、熔断事件） |
| **安全分享链接** | `POST /v1/shares` & `POST /v1/shares/{id}/commit` | 创建分享（校验组织外发策略），签发附件上传 URL 并提交生效 |
| | `GET /v1/shares` · `PUT /v1/shares/{id}` · `DELETE /v1/shares/{id}` | 列出管理外链、Live Share 推送新密文、一键吊销（`410 Gone`） |
| | `GET /s/{id}` | 匿名返回内嵌只读 Web Viewer（静态 HTML/CSS/JS/WASM + 强安全响应头） |
| | `POST /v1/public/shares/{id}/fetch` | 匿名拉取公开分享密文（可选 `access_code_proof`），原子递增 `view_count` |
| | `GET /v1/shares/{id}/internal-fetch` | 登录态拉取 `internal` 模式分享密文及对应 `share_grants` 包装密钥 |

### 8.3 关键接口 Payload 示例（`POST /v1/scopes/{id}/push`）

```json
// Request
{
  "key_epoch": 3,
  "confirm_challenge": null,
  "items": [
    {
      "namespace": "kb_doc",
      "item_id": "doc_01JXYZ...",
      "base_rev": 12,
      "deleted": false,
      "envelope_b64": "...",
      "blob_chunks": ["8f2a...9c1d"],
      "payload_bytes": 18420
    }
  ]
}

// Response 200 OK (部分成功 + 单条冲突可同时返回，或按原子事务模式全成/全退)
{
  "head_seq": 4821,
  "accepted": [
    { "namespace": "kb_doc", "item_id": "doc_01JXYZ...", "new_rev": 13, "seq": 4821 }
  ],
  "conflicts": [
    {
      "namespace": "ssh_host",
      "item_id": "host_prod_01",
      "expected_base_rev": 4,
      "server_rev": 5,
      "server_seq": 4819,
      "server_key_epoch": 3,
      "server_envelope_b64": "...",
      "server_updated_by_dev": "dev_win_01"
    }
  ]
}
```

---

## 9. 工程落地与 Phase 3 并行实施规划

### 9.1 Crate 拓扑与 CI 红线守卫

```mermaid
flowchart LR
    Proto["atelier-sync-proto (纯协议 + E2EE 信封 + ShareBundle)"]
    Server["atelier-sync-server (独立部署服务端: Axum + SQLx-PG + S3 + 静态 Viewer)"]
    Vault["atelier-vault (升级 KEK/DEK + 条目导出)"]
    Know["mod-knowledge (剥离用户状态 + 解耦本地路径)"]
    Sync["atelier-sync (RemoteService + Outbox + CAS + Share)"]
    Desktop["atelier-desktop (设置同步/回收站/设备 + 知识库分享抽屉)"]

    Server --> Proto
    Sync --> Proto
    Desktop --> Sync
    Desktop --> Vault
    Desktop --> Know
```

- **依赖隔离红线（写入 `.github/workflows/ci.yml`）**：
  - `cargo tree -p atelier-desktop -e normal` 与 `cargo tree -p mod-db -e normal` 严禁出现 `atelier-sync-server`、`sqlx`、`tokio-postgres`、`redis`；
  - `cargo tree --workspace -i openssl-sys` 必须为 0；
  - `cargo tree -p atelier-sync-proto -p atelier-sync-server -i aws-lc-rs` 必须为 0（严锁 `rustls + ring`）。

### 9.2 分 Track 并行拆解（对应 `PLAN.md` Phase 3）

| Track | 名称 | 独占目录 / 主要文件 | 核心交付与验收门禁 |
| :--- | :--- | :--- | :--- |
| **Track G** | 共享协议与密码学底座 (`atelier-sync-proto`) | `crates/atelier-sync-proto/**` | 密钥派生（`Argon2id` + `HKDF`）、`X25519/Ed25519` 团队密钥包装验签、`EncryptedEnvelopeV2` + AAD 绑定、域内 CAS 哈希、ShareBundle 编解码与全套密码学向量单测（含篡改 AAD / 错口令 / 错世代拒绝测试） |
| **Track H** | 多人服务端与只读 Web Viewer (`atelier-sync-server`) | `crates/atelier-sync-server/**`（含 `migrations/`、`viewer/`、`Dockerfile`） | Axum REST + WS 全量端点、PostgreSQL 迁移与 RLS、CAS Pre-signed URL（S3 + 本地目录后端）、Retention & GC Worker、批量误删 `428` 熔断、防爆破限流、内嵌静态零知识 Web Viewer 与全套端到端集成测试 |
| **Track I** | 客户端引擎与前置改造 (`vault` / `knowledge` / `sync`) | `crates/atelier-vault/**`、`crates/mod-knowledge/**`、`crates/atelier-sync/**`、`crates/atelier-host-core/src/platform.rs` | `KEK/DEK` 两层信封与 Recovery Key、知识库非派生状态同步出口与 `local_mounts.json` 解耦、`RemoteService` 离线 Outbox + 4 MiB CAS + 409 冲突合并 + L3 审计分段上传 + Share 打包加密与更新 |
| **Track J** | 桌面端 UI 闭环 (`atelier-desktop`) | `crates/atelier-desktop/src/views/settings_sync.rs`、`crates/atelier-desktop/src/views/knowledge/{drawers.rs,tasks.rs,mod.rs}` | 设置页「Atelier 服务端」登录/绑定、团队域切换、设备管理与远程吊销、回收站 & 历史版本恢复、误删熔断二次确认弹窗；知识库绑定服务端后解锁「安全分享链接」抽屉（快照/Live/内部分享、提取码、有效期、阅后即焚、Runbook 脱敏预览与外链管理） |

---

## 10. 关键验收清单（上线前必过）

1. **零知识证明测试**：在服务端抓包并直接查询 PostgreSQL 全表及对象存储文件，断言不包含任何笔记正文、Vault 密钥、主机地址、SQL 语句及 URL `#k=` 密钥片段。
2. **多人与密钥轮换端到端**：用户 A 创建 Team Scope → 邀请用户 B（`editor`）→ 双方协作写入与实时 WS 通知 → 踢出用户 B 触发 `epoch + 1` → 断言用户 B 无法再拉取也无法解密新世代密文。
3. **数据保留与防丢端到端**：修改同一文档 15 次验证历史回溯与 `pin` 保护；软删除后从回收站一键恢复；模拟单次删 50% 条目触发 `428` 熔断；验证 `audit_segments` `prev_hash` 断链拒绝。
4. **安全分享链接端到端**：覆盖静态快照 / Live 更新 / 团队内部分享、提取码错误 5 次限流锁定、`max_views = 1` 并发双请求仅 1 次成功（另 1 次 `410`）、一键吊销即刻 `410`、校验响应头 `CSP` / `Referrer-Policy` / `X-Robots-Tag` 与 `ai_exclude` 拦截规则。
5. **工程质量基线**：`cargo test --workspace --locked` 全绿、`cargo clippy --workspace --all-targets --locked -- -D warnings` 0 警告、CI 依赖树红线 100% CLEAN。
