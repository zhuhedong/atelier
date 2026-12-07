//! Read-only local MCP server (JSON-RPC 2.0 over a minimal HTTP/1.1 `POST /mcp`): binds
//! 127.0.0.1 only, requires `Authorization: Bearer <token>` (constant-time compare), hides
//! `ai_exclude` connections, accepts a single SELECT / SHOW / EXPLAIN (no ANALYZE) per call,
//! always sends `read_only = true`, caps rows and masks sensitive columns and values. Vault
//! content is never exposed. MCP requires explicit per-connection `mcp_enabled` opt-in.
//! Configure each enabled connection with a read-only, least-privilege database account.

use crate::dialect::Dialect;
use crate::driver_hub::{HubError, Page, RequestOptions};
use crate::error::DbError;
use crate::safety::audit::AuditOutcome;
use crate::safety::guard::SafetyReason;
use crate::safety::masking::{MASK, is_sensitive_column, mask_sensitive_values};
use crate::safety::splitter::{StatementKind, Tok, classify, split_sql, tokens};
use crate::workbench::{DbWorkbench, Engine, engine_of, single_read_statement};
use serde_json::{Value, json};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

pub const PROTOCOL_VERSION: &str = "2025-06-18";
pub const MAX_BODY_BYTES: usize = 1 << 20;
const MAX_HEADER_BYTES: usize = 16 << 10;
const IO_TIMEOUT: Duration = Duration::from_secs(10);

pub const ERR_UNAUTHORIZED: i64 = -32001;
pub const ERR_READ_ONLY: i64 = -32002;
pub const ERR_AI_EXCLUDED: i64 = -32003;
pub const ERR_NOT_FOUND: i64 = -32004;
pub const ERR_INVALID_PARAMS: i64 = -32602;
pub const ERR_METHOD_NOT_FOUND: i64 = -32601;
pub const ERR_INTERNAL: i64 = -32000;

#[derive(Clone)]
pub struct McpConfig {
    /// Must be `127.0.0.1` (port 0 picks a free port).
    pub bind: SocketAddr,
    pub token: String,
    pub max_rows: usize,
    pub timeout: Duration,
}

impl McpConfig {
    pub fn new(token: impl Into<String>) -> Self {
        Self {
            bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            token: token.into(),
            max_rows: 200,
            timeout: Duration::from_secs(30),
        }
    }
}

impl std::fmt::Debug for McpConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("McpConfig")
            .field("bind", &self.bind)
            .field("token", &"***")
            .field("max_rows", &self.max_rows)
            .field("timeout", &self.timeout)
            .finish()
    }
}

pub struct DbMcpHandler {
    wb: Arc<DbWorkbench>,
    cfg: McpConfig,
    live_token: RwLock<String>,
}

type ToolResult = Result<Value, (i64, String)>;

fn tool_ok(structured: Value) -> Value {
    json!({
        "content": [{ "type": "text", "text": structured.to_string() }],
        "structuredContent": structured,
        "isError": false,
    })
}

const MAX_TOKEN_BYTES: usize = 256;

/// Compare a fixed number of slots regardless of the first difference or token length.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = u8::from(a.len() != b.len() || a.len() > MAX_TOKEN_BYTES);
    for i in 0..MAX_TOKEN_BYTES {
        diff |= a.get(i).copied().unwrap_or(0) ^ b.get(i).copied().unwrap_or(0);
    }
    diff == 0
}

fn str_arg<'a>(args: &'a Value, key: &str) -> Result<&'a str, (i64, String)> {
    args.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            (
                ERR_INVALID_PARAMS,
                format!("missing string argument `{key}`"),
            )
        })
}

fn hub_err(e: DbError) -> (i64, String) {
    match e {
        DbError::ConnectionNotFound(id) => (ERR_NOT_FOUND, format!("connection not found: {id}")),
        DbError::Hub(HubError::Driver { code, message }) if code == "not_found" => {
            (ERR_NOT_FOUND, message)
        }
        DbError::Blocked(r) => (ERR_READ_ONLY, format!("blocked by read-only policy: {r:?}")),
        other => (ERR_INTERNAL, other.to_string()),
    }
}

impl DbMcpHandler {
    pub fn new(wb: Arc<DbWorkbench>, cfg: McpConfig) -> Result<Self, DbError> {
        if cfg.bind.ip() != IpAddr::V4(Ipv4Addr::LOCALHOST) {
            return Err(DbError::Invalid(format!(
                "local MCP must bind 127.0.0.1, not {}",
                cfg.bind.ip()
            )));
        }
        if !(16..=MAX_TOKEN_BYTES).contains(&cfg.token.len()) {
            return Err(DbError::Invalid(format!(
                "MCP token must be 16 to {MAX_TOKEN_BYTES} bytes"
            )));
        }
        let live_token = RwLock::new(cfg.token.clone());
        Ok(Self {
            wb,
            cfg,
            live_token,
        })
    }

    pub fn config(&self) -> &McpConfig {
        &self.cfg
    }

    /// Hot-reloads the Bearer token without restarting the running listener.
    pub fn update_token(&self, new_token: impl Into<String>) -> Result<(), DbError> {
        let token = new_token.into();
        if !(16..=MAX_TOKEN_BYTES).contains(&token.len()) {
            return Err(DbError::Invalid(format!(
                "MCP token must be 16 to {MAX_TOKEN_BYTES} bytes"
            )));
        }
        if let Ok(mut guard) = self.live_token.write() {
            *guard = token;
        }
        Ok(())
    }

    /// `Authorization: Bearer <token>` with a constant-time comparison.
    pub fn authorize(&self, authorization: Option<&str>) -> bool {
        let Some(h) = authorization.map(str::trim) else {
            return false;
        };
        let Some((scheme, token)) = h.split_once(' ') else {
            return false;
        };
        let expected = self
            .live_token
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| self.cfg.token.clone());
        scheme.eq_ignore_ascii_case("bearer")
            && constant_time_eq(token.trim().as_bytes(), expected.as_bytes())
    }

    fn tools() -> Value {
        let conn =
            json!({ "type": "string", "description": "Connection id from list_connections" });
        json!([
            {
                "name": "list_connections",
                "description": "List database connections available to AI agents (id, name, driver, env).",
                "inputSchema": { "type": "object", "properties": {} },
            },
            {
                "name": "list_tables",
                "description": "List tables of a connection.",
                "inputSchema": { "type": "object", "properties": { "connection_id": conn }, "required": ["connection_id"] },
            },
            {
                "name": "describe_table",
                "description": "Columns, indexes and foreign keys of a table.",
                "inputSchema": { "type": "object", "properties": { "connection_id": conn, "table": { "type": "string" } }, "required": ["connection_id", "table"] },
            },
            {
                "name": "run_readonly_query",
                "description": "Run ONE read-only statement (SELECT / SHOW / EXPLAIN). Rows are capped and sensitive values masked.",
                "inputSchema": {
                    "type": "object",
                    "properties": { "connection_id": conn, "sql": { "type": "string" }, "limit": { "type": "integer", "minimum": 1 } },
                    "required": ["connection_id", "sql"],
                },
            },
        ])
    }

    /// Snapshot the authorized identity for the entire call.
    fn visible(&self, args: &Value) -> Result<atelier_db_proto::ConnectionConfig, (i64, String)> {
        let id = str_arg(args, "connection_id")?;
        let mut entry = self
            .wb
            .connection(id)
            .filter(|e| e.mcp_enabled && !e.config.ai_exclude)
            .ok_or_else(|| (ERR_NOT_FOUND, format!("connection not found: {id}")))?;
        entry.config.read_only = true;
        Ok(entry.config)
    }

    async fn call_tool(&self, name: &str, args: &Value) -> ToolResult {
        match name {
            "list_connections" => {
                let list: Vec<Value> = self
                    .wb
                    .connections()
                    .into_iter()
                    .filter(|e| e.mcp_enabled && !e.config.ai_exclude)
                    .map(|e| json!({ "id": e.config.id, "name": e.config.name, "driver": e.config.driver_id, "env": e.config.env }))
                    .collect();
                Ok(tool_ok(json!({ "connections": list })))
            }
            "list_tables" => {
                let c = self.visible(args)?;
                let snap = self
                    .wb
                    .hub()
                    .list_schemas(&c)
                    .await
                    .map_err(|e| hub_err(e.into()))?;
                let tables: Vec<Value> = snap
                    .tables
                    .iter()
                    .map(|t| json!({ "database": t.database, "name": t.name, "engine": t.engine, "row_estimate": t.row_estimate, "comment": t.comment }))
                    .collect();
                Ok(tool_ok(
                    json!({ "databases": snap.databases, "tables": tables }),
                ))
            }
            "describe_table" => {
                let c = self.visible(args)?;
                let table = str_arg(args, "table")?;
                let t = self
                    .wb
                    .hub()
                    .describe_table(&c, table)
                    .await
                    .map_err(|e| hub_err(e.into()))?;
                Ok(tool_ok(serde_json::to_value(t).unwrap_or(Value::Null)))
            }
            "run_readonly_query" => self.run_readonly_query(args).await,
            other => Err((ERR_INVALID_PARAMS, format!("unknown tool: {other}"))),
        }
    }

    async fn run_readonly_query(&self, args: &Value) -> ToolResult {
        let c = self.visible(args)?;
        let sql = str_arg(args, "sql")?;
        let engine = engine_of(&c).map_err(|e| (ERR_INVALID_PARAMS, e.to_string()))?;
        let reject = |reason: SafetyReason, msg: String| {
            self.wb.record(
                &c,
                sql,
                true,
                "block",
                AuditOutcome::Blocked {
                    reasons: vec![reason],
                },
                0,
            );
            Err((ERR_READ_ONLY, msg))
        };
        if let Engine::Sql(d) = engine {
            let stmts = split_sql(sql, d);
            if stmts.len() != 1 {
                return reject(
                    SafetyReason::MultiStatementInMcp,
                    "exactly one statement is allowed".into(),
                );
            }
            let info = classify(&stmts[0].text, d);
            let readable = |k: StatementKind| {
                matches!(
                    k,
                    StatementKind::Select
                        | StatementKind::Show
                        | StatementKind::Explain { analyze: false }
                )
            };
            if info.is_write || !readable(info.kind) || !readable(info.effective) {
                return reject(
                    SafetyReason::ReadOnlyLocked,
                    "only SELECT / SHOW / EXPLAIN (without ANALYZE) is allowed".into(),
                );
            }
        }
        let text = match single_read_statement(engine, sql) {
            Ok(t) => t,
            Err(_) => {
                return reject(
                    SafetyReason::ReadOnlyLocked,
                    "only read-only commands are allowed".into(),
                );
            }
        };
        let max = self.cfg.max_rows.max(1);
        let limit = args
            .get("limit")
            .and_then(Value::as_u64)
            .map_or(max, |l| (l as usize).clamp(1, max));
        let started = std::time::Instant::now();
        let res = self
            .wb
            .hub()
            .execute(
                &c,
                &text,
                Page { limit, offset: 0 },
                true,
                RequestOptions {
                    timeout: Some(self.cfg.timeout),
                },
            )
            .await;
        let elapsed = started.elapsed().as_millis() as u64;
        let mut page = match res {
            Ok(p) => p,
            Err(e) => {
                let (code, message) = crate::workbench::hub_error_parts(&e);
                self.wb.record(
                    &c,
                    &text,
                    true,
                    "allow",
                    AuditOutcome::Error {
                        code,
                        message: message.clone(),
                    },
                    elapsed,
                );
                return Err((ERR_INTERNAL, message));
            }
        };
        let truncated = page.rows.len() > limit;
        page.rows.truncate(limit);
        self.wb.record(
            &c,
            &text,
            true,
            "allow",
            AuditOutcome::Ok {
                affected_rows: 0,
                rows_returned: page.rows.len() as u64,
            },
            elapsed,
        );
        let projection = match engine {
            Engine::Sql(d) => sql_projection(&text, d),
            Engine::Mongo => mongo_projection(&text),
            Engine::Redis => Projection::ByName,
        };
        let sensitive: Vec<bool> = page
            .columns
            .iter()
            .enumerate()
            .map(|(i, col)| {
                is_sensitive_column(&col.name)
                    || match &projection {
                        Projection::ByName => false,
                        Projection::MaskAll => true,
                        Projection::MaskColumns(m) => {
                            m.len() != page.columns.len() || m.get(i).copied().unwrap_or(true)
                        }
                    }
            })
            .collect();
        let rows: Vec<Value> = page
            .rows
            .iter()
            .map(|r| {
                Value::Array(
                    r.iter()
                        .enumerate()
                        .map(|(i, v)| {
                            if sensitive.get(i).copied().unwrap_or(true)
                                && !matches!(v, atelier_db_proto::DbValue::Null)
                            {
                                Value::String(MASK.into())
                            } else {
                                match mask_sensitive_values(v) {
                                    atelier_db_proto::DbValue::Bytes(b) => {
                                        Value::String(format!("<{} bytes>", b.len()))
                                    }
                                    m => m.to_json_value(),
                                }
                            }
                        })
                        .collect(),
                )
            })
            .collect();
        Ok(tool_ok(json!({
            "columns": page.columns.iter().map(|c| c.name.clone()).collect::<Vec<_>>(),
            "rows": rows,
            "row_count": page.rows.len(),
            "has_more": page.has_more || truncated,
            "limit": limit,
        })))
    }

    /// One JSON-RPC message; `None` for notifications (no `id`).
    pub async fn handle_jsonrpc(&self, req: &Value) -> Option<Value> {
        let id = req.get("id").cloned()?;
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
        let params = req.get("params").cloned().unwrap_or(Value::Null);
        let result: ToolResult = match method {
            "initialize" => Ok(json!({
                "protocolVersion": params.get("protocolVersion").and_then(Value::as_str).unwrap_or(PROTOCOL_VERSION),
                "serverInfo": { "name": "atelier-mod-db", "version": env!("CARGO_PKG_VERSION") },
                "capabilities": { "tools": { "listChanged": false } },
                "instructions": "Read-only access to Atelier database connections. Results are row-capped and masked.",
            })),
            "ping" => Ok(json!({})),
            "tools/list" => Ok(json!({ "tools": Self::tools() })),
            "tools/call" => {
                let name = params.get("name").and_then(Value::as_str).unwrap_or("");
                let args = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                self.call_tool(name, &args).await
            }
            other => Err((ERR_METHOD_NOT_FOUND, format!("unsupported method: {other}"))),
        };
        Some(match result {
            Ok(r) => json!({ "jsonrpc": "2.0", "id": id, "result": r }),
            Err((code, message)) => {
                json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
            }
        })
    }
}

/// How reliably result columns can be traced back to source columns (for masking by name).
#[derive(Clone, Debug, PartialEq, Eq)]
enum Projection {
    /// Result names are source column names: mask by name (plus value patterns).
    ByName,
    /// Per select-list item: `true` = the source cannot be told, mask the whole column.
    MaskColumns(Vec<bool>),
    /// No reliable mapping (set operations, CTEs, derived tables, `*` mixed with
    /// expressions, renaming pipelines): mask every column.
    MaskAll,
}

/// Select-list analysis for MCP masking. Only bare column references (`col`, `t.col`, `"col"`,
/// optionally aliased to their own name) and literals keep their name; aliases, expressions
/// and function calls hide where a value comes from, so such columns are masked entirely.
/// Views can still rename columns server-side; MCP connections should use accounts without
/// access to sensitive views.
fn sql_projection(sql: &str, d: Dialect) -> Projection {
    let (mut toks, unclosed) = tokens(sql, d);
    if unclosed {
        return Projection::MaskAll;
    }
    toks.retain(|t| t.kind != Tok::ExecMarker);
    let word = |i: usize| {
        toks.get(i)
            .filter(|t| t.kind == Tok::Word)
            .map(|t| t.text(sql).to_ascii_uppercase())
    };
    let punct = |i: usize, c: u8| toks.get(i).is_some_and(|t| t.kind == Tok::Punct(c));
    if word(0).as_deref() != Some("SELECT") {
        return Projection::MaskAll;
    }
    let top = |i: usize| toks[i].depth == 0;
    if (0..toks.len()).any(|i| {
        top(i)
            && word(i)
                .is_some_and(|w| matches!(w.as_str(), "UNION" | "INTERSECT" | "EXCEPT" | "MINUS"))
    }) {
        return Projection::MaskAll;
    }
    let Some(from) = (1..toks.len()).find(|&i| top(i) && word(i).as_deref() == Some("FROM")) else {
        return Projection::MaskAll;
    };
    // Prove the entire source is a single base name, optionally qualified and aliased.
    // Unknown syntax (including joins, function calls and alias column lists) masks all.
    let unq = |t: &crate::safety::splitter::Token| {
        let s = t.text(sql);
        let inner = if let Some(v) = s.strip_prefix('"').and_then(|x| x.strip_suffix('"')) {
            v.replace("\"\"", "\"")
        } else if let Some(v) = s.strip_prefix('`').and_then(|x| x.strip_suffix('`')) {
            v.replace("``", "`")
        } else if let Some(v) = s.strip_prefix('[').and_then(|x| x.strip_suffix(']')) {
            v.replace("]]", "]")
        } else {
            s.to_string()
        };
        inner.to_lowercase()
    };
    let (table_path, table_alias) = {
        let ident = |i: usize| {
            toks.get(i)
                .is_some_and(|t| matches!(t.kind, Tok::Word | Tok::QuotedIdent))
        };
        let end = (from + 1..toks.len())
            .find(|&i| {
                top(i)
                    && word(i).is_some_and(|w| {
                        matches!(
                            w.as_str(),
                            "WHERE" | "GROUP" | "ORDER" | "HAVING" | "LIMIT" | "OFFSET" | "FETCH"
                        )
                    })
            })
            .unwrap_or(toks.len());
        let mut i = from + 1;
        if i >= end || !ident(i) {
            return Projection::MaskAll;
        }
        let mut path = vec![unq(&toks[i])];
        i += 1;
        while i + 1 < end && punct(i, b'.') && ident(i + 1) {
            path.push(unq(&toks[i + 1]));
            i += 2;
        }
        let alias = if word(i).as_deref() == Some("AS") {
            i += 1;
            if i >= end || !ident(i) {
                return Projection::MaskAll;
            }
            let a = unq(&toks[i]);
            i += 1;
            Some(a)
        } else if i < end && ident(i) {
            let a = unq(&toks[i]);
            i += 1;
            Some(a)
        } else {
            None
        };
        if i != end {
            return Projection::MaskAll;
        }
        (path, alias)
    };
    let matches_relation_prefix = |prefix: &[String]| -> bool {
        let alias_match = table_alias
            .as_ref()
            .is_some_and(|al| prefix.len() == 1 && prefix[0] == *al);
        let path_match = !prefix.is_empty()
            && prefix.len() <= table_path.len()
            && table_path[table_path.len() - prefix.len()..] == *prefix;
        alias_match || path_match
    };
    let mut start = 1;
    while word(start).is_some_and(|w| matches!(w.as_str(), "DISTINCT" | "ALL")) {
        start += 1;
    }
    let end = from;
    let mut items: Vec<(usize, usize)> = Vec::new();
    let mut a = start;
    for i in start..end {
        if top(i) && punct(i, b',') {
            items.push((a, i));
            a = i + 1;
        }
    }
    items.push((a, end));
    let mut has_star = false;
    let masked: Vec<bool> = items
        .iter()
        .map(|&(a, b)| {
            let t = &toks[a..b];
            let kind = |k: usize| t.get(k).map(|x| x.kind);
            if t.len() == 1 && matches!(t[0].kind, Tok::Num | Tok::Str) {
                return false;
            }
            if t.last().is_some_and(|x| x.kind == Tok::Punct(b'*')) {
                has_star = true;
                // Only * or the FROM relation/alias followed by .* is a known expansion.
                let prefix = &t[..t.len() - 1];
                if prefix.is_empty() {
                    return false;
                }
                if !prefix.len().is_multiple_of(2) {
                    return true;
                }
                let mut segs = Vec::with_capacity(prefix.len() / 2);
                for idx in (0..prefix.len()).step_by(2) {
                    if matches!(prefix[idx].kind, Tok::Word | Tok::QuotedIdent)
                        && prefix[idx + 1].kind == Tok::Punct(b'.')
                    {
                        segs.push(unq(&prefix[idx]));
                    } else {
                        return true;
                    }
                }
                return !matches_relation_prefix(&segs);
            }
            // `a.b.c` chain, optionally `AS <same name>`.
            let mut k = 0;
            let mut segs: Vec<String> = Vec::new();
            let mut last = None;
            while matches!(kind(k), Some(Tok::Word | Tok::QuotedIdent)) {
                last = Some(&t[k]);
                segs.push(unq(&t[k]));
                if kind(k + 1) == Some(Tok::Punct(b'.')) {
                    k += 2;
                } else {
                    k += 1;
                    break;
                }
            }
            let Some(last) = last else { return true };
            // Guard against PostgreSQL whole-row composite references (`SELECT u FROM users AS u`
            // / `SELECT users FROM users`) and qualifiers that do not match the FROM relation.
            if segs.len() == 1 {
                if table_alias.as_ref() == Some(&segs[0]) || table_path.last() == Some(&segs[0]) {
                    return true;
                }
            } else if !matches_relation_prefix(&segs[..segs.len() - 1]) {
                return true;
            }
            match &t[k..] {
                [] => false,
                [alias] if matches!(alias.kind, Tok::Word | Tok::QuotedIdent) => {
                    unq(alias) != unq(last)
                }
                [as_kw, alias]
                    if as_kw.text(sql).eq_ignore_ascii_case("AS")
                        && matches!(alias.kind, Tok::Word | Tok::QuotedIdent) =>
                {
                    unq(alias) != unq(last)
                }
                _ => true,
            }
        })
        .collect();
    if masked.iter().all(|m| !m) {
        Projection::ByName
    } else if has_star {
        Projection::MaskAll
    } else {
        Projection::MaskColumns(masked)
    }
}

/// Mongo commands whose result fields may be renamed or computed (aggregation stages other
/// than filters, computed find projections, `distinct` on a sensitive key) are masked whole.
fn mongo_projection(cmd: &str) -> Projection {
    let Ok(Value::Object(doc)) = serde_json::from_str::<Value>(cmd) else {
        return Projection::MaskAll;
    };
    if let Some(Value::Array(stages)) = doc.get("pipeline") {
        let plain = stages.iter().all(|st| {
            st.as_object().is_some_and(|m| {
                m.keys().all(|k| {
                    matches!(
                        k.as_str(),
                        "$match" | "$sort" | "$limit" | "$skip" | "$sample"
                    )
                })
            })
        });
        return if plain {
            Projection::ByName
        } else {
            Projection::MaskAll
        };
    }
    if let Some(Value::Object(p)) = doc.get("projection")
        && p.values()
            .any(|v| !matches!(v, Value::Number(_) | Value::Bool(_)))
    {
        return Projection::MaskAll;
    }
    if let Some(Value::String(key)) = doc.get("key")
        && doc.contains_key("distinct")
        && is_sensitive_column(key)
    {
        return Projection::MaskAll;
    }
    Projection::ByName
}

async fn respond(stream: &mut TcpStream, status: u16, body: Option<&Value>) {
    let reason = match status {
        200 => "OK",
        202 => "Accepted",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        411 => "Length Required",
        413 => "Payload Too Large",
        _ => "Error",
    };
    let body = body.map(Value::to_string).unwrap_or_default();
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if !body.is_empty() {
        head.push_str("Content-Type: application/json\r\n");
    }
    if status == 401 {
        head.push_str("WWW-Authenticate: Bearer\r\n");
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes()).await;
    let _ = stream.write_all(body.as_bytes()).await;
    let _ = stream.shutdown().await;
}

fn rpc_error(code: i64, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": Value::Null, "error": { "code": code, "message": message } })
}

/// `(host, port)` of an authority `host[:port]` / `[v6][:port]`; `None` when malformed or when
/// it carries userinfo.
fn parse_authority(a: &str) -> Option<(String, Option<u16>)> {
    let a = a.trim();
    if a.is_empty() || a.contains(['@', '/', '?', '#', ' ']) {
        return None;
    }
    let (host, port) = if let Some(rest) = a.strip_prefix('[') {
        let (h, tail) = rest.split_once(']')?;
        (
            h.to_string(),
            tail.strip_prefix(':')
                .map(str::to_string)
                .or_else(|| (!tail.is_empty()).then(String::new)),
        )
    } else {
        match a.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), Some(p.to_string())),
            None => (a.to_string(), None),
        }
    };
    let port = match port {
        None => None,
        Some(p) => Some(p.parse::<u16>().ok()?),
    };
    Some((host.to_ascii_lowercase(), port))
}

fn loopback_host(host: &str) -> bool {
    matches!(host, "127.0.0.1" | "localhost" | "::1")
}

/// `Host` must name this loopback listener (a DNS-rebinding page sends its own host name).
fn local_host_header(host: &str, local_port: u16) -> bool {
    parse_authority(host)
        .is_some_and(|(h, p)| loopback_host(&h) && p.is_none_or(|p| p == local_port))
}

/// `Origin: scheme://authority` of a loopback page (`null` and other hosts are refused).
fn local_origin(origin: &str) -> bool {
    let o = origin.trim();
    let Some((scheme, rest)) = o.split_once("://") else {
        return false;
    };
    matches!(scheme.to_ascii_lowercase().as_str(), "http" | "https")
        && parse_authority(rest.trim_end_matches('/')).is_some_and(|(h, _)| loopback_host(&h))
}

async fn serve_conn(h: Arc<DbMcpHandler>, mut stream: TcpStream) {
    let mut buf = Vec::with_capacity(4096);
    let header_end = loop {
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break p + 4;
        }
        if buf.len() > MAX_HEADER_BYTES {
            return respond(&mut stream, 413, None).await;
        }
        let mut chunk = [0u8; 4096];
        match tokio::time::timeout(IO_TIMEOUT, stream.read(&mut chunk)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return,
            Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head.split("\r\n");
    let mut request_line = lines.next().unwrap_or("").split_whitespace();
    let (method, target) = (
        request_line.next().unwrap_or(""),
        request_line.next().unwrap_or(""),
    );
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    let header = |k: &str| {
        headers
            .iter()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.as_str())
    };
    if target.split('?').next() != Some("/mcp") {
        return respond(&mut stream, 404, None).await;
    }
    if method != "POST" {
        return respond(&mut stream, 405, None).await;
    }
    let local_port = stream.local_addr().map(|a| a.port()).unwrap_or(0);
    if !header("host").is_some_and(|host| local_host_header(host, local_port)) {
        return respond(
            &mut stream,
            403,
            Some(&rpc_error(ERR_UNAUTHORIZED, "forbidden host")),
        )
        .await;
    }
    if header("origin").is_some_and(|o| !local_origin(o)) {
        return respond(
            &mut stream,
            403,
            Some(&rpc_error(ERR_UNAUTHORIZED, "forbidden origin")),
        )
        .await;
    }
    if !h.authorize(header("authorization")) {
        return respond(
            &mut stream,
            401,
            Some(&rpc_error(ERR_UNAUTHORIZED, "unauthorized")),
        )
        .await;
    }
    let Some(len) = header("content-length").and_then(|v| v.parse::<usize>().ok()) else {
        return respond(&mut stream, 411, None).await;
    };
    if len > MAX_BODY_BYTES {
        return respond(&mut stream, 413, None).await;
    }
    let mut body = buf[header_end..].to_vec();
    while body.len() < len {
        let mut chunk = vec![0u8; (len - body.len()).min(64 << 10)];
        match tokio::time::timeout(IO_TIMEOUT, stream.read(&mut chunk)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return,
            Ok(Ok(n)) => body.extend_from_slice(&chunk[..n]),
        }
    }
    body.truncate(len);
    let Ok(msg) = serde_json::from_slice::<Value>(&body) else {
        return respond(&mut stream, 400, Some(&rpc_error(-32700, "parse error"))).await;
    };
    let reply = match &msg {
        Value::Array(items) => {
            let mut out = Vec::new();
            for item in items {
                out.extend(h.handle_jsonrpc(item).await);
            }
            (!out.is_empty()).then_some(Value::Array(out))
        }
        single => h.handle_jsonrpc(single).await,
    };
    match reply {
        Some(v) => respond(&mut stream, 200, Some(&v)).await,
        None => respond(&mut stream, 202, None).await,
    }
}

/// Binds `cfg.bind` (127.0.0.1) and serves until `shutdown` becomes `true` (or its sender is
/// dropped). Returns the bound address (useful with port 0).
pub async fn serve_mcp_http(
    h: Arc<DbMcpHandler>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<SocketAddr, DbError> {
    let listener = TcpListener::bind(h.cfg.bind).await?;
    let addr = listener.local_addr()?;
    if !addr.ip().is_loopback() {
        return Err(DbError::Invalid("MCP listener is not on loopback".into()));
    }
    tokio::spawn(async move {
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    if let Ok((stream, peer)) = accepted
                        && peer.ip().is_loopback()
                    {
                        tokio::spawn(serve_conn(h.clone(), stream));
                    }
                }
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
            }
        }
    });
    Ok(addr)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connections::DbConnectionEntry;
    use crate::connections::tests::config;
    use crate::workbench::tests::workbench;
    use atelier_db_proto::DbDriverRequest;

    const TOKEN: &str = "0123456789abcdef0123456789abcdef";

    fn handler() -> (
        Arc<DbMcpHandler>,
        crate::driver_hub::tests::Recorded,
        std::path::PathBuf,
    ) {
        let (wb, rec, dir) = workbench();
        let mut hidden = config("hidden", "drv-sqlite", "prod");
        hidden.ai_exclude = true;
        let mut dev = wb.connection("dev").unwrap();
        dev.mcp_enabled = true;
        wb.upsert_connection(dev).unwrap();
        let mut excluded = DbConnectionEntry::new(hidden);
        excluded.mcp_enabled = true;
        wb.upsert_connection(excluded).unwrap();
        let mut cfg = McpConfig::new(TOKEN);
        cfg.max_rows = 5;
        (Arc::new(DbMcpHandler::new(wb, cfg).unwrap()), rec, dir)
    }

    async fn call(h: &DbMcpHandler, tool: &str, args: Value) -> Value {
        h.handle_jsonrpc(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": tool, "arguments": args } }))
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn bind_and_token_rules() {
        let (wb, _, dir) = workbench();
        for bad in ["0.0.0.0:0", "192.168.1.2:9000", "[::1]:0"] {
            let mut cfg = McpConfig::new(TOKEN);
            cfg.bind = bad.parse().unwrap();
            assert!(DbMcpHandler::new(wb.clone(), cfg).is_err(), "{bad}");
        }
        assert!(DbMcpHandler::new(wb.clone(), McpConfig::new("short")).is_err());
        assert!(
            DbMcpHandler::new(wb.clone(), McpConfig::new("x".repeat(MAX_TOKEN_BYTES + 1))).is_err()
        );
        let h = DbMcpHandler::new(wb, McpConfig::new(TOKEN)).unwrap();
        assert!(h.authorize(Some(&format!("Bearer {TOKEN}"))));
        assert!(h.authorize(Some(&format!("bearer  {TOKEN} "))));
        assert!(!h.authorize(Some(TOKEN)));
        assert!(!h.authorize(Some("Bearer 0123456789abcdef0123456789abcdee")));
        assert!(!h.authorize(Some("Basic abc")));
        assert!(!h.authorize(None));
        assert!(!format!("{:?}", h.config()).contains(TOKEN));
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn metadata_requires_opt_in_and_uses_read_only_config() {
        let (h, rec, dir) = handler();
        let list = call(&h, "list_connections", json!({})).await;
        let ids = list["result"]["structuredContent"]["connections"]
            .as_array()
            .unwrap();
        assert_eq!(ids.len(), 1);
        assert_eq!(ids[0]["id"], "dev");
        for tool in ["list_tables", "describe_table", "run_readonly_query"] {
            for id in ["prod", "hidden", "absent"] {
                let reply = call(
                    &h,
                    tool,
                    json!({"connection_id": id, "table": "users", "sql": "SELECT 1"}),
                )
                .await;
                assert_eq!(reply["error"]["code"], ERR_NOT_FOUND);
            }
        }
        assert!(rec.lock().unwrap().is_empty());
        for tool in ["list_tables", "describe_table"] {
            call(&h, tool, json!({"connection_id": "dev", "table": "users"})).await;
        }
        let requests = rec.lock().unwrap();
        assert!(
            requests
                .iter()
                .any(|r| matches!(r, DbDriverRequest::ListSchemas {config} if config.read_only))
        );
        assert!(
            requests.iter().any(
                |r| matches!(r, DbDriverRequest::DescribeTable {config,..} if config.read_only)
            )
        );
        assert!(!h.wb.connection("dev").unwrap().config.read_only);
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn jsonrpc_tools_and_policies() {
        let (h, rec, dir) = handler();
        let init = h.handle_jsonrpc(&json!({"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-03-26"}})).await.unwrap();
        assert_eq!(init["result"]["protocolVersion"], "2025-03-26");
        assert!(init["result"]["capabilities"]["tools"].is_object());
        assert!(
            h.handle_jsonrpc(&json!({"jsonrpc":"2.0","method":"notifications/initialized"}))
                .await
                .is_none()
        );
        let tools = h
            .handle_jsonrpc(&json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}))
            .await
            .unwrap();
        assert_eq!(tools["result"]["tools"].as_array().unwrap().len(), 4);

        let list = call(&h, "list_connections", json!({})).await;
        let conns = list["result"]["structuredContent"]["connections"]
            .as_array()
            .unwrap();
        assert!(conns.iter().all(|c| c["id"] != "hidden"));
        assert!(conns.iter().any(|c| c["id"] == "dev"));
        assert!(
            list["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("dev")
        );

        assert_eq!(
            call(&h, "list_tables", json!({"connection_id": "hidden"})).await["error"]["code"],
            ERR_NOT_FOUND
        );
        assert_eq!(
            call(
                &h,
                "run_readonly_query",
                json!({"connection_id": "hidden", "sql": "SELECT 1"})
            )
            .await["error"]["code"],
            ERR_NOT_FOUND
        );
        assert_eq!(
            call(&h, "list_tables", json!({"connection_id": "nope"})).await["error"]["code"],
            ERR_NOT_FOUND
        );
        assert_eq!(
            call(&h, "list_tables", json!({})).await["error"]["code"],
            ERR_INVALID_PARAMS
        );
        for sql in [
            "DELETE FROM t WHERE id = 1",
            "SELECT 1; SELECT 2",
            "EXPLAIN ANALYZE SELECT 1",
            "SELECT * FROM t FOR UPDATE",
            "BEGIN",
            "COMMIT",
            "ROLLBACK",
            "SAVEPOINT s",
            "RELEASE s",
            "END",
            "PRAGMA foreign_keys=OFF",
            "SELECT load_extension('/tmp/evil.so')",
        ] {
            assert_eq!(
                call(
                    &h,
                    "run_readonly_query",
                    json!({"connection_id": "dev", "sql": sql})
                )
                .await["error"]["code"],
                ERR_READ_ONLY,
                "{sql}"
            );
        }
        let mut pg = DbConnectionEntry::new(config("pg", "drv-postgres", "dev"));
        pg.mcp_enabled = true;
        h.wb.upsert_connection(pg).unwrap();
        for sql in [
            "SELECT pg_terminate_backend(4242)",
            "SELECT pg_catalog.pg_cancel_backend(pid) FROM pg_stat_activity",
            "SELECT set_config('statement_timeout', '0', false)",
            "SELECT pg_read_file('/etc/passwd')",
            "SELECT lo_import('/etc/passwd')",
            "SELECT * FROM dblink('host=x', 'SELECT 1') AS t(a int)",
            "SELECT pg_advisory_lock(1)",
            "SELECT query_to_xml('SELECT pg_reload_conf()', true, true, '')",
            "WITH x AS (SELECT pg_sleep(30)) SELECT * FROM x",
        ] {
            assert_eq!(
                call(
                    &h,
                    "run_readonly_query",
                    json!({"connection_id": "pg", "sql": sql})
                )
                .await["error"]["code"],
                ERR_READ_ONLY,
                "{sql}"
            );
        }
        let sent_before = rec
            .lock()
            .unwrap()
            .iter()
            .filter(|r| matches!(r, DbDriverRequest::ExecuteQuery { .. }))
            .count();
        assert_eq!(sent_before, 0, "rejected queries never reach the driver");

        let res = call(&h, "run_readonly_query", json!({"connection_id": "dev", "sql": "SELECT email, note FROM users", "limit": 10_000})).await;
        let sc = &res["result"]["structuredContent"];
        assert_eq!(sc["row_count"], 5, "capped at max_rows");
        assert_eq!(sc["has_more"], true);
        assert_eq!(sc["rows"][0][1], "***");
        assert_eq!(sc["rows"][0][2], "***", "value-pattern masking");
        assert_eq!(sc["rows"][0][0], 0);
        let sent: Vec<(usize, bool)> = rec
            .lock()
            .unwrap()
            .iter()
            .filter_map(|r| match r {
                DbDriverRequest::ExecuteQuery {
                    limit, read_only, ..
                } => Some((*limit, *read_only)),
                _ => None,
            })
            .collect();
        assert_eq!(sent, [(5, true)]);
        let small = call(
            &h,
            "run_readonly_query",
            json!({"connection_id": "dev", "sql": "SELECT email FROM users", "limit": 2}),
        )
        .await;
        assert_eq!(small["result"]["structuredContent"]["row_count"], 2);
        assert!(!res.to_string().contains("corp.io"));
        let audit = h.wb.audit().search("", Some("dev"), 50).unwrap();
        assert!(
            audit
                .iter()
                .any(|e| e.statement == "DELETE FROM t WHERE id = 1" && e.verdict == "block")
        );
        assert!(
            audit
                .iter()
                .any(|e| e.statement.starts_with("SELECT email") && e.read_only)
        );
        assert_eq!(
            h.handle_jsonrpc(&json!({"jsonrpc":"2.0","id":9,"method":"resources/list"}))
                .await
                .unwrap()["error"]["code"],
            ERR_METHOD_NOT_FOUND
        );
        std::fs::remove_dir_all(dir).ok();
    }

    async fn http(addr: SocketAddr, request: String) -> (u16, String) {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(request.as_bytes()).await.unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        let status = out.split_whitespace().nth(1).unwrap().parse().unwrap();
        let body = out
            .split_once("\r\n\r\n")
            .map(|(_, b)| b.to_string())
            .unwrap_or_default();
        (status, body)
    }

    fn post(body: &str, auth: Option<&str>) -> String {
        let auth = auth
            .map(|t| format!("Authorization: Bearer {t}\r\n"))
            .unwrap_or_default();
        format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n{auth}Content-Length: {}\r\n\r\n{body}",
            body.len()
        )
    }

    #[tokio::test]
    async fn real_tcp_server() {
        let (h, _, dir) = handler();
        let (tx, rx) = tokio::sync::watch::channel(false);
        let addr = serve_mcp_http(h, rx).await.unwrap();
        assert!(addr.ip().is_loopback() && addr.port() != 0);
        let list = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
        let (status, body) = http(addr, post(list, None)).await;
        assert_eq!(status, 401);
        assert!(body.contains("-32001"));
        assert_eq!(
            http(addr, post(list, Some("wrong-token-wrong-token")))
                .await
                .0,
            401
        );
        let (status, body) = http(addr, post(list, Some(TOKEN))).await;
        assert_eq!(status, 200);
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["result"]["tools"].as_array().unwrap().len(), 4);
        assert_eq!(
            http(
                addr,
                post(
                    r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
                    Some(TOKEN)
                )
            )
            .await
            .0,
            202
        );
        let (status, body) = http(addr, post(&format!("[{list},{list}]"), Some(TOKEN))).await;
        assert_eq!(status, 200);
        assert_eq!(
            serde_json::from_str::<Value>(&body)
                .unwrap()
                .as_array()
                .unwrap()
                .len(),
            2
        );
        assert_eq!(http(addr, post("{bad", Some(TOKEN))).await.0, 400);
        assert_eq!(
            http(
                addr,
                format!("GET /mcp HTTP/1.1\r\nAuthorization: Bearer {TOKEN}\r\n\r\n")
            )
            .await
            .0,
            405
        );
        assert_eq!(http(addr, format!("POST /other HTTP/1.1\r\nAuthorization: Bearer {TOKEN}\r\nContent-Length: 0\r\n\r\n")).await.0, 404);
        assert_eq!(http(addr, format!("POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {TOKEN}\r\nContent-Length: {}\r\n\r\n", MAX_BODY_BYTES + 1)).await.0, 413);
        assert_eq!(http(addr, format!("POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://evil.example\r\nAuthorization: Bearer {TOKEN}\r\nContent-Length: 2\r\n\r\n{{}}")).await.0, 403);
        tx.send(true).unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            TcpStream::connect(addr).await.is_err(),
            "listener closed after shutdown"
        );
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn projection_tracing_for_masking() {
        use Projection::*;
        let pg = |q: &str| sql_projection(q, Dialect::Postgres);
        assert_eq!(pg("SELECT id, email FROM users"), ByName);
        assert_eq!(pg("SELECT u.id, \"users\".\"email\" FROM users u"), ByName);
        assert_eq!(pg("SELECT *, 1 FROM users"), ByName);
        assert_eq!(pg("SELECT u.* FROM users u WHERE id = 1"), ByName);
        assert_eq!(pg("SELECT email AS email FROM users"), ByName);
        assert_eq!(pg("SELECT public.users.email FROM public.users"), ByName);
        assert_eq!(pg("SELECT u FROM users AS u"), MaskColumns(vec![true]));
        assert_eq!(pg("SELECT users FROM users"), MaskColumns(vec![true]));
        assert_eq!(
            pg("SELECT id, u FROM users AS u"),
            MaskColumns(vec![false, true])
        );
        assert_eq!(
            pg("SELECT other.email FROM users AS u"),
            MaskColumns(vec![true])
        );
        assert_eq!(pg("SELECT other.* FROM users AS u"), MaskAll);
        assert_eq!(pg("SHOW TABLES"), MaskAll);
        assert_eq!(pg("SELECT note"), MaskAll);
        assert_eq!(pg("TABLE users"), MaskAll);
        for sql in [
            "SELECT note FROM users AS u(note)",
            "SELECT * FROM users u(note)",
            "SELECT note FROM generate_series(1,2) AS u(note)",
            "SELECT note FROM users JOIN other AS o(note) ON true",
        ] {
            assert_eq!(pg(sql), MaskAll);
        }
        assert_eq!(
            pg("SELECT id, password_hash AS note FROM users"),
            MaskColumns(vec![false, true])
        );
        assert_eq!(
            pg("SELECT id, password_hash note FROM users"),
            MaskColumns(vec![false, true])
        );
        assert_eq!(
            pg("SELECT lower(email), id FROM users"),
            MaskColumns(vec![true, false])
        );
        assert_eq!(pg("SELECT email || '' FROM users"), MaskColumns(vec![true]));
        assert_eq!(
            pg("SELECT (SELECT password FROM u LIMIT 1) FROM t"),
            MaskColumns(vec![true])
        );
        assert_eq!(pg("SELECT *, password AS x FROM users"), MaskAll);
        assert_eq!(pg("SELECT (make_record(users)).* FROM users"), MaskAll);
        assert_eq!(
            pg("SELECT name FROM t UNION SELECT password FROM u"),
            MaskAll
        );
        assert_eq!(
            pg("WITH x AS (SELECT password AS name FROM u) SELECT name FROM x"),
            MaskAll
        );
        assert_eq!(
            pg("SELECT name FROM (SELECT password AS name FROM u) s"),
            MaskAll
        );
        assert_eq!(pg("SELECT name FROM t, (SELECT 1) s"), MaskAll);
        assert_eq!(pg("(SELECT password FROM u)"), MaskAll);
        assert_eq!(
            sql_projection("SELECT email /*!AS x */ FROM users", Dialect::MySql),
            MaskColumns(vec![true])
        );
        assert_eq!(mongo_projection(r#"{"find": "u", "filter": {}}"#), ByName);
        assert_eq!(
            mongo_projection(r#"{"find": "u", "projection": {"name": 1}}"#),
            ByName
        );
        assert_eq!(
            mongo_projection(r#"{"find": "u", "projection": {"x": "$password"}}"#),
            MaskAll
        );
        assert_eq!(
            mongo_projection(
                r#"{"aggregate": "u", "pipeline": [{"$match": {}}, {"$limit": 1}], "cursor": {}}"#
            ),
            ByName
        );
        assert_eq!(
            mongo_projection(
                r#"{"aggregate": "u", "pipeline": [{"$project": {"x": "$pwd"}}], "cursor": {}}"#
            ),
            MaskAll
        );
        assert_eq!(
            mongo_projection(r#"{"distinct": "u", "key": "password"}"#),
            MaskAll
        );
    }

    #[tokio::test]
    async fn aliased_sensitive_columns_are_masked() {
        let (h, _, dir) = handler();
        for sql in [
            "SELECT email AS contact, note FROM users",
            "SELECT email contact FROM users",
            "WITH x AS (SELECT email AS v FROM users) SELECT v FROM x",
        ] {
            let res = call(
                &h,
                "run_readonly_query",
                json!({"connection_id": "dev", "sql": sql}),
            )
            .await;
            let rows = res["result"]["structuredContent"]["rows"]
                .as_array()
                .unwrap()
                .clone();
            assert!(!rows.is_empty(), "{sql}: {res}");
            assert!(rows.iter().all(|r| r[0] == "***"), "{sql}: {rows:?}");
        }
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn host_origin_and_token_comparison() {
        for ok in [
            "127.0.0.1:8080",
            "localhost:8080",
            "LOCALHOST",
            "[::1]:8080",
            "127.0.0.1",
        ] {
            assert!(local_host_header(ok, 8080), "{ok}");
        }
        for bad in [
            "evil.example:8080",
            "127.0.0.1:9999",
            "127.0.0.1.evil.example",
            "user@127.0.0.1",
            "",
            "[::1]x",
            "127.0.0.1:abc",
        ] {
            assert!(!local_host_header(bad, 8080), "{bad}");
        }
        for ok in [
            "http://127.0.0.1:3000",
            "https://localhost",
            "http://[::1]:1/",
            "HTTP://LOCALHOST:9",
        ] {
            assert!(local_origin(ok), "{ok}");
        }
        for bad in [
            "null",
            "http://localhost.evil.example",
            "http://localhost@evil.example",
            "file://",
            "http://evil.example/127.0.0.1",
            "chrome-extension://abc",
        ] {
            assert!(!local_origin(bad), "{bad}");
        }
        assert!(!constant_time_eq(
            &[0; MAX_TOKEN_BYTES + 1],
            &[0; MAX_TOKEN_BYTES + 1]
        ));
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abcd"));
        assert!(!constant_time_eq(b"abc\0", b"abc"));
        assert!(!constant_time_eq(b"", b"x"));
        assert!(constant_time_eq(b"", b""));
    }

    #[tokio::test]
    async fn rebinding_host_is_refused() {
        let (h, _, dir) = handler();
        let (_tx, rx) = tokio::sync::watch::channel(false);
        let addr = serve_mcp_http(h, rx).await.unwrap();
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
        let req = |host: &str| {
            format!(
                "POST /mcp HTTP/1.1\r\n{host}Authorization: Bearer {TOKEN}\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
        };
        assert_eq!(
            http(addr, req("Host: rebind.evil.example\r\n")).await.0,
            403
        );
        assert_eq!(http(addr, req("")).await.0, 403);
        assert_eq!(
            http(addr, req(&format!("Host: 127.0.0.1:{}\r\n", addr.port())))
                .await
                .0,
            200
        );
        assert_eq!(
            http(
                addr,
                req(&format!("Host: localhost:{}\r\n", addr.port() ^ 1))
            )
            .await
            .0,
            403
        );
        std::fs::remove_dir_all(dir).ok();
    }
}
