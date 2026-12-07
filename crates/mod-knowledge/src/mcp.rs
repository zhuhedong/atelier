//! RFC-02 Section 5.2: Local HTTP/1.1 MCP JSON-RPC 2.0 Server & Handler.
//!
//! Security boundaries:
//! - Strictly binds `127.0.0.1` only (rejects `0.0.0.0` and all non-127.0.0.1 addresses).
//! - Requires `Authorization: Bearer <token>` verified via constant-time fixed-length comparison.
//! - Rejects non-loopback `Host` / `Origin` headers (DNS-rebinding & CSRF protection).
//! - Exposes `initialize`, `tools/list`, and `tools/call` (`search_knowledge`, `get_document`,
//!   `create_note`, `get_toc`) while unconditionally isolating `ai_exclude: true` documents.

use crate::index::{KnowledgeIndex, sanitize_filename};
use crate::markdown::extract_toc;
use crate::model::Frontmatter;
use anyhow::{Result, bail};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(10);

/// Configuration for the local Knowledge MCP HTTP/1.1 server.
#[derive(Debug, Clone)]
pub struct KnowledgeMcpConfig {
    pub bind: SocketAddr,
    pub token: String,
}

impl KnowledgeMcpConfig {
    /// Validates that `bind` is strictly `127.0.0.1` and `token` is non-empty.
    pub fn validate(&self) -> Result<()> {
        if self.bind.ip() != IpAddr::V4(Ipv4Addr::LOCALHOST) {
            bail!(
                "Knowledge MCP server may only bind to 127.0.0.1 (refused {})",
                self.bind.ip()
            );
        }
        if self.token.trim().is_empty() {
            bail!("Knowledge MCP server requires a non-empty Bearer token");
        }
        Ok(())
    }
}

/// Live request counters & metadata for `KnowledgeMcpServer`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct KnowledgeMcpStats {
    pub total_requests: u64,
    pub last_method: Option<String>,
    pub last_request_at: Option<DateTime<Utc>>,
}

/// Pure JSON-RPC 2.0 dispatcher over `KnowledgeIndex` (enforcing `ai_exclude` isolation).
pub fn handle_mcp_jsonrpc(index: &mut KnowledgeIndex, req: &Value) -> Value {
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");

    match method {
        "initialize" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": "2024-11-05",
                "serverInfo": {
                    "name": "atelier-knowledge-mcp",
                    "version": env!("CARGO_PKG_VERSION")
                },
                "capabilities": {
                    "tools": {}
                }
            }
        }),
        "notifications/initialized" | "ping" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {}
        }),
        "tools/list" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "tools": [
                    {
                        "name": "search_knowledge",
                        "description": "Hybrid CJK search across Atelier Knowledge Space (excludes ai_exclude docs)",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "query": { "type": "string" },
                                "limit": { "type": "integer", "minimum": 1, "maximum": 50 }
                            },
                            "required": ["query"]
                        }
                    },
                    {
                        "name": "get_document",
                        "description": "Get Markdown content of a non-excluded document",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "doc_id": { "type": "string" }
                            },
                            "required": ["doc_id"]
                        }
                    },
                    {
                        "name": "create_note",
                        "description": "Create a new Markdown note in notes/",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "title": { "type": "string" },
                                "body": { "type": "string" },
                                "project": { "type": "string" }
                            },
                            "required": ["title", "body"]
                        }
                    },
                    {
                        "name": "get_toc",
                        "description": "Extract H1–H4 table of contents for a non-excluded document",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "doc_id": { "type": "string" }
                            },
                            "required": ["doc_id"]
                        }
                    }
                ]
            }
        }),
        "tools/call" => {
            let params = req.get("params").cloned().unwrap_or(Value::Null);
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or(Value::Null);
            match name {
                "search_knowledge" => {
                    let q = args.get("query").and_then(Value::as_str).unwrap_or("");
                    let limit = args
                        .get("limit")
                        .and_then(Value::as_u64)
                        .unwrap_or(10)
                        .min(50) as usize;
                    let hits: Vec<_> = index
                        .search_lexical(q, limit)
                        .unwrap_or_default()
                        .into_iter()
                        .filter(|h| !h.ai_exclude)
                        .collect();
                    json!({ "jsonrpc": "2.0", "id": id, "result": { "hits": hits } })
                }
                "get_document" => {
                    let doc_id = args.get("doc_id").and_then(Value::as_str).unwrap_or("");
                    match index.get_document_body(doc_id) {
                        Ok(Some((title, body, false))) => json!({
                            "jsonrpc": "2.0", "id": id,
                            "result": { "doc_id": doc_id, "title": title, "markdown": body }
                        }),
                        Ok(Some((_, _, true))) => json!({
                            "jsonrpc": "2.0", "id": id,
                            "error": { "code": -32003, "message": "document is marked ai_exclude" }
                        }),
                        _ => json!({
                            "jsonrpc": "2.0", "id": id,
                            "error": { "code": -32004, "message": "document not found" }
                        }),
                    }
                }
                "create_note" => {
                    let title = args.get("title").and_then(Value::as_str).unwrap_or("Untitled");
                    let body = args.get("body").and_then(Value::as_str).unwrap_or("");
                    let project = args.get("project").and_then(Value::as_str).unwrap_or("");
                    let fm = Frontmatter::new_note(title, project);
                    let rel = format!("notes/{}-{}.md", sanitize_filename(title), &fm.id[3..9]);
                    match index.write_document(&rel, &fm, body) {
                        Ok(doc_id) => json!({
                            "jsonrpc": "2.0", "id": id,
                            "result": { "doc_id": doc_id, "rel_path": rel }
                        }),
                        Err(e) => json!({
                            "jsonrpc": "2.0", "id": id,
                            "error": { "code": -32000, "message": e.to_string() }
                        }),
                    }
                }
                "get_toc" => {
                    let doc_id = args.get("doc_id").and_then(Value::as_str).unwrap_or("");
                    match index.get_document_body(doc_id) {
                        Ok(Some((title, body, false))) => {
                            let headings = extract_toc(&body);
                            json!({
                                "jsonrpc": "2.0", "id": id,
                                "result": {
                                    "doc_id": doc_id,
                                    "title": title,
                                    "headings": headings
                                }
                            })
                        }
                        Ok(Some((_, _, true))) => json!({
                            "jsonrpc": "2.0", "id": id,
                            "error": { "code": -32003, "message": "document is marked ai_exclude" }
                        }),
                        _ => json!({
                            "jsonrpc": "2.0", "id": id,
                            "error": { "code": -32004, "message": "document not found" }
                        }),
                    }
                }
                _ => json!({
                    "jsonrpc": "2.0", "id": id,
                    "error": { "code": -32601, "message": format!("unknown tool: {name}") }
                }),
            }
        }
        _ => json!({
            "jsonrpc": "2.0", "id": id,
            "error": { "code": -32601, "message": format!("unsupported method: {method}") }
        }),
    }
}

/// Constant-time fixed-length (SHA-256 digest + length) token equality check.
pub fn constant_time_token_eq(expected: &str, provided: &str) -> bool {
    let a = Sha256::digest(expected.as_bytes());
    let b = Sha256::digest(provided.as_bytes());
    let mut diff: usize = expected.len() ^ provided.len();
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= (x ^ y) as usize;
    }
    std::hint::black_box(diff) == 0
}

fn authorize_bearer(expected_token: &str, auth_header: Option<&str>) -> bool {
    let Some(raw) = auth_header else {
        return false;
    };
    let Some((scheme, token)) = raw.trim().split_once(' ') else {
        return false;
    };
    scheme.eq_ignore_ascii_case("Bearer") && constant_time_token_eq(expected_token, token.trim())
}

/// Real local HTTP/1.1 MCP server bound strictly to `127.0.0.1` with Bearer token auth
/// and graceful shutdown via `tokio::sync::oneshot`.
pub struct KnowledgeMcpServer {
    addr: SocketAddr,
    state: Arc<McpRuntimeState>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    join_handle: Option<JoinHandle<()>>,
}

struct McpRuntimeState {
    token: RwLock<String>,
    index: RwLock<Arc<Mutex<KnowledgeIndex>>>,
    stats: Arc<Mutex<KnowledgeMcpStats>>,
}

impl KnowledgeMcpServer {
    /// Starts the local HTTP/1.1 MCP server with an internal `oneshot` shutdown channel.
    pub async fn start(
        config: KnowledgeMcpConfig,
        index: Arc<Mutex<KnowledgeIndex>>,
    ) -> Result<Self> {
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let mut server = Self::start_with_shutdown(config, index, shutdown_rx).await?;
        server.shutdown_tx = Some(shutdown_tx);
        Ok(server)
    }

    /// Starts the local HTTP/1.1 MCP server controlled by an external `oneshot::Receiver<()>`.
    pub async fn start_with_shutdown(
        config: KnowledgeMcpConfig,
        index: Arc<Mutex<KnowledgeIndex>>,
        mut shutdown_rx: oneshot::Receiver<()>,
    ) -> Result<Self> {
        config.validate()?;
        let listener = TcpListener::bind(config.bind).await?;
        let addr = listener.local_addr()?;
        if addr.ip() != IpAddr::V4(Ipv4Addr::LOCALHOST) {
            bail!("refused non-127.0.0.1 bound listener: {addr}");
        }

        let stats = Arc::new(Mutex::new(KnowledgeMcpStats::default()));
        let state = Arc::new(McpRuntimeState {
            token: RwLock::new(config.token),
            index: RwLock::new(index),
            stats: Arc::clone(&stats),
        });
        let loop_state = Arc::clone(&state);

        let join_handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, peer)) if peer.ip() == IpAddr::V4(Ipv4Addr::LOCALHOST) => {
                                let st = Arc::clone(&loop_state);
                                tokio::spawn(async move {
                                    serve_http_connection(st, stream).await;
                                });
                            }
                            Ok(_) => {
                                // Drop non-loopback peer immediately.
                            }
                            Err(_) => break,
                        }
                    }
                    _ = &mut shutdown_rx => {
                        break;
                    }
                }
            }
        });

        Ok(Self {
            addr,
            state,
            shutdown_tx: None,
            join_handle: Some(join_handle),
        })
    }

    /// Returns the actual bound `127.0.0.1:<port>` address (useful when binding port `0`).
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Hot-reloads the Bearer token without restarting the listener.
    pub fn update_token(&self, new_token: String) {
        if let Ok(mut tok) = self.state.token.write() {
            *tok = new_token;
        }
    }

    /// Hot-swaps the backing KnowledgeIndex (e.g. when the user switches Knowledge Spaces).
    pub fn swap_index(&self, new_index: Arc<Mutex<KnowledgeIndex>>) {
        if let Ok(mut idx) = self.state.index.write() {
            *idx = new_index;
        }
    }

    /// Returns a snapshot of live MCP request statistics.
    pub fn stats(&self) -> KnowledgeMcpStats {
        self.state
            .stats
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    /// Takes ownership of the internal `oneshot::Sender<()>` shutdown trigger if present.
    pub fn take_shutdown_sender(&mut self) -> Option<oneshot::Sender<()>> {
        self.shutdown_tx.take()
    }

    /// Gracefully shuts down the listener loop and awaits task completion.
    pub async fn shutdown(mut self) -> Result<()> {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.await;
        }
        Ok(())
    }
}

impl Drop for KnowledgeMcpServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

async fn write_http_response(stream: &mut TcpStream, status: u16, body: Option<&Value>) {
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
        _ => "Internal Server Error",
    };
    let payload = body.map(Value::to_string).unwrap_or_default();
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
        payload.len()
    );
    if !payload.is_empty() {
        head.push_str("Content-Type: application/json\r\n");
    }
    if status == 401 {
        head.push_str("WWW-Authenticate: Bearer\r\n");
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes()).await;
    if !payload.is_empty() {
        let _ = stream.write_all(payload.as_bytes()).await;
    }
    let _ = stream.shutdown().await;
}

fn rpc_error(code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": Value::Null,
        "error": { "code": code, "message": message }
    })
}

fn is_loopback_authority(authority: &str, local_port: u16) -> bool {
    let a = authority.trim();
    if a.is_empty() || a.contains(['@', '/', '?', '#', ' ']) {
        return false;
    }
    let (host, port) = match a.rsplit_once(':') {
        Some((h, p)) => match p.parse::<u16>() {
            Ok(port) => (h, Some(port)),
            Err(_) => return false,
        },
        None => (a, None),
    };
    let host_ok = host.eq_ignore_ascii_case("127.0.0.1") || host.eq_ignore_ascii_case("localhost");
    let port_ok = port.is_none_or(|p| p == local_port);
    host_ok && port_ok
}

fn is_loopback_origin(origin: &str) -> bool {
    let o = origin.trim();
    let Some((scheme, rest)) = o.split_once("://") else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return false;
    }
    let authority = rest.trim_end_matches('/');
    if authority.is_empty() || authority.contains(['@', '/', '?', '#', ' ']) {
        return false;
    }
    let host = authority
        .rsplit_once(':')
        .map(|(h, _)| h)
        .unwrap_or(authority);
    host.eq_ignore_ascii_case("127.0.0.1") || host.eq_ignore_ascii_case("localhost")
}

async fn serve_http_connection(state: Arc<McpRuntimeState>, mut stream: TcpStream) {
    let mut buf = Vec::with_capacity(4096);
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > MAX_HEADER_BYTES {
            write_http_response(&mut stream, 413, None).await;
            return;
        }
        let mut chunk = [0u8; 4096];
        match tokio::time::timeout(IO_TIMEOUT, stream.read(&mut chunk)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return,
            Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
        }
    };

    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head.split("\r\n");
    let mut req_line = lines.next().unwrap_or("").split_whitespace();
    let method = req_line.next().unwrap_or("");
    let target = req_line.next().unwrap_or("");

    let headers: Vec<(String, String)> = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_owned()))
        .collect();
    let header = |name: &str| {
        headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    };

    if target.split('?').next() != Some("/mcp") {
        write_http_response(&mut stream, 404, Some(&rpc_error(-32004, "not found"))).await;
        return;
    }
    if method != "POST" {
        write_http_response(
            &mut stream,
            405,
            Some(&rpc_error(-32601, "method not allowed; use POST /mcp")),
        )
        .await;
        return;
    }

    let local_port = stream.local_addr().map(|a| a.port()).unwrap_or(0);
    if let Some(host) = header("host")
        && !is_loopback_authority(host, local_port)
    {
        write_http_response(&mut stream, 403, Some(&rpc_error(-32001, "forbidden host"))).await;
        return;
    }
    if let Some(origin) = header("origin")
        && !is_loopback_origin(origin)
    {
        write_http_response(
            &mut stream,
            403,
            Some(&rpc_error(-32001, "forbidden origin")),
        )
        .await;
        return;
    }

    let expected_token = state
        .token
        .read()
        .map(|g| g.clone())
        .unwrap_or_default();
    if !authorize_bearer(&expected_token, header("authorization")) {
        write_http_response(
            &mut stream,
            401,
            Some(&rpc_error(-32001, "unauthorized")),
        )
        .await;
        return;
    }

    let Some(content_len) = header("content-length").and_then(|v| v.parse::<usize>().ok()) else {
        write_http_response(&mut stream, 411, None).await;
        return;
    };
    if content_len > MAX_BODY_BYTES {
        write_http_response(&mut stream, 413, None).await;
        return;
    }

    let mut body = buf[header_end..].to_vec();
    while body.len() < content_len {
        let remaining = content_len - body.len();
        let mut chunk = vec![0u8; remaining.min(64 * 1024)];
        match tokio::time::timeout(IO_TIMEOUT, stream.read(&mut chunk)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return,
            Ok(Ok(n)) => body.extend_from_slice(&chunk[..n]),
        }
    }
    body.truncate(content_len);

    let Ok(rpc_req) = serde_json::from_slice::<Value>(&body) else {
        write_http_response(&mut stream, 400, Some(&rpc_error(-32700, "parse error"))).await;
        return;
    };

    let rpc_method = rpc_req
        .get("method")
        .and_then(Value::as_str)
        .map(str::to_owned);
    if let Ok(mut st) = state.stats.lock() {
        st.total_requests += 1;
        st.last_method = rpc_method;
        st.last_request_at = Some(Utc::now());
    }

    let reply = {
        let Some(index_arc) = state.index.read().ok().map(|g| Arc::clone(&g)) else {
            write_http_response(
                &mut stream,
                500,
                Some(&rpc_error(-32603, "knowledge index lock poisoned")),
            )
            .await;
            return;
        };
        let Ok(mut idx) = index_arc.lock() else {
            write_http_response(
                &mut stream,
                500,
                Some(&rpc_error(-32603, "knowledge index lock poisoned")),
            )
            .await;
            return;
        };
        handle_mcp_jsonrpc(&mut idx, &rpc_req)
    };

    write_http_response(&mut stream, 200, Some(&reply)).await;
}
