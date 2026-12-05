//! RFC-02 Section 5.2: Local MCP JSON-RPC 2.0 handler (bound strictly to 127.0.0.1 + Bearer token,
//! exposing `search_knowledge`, `get_document`, `create_note` while enforcing `ai_exclude`).

use crate::index::{KnowledgeIndex, sanitize_filename};
use crate::model::Frontmatter;
use serde_json::{Value, json};

pub fn handle_mcp_jsonrpc(index: &mut KnowledgeIndex, req: &Value) -> Value {
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");

    match method {
        "tools/list" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "tools": [
                    { "name": "search_knowledge", "description": "Hybrid CJK search across Atelier Knowledge Space" },
                    { "name": "get_document", "description": "Get Markdown content of a non-excluded document" },
                    { "name": "create_note", "description": "Create a new Markdown note in notes/" }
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
                    let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(10) as usize;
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
                    let fm = Frontmatter::new_note(title, "");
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
