//! RFC-06 Lightweight HTTP / REST API Probe Debugger.
//!
//! Respects `NetworkProfile` split-routing (`NO_PROXY` rules) and enterprise custom CA PEM
//! certificates, enforces strict request timeouts, automatically pretty-prints JSON bodies,
//! and exports shell-safe `curl` commands with optional sensitive-header redaction.

use crate::platform::NetworkProfile;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};

fn default_probe_timeout_secs() -> u64 {
    15
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpProbeRequest {
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default = "default_probe_timeout_secs")]
    pub timeout_secs: u64,
}

impl Default for HttpProbeRequest {
    fn default() -> Self {
        Self {
            method: "GET".into(),
            url: String::new(),
            headers: Vec::new(),
            body: None,
            timeout_secs: default_probe_timeout_secs(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpProbeResponse {
    pub status: u16,
    pub status_text: String,
    pub elapsed_ms: u64,
    pub headers: Vec<(String, String)>,
    pub body: String,
    pub pretty_json: Option<String>,
    pub bypassed_proxy: bool,
}

/// Sends an HTTP/HTTPS probe request following `NetworkProfile` split-routing (`NO_PROXY`)
/// and custom CA PEM trust anchors.
pub async fn send_http_probe(
    req: &HttpProbeRequest,
    net: &NetworkProfile,
) -> Result<HttpProbeResponse, String> {
    let raw_url = req.url.trim();
    if raw_url.is_empty() {
        return Err("请求 URL 不能为空".into());
    }
    let parsed_url = url::Url::parse(raw_url).map_err(|e| format!("无效的 URL「{raw_url}」: {e}"))?;
    match parsed_url.scheme() {
        "http" | "https" => {}
        other => {
            return Err(format!("仅支持 http:// 或 https:// 协议，不支持 {other}://"));
        }
    }

    let method_str = req.method.trim().to_ascii_uppercase();
    if method_str.is_empty() {
        return Err("HTTP 方法不能为空".into());
    }
    let method = reqwest::Method::from_bytes(method_str.as_bytes())
        .map_err(|e| format!("无效的 HTTP 方法「{method_str}」: {e}"))?;

    let host = parsed_url.host_str().unwrap_or("");
    let bypassed_proxy = net.should_bypass_proxy(host);

    let timeout_secs = if req.timeout_secs == 0 {
        default_probe_timeout_secs()
    } else {
        req.timeout_secs.clamp(1, 120)
    };
    let timeout = Duration::from_secs(timeout_secs);

    let mut builder = reqwest::Client::builder()
        .connect_timeout(timeout.min(Duration::from_secs(15)))
        .timeout(timeout);

    if bypassed_proxy {
        builder = builder.no_proxy();
    } else if let Some(proxy_url) = net.proxy_url.as_deref().filter(|s| !s.trim().is_empty()) {
        let proxy = reqwest::Proxy::all(proxy_url.trim())
            .map_err(|e| format!("代理配置无效「{proxy_url}」: {e}"))?;
        builder = builder.proxy(proxy);
    }

    for ca_path in &net.custom_ca_pem_paths {
        let pem = std::fs::read(ca_path)
            .map_err(|e| format!("读取自定义 CA 证书失败 ({}): {e}", ca_path.display()))?;
        let cert = reqwest::Certificate::from_pem(&pem)
            .map_err(|e| format!("解析自定义 CA 证书失败 ({}): {e}", ca_path.display()))?;
        builder = builder.add_root_certificate(cert);
    }

    let client = builder
        .build()
        .map_err(|e| format!("构建 HTTP 客户端失败: {e}"))?;

    let mut header_map = HeaderMap::new();
    for (k, v) in &req.headers {
        let key = k.trim();
        if key.is_empty() {
            continue;
        }
        let name = HeaderName::from_bytes(key.as_bytes())
            .map_err(|e| format!("无效请求头名称「{key}」: {e}"))?;
        let val = HeaderValue::from_str(v.trim())
            .map_err(|e| format!("无效请求头值 ({key}): {e}"))?;
        header_map.append(name, val);
    }

    let mut request_builder = client.request(method, parsed_url).headers(header_map);
    if let Some(body) = &req.body
        && !body.is_empty()
    {
        request_builder = request_builder.body(body.clone());
    }

    let started = Instant::now();
    let resp = request_builder
        .send()
        .await
        .map_err(|e| format!("HTTP 请求失败: {e}"))?;

    let status_code = resp.status();
    let status = status_code.as_u16();
    let status_text = status_code.canonical_reason().unwrap_or("").to_owned();

    let mut is_json_content_type = false;
    let mut headers = Vec::with_capacity(resp.headers().len());
    for (name, val) in resp.headers() {
        let val_str = val.to_str().unwrap_or("<binary>").to_owned();
        if name.as_str().eq_ignore_ascii_case("content-type")
            && val_str.to_ascii_lowercase().contains("json")
        {
            is_json_content_type = true;
        }
        headers.push((name.as_str().to_owned(), val_str));
    }

    let body_bytes = resp
        .bytes()
        .await
        .map_err(|e| format!("读取响应体失败: {e}"))?;
    let elapsed_ms = started.elapsed().as_millis() as u64;
    let body = String::from_utf8_lossy(&body_bytes).into_owned();

    let pretty_json = try_pretty_json(&body, is_json_content_type);

    Ok(HttpProbeResponse {
        status,
        status_text,
        elapsed_ms,
        headers,
        body,
        pretty_json,
        bypassed_proxy,
    })
}

fn try_pretty_json(body: &str, is_json_content_type: bool) -> Option<String> {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return None;
    }
    let val: serde_json::Value = serde_json::from_str(trimmed).ok()?;
    if is_json_content_type || matches!(val, serde_json::Value::Object(_) | serde_json::Value::Array(_)) {
        serde_json::to_string_pretty(&val).ok()
    } else {
        None
    }
}

/// Returns `true` if `header_name` carries credentials or session secrets that should be
/// masked when exporting or displaying HTTP traffic.
pub fn is_sensitive_header(header_name: &str) -> bool {
    matches!(
        header_name.trim().to_ascii_lowercase().as_str(),
        "authorization"
            | "proxy-authorization"
            | "cookie"
            | "set-cookie"
            | "x-api-key"
            | "api-key"
            | "x-auth-token"
            | "x-access-token"
            | "x-goog-api-key"
            | "x-csrf-token"
            | "x-session-token"
    )
}

pub fn redact_header_value(name: &str, value: &str) -> String {
    let lower = name.trim().to_ascii_lowercase();
    if lower == "authorization" || lower == "proxy-authorization" {
        let trimmed = value.trim();
        if let Some((scheme, _rest)) = trimmed.split_once(' ')
            && !scheme.is_empty()
        {
            return format!("{scheme} <REDACTED>");
        }
    }
    "<REDACTED>".to_owned()
}

fn is_sensitive_param_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "token"
            | "access_token"
            | "refresh_token"
            | "id_token"
            | "api_key"
            | "apikey"
            | "api-key"
            | "key"
            | "secret"
            | "client_secret"
            | "password"
            | "passwd"
            | "pwd"
            | "passphrase"
            | "auth"
            | "authorization"
            | "sig"
            | "signature"
            | "session"
            | "session_id"
            | "private_key"
            | "x-amz-security-token"
            | "x-amz-signature"
    ) || lower.ends_with("_token")
        || lower.ends_with("_secret")
        || lower.ends_with("_password")
        || lower.ends_with("_key")
}

fn redact_url_for_curl(raw_url: &str) -> String {
    let Ok(mut parsed) = url::Url::parse(raw_url) else {
        return raw_url.to_owned();
    };
    if !parsed.username().is_empty() || parsed.password().is_some() {
        let _ = parsed.set_password(Some("REDACTED"));
    }
    if parsed.query().is_some() {
        let pairs: Vec<(String, String)> = parsed
            .query_pairs()
            .map(|(k, v)| {
                if is_sensitive_param_key(&k) {
                    (k.into_owned(), "<REDACTED>".to_owned())
                } else {
                    (k.into_owned(), v.into_owned())
                }
            })
            .collect();
        let has_redacted = pairs.iter().any(|(_, v)| v == "<REDACTED>");
        if has_redacted {
            let mut serializer = url::form_urlencoded::Serializer::new(String::new());
            for (k, v) in pairs {
                serializer.append_pair(&k, &v);
            }
            let encoded = serializer.finish();
            parsed.set_query(Some(&encoded));
        }
    }
    parsed.to_string()
}

fn redact_json_value(val: &mut serde_json::Value) {
    match val {
        serde_json::Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if is_sensitive_param_key(k) {
                    *v = serde_json::Value::String("<REDACTED>".to_owned());
                } else {
                    redact_json_value(v);
                }
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr.iter_mut() {
                redact_json_value(item);
            }
        }
        _ => {}
    }
}

fn redact_body_for_curl(body: &str) -> String {
    let trimmed = body.trim();
    if (trimmed.starts_with('{') || trimmed.starts_with('['))
        && let Ok(mut parsed) = serde_json::from_str::<serde_json::Value>(trimmed)
    {
        let before = parsed.clone();
        redact_json_value(&mut parsed);
        if parsed != before
            && let Ok(serialized) = serde_json::to_string(&parsed)
        {
            return serialized;
        }
        return body.to_owned();
    }
    // Redact application/x-www-form-urlencoded bodies containing sensitive keys
    if !trimmed.contains('\n') && trimmed.contains('=') {
        let pairs: Vec<(String, String)> = url::form_urlencoded::parse(trimmed.as_bytes())
            .map(|(k, v)| {
                if is_sensitive_param_key(&k) {
                    (k.into_owned(), "<REDACTED>".to_owned())
                } else {
                    (k.into_owned(), v.into_owned())
                }
            })
            .collect();
        if pairs.iter().any(|(_, v)| v == "<REDACTED>") {
            let mut serializer = url::form_urlencoded::Serializer::new(String::new());
            for (k, v) in pairs {
                serializer.append_pair(&k, &v);
            }
            return serializer.finish();
        }
    }
    body.to_owned()
}

fn shell_single_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Exports an equivalent POSIX shell-safe `curl` command with sensitive headers
/// (`Authorization`, `Cookie`, `X-Api-Key`, etc.) redacted by default.
pub fn format_curl_command(req: &HttpProbeRequest) -> String {
    format_curl_command_with_redaction(req, true)
}

/// Exports an equivalent POSIX shell-safe `curl` command, optionally redacting sensitive headers.
pub fn format_curl_command_with_redaction(
    req: &HttpProbeRequest,
    redact_sensitive: bool,
) -> String {
    let method = {
        let m = req.method.trim().to_ascii_uppercase();
        if m.is_empty() { "GET".to_owned() } else { m }
    };

    let mut lines = Vec::new();
    let mut first = format!("curl -X {method}");
    if req.timeout_secs > 0 && req.timeout_secs != default_probe_timeout_secs() {
        first.push_str(&format!(" --max-time {}", req.timeout_secs.clamp(1, 120)));
    }
    first.push(' ');
    let display_url = if redact_sensitive {
        redact_url_for_curl(req.url.trim())
    } else {
        req.url.trim().to_owned()
    };
    first.push_str(&shell_single_quote(&display_url));
    lines.push(first);

    for (k, v) in &req.headers {
        let key = k.trim();
        if key.is_empty() {
            continue;
        }
        let val = if redact_sensitive && is_sensitive_header(key) {
            redact_header_value(key, v)
        } else {
            v.trim().to_owned()
        };
        lines.push(format!("  -H {}", shell_single_quote(&format!("{key}: {val}"))));
    }

    if let Some(body) = &req.body
        && !body.is_empty()
    {
        let display_body = if redact_sensitive {
            redact_body_for_curl(body)
        } else {
            body.clone()
        };
        lines.push(format!("  --data-raw {}", shell_single_quote(&display_body)));
    }

    lines.join(" \\\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn format_curl_redacts_sensitive_headers_and_escapes_quotes() {
        let req = HttpProbeRequest {
            method: "post".into(),
            url: "https://api.example.com/v1/query?q=a&b=1".into(),
            headers: vec![
                ("Content-Type".into(), "application/json".into()),
                ("Authorization".into(), "Bearer sk-super-secret-999".into()),
                ("X-Api-Key".into(), "key-abc-123".into()),
                ("Cookie".into(), "sid=topsecret".into()),
            ],
            body: Some(r#"{"sql":"SELECT 'ok' FROM dual"}"#.into()),
            timeout_secs: 15,
        };

        let redacted = format_curl_command(&req);
        assert!(redacted.contains("curl -X POST 'https://api.example.com/v1/query?q=a&b=1'"));
        assert!(redacted.contains("'Content-Type: application/json'"));
        assert!(redacted.contains("'Authorization: Bearer <REDACTED>'"));
        assert!(redacted.contains("'X-Api-Key: <REDACTED>'"));
        assert!(redacted.contains("'Cookie: <REDACTED>'"));
        assert!(!redacted.contains("sk-super-secret-999"));
        assert!(!redacted.contains("key-abc-123"));
        assert!(!redacted.contains("topsecret"));
        // Single quotes inside JSON body are shell-escaped via '\''
        assert!(redacted.contains(r#"--data-raw '{"sql":"SELECT '\''ok'\'' FROM dual"}'"#));

        let raw = format_curl_command_with_redaction(&req, false);
        assert!(raw.contains("sk-super-secret-999"));
        assert!(raw.contains("key-abc-123"));
        assert!(raw.contains("sid=topsecret"));
    }

    #[test]
    fn format_curl_redacts_sensitive_query_params_and_body_fields() {
        let req = HttpProbeRequest {
            method: "POST".into(),
            url: "https://api.example.com/v1/hook?token=tok_secret_123&env=prod&api_key=k999".into(),
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: Some(
                r#"{"user":"alice","password":"pw-plain-88","nested":{"access_token":"jwt-xyz"}}"#
                    .into(),
            ),
            timeout_secs: 15,
        };
        let redacted = format_curl_command(&req);
        assert!(!redacted.contains("tok_secret_123"));
        assert!(!redacted.contains("k999"));
        assert!(!redacted.contains("pw-plain-88"));
        assert!(!redacted.contains("jwt-xyz"));
        assert!(redacted.contains("env=prod"));
        assert!(redacted.contains(r#""user":"alice""#));
        assert!(redacted.contains("<REDACTED>"));
        assert!(is_sensitive_header("Set-Cookie"));
        assert_eq!(redact_header_value("Set-Cookie", "sid=abc; HttpOnly"), "<REDACTED>");
    }

    #[tokio::test]
    async fn send_http_probe_respects_no_proxy_and_formats_json() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap();
            let req_text = String::from_utf8_lossy(&buf[..n]).into_owned();
            assert!(req_text.starts_with("POST /echo HTTP/1.1"));
            assert!(req_text.to_ascii_lowercase().contains("x-atelier-test: yes"));
            assert!(req_text.contains(r#"{"ping":true}"#));

            let body = r#"{"ok":true,"msg":"你好 Atelier"}"#;
            let resp = format!(
                "HTTP/1.1 201 Created\r\nContent-Type: application/json; charset=utf-8\r\nX-Probe: ok\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        });

        // Deliberately point proxy at an unreachable port: 127.0.0.1 MUST bypass it via NO_PROXY
        let net = NetworkProfile {
            proxy_url: Some("http://127.0.0.1:1".into()),
            ..NetworkProfile::default()
        };

        let req = HttpProbeRequest {
            method: "POST".into(),
            url: format!("http://{addr}/echo"),
            headers: vec![
                ("Content-Type".into(), "application/json".into()),
                ("X-Atelier-Test".into(), "yes".into()),
            ],
            body: Some(r#"{"ping":true}"#.into()),
            timeout_secs: 5,
        };

        let resp = send_http_probe(&req, &net).await.expect("probe should succeed");
        assert_eq!(resp.status, 201);
        assert_eq!(resp.status_text, "Created");
        assert!(resp.bypassed_proxy);
        assert!(resp.headers.iter().any(|(k, v)| k == "x-probe" && v == "ok"));
        let pretty = resp.pretty_json.expect("JSON response should be pretty-printed");
        assert!(pretty.contains('\n'));
        assert!(pretty.contains("你好 Atelier"));

        server.await.unwrap();
    }

    #[tokio::test]
    async fn send_http_probe_rejects_invalid_url_and_scheme() {
        let net = NetworkProfile::default();
        let bad_scheme = HttpProbeRequest {
            method: "GET".into(),
            url: "ftp://example.com/file".into(),
            ..Default::default()
        };
        assert!(send_http_probe(&bad_scheme, &net).await.is_err());

        let empty_url = HttpProbeRequest::default();
        assert!(send_http_probe(&empty_url, &net).await.is_err());
    }

    #[tokio::test]
    async fn send_http_probe_leaves_plain_text_pretty_json_none() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let body = "plain-ok-text";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        });

        let req = HttpProbeRequest {
            method: "GET".into(),
            url: format!("http://{addr}/health"),
            timeout_secs: 5,
            ..Default::default()
        };
        let resp = send_http_probe(&req, &NetworkProfile::default())
            .await
            .unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, "plain-ok-text");
        assert!(resp.pretty_json.is_none());
        assert!(resp.bypassed_proxy);

        server.await.unwrap();
    }
}
