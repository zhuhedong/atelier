//! ClickHouse HTTP interface client (plan §3.8).
//!
//! Credentials travel only in `X-ClickHouse-User` / `X-ClickHouse-Key` headers (marked
//! sensitive), never in the URL. Proxies are disabled (RFC-06: databases are reached directly),
//! including system / environment proxies. Redirects are never followed: reqwest only strips
//! well-known auth headers on cross-host redirects, not the `X-ClickHouse-*` ones, so a 3xx is
//! reported as `connection_failed` instead.

use atelier_db_proto::{ConnectionConfig, MAX_DRIVER_FRAME_BYTES};
use drv_common::{DriverError, DriverResult, Secrets, codes, params};
use reqwest::header::{HeaderMap, HeaderValue};
use std::collections::{BTreeMap, HashMap};
use std::time::Duration;
use url::Url;

pub const FORMAT: &str = "JSONCompactEachRowWithNamesAndTypes";
const MAX_CACHED: usize = 8;
const MAX_ERROR_BODY: usize = 64 * 1024;
/// Longest response line (one row) accumulated before giving up: a longer row could not be sent
/// in one driver frame anyway.
pub const MAX_LINE_BYTES: usize = MAX_DRIVER_FRAME_BYTES;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChParams {
    pub url: Url,
    pub user: String,
    pub database: String,
    pub max_execution_time_s: u64,
}

pub fn parse(p: &BTreeMap<String, String>) -> DriverResult<ChParams> {
    let invalid = |m: &str| DriverError::new(codes::INVALID_REQUEST, m);
    let raw = params::optional(p, "url")
        .unwrap_or("http://127.0.0.1:8123")
        .trim();
    let url = Url::parse(raw).map_err(|_| invalid("`url` is not a valid http(s) URL"))?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return Err(invalid("`url` must be an http:// or https:// URL"));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(invalid(
            "credentials must not be embedded in `url`; use the user / password fields",
        ));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(invalid("`url` must not contain a query string or fragment"));
    }
    Ok(ChParams {
        url,
        user: params::optional(p, "user")
            .unwrap_or("default")
            .trim()
            .to_string(),
        database: params::optional(p, "database")
            .unwrap_or("default")
            .trim()
            .to_string(),
        max_execution_time_s: params::parse_or(p, "max_execution_time_s", 60u64)?,
    })
}

/// Server exception code → driver error code.
pub fn code_for_exception(code: u32) -> &'static str {
    match code {
        192 | 193 | 194 | 516 => codes::AUTH_FAILED,
        164 => codes::READ_ONLY_VIOLATION,
        60 | 81 => codes::NOT_FOUND,
        _ => codes::QUERY_FAILED,
    }
}

/// `Code: 60. DB::Exception: …` → 60.
pub fn exception_code(body: &str) -> Option<u32> {
    let rest = &body[body.find("Code: ")? + 6..];
    rest.split(|c: char| !c.is_ascii_digit())
        .next()?
        .parse()
        .ok()
}

pub fn exception_error(header_code: Option<u32>, body: &str) -> DriverError {
    let code = header_code.or_else(|| exception_code(body));
    let msg = body.trim();
    let msg = if msg.is_empty() {
        "ClickHouse returned an error without a body"
    } else {
        msg
    };
    DriverError::new(code.map_or(codes::QUERY_FAILED, code_for_exception), msg)
}

fn transport_error(e: reqwest::Error) -> DriverError {
    let code = if e.is_connect() || e.is_timeout() || e.is_request() {
        codes::CONNECTION_FAILED
    } else {
        codes::QUERY_FAILED
    };
    let e = e.without_url();
    let mut msg = e.to_string();
    let mut src = std::error::Error::source(&e);
    while let Some(s) = src {
        msg.push_str(&format!(": {s}"));
        src = s.source();
    }
    DriverError::new(code, msg)
}

/// Per-request options on top of the connection defaults.
#[derive(Default)]
pub struct Req<'a> {
    pub read_only: bool,
    pub query_id: Option<&'a str>,
    /// Extra URL settings / `param_*` query parameters.
    pub extra: Vec<(&'a str, String)>,
}

pub struct ChClient {
    http: reqwest::Client,
    base: Url,
    pub database: String,
    max_execution_time_s: u64,
}

impl ChClient {
    pub fn new(p: ChParams, password: Option<&str>) -> DriverResult<Self> {
        let mut headers = HeaderMap::new();
        let mut user = HeaderValue::from_bytes(p.user.as_bytes()).map_err(|_| {
            DriverError::new(
                codes::INVALID_REQUEST,
                "`user` contains characters not allowed in HTTP headers",
            )
        })?;
        user.set_sensitive(true);
        headers.insert("X-ClickHouse-User", user);
        if let Some(pw) = password {
            let mut key = HeaderValue::from_bytes(pw.as_bytes()).map_err(|_| {
                DriverError::new(
                    codes::INVALID_REQUEST,
                    "password contains characters not allowed in HTTP headers",
                )
            })?;
            key.set_sensitive(true);
            headers.insert("X-ClickHouse-Key", key);
        }
        let http = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .default_headers(headers)
            .build()
            .map_err(|e| DriverError::new(codes::INTERNAL, e))?;
        Ok(Self {
            http,
            base: p.url,
            database: p.database,
            max_execution_time_s: p.max_execution_time_s,
        })
    }

    /// Request URL: connection settings, output format, `readonly=2` when read-only. Never
    /// contains credentials.
    pub fn request_url(&self, query_id: &str, req: &Req<'_>) -> Url {
        let mut u = self.base.clone();
        {
            let mut q = u.query_pairs_mut();
            q.append_pair("database", &self.database)
                .append_pair("query_id", query_id)
                .append_pair("default_format", FORMAT)
                .append_pair("output_format_json_quote_64bit_integers", "1")
                .append_pair("output_format_json_quote_decimals", "1")
                .append_pair("output_format_decimal_trailing_zeros", "1")
                .append_pair("max_execution_time", &self.max_execution_time_s.to_string());
            if req.read_only {
                q.append_pair("readonly", "2");
            }
            for (k, v) in &req.extra {
                q.append_pair(k, v);
            }
        }
        u
    }

    /// POSTs `sql`; non-2xx responses become driver errors (exception code mapped).
    pub async fn send(&self, sql: &str, req: &Req<'_>) -> DriverResult<reqwest::Response> {
        let generated;
        let query_id = match req.query_id {
            Some(q) => q,
            None => {
                generated = uuid::Uuid::new_v4().to_string();
                &generated
            }
        };
        let resp = self
            .http
            .post(self.request_url(query_id, req))
            .body(sql.to_string())
            .send()
            .await
            .map_err(transport_error)?;
        if resp.status().is_success() {
            return Ok(resp);
        }
        if resp.status().is_redirection() {
            return Err(DriverError::new(
                codes::CONNECTION_FAILED,
                format!(
                    "ClickHouse HTTP {} redirect refused: redirects are not followed; point `url` at the final endpoint",
                    resp.status()
                ),
            ));
        }
        let header_code = resp
            .headers()
            .get("X-ClickHouse-Exception-Code")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse().ok());
        let status = resp.status();
        let mut resp = resp;
        let mut body = Vec::new();
        while let Ok(Some(chunk)) = resp.chunk().await {
            body.extend_from_slice(&chunk);
            if body.len() >= MAX_ERROR_BODY {
                break;
            }
        }
        let body = String::from_utf8_lossy(&body);
        if body.trim().is_empty() {
            return Err(DriverError::new(
                if status.as_u16() == 401 || status.as_u16() == 403 {
                    codes::AUTH_FAILED
                } else {
                    codes::QUERY_FAILED
                },
                format!("ClickHouse HTTP {status}"),
            ));
        }
        Err(exception_error(header_code, &body))
    }

    /// Runs a small (metadata / control) query and returns every data row as raw JSON values.
    pub async fn query_rows(
        &self,
        sql: &str,
        req: &Req<'_>,
    ) -> DriverResult<Vec<Vec<serde_json::Value>>> {
        let resp = self.send(sql, req).await?;
        let mut remaining = drv_common::paging::PAGE_BYTE_BUDGET;
        let mut lines = LineReader::with_max_line(resp, remaining);
        let mut out = Vec::new();
        let mut header_lines = 0;
        while let Some(line) = lines.next_line().await? {
            let row = parse_metadata_row(&line, &mut remaining)?;
            if header_lines < 2 {
                header_lines += 1;
                continue;
            }
            out.push(row);
        }
        Ok(out)
    }
}

/// Charge each row (including its delimiter) before allocating decoded values.
fn parse_metadata_row(line: &[u8], remaining: &mut usize) -> DriverResult<Vec<serde_json::Value>> {
    *remaining = remaining.checked_sub(line.len() + 1).ok_or_else(|| {
        DriverError::new(
            codes::FRAME_TOO_LARGE,
            "ClickHouse metadata/control response exceeds the cumulative byte budget",
        )
    })?;
    parse_json_row(line)
}

/// One `JSONCompactEachRow…` line → values; an exception text line becomes an error.
pub fn parse_json_row(line: &[u8]) -> DriverResult<Vec<serde_json::Value>> {
    serde_json::from_slice::<Vec<serde_json::Value>>(line).map_err(|_| {
        let text = String::from_utf8_lossy(line);
        if text.contains("Exception") || text.trim_start().starts_with("Code:") {
            exception_error(None, &text)
        } else {
            DriverError::new(
                codes::QUERY_FAILED,
                "unexpected line in ClickHouse response",
            )
        }
    })
}

/// Splits a streaming response body into `\n`-terminated lines (empty lines are skipped). A line
/// longer than `max_line` bytes is `frame_too_large`; the reader stops there instead of
/// buffering the rest of it.
pub struct LineReader {
    resp: reqwest::Response,
    buf: Vec<u8>,
    /// Prefix of `buf` already known to contain no `\n`.
    scanned: usize,
    max_line: usize,
    done: bool,
}

impl LineReader {
    pub fn new(resp: reqwest::Response) -> Self {
        Self::with_max_line(resp, MAX_LINE_BYTES)
    }

    pub fn with_max_line(resp: reqwest::Response, max_line: usize) -> Self {
        Self {
            resp,
            buf: Vec::new(),
            scanned: 0,
            max_line,
            done: false,
        }
    }

    pub async fn next_line(&mut self) -> DriverResult<Option<Vec<u8>>> {
        loop {
            if let Some(pos) = self.buf[self.scanned..].iter().position(|&b| b == b'\n') {
                let mut line: Vec<u8> = self.buf.drain(..=self.scanned + pos).collect();
                self.scanned = 0;
                line.pop();
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                if line.is_empty() {
                    continue;
                }
                if line.len() > self.max_line {
                    return Err(self.too_large());
                }
                return Ok(Some(line));
            }
            self.scanned = self.buf.len();
            if self.buf.len() > self.max_line {
                return Err(self.too_large());
            }
            if self.done {
                if self.buf.iter().all(u8::is_ascii_whitespace) {
                    return Ok(None);
                }
                self.scanned = 0;
                return Ok(Some(std::mem::take(&mut self.buf)));
            }
            match self.resp.chunk().await.map_err(transport_error)? {
                Some(chunk) => self.buf.extend_from_slice(&chunk),
                None => self.done = true,
            }
        }
    }

    /// Drops the partial line and ends the stream (later calls return `None`).
    fn too_large(&mut self) -> DriverError {
        self.buf = Vec::new();
        self.scanned = 0;
        self.done = true;
        DriverError::new(
            codes::FRAME_TOO_LARGE,
            format!(
                "a ClickHouse result row exceeds {} bytes; select fewer or shorter columns",
                self.max_line
            ),
        )
    }

    /// Response header lookup (e.g. `X-ClickHouse-Summary`).
    pub fn header(&self, name: &str) -> Option<String> {
        self.resp
            .headers()
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    }
}

/// `written_rows` from the `X-ClickHouse-Summary` header (`{"written_rows":"3",…}`).
pub fn written_rows(summary: Option<&str>) -> u64 {
    summary
        .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok())
        .and_then(|v| match v.get("written_rows")? {
            serde_json::Value::String(s) => s.parse().ok(),
            n => n.as_u64(),
        })
        .unwrap_or(0)
}

/// Client cache keyed by `params::cache_key` (credential rotation yields a new client).
#[derive(Default)]
pub struct Pool {
    clients: HashMap<u64, ChClient>,
}

impl Pool {
    pub fn get(&mut self, cfg: &ConnectionConfig, secrets: &Secrets) -> DriverResult<&ChClient> {
        let key = params::cache_key(cfg, secrets);
        if !self.clients.contains_key(&key) {
            let client = ChClient::new(parse(&cfg.params)?, secrets.get("password"))?;
            if self.clients.len() >= MAX_CACHED {
                self.clients.clear();
            }
            self.clients.insert(key, client);
        }
        Ok(&self.clients[&key])
    }

    pub fn clear(&mut self) {
        self.clients.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(kv: &[(&str, &str)]) -> BTreeMap<String, String> {
        kv.iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn metadata_rows_share_one_byte_budget() {
        let mut remaining = 8;
        for _ in 0..2 {
            assert!(parse_metadata_row(b"[1]", &mut remaining).is_ok());
        }
        assert_eq!(remaining, 0);
        assert_eq!(
            parse_metadata_row(b"[2]", &mut remaining).unwrap_err().code,
            codes::FRAME_TOO_LARGE
        );
    }

    #[test]
    fn params_and_url_rules() {
        let p = parse(&map(&[])).unwrap();
        assert_eq!(p.url.as_str(), "http://127.0.0.1:8123/");
        assert_eq!(
            (p.user.as_str(), p.database.as_str(), p.max_execution_time_s),
            ("default", "default", 60)
        );
        for bad in [
            "http://admin:pw@ch:8123",
            "http://admin@ch:8123",
            "ftp://ch",
            "not a url",
            "http://ch:8123/?password=x",
        ] {
            let e = parse(&map(&[("url", bad)])).unwrap_err();
            assert_eq!(e.code, codes::INVALID_REQUEST, "{bad}");
            assert!(
                !e.message.contains("pw") && !e.message.contains("admin"),
                "{}",
                e.message
            );
        }
    }

    #[test]
    fn url_never_contains_credentials_and_sets_readonly_2() {
        let p = parse(&map(&[
            ("url", "https://ch.example:8443/proxy"),
            ("user", "alice"),
            ("database", "web"),
        ]))
        .unwrap();
        let c = ChClient::new(p, Some("s3cr3t-pw")).unwrap();
        let ro = c.request_url(
            "qid-1",
            &Req {
                read_only: true,
                ..Req::default()
            },
        );
        let s = ro.as_str();
        assert!(s.starts_with("https://ch.example:8443/proxy?"), "{s}");
        assert!(!s.contains("s3cr3t") && !s.contains("alice"), "{s}");
        assert!(ro.username().is_empty() && ro.password().is_none());
        let pairs: Vec<(String, String)> = ro.query_pairs().into_owned().collect();
        let has = |k: &str, v: &str| pairs.iter().any(|(a, b)| a == k && b == v);
        assert!(has("readonly", "2"));
        assert!(!pairs.iter().any(|(k, v)| k == "readonly" && v == "1"));
        assert!(
            has("database", "web") && has("query_id", "qid-1") && has("default_format", FORMAT)
        );
        assert!(
            has("output_format_json_quote_64bit_integers", "1") && has("max_execution_time", "60")
        );
        assert!(!pairs.iter().any(|(k, _)| k == "user" || k == "password"));
        let rw = c.request_url(
            "q",
            &Req {
                extra: vec![("mutations_sync", "2".into())],
                ..Req::default()
            },
        );
        assert!(!rw.query_pairs().any(|(k, _)| k == "readonly"));
        assert!(
            rw.query_pairs()
                .any(|(k, v)| k == "mutations_sync" && v == "2")
        );
    }

    #[test]
    fn exception_mapping() {
        let body = "Code: 60. DB::Exception: Table default.nope does not exist. (UNKNOWN_TABLE) (version 24.8.4.13 (official build))\n";
        assert_eq!(exception_code(body), Some(60));
        assert_eq!(exception_error(None, body).code, codes::NOT_FOUND);
        assert_eq!(exception_error(Some(516), "x").code, codes::AUTH_FAILED);
        assert_eq!(
            exception_error(Some(164), "x").code,
            codes::READ_ONLY_VIOLATION
        );
        assert_eq!(
            exception_error(None, "Code: 62. DB::Exception: Syntax error").code,
            codes::QUERY_FAILED
        );
        assert_eq!(exception_error(None, "").code, codes::QUERY_FAILED);
        assert_eq!(
            parse_json_row(b"Code: 241. DB::Exception: Memory limit exceeded")
                .unwrap_err()
                .code,
            codes::QUERY_FAILED
        );
        assert_eq!(parse_json_row(b"[1,\"a\"]").unwrap().len(), 2);
    }

    #[test]
    fn summary_header() {
        assert_eq!(
            written_rows(Some(r#"{"read_rows":"0","written_rows":"3"}"#)),
            3
        );
        assert_eq!(written_rows(Some("garbage")), 0);
        assert_eq!(written_rows(None), 0);
    }
}
