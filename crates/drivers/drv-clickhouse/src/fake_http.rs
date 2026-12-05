//! Minimal HTTP/1.1 server on `127.0.0.1:0` that replays canned ClickHouse responses and records
//! every request (method, path + query, lower-cased headers, body). Test-only.

use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[derive(Clone, Debug)]
pub struct Captured {
    pub method: String,
    pub target: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

impl Captured {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    pub fn query_pairs(&self) -> Vec<(String, String)> {
        url::Url::parse(&format!("http://x{}", self.target))
            .unwrap()
            .query_pairs()
            .into_owned()
            .collect()
    }

    pub fn param(&self, key: &str) -> Option<String> {
        self.query_pairs()
            .into_iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v)
    }
}

pub struct Reply {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

impl Reply {
    pub fn ok(body: impl Into<String>) -> Self {
        Self {
            status: 200,
            headers: Vec::new(),
            body: body.into(),
        }
    }

    /// A ClickHouse exception response.
    pub fn exception(status: u16, code: u32, text: &str) -> Self {
        Self {
            status,
            headers: vec![("X-ClickHouse-Exception-Code".into(), code.to_string())],
            body: format!(
                "Code: {code}. DB::Exception: {text}. (version 24.8.4.13 (official build))\n"
            ),
        }
    }

    pub fn with_header(mut self, k: &str, v: &str) -> Self {
        self.headers.push((k.into(), v.into()));
        self
    }
}

/// `JSONCompactEachRowWithNamesAndTypes` body.
pub fn rows(names: &[&str], types: &[&str], rows: &[serde_json::Value]) -> String {
    let mut s = format!(
        "{}\n{}\n",
        serde_json::json!(names),
        serde_json::json!(types)
    );
    for r in rows {
        s.push_str(&r.to_string());
        s.push('\n');
    }
    s
}

pub struct FakeServer {
    pub url: String,
    pub requests: Arc<Mutex<Vec<Captured>>>,
}

impl FakeServer {
    pub fn captured(&self) -> Vec<Captured> {
        self.requests.lock().unwrap().clone()
    }
}

pub async fn start<H>(handler: H) -> FakeServer
where
    H: Fn(&Captured) -> Reply + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let requests = Arc::new(Mutex::new(Vec::new()));
    let (reqs, handler) = (requests.clone(), Arc::new(handler));
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let (reqs, handler) = (reqs.clone(), handler.clone());
            tokio::spawn(async move {
                let _ = serve_one(sock, reqs, handler).await;
            });
        }
    });
    FakeServer { url, requests }
}

async fn serve_one<H>(
    mut sock: TcpStream,
    reqs: Arc<Mutex<Vec<Captured>>>,
    handler: Arc<H>,
) -> std::io::Result<()>
where
    H: Fn(&Captured) -> Reply + Send + Sync + 'static,
{
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let head_end = loop {
        let n = sock.read(&mut chunk).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break p;
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let mut lines = head.split("\r\n");
    let mut first = lines.next().unwrap_or_default().split(' ');
    let (method, target) = (
        first.next().unwrap_or_default().to_string(),
        first.next().unwrap_or_default().to_string(),
    );
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    let len: usize = headers
        .iter()
        .find(|(k, _)| k == "content-length")
        .and_then(|(_, v)| v.parse().ok())
        .unwrap_or(0);
    let mut body = buf[head_end + 4..].to_vec();
    while body.len() < len {
        let n = sock.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    let captured = Captured {
        method,
        target,
        headers,
        body: String::from_utf8_lossy(&body).into_owned(),
    };
    reqs.lock().unwrap().push(captured.clone());
    let reply = handler(&captured);
    let mut out = format!(
        "HTTP/1.1 {} X\r\nContent-Length: {}\r\nConnection: close\r\n",
        reply.status,
        reply.body.len()
    );
    for (k, v) in &reply.headers {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    out.push_str("\r\n");
    out.push_str(&reply.body);
    sock.write_all(out.as_bytes()).await?;
    sock.shutdown().await
}
