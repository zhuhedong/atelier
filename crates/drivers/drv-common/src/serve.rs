use crate::{DbDriver, Secrets, codes, config_mut, elapsed_ms, err, op_name, redact};
use anyhow::{Context, Result, bail};
use atelier_db_proto::{DbDriverRequest, DbDriverResponse, MAX_DRIVER_FRAME_BYTES};
use std::process::ExitCode;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

/// Log filter env var set by `mod-db`'s DriverHub (default `warn`). Logs always go to stderr.
pub const ENV_DRIVER_LOG: &str = "ATELIER_DRIVER_LOG";

enum Incoming {
    Eof,
    Request(Box<DbDriverRequest>),
    Malformed,
}

/// Reads one `atelier-db-proto` frame. The payload buffer is zeroized because requests carry
/// materialized credentials in `ConnectionConfig.params`.
async fn read_request<R: AsyncRead + Unpin>(r: &mut R) -> Result<Incoming> {
    let mut len_buf = [0u8; 4];
    match r.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(Incoming::Eof),
        Err(e) => return Err(e.into()),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_DRIVER_FRAME_BYTES {
        bail!("incoming driver frame exceeds max size: {len}");
    }
    let mut buf = Zeroizing::new(vec![0u8; len]);
    r.read_exact(&mut buf)
        .await
        .context("truncated driver frame")?;
    Ok(match rmp_serde::from_slice(&buf) {
        Ok(req) => Incoming::Request(Box::new(req)),
        Err(_) => Incoming::Malformed,
    })
}

/// MessagePack output buffer capped at `limit` bytes: a write past the cap fails, so encoding
/// stops as soon as the response is known not to fit instead of materialising all of it. Grows
/// by copying into a fresh `Zeroizing` allocation so no unwiped intermediate buffer is left.
struct FrameBuf {
    buf: Zeroizing<Vec<u8>>,
    limit: usize,
    overflowed: bool,
}

impl FrameBuf {
    fn new(limit: usize) -> Self {
        Self {
            buf: Zeroizing::new(Vec::with_capacity(4096.min(limit))),
            limit,
            overflowed: false,
        }
    }
}

impl std::io::Write for FrameBuf {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let needed = self.buf.len() + data.len();
        if needed > self.limit {
            self.overflowed = true;
            return Err(std::io::Error::other("driver frame limit exceeded"));
        }
        if needed > self.buf.capacity() {
            let cap = needed.max(self.buf.capacity() * 2).min(self.limit);
            let mut bigger = Zeroizing::new(Vec::with_capacity(cap));
            bigger.extend_from_slice(&self.buf);
            self.buf = bigger;
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Encodes `resp` into at most `limit` bytes; `Ok(None)` when it does not fit.
fn encode_bounded(resp: &DbDriverResponse, limit: usize) -> Result<Option<FrameBuf>> {
    let mut out = FrameBuf::new(limit);
    match rmp_serde::encode::write_named(&mut out, resp) {
        Ok(()) => Ok(Some(out)),
        Err(_) if out.overflowed => Ok(None),
        Err(e) => Err(e).context("encode driver response"),
    }
}

/// Same framing as `atelier_db_proto::write_driver_msg`, but an oversized response is replaced
/// by a `frame_too_large` error instead of failing the loop. Encoding stops at the frame limit.
async fn write_response<W: AsyncWrite + Unpin>(w: &mut W, resp: &DbDriverResponse) -> Result<()> {
    let out = match encode_bounded(resp, MAX_DRIVER_FRAME_BYTES)? {
        Some(out) => out,
        None => {
            let replacement = err(
                codes::FRAME_TOO_LARGE,
                format!("response exceeds the {MAX_DRIVER_FRAME_BYTES}-byte driver frame limit"),
            );
            encode_bounded(&replacement, MAX_DRIVER_FRAME_BYTES)?
                .context("frame_too_large reply does not fit in a frame")?
        }
    };
    let bytes = &out.buf;
    w.write_all(&(bytes.len() as u32).to_be_bytes()).await?;
    w.write_all(bytes).await?;
    w.flush().await?;
    Ok(())
}

/// Last-line scrubbing of free text a driver echoes back: `executed_sql` and error messages
/// always pass through [`redact`] (idempotent), whatever the driver did itself.
fn redact_response(resp: &mut DbDriverResponse) {
    match resp {
        DbDriverResponse::QueryResult(page) => {
            // An oversized page is replaced by `write_response` anyway: skip the scan.
            if page.executed_sql.len() <= MAX_DRIVER_FRAME_BYTES {
                page.executed_sql = redact(&page.executed_sql);
            }
        }
        DbDriverResponse::Error { message, .. } => *message = redact(message),
        _ => {}
    }
}

/// Serves one driver over a byte stream until EOF (calls `shutdown`, returns `Ok`) or a
/// `Shutdown` request (replies `Ok{"bye"}`, calls `shutdown`, returns `Ok`).
///
/// Request contents are never logged; only the op name at `debug` level. Before dispatch the
/// credentials (declared `secret` fields and credential-like keys) are moved out of the request
/// config into a [`Secrets`] that is wiped as soon as the driver has answered.
pub async fn serve<R, W, D>(mut r: R, mut w: W, mut d: D) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    D: DbDriver,
{
    let secret_keys: Vec<String> = d
        .capabilities()
        .connection_fields
        .into_iter()
        .filter(|f| f.secret)
        .map(|f| f.key)
        .collect();
    loop {
        let req = match read_request(&mut r).await? {
            Incoming::Eof => {
                d.shutdown().await;
                return Ok(());
            }
            Incoming::Malformed => {
                tracing::warn!("malformed or unknown driver request frame");
                write_response(
                    &mut w,
                    &err(
                        codes::INVALID_REQUEST,
                        "malformed or unknown driver request",
                    ),
                )
                .await?;
                continue;
            }
            Incoming::Request(req) => *req,
        };
        let started = Instant::now();
        let op = op_name(&req);
        tracing::debug!(op, "request");
        match req {
            DbDriverRequest::Capabilities => {
                write_response(&mut w, &DbDriverResponse::Capabilities(d.capabilities())).await?;
            }
            DbDriverRequest::Shutdown => {
                write_response(&mut w, &crate::ok("bye", started)).await?;
                d.shutdown().await;
                return Ok(());
            }
            mut other => {
                let secrets = config_mut(&mut other)
                    .map(|c| Secrets::extract(c, &secret_keys))
                    .unwrap_or_default();
                let mut resp = d.handle(other, &secrets).await;
                drop(secrets);
                redact_response(&mut resp);
                tracing::debug!(op, elapsed_ms = elapsed_ms(started), "response");
                write_response(&mut w, &resp).await?;
            }
        }
    }
}

/// [`serve`] over the process stdin/stdout (stdout carries protocol frames only).
pub async fn serve_stdio<D: DbDriver>(d: D) -> Result<()> {
    serve(
        tokio::io::BufReader::new(tokio::io::stdin()),
        tokio::io::BufWriter::new(tokio::io::stdout()),
        d,
    )
    .await
}

fn init_tracing() {
    let filter = tracing_subscriber::EnvFilter::try_from_env(ENV_DRIVER_LOG)
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .try_init();
}

/// Driver binary entry point.
///
/// - `--capabilities`: print the capabilities JSON to stdout and exit (used by packaging);
/// - `--version`: print `<driver_id> <version>` and exit;
/// - no arguments: init stderr tracing (`ATELIER_DRIVER_LOG`, default `warn`) and serve stdio
///   on a `current_thread` runtime.
///
/// `make` must be cheap and must not open any database connection.
pub fn run_main<D: DbDriver>(make: impl FnOnce() -> D) -> ExitCode {
    let driver = make();
    let mut args = std::env::args().skip(1);
    match (args.next().as_deref(), args.next()) {
        (None, _) => {}
        (Some("--capabilities"), None) => {
            return match serde_json::to_string_pretty(&driver.capabilities()) {
                Ok(json) => {
                    println!("{json}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("failed to encode capabilities: {e}");
                    ExitCode::FAILURE
                }
            };
        }
        (Some("--version"), None) => {
            let caps = driver.capabilities();
            println!("{} {}", caps.driver_id, caps.version);
            return ExitCode::SUCCESS;
        }
        _ => {
            let caps = driver.capabilities();
            eprintln!(
                "usage: {} [--capabilities | --version]\n(without arguments it speaks atelier-db-proto over stdio)",
                caps.driver_id
            );
            return ExitCode::from(2);
        }
    }

    init_tracing();
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("failed to start tokio runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    let result = rt.block_on(serve_stdio(driver));
    // The blocking stdin reader may still be parked; do not let it delay exit.
    rt.shutdown_timeout(Duration::from_millis(100));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!(error = %redact(&format!("{e:#}")), "driver loop failed");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit;
    use atelier_db_proto::{
        DriverCapabilities, EngineFamily, QueryResultPage, read_driver_msg, write_driver_msg,
    };
    use std::cell::Cell;
    use std::rc::Rc;

    struct EchoDriver {
        handled: Rc<Cell<u32>>,
        shutdowns: Rc<Cell<u32>>,
    }

    impl EchoDriver {
        fn new() -> (Self, Rc<Cell<u32>>, Rc<Cell<u32>>) {
            let handled = Rc::new(Cell::new(0));
            let shutdowns = Rc::new(Cell::new(0));
            (
                Self {
                    handled: handled.clone(),
                    shutdowns: shutdowns.clone(),
                },
                handled,
                shutdowns,
            )
        }
    }

    fn caps() -> DriverCapabilities {
        DriverCapabilities {
            driver_id: "drv-echo".into(),
            display_name: "Echo".into(),
            version: "0.0.1".into(),
            engine_family: EngineFamily::Relational,
            supports_sql: true,
            supports_table_designer: false,
            supports_structure_diff: false,
            supports_transactions: false,
            supports_streaming_cursor: false,
            supports_explain: false,
            supports_foreign_keys: false,
            supports_process_monitor: false,
            supports_kv_browser: false,
            supports_document_view: false,
            supports_local_files: false,
            connection_fields: vec![crate::field("pin", "PIN", false, true, None, "")],
        }
    }

    impl DbDriver for EchoDriver {
        fn capabilities(&self) -> DriverCapabilities {
            caps()
        }

        async fn handle(&mut self, req: DbDriverRequest, secrets: &Secrets) -> DbDriverResponse {
            self.handled.set(self.handled.get() + 1);
            match req {
                DbDriverRequest::ExecuteQuery { config, sql, .. } if sql == "SECRETS" => {
                    let mut keys: Vec<&str> = config.params.keys().map(String::as_str).collect();
                    keys.push("|");
                    for k in ["password", "pin", "api_token", "host"] {
                        if secrets.get(k).is_some() {
                            keys.push(k);
                        }
                    }
                    DbDriverResponse::Ok {
                        message: keys.join(","),
                        latency_ms: 0,
                    }
                }
                DbDriverRequest::ExecuteQuery { sql, .. } if sql == "HUGE" => {
                    DbDriverResponse::QueryResult(QueryResultPage {
                        columns: vec![],
                        rows: vec![],
                        affected_rows: 0,
                        elapsed_ms: 0,
                        has_more: false,
                        executed_sql: "x".repeat(MAX_DRIVER_FRAME_BYTES + 1),
                    })
                }
                DbDriverRequest::ExecuteQuery { sql, .. } if sql.starts_with("ECHO ") => {
                    DbDriverResponse::QueryResult(QueryResultPage {
                        columns: vec![],
                        rows: vec![],
                        affected_rows: 0,
                        elapsed_ms: 0,
                        has_more: false,
                        executed_sql: sql,
                    })
                }
                DbDriverRequest::ExecuteQuery { sql, .. } if sql.starts_with("FAIL ") => {
                    DbDriverResponse::Error {
                        code: codes::QUERY_FAILED.into(),
                        message: sql,
                    }
                }
                DbDriverRequest::ExecuteQuery { sql, .. } => DbDriverResponse::Ok {
                    message: sql,
                    latency_ms: 0,
                },
                other => crate::unsupported("drv-echo", &other),
            }
        }

        async fn shutdown(&mut self) {
            self.shutdowns.set(self.shutdowns.get() + 1);
        }
    }

    fn exec(sql: &str) -> DbDriverRequest {
        DbDriverRequest::ExecuteQuery {
            config: testkit::config("drv-echo", &[("password", "pw")]),
            sql: sql.into(),
            limit: 0,
            offset: 0,
            read_only: true,
        }
    }

    #[tokio::test]
    async fn capabilities_handle_and_unsupported() {
        let (driver, handled, shutdowns) = EchoDriver::new();
        let (result, ()) = testkit::with_driver(driver, |mut c| async move {
            match c.call(&DbDriverRequest::Capabilities).await.unwrap() {
                DbDriverResponse::Capabilities(caps) => assert_eq!(caps.driver_id, "drv-echo"),
                other => panic!("unexpected {other:?}"),
            }
            match c.call(&exec("SELECT 1")).await.unwrap() {
                DbDriverResponse::Ok { message, .. } => assert_eq!(message, "SELECT 1"),
                other => panic!("unexpected {other:?}"),
            }
            let scan = DbDriverRequest::ScanKeys {
                config: testkit::config("drv-echo", &[]),
                pattern: "*".into(),
                cursor: 0,
                count: 10,
            };
            match c.call(&scan).await.unwrap() {
                DbDriverResponse::Error { code, .. } => assert_eq!(code, codes::UNSUPPORTED),
                other => panic!("unexpected {other:?}"),
            }
        })
        .await;
        result.unwrap();
        assert_eq!(handled.get(), 2, "Capabilities must not reach handle()");
        assert_eq!(shutdowns.get(), 1, "EOF triggers shutdown exactly once");
    }

    #[tokio::test]
    async fn credentials_are_moved_out_of_the_config_before_dispatch() {
        let (driver, _, _) = EchoDriver::new();
        let (result, ()) = testkit::with_driver(driver, |mut c| async move {
            let req = DbDriverRequest::ExecuteQuery {
                config: testkit::config(
                    "drv-echo",
                    &[
                        ("host", "h"),
                        ("password", "pw"),
                        ("pin", "1234"),
                        ("api_token", "t"),
                    ],
                ),
                sql: "SECRETS".into(),
                limit: 0,
                offset: 0,
                read_only: true,
            };
            match c.call(&req).await.unwrap() {
                DbDriverResponse::Ok { message, .. } => {
                    assert_eq!(message, "host,|,password,pin,api_token");
                }
                other => panic!("unexpected {other:?}"),
            }
        })
        .await;
        result.unwrap();
    }

    #[tokio::test]
    async fn executed_sql_and_errors_are_redacted_by_the_loop() {
        let (driver, _, _) = EchoDriver::new();
        let (result, ()) = testkit::with_driver(driver, |mut c| async move {
            let sql = "ECHO ALTER ROLE app PASSWORD $pw$hunter2$pw$";
            match c.call(&exec(sql)).await.unwrap() {
                DbDriverResponse::QueryResult(p) => {
                    assert_eq!(p.executed_sql, "ECHO ALTER ROLE app PASSWORD $pw$***$pw$");
                }
                other => panic!("unexpected {other:?}"),
            }
            match c
                .call(&exec("FAIL CREATE USER u IDENTIFIED BY \"hunter2\""))
                .await
                .unwrap()
            {
                DbDriverResponse::Error { message, .. } => {
                    assert_eq!(message, "FAIL CREATE USER u IDENTIFIED BY \"***\"");
                }
                other => panic!("unexpected {other:?}"),
            }
        })
        .await;
        result.unwrap();
    }

    #[tokio::test]
    async fn shutdown_replies_then_exits() {
        let (driver, _handled, shutdowns) = EchoDriver::new();
        let (client, server) = tokio::io::duplex(64 * 1024);
        let (sr, sw) = tokio::io::split(server);
        let (mut cr, mut cw) = tokio::io::split(client);
        let client_side = async {
            write_driver_msg(&mut cw, &DbDriverRequest::Shutdown)
                .await
                .unwrap();
            let resp: DbDriverResponse = read_driver_msg(&mut cr).await.unwrap().unwrap();
            match resp {
                DbDriverResponse::Ok { message, .. } => assert_eq!(message, "bye"),
                other => panic!("unexpected {other:?}"),
            }
            // The loop has exited and dropped its halves: clean EOF, while our writer stays open.
            let next: Option<DbDriverResponse> = read_driver_msg(&mut cr).await.unwrap();
            assert!(next.is_none());
            cw
        };
        let (served, _cw) = tokio::join!(serve(sr, sw, driver), client_side);
        served.unwrap();
        assert_eq!(shutdowns.get(), 1);
    }

    #[tokio::test]
    async fn eof_exits_cleanly_without_requests() {
        let (driver, handled, shutdowns) = EchoDriver::new();
        let (result, ()) = testkit::with_driver(driver, |_c| async {}).await;
        result.unwrap();
        assert_eq!(handled.get(), 0);
        assert_eq!(shutdowns.get(), 1);
    }

    #[tokio::test]
    async fn malformed_frame_gets_invalid_request_and_loop_continues() {
        let (driver, _, _) = EchoDriver::new();
        let (client, server) = tokio::io::duplex(64 * 1024);
        let (sr, sw) = tokio::io::split(server);
        let (mut cr, mut cw) = tokio::io::split(client);
        let client_side = async move {
            let garbage = rmp_serde::to_vec_named(&serde_json::json!({"op": "teleport"})).unwrap();
            cw.write_all(&(garbage.len() as u32).to_be_bytes())
                .await
                .unwrap();
            cw.write_all(&garbage).await.unwrap();
            let resp: DbDriverResponse = read_driver_msg(&mut cr).await.unwrap().unwrap();
            assert!(
                matches!(resp, DbDriverResponse::Error { ref code, .. } if code == codes::INVALID_REQUEST)
            );
            write_driver_msg(&mut cw, &exec("still alive"))
                .await
                .unwrap();
            let resp: DbDriverResponse = read_driver_msg(&mut cr).await.unwrap().unwrap();
            assert!(
                matches!(resp, DbDriverResponse::Ok { ref message, .. } if message == "still alive")
            );
        };
        let (served, ()) = tokio::join!(serve(sr, sw, driver), client_side);
        served.unwrap();
    }

    #[tokio::test]
    async fn oversized_response_becomes_frame_too_large() {
        let (driver, _, _) = EchoDriver::new();
        let (result, ()) = testkit::with_driver(driver, |mut c| async move {
            match c.call(&exec("HUGE")).await.unwrap() {
                DbDriverResponse::Error { code, .. } => assert_eq!(code, codes::FRAME_TOO_LARGE),
                other => panic!("unexpected {other:?}"),
            }
        })
        .await;
        result.unwrap();
    }

    #[test]
    fn encoding_stops_at_the_frame_limit() {
        let row = vec![atelier_db_proto::DbValue::Text("y".repeat(1 << 20))];
        let resp = DbDriverResponse::QueryResult(QueryResultPage {
            columns: vec![],
            rows: vec![row; 64],
            affected_rows: 0,
            elapsed_ms: 0,
            has_more: false,
            executed_sql: String::new(),
        });
        let limit = 4 << 20;
        let mut out = FrameBuf::new(limit);
        assert!(rmp_serde::encode::write_named(&mut out, &resp).is_err());
        assert!(out.overflowed);
        assert!(
            out.buf.capacity() <= limit,
            "buffer never grows past the limit: {}",
            out.buf.capacity()
        );
        assert!(encode_bounded(&resp, limit).unwrap().is_none());
        let small = crate::ok("fits", Instant::now());
        let bytes = encode_bounded(&small, limit).unwrap().unwrap().buf;
        assert_eq!(*bytes, rmp_serde::to_vec_named(&small).unwrap());
    }

    #[tokio::test]
    async fn oversized_incoming_frame_is_fatal() {
        let (driver, _, _) = EchoDriver::new();
        let (client, server) = tokio::io::duplex(1024);
        let (sr, sw) = tokio::io::split(server);
        let (_cr, mut cw) = tokio::io::split(client);
        cw.write_all(&((MAX_DRIVER_FRAME_BYTES as u32) + 1).to_be_bytes())
            .await
            .unwrap();
        assert!(serve(sr, sw, driver).await.is_err());
    }
}
