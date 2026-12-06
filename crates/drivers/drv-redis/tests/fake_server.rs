//! Offline end-to-end test against a scripted RESP2 server on 127.0.0.1: exercises the real
//! network path (RESP3 → RESP2 fallback, AUTH, pipelines, MEMORY USAGE fallback, connection
//! caching) without a Redis installation.

use atelier_db_proto::{DbDriverRequest, DbDriverResponse, DbValue};
use drv_common::{codes, testkit};
use drv_redis::{DRIVER_ID, RedisDriver};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

const PASSWORD: &str = "s3cret-pw";

fn bulk(s: &str) -> String {
    format!("${}\r\n{s}\r\n", s.len())
}

fn reply(args: &[String]) -> String {
    let up: Vec<String> = args.iter().map(|a| a.to_ascii_uppercase()).collect();
    let up: Vec<&str> = up.iter().map(String::as_str).collect();
    match up.as_slice() {
        ["HELLO", ..] => "-ERR unknown command `HELLO`, with args beginning with: `3`\r\n".into(),
        ["AUTH", ..] if args.last().map(String::as_str) == Some(PASSWORD) => "+OK\r\n".into(),
        ["AUTH", ..] => "-WRONGPASS invalid username-password pair\r\n".into(),
        ["CLIENT", "SETINFO", ..] | ["SELECT", _] => "+OK\r\n".into(),
        ["PING"] => "+PONG\r\n".into(),
        ["INFO", "SERVER"] => bulk("# Server\r\nredis_version:7.2.4\r\n"),
        ["INFO", "KEYSPACE"] => bulk("# Keyspace\r\ndb0:keys=3,expires=0,avg_ttl=0\r\n"),
        ["CONFIG", "GET", "DATABASES"] => format!("*2\r\n{}{}", bulk("databases"), bulk("4")),
        ["CONFIG", "GET", "*"] => format!(
            "*6\r\n{}{}{}{}{}{}",
            bulk("requirepass"),
            bulk(PASSWORD),
            bulk("masterauth"),
            bulk("primary-pw"),
            bulk("maxmemory"),
            bulk("0")
        ),
        ["EVAL", ..] | ["FCALL", ..] | ["NOSUCHCMD", ..] => "+RAN\r\n".into(),
        ["SCAN", "0", "MATCH", "USER:*", "COUNT", "10"] => {
            format!(
                "*2\r\n{}*2\r\n{}{}",
                bulk("0"),
                bulk("user:1"),
                bulk("user:2")
            )
        }
        ["SCAN", "0", "MATCH", "*", "COUNT", "500"] => {
            format!("*2\r\n{}*1\r\n{}", bulk("0"), bulk("user:1"))
        }
        ["TTL", _] => ":-1\r\n".into(),
        ["TYPE", "USER:1"] => "+string\r\n".into(),
        ["TYPE", _] => "+none\r\n".into(),
        ["PTTL", _] => ":-1\r\n".into(),
        ["MEMORY", ..] => {
            "-NOPERM this user has no permissions to run the 'memory' command\r\n".into()
        }
        ["STRLEN", _] => ":5\r\n".into(),
        ["GETRANGE", _, "0", "1023"] | ["GET", "USER:1"] => bulk("hello"),
        ["LRANGE", ..] => format!("*3\r\n{}{}{}", bulk("a"), bulk("b"), bulk("c")),
        ["CLIENT", "LIST"] => bulk(
            "id=3 addr=127.0.0.1:5000 laddr=127.0.0.1:6379 fd=8 name= age=10 idle=0 flags=N db=0 cmd=client|list user=default\n",
        ),
        ["CLIENT", "KILL", "ID", "3"] => ":1\r\n".into(),
        ["CLIENT", "KILL", "ID", _] => ":0\r\n".into(),
        _ => format!("-ERR unexpected command {}\r\n", up.join(" ")),
    }
}

async fn read_command<R: AsyncBufReadExt + Unpin>(r: &mut R) -> Option<Vec<String>> {
    let mut line = String::new();
    if r.read_line(&mut line).await.ok()? == 0 {
        return None;
    }
    let n: usize = line.trim().strip_prefix('*')?.parse().ok()?;
    let mut args = Vec::with_capacity(n);
    for _ in 0..n {
        line.clear();
        r.read_line(&mut line).await.ok()?;
        let len: usize = line.trim().strip_prefix('$')?.parse().ok()?;
        let mut buf = vec![0u8; len + 2];
        r.read_exact(&mut buf).await.ok()?;
        buf.truncate(len);
        args.push(String::from_utf8(buf).ok()?);
    }
    Some(args)
}

async fn spawn_server() -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let conns = Arc::new(AtomicUsize::new(0));
    let counter = conns.clone();
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let (r, mut w) = sock.into_split();
                let mut r = BufReader::new(r);
                while let Some(args) = read_command(&mut r).await {
                    if w.write_all(reply(&args).as_bytes()).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (port, conns)
}

#[tokio::test]
async fn driver_against_scripted_resp2_server() {
    let (port, conns) = spawn_server().await;
    let port = port.to_string();
    let cfg = testkit::config(
        DRIVER_ID,
        &[
            ("host", "127.0.0.1"),
            ("port", &port),
            ("password", PASSWORD),
        ],
    );
    let sessions_cfg = cfg.clone();
    let (served, ()) = testkit::with_driver(RedisDriver::new(), |mut c| async move {
        match c
            .call(&DbDriverRequest::TestConnection {
                config: cfg.clone(),
            })
            .await
            .unwrap()
        {
            DbDriverResponse::Ok { message, .. } => assert_eq!(message, "PONG (Redis 7.2.4)"),
            other => panic!("{other:?}"),
        }
        match c
            .call(&DbDriverRequest::ScanKeys {
                config: cfg.clone(),
                pattern: "user:*".into(),
                cursor: 0,
                count: 1,
            })
            .await
            .unwrap()
        {
            DbDriverResponse::KeysPage { next_cursor, keys } => {
                assert_eq!(next_cursor, 0);
                assert_eq!(keys, ["user:1", "user:2"]);
            }
            other => panic!("{other:?}"),
        }
        match c
            .call(&DbDriverRequest::GetKeyDetail {
                config: cfg.clone(),
                key: "user:1".into(),
            })
            .await
            .unwrap()
        {
            DbDriverResponse::KeyDetail(d) => {
                assert_eq!(d.key_type, "string");
                assert_eq!(d.ttl_secs, -1);
                assert_eq!(d.memory_bytes, None, "MEMORY USAGE denied → None");
                assert_eq!(d.value_preview, "hello");
            }
            other => panic!("{other:?}"),
        }
        match c
            .call(&DbDriverRequest::GetKeyDetail {
                config: cfg.clone(),
                key: "user:9".into(),
            })
            .await
            .unwrap()
        {
            DbDriverResponse::Error { code, .. } => assert_eq!(code, codes::NOT_FOUND),
            other => panic!("{other:?}"),
        }
        let exec = |sql: &str, limit: usize, offset: usize| DbDriverRequest::ExecuteQuery {
            config: cfg.clone(),
            sql: sql.into(),
            limit,
            offset,
            read_only: true,
        };
        match c.call(&exec("GET user:1", 0, 0)).await.unwrap() {
            DbDriverResponse::QueryResult(p) => {
                assert_eq!(p.rows, vec![vec![DbValue::Text("hello".into())]]);
                assert_eq!(p.executed_sql, "GET user:1");
            }
            other => panic!("{other:?}"),
        }
        match c.call(&exec("LRANGE l 0 -1", 2, 0)).await.unwrap() {
            DbDriverResponse::QueryResult(p) => {
                assert_eq!(p.rows.len(), 2);
                assert!(p.has_more);
            }
            other => panic!("{other:?}"),
        }
        match c.call(&exec("CLIENT LIST", 0, 0)).await.unwrap() {
            DbDriverResponse::QueryResult(p) => {
                assert_eq!(p.columns[0].name, "id");
                assert_eq!(p.rows[0][0], DbValue::Int64(3));
            }
            other => panic!("{other:?}"),
        }
        match c.call(&exec("CONFIG GET *", 0, 0)).await.unwrap() {
            DbDriverResponse::QueryResult(p) => {
                let text = format!("{:?}", p.rows);
                assert!(
                    !text.contains(PASSWORD) && !text.contains("primary-pw"),
                    "{text}"
                );
                assert_eq!(
                    p.rows,
                    vec![
                        vec![
                            DbValue::Text("requirepass".into()),
                            DbValue::Text("***".into())
                        ],
                        vec![
                            DbValue::Text("masterauth".into()),
                            DbValue::Text("***".into())
                        ],
                        vec![DbValue::Text("maxmemory".into()), DbValue::Text("0".into())],
                    ]
                );
            }
            other => panic!("{other:?}"),
        }
        let mut prod = cfg.clone();
        prod.env = "prod".into();
        for line in ["EVAL \"return 1\" 0", "FCALL f 0", "NOSUCHCMD x"] {
            let req = DbDriverRequest::ExecuteQuery {
                config: prod.clone(),
                sql: line.into(),
                limit: 0,
                offset: 0,
                read_only: false,
            };
            match c.call(&req).await.unwrap() {
                DbDriverResponse::Error { code, .. } => {
                    assert_eq!(code, codes::BLOCKED_BY_POLICY, "{line}")
                }
                other => panic!("{line}: {other:?}"),
            }
        }
        match c.call(&exec("ATELIER.BIGKEYS", 0, 0)).await.unwrap() {
            DbDriverResponse::Error { code, message } => {
                assert_eq!(code, codes::QUERY_FAILED);
                assert!(message.contains("MEMORY USAGE"), "{message}");
            }
            other => panic!("{other:?}"),
        }
        match c
            .call(&DbDriverRequest::ListSchemas {
                config: cfg.clone(),
            })
            .await
            .unwrap()
        {
            DbDriverResponse::Schemas { databases, tables } => {
                assert_eq!(databases, ["db0", "db1", "db2", "db3"]);
                assert_eq!(tables[0].row_estimate, Some(3));
            }
            other => panic!("{other:?}"),
        }
        let kill = |id: &str| DbDriverRequest::KillSession {
            config: cfg.clone(),
            session_id: id.into(),
        };
        assert!(matches!(
            c.call(&kill("3")).await.unwrap(),
            DbDriverResponse::Ok { .. }
        ));
        match c.call(&kill("99")).await.unwrap() {
            DbDriverResponse::Error { code, .. } => assert_eq!(code, codes::NOT_FOUND),
            other => panic!("{other:?}"),
        }

        // Wrong password: new cache key → new connection → auth_failed without echoing it.
        let mut bad = cfg.clone();
        bad.params.insert("password".into(), "wrong-pw".into());
        match c
            .call(&DbDriverRequest::TestConnection { config: bad })
            .await
            .unwrap()
        {
            DbDriverResponse::Error { code, message } => {
                assert_eq!(code, codes::AUTH_FAILED);
                assert!(!message.contains("wrong-pw"));
            }
            other => panic!("{other:?}"),
        }
    })
    .await;
    served.unwrap();
    // RESP3 attempt + RESP2 connection for the good password, then the same pair for the bad one.
    assert_eq!(conns.load(Ordering::SeqCst), 4);

    let (served, ()) = testkit::with_driver(RedisDriver::new(), |mut c| async move {
        match c
            .call(&DbDriverRequest::InspectSessions {
                config: sessions_cfg,
            })
            .await
            .unwrap()
        {
            DbDriverResponse::Sessions { sessions: s } => {
                assert_eq!(s.len(), 1);
                assert_eq!((s[0].id.as_str(), s[0].user.as_str()), ("3", "default"));
                assert_eq!(s[0].duration_ms, 10_000);
            }
            other => panic!("{other:?}"),
        }
    })
    .await;
    served.unwrap();
}
