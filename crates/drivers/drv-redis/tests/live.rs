//! Real-server tests (plan §6.2), ignored by default:
//!
//! ```text
//! docker run -p 6379:6379 redis:7 --requirepass atelier
//! ATELIER_TEST_REDIS_URL=redis://:atelier@127.0.0.1:6379/15 cargo test -p drv-redis -- --ignored
//! ```
//!
//! The URL is only parsed into connection params here and never printed.

use atelier_db_proto::{ConnectionConfig, DbDriverRequest, DbDriverResponse, QueryResultPage};
use drv_common::codes;
use drv_common::testkit::{self, DriverClient};
use drv_redis::{DRIVER_ID, RedisDriver};

/// `redis://[user][:password]@host[:port][/db]` → params (no percent-decoding).
fn params_from_url(url: &str) -> Vec<(String, String)> {
    let rest = url.strip_prefix("redis://").expect("redis:// URL");
    let (auth, hostpart) = match rest.rsplit_once('@') {
        Some((a, h)) => (Some(a), h),
        None => (None, rest),
    };
    let (hostport, db) = hostpart.split_once('/').unwrap_or((hostpart, "0"));
    let (host, port) = hostport.rsplit_once(':').unwrap_or((hostport, "6379"));
    let mut p = vec![
        ("host".to_string(), host.to_string()),
        ("port".to_string(), port.to_string()),
        (
            "db".to_string(),
            if db.is_empty() { "0" } else { db }.to_string(),
        ),
    ];
    if let Some(a) = auth {
        let (user, pw) = a.split_once(':').unwrap_or((a, ""));
        if !user.is_empty() {
            p.push(("username".into(), user.into()));
        }
        if !pw.is_empty() {
            p.push(("password".into(), pw.into()));
        }
    }
    p
}

fn live_config() -> Option<ConnectionConfig> {
    let Ok(url) = std::env::var("ATELIER_TEST_REDIS_URL") else {
        eprintln!("skipped: ATELIER_TEST_REDIS_URL not set");
        return None;
    };
    let p = params_from_url(&url);
    let refs: Vec<(&str, &str)> = p.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    Some(testkit::config(DRIVER_ID, &refs))
}

fn suffix() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("{}-{nanos}", std::process::id())
}

async fn exec(
    c: &mut DriverClient,
    cfg: &ConnectionConfig,
    line: &str,
    ro: bool,
) -> DbDriverResponse {
    c.call(&DbDriverRequest::ExecuteQuery {
        config: cfg.clone(),
        sql: line.into(),
        limit: 0,
        offset: 0,
        read_only: ro,
    })
    .await
    .unwrap()
}

fn page(r: DbDriverResponse) -> QueryResultPage {
    match r {
        DbDriverResponse::QueryResult(p) => p,
        other => panic!("expected result page, got {other:?}"),
    }
}

fn code(r: DbDriverResponse) -> String {
    match r {
        DbDriverResponse::Error { code, .. } => code,
        other => panic!("expected error, got {other:?}"),
    }
}

#[tokio::test]
#[ignore = "needs ATELIER_TEST_REDIS_URL"]
async fn live_redis_roundtrip() {
    let Some(cfg) = live_config() else { return };
    let prefix = format!("atelier-test:{}", suffix());
    let (served, ()) = testkit::with_driver(RedisDriver::new(), |mut c| {
        let cfg = cfg.clone();
        async move {
            match c
                .call(&DbDriverRequest::TestConnection {
                    config: cfg.clone(),
                })
                .await
                .unwrap()
            {
                DbDriverResponse::Ok { message, .. } => assert!(message.contains("PONG")),
                other => panic!("{other:?}"),
            }
            let p = &prefix;
            for line in [
                format!("SET {p}:str \"hello world\" EX 600"),
                format!("HSET {p}:hash name Ada lang rust"),
                format!("SADD {p}:set a b c"),
                format!("ZADD {p}:zset 1.5 a 2 b"),
                format!("XADD {p}:stream * event login"),
            ] {
                page(exec(&mut c, &cfg, &line, false).await);
            }
            let list_items: Vec<String> = (0..30).map(|i| format!("v{i}")).collect();
            page(
                exec(
                    &mut c,
                    &cfg,
                    &format!("RPUSH {p}:list {}", list_items.join(" ")),
                    false,
                )
                .await,
            );

            // SCAN-only enumeration.
            let mut cursor = 0;
            let mut found = Vec::new();
            loop {
                match c
                    .call(&DbDriverRequest::ScanKeys {
                        config: cfg.clone(),
                        pattern: format!("{p}:*"),
                        cursor,
                        count: 100,
                    })
                    .await
                    .unwrap()
                {
                    DbDriverResponse::KeysPage { next_cursor, keys } => {
                        found.extend(keys);
                        cursor = next_cursor;
                    }
                    other => panic!("{other:?}"),
                }
                if cursor == 0 {
                    break;
                }
            }
            found.sort();
            assert_eq!(found.len(), 6, "{found:?}");

            for (suffix, ty, needle) in [
                ("str", "string", "hello world"),
                ("hash", "hash", "Ada"),
                ("list", "list", "v0"),
                ("set", "set", "\"a\""),
                ("zset", "zset", "1.5"),
                ("stream", "stream", "login"),
            ] {
                match c
                    .call(&DbDriverRequest::GetKeyDetail {
                        config: cfg.clone(),
                        key: format!("{p}:{suffix}"),
                    })
                    .await
                    .unwrap()
                {
                    DbDriverResponse::KeyDetail(d) => {
                        assert_eq!(d.key_type, ty);
                        assert!(
                            d.value_preview.contains(needle),
                            "{suffix}: {}",
                            d.value_preview
                        );
                        if suffix == "str" {
                            assert!(d.ttl_secs > 0 && d.ttl_secs <= 600);
                        } else {
                            assert_eq!(d.ttl_secs, -1);
                        }
                    }
                    other => panic!("{other:?}"),
                }
            }
            let missing = c
                .call(&DbDriverRequest::GetKeyDetail {
                    config: cfg.clone(),
                    key: format!("{p}:nope"),
                })
                .await
                .unwrap();
            assert_eq!(code(missing), codes::NOT_FOUND);

            // Reads, paging, read-only enforcement and hard blocks.
            let get = page(exec(&mut c, &cfg, &format!("GET {p}:str"), true).await);
            assert_eq!(get.rows[0][0].to_display_string(), "hello world");
            let lrange = c
                .call(&DbDriverRequest::ExecuteQuery {
                    config: cfg.clone(),
                    sql: format!("LRANGE {p}:list 0 -1"),
                    limit: 10,
                    offset: 20,
                    read_only: true,
                })
                .await
                .unwrap();
            let lrange = page(lrange);
            assert_eq!((lrange.rows.len(), lrange.has_more), (10, false));
            let hgetall = page(exec(&mut c, &cfg, &format!("HGETALL {p}:hash"), true).await);
            assert!(!hgetall.rows.is_empty());
            assert_eq!(
                code(exec(&mut c, &cfg, &format!("SET {p}:x 1"), true).await),
                codes::READ_ONLY_VIOLATION
            );
            assert_eq!(
                code(exec(&mut c, &cfg, "KEYS *", false).await),
                codes::BLOCKED_BY_POLICY
            );
            assert_eq!(
                code(exec(&mut c, &cfg, "FLUSHDB", false).await),
                codes::BLOCKED_BY_POLICY
            );
            let slow = page(exec(&mut c, &cfg, "SLOWLOG GET 5", true).await);
            assert_eq!(slow.columns.len(), 5);
            let clients = page(exec(&mut c, &cfg, "CLIENT LIST", true).await);
            assert!(clients.columns.iter().any(|col| col.name == "addr"));
            let info = page(exec(&mut c, &cfg, "INFO server", true).await);
            assert!(
                info.rows
                    .iter()
                    .any(|r| r[1].to_display_string() == "redis_version")
            );

            let big =
                page(exec(&mut c, &cfg, &format!("ATELIER.BIGKEYS {p}:* 1000 3"), true).await);
            assert_eq!(big.rows.len(), 3);
            assert_eq!(big.affected_rows, 6);
            assert!(big.executed_sql.contains("complete"));

            match c
                .call(&DbDriverRequest::ListSchemas {
                    config: cfg.clone(),
                })
                .await
                .unwrap()
            {
                DbDriverResponse::Schemas { databases, tables } => {
                    let db = format!("db{}", cfg.params.get("db").unwrap());
                    assert!(databases.contains(&db));
                    assert!(
                        tables
                            .iter()
                            .any(|t| t.name == db && t.row_estimate.unwrap_or(0) >= 6)
                    );
                }
                other => panic!("{other:?}"),
            }

            // Sessions: kill a separate client opened by the test.
            let mut info = redis::ConnectionInfo {
                addr: redis::ConnectionAddr::Tcp(
                    cfg.params["host"].clone(),
                    cfg.params["port"].parse().unwrap(),
                ),
                redis: redis::RedisConnectionInfo::default(),
            };
            info.redis.username = cfg.params.get("username").cloned();
            info.redis.password = cfg.params.get("password").cloned();
            let victim_client = redis::Client::open(info).unwrap();
            let mut victim = victim_client
                .get_multiplexed_async_connection()
                .await
                .unwrap();
            let victim_id: u64 = redis::cmd("CLIENT")
                .arg("ID")
                .query_async(&mut victim)
                .await
                .unwrap();
            // Over the wire `Sessions(Vec<_>)` cannot be encoded by the frozen proto (reported);
            // exercise the driver logic through `handle` directly.
            match drv_common::DbDriver::handle(
                &mut RedisDriver::new(),
                DbDriverRequest::InspectSessions {
                    config: cfg.clone(),
                },
            )
            .await
            {
                DbDriverResponse::Sessions(s) => {
                    assert!(s.iter().any(|s| s.id == victim_id.to_string()))
                }
                other => panic!("{other:?}"),
            }
            let kill = DbDriverRequest::KillSession {
                config: cfg.clone(),
                session_id: victim_id.to_string(),
            };
            assert!(matches!(
                c.call(&kill).await.unwrap(),
                DbDriverResponse::Ok { .. }
            ));
            assert_eq!(code(c.call(&kill).await.unwrap()), codes::NOT_FOUND);

            for s in ["str", "hash", "list", "set", "zset", "stream"] {
                page(exec(&mut c, &cfg, &format!("DEL {p}:{s}"), false).await);
            }
        }
    })
    .await;
    served.unwrap();
}

#[tokio::test]
#[ignore = "needs ATELIER_TEST_REDIS_URL"]
async fn live_redis_wrong_password_is_auth_failed() {
    let Some(mut cfg) = live_config() else { return };
    if !cfg.params.contains_key("password") {
        eprintln!("skipped: server URL has no password");
        return;
    }
    cfg.params
        .insert("password".into(), "definitely-wrong".into());
    let (served, ()) = testkit::with_driver(RedisDriver::new(), |mut c| async move {
        let r = c
            .call(&DbDriverRequest::TestConnection { config: cfg })
            .await
            .unwrap();
        match r {
            DbDriverResponse::Error { code, message } => {
                assert_eq!(code, codes::AUTH_FAILED);
                assert!(!message.contains("definitely-wrong"));
            }
            other => panic!("{other:?}"),
        }
    })
    .await;
    served.unwrap();
}
