//! Real-server tests (plan §6.2), ignored by default:
//!
//! ```text
//! docker run -p 27017:27017 mongo:7
//! ATELIER_TEST_MONGO_URI=mongodb://127.0.0.1:27017 cargo test -p drv-mongodb -- --ignored
//! # with auth: also ATELIER_TEST_MONGO_USER / ATELIER_TEST_MONGO_PASSWORD
//! ```
//!
//! Connection settings are only turned into params here and never printed. The temporary
//! database is dropped with the test's own client (the driver blocks `dropDatabase`).

use atelier_db_proto::{
    ConnectionConfig, DbDriverRequest, DbDriverResponse, DbValue, QueryResultPage,
};
use drv_common::testkit::{self, DriverClient};
use drv_common::{DbDriver, codes};
use drv_mongodb::{DRIVER_ID, MongoDbDriver};
use mongodb::bson::spec::BinarySubtype;
use mongodb::bson::{Binary, Bson, DateTime, Document, doc, oid::ObjectId};
use mongodb::options::{ClientOptions, Credential, IndexOptions};
use mongodb::{Client, IndexModel};

struct Live {
    cfg: ConnectionConfig,
    db: String,
}

fn live() -> Option<Live> {
    let Ok(uri) = std::env::var("ATELIER_TEST_MONGO_URI") else {
        eprintln!("skipped: ATELIER_TEST_MONGO_URI not set");
        return None;
    };
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let db = format!("atelier_test_{}_{nanos}", std::process::id());
    let mut p = vec![
        ("uri".to_string(), uri),
        ("database".to_string(), db.clone()),
    ];
    if let Ok(u) = std::env::var("ATELIER_TEST_MONGO_USER") {
        p.push(("username".into(), u));
    }
    if let Ok(pw) = std::env::var("ATELIER_TEST_MONGO_PASSWORD") {
        p.push(("password".into(), pw));
    }
    let refs: Vec<(&str, &str)> = p.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    Some(Live {
        cfg: testkit::config(DRIVER_ID, &refs),
        db,
    })
}

async fn admin_client(cfg: &ConnectionConfig) -> Client {
    let mut opts = ClientOptions::parse(cfg.params["uri"].as_str())
        .await
        .unwrap();
    if let Some(u) = cfg.params.get("username") {
        opts.credential = Some(
            Credential::builder()
                .username(u.clone())
                .password(cfg.params.get("password").cloned())
                .source("admin".to_string())
                .build(),
        );
    }
    Client::with_options(opts).unwrap()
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

fn cell<'a>(p: &'a QueryResultPage, row: usize, col: &str) -> &'a DbValue {
    let i = p
        .columns
        .iter()
        .position(|c| c.name == col)
        .unwrap_or_else(|| panic!("no column {col}"));
    &p.rows[row][i]
}

async fn exec(
    c: &mut DriverClient,
    cfg: &ConnectionConfig,
    sql: &str,
    limit: usize,
    offset: usize,
    ro: bool,
) -> DbDriverResponse {
    c.call(&DbDriverRequest::ExecuteQuery {
        config: cfg.clone(),
        sql: sql.into(),
        limit,
        offset,
        read_only: ro,
    })
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "needs ATELIER_TEST_MONGO_URI"]
async fn live_mongodb_roundtrip() {
    let Some(Live { cfg, db }) = live() else {
        return;
    };
    let admin = admin_client(&cfg).await;
    let database = admin.database(&db);
    let oid = ObjectId::new();
    let orders = database.collection::<Document>("orders");
    orders
        .insert_one(doc! {
            "_id": oid,
            "email": "ada@example.com",
            "at": DateTime::from_millis(1_700_000_000_123),
            "price": Bson::Decimal128("123.4500".parse().unwrap()),
            "uid": Binary { subtype: BinarySubtype::Uuid, bytes: vec![0x11; 16] },
            "seq": 0,
        })
        .await
        .unwrap();
    orders
        .insert_many((1..30).map(|i| doc! {"email": format!("u{i}@example.com"), "seq": i}))
        .await
        .unwrap();
    orders
        .create_index(
            IndexModel::builder()
                .keys(doc! {"email": 1})
                .options(IndexOptions::builder().unique(true).build())
                .build(),
        )
        .await
        .unwrap();
    database
        .create_collection("orders_view")
        .view_on("orders".to_string())
        .pipeline(vec![doc! {"$match": {"seq": {"$lt": 5}}}])
        .await
        .unwrap();

    let (served, ()) = testkit::with_driver(MongoDbDriver::new(), |mut c| {
        let cfg = cfg.clone();
        let db = db.clone();
        async move {
            match c.call(&DbDriverRequest::TestConnection { config: cfg.clone() }).await.unwrap() {
                DbDriverResponse::Ok { message, .. } => assert!(message.starts_with("pong")),
                other => panic!("{other:?}"),
            }
            match c.call(&DbDriverRequest::ListSchemas { config: cfg.clone() }).await.unwrap() {
                DbDriverResponse::Schemas { databases, tables } => {
                    assert!(databases.contains(&db));
                    let o = tables.iter().find(|t| t.name == "orders").unwrap();
                    assert_eq!(o.engine.as_deref(), Some("collection"));
                    assert_eq!(o.row_estimate, Some(30));
                    assert!(o.columns.iter().any(|c| c.name == "_id" && c.primary_key));
                    assert!(o.indexes.iter().any(|i| i.columns == ["email"] && i.unique));
                    assert!(o.indexes.iter().all(|i| i.name != "_id_"));
                    let v = tables.iter().find(|t| t.name == "orders_view").unwrap();
                    assert_eq!(v.engine.as_deref(), Some("view"));
                }
                other => panic!("{other:?}"),
            }
            match c
                .call(&DbDriverRequest::DescribeTable { config: cfg.clone(), table: format!("{db}.orders") })
                .await
                .unwrap()
            {
                DbDriverResponse::TableDetail(t) => assert_eq!(t.columns[0].name, "_id"),
                other => panic!("{other:?}"),
            }
            let missing = c
                .call(&DbDriverRequest::DescribeTable { config: cfg.clone(), table: "nope".into() })
                .await
                .unwrap();
            assert_eq!(code(missing), codes::NOT_FOUND);

            // Lossless values + $atelier envelope.
            let found = page(
                c.call(&DbDriverRequest::FindDocuments {
                    config: cfg.clone(),
                    collection: "orders".into(),
                    filter_json: format!(r#"{{"_id": {{"$oid": "{}"}}}}"#, oid.to_hex()),
                    limit: 5,
                })
                .await
                .unwrap(),
            );
            assert_eq!(found.rows.len(), 1);
            assert_eq!(cell(&found, 0, "_id"), &DbValue::BsonObjectId(oid.to_hex()));
            assert_eq!(cell(&found, 0, "price"), &DbValue::Decimal("123.4500".into()));
            assert_eq!(cell(&found, 0, "at"), &DbValue::Timestamp("2023-11-14T22:13:20.123000Z".into()));
            assert_eq!(cell(&found, 0, "uid"), &DbValue::Uuid("11111111-1111-1111-1111-111111111111".into()));
            let sorted = page(
                c.call(&DbDriverRequest::FindDocuments {
                    config: cfg.clone(),
                    collection: format!("{db}.orders"),
                    filter_json: r#"{"seq": {"$gte": 1}, "$atelier": {"sort": {"seq": -1}, "projection": {"seq": 1}, "skip": 2}}"#.into(),
                    limit: 3,
                })
                .await
                .unwrap(),
            );
            assert_eq!(sorted.rows.len(), 3);
            assert!(sorted.has_more);
            assert_eq!(cell(&sorted, 0, "seq"), &DbValue::Int64(27));

            let agg = page(
                c.call(&DbDriverRequest::AggregatePipeline {
                    config: cfg.clone(),
                    collection: "orders".into(),
                    pipeline_json: r#"[{"$match": {"seq": {"$lt": 3}}}, {"$sort": {"seq": 1}}]"#.into(),
                })
                .await
                .unwrap(),
            );
            assert_eq!(agg.rows.len(), 3);
            assert!(agg.executed_sql.contains("$limit"));
            let out = c
                .call(&DbDriverRequest::AggregatePipeline {
                    config: cfg.clone(),
                    collection: "orders".into(),
                    pipeline_json: r#"[{"$out": "copy"}]"#.into(),
                })
                .await
                .unwrap();
            assert_eq!(code(out), codes::BLOCKED_BY_POLICY);

            // Command documents: cursor paging, read-only enforcement, writes when allowed.
            let p = page(exec(&mut c, &cfg, r#"{"find": "orders", "sort": {"seq": 1}}"#, 10, 25, true).await);
            assert_eq!((p.rows.len(), p.has_more), (5, false));
            let p = page(exec(&mut c, &cfg, r#"{"count": "orders"}"#, 0, 0, true).await);
            assert_eq!(cell(&p, 0, "n"), &DbValue::Int64(30));
            let insert = r#"{"insert": "orders", "documents": [{"seq": 100, "email": "new@example.com"}]}"#;
            assert_eq!(code(exec(&mut c, &cfg, insert, 0, 0, true).await), codes::READ_ONLY_VIOLATION);
            page(exec(&mut c, &cfg, insert, 0, 0, false).await);
            assert_eq!(code(exec(&mut c, &cfg, r#"{"dropDatabase": 1}"#, 0, 0, false).await), codes::BLOCKED_BY_POLICY);

            let kill = DbDriverRequest::KillSession { config: cfg.clone(), session_id: "2147483000".into() };
            assert!(matches!(c.call(&kill).await.unwrap(), DbDriverResponse::Ok { .. }));
        }
    })
    .await;
    served.unwrap();

    // Over the wire `Sessions(Vec<_>)` cannot be encoded by the frozen proto (reported);
    // exercise the driver logic through `handle` directly.
    match MongoDbDriver::new()
        .handle(DbDriverRequest::InspectSessions {
            config: cfg.clone(),
        })
        .await
    {
        DbDriverResponse::Sessions(_) => {}
        other => panic!("{other:?}"),
    }

    database.drop().await.unwrap();
}
