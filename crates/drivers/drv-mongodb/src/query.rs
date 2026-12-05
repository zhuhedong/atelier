//! `FindDocuments`, `AggregatePipeline` and `ExecuteQuery` (JSON command documents).
//!
//! Pages are streamed from server cursors: skip `offset` documents, read `limit + 1` to decide
//! `has_more`, and stop early once the 16 MiB page budget is used.

use crate::connect::Outcome;
use crate::policy::{CommandSpec, FindSpec, returns_cursor};
use crate::value::{Table, doc_relaxed, doc_size, docs_table, relaxed_json};
use atelier_db_proto::QueryResultPage;
use drv_common::paging;
use futures_util::{Stream, TryStreamExt};
use mongodb::Client;
use mongodb::bson::{Bson, Document};
use std::time::Duration;

/// Server-side time limit for find / aggregate, well under the hub's 60 s request timeout.
pub const MAX_TIME: Duration = Duration::from_secs(30);
/// `AggregatePipeline` page size (`$limit: 1001` decides `has_more`).
pub const AGGREGATE_PAGE: usize = 1000;

/// Skips `offset` documents, then keeps up to `limit` (byte budget permitting); `true` when
/// more documents remain.
pub async fn collect_page<S>(
    mut docs: S,
    offset: usize,
    limit: usize,
) -> Result<(Vec<Document>, bool), mongodb::error::Error>
where
    S: Stream<Item = Result<Document, mongodb::error::Error>> + Unpin,
{
    let mut skipped = 0;
    while skipped < offset {
        if docs.try_next().await?.is_none() {
            return Ok((Vec::new(), false));
        }
        skipped += 1;
    }
    let mut out = Vec::new();
    let mut bytes = 0usize;
    while let Some(d) = docs.try_next().await? {
        if out.len() == limit {
            return Ok((out, true));
        }
        bytes += doc_size(&d);
        if bytes > paging::PAGE_BYTE_BUDGET && !out.is_empty() {
            return Ok((out, true));
        }
        out.push(d);
    }
    Ok((out, false))
}

pub fn result_page(
    docs: &[Document],
    has_more: bool,
    executed_sql: String,
    elapsed_ms: u64,
) -> QueryResultPage {
    let Table { columns, rows } = docs_table(docs);
    QueryResultPage {
        columns,
        rows,
        affected_rows: 0,
        elapsed_ms,
        has_more,
        executed_sql: drv_common::redact(&executed_sql),
    }
}

/// Shell-style rendering of a find for `executed_sql`.
pub fn render_find(db: &str, coll: &str, spec: &FindSpec, limit: usize) -> String {
    let mut s = format!("{db}.{coll}.find({})", doc_relaxed(&spec.filter));
    if let Some(p) = &spec.projection {
        s.push_str(&format!(".projection({})", doc_relaxed(p)));
    }
    if let Some(o) = &spec.sort {
        s.push_str(&format!(".sort({})", doc_relaxed(o)));
    }
    if let Some(n) = spec.skip {
        s.push_str(&format!(".skip({n})"));
    }
    s.push_str(&format!(".limit({limit})"));
    s
}

pub fn render_aggregate(db: &str, coll: &str, stages: &[Document]) -> String {
    let arr = Bson::Array(stages.iter().cloned().map(Bson::Document).collect());
    format!("{db}.{coll}.aggregate({})", relaxed_json(&arr))
}

pub fn render_command(spec: &CommandSpec) -> String {
    format!("{}.runCommand({})", spec.db, doc_relaxed(&spec.command))
}

pub async fn find(
    client: &Client,
    db: &str,
    coll: &str,
    spec: &FindSpec,
    limit: usize,
) -> Outcome<(Vec<Document>, bool)> {
    let limit = paging::effective_limit(limit);
    let coll = client.database(db).collection::<Document>(coll);
    let mut action = coll
        .find(spec.filter.clone())
        .limit(i64::try_from(limit + 1).unwrap_or(i64::MAX))
        .max_time(MAX_TIME);
    if let Some(s) = &spec.sort {
        action = action.sort(s.clone());
    }
    if let Some(p) = &spec.projection {
        action = action.projection(p.clone());
    }
    if let Some(n) = spec.skip {
        action = action.skip(n);
    }
    let cursor = action.await?;
    Ok(collect_page(cursor, 0, limit).await?)
}

pub async fn aggregate(
    client: &Client,
    db: &str,
    coll: &str,
    stages: Vec<Document>,
) -> Outcome<(Vec<Document>, bool)> {
    let cursor = client
        .database(db)
        .collection::<Document>(coll)
        .aggregate(stages)
        .max_time(MAX_TIME)
        .await?;
    Ok(collect_page(cursor, 0, AGGREGATE_PAGE).await?)
}

/// Cursor commands are streamed (offset/limit applied client-side); other commands return
/// their reply document as a single row.
pub async fn execute(
    client: &Client,
    spec: &CommandSpec,
    limit: usize,
    offset: usize,
) -> Outcome<(Vec<Document>, bool)> {
    let db = client.database(&spec.db);
    if returns_cursor(&spec.command) {
        let cursor = db.run_cursor_command(spec.command.clone()).await?;
        return Ok(collect_page(cursor, offset, paging::effective_limit(limit)).await?);
    }
    let reply = db.run_command(spec.command.clone()).await?;
    Ok(if offset == 0 {
        (vec![reply], false)
    } else {
        (Vec::new(), false)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use mongodb::bson::doc;

    fn stream(n: usize) -> impl Stream<Item = Result<Document, mongodb::error::Error>> + Unpin {
        futures_util::stream::iter((0..n).map(|i| Ok(doc! {"i": i as i64})))
    }

    #[tokio::test]
    async fn paging_over_cursors() {
        let (d, more) = collect_page(stream(1200), 1000, 500).await.unwrap();
        assert_eq!((d.len(), more), (200, false));
        assert_eq!(d[0], doc! {"i": 1000i64});
        let (d, more) = collect_page(stream(1001), 0, 1000).await.unwrap();
        assert_eq!((d.len(), more), (1000, true));
        let (d, more) = collect_page(stream(3), 10, 5).await.unwrap();
        assert_eq!((d.len(), more), (0, false));
        let big =
            futures_util::stream::iter((0..4).map(|_| Ok(doc! {"blob": "x".repeat(3 << 20)})));
        let (d, more) = collect_page(big, 0, 10).await.unwrap();
        assert_eq!((d.len(), more), (1, true));
    }

    #[test]
    fn executed_sql_rendering() {
        let spec = FindSpec {
            filter: doc! {"age": {"$gt": 30}},
            sort: Some(doc! {"age": -1}),
            projection: Some(doc! {"name": 1}),
            skip: Some(10),
        };
        assert_eq!(
            render_find("shop", "users", &spec, 50),
            r#"shop.users.find({"age":{"$gt":30}}).projection({"name":1}).sort({"age":-1}).skip(10).limit(50)"#
        );
        assert_eq!(
            render_aggregate("shop", "users", &[doc! {"$limit": 1001}]),
            r#"shop.users.aggregate([{"$limit":1001}])"#
        );
        let cmd = CommandSpec {
            db: "admin".into(),
            command: doc! {"createUser": "u", "pwd": "hunter2"},
        };
        let page = result_page(&[], false, render_command(&cmd), 0);
        assert!(!page.executed_sql.contains("hunter2"));
    }
}
