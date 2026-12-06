//! Cross-engine data transfer: read source pages (read-only), optionally create the target
//! table (converted DDL, without FKs), and write dialect-literal multi-row INSERT batches
//! bounded by statement size.

use super::ddl::{create_table_sql, pk_columns, validate_table_ddl};
use super::types::convert_schema;
use crate::dialect::Dialect;
use crate::driver_hub::{DriverHub, Page, RequestOptions};
use crate::error::DbError;
use atelier_db_proto::{ColumnDef, ConnectionConfig, DbValue, TableSchema};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferMode {
    Append,
    TruncateFirst,
}

#[derive(Clone, Debug)]
pub struct TransferJob {
    pub source: ConnectionConfig,
    pub source_table: String,
    /// Custom read query (instead of `SELECT * FROM source_table`).
    pub source_sql: Option<String>,
    pub target: ConnectionConfig,
    pub target_table: String,
    pub create_target: bool,
    pub mode: TransferMode,
    /// Stable paging order; defaults to the source primary key.
    pub order_by: Vec<String>,
    pub batch_rows: usize,
    pub max_statement_bytes: usize,
}

impl TransferJob {
    pub fn new(
        source: ConnectionConfig,
        source_table: &str,
        target: ConnectionConfig,
        target_table: &str,
    ) -> Self {
        Self {
            source,
            source_table: source_table.into(),
            source_sql: None,
            target,
            target_table: target_table.into(),
            create_target: false,
            mode: TransferMode::Append,
            order_by: Vec::new(),
            batch_rows: 500,
            max_statement_bytes: 1 << 20,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferProgress {
    pub rows_read: u64,
    pub rows_written: u64,
    pub batches: u64,
    pub elapsed_ms: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferReport {
    pub progress: TransferProgress,
    pub created_table: bool,
    pub warnings: Vec<String>,
}

/// `INSERT INTO t (cols) VALUES\n(..),\n(..)` statements, each at most `max_bytes` (a single
/// oversized row still gets its own statement).
pub fn render_insert_batches(
    d: Dialect,
    table: &str,
    cols: &[String],
    rows: &[Vec<DbValue>],
    max_bytes: usize,
) -> Vec<String> {
    if rows.is_empty() {
        return Vec::new();
    }
    let head = format!(
        "INSERT INTO {} ({}) VALUES\n",
        d.quote_table_ref(table),
        cols.iter()
            .map(|c| d.quote_ident(c))
            .collect::<Vec<_>>()
            .join(", ")
    );
    let mut out = Vec::new();
    let mut cur = head.clone();
    let mut n = 0usize;
    for r in rows {
        let tuple = format!(
            "({})",
            r.iter()
                .map(|v| d.literal(v))
                .collect::<Vec<_>>()
                .join(", ")
        );
        let extra = if n == 0 { tuple.len() } else { tuple.len() + 2 };
        if n > 0 && cur.len() + extra > max_bytes {
            out.push(std::mem::replace(&mut cur, head.clone()));
            n = 0;
        }
        if n > 0 {
            cur.push_str(",\n");
        }
        cur.push_str(&tuple);
        n += 1;
    }
    out.push(cur);
    out
}

fn dialect_of(c: &ConnectionConfig) -> Result<Dialect, DbError> {
    Dialect::from_driver_id(&c.driver_id)
        .ok_or_else(|| DbError::Invalid(format!("`{}` is not a SQL driver", c.driver_id)))
}

fn schema_from_columns(name: &str, cols: &[atelier_db_proto::QueryColumn]) -> TableSchema {
    TableSchema {
        database: String::new(),
        name: name.into(),
        engine: None,
        row_estimate: None,
        comment: None,
        columns: cols
            .iter()
            .map(|c| ColumnDef {
                name: c.name.clone(),
                data_type: c.type_name.clone(),
                nullable: true,
                primary_key: false,
                default_expr: None,
                comment: c.comment.clone(),
            })
            .collect(),
        indexes: vec![],
        foreign_keys: vec![],
    }
}

async fn write(hub: &DriverHub, c: &ConnectionConfig, sql: &str) -> Result<u64, DbError> {
    let page = hub
        .execute(
            c,
            sql,
            Page {
                limit: 1,
                offset: 0,
            },
            false,
            RequestOptions::default(),
        )
        .await?;
    Ok(page.affected_rows)
}

fn param<'a>(c: &'a ConnectionConfig, key: &str) -> Option<&'a str> {
    c.params
        .get(key)
        .map(|v| v.trim())
        .filter(|v| !v.is_empty())
}

fn norm_host(h: &str) -> String {
    let h = h
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_lowercase();
    match h.as_str() {
        "localhost" | "127.0.0.1" | "::1" | "0:0:0:0:0:0:0:1" => "localhost".into(),
        _ => h,
    }
}

/// Local file IDs also catch hard links. On platforms without a stable file ID
/// in std, a canonical path can establish equality, but cannot prove inequality.
fn sqlite_identity(path: &str) -> Option<String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let m = std::fs::metadata(path).ok()?;
        Some(format!("file:{}:{}", m.dev(), m.ino()))
    }
    #[cfg(not(unix))]
    {
        Some(std::fs::canonicalize(path).ok()?.to_str()?.to_owned())
    }
}

/// Returns the endpoint, database and default schema (if known).
fn database_identity(c: &ConnectionConfig) -> Option<(String, String, Option<String>)> {
    let db = |key, default| param(c, key).unwrap_or(default).to_owned();
    let endpoint = |default_port| {
        let port = param(c, "port").map_or(Some(default_port), |s| s.parse::<u16>().ok())?;
        Some(format!(
            "{}:{port}",
            norm_host(param(c, "host").unwrap_or("127.0.0.1"))
        ))
    };
    match c.driver_id.as_str() {
        "drv-sqlite" => {
            let path = param(c, "path")?;
            let id = if path == ":memory:" {
                format!("memory:{}", c.id)
            } else {
                sqlite_identity(path)?
            };
            Some((id, String::new(), Some("main".into())))
        }
        // search_path is session-dependent for unqualified PostgreSQL names.
        "drv-postgres" => Some((endpoint(5432)?, db("dbname", "postgres"), None)),
        "drv-mysql" => Some((
            endpoint(3306)?,
            String::new(),
            param(c, "database").map(str::to_lowercase),
        )),
        "drv-clickhouse" => Some((
            db("url", "http://127.0.0.1:8123")
                .trim_end_matches('/')
                .to_lowercase(),
            String::new(),
            Some(db("database", "default").to_lowercase()),
        )),
        _ => None,
    }
}

/// Different hostnames, ports and tunnels may reach the same server. Return
/// unknown unless the configuration proves the relationship.
fn physical_overlap(
    src: &ConnectionConfig,
    src_table: &str,
    dst: &ConnectionConfig,
    dst_table: &str,
) -> Option<(bool, bool)> {
    if src.driver_id != dst.driver_id {
        return Some((false, false));
    }
    let (se, sd, sn) = database_identity(src)?;
    let (de, dd, dn) = database_identity(dst)?;
    if se != de {
        if src.driver_id == "drv-sqlite"
            && (cfg!(unix) || se.starts_with("memory:") || de.starts_with("memory:"))
        {
            return Some((false, false));
        }
        return None;
    }
    if sd != dd {
        return Some((false, false));
    }
    let qualify = |t: &str, default: Option<String>| {
        t.split_once('.').map_or_else(
            || (default, t.to_lowercase()),
            |(ns, name)| (Some(ns.to_lowercase()), name.to_lowercase()),
        )
    };
    let (sn, st) = qualify(src_table, sn);
    let (dn, dt) = qualify(dst_table, dn);
    Some((true, st == dt && (sn.is_none() || dn.is_none() || sn == dn)))
}

/// Runs the transfer. Policy checks (read-only / prod confirmation) are done by
/// `DbWorkbench::transfer`; this function only moves data. `TruncateFirst` is refused before
/// any write when the target is (or, with a custom `source_sql`, may be) the source table:
/// emptying it would lose every page not read yet.
pub async fn run_transfer(
    hub: &DriverHub,
    job: &TransferJob,
    cancel: &AtomicBool,
    mut progress: impl FnMut(&TransferProgress) + Send,
) -> Result<TransferReport, DbError> {
    let started = Instant::now();
    let (sd, td) = (dialect_of(&job.source)?, dialect_of(&job.target)?);
    if job.mode == TransferMode::TruncateFirst {
        let (same_db, same_table) = physical_overlap(
            &job.source,
            &job.source_table,
            &job.target,
            &job.target_table,
        ).ok_or_else(|| DbError::Invalid("cannot establish physical database identity for TruncateFirst; use Append or point to a distinct database".into()))?;
        if same_table && job.source_sql.is_none() {
            return Err(DbError::Invalid(format!(
                "source and target are the same table `{}`; TruncateFirst would delete rows not yet read; use Append or point to a distinct database",
                job.target_table
            )));
        }
        if same_db && job.source_sql.is_some() {
            return Err(DbError::Invalid(
                "TruncateFirst with a custom source query on the target's database is refused: the query may read the target table; use Append or point to a distinct database".into(),
            ));
        }
    }
    let mut report = TransferReport::default();
    let source_schema = match &job.source_sql {
        None => Some(hub.describe_table(&job.source, &job.source_table).await?),
        Some(_) => None,
    };
    let order: Vec<String> = if job.order_by.is_empty() {
        source_schema.as_ref().map(pk_columns).unwrap_or_default()
    } else {
        job.order_by.clone()
    };
    let read_sql = match &job.source_sql {
        Some(sql) => sql.clone(),
        None => {
            let mut s = format!("SELECT * FROM {}", sd.quote_table_ref(&job.source_table));
            if order.is_empty() {
                report
                    .warnings
                    .push("no primary key / order_by: page order may be unstable".into());
            } else {
                s.push_str(" ORDER BY ");
                s.push_str(
                    &order
                        .iter()
                        .map(|c| sd.quote_ident(c))
                        .collect::<Vec<_>>()
                        .join(", "),
                );
            }
            s
        }
    };
    let batch = job.batch_rows.clamp(1, 10_000);
    let mut offset = 0usize;
    let mut first = true;
    loop {
        if cancel.load(Ordering::SeqCst) {
            return Err(DbError::Cancelled);
        }
        let page = hub
            .execute(
                &job.source,
                &read_sql,
                Page {
                    limit: batch,
                    offset,
                },
                true,
                RequestOptions::default(),
            )
            .await?;
        if first {
            first = false;
            if job.create_target {
                let mut schema = match &source_schema {
                    Some(s) => convert_schema(s, sd, td)?,
                    None => convert_schema(
                        &schema_from_columns(&job.target_table, &page.columns),
                        sd,
                        td,
                    )?,
                };
                validate_table_ddl(&schema, td).map_err(DbError::Invalid)?;
                schema.name = job.target_table.clone();
                schema.foreign_keys.clear();
                if !source_schema
                    .as_ref()
                    .is_some_and(|s| s.foreign_keys.is_empty())
                {
                    report
                        .warnings
                        .push("foreign keys are not created on transfer targets".into());
                }
                for stmt in create_table_sql(&schema, td, false) {
                    write(hub, &job.target, &stmt).await?;
                }
                report.created_table = true;
            }
            if job.mode == TransferMode::TruncateFirst {
                let t = td.quote_table_ref(&job.target_table);
                let sql = match td {
                    Dialect::Sqlite => format!("DELETE FROM {t}"),
                    _ => format!("TRUNCATE TABLE {t}"),
                };
                write(hub, &job.target, &sql).await?;
            }
        }
        let n = page.rows.len();
        report.progress.rows_read += n as u64;
        if n > 0 {
            let cols: Vec<String> = page.columns.iter().map(|c| c.name.clone()).collect();
            for stmt in render_insert_batches(
                td,
                &job.target_table,
                &cols,
                &page.rows,
                job.max_statement_bytes,
            ) {
                if cancel.load(Ordering::SeqCst) {
                    return Err(DbError::Cancelled);
                }
                write(hub, &job.target, &stmt).await?;
                report.progress.batches += 1;
            }
            report.progress.rows_written += n as u64;
        }
        report.progress.elapsed_ms = started.elapsed().as_millis() as u64;
        progress(&report.progress);
        if !page.has_more || n == 0 {
            break;
        }
        offset += n;
    }
    Ok(report)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::connections::tests::config;
    use crate::driver_hub::tests::{caps, test_cfg};
    use crate::driver_hub::{DriverHub, InMemorySpawner};
    use crate::secrets::NoSecrets;
    use atelier_db_proto::{
        DbDriverRequest, DbDriverResponse, QueryColumn, QueryResultPage, read_driver_msg,
        write_driver_msg,
    };
    use std::sync::{Arc, Mutex};

    #[test]
    fn insert_batches_respect_byte_budget() {
        let cols = vec!["id".to_string(), "v".to_string()];
        let rows: Vec<Vec<DbValue>> = (0..10)
            .map(|i| vec![DbValue::Int64(i), DbValue::Text("x".repeat(20))])
            .collect();
        let all = render_insert_batches(Dialect::MySql, "t", &cols, &rows, 1 << 20);
        assert_eq!(all.len(), 1);
        assert!(
            all[0].starts_with(
                "INSERT INTO `t` (`id`, `v`) VALUES\n(0, 'xxxxxxxxxxxxxxxxxxxx'),\n(1, "
            )
        );
        let small = render_insert_batches(Dialect::MySql, "t", &cols, &rows, 120);
        assert!(small.len() > 1);
        assert!(small.iter().all(|s| s.len() <= 120), "{small:#?}");
        let total: usize = small.iter().map(|s| s.matches("'xxxx").count()).sum();
        assert_eq!(total, 10);
        let tiny = render_insert_batches(Dialect::MySql, "t", &cols, &rows[..2], 10);
        assert_eq!(tiny.len(), 2, "oversized rows still get one statement each");
        assert!(render_insert_batches(Dialect::MySql, "t", &cols, &[], 10).is_empty());
    }

    pub(crate) type Writes = Arc<Mutex<Vec<String>>>;

    /// Source `drv-sqlite` serves `rows` rows of (id, bytes, decimal, json, null); every
    /// statement sent to `drv-postgres` is recorded.
    pub(crate) fn transfer_hub(total: i64) -> (DriverHub, Writes) {
        let writes: Writes = Arc::default();
        let w2 = writes.clone();
        let spawner = Arc::new(InMemorySpawner::new(move |id, stream| {
            let caps = caps(id);
            let writes = w2.clone();
            let id = id.to_string();
            tokio::spawn(async move {
                let (mut r, mut w) = tokio::io::split(stream);
                while let Ok(Some(req)) = read_driver_msg::<_, DbDriverRequest>(&mut r).await {
                    let resp = match req {
                        DbDriverRequest::Capabilities => {
                            DbDriverResponse::Capabilities(caps.clone())
                        }
                        DbDriverRequest::DescribeTable { table, .. } => {
                            DbDriverResponse::TableDetail(TableSchema {
                                database: "main".into(),
                                name: table,
                                engine: Some("table".into()),
                                row_estimate: None,
                                comment: None,
                                columns: vec![
                                    ColumnDef {
                                        name: "id".into(),
                                        data_type: "INTEGER".into(),
                                        nullable: false,
                                        primary_key: true,
                                        default_expr: None,
                                        comment: None,
                                    },
                                    ColumnDef {
                                        name: "blob".into(),
                                        data_type: "BLOB".into(),
                                        nullable: true,
                                        primary_key: false,
                                        default_expr: None,
                                        comment: None,
                                    },
                                    ColumnDef {
                                        name: "price".into(),
                                        data_type: "NUMERIC(10,2)".into(),
                                        nullable: true,
                                        primary_key: false,
                                        default_expr: None,
                                        comment: None,
                                    },
                                ],
                                indexes: vec![],
                                foreign_keys: vec![],
                            })
                        }
                        DbDriverRequest::ExecuteQuery {
                            sql,
                            limit,
                            offset,
                            read_only,
                            ..
                        } if id == "drv-sqlite" => {
                            assert!(read_only);
                            let rows: Vec<Vec<DbValue>> = (0..total)
                                .skip(offset)
                                .take(limit)
                                .map(|i| {
                                    vec![
                                        DbValue::Int64(i),
                                        DbValue::Bytes(vec![i as u8, 0xff]),
                                        DbValue::Decimal(format!("{i}.50")),
                                    ]
                                })
                                .collect();
                            DbDriverResponse::QueryResult(QueryResultPage {
                                columns: ["id", "blob", "price"]
                                    .iter()
                                    .map(|n| QueryColumn {
                                        name: (*n).into(),
                                        type_name: String::new(),
                                        comment: None,
                                    })
                                    .collect(),
                                has_more: ((offset + rows.len()) as i64) < total,
                                rows,
                                affected_rows: 0,
                                elapsed_ms: 0,
                                executed_sql: sql,
                            })
                        }
                        DbDriverRequest::ExecuteQuery { sql, read_only, .. } => {
                            assert!(!read_only);
                            writes.lock().unwrap().push(sql.clone());
                            DbDriverResponse::QueryResult(QueryResultPage {
                                columns: vec![],
                                rows: vec![],
                                affected_rows: 1,
                                elapsed_ms: 0,
                                has_more: false,
                                executed_sql: sql,
                            })
                        }
                        _ => DbDriverResponse::Error {
                            code: "unsupported".into(),
                            message: String::new(),
                        },
                    };
                    if write_driver_msg(&mut w, &resp).await.is_err() {
                        return;
                    }
                }
            });
        }));
        (
            DriverHub::new(test_cfg(), Arc::new(NoSecrets)).with_spawner(spawner),
            writes,
        )
    }

    #[tokio::test]
    async fn transfer_pages_creates_target_and_splits_by_bytes() {
        let (hub, writes) = transfer_hub(25);
        let mut job = TransferJob::new(
            config("s", "drv-sqlite", "dev"),
            "items",
            config("t", "drv-postgres", "dev"),
            "items_copy",
        );
        job.create_target = true;
        job.mode = TransferMode::TruncateFirst;
        job.batch_rows = 10;
        job.max_statement_bytes = 200;
        let cancel = AtomicBool::new(false);
        let mut ticks = 0;
        let report = run_transfer(&hub, &job, &cancel, |_| ticks += 1)
            .await
            .unwrap();
        assert!(report.created_table);
        assert_eq!(report.progress.rows_read, 25);
        assert_eq!(report.progress.rows_written, 25);
        assert_eq!(ticks, 3);
        let w = writes.lock().unwrap();
        assert!(w[0].starts_with("CREATE TABLE \"items_copy\" (\n  \"id\" bigint NOT NULL,\n  \"blob\" bytea,\n  \"price\" numeric(10,2)"), "{}", w[0]);
        assert_eq!(w[1], "TRUNCATE TABLE \"items_copy\"");
        let inserts: Vec<&String> = w.iter().filter(|s| s.starts_with("INSERT")).collect();
        assert_eq!(inserts.len() as u64, report.progress.batches);
        assert!(inserts.len() > 3);
        assert!(inserts.iter().all(|s| s.len() <= 200));
        assert!(
            inserts[0].contains("(0, decode('00ff', 'hex'), 0.50)"),
            "{}",
            inserts[0]
        );
        let tuples: usize = inserts.iter().map(|s| s.matches("decode(").count()).sum();
        assert_eq!(tuples, 25);
    }

    #[tokio::test]
    async fn transfer_honours_cancel() {
        let (hub, writes) = transfer_hub(5);
        let job = TransferJob::new(
            config("s", "drv-sqlite", "dev"),
            "items",
            config("t", "drv-postgres", "dev"),
            "x",
        );
        let cancel = AtomicBool::new(true);
        assert!(matches!(
            run_transfer(&hub, &job, &cancel, |_| {}).await,
            Err(DbError::Cancelled)
        ));
        assert!(writes.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn truncate_first_refuses_the_source_table() {
        let (hub, writes) = transfer_hub(5);
        let dir = std::env::temp_dir().join(format!("atelier-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("same.sqlite");
        std::fs::write(&file, b"").unwrap();
        let sqlite = |id: &str, path: String| {
            let mut c = config(id, "drv-sqlite", "dev");
            c.params.insert("path".into(), path);
            c
        };
        let a = sqlite("a", file.to_string_lossy().into_owned());
        let b = sqlite(
            "b",
            dir.join(".")
                .join("same.sqlite")
                .to_string_lossy()
                .into_owned(),
        );
        let other = sqlite("o", dir.join("other.sqlite").to_string_lossy().into_owned());
        let run = |src: &ConnectionConfig,
                   st: &str,
                   dst: &ConnectionConfig,
                   dt: &str,
                   sql: Option<&str>| {
            let mut job = TransferJob::new(src.clone(), st, dst.clone(), dt);
            job.mode = TransferMode::TruncateFirst;
            job.source_sql = sql.map(Into::into);
            job
        };
        let cancel = AtomicBool::new(false);
        for job in [
            run(&a, "items", &a, "items", None),
            run(&a, "items", &a, "main.ITEMS", None),
            run(&a, "items", &b, "items", None),
            run(&a, "x", &a, "y", Some("SELECT * FROM y")),
            run(&a, "x", &b, "y", Some("SELECT 1")),
        ] {
            let err = run_transfer(&hub, &job, &cancel, |_| {}).await.unwrap_err();
            assert!(matches!(err, DbError::Invalid(_)), "{err:?}");
        }
        assert!(writes.lock().unwrap().is_empty());
        assert_eq!(physical_overlap(&a, "items", &other, "items"), None);
        assert_eq!(
            physical_overlap(&a, "items", &a, "copy"),
            Some((true, false))
        );

        let pg = |id: &str, host: &str, db: &str| {
            let mut c = config(id, "drv-postgres", "dev");
            c.params.insert("host".into(), host.into());
            c.params.insert("dbname".into(), db.into());
            c
        };
        assert_eq!(
            physical_overlap(
                &pg("p1", "localhost", "shop"),
                "t",
                &pg("p2", "127.0.0.1", "shop"),
                "public.t"
            ),
            Some((true, true))
        );
        assert_eq!(
            physical_overlap(&pg("p1", "db1", "shop"), "t", &pg("p2", "db1", "crm"), "t"),
            Some((false, false))
        );
        let mut defaults = config("original", "drv-postgres", "dev");
        defaults.params.clear();
        let explicit = pg("alias", "127.0.0.1", "postgres");
        assert_eq!(
            physical_overlap(&defaults, "items", &explicit, "items"),
            Some((true, true))
        );
        let unknown = pg("alias", "unresolved-host", "postgres");
        for job in [
            run(&defaults, "items", &explicit, "items", None),
            run(&defaults, "items", &unknown, "items", None),
            run(&a, "items", &other, "items", None),
        ] {
            let err = run_transfer(&hub, &job, &cancel, |_| {}).await.unwrap_err();
            assert!(err.to_string().contains("Append"));
        }
        let pg_job = run(
            &pg("p1", "localhost", "shop"),
            "t",
            &pg("p2", "::1", "shop"),
            "t",
            None,
        );
        assert!(run_transfer(&hub, &pg_job, &cancel, |_| {}).await.is_err());
        let mut append = run(&a, "items", &a, "items", None);
        append.mode = TransferMode::Append;
        assert_eq!(
            physical_overlap(&append.source, "items", &append.target, "items"),
            Some((true, true))
        );
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn create_target_refuses_unconvertible_columns_before_writing() {
        let (hub, writes) = transfer_hub(3);
        let mut job = TransferJob::new(
            config("s", "drv-sqlite", "dev"),
            "items",
            config("t", "drv-postgres", "dev"),
            "copy",
        );
        job.create_target = true;
        job.source_sql = Some("SELECT * FROM items".into());
        let err = run_transfer(&hub, &job, &AtomicBool::new(false), |_| {})
            .await
            .unwrap_err();
        assert!(err.to_string().contains("no Postgres equivalent"), "{err}");
        assert!(writes.lock().unwrap().is_empty());
    }
}
