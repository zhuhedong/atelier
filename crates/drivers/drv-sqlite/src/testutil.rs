//! Shared helpers for the in-process driver tests (`drv_common::testkit` over duplex).

use crate::{DRIVER_ID, SqliteDriver};
use atelier_db_proto::{
    ConnectionConfig, DbDriverRequest, DbDriverResponse, QueryResultPage, StagedRowEdit,
    TableSchema,
};
use drv_common::testkit::{self, DriverClient};
use std::future::Future;
use std::path::PathBuf;

/// `std::env::temp_dir()/atelier-<uuid>/`, removed on drop.
pub struct TempDir(PathBuf);

impl TempDir {
    pub fn new() -> Self {
        let p = std::env::temp_dir().join(format!("atelier-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }

    pub fn file(&self, name: &str) -> String {
        self.0.join(name).to_string_lossy().into_owned()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Runs a fresh `SqliteDriver` under `drv_common::serve` while `f` talks to it.
pub async fn run<F, Fut, T>(f: F) -> T
where
    F: FnOnce(DriverClient) -> Fut,
    Fut: Future<Output = T>,
{
    let (served, out) = testkit::with_driver(SqliteDriver::new(), f).await;
    served.expect("driver loop failed");
    out
}

pub fn cfg(params: &[(&str, &str)]) -> ConnectionConfig {
    testkit::config(DRIVER_ID, params)
}

pub fn test_conn(params: &[(&str, &str)]) -> DbDriverRequest {
    DbDriverRequest::TestConnection {
        config: cfg(params),
    }
}

pub fn exec(config: &ConnectionConfig, sql: &str, read_only: bool) -> DbDriverRequest {
    exec_page(config, sql, 0, 0, read_only)
}

pub fn exec_page(
    config: &ConnectionConfig,
    sql: &str,
    limit: usize,
    offset: usize,
    read_only: bool,
) -> DbDriverRequest {
    DbDriverRequest::ExecuteQuery {
        config: config.clone(),
        sql: sql.into(),
        limit,
        offset,
        read_only,
    }
}

pub fn describe(config: &ConnectionConfig, table: &str) -> DbDriverRequest {
    DbDriverRequest::DescribeTable {
        config: config.clone(),
        table: table.into(),
    }
}

pub fn staged(
    config: &ConnectionConfig,
    edits: Vec<StagedRowEdit>,
    dry_run: bool,
) -> DbDriverRequest {
    DbDriverRequest::ApplyStagedEdits {
        config: config.clone(),
        edits,
        dry_run,
    }
}

pub fn err_code(resp: &DbDriverResponse) -> &str {
    match resp {
        DbDriverResponse::Error { code, .. } => code,
        other => panic!("expected an error, got {other:?}"),
    }
}

pub fn page(resp: DbDriverResponse) -> QueryResultPage {
    match resp {
        DbDriverResponse::QueryResult(p) => p,
        other => panic!("expected a query result, got {other:?}"),
    }
}

pub fn table(resp: DbDriverResponse) -> TableSchema {
    match resp {
        DbDriverResponse::TableDetail(t) => t,
        other => panic!("expected table detail, got {other:?}"),
    }
}

/// Executes `sql` (write mode) and panics on error.
pub async fn sql_ok(c: &mut DriverClient, config: &ConnectionConfig, sql: &str) -> QueryResultPage {
    page(c.call(&exec(config, sql, false)).await.unwrap())
}
