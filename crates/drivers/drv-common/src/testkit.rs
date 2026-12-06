//! Test helpers for driver crates: run a [`DbDriver`] in-process over `tokio::io::duplex`.
//!
//! Works on the default `#[tokio::test]` current-thread runtime and does not require the driver
//! (or its futures) to be `Send`:
//!
//! ```text
//! let (served, ()) = drv_common::testkit::with_driver(SqliteDriver::new(), |mut c| async move {
//!     let resp = c.call(&DbDriverRequest::Capabilities).await.unwrap();
//! }).await;
//! served.unwrap();
//! ```

use crate::DbDriver;
use anyhow::{Result, anyhow};
use atelier_db_proto::{
    ConnectionConfig, DbDriverRequest, DbDriverResponse, read_driver_msg, write_driver_msg,
};
use std::collections::BTreeMap;
use std::future::Future;
use tokio::io::{DuplexStream, ReadHalf, WriteHalf};

const DUPLEX_BUFFER: usize = 256 * 1024;

/// Client end of an in-process driver connection. Dropping it closes the driver's stdin (EOF).
pub struct DriverClient {
    reader: ReadHalf<DuplexStream>,
    writer: WriteHalf<DuplexStream>,
}

impl DriverClient {
    pub async fn send(&mut self, req: &DbDriverRequest) -> Result<()> {
        write_driver_msg(&mut self.writer, req).await
    }

    /// Next response, `None` once the driver loop has exited.
    pub async fn recv(&mut self) -> Result<Option<DbDriverResponse>> {
        read_driver_msg(&mut self.reader).await
    }

    /// One request, exactly one response.
    pub async fn call(&mut self, req: &DbDriverRequest) -> Result<DbDriverResponse> {
        self.send(req).await?;
        self.recv()
            .await?
            .ok_or_else(|| anyhow!("driver loop exited before responding"))
    }
}

/// Runs `driver` under [`crate::serve`] while `f` talks to it; returns the loop result and `f`'s output.
/// The loop ends when `f` drops the client (EOF) or sends `Shutdown`.
pub async fn with_driver<D, F, Fut, T>(driver: D, f: F) -> (Result<()>, T)
where
    D: DbDriver,
    F: FnOnce(DriverClient) -> Fut,
    Fut: Future<Output = T>,
{
    let (client, server) = tokio::io::duplex(DUPLEX_BUFFER);
    let (sr, sw) = tokio::io::split(server);
    let (reader, writer) = tokio::io::split(client);
    tokio::join!(
        crate::serve(sr, sw, driver),
        f(DriverClient { reader, writer })
    )
}

/// A `dev` connection config for tests.
pub fn config(driver_id: &str, params: &[(&str, &str)]) -> ConnectionConfig {
    ConnectionConfig {
        id: format!("test-{driver_id}"),
        name: format!("test {driver_id}"),
        driver_id: driver_id.to_string(),
        env: "dev".into(),
        project_id: None,
        params: params
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect::<BTreeMap<_, _>>(),
        ssh_tunnel_host_id: None,
        read_only: false,
        ai_exclude: false,
    }
}
