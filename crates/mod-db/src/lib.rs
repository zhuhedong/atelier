//! `mod-db`: Atelier database workbench module (Track A).
//!
//! Engine access goes exclusively through `drv-*` Sidecars speaking `atelier-db-proto` over stdio;
//! this crate never links a database driver. It can run as a Host Sidecar (`run_db_sidecar`) or be
//! linked into `atelier-desktop` as a library (`DbWorkbench`).

pub mod ai_sql;
pub mod connections;
pub mod devkit;
pub mod dialect;
pub mod doc_tools;
pub mod driver_hub;
pub mod error;
pub mod kv_browser;
pub mod safety;
pub mod schema_diff;
pub mod secrets;
pub mod sidecar;
pub mod workbench;

pub use connections::{
    AiSampleMode, ConnectionStore, DbConnectionEntry, QuarantinedConnection, env_level,
};
pub use dialect::Dialect;
pub use driver_hub::{
    DriverHub, DriverHubConfig, DriverInstaller, DriverSpawner, HubError, InMemorySpawner, Page,
    ProcessSpawner, RequestOptions, SchemaSnapshot, SpawnedDriver, TunnelProvider,
};
pub use error::DbError;
pub use secrets::{NoSecrets, SecretSource, VaultSecretSource};
pub use sidecar::{db_manifest, run_db_sidecar, run_db_sidecar_with_hub};
pub use workbench::{DbWorkbench, RunOptions, ScriptRun, StatementOutcome};
