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

pub use sidecar::{db_manifest, run_db_sidecar};
