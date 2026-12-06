//! Connection parameters, opening rules and the per-process connection cache.
//!
//! - `path` (required): a file path or `:memory:`. Each distinct connection config gets its own
//!   cached connection, so a `:memory:` database lives as long as the driver process (or until
//!   the cache is flushed);
//! - `create_if_missing` (default `false`): without it a missing file is `connection_failed`;
//!   with it (or with `demo_seed`) missing parent directories are created too;
//! - `demo_seed` (default `false`): seeds the demo database (see `demo`) when `main` is empty;
//!   implies `create_if_missing`;
//! - `busy_timeout_ms` (default 5000).
//!
//! Every connection runs `PRAGMA foreign_keys = ON`.

use atelier_db_proto::ConnectionConfig;
use drv_common::{DriverError, DriverResult, Secrets, codes, params};
use rusqlite::{Connection, ErrorCode, OpenFlags};
use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::path::Path;
use std::time::Duration;

pub const MEMORY_PATH: &str = ":memory:";
const DEFAULT_BUSY_TIMEOUT_MS: u64 = 5000;
/// Distinct configs kept open at once; the whole cache is flushed when exceeded.
const MAX_CACHED: usize = 16;

pub struct OpenOptions {
    pub path: String,
    pub create_if_missing: bool,
    pub demo_seed: bool,
    pub busy_timeout_ms: u64,
}

impl OpenOptions {
    pub fn from_config(cfg: &ConnectionConfig) -> DriverResult<Self> {
        let p = &cfg.params;
        Ok(Self {
            path: params::required(p, "path")?.trim().to_string(),
            create_if_missing: params::flag(p, "create_if_missing"),
            demo_seed: params::flag(p, "demo_seed"),
            busy_timeout_ms: params::parse_or(p, "busy_timeout_ms", DEFAULT_BUSY_TIMEOUT_MS)?,
        })
    }
}

fn connection_failed(e: impl std::fmt::Display) -> DriverError {
    DriverError::new(codes::CONNECTION_FAILED, e)
}

pub fn open(o: &OpenOptions) -> DriverResult<Connection> {
    let conn = if o.path == MEMORY_PATH {
        Connection::open_in_memory().map_err(connection_failed)?
    } else {
        let path = Path::new(&o.path);
        let create = o.create_if_missing || o.demo_seed;
        if !path.exists() {
            if !create {
                return Err(connection_failed(
                    "database file does not exist (set create_if_missing=true to create it)",
                ));
            }
            if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                std::fs::create_dir_all(parent).map_err(connection_failed)?;
            }
        }
        let mut flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        if create {
            flags |= OpenFlags::SQLITE_OPEN_CREATE;
        }
        Connection::open_with_flags(path, flags).map_err(connection_failed)?
    };
    conn.busy_timeout(Duration::from_millis(o.busy_timeout_ms))
        .map_err(connection_failed)?;
    conn.execute_batch("PRAGMA foreign_keys = ON")
        .map_err(connection_failed)?;
    // Reads the header: rejects files that are not SQLite databases.
    conn.query_row("SELECT count(*) FROM main.sqlite_schema", [], |r| {
        r.get::<_, i64>(0)
    })
    .map_err(connection_failed)?;
    if o.demo_seed {
        crate::demo::seed_if_empty(&conn).map_err(query_failed)?;
    }
    Ok(conn)
}

/// Connections keyed by `drv_common::params::cache_key`.
#[derive(Default)]
pub struct ConnCache {
    conns: HashMap<u64, Connection>,
}

impl ConnCache {
    pub fn get(&mut self, cfg: &ConnectionConfig) -> DriverResult<&mut Connection> {
        let key = params::cache_key(cfg, &Secrets::default());
        if self.conns.len() >= MAX_CACHED && !self.conns.contains_key(&key) {
            self.conns.clear();
        }
        Ok(match self.conns.entry(key) {
            Entry::Occupied(e) => e.into_mut(),
            Entry::Vacant(v) => v.insert(open(&OpenOptions::from_config(cfg)?)?),
        })
    }

    pub fn clear(&mut self) {
        self.conns.clear();
    }
}

/// Maps an engine error: `SQLITE_READONLY` → `read_only_violation`, everything else → `query_failed`.
pub fn query_failed(e: rusqlite::Error) -> DriverError {
    let code = match e.sqlite_error_code() {
        Some(ErrorCode::ReadOnly) => codes::READ_ONLY_VIOLATION,
        _ => codes::QUERY_FAILED,
    };
    DriverError::new(code, e)
}
