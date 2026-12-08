//! Runtime configuration for `atelier-sync-server` (supports single-node SQLite/local
//! self-hosting and multi-node PostgreSQL + S3/R2 + Redis production clusters).

use std::path::PathBuf;

#[derive(Debug, Clone)]
pub enum DatabaseConfig {
    Sqlite { path: PathBuf },
    Postgres { url: String, ca_pem_path: Option<PathBuf> },
}

#[derive(Debug, Clone)]
pub enum ObjectStoreConfig {
    Local { root_dir: PathBuf },
    S3 {
        endpoint: String,
        region: String,
        bucket: String,
        access_key_id: String,
        secret_access_key: String,
        force_path_style: bool,
        object_lock_enabled: bool,
    },
}

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub bind_addr: String,
    pub public_base_url: String,
    pub data_dir: PathBuf,
    pub database: DatabaseConfig,
    pub object_store: ObjectStoreConfig,
    pub redis_url: Option<String>,
    pub jwt_secret: Vec<u8>,
    pub access_token_ttl_secs: u64,
    pub refresh_token_ttl_secs: u64,
    pub presign_ttl_secs: u64,
    pub retention_sweep_interval_secs: u64,
    /// Use fast Argon2id settings for automated tests (never enable in production).
    pub fast_kdf_for_tests: bool,
}

impl ServerConfig {
    pub fn for_local_dir(data_dir: PathBuf, public_base_url: impl Into<String>) -> Self {
        let db_path = data_dir.join("atelier-sync-server.db");
        let blobs_dir = data_dir.join("blobs");
        let mut jwt_secret = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut jwt_secret);
        Self {
            bind_addr: "127.0.0.1:8787".into(),
            public_base_url: public_base_url.into(),
            data_dir,
            database: DatabaseConfig::Sqlite { path: db_path },
            object_store: ObjectStoreConfig::Local { root_dir: blobs_dir },
            redis_url: None,
            jwt_secret: jwt_secret.to_vec(),
            access_token_ttl_secs: 900,
            refresh_token_ttl_secs: 30 * 24 * 3600,
            presign_ttl_secs: 300,
            retention_sweep_interval_secs: 3600,
            fast_kdf_for_tests: false,
        }
    }

    pub fn from_env() -> Self {
        let data_dir = std::env::var("ATELIER_DATA_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("./atelier-sync-data"));
        let bind_addr =
            std::env::var("ATELIER_BIND_ADDR").unwrap_or_else(|_| "0.0.0.0:8787".into());
        let public_base_url = std::env::var("ATELIER_PUBLIC_URL")
            .unwrap_or_else(|_| format!("http://{bind_addr}"));

        let database = match std::env::var("ATELIER_DATABASE_URL").ok() {
            Some(url) if url.starts_with("postgres://") || url.starts_with("postgresql://") => {
                DatabaseConfig::Postgres {
                    url,
                    ca_pem_path: std::env::var("ATELIER_PG_CA_PEM").ok().map(PathBuf::from),
                }
            }
            Some(url) if url.starts_with("sqlite://") => DatabaseConfig::Sqlite {
                path: PathBuf::from(url.trim_start_matches("sqlite://")),
            },
            _ => DatabaseConfig::Sqlite {
                path: data_dir.join("atelier-sync-server.db"),
            },
        };

        let object_store = if let (Ok(endpoint), Ok(bucket), Ok(ak), Ok(sk)) = (
            std::env::var("ATELIER_S3_ENDPOINT"),
            std::env::var("ATELIER_S3_BUCKET"),
            std::env::var("ATELIER_S3_ACCESS_KEY"),
            std::env::var("ATELIER_S3_SECRET_KEY"),
        ) {
            ObjectStoreConfig::S3 {
                endpoint,
                region: std::env::var("ATELIER_S3_REGION").unwrap_or_else(|_| "us-east-1".into()),
                bucket,
                access_key_id: ak,
                secret_access_key: sk,
                force_path_style: std::env::var("ATELIER_S3_PATH_STYLE")
                    .map(|v| v != "0" && !v.eq_ignore_ascii_case("false"))
                    .unwrap_or(true),
                object_lock_enabled: std::env::var("ATELIER_S3_OBJECT_LOCK")
                    .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                    .unwrap_or(false),
            }
        } else {
            ObjectStoreConfig::Local {
                root_dir: data_dir.join("blobs"),
            }
        };

        let jwt_secret = match std::env::var("ATELIER_JWT_SECRET") {
            Ok(s) if s.len() >= 16 => s.into_bytes(),
            _ => {
                // Persist a generated secret in data_dir so restarts preserve issued tokens.
                let secret_path = data_dir.join(".jwt_secret");
                if let Ok(existing) = std::fs::read(&secret_path)
                    && existing.len() >= 32
                {
                    existing
                } else {
                    let _ = std::fs::create_dir_all(&data_dir);
                    let mut buf = [0u8; 32];
                    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut buf);
                    let _ = std::fs::write(&secret_path, buf);
                    buf.to_vec()
                }
            }
        };

        Self {
            bind_addr,
            public_base_url,
            data_dir,
            database,
            object_store,
            redis_url: std::env::var("ATELIER_REDIS_URL")
                .ok()
                .filter(|s| !s.trim().is_empty()),
            jwt_secret,
            access_token_ttl_secs: std::env::var("ATELIER_ACCESS_TTL_SECS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(900),
            refresh_token_ttl_secs: std::env::var("ATELIER_REFRESH_TTL_SECS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(30 * 24 * 3600),
            presign_ttl_secs: 300,
            retention_sweep_interval_secs: std::env::var("ATELIER_RETENTION_INTERVAL_SECS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(3600),
            fast_kdf_for_tests: false,
        }
    }
}
