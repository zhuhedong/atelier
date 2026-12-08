//! RFC-07 Multi-User Zero-Knowledge Sync, Retention & Safe Share Service (`atelier-sync-server`).

pub mod blob_store;
pub mod config;
pub mod error;
pub mod events;
pub mod jwt;
pub mod retention;
pub mod routes;
pub mod store;

use crate::blob_store::BlobStore;
use crate::config::ServerConfig;
use crate::error::AppResult;
use crate::events::{EventBus, RateLimiter, ServerMetrics};
use crate::routes::{AppState, build_router};
use crate::store::Store;
use axum::Router;
use std::sync::Arc;
use tokio::net::TcpListener;

pub fn server_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Initializes storage, blob store, event bus, rate limiter & metrics into a ready `AppState`.
pub async fn init_app_state(config: ServerConfig) -> AppResult<AppState> {
    let store = Store::connect(&config.database).await?;
    let blobs = BlobStore::from_config(
        &config.object_store,
        config.public_base_url.clone(),
        config.jwt_secret.clone(),
    )?;
    let events = EventBus::new(config.redis_url.as_deref());
    Ok(AppState {
        config: Arc::new(config),
        store,
        blobs,
        events,
        rate_limiter: Arc::new(RateLimiter::default()),
        metrics: Arc::new(ServerMetrics::default()),
    })
}

/// Builds the Axum router from an initialized `AppState`.
pub fn router(state: AppState) -> Router {
    build_router(state)
}

/// Spawns an ephemeral HTTP server on `127.0.0.1:0` (useful for automated tests and embedded demos).
/// Returns `(base_url, state, server_handle)`.
pub async fn spawn_ephemeral(
    mut config: ServerConfig,
) -> AppResult<(String, AppState, tokio::task::JoinHandle<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(error::AppError::internal)?;
    let addr = listener.local_addr().map_err(error::AppError::internal)?;
    let base_url = format!("http://{addr}");
    config.public_base_url = base_url.clone();
    let state = init_app_state(config).await?;
    let app = router(state.clone());
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok((base_url, state, handle))
}
