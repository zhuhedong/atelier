//! Standalone binary entrypoint for `atelier-sync-server`.

use atelier_sync_server::config::ServerConfig;
use atelier_sync_server::{init_app_state, retention, router};
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("atelier_sync_server=info,tower_http=info")),
        )
        .init();

    let cfg = ServerConfig::from_env();
    let bind_addr = cfg.bind_addr.clone();
    let sweep_secs = cfg.retention_sweep_interval_secs;
    let state = init_app_state(cfg)
        .await
        .map_err(|e| anyhow::anyhow!("failed to initialize server: {}", e.message))?;

    let _worker = retention::spawn_worker(
        state.store.clone(),
        state.blobs.clone(),
        state.metrics.clone(),
        sweep_secs,
    );

    let app = router(state);
    let listener = TcpListener::bind(&bind_addr).await?;
    tracing::info!(
        version = atelier_sync_server::server_version(),
        bind = %bind_addr,
        "atelier-sync-server listening"
    );
    axum::serve(listener, app).await?;
    Ok(())
}
