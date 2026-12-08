//! Background Retention & Two-Phase Delayed Physical GC Worker (RFC-07 §6).

use crate::blob_store::BlobStore;
use crate::events::ServerMetrics;
use crate::store::{RetentionSweepReport, Store};
use chrono::{DateTime, Utc};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

/// Executes one full retention sweep (GFS revision pruning, expired trash purge,
/// two-phase delayed blob GC, and expired/revoked share blob cleanup).
pub async fn run_once(
    store: &Store,
    blobs: &BlobStore,
    metrics: &ServerMetrics,
    now: DateTime<Utc>,
) -> crate::error::AppResult<RetentionSweepReport> {
    let report = store.run_retention_sweep(now).await?;
    metrics
        .gc_revisions_pruned
        .fetch_add(report.pruned_revisions, Ordering::Relaxed);

    let mut deleted_blobs = 0u64;
    for key in report
        .blob_keys_to_delete
        .iter()
        .chain(report.expired_share_blob_keys.iter())
    {
        if let Err(err) = blobs.delete_object(key).await {
            tracing::warn!("retention GC failed to delete blob '{key}': {}", err.message);
        } else {
            deleted_blobs += 1;
        }
    }
    metrics
        .gc_blobs_deleted
        .fetch_add(deleted_blobs, Ordering::Relaxed);
    Ok(report)
}

/// Spawns the periodic background retention worker task.
pub fn spawn_worker(
    store: Store,
    blobs: BlobStore,
    metrics: Arc<ServerMetrics>,
    interval_secs: u64,
) -> tokio::task::JoinHandle<()> {
    let interval = Duration::from_secs(interval_secs.max(30));
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.tick().await; // skip immediate startup burst
        loop {
            ticker.tick().await;
            match run_once(&store, &blobs, &metrics, Utc::now()).await {
                Ok(r) => {
                    if r.pruned_revisions > 0
                        || r.purged_trash_items > 0
                        || !r.blob_keys_to_delete.is_empty()
                    {
                        tracing::info!(
                            pruned_revisions = r.pruned_revisions,
                            purged_trash_items = r.purged_trash_items,
                            blobs_deleted = r.blob_keys_to_delete.len(),
                            "retention sweep completed"
                        );
                    }
                }
                Err(e) => {
                    tracing::error!("retention sweep failed: {}", e.message);
                }
            }
        }
    })
}
