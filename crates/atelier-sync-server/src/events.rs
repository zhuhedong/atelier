//! Real-time event bus (in-memory broadcast + optional Redis Pub/Sub),
//! brute-force rate limiter (5 failures => 15 min lock; 30 total share failures => auto-suspend),
//! and Prometheus metrics counters.

use atelier_sync_proto::WsServerEvent;
use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::broadcast;
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct BusMessage {
    pub scope_id: Option<Uuid>,
    pub target_user_id: Option<Uuid>,
    pub event: WsServerEvent,
}

#[derive(Clone)]
pub struct EventBus {
    tx: broadcast::Sender<BusMessage>,
    redis_client: Option<redis::Client>,
}

impl EventBus {
    pub fn new(redis_url: Option<&str>) -> Self {
        let (tx, _) = broadcast::channel(1024);
        let redis_client = redis_url.and_then(|u| redis::Client::open(u).ok());
        let bus = Self { tx, redis_client };
        if let Some(client) = bus.redis_client.clone() {
            let tx_clone = bus.tx.clone();
            tokio::spawn(async move {
                run_redis_subscriber(client, tx_clone).await;
            });
        }
        bus
    }

    pub fn subscribe(&self) -> broadcast::Receiver<BusMessage> {
        self.tx.subscribe()
    }

    pub fn publish(&self, msg: BusMessage) {
        let _ = self.tx.send(msg.clone());
        if let Some(client) = self.redis_client.clone() {
            tokio::spawn(async move {
                if let Ok(mut conn) = client.get_multiplexed_async_connection().await
                    && let Ok(payload) = serde_json::to_string(&msg.event)
                {
                    let channel = match msg.scope_id {
                        Some(sid) => format!("atelier:scope:{sid}"),
                        None => "atelier:global".into(),
                    };
                    let _: redis::RedisResult<i64> =
                        redis::cmd("PUBLISH").arg(channel).arg(payload).query_async(&mut conn).await;
                }
            });
        }
    }
}

async fn run_redis_subscriber(client: redis::Client, tx: broadcast::Sender<BusMessage>) {
    use futures_util::StreamExt;
    loop {
        if let Ok(mut pubsub) = client.get_async_pubsub().await
            && pubsub.psubscribe("atelier:*").await.is_ok()
        {
            let mut stream = pubsub.on_message();
            while let Some(msg) = stream.next().await {
                if let Ok(payload) = msg.get_payload::<String>()
                    && let Ok(event) = serde_json::from_str::<WsServerEvent>(&payload)
                {
                    let scope_id = match &event {
                        WsServerEvent::ScopeUpdated { scope_id, .. }
                        | WsServerEvent::KeyRotated { scope_id, .. } => Some(*scope_id),
                        _ => None,
                    };
                    let _ = tx.send(BusMessage {
                        scope_id,
                        target_user_id: None,
                        event,
                    });
                }
            }
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
}

#[derive(Debug, Clone)]
struct FailureWindow {
    failures: u32,
    locked_until: Option<Instant>,
    last_attempt: Instant,
}

#[derive(Default)]
struct RateState {
    per_key: HashMap<String, FailureWindow>,
    share_total_failures: HashMap<String, u32>,
}

/// Anti-brute-force limiter enforcing RFC-07 §5.4:
/// - 5 consecutive failed attempts per `(share_id, ip)` => 15-minute lock
/// - 30 global failed attempts on a `share_id` => auto-suspend share
pub struct RateLimiter {
    state: Mutex<RateState>,
    lock_duration: Duration,
    max_per_ip_failures: u32,
    max_share_total_failures: u32,
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::new(Duration::from_secs(15 * 60), 5, 30)
    }
}

impl RateLimiter {
    pub fn new(
        lock_duration: Duration,
        max_per_ip_failures: u32,
        max_share_total_failures: u32,
    ) -> Self {
        Self {
            state: Mutex::new(RateState::default()),
            lock_duration,
            max_per_ip_failures,
            max_share_total_failures,
        }
    }

    /// Returns `Err(retry_after_secs)` if the key is currently locked out.
    pub fn check_locked(&self, key: &str) -> Result<(), u64> {
        let mut st = self.state.lock().expect("rate limiter lock");
        let now = Instant::now();
        if let Some(entry) = st.per_key.get_mut(key)
            && let Some(until) = entry.locked_until
        {
            if until > now {
                return Err(until.duration_since(now).as_secs().max(1));
            }
            entry.locked_until = None;
            entry.failures = 0;
        }
        Ok(())
    }

    /// Records a failed share access-code attempt. Returns `(newly_locked, should_suspend_share)`.
    pub fn record_share_failure(&self, share_id: &str, client_ip: &str) -> (bool, bool) {
        let mut st = self.state.lock().expect("rate limiter lock");
        let now = Instant::now();
        let key = format!("share:{share_id}:{client_ip}");
        let entry = st.per_key.entry(key).or_insert(FailureWindow {
            failures: 0,
            locked_until: None,
            last_attempt: now,
        });
        if now.duration_since(entry.last_attempt) > self.lock_duration {
            entry.failures = 0;
        }
        entry.last_attempt = now;
        entry.failures += 1;
        let locked = if entry.failures >= self.max_per_ip_failures {
            entry.locked_until = Some(now + self.lock_duration);
            true
        } else {
            false
        };

        let total = st
            .share_total_failures
            .entry(share_id.to_owned())
            .or_insert(0);
        *total += 1;
        let suspend = *total >= self.max_share_total_failures;
        (locked, suspend)
    }

    pub fn clear_key(&self, key: &str) {
        let mut st = self.state.lock().expect("rate limiter lock");
        st.per_key.remove(key);
    }

    pub fn record_auth_failure(&self, key: &str) -> bool {
        let mut st = self.state.lock().expect("rate limiter lock");
        let now = Instant::now();
        let entry = st.per_key.entry(key.to_owned()).or_insert(FailureWindow {
            failures: 0,
            locked_until: None,
            last_attempt: now,
        });
        if now.duration_since(entry.last_attempt) > self.lock_duration {
            entry.failures = 0;
        }
        entry.last_attempt = now;
        entry.failures += 1;
        if entry.failures >= self.max_per_ip_failures * 2 {
            entry.locked_until = Some(now + self.lock_duration);
            true
        } else {
            false
        }
    }
}

#[derive(Default)]
pub struct ServerMetrics {
    pub push_requests: AtomicU64,
    pub push_accepted_items: AtomicU64,
    pub push_conflicts: AtomicU64,
    pub bulk_delete_blocks: AtomicU64,
    pub share_fetches: AtomicU64,
    pub share_rate_limits: AtomicU64,
    pub gc_revisions_pruned: AtomicU64,
    pub gc_blobs_deleted: AtomicU64,
}

impl ServerMetrics {
    pub fn render_prometheus(&self) -> String {
        format!(
            concat!(
                "# TYPE atelier_sync_push_requests_total counter\n",
                "atelier_sync_push_requests_total {}\n",
                "# TYPE atelier_sync_push_accepted_items_total counter\n",
                "atelier_sync_push_accepted_items_total {}\n",
                "# TYPE atelier_sync_push_conflicts_total counter\n",
                "atelier_sync_push_conflicts_total {}\n",
                "# TYPE atelier_sync_bulk_delete_blocks_total counter\n",
                "atelier_sync_bulk_delete_blocks_total {}\n",
                "# TYPE atelier_sync_share_fetches_total counter\n",
                "atelier_sync_share_fetches_total {}\n",
                "# TYPE atelier_sync_share_rate_limits_total counter\n",
                "atelier_sync_share_rate_limits_total {}\n",
                "# TYPE atelier_sync_gc_revisions_pruned_total counter\n",
                "atelier_sync_gc_revisions_pruned_total {}\n",
                "# TYPE atelier_sync_gc_blobs_deleted_total counter\n",
                "atelier_sync_gc_blobs_deleted_total {}\n",
            ),
            self.push_requests.load(Ordering::Relaxed),
            self.push_accepted_items.load(Ordering::Relaxed),
            self.push_conflicts.load(Ordering::Relaxed),
            self.bulk_delete_blocks.load(Ordering::Relaxed),
            self.share_fetches.load(Ordering::Relaxed),
            self.share_rate_limits.load(Ordering::Relaxed),
            self.gc_revisions_pruned.load(Ordering::Relaxed),
            self.gc_blobs_deleted.load(Ordering::Relaxed),
        )
    }
}
