//! `mod-demo` — Phase 0 dynamic Sidecar benchmark module.
//!
//! Feeds both `poc-gpui` and `poc-cpui` identically via `atelier-protocol` + `atelier-ipc`:
//! 1. 10,000 realistic mixed Stage-1 catalog search records (Knowledge, Runbooks, 4A SSH, DB, RDP)
//! 2. 50,000 rows × 20 columns simulated DB result set served via `DataGridFetchWindow`
//! 3. 1280×720 @ 30 FPS RGBA8 animated framebuffer via Shared Memory (`ShmFrameBuffer`)
//! 4. High-frequency simulated SSH/Nginx log stream over `BinaryStream` with `PtyCredit` flow control

use anyhow::Result;
use atelier_ipc::{IpcFrame, LocalIpcReader, LocalIpcWriter, ShmFrameBuffer};
use atelier_protocol::{
    CatalogKind, CatalogSearchEntry, ChannelKind, DirtyRect, EnvironmentLevel, FrameReadySignal,
    HOST_API_MAJOR, HOST_API_MINOR, HostToModule, ModuleManifest, ModuleToHost, PermissionScope,
    SurfaceInputKind, SurfaceUpdateKind, capabilities,
};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use uuid::Uuid;

pub const DEMO_CATALOG_COUNT: usize = 10_000;
pub const DEMO_DB_TOTAL_ROWS: u64 = 50_000;
pub const DEMO_DB_COLS: usize = 20;
pub const DEMO_FRAME_WIDTH: u32 = 1280;
pub const DEMO_FRAME_HEIGHT: u32 = 720;
pub const DEMO_PTY_STREAM_ID: u16 = 1;

pub fn demo_manifest() -> ModuleManifest {
    ModuleManifest {
        id: "mod-demo".into(),
        name: "Atelier Phase-0 Demo Sidecar".into(),
        version: "0.1.0".into(),
        description: "10k search items + 50k DB rows + 1280x720@30fps SHM + PTY stream".into(),
        host_api_major: HOST_API_MAJOR,
        host_api_minor: HOST_API_MINOR,
        capabilities: capabilities::ALL_V1,
        permissions: vec![PermissionScope::LocalShm],
    }
}

/// Deterministic generator for 10,000 realistic Chinese/English workbench search entries.
pub fn generate_demo_catalog() -> Vec<CatalogSearchEntry> {
    let mut items = Vec::with_capacity(DEMO_CATALOG_COUNT);

    // Pinned core apps + curated flagship items first
    let curated = [
        (
            "app-knowledge",
            CatalogKind::App,
            "知识聚合 (Knowledge Hub)",
            "Markdown 双链 / 微信·GitHub 剪藏 / RSS / 远程 AI RAG",
            vec!["knowledge", "notes", "rag", "rss"],
            Some("atelier"),
            EnvironmentLevel::Dev,
            "app/knowledge",
        ),
        (
            "app-ssh",
            CatalogKind::App,
            "SSH 终端 & 4A 跳板机",
            "russh 多路复用 / UGate Expect 穿透 / SFTP / Zmodem / 广播",
            vec!["ssh", "4a", "ugate", "sftp", "terminal"],
            Some("atelier"),
            EnvironmentLevel::Dev,
            "app/ssh",
        ),
        (
            "app-db",
            CatalogKind::App,
            "数据库工作室 (DB Studio)",
            "PG / MySQL / SQLite / Redis / ClickHouse / MongoDB 全动态驱动",
            vec!["db", "sql", "navicat", "dbx"],
            Some("atelier"),
            EnvironmentLevel::Dev,
            "app/db",
        ),
        (
            "app-rdp",
            CatalogKind::App,
            "RDP 远程桌面",
            "IronRDP + Shared Memory 零拷贝帧流 + macOS 键位映射",
            vec!["rdp", "windows", "remote"],
            Some("atelier"),
            EnvironmentLevel::Dev,
            "app/rdp",
        ),
        (
            "runbook-nginx-502",
            CatalogKind::Runbook,
            "Nginx 502 线上排查手册 (Runbook)",
            "runbooks/nginx-502.md · 含 3 个可执行 atelier:ssh 命令",
            vec!["nginx", "502", "ops", "prod", "排查"],
            Some("trade-core"),
            EnvironmentLevel::Prod,
            "knowledge/doc/runbook-nginx-502",
        ),
        (
            "ssh-ugate-prod-01",
            CatalogKind::SshHost,
            "prod-trade-01 (4A UGate 穿透)",
            "10.20.30.41 · production/ugate-hz · 自动 TOTP + Expect",
            vec!["prod", "4a", "ugate", "trade", "nginx"],
            Some("trade-core"),
            EnvironmentLevel::Prod,
            "ssh/host/ssh-ugate-prod-01",
        ),
        (
            "db-trade-pg-ro",
            CatalogKind::Database,
            "trade_core_pg_ro (PostgreSQL 17 · 只读锁)",
            "10.20.40.12:5432 经 4A SSH 隧道 · 生产核心交易库",
            vec!["postgres", "pg", "prod", "trade"],
            Some("trade-core"),
            EnvironmentLevel::Prod,
            "db/conn/db-trade-pg-ro",
        ),
        (
            "rdp-win-ops-01",
            CatalogKind::RdpHost,
            "prod-win-ops-01 (Windows Server 2022)",
            "10.20.50.8:3389 · 4A 财务跳板桌面",
            vec!["rdp", "windows", "prod"],
            Some("trade-core"),
            EnvironmentLevel::Prod,
            "rdp/host/rdp-win-ops-01",
        ),
    ];

    for (id, kind, title, subtitle, tags, proj, env, route) in curated {
        items.push(CatalogSearchEntry {
            id: id.into(),
            module_id: "mod-demo".into(),
            kind,
            title: title.into(),
            subtitle: subtitle.into(),
            tags: tags.into_iter().map(String::from).collect(),
            project_id: proj.map(String::from),
            env,
            action_route: route.into(),
        });
    }

    let regions = ["hz", "sh", "bj", "sg", "us-west"];
    let services = [
        "trade-api",
        "order-worker",
        "pay-gateway",
        "search-index",
        "risk-engine",
        "notify-hub",
        "ledger-sync",
        "report-olap",
    ];
    let topics = [
        "Rust 异步背压与 Tokio 调优",
        "PostgreSQL 锁等待与 MVCC 膨胀排查",
        "ClickHouse MergeTree 分区合并策略",
        "Redis BigKeys 非阻塞扫描实战",
        "MongoDB 聚合管道索引下推笔记",
        "4A UGate 堡垒机 Expect 正则模板",
        "GPUI vs CPUI 渲染管线对比分析",
        "Linux eBPF 网络抖动排障记录",
    ];
    let db_engines = [
        ("PostgreSQL", "5432", "postgres"),
        ("MySQL", "3306", "mysql"),
        ("Redis", "6379", "redis"),
        ("ClickHouse", "8123", "clickhouse"),
        ("MongoDB", "27017", "mongodb"),
        ("SQLite", "local", "sqlite"),
    ];

    let remaining = DEMO_CATALOG_COUNT.saturating_sub(items.len());
    for i in 0..remaining {
        let region = regions[i % regions.len()];
        let svc = services[(i / 3) % services.len()];
        let env = match i % 5 {
            0 => EnvironmentLevel::Prod,
            1 => EnvironmentLevel::Staging,
            _ => EnvironmentLevel::Dev,
        };
        let entry = match i % 5 {
            0 => {
                let topic = topics[i % topics.len()];
                CatalogSearchEntry {
                    id: format!("note-{i:05}"),
                    module_id: "mod-knowledge".into(),
                    kind: CatalogKind::Knowledge,
                    title: format!("{topic} #{i}"),
                    subtitle: format!("notes/{region}/{svc}-{i:04}.md · 知识笔记"),
                    tags: vec!["知识库".into(), svc.into(), region.into()],
                    project_id: Some(svc.into()),
                    env: EnvironmentLevel::Dev,
                    action_route: format!("knowledge/doc/note-{i:05}"),
                }
            }
            1 => CatalogSearchEntry {
                id: format!("ssh-{i:05}"),
                module_id: "mod-ssh".into(),
                kind: CatalogKind::SshHost,
                title: format!("{}-{svc}-{region}-{:02}", env.label().to_lowercase(), i % 99),
                subtitle: format!(
                    "10.{}.{}.{} · 4A UGate / {}",
                    (i / 250) % 250,
                    (i / 10) % 250,
                    (i % 240) + 10,
                    region
                ),
                tags: vec!["ssh".into(), "4a".into(), svc.into(), env.label().to_lowercase()],
                project_id: Some(svc.into()),
                env,
                action_route: format!("ssh/host/ssh-{i:05}"),
            },
            2 => {
                let (eng_name, port, eng_tag) = db_engines[i % db_engines.len()];
                CatalogSearchEntry {
                    id: format!("db-{i:05}"),
                    module_id: "mod-db".into(),
                    kind: CatalogKind::Database,
                    title: format!("{svc}_{eng_tag}_{region}_{:02} ({eng_name})", i % 50),
                    subtitle: format!("10.30.{}.{}:{port} · {}", (i / 100) % 200, (i % 200) + 1, eng_name),
                    tags: vec!["db".into(), eng_tag.into(), svc.into(), env.label().to_lowercase()],
                    project_id: Some(svc.into()),
                    env,
                    action_route: format!("db/conn/db-{i:05}"),
                }
            }
            3 => CatalogSearchEntry {
                id: format!("rb-{i:05}"),
                module_id: "mod-knowledge".into(),
                kind: CatalogKind::Runbook,
                title: format!("Runbook: {svc} 慢查询与日志排查 #{i}"),
                subtitle: format!("runbooks/{svc}-ops.md · 可一键派发 SSH / DB"),
                tags: vec!["runbook".into(), "ops".into(), svc.into()],
                project_id: Some(svc.into()),
                env,
                action_route: format!("knowledge/runbook/rb-{i:05}"),
            },
            _ => CatalogSearchEntry {
                id: format!("rdp-{i:05}"),
                module_id: "mod-rdp".into(),
                kind: CatalogKind::RdpHost,
                title: format!("win-{svc}-{region}-{:02}", i % 64),
                subtitle: format!("10.40.{}.{}:3389 · Windows Server", (i / 50) % 200, (i % 200) + 1),
                tags: vec!["rdp".into(), "windows".into(), region.into()],
                project_id: Some(svc.into()),
                env,
                action_route: format!("rdp/host/rdp-{i:05}"),
            },
        };
        items.push(entry);
    }

    items
}

pub fn demo_db_columns() -> Vec<String> {
    vec![
        "id".into(),
        "order_no".into(),
        "user_id".into(),
        "env".into(),
        "region".into(),
        "service".into(),
        "status".into(),
        "amount_cny".into(),
        "currency".into(),
        "latency_ms".into(),
        "db_engine".into(),
        "shard_id".into(),
        "trace_id".into(),
        "client_ip".into(),
        "created_at".into(),
        "updated_at".into(),
        "operator".into(),
        "risk_score".into(),
        "tags".into(),
        "remark".into(),
    ]
}

/// Generates a deterministic virtualized slice of the 50,000 × 20 DB result set.
pub fn generate_db_rows(offset: u64, limit: u32) -> Vec<Vec<String>> {
    let statuses = ["PAID", "PENDING", "SETTLED", "REFUNDED", "VERIFYING"];
    let engines = ["PostgreSQL", "MySQL", "ClickHouse", "MongoDB", "Redis", "SQLite"];
    let regions = ["cn-hz", "cn-sh", "cn-bj", "ap-sg"];
    let end = (offset + u64::from(limit)).min(DEMO_DB_TOTAL_ROWS);
    let mut rows = Vec::with_capacity((end - offset) as usize);
    for r in offset..end {
        let status = statuses[(r as usize) % statuses.len()];
        let engine = engines[(r as usize) % engines.len()];
        let region = regions[(r as usize) % regions.len()];
        let amount = format!("{}.{:02}", 10 + (r * 37) % 99_990, (r * 13) % 100);
        let latency = 1 + (r * 19) % 480;
        let ts_sec = 1_764_900_000 + r * 3;
        rows.push(vec![
            (r + 1).to_string(),
            format!("ORD20261205{:07}", r + 1),
            format!("U{:06}", 100_000 + (r % 50_000)),
            if r % 4 == 0 { "prod" } else { "staging" }.into(),
            region.into(),
            format!("trade-svc-{}", r % 8),
            status.into(),
            amount,
            "CNY".into(),
            format!("{latency} ms"),
            engine.into(),
            format!("s{:02}", r % 16),
            format!("tr-{:08x}", (r.wrapping_mul(2_654_435_761)) as u32),
            format!("10.20.{}.{}", (r / 200) % 250, (r % 250) + 1),
            ts_sec.to_string(),
            (ts_sec + 12).to_string(),
            if r % 3 == 0 { "zhuhd" } else { "system" }.into(),
            format!("0.{:02}", (r * 7) % 95),
            "order,core".into(),
            format!("模拟订单记录 #{}, 虚拟滚动零卡顿验证", r + 1),
        ]);
    }
    rows
}

/// Fast animated 1280×720 RGBA8 frame generator for the RDP Shared Memory probe.
pub fn render_demo_frame_rgba(buf: &mut [u8], width: u32, height: u32, frame_idx: u64) -> DirtyRect {
    let w = width as usize;
    let h = height as usize;
    // Fast u32 pixel fill (little-endian RGBA8: R in low byte, A in high byte)
    let pixels: &mut [u32] =
        unsafe { std::slice::from_raw_parts_mut(buf.as_mut_ptr() as *mut u32, w * h) };

    let bg = pack_rgba(15, 23, 42, 255); // #0F172A slate-900
    pixels.fill(bg);

    // Subtle grid lines every 64px
    let grid = pack_rgba(30, 41, 59, 255);
    for y in (0..h).step_by(64) {
        let row = &mut pixels[y * w..(y + 1) * w];
        row.fill(grid);
    }
    for y in 0..h {
        let row_start = y * w;
        for x in (0..w).step_by(64) {
            pixels[row_start + x] = grid;
        }
    }

    // Animated top status stripe (simulating remote Windows taskbar / RDP title)
    let bar_color = pack_rgba(30, 58, 138, 255);
    for y in 0..36.min(h) {
        pixels[y * w..(y + 1) * w].fill(bar_color);
    }

    // 32 animated spectrum bars simulating active remote desktop video/UI activity
    let bars = 32usize;
    let bar_w = (w - 80) / bars;
    let phase = (frame_idx as f32) * 0.14;
    for i in 0..bars {
        let norm = 0.5 + 0.45 * (phase + i as f32 * 0.28).sin();
        let bar_h = ((h as f32 * 0.55) * norm) as usize;
        let x0 = 40 + i * bar_w + 4;
        let x1 = (x0 + bar_w.saturating_sub(8)).min(w);
        let y0 = (h - 60).saturating_sub(bar_h);
        let y1 = h - 60;
        let r = (56 + (i * 6).min(180)) as u8;
        let g = (140 + ((norm * 100.0) as usize).min(110)) as u8;
        let b = (248usize.saturating_sub(i * 4)) as u8;
        let c = pack_rgba(r, g, b, 255);
        for y in y0..y1 {
            pixels[y * w + x0..y * w + x1].fill(c);
        }
    }

    // Moving high-contrast cursor/window box to make 30 FPS smoothness visually obvious
    let box_w = 180usize;
    let box_h = 100usize;
    let bx = ((frame_idx as usize * 11) % (w - box_w - 40)) + 20;
    let by = 70 + (((frame_idx as f32 * 0.06).sin() * 0.5 + 0.5) * 140.0) as usize;
    let card_bg = pack_rgba(14, 165, 233, 255); // sky-500
    let card_inner = pack_rgba(12, 74, 110, 255);
    for y in by..(by + box_h).min(h) {
        let row = &mut pixels[y * w + bx..y * w + (bx + box_w).min(w)];
        if y < by + 22 || y + 3 >= by + box_h {
            row.fill(card_bg);
        } else {
            row.fill(card_inner);
            if row.len() > 6 {
                row[0..3].fill(card_bg);
                let len = row.len();
                row[len - 3..len].fill(card_bg);
            }
        }
    }

    // Scanning progress line at bottom
    let scan_x = ((frame_idx as usize * 17) % w).max(1);
    let accent = pack_rgba(52, 211, 153, 255); // emerald-400
    for y in (h - 14)..(h - 6) {
        pixels[y * w..y * w + scan_x].fill(accent);
    }

    DirtyRect {
        x: 0,
        y: 0,
        width,
        height,
    }
}

#[inline]
fn pack_rgba(r: u8, g: u8, b: u8, a: u8) -> u32 {
    u32::from_le_bytes([r, g, b, a])
}

/// Runs the Sidecar protocol session over any split local IPC connection.
pub async fn run_sidecar_session(
    mut reader: LocalIpcReader,
    writer: LocalIpcWriter,
    expected_token: String,
) -> Result<()> {
    let (out_tx, mut out_rx) = mpsc::channel::<IpcFrame>(256);

    // Dedicated writer task so background frame/pty/control producers never contend
    let writer_task = tokio::spawn(async move {
        let mut w = writer;
        while let Some(frame) = out_rx.recv().await {
            if w.send(&frame).await.is_err() {
                break;
            }
        }
    });

    // 1. Expect Handshake from Host and verify session_token
    let first = reader.recv().await?;
    let hs: HostToModule = first.decode_payload()?;
    let data_dir = match hs {
        HostToModule::Handshake {
            session_token,
            data_dir,
            ..
        } => {
            if session_token != expected_token {
                anyhow::bail!("session_token mismatch during handshake");
            }
            data_dir
        }
        other => anyhow::bail!("expected Handshake, got {other:?}"),
    };

    // 2. Register manifest
    out_tx
        .send(IpcFrame::control(&ModuleToHost::Register {
            session_token: expected_token,
            manifest: demo_manifest(),
        })?)
        .await?;

    // 3. Stream 10,000 catalog items in batches of 1,000 so IPC stays responsive
    let all_items = generate_demo_catalog();
    for chunk in all_items.chunks(1_000) {
        out_tx
            .send(IpcFrame::control(&ModuleToHost::UpsertSearchCatalog {
                items: chunk.to_vec(),
                removed_ids: vec![],
            })?)
            .await?;
    }

    // 4. Create Shared Memory 1280x720 double-buffered framebuffer & announce it
    let mut shm_path = PathBuf::from(&data_dir);
    if shm_path.as_os_str().is_empty() {
        shm_path = std::env::temp_dir();
    }
    shm_path.push(format!("atelier-demo-{}.shm", Uuid::new_v4().simple()));
    let mut shm = ShmFrameBuffer::create(&shm_path, DEMO_FRAME_WIDTH, DEMO_FRAME_HEIGHT)?;
    let shm_path_str = shm.path().to_string_lossy().into_owned();

    out_tx
        .send(IpcFrame::control(&ModuleToHost::SurfaceUpdate {
            view_id: "rdp-demo".into(),
            surface_id: "canvas-rdp".into(),
            update: SurfaceUpdateKind::CanvasAttach {
                shm_path: shm_path_str,
                width: DEMO_FRAME_WIDTH,
                height: DEMO_FRAME_HEIGHT,
            },
        })?)
        .await?;

    // Shared flags between control loop and background frame/pty producers
    let stop = Arc::new(AtomicBool::new(false));
    let canvas_paused = Arc::new(AtomicBool::new(false));
    let pty_credit = Arc::new(AtomicU32::new(256 * 1024));

    // 5. 30 FPS Shared Memory framebuffer producer (simulating IronRDP output)
    let frame_tx = out_tx.clone();
    let frame_stop = stop.clone();
    let frame_paused = canvas_paused.clone();
    let frame_task = tokio::task::spawn_blocking(move || {
        let mut frame_idx: u64 = 0;
        let frame_interval = Duration::from_micros(33_333); // 30 FPS
        while !frame_stop.load(Ordering::Relaxed) {
            let tick = Instant::now();
            if !frame_paused.load(Ordering::Relaxed) {
                let mut dirty = DirtyRect {
                    x: 0,
                    y: 0,
                    width: DEMO_FRAME_WIDTH,
                    height: DEMO_FRAME_HEIGHT,
                };
                let seq = shm.write_frame(|buf, w, h| {
                    dirty = render_demo_frame_rgba(buf, w, h, frame_idx);
                });
                frame_idx += 1;
                if let Ok(sig) = IpcFrame::frame_signal(&FrameReadySignal {
                    surface_id: "canvas-rdp".into(),
                    frame_seq: seq,
                    width: DEMO_FRAME_WIDTH,
                    height: DEMO_FRAME_HEIGHT,
                    dirty_rects: vec![dirty],
                }) {
                    // Best-effort non-blocking send so UI pauses never stall SHM writer
                    let _ = frame_tx.try_send(sig);
                }
            }
            let elapsed = tick.elapsed();
            if elapsed < frame_interval {
                std::thread::sleep(frame_interval - elapsed);
            }
        }
        // `shm` drops here and removes the temporary backing file cleanly.
    });

    // 6. Simulated SSH / Nginx terminal log stream with credit-based flow control
    let pty_tx = out_tx.clone();
    let pty_stop = stop.clone();
    let pty_cred = pty_credit.clone();
    let pty_task = tokio::spawn(async move {
        let mut line_no: u64 = 1;
        let mut interval = tokio::time::interval(Duration::from_millis(120));
        while !pty_stop.load(Ordering::Relaxed) {
            interval.tick().await;
            let line = match line_no % 6 {
                0 => format!(
                    "[20:15:{:02}] [ERROR] prod-trade-01 nginx: upstream timed out (502) req=#{line_no} ip=10.20.30.41\n",
                    line_no % 60
                ),
                3 => format!(
                    "[20:15:{:02}] [WARN]  pg_stat_activity: slow query 342ms on orders_202612 req=#{line_no}\n",
                    line_no % 60
                ),
                _ => format!(
                    "[20:15:{:02}] [INFO]  ugate-4a tunnel ok · active_channels=4 · rtt=11ms · seq=#{line_no}\n",
                    line_no % 60
                ),
            };
            let bytes = line.into_bytes();
            let needed = bytes.len() as u32;
            let avail = pty_cred.load(Ordering::Acquire);
            if avail >= needed {
                pty_cred.fetch_sub(needed, Ordering::AcqRel);
                let frame = IpcFrame::binary_stream(DEMO_PTY_STREAM_ID, bytes, false);
                if pty_tx.send(frame).await.is_err() {
                    break;
                }
                line_no += 1;
            }
        }
    });

    // 7. Main Host -> Sidecar request loop
    while let Ok(frame) = reader.recv().await {
        if frame.channel != ChannelKind::Control {
            continue;
        }
        let Ok(msg) = frame.decode_payload::<HostToModule>() else {
            continue;
        };
        match msg {
            HostToModule::Heartbeat { seq, sent_at_us } => {
                let ack = IpcFrame::control_high_priority(&ModuleToHost::HeartbeatAck {
                    seq,
                    echo_sent_at_us: sent_at_us,
                })?;
                let _ = out_tx.send(ack).await;
            }
            HostToModule::SurfaceInput {
                view_id,
                surface_id,
                input,
            } => match input {
                SurfaceInputKind::DataGridFetchWindow {
                    req_id,
                    query_id,
                    offset,
                    limit,
                } => {
                    let rows = generate_db_rows(offset, limit.min(500));
                    let reply = IpcFrame::control(&ModuleToHost::SurfaceUpdate {
                        view_id,
                        surface_id,
                        update: SurfaceUpdateKind::DataGridRows {
                            req_id,
                            query_id,
                            offset,
                            total_rows: DEMO_DB_TOTAL_ROWS,
                            columns: demo_db_columns(),
                            rows,
                        },
                    })?;
                    let _ = out_tx.send(reply).await;
                }
                SurfaceInputKind::PtyCredit { bytes, .. } => {
                    pty_credit.fetch_add(bytes, Ordering::AcqRel);
                }
                SurfaceInputKind::CanvasSetPaused { paused } => {
                    canvas_paused.store(paused, Ordering::Relaxed);
                }
                SurfaceInputKind::PtyResize { .. } => {}
            },
            HostToModule::Shutdown => break,
            _ => {}
        }
    }

    stop.store(true, Ordering::Relaxed);
    drop(out_tx);
    let _ = frame_task.await;
    pty_task.abort();
    let _ = writer_task.await;
    Ok(())
}
