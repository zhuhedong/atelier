//! Host Sidecar entry: `db_manifest()` and `run_db_sidecar()`. Plan §3.2.8.
//!
//! Sidecar mode has no Host→Module secret channel (plan §8 D5): the hub uses `NoSecrets`, so
//! only credential-less connections (the SQLite demo) work here; library mode is complete.
//! Slow work (schema reads, grid windows) runs on spawned tasks so heartbeats keep flowing;
//! a single writer task owns the IPC writer.

use crate::connections::{catalog_entry, env_level};
use crate::driver_hub::{DriverHub, DriverHubConfig, Page};
use crate::secrets::NoSecrets;
use crate::workbench::{DbWorkbench, ObjectHit};
use anyhow::Result;
use atelier_ipc::{IpcFrame, LocalIpcReader, LocalIpcWriter};
use atelier_protocol::{
    CatalogKind, CatalogSearchEntry, ChannelKind, EnvironmentLevel, HOST_API_MAJOR, HOST_API_MINOR,
    HostToModule, ModuleManifest, ModuleToHost, PermissionScope, SurfaceInputKind, SurfaceKind,
    SurfaceUpdateKind, Tone, UiEventKind, UiNode, UiNodeKind, UiPatchOp, WorkbenchAction,
    capabilities,
};
use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

pub const EDITOR_SURFACE: &str = "editor";
pub const GRID_SURFACE: &str = "grid";

pub fn db_manifest() -> ModuleManifest {
    ModuleManifest {
        id: "mod-db".into(),
        name: "数据库工作台 (Database)".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        description: "动态 drv-* 驱动 / 生产防呆护栏 / 结构与数据比对 / AI SQL 脱敏 / 只读 MCP"
            .into(),
        host_api_major: HOST_API_MAJOR,
        host_api_minor: HOST_API_MINOR,
        capabilities: capabilities::GRAPH_SURFACE,
        permissions: vec![PermissionScope::VaultDb, PermissionScope::RemoteAi],
    }
}

struct ViewState {
    conn_id: String,
    sql: String,
    query_id: String,
}

struct Sidecar {
    wb: Arc<DbWorkbench>,
    views: Mutex<HashMap<String, ViewState>>,
    pending_sql: Mutex<HashMap<String, String>>,
    tx: mpsc::UnboundedSender<IpcFrame>,
}

fn node(id: impl Into<String>, kind: UiNodeKind, children: Vec<UiNode>) -> UiNode {
    UiNode {
        id: id.into(),
        kind,
        children,
    }
}

fn text(id: impl Into<String>, content: impl Into<String>, tone: Tone) -> UiNode {
    node(
        id,
        UiNodeKind::Text {
            content: content.into(),
            tone,
        },
        vec![],
    )
}

fn env_tone(level: EnvironmentLevel) -> Tone {
    match level {
        EnvironmentLevel::Prod => Tone::Danger,
        EnvironmentLevel::Staging => Tone::Warning,
        EnvironmentLevel::Dev => Tone::Success,
    }
}

fn hit_entry(h: &ObjectHit) -> CatalogSearchEntry {
    let title = match &h.column {
        Some(c) => format!("{}.{c}", h.table),
        None => h.table.clone(),
    };
    CatalogSearchEntry {
        id: format!("db:{}:{title}", h.connection_id),
        module_id: "mod-db".into(),
        kind: CatalogKind::Database,
        title,
        subtitle: format!("{} · {:?}", h.connection_name, h.kind).to_lowercase(),
        tags: vec![],
        project_id: None,
        env: EnvironmentLevel::Dev,
        action_route: format!("db/connect/{}?table={}", h.connection_id, h.table),
    }
}

impl Sidecar {
    fn send(&self, msg: &ModuleToHost) {
        if let Ok(frame) = IpcFrame::control(msg) {
            let _ = self.tx.send(frame);
        }
    }

    fn set_editor(&self, view_id: &str, sql: &str) {
        self.send(&ModuleToHost::UiPatch {
            view_id: view_id.into(),
            ops: vec![UiPatchOp::UpdateProps {
                target: EDITOR_SURFACE.into(),
                props: BTreeMap::from([(
                    "text".to_string(),
                    serde_json::Value::String(sql.into()),
                )]),
            }],
        });
    }

    async fn open_view(self: Arc<Self>, view_id: String, route: String) {
        let conn_id = route
            .strip_prefix("db/connect/")
            .unwrap_or("")
            .split('?')
            .next()
            .unwrap_or("")
            .to_string();
        let Some(entry) = self.wb.connection(&conn_id) else {
            self.send(&ModuleToHost::UiPatch {
                view_id,
                ops: vec![UiPatchOp::ReplaceRoot {
                    root: text("root", format!("未找到连接: {conn_id}"), Tone::Danger),
                }],
            });
            return;
        };
        let c = &entry.config;
        let level = env_level(&c.env);
        let toggles = self.wb.toggles(&c.id);
        let tables: Vec<UiNode> = match self.wb.schema(&c.id, false).await {
            Ok(s) => s
                .tables
                .iter()
                .map(|t| {
                    let q = if t.database.is_empty() {
                        t.name.clone()
                    } else {
                        format!("{}.{}", t.database, t.name)
                    };
                    text(format!("table:{q}"), t.name.clone(), Tone::Default)
                })
                .collect(),
            Err(e) => vec![text(
                "tables:error",
                format!("无法读取结构: {e}"),
                Tone::Danger,
            )],
        };
        let query_id = format!("q-{view_id}");
        let header = node(
            "header",
            UiNodeKind::Stack {
                horizontal: true,
                gap: 8,
            },
            vec![
                node(
                    "env",
                    UiNodeKind::Badge {
                        label: level.label().into(),
                        tone: env_tone(level),
                    },
                    vec![],
                ),
                text("driver", c.driver_id.clone(), Tone::Muted),
                node(
                    "toggle:read_only",
                    UiNodeKind::Toggle {
                        checked: toggles.read_only_lock,
                        label: "只读锁".into(),
                    },
                    vec![],
                ),
                node(
                    "toggle:demo_masking",
                    UiNodeKind::Toggle {
                        checked: toggles.demo_masking,
                        label: "演示脱敏".into(),
                    },
                    vec![],
                ),
            ],
        );
        let main = node(
            "main",
            UiNodeKind::Stack {
                horizontal: false,
                gap: 8,
            },
            vec![
                node(
                    EDITOR_SURFACE,
                    UiNodeKind::SurfaceSlot {
                        surface_id: EDITOR_SURFACE.into(),
                        surface: SurfaceKind::Editor {
                            language: "sql".into(),
                            read_only: false,
                        },
                    },
                    vec![],
                ),
                node(
                    GRID_SURFACE,
                    UiNodeKind::SurfaceSlot {
                        surface_id: GRID_SURFACE.into(),
                        surface: SurfaceKind::DataGrid {
                            query_id: query_id.clone(),
                            total_rows: 0,
                            columns: vec![],
                            editable: false,
                        },
                    },
                    vec![],
                ),
            ],
        );
        let root = node(
            "root",
            UiNodeKind::Panel {
                title: c.name.clone(),
            },
            vec![
                header,
                node(
                    "body",
                    UiNodeKind::Split {
                        horizontal: true,
                        ratio: 0.25,
                    },
                    vec![
                        node("tables", UiNodeKind::Tree { selected: None }, tables),
                        main,
                    ],
                ),
            ],
        );
        let pending = self
            .pending_sql
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&c.id);
        self.views.lock().unwrap_or_else(|e| e.into_inner()).insert(
            view_id.clone(),
            ViewState {
                conn_id: c.id.clone(),
                sql: pending.clone().unwrap_or_default(),
                query_id,
            },
        );
        self.send(&ModuleToHost::UiPatch {
            view_id: view_id.clone(),
            ops: vec![UiPatchOp::ReplaceRoot { root }],
        });
        if let Some(sql) = pending {
            self.set_editor(&view_id, &sql);
        }
    }

    /// OpenInDb only fills the editor; it never executes (AGENTS.md red line).
    fn open_in_db(&self, connection_id: &str, sql: &str) {
        let targets: Vec<String> = {
            let mut views = self.views.lock().unwrap_or_else(|e| e.into_inner());
            views
                .iter_mut()
                .filter(|(_, v)| v.conn_id == connection_id)
                .map(|(id, v)| {
                    v.sql = sql.to_string();
                    id.clone()
                })
                .collect()
        };
        if targets.is_empty() {
            self.pending_sql
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(connection_id.into(), sql.into());
        }
        for view_id in targets {
            self.set_editor(&view_id, sql);
        }
    }

    async fn fetch_window(
        self: Arc<Self>,
        view_id: String,
        surface_id: String,
        req_id: u64,
        query_id: String,
        offset: u64,
        limit: u32,
    ) {
        let view = {
            let views = self.views.lock().unwrap_or_else(|e| e.into_inner());
            views
                .get(&view_id)
                .map(|v| (v.conn_id.clone(), v.sql.clone(), v.query_id.clone()))
        };
        let (mut columns, mut rows, mut total) = (Vec::new(), Vec::new(), offset);
        if let Some((conn_id, sql, _)) =
            view.filter(|(_, sql, qid)| !sql.trim().is_empty() && *qid == query_id)
        {
            match self
                .wb
                .fetch_page(
                    &conn_id,
                    &sql,
                    Page {
                        limit: limit.max(1) as usize,
                        offset: offset as usize,
                    },
                )
                .await
            {
                Ok(page) => {
                    columns = page.columns.iter().map(|c| c.name.clone()).collect();
                    rows = page
                        .rows
                        .iter()
                        .map(|r| r.iter().map(|v| v.to_display_string()).collect())
                        .collect();
                    total = offset + page.rows.len() as u64 + u64::from(page.has_more);
                }
                Err(e) => self.send(&ModuleToHost::LogLine {
                    level: "warn".into(),
                    message: format!("grid fetch failed: {e}"),
                }),
            }
        }
        self.send(&ModuleToHost::SurfaceUpdate {
            view_id,
            surface_id,
            update: SurfaceUpdateKind::DataGridRows {
                req_id,
                query_id,
                offset,
                total_rows: total,
                columns,
                rows,
            },
        });
    }

    fn search(&self, req_id: u64, query: &str, limit: usize) {
        let q = query.trim().to_lowercase();
        let mut items: Vec<CatalogSearchEntry> = self
            .wb
            .connections()
            .iter()
            .map(catalog_entry)
            .filter(|e| {
                q.is_empty()
                    || e.title.to_lowercase().contains(&q)
                    || e.subtitle.to_lowercase().contains(&q)
                    || e.tags.iter().any(|t| t.to_lowercase().contains(&q))
            })
            .collect();
        items.extend(self.wb.find_in_db(query, limit).iter().map(hit_entry));
        items.truncate(limit);
        self.send(&ModuleToHost::SearchResults { req_id, items });
    }

    fn ui_event(&self, view_id: &str, node_id: &str, event: UiEventKind) {
        let conn_id = {
            let views = self.views.lock().unwrap_or_else(|e| e.into_inner());
            views.get(view_id).map(|v| v.conn_id.clone())
        };
        let Some(conn_id) = conn_id else { return };
        match (node_id, event) {
            ("toggle:read_only", UiEventKind::Click) => {
                let on = !self.wb.toggles(&conn_id).read_only_lock;
                self.wb.set_read_only_lock(&conn_id, on);
            }
            ("toggle:demo_masking", UiEventKind::Click) => {
                let on = !self.wb.toggles(&conn_id).demo_masking;
                self.wb.set_demo_masking(&conn_id, on);
            }
            (EDITOR_SURFACE, UiEventKind::InputChange { value }) => {
                if let Some(v) = self
                    .views
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get_mut(view_id)
                {
                    v.sql = value;
                }
            }
            _ => {}
        }
    }
}

/// Runs the `mod-db` Sidecar RPC loop over `atelier-ipc` with the default hub (driver binaries
/// next to the executable, `NoSecrets`).
pub async fn run_db_sidecar(
    reader: LocalIpcReader,
    writer: LocalIpcWriter,
    expected_token: String,
) -> Result<()> {
    run_db_sidecar_with_hub(reader, writer, expected_token, || {
        DriverHub::new(DriverHubConfig::default(), Arc::new(NoSecrets))
    })
    .await
}

/// Same as [`run_db_sidecar`] with a caller-built hub (tests, custom driver locations).
pub async fn run_db_sidecar_with_hub(
    mut reader: LocalIpcReader,
    mut writer: LocalIpcWriter,
    expected_token: String,
    make_hub: impl FnOnce() -> DriverHub,
) -> Result<()> {
    let first = reader.recv().await?;
    let hs: HostToModule = first.decode_payload()?;
    let data_dir = match hs {
        HostToModule::Handshake {
            session_token,
            data_dir,
            ..
        } if session_token == expected_token => data_dir,
        _ => anyhow::bail!("invalid handshake for mod-db"),
    };

    writer
        .send(&IpcFrame::control(&ModuleToHost::Register {
            session_token: expected_token,
            manifest: db_manifest(),
        })?)
        .await?;

    let wb = Arc::new(DbWorkbench::open(
        Path::new(&data_dir),
        Arc::new(make_hub()),
    )?);
    writer
        .send(&IpcFrame::control(&ModuleToHost::UpsertSearchCatalog {
            items: wb.catalog_entries(),
            removed_ids: vec![],
        })?)
        .await?;

    let (tx, mut rx) = mpsc::unbounded_channel::<IpcFrame>();
    let writer_task = tokio::spawn(async move {
        while let Some(frame) = rx.recv().await {
            if writer.send(&frame).await.is_err() {
                break;
            }
        }
    });
    let sc = Arc::new(Sidecar {
        wb: wb.clone(),
        views: Mutex::new(HashMap::new()),
        pending_sql: Mutex::new(HashMap::new()),
        tx,
    });

    while let Ok(frame) = reader.recv().await {
        if frame.channel != ChannelKind::Control {
            continue;
        }
        let Ok(msg) = frame.decode_payload::<HostToModule>() else {
            continue;
        };
        match msg {
            HostToModule::Heartbeat { seq, sent_at_us } => {
                let _ = sc.tx.send(IpcFrame::control_high_priority(
                    &ModuleToHost::HeartbeatAck {
                        seq,
                        echo_sent_at_us: sent_at_us,
                    },
                )?);
            }
            HostToModule::OpenView { view_id, route, .. } => {
                tokio::spawn(sc.clone().open_view(view_id, route));
            }
            HostToModule::CloseView { view_id } => {
                sc.views
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&view_id);
            }
            HostToModule::UiEvent {
                view_id,
                node_id,
                event,
            } => sc.ui_event(&view_id, &node_id, event),
            HostToModule::SurfaceInput {
                view_id,
                surface_id,
                input:
                    SurfaceInputKind::DataGridFetchWindow {
                        req_id,
                        query_id,
                        offset,
                        limit,
                    },
            } => {
                tokio::spawn(
                    sc.clone()
                        .fetch_window(view_id, surface_id, req_id, query_id, offset, limit),
                );
            }
            HostToModule::SearchQuery {
                req_id,
                query,
                limit,
            } => sc.search(req_id, &query, limit),
            HostToModule::InvokeAction {
                action: WorkbenchAction::OpenInDb { connection_id, sql },
                ..
            } => sc.open_in_db(&connection_id, &sql),
            HostToModule::Shutdown => break,
            _ => {}
        }
    }
    wb.hub().shutdown_all().await;
    drop(sc);
    let _ = writer_task.await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connections::DEMO_CONNECTION_ID;
    use crate::connections::tests::temp_dir;
    use crate::driver_hub::InMemorySpawner;
    use crate::driver_hub::tests::{caps, fake_driver, test_cfg};
    use atelier_ipc::{
        LocalIpcClient, LocalIpcServer, LocalIpcStream, generate_endpoint_name,
        generate_session_token,
    };

    async fn next(
        conn: &mut LocalIpcStream,
        mut want: impl FnMut(&ModuleToHost) -> bool,
    ) -> ModuleToHost {
        loop {
            let msg = tokio::time::timeout(std::time::Duration::from_secs(5), conn.recv())
                .await
                .expect("frame in time")
                .unwrap()
                .decode_payload::<ModuleToHost>()
                .unwrap();
            if want(&msg) {
                return msg;
            }
        }
    }

    async fn send(conn: &mut LocalIpcStream, msg: &HostToModule) {
        conn.send(&IpcFrame::control(msg).unwrap()).await.unwrap();
    }

    #[tokio::test]
    async fn sidecar_round_trip_with_catalog_views_and_shutdown() {
        let endpoint = generate_endpoint_name("atelier-db");
        let server = LocalIpcServer::bind(endpoint.clone()).expect("bind");
        let token = generate_session_token();
        let data_dir = temp_dir();

        let module_token = token.clone();
        let module = tokio::spawn(async move {
            let stream = LocalIpcClient::connect(&endpoint).await.expect("connect");
            let (reader, writer) = stream.into_split();
            run_db_sidecar_with_hub(reader, writer, module_token, || {
                let spawner = Arc::new(InMemorySpawner::new(|id, s| {
                    fake_driver(s, caps(id), Arc::default())
                }));
                DriverHub::new(test_cfg(), Arc::new(NoSecrets)).with_spawner(spawner)
            })
            .await
        });

        let mut conn = server.accept().await.expect("accept");
        send(
            &mut conn,
            &HostToModule::Handshake {
                session_token: token.clone(),
                host_api_major: HOST_API_MAJOR,
                host_api_minor: HOST_API_MINOR,
                capabilities: capabilities::ALL_V1,
                data_dir: data_dir.to_string_lossy().into_owned(),
                locale: "zh-CN".into(),
            },
        )
        .await;

        match next(&mut conn, |_| true).await {
            ModuleToHost::Register {
                session_token,
                manifest,
            } => {
                assert_eq!(session_token, token);
                assert_eq!(manifest, db_manifest());
            }
            other => panic!("unexpected {other:?}"),
        }
        match next(&mut conn, |_| true).await {
            ModuleToHost::UpsertSearchCatalog { items, removed_ids } => {
                assert!(removed_ids.is_empty());
                let demo = items
                    .iter()
                    .find(|i| i.id == DEMO_CONNECTION_ID)
                    .expect("demo connection in catalog");
                assert_eq!(demo.kind, CatalogKind::Database);
                assert_eq!(demo.action_route, "db/connect/db_demo_sqlite");
            }
            other => panic!("unexpected {other:?}"),
        }

        send(
            &mut conn,
            &HostToModule::Heartbeat {
                seq: 7,
                sent_at_us: 42,
            },
        )
        .await;
        match next(&mut conn, |m| {
            matches!(m, ModuleToHost::HeartbeatAck { .. })
        })
        .await
        {
            ModuleToHost::HeartbeatAck {
                seq,
                echo_sent_at_us,
            } => assert_eq!((seq, echo_sent_at_us), (7, 42)),
            _ => unreachable!(),
        }

        send(
            &mut conn,
            &HostToModule::SearchQuery {
                req_id: 3,
                query: "demo".into(),
                limit: 10,
            },
        )
        .await;
        match next(&mut conn, |m| {
            matches!(m, ModuleToHost::SearchResults { .. })
        })
        .await
        {
            ModuleToHost::SearchResults { req_id, items } => {
                assert_eq!(req_id, 3);
                assert!(items.iter().any(|i| i.id == DEMO_CONNECTION_ID));
            }
            _ => unreachable!(),
        }

        // OpenInDb before the view exists: only stashed, never executed.
        send(
            &mut conn,
            &HostToModule::InvokeAction {
                req_id: 4,
                action: WorkbenchAction::OpenInDb {
                    connection_id: DEMO_CONNECTION_ID.into(),
                    sql: "SELECT 1".into(),
                },
            },
        )
        .await;
        send(
            &mut conn,
            &HostToModule::OpenView {
                view_id: "v1".into(),
                route: "db/connect/db_demo_sqlite".into(),
                params: serde_json::Value::Null,
            },
        )
        .await;
        match next(&mut conn, |m| matches!(m, ModuleToHost::UiPatch { .. })).await {
            ModuleToHost::UiPatch { view_id, ops } => {
                assert_eq!(view_id, "v1");
                let UiPatchOp::ReplaceRoot { root } = &ops[0] else {
                    panic!("{ops:?}")
                };
                assert!(
                    matches!(&root.kind, UiNodeKind::Panel { title } if title.contains("Demo"))
                );
                let json = serde_json::to_string(root).unwrap();
                assert!(
                    json.contains("\"label\":\"DEV\"")
                        && json.contains("\"language\":\"sql\"")
                        && json.contains("data_grid")
                );
            }
            _ => unreachable!(),
        }
        match next(&mut conn, |m| matches!(m, ModuleToHost::UiPatch { .. })).await {
            ModuleToHost::UiPatch { ops, .. } => {
                assert!(
                    matches!(&ops[0], UiPatchOp::UpdateProps { target, props } if target == EDITOR_SURFACE && props["text"] == "SELECT 1")
                );
            }
            _ => unreachable!(),
        }

        send(
            &mut conn,
            &HostToModule::SurfaceInput {
                view_id: "v1".into(),
                surface_id: GRID_SURFACE.into(),
                input: SurfaceInputKind::DataGridFetchWindow {
                    req_id: 5,
                    query_id: "q-v1".into(),
                    offset: 0,
                    limit: 50,
                },
            },
        )
        .await;
        match next(&mut conn, |m| {
            matches!(m, ModuleToHost::SurfaceUpdate { .. })
        })
        .await
        {
            ModuleToHost::SurfaceUpdate {
                update:
                    SurfaceUpdateKind::DataGridRows {
                        req_id,
                        rows,
                        columns,
                        ..
                    },
                ..
            } => {
                assert_eq!(req_id, 5);
                assert_eq!(columns, ["v"]);
                assert_eq!(rows, vec![vec!["0".to_string()]]);
            }
            other => panic!("unexpected {other:?}"),
        }

        send(&mut conn, &HostToModule::Shutdown).await;
        module.await.unwrap().unwrap();
        std::fs::remove_dir_all(data_dir).ok();
    }

    #[tokio::test]
    async fn rejects_bad_token() {
        let endpoint = generate_endpoint_name("atelier-db");
        let server = LocalIpcServer::bind(endpoint.clone()).expect("bind");
        let module = tokio::spawn(async move {
            let stream = LocalIpcClient::connect(&endpoint).await.expect("connect");
            let (reader, writer) = stream.into_split();
            run_db_sidecar(reader, writer, "expected".into()).await
        });
        let mut conn = server.accept().await.unwrap();
        send(
            &mut conn,
            &HostToModule::Handshake {
                session_token: "wrong".into(),
                host_api_major: HOST_API_MAJOR,
                host_api_minor: HOST_API_MINOR,
                capabilities: 0,
                data_dir: String::new(),
                locale: "en".into(),
            },
        )
        .await;
        assert!(module.await.unwrap().is_err());
    }
}
