//! Knowledge Hub Zero-Knowledge Safe Share Link Drawer (`views/knowledge/share_drawer.rs`).
//!
//! Unlocked strictly when the user has bound an Atelier sync server (`config.sync.is_server_bound()`):
//! - Public Snapshot / Public Live / Team Internal share modes
//! - Mandatory `ai_exclude` privacy warning & explicit override confirmation
//! - Automatic Runbook private IP / internal hostname / secret literal redaction
//! - Optional access code, expiry, burn-after-read (`max_views = 1`), and one-click revoke.

use crate::app::{AtelierApp, MainSection, SettingsTab};
use crate::icons::{Icon, icon_14};
use crate::theme::{AtelierPalette, dim, mono_font_family};
use crate::ui::{
    self, BtnKind, DropdownItem, seg_container, seg_item, toggle_switch, v3_btn, v3_input,
};
use crate::views::settings_sync_server::load_server_session_from_vault;
use atelier_sync::{CreateKnowledgeShareOptions, CreatedShareLink, RemoteSyncClient};
use atelier_sync_proto::{ShareBundlePayload, ShareHighlight, ShareMode, ShareSummaryDto};
use chrono::{Local, Utc};
use gpui::prelude::FluentBuilder as _;
use gpui::*;
use gpui_component::input::InputState;
use gpui_component::{h_flex, v_flex};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use uuid::Uuid;

pub enum ShareDrawerEvent {
    Created {
        result: Result<CreatedShareLink, String>,
    },
    Updated {
        share_id: String,
        result: Result<(), String>,
    },
    ListLoaded {
        result: Result<Vec<ShareSummaryDto>, String>,
    },
    Revoked {
        share_id: String,
        result: Result<(), String>,
    },
}

pub struct KnowledgeShareState {
    pub mode: ShareMode,
    pub code_input: Entity<InputState>,
    pub recipient_input: Entity<InputState>,
    pub expiry_idx: usize, // 0=1h, 1=24h, 2=7d, 3=30d, 4=never
    pub burn_after_read: bool,
    pub redact_runbook: bool,
    pub include_highlights: bool,
    pub allow_download: bool,
    pub ai_exclude_confirmed: bool,
    pub busy: bool,
    pub status_msg: String,
    pub last_created: Option<CreatedShareLink>,
    pub shares: Vec<ShareSummaryDto>,
    pub events: Arc<Mutex<Vec<ShareDrawerEvent>>>,
}

impl KnowledgeShareState {
    pub fn new(window: &mut Window, cx: &mut Context<AtelierApp>) -> Self {
        let code_input = cx.new(|cx| {
            InputState::new(window, cx)
                .masked(true)
                .placeholder("访问提取码（留空仅由链接片段加密）")
        });
        let recipient_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("同事账号邮箱（逗号分隔，仅团队定向模式）")
        });
        Self {
            mode: ShareMode::PublicSnapshot,
            code_input,
            recipient_input,
            expiry_idx: 2, // 7 days default
            burn_after_read: false,
            redact_runbook: true,
            include_highlights: true,
            allow_download: true,
            ai_exclude_confirmed: false,
            busy: false,
            status_msg: String::new(),
            last_created: None,
            shares: Vec::new(),
            events: Arc::new(Mutex::new(Vec::new())),
        }
    }

    pub fn expiry_label(&self) -> &'static str {
        match self.expiry_idx {
            0 => "1 小时",
            1 => "24 小时",
            2 => "7 天",
            3 => "30 天",
            _ => "永久有效",
        }
    }

    pub fn expiry_secs(&self) -> Option<u64> {
        match self.expiry_idx {
            0 => Some(3600),
            1 => Some(86_400),
            2 => Some(7 * 86_400),
            3 => Some(30 * 86_400),
            _ => None,
        }
    }
}

pub fn drain_share_events(app: &mut AtelierApp) -> bool {
    let evs: Vec<ShareDrawerEvent> = app
        .knowledge
        .share
        .events
        .lock()
        .map(|mut g| g.drain(..).collect())
        .unwrap_or_default();
    if evs.is_empty() {
        return false;
    }
    for ev in evs {
        app.knowledge.share.busy = false;
        match ev {
            ShareDrawerEvent::Created { result } => match result {
                Ok(created) => {
                    let redact_note = if created.redacted_count > 0 {
                        format!("（已自动脱敏 {} 处内网信息）", created.redacted_count)
                    } else {
                        String::new()
                    };
                    app.knowledge.share.status_msg = format!("安全链接已生成{redact_note}");
                    app.knowledge.share.last_created = Some(created);
                    app.knowledge.share.ai_exclude_confirmed = false;
                }
                Err(err) => {
                    app.knowledge.share.status_msg = format!("生成失败：{err}");
                }
            },
            ShareDrawerEvent::Updated { share_id, result } => match result {
                Ok(()) => {
                    app.knowledge.share.status_msg = format!("已推送最新内容至分享 {share_id}");
                }
                Err(err) => {
                    app.knowledge.share.status_msg = format!("更新分享失败：{err}");
                }
            },
            ShareDrawerEvent::ListLoaded { result } => match result {
                Ok(list) => app.knowledge.share.shares = list,
                Err(err) => app.knowledge.share.status_msg = format!("刷新列表失败：{err}"),
            },
            ShareDrawerEvent::Revoked { share_id, result } => match result {
                Ok(()) => {
                    app.knowledge.share.status_msg = format!("已吊销链接 {share_id}");
                    for s in &mut app.knowledge.share.shares {
                        if s.id == share_id {
                            s.revoked_at = Some(Utc::now());
                        }
                    }
                }
                Err(err) => {
                    app.knowledge.share.status_msg = format!("吊销失败：{err}");
                }
            },
        }
    }
    true
}

pub fn start_create_share_task(app: &mut AtelierApp, cx: &mut Context<AtelierApp>) {
    if app.knowledge.share.busy {
        return;
    }
    let Some(parsed) = app.knowledge.selected_parsed.clone() else {
        app.knowledge.share.status_msg = "请先选择一篇笔记".into();
        cx.notify();
        return;
    };
    let session = match load_server_session_from_vault(&app.vault, &app.config) {
        Ok(s) => s,
        Err(e) => {
            app.knowledge.share.status_msg = e;
            cx.notify();
            return;
        }
    };
    let sh = &app.knowledge.share;
    if parsed.frontmatter.ai_exclude && !sh.ai_exclude_confirmed {
        app.knowledge.share.status_msg =
            "该笔记已标记仅本机隐私隔离，请先勾选下方确认开关后再创建分享".into();
        cx.notify();
        return;
    }
    let scope_id = app
        .config
        .sync
        .active_scope_id
        .as_deref()
        .and_then(|s| Uuid::parse_str(s).ok())
        .unwrap_or(session.personal_scope_id);

    let access_code = {
        let v = sh.code_input.read(cx).value().trim().to_owned();
        if v.is_empty() { None } else { Some(v) }
    };
    let recipients: Vec<String> = sh
        .recipient_input
        .read(cx)
        .value()
        .split([',', ';', ' '])
        .map(str::trim)
        .filter(|s| s.contains('@'))
        .map(str::to_owned)
        .collect();
    if sh.mode == ShareMode::Internal && recipients.is_empty() {
        app.knowledge.share.status_msg = "团队定向分享请至少输入一位同事的账号邮箱".into();
        cx.notify();
        return;
    }

    // Collect referenced local `assets/*` images from Markdown
    let space_root = app.knowledge.active_space().root_dir.clone();
    let local_assets = extract_referenced_local_assets(&parsed.body, &space_root);
    let highlights: Vec<ShareHighlight> = if sh.include_highlights {
        app.knowledge
            .selected_highlights
            .iter()
            .map(|h| ShareHighlight {
                quote: h.quote.clone(),
                color: h.color.as_str().to_owned(),
                note: h.note.clone(),
            })
            .collect()
    } else {
        vec![]
    };

    let opts = CreateKnowledgeShareOptions {
        mode: sh.mode,
        title: parsed.frontmatter.title.clone(),
        markdown: parsed.body.clone(),
        tags: parsed.frontmatter.tags.clone(),
        author_display: app.config.sync.server_email.clone(),
        ai_exclude: parsed.frontmatter.ai_exclude,
        allow_ai_exclude_override: sh.ai_exclude_confirmed,
        redact_runbook: sh.redact_runbook,
        allow_download: sh.allow_download,
        access_code,
        max_views: if sh.burn_after_read { Some(1) } else { None },
        expires_in_secs: sh.expiry_secs(),
        highlights,
        local_assets,
        internal_recipient_emails: recipients,
        share_base_url: Some(app.config.sync.share_base_url.clone()),
        pbkdf2_iterations: None,
    };

    app.knowledge.share.busy = true;
    app.knowledge.share.status_msg = "正在本地加密并生成安全分享链接…".into();
    let net = app.config.network.to_ai_client_config();
    let ev_q = app.knowledge.share.events.clone();
    let wake = app.wake_notify.clone();

    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("share create rt");
        let res = rt.block_on(async {
            let client = RemoteSyncClient::new(&net).map_err(|e| e.to_string())?;
            client
                .create_knowledge_share(&session, scope_id, opts)
                .await
                .map_err(|e| e.to_string())
        });
        if let Ok(mut g) = ev_q.lock() {
            g.push(ShareDrawerEvent::Created { result: res });
        }
        wake.notify_waiters();
    });
    cx.notify();
}

pub fn start_update_live_share_task(app: &mut AtelierApp, cx: &mut Context<AtelierApp>) {
    let Some(created) = app.knowledge.share.last_created.clone() else {
        return;
    };
    if created.mode != ShareMode::PublicLive {
        return;
    }
    let Some(parsed) = app.knowledge.selected_parsed.clone() else {
        return;
    };
    let Ok(session) = load_server_session_from_vault(&app.vault, &app.config) else {
        return;
    };
    let sh = &app.knowledge.share;
    let access_code = {
        let v = sh.code_input.read(cx).value().trim().to_owned();
        if v.is_empty() { None } else { Some(v) }
    };
    let markdown = if sh.redact_runbook {
        atelier_sync_proto::redact_runbook_markdown(&parsed.body).0
    } else {
        parsed.body.clone()
    };
    let bundle = ShareBundlePayload {
        version: 1,
        title: parsed.frontmatter.title,
        markdown,
        tags: parsed.frontmatter.tags,
        updated_at: Utc::now(),
        author_display: app.config.sync.server_email.clone(),
        allow_download: sh.allow_download,
        highlights: vec![],
        assets: vec![],
    };

    app.knowledge.share.busy = true;
    app.knowledge.share.status_msg = "正在推送最新内容至分享链接…".into();
    let net = app.config.network.to_ai_client_config();
    let ev_q = app.knowledge.share.events.clone();
    let wake = app.wake_notify.clone();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("share update rt");
        let res = rt.block_on(async {
            let client = RemoteSyncClient::new(&net).map_err(|e| e.to_string())?;
            client
                .update_live_share(
                    &session,
                    &created.share_id,
                    &created.share_key_b64,
                    access_code.as_deref(),
                    created.access_code_salt_b64.as_deref(),
                    &bundle,
                )
                .await
                .map_err(|e| e.to_string())
        });
        if let Ok(mut g) = ev_q.lock() {
            g.push(ShareDrawerEvent::Updated {
                share_id: created.share_id,
                result: res,
            });
        }
        wake.notify_waiters();
    });
    cx.notify();
}

pub fn start_refresh_shares_task(app: &mut AtelierApp, cx: &mut Context<AtelierApp>) {
    let Ok(session) = load_server_session_from_vault(&app.vault, &app.config) else {
        return;
    };
    let net = app.config.network.to_ai_client_config();
    let ev_q = app.knowledge.share.events.clone();
    let wake = app.wake_notify.clone();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("share list rt");
        let res = rt.block_on(async {
            let client = RemoteSyncClient::new(&net).map_err(|e| e.to_string())?;
            client.list_shares(&session).await.map_err(|e| e.to_string())
        });
        if let Ok(mut g) = ev_q.lock() {
            g.push(ShareDrawerEvent::ListLoaded { result: res });
        }
        wake.notify_waiters();
    });
    cx.notify();
}

pub fn start_revoke_share_task(
    app: &mut AtelierApp,
    share_id: String,
    cx: &mut Context<AtelierApp>,
) {
    let Ok(session) = load_server_session_from_vault(&app.vault, &app.config) else {
        return;
    };
    let net = app.config.network.to_ai_client_config();
    let ev_q = app.knowledge.share.events.clone();
    let wake = app.wake_notify.clone();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("share revoke rt");
        let res = rt.block_on(async {
            let client = RemoteSyncClient::new(&net).map_err(|e| e.to_string())?;
            client
                .revoke_share(&session, &share_id)
                .await
                .map_err(|e| e.to_string())
        });
        if let Ok(mut g) = ev_q.lock() {
            g.push(ShareDrawerEvent::Revoked {
                share_id,
                result: res,
            });
        }
        wake.notify_waiters();
    });
    cx.notify();
}

fn extract_referenced_local_assets(
    markdown: &str,
    space_root: &std::path::Path,
) -> Vec<(String, PathBuf, String)> {
    let mut out = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    let mut rest = markdown;
    while let Some(idx) = rest.find("](") {
        let after = &rest[idx + 2..];
        if let Some(end) = after.find(')') {
            let rel = after[..end].trim();
            if rel.starts_with("assets/") && !rel.contains("..") && seen.insert(rel.to_owned()) {
                let full = space_root.join(rel);
                if full.is_file() {
                    let mime = if rel.ends_with(".png") {
                        "image/png"
                    } else if rel.ends_with(".jpg") || rel.ends_with(".jpeg") {
                        "image/jpeg"
                    } else if rel.ends_with(".webp") {
                        "image/webp"
                    } else if rel.ends_with(".svg") {
                        "image/svg+xml"
                    } else if rel.ends_with(".pdf") {
                        "application/pdf"
                    } else {
                        "application/octet-stream"
                    };
                    out.push((rel.to_owned(), full, mime.to_owned()));
                }
            }
            rest = &after[end + 1..];
        } else {
            break;
        }
    }
    out
}

pub fn render_share_drawer(
    app: &AtelierApp,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    if !app.config.sync.is_server_bound() {
        return v_flex()
            .w_full()
            .gap(px(12.0))
            .child(
                div()
                    .text_size(px(12.0))
                    .line_height(px(18.0))
                    .text_color(pal.text_2)
                    .child("尚未绑定同步服务端。请先前往「设置 → 同步与备份」绑定服务端账号后即可生成零知识安全分享链接。"),
            )
            .child(
                v3_btn("kn-share-go-settings", "前往绑定服务端", Some(Icon::Server), BtnKind::Primary, false, pal)
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.active_settings_tab = SettingsTab::Sync;
                        this.navigate_to(MainSection::Settings, cx);
                    })),
            )
            .into_any_element();
    }

    let sh = &app.knowledge.share;
    let is_ai_exclude = app
        .knowledge
        .selected_parsed
        .as_ref()
        .is_some_and(|p| p.frontmatter.ai_exclude);

    let mode_seg = seg_container(pal)
        .child(
            seg_item("kn-sh-snap", "静态快照", sh.mode == ShareMode::PublicSnapshot, pal)
                .on_click(cx.listener(|this, _, _, cx| {
                    this.knowledge.share.mode = ShareMode::PublicSnapshot;
                    cx.notify();
                })),
        )
        .child(
            seg_item("kn-sh-live", "跟随更新", sh.mode == ShareMode::PublicLive, pal)
                .on_click(cx.listener(|this, _, _, cx| {
                    this.knowledge.share.mode = ShareMode::PublicLive;
                    cx.notify();
                })),
        )
        .child(
            seg_item("kn-sh-int", "团队定向", sh.mode == ShareMode::Internal, pal)
                .on_click(cx.listener(|this, _, _, cx| {
                    this.knowledge.share.mode = ShareMode::Internal;
                    cx.notify();
                })),
        );

    let mut body = v_flex()
        .w_full()
        .gap(px(12.0))
        .child(
            div()
                .text_size(px(12.0))
                .line_height(px(18.0))
                .text_color(pal.text_3)
                .child("内容在本机端到端加密后上传，解密密钥仅留在链接片段（#k=）中，服务端无法读取或搜索。"),
        )
        .child(mode_seg);

    if is_ai_exclude {
        body = body.child(
            v_flex()
                .w_full()
                .p(px(10.0))
                .gap(px(8.0))
                .rounded(dim::RAD_ROW)
                .bg(pal.danger_tint)
                .border_1()
                .border_color(pal.danger.opacity(0.35))
                .child(
                    h_flex()
                        .gap(px(6.0))
                        .items_center()
                        .child(icon_14(Icon::TriangleAlert, pal.danger))
                        .child(
                            div()
                                .text_size(px(12.0))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(pal.text_1)
                                .child("该笔记标记为「仅本机隐私隔离」"),
                        ),
                )
                .child(
                    h_flex()
                        .w_full()
                        .items_center()
                        .justify_between()
                        .child(
                            div()
                                .text_size(px(11.0))
                                .text_color(pal.text_2)
                                .child("确认允许本次外发（组织禁用时服务端仍会拦截）"),
                        )
                        .child(
                            toggle_switch("kn-sh-ai-override", sh.ai_exclude_confirmed, pal)
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.knowledge.share.ai_exclude_confirmed =
                                        !this.knowledge.share.ai_exclude_confirmed;
                                    cx.notify();
                                })),
                        ),
                ),
        );
    }

    if sh.mode == ShareMode::Internal {
        body = body.child(v3_input(&sh.recipient_input, pal.bg_1, false));
    } else {
        body = body.child(v3_input(&sh.code_input, pal.bg_1, false).mask_toggle());
    }

    body = body
        .child(
            h_flex()
                .w_full()
                .items_center()
                .justify_between()
                .child(div().text_size(px(12.0)).text_color(pal.text_2).child("有效期"))
                .child({
                    let opts = [
                        (0usize, "1 小时"),
                        (1, "24 小时"),
                        (2, "7 天"),
                        (3, "30 天"),
                        (4, "永久有效"),
                    ]
                    .into_iter()
                    .map(|(i, lbl)| DropdownItem::new(i, lbl, sh.expiry_idx == i))
                    .collect();
                    ui::v3_select(
                        "kn-sh-exp-dd",
                        sh.expiry_label(),
                        opts,
                        pal,
                        cx,
                        |this, idx, _window, cx| {
                            this.knowledge.share.expiry_idx = idx;
                            cx.notify();
                        },
                    )
                }),
        )
        .child(
            h_flex()
                .w_full()
                .items_center()
                .justify_between()
                .child(div().text_size(px(12.0)).text_color(pal.text_2).child("自动脱敏内网 IP 与口令"))
                .child(
                    toggle_switch("kn-sh-redact", sh.redact_runbook, pal).on_click(cx.listener(
                        |this, _, _, cx| {
                            this.knowledge.share.redact_runbook =
                                !this.knowledge.share.redact_runbook;
                            cx.notify();
                        },
                    )),
                ),
        )
        .child(
            h_flex()
                .w_full()
                .items_center()
                .justify_between()
                .child(div().text_size(px(12.0)).text_color(pal.text_2).child("阅后即焚（仅允许打开 1 次）"))
                .child(
                    toggle_switch("kn-sh-burn", sh.burn_after_read, pal).on_click(cx.listener(
                        |this, _, _, cx| {
                            this.knowledge.share.burn_after_read =
                                !this.knowledge.share.burn_after_read;
                            cx.notify();
                        },
                    )),
                ),
        )
        .child(
            h_flex()
                .w_full()
                .items_center()
                .justify_between()
                .child(div().text_size(px(12.0)).text_color(pal.text_2).child("附带本文划线与批注"))
                .child(
                    toggle_switch("kn-sh-hl", sh.include_highlights, pal).on_click(cx.listener(
                        |this, _, _, cx| {
                            this.knowledge.share.include_highlights =
                                !this.knowledge.share.include_highlights;
                            cx.notify();
                        },
                    )),
                ),
        )
        .child(
            h_flex()
                .w_full()
                .gap(px(8.0))
                .child(
                    v3_btn(
                        "kn-sh-create",
                        if sh.busy { "加密生成中…" } else { "生成安全链接" },
                        Some(Icon::Link),
                        BtnKind::Primary,
                        false,
                        pal,
                    )
                    .when(sh.busy, |el| el.opacity(0.55))
                    .on_click(cx.listener(|this, _, _, cx| {
                        start_create_share_task(this, cx);
                    })),
                )
                .child(
                    v3_btn("kn-sh-refresh", "刷新列表", Some(Icon::Sync), BtnKind::Ghost, false, pal)
                        .on_click(cx.listener(|this, _, _, cx| {
                            start_refresh_shares_task(this, cx);
                        })),
                ),
        );

    if !sh.status_msg.is_empty() {
        let is_err = sh.status_msg.contains("失败") || sh.status_msg.contains("请先");
        body = body.child(
            div()
                .text_size(px(12.0))
                .text_color(if is_err { pal.danger } else { pal.text_2 })
                .child(sh.status_msg.clone()),
        );
    }

    if let Some(ref created) = sh.last_created {
        let url_copy = created.share_url.clone();
        let is_live = created.mode == ShareMode::PublicLive;
        body = body.child(
            v_flex()
                .w_full()
                .p(px(10.0))
                .gap(px(8.0))
                .rounded(dim::RAD_ROW)
                .bg(pal.bg_1)
                .border_1()
                .border_color(pal.accent.opacity(0.45))
                .child(
                    div()
                        .font_family(mono_font_family())
                        .text_size(px(11.0))
                        .text_color(pal.text_1)
                        .child(created.share_url.clone()),
                )
                .child(
                    h_flex()
                        .gap(px(8.0))
                        .child(
                            v3_btn("kn-sh-copy", "复制链接", Some(Icon::Copy), BtnKind::Primary, false, pal)
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    cx.write_to_clipboard(ClipboardItem::new_string(url_copy.clone()));
                                    this.knowledge.share.status_msg = "已复制安全分享链接".into();
                                    cx.notify();
                                })),
                        )
                        .when(is_live, |el| {
                            el.child(
                                v3_btn("kn-sh-push-live", "推送最新内容", Some(Icon::Sync), BtnKind::Secondary, false, pal)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        start_update_live_share_task(this, cx);
                                    })),
                            )
                        }),
                ),
        );
    }

    if !sh.shares.is_empty() {
        let mut list_box = v_flex()
            .w_full()
            .pt(px(8.0))
            .gap(px(6.0))
            .border_t_1()
            .border_color(pal.line)
            .child(
                div()
                    .text_size(px(12.0))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(pal.text_2)
                    .child("已创建的分享链接"),
            );
        for (i, item) in sh.shares.iter().take(15).enumerate() {
            let sid = item.id.clone();
            let revoked = item.revoked_at.is_some();
            list_box = list_box.child(
                h_flex()
                    .w_full()
                    .p(px(8.0))
                    .rounded(dim::RAD_BTN)
                    .bg(pal.bg_1)
                    .items_center()
                    .gap(px(6.0))
                    .child(
                        v_flex()
                            .flex_1()
                            .min_w_0()
                            .child(
                                div()
                                    .font_family(mono_font_family())
                                    .text_size(px(11.0))
                                    .text_color(if revoked { pal.text_3 } else { pal.text_1 })
                                    .truncate()
                                    .child(format!(
                                        "{}{}",
                                        item.id,
                                        if revoked { " · 已吊销" } else { "" }
                                    )),
                            )
                            .child(
                                div()
                                    .text_size(px(11.0))
                                    .text_color(pal.text_3)
                                    .child(format!(
                                        "浏览 {}{} · {}",
                                        item.view_count,
                                        item.max_views.map(|m| format!("/{m}")).unwrap_or_default(),
                                        item.created_at.with_timezone(&Local).format("%m-%d %H:%M")
                                    )),
                            ),
                    )
                    .when(!revoked, |el| {
                        el.child(
                            v3_btn(("kn-sh-revoke", i), "吊销", None, BtnKind::Danger, false, pal)
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    start_revoke_share_task(this, sid.clone(), cx);
                                })),
                        )
                    }),
            );
        }
        body = body.child(list_box);
    }

    body.into_any_element()
}
