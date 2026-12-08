//! Background async tasks for Knowledge Hub:
//! - SSRF-guarded URL clipping & Re-sync (honoring `NetworkProfile` proxy + custom CA)
//! - RSS/Atom single sync, backfill recent N items, and batch sync (with custom CA support)
//! - Incremental BLAKE3 embedding index build (`ai_exclude` hard guard)
//! - Hybrid RRF search
//! - Scoped RAG Q&A (Current Document vs Whole Space, strict `ai_exclude` enforcement)

use super::{KnowledgeAsyncEvent, KnowledgeFilterKind, RagScope};
use crate::app::AtelierApp;
use atelier_ai::{AiProviderKind, EmbeddingRequest, NetworkClientConfig, RemoteAiClient};
use atelier_host_core::TaskStatus;
use atelier_protocol::PermissionScope;
use atelier_vault::{SecretScope, SecretValue};
use gpui::{App, Context, Window};
use mod_knowledge::index::KnowledgeIndex;
use mod_knowledge::ingest::{
    IngestEngine, extract_clipboard_html_fragment, ingest_feed_xml_backfill,
    ingest_feed_xml_to_index, validate_outbound_url,
};
use mod_knowledge::model::KnowledgeSearchHit;
use mod_knowledge::rag::{
    EmbeddingIndexReport, RagAnswer, RagCitation, ask_document_rag, ask_knowledge_rag,
    index_space_embeddings,
};
use std::time::Duration;

pub(super) fn normalize_user_clip_url(raw: &str) -> String {
    let trimmed = raw.trim();
    if !trimmed.is_empty()
        && !trimmed.contains("://")
        && !trimmed.starts_with("javascript:")
        && !trimmed.starts_with("data:")
        && !trimmed.starts_with("file:")
        && trimmed.contains('.')
        && !trimmed.contains(char::is_whitespace)
    {
        format!("https://{trimmed}")
    } else {
        trimmed.to_owned()
    }
}

pub(super) fn is_github_url(url: &str) -> bool {
    reqwest::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()))
        .is_some_and(|h| {
            h == "github.com" || h == "www.github.com" || h == "gist.github.com"
        })
}

fn is_local_ollama_url(base_url: &str) -> bool {
    reqwest::Url::parse(base_url)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()))
        .is_some_and(|h| h == "localhost" || h == "127.0.0.1" || h == "::1" || h == "[::1]")
}

/// Resolves a Remote AI API key from `atelier-vault` under least-privilege `PermissionScope::RemoteAi`,
/// enforcing idle-lock checks and allowing key-less local Ollama (`localhost` / `127.0.0.1`).
fn resolve_ai_api_key_for_profile(
    app: &mut AtelierApp,
    profile: &atelier_ai::AiProviderProfile,
    context_label: &str,
) -> Result<SecretValue, String> {
    let local_ollama = is_local_ollama_url(&profile.base_url);
    match app.vault.lock() {
        Ok(mut v) => {
            v.check_idle_lock();
            if v.is_locked() {
                app.vault_locked = true;
                if local_ollama {
                    return Ok(SecretValue::new("ollama-local"));
                }
                return Err(format!(
                    "保险库已锁定，请前往「设置 → 保险库」解锁后再{context_label}"
                ));
            }
            match v.get_secret_for_module(&profile.api_key_secret_id, &[PermissionScope::RemoteAi])
            {
                Ok(secret) => Ok(secret),
                Err(_) if local_ollama => Ok(SecretValue::new("ollama-local")),
                Err(e) => Err(format!(
                    "无法从保险库读取「{}」的访问密钥，请检查「设置 → AI 服务」配置（{e}）",
                    profile.name
                )),
            }
        }
        Err(_) => Err("保险库暂不可用".into()),
    }
}

/// Resolves the optional GitHub PAT from `atelier-vault` under least-privilege `PermissionScope::KnowledgeDir`.
/// Returns a zeroizing `SecretValue` so plaintext never lands on disk or in logs.
fn resolve_github_pat_from_vault(app: &mut AtelierApp) -> Option<SecretValue> {
    let secret_id = app.config.github_pat_secret_id.as_deref()?.trim().to_owned();
    if secret_id.is_empty() {
        return None;
    }
    let mut vault = app.vault.lock().ok()?;
    vault.check_idle_lock();
    if vault.is_locked() {
        app.vault_locked = true;
        return None;
    }
    vault
        .get_secret_for_module(&secret_id, &[PermissionScope::KnowledgeDir])
        .ok()
}

/// Saves a GitHub Personal Access Token into `atelier-vault` (`SecretScope::Knowledge`)
/// and persists only its opaque `secret_id` in `HostConfig`. Zero plaintext ever hits disk.
pub fn save_github_pat_to_vault(
    app: &mut AtelierApp,
    window: &mut Window,
    cx: &mut Context<AtelierApp>,
) {
    let token = app
        .knowledge
        .github_pat_input
        .read(cx)
        .value()
        .replace(['\r', '\n'], "");
    let token = token.trim().to_owned();
    if token.is_empty() {
        app.knowledge.status_msg = "请先输入 GitHub 个人访问令牌（ghp_ / github_pat_）".into();
        cx.notify();
        return;
    }

    let existing_id = app.config.github_pat_secret_id.clone();
    let res = {
        let Ok(mut vault) = app.vault.lock() else {
            app.knowledge.status_msg = "保险库暂不可用".into();
            cx.notify();
            return;
        };
        vault.check_idle_lock();
        if vault.is_locked() {
            app.vault_locked = true;
            app.knowledge.status_msg = "保险库已锁定，请先前往设置解锁后再保存令牌".into();
            cx.notify();
            return;
        }
        vault.put_secret(
            existing_id,
            "GitHub 剪藏令牌",
            SecretScope::Knowledge,
            SecretValue::new(token),
        )
    };

    match res {
        Ok(meta) => {
            app.config.github_pat_secret_id = Some(meta.id);
            app.save_config();
            app.sync_vault_state();
            app.knowledge
                .github_pat_input
                .update(cx, |i, cx| i.set_value(String::new(), window, cx));
            app.knowledge.github_pat_form_open = false;
            app.knowledge.status_msg = "GitHub 令牌已加密存入保险库（仅知识库可读）".into();
        }
        Err(e) => {
            app.knowledge.status_msg = format!("保存 GitHub 令牌失败：{e}");
        }
    }
    cx.notify();
}

/// Detaches (and removes when Vault is unlocked) the configured GitHub PAT.
pub fn clear_github_pat_from_vault(app: &mut AtelierApp, cx: &mut Context<AtelierApp>) {
    if let Some(secret_id) = app.config.github_pat_secret_id.take() {
        let mut removed_from_vault = false;
        if let Ok(mut vault) = app.vault.lock() {
            vault.check_idle_lock();
            if !vault.is_locked() {
                removed_from_vault = vault.delete_secret(&secret_id).is_ok();
            } else {
                app.vault_locked = true;
            }
        }
        app.save_config();
        app.sync_vault_state();
        app.knowledge.github_pat_form_open = false;
        app.knowledge.status_msg = if removed_from_vault {
            "已移除 GitHub 令牌并从保险库删除".into()
        } else {
            "已解除 GitHub 令牌绑定（解锁保险库后可在「设置 → 保险库」清理旧密钥）".into()
        };
    }
    cx.notify();
}

/// Cross-platform clipboard reader preferring rich HTML (`public.html` on macOS, `CF_HTML` on Windows)
/// via `arboard`, falling back to GPUI plain-text clipboard when no HTML flavor is present.
/// Returns `(content, is_rich_html)`.
pub fn read_clipboard_rich_html(cx: &App) -> Option<(String, bool)> {
    if let Ok(mut cb) = arboard::Clipboard::new()
        && let Ok(raw_html) = cb.get().html()
    {
        let cleaned = extract_clipboard_html_fragment(&raw_html);
        if !cleaned.trim().is_empty() {
            return Some((cleaned, true));
        }
    }
    cx.read_from_clipboard()
        .and_then(|item| item.text())
        .filter(|t| !t.trim().is_empty())
        .map(|t| (t, false))
}

fn build_rss_http_client(net_cfg: &NetworkClientConfig) -> Result<reqwest::Client, String> {
    let builder = atelier_ai::configure_reqwest_client(
        reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::custom(|attempt| {
                if attempt.previous().len() >= 5 {
                    attempt.error("订阅重定向次数过多")
                } else if let Err(e) = validate_outbound_url(attempt.url().as_str(), false) {
                    attempt.error(format!("订阅重定向地址不可访问：{e}"))
                } else {
                    attempt.follow()
                }
            }))
            .user_agent("Atelier-RSS-Ingestor/0.1"),
        net_cfg,
    )
    .map_err(|e| e.to_string())?;
    builder.build().map_err(|e| e.to_string())
}

/// Triggers SSRF-guarded URL clipping from the Clip drawer input.
pub fn start_clip_url_task(app: &mut AtelierApp, cx: &mut Context<AtelierApp>) {
    let raw_url = app
        .knowledge
        .clip_url_input
        .read(cx)
        .value()
        .trim()
        .to_owned();
    start_clip_specific_url_task(app, raw_url, cx);
}

/// Triggers SSRF-guarded URL clipping for any URL (drawer input, GitHub repo radar, etc.)
/// using the Host's `NetworkProfile`, Vault GitHub PAT (`SecretScope::Knowledge`), & `TaskCenter`.
pub fn start_clip_specific_url_task(
    app: &mut AtelierApp,
    raw_url: String,
    cx: &mut Context<AtelierApp>,
) {
    if app.knowledge.clip_busy {
        return;
    }
    let raw_url = normalize_user_clip_url(&raw_url);
    if raw_url.is_empty() {
        app.knowledge.status_msg = "请输入要采集的网页、公众号或 GitHub 链接".into();
        cx.notify();
        return;
    }
    if validate_outbound_url(&raw_url, false).is_err() {
        app.knowledge.status_msg = "该网址不在允许访问范围（仅支持公网 http/https 地址）".into();
        cx.notify();
        return;
    }

    let github_pat = resolve_github_pat_from_vault(app);
    let pat_locked_hint =
        is_github_url(&raw_url) && app.config.github_pat_secret_id.is_some() && github_pat.is_none();

    let task_id = app
        .tasks
        .push_task("mod-knowledge", "网页剪藏", raw_url.clone());
    app.tasks
        .update_task(&task_id, TaskStatus::Running { percent: 25 }, None);
    app.knowledge.clip_busy = true;
    app.knowledge.status_msg = if pat_locked_hint {
        format!("正在抓取 {raw_url}（保险库已锁定，未携带 GitHub 令牌）")
    } else {
        format!("正在抓取 {raw_url}")
    };
    cx.notify();

    let net_cfg = app.config.network.to_ai_client_config();
    let space = app.knowledge.active_space().clone();
    let space_id = space.id.clone();
    let db_path = app.knowledge.cache_root.join(format!("{}.db", space.id));
    let project = app.knowledge.filter_project.clone().unwrap_or_default();
    let localize = app.knowledge.clip_localize_images;
    let events = app.knowledge.async_events.clone();
    let tasks = app.tasks.clone();
    let wake = app.wake_notify.clone();

    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build();
        let outcome: Result<(String, String), String> = match rt {
            Ok(rt) => rt.block_on(async move {
                let engine = IngestEngine::new(&net_cfg).map_err(|e| e.to_string())?;
                let mut idx = KnowledgeIndex::open(space, &db_path).map_err(|e| e.to_string())?;
                let pat_ref = github_pat.as_ref().map(|s| s.expose());
                let doc_id = engine
                    .clip_url_to_index_in_project(&mut idx, &raw_url, &project, pat_ref, localize)
                    .await
                    .map_err(|e| e.to_string())?;
                let title = idx
                    .get_document_body(&doc_id)
                    .ok()
                    .flatten()
                    .map(|(t, _, _)| t)
                    .unwrap_or_else(|| raw_url.clone());
                Ok((doc_id, title))
            }),
            Err(e) => Err(e.to_string()),
        };

        match &outcome {
            Ok((_, title)) => tasks.update_task(
                &task_id,
                TaskStatus::Completed,
                Some(format!("已剪藏落盘：{title}")),
            ),
            Err(e) => tasks.update_task(&task_id, TaskStatus::Failed(e.clone()), None),
        }
        if let Ok(mut g) = events.lock() {
            g.push(KnowledgeAsyncEvent::ClipFinished {
                space_id,
                from_html: false,
                result: outcome,
            });
        }
        wake.notify_waiters();
    });
}

/// Converts pasted rich HTML (e.g. WeChat article copied from browser) into Markdown on a background
/// thread, optionally downloading & localizing embedded images (including `data-src`) into `assets/`.
pub fn start_clip_html_task(app: &mut AtelierApp, cx: &mut Context<AtelierApp>) {
    if app.knowledge.clip_busy {
        return;
    }
    const MAX_CLIP_HTML_BYTES: usize = 4 * 1024 * 1024;
    let raw_html = app
        .knowledge
        .pending_clip_html
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            app.knowledge
                .clip_html_input
                .read(cx)
                .value()
                .trim()
                .to_owned()
        });
    if raw_html.is_empty() {
        app.knowledge.status_msg = "请先粘贴富文本 HTML 或点击「读取剪贴板」".into();
        cx.notify();
        return;
    }
    if raw_html.len() > MAX_CLIP_HTML_BYTES {
        app.knowledge.status_msg = "剪贴板富文本超过 4 MiB 上限，请只复制正文部分后重试".into();
        cx.notify();
        return;
    }
    let title_override = app
        .knowledge
        .clip_html_title_input
        .read(cx)
        .value()
        .trim()
        .to_owned();
    let title_opt = (!title_override.is_empty()).then_some(title_override);
    let project = app.knowledge.filter_project.clone().unwrap_or_default();
    let localize = app.knowledge.clip_localize_images;

    let task_id = app.tasks.push_task(
        "mod-knowledge",
        "富文本剪藏",
        title_opt.clone().unwrap_or_else(|| "剪贴板 HTML 导入".into()),
    );
    app.tasks
        .update_task(&task_id, TaskStatus::Running { percent: 30 }, None);
    app.knowledge.clip_busy = true;
    app.knowledge.status_msg = if localize {
        "正在转换富文本并本地化图片…".into()
    } else {
        "正在转换富文本并落盘…".into()
    };
    cx.notify();

    let net_cfg = app.config.network.to_ai_client_config();
    let space = app.knowledge.active_space().clone();
    let space_id = space.id.clone();
    let db_path = app.knowledge.cache_root.join(format!("{}.db", space.id));
    let events = app.knowledge.async_events.clone();
    let tasks = app.tasks.clone();
    let wake = app.wake_notify.clone();

    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build();
        let outcome: Result<(String, String), String> = match rt {
            Ok(rt) => rt.block_on(async move {
                let engine = IngestEngine::new(&net_cfg).map_err(|e| e.to_string())?;
                let mut idx = KnowledgeIndex::open(space, &db_path).map_err(|e| e.to_string())?;
                engine
                    .clip_html_to_index(&mut idx, title_opt.as_deref(), &raw_html, &project, localize)
                    .await
                    .map_err(|e| e.to_string())
            }),
            Err(e) => Err(e.to_string()),
        };

        match &outcome {
            Ok((_, title)) => tasks.update_task(
                &task_id,
                TaskStatus::Completed,
                Some(format!("已导入：{title}")),
            ),
            Err(e) => tasks.update_task(&task_id, TaskStatus::Failed(e.clone()), None),
        }
        if let Ok(mut g) = events.lock() {
            g.push(KnowledgeAsyncEvent::ClipFinished {
                space_id,
                from_html: true,
                result: outcome,
            });
        }
        wake.notify_waiters();
    });
}

/// Re-fetches the currently selected document's `source_url` while preserving local tags/highlights/metadata.
pub fn start_resync_doc_task(app: &mut AtelierApp, cx: &mut Context<AtelierApp>) {
    if app.knowledge.resync_busy {
        return;
    }
    let (Some(doc_id), Some(parsed)) = (
        app.knowledge.selected_doc_id.clone(),
        app.knowledge.selected_parsed.as_ref(),
    ) else {
        return;
    };
    let source_url = parsed.frontmatter.source_url.trim().to_owned();
    if source_url.is_empty() {
        app.knowledge.status_msg = "当前笔记没有原文链接".into();
        cx.notify();
        return;
    }
    if let Err(e) = validate_outbound_url(&source_url, false) {
        app.knowledge.status_msg = format!("来源地址不可访问：{e}");
        cx.notify();
        return;
    }

    let task_id = app.tasks.push_task(
        "mod-knowledge",
        format!("重新抓取：{}", parsed.frontmatter.title),
        source_url.clone(),
    );
    app.tasks
        .update_task(&task_id, TaskStatus::Running { percent: 30 }, None);
    app.knowledge.resync_busy = true;
    app.knowledge.status_msg = format!("正在重新抓取 {source_url}");
    cx.notify();

    let net_cfg = app.config.network.to_ai_client_config();
    let github_pat = resolve_github_pat_from_vault(app);
    let space = app.knowledge.active_space().clone();
    let space_id = space.id.clone();
    let db_path = app.knowledge.cache_root.join(format!("{}.db", space.id));
    let localize = app.knowledge.clip_localize_images;
    let events = app.knowledge.async_events.clone();
    let tasks = app.tasks.clone();
    let wake = app.wake_notify.clone();

    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build();
        let outcome: Result<String, String> = match rt {
            Ok(rt) => rt.block_on(async {
                let engine = IngestEngine::new(&net_cfg).map_err(|e| e.to_string())?;
                let mut idx = KnowledgeIndex::open(space, &db_path).map_err(|e| e.to_string())?;
                let pat_ref = github_pat.as_ref().map(|s| s.expose());
                engine
                    .resync_document_from_source(&mut idx, &doc_id, pat_ref, localize)
                    .await
                    .map_err(|e| e.to_string())
            }),
            Err(e) => Err(e.to_string()),
        };

        match &outcome {
            Ok(title) => tasks.update_task(
                &task_id,
                TaskStatus::Completed,
                Some(format!("已更新正文：{title}")),
            ),
            Err(e) => tasks.update_task(&task_id, TaskStatus::Failed(e.clone()), None),
        }
        if let Ok(mut g) = events.lock() {
            g.push(KnowledgeAsyncEvent::ResyncFinished {
                space_id,
                doc_id,
                result: outcome,
            });
        }
        wake.notify_waiters();
    });
}

/// Fetches a single RSS/Atom feed honoring `NetworkProfile` (proxy + custom CA) & SSRF guard.
pub fn start_rss_check_task(app: &mut AtelierApp, feed_id: String, cx: &mut Context<AtelierApp>) {
    start_rss_single_inner(app, feed_id, None, cx);
}

/// Explicitly backfills up to `max_items` recent articles from a feed (even when unprimed).
pub fn start_rss_backfill_task(
    app: &mut AtelierApp,
    feed_id: String,
    max_items: usize,
    cx: &mut Context<AtelierApp>,
) {
    start_rss_single_inner(app, feed_id, Some(max_items), cx);
}

fn start_rss_single_inner(
    app: &mut AtelierApp,
    feed_id: String,
    backfill_max: Option<usize>,
    cx: &mut Context<AtelierApp>,
) {
    if app.knowledge.rss_refreshing_all || app.knowledge.rss_busy_feeds.contains(&feed_id) {
        return;
    }
    let Some(mut feed) = app
        .knowledge
        .feeds
        .iter()
        .find(|f| f.id == feed_id)
        .cloned()
    else {
        return;
    };
    if validate_outbound_url(&feed.url, false).is_err() {
        app.knowledge.status_msg = "订阅地址不在允许访问范围（仅支持公网 http/https 地址）".into();
        cx.notify();
        return;
    }

    app.knowledge.rss_busy_feeds.insert(feed_id.clone());
    let action_label = match backfill_max {
        Some(n) => format!("回溯最近 {n} 篇：{}", feed.title),
        None => format!("订阅同步：{}", feed.title),
    };
    let task_id = app
        .tasks
        .push_task("mod-knowledge", action_label, feed.url.clone());
    app.tasks
        .update_task(&task_id, TaskStatus::Running { percent: 30 }, None);
    app.knowledge.status_msg = format!("正在刷新订阅：{}", feed.title);
    cx.notify();

    let net_cfg = app.config.network.to_ai_client_config();
    let space = app.knowledge.active_space().clone();
    let space_id = space.id.clone();
    let db_path = app.knowledge.cache_root.join(format!("{}.db", space.id));
    let events = app.knowledge.async_events.clone();
    let tasks = app.tasks.clone();
    let wake = app.wake_notify.clone();

    std::thread::spawn(move || {
        let was_primed = feed.primed;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build();
        let outcome: Result<usize, String> = match rt {
            Ok(rt) => rt.block_on(async move {
                let client = build_rss_http_client(&net_cfg)?;
                let xml = client
                    .get(&feed.url)
                    .send()
                    .await
                    .map_err(|e| e.to_string())?
                    .error_for_status()
                    .map_err(|e| e.to_string())?
                    .text()
                    .await
                    .map_err(|e| e.to_string())?;
                let mut idx = KnowledgeIndex::open(space, &db_path).map_err(|e| e.to_string())?;
                match backfill_max {
                    Some(n) => {
                        ingest_feed_xml_backfill(&mut idx, &mut feed, &xml, n).map_err(|e| e.to_string())
                    }
                    None => ingest_feed_xml_to_index(&mut idx, &mut feed, &xml).map_err(|e| e.to_string()),
                }
            }),
            Err(e) => Err(e.to_string()),
        };

        let primed_after = match &outcome {
            Ok(_) => true,
            Err(_) => was_primed,
        };
        match &outcome {
            Ok(n) => tasks.update_task(
                &task_id,
                TaskStatus::Completed,
                Some(format!("新增 {n} 篇")),
            ),
            Err(e) => tasks.update_task(&task_id, TaskStatus::Failed(e.clone()), None),
        }
        if let Ok(mut g) = events.lock() {
            g.push(KnowledgeAsyncEvent::RssChecked {
                space_id,
                feed_id,
                primed: primed_after,
                result: outcome,
            });
        }
        wake.notify_waiters();
    });
}

/// Batch-fetches all configured RSS/Atom feeds sequentially under SSRF guard, custom CA & TaskCenter tracking.
pub fn start_rss_check_all_task(app: &mut AtelierApp, cx: &mut Context<AtelierApp>) {
    if app.knowledge.rss_refreshing_all || !app.knowledge.rss_busy_feeds.is_empty() {
        return;
    }
    let feeds = app.knowledge.feeds.clone();
    if feeds.is_empty() {
        app.knowledge.status_msg = "暂无已配置的订阅源".into();
        cx.notify();
        return;
    }

    let total_feeds = feeds.len();
    let task_id = app.tasks.push_task(
        "mod-knowledge",
        format!("批量刷新订阅源 ({total_feeds})"),
        app.knowledge.active_space().name.clone(),
    );
    app.tasks
        .update_task(&task_id, TaskStatus::Running { percent: 10 }, None);
    app.knowledge.rss_refreshing_all = true;
    app.knowledge.status_msg = format!("正在批量刷新 {total_feeds} 个订阅源");
    cx.notify();

    let net_cfg = app.config.network.to_ai_client_config();
    let space = app.knowledge.active_space().clone();
    let space_id = space.id.clone();
    let db_path = app.knowledge.cache_root.join(format!("{}.db", space.id));
    let events = app.knowledge.async_events.clone();
    let tasks = app.tasks.clone();
    let wake = app.wake_notify.clone();

    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build();
        let mut updated_primed: Vec<(String, bool)> = Vec::new();
        let mut total_added = 0usize;
        let mut ok_feeds = 0usize;
        let mut errors: Vec<String> = Vec::new();

        match rt {
            Ok(rt) => rt.block_on(async {
                let client = match build_rss_http_client(&net_cfg) {
                    Ok(c) => c,
                    Err(e) => {
                        errors.push(e);
                        return;
                    }
                };
                let mut idx = match KnowledgeIndex::open(space, &db_path) {
                    Ok(i) => i,
                    Err(e) => {
                        errors.push(e.to_string());
                        return;
                    }
                };

                for (i, mut feed) in feeds.into_iter().enumerate() {
                    let pct = (((i + 1) * 90) / total_feeds.max(1)).clamp(10, 95) as u8;
                    tasks.update_task(
                        &task_id,
                        TaskStatus::Running { percent: pct },
                        Some(format!("正在刷新 {} ({}/{})", feed.title, i + 1, total_feeds)),
                    );
                    if let Err(e) = validate_outbound_url(&feed.url, false) {
                        errors.push(format!("{}: {e}", feed.title));
                        continue;
                    }
                    let resp = match client.get(&feed.url).send().await {
                        Ok(r) => r,
                        Err(e) => {
                            errors.push(format!("{}: {e}", feed.title));
                            continue;
                        }
                    };
                    let xml = match resp.error_for_status() {
                        Ok(ok) => match ok.text().await {
                            Ok(t) => t,
                            Err(e) => {
                                errors.push(format!("{}: {e}", feed.title));
                                continue;
                            }
                        },
                        Err(e) => {
                            errors.push(format!("{}: {e}", feed.title));
                            continue;
                        }
                    };
                    match ingest_feed_xml_to_index(&mut idx, &mut feed, &xml) {
                        Ok(n) => {
                            ok_feeds += 1;
                            total_added += n;
                            updated_primed.push((feed.id.clone(), feed.primed));
                        }
                        Err(e) => {
                            errors.push(format!("{}: {e}", feed.title));
                        }
                    }
                }
            }),
            Err(e) => errors.push(e.to_string()),
        }

        if errors.is_empty() {
            tasks.update_task(
                &task_id,
                TaskStatus::Completed,
                Some(format!("完成 {ok_feeds}/{total_feeds} · 新增 {total_added} 篇")),
            );
        } else if ok_feeds > 0 {
            tasks.update_task(
                &task_id,
                TaskStatus::Completed,
                Some(format!(
                    "成功 {ok_feeds}/{total_feeds} · 新增 {total_added} 篇 · {} 失败",
                    errors.len()
                )),
            );
        } else {
            tasks.update_task(&task_id, TaskStatus::Failed(errors.join("; ")), None);
        }

        if let Ok(mut g) = events.lock() {
            g.push(KnowledgeAsyncEvent::RssAllChecked {
                space_id,
                updated_primed,
                total_added,
                ok_feeds,
                total_feeds,
                errors,
            });
        }
        wake.notify_waiters();
    });
}

/// Incrementally builds semantic embeddings for all non-`ai_exclude` documents in the active Space.
pub fn start_embedding_index_task(app: &mut AtelierApp, cx: &mut Context<AtelierApp>) {
    if app.knowledge.embedding_busy {
        return;
    }

    let eligible_docs = app
        .knowledge
        .all_docs
        .iter()
        .filter(|d| !d.ai_exclude)
        .count();
    if eligible_docs == 0 {
        app.knowledge.status_msg = "当前空间全部为仅本机文档，已禁止远程向量化".into();
        cx.notify();
        return;
    }

    let Some(profile) = app.provider_for_role("embedding") else {
        app.knowledge.status_msg = "未配置向量服务，请前往「设置 → AI 服务」配置".into();
        cx.notify();
        return;
    };
    if profile.kind == AiProviderKind::AnthropicClaude {
        app.knowledge.status_msg = format!(
            "当前语义检索服务「{}」不支持向量化，请在「设置 → AI 服务」选择 OpenAI 兼容或 Gemini",
            profile.name
        );
        cx.notify();
        return;
    }

    let api_key = match resolve_ai_api_key_for_profile(app, &profile, "更新语义索引") {
        Ok(k) => k,
        Err(msg) => {
            app.knowledge.status_msg = msg;
            cx.notify();
            return;
        }
    };

    let space = app.knowledge.active_space().clone();
    let space_id = space.id.clone();
    let task_id = app.tasks.push_task(
        "mod-knowledge",
        format!("构建知识库向量索引 ({})", profile.name),
        space.name.clone(),
    );
    app.tasks.update_task(
        &task_id,
        TaskStatus::Running { percent: 20 },
        Some(format!(
            "待检查 {} 篇公开文档（自动跳过 {} 篇仅本机）",
            eligible_docs, app.knowledge.ai_exclude_count
        )),
    );
    app.knowledge.embedding_busy = true;
    app.knowledge.status_msg = format!(
        "正在更新语义索引（{} · 自动跳过 {} 篇仅本机）",
        profile.name, app.knowledge.ai_exclude_count
    );
    cx.notify();

    let net_cfg = app.config.network.to_ai_client_config();
    let db_path = app.knowledge.cache_root.join(format!("{}.db", space.id));
    let events = app.knowledge.async_events.clone();
    let tasks = app.tasks.clone();
    let wake = app.wake_notify.clone();

    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build();
        let outcome: Result<(EmbeddingIndexReport, (usize, usize)), String> = match rt {
            Ok(rt) => rt.block_on(async {
                let mut idx = KnowledgeIndex::open(space, &db_path).map_err(|e| e.to_string())?;
                let ai = RemoteAiClient::new(&net_cfg).map_err(|e| e.to_string())?;
                tasks.update_task(
                    &task_id,
                    TaskStatus::Running { percent: 55 },
                    Some("正在增量更新变更文档索引".into()),
                );
                let report = index_space_embeddings(&mut idx, &ai, &profile, &api_key)
                    .await
                    .map_err(|e| e.to_string())?;
                let stats = idx.embedding_stats().unwrap_or((0, 0));
                Ok((report, stats))
            }),
            Err(e) => Err(e.to_string()),
        };

        match &outcome {
            Ok((report, stats)) => tasks.update_task(
                &task_id,
                TaskStatus::Completed,
                Some(format!(
                    "已索引 {} 篇 ({} 段) · 复用 {} · 跳过仅本机 {}",
                    stats.0, stats.1, report.skipped_unchanged, report.skipped_private
                )),
            ),
            Err(e) => tasks.update_task(&task_id, TaskStatus::Failed(e.clone()), None),
        }
        if let Ok(mut g) = events.lock() {
            g.push(KnowledgeAsyncEvent::EmbeddingsIndexed {
                space_id,
                result: outcome,
            });
        }
        wake.notify_waiters();
    });
}

/// Runs hybrid RRF search: embeds the search query via `embedding` provider when vectors & key are ready,
/// or seamlessly degrades to local `search_hybrid_hits(query, None, limit)`.
pub fn start_hybrid_search_task(app: &mut AtelierApp, cx: &mut Context<AtelierApp>) {
    let query = app.knowledge.search_query.trim().to_owned();
    if query.is_empty() || !app.knowledge.hybrid_search_enabled {
        return;
    }

    if app.knowledge.filter_kind == KnowledgeFilterKind::AiExcluded
        || app.knowledge.embedding_stats.1 == 0
    {
        app.knowledge.hybrid_hits_cache = None;
        app.knowledge.refresh_visible_docs();
        if app.knowledge.embedding_stats.1 == 0 {
            app.knowledge.status_msg = "尚未构建语义索引，暂以本机全文检索".into();
        }
        cx.notify();
        return;
    }

    let Some(profile) = app
        .provider_for_role("embedding")
        .filter(|p| p.kind != AiProviderKind::AnthropicClaude)
    else {
        app.knowledge.hybrid_hits_cache = None;
        app.knowledge.refresh_visible_docs();
        cx.notify();
        return;
    };

    let Ok(api_key) = resolve_ai_api_key_for_profile(app, &profile, "执行混合检索") else {
        app.knowledge.hybrid_hits_cache = None;
        app.knowledge.refresh_visible_docs();
        app.knowledge.status_msg = "保险库未解锁，混合检索暂使用本机词法".into();
        cx.notify();
        return;
    };

    app.knowledge.hybrid_search_busy = true;
    app.knowledge.status_msg = "正在执行混合检索".into();
    cx.notify();

    let net_cfg = app.config.network.to_ai_client_config();
    let space = app.knowledge.active_space().clone();
    let space_id = space.id.clone();
    let db_path = app.knowledge.cache_root.join(format!("{}.db", space.id));
    let events = app.knowledge.async_events.clone();
    let wake = app.wake_notify.clone();

    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build();
        let result: Result<Vec<KnowledgeSearchHit>, String> = match rt {
            Ok(rt) => rt.block_on(async {
                let idx = KnowledgeIndex::open(space, &db_path).map_err(|e| e.to_string())?;
                let ai = RemoteAiClient::new(&net_cfg).map_err(|e| e.to_string())?;
                let resp = ai
                    .embed(
                        &profile,
                        &api_key,
                        &EmbeddingRequest {
                            inputs: vec![query.clone()],
                            ai_exclude: false,
                        },
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                let qvec = resp.vectors.into_iter().next();
                idx.search_hybrid_hits(&query, qvec.as_deref(), 120)
                    .map_err(|e| e.to_string())
            }),
            Err(e) => Err(e.to_string()),
        };

        if let Ok(mut g) = events.lock() {
            g.push(KnowledgeAsyncEvent::HybridSearchReady {
                space_id,
                query,
                result,
            });
        }
        wake.notify_waiters();
    });
}

/// Runs either local offline search or Remote AI RAG scoped to Current Document or Whole Space,
/// strictly enforcing `ai_exclude` isolation.
pub fn start_rag_query(app: &mut AtelierApp, remote: bool, cx: &mut Context<AtelierApp>) {
    let question = app
        .knowledge
        .rag_question_input
        .read(cx)
        .value()
        .trim()
        .to_owned();
    if question.is_empty() {
        app.knowledge.status_msg = "请输入要提问的内容".into();
        cx.notify();
        return;
    }

    let scope = app.knowledge.rag_scope;
    let current_doc_id = app.knowledge.selected_doc_id.clone();

    if !remote {
        if let Some(idx) = &app.knowledge.index {
            let chunks_res = match (scope, current_doc_id.as_deref()) {
                (RagScope::CurrentDoc, Some(did)) => {
                    idx.search_doc_chunks(did, &question, 6, false, false)
                }
                // Local offline search MUST include `ai_exclude` documents (`for_remote_llm = false`)!
                _ => idx.search_hybrid_rrf(&question, None, 6, false),
            };
            match chunks_res {
                Ok(chunks) => {
                    let citations: Vec<RagCitation> = chunks
                        .into_iter()
                        .map(|(_, doc_id, start_line, raw_text, _)| RagCitation {
                            doc_id,
                            start_line,
                            excerpt: raw_text.chars().take(180).collect(),
                        })
                        .collect();
                    let scope_label = match (scope, current_doc_id.is_some()) {
                        (RagScope::CurrentDoc, true) => "当前笔记",
                        _ => "当前空间",
                    };
                    let answer_markdown = if citations.is_empty() {
                        format!("在{scope_label}中未找到匹配片段")
                    } else {
                        format!(
                            "在{scope_label}中找到 {} 条相关片段，点击下方出处可定位到对应行",
                            citations.len()
                        )
                    };
                    app.knowledge.rag_answer = Some(RagAnswer {
                        answer_markdown,
                        citations,
                        model: format!("本机检索 · {scope_label}"),
                    });
                    app.knowledge.status_msg = "本机检索完成".into();
                }
                Err(e) => {
                    app.knowledge.status_msg = format!("本机检索失败：{e}");
                }
            }
        }
        cx.notify();
        return;
    }

    // Hard privacy check before any remote call
    if scope == RagScope::CurrentDoc {
        let Some(parsed) = app.knowledge.selected_parsed.as_ref() else {
            app.knowledge.status_msg = "请先选择一篇笔记，或切换到「整个空间」提问".into();
            cx.notify();
            return;
        };
        if parsed.frontmatter.ai_exclude {
            app.knowledge.status_msg =
                "当前笔记设为仅本机，严禁发给远程 AI，请改用「本机检索」".into();
            cx.notify();
            return;
        }
    } else {
        let eligible_docs = app
            .knowledge
            .all_docs
            .iter()
            .filter(|d| !d.ai_exclude)
            .count();
        if eligible_docs == 0 {
            app.knowledge.status_msg =
                "当前空间所有笔记均仅存本机，不会发给 AI，请改用本机检索".into();
            cx.notify();
            return;
        }
    }

    let Some(profile) = app.provider_for_role("rag") else {
        app.knowledge.status_msg = "未配置 AI 服务，请前往「设置 → AI 服务」检查".into();
        cx.notify();
        return;
    };

    let api_key = match resolve_ai_api_key_for_profile(app, &profile, "向 AI 提问") {
        Ok(k) => k,
        Err(msg) => {
            app.knowledge.status_msg = msg;
            cx.notify();
            return;
        }
    };

    let scope_desc = if scope == RagScope::CurrentDoc {
        "问这篇"
    } else {
        "问整个空间"
    };
    let task_id = app.tasks.push_task(
        "mod-knowledge",
        format!("{scope_desc} ({})", profile.chat_model),
        question.clone(),
    );
    app.tasks
        .update_task(&task_id, TaskStatus::Running { percent: 20 }, None);
    app.knowledge.rag_busy = true;
    app.knowledge.status_msg = format!(
        "正在向 {} 提问（{scope_desc}）",
        profile.name
    );
    cx.notify();

    let net_cfg = app.config.network.to_ai_client_config();
    let space = app.knowledge.active_space().clone();
    let space_id = space.id.clone();
    let db_path = app.knowledge.cache_root.join(format!("{}.db", space.id));
    let events = app.knowledge.async_events.clone();
    let tasks = app.tasks.clone();
    let wake = app.wake_notify.clone();

    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build();
        let outcome: Result<RagAnswer, String> = match rt {
            Ok(rt) => rt.block_on(async move {
                let idx = KnowledgeIndex::open(space, &db_path).map_err(|e| e.to_string())?;
                let ai = RemoteAiClient::new(&net_cfg).map_err(|e| e.to_string())?;
                match (scope, current_doc_id.as_deref()) {
                    (RagScope::CurrentDoc, Some(did)) => {
                        ask_document_rag(&idx, &ai, &profile, &api_key, did, &question)
                            .await
                            .map_err(|e| e.to_string())
                    }
                    _ => ask_knowledge_rag(&idx, &ai, &profile, &api_key, &question)
                        .await
                        .map_err(|e| e.to_string()),
                }
            }),
            Err(e) => Err(e.to_string()),
        };

        match &outcome {
            Ok(ans) => tasks.update_task(
                &task_id,
                TaskStatus::Completed,
                Some(format!(
                    "引用 {} 处来源 ({})",
                    ans.citations.len(),
                    ans.model
                )),
            ),
            Err(e) => tasks.update_task(&task_id, TaskStatus::Failed(e.clone()), None),
        }
        if let Ok(mut g) = events.lock() {
            g.push(KnowledgeAsyncEvent::RagAnswered {
                space_id,
                scope,
                result: outcome,
            });
        }
        wake.notify_waiters();
    });
}
