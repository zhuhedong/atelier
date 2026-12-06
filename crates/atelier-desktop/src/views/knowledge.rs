//! Track C: Formal GPUI Knowledge Hub view (`views/knowledge.rs`) backed by real `mod-knowledge`.
//!
//! Layout & capabilities (RFC-02 + PLAN.md Track C):
//! - Multi-Space switcher backed by `KnowledgeIndex` (Markdown files in `data_dir/knowledge/<slug>`,
//!   derived SQLite FTS5 index strictly outside synced dirs in `cache_dir/knowledge/<id>.db`).
//! - Classic `zhi-stack` 3-pane layout: Space/Kind/Tag/Project sidebar + CJK weighted search & list
//!   + live Markdown reader/editor with 5-color Text-Quote Anchoring highlights & version snapshots.
//! - Drawers: SSRF-safe URL Clipper (`IngestEngine` + clipboard HTML fallback), RSS/OPML Manager
//!   showing `primed` flood-guard status, and Remote AI RAG Q&A drawer with hard `ai_exclude` guard.
//! - Cross-module executable Runbook dispatch: `atelier:ssh` fills SSH Compose Bar (never auto-Enter);
//!   `atelier:db` stages SQL for Database Studio (Track D) and copies to clipboard.

use crate::app::AtelierApp;
use crate::views::pill;
use atelier_ai::RemoteAiClient;
use atelier_host_core::{AppPaths, TaskStatus};
use atelier_protocol::PermissionScope;
use chrono::Utc;
use gpui::prelude::FluentBuilder as _;
use gpui::*;
use gpui_component::button::{Button, ButtonVariants as _};
use gpui_component::input::{Input, InputEvent, InputState};
use gpui_component::{ActiveTheme as _, Sizable as _, StyledExt as _, h_flex, v_flex};
use mod_knowledge::index::{KnowledgeIndex, sanitize_filename};
use mod_knowledge::ingest::{
    IngestEngine, html_fragment_to_markdown, ingest_feed_xml_to_index, parse_opml,
    validate_outbound_url,
};
use mod_knowledge::markdown::{ParsedDocument, parse_markdown_document};
use mod_knowledge::model::{
    DocVersion, ExecutableSnippet, FeedSubscription, Frontmatter, Highlight, HighlightColor,
    KnowledgeKind, KnowledgeSearchHit, SpaceConfig,
};
use mod_knowledge::rag::{RagAnswer, RagCitation, ask_knowledge_rag};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KnowledgeFilterKind {
    All,
    Note,
    Clip,
    Feed,
    Runbook,
    AiExcluded,
}

impl KnowledgeFilterKind {
    pub const ALL: &'static [(Self, &'static str)] = &[
        (Self::All, "全部文档"),
        (Self::Note, "手写笔记"),
        (Self::Runbook, "可执行 Runbook"),
        (Self::Clip, "网页剪藏"),
        (Self::Feed, "RSS 落盘"),
        (Self::AiExcluded, "仅隐私 (ai_exclude)"),
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KnowledgePaneMode {
    Reader,
    Editor,
    Highlights,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KnowledgeDrawer {
    None,
    ClipUrl,
    RssFeeds,
    RagChat,
}

#[derive(Debug, Clone)]
pub struct KnowledgeDocSummary {
    pub id: String,
    pub rel_path: String,
    pub title: String,
    pub kind: KnowledgeKind,
    pub project: String,
    pub tags: Vec<String>,
    pub ai_exclude: bool,
    pub highlight_count: usize,
    pub snippet_preview: Option<String>,
    pub search_score: Option<f32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MdBlock {
    Heading {
        level: u8,
        text: String,
    },
    Paragraph(String),
    Quote(String),
    ListItem(String),
    Code {
        lang: String,
        code: String,
    },
    RunbookBlock {
        target_app: String,
        title: String,
        code: String,
        confirm_required: bool,
        params: BTreeMap<String, String>,
    },
}

#[derive(Debug, Serialize, Deserialize, Default)]
struct SpacesFile {
    #[serde(default)]
    spaces: Vec<SpaceConfig>,
}

#[derive(Debug, Serialize, Deserialize, Default)]
struct FeedsFile {
    #[serde(default)]
    feeds: Vec<FeedSubscription>,
}

pub enum KnowledgeAsyncEvent {
    ClipFinished {
        result: Result<(String, String), String>,
    },
    RssChecked {
        feed_id: String,
        primed: bool,
        result: Result<usize, String>,
    },
    RagAnswered {
        result: Result<RagAnswer, String>,
    },
}

pub struct KnowledgeViewState {
    pub data_root: PathBuf,
    pub cache_root: PathBuf,
    pub spaces: Vec<SpaceConfig>,
    pub active_space_idx: usize,
    pub index: Option<KnowledgeIndex>,
    pub feeds: Vec<FeedSubscription>,

    // Filters & search
    pub filter_kind: KnowledgeFilterKind,
    pub filter_tag: Option<String>,
    pub filter_project: Option<String>,
    pub search_input: Entity<InputState>,
    pub search_query: String,
    pub last_search_dur: Duration,

    // Cached document list & facets
    pub all_docs: Vec<KnowledgeDocSummary>,
    pub visible_docs: Vec<KnowledgeDocSummary>,
    pub all_tags: Vec<String>,
    pub all_projects: Vec<String>,
    pub ai_exclude_count: usize,
    pub ssh_snippets_cache: Vec<ExecutableSnippet>,

    // Selected document state
    pub selected_doc_id: Option<String>,
    pub selected_rel_path: Option<String>,
    pub selected_parsed: Option<ParsedDocument>,
    pub selected_highlights: Vec<Highlight>,
    pub selected_backlinks: Vec<(String, String)>,
    pub selected_versions: Vec<DocVersion>,

    // Right pane mode & drawers
    pub pane_mode: KnowledgePaneMode,
    pub active_drawer: KnowledgeDrawer,
    pub status_msg: String,

    // Editor inputs
    pub editor_title_input: Entity<InputState>,
    pub editor_tags_input: Entity<InputState>,
    pub editor_project_input: Entity<InputState>,
    pub editor_body_input: Entity<InputState>,
    pub runbook_params_input: Entity<InputState>,

    // Highlights inputs
    pub highlight_color: HighlightColor,
    pub highlight_quote_input: Entity<InputState>,
    pub highlight_note_input: Entity<InputState>,

    // New Space inputs
    pub new_space_open: bool,
    pub new_space_name_input: Entity<InputState>,
    pub new_space_ai_exclude: bool,

    // URL Clipper / Clipboard HTML inputs
    pub clip_url_input: Entity<InputState>,
    pub clip_localize_images: bool,
    pub clip_html_title_input: Entity<InputState>,
    pub clip_html_input: Entity<InputState>,

    // RSS / OPML inputs
    pub rss_title_input: Entity<InputState>,
    pub rss_url_input: Entity<InputState>,
    pub opml_input: Entity<InputState>,

    // RAG Q&A state
    pub rag_question_input: Entity<InputState>,
    pub rag_selected_provider: usize,
    pub rag_answer: Option<RagAnswer>,
    pub rag_busy: bool,

    pub async_events: Arc<Mutex<Vec<KnowledgeAsyncEvent>>>,
    _subscriptions: Vec<Subscription>,
}

impl KnowledgeViewState {
    pub fn new(paths: &AppPaths, window: &mut Window, cx: &mut Context<AtelierApp>) -> Self {
        let data_root = paths.data_dir.join("knowledge");
        let cache_root = paths.cache_dir.join("knowledge");
        let _ = std::fs::create_dir_all(&data_root);
        let _ = std::fs::create_dir_all(&cache_root);

        let spaces = load_or_default_spaces(&data_root);
        let active_space = spaces[0].clone();
        let db_path = cache_root.join(format!("{}.db", active_space.id));
        let (index, status_msg) = match KnowledgeIndex::open(active_space.clone(), &db_path) {
            Ok(mut idx) => {
                let _ = mod_knowledge::seed_starter_space(&mut idx);
                let _ = idx.scan_space();
                let msg = format!(
                    "已加载空间「{}」· 本机 FTS5 派生索引独立存放于缓存目录",
                    active_space.name
                );
                (Some(idx), msg)
            }
            Err(e) => (None, format!("初始化知识库索引失败: {e}")),
        };
        let feeds = load_feeds(&active_space.root_dir);

        let search_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("CJK 加权秒搜：标题 / 标签 / 划线 / 正文...")
        });
        let editor_title_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("文档标题..."));
        let editor_tags_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("标签（英文逗号分隔，如 ops, nginx）")
        });
        let editor_project_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("所属项目（如 trade-core）"));
        let editor_body_input = cx.new(|cx| {
            InputState::new(window, cx).multi_line(true).placeholder(
                "输入 Markdown 正文，支持 [[双链]] 与 ```bash atelier:ssh 可执行 Runbook...",
            )
        });
        let runbook_params_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("可选 Runbook 参数覆写（格式 key=val，如 lines=200, seconds=10）")
        });
        let highlight_quote_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("粘贴要划线的文档原文片段（用于 Text-Quote 锚定）...")
        });
        let highlight_note_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("可选批注（最长 20,000 字符）..."));
        let new_space_name_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("新空间名称（如 工作机密）"));
        let clip_url_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("输入网页 / 微信公众号 / GitHub URL（经 SSRF 守卫校验）...")
        });
        let clip_html_title_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("剪贴板导入标题（可选）"));
        let clip_html_input = cx.new(|cx| {
            InputState::new(window, cx).multi_line(true).placeholder(
                "粘贴 SPA / 需登录页面的富文本 HTML，或点击「读取剪贴板」一键转 Markdown...",
            )
        });
        let rss_title_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("订阅源标题（如 Rust 官方博客）"));
        let rss_url_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("RSS / Atom Feed URL（如 https://blog.rust-lang.org/feed.xml）")
        });
        let opml_input = cx.new(|cx| {
            InputState::new(window, cx)
                .multi_line(true)
                .placeholder("粘贴 OPML XML 批量导入订阅源（默认 primed=false 防历史刷屏）...")
        });
        let rag_question_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("向知识库提问（自动硬过滤 ai_exclude: true 文档）...")
        });

        let sub_search = cx.subscribe(&search_input, |this, input, event: &InputEvent, cx| {
            if matches!(event, InputEvent::Change) {
                this.knowledge.search_query = input.read(cx).value().to_string();
                this.knowledge.refresh_visible_docs();
                cx.notify();
            }
        });

        let mut state = Self {
            data_root,
            cache_root,
            spaces,
            active_space_idx: 0,
            index,
            feeds,
            filter_kind: KnowledgeFilterKind::All,
            filter_tag: None,
            filter_project: None,
            search_input,
            search_query: String::new(),
            last_search_dur: Duration::ZERO,
            all_docs: Vec::new(),
            visible_docs: Vec::new(),
            all_tags: Vec::new(),
            all_projects: Vec::new(),
            ai_exclude_count: 0,
            ssh_snippets_cache: Vec::new(),
            selected_doc_id: None,
            selected_rel_path: None,
            selected_parsed: None,
            selected_highlights: Vec::new(),
            selected_backlinks: Vec::new(),
            selected_versions: Vec::new(),
            pane_mode: KnowledgePaneMode::Reader,
            active_drawer: KnowledgeDrawer::None,
            status_msg,
            editor_title_input,
            editor_tags_input,
            editor_project_input,
            editor_body_input,
            runbook_params_input,
            highlight_color: HighlightColor::Yellow,
            highlight_quote_input,
            highlight_note_input,
            new_space_open: false,
            new_space_name_input,
            new_space_ai_exclude: false,
            clip_url_input,
            clip_localize_images: true,
            clip_html_title_input,
            clip_html_input,
            rss_title_input,
            rss_url_input,
            opml_input,
            rag_question_input,
            rag_selected_provider: 0,
            rag_answer: None,
            rag_busy: false,
            async_events: Arc::new(Mutex::new(Vec::new())),
            _subscriptions: vec![sub_search],
        };

        state.reload_from_index(window, cx);
        state
    }

    pub fn active_space(&self) -> &SpaceConfig {
        &self.spaces[self
            .active_space_idx
            .min(self.spaces.len().saturating_sub(1))]
    }

    pub fn ssh_quick_commands(&self) -> &[ExecutableSnippet] {
        &self.ssh_snippets_cache
    }

    pub fn reload_from_index(&mut self, window: &mut Window, cx: &mut Context<AtelierApp>) {
        self.all_docs.clear();
        let mut tags_set = BTreeSet::new();
        let mut proj_set = BTreeSet::new();
        let mut ai_ex = 0usize;

        if let Some(idx) = &self.index {
            let space_root = idx.space().root_dir.clone();
            let default_ai = idx.space().default_ai_exclude;
            if let Ok(rows) = idx.list_documents() {
                for (id, rel_path, title, kind, project, ai_exclude) in rows {
                    if ai_exclude {
                        ai_ex += 1;
                    }
                    if !project.is_empty() {
                        proj_set.insert(project.clone());
                    }
                    let tags = std::fs::read_to_string(space_root.join(&rel_path))
                        .ok()
                        .map(|raw| {
                            let parsed =
                                parse_markdown_document(&raw, &title, &rel_path, default_ai);
                            parsed.frontmatter.tags
                        })
                        .unwrap_or_default();
                    for t in &tags {
                        tags_set.insert(t.clone());
                    }
                    let highlight_count = idx.list_highlights(&id).map(|v| v.len()).unwrap_or(0);
                    self.all_docs.push(KnowledgeDocSummary {
                        id,
                        rel_path,
                        title,
                        kind,
                        project,
                        tags,
                        ai_exclude,
                        highlight_count,
                        snippet_preview: None,
                        search_score: None,
                    });
                }
            }
            self.ssh_snippets_cache = idx
                .list_snippets()
                .unwrap_or_default()
                .into_iter()
                .filter(|s| s.target_app == "ssh")
                .collect();
        }

        self.all_tags = tags_set.into_iter().collect();
        self.all_projects = proj_set.into_iter().collect();
        self.ai_exclude_count = ai_ex;
        self.refresh_visible_docs();

        let keep_selected = self
            .selected_doc_id
            .as_ref()
            .is_some_and(|id| self.all_docs.iter().any(|d| &d.id == id));
        if keep_selected {
            if let Some(id) = self.selected_doc_id.clone() {
                self.select_document(&id, window, cx);
            }
        } else if let Some(first) = self.visible_docs.first().or_else(|| self.all_docs.first()) {
            let id = first.id.clone();
            self.select_document(&id, window, cx);
        } else {
            self.selected_doc_id = None;
            self.selected_rel_path = None;
            self.selected_parsed = None;
            self.selected_highlights.clear();
            self.selected_backlinks.clear();
            self.selected_versions.clear();
        }
    }

    pub fn refresh_visible_docs(&mut self) {
        let q = self.search_query.trim();
        let started = Instant::now();
        let hits: Option<Vec<KnowledgeSearchHit>> = if q.is_empty() {
            None
        } else {
            self.index
                .as_ref()
                .and_then(|idx| idx.search_lexical(q, 120).ok())
        };
        self.last_search_dur = started.elapsed();

        self.visible_docs = filter_documents(
            &self.all_docs,
            hits.as_deref(),
            self.filter_kind,
            self.filter_tag.as_deref(),
            self.filter_project.as_deref(),
        );
    }

    pub fn select_document(
        &mut self,
        doc_id: &str,
        window: &mut Window,
        cx: &mut Context<AtelierApp>,
    ) {
        let Some(summary) = self.all_docs.iter().find(|d| d.id == doc_id).cloned() else {
            return;
        };
        let Some(idx) = &self.index else {
            return;
        };
        let full_path = idx.space().root_dir.join(&summary.rel_path);
        let parsed = if let Ok(raw) = std::fs::read_to_string(&full_path) {
            parse_markdown_document(
                &raw,
                &summary.title,
                &summary.rel_path,
                idx.space().default_ai_exclude,
            )
        } else if let Ok(Some((title, body, ai_ex))) = idx.get_document_body(doc_id) {
            let mut fm = Frontmatter::new_note(title, &summary.project);
            fm.id = doc_id.to_owned();
            fm.kind = summary.kind;
            fm.ai_exclude = ai_ex;
            fm.tags = summary.tags.clone();
            let raw = mod_knowledge::markdown::serialize_document(&fm, &body);
            parse_markdown_document(&raw, &summary.title, &summary.rel_path, ai_ex)
        } else {
            return;
        };

        let highlights = idx.list_highlights(doc_id).unwrap_or_default();
        let backlinks = idx
            .backlinks_to(&parsed.frontmatter.title)
            .unwrap_or_default();
        let versions = idx.list_versions(doc_id).unwrap_or_default();

        let title_val = parsed.frontmatter.title.clone();
        let tags_val = parsed.frontmatter.tags.join(", ");
        let project_val = parsed.frontmatter.project.clone();
        let body_val = parsed.body.clone();

        self.editor_title_input
            .update(cx, |i, cx| i.set_value(title_val, window, cx));
        self.editor_tags_input
            .update(cx, |i, cx| i.set_value(tags_val, window, cx));
        self.editor_project_input
            .update(cx, |i, cx| i.set_value(project_val, window, cx));
        self.editor_body_input
            .update(cx, |i, cx| i.set_value(body_val, window, cx));

        self.selected_doc_id = Some(doc_id.to_owned());
        self.selected_rel_path = Some(summary.rel_path);
        self.selected_parsed = Some(parsed);
        self.selected_highlights = highlights;
        self.selected_backlinks = backlinks;
        self.selected_versions = versions;
    }

    pub fn select_document_by_title_or_id(
        &mut self,
        target: &str,
        window: &mut Window,
        cx: &mut Context<AtelierApp>,
    ) {
        let needle = target.trim().to_lowercase();
        let found = self
            .all_docs
            .iter()
            .find(|d| d.id.eq_ignore_ascii_case(&needle) || d.title.to_lowercase() == needle)
            .or_else(|| {
                self.all_docs
                    .iter()
                    .find(|d| d.title.to_lowercase().contains(&needle))
            })
            .map(|d| d.id.clone());
        if let Some(id) = found {
            self.pane_mode = KnowledgePaneMode::Reader;
            self.select_document(&id, window, cx);
            self.status_msg = format!("已通过双链/引用跳转至「{target}」");
        } else {
            self.status_msg = format!("未在当前空间找到目标文档「{target}」");
        }
    }

    pub fn switch_space(
        &mut self,
        space_idx: usize,
        window: &mut Window,
        cx: &mut Context<AtelierApp>,
    ) {
        if space_idx >= self.spaces.len() {
            return;
        }
        self.active_space_idx = space_idx;
        let space = self.spaces[space_idx].clone();
        let db_path = self.cache_root.join(format!("{}.db", space.id));
        match KnowledgeIndex::open(space.clone(), &db_path) {
            Ok(mut idx) => {
                if space_idx == 0 {
                    let _ = mod_knowledge::seed_starter_space(&mut idx);
                }
                let _ = idx.scan_space();
                self.index = Some(idx);
                self.feeds = load_feeds(&space.root_dir);
                self.selected_doc_id = None;
                self.filter_tag = None;
                self.filter_project = None;
                self.rag_answer = None;
                self.status_msg = format!(
                    "已切换空间「{}」（默认 ai_exclude={}）",
                    space.name, space.default_ai_exclude
                );
                self.reload_from_index(window, cx);
            }
            Err(e) => {
                self.status_msg = format!("切换空间失败: {e}");
            }
        }
    }

    pub fn create_space(&mut self, window: &mut Window, cx: &mut Context<AtelierApp>) {
        let name = self.new_space_name_input.read(cx).value().trim().to_owned();
        if name.is_empty() {
            self.status_msg = "请输入新空间名称".into();
            return;
        }
        let slug = sanitize_filename(&name).to_lowercase();
        let root_dir = self.data_root.join(format!(
            "{slug}-{}",
            &uuid::Uuid::new_v4().simple().to_string()[..6]
        ));
        let mut cfg = SpaceConfig::default_at(root_dir, name.clone());
        cfg.default_ai_exclude = self.new_space_ai_exclude;
        self.spaces.push(cfg);
        let _ = save_spaces(&self.data_root, &self.spaces);
        self.new_space_name_input
            .update(cx, |i, cx| i.set_value(String::new(), window, cx));
        self.new_space_open = false;
        let idx = self.spaces.len() - 1;
        self.switch_space(idx, window, cx);
    }

    pub fn rescan_space(&mut self, window: &mut Window, cx: &mut Context<AtelierApp>) {
        if let Some(idx) = &mut self.index {
            match idx.scan_space() {
                Ok(n) => {
                    self.status_msg = format!("扫描完成：更新/新增索引 {n} 篇 .md 文档");
                }
                Err(e) => {
                    self.status_msg = format!("扫描空间失败: {e}");
                }
            }
        }
        self.reload_from_index(window, cx);
    }

    pub fn create_document(
        &mut self,
        kind: KnowledgeKind,
        window: &mut Window,
        cx: &mut Context<AtelierApp>,
    ) {
        let Some(idx) = &mut self.index else {
            return;
        };
        let default_ai = idx.space().default_ai_exclude;
        let (title, rel_dir, body, tags) = if kind == KnowledgeKind::Runbook {
            (
                format!("新建运维 Runbook {}", Utc::now().format("%m-%d %H:%M")),
                "runbooks",
                "# 运维排查步骤\n\n```bash atelier:ssh name=\"查看服务状态\" confirm=false\nsystemctl status {{service:nginx}} --no-pager\n```\n\n```sql atelier:db name=\"查看连接数\" confirm=false\nSELECT count(*) FROM pg_stat_activity;\n```\n"
                    .to_string(),
                vec!["runbook".into(), "ops".into()],
            )
        } else {
            (
                format!("新建笔记 {}", Utc::now().format("%m-%d %H:%M")),
                "notes",
                "# 新建笔记\n\n支持 `[[双链]]`、5 色划线批注与 CJK 实时检索。\n".to_string(),
                vec!["note".into()],
            )
        };

        let mut fm = Frontmatter::new_note(&title, "");
        fm.kind = kind;
        fm.ai_exclude = default_ai;
        fm.tags = tags;
        if kind == KnowledgeKind::Runbook {
            fm.target_app = Some("ssh".into());
        }
        let rel_path = format!(
            "{rel_dir}/{}-{}.md",
            sanitize_filename(&title),
            &fm.id[3..9]
        );
        match idx.write_document(&rel_path, &fm, &body) {
            Ok(doc_id) => {
                self.pane_mode = KnowledgePaneMode::Editor;
                self.status_msg = format!("已创建 {rel_path}");
                self.selected_doc_id = Some(doc_id);
                self.reload_from_index(window, cx);
            }
            Err(e) => {
                self.status_msg = format!("创建文档失败: {e}");
            }
        }
    }

    pub fn save_current_document(&mut self, window: &mut Window, cx: &mut Context<AtelierApp>) {
        let (Some(rel_path), Some(parsed)) =
            (self.selected_rel_path.clone(), self.selected_parsed.clone())
        else {
            return;
        };
        let title = self.editor_title_input.read(cx).value().trim().to_owned();
        let tags_raw = self.editor_tags_input.read(cx).value().to_string();
        let project = self.editor_project_input.read(cx).value().trim().to_owned();
        let body = self.editor_body_input.read(cx).value().to_string();

        let mut fm = parsed.frontmatter;
        if !title.is_empty() {
            fm.title = title;
        }
        fm.project = project;
        fm.tags = tags_raw
            .split([',', '，'])
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect();
        fm.revision += 1;
        fm.updated_at = Utc::now();

        if let Some(idx) = &mut self.index {
            match idx.write_document(&rel_path, &fm, &body) {
                Ok(_) => {
                    self.status_msg = format!(
                        "已原子保存 {}（修订 v{}，已同步 FTS5 与 SSH Runbook 速查库）",
                        rel_path, fm.revision
                    );
                }
                Err(e) => {
                    self.status_msg = format!("保存失败: {e}");
                    return;
                }
            }
        }
        self.reload_from_index(window, cx);
    }

    pub fn toggle_current_ai_exclude(&mut self, window: &mut Window, cx: &mut Context<AtelierApp>) {
        let (Some(rel_path), Some(parsed)) =
            (self.selected_rel_path.clone(), self.selected_parsed.clone())
        else {
            return;
        };
        let mut fm = parsed.frontmatter;
        fm.ai_exclude = !fm.ai_exclude;
        fm.revision += 1;
        fm.updated_at = Utc::now();
        let enabled = fm.ai_exclude;
        if let Some(idx) = &mut self.index {
            match idx.write_document(&rel_path, &fm, &parsed.body) {
                Ok(_) => {
                    self.status_msg = if enabled {
                        "已开启 ai_exclude: true — 本笔记严禁进入远程 Embedding / LLM 请求".into()
                    } else {
                        "已设为 ai_exclude: false — 允许参与远程 AI RAG 检索".into()
                    };
                }
                Err(e) => {
                    self.status_msg = format!("更新隐私标记失败: {e}");
                    return;
                }
            }
        }
        self.reload_from_index(window, cx);
    }

    pub fn export_current_zip(&mut self) {
        let (Some(doc_id), Some(parsed), Some(idx)) = (
            self.selected_doc_id.as_deref(),
            self.selected_parsed.as_ref(),
            self.index.as_ref(),
        ) else {
            return;
        };
        let export_dir = self.data_root.join("exports");
        let _ = std::fs::create_dir_all(&export_dir);
        let dest = export_dir.join(format!(
            "{}-{}.zip",
            sanitize_filename(&parsed.frontmatter.title),
            Utc::now().format("%Y%m%d_%H%M%S")
        ));
        match idx.export_portable_zip(doc_id, &dest) {
            Ok(()) => {
                self.status_msg = format!("已导出便携包: {}", dest.display());
            }
            Err(e) => {
                self.status_msg = format!("导出 .zip 失败: {e}");
            }
        }
    }

    pub fn add_highlight(&mut self, window: &mut Window, cx: &mut Context<AtelierApp>) {
        let (Some(doc_id), Some(parsed)) =
            (self.selected_doc_id.clone(), self.selected_parsed.as_ref())
        else {
            return;
        };
        let quote = self
            .highlight_quote_input
            .read(cx)
            .value()
            .trim()
            .to_owned();
        let note = self.highlight_note_input.read(cx).value().trim().to_owned();
        if quote.is_empty() {
            self.status_msg = "请输入要划线的原文片段".into();
            return;
        }
        let Some(hl) =
            build_highlight_anchor(&doc_id, &parsed.body, &quote, self.highlight_color, &note)
        else {
            self.status_msg = "未在当前文档正文找到该摘录文本，请复制准确片段".into();
            return;
        };
        if let Some(idx) = &self.index {
            match idx.upsert_highlight(&hl) {
                Ok(()) => {
                    self.highlight_quote_input
                        .update(cx, |i, cx| i.set_value(String::new(), window, cx));
                    self.highlight_note_input
                        .update(cx, |i, cx| i.set_value(String::new(), window, cx));
                    self.status_msg = format!(
                        "已保存 {} 色划线（Text-Quote offset={}，含前后 32 字上下文锚点）",
                        hl.color.as_str(),
                        hl.start_offset
                    );
                }
                Err(e) => {
                    self.status_msg = format!("保存划线失败: {e}");
                    return;
                }
            }
        }
        self.reload_from_index(window, cx);
    }

    pub fn import_clipboard_html(&mut self, window: &mut Window, cx: &mut Context<AtelierApp>) {
        let raw_html = self.clip_html_input.read(cx).value().trim().to_owned();
        if raw_html.is_empty() {
            self.status_msg = "请先粘贴富文本 HTML 或点击「读取系统剪贴板」".into();
            return;
        }
        let title_override = self
            .clip_html_title_input
            .read(cx)
            .value()
            .trim()
            .to_owned();
        let title = if title_override.is_empty() {
            format!("剪贴板剪藏 {}", Utc::now().format("%m-%d %H:%M"))
        } else {
            title_override
        };
        let md = html_fragment_to_markdown(&raw_html);
        if let Some(idx) = &mut self.index {
            let mut fm = Frontmatter::new_note(&title, "");
            fm.kind = KnowledgeKind::Clip;
            fm.category = "clipboard".into();
            fm.tags = vec!["clip".into(), "clipboard".into()];
            fm.ai_exclude = idx.space().default_ai_exclude;
            let month = Utc::now().format("%Y-%m");
            let rel_path = format!(
                "clips/{month}/{}-{}.md",
                sanitize_filename(&title),
                &fm.id[3..9]
            );
            match idx.write_document(&rel_path, &fm, &md) {
                Ok(doc_id) => {
                    self.clip_html_input
                        .update(cx, |i, cx| i.set_value(String::new(), window, cx));
                    self.clip_html_title_input
                        .update(cx, |i, cx| i.set_value(String::new(), window, cx));
                    self.selected_doc_id = Some(doc_id);
                    self.active_drawer = KnowledgeDrawer::None;
                    self.pane_mode = KnowledgePaneMode::Reader;
                    self.status_msg = format!("剪贴板富文本已转 Markdown 入库：{rel_path}");
                }
                Err(e) => {
                    self.status_msg = format!("写入剪藏失败: {e}");
                    return;
                }
            }
        }
        self.reload_from_index(window, cx);
    }

    pub fn add_rss_feed(&mut self, window: &mut Window, cx: &mut Context<AtelierApp>) {
        let title = self.rss_title_input.read(cx).value().trim().to_owned();
        let url = self.rss_url_input.read(cx).value().trim().to_owned();
        if url.is_empty() {
            self.status_msg = "请输入 RSS / Atom Feed URL".into();
            return;
        }
        if let Err(e) = validate_outbound_url(&url, false) {
            self.status_msg = format!("RSS URL 被 SSRF 守卫拦截: {e}");
            return;
        }
        let final_title = if title.is_empty() { url.clone() } else { title };
        let slug = sanitize_filename(&final_title).to_lowercase();
        let feed = FeedSubscription {
            id: format!("feed_{}", &uuid::Uuid::new_v4().simple().to_string()[..10]),
            title: final_title.clone(),
            url,
            slug,
            interval_minutes: 60,
            primed: false,
            auto_embed: false,
        };
        self.feeds.push(feed);
        let _ = save_feeds(&self.active_space().root_dir, &self.feeds);
        self.rss_title_input
            .update(cx, |i, cx| i.set_value(String::new(), window, cx));
        self.rss_url_input
            .update(cx, |i, cx| i.set_value(String::new(), window, cx));
        self.status_msg =
            format!("已添加订阅源「{final_title}」（primed=false，首次巡检仅建基线防历史刷屏）");
    }

    pub fn import_opml(&mut self, window: &mut Window, cx: &mut Context<AtelierApp>) {
        let xml = self.opml_input.read(cx).value().trim().to_owned();
        if xml.is_empty() {
            self.status_msg = "请粘贴 OPML XML 内容".into();
            return;
        }
        match parse_opml(&xml) {
            Ok(imported) => {
                let mut added = 0usize;
                for f in imported {
                    if validate_outbound_url(&f.url, false).is_ok()
                        && !self.feeds.iter().any(|existing| existing.url == f.url)
                    {
                        self.feeds.push(f);
                        added += 1;
                    }
                }
                let _ = save_feeds(&self.active_space().root_dir, &self.feeds);
                self.opml_input
                    .update(cx, |i, cx| i.set_value(String::new(), window, cx));
                self.status_msg =
                    format!("OPML 导入完成：新增 {added} 个订阅源（均默认 primed=false 防洪）");
            }
            Err(e) => {
                self.status_msg = format!("解析 OPML 失败: {e}");
            }
        }
    }

    pub fn drain_async_events(
        &mut self,
        window: &mut Window,
        cx: &mut Context<AtelierApp>,
    ) -> bool {
        let events: Vec<KnowledgeAsyncEvent> = self
            .async_events
            .lock()
            .map(|mut g| g.drain(..).collect())
            .unwrap_or_default();
        if events.is_empty() {
            return false;
        }
        let mut need_reload = false;
        for ev in events {
            match ev {
                KnowledgeAsyncEvent::ClipFinished { result, .. } => match result {
                    Ok((doc_id, title)) => {
                        self.selected_doc_id = Some(doc_id);
                        self.active_drawer = KnowledgeDrawer::None;
                        self.pane_mode = KnowledgePaneMode::Reader;
                        self.status_msg = format!("URL 剪藏成功并已建立索引：「{title}」");
                        need_reload = true;
                    }
                    Err(e) => {
                        self.status_msg =
                            format!("URL 剪藏失败（可改用下方剪贴板 HTML 兜底）: {e}");
                    }
                },
                KnowledgeAsyncEvent::RssChecked {
                    feed_id,
                    primed,
                    result,
                    ..
                } => {
                    if let Some(f) = self.feeds.iter_mut().find(|x| x.id == feed_id) {
                        f.primed = primed;
                    }
                    let _ = save_feeds(&self.active_space().root_dir, &self.feeds);
                    match result {
                        Ok(0) => {
                            self.status_msg =
                                "RSS 巡检完成：已建立 primed 防洪基线或暂无新文章".into();
                        }
                        Ok(n) => {
                            self.status_msg =
                                format!("RSS 巡检完成：自动落盘 {n} 篇新文章到 feeds/");
                            need_reload = true;
                        }
                        Err(e) => {
                            self.status_msg = format!("RSS 拉取失败: {e}");
                        }
                    }
                }
                KnowledgeAsyncEvent::RagAnswered { result, .. } => {
                    self.rag_busy = false;
                    match result {
                        Ok(ans) => {
                            self.status_msg = format!(
                                "RAG 问答完成（模型 {}，引用 {} 处，已硬过滤 {} 篇 ai_exclude 文档）",
                                ans.model,
                                ans.citations.len(),
                                self.ai_exclude_count
                            );
                            self.rag_answer = Some(ans);
                        }
                        Err(e) => {
                            self.status_msg = format!("RAG 问答失败: {e}");
                        }
                    }
                }
            }
        }
        if need_reload {
            self.reload_from_index(window, cx);
        }
        true
    }
}

/// Triggers SSRF-guarded URL clipping on a background thread using the Host's `NetworkProfile` & `TaskCenter`.
pub fn start_clip_url_task(app: &mut AtelierApp, cx: &mut Context<AtelierApp>) {
    let raw_url = app
        .knowledge
        .clip_url_input
        .read(cx)
        .value()
        .trim()
        .to_owned();
    if raw_url.is_empty() {
        app.knowledge.status_msg = "请输入要采集的 URL".into();
        cx.notify();
        return;
    }
    if let Err(e) = validate_outbound_url(&raw_url, false) {
        app.knowledge.status_msg = format!("URL 被 SSRF 守卫拒绝: {e}");
        cx.notify();
        return;
    }

    let task_id = app
        .tasks
        .push_task("mod-knowledge", "URL 网页采集", raw_url.clone());
    app.tasks
        .update_task(&task_id, TaskStatus::Running { percent: 25 }, None);
    app.knowledge.status_msg = format!("正在经 SourceExtractor 抓取 {raw_url} ...");
    cx.notify();

    let net_cfg = app.config.network.to_ai_client_config();
    let space = app.knowledge.active_space().clone();
    let db_path = app.knowledge.cache_root.join(format!("{}.db", space.id));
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
                let doc_id = engine
                    .clip_url_to_index(&mut idx, &raw_url, None, localize)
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
                Some(format!("已剪藏落盘: {title}")),
            ),
            Err(e) => tasks.update_task(&task_id, TaskStatus::Failed(e.clone()), None),
        }
        if let Ok(mut g) = events.lock() {
            g.push(KnowledgeAsyncEvent::ClipFinished { result: outcome });
        }
        wake.notify_waiters();
    });
}

/// Fetches a single RSS/Atom feed honoring `NetworkProfile` & SSRF guard, applying `primed` flood guard.
pub fn start_rss_check_task(app: &mut AtelierApp, feed_id: String, cx: &mut Context<AtelierApp>) {
    let Some(mut feed) = app
        .knowledge
        .feeds
        .iter()
        .find(|f| f.id == feed_id)
        .cloned()
    else {
        return;
    };
    if let Err(e) = validate_outbound_url(&feed.url, false) {
        app.knowledge.status_msg = format!("RSS 源 URL 被 SSRF 守卫拒绝: {e}");
        cx.notify();
        return;
    }

    let task_id = app.tasks.push_task(
        "mod-knowledge",
        format!("RSS 巡检: {}", feed.title),
        feed.url.clone(),
    );
    app.tasks
        .update_task(&task_id, TaskStatus::Running { percent: 30 }, None);
    app.knowledge.status_msg = format!("正在拉取 RSS: {} ...", feed.title);
    cx.notify();

    let net_cfg = app.config.network.to_ai_client_config();
    let space = app.knowledge.active_space().clone();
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
                let mut builder = reqwest::Client::builder()
                    .connect_timeout(Duration::from_secs(15))
                    .timeout(Duration::from_secs(30))
                    .redirect(reqwest::redirect::Policy::custom(|attempt| {
                        if attempt.previous().len() >= 5 {
                            attempt.error("RSS 重定向次数过多")
                        } else if let Err(e) = validate_outbound_url(attempt.url().as_str(), false)
                        {
                            attempt.error(format!("RSS 重定向目标被 SSRF 守卫拒绝: {e}"))
                        } else {
                            attempt.follow()
                        }
                    }))
                    .user_agent("Atelier-RSS-Ingestor/0.1");
                if let Some(p) = net_cfg
                    .proxy_url
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                {
                    builder = builder.proxy(reqwest::Proxy::all(p).map_err(|e| e.to_string())?);
                }
                let client = builder.build().map_err(|e| e.to_string())?;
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
                ingest_feed_xml_to_index(&mut idx, &mut feed, &xml).map_err(|e| e.to_string())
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
                Some(format!("新增落盘 {n} 篇 (primed={primed_after})")),
            ),
            Err(e) => tasks.update_task(&task_id, TaskStatus::Failed(e.clone()), None),
        }
        if let Ok(mut g) = events.lock() {
            g.push(KnowledgeAsyncEvent::RssChecked {
                feed_id,
                primed: primed_after,
                result: outcome,
            });
        }
        wake.notify_waiters();
    });
}

/// Runs either local offline RRF preview (always excluding `ai_exclude`) or full Remote AI RAG via Vault.
pub fn start_rag_query(app: &mut AtelierApp, remote: bool, cx: &mut Context<AtelierApp>) {
    let question = app
        .knowledge
        .rag_question_input
        .read(cx)
        .value()
        .trim()
        .to_owned();
    if question.is_empty() {
        app.knowledge.status_msg = "请输入要向知识库提问的问题".into();
        cx.notify();
        return;
    }

    if !remote {
        if let Some(idx) = &app.knowledge.index {
            match idx.search_hybrid_rrf(&question, None, 6, true) {
                Ok(chunks) => {
                    let citations: Vec<RagCitation> = chunks
                        .into_iter()
                        .map(|(_, doc_id, start_line, raw_text, _)| RagCitation {
                            doc_id,
                            start_line,
                            excerpt: raw_text.chars().take(180).collect(),
                        })
                        .collect();
                    let answer_markdown = if citations.is_empty() {
                        format!(
                            "本地检索未命中可公开片段（已自动硬过滤 {} 篇 `ai_exclude: true` 隐私文档）。",
                            app.knowledge.ai_exclude_count
                        )
                    } else {
                        format!(
                            "离线 RRF 召回 Top {} 条安全参考切片（已硬过滤 {} 篇 `ai_exclude: true` 隐私文档）。点击下方引用即可跳转到对应原文，或解锁 Vault 后调用远程 AI 综合回答。",
                            citations.len(),
                            app.knowledge.ai_exclude_count
                        )
                    };
                    app.knowledge.rag_answer = Some(RagAnswer {
                        answer_markdown,
                        citations,
                        model: "local-rrf-offline".into(),
                    });
                    app.knowledge.status_msg = "本地安全 RRF 检索完成".into();
                }
                Err(e) => {
                    app.knowledge.status_msg = format!("本地检索失败: {e}");
                }
            }
        }
        cx.notify();
        return;
    }

    let eligible_docs = app
        .knowledge
        .all_docs
        .iter()
        .filter(|d| !d.ai_exclude)
        .count();
    if eligible_docs == 0 {
        app.knowledge.status_msg =
            "隐私硬护栏拦截：当前 Space 中全部文档均标记为 ai_exclude=true（或为空），已禁止调用远程 AI；请改用「本地 RRF 检索」".into();
        cx.notify();
        return;
    }

    let Some(profile) = app
        .config
        .ai_providers
        .get(app.knowledge.rag_selected_provider)
        .cloned()
    else {
        app.knowledge.status_msg =
            "未配置远程 AI Provider，请先在「安全与系统 -> 远程 AI 网关」查看".into();
        cx.notify();
        return;
    };

    // Enforce minimal-scope Vault access: only `SecretScope::RemoteAi` is permitted here.
    let api_key = match app.vault.lock() {
        Ok(mut v) => {
            if v.is_locked() {
                app.knowledge.status_msg =
                    "Vault 当前已锁定：请先前往「安全与系统 -> Vault 凭据库」解锁，或使用「本地 RRF 检索」".into();
                cx.notify();
                return;
            }
            match v.get_secret_for_module(&profile.api_key_secret_id, &[PermissionScope::RemoteAi])
            {
                Ok(secret) => secret,
                Err(e) => {
                    app.knowledge.status_msg = format!(
                        "无法按 RemoteAi 最小权限读取凭据 `{}`: {e}",
                        profile.api_key_secret_id
                    );
                    cx.notify();
                    return;
                }
            }
        }
        Err(_) => return,
    };

    let task_id = app.tasks.push_task(
        "mod-knowledge",
        format!("AI RAG 问答 ({})", profile.chat_model),
        question.clone(),
    );
    app.tasks
        .update_task(&task_id, TaskStatus::Running { percent: 20 }, None);
    app.knowledge.rag_busy = true;
    app.knowledge.status_msg = format!(
        "正在调用 {} 生成带引用 RAG 回答（硬过滤 {} 篇 ai_exclude 文档）...",
        profile.name, app.knowledge.ai_exclude_count
    );
    cx.notify();

    let net_cfg = app.config.network.to_ai_client_config();
    let space = app.knowledge.active_space().clone();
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
                ask_knowledge_rag(&idx, &ai, &profile, &api_key, &question)
                    .await
                    .map_err(|e| e.to_string())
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
            g.push(KnowledgeAsyncEvent::RagAnswered { result: outcome });
        }
        wake.notify_waiters();
    });
}

// ============================================================================
// Rendering (`zhi-stack` 3-pane layout + drawers)
// ============================================================================

pub fn render_knowledge(app: &AtelierApp, cx: &mut Context<AtelierApp>) -> AnyElement {
    let theme = cx.theme();
    let border = theme.border;
    let secondary = theme.secondary;
    let muted = theme.muted_foreground;
    let ks = &app.knowledge;

    let left_pane = render_left_sidebar(ks, border, secondary, muted, cx);
    let mid_pane = render_doc_list_pane(ks, border, secondary, muted, cx);
    let right_pane = render_main_doc_pane(ks, border, secondary, muted, cx);

    let mut row = h_flex()
        .size_full()
        .overflow_hidden()
        .child(left_pane)
        .child(mid_pane)
        .child(right_pane);

    if ks.active_drawer != KnowledgeDrawer::None {
        row = row.child(render_drawer(app, border, secondary, muted, cx));
    }

    row.into_any_element()
}

fn render_left_sidebar(
    ks: &KnowledgeViewState,
    border: Hsla,
    secondary: Hsla,
    muted: Hsla,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let mut spaces_col = v_flex().w_full().gap_1();
    for (i, sp) in ks.spaces.iter().enumerate() {
        let active = i == ks.active_space_idx;
        let label = if sp.default_ai_exclude {
            format!("{} [隐私]", sp.name)
        } else {
            sp.name.clone()
        };
        let mut btn = Button::new(("kn-space", i))
            .w_full()
            .xsmall()
            .label(label)
            .on_click(cx.listener(move |this, _, window, cx| {
                this.knowledge.switch_space(i, window, cx);
                cx.notify();
            }));
        btn = if active { btn.primary() } else { btn.ghost() };
        spaces_col = spaces_col.child(btn);
    }

    let mut kind_col = v_flex().w_full().gap_1();
    for &(fk, label) in KnowledgeFilterKind::ALL {
        let active = ks.filter_kind == fk;
        let count = count_for_filter(&ks.all_docs, fk);
        let mut btn = Button::new(SharedString::from(format!("kn-fk-{fk:?}")))
            .w_full()
            .xsmall()
            .label(format!("{label} ({count})"))
            .on_click(cx.listener(move |this, _, _, cx| {
                this.knowledge.filter_kind = fk;
                this.knowledge.refresh_visible_docs();
                cx.notify();
            }));
        btn = if active { btn.primary() } else { btn.ghost() };
        kind_col = kind_col.child(btn);
    }

    let mut tags_wrap = h_flex().w_full().flex_wrap().gap_1();
    for (i, tag) in ks.all_tags.iter().take(24).enumerate() {
        let active = ks.filter_tag.as_deref() == Some(tag.as_str());
        let tag_cl = tag.clone();
        let mut btn = Button::new(("kn-tag", i))
            .xsmall()
            .label(format!("#{tag}"))
            .on_click(cx.listener(move |this, _, _, cx| {
                if this.knowledge.filter_tag.as_deref() == Some(tag_cl.as_str()) {
                    this.knowledge.filter_tag = None;
                } else {
                    this.knowledge.filter_tag = Some(tag_cl.clone());
                }
                this.knowledge.refresh_visible_docs();
                cx.notify();
            }));
        btn = if active { btn.primary() } else { btn.outline() };
        tags_wrap = tags_wrap.child(btn);
    }

    let mut proj_wrap = h_flex().w_full().flex_wrap().gap_1();
    for (i, proj) in ks.all_projects.iter().enumerate() {
        let active = ks.filter_project.as_deref() == Some(proj.as_str());
        let p_cl = proj.clone();
        let mut btn = Button::new(("kn-proj", i))
            .xsmall()
            .label(proj.clone())
            .on_click(cx.listener(move |this, _, _, cx| {
                if this.knowledge.filter_project.as_deref() == Some(p_cl.as_str()) {
                    this.knowledge.filter_project = None;
                } else {
                    this.knowledge.filter_project = Some(p_cl.clone());
                }
                this.knowledge.refresh_visible_docs();
                cx.notify();
            }));
        btn = if active { btn.primary() } else { btn.outline() };
        proj_wrap = proj_wrap.child(btn);
    }

    let drawer_btn = |id: &'static str,
                      label: &'static str,
                      d: KnowledgeDrawer,
                      cx: &mut Context<AtelierApp>| {
        let active = ks.active_drawer == d;
        let mut b = Button::new(id)
            .w_full()
            .xsmall()
            .label(label)
            .on_click(cx.listener(move |this, _, _, cx| {
                this.knowledge.active_drawer = if this.knowledge.active_drawer == d {
                    KnowledgeDrawer::None
                } else {
                    d
                };
                cx.notify();
            }));
        b = if active { b.primary() } else { b.outline() };
        b
    };

    let mut sidebar = v_flex()
        .id("kn-left-sidebar")
        .w(px(216.0))
        .h_full()
        .p_3()
        .gap_3()
        .bg(secondary)
        .border_r_1()
        .border_color(border)
        .overflow_y_scroll()
        .child(
            h_flex()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .text_xs()
                        .font_semibold()
                        .text_color(muted)
                        .child("知识空间 (SPACES)"),
                )
                .child(
                    h_flex()
                        .gap_1()
                        .child(
                            Button::new("kn-new-space-toggle")
                                .xsmall()
                                .ghost()
                                .label("+")
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.knowledge.new_space_open = !this.knowledge.new_space_open;
                                    cx.notify();
                                })),
                        )
                        .child(
                            Button::new("kn-rescan")
                                .xsmall()
                                .ghost()
                                .label("刷新")
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.knowledge.rescan_space(window, cx);
                                    cx.notify();
                                })),
                        ),
                ),
        )
        .child(spaces_col);

    if ks.new_space_open {
        sidebar = sidebar.child(
            v_flex()
                .p_2()
                .gap_2()
                .rounded_md()
                .border_1()
                .border_color(border)
                .child(Input::new(&ks.new_space_name_input))
                .child(
                    h_flex()
                        .gap_1()
                        .child(
                            Button::new("kn-new-space-ai")
                                .xsmall()
                                .outline()
                                .label(if ks.new_space_ai_exclude {
                                    "默认 ai_exclude: 开"
                                } else {
                                    "默认 ai_exclude: 关"
                                })
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.knowledge.new_space_ai_exclude =
                                        !this.knowledge.new_space_ai_exclude;
                                    cx.notify();
                                })),
                        )
                        .child(
                            Button::new("kn-new-space-ok")
                                .xsmall()
                                .primary()
                                .label("创建")
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.knowledge.create_space(window, cx);
                                    cx.notify();
                                })),
                        ),
                ),
        );
    }

    sidebar
        .child(
            div()
                .text_xs()
                .font_semibold()
                .text_color(muted)
                .child("类型筛选"),
        )
        .child(kind_col)
        .child(
            div()
                .text_xs()
                .font_semibold()
                .text_color(muted)
                .child("采集与 AI 工具"),
        )
        .child(
            v_flex()
                .gap_1()
                .child(drawer_btn(
                    "kn-dr-clip",
                    "URL 剪藏 / 剪贴板 HTML",
                    KnowledgeDrawer::ClipUrl,
                    cx,
                ))
                .child(drawer_btn(
                    "kn-dr-rss",
                    "RSS / OPML 订阅源",
                    KnowledgeDrawer::RssFeeds,
                    cx,
                ))
                .child(drawer_btn(
                    "kn-dr-rag",
                    "AI RAG 知识库问答",
                    KnowledgeDrawer::RagChat,
                    cx,
                )),
        )
        .child(
            div()
                .text_xs()
                .font_semibold()
                .text_color(muted)
                .child("项目"),
        )
        .child(proj_wrap)
        .child(
            div()
                .text_xs()
                .font_semibold()
                .text_color(muted)
                .child("标签"),
        )
        .child(tags_wrap)
        .into_any_element()
}

fn render_doc_list_pane(
    ks: &KnowledgeViewState,
    border: Hsla,
    secondary: Hsla,
    muted: Hsla,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let mut cards = v_flex().w_full().gap_1().p_2();
    if ks.visible_docs.is_empty() {
        cards = cards.child(
            div()
                .p_4()
                .text_xs()
                .text_color(muted)
                .child("当前筛选条件下暂无文档，可清空搜索或新建笔记/Runbook。"),
        );
    } else {
        for (i, doc) in ks.visible_docs.iter().enumerate() {
            let selected = ks.selected_doc_id.as_deref() == Some(doc.id.as_str());
            let doc_id = doc.id.clone();
            let kind_bg = match doc.kind {
                KnowledgeKind::Runbook => rgb(0x0F766E),
                KnowledgeKind::Clip => rgb(0x7C3AED),
                KnowledgeKind::Feed => rgb(0xD97706),
                _ => rgb(0x2563EB),
            };
            let mut card = v_flex()
                .id(("kn-doc-card", i))
                .w_full()
                .p_2()
                .gap_1()
                .rounded_md()
                .border_1()
                .border_color(if selected {
                    rgb(0x2563EB).into()
                } else {
                    border
                })
                .bg(if selected {
                    secondary
                } else {
                    Hsla::transparent_black()
                })
                .cursor_pointer()
                .on_click(cx.listener(move |this, _, window, cx| {
                    this.knowledge.select_document(&doc_id, window, cx);
                    cx.notify();
                }))
                .child(
                    h_flex()
                        .gap_1()
                        .items_center()
                        .child(pill(doc.kind.as_str().to_uppercase(), kind_bg))
                        .when(doc.ai_exclude, |el| {
                            el.child(pill("ai_exclude", rgb(0xDC2626)))
                        })
                        .when(doc.highlight_count > 0, |el| {
                            el.child(pill(format!("划线 {}", doc.highlight_count), rgb(0xA16207)))
                        })
                        .when_some(doc.search_score, |el, score| {
                            el.child(
                                div()
                                    .text_xs()
                                    .text_color(muted)
                                    .child(format!("{score:.0}分")),
                            )
                        }),
                )
                .child(
                    div()
                        .text_sm()
                        .font_semibold()
                        .truncate()
                        .child(doc.title.clone()),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(muted)
                        .truncate()
                        .child(doc.rel_path.clone()),
                );

            if let Some(snip) = &doc.snippet_preview {
                card = card.child(
                    div()
                        .text_xs()
                        .text_color(muted)
                        .truncate()
                        .child(snip.clone()),
                );
            }
            if !doc.tags.is_empty() {
                card = card.child(
                    div().text_xs().text_color(muted).truncate().child(
                        doc.tags
                            .iter()
                            .map(|t| format!("#{t}"))
                            .collect::<Vec<_>>()
                            .join(" "),
                    ),
                );
            }
            cards = cards.child(card);
        }
    }

    v_flex()
        .w(px(284.0))
        .h_full()
        .border_r_1()
        .border_color(border)
        .overflow_hidden()
        .child(
            v_flex()
                .p_3()
                .gap_2()
                .border_b_1()
                .border_color(border)
                .child(Input::new(&ks.search_input).cleanable(true))
                .child(
                    h_flex()
                        .items_center()
                        .justify_between()
                        .child(div().text_xs().text_color(muted).child(format!(
                            "命中 {} / {} 篇 · {:.2} ms",
                            ks.visible_docs.len(),
                            ks.all_docs.len(),
                            ks.last_search_dur.as_secs_f64() * 1000.0
                        )))
                        .child(
                            h_flex()
                                .gap_1()
                                .child(
                                    Button::new("kn-new-note")
                                        .xsmall()
                                        .primary()
                                        .label("+ 笔记")
                                        .on_click(cx.listener(|this, _, window, cx| {
                                            this.knowledge.create_document(
                                                KnowledgeKind::Note,
                                                window,
                                                cx,
                                            );
                                            cx.notify();
                                        })),
                                )
                                .child(
                                    Button::new("kn-new-rb")
                                        .xsmall()
                                        .outline()
                                        .label("+ Runbook")
                                        .on_click(cx.listener(|this, _, window, cx| {
                                            this.knowledge.create_document(
                                                KnowledgeKind::Runbook,
                                                window,
                                                cx,
                                            );
                                            cx.notify();
                                        })),
                                ),
                        ),
                ),
        )
        .child(
            div()
                .id("kn-doc-list-scroll")
                .flex_1()
                .w_full()
                .overflow_y_scroll()
                .child(cards),
        )
        .into_any_element()
}

fn render_main_doc_pane(
    ks: &KnowledgeViewState,
    border: Hsla,
    secondary: Hsla,
    muted: Hsla,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let Some(parsed) = &ks.selected_parsed else {
        return v_flex()
            .flex_1()
            .h_full()
            .p_6()
            .items_center()
            .justify_center()
            .child(
                div()
                    .text_sm()
                    .text_color(muted)
                    .child("在左侧选择一篇文档，或新建笔记 / Runbook"),
            )
            .into_any_element();
    };
    let fm = &parsed.frontmatter;

    let mode_btn =
        |id: &'static str, label: String, m: KnowledgePaneMode, cx: &mut Context<AtelierApp>| {
            let active = ks.pane_mode == m;
            let mut b = Button::new(id).xsmall().label(label).on_click(cx.listener(
                move |this, _, _, cx| {
                    this.knowledge.pane_mode = m;
                    cx.notify();
                },
            ));
            b = if active { b.primary() } else { b.outline() };
            b
        };

    let toolbar = h_flex()
        .w_full()
        .px_4()
        .py_2()
        .gap_2()
        .items_center()
        .border_b_1()
        .border_color(border)
        .bg(secondary)
        .child(mode_btn(
            "kn-mode-read",
            "阅读预览".into(),
            KnowledgePaneMode::Reader,
            cx,
        ))
        .child(mode_btn(
            "kn-mode-edit",
            "源码编辑".into(),
            KnowledgePaneMode::Editor,
            cx,
        ))
        .child(mode_btn(
            "kn-mode-hl",
            format!("5 色划线 ({})", ks.selected_highlights.len()),
            KnowledgePaneMode::Highlights,
            cx,
        ))
        .child(div().flex_1())
        .child(
            Button::new("kn-toggle-ai-ex")
                .xsmall()
                .outline()
                .label(if fm.ai_exclude {
                    "ai_exclude: 已隔离"
                } else {
                    "ai_exclude: 允许 AI"
                })
                .on_click(cx.listener(|this, _, window, cx| {
                    this.knowledge.toggle_current_ai_exclude(window, cx);
                    cx.notify();
                })),
        )
        .child(pill(
            format!("v{} · 快照 {}", fm.revision, ks.selected_versions.len()),
            rgb(0x334155),
        ))
        .child(
            Button::new("kn-export-zip")
                .xsmall()
                .outline()
                .label("导出 .zip")
                .on_click(cx.listener(|this, _, _, cx| {
                    this.knowledge.export_current_zip();
                    cx.notify();
                })),
        );

    let body_area: AnyElement = match ks.pane_mode {
        KnowledgePaneMode::Reader => render_reader_body(ks, parsed, border, secondary, muted, cx),
        KnowledgePaneMode::Editor => render_editor_body(ks, border, muted, cx),
        KnowledgePaneMode::Highlights => {
            render_highlights_body(ks, parsed, border, secondary, muted, cx)
        }
    };

    v_flex()
        .flex_1()
        .h_full()
        .overflow_hidden()
        .child(toolbar)
        .child(
            div()
                .px_4()
                .py_1()
                .border_b_1()
                .border_color(border)
                .text_xs()
                .text_color(muted)
                .truncate()
                .child(ks.status_msg.clone()),
        )
        .child(div().flex_1().w_full().overflow_hidden().child(body_area))
        .into_any_element()
}

fn render_reader_body(
    ks: &KnowledgeViewState,
    parsed: &ParsedDocument,
    border: Hsla,
    secondary: Hsla,
    muted: Hsla,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let fm = &parsed.frontmatter;
    let blocks = parse_markdown_blocks(&parsed.body);

    let mut content = v_flex().w_full().p_5().gap_3();

    // Header + metadata badges
    content = content.child(
        v_flex()
            .gap_2()
            .pb_3()
            .border_b_1()
            .border_color(border)
            .child(
                h_flex()
                    .gap_2()
                    .items_center()
                    .child(div().text_xl().font_bold().child(fm.title.clone()))
                    .when(fm.ai_exclude, |el| {
                        el.child(pill("ai_exclude · 严禁入远程 AI", rgb(0xDC2626)))
                    }),
            )
            .child(
                h_flex()
                    .gap_2()
                    .flex_wrap()
                    .items_center()
                    .child(pill(fm.kind.as_str(), rgb(0x2563EB)))
                    .when(!fm.project.is_empty(), |el| {
                        el.child(pill(format!("项目: {}", fm.project), rgb(0x0F766E)))
                    })
                    .when(!fm.source_url.is_empty(), |el| {
                        el.child(
                            div()
                                .text_xs()
                                .text_color(muted)
                                .child(format!("来源: {}", fm.source_url)),
                        )
                    })
                    .child(div().text_xs().text_color(muted).child(format!(
                        "标签: {}",
                        if fm.tags.is_empty() {
                            "无".into()
                        } else {
                            fm.tags.join(", ")
                        }
                    ))),
            ),
    );

    // Runbook parameter override input bar if this document has executable snippets
    if !parsed.snippets.is_empty() {
        content = content.child(
            h_flex()
                .w_full()
                .p_2()
                .gap_2()
                .items_center()
                .rounded_md()
                .bg(secondary)
                .border_1()
                .border_color(border)
                .child(pill("Runbook 参数覆写", rgb(0x0F766E)))
                .child(
                    div()
                        .flex_1()
                        .child(Input::new(&ks.runbook_params_input).cleanable(true)),
                ),
        );
    }

    // Rendered Markdown blocks
    let mut rb_idx = 0usize;
    for block in blocks {
        match block {
            MdBlock::Heading { level, text } => {
                let el = match level {
                    1 => div().text_lg().font_bold().pt_2().child(text),
                    2 => div().text_base().font_semibold().pt_2().child(text),
                    _ => div().text_sm().font_semibold().pt_1().child(text),
                };
                content = content.child(el);
            }
            MdBlock::Paragraph(text) => {
                content = content.child(div().text_sm().child(text));
            }
            MdBlock::Quote(text) => {
                content = content.child(
                    div()
                        .pl_3()
                        .py_1()
                        .border_l_2()
                        .border_color(rgb(0x2563EB))
                        .text_sm()
                        .text_color(muted)
                        .child(text),
                );
            }
            MdBlock::ListItem(text) => {
                content = content.child(div().pl_3().text_sm().child(format!("• {text}")));
            }
            MdBlock::Code { lang, code } => {
                content = content.child(
                    v_flex()
                        .w_full()
                        .p_3()
                        .gap_1()
                        .rounded_md()
                        .bg(rgb(0x0B1120))
                        .border_1()
                        .border_color(border)
                        .when(!lang.is_empty(), |el| {
                            el.child(div().text_xs().text_color(rgb(0x94A3B8)).child(lang))
                        })
                        .child(div().text_xs().text_color(rgb(0xE2E8F0)).child(code)),
                );
            }
            MdBlock::RunbookBlock {
                target_app,
                title,
                code,
                confirm_required,
                params,
            } => {
                let idx_btn = rb_idx;
                rb_idx += 1;
                let is_ssh = target_app == "ssh";
                let badge_bg = if is_ssh { rgb(0x0F766E) } else { rgb(0x7C3AED) };
                let params_hint = if params.is_empty() {
                    "无参数".to_string()
                } else {
                    params
                        .iter()
                        .map(|(k, v)| format!("{k}={v}"))
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                let title_cl = title.clone();
                let snippet_for_render = ExecutableSnippet {
                    id: format!("rb_{idx_btn}"),
                    doc_id: fm.id.clone(),
                    title: title.clone(),
                    lang: if is_ssh { "bash".into() } else { "sql".into() },
                    target_app: target_app.clone(),
                    code: code.clone(),
                    params: params.clone(),
                    confirm_required,
                    start_line: 1,
                };

                content = content.child(
                    v_flex()
                        .w_full()
                        .p_3()
                        .gap_2()
                        .rounded_md()
                        .bg(secondary)
                        .border_1()
                        .border_color(badge_bg)
                        .child(
                            h_flex()
                                .w_full()
                                .gap_2()
                                .items_center()
                                .child(pill(
                                    if is_ssh { "atelier:ssh" } else { "atelier:db" },
                                    badge_bg,
                                ))
                                .child(div().text_sm().font_semibold().child(title))
                                .when(confirm_required, |el| {
                                    el.child(pill("高危确认", rgb(0xDC2626)))
                                })
                                .child(div().flex_1())
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(muted)
                                        .child(format!("默认参数: {params_hint}")),
                                )
                                .child(if is_ssh {
                                    Button::new(("rb-dispatch-ssh", idx_btn))
                                        .primary()
                                        .xsmall()
                                        .label("▶ 发往 SSH（仅填 Compose Bar）")
                                        .on_click(cx.listener(move |this, _, window, cx| {
                                            let raw_ov = this
                                                .knowledge
                                                .runbook_params_input
                                                .read(cx)
                                                .value()
                                                .to_string();
                                            let overrides = parse_param_overrides(&raw_ov);
                                            let rendered =
                                                snippet_for_render.render_command(&overrides);
                                            this.dispatch_runbook_to_ssh(
                                                &rendered, &title_cl, window, cx,
                                            );
                                        }))
                                } else {
                                    Button::new(("rb-dispatch-db", idx_btn))
                                        .primary()
                                        .xsmall()
                                        .label("▶ 在 DB 打开")
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            let raw_ov = this
                                                .knowledge
                                                .runbook_params_input
                                                .read(cx)
                                                .value()
                                                .to_string();
                                            let overrides = parse_param_overrides(&raw_ov);
                                            let rendered =
                                                snippet_for_render.render_command(&overrides);
                                            this.dispatch_runbook_to_db(&rendered, &title_cl, cx);
                                        }))
                                }),
                        )
                        .child(
                            div()
                                .w_full()
                                .p_2()
                                .rounded_sm()
                                .bg(rgb(0x0B1120))
                                .text_xs()
                                .text_color(rgb(0xE2E8F0))
                                .child(code),
                        ),
                );
            }
        }
    }

    // Outgoing [[wikilinks]] & Backlinks & GitHub Repo Radar
    if !parsed.links.is_empty()
        || !ks.selected_backlinks.is_empty()
        || !parsed.github_repos.is_empty()
    {
        let mut links_row = h_flex().gap_1().flex_wrap().items_center();
        for (i, link) in parsed.links.iter().enumerate() {
            let target = link.target_raw.clone();
            links_row = links_row.child(
                Button::new(("kn-wiki-out", i))
                    .xsmall()
                    .outline()
                    .label(format!("[[{}]]", link.target_raw))
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.knowledge
                            .select_document_by_title_or_id(&target, window, cx);
                        cx.notify();
                    })),
            );
        }
        let mut back_row = h_flex().gap_1().flex_wrap().items_center();
        for (i, (bid, btitle)) in ks.selected_backlinks.iter().enumerate() {
            let bid_cl = bid.clone();
            back_row = back_row.child(
                Button::new(("kn-wiki-back", i))
                    .xsmall()
                    .ghost()
                    .label(format!("← {btitle}"))
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.knowledge.select_document(&bid_cl, window, cx);
                        cx.notify();
                    })),
            );
        }

        let mut footer = v_flex()
            .w_full()
            .p_3()
            .gap_2()
            .rounded_md()
            .bg(secondary)
            .border_1()
            .border_color(border);
        if !parsed.links.is_empty() {
            footer = footer
                .child(
                    div()
                        .text_xs()
                        .font_semibold()
                        .text_color(muted)
                        .child("双链跳转 (WikiLinks)"),
                )
                .child(links_row);
        }
        if !ks.selected_backlinks.is_empty() {
            footer = footer
                .child(
                    div()
                        .text_xs()
                        .font_semibold()
                        .text_color(muted)
                        .child("反向引用 (Backlinks)"),
                )
                .child(back_row);
        }
        if !parsed.github_repos.is_empty() {
            let mut gh_row = h_flex().gap_1().flex_wrap();
            for repo in &parsed.github_repos {
                gh_row = gh_row.child(pill(format!("GitHub: {repo}"), rgb(0x334155)));
            }
            footer = footer
                .child(
                    div()
                        .text_xs()
                        .font_semibold()
                        .text_color(muted)
                        .child("自动发现的 GitHub 仓库"),
                )
                .child(gh_row);
        }
        content = content.child(footer);
    }

    div()
        .id("kn-reader-scroll")
        .size_full()
        .overflow_y_scroll()
        .child(content)
        .into_any_element()
}

fn render_editor_body(
    ks: &KnowledgeViewState,
    _border: Hsla,
    muted: Hsla,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    v_flex()
        .size_full()
        .p_4()
        .gap_3()
        .child(
            h_flex()
                .gap_2()
                .items_center()
                .child(div().flex_1().child(Input::new(&ks.editor_title_input)))
                .child(div().w(px(150.0)).child(Input::new(&ks.editor_project_input)))
                .child(div().w(px(210.0)).child(Input::new(&ks.editor_tags_input)))
                .child(
                    Button::new("kn-save-doc")
                        .primary()
                        .small()
                        .label("保存并重建索引")
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.knowledge.save_current_document(window, cx);
                            cx.notify();
                        })),
                ),
        )
        .child(div().text_xs().text_color(muted).child(
            "提示：保存会自动写入纯 .md 文件、记录版本快照，并实时更新 FTS5 与 SSH Quick Command Bar。",
        ))
        .child(div().flex_1().w_full().child(Input::new(&ks.editor_body_input).h_full()))
        .into_any_element()
}

fn render_highlights_body(
    ks: &KnowledgeViewState,
    parsed: &ParsedDocument,
    border: Hsla,
    secondary: Hsla,
    muted: Hsla,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let colors = [
        (HighlightColor::Yellow, "黄", rgb(0xCA8A04)),
        (HighlightColor::Green, "绿", rgb(0x15803D)),
        (HighlightColor::Blue, "蓝", rgb(0x2563EB)),
        (HighlightColor::Pink, "粉", rgb(0xDB2777)),
        (HighlightColor::Purple, "紫", rgb(0x7C3AED)),
    ];
    let mut color_row = h_flex().gap_1().items_center();
    for (c, label, rgba) in colors {
        let active = ks.highlight_color == c;
        let mut b = Button::new(SharedString::from(format!("kn-hlc-{c:?}")))
            .xsmall()
            .label(label)
            .on_click(cx.listener(move |this, _, _, cx| {
                this.knowledge.highlight_color = c;
                cx.notify();
            }));
        b = if active { b.primary() } else { b.outline() };
        color_row = color_row
            .child(b)
            .child(div().w(px(6.0)).h(px(6.0)).rounded_full().bg(rgba));
    }

    let mut list = v_flex().w_full().gap_2();
    if ks.selected_highlights.is_empty() {
        list = list.child(div().p_3().text_xs().text_color(muted).child(
            "当前文档暂无划线批注。在上方粘贴原文片段并选择 5 色之一即可创建 Text-Quote 锚定划线。",
        ));
    } else {
        for (i, hl) in ks.selected_highlights.iter().enumerate() {
            let col_rgb = highlight_rgb(hl.color);
            let anchored = hl.reanchor(&parsed.body).is_some();
            list = list.child(
                v_flex()
                    .id(("kn-hl-card", i))
                    .w_full()
                    .p_3()
                    .gap_1()
                    .rounded_md()
                    .bg(secondary)
                    .border_l_4()
                    .border_color(col_rgb)
                    .child(
                        h_flex()
                            .gap_2()
                            .items_center()
                            .child(pill(hl.color.as_str(), col_rgb))
                            .child(pill(
                                if anchored {
                                    "Text-Quote 已精准锚定"
                                } else {
                                    "原文已变动·待重定位"
                                },
                                if anchored {
                                    rgb(0x15803D)
                                } else {
                                    rgb(0xD97706)
                                },
                            ))
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(muted)
                                    .child(format!("offset {}", hl.start_offset)),
                            ),
                    )
                    .child(
                        div()
                            .text_sm()
                            .font_semibold()
                            .child(format!("“{}”", hl.quote)),
                    )
                    .when(!hl.note.is_empty(), |el| {
                        el.child(
                            div()
                                .text_xs()
                                .text_color(muted)
                                .child(format!("批注: {}", hl.note)),
                        )
                    }),
            );
        }
    }

    v_flex()
        .id("kn-hl-scroll")
        .size_full()
        .p_4()
        .gap_3()
        .overflow_y_scroll()
        .child(
            v_flex()
                .p_3()
                .gap_2()
                .rounded_md()
                .bg(secondary)
                .border_1()
                .border_color(border)
                .child(
                    div()
                        .text_sm()
                        .font_semibold()
                        .child("新建 5 色 Text-Quote Anchoring 划线"),
                )
                .child(color_row)
                .child(Input::new(&ks.highlight_quote_input))
                .child(
                    h_flex()
                        .gap_2()
                        .child(div().flex_1().child(Input::new(&ks.highlight_note_input)))
                        .child(
                            Button::new("kn-add-hl")
                                .primary()
                                .small()
                                .label("添加划线")
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.knowledge.add_highlight(window, cx);
                                    cx.notify();
                                })),
                        ),
                ),
        )
        .child(list)
        .into_any_element()
}

fn render_drawer(
    app: &AtelierApp,
    border: Hsla,
    secondary: Hsla,
    muted: Hsla,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let ks = &app.knowledge;
    let title = match ks.active_drawer {
        KnowledgeDrawer::ClipUrl => "URL 一键采集与剪贴板兜底",
        KnowledgeDrawer::RssFeeds => "RSS / Atom 订阅源管理",
        KnowledgeDrawer::RagChat => "远程 AI RAG 问答抽屉",
        KnowledgeDrawer::None => "",
    };

    let body: AnyElement = match ks.active_drawer {
        KnowledgeDrawer::ClipUrl => v_flex()
            .w_full()
            .gap_3()
            .child(div().text_xs().text_color(muted).child(
                "SourceExtractor 自动识别微信公众号（#js_content + data-src 图片本地化）、GitHub API 与普通网页，全程经 SSRF 守卫与主壳 NetworkProfile 校验。",
            ))
            .child(Input::new(&ks.clip_url_input).cleanable(true))
            .child(
                h_flex()
                    .gap_2()
                    .items_center()
                    .child(
                        Button::new("kn-clip-img-toggle")
                            .xsmall()
                            .outline()
                            .label(if ks.clip_localize_images {
                                "图片本地化: 开"
                            } else {
                                "图片本地化: 关"
                            })
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.knowledge.clip_localize_images =
                                    !this.knowledge.clip_localize_images;
                                cx.notify();
                            })),
                    )
                    .child(
                        Button::new("kn-clip-go")
                            .primary()
                            .small()
                            .label("抓取并入库")
                            .on_click(cx.listener(|this, _, _, cx| {
                                start_clip_url_task(this, cx);
                            })),
                    ),
            )
            .child(
                v_flex()
                    .pt_3()
                    .gap_2()
                    .border_t_1()
                    .border_color(border)
                    .child(div().text_xs().font_semibold().child("剪贴板富文本 HTML 兜底（应对 SPA / 登录墙）"))
                    .child(Input::new(&ks.clip_html_title_input))
                    .child(div().h(px(140.0)).child(Input::new(&ks.clip_html_input).h_full()))
                    .child(
                        h_flex()
                            .gap_2()
                            .child(
                                Button::new("kn-clip-read-cb")
                                    .xsmall()
                                    .outline()
                                    .label("读取系统剪贴板")
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        if let Some(txt) =
                                            cx.read_from_clipboard().and_then(|c| c.text())
                                        {
                                            this.knowledge
                                                .clip_html_input
                                                .update(cx, |i, cx| i.set_value(txt, window, cx));
                                            this.knowledge.status_msg =
                                                "已从系统剪贴板读入内容".into();
                                        } else {
                                            this.knowledge.status_msg = "系统剪贴板为空".into();
                                        }
                                        cx.notify();
                                    })),
                            )
                            .child(
                                Button::new("kn-clip-html-go")
                                    .primary()
                                    .xsmall()
                                    .label("HTML 转 Markdown 入库")
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.knowledge.import_clipboard_html(window, cx);
                                        cx.notify();
                                    })),
                            ),
                    ),
            )
            .into_any_element(),

        KnowledgeDrawer::RssFeeds => {
            let mut feed_rows = v_flex().w_full().gap_2();
            if ks.feeds.is_empty() {
                feed_rows = feed_rows.child(
                    div()
                        .text_xs()
                        .text_color(muted)
                        .child("暂无 RSS 订阅源。添加后首次巡检走 primed=false 防洪基线，后续新文章全量自动落盘到 feeds/。"),
                );
            } else {
                for (i, feed) in ks.feeds.iter().enumerate() {
                    let fid = feed.id.clone();
                    feed_rows = feed_rows.child(
                        v_flex()
                            .id(("kn-feed-row", i))
                            .w_full()
                            .p_2()
                            .gap_1()
                            .rounded_md()
                            .border_1()
                            .border_color(border)
                            .child(
                                h_flex()
                                    .gap_1()
                                    .items_center()
                                    .justify_between()
                                    .child(div().text_xs().font_semibold().truncate().child(feed.title.clone()))
                                    .child(pill(
                                        if feed.primed {
                                            "primed=true · 增量落盘"
                                        } else {
                                            "primed=false · 防洪基线"
                                        },
                                        if feed.primed {
                                            rgb(0x15803D)
                                        } else {
                                            rgb(0xD97706)
                                        },
                                    )),
                            )
                            .child(div().text_xs().text_color(muted).truncate().child(feed.url.clone()))
                            .child(
                                h_flex().gap_2().child(
                                    Button::new(("kn-feed-check", i))
                                        .xsmall()
                                        .primary()
                                        .label("立即巡检")
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            start_rss_check_task(this, fid.clone(), cx);
                                        })),
                                ),
                            ),
                    );
                }
            }

            v_flex()
                .w_full()
                .gap_3()
                .child(Input::new(&ks.rss_title_input))
                .child(Input::new(&ks.rss_url_input))
                .child(
                    Button::new("kn-add-rss")
                        .primary()
                        .xsmall()
                        .label("添加 RSS 订阅源")
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.knowledge.add_rss_feed(window, cx);
                            cx.notify();
                        })),
                )
                .child(feed_rows)
                .child(
                    v_flex()
                        .pt_2()
                        .gap_2()
                        .border_t_1()
                        .border_color(border)
                        .child(div().text_xs().font_semibold().child("OPML 批量导入"))
                        .child(div().h(px(90.0)).child(Input::new(&ks.opml_input).h_full()))
                        .child(
                            Button::new("kn-import-opml")
                                .outline()
                                .xsmall()
                                .label("解析并导入 OPML")
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.knowledge.import_opml(window, cx);
                                    cx.notify();
                                })),
                        ),
                )
                .into_any_element()
        }

        KnowledgeDrawer::RagChat => {
            let mut prov_row = h_flex().gap_1().flex_wrap();
            for (i, p) in app.config.ai_providers.iter().enumerate() {
                let active = i == ks.rag_selected_provider;
                let mut b = Button::new(("kn-rag-prov", i))
                    .xsmall()
                    .label(p.name.clone())
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.knowledge.rag_selected_provider = i;
                        cx.notify();
                    }));
                b = if active { b.primary() } else { b.outline() };
                prov_row = prov_row.child(b);
            }

            let mut ans_area = v_flex().w_full().gap_2();
            if let Some(ans) = &ks.rag_answer {
                ans_area = ans_area
                    .child(
                        v_flex()
                            .w_full()
                            .p_3()
                            .gap_1()
                            .rounded_md()
                            .border_1()
                            .border_color(border)
                            .child(pill(format!("Model: {}", ans.model), rgb(0x2563EB)))
                            .child(div().text_xs().child(ans.answer_markdown.clone())),
                    )
                    .child(div().text_xs().font_semibold().text_color(muted).child(format!(
                        "引用来源 ({})",
                        ans.citations.len()
                    )));
                for (i, cite) in ans.citations.iter().enumerate() {
                    let doc_id = cite.doc_id.clone();
                    let title = ks
                        .all_docs
                        .iter()
                        .find(|d| d.id == cite.doc_id)
                        .map(|d| d.title.clone())
                        .unwrap_or_else(|| cite.doc_id.clone());
                    ans_area = ans_area.child(
                        v_flex()
                            .id(("kn-cite", i))
                            .w_full()
                            .p_2()
                            .gap_1()
                            .rounded_md()
                            .border_1()
                            .border_color(border)
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, window, cx| {
                                this.knowledge.select_document(&doc_id, window, cx);
                                this.knowledge.pane_mode = KnowledgePaneMode::Reader;
                                cx.notify();
                            }))
                            .child(div().text_xs().font_semibold().child(format!(
                                "[{}] {} (L{})",
                                i + 1,
                                title,
                                cite.start_line
                            )))
                            .child(div().text_xs().text_color(muted).child(cite.excerpt.clone())),
                    );
                }
            }

            v_flex()
                .w_full()
                .gap_3()
                .child(
                    v_flex()
                        .p_2()
                        .gap_1()
                        .rounded_md()
                        .bg(rgb(0x7F1D1D))
                        .child(div().text_xs().font_semibold().text_color(rgb(0xFEE2E2)).child(format!(
                            "隐私护栏已激活：已硬过滤 {} 篇 ai_exclude: true 文档",
                            ks.ai_exclude_count
                        )))
                        .child(div().text_xs().text_color(rgb(0xFECACA)).child(
                            "上述文档仅允许本机 FTS5 搜索，绝不会发往远程 Embedding 或 LLM API。",
                        )),
                )
                .child(prov_row)
                .child(Input::new(&ks.rag_question_input).cleanable(true))
                .child(
                    h_flex()
                        .gap_2()
                        .child(
                            Button::new("kn-rag-local")
                                .outline()
                                .xsmall()
                                .label("本地 RRF 检索")
                                .on_click(cx.listener(|this, _, _, cx| {
                                    start_rag_query(this, false, cx);
                                })),
                        )
                        .child(
                            Button::new("kn-rag-remote")
                                .primary()
                                .xsmall()
                                .label(if ks.rag_busy {
                                    "请求中..."
                                } else {
                                    "远程 AI RAG 问答"
                                })
                                .on_click(cx.listener(|this, _, _, cx| {
                                    if !this.knowledge.rag_busy {
                                        start_rag_query(this, true, cx);
                                    }
                                })),
                        ),
                )
                .child(ans_area)
                .into_any_element()
        }

        KnowledgeDrawer::None => div().into_any_element(),
    };

    v_flex()
        .id("kn-drawer")
        .w(px(340.0))
        .h_full()
        .p_3()
        .gap_3()
        .bg(secondary)
        .border_l_1()
        .border_color(border)
        .overflow_y_scroll()
        .child(
            h_flex()
                .items_center()
                .justify_between()
                .child(div().text_sm().font_semibold().child(title))
                .child(
                    Button::new("kn-drawer-close")
                        .xsmall()
                        .ghost()
                        .label("关闭")
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.knowledge.active_drawer = KnowledgeDrawer::None;
                            cx.notify();
                        })),
                ),
        )
        .child(body)
        .into_any_element()
}

// ============================================================================
// Pure helpers (100% unit-testable headless)
// ============================================================================

pub fn highlight_rgb(color: HighlightColor) -> Rgba {
    match color {
        HighlightColor::Yellow => rgb(0xCA8A04),
        HighlightColor::Green => rgb(0x15803D),
        HighlightColor::Blue => rgb(0x2563EB),
        HighlightColor::Pink => rgb(0xDB2777),
        HighlightColor::Purple => rgb(0x7C3AED),
    }
}

pub fn load_or_default_spaces(data_root: &Path) -> Vec<SpaceConfig> {
    let path = data_root.join("spaces.toml");
    if let Ok(raw) = std::fs::read_to_string(&path)
        && let Ok(parsed) = toml::from_str::<SpacesFile>(&raw)
        && !parsed.spaces.is_empty()
    {
        return parsed.spaces;
    }
    let default_space = SpaceConfig::default_at(data_root.join("default"), "默认个人空间");
    let spaces = vec![default_space];
    let _ = save_spaces(data_root, &spaces);
    spaces
}

pub fn save_spaces(data_root: &Path, spaces: &[SpaceConfig]) -> Result<(), String> {
    std::fs::create_dir_all(data_root).map_err(|e| e.to_string())?;
    let text = toml::to_string_pretty(&SpacesFile {
        spaces: spaces.to_vec(),
    })
    .map_err(|e| e.to_string())?;
    let path = data_root.join("spaces.toml");
    let tmp = path.with_extension("toml.tmp");
    std::fs::write(&tmp, text).map_err(|e| e.to_string())?;
    if path.exists() {
        let _ = std::fs::remove_file(&path);
    }
    std::fs::rename(&tmp, &path).map_err(|e| e.to_string())?;
    Ok(())
}

pub fn load_feeds(space_root: &Path) -> Vec<FeedSubscription> {
    let path = space_root.join(".atelier").join("feeds.toml");
    if let Ok(raw) = std::fs::read_to_string(&path)
        && let Ok(parsed) = toml::from_str::<FeedsFile>(&raw)
    {
        return parsed.feeds;
    }
    Vec::new()
}

pub fn save_feeds(space_root: &Path, feeds: &[FeedSubscription]) -> Result<(), String> {
    let dir = space_root.join(".atelier");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let text = toml::to_string_pretty(&FeedsFile {
        feeds: feeds.to_vec(),
    })
    .map_err(|e| e.to_string())?;
    let path = dir.join("feeds.toml");
    let tmp = path.with_extension("toml.tmp");
    std::fs::write(&tmp, text).map_err(|e| e.to_string())?;
    if path.exists() {
        let _ = std::fs::remove_file(&path);
    }
    std::fs::rename(&tmp, &path).map_err(|e| e.to_string())?;
    Ok(())
}

pub fn count_for_filter(docs: &[KnowledgeDocSummary], fk: KnowledgeFilterKind) -> usize {
    docs.iter().filter(|d| matches_filter_kind(d, fk)).count()
}

fn matches_filter_kind(d: &KnowledgeDocSummary, fk: KnowledgeFilterKind) -> bool {
    match fk {
        KnowledgeFilterKind::All => true,
        KnowledgeFilterKind::Note => d.kind == KnowledgeKind::Note,
        KnowledgeFilterKind::Clip => d.kind == KnowledgeKind::Clip,
        KnowledgeFilterKind::Feed => d.kind == KnowledgeKind::Feed,
        KnowledgeFilterKind::Runbook => d.kind == KnowledgeKind::Runbook,
        KnowledgeFilterKind::AiExcluded => d.ai_exclude,
    }
}

pub fn filter_documents(
    all: &[KnowledgeDocSummary],
    search_hits: Option<&[KnowledgeSearchHit]>,
    kind: KnowledgeFilterKind,
    tag: Option<&str>,
    project: Option<&str>,
) -> Vec<KnowledgeDocSummary> {
    let mut out = if let Some(hits) = search_hits {
        hits.iter()
            .filter_map(|h| {
                let mut doc = all.iter().find(|d| d.id == h.doc_id)?.clone();
                doc.snippet_preview = Some(h.snippet.clone());
                doc.search_score = Some(h.score);
                Some(doc)
            })
            .collect::<Vec<_>>()
    } else {
        all.to_vec()
    };

    out.retain(|d| {
        matches_filter_kind(d, kind)
            && tag.is_none_or(|t| d.tags.iter().any(|x| x.eq_ignore_ascii_case(t)))
            && project.is_none_or(|p| d.project.eq_ignore_ascii_case(p))
    });
    out
}

/// Parses `key=val` parameter overrides separated by `,`, `;`, or newlines.
pub fn parse_param_overrides(raw: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for part in raw.split([',', ';', '\n']) {
        if let Some((k, v)) = part.split_once('=') {
            let k = k.trim();
            let v = v.trim();
            if !k.is_empty() {
                out.insert(k.to_owned(), v.to_owned());
            }
        }
    }
    out
}

/// Builds a Text-Quote Anchoring `Highlight` with up to 32 UTF-8 chars of `prefix` and `suffix`.
pub fn build_highlight_anchor(
    doc_id: &str,
    body: &str,
    quote: &str,
    color: HighlightColor,
    note: &str,
) -> Option<Highlight> {
    let start_offset = body.find(quote)?;
    let prefix: String = body[..start_offset]
        .chars()
        .rev()
        .take(32)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    let suffix: String = body[start_offset + quote.len()..]
        .chars()
        .take(32)
        .collect();
    let now = Utc::now();
    Some(Highlight {
        id: format!("hl_{}", &uuid::Uuid::new_v4().simple().to_string()[..12]),
        doc_id: doc_id.to_owned(),
        quote: quote.to_owned(),
        prefix,
        suffix,
        start_offset,
        color,
        note: note.to_owned(),
        revision: 1,
        created_at: now,
        updated_at: now,
    })
}

/// Parses Markdown body into clean structured blocks, recognizing `atelier:ssh` / `atelier:db` Runbooks.
pub fn parse_markdown_blocks(body: &str) -> Vec<MdBlock> {
    let mut blocks = Vec::new();
    let mut in_fence = false;
    let mut fence_info = String::new();
    let mut fence_buf = Vec::<String>::new();
    let mut para_buf = Vec::<String>::new();

    let flush_para = |buf: &mut Vec<String>, out: &mut Vec<MdBlock>| {
        if !buf.is_empty() {
            out.push(MdBlock::Paragraph(buf.join("\n")));
            buf.clear();
        }
    };

    for line in body.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("```") {
            if !in_fence {
                flush_para(&mut para_buf, &mut blocks);
                in_fence = true;
                fence_info = rest.trim().to_owned();
                fence_buf.clear();
            } else {
                let code = fence_buf.join("\n");
                if let Some(rb) = parse_runbook_fence(&fence_info, &code) {
                    blocks.push(rb);
                } else {
                    blocks.push(MdBlock::Code {
                        lang: fence_info
                            .split_whitespace()
                            .next()
                            .unwrap_or("")
                            .to_owned(),
                        code,
                    });
                }
                in_fence = false;
                fence_info.clear();
                fence_buf.clear();
            }
            continue;
        }
        if in_fence {
            fence_buf.push(line.to_owned());
            continue;
        }
        if trimmed.is_empty() {
            flush_para(&mut para_buf, &mut blocks);
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("### ") {
            flush_para(&mut para_buf, &mut blocks);
            blocks.push(MdBlock::Heading {
                level: 3,
                text: rest.to_owned(),
            });
        } else if let Some(rest) = trimmed.strip_prefix("## ") {
            flush_para(&mut para_buf, &mut blocks);
            blocks.push(MdBlock::Heading {
                level: 2,
                text: rest.to_owned(),
            });
        } else if let Some(rest) = trimmed.strip_prefix("# ") {
            flush_para(&mut para_buf, &mut blocks);
            blocks.push(MdBlock::Heading {
                level: 1,
                text: rest.to_owned(),
            });
        } else if let Some(rest) = trimmed.strip_prefix("> ") {
            flush_para(&mut para_buf, &mut blocks);
            blocks.push(MdBlock::Quote(rest.to_owned()));
        } else if let Some(rest) = trimmed
            .strip_prefix("- ")
            .or_else(|| trimmed.strip_prefix("* "))
        {
            flush_para(&mut para_buf, &mut blocks);
            blocks.push(MdBlock::ListItem(rest.to_owned()));
        } else {
            para_buf.push(line.to_owned());
        }
    }
    flush_para(&mut para_buf, &mut blocks);
    blocks
}

fn parse_runbook_fence(info: &str, code: &str) -> Option<MdBlock> {
    let target_app = if info.contains("atelier:ssh") {
        "ssh"
    } else if info.contains("atelier:db") {
        "db"
    } else {
        return None;
    };
    let title = extract_fence_attr(info, "name").unwrap_or_else(|| {
        if target_app == "ssh" {
            "SSH Runbook".into()
        } else {
            "DB Runbook".into()
        }
    });
    let confirm_required = info.contains("confirm=true");
    let mut params = BTreeMap::new();
    let mut rest = code;
    while let Some(s) = rest.find("{{") {
        let after = &rest[s + 2..];
        if let Some(e) = after.find("}}") {
            let token = &after[..e];
            let (k, v) = token
                .split_once(':')
                .map(|(k, v)| (k.trim(), v.trim()))
                .unwrap_or((token.trim(), ""));
            if !k.is_empty() {
                params.insert(k.to_owned(), v.to_owned());
            }
            rest = &after[e + 2..];
        } else {
            break;
        }
    }
    Some(MdBlock::RunbookBlock {
        target_app: target_app.to_owned(),
        title,
        code: code.to_owned(),
        confirm_required,
        params,
    })
}

fn extract_fence_attr(info: &str, key: &str) -> Option<String> {
    let needle = format!("{key}=\"");
    let start = info.find(&needle)? + needle.len();
    let end = info[start..].find('"')?;
    Some(info[start..start + end].to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[::core::prelude::v1::test]
    fn param_overrides_and_runbook_fence_parsing() {
        let ov = parse_param_overrides("lines=250, seconds=15\nenv=prod");
        assert_eq!(ov.get("lines").map(String::as_str), Some("250"));
        assert_eq!(ov.get("seconds").map(String::as_str), Some("15"));
        assert_eq!(ov.get("env").map(String::as_str), Some("prod"));

        let md = "# Title\n\n```bash atelier:ssh name=\"查 502\" confirm=true\ntail -n {{lines:100}} /var/log/nginx/error.log\n```\n";
        let blocks = parse_markdown_blocks(md);
        assert!(matches!(blocks[0], MdBlock::Heading { level: 1, .. }));
        match &blocks[1] {
            MdBlock::RunbookBlock {
                target_app,
                title,
                confirm_required,
                params,
                ..
            } => {
                assert_eq!(target_app, "ssh");
                assert_eq!(title, "查 502");
                assert!(*confirm_required);
                assert_eq!(params.get("lines").map(String::as_str), Some("100"));
            }
            other => panic!("expected RunbookBlock, got {other:?}"),
        }
    }

    #[::core::prelude::v1::test]
    fn highlight_anchor_handles_cjk_boundaries_and_reanchors() {
        let body = "前置内容：线上 Nginx 出现 502 Bad Gateway 时先排查上游日志。";
        let hl = build_highlight_anchor(
            "kn_1",
            body,
            "502 Bad Gateway",
            HighlightColor::Pink,
            "重点检查超时",
        )
        .expect("should locate quote");
        assert!(hl.reanchor(body).is_some());
        let edited = format!("新增一段中文说明。\n\n{body}");
        assert!(hl.reanchor(&edited).is_some());
    }

    #[::core::prelude::v1::test]
    fn filter_documents_and_spaces_feeds_roundtrip() {
        let root = std::env::temp_dir().join(format!(
            "atelier-know-view-test-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let spaces = load_or_default_spaces(&root);
        assert_eq!(spaces.len(), 1);
        let feed = FeedSubscription {
            id: "f1".into(),
            title: "Rust".into(),
            url: "https://blog.rust-lang.org/feed.xml".into(),
            slug: "rust".into(),
            interval_minutes: 60,
            primed: false,
            auto_embed: false,
        };
        save_feeds(&spaces[0].root_dir, &[feed]).unwrap();
        let loaded = load_feeds(&spaces[0].root_dir);
        assert_eq!(loaded.len(), 1);
        assert!(!loaded[0].primed);

        let docs = vec![
            KnowledgeDocSummary {
                id: "1".into(),
                rel_path: "runbooks/a.md".into(),
                title: "Nginx 502".into(),
                kind: KnowledgeKind::Runbook,
                project: "trade-core".into(),
                tags: vec!["nginx".into()],
                ai_exclude: false,
                highlight_count: 1,
                snippet_preview: None,
                search_score: None,
            },
            KnowledgeDocSummary {
                id: "2".into(),
                rel_path: "notes/secret.md".into(),
                title: "内网拓扑".into(),
                kind: KnowledgeKind::Note,
                project: "trade-core".into(),
                tags: vec!["4a".into()],
                ai_exclude: true,
                highlight_count: 0,
                snippet_preview: None,
                search_score: None,
            },
        ];
        assert_eq!(
            filter_documents(&docs, None, KnowledgeFilterKind::AiExcluded, None, None).len(),
            1
        );
        assert_eq!(
            filter_documents(&docs, None, KnowledgeFilterKind::All, Some("nginx"), None).len(),
            1
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
