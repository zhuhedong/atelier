//! Formal GPUI Knowledge Hub view (`views/knowledge/`) backed by `mod-knowledge`.
//!
//! Modular layout:
//! - `mod.rs`: State model (`KnowledgeViewState`), persistence, zero-loss editing & mutations
//! - `tasks.rs`: Background SSRF-safe URL Clip / Re-sync / RSS (with custom CA) / Embeddings / RAG
//! - `markdown_view.rs`: Rich Markdown parser, `InteractiveText` links, safe local images, live Runbook cards
//! - `sidebar.rs`: Unified 248px sidebar (search + snippets, spaces, collections, doc list)
//! - `reader_editor.rs`: 44px toolbar, v3 680/240 margin-notes reader, split preview & editor
//! - `drawers.rs`: Outline, Highlights (CRUD + locate), Versions (preview + restore), Clip, RSS, RAG, Graph

pub mod drawers;
pub mod markdown_view;
pub mod reader_editor;
pub mod share_drawer;
pub mod sidebar;
pub mod tasks;
#[cfg(test)]
mod tests;

pub use markdown_view::{
    MdBlock, parse_markdown_blocks, parse_markdown_blocks_with_lines, parse_param_overrides,
    render_code_with_brass_overrides, toggle_markdown_task_at_line,
};
pub use reader_editor::{render_knowledge, render_knowledge_pane};
pub use sidebar::render_knowledge_sidebar;
pub use tasks::{
    clear_github_pat_from_vault, read_clipboard_rich_html, save_github_pat_to_vault,
    start_clip_html_task, start_clip_specific_url_task, start_clip_url_task,
    start_embedding_index_task, start_hybrid_search_task, start_rag_query, start_resync_doc_task,
    start_rss_backfill_task, start_rss_check_all_task, start_rss_check_task,
};

use crate::app::AtelierApp;
use crate::icons::Icon;
use atelier_host_core::AppPaths;
use chrono::{DateTime, Local, Utc};
use gpui::*;
use gpui_component::input::{InputEvent, InputState};
use mod_knowledge::index::{KnowledgeIndex, WorkspaceChangeWatcher, sanitize_filename};
use mod_knowledge::ingest::{parse_opml, validate_outbound_url};
use mod_knowledge::markdown::{ParsedDocument, parse_markdown_document};
use mod_knowledge::model::{
    DocVersion, ExecutableSnippet, FeedSubscription, Frontmatter, Highlight, HighlightColor,
    KnowledgeGraph, KnowledgeKind, KnowledgeSearchHit, SpaceConfig,
};
use mod_knowledge::rag::{EmbeddingIndexReport, RagAnswer};
use serde::{Deserialize, Serialize};
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Active character-accurate text selection inside Knowledge Reader / RAG prose blocks.
#[derive(Debug, Clone)]
pub struct ReaderTextSelection {
    pub block_key: String,
    pub anchor: usize,
    pub cursor: usize,
    pub dragging: bool,
    pub text: String,
    pub anchor_pos: Point<Pixels>,
    pub allow_highlight: bool,
}

impl ReaderTextSelection {
    pub fn ordered_range(&self) -> std::ops::Range<usize> {
        if self.anchor <= self.cursor {
            self.anchor..self.cursor
        } else {
            self.cursor..self.anchor
        }
    }

    pub fn has_non_empty(&self) -> bool {
        self.anchor != self.cursor && !self.text.trim().is_empty()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KnowledgeFilterKind {
    All,
    Favorite,
    Runbook,
    Clip,
    Feed,
    AiExcluded,
}

impl KnowledgeFilterKind {
    pub const ALL: &'static [(Self, Icon, &'static str)] = &[
        (Self::All, Icon::Layers, "全部笔记"),
        (Self::Favorite, Icon::Bookmark, "收藏"),
        (Self::Runbook, Icon::SquareTerminal, "Runbook"),
        (Self::Clip, Icon::Scissors, "剪藏"),
        (Self::Feed, Icon::Rss, "订阅"),
        (Self::AiExcluded, Icon::EyeOff, "仅本机"),
    ];

    pub fn section_label(self) -> &'static str {
        match self {
            Self::All => "最近更新",
            Self::Favorite => "收藏笔记",
            Self::Runbook => "运维手册",
            Self::Clip => "网页剪藏",
            Self::Feed => "订阅文章",
            Self::AiExcluded => "仅本机笔记",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KnowledgePaneMode {
    Reader,
    SplitPreview,
    Editor,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KnowledgeDrawer {
    None,
    Outline,
    Highlights,
    Versions,
    ClipUrl,
    RssFeeds,
    RagChat,
    Graph,
    Share,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RagScope {
    CurrentDoc,
    Space,
}

#[derive(Debug, Clone)]
pub struct KnowledgeDocSummary {
    pub id: String,
    pub rel_path: String,
    pub title: String,
    pub kind: KnowledgeKind,
    pub project: String,
    pub tags: Vec<String>,
    pub source_url: String,
    pub ai_exclude: bool,
    pub favorite: bool,
    pub later: bool,
    pub updated_at: DateTime<Utc>,
    pub highlight_count: usize,
    pub snippet_preview: Option<String>,
    pub search_score: Option<f32>,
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
        space_id: String,
        from_html: bool,
        result: Result<(String, String), String>,
    },
    ResyncFinished {
        space_id: String,
        doc_id: String,
        result: Result<String, String>,
    },
    RssChecked {
        space_id: String,
        feed_id: String,
        primed: bool,
        result: Result<usize, String>,
    },
    RssAllChecked {
        space_id: String,
        updated_primed: Vec<(String, bool)>,
        total_added: usize,
        ok_feeds: usize,
        total_feeds: usize,
        errors: Vec<String>,
    },
    RagAnswered {
        space_id: String,
        scope: RagScope,
        result: Result<RagAnswer, String>,
    },
    EmbeddingsIndexed {
        space_id: String,
        result: Result<(EmbeddingIndexReport, (usize, usize)), String>,
    },
    HybridSearchReady {
        space_id: String,
        query: String,
        result: Result<Vec<KnowledgeSearchHit>, String>,
    },
}

pub struct KnowledgeViewState {
    pub data_root: PathBuf,
    pub cache_root: PathBuf,
    pub spaces: Vec<SpaceConfig>,
    pub active_space_idx: usize,
    pub index: Option<KnowledgeIndex>,
    pub watcher: Option<WorkspaceChangeWatcher>,
    pub disk_dirty: bool,
    last_self_write: Option<Instant>,
    pub feeds: Vec<FeedSubscription>,
    pub rss_refreshing_all: bool,
    pub rss_busy_feeds: BTreeSet<String>,
    pub confirm_delete_feed_id: Option<String>,

    // Filters & search
    pub filter_kind: KnowledgeFilterKind,
    pub filter_tag: Option<String>,
    pub filter_project: Option<String>,
    pub search_input: Entity<InputState>,
    pub search_query: String,
    pub last_search_dur: Duration,
    pub hybrid_search_enabled: bool,
    pub hybrid_search_busy: bool,
    pub(crate) hybrid_hits_cache: Option<(String, Vec<KnowledgeSearchHit>)>,

    // Semantic vector embeddings
    pub embedding_busy: bool,
    pub embedding_stats: (usize, usize),

    // Cached document list & facets
    pub all_docs: Vec<KnowledgeDocSummary>,
    pub visible_docs: Vec<KnowledgeDocSummary>,
    pub all_tags: Vec<String>,
    pub all_projects: Vec<String>,
    pub ai_exclude_count: usize,
    pub unread_feed_count: usize,
    pub unread_doc_ids: BTreeSet<String>,
    pub ssh_snippets_cache: Vec<ExecutableSnippet>,
    pub graph_cache: KnowledgeGraph,
    pub graph_only_linked: bool,

    // Selected document state
    pub selected_doc_id: Option<String>,
    pub selected_rel_path: Option<String>,
    pub selected_parsed: Option<ParsedDocument>,
    pub default_runbook_parsed: Option<ParsedDocument>,
    pub selected_highlights: Vec<Highlight>,
    pub selected_backlinks: Vec<(String, String)>,
    pub selected_versions: Vec<DocVersion>,
    pub selected_doc_is_read: bool,
    pub selected_toc_line: Option<u32>,
    pub focused_line: Option<u32>,
    pub pending_scroll_line: Option<u32>,
    pub active_highlight_id: Option<String>,
    pub reader_scroll: ScrollHandle,
    pub split_preview_scroll: ScrollHandle,
    pub reader_focus: FocusHandle,
    pub reader_sel: Option<ReaderTextSelection>,
    pub reader_pane_bounds: Rc<Cell<Bounds<Pixels>>>,
    pub doc_find_open: bool,
    pub doc_find_input: Entity<InputState>,
    pub doc_find_match_idx: usize,
    pub confirm_delete_doc_id: Option<String>,
    pub copied_hint: Option<(String, Instant)>,

    // Right pane mode & drawers
    pub pane_mode: KnowledgePaneMode,
    pub active_drawer: KnowledgeDrawer,
    pub status_msg: String,

    // Editor inputs & metadata
    pub editor_title_input: Entity<InputState>,
    pub editor_tags_input: Entity<InputState>,
    pub editor_project_input: Entity<InputState>,
    pub editor_body_input: Entity<InputState>,
    pub editor_kind: KnowledgeKind,
    pub wikilink_picker_open: bool,

    // Runbook live parameters
    pub runbook_params_input: Entity<InputState>,
    pub runbook_param_fields: Vec<(String, String, Entity<InputState>)>,
    runbook_param_subs: Vec<Subscription>,

    // Highlights inputs & inline editing
    pub highlight_color: HighlightColor,
    pub highlight_quote_input: Entity<InputState>,
    pub highlight_note_input: Entity<InputState>,
    pub editing_highlight_id: Option<String>,

    // Version history drawer
    pub selected_version_no: Option<i64>,
    pub confirm_restore_version: Option<i64>,

    // Space & toolbar menus
    pub space_menu_open: bool,
    pub more_menu_open: bool,
    pub new_space_open: bool,
    pub new_space_name_input: Entity<InputState>,
    pub new_space_ai_exclude: bool,
    pub renaming_space_open: bool,
    pub rename_space_input: Entity<InputState>,
    pub confirm_remove_space_idx: Option<usize>,

    // URL Clipper / Re-sync / Clipboard HTML / GitHub PAT inputs
    pub clip_url_input: Entity<InputState>,
    pub clip_localize_images: bool,
    pub clip_busy: bool,
    pub resync_busy: bool,
    pub clip_html_title_input: Entity<InputState>,
    pub clip_html_input: Entity<InputState>,
    /// Full rich HTML captured from clipboard (kept out of `InputState` when large so GPUI never stalls).
    pub pending_clip_html: Option<String>,
    pub github_pat_form_open: bool,
    pub github_pat_input: Entity<InputState>,

    // RSS / OPML inputs
    pub rss_title_input: Entity<InputState>,
    pub rss_url_input: Entity<InputState>,
    pub opml_input: Entity<InputState>,

    // RAG Q&A state
    pub rag_scope: RagScope,
    pub rag_question_input: Entity<InputState>,
    pub rag_selected_provider: usize,
    pub rag_answer: Option<RagAnswer>,
    pub rag_busy: bool,

    // Server-bound Zero-Knowledge Safe Share Link state
    pub share: share_drawer::KnowledgeShareState,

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
                (Some(idx), "已保存".to_string())
            }
            Err(e) => (None, format!("索引初始化失败：{e}")),
        };
        let feeds = load_feeds(&active_space.root_dir);
        let watcher = WorkspaceChangeWatcher::watch(&active_space.root_dir).ok();

        let search_input = cx.new(|cx| InputState::new(window, cx).placeholder("搜索标题、正文或标签"));
        let editor_title_input = cx.new(|cx| InputState::new(window, cx).placeholder("文档标题"));
        let editor_tags_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("标签，逗号分隔"));
        let editor_project_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("所属项目"));
        let editor_body_input = cx.new(|cx| {
            InputState::new(window, cx)
                .multi_line(true)
                .placeholder("输入 Markdown 正文，支持 [[双链]] 与 Runbook 代码块")
        });
        let runbook_params_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("覆盖参数，例如 lines=200"));
        let highlight_quote_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("原文摘录（可点段落悬浮图标快速填入）"));
        let highlight_note_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("写一点批注，回车保存"));
        let new_space_name_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("新空间名称"));
        let rename_space_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("输入新的空间名称"));
        let clip_url_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("输入网页、微信公众号或 GitHub 链接，回车抓取")
        });
        let clip_html_title_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("标题（可选）"));
        let clip_html_input = cx.new(|cx| {
            InputState::new(window, cx)
                .multi_line(true)
                .placeholder("粘贴剪贴板 HTML 内容，或点击「读取剪贴板」直接导入公众号富文本")
        });
        let github_pat_input = cx.new(|cx| {
            InputState::new(window, cx)
                .masked(true)
                .placeholder("粘贴 GitHub 个人访问令牌（ghp_...）")
        });
        let rss_title_input = cx.new(|cx| InputState::new(window, cx).placeholder("订阅源名称"));
        let rss_url_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("RSS 或 Atom 链接，回车添加"));
        let opml_input = cx.new(|cx| {
            InputState::new(window, cx)
                .multi_line(true)
                .placeholder("粘贴 OPML 内容批量导入")
        });
        let rag_question_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("输入问题后按回车，如「总结核心步骤」")
        });
        let doc_find_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("在当前文档中查找…"));
        let share = share_drawer::KnowledgeShareState::new(window, cx);

        let sub_search =
            cx.subscribe_in(&search_input, window, |this, input, event: &InputEvent, window, cx| {
                match event {
                    InputEvent::Change => {
                        this.knowledge.search_query = input.read(cx).value().to_string();
                        this.knowledge.hybrid_hits_cache = None;
                        this.knowledge.refresh_visible_docs();
                        cx.notify();
                    }
                    InputEvent::PressEnter { .. } => {
                        if this.knowledge.hybrid_search_enabled
                            && !this.knowledge.search_query.trim().is_empty()
                        {
                            start_hybrid_search_task(this, cx);
                        } else if let Some(first) = this.knowledge.visible_docs.first().cloned() {
                            this.knowledge.select_document(&first.id, window, cx);
                            this.navigate_to(crate::app::MainSection::KnowledgeSlot, cx);
                        }
                    }
                    _ => {}
                }
            });
        let sub_editor_body =
            cx.subscribe(&editor_body_input, |this, _, event: &InputEvent, cx| {
                if matches!(event, InputEvent::Change)
                    && this.knowledge.pane_mode != KnowledgePaneMode::Reader
                {
                    cx.notify();
                }
            });
        let sub_editor_title =
            cx.subscribe(&editor_title_input, |this, _, event: &InputEvent, cx| {
                if matches!(event, InputEvent::Change)
                    && this.knowledge.pane_mode != KnowledgePaneMode::Reader
                {
                    cx.notify();
                }
            });
        let sub_editor_tags =
            cx.subscribe(&editor_tags_input, |this, _, event: &InputEvent, cx| {
                if matches!(event, InputEvent::Change)
                    && this.knowledge.pane_mode != KnowledgePaneMode::Reader
                {
                    cx.notify();
                }
            });
        let sub_editor_project =
            cx.subscribe(&editor_project_input, |this, _, event: &InputEvent, cx| {
                if matches!(event, InputEvent::Change)
                    && this.knowledge.pane_mode != KnowledgePaneMode::Reader
                {
                    cx.notify();
                }
            });
        let sub_rb_params =
            cx.subscribe(&runbook_params_input, |_, _, event: &InputEvent, cx| {
                if matches!(event, InputEvent::Change) {
                    cx.notify();
                }
            });
        let sub_clip_url =
            cx.subscribe(&clip_url_input, |this, _, event: &InputEvent, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) && !this.knowledge.clip_busy {
                    start_clip_url_task(this, cx);
                }
            });
        let sub_github_pat = cx.subscribe_in(
            &github_pat_input,
            window,
            |this, _, event: &InputEvent, window, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    save_github_pat_to_vault(this, window, cx);
                }
            },
        );
        let sub_rag_q =
            cx.subscribe(&rag_question_input, |this, _, event: &InputEvent, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) && !this.knowledge.rag_busy {
                    let is_private_doc = this.knowledge.rag_scope == RagScope::CurrentDoc
                        && this
                            .knowledge
                            .selected_parsed
                            .as_ref()
                            .is_some_and(|p| p.frontmatter.ai_exclude);
                    if is_private_doc {
                        start_rag_query(this, false, cx);
                    } else {
                        start_rag_query(this, true, cx);
                    }
                }
            });
        let sub_hl_note =
            cx.subscribe_in(&highlight_note_input, window, |this, _, event: &InputEvent, window, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    this.knowledge.save_or_add_highlight(window, cx);
                    cx.notify();
                }
            });
        let sub_rss_url =
            cx.subscribe_in(&rss_url_input, window, |this, _, event: &InputEvent, window, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    this.knowledge.add_rss_feed(window, cx);
                    cx.notify();
                }
            });
        let sub_clip_html =
            cx.subscribe(&clip_html_input, |this, _, event: &InputEvent, _| {
                if matches!(event, InputEvent::Change) {
                    this.knowledge.pending_clip_html = None;
                }
            });
        let sub_new_space = cx.subscribe_in(
            &new_space_name_input,
            window,
            |this, _, event: &InputEvent, window, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    if this.knowledge.create_space(window, cx) {
                        this.knowledge.space_menu_open = false;
                    }
                    cx.notify();
                }
            },
        );
        let sub_rename_space = cx.subscribe_in(
            &rename_space_input,
            window,
            |this, _, event: &InputEvent, window, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    this.knowledge.rename_active_space(window, cx);
                    cx.notify();
                }
            },
        );
        let sub_doc_find = cx.subscribe(&doc_find_input, |this, _, event: &InputEvent, cx| {
            match event {
                InputEvent::Change => {
                    this.knowledge.doc_find_match_idx = 0;
                    this.knowledge.jump_to_current_doc_find(cx);
                    cx.notify();
                }
                InputEvent::PressEnter { secondary } => {
                    this.knowledge
                        .step_doc_find(if *secondary { -1 } else { 1 }, cx);
                    cx.notify();
                }
                _ => {}
            }
        });

        // Lightweight watcher wake timer: wakes UI only when external .md changes are detected.
        cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_secs(2))
                    .await;
                let keep_going = this.update(cx, |app, cx| {
                    if !app.knowledge.disk_dirty
                        && app
                            .knowledge
                            .watcher
                            .as_ref()
                            .is_some_and(|w| w.is_dirty())
                    {
                        cx.notify();
                    }
                });
                if keep_going.is_err() {
                    break;
                }
            }
        })
        .detach();

        let mut state = Self {
            data_root,
            cache_root,
            spaces,
            active_space_idx: 0,
            index,
            watcher,
            disk_dirty: false,
            last_self_write: None,
            feeds,
            rss_refreshing_all: false,
            rss_busy_feeds: BTreeSet::new(),
            confirm_delete_feed_id: None,
            filter_kind: KnowledgeFilterKind::All,
            filter_tag: None,
            filter_project: None,
            search_input,
            search_query: String::new(),
            last_search_dur: Duration::ZERO,
            hybrid_search_enabled: false,
            hybrid_search_busy: false,
            hybrid_hits_cache: None,
            embedding_busy: false,
            embedding_stats: (0, 0),
            all_docs: Vec::new(),
            visible_docs: Vec::new(),
            all_tags: Vec::new(),
            all_projects: Vec::new(),
            ai_exclude_count: 0,
            unread_feed_count: 0,
            unread_doc_ids: BTreeSet::new(),
            ssh_snippets_cache: Vec::new(),
            graph_cache: KnowledgeGraph::default(),
            graph_only_linked: false,
            selected_doc_id: None,
            selected_rel_path: None,
            selected_parsed: None,
            default_runbook_parsed: None,
            selected_highlights: Vec::new(),
            selected_backlinks: Vec::new(),
            selected_versions: Vec::new(),
            selected_doc_is_read: false,
            selected_toc_line: None,
            focused_line: None,
            pending_scroll_line: None,
            active_highlight_id: None,
            reader_scroll: ScrollHandle::new(),
            split_preview_scroll: ScrollHandle::new(),
            reader_focus: cx.focus_handle(),
            reader_sel: None,
            reader_pane_bounds: Rc::new(Cell::new(Bounds::default())),
            doc_find_open: false,
            doc_find_input,
            doc_find_match_idx: 0,
            confirm_delete_doc_id: None,
            copied_hint: None,
            pane_mode: KnowledgePaneMode::Reader,
            active_drawer: KnowledgeDrawer::None,
            status_msg,
            editor_title_input,
            editor_tags_input,
            editor_project_input,
            editor_body_input,
            editor_kind: KnowledgeKind::Note,
            wikilink_picker_open: false,
            runbook_params_input,
            runbook_param_fields: Vec::new(),
            runbook_param_subs: Vec::new(),
            highlight_color: HighlightColor::Yellow,
            highlight_quote_input,
            highlight_note_input,
            editing_highlight_id: None,
            selected_version_no: None,
            confirm_restore_version: None,
            space_menu_open: false,
            more_menu_open: false,
            new_space_open: false,
            new_space_name_input,
            new_space_ai_exclude: false,
            renaming_space_open: false,
            rename_space_input,
            confirm_remove_space_idx: None,
            clip_url_input,
            clip_localize_images: true,
            clip_busy: false,
            resync_busy: false,
            clip_html_title_input,
            clip_html_input,
            pending_clip_html: None,
            github_pat_form_open: false,
            github_pat_input,
            rss_title_input,
            rss_url_input,
            opml_input,
            rag_scope: RagScope::CurrentDoc,
            rag_question_input,
            rag_selected_provider: 0,
            rag_answer: None,
            rag_busy: false,
            share,
            async_events: Arc::new(Mutex::new(Vec::new())),
            _subscriptions: vec![
                sub_search,
                sub_editor_body,
                sub_editor_title,
                sub_editor_tags,
                sub_editor_project,
                sub_rb_params,
                sub_clip_url,
                sub_github_pat,
                sub_rag_q,
                sub_hl_note,
                sub_rss_url,
                sub_clip_html,
                sub_new_space,
                sub_rename_space,
                sub_doc_find,
            ],
        };

        state.reload_from_index(window, cx);
        state
    }

    pub(crate) fn mark_self_write(&mut self) {
        self.last_self_write = Some(Instant::now());
        if let Some(w) = &self.watcher {
            let _ = w.take_dirty();
        }
    }

    pub fn active_space(&self) -> &SpaceConfig {
        &self.spaces[self
            .active_space_idx
            .min(self.spaces.len().saturating_sub(1))]
    }

    pub fn ssh_quick_commands(&self) -> &[ExecutableSnippet] {
        &self.ssh_snippets_cache
    }

    pub fn clear_github_pat_input(&mut self, window: &mut Window, cx: &mut Context<AtelierApp>) {
        self.github_pat_form_open = false;
        self.github_pat_input
            .update(cx, |i, cx| i.set_value(String::new(), window, cx));
    }

    pub fn close_popovers(&mut self) -> bool {
        let had = self.more_menu_open
            || self.space_menu_open
            || self.new_space_open
            || self.renaming_space_open
            || self.wikilink_picker_open
            || self.confirm_delete_doc_id.is_some()
            || self.confirm_delete_feed_id.is_some()
            || self.confirm_remove_space_idx.is_some()
            || self.confirm_restore_version.is_some();
        self.more_menu_open = false;
        self.space_menu_open = false;
        self.new_space_open = false;
        self.new_space_ai_exclude = false;
        self.renaming_space_open = false;
        self.wikilink_picker_open = false;
        self.confirm_delete_doc_id = None;
        self.confirm_delete_feed_id = None;
        self.confirm_remove_space_idx = None;
        self.confirm_restore_version = None;
        had
    }

    pub fn close_active_drawer(&mut self, window: &mut Window, cx: &mut Context<AtelierApp>) {
        self.active_drawer = KnowledgeDrawer::None;
        self.confirm_delete_feed_id = None;
        self.confirm_restore_version = None;
        if self.editing_highlight_id.is_some() {
            self.editing_highlight_id = None;
            self.highlight_quote_input
                .update(cx, |i, cx| i.set_value(String::new(), window, cx));
            self.highlight_note_input
                .update(cx, |i, cx| i.set_value(String::new(), window, cx));
        }
        self.clear_github_pat_input(window, cx);
    }

    /// Synchronizes the global project filter from the host sidebar footer.
    pub fn set_project_filter(&mut self, project_id: Option<String>) {
        if self.filter_project != project_id {
            self.filter_project = project_id;
            self.refresh_visible_docs();
        }
    }

    /// Clears the sidebar search box and restores unfiltered results.
    pub fn clear_search(&mut self, window: &mut Window, cx: &mut Context<AtelierApp>) {
        self.search_query.clear();
        self.hybrid_hits_cache = None;
        self.search_input
            .update(cx, |i, cx| i.set_value(String::new(), window, cx));
        self.refresh_visible_docs();
    }

    /// Computes live Runbook parameter overrides from per-parameter fields + fallback text input.
    pub fn effective_runbook_overrides(&self, cx: &App) -> BTreeMap<String, String> {
        let mut out = parse_param_overrides(&self.runbook_params_input.read(cx).value());
        for (k, _def, inp) in &self.runbook_param_fields {
            let val = inp.read(cx).value().trim().to_owned();
            if !val.is_empty() {
                out.insert(k.clone(), val);
            }
        }
        out
    }

    pub fn has_modified_runbook_params(&self, cx: &App) -> bool {
        self.runbook_param_fields
            .iter()
            .any(|(_, def, inp)| inp.read(cx).value().trim() != def.trim())
    }

    pub fn reset_runbook_params(&mut self, window: &mut Window, cx: &mut Context<AtelierApp>) {
        for (_, def, inp) in &self.runbook_param_fields {
            let d = def.clone();
            inp.update(cx, |i, cx| i.set_value(d, window, cx));
        }
        self.runbook_params_input
            .update(cx, |i, cx| i.set_value(String::new(), window, cx));
    }

    fn rebuild_runbook_param_fields(
        &mut self,
        parsed: &ParsedDocument,
        force_reset: bool,
        window: &mut Window,
        cx: &mut Context<AtelierApp>,
    ) {
        let mut defaults = BTreeMap::<String, String>::new();
        for sn in &parsed.snippets {
            for (k, v) in &sn.params {
                defaults.entry(k.clone()).or_insert_with(|| v.clone());
            }
        }
        let existing_keys: Vec<String> = self
            .runbook_param_fields
            .iter()
            .map(|(k, _, _)| k.clone())
            .collect();
        let new_keys: Vec<String> = defaults.keys().cloned().collect();
        if !force_reset && existing_keys == new_keys {
            return;
        }

        self.runbook_param_fields.clear();
        self.runbook_param_subs.clear();
        for (k, def) in defaults {
            let placeholder = if def.is_empty() {
                k.clone()
            } else {
                def.clone()
            };
            let def_init = def.clone();
            let inp = cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder(placeholder)
                    .default_value(def_init)
            });
            let sub = cx.subscribe(&inp, |_, _, event: &InputEvent, cx| {
                if matches!(event, InputEvent::Change) {
                    cx.notify();
                }
            });
            self.runbook_param_fields.push((k, def, inp));
            self.runbook_param_subs.push(sub);
        }
    }

    /// Scrolls both Reader and SplitPreview viewports toward `line_no` and highlights the target.
    /// If the target viewport hasn't laid out yet (e.g. just switched docs/modes), stores `pending_scroll_line`
    /// so the next rendered frame completes the scroll automatically.
    pub fn scroll_to_line(&mut self, line_no: u32, total_lines: usize) {
        self.selected_toc_line = Some(line_no);
        self.focused_line = Some(line_no);
        let denom = total_lines.max(1) as f32;
        let ratio = ((line_no.saturating_sub(1)) as f32 / denom).clamp(0.0, 1.0);
        let max_reader: f32 = self.reader_scroll.max_offset().height.into();
        let max_split: f32 = self.split_preview_scroll.max_offset().height.into();
        let mut applied = false;
        if max_reader > 0.0 {
            self.reader_scroll
                .set_offset(point(px(0.0), px(-(max_reader * ratio))));
            applied = true;
        }
        if max_split > 0.0 {
            self.split_preview_scroll
                .set_offset(point(px(0.0), px(-(max_split * ratio))));
            applied = true;
        }
        self.pending_scroll_line = if applied { None } else { Some(line_no) };
    }

    pub fn apply_pending_scroll_if_ready(&mut self) {
        let Some(line_no) = self.pending_scroll_line else {
            return;
        };
        let total_lines = self
            .selected_parsed
            .as_ref()
            .map(|p| p.body.lines().count().max(1))
            .unwrap_or(1);
        let denom = total_lines.max(1) as f32;
        let ratio = ((line_no.saturating_sub(1)) as f32 / denom).clamp(0.0, 1.0);
        let max_reader: f32 = self.reader_scroll.max_offset().height.into();
        let max_split: f32 = self.split_preview_scroll.max_offset().height.into();
        if max_reader > 0.0 {
            self.reader_scroll
                .set_offset(point(px(0.0), px(-(max_reader * ratio))));
            self.pending_scroll_line = None;
        } else if max_split > 0.0 {
            self.split_preview_scroll
                .set_offset(point(px(0.0), px(-(max_split * ratio))));
            self.pending_scroll_line = None;
        }
    }

    pub fn set_copied_hint(&mut self, key: impl Into<String>) {
        self.copied_hint = Some((key.into(), Instant::now()));
    }

    pub fn is_recently_copied(&self, key: &str) -> bool {
        self.copied_hint
            .as_ref()
            .is_some_and(|(k, at)| k == key && at.elapsed() < Duration::from_secs(2))
    }

    /// Reloads all document summaries in a single SQLite query (zero disk file reads).
    pub fn reload_from_index(&mut self, window: &mut Window, cx: &mut Context<AtelierApp>) {
        self.reload_from_index_preserving_dirty(false, window, cx);
    }

    pub fn reload_from_index_preserving_dirty(
        &mut self,
        preserve_dirty: bool,
        window: &mut Window,
        cx: &mut Context<AtelierApp>,
    ) {
        self.all_docs.clear();
        self.unread_doc_ids.clear();
        let mut tags_set = BTreeSet::new();
        let mut proj_set = BTreeSet::new();
        let mut ai_ex = 0usize;

        if let Some(idx) = &self.index {
            if let Ok(rows) = idx.list_document_summaries() {
                for row in rows {
                    if row.ai_exclude {
                        ai_ex += 1;
                    }
                    if row.kind == KnowledgeKind::Feed && !idx.is_doc_read(&row.id) {
                        self.unread_doc_ids.insert(row.id.clone());
                    }
                    if !row.project.is_empty() {
                        proj_set.insert(row.project.clone());
                    }
                    for t in &row.tags {
                        tags_set.insert(t.clone());
                    }
                    self.all_docs.push(KnowledgeDocSummary {
                        id: row.id,
                        rel_path: row.rel_path,
                        title: row.title,
                        kind: row.kind,
                        project: row.project,
                        tags: row.tags,
                        source_url: row.source_url,
                        ai_exclude: row.ai_exclude,
                        favorite: row.favorite,
                        later: row.later,
                        updated_at: row.updated_at,
                        highlight_count: row.highlight_count,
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
            self.embedding_stats = idx.embedding_stats().unwrap_or((0, 0));
            self.unread_feed_count = idx.unread_feed_count();
            self.graph_cache = idx.build_backlink_graph().unwrap_or_default();
        } else {
            self.embedding_stats = (0, 0);
            self.unread_feed_count = 0;
            self.graph_cache = KnowledgeGraph::default();
        }

        // Refresh cached default Runbook for Split View so render_split never performs disk I/O per frame.
        self.default_runbook_parsed = self
            .all_docs
            .iter()
            .find(|d| d.kind == KnowledgeKind::Runbook)
            .and_then(|rb| {
                let space = self.spaces.get(self.active_space_idx)?;
                let raw = std::fs::read_to_string(space.root_dir.join(&rb.rel_path)).ok()?;
                Some(parse_markdown_document(
                    &raw,
                    &rb.title,
                    &rb.rel_path,
                    space.default_ai_exclude,
                ))
            });

        self.all_tags = tags_set.into_iter().collect();
        self.all_projects = proj_set.into_iter().collect();
        self.ai_exclude_count = ai_ex;
        self.hybrid_hits_cache = None;
        self.refresh_visible_docs();

        let keep_selected = self
            .selected_doc_id
            .as_ref()
            .is_some_and(|id| self.all_docs.iter().any(|d| &d.id == id));
        if keep_selected {
            if let Some(id) = self.selected_doc_id.clone() {
                if preserve_dirty
                    && self.pane_mode != KnowledgePaneMode::Reader
                    && self.is_editor_dirty(cx)
                {
                    if let Some(idx) = &self.index {
                        self.selected_highlights = idx.list_highlights(&id).unwrap_or_default();
                        if let Some(p) = &self.selected_parsed {
                            self.selected_backlinks = idx
                                .backlinks_to(&p.frontmatter.title)
                                .unwrap_or_default();
                        }
                        self.selected_versions = idx.list_versions(&id).unwrap_or_default();
                        self.selected_doc_is_read = idx.is_doc_read(&id);
                    }
                } else {
                    self.select_document_inner(&id, false, false, window, cx);
                }
            }
        } else if let Some(first) = self.visible_docs.first().or_else(|| self.all_docs.first()) {
            let id = first.id.clone();
            self.select_document_inner(&id, false, false, window, cx);
        } else {
            self.selected_doc_id = None;
            self.selected_rel_path = None;
            self.selected_parsed = None;
            self.selected_highlights.clear();
            self.selected_backlinks.clear();
            self.selected_versions.clear();
            self.selected_doc_is_read = false;
            self.selected_toc_line = None;
            self.focused_line = None;
            self.pending_scroll_line = None;
            self.active_highlight_id = None;
            self.editing_highlight_id = None;
            self.selected_version_no = None;
            self.confirm_restore_version = None;
            self.wikilink_picker_open = false;
            self.rag_answer = None;
            self.runbook_param_fields.clear();
            self.runbook_param_subs.clear();
            self.editor_title_input
                .update(cx, |i, cx| i.set_value(String::new(), window, cx));
            self.editor_tags_input
                .update(cx, |i, cx| i.set_value(String::new(), window, cx));
            self.editor_project_input
                .update(cx, |i, cx| i.set_value(String::new(), window, cx));
            self.editor_body_input
                .update(cx, |i, cx| i.set_value(String::new(), window, cx));
            self.highlight_quote_input
                .update(cx, |i, cx| i.set_value(String::new(), window, cx));
            self.highlight_note_input
                .update(cx, |i, cx| i.set_value(String::new(), window, cx));
        }
    }

    pub fn refresh_visible_docs(&mut self) {
        let q = self.search_query.trim();
        let started = Instant::now();
        let hits: Option<Vec<KnowledgeSearchHit>> = if q.is_empty() {
            None
        } else if self.hybrid_search_enabled {
            if let Some((cached_q, cached_hits)) = &self.hybrid_hits_cache
                && cached_q == q
            {
                Some(cached_hits.clone())
            } else {
                self.index
                    .as_ref()
                    .and_then(|idx| idx.search_hybrid_hits(q, None, 120).ok())
            }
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

    /// Selects a document, auto-saving unsaved editor changes before switching so edits are never lost.
    /// Clicking the already-open document is a safe no-op that never wipes dirty editor buffers.
    pub fn select_document(
        &mut self,
        doc_id: &str,
        window: &mut Window,
        cx: &mut Context<AtelierApp>,
    ) {
        self.more_menu_open = false;
        self.confirm_delete_doc_id = None;
        self.reader_sel = None;
        let switching_other = self.selected_doc_id.as_deref() != Some(doc_id);
        if !switching_other && self.selected_parsed.is_some() {
            return;
        }
        if switching_other
            && self.pane_mode != KnowledgePaneMode::Reader
            && self.is_editor_dirty(cx)
            && !self.save_current_document_quiet(cx)
        {
            return;
        }
        self.select_document_inner(doc_id, true, switching_other, window, cx);
    }

    fn select_document_inner(
        &mut self,
        doc_id: &str,
        auto_mark_feed_read: bool,
        reset_scroll: bool,
        window: &mut Window,
        cx: &mut Context<AtelierApp>,
    ) {
        let Some(summary) = self.all_docs.iter().find(|d| d.id == doc_id).cloned() else {
            return;
        };
        let Some(idx) = &mut self.index else {
            return;
        };
        if auto_mark_feed_read
            && summary.kind == KnowledgeKind::Feed
            && !idx.is_doc_read(doc_id)
        {
            let _ = idx.mark_doc_read(doc_id, true);
        }
        let is_read = idx.is_doc_read(doc_id);
        let unread_count = idx.unread_feed_count();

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
            fm.favorite = summary.favorite;
            fm.later = summary.later;
            fm.source_url = summary.source_url.clone();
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
        let kind_val = parsed.frontmatter.kind;

        self.editor_title_input
            .update(cx, |i, cx| i.set_value(title_val, window, cx));
        self.editor_tags_input
            .update(cx, |i, cx| i.set_value(tags_val, window, cx));
        self.editor_project_input
            .update(cx, |i, cx| i.set_value(project_val, window, cx));
        self.editor_body_input
            .update(cx, |i, cx| i.set_value(body_val, window, cx));
        self.editor_kind = kind_val;

        self.rebuild_runbook_param_fields(&parsed, reset_scroll, window, cx);

        self.selected_doc_id = Some(doc_id.to_owned());
        self.selected_rel_path = Some(summary.rel_path);
        self.selected_parsed = Some(parsed);
        self.selected_highlights = highlights;
        self.selected_backlinks = backlinks;
        self.selected_versions = versions;
        self.selected_doc_is_read = is_read;
        self.unread_feed_count = unread_count;
        if is_read {
            self.unread_doc_ids.remove(doc_id);
        } else if summary.kind == KnowledgeKind::Feed {
            self.unread_doc_ids.insert(doc_id.to_owned());
        }
        if reset_scroll {
            self.selected_toc_line = None;
            self.focused_line = None;
            self.pending_scroll_line = None;
            self.active_highlight_id = None;
            self.editing_highlight_id = None;
            self.highlight_quote_input
                .update(cx, |i, cx| i.set_value(String::new(), window, cx));
            self.highlight_note_input
                .update(cx, |i, cx| i.set_value(String::new(), window, cx));
            self.selected_version_no = None;
            self.confirm_restore_version = None;
            self.wikilink_picker_open = false;
            self.reader_scroll.set_offset(point(px(0.0), px(0.0)));
            self.split_preview_scroll
                .set_offset(point(px(0.0), px(0.0)));
        }
    }

    pub fn toggle_current_doc_read(&mut self) {
        let Some(doc_id) = self.selected_doc_id.clone() else {
            return;
        };
        let is_feed = self
            .all_docs
            .iter()
            .find(|d| d.id == doc_id)
            .is_some_and(|d| d.kind == KnowledgeKind::Feed);
        let next_read = !self.selected_doc_is_read;
        if let Some(idx) = &mut self.index {
            match idx.mark_doc_read(&doc_id, next_read) {
                Ok(()) => {
                    self.selected_doc_is_read = next_read;
                    self.unread_feed_count = idx.unread_feed_count();
                    if next_read {
                        self.unread_doc_ids.remove(&doc_id);
                        self.status_msg = "已标为已读".into();
                    } else {
                        if is_feed {
                            self.unread_doc_ids.insert(doc_id);
                        }
                        self.status_msg = "已标为未读".into();
                    }
                }
                Err(e) => {
                    self.status_msg = format!("更新已读状态失败：{e}");
                }
            }
        }
    }

    pub fn toggle_current_favorite(
        &mut self,
        window: &mut Window,
        cx: &mut Context<AtelierApp>,
    ) {
        if self.pane_mode != KnowledgePaneMode::Reader
            && self.is_editor_dirty(cx)
            && !self.save_current_document_quiet(cx)
        {
            return;
        }
        let (Some(rel_path), Some(parsed)) =
            (self.selected_rel_path.clone(), self.selected_parsed.clone())
        else {
            return;
        };
        let mut fm = parsed.frontmatter;
        fm.favorite = !fm.favorite;
        fm.revision += 1;
        fm.updated_at = Utc::now();
        let next = fm.favorite;
        if let Some(idx) = &mut self.index {
            match idx.write_document(&rel_path, &fm, &parsed.body) {
                Ok(_) => {
                    self.mark_self_write();
                    self.status_msg = if next {
                        "已加入收藏".into()
                    } else {
                        "已取消收藏".into()
                    };
                }
                Err(e) => {
                    self.status_msg = format!("更新收藏状态失败：{e}");
                    return;
                }
            }
        }
        self.reload_from_index(window, cx);
    }

    /// Toggles a Markdown task checkbox (`- [ ]` <-> `- [x]`) at 0-based `line_idx` in body and saves.
    pub fn toggle_task_at_line(
        &mut self,
        line_idx: usize,
        window: &mut Window,
        cx: &mut Context<AtelierApp>,
    ) {
        if self.pane_mode != KnowledgePaneMode::Reader
            && self.is_editor_dirty(cx)
            && !self.save_current_document_quiet(cx)
        {
            return;
        }
        let (Some(rel_path), Some(parsed)) =
            (self.selected_rel_path.clone(), self.selected_parsed.clone())
        else {
            return;
        };
        let Some(new_body) = toggle_markdown_task_at_line(&parsed.body, line_idx) else {
            return;
        };
        let mut fm = parsed.frontmatter;
        fm.revision += 1;
        fm.updated_at = Utc::now();
        if let Some(idx) = &mut self.index {
            match idx.write_document(&rel_path, &fm, &new_body) {
                Ok(_) => {
                    self.mark_self_write();
                    self.status_msg = "已更新任务状态".into();
                }
                Err(e) => {
                    self.status_msg = format!("更新任务失败：{e}");
                    return;
                }
            }
        }
        self.reload_from_index(window, cx);
    }

    /// Inserts Markdown syntax at the current cursor in the editor body input.
    pub fn insert_markdown_snippet(
        &mut self,
        snippet: &str,
        window: &mut Window,
        cx: &mut Context<AtelierApp>,
    ) {
        let text = snippet.to_string();
        self.editor_body_input.update(cx, |inp, cx| {
            inp.insert(text, window, cx);
            inp.focus(window, cx);
            cx.notify();
        });
    }

    pub fn revert_current_document(
        &mut self,
        window: &mut Window,
        cx: &mut Context<AtelierApp>,
    ) {
        let Some(parsed) = self.selected_parsed.clone() else {
            return;
        };
        let title_val = parsed.frontmatter.title;
        let tags_val = parsed.frontmatter.tags.join(", ");
        let project_val = parsed.frontmatter.project;
        let body_val = parsed.body;
        self.editor_kind = parsed.frontmatter.kind;
        self.editor_title_input
            .update(cx, |i, cx| i.set_value(title_val, window, cx));
        self.editor_tags_input
            .update(cx, |i, cx| i.set_value(tags_val, window, cx));
        self.editor_project_input
            .update(cx, |i, cx| i.set_value(project_val, window, cx));
        self.editor_body_input
            .update(cx, |i, cx| i.set_value(body_val, window, cx));
        self.status_msg = "已放弃未保存修改".into();
    }

    pub fn refresh_graph(&mut self) {
        if let Some(idx) = &self.index {
            match idx.build_backlink_graph() {
                Ok(g) => {
                    self.graph_cache = g;
                }
                Err(e) => {
                    self.status_msg = format!("构建双链图谱失败：{e}");
                }
            }
        }
    }

    pub fn sync_disk_from_workspace(
        &mut self,
        window: &mut Window,
        cx: &mut Context<AtelierApp>,
    ) {
        let default_ai = self.active_space().default_ai_exclude;
        if let Some(idx) = &mut self.index {
            match idx.sync_workspace_from_disk(default_ai) {
                Ok(report) => {
                    self.disk_dirty = false;
                    self.mark_self_write();
                    self.status_msg = format!(
                        "同步完成 · 新增 {} · 更新 {} · 移除 {}",
                        report.added, report.updated, report.removed
                    );
                }
                Err(e) => {
                    self.status_msg = format!("同步磁盘失败：{e}");
                    return;
                }
            }
        }
        self.reload_from_index_preserving_dirty(true, window, cx);
    }

    pub fn select_document_by_title_or_id(
        &mut self,
        target: &str,
        window: &mut Window,
        cx: &mut Context<AtelierApp>,
    ) {
        let (clean_target, heading_anchor) = match target.split_once('#') {
            Some((t, h)) => (t.trim(), Some(h.trim().to_lowercase())),
            None => (target.trim(), None),
        };
        let needle = clean_target.to_lowercase();
        let found = self
            .all_docs
            .iter()
            .find(|d| {
                d.id.eq_ignore_ascii_case(&needle)
                    || d.title.to_lowercase() == needle
                    || d.rel_path.trim_end_matches(".md").to_lowercase() == needle
            })
            .or_else(|| {
                self.all_docs
                    .iter()
                    .find(|d| d.title.to_lowercase().contains(&needle))
            })
            .map(|d| d.id.clone());
        if let Some(id) = found {
            // Auto-save dirty edits BEFORE switching to Reader mode!
            if self.pane_mode != KnowledgePaneMode::Reader
                && self.is_editor_dirty(cx)
                && !self.save_current_document_quiet(cx)
            {
                return;
            }
            self.select_document(&id, window, cx);
            self.pane_mode = KnowledgePaneMode::Reader;
            if let Some(anchor) = heading_anchor.filter(|a| !a.is_empty())
                && let Some(parsed) = &self.selected_parsed
            {
                let total_lines = parsed.body.lines().count().max(1);
                if let Some((_, _, ln)) = parsed
                    .outline
                    .iter()
                    .find(|(_, title, _)| title.to_lowercase().contains(&anchor))
                {
                    let line_no = *ln;
                    self.scroll_to_line(line_no, total_lines);
                }
            }
            self.status_msg = format!("已跳转至「{clean_target}」");
        } else {
            self.status_msg = format!("当前空间未找到「{clean_target}」");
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
        if space_idx == self.active_space_idx && self.index.is_some() {
            self.close_popovers();
            return;
        }
        if self.pane_mode != KnowledgePaneMode::Reader
            && self.is_editor_dirty(cx)
            && !self.save_current_document_quiet(cx)
        {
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
                self.watcher = WorkspaceChangeWatcher::watch(&space.root_dir).ok();
                self.disk_dirty = false;
                self.last_self_write = None;
                self.feeds = load_feeds(&space.root_dir);
                self.selected_doc_id = None;
                self.filter_tag = None;
                self.hybrid_hits_cache = None;
                self.rag_answer = None;
                self.selected_toc_line = None;
                self.focused_line = None;
                self.pending_scroll_line = None;
                self.selected_version_no = None;
                self.close_popovers();
                self.cancel_edit_highlight(window, cx);
                self.clear_github_pat_input(window, cx);
                self.status_msg = format!(
                    "已切换到「{}」{}",
                    space.name,
                    if space.default_ai_exclude {
                        " · 仅本机"
                    } else {
                        ""
                    }
                );
                self.reload_from_index(window, cx);
            }
            Err(e) => {
                self.status_msg = format!("切换空间失败：{e}");
            }
        }
    }

    pub fn create_space(&mut self, window: &mut Window, cx: &mut Context<AtelierApp>) -> bool {
        let name = self.new_space_name_input.read(cx).value().trim().to_owned();
        if name.is_empty() {
            self.status_msg = "请输入新空间名称".into();
            return false;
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
        self.new_space_ai_exclude = false;
        let idx = self.spaces.len() - 1;
        self.switch_space(idx, window, cx);
        true
    }

    pub fn rename_active_space(&mut self, window: &mut Window, cx: &mut Context<AtelierApp>) {
        let name = self.rename_space_input.read(cx).value().trim().to_owned();
        if name.is_empty() {
            self.status_msg = "空间名称不能为空".into();
            return;
        }
        if let Some(sp) = self.spaces.get_mut(self.active_space_idx) {
            sp.name = name.clone();
        }
        let _ = save_spaces(&self.data_root, &self.spaces);
        self.rename_space_input
            .update(cx, |i, cx| i.set_value(String::new(), window, cx));
        self.renaming_space_open = false;
        self.space_menu_open = false;
        self.status_msg = format!("空间已重命名为「{name}」");
    }

    /// Removes a non-default space from `spaces.toml` without deleting any files on disk.
    pub fn remove_space(
        &mut self,
        space_idx: usize,
        window: &mut Window,
        cx: &mut Context<AtelierApp>,
    ) {
        if space_idx == 0 || space_idx >= self.spaces.len() {
            return;
        }
        let removed = self.spaces.remove(space_idx);
        let _ = save_spaces(&self.data_root, &self.spaces);
        self.confirm_remove_space_idx = None;
        self.space_menu_open = false;
        if self.active_space_idx == space_idx {
            self.active_space_idx = usize::MAX; // force reload into default space 0
            self.switch_space(0, window, cx);
        } else if self.active_space_idx > space_idx {
            self.active_space_idx -= 1;
        }
        self.status_msg = format!("已移除空间「{}」（磁盘文件已保留）", removed.name);
    }

    pub fn rescan_space(&mut self, window: &mut Window, cx: &mut Context<AtelierApp>) {
        self.sync_disk_from_workspace(window, cx);
    }

    pub fn create_document(
        &mut self,
        kind: KnowledgeKind,
        window: &mut Window,
        cx: &mut Context<AtelierApp>,
    ) {
        if self.pane_mode != KnowledgePaneMode::Reader && self.is_editor_dirty(cx) {
            self.save_current_document_quiet(cx);
        }
        let Some(idx) = &mut self.index else {
            return;
        };
        let default_ai = idx.space().default_ai_exclude;
        let active_proj = self.filter_project.clone().unwrap_or_default();
        let (title, rel_dir, body, tags) = if kind == KnowledgeKind::Runbook {
            (
                format!("新建运维 Runbook {}", Local::now().format("%m-%d %H:%M")),
                "runbooks",
                "# 运维排查步骤\n\n## 1. 查看服务日志\n\n```bash atelier:ssh name=\"查看服务状态\" confirm=false\nsystemctl status {{service:nginx}} --no-pager\n```\n\n## 2. 排查数据库活跃连接\n\n```sql atelier:db name=\"查看连接数\" confirm=false\nSELECT count(*) FROM pg_stat_activity;\n```\n"
                    .to_string(),
                vec!["runbook".into(), "ops".into()],
            )
        } else {
            (
                format!("新建笔记 {}", Local::now().format("%m-%d %H:%M")),
                "notes",
                "# 新建笔记\n\n支持 `[[双链]]`、5 色划线批注与可执行 Runbook 代码块。\n".to_string(),
                vec!["note".into()],
            )
        };

        let mut fm = Frontmatter::new_note(&title, active_proj);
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
                self.mark_self_write();
                self.pane_mode = KnowledgePaneMode::SplitPreview;
                self.status_msg = format!("已创建 {rel_path}");
                self.selected_doc_id = Some(doc_id);
                self.reload_from_index(window, cx);
                self.editor_title_input.update(cx, |i, cx| i.focus(window, cx));
            }
            Err(e) => {
                self.status_msg = format!("创建文档失败：{e}");
            }
        }
    }

    pub fn is_editor_dirty(&self, cx: &App) -> bool {
        let Some(parsed) = &self.selected_parsed else {
            return false;
        };
        let title = self.editor_title_input.read(cx).value().trim().to_owned();
        let project = self.editor_project_input.read(cx).value().trim().to_owned();
        let tags_now: Vec<String> = self
            .editor_tags_input
            .read(cx)
            .value()
            .split([',', '，'])
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect();
        let body = self.editor_body_input.read(cx).value().to_string();
        title != parsed.frontmatter.title.trim()
            || project != parsed.frontmatter.project.trim()
            || tags_now != parsed.frontmatter.tags
            || self.editor_kind != parsed.frontmatter.kind
            || body != parsed.body
    }

    pub fn delete_current_document(&mut self, window: &mut Window, cx: &mut Context<AtelierApp>) {
        let Some(rel_path) = self.selected_rel_path.clone() else {
            return;
        };
        let space_root = self.active_space().root_dir.clone();
        let default_ai = self.active_space().default_ai_exclude;
        let full = space_root.join(&rel_path);
        if full.exists() {
            let Ok(canon_root) = std::fs::canonicalize(&space_root) else {
                self.status_msg = "无法定位空间根目录".into();
                return;
            };
            let Ok(canon_file) = std::fs::canonicalize(&full) else {
                self.status_msg = "无法定位目标文件".into();
                return;
            };
            if !canon_file.starts_with(&canon_root) || !canon_file.is_file() {
                self.status_msg = "无法删除空间目录外的文件".into();
                return;
            }
            if let Err(e) = std::fs::remove_file(&canon_file) {
                self.status_msg = format!("删除失败：{e}");
                return;
            }
        }
        self.mark_self_write();
        if let Some(idx) = &mut self.index {
            let _ = idx.sync_workspace_from_disk(default_ai);
        }
        self.selected_doc_id = None;
        self.selected_rel_path = None;
        self.selected_parsed = None;
        self.confirm_delete_doc_id = None;
        self.status_msg = "已删除笔记".into();
        self.reload_from_index(window, cx);
    }

    /// Saves edits to disk & index without reloading UI selection (used before auto-switching docs).
    /// Returns `true` on success and updates `selected_parsed` in place so `is_editor_dirty` clears immediately.
    fn save_current_document_quiet(&mut self, cx: &App) -> bool {
        let (Some(rel_path), Some(parsed)) =
            (self.selected_rel_path.clone(), self.selected_parsed.clone())
        else {
            return true;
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
        fm.kind = self.editor_kind;
        fm.tags = tags_raw
            .split([',', '，'])
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect();
        fm.revision += 1;
        fm.updated_at = Utc::now();

        let default_ai = self.active_space().default_ai_exclude;
        let write_res = {
            let Some(idx) = &mut self.index else {
                self.status_msg = "自动保存失败：索引不可用".into();
                return false;
            };
            idx.write_document(&rel_path, &fm, &body)
        };
        match write_res {
            Ok(_) => {
                self.mark_self_write();
                let raw = mod_knowledge::markdown::serialize_document(&fm, &body);
                let refreshed = parse_markdown_document(&raw, &fm.title, &rel_path, default_ai);
                if let Some(doc) = self.all_docs.iter_mut().find(|d| d.id == fm.id) {
                    doc.title = fm.title.clone();
                    doc.kind = fm.kind;
                    doc.project = fm.project.clone();
                    doc.tags = fm.tags.clone();
                    doc.updated_at = fm.updated_at;
                }
                self.selected_parsed = Some(refreshed);
                self.refresh_visible_docs();
                self.status_msg = format!("已自动保存「{}」· v{}", fm.title, fm.revision);
                true
            }
            Err(e) => {
                self.status_msg = format!("自动保存失败，已取消切换以保护未保存修改：{e}");
                false
            }
        }
    }

    pub fn save_current_document(&mut self, window: &mut Window, cx: &mut Context<AtelierApp>) {
        let (Some(rel_path), Some(parsed)) =
            (self.selected_rel_path.clone(), self.selected_parsed.clone())
        else {
            return;
        };
        let title_input_raw = self.editor_title_input.read(cx).value().trim().to_owned();
        let tags_raw = self.editor_tags_input.read(cx).value().to_string();
        let project = self.editor_project_input.read(cx).value().trim().to_owned();
        let body = self.editor_body_input.read(cx).value().to_string();

        let mut fm = parsed.frontmatter;
        let title_was_empty = title_input_raw.is_empty();
        if !title_was_empty {
            fm.title = title_input_raw;
        }
        fm.project = project;
        fm.kind = self.editor_kind;
        fm.tags = tags_raw
            .split([',', '，'])
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect();
        fm.revision += 1;
        fm.updated_at = Utc::now();

        let default_ai = self.active_space().default_ai_exclude;
        if let Some(idx) = &mut self.index {
            match idx.write_document(&rel_path, &fm, &body) {
                Ok(_) => {
                    self.mark_self_write();
                    self.status_msg = if title_was_empty {
                        format!("已保存 · v{}（标题为空已保留原标题）", fm.revision)
                    } else {
                        format!("已保存 · v{}", fm.revision)
                    };
                }
                Err(e) => {
                    self.status_msg = format!("保存失败：{e}");
                    return;
                }
            }
        }

        // Preserve editor cursor and scroll offset by updating in-memory parsed state and metadata
        // WITHOUT calling `editor_body_input.set_value(...)`!
        let raw = mod_knowledge::markdown::serialize_document(&fm, &body);
        let refreshed = parse_markdown_document(&raw, &fm.title, &rel_path, default_ai);
        if title_was_empty {
            let restored_title = fm.title.clone();
            self.editor_title_input
                .update(cx, |i, cx| i.set_value(restored_title, window, cx));
        }
        self.rebuild_runbook_param_fields(&refreshed, false, window, cx);
        self.selected_parsed = Some(refreshed);
        if let Some(doc_id) = self.selected_doc_id.clone()
            && let Some(idx) = &self.index
        {
            self.selected_highlights = idx.list_highlights(&doc_id).unwrap_or_default();
            if let Some(p) = &self.selected_parsed {
                self.selected_backlinks =
                    idx.backlinks_to(&p.frontmatter.title).unwrap_or_default();
            }
            self.selected_versions = idx.list_versions(&doc_id).unwrap_or_default();
            self.ssh_snippets_cache = idx
                .list_snippets()
                .unwrap_or_default()
                .into_iter()
                .filter(|s| s.target_app == "ssh")
                .collect();
            self.graph_cache = idx.build_backlink_graph().unwrap_or_default();
        }
        if let Some(doc) = self.all_docs.iter_mut().find(|d| d.id == fm.id) {
            doc.title = fm.title.clone();
            doc.kind = fm.kind;
            doc.project = fm.project.clone();
            doc.tags = fm.tags.clone();
            doc.updated_at = fm.updated_at;
        }
        self.refresh_visible_docs();
    }

    pub fn toggle_current_ai_exclude(&mut self, window: &mut Window, cx: &mut Context<AtelierApp>) {
        if self.pane_mode != KnowledgePaneMode::Reader
            && self.is_editor_dirty(cx)
            && !self.save_current_document_quiet(cx)
        {
            return;
        }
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
                    self.mark_self_write();
                    self.status_msg = if enabled {
                        "已设为仅本机 · 不会发给 AI".into()
                    } else {
                        "已允许 AI 检索这篇笔记".into()
                    };
                }
                Err(e) => {
                    self.status_msg = format!("更新隐私标记失败：{e}");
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
                self.status_msg = format!("已导出归档：{}", dest.display());
            }
            Err(e) => {
                self.status_msg = format!("导出归档失败：{e}");
            }
        }
    }

    /// Opens the in-document search bar (`⌘F`) and focuses its input.
    pub fn open_doc_find(&mut self, window: &mut Window, cx: &mut Context<AtelierApp>) {
        self.doc_find_open = true;
        self.doc_find_match_idx = 0;
        self.doc_find_input
            .update(cx, |i, cx| i.focus(window, cx));
        self.jump_to_current_doc_find(cx);
    }

    pub fn close_doc_find(&mut self) {
        self.doc_find_open = false;
        self.doc_find_match_idx = 0;
    }

    /// Returns 1-based line numbers in the current document body matching `doc_find_input`.
    pub fn doc_find_match_lines(&self, cx: &App) -> Vec<u32> {
        let q = self.doc_find_input.read(cx).value().trim().to_lowercase();
        if q.is_empty() {
            return Vec::new();
        }
        let body = if self.pane_mode == KnowledgePaneMode::Reader {
            self.selected_parsed
                .as_ref()
                .map(|p| p.body.as_str())
                .unwrap_or("")
                .to_string()
        } else {
            self.editor_body_input.read(cx).value().to_string()
        };
        find_matching_lines(&body, &q)
    }

    pub fn jump_to_current_doc_find(&mut self, cx: &App) {
        let lines = self.doc_find_match_lines(cx);
        if lines.is_empty() {
            return;
        }
        let idx = self.doc_find_match_idx.min(lines.len() - 1);
        self.doc_find_match_idx = idx;
        let total_lines = self
            .selected_parsed
            .as_ref()
            .map(|p| p.body.lines().count().max(1))
            .unwrap_or(1);
        self.scroll_to_line(lines[idx], total_lines);
    }

    pub fn step_doc_find(&mut self, delta: isize, cx: &App) {
        let lines = self.doc_find_match_lines(cx);
        if lines.is_empty() {
            self.doc_find_match_idx = 0;
            return;
        }
        let len = lines.len();
        self.doc_find_match_idx = if delta < 0 {
            self.doc_find_match_idx.checked_sub(1).unwrap_or(len - 1)
        } else {
            (self.doc_find_match_idx + 1) % len
        };
        let total_lines = self
            .selected_parsed
            .as_ref()
            .map(|p| p.body.lines().count().max(1))
            .unwrap_or(1);
        self.scroll_to_line(lines[self.doc_find_match_idx], total_lines);
    }

    /// Wraps selected text in the Markdown editor with `**...**` (bound to `⌘B` inside `KnowledgeEditor`).
    pub fn toggle_editor_bold(&mut self, window: &mut Window, cx: &mut Context<AtelierApp>) {
        crate::ui::wrap_selected_text(
            &self.editor_body_input,
            "**",
            "**",
            "重点内容",
            window,
            cx,
        );
    }

    /// Immediately creates a persistent `TextQuote` highlight from a mouse-drag selection in Reader.
    pub fn quick_create_highlight(
        &mut self,
        quote: String,
        color: HighlightColor,
        window: &mut Window,
        cx: &mut Context<AtelierApp>,
    ) -> bool {
        let quote = quote.trim().to_owned();
        let (Some(doc_id), Some(parsed)) =
            (self.selected_doc_id.clone(), self.selected_parsed.as_ref())
        else {
            return false;
        };
        if quote.is_empty() {
            return false;
        }
        let Some(hl) = build_highlight_anchor(&doc_id, &parsed.body, &quote, color, "") else {
            // Fallback to opening drawer prefilled if inline markdown spans split the raw quote.
            self.highlight_color = color;
            self.open_highlight_for_quote(quote, window, cx);
            return false;
        };
        if let Some(idx) = &self.index {
            match idx.upsert_highlight(&hl) {
                Ok(()) => {
                    self.highlight_color = color;
                    self.active_highlight_id = Some(hl.id);
                    self.reader_sel = None;
                    self.status_msg = "已添加划线".into();
                }
                Err(e) => {
                    self.status_msg = format!("保存划线失败：{e}");
                    return false;
                }
            }
        }
        self.reload_from_index_preserving_dirty(true, window, cx);
        true
    }

    /// Pre-fills the Highlights drawer with a paragraph quote so users can highlight in 1 click.
    pub fn open_highlight_for_quote(
        &mut self,
        quote: String,
        window: &mut Window,
        cx: &mut Context<AtelierApp>,
    ) {
        self.active_drawer = KnowledgeDrawer::Highlights;
        self.more_menu_open = false;
        self.editing_highlight_id = None;
        self.highlight_quote_input
            .update(cx, |i, cx| i.set_value(quote, window, cx));
        self.highlight_note_input.update(cx, |i, cx| {
            i.set_value(String::new(), window, cx);
            i.focus(window, cx);
        });
    }

    /// Opens the Highlights drawer in edit mode for an existing highlight.
    pub fn start_edit_highlight(
        &mut self,
        hl_id: &str,
        window: &mut Window,
        cx: &mut Context<AtelierApp>,
    ) {
        let Some(hl) = self
            .selected_highlights
            .iter()
            .find(|h| h.id == hl_id)
            .cloned()
        else {
            return;
        };
        self.active_drawer = KnowledgeDrawer::Highlights;
        self.more_menu_open = false;
        self.editing_highlight_id = Some(hl.id.clone());
        self.active_highlight_id = Some(hl.id);
        self.highlight_color = hl.color;
        self.highlight_quote_input
            .update(cx, |i, cx| i.set_value(hl.quote, window, cx));
        self.highlight_note_input.update(cx, |i, cx| {
            i.set_value(hl.note, window, cx);
            i.focus(window, cx);
        });
    }

    pub fn cancel_edit_highlight(&mut self, window: &mut Window, cx: &mut Context<AtelierApp>) {
        self.editing_highlight_id = None;
        self.highlight_quote_input
            .update(cx, |i, cx| i.set_value(String::new(), window, cx));
        self.highlight_note_input
            .update(cx, |i, cx| i.set_value(String::new(), window, cx));
    }

    pub fn save_or_add_highlight(&mut self, window: &mut Window, cx: &mut Context<AtelierApp>) {
        if let Some(edit_id) = self.editing_highlight_id.clone() {
            let note = self.highlight_note_input.read(cx).value().trim().to_owned();
            if let Some(idx) = &self.index {
                match idx.update_highlight(&edit_id, self.highlight_color, &note) {
                    Ok(_) => {
                        self.editing_highlight_id = None;
                        self.highlight_quote_input
                            .update(cx, |i, cx| i.set_value(String::new(), window, cx));
                        self.highlight_note_input
                            .update(cx, |i, cx| i.set_value(String::new(), window, cx));
                        self.status_msg = "已更新划线批注".into();
                    }
                    Err(e) => {
                        self.status_msg = format!("更新划线失败：{e}");
                        return;
                    }
                }
            }
            self.reload_from_index_preserving_dirty(true, window, cx);
            return;
        }
        self.add_highlight(window, cx);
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
            self.status_msg = "未在当前文档正文找到该摘录文本，请点段落悬浮划线图标或核对原文".into();
            return;
        };
        if let Some(idx) = &self.index {
            match idx.upsert_highlight(&hl) {
                Ok(()) => {
                    self.highlight_quote_input
                        .update(cx, |i, cx| i.set_value(String::new(), window, cx));
                    self.highlight_note_input
                        .update(cx, |i, cx| i.set_value(String::new(), window, cx));
                    self.active_highlight_id = Some(hl.id);
                    self.status_msg = "已保存划线批注".into();
                }
                Err(e) => {
                    self.status_msg = format!("保存划线失败：{e}");
                    return;
                }
            }
        }
        self.reload_from_index_preserving_dirty(true, window, cx);
    }

    pub fn delete_highlight(
        &mut self,
        hl_id: &str,
        window: &mut Window,
        cx: &mut Context<AtelierApp>,
    ) {
        if let Some(idx) = &self.index {
            match idx.delete_highlight(hl_id) {
                Ok(_) => {
                    if self.editing_highlight_id.as_deref() == Some(hl_id) {
                        self.cancel_edit_highlight(window, cx);
                    }
                    if self.active_highlight_id.as_deref() == Some(hl_id) {
                        self.active_highlight_id = None;
                    }
                    self.status_msg = "已删除划线".into();
                }
                Err(e) => {
                    self.status_msg = format!("删除划线失败：{e}");
                    return;
                }
            }
        }
        self.reload_from_index_preserving_dirty(true, window, cx);
    }

    /// Scrolls the reader to the exact anchored line containing `hl` (honoring `prefix`/`suffix`/`start_offset`).
    pub fn locate_highlight(&mut self, hl: &Highlight) {
        self.active_highlight_id = Some(hl.id.clone());
        let Some(parsed) = &self.selected_parsed else {
            return;
        };
        let total_lines = parsed.body.lines().count().max(1);
        if let Some((start, _)) = hl.reanchor(&parsed.body) {
            let ln = (parsed.body[..start].bytes().filter(|&b| b == b'\n').count() + 1) as u32;
            self.scroll_to_line(ln, total_lines);
            return;
        }
        let blocks = parse_markdown_blocks_with_lines(&parsed.body);
        for lb in &blocks {
            let text_opt = match &lb.block {
                MdBlock::Paragraph(t)
                | MdBlock::Quote(t)
                | MdBlock::ListItem { text: t, .. }
                | MdBlock::OrderedListItem { text: t, .. }
                | MdBlock::TaskItem { text: t, .. } => Some(t.as_str()),
                _ => None,
            };
            if let Some(text) = text_opt {
                let stripped = markdown_view::strip_inline_markdown(text);
                if text.contains(&hl.quote) || stripped.contains(&hl.quote) {
                    self.scroll_to_line(lb.start_line, total_lines);
                    return;
                }
            }
        }
    }

    pub fn restore_version(
        &mut self,
        version: i64,
        window: &mut Window,
        cx: &mut Context<AtelierApp>,
    ) {
        let Some(doc_id) = self.selected_doc_id.clone() else {
            return;
        };
        if let Some(idx) = &mut self.index {
            match idx.restore_version(&doc_id, version) {
                Ok(_) => {
                    self.mark_self_write();
                    self.confirm_restore_version = None;
                    self.selected_version_no = None;
                    self.status_msg = format!("已恢复历史版本 v{version}（当前内容已自动存档）");
                }
                Err(e) => {
                    self.status_msg = format!("恢复版本失败：{e}");
                    return;
                }
            }
        }
        self.reload_from_index(window, cx);
    }

    pub fn add_rss_feed(&mut self, window: &mut Window, cx: &mut Context<AtelierApp>) {
        let title = self.rss_title_input.read(cx).value().trim().to_owned();
        let raw_url = self.rss_url_input.read(cx).value().trim().to_owned();
        let url = tasks::normalize_user_clip_url(&raw_url);
        if url.is_empty() {
            self.status_msg = "请输入 RSS 或 Atom 订阅链接".into();
            return;
        }
        if validate_outbound_url(&url, false).is_err() {
            self.status_msg = "订阅地址不可访问（仅支持公网 http/https 地址）".into();
            return;
        }
        if self.feeds.iter().any(|f| f.url == url) {
            self.status_msg = "该订阅源已存在".into();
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
        self.status_msg = format!("已添加订阅源「{final_title}」");
    }

    pub fn delete_rss_feed(&mut self, feed_id: &str) {
        let before = self.feeds.len();
        self.feeds.retain(|f| f.id != feed_id);
        if self.feeds.len() != before {
            let _ = save_feeds(&self.active_space().root_dir, &self.feeds);
            self.confirm_delete_feed_id = None;
            self.status_msg = "已移除订阅源".into();
        }
    }

    pub fn import_opml(&mut self, window: &mut Window, cx: &mut Context<AtelierApp>) {
        let xml = self.opml_input.read(cx).value().trim().to_owned();
        if xml.is_empty() {
            self.status_msg = "请粘贴 OPML XML 内容".into();
            return;
        }
        match parse_opml(&xml) {
            Ok(imported) => {
                let total = imported.len();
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
                let skipped = total.saturating_sub(added);
                self.status_msg = if skipped > 0 {
                    format!("已导入 {added} 个订阅源（跳过 {skipped} 个重复或不可访问地址）")
                } else {
                    format!("已导入 {added} 个订阅源")
                };
            }
            Err(e) => {
                self.status_msg = format!("解析 OPML 失败：{e}");
            }
        }
    }

    pub fn drain_async_events(
        &mut self,
        window: &mut Window,
        cx: &mut Context<AtelierApp>,
    ) -> bool {
        self.apply_pending_scroll_if_ready();
        let mut changed = false;
        if let Some(watcher) = &self.watcher
            && watcher.take_dirty()
        {
            let within_self_write = self
                .last_self_write
                .is_some_and(|t| t.elapsed() < Duration::from_millis(800));
            if !within_self_write && !self.disk_dirty {
                self.disk_dirty = true;
                self.status_msg = "检测到外部文件变更，点击「同步」刷新索引".into();
                changed = true;
            }
        }

        let events: Vec<KnowledgeAsyncEvent> = self
            .async_events
            .lock()
            .map(|mut g| g.drain(..).collect())
            .unwrap_or_default();
        if events.is_empty() {
            return changed;
        }
        let active_space_id = self.active_space().id.clone();
        let mut need_reload = false;
        let mut force_select_reload = false;
        for ev in events {
            match ev {
                KnowledgeAsyncEvent::ClipFinished {
                    space_id,
                    from_html,
                    result,
                } => {
                    self.clip_busy = false;
                    let same_space = space_id == active_space_id;
                    match result {
                        Ok((doc_id, title)) => {
                            self.clip_url_input
                                .update(cx, |i, cx| i.set_value(String::new(), window, cx));
                            self.clip_html_input
                                .update(cx, |i, cx| i.set_value(String::new(), window, cx));
                            self.clip_html_title_input
                                .update(cx, |i, cx| i.set_value(String::new(), window, cx));
                            self.pending_clip_html = None;
                            if same_space {
                                if self.pane_mode != KnowledgePaneMode::Reader
                                    && self.is_editor_dirty(cx)
                                {
                                    let _ = self.save_current_document_quiet(cx);
                                }
                                self.selected_doc_id = Some(doc_id);
                                self.close_active_drawer(window, cx);
                                self.pane_mode = KnowledgePaneMode::Reader;
                                self.status_msg = format!("已剪藏入库：「{title}」");
                                need_reload = true;
                                force_select_reload = true;
                            } else {
                                self.status_msg =
                                    format!("后台空间已剪藏入库：「{title}」");
                            }
                        }
                        Err(e) => {
                            self.status_msg = if from_html {
                                format!("富文本导入失败：{e}")
                            } else {
                                format!("抓取失败（可改用下方剪贴板富文本导入）：{e}")
                            };
                        }
                    }
                }
                KnowledgeAsyncEvent::ResyncFinished {
                    space_id,
                    doc_id,
                    result,
                } => {
                    self.resync_busy = false;
                    let same_space = space_id == active_space_id;
                    match result {
                        Ok(title) => {
                            if same_space {
                                self.selected_doc_id = Some(doc_id);
                                self.status_msg = format!("已重新抓取「{title}」（旧版已存历史）");
                                need_reload = true;
                                force_select_reload = true;
                            } else {
                                self.status_msg = format!("后台空间已重新抓取「{title}」");
                            }
                        }
                        Err(e) => {
                            self.status_msg = format!("重新抓取失败：{e}");
                        }
                    }
                }
                KnowledgeAsyncEvent::RssChecked {
                    space_id,
                    feed_id,
                    primed,
                    result,
                } => {
                    self.rss_busy_feeds.remove(&feed_id);
                    let same_space = space_id == active_space_id;
                    if same_space {
                        if let Some(f) = self.feeds.iter_mut().find(|x| x.id == feed_id) {
                            f.primed = primed;
                        }
                        let _ = save_feeds(&self.active_space().root_dir, &self.feeds);
                    } else if let Some(sp) = self.spaces.iter().find(|s| s.id == space_id) {
                        let mut other_feeds = load_feeds(&sp.root_dir);
                        if let Some(f) = other_feeds.iter_mut().find(|x| x.id == feed_id) {
                            f.primed = primed;
                        }
                        let _ = save_feeds(&sp.root_dir, &other_feeds);
                    }
                    match result {
                        Ok(0) => {
                            self.status_msg =
                                "订阅同步完成：已建立增量基线，或暂无新文章（可点「拉近期5篇」）"
                                    .into();
                        }
                        Ok(n) => {
                            self.status_msg = format!("订阅同步完成：新增 {n} 篇文章");
                            if same_space {
                                need_reload = true;
                            }
                        }
                        Err(e) => {
                            self.status_msg = format!("订阅拉取失败：{e}");
                        }
                    }
                }
                KnowledgeAsyncEvent::RssAllChecked {
                    space_id,
                    updated_primed,
                    total_added,
                    ok_feeds,
                    total_feeds,
                    errors,
                } => {
                    self.rss_refreshing_all = false;
                    let same_space = space_id == active_space_id;
                    if same_space {
                        for (fid, primed) in updated_primed {
                            if let Some(f) = self.feeds.iter_mut().find(|x| x.id == fid) {
                                f.primed = primed;
                            }
                        }
                        let _ = save_feeds(&self.active_space().root_dir, &self.feeds);
                    } else if let Some(sp) = self.spaces.iter().find(|s| s.id == space_id) {
                        let mut other_feeds = load_feeds(&sp.root_dir);
                        for (fid, primed) in updated_primed {
                            if let Some(f) = other_feeds.iter_mut().find(|x| x.id == fid) {
                                f.primed = primed;
                            }
                        }
                        let _ = save_feeds(&sp.root_dir, &other_feeds);
                    }
                    if errors.is_empty() {
                        self.status_msg = format!(
                            "全部订阅刷新完成（{ok_feeds}/{total_feeds}）：新增 {total_added} 篇"
                        );
                    } else {
                        self.status_msg = format!(
                            "订阅刷新完成（成功 {ok_feeds}/{total_feeds} · 新增 {total_added} 篇 · {} 个失败）",
                            errors.len()
                        );
                    }
                    if same_space && total_added > 0 {
                        need_reload = true;
                    }
                }
                KnowledgeAsyncEvent::RagAnswered {
                    space_id,
                    scope,
                    result,
                } => {
                    self.rag_busy = false;
                    if space_id != active_space_id {
                        continue;
                    }
                    match result {
                        Ok(ans) => {
                            self.status_msg =
                                if scope == RagScope::Space && self.ai_exclude_count > 0 {
                                    format!(
                                        "已回答 · 引用 {} 处（已排除 {} 篇仅本机）",
                                        ans.citations.len(),
                                        self.ai_exclude_count
                                    )
                                } else {
                                    format!("已回答 · 引用 {} 处", ans.citations.len())
                                };
                            self.rag_answer = Some(ans);
                        }
                        Err(e) => {
                            self.status_msg = format!("问答失败：{e}");
                        }
                    }
                }
                KnowledgeAsyncEvent::EmbeddingsIndexed { space_id, result } => {
                    self.embedding_busy = false;
                    let same_space = space_id == active_space_id;
                    match result {
                        Ok((report, stats)) => {
                            if same_space {
                                self.embedding_stats = stats;
                            }
                            self.status_msg = format!(
                                "语义索引就绪：{} 篇 {} 段（更新 {} · 复用 {} · 跳过仅本机 {}）",
                                stats.0,
                                stats.1,
                                report.indexed_docs,
                                report.skipped_unchanged,
                                report.skipped_private
                            );
                        }
                        Err(e) => {
                            self.status_msg = format!("更新语义索引失败：{e}");
                        }
                    }
                }
                KnowledgeAsyncEvent::HybridSearchReady {
                    space_id,
                    query,
                    result,
                } => {
                    self.hybrid_search_busy = false;
                    if space_id == active_space_id && self.search_query.trim() == query {
                        match result {
                            Ok(hits) => {
                                let n = hits.len();
                                self.hybrid_hits_cache = Some((query, hits));
                                self.refresh_visible_docs();
                                self.status_msg = format!("混合检索命中 {n} 篇");
                            }
                            Err(e) => {
                                self.hybrid_hits_cache = None;
                                self.refresh_visible_docs();
                                self.status_msg = format!("语义检索降级为本机词法：{e}");
                            }
                        }
                    }
                }
            }
        }
        if need_reload {
            self.disk_dirty = false;
            self.mark_self_write();
            self.reload_from_index_preserving_dirty(!force_select_reload, window, cx);
        }
        true
    }
}

// ============================================================================
// Pure helpers (100% unit-testable headless)
// ============================================================================

pub fn format_relative_time(dt: DateTime<Utc>, now: DateTime<Utc>) -> String {
    let secs = (now - dt).num_seconds();
    if secs < 60 {
        "刚刚更新".into()
    } else if secs < 3600 {
        format!("{} 分钟前更新", secs / 60)
    } else if secs < 86_400 {
        format!("{} 小时前更新", secs / 3600)
    } else if secs < 7 * 86_400 {
        format!("{} 天前更新", secs / 86_400)
    } else {
        dt.with_timezone(&Local).format("%m 月 %d 日").to_string()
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
    let default_space = SpaceConfig::default_at(data_root.join("default"), "默认空间");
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
        KnowledgeFilterKind::Favorite => d.favorite,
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

/// Builds a Text-Quote Anchoring `Highlight` with up to 32 UTF-8 chars of `prefix` and `suffix`.
/// Supports quotes copied from rendered visible text (spanning bold/italic/inline code) as well
/// as raw Markdown text.
pub fn build_highlight_anchor(
    doc_id: &str,
    body: &str,
    quote: &str,
    color: HighlightColor,
    note: &str,
) -> Option<Highlight> {
    let (search_haystack, start_offset) = if let Some(pos) = body.find(quote) {
        (body.to_owned(), pos)
    } else {
        let stripped = markdown_view::strip_inline_markdown(body);
        let pos = stripped.find(quote)?;
        (stripped, pos)
    };
    let prefix: String = search_haystack[..start_offset]
        .chars()
        .rev()
        .take(32)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    let suffix: String = search_haystack[start_offset + quote.len()..]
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

/// Returns all 1-based line numbers in `body` containing `query` (case-insensitive).
pub fn find_matching_lines(body: &str, query: &str) -> Vec<u32> {
    let q = query.trim().to_lowercase();
    if q.is_empty() {
        return Vec::new();
    }
    body.lines()
        .enumerate()
        .filter_map(|(i, line)| line.to_lowercase().contains(&q).then_some((i + 1) as u32))
        .collect()
}
