//! Data models for RFC-02 `mod-knowledge` (Multi-Space, Frontmatter, 5-Color Text-Quote
//! Anchoring Highlights, Reading Lifecycle, Executable Runbook Snippets, RSS Feeds, Versions).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum KnowledgeKind {
    #[default]
    Note,
    Clip,
    Feed,
    Runbook,
    Snippet,
    Doc,
}

impl KnowledgeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Note => "note",
            Self::Clip => "clip",
            Self::Feed => "feed",
            Self::Runbook => "runbook",
            Self::Snippet => "snippet",
            Self::Doc => "doc",
        }
    }

    pub fn from_str_lossy(s: &str) -> Self {
        match s.trim().to_lowercase().as_str() {
            "clip" => Self::Clip,
            "feed" => Self::Feed,
            "runbook" => Self::Runbook,
            "snippet" => Self::Snippet,
            "doc" => Self::Doc,
            _ => Self::Note,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HighlightColor {
    Yellow,
    Green,
    Blue,
    Pink,
    Purple,
}

impl HighlightColor {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Yellow => "yellow",
            Self::Green => "green",
            Self::Blue => "blue",
            Self::Pink => "pink",
            Self::Purple => "purple",
        }
    }

    pub fn from_str_lossy(s: &str) -> Self {
        match s {
            "green" => Self::Green,
            "blue" => Self::Blue,
            "pink" => Self::Pink,
            "purple" => Self::Purple,
            _ => Self::Yellow,
        }
    }
}

/// Text-Quote Anchoring highlight (inherited from `zhi-stack` v0.3.0).
/// Survives article re-syncs and minor edits by matching `prefix + quote + suffix`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Highlight {
    pub id: String,
    pub doc_id: String,
    pub quote: String,
    pub prefix: String,
    pub suffix: String,
    pub start_offset: usize,
    pub color: HighlightColor,
    pub note: String,
    pub revision: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl Highlight {
    /// Re-locates this highlight inside updated document `text`, returning the best byte range.
    pub fn reanchor(&self, text: &str) -> Option<(usize, usize)> {
        if self.quote.is_empty() {
            return None;
        }
        // 1. Exact fast-path at recorded offset
        if self.start_offset + self.quote.len() <= text.len()
            && text.is_char_boundary(self.start_offset)
            && text.is_char_boundary(self.start_offset + self.quote.len())
            && text[self.start_offset..self.start_offset + self.quote.len()] == self.quote
        {
            return Some((self.start_offset, self.start_offset + self.quote.len()));
        }

        // 2. Context-scored search across all occurrences of `quote` using 32-char prefix/suffix
        let mut best: Option<(usize, i32)> = None;
        let mut search_from = 0;
        while let Some(rel) = text[search_from..].find(&self.quote) {
            let pos = search_from + rel;
            let mut score = 0i32;
            if !self.prefix.is_empty() && text[..pos].ends_with(&self.prefix) {
                score += 100;
            }
            let after = pos + self.quote.len();
            if !self.suffix.is_empty() && text[after..].starts_with(&self.suffix) {
                score += 100;
            }
            let dist = (pos as isize - self.start_offset as isize).unsigned_abs();
            score -= (dist / 64).min(50) as i32;
            if best.is_none_or(|(_, best_score)| score > best_score) {
                best = Some((pos, score));
            }
            search_from = pos + 1;
            while search_from < text.len() && !text.is_char_boundary(search_from) {
                search_from += 1;
            }
        }
        best.map(|(pos, _)| (pos, pos + self.quote.len()))
    }
}

/// Per-document reading lifecycle state (inherited from `zhi-stack`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ItemState {
    pub favorite: bool,
    pub later: bool,
    pub archived: bool,
    pub progress: u8,
    pub visit_count: u64,
    pub annotation: String,
    pub last_opened_at: Option<DateTime<Utc>>,
}

/// Unified YAML Frontmatter stored at the top of every `.md` file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Frontmatter {
    pub id: String,
    pub kind: KnowledgeKind,
    pub category: String,
    pub title: String,
    #[serde(default)]
    pub author: String,
    #[serde(default)]
    pub source_name: String,
    #[serde(default)]
    pub source_url: String,
    #[serde(default)]
    pub project: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub favorite: bool,
    #[serde(default)]
    pub later: bool,
    #[serde(default)]
    pub archived: bool,
    /// Hard RFC-02 privacy guard: when true, document is NEVER sent to remote Embedding or LLM APIs.
    #[serde(default)]
    pub ai_exclude: bool,
    #[serde(default)]
    pub target_app: Option<String>,
    #[serde(default)]
    pub target_tags: Vec<String>,
    #[serde(default = "default_revision")]
    pub revision: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

fn default_revision() -> i64 {
    1
}

impl Frontmatter {
    pub fn new_note(title: impl Into<String>, project: impl Into<String>) -> Self {
        let now = Utc::now();
        Self {
            id: format!("kn_{}", uuid::Uuid::new_v4().simple()),
            kind: KnowledgeKind::Note,
            category: "note".into(),
            title: title.into(),
            author: String::new(),
            source_name: String::new(),
            source_url: String::new(),
            project: project.into(),
            tags: vec![],
            summary: String::new(),
            favorite: false,
            later: false,
            archived: false,
            ai_exclude: false,
            target_app: None,
            target_tags: vec![],
            revision: 1,
            created_at: now,
            updated_at: now,
        }
    }
}

/// Executable `atelier:ssh` / `atelier:db` code block extracted from Markdown Runbooks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutableSnippet {
    pub id: String,
    pub doc_id: String,
    pub title: String,
    pub lang: String,
    pub target_app: String, // "ssh" | "db"
    pub code: String,
    /// Parameter name -> optional default value (from `{{param:default}}`).
    pub params: BTreeMap<String, String>,
    pub confirm_required: bool,
    pub start_line: u32,
}

impl ExecutableSnippet {
    /// Expands `{{param:default}}` placeholders using user-supplied `values`.
    pub fn render_command(&self, values: &BTreeMap<String, String>) -> String {
        let mut out = self.code.clone();
        for (name, default_val) in &self.params {
            let val = values.get(name).unwrap_or(default_val);
            let with_def = format!("{{{{{name}:{default_val}}}}}");
            let plain = format!("{{{{{name}}}}}");
            out = out.replace(&with_def, val).replace(&plain, val);
        }
        out
    }
}

/// Multi-Space configuration persisted at `<space>/.atelier/space.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceConfig {
    pub id: String,
    pub name: String,
    pub root_dir: PathBuf,
    pub default_ai_exclude: bool,
    /// RFC-02 confirmed default: `false` = `notes/clips/runbooks` auto-embed; `feeds/` opt-in only.
    pub auto_embed_feeds: bool,
    /// RFC-02 confirmed default: `true` = localize clip/feed images into `assets/`.
    pub localize_images: bool,
}

impl SpaceConfig {
    pub fn default_at(root_dir: PathBuf, name: impl Into<String>) -> Self {
        let hash = blake3::hash(root_dir.to_string_lossy().as_bytes()).to_hex();
        Self {
            id: format!("sp_{}", &hash[..12]),
            name: name.into(),
            root_dir,
            default_ai_exclude: false,
            auto_embed_feeds: false,
            localize_images: true,
        }
    }
}

/// RSS/Atom feed subscription entry stored in `<space>/.atelier/feeds.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedSubscription {
    pub id: String,
    pub title: String,
    pub url: String,
    pub slug: String,
    pub interval_minutes: u32,
    /// `primed = false` on first add prevents flooding history into `.md` (from `zhi-stack`).
    #[serde(default)]
    pub primed: bool,
    #[serde(default)]
    pub auto_embed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DocVersion {
    pub version: i64,
    pub doc_id: String,
    pub content: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KnowledgeSearchHit {
    pub doc_id: String,
    pub rel_path: String,
    pub title: String,
    pub kind: KnowledgeKind,
    pub project: String,
    pub tags: Vec<String>,
    pub snippet: String,
    pub score: f32,
    pub ai_exclude: bool,
}

/// Summary of an incremental workspace scan against disk (`sync_workspace_from_disk`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskSyncReport {
    pub added: usize,
    pub updated: usize,
    pub removed: usize,
}

/// Table-of-contents heading entry (H1–H4) extracted from Markdown body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TocHeading {
    pub level: u8,
    pub text: String,
    pub line: u32,
}

/// Node in the bidirectional wikilink knowledge graph.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphNode {
    pub doc_id: String,
    pub title: String,
    pub kind: KnowledgeKind,
    pub ai_exclude: bool,
    pub in_degree: usize,
    pub out_degree: usize,
}

/// Directed edge (`from_id` -> `to_id`) parsed from `[[wikilink]]` references.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphEdge {
    pub from_id: String,
    pub to_id: String,
    pub label: String,
}

/// Complete backlink graph of a Knowledge Space.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnowledgeGraph {
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
}

/// Lightweight indexed document summary loaded in a single SQLite query (zero disk reads).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedDocSummary {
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
}

/// Chunk produced by `chunk_markdown` for semantic embedding storage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarkdownChunk {
    pub chunk_idx: usize,
    pub heading: String,
    pub text: String,
    pub content_hash: String,
}

/// Cross-platform logical Knowledge Space metadata synced via RFC-07 `ns = "kb_space"`.
/// Strictly omits OS-specific absolute `root_dir` paths so macOS and Windows interoperate cleanly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogicalSpaceMeta {
    pub id: String,
    pub name: String,
    pub default_ai_exclude: bool,
    pub auto_embed_feeds: bool,
    pub localize_images: bool,
}

impl LogicalSpaceMeta {
    pub fn from_space_config(cfg: &SpaceConfig) -> Self {
        Self {
            id: cfg.id.clone(),
            name: cfg.name.clone(),
            default_ai_exclude: cfg.default_ai_exclude,
            auto_embed_feeds: cfg.auto_embed_feeds,
            localize_images: cfg.localize_images,
        }
    }

    pub fn to_space_config(&self, local_root_dir: PathBuf) -> SpaceConfig {
        SpaceConfig {
            id: self.id.clone(),
            name: self.name.clone(),
            root_dir: local_root_dir,
            default_ai_exclude: self.default_ai_exclude,
            auto_embed_feeds: self.auto_embed_feeds,
            localize_images: self.localize_images,
        }
    }
}

/// Device-private mapping `space_id -> local_root_dir` persisted at
/// `<data_dir>/knowledge/local_mounts.json` (L4: strictly NEVER uploaded to sync server).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalSpaceMounts {
    #[serde(default)]
    pub mounts: BTreeMap<String, PathBuf>,
}

impl LocalSpaceMounts {
    pub fn file_path(data_dir: &std::path::Path) -> PathBuf {
        data_dir.join("knowledge").join("local_mounts.json")
    }

    pub fn load(data_dir: &std::path::Path) -> Self {
        let path = Self::file_path(data_dir);
        std::fs::read_to_string(&path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, data_dir: &std::path::Path) -> std::io::Result<()> {
        let path = Self::file_path(data_dir);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(self)?)?;
        std::fs::rename(&tmp, &path)
    }

    /// Resolves an existing local directory for `meta.id`, or assigns & creates a deterministic
    /// cross-platform default directory under `<data_dir>/knowledge/spaces/<id>`.
    pub fn resolve_or_assign(
        &mut self,
        data_dir: &std::path::Path,
        meta: &LogicalSpaceMeta,
    ) -> std::io::Result<PathBuf> {
        if let Some(existing) = self.mounts.get(&meta.id) {
            return Ok(existing.clone());
        }
        let safe_id: String = meta
            .id
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c } else { '_' })
            .take(48)
            .collect();
        let assigned = data_dir.join("knowledge").join("spaces").join(safe_id);
        std::fs::create_dir_all(&assigned)?;
        self.mounts.insert(meta.id.clone(), assigned.clone());
        self.save(data_dir)?;
        Ok(assigned)
    }
}

/// Portable non-derived reading/collection state synced via RFC-07 `ns = "kb_item_state"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncedItemState {
    pub doc_id: String,
    pub state: ItemState,
}

/// Portable read/unread marker synced via RFC-07 `ns = "kb_read_state"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncedDocReadState {
    pub doc_id: String,
    pub is_read: bool,
    pub updated_at: DateTime<Utc>,
}
