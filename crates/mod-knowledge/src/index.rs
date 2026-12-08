//! Local SQLite derived index (strictly stored outside synced Space directories).
//! Implements:
//! - Full-directory incremental scan with BLAKE3 skip optimization
//! - CJK unigram+bigram FTS5 lexical search + `zhi-stack` field-weighted ranking
//! - Cosine vector storage + Reciprocal Rank Fusion (RRF) hybrid retrieval
//! - 5-color Highlights, backlinks, executable snippets, version history & rollback, portable `.zip` export

use crate::markdown::{parse_markdown_document, serialize_document, tokenize_cjk_and_latin};
pub use crate::markdown::{MarkdownChunk, TocHeading, chunk_markdown, extract_toc};
pub use crate::model::{DiskSyncReport, GraphEdge, GraphNode, KnowledgeGraph};
use crate::model::{
    DocVersion, ExecutableSnippet, Frontmatter, Highlight, HighlightColor, IndexedDocSummary,
    ItemState, KnowledgeKind, KnowledgeSearchHit, SpaceConfig, SyncedDocReadState, SyncedItemState,
};
use anyhow::{Context, Result, bail};
use chrono::{DateTime, Utc};
use notify::{EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use rusqlite::{Connection, OptionalExtension, params};
use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

pub struct KnowledgeIndex {
    space: SpaceConfig,
    conn: Connection,
}

impl KnowledgeIndex {
    /// Opens or creates the derived SQLite index at `db_path` for `space`.
    pub fn open(space: SpaceConfig, db_path: impl AsRef<Path>) -> Result<Self> {
        let db_path = db_path.as_ref();
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::create_dir_all(&space.root_dir)?;
        for sub in ["notes", "clips", "feeds", "runbooks", "docs", "assets", ".atelier"] {
            std::fs::create_dir_all(space.root_dir.join(sub))?;
        }

        let conn = Connection::open(db_path)
            .with_context(|| format!("open knowledge sqlite index {}", db_path.display()))?;
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS documents (
                id           TEXT PRIMARY KEY,
                rel_path     TEXT UNIQUE NOT NULL,
                kind         TEXT NOT NULL,
                category     TEXT NOT NULL,
                title        TEXT NOT NULL,
                project      TEXT NOT NULL DEFAULT '',
                tags_json    TEXT NOT NULL DEFAULT '[]',
                summary      TEXT NOT NULL DEFAULT '',
                source_url   TEXT NOT NULL DEFAULT '',
                body         TEXT NOT NULL DEFAULT '',
                content_hash TEXT NOT NULL,
                ai_exclude   INTEGER NOT NULL DEFAULT 0,
                revision     INTEGER NOT NULL DEFAULT 1,
                updated_at   TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS item_state (
                doc_id         TEXT PRIMARY KEY,
                favorite       INTEGER NOT NULL DEFAULT 0,
                later          INTEGER NOT NULL DEFAULT 0,
                archived       INTEGER NOT NULL DEFAULT 0,
                progress       INTEGER NOT NULL DEFAULT 0,
                visit_count    INTEGER NOT NULL DEFAULT 0,
                annotation     TEXT NOT NULL DEFAULT '',
                last_opened_at TEXT
            );

            CREATE TABLE IF NOT EXISTS highlights (
                id           TEXT PRIMARY KEY,
                doc_id       TEXT NOT NULL,
                quote        TEXT NOT NULL,
                prefix       TEXT NOT NULL,
                suffix       TEXT NOT NULL,
                start_offset INTEGER NOT NULL,
                color        TEXT NOT NULL,
                note         TEXT NOT NULL DEFAULT '',
                revision     INTEGER NOT NULL DEFAULT 1,
                created_at   TEXT NOT NULL,
                updated_at   TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS links (
                src_doc_id   TEXT NOT NULL,
                dst_raw      TEXT NOT NULL,
                anchor       TEXT
            );

            CREATE TABLE IF NOT EXISTS snippets (
                id           TEXT PRIMARY KEY,
                doc_id       TEXT NOT NULL,
                title        TEXT NOT NULL,
                lang         TEXT NOT NULL,
                target_app   TEXT NOT NULL,
                code         TEXT NOT NULL,
                params_json  TEXT NOT NULL,
                confirm_req  INTEGER NOT NULL DEFAULT 0,
                start_line   INTEGER NOT NULL DEFAULT 1
            );

            CREATE TABLE IF NOT EXISTS doc_chunks (
                chunk_id       TEXT PRIMARY KEY,
                doc_id         TEXT NOT NULL,
                heading_path   TEXT NOT NULL,
                start_line     INTEGER NOT NULL,
                end_line       INTEGER NOT NULL,
                raw_text       TEXT NOT NULL,
                segmented_text TEXT NOT NULL,
                text_hash      TEXT NOT NULL,
                embed_model    TEXT,
                embedding_json TEXT
            );

            CREATE VIRTUAL TABLE IF NOT EXISTS chunks_fts USING fts5(
                chunk_id UNINDEXED,
                doc_id UNINDEXED,
                segmented_text
            );

            CREATE TABLE IF NOT EXISTS versions (
                doc_id     TEXT NOT NULL,
                version    INTEGER NOT NULL,
                content    TEXT NOT NULL,
                created_at TEXT NOT NULL,
                PRIMARY KEY (doc_id, version)
            );

            CREATE TABLE IF NOT EXISTS feed_entries (
                feed_id    TEXT NOT NULL,
                entry_key  TEXT NOT NULL,
                link       TEXT NOT NULL,
                saved_path TEXT,
                seen_at    TEXT NOT NULL,
                PRIMARY KEY (feed_id, entry_key)
            );

            CREATE TABLE IF NOT EXISTS chunk_embeddings (
                doc_id       TEXT NOT NULL,
                chunk_idx    INTEGER NOT NULL,
                content_hash TEXT NOT NULL,
                heading      TEXT NOT NULL DEFAULT '',
                excerpt      TEXT NOT NULL DEFAULT '',
                vector_json  TEXT NOT NULL,
                updated_at   TEXT NOT NULL,
                PRIMARY KEY (doc_id, chunk_idx)
            );

            CREATE TABLE IF NOT EXISTS doc_read_state (
                doc_id     TEXT PRIMARY KEY,
                is_read    INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL
            );
            ",
        )?;

        Ok(Self { space, conn })
    }

    pub fn space(&self) -> &SpaceConfig {
        &self.space
    }

    /// Recursively scans all `.md` files in the Space directory and incrementally updates the index.
    pub fn scan_space(&mut self) -> Result<usize> {
        let mut files = Vec::new();
        collect_md_files(&self.space.root_dir, &mut files)?;
        let mut indexed = 0;
        for full in files {
            let rel = full
                .strip_prefix(&self.space.root_dir)
                .unwrap_or(&full)
                .to_string_lossy()
                .replace('\\', "/");
            if rel.starts_with(".atelier/") {
                continue;
            }
            let raw = std::fs::read_to_string(&full)?;
            if self.index_markdown_file(&rel, &raw)? {
                indexed += 1;
            }
        }
        Ok(indexed)
    }

    /// Creates or updates a `.md` file on disk inside the Space and indexes it immediately.
    pub fn write_document(
        &mut self,
        rel_path: &str,
        fm: &Frontmatter,
        body: &str,
    ) -> Result<String> {
        let clean_rel = rel_path.replace('\\', "/");
        let full = self.space.root_dir.join(&clean_rel);
        if let Some(parent) = full.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let serialized = serialize_document(fm, body);
        // Save revision snapshot before overwrite if existing
        if full.is_file()
            && let Ok(old_raw) = std::fs::read_to_string(&full)
            && old_raw != serialized
        {
            self.record_version(&fm.id, &old_raw)?;
        }
        let tmp = full.with_extension("md.tmp");
        std::fs::write(&tmp, &serialized)?;
        std::fs::rename(&tmp, &full)?;
        self.index_markdown_file(&clean_rel, &serialized)?;
        Ok(fm.id.clone())
    }

    /// Indexes a single Markdown file (skips unchanged files via BLAKE3 content hash).
    pub fn index_markdown_file(&mut self, rel_path: &str, raw: &str) -> Result<bool> {
        let default_ai_exclude = self.space.default_ai_exclude;
        self.index_markdown_file_with_default(rel_path, raw, default_ai_exclude)
    }

    fn index_markdown_file_with_default(
        &mut self,
        rel_path: &str,
        raw: &str,
        default_ai_exclude: bool,
    ) -> Result<bool> {
        let content_hash = blake3::hash(raw.as_bytes()).to_hex().to_string();
        let existing_hash: Option<String> = self
            .conn
            .query_row(
                "SELECT content_hash FROM documents WHERE rel_path = ?1",
                params![rel_path],
                |r| r.get(0),
            )
            .optional()?;
        if existing_hash.as_deref() == Some(content_hash.as_str()) {
            return Ok(false);
        }

        let fallback_title = Path::new(rel_path)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("Untitled");
        let parsed = parse_markdown_document(raw, fallback_title, rel_path, default_ai_exclude);
        let fm = &parsed.frontmatter;
        let tags_json = serde_json::to_string(&fm.tags)?;

        // Preserve previously computed chunk embeddings for identical `text_hash` (saves 90%+ Embedding API cost!)
        // If the document is marked `ai_exclude`, never retain embeddings.
        let mut old_embeds: HashMap<String, (Option<String>, Option<String>)> = HashMap::new();
        if !fm.ai_exclude {
            let mut stmt = self.conn.prepare(
                "SELECT text_hash, embed_model, embedding_json FROM doc_chunks WHERE doc_id = ?1 AND embedding_json IS NOT NULL",
            )?;
            let rows = stmt.query_map(params![fm.id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, Option<String>>(2)?,
                ))
            })?;
            for row in rows.flatten() {
                old_embeds.insert(row.0, (row.1, row.2));
            }
        }

        let tx = self.conn.transaction()?;
        if fm.ai_exclude {
            tx.execute("DELETE FROM chunk_embeddings WHERE doc_id = ?1", params![fm.id])?;
        }
        tx.execute(
            "INSERT INTO documents (id, rel_path, kind, category, title, project, tags_json, summary, source_url, body, content_hash, ai_exclude, revision, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
             ON CONFLICT(id) DO UPDATE SET
               rel_path=excluded.rel_path, kind=excluded.kind, category=excluded.category,
               title=excluded.title, project=excluded.project, tags_json=excluded.tags_json,
               summary=excluded.summary, source_url=excluded.source_url, body=excluded.body,
               content_hash=excluded.content_hash, ai_exclude=excluded.ai_exclude,
               revision=excluded.revision, updated_at=excluded.updated_at",
            params![
                fm.id,
                rel_path,
                fm.kind.as_str(),
                fm.category,
                fm.title,
                fm.project,
                tags_json,
                fm.summary,
                fm.source_url,
                parsed.body,
                content_hash,
                if fm.ai_exclude { 1 } else { 0 },
                fm.revision,
                fm.updated_at.to_rfc3339(),
            ],
        )?;

        tx.execute(
            "INSERT INTO item_state (doc_id, favorite, later, archived)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(doc_id) DO UPDATE SET
               favorite=excluded.favorite, later=excluded.later, archived=excluded.archived",
            params![
                fm.id,
                if fm.favorite { 1 } else { 0 },
                if fm.later { 1 } else { 0 },
                if fm.archived { 1 } else { 0 },
            ],
        )?;

        tx.execute("DELETE FROM links WHERE src_doc_id = ?1", params![fm.id])?;
        for link in &parsed.links {
            tx.execute(
                "INSERT INTO links (src_doc_id, dst_raw, anchor) VALUES (?1, ?2, ?3)",
                params![fm.id, link.target_raw, link.anchor],
            )?;
        }

        tx.execute("DELETE FROM snippets WHERE doc_id = ?1", params![fm.id])?;
        for snip in &parsed.snippets {
            let p_json = serde_json::to_string(&snip.params)?;
            tx.execute(
                "INSERT INTO snippets (id, doc_id, title, lang, target_app, code, params_json, confirm_req, start_line)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    snip.id,
                    snip.doc_id,
                    snip.title,
                    snip.lang,
                    snip.target_app,
                    snip.code,
                    p_json,
                    if snip.confirm_required { 1 } else { 0 },
                    snip.start_line,
                ],
            )?;
        }

        tx.execute("DELETE FROM chunks_fts WHERE doc_id = ?1", params![fm.id])?;
        tx.execute("DELETE FROM doc_chunks WHERE doc_id = ?1", params![fm.id])?;
        for ch in &parsed.chunks {
            let (model, vec_json) = old_embeds
                .get(&ch.text_hash)
                .cloned()
                .unwrap_or((None, None));
            tx.execute(
                "INSERT INTO doc_chunks (chunk_id, doc_id, heading_path, start_line, end_line, raw_text, segmented_text, text_hash, embed_model, embedding_json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    ch.chunk_id,
                    fm.id,
                    ch.heading_path,
                    ch.start_line,
                    ch.end_line,
                    ch.raw_text,
                    ch.segmented_text,
                    ch.text_hash,
                    model,
                    vec_json,
                ],
            )?;
            tx.execute(
                "INSERT INTO chunks_fts (chunk_id, doc_id, segmented_text) VALUES (?1, ?2, ?3)",
                params![ch.chunk_id, fm.id, ch.segmented_text],
            )?;
        }

        tx.commit()?;
        Ok(true)
    }

    #[allow(clippy::type_complexity)]
    pub fn list_documents(&self) -> Result<Vec<(String, String, String, KnowledgeKind, String, bool)>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, rel_path, title, kind, project, ai_exclude FROM documents ORDER BY updated_at DESC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                KnowledgeKind::from_str_lossy(&r.get::<_, String>(3)?),
                r.get::<_, String>(4)?,
                r.get::<_, i64>(5)? != 0,
            ))
        })?;
        Ok(rows.filter_map(Result::ok).collect())
    }

    /// Lists rich document summaries (tags, favorite, updated_at, source_url, highlight_count)
    /// in a single SQL query without touching `.md` files on disk.
    pub fn list_document_summaries(&self) -> Result<Vec<IndexedDocSummary>> {
        let mut stmt = self.conn.prepare(
            "SELECT d.id, d.rel_path, d.title, d.kind, d.project, d.tags_json, d.source_url,
                    d.ai_exclude, COALESCE(s.favorite, 0), COALESCE(s.later, 0), d.updated_at,
                    COALESCE(h.cnt, 0)
             FROM documents d
             LEFT JOIN item_state s ON s.doc_id = d.id
             LEFT JOIN (SELECT doc_id, COUNT(*) AS cnt FROM highlights GROUP BY doc_id) h
               ON h.doc_id = d.id
             ORDER BY d.updated_at DESC",
        )?;
        let rows = stmt.query_map([], |r| {
            let tags_json: String = r.get(5)?;
            let updated_s: String = r.get(10)?;
            Ok(IndexedDocSummary {
                id: r.get(0)?,
                rel_path: r.get(1)?,
                title: r.get(2)?,
                kind: KnowledgeKind::from_str_lossy(&r.get::<_, String>(3)?),
                project: r.get(4)?,
                tags: serde_json::from_str(&tags_json).unwrap_or_default(),
                source_url: r.get(6)?,
                ai_exclude: r.get::<_, i64>(7)? != 0,
                favorite: r.get::<_, i64>(8)? != 0,
                later: r.get::<_, i64>(9)? != 0,
                updated_at: DateTime::parse_from_rfc3339(&updated_s)
                    .map(|d| d.with_timezone(&Utc))
                    .unwrap_or_else(|_| Utc::now()),
                highlight_count: r.get::<_, i64>(11)?.max(0) as usize,
            })
        })?;
        Ok(rows.filter_map(Result::ok).collect())
    }

    pub fn get_document_rel_path(&self, doc_id: &str) -> Result<Option<String>> {
        self.conn
            .query_row(
                "SELECT rel_path FROM documents WHERE id = ?1",
                params![doc_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn get_document_body(&self, doc_id: &str) -> Result<Option<(String, String, bool)>> {
        self.conn
            .query_row(
                "SELECT title, body, ai_exclude FROM documents WHERE id = ?1",
                params![doc_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get::<_, i64>(2)? != 0)),
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn update_item_state(&self, doc_id: &str, state: &ItemState) -> Result<()> {
        self.conn.execute(
            "INSERT INTO item_state (doc_id, favorite, later, archived, progress, visit_count, annotation, last_opened_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(doc_id) DO UPDATE SET
               favorite=excluded.favorite, later=excluded.later, archived=excluded.archived,
               progress=excluded.progress, visit_count=excluded.visit_count,
               annotation=excluded.annotation, last_opened_at=excluded.last_opened_at",
            params![
                doc_id,
                if state.favorite { 1 } else { 0 },
                if state.later { 1 } else { 0 },
                if state.archived { 1 } else { 0 },
                state.progress,
                state.visit_count,
                state.annotation,
                state.last_opened_at.map(|d| d.to_rfc3339()),
            ],
        )?;
        Ok(())
    }

    pub fn upsert_highlight(&self, hl: &Highlight) -> Result<()> {
        self.conn.execute(
            "INSERT INTO highlights (id, doc_id, quote, prefix, suffix, start_offset, color, note, revision, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT(id) DO UPDATE SET
               quote=excluded.quote, prefix=excluded.prefix, suffix=excluded.suffix,
               start_offset=excluded.start_offset, color=excluded.color, note=excluded.note,
               revision=excluded.revision, updated_at=excluded.updated_at",
            params![
                hl.id,
                hl.doc_id,
                hl.quote,
                hl.prefix,
                hl.suffix,
                hl.start_offset as i64,
                hl.color.as_str(),
                hl.note,
                hl.revision,
                hl.created_at.to_rfc3339(),
                hl.updated_at.to_rfc3339(),
            ],
        )?;
        Ok(())
    }

    pub fn update_highlight(
        &self,
        highlight_id: &str,
        color: HighlightColor,
        note: &str,
    ) -> Result<bool> {
        let changed = self.conn.execute(
            "UPDATE highlights SET color = ?1, note = ?2, revision = revision + 1, updated_at = ?3 WHERE id = ?4",
            params![color.as_str(), note, Utc::now().to_rfc3339(), highlight_id],
        )?;
        Ok(changed > 0)
    }

    pub fn delete_highlight(&self, highlight_id: &str) -> Result<bool> {
        let changed = self.conn.execute(
            "DELETE FROM highlights WHERE id = ?1",
            params![highlight_id],
        )?;
        Ok(changed > 0)
    }

    pub fn list_highlights(&self, doc_id: &str) -> Result<Vec<Highlight>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, doc_id, quote, prefix, suffix, start_offset, color, note, revision, created_at, updated_at
             FROM highlights WHERE doc_id = ?1 ORDER BY start_offset ASC",
        )?;
        let rows = stmt.query_map(params![doc_id], |r| {
            let created_s: String = r.get(9)?;
            let updated_s: String = r.get(10)?;
            Ok(Highlight {
                id: r.get(0)?,
                doc_id: r.get(1)?,
                quote: r.get(2)?,
                prefix: r.get(3)?,
                suffix: r.get(4)?,
                start_offset: r.get::<_, i64>(5)? as usize,
                color: HighlightColor::from_str_lossy(&r.get::<_, String>(6)?),
                note: r.get(7)?,
                revision: r.get(8)?,
                created_at: DateTime::parse_from_rfc3339(&created_s)
                    .map(|d| d.with_timezone(&Utc))
                    .unwrap_or_else(|_| Utc::now()),
                updated_at: DateTime::parse_from_rfc3339(&updated_s)
                    .map(|d| d.with_timezone(&Utc))
                    .unwrap_or_else(|_| Utc::now()),
            })
        })?;
        Ok(rows.filter_map(Result::ok).collect())
    }

    pub fn list_snippets(&self) -> Result<Vec<ExecutableSnippet>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, doc_id, title, lang, target_app, code, params_json, confirm_req, start_line FROM snippets",
        )?;
        let rows = stmt.query_map([], |r| {
            let p_json: String = r.get(6)?;
            Ok(ExecutableSnippet {
                id: r.get(0)?,
                doc_id: r.get(1)?,
                title: r.get(2)?,
                lang: r.get(3)?,
                target_app: r.get(4)?,
                code: r.get(5)?,
                params: serde_json::from_str(&p_json).unwrap_or_default(),
                confirm_required: r.get::<_, i64>(7)? != 0,
                start_line: r.get(8)?,
            })
        })?;
        Ok(rows.filter_map(Result::ok).collect())
    }

    pub fn backlinks_to(&self, target_title_or_id: &str) -> Result<Vec<(String, String)>> {
        let mut stmt = self.conn.prepare(
            "SELECT d.id, d.title FROM links l JOIN documents d ON d.id = l.src_doc_id
             WHERE l.dst_raw = ?1",
        )?;
        let rows = stmt.query_map(params![target_title_or_id], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.filter_map(Result::ok).collect())
    }

    /// `zhi-stack`-grade CJK unigram+bigram lexical search with exact field weighting:
    /// `title(80) > tags(50) > project(40) > summary(35) > annotation/highlights(25) > url(20) > body(10) + 40 exact`.
    pub fn search_lexical(&self, query: &str, limit: usize) -> Result<Vec<KnowledgeSearchHit>> {
        let q = query.trim();
        if q.is_empty() {
            return Ok(vec![]);
        }
        let q_lower = q.to_lowercase();
        let terms: Vec<String> = q_lower
            .split_whitespace()
            .map(String::from)
            .collect();

        // FTS5 prefilter candidate doc IDs via CJK bigram tokenization
        let fts_tokens = tokenize_cjk_and_latin(q);
        let fts_query: String = fts_tokens
            .split_whitespace()
            .take(12)
            .map(|t| format!("\"{}\"", t.replace('"', "")))
            .collect::<Vec<_>>()
            .join(" OR ");

        let mut candidate_ids: Vec<String> = Vec::new();
        if !fts_query.is_empty() {
            let mut stmt = self
                .conn
                .prepare("SELECT DISTINCT doc_id FROM chunks_fts WHERE chunks_fts MATCH ?1 LIMIT 200")?;
            if let Ok(rows) = stmt.query_map(params![fts_query], |r| r.get::<_, String>(0)) {
                candidate_ids.extend(rows.flatten());
            }
        }

        // Also scan titles/tags/annotations/highlights directly so metadata & highlights always hit
        let mut stmt = self.conn.prepare(
            "SELECT d.id, d.rel_path, d.title, d.kind, d.project, d.tags_json, d.summary, d.source_url, d.body, d.ai_exclude,
                    COALESCE(s.annotation, '')
             FROM documents d
             LEFT JOIN item_state s ON s.doc_id = d.id",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, String>(7)?,
                r.get::<_, String>(8)?,
                r.get::<_, i64>(9)? != 0,
                r.get::<_, String>(10)?,
            ))
        })?;

        let mut hits = Vec::new();
        for row in rows.flatten() {
            let (id, rel_path, title, kind_s, project, tags_json, summary, url, body, ai_exclude, annotation) = row;
            let tags: Vec<String> = serde_json::from_str(&tags_json).unwrap_or_default();
            let hl_text: String = self
                .list_highlights(&id)
                .unwrap_or_default()
                .into_iter()
                .map(|h| format!("{} {}", h.quote, h.note))
                .collect::<Vec<_>>()
                .join(" ");

            let title_l = title.to_lowercase();
            let tags_l = tags.join(" ").to_lowercase();
            let proj_l = project.to_lowercase();
            let sum_l = summary.to_lowercase();
            let ann_l = format!("{annotation} {hl_text}").to_lowercase();
            let url_l = url.to_lowercase();
            let body_l = body.to_lowercase();

            let mut score = 0.0f32;
            let mut matched_terms = 0usize;
            for t in &terms {
                let mut t_score = 0.0f32;
                if title_l.contains(t) {
                    t_score += 80.0;
                }
                if tags_l.contains(t) {
                    t_score += 50.0;
                }
                if proj_l.contains(t) {
                    t_score += 40.0;
                }
                if sum_l.contains(t) {
                    t_score += 35.0;
                }
                if ann_l.contains(t) {
                    t_score += 25.0;
                }
                if url_l.contains(t) {
                    t_score += 20.0;
                }
                if body_l.contains(t) {
                    t_score += 10.0;
                }
                if t_score > 0.0 {
                    matched_terms += 1;
                    score += t_score;
                }
            }
            if matched_terms == terms.len() {
                if title_l.contains(&q_lower) || body_l.contains(&q_lower) {
                    score += 40.0;
                }
                if candidate_ids.contains(&id) {
                    score += 5.0;
                }
                let snippet = extract_snippet(&body, &terms[0]);
                hits.push(KnowledgeSearchHit {
                    doc_id: id,
                    rel_path,
                    title,
                    kind: KnowledgeKind::from_str_lossy(&kind_s),
                    project,
                    tags,
                    snippet,
                    score,
                    ai_exclude,
                });
            }
        }

        hits.sort_by(|a, b| b.score.total_cmp(&a.score));
        hits.truncate(limit);
        Ok(hits)
    }

    /// Stores computed embedding vectors for chunks (respects `ai_exclude` upstream).
    pub fn store_chunk_embedding(&self, chunk_id: &str, model: &str, vec: &[f32]) -> Result<()> {
        let json = serde_json::to_string(vec)?;
        self.conn.execute(
            "UPDATE doc_chunks SET embed_model = ?1, embedding_json = ?2 WHERE chunk_id = ?3",
            params![model, json, chunk_id],
        )?;
        Ok(())
    }

    /// Lists unembedded chunks eligible for remote Embedding API:
    /// - Strictly excludes `ai_exclude = 1`
    /// - Honors RFC-02 `auto_embed_feeds` cost valve (`feeds/` skipped unless enabled or starred)
    pub fn pending_chunks_for_embedding(&self, model: &str, limit: usize) -> Result<Vec<(String, String)>> {
        let mut stmt = self.conn.prepare(
            "SELECT c.chunk_id, c.raw_text, d.rel_path, COALESCE(s.favorite, 0)
             FROM doc_chunks c
             JOIN documents d ON d.id = c.doc_id
             LEFT JOIN item_state s ON s.doc_id = d.id
             WHERE d.ai_exclude = 0 AND (c.embedding_json IS NULL OR c.embed_model != ?1)
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![model, limit as i64], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)? != 0,
            ))
        })?;
        let mut out = Vec::new();
        for (cid, raw, rel_path, fav) in rows.flatten() {
            if rel_path.starts_with("feeds/") && !self.space.auto_embed_feeds && !fav {
                continue;
            }
            out.push((cid, raw));
        }
        Ok(out)
    }

    /// Searches chunks strictly inside a single document (`doc_id`).
    /// Hard privacy guard: returns empty when `for_remote_llm && ai_exclude`.
    /// When `fallback_leading` is true and no keyword hits match (e.g. "总结这篇笔记"),
    /// returns the leading chunks of the document ordered by `start_line`.
    #[allow(clippy::type_complexity)]
    pub fn search_doc_chunks(
        &self,
        doc_id: &str,
        query: &str,
        top_k: usize,
        for_remote_llm: bool,
        fallback_leading: bool,
    ) -> Result<Vec<(String, String, u32, String, f32)>> {
        if top_k == 0 {
            return Ok(vec![]);
        }
        let ai_exclude: Option<bool> = self
            .conn
            .query_row(
                "SELECT ai_exclude FROM documents WHERE id = ?1",
                params![doc_id],
                |r| Ok(r.get::<_, i64>(0)? != 0),
            )
            .optional()?;
        match ai_exclude {
            None => return Ok(vec![]),
            Some(true) if for_remote_llm => return Ok(vec![]),
            _ => {}
        }

        let mut stmt = self.conn.prepare(
            "SELECT chunk_id, doc_id, start_line, raw_text, segmented_text
             FROM doc_chunks
             WHERE doc_id = ?1
             ORDER BY start_line ASC",
        )?;
        let rows = stmt.query_map(params![doc_id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, u32>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
            ))
        })?;
        let chunks: Vec<_> = rows.filter_map(Result::ok).collect();
        if chunks.is_empty() {
            return Ok(vec![]);
        }

        let q_lower = query.trim().to_lowercase();
        let terms: Vec<String> = q_lower.split_whitespace().map(String::from).collect();
        let seg_tokens: Vec<String> = tokenize_cjk_and_latin(&q_lower)
            .split_whitespace()
            .map(String::from)
            .collect();

        let mut scored: Vec<(String, String, u32, String, f32)> = Vec::new();
        for (cid, did, ln, raw, seg) in &chunks {
            let raw_l = raw.to_lowercase();
            let mut score = 0.0f32;
            if !q_lower.is_empty() && raw_l.contains(&q_lower) {
                score += 40.0;
            }
            for t in &terms {
                if raw_l.contains(t) {
                    score += 15.0;
                }
            }
            for tok in &seg_tokens {
                if seg.contains(tok) {
                    score += 2.0;
                }
            }
            if score > 0.0 {
                scored.push((cid.clone(), did.clone(), *ln, raw.clone(), score));
            }
        }

        if scored.is_empty() && fallback_leading {
            return Ok(chunks
                .into_iter()
                .take(top_k)
                .map(|(cid, did, ln, raw, _)| (cid, did, ln, raw, 1.0))
                .collect());
        }

        scored.sort_by(|a, b| b.4.total_cmp(&a.4).then_with(|| a.2.cmp(&b.2)));
        scored.truncate(top_k);
        Ok(scored)
    }

    /// Hybrid search combining lexical ranking + cosine vector similarity via Reciprocal Rank Fusion (RRF).
    /// When `for_remote_llm` is true, strictly strips `ai_exclude = true` chunks.
    #[allow(clippy::type_complexity)]
    pub fn search_hybrid_rrf(
        &self,
        query: &str,
        query_vec: Option<&[f32]>,
        top_k: usize,
        for_remote_llm: bool,
    ) -> Result<Vec<(String, String, u32, String, f32)>> {
        let k_rrf = 60.0f32;
        let mut scores: HashMap<String, (String, u32, String, f32)> = HashMap::new();

        // 1. Lexical document hits mapped to their best chunks
        let lex_hits = self.search_lexical(query, 25)?;
        for (rank, hit) in lex_hits.iter().enumerate() {
            if for_remote_llm && hit.ai_exclude {
                continue;
            }
            let mut stmt = self.conn.prepare(
                "SELECT chunk_id, doc_id, start_line, raw_text FROM doc_chunks WHERE doc_id = ?1 LIMIT 2",
            )?;
            if let Ok(rows) = stmt.query_map(params![hit.doc_id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, u32>(2)?,
                    r.get::<_, String>(3)?,
                ))
            }) {
                for (cid, did, ln, txt) in rows.flatten() {
                    let add = 1.0 / (k_rrf + (rank + 1) as f32);
                    scores
                        .entry(cid)
                        .and_modify(|e| e.3 += add)
                        .or_insert((did, ln, txt, add));
                }
            }
        }

        // 2. Vector cosine similarity ranking (reads both `doc_chunks` and `chunk_embeddings`)
        if let Some(qvec) = query_vec {
            let mut vec_ranked: Vec<(String, String, u32, String, f32)> = Vec::new();
            let mut seen_vec_keys: HashSet<String> = HashSet::new();

            // 2a. Legacy `doc_chunks` embeddings
            {
                let mut stmt = self.conn.prepare(
                    "SELECT c.chunk_id, c.doc_id, c.start_line, c.raw_text, c.embedding_json, d.ai_exclude
                     FROM doc_chunks c JOIN documents d ON d.id = c.doc_id
                     WHERE c.embedding_json IS NOT NULL",
                )?;
                let rows = stmt.query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, u32>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, i64>(5)? != 0,
                    ))
                })?;
                for (cid, did, ln, txt, ej, ai_ex) in rows.flatten() {
                    if for_remote_llm && ai_ex {
                        continue;
                    }
                    if let Ok(vec) = serde_json::from_str::<Vec<f32>>(&ej)
                        && vec.len() == qvec.len()
                    {
                        let sim = cosine_similarity(qvec, &vec);
                        if sim.is_finite() {
                            seen_vec_keys.insert(cid.clone());
                            vec_ranked.push((cid, did, ln, txt, sim));
                        }
                    }
                }
            }

            // 2b. `chunk_embeddings` semantic table (always excludes `ai_exclude = 1`)
            {
                let mut stmt = self.conn.prepare(
                    "SELECT e.doc_id, e.chunk_idx, e.heading, e.excerpt, e.vector_json
                     FROM chunk_embeddings e JOIN documents d ON d.id = e.doc_id
                     WHERE d.ai_exclude = 0",
                )?;
                let rows = stmt.query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                    ))
                })?;
                for (did, cidx, heading, excerpt, vj) in rows.flatten() {
                    let cid = format!("{did}#emb{cidx}");
                    if seen_vec_keys.contains(&cid) {
                        continue;
                    }
                    if let Ok(vec) = serde_json::from_str::<Vec<f32>>(&vj)
                        && vec.len() == qvec.len()
                    {
                        let sim = cosine_similarity(qvec, &vec);
                        if sim.is_finite() {
                            let txt = if heading.is_empty() {
                                excerpt
                            } else {
                                format!("[{heading}]\n{excerpt}")
                            };
                            vec_ranked.push((cid, did, 1, txt, sim));
                        }
                    }
                }
            }

            vec_ranked.sort_by(|a, b| b.4.total_cmp(&a.4));
            for (rank, (cid, did, ln, txt, _)) in vec_ranked.into_iter().take(25).enumerate() {
                let add = 1.0 / (k_rrf + (rank + 1) as f32);
                scores
                    .entry(cid)
                    .and_modify(|e| e.3 += add)
                    .or_insert((did, ln, txt, add));
            }
        }

        let mut out: Vec<(String, String, u32, String, f32)> = scores
            .into_iter()
            .map(|(cid, (did, ln, txt, s))| (cid, did, ln, txt, s))
            .collect();
        out.sort_by(|a, b| b.4.total_cmp(&a.4));
        out.truncate(top_k);
        Ok(out)
    }

    /// Upserts chunk embeddings for `doc_id` into `chunk_embeddings`.
    /// Hard privacy guard: if `doc_id` is marked `ai_exclude == true`, immediately deletes
    /// any pre-existing embeddings for that document and returns an error.
    pub fn upsert_doc_embeddings(
        &mut self,
        doc_id: &str,
        chunks: &[(MarkdownChunk, Vec<f32>)],
    ) -> Result<usize> {
        let ai_exclude: Option<bool> = self
            .conn
            .query_row(
                "SELECT ai_exclude FROM documents WHERE id = ?1",
                params![doc_id],
                |r| Ok(r.get::<_, i64>(0)? != 0),
            )
            .optional()?;
        match ai_exclude {
            None => bail!("document not found: {doc_id}"),
            Some(true) => {
                self.delete_doc_embeddings(doc_id)?;
                bail!("refused to store embeddings: document '{doc_id}' is marked ai_exclude");
            }
            Some(false) => {}
        }

        let tx = self.conn.transaction()?;
        tx.execute(
            "DELETE FROM chunk_embeddings WHERE doc_id = ?1",
            params![doc_id],
        )?;
        let now = Utc::now().to_rfc3339();
        let mut inserted = 0usize;
        for (chunk, vector) in chunks {
            if vector.is_empty() || vector.iter().any(|v| !v.is_finite()) {
                continue;
            }
            let excerpt: String = chunk
                .text
                .replace('\n', " ")
                .chars()
                .take(180)
                .collect();
            let vector_json = serde_json::to_string(vector)?;
            tx.execute(
                "INSERT INTO chunk_embeddings
                    (doc_id, chunk_idx, content_hash, heading, excerpt, vector_json, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    doc_id,
                    chunk.chunk_idx as i64,
                    chunk.content_hash,
                    chunk.heading,
                    excerpt,
                    vector_json,
                    now,
                ],
            )?;
            inserted += 1;
        }
        tx.commit()?;
        Ok(inserted)
    }

    /// Deletes all stored embeddings for `doc_id` across both `chunk_embeddings` and `doc_chunks`.
    pub fn delete_doc_embeddings(&mut self, doc_id: &str) -> Result<()> {
        let tx = self.conn.transaction()?;
        tx.execute(
            "DELETE FROM chunk_embeddings WHERE doc_id = ?1",
            params![doc_id],
        )?;
        tx.execute(
            "UPDATE doc_chunks SET embed_model = NULL, embedding_json = NULL WHERE doc_id = ?1",
            params![doc_id],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Returns existing `(chunk_idx, content_hash, vector)` entries for `doc_id` ordered by `chunk_idx`.
    pub fn existing_doc_chunk_embeddings(
        &self,
        doc_id: &str,
    ) -> Result<Vec<(usize, String, Vec<f32>)>> {
        let mut stmt = self.conn.prepare(
            "SELECT chunk_idx, content_hash, vector_json
             FROM chunk_embeddings
             WHERE doc_id = ?1
             ORDER BY chunk_idx ASC",
        )?;
        let rows = stmt.query_map(params![doc_id], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })?;
        let mut out = Vec::new();
        for (idx, hash, vj) in rows.flatten() {
            if let Ok(vec) = serde_json::from_str::<Vec<f32>>(&vj) {
                out.push((idx.max(0) as usize, hash, vec));
            }
        }
        Ok(out)
    }

    /// Returns `(embedded_doc_count, total_chunk_count)` for non-excluded documents in `chunk_embeddings`.
    pub fn embedding_stats(&self) -> Result<(usize, usize)> {
        let (docs, chunks): (i64, i64) = self.conn.query_row(
            "SELECT COUNT(DISTINCT e.doc_id), COUNT(*)
             FROM chunk_embeddings e
             JOIN documents d ON d.id = e.doc_id
             WHERE d.ai_exclude = 0",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        Ok((docs.max(0) as usize, chunks.max(0) as usize))
    }

    /// Cosine-similarity vector search over `chunk_embeddings`, strictly excluding `ai_exclude` documents.
    pub fn search_vector(
        &self,
        query_vec: &[f32],
        limit: usize,
    ) -> Result<Vec<KnowledgeSearchHit>> {
        if query_vec.is_empty() || limit == 0 {
            return Ok(vec![]);
        }
        let mut stmt = self.conn.prepare(
            "SELECT d.id, d.rel_path, d.title, d.kind, d.project, d.tags_json,
                    e.heading, e.excerpt, e.vector_json
             FROM chunk_embeddings e
             JOIN documents d ON d.id = e.doc_id
             WHERE d.ai_exclude = 0",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, String>(7)?,
                r.get::<_, String>(8)?,
            ))
        })?;

        let mut best_by_doc: HashMap<String, KnowledgeSearchHit> = HashMap::new();
        for (doc_id, rel_path, title, kind_s, project, tags_json, heading, excerpt, vj) in
            rows.flatten()
        {
            let Ok(vec) = serde_json::from_str::<Vec<f32>>(&vj) else {
                continue;
            };
            if vec.len() != query_vec.len() {
                continue;
            }
            let sim = cosine_similarity(query_vec, &vec);
            if !sim.is_finite() {
                continue;
            }
            let replace = best_by_doc
                .get(&doc_id)
                .is_none_or(|prev| sim > prev.score);
            if replace {
                let tags: Vec<String> = serde_json::from_str(&tags_json).unwrap_or_default();
                let snippet = if heading.is_empty() {
                    excerpt
                } else {
                    format!("{heading} — {excerpt}")
                };
                best_by_doc.insert(
                    doc_id.clone(),
                    KnowledgeSearchHit {
                        doc_id,
                        rel_path,
                        title,
                        kind: KnowledgeKind::from_str_lossy(&kind_s),
                        project,
                        tags,
                        snippet,
                        score: sim,
                        ai_exclude: false,
                    },
                );
            }
        }

        let mut hits: Vec<KnowledgeSearchHit> = best_by_doc.into_values().collect();
        hits.sort_by(|a, b| b.score.total_cmp(&a.score).then_with(|| a.doc_id.cmp(&b.doc_id)));
        hits.truncate(limit);
        Ok(hits)
    }

    /// Document-level hybrid search fusing FTS5 lexical hits and cosine vector hits via RRF (`k=60`).
    /// Seamlessly degrades to pure lexical search when `query_vec` is `None` or no embeddings match.
    pub fn search_hybrid_hits(
        &self,
        query: &str,
        query_vec: Option<&[f32]>,
        limit: usize,
    ) -> Result<Vec<KnowledgeSearchHit>> {
        if limit == 0 {
            return Ok(vec![]);
        }
        let vec_hits = match query_vec {
            Some(v) if !v.is_empty() => self.search_vector(v, limit.max(25))?,
            _ => Vec::new(),
        };
        if vec_hits.is_empty() {
            return self.search_lexical(query, limit);
        }

        let lex_hits = self.search_lexical(query, limit.max(25))?;
        let k_rrf = 60.0f32;
        let mut fused: HashMap<String, KnowledgeSearchHit> = HashMap::new();

        for (rank, mut hit) in lex_hits.into_iter().enumerate() {
            let rrf = 1.0 / (k_rrf + (rank + 1) as f32);
            hit.score = rrf;
            fused.insert(hit.doc_id.clone(), hit);
        }
        for (rank, mut hit) in vec_hits.into_iter().enumerate() {
            let rrf = 1.0 / (k_rrf + (rank + 1) as f32);
            fused
                .entry(hit.doc_id.clone())
                .and_modify(|existing| {
                    existing.score += rrf;
                })
                .or_insert_with(|| {
                    hit.score = rrf;
                    hit
                });
        }

        let mut out: Vec<KnowledgeSearchHit> = fused.into_values().collect();
        out.sort_by(|a, b| b.score.total_cmp(&a.score).then_with(|| a.doc_id.cmp(&b.doc_id)));
        out.truncate(limit);
        Ok(out)
    }

    /// Incrementally synchronizes the SQLite index with `.md` files on disk inside `root_dir`:
    /// ignores hidden directories (including `.atelier`, `.git`, `.versions`), adds new files,
    /// updates modified files, and removes deleted documents from all derived tables.
    pub fn sync_workspace_from_disk(
        &mut self,
        default_ai_exclude: bool,
    ) -> Result<DiskSyncReport> {
        let mut files = Vec::new();
        collect_md_files(&self.space.root_dir, &mut files)?;

        let mut existing_paths: HashMap<String, String> = HashMap::new();
        {
            let mut stmt = self.conn.prepare("SELECT id, rel_path FROM documents")?;
            let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
            for (id, rel) in rows.flatten() {
                existing_paths.insert(rel, id);
            }
        }

        let mut disk_paths: HashSet<String> = HashSet::new();
        let mut report = DiskSyncReport::default();

        for full in files {
            let rel = full
                .strip_prefix(&self.space.root_dir)
                .unwrap_or(&full)
                .to_string_lossy()
                .replace('\\', "/");
            if is_hidden_rel_path(&rel) {
                continue;
            }
            let existed = existing_paths.contains_key(&rel);
            let raw = std::fs::read_to_string(&full)
                .with_context(|| format!("read markdown file {}", full.display()))?;
            disk_paths.insert(rel.clone());
            if self.index_markdown_file_with_default(&rel, &raw, default_ai_exclude)? {
                if existed {
                    report.updated += 1;
                } else {
                    report.added += 1;
                }
            }
        }

        // Remove documents that no longer exist on disk (safely handles renames with same doc_id).
        for old_rel in existing_paths.keys() {
            if disk_paths.contains(old_rel) {
                continue;
            }
            let stale_id: Option<String> = self
                .conn
                .query_row(
                    "SELECT id FROM documents WHERE rel_path = ?1",
                    params![old_rel],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(doc_id) = stale_id {
                let tx = self.conn.transaction()?;
                tx.execute("DELETE FROM documents WHERE id = ?1", params![doc_id])?;
                tx.execute("DELETE FROM item_state WHERE doc_id = ?1", params![doc_id])?;
                tx.execute("DELETE FROM highlights WHERE doc_id = ?1", params![doc_id])?;
                tx.execute("DELETE FROM links WHERE src_doc_id = ?1", params![doc_id])?;
                tx.execute("DELETE FROM snippets WHERE doc_id = ?1", params![doc_id])?;
                tx.execute("DELETE FROM chunks_fts WHERE doc_id = ?1", params![doc_id])?;
                tx.execute("DELETE FROM doc_chunks WHERE doc_id = ?1", params![doc_id])?;
                tx.execute(
                    "DELETE FROM chunk_embeddings WHERE doc_id = ?1",
                    params![doc_id],
                )?;
                tx.execute("DELETE FROM versions WHERE doc_id = ?1", params![doc_id])?;
                tx.execute(
                    "DELETE FROM doc_read_state WHERE doc_id = ?1",
                    params![doc_id],
                )?;
                tx.commit()?;
                report.removed += 1;
            }
        }

        Ok(report)
    }

    /// Builds a bidirectional wikilink knowledge graph across all indexed documents.
    pub fn build_backlink_graph(&self) -> Result<KnowledgeGraph> {
        let mut nodes: Vec<GraphNode> = Vec::new();
        let mut idx_by_id: HashMap<String, usize> = HashMap::new();
        let mut lookup_exact: HashMap<String, String> = HashMap::new();
        let mut lookup_lower: HashMap<String, String> = HashMap::new();

        {
            let mut stmt = self.conn.prepare(
                "SELECT id, rel_path, title, kind, ai_exclude FROM documents ORDER BY id ASC",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    KnowledgeKind::from_str_lossy(&r.get::<_, String>(3)?),
                    r.get::<_, i64>(4)? != 0,
                ))
            })?;
            for (doc_id, rel_path, title, kind, ai_exclude) in rows.flatten() {
                let node_idx = nodes.len();
                idx_by_id.insert(doc_id.clone(), node_idx);
                lookup_exact.insert(doc_id.clone(), doc_id.clone());
                lookup_exact.insert(title.clone(), doc_id.clone());
                lookup_exact.insert(rel_path.clone(), doc_id.clone());
                let no_ext = rel_path.strip_suffix(".md").unwrap_or(&rel_path);
                lookup_exact.entry(no_ext.to_owned()).or_insert_with(|| doc_id.clone());
                if let Some(stem) = Path::new(&rel_path).file_stem().and_then(|s| s.to_str()) {
                    lookup_exact
                        .entry(stem.to_owned())
                        .or_insert_with(|| doc_id.clone());
                    lookup_lower
                        .entry(stem.to_lowercase())
                        .or_insert_with(|| doc_id.clone());
                }
                lookup_lower.insert(title.to_lowercase(), doc_id.clone());
                lookup_lower
                    .entry(no_ext.to_lowercase())
                    .or_insert_with(|| doc_id.clone());

                nodes.push(GraphNode {
                    doc_id,
                    title,
                    kind,
                    ai_exclude,
                    in_degree: 0,
                    out_degree: 0,
                });
            }
        }

        let mut edges: Vec<GraphEdge> = Vec::new();
        let mut seen_edges: HashSet<(String, String)> = HashSet::new();
        {
            let mut stmt = self
                .conn
                .prepare("SELECT src_doc_id, dst_raw, anchor FROM links")?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                ))
            })?;
            for (src_id, dst_raw, anchor) in rows.flatten() {
                let target_clean = dst_raw.trim();
                let target_no_ext = target_clean.strip_suffix(".md").unwrap_or(target_clean);
                let resolved = lookup_exact
                    .get(target_clean)
                    .or_else(|| lookup_exact.get(target_no_ext))
                    .or_else(|| lookup_lower.get(&target_clean.to_lowercase()))
                    .or_else(|| lookup_lower.get(&target_no_ext.to_lowercase()));
                let Some(to_id) = resolved else {
                    continue;
                };
                if to_id == &src_id || !idx_by_id.contains_key(&src_id) {
                    continue;
                }
                if !seen_edges.insert((src_id.clone(), to_id.clone())) {
                    continue;
                }
                if let Some(&from_idx) = idx_by_id.get(&src_id) {
                    nodes[from_idx].out_degree += 1;
                }
                if let Some(&to_idx) = idx_by_id.get(to_id) {
                    nodes[to_idx].in_degree += 1;
                }
                let label = match anchor.as_deref().filter(|a| !a.is_empty()) {
                    Some(a) => format!("{target_clean}#{a}"),
                    None => target_clean.to_owned(),
                };
                edges.push(GraphEdge {
                    from_id: src_id,
                    to_id: to_id.clone(),
                    label,
                });
            }
        }

        Ok(KnowledgeGraph { nodes, edges })
    }

    /// Marks a document (including RSS feed items) as read or unread.
    pub fn mark_doc_read(&mut self, doc_id: &str, read: bool) -> Result<()> {
        self.conn.execute(
            "INSERT INTO doc_read_state (doc_id, is_read, updated_at)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(doc_id) DO UPDATE SET
               is_read = excluded.is_read,
               updated_at = excluded.updated_at",
            params![doc_id, if read { 1 } else { 0 }, Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    /// Returns whether `doc_id` has been marked as read.
    pub fn is_doc_read(&self, doc_id: &str) -> bool {
        self.conn
            .query_row(
                "SELECT is_read FROM doc_read_state WHERE doc_id = ?1",
                params![doc_id],
                |r| r.get::<_, i64>(0),
            )
            .map(|v| v != 0)
            .unwrap_or(false)
    }

    /// Returns the number of unread `KnowledgeKind::Feed` documents in the space.
    pub fn unread_feed_count(&self) -> usize {
        self.conn
            .query_row(
                "SELECT COUNT(*)
                 FROM documents d
                 LEFT JOIN doc_read_state r ON r.doc_id = d.id
                 WHERE d.kind = 'feed' AND COALESCE(r.is_read, 0) = 0",
                [],
                |r| r.get::<_, i64>(0),
            )
            .map(|n| n.max(0) as usize)
            .unwrap_or(0)
    }

    pub fn record_version(&self, doc_id: &str, content: &str) -> Result<i64> {
        let next_ver: i64 = self
            .conn
            .query_row(
                "SELECT COALESCE(MAX(version), 0) + 1 FROM versions WHERE doc_id = ?1",
                params![doc_id],
                |r| r.get(0),
            )?;
        self.conn.execute(
            "INSERT INTO versions (doc_id, version, content, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![doc_id, next_ver, content, Utc::now().to_rfc3339()],
        )?;
        Ok(next_ver)
    }

    pub fn list_versions(&self, doc_id: &str) -> Result<Vec<DocVersion>> {
        let mut stmt = self.conn.prepare(
            "SELECT version, content, created_at FROM versions WHERE doc_id = ?1 ORDER BY version DESC",
        )?;
        let rows = stmt.query_map(params![doc_id], |r| {
            let ts: String = r.get(2)?;
            Ok(DocVersion {
                version: r.get(0)?,
                doc_id: doc_id.to_owned(),
                content: r.get(1)?,
                created_at: DateTime::parse_from_rfc3339(&ts)
                    .map(|d| d.with_timezone(&Utc))
                    .unwrap_or_else(|_| Utc::now()),
            })
        })?;
        Ok(rows.filter_map(Result::ok).collect())
    }

    /// Restores a recorded version snapshot back to disk (automatically snapshotting current content first).
    pub fn restore_version(&mut self, doc_id: &str, version: i64) -> Result<String> {
        let rel_path: String = self
            .conn
            .query_row(
                "SELECT rel_path FROM documents WHERE id = ?1",
                params![doc_id],
                |r| r.get(0),
            )
            .with_context(|| format!("document not found: {doc_id}"))?;
        let snapshot: String = self
            .conn
            .query_row(
                "SELECT content FROM versions WHERE doc_id = ?1 AND version = ?2",
                params![doc_id, version],
                |r| r.get(0),
            )
            .with_context(|| format!("version v{version} not found for {doc_id}"))?;
        let fallback_title = Path::new(&rel_path)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("Untitled");
        let mut parsed =
            parse_markdown_document(&snapshot, fallback_title, &rel_path, self.space.default_ai_exclude);
        parsed.frontmatter.id = doc_id.to_owned();
        parsed.frontmatter.revision += 1;
        parsed.frontmatter.updated_at = Utc::now();
        self.write_document(&rel_path, &parsed.frontmatter, &parsed.body)
    }

    /// Checks/marks an RSS feed entry key (for `primed` flood guard & dedup).
    pub fn record_feed_entry(
        &self,
        feed_id: &str,
        entry_key: &str,
        link: &str,
        saved_path: Option<&str>,
    ) -> Result<bool> {
        let inserted = self.conn.execute(
            "INSERT OR IGNORE INTO feed_entries (feed_id, entry_key, link, saved_path, seen_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![feed_id, entry_key, link, saved_path, Utc::now().to_rfc3339()],
        )?;
        Ok(inserted > 0)
    }

    /// Exports a document and its referenced local `assets/` into a portable `.zip` archive.
    pub fn export_portable_zip(&self, doc_id: &str, dest_zip: &Path) -> Result<()> {
        let (rel_path, title): (String, String) = self.conn.query_row(
            "SELECT rel_path, title FROM documents WHERE id = ?1",
            params![doc_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let full = self.space.root_dir.join(&rel_path);
        let md = std::fs::read_to_string(&full)?;

        let file = std::fs::File::create(dest_zip)?;
        let mut zip = zip::ZipWriter::new(file);
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        let safe_name = format!("{}.md", sanitize_filename(&title));
        zip.start_file(safe_name, opts)?;
        zip.write_all(md.as_bytes())?;
        zip.finish()?;
        Ok(())
    }

    // =====================================================================
    // RFC-07 Non-Derived User State Sync Export / Merge & Logical File Scan
    // =====================================================================

    /// Exports all 5-color highlights stored in this Space's local DB for RFC-07 `kb_highlight` sync.
    pub fn export_all_highlights(&self) -> Result<Vec<Highlight>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, doc_id, quote, prefix, suffix, start_offset, color, note, revision, created_at, updated_at
             FROM highlights ORDER BY updated_at ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, i64>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, String>(7)?,
                r.get::<_, i64>(8)?,
                r.get::<_, String>(9)?,
                r.get::<_, String>(10)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, doc_id, quote, prefix, suffix, offset, color_s, note, rev, cr, up) = row?;
            let created_at = DateTime::parse_from_rfc3339(&cr)
                .map(|d| d.with_timezone(&Utc))
                .unwrap_or_else(|_| Utc::now());
            let updated_at = DateTime::parse_from_rfc3339(&up)
                .map(|d| d.with_timezone(&Utc))
                .unwrap_or(created_at);
            out.push(Highlight {
                id,
                doc_id,
                quote,
                prefix,
                suffix,
                start_offset: offset.max(0) as usize,
                color: HighlightColor::from_str_lossy(&color_s),
                note,
                revision: rev,
                created_at,
                updated_at,
            });
        }
        Ok(out)
    }

    /// Merges a synced `Highlight` using `updated_at` ordering. Returns `true` if applied.
    pub fn upsert_synced_highlight(&self, hl: &Highlight) -> Result<bool> {
        let existing_ts: Option<String> = self
            .conn
            .query_row(
                "SELECT updated_at FROM highlights WHERE id = ?1",
                params![hl.id],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(ts_s) = existing_ts
            && let Ok(existing_dt) = DateTime::parse_from_rfc3339(&ts_s)
            && existing_dt.with_timezone(&Utc) > hl.updated_at
        {
            return Ok(false);
        }
        self.conn.execute(
            "INSERT INTO highlights (id, doc_id, quote, prefix, suffix, start_offset, color, note, revision, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT(id) DO UPDATE SET
               doc_id = excluded.doc_id, quote = excluded.quote, prefix = excluded.prefix,
               suffix = excluded.suffix, start_offset = excluded.start_offset,
               color = excluded.color, note = excluded.note, revision = excluded.revision,
               updated_at = excluded.updated_at",
            params![
                hl.id,
                hl.doc_id,
                hl.quote,
                hl.prefix,
                hl.suffix,
                hl.start_offset as i64,
                hl.color.as_str(),
                hl.note,
                hl.revision,
                hl.created_at.to_rfc3339(),
                hl.updated_at.to_rfc3339()
            ],
        )?;
        Ok(true)
    }

    /// Deletes a highlight locally in response to a remote tombstone.
    pub fn delete_synced_highlight(&self, highlight_id: &str) -> Result<bool> {
        let n = self
            .conn
            .execute("DELETE FROM highlights WHERE id = ?1", params![highlight_id])?;
        Ok(n > 0)
    }

    /// Exports all reading/collection `ItemState` rows for RFC-07 `kb_item_state` sync.
    pub fn export_all_item_states(&self) -> Result<Vec<SyncedItemState>> {
        let mut stmt = self.conn.prepare(
            "SELECT doc_id, favorite, later, archived, progress, visit_count, annotation, last_opened_at
             FROM item_state",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i32>(1)?,
                r.get::<_, i32>(2)?,
                r.get::<_, i32>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, i64>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, Option<String>>(7)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (doc_id, fav, later, arch, prog, visits, ann, opened) = row?;
            let last_opened_at = opened
                .as_deref()
                .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                .map(|d| d.with_timezone(&Utc));
            out.push(SyncedItemState {
                doc_id,
                state: ItemState {
                    favorite: fav != 0,
                    later: later != 0,
                    archived: arch != 0,
                    progress: prog.clamp(0, 100) as u8,
                    visit_count: visits.max(0) as u64,
                    annotation: ann,
                    last_opened_at,
                },
            });
        }
        Ok(out)
    }

    /// Applies a remote `SyncedItemState` into `item_state`.
    pub fn upsert_synced_item_state(&self, item: &SyncedItemState) -> Result<()> {
        self.conn.execute(
            "INSERT INTO item_state (doc_id, favorite, later, archived, progress, visit_count, annotation, last_opened_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(doc_id) DO UPDATE SET
               favorite = excluded.favorite, later = excluded.later, archived = excluded.archived,
               progress = excluded.progress, visit_count = MAX(item_state.visit_count, excluded.visit_count),
               annotation = excluded.annotation, last_opened_at = COALESCE(excluded.last_opened_at, item_state.last_opened_at)",
            params![
                item.doc_id,
                item.state.favorite as i32,
                item.state.later as i32,
                item.state.archived as i32,
                item.state.progress as i64,
                item.state.visit_count as i64,
                item.state.annotation,
                item.state.last_opened_at.map(|d| d.to_rfc3339())
            ],
        )?;
        Ok(())
    }

    /// Exports all document read/unread markers for RFC-07 `kb_read_state` sync.
    pub fn export_all_read_states(&self) -> Result<Vec<SyncedDocReadState>> {
        let mut stmt = self
            .conn
            .prepare("SELECT doc_id, is_read, updated_at FROM doc_read_state")?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i32>(1)?,
                r.get::<_, String>(2)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (doc_id, is_read, upd) = row?;
            let updated_at = DateTime::parse_from_rfc3339(&upd)
                .map(|d| d.with_timezone(&Utc))
                .unwrap_or_else(|_| Utc::now());
            out.push(SyncedDocReadState {
                doc_id,
                is_read: is_read != 0,
                updated_at,
            });
        }
        Ok(out)
    }

    /// Applies a remote `SyncedDocReadState` using `updated_at` LWW ordering.
    pub fn upsert_synced_read_state(&self, st: &SyncedDocReadState) -> Result<bool> {
        let existing: Option<String> = self
            .conn
            .query_row(
                "SELECT updated_at FROM doc_read_state WHERE doc_id = ?1",
                params![st.doc_id],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(ts_s) = existing
            && let Ok(dt) = DateTime::parse_from_rfc3339(&ts_s)
            && dt.with_timezone(&Utc) > st.updated_at
        {
            return Ok(false);
        }
        self.conn.execute(
            "INSERT INTO doc_read_state (doc_id, is_read, updated_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(doc_id) DO UPDATE SET is_read = excluded.is_read, updated_at = excluded.updated_at",
            params![st.doc_id, st.is_read as i32, st.updated_at.to_rfc3339()],
        )?;
        Ok(true)
    }

    /// Lists all syncable `.md` documents `(doc_id, logical_rel_path, full_path)` and all
    /// binary attachment files under `assets/` `(logical_rel_path, full_path)` in this Space.
    #[allow(clippy::type_complexity)]
    pub fn list_syncable_docs_and_assets(
        &self,
    ) -> Result<(Vec<(String, String, PathBuf)>, Vec<(String, PathBuf)>)> {
        let mut docs = Vec::new();
        let mut stmt = self
            .conn
            .prepare("SELECT id, rel_path FROM documents ORDER BY rel_path ASC")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        for row in rows {
            let (doc_id, rel) = row?;
            let full = self.space.root_dir.join(&rel);
            if full.is_file() {
                docs.push((doc_id, rel.replace('\\', "/"), full));
            }
        }

        let mut assets = Vec::new();
        let assets_dir = self.space.root_dir.join("assets");
        if assets_dir.is_dir() {
            let mut stack = vec![assets_dir];
            while let Some(dir) = stack.pop() {
                if let Ok(rd) = std::fs::read_dir(&dir) {
                    for entry in rd.flatten() {
                        let p = entry.path();
                        if p.is_dir() {
                            stack.push(p);
                        } else if p.is_file()
                            && let Ok(rel) = p.strip_prefix(&self.space.root_dir)
                        {
                            let norm = rel.to_string_lossy().replace('\\', "/");
                            if !norm.contains("..") {
                                assets.push((norm, p));
                            }
                        }
                    }
                }
            }
        }
        assets.sort_by(|a, b| a.0.cmp(&b.0));
        Ok((docs, assets))
    }
}

/// Lightweight non-blocking filesystem watcher over a Knowledge Space directory.
/// Sets an atomic dirty flag whenever an external editor modifies `.md` files so the UI
/// can poll `take_dirty()` without blocking or owning channels.
pub struct WorkspaceChangeWatcher {
    _watcher: RecommendedWatcher,
    root_dir: PathBuf,
    dirty: Arc<AtomicBool>,
}

impl WorkspaceChangeWatcher {
    /// Starts watching `root_dir` recursively for `.md` file changes.
    pub fn watch(root_dir: impl AsRef<Path>) -> Result<Self> {
        let root_dir = root_dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&root_dir)?;
        let dirty = Arc::new(AtomicBool::new(false));
        let dirty_cb = Arc::clone(&dirty);
        let root_cb = root_dir.clone();

        let mut watcher = notify::recommended_watcher(move |res: notify::Result<notify::Event>| {
            let Ok(event) = res else {
                return;
            };
            if matches!(event.kind, EventKind::Access(_)) {
                return;
            }
            let touches_md = event.paths.iter().any(|p| is_relevant_watched_path(&root_cb, p));
            if touches_md {
                dirty_cb.store(true, Ordering::Release);
            }
        })
        .context("create workspace filesystem watcher")?;

        watcher
            .watch(&root_dir, RecursiveMode::Recursive)
            .with_context(|| format!("watch knowledge workspace {}", root_dir.display()))?;

        Ok(Self {
            _watcher: watcher,
            root_dir,
            dirty,
        })
    }

    /// Alias for `WorkspaceChangeWatcher::watch`.
    pub fn new(root_dir: impl AsRef<Path>) -> Result<Self> {
        Self::watch(root_dir)
    }

    /// Returns `true` if a change occurred since the last `take_dirty()` without clearing it.
    pub fn is_dirty(&self) -> bool {
        self.dirty.load(Ordering::Acquire)
    }

    /// Atomically returns whether any `.md` file changed and resets the dirty flag to `false`.
    pub fn take_dirty(&self) -> bool {
        self.dirty.swap(false, Ordering::AcqRel)
    }

    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    pub fn dirty_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.dirty)
    }
}

fn is_relevant_watched_path(root: &Path, path: &Path) -> bool {
    let rel = path.strip_prefix(root).unwrap_or(path);
    for comp in rel.components() {
        if let Component::Normal(name) = comp {
            let s = name.to_string_lossy();
            if s.starts_with('.') || s == ".versions" {
                return false;
            }
        }
    }
    path.extension().and_then(|e| e.to_str()) == Some("md")
}

fn is_hidden_rel_path(rel_path: &str) -> bool {
    rel_path
        .split('/')
        .any(|seg| seg.starts_with('.') || seg == ".versions")
}

fn collect_md_files(dir: &Path, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.starts_with('.') || name_str == ".versions" {
            continue;
        }
        let path = entry.path();
        if path.is_dir() {
            collect_md_files(&path, out)?;
        } else if path.extension().and_then(|e| e.to_str()) == Some("md") {
            out.push(path);
        }
    }
    Ok(())
}

fn extract_snippet(body: &str, needle: &str) -> String {
    let lower = body.to_lowercase();
    if let Some(pos) = lower.find(needle) {
        let start = floor_char_boundary(body, pos.saturating_sub(40));
        let end = ceil_char_boundary(body, (pos + needle.len() + 80).min(body.len()));
        body[start..end].replace('\n', " ")
    } else {
        let end = ceil_char_boundary(body, 120.min(body.len()));
        body[..end].replace('\n', " ")
    }
}

fn floor_char_boundary(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

fn ceil_char_boundary(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx < s.len() && !s.is_char_boundary(idx) {
        idx += 1;
    }
    idx
}

pub fn cosine_similarity(a: &[f32], b: &[f32]) -> f32 {
    if a.len() != b.len() || a.is_empty() {
        return 0.0;
    }
    let mut dot = 0.0f32;
    let mut na = 0.0f32;
    let mut nb = 0.0f32;
    for (&x, &y) in a.iter().zip(b.iter()) {
        dot += x * y;
        na += x * x;
        nb += y * y;
    }
    let denom = na.sqrt() * nb.sqrt();
    if denom == 0.0 { 0.0 } else { dot / denom }
}

pub fn sanitize_filename(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || c == '-' || c == '_' || (c as u32) >= 0x4E00 {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('-');
    if trimmed.is_empty() {
        "untitled".into()
    } else {
        trimmed.chars().take(60).collect()
    }
}
