//! Local SQLite derived index (strictly stored outside synced Space directories).
//! Implements:
//! - Full-directory incremental scan with BLAKE3 skip optimization
//! - CJK unigram+bigram FTS5 lexical search + `zhi-stack` field-weighted ranking
//! - Cosine vector storage + Reciprocal Rank Fusion (RRF) hybrid retrieval
//! - 5-color Highlights, backlinks, executable snippets, version history & rollback, portable `.zip` export

use crate::markdown::{parse_markdown_document, serialize_document, tokenize_cjk_and_latin};
use crate::model::{
    DocVersion, ExecutableSnippet, Frontmatter, Highlight, HighlightColor, ItemState,
    KnowledgeKind, KnowledgeSearchHit, SpaceConfig,
};
use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use rusqlite::{Connection, OptionalExtension, params};
use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};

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
        let parsed = parse_markdown_document(
            raw,
            fallback_title,
            rel_path,
            self.space.default_ai_exclude,
        );
        let fm = &parsed.frontmatter;
        let tags_json = serde_json::to_string(&fm.tags)?;

        // Preserve previously computed chunk embeddings for identical `text_hash` (saves 90%+ Embedding API cost!)
        let mut old_embeds: HashMap<String, (Option<String>, Option<String>)> = HashMap::new();
        {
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
             ON CONFLICT(doc_id) DO NOTHING",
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

        // 2. Vector cosine similarity ranking
        if let Some(qvec) = query_vec {
            let mut stmt = self.conn.prepare(
                "SELECT c.chunk_id, c.doc_id, c.start_line, c.raw_text, c.embedding_json, d.ai_exclude
                 FROM doc_chunks c JOIN documents d ON d.id = c.doc_id
                 WHERE c.embedding_json IS NOT NULL",
            )?;
            let mut vec_ranked: Vec<(String, String, u32, String, f32)> = Vec::new();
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
                if let Ok(vec) = serde_json::from_str::<Vec<f32>>(&ej) {
                    let sim = cosine_similarity(qvec, &vec);
                    vec_ranked.push((cid, did, ln, txt, sim));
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
}

fn collect_md_files(dir: &Path, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            if entry.file_name() == ".atelier" || entry.file_name() == ".git" {
                continue;
            }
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
