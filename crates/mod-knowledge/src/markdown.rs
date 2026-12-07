//! Markdown parsing: YAML Frontmatter, `[[wikilinks]]`, `#tags`, H1-H6 heading-aware
//! chunking with BLAKE3 hashing, executable `atelier:ssh`/`atelier:db` Runbook extraction,
//! GitHub Repo Radar discovery, and `zhi-stack`-style CJK unigram+bigram indexing.

use crate::model::{ExecutableSnippet, Frontmatter, KnowledgeKind};
pub use crate::model::{MarkdownChunk, TocHeading};
use pulldown_cmark::{CodeBlockKind, Event, HeadingLevel, Parser, Tag, TagEnd};
use regex::Regex;
use std::collections::BTreeMap;
use std::sync::LazyLock;

static WIKILINK_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\[\[([^\]|#]+)(?:#([^\]|]+))?(?:\|([^\]]+))?\]\]").unwrap());
static TAG_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:^|\s)#([\p{L}\p{N}_/-]{1,40})").unwrap());
static PARAM_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\{\{([a-zA-Z0-9_]+)(?::([^}]*))?\}\}").unwrap());
static GH_REPO_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"https?://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)").unwrap());

#[derive(Debug, Clone)]
pub struct ParsedLink {
    pub target_raw: String,
    pub anchor: Option<String>,
    pub alias: Option<String>,
}

#[derive(Debug, Clone)]
pub struct DocChunk {
    pub chunk_id: String,
    pub heading_path: String,
    pub start_line: u32,
    pub end_line: u32,
    pub raw_text: String,
    pub segmented_text: String,
    pub text_hash: String,
}

#[derive(Debug, Clone)]
pub struct ParsedDocument {
    pub frontmatter: Frontmatter,
    pub body: String,
    pub outline: Vec<(u8, String, u32)>,
    pub links: Vec<ParsedLink>,
    pub inline_tags: Vec<String>,
    pub snippets: Vec<ExecutableSnippet>,
    pub github_repos: Vec<String>,
    pub chunks: Vec<DocChunk>,
}

/// Splits optional `--- ... ---` frontmatter block from Markdown body.
pub fn split_frontmatter(raw: &str) -> (Option<&str>, &str) {
    let trimmed = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    if let Some(rest) = trimmed.strip_prefix("---\r\n").or_else(|| trimmed.strip_prefix("---\n"))
        && let Some(end) = rest.find("\n---")
    {
        let fm = &rest[..end];
        let after_marker = &rest[end + 4..];
        let body = after_marker
            .strip_prefix("\r\n")
            .or_else(|| after_marker.strip_prefix('\n'))
            .unwrap_or(after_marker);
        return (Some(fm), body);
    }
    (None, trimmed)
}

/// Lightweight zero-dependency YAML subset parser tailored to Atelier Frontmatter.
pub fn parse_frontmatter_or_default(
    raw_fm: Option<&str>,
    fallback_title: &str,
    rel_path: &str,
    default_ai_exclude: bool,
) -> Frontmatter {
    let mut fm = Frontmatter::new_note(fallback_title, "");
    // Deterministic fallback ID from path when file has no explicit ULID yet
    let path_hash = blake3::hash(rel_path.as_bytes()).to_hex();
    fm.id = format!("kn_{}", &path_hash[..16]);
    fm.ai_exclude = default_ai_exclude;

    let Some(block) = raw_fm else {
        return fm;
    };

    for line in block.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v_raw)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim();
        let val = unquote(v_raw.trim());
        match key {
            "id" if !val.is_empty() => fm.id = val,
            "kind" => fm.kind = KnowledgeKind::from_str_lossy(&val),
            "category" => fm.category = val,
            "title" if !val.is_empty() => fm.title = val,
            "author" => fm.author = val,
            "source_name" => fm.source_name = val,
            "source_url" => fm.source_url = val,
            "project" => fm.project = val,
            "summary" => fm.summary = val,
            "tags" => fm.tags = parse_inline_list(&val),
            "target_tags" => fm.target_tags = parse_inline_list(&val),
            "target_app" if !val.is_empty() => fm.target_app = Some(val),
            "favorite" => fm.favorite = val == "true",
            "later" => fm.later = val == "true",
            "archived" => fm.archived = val == "true",
            "ai_exclude" => fm.ai_exclude = val == "true",
            "revision" => {
                if let Ok(r) = val.parse::<i64>() {
                    fm.revision = r;
                }
            }
            "created_at" => {
                if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(&val) {
                    fm.created_at = dt.with_timezone(&chrono::Utc);
                }
            }
            "updated_at" => {
                if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(&val) {
                    fm.updated_at = dt.with_timezone(&chrono::Utc);
                }
            }
            _ => {}
        }
    }
    fm
}

pub fn serialize_document(fm: &Frontmatter, body: &str) -> String {
    let tags = fm.tags.join(", ");
    let target_tags = fm.target_tags.join(", ");
    let mut out = String::new();
    out.push_str("---\n");
    out.push_str(&format!("id: \"{}\"\n", escape_yaml(&fm.id)));
    out.push_str(&format!("kind: {}\n", fm.kind.as_str()));
    out.push_str(&format!("category: \"{}\"\n", escape_yaml(&fm.category)));
    out.push_str(&format!("title: \"{}\"\n", escape_yaml(&fm.title)));
    if !fm.author.is_empty() {
        out.push_str(&format!("author: \"{}\"\n", escape_yaml(&fm.author)));
    }
    if !fm.source_name.is_empty() {
        out.push_str(&format!("source_name: \"{}\"\n", escape_yaml(&fm.source_name)));
    }
    if !fm.source_url.is_empty() {
        out.push_str(&format!("source_url: \"{}\"\n", escape_yaml(&fm.source_url)));
    }
    if !fm.project.is_empty() {
        out.push_str(&format!("project: \"{}\"\n", escape_yaml(&fm.project)));
    }
    if !fm.summary.is_empty() {
        out.push_str(&format!("summary: \"{}\"\n", escape_yaml(&fm.summary)));
    }
    out.push_str(&format!("tags: [{tags}]\n"));
    if fm.favorite {
        out.push_str("favorite: true\n");
    }
    if fm.later {
        out.push_str("later: true\n");
    }
    if fm.archived {
        out.push_str("archived: true\n");
    }
    out.push_str(&format!("ai_exclude: {}\n", fm.ai_exclude));
    if let Some(app) = &fm.target_app {
        out.push_str(&format!("target_app: {app}\n"));
    }
    if !fm.target_tags.is_empty() {
        out.push_str(&format!("target_tags: [{target_tags}]\n"));
    }
    out.push_str(&format!("revision: {}\n", fm.revision));
    out.push_str(&format!("created_at: {}\n", fm.created_at.to_rfc3339()));
    out.push_str(&format!("updated_at: {}\n", fm.updated_at.to_rfc3339()));
    out.push_str("---\n\n");
    out.push_str(body);
    out
}

fn unquote(s: &str) -> String {
    if (s.starts_with('"') && s.ends_with('"') && s.len() >= 2)
        || (s.starts_with('\'') && s.ends_with('\'') && s.len() >= 2)
    {
        s[1..s.len() - 1].replace("\\\"", "\"")
    } else {
        s.to_owned()
    }
}

fn escape_yaml(s: &str) -> String {
    s.replace('"', "\\\"").replace(['\r', '\n'], " ")
}

fn parse_inline_list(s: &str) -> Vec<String> {
    s.trim_matches(|c| c == '[' || c == ']')
        .split(',')
        .map(|item| unquote(item.trim()))
        .filter(|x| !x.is_empty())
        .collect()
}

/// Parses a complete Markdown document into structured metadata, wikilinks, executable Runbook
/// blocks, GitHub repository radar links, and heading-aware CJK-tokenized chunks.
pub fn parse_markdown_document(
    raw: &str,
    fallback_title: &str,
    rel_path: &str,
    default_ai_exclude: bool,
) -> ParsedDocument {
    let (raw_fm, body) = split_frontmatter(raw);
    let mut fm = parse_frontmatter_or_default(raw_fm, fallback_title, rel_path, default_ai_exclude);

    // 1. Parse headings and executable `atelier:ssh` / `atelier:db` fenced code blocks
    let mut outline: Vec<(u8, String, u32)> = Vec::new();
    let mut snippets: Vec<ExecutableSnippet> = Vec::new();
    let mut in_heading: Option<(u8, String, u32)> = None;
    let mut in_code: Option<(String, String, u32)> = None;
    let mut snippet_idx = 0usize;

    let parser = Parser::new(body).into_offset_iter();
    for (event, range) in parser {
        let line_no = (body[..range.start].bytes().filter(|&b| b == b'\n').count() + 1) as u32;
        match event {
            Event::Start(Tag::Heading { level, .. }) => {
                let lvl = match level {
                    HeadingLevel::H1 => 1,
                    HeadingLevel::H2 => 2,
                    HeadingLevel::H3 => 3,
                    HeadingLevel::H4 => 4,
                    HeadingLevel::H5 => 5,
                    HeadingLevel::H6 => 6,
                };
                in_heading = Some((lvl, String::new(), line_no));
            }
            Event::End(TagEnd::Heading(_)) => {
                if let Some((lvl, text, ln)) = in_heading.take() {
                    let clean = text.trim().to_owned();
                    if lvl == 1 && fm.title == fallback_title && !clean.is_empty() {
                        fm.title = clean.clone();
                    }
                    outline.push((lvl, clean, ln));
                }
            }
            Event::Start(Tag::CodeBlock(CodeBlockKind::Fenced(info))) => {
                in_code = Some((info.into_string(), String::new(), line_no));
            }
            Event::End(TagEnd::CodeBlock) => {
                if let Some((info, code, ln)) = in_code.take()
                    && let Some(snip) =
                        parse_executable_block(&fm.id, snippet_idx, &info, &code, ln)
                {
                    snippet_idx += 1;
                    snippets.push(snip);
                }
            }
            Event::Text(t) | Event::Code(t) => {
                if let Some((_, buf, _)) = in_heading.as_mut() {
                    buf.push_str(&t);
                }
                if let Some((_, buf, _)) = in_code.as_mut() {
                    buf.push_str(&t);
                }
            }
            _ => {}
        }
    }

    // 2. Wikilinks `[[Target#Anchor|Alias]]`
    let links: Vec<ParsedLink> = WIKILINK_RE
        .captures_iter(body)
        .map(|cap| ParsedLink {
            target_raw: cap[1].trim().to_owned(),
            anchor: cap.get(2).map(|m| m.as_str().trim().to_owned()),
            alias: cap.get(3).map(|m| m.as_str().trim().to_owned()),
        })
        .collect();

    // 3. Inline #tags
    let mut inline_tags: Vec<String> = TAG_RE
        .captures_iter(body)
        .map(|cap| cap[1].to_owned())
        .collect();
    inline_tags.sort();
    inline_tags.dedup();
    for t in &inline_tags {
        if !fm.tags.contains(t) {
            fm.tags.push(t.clone());
        }
    }

    // 4. GitHub Repository Radar (up to 5 unique repos, inherited from `zhi-stack`)
    let mut github_repos: Vec<String> = Vec::new();
    for cap in GH_REPO_RE.captures_iter(body) {
        let slug = cap[1]
            .trim_end_matches(['.', ',', ')', ']', '/'])
            .to_owned();
        if !slug.is_empty() && !github_repos.contains(&slug) {
            github_repos.push(slug);
            if github_repos.len() >= 5 {
                break;
            }
        }
    }

    // 5. Heading-Aware Chunking with CJK unigram+bigram indexing & BLAKE3 hash
    let chunks = build_heading_aware_chunks(&fm.id, &fm.title, body);

    ParsedDocument {
        frontmatter: fm,
        body: body.to_owned(),
        outline,
        links,
        inline_tags,
        snippets,
        github_repos,
        chunks,
    }
}

fn parse_executable_block(
    doc_id: &str,
    idx: usize,
    info: &str,
    code: &str,
    start_line: u32,
) -> Option<ExecutableSnippet> {
    let target_app = if info.contains("atelier:ssh") {
        "ssh"
    } else if info.contains("atelier:db") {
        "db"
    } else {
        return None;
    };
    let lang = info.split_whitespace().next().unwrap_or("text").to_owned();
    let title = extract_attr(info, "name").unwrap_or_else(|| format!("{target_app} snippet #{}", idx + 1));
    let confirm_required = info.contains("confirm=true");

    let mut params = BTreeMap::new();
    for cap in PARAM_RE.captures_iter(code) {
        let key = cap[1].to_owned();
        let def = cap.get(2).map(|m| m.as_str().to_owned()).unwrap_or_default();
        params.entry(key).or_insert(def);
    }

    Some(ExecutableSnippet {
        id: format!("{doc_id}_snip_{idx}"),
        doc_id: doc_id.to_owned(),
        title,
        lang,
        target_app: target_app.to_owned(),
        code: code.trim().to_owned(),
        params,
        confirm_required,
        start_line,
    })
}

fn extract_attr(info: &str, attr: &str) -> Option<String> {
    let needle = format!("{attr}=\"");
    let start = info.find(&needle)? + needle.len();
    let rest = &info[start..];
    let end = rest.find('"')?;
    Some(rest[..end].to_owned())
}

/// Splits Markdown by H1-H3 boundaries into ~1200-char chunks with breadcrumb heading prefixes.
pub fn build_heading_aware_chunks(doc_id: &str, doc_title: &str, body: &str) -> Vec<DocChunk> {
    let mut chunks = Vec::new();
    let mut current_headings: [Option<String>; 3] = [None, None, None];
    let mut buf = String::new();
    let mut chunk_start_line: u32 = 1;
    let mut chunk_idx: usize = 0;

    let flush = |chunks: &mut Vec<DocChunk>,
                 buf: &mut String,
                 start_line: u32,
                 end_line: u32,
                 headings: &[Option<String>; 3],
                 chunk_idx: &mut usize| {
        let trimmed = buf.trim();
        if trimmed.is_empty() {
            buf.clear();
            return;
        }
        let mut crumbs = vec![doc_title.to_owned()];
        for h in headings.iter().flatten() {
            crumbs.push(h.clone());
        }
        let heading_path = crumbs.join(" > ");
        let raw_text = format!("[{heading_path}]\n{trimmed}");
        let text_hash = blake3::hash(raw_text.as_bytes()).to_hex().to_string();
        let segmented_text = tokenize_cjk_and_latin(&raw_text);
        chunks.push(DocChunk {
            chunk_id: format!("{doc_id}#c{}", *chunk_idx),
            heading_path,
            start_line,
            end_line,
            raw_text,
            segmented_text,
            text_hash,
        });
        *chunk_idx += 1;
        buf.clear();
    };

    let lines: Vec<&str> = body.lines().collect();
    for (idx, line) in lines.iter().enumerate() {
        let ln = (idx + 1) as u32;
        if let Some(h1) = line.strip_prefix("# ") {
            flush(&mut chunks, &mut buf, chunk_start_line, ln.saturating_sub(1), &current_headings, &mut chunk_idx);
            current_headings = [Some(h1.trim().to_owned()), None, None];
            chunk_start_line = ln;
        } else if let Some(h2) = line.strip_prefix("## ") {
            flush(&mut chunks, &mut buf, chunk_start_line, ln.saturating_sub(1), &current_headings, &mut chunk_idx);
            current_headings[1] = Some(h2.trim().to_owned());
            current_headings[2] = None;
            chunk_start_line = ln;
        } else if let Some(h3) = line.strip_prefix("### ") {
            flush(&mut chunks, &mut buf, chunk_start_line, ln.saturating_sub(1), &current_headings, &mut chunk_idx);
            current_headings[2] = Some(h3.trim().to_owned());
            chunk_start_line = ln;
        }
        buf.push_str(line);
        buf.push('\n');
        if buf.len() >= 1400 {
            flush(&mut chunks, &mut buf, chunk_start_line, ln, &current_headings, &mut chunk_idx);
            chunk_start_line = ln + 1;
        }
    }
    flush(
        &mut chunks,
        &mut buf,
        chunk_start_line,
        lines.len().max(1) as u32,
        &current_headings,
        &mut chunk_idx,
    );
    chunks
}

/// Extension-free CJK unigram + overlapping bigram + ASCII/Latin word tokenizer (inspired by `zhi-stack`
/// `0014_cjk_search.sql`), giving high-recall 1-char & 2-char Chinese search on stock SQLite FTS5.
pub fn tokenize_cjk_and_latin(text: &str) -> String {
    let mut tokens: Vec<String> = Vec::new();
    let mut latin_buf = String::new();
    let mut cjk_run: Vec<char> = Vec::new();

    let flush_latin = |buf: &mut String, out: &mut Vec<String>| {
        if !buf.is_empty() {
            out.push(buf.to_lowercase());
            buf.clear();
        }
    };
    let flush_cjk = |run: &mut Vec<char>, out: &mut Vec<String>| {
        if run.is_empty() {
            return;
        }
        for &c in run.iter() {
            out.push(c.to_string());
        }
        for w in run.windows(2) {
            let mut bg = String::with_capacity(8);
            bg.push(w[0]);
            bg.push(w[1]);
            out.push(bg);
        }
        run.clear();
    };

    for ch in text.chars() {
        if is_cjk(ch) {
            flush_latin(&mut latin_buf, &mut tokens);
            cjk_run.push(ch);
        } else if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            flush_cjk(&mut cjk_run, &mut tokens);
            latin_buf.push(ch);
        } else {
            flush_latin(&mut latin_buf, &mut tokens);
            flush_cjk(&mut cjk_run, &mut tokens);
        }
    }
    flush_latin(&mut latin_buf, &mut tokens);
    flush_cjk(&mut cjk_run, &mut tokens);
    tokens.join(" ")
}

#[inline]
fn is_cjk(c: char) -> bool {
    matches!(
        c as u32,
        0x4E00..=0x9FFF | 0x3400..=0x4DBF | 0x3040..=0x30FF | 0xAC00..=0xD7AF
    )
}

fn parse_fence_marker(line: &str) -> Option<(char, usize)> {
    let leading = line.bytes().take_while(|&b| b == b' ').count();
    if leading > 3 || leading >= line.len() {
        return None;
    }
    let rest = &line[leading..];
    let ch = rest.chars().next()?;
    if ch != '`' && ch != '~' {
        return None;
    }
    let count = rest.chars().take_while(|&c| c == ch).count();
    if count < 3 {
        return None;
    }
    if ch == '`' && rest[count..].contains('`') {
        return None;
    }
    Some((ch, count))
}

fn is_closing_fence(line: &str, fence_ch: char, min_len: usize) -> bool {
    let leading = line.bytes().take_while(|&b| b == b' ').count();
    if leading > 3 || leading >= line.len() {
        return false;
    }
    let rest = &line[leading..];
    let count = rest.chars().take_while(|&c| c == fence_ch).count();
    count >= min_len && rest[count..].trim().is_empty()
}

fn parse_atx_heading(line: &str, max_level: u8) -> Option<(u8, String)> {
    let leading = line.bytes().take_while(|&b| b == b' ').count();
    if leading > 3 || leading >= line.len() {
        return None;
    }
    let rest = &line[leading..];
    let hashes = rest.bytes().take_while(|&b| b == b'#').count();
    if hashes == 0 || hashes > max_level as usize {
        return None;
    }
    let after = &rest[hashes..];
    if !after.is_empty() && !after.starts_with(' ') && !after.starts_with('\t') {
        return None;
    }
    let mut text = after.trim();
    let trimmed_right = text.trim_end_matches('#');
    if trimmed_right.len() < text.len()
        && (trimmed_right.is_empty() || trimmed_right.ends_with([' ', '\t']))
    {
        text = trimmed_right.trim();
    }
    if text.is_empty() {
        return None;
    }
    Some((hashes as u8, text.to_owned()))
}

/// Extracts H1–H4 headings with their 1-based line numbers while skipping fenced code blocks.
pub fn extract_toc(body: &str) -> Vec<TocHeading> {
    let mut headings = Vec::new();
    let mut active_fence: Option<(char, usize)> = None;

    for (idx, raw_line) in body.lines().enumerate() {
        let line = raw_line.trim_end_matches('\r');
        if let Some((fch, flen)) = active_fence {
            if is_closing_fence(line, fch, flen) {
                active_fence = None;
            }
            continue;
        }
        if let Some(fence) = parse_fence_marker(line) {
            active_fence = Some(fence);
            continue;
        }
        if let Some((level, text)) = parse_atx_heading(line, 4) {
            headings.push(TocHeading {
                level,
                text,
                line: (idx + 1) as u32,
            });
        }
    }
    headings
}

/// Splits Markdown `body` into heading-aware chunks capped at `max_chars` Unicode characters each,
/// computing a deterministic BLAKE3 `content_hash` for incremental embedding reuse.
pub fn chunk_markdown(body: &str, max_chars: usize) -> Vec<MarkdownChunk> {
    let limit = max_chars.max(1);
    let mut chunks: Vec<MarkdownChunk> = Vec::new();
    let mut active_fence: Option<(char, usize)> = None;
    let mut current_heading = String::new();
    let mut buf = String::new();
    let mut buf_chars = 0usize;

    let emit_text = |chunks: &mut Vec<MarkdownChunk>, heading: &str, text: &str| {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return;
        }
        let mut start = 0usize;
        while start < trimmed.len() {
            let slice = &trimmed[start..];
            if slice.chars().count() <= limit {
                let piece = slice.trim();
                if !piece.is_empty() {
                    let hash_input = format!("{heading}\n{piece}");
                    let content_hash = blake3::hash(hash_input.as_bytes()).to_hex().to_string();
                    chunks.push(MarkdownChunk {
                        chunk_idx: chunks.len(),
                        heading: heading.to_owned(),
                        text: piece.to_owned(),
                        content_hash,
                    });
                }
                break;
            }
            // Find byte offset of `limit`-th char
            let mut end = slice.len();
            for (ci, (byte_idx, _)) in slice.char_indices().enumerate() {
                if ci == limit {
                    end = byte_idx;
                    break;
                }
            }
            // Prefer splitting on a newline or space within the second half of the window
            let candidate = &slice[..end];
            let split_at = candidate
                .rfind('\n')
                .filter(|&p| p > end / 2)
                .or_else(|| candidate.rfind(' ').filter(|&p| p > end / 2))
                .unwrap_or(end);
            let piece = slice[..split_at].trim();
            if !piece.is_empty() {
                let hash_input = format!("{heading}\n{piece}");
                let content_hash = blake3::hash(hash_input.as_bytes()).to_hex().to_string();
                chunks.push(MarkdownChunk {
                    chunk_idx: chunks.len(),
                    heading: heading.to_owned(),
                    text: piece.to_owned(),
                    content_hash,
                });
            }
            start += split_at;
            while start < trimmed.len()
                && trimmed[start..]
                    .chars()
                    .next()
                    .is_some_and(char::is_whitespace)
            {
                start += trimmed[start..].chars().next().unwrap().len_utf8();
            }
        }
    };

    for raw_line in body.lines() {
        let line = raw_line.trim_end_matches('\r');
        let line_chars = line.chars().count();

        if let Some((fch, flen)) = active_fence {
            if is_closing_fence(line, fch, flen) {
                active_fence = None;
            }
        } else if let Some(fence) = parse_fence_marker(line) {
            active_fence = Some(fence);
        } else if let Some((_lvl, heading_text)) = parse_atx_heading(line, 4) {
            emit_text(&mut chunks, &current_heading, &buf);
            buf.clear();
            buf_chars = 0;
            current_heading = heading_text;
        }

        if buf_chars > 0 && buf_chars + line_chars + 1 > limit {
            emit_text(&mut chunks, &current_heading, &buf);
            buf.clear();
            buf_chars = 0;
        }

        if !buf.is_empty() {
            buf.push('\n');
            buf_chars += 1;
        }
        buf.push_str(line);
        buf_chars += line_chars;
    }

    emit_text(&mut chunks, &current_heading, &buf);
    chunks
}
