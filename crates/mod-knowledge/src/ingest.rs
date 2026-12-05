//! RFC-02 Section 4: `SourceExtractor` layered ingestion pipeline:
//! - SSRF-guarded HTTP fetcher (blocks private/loopback/link-local IPs, 8 MiB / 30s limits)
//! - `WeChatExtractor` (`mp.weixin.qq.com`: URL canonicalization, `#js_content`, `data-src` image localization)
//! - `GitHubApiExtractor` (Repo metadata + raw `README.md`, Issue/PR threads, optional Vault PAT)
//! - `GenericReadabilityExtractor` (ordered selectors + `html2md` + image localization)
//! - `RssIngestor` (`roxmltree` RSS 2.0/1.0/Atom + OPML + `primed` flood guard + full `.md` dump)
//! - Browser Clipboard HTML -> Markdown & HTML Bookmarks importer

use crate::index::{KnowledgeIndex, sanitize_filename};
use crate::model::{FeedSubscription, Frontmatter, KnowledgeKind};
use anyhow::{Context, Result, bail};
use atelier_ai::NetworkClientConfig;
use chrono::Utc;
use reqwest::Client;
use scraper::{Html, Selector};
use sha2::{Digest, Sha256};
use std::net::IpAddr;
use std::path::Path;
use std::time::Duration;
use url::Url;

const MAX_FETCH_BYTES: usize = 8 * 1024 * 1024;

/// SSRF Guard: rejects non-HTTP(S) schemes and private/loopback/link-local IP addresses.
pub fn validate_outbound_url(raw_url: &str, allow_private: bool) -> Result<Url> {
    let parsed = Url::parse(raw_url).with_context(|| format!("invalid URL: {raw_url}"))?;
    match parsed.scheme() {
        "http" | "https" => {}
        other => bail!("unsupported URL scheme: {other}"),
    }
    let host = parsed.host_str().context("URL missing host")?;
    if !allow_private {
        let lower = host.to_lowercase();
        if lower == "localhost" || lower.ends_with(".localhost") {
            bail!("SSRF guard blocked loopback host: {host}");
        }
        if let Ok(ip) = host.parse::<IpAddr>()
            && is_private_or_reserved_ip(ip)
        {
            bail!("SSRF guard blocked private/reserved IP: {ip}");
        }
    }
    Ok(parsed)
}

fn is_private_or_reserved_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

/// Canonicalizes known tracking URLs (e.g. strips WeChat `chksm`/fragment noise).
pub fn canonicalize_url(raw: &str) -> String {
    let Ok(mut u) = Url::parse(raw) else {
        return raw.to_owned();
    };
    u.set_fragment(None);
    if u.host_str() == Some("mp.weixin.qq.com") {
        let keep: Vec<(String, String)> = u
            .query_pairs()
            .filter(|(k, _)| matches!(k.as_ref(), "__biz" | "mid" | "idx" | "sn"))
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        if !keep.is_empty() {
            u.query_pairs_mut().clear().extend_pairs(keep);
        }
    }
    u.to_string()
}

#[derive(Debug, Clone)]
pub struct ExtractedArticle {
    pub title: String,
    pub category: String,
    pub author: String,
    pub source_name: String,
    pub source_url: String,
    pub markdown_body: String,
    pub image_urls: Vec<String>,
    pub tags: Vec<String>,
}

pub struct IngestEngine {
    http: Client,
}

impl IngestEngine {
    pub fn new(net: &NetworkClientConfig) -> Result<Self> {
        let mut builder = Client::builder()
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(30))
            .user_agent("Atelier-Knowledge-Clipper/0.1");
        if let Some(p) = net.proxy_url.as_deref().filter(|s| !s.trim().is_empty()) {
            builder = builder.proxy(reqwest::Proxy::all(p)?);
        }
        for ca in &net.custom_ca_pem_paths {
            let pem = std::fs::read(ca)?;
            builder = builder.add_root_certificate(reqwest::Certificate::from_pem(&pem)?);
        }
        Ok(Self {
            http: builder.build()?,
        })
    }

    /// Routes URL through `GitHubApiExtractor` -> `WeChatExtractor` -> `GenericReadabilityExtractor`.
    pub async fn extract_url(
        &self,
        raw_url: &str,
        github_pat: Option<&str>,
    ) -> Result<ExtractedArticle> {
        let url = validate_outbound_url(raw_url, false)?;
        let canon = canonicalize_url(url.as_str());
        let host = url.host_str().unwrap_or("");

        if host == "github.com"
            && let Some(gh) = self.try_extract_github(&url, github_pat).await?
        {
            return Ok(gh);
        }

        let resp = self.http.get(&canon).send().await?.error_for_status()?;
        let bytes = resp.bytes().await?;
        if bytes.len() > MAX_FETCH_BYTES {
            bail!("response exceeded 8 MiB limit ({} bytes)", bytes.len());
        }
        let html = String::from_utf8_lossy(&bytes);

        if host == "mp.weixin.qq.com" {
            extract_wechat_html(&html, &canon)
        } else {
            Ok(extract_generic_html(&html, &canon))
        }
    }

    async fn try_extract_github(
        &self,
        url: &Url,
        github_pat: Option<&str>,
    ) -> Result<Option<ExtractedArticle>> {
        let segs: Vec<&str> = url
            .path_segments()
            .map(|s| s.filter(|x| !x.is_empty()).collect())
            .unwrap_or_default();
        if segs.len() < 2 {
            return Ok(None);
        }
        let (owner, repo) = (segs[0], segs[1]);
        let api_base = "https://api.github.com";

        // 1. Repository root: fetch metadata + raw README.md
        if segs.len() == 2 {
            let mut meta_req = self
                .http
                .get(format!("{api_base}/repos/{owner}/{repo}"))
                .header("Accept", "application/vnd.github+json");
            let mut readme_req = self
                .http
                .get(format!("{api_base}/repos/{owner}/{repo}/readme"))
                .header("Accept", "application/vnd.github.raw+json");
            if let Some(pat) = github_pat {
                meta_req = meta_req.bearer_auth(pat);
                readme_req = readme_req.bearer_auth(pat);
            }
            let meta: serde_json::Value = meta_req.send().await?.error_for_status()?.json().await?;
            let readme_md = match readme_req.send().await {
                Ok(r) if r.status().is_success() => r.text().await.unwrap_or_default(),
                _ => String::new(),
            };
            let stars = meta["stargazers_count"].as_u64().unwrap_or(0);
            let lang = meta["language"].as_str().unwrap_or("Unknown");
            let desc = meta["description"].as_str().unwrap_or("");
            let mut tags = vec!["github".to_owned(), lang.to_lowercase()];
            if let Some(topics) = meta["topics"].as_array() {
                for t in topics.iter().filter_map(|v| v.as_str()).take(6) {
                    tags.push(t.to_owned());
                }
            }
            let body = format!(
                "> **GitHub Repository**: `{owner}/{repo}` · ⭐ {stars} · Language: `{lang}`\n> {desc}\n\n---\n\n{readme_md}"
            );
            return Ok(Some(ExtractedArticle {
                title: format!("{owner}/{repo}"),
                category: "github".into(),
                author: owner.to_owned(),
                source_name: "GitHub".into(),
                source_url: url.to_string(),
                markdown_body: body,
                image_urls: vec![],
                tags,
            }));
        }

        // 2. Issue or PR thread
        if segs.len() >= 4 && (segs[2] == "issues" || segs[2] == "pull") {
            let num = segs[3];
            let mut req = self
                .http
                .get(format!("{api_base}/repos/{owner}/{repo}/issues/{num}"))
                .header("Accept", "application/vnd.github+json");
            if let Some(pat) = github_pat {
                req = req.bearer_auth(pat);
            }
            let issue: serde_json::Value = req.send().await?.error_for_status()?.json().await?;
            let title = issue["title"].as_str().unwrap_or("GitHub Issue").to_owned();
            let author = issue["user"]["login"].as_str().unwrap_or("").to_owned();
            let body_md = issue["body"].as_str().unwrap_or("").to_owned();
            return Ok(Some(ExtractedArticle {
                title: format!("[{owner}/{repo}#{num}] {title}"),
                category: "github".into(),
                author,
                source_name: "GitHub".into(),
                source_url: url.to_string(),
                markdown_body: body_md,
                image_urls: vec![],
                tags: vec!["github".into(), segs[2].to_owned()],
            }));
        }

        Ok(None)
    }

    /// Downloads up to 30 unique images into `<space>/assets/YYYY-MM/<sha256_16>.<ext>`
    /// and rewrites references in Markdown body.
    pub async fn localize_images_into_space(
        &self,
        space_root: &Path,
        markdown: &str,
        image_urls: &[String],
    ) -> String {
        let mut out = markdown.to_owned();
        let month_dir = Utc::now().format("%Y-%m").to_string();
        let assets_dir = space_root.join("assets").join(&month_dir);
        let _ = std::fs::create_dir_all(&assets_dir);

        for img_url in image_urls.iter().take(30) {
            if validate_outbound_url(img_url, false).is_err() {
                continue;
            }
            let Ok(resp) = self.http.get(img_url).send().await else {
                continue;
            };
            if !resp.status().is_success() {
                continue;
            }
            let ext = guess_img_ext(
                resp.headers()
                    .get(reqwest::header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok()),
                img_url,
            );
            let Ok(bytes) = resp.bytes().await else {
                continue;
            };
            if bytes.is_empty() || bytes.len() > 5 * 1024 * 1024 {
                continue;
            }
            let hash = hex::encode(Sha256::digest(&bytes));
            let filename = format!("{}.{ext}", &hash[..16]);
            let full_path = assets_dir.join(&filename);
            if !full_path.exists() {
                let _ = std::fs::write(&full_path, &bytes);
            }
            let rel_md = format!("../assets/{month_dir}/{filename}");
            out = out.replace(img_url, &rel_md);
        }
        out
    }

    /// Clips a URL, optionally localizes images, writes a `.md` under `clips/YYYY-MM/`, and indexes it.
    pub async fn clip_url_to_index(
        &self,
        index: &mut KnowledgeIndex,
        raw_url: &str,
        github_pat: Option<&str>,
        localize_images: bool,
    ) -> Result<String> {
        let extracted = self.extract_url(raw_url, github_pat).await?;
        let body = if localize_images && !extracted.image_urls.is_empty() {
            self.localize_images_into_space(
                &index.space().root_dir,
                &extracted.markdown_body,
                &extracted.image_urls,
            )
            .await
        } else {
            extracted.markdown_body
        };

        let mut fm = Frontmatter::new_note(&extracted.title, "");
        fm.kind = KnowledgeKind::Clip;
        fm.category = extracted.category;
        fm.author = extracted.author;
        fm.source_name = extracted.source_name;
        fm.source_url = extracted.source_url;
        fm.tags = extracted.tags;
        fm.ai_exclude = index.space().default_ai_exclude;

        let month = Utc::now().format("%Y-%m");
        let slug = sanitize_filename(&fm.title);
        let rel_path = format!("clips/{month}/{slug}-{}.md", &fm.id[3..9]);
        index.write_document(&rel_path, &fm, &body)
    }
}

/// Extracts WeChat Official Account article (`#js_content` + `data-src` lazy images + anti-bot check).
pub fn extract_wechat_html(html: &str, canonical_url: &str) -> Result<ExtractedArticle> {
    if html.contains("环境异常") && !html.contains("js_content") {
        bail!("scrape_blocked: WeChat verification wall detected; use browser clipper or clipboard paste");
    }
    let doc = Html::parse_document(html);
    let title = select_text(&doc, "#activity-name")
        .or_else(|| select_meta(&doc, "og:title"))
        .or_else(|| select_text(&doc, "title"))
        .unwrap_or_else(|| "微信公众号文章".into());
    let author = select_text(&doc, "#js_name").unwrap_or_default();

    let content_sel = Selector::parse("#js_content").unwrap();
    let mut raw_inner = doc
        .select(&content_sel)
        .next()
        .map(|el| el.inner_html())
        .unwrap_or_else(|| html.to_owned());

    // Collect WeChat `data-src` lazy-loaded images and rewrite `data-src` -> `src` before `html2md`
    let mut image_urls = Vec::new();
    let img_sel = Selector::parse("img").unwrap();
    for img in doc.select(&img_sel) {
        if let Some(dsrc) = img.value().attr("data-src").or_else(|| img.value().attr("src"))
            && dsrc.starts_with("http")
            && !image_urls.contains(&dsrc.to_owned())
        {
            image_urls.push(dsrc.to_owned());
        }
    }
    raw_inner = raw_inner.replace("data-src=", "src=");
    let md = html2md::parse_html(&raw_inner);

    Ok(ExtractedArticle {
        title,
        category: "wechat".into(),
        author: author.clone(),
        source_name: if author.is_empty() {
            "微信公众号".into()
        } else {
            author
        },
        source_url: canonical_url.to_owned(),
        markdown_body: md,
        image_urls,
        tags: vec!["wechat".into()],
    })
}

/// Ordered Readability-style extractor for static/SSR blogs, docs, and forums.
pub fn extract_generic_html(html: &str, canonical_url: &str) -> ExtractedArticle {
    let doc = Html::parse_document(html);
    let title = select_meta(&doc, "og:title")
        .or_else(|| select_text(&doc, "h1"))
        .or_else(|| select_text(&doc, "title"))
        .unwrap_or_else(|| "网页剪藏".into());

    let selectors = [
        "article",
        "[itemprop='articleBody']",
        ".article-content",
        ".markdown-body",
        "main",
        "body",
    ];
    let mut selected_html = html.to_owned();
    let mut image_urls = Vec::new();
    for s in selectors {
        if let Ok(sel) = Selector::parse(s)
            && let Some(el) = doc.select(&sel).next()
        {
            selected_html = el.inner_html();
            let img_sel = Selector::parse("img").unwrap();
            for img in el.select(&img_sel) {
                if let Some(src) = img.value().attr("src").or_else(|| img.value().attr("data-src"))
                    && src.starts_with("http")
                    && !image_urls.contains(&src.to_owned())
                {
                    image_urls.push(src.to_owned());
                }
            }
            break;
        }
    }

    let md = html2md::parse_html(&selected_html);
    ExtractedArticle {
        title,
        category: "web".into(),
        author: String::new(),
        source_name: Url::parse(canonical_url)
            .ok()
            .and_then(|u| u.host_str().map(String::from))
            .unwrap_or_default(),
        source_url: canonical_url.to_owned(),
        markdown_body: md,
        image_urls,
        tags: vec!["web".into()],
    }
}

/// Paste-HTML-to-Markdown fallback for SPA / authenticated pages (Notion / Feishu / Yuque).
pub fn html_fragment_to_markdown(html: &str) -> String {
    html2md::parse_html(html)
}

#[derive(Debug, Clone)]
pub struct ParsedFeedItem {
    pub entry_key: String,
    pub title: String,
    pub link: String,
    pub content_html: String,
}

/// Parses RSS 2.0, RSS 1.0 (RDF), or Atom XML feeds using `roxmltree` (DTD disabled).
pub fn parse_feed_xml(xml: &str) -> Result<Vec<ParsedFeedItem>> {
    let doc = roxmltree::Document::parse_with_options(
        xml,
        roxmltree::ParsingOptions {
            allow_dtd: false,
            ..Default::default()
        },
    )?;
    let mut out = Vec::new();
    for node in doc.descendants() {
        let name = node.tag_name().name();
        if name == "item" || name == "entry" {
            let title = child_text(node, "title").unwrap_or_else(|| "Untitled Feed Item".into());
            let link = child_text(node, "link")
                .or_else(|| {
                    node.children()
                        .find(|c| c.tag_name().name() == "link")
                        .and_then(|c| c.attribute("href").map(String::from))
                })
                .unwrap_or_default();
            let key = child_text(node, "guid")
                .or_else(|| child_text(node, "id"))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| link.clone());
            let content_html = child_text(node, "encoded")
                .or_else(|| child_text(node, "content"))
                .or_else(|| child_text(node, "description"))
                .or_else(|| child_text(node, "summary"))
                .unwrap_or_default();
            if !key.is_empty() {
                out.push(ParsedFeedItem {
                    entry_key: key,
                    title,
                    link,
                    content_html,
                });
            }
        }
    }
    Ok(out)
}

/// Processes a fetched RSS/Atom XML for `feed` with `primed` flood guard:
/// - If `!feed.primed`: records existing keys as baseline without flooding `.md` files, sets `feed.primed = true`.
/// - If `feed.primed`: writes up to 20 new entries as full `.md` files under `feeds/<slug>/YYYY-MM/`.
pub fn ingest_feed_xml_to_index(
    index: &mut KnowledgeIndex,
    feed: &mut FeedSubscription,
    xml: &str,
) -> Result<usize> {
    let items = parse_feed_xml(xml)?;
    if !feed.primed {
        for item in &items {
            let _ = index.record_feed_entry(&feed.id, &item.entry_key, &item.link, None)?;
        }
        feed.primed = true;
        return Ok(0);
    }

    let mut written = 0usize;
    let month = Utc::now().format("%Y-%m");
    for item in items.into_iter().take(20) {
        let md_body = html2md::parse_html(&item.content_html);
        let slug = sanitize_filename(&item.title);
        let rel_path = format!("feeds/{}/{month}/{slug}.md", feed.slug);
        if index.record_feed_entry(&feed.id, &item.entry_key, &item.link, Some(&rel_path))? {
            let mut fm = Frontmatter::new_note(&item.title, "");
            fm.kind = KnowledgeKind::Feed;
            fm.category = "rss".into();
            fm.source_name = feed.title.clone();
            fm.source_url = item.link.clone();
            fm.tags = vec!["rss".into(), feed.slug.clone()];
            fm.ai_exclude = index.space().default_ai_exclude;
            index.write_document(&rel_path, &fm, &md_body)?;
            written += 1;
        }
    }
    Ok(written)
}

/// Parses standard OPML XML to extract RSS/Atom subscriptions (`primed = false` by default).
pub fn parse_opml(opml_xml: &str) -> Result<Vec<FeedSubscription>> {
    let doc = roxmltree::Document::parse_with_options(
        opml_xml,
        roxmltree::ParsingOptions {
            allow_dtd: false,
            ..Default::default()
        },
    )?;
    let mut feeds = Vec::new();
    for node in doc.descendants() {
        if node.tag_name().name() == "outline"
            && let Some(xml_url) = node.attribute("xmlUrl")
        {
            let title = node
                .attribute("title")
                .or_else(|| node.attribute("text"))
                .unwrap_or(xml_url)
                .to_owned();
            let slug = sanitize_filename(&title).to_lowercase();
            feeds.push(FeedSubscription {
                id: format!("feed_{}", &blake3::hash(xml_url.as_bytes()).to_hex()[..12]),
                title,
                url: xml_url.to_owned(),
                slug,
                interval_minutes: 60,
                primed: false,
                auto_embed: false,
            });
        }
    }
    Ok(feeds)
}

fn child_text(node: roxmltree::Node<'_, '_>, tag: &str) -> Option<String> {
    node.children()
        .find(|c| c.tag_name().name() == tag)
        .and_then(|c| c.text())
        .map(|t| t.trim().to_owned())
}

fn select_text(doc: &Html, css: &str) -> Option<String> {
    let sel = Selector::parse(css).ok()?;
    let txt: String = doc.select(&sel).next()?.text().collect();
    let trimmed = txt.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

fn select_meta(doc: &Html, property: &str) -> Option<String> {
    let sel = Selector::parse(&format!("meta[property='{property}']")).ok()?;
    doc.select(&sel)
        .next()?
        .value()
        .attr("content")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn guess_img_ext(content_type: Option<&str>, url: &str) -> &'static str {
    if let Some(ct) = content_type {
        if ct.contains("png") {
            return "png";
        }
        if ct.contains("webp") {
            return "webp";
        }
        if ct.contains("gif") {
            return "gif";
        }
        if ct.contains("jpeg") || ct.contains("jpg") {
            return "jpg";
        }
    }
    if url.contains(".png") {
        "png"
    } else if url.contains(".webp") {
        "webp"
    } else if url.contains(".gif") {
        "gif"
    } else {
        "jpg"
    }
}
