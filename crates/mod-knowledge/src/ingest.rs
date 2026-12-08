//! RFC-02 Section 4: `SourceExtractor` layered ingestion pipeline:
//! - SSRF-guarded HTTP fetcher (blocks private/loopback/link-local IPs across redirect hops, 8 MiB / 30s limits)
//! - `WeChatExtractor` (`mp.weixin.qq.com`: URL canonicalization, `#js_content`, dual-attr `data-src` + SVG placeholder normalization, `wx_fmt` image localization)
//! - `GitHubApiExtractor` (Repo + README relative image localization, Issue/PR + comments thread, Blob files, Releases, Gists, Vault PAT auth)
//! - `GenericReadabilityExtractor` (ordered selectors + lazy-image normalization + `html2md` + image localization)
//! - `RssIngestor` (`roxmltree` RSS 2.0/1.0/Atom + OPML + `primed` flood guard + backfill + full `.md` dump)
//! - Browser / WeChat Clipboard Rich HTML -> Markdown + image localization (with Windows `CF_HTML` support)

use crate::index::{KnowledgeIndex, sanitize_filename};
use crate::model::{FeedSubscription, Frontmatter, KnowledgeKind};
use anyhow::{Context, Result, bail};
use atelier_ai::NetworkClientConfig;
use chrono::Utc;
use regex::Regex;
use reqwest::Client;
use scraper::{Html, Selector};
use sha2::{Digest, Sha256};
use std::net::IpAddr;
use std::path::Path;
use std::sync::LazyLock;
use std::time::Duration;
use url::Url;

const MAX_FETCH_BYTES: usize = 8 * 1024 * 1024;
const BROWSER_UA: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
const GITHUB_API_UA: &str = "Atelier-Knowledge/0.1";

static IMG_TAG_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?is)<img\b[^>]*>").unwrap());
static HTML_ATTR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)\b([a-zA-Z_:][a-zA-Z0-9_.:-]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))"#)
        .unwrap()
});
static MD_IMAGE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"!\[([^\]]*)\]\(([^)\s]+)(?:\s+"[^"]*")?\)"#).unwrap());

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
    github_api_base: String,
}

impl IngestEngine {
    pub fn new(net: &NetworkClientConfig) -> Result<Self> {
        let builder = atelier_ai::configure_reqwest_client(
            Client::builder()
                .connect_timeout(Duration::from_secs(15))
                .timeout(Duration::from_secs(30))
                .redirect(reqwest::redirect::Policy::custom(|attempt| {
                    if attempt.previous().len() >= 5 {
                        attempt.error("网页重定向次数过多")
                    } else if let Err(e) = validate_outbound_url(attempt.url().as_str(), false) {
                        attempt.error(format!("重定向地址不可访问：{e}"))
                    } else {
                        attempt.follow()
                    }
                }))
                .user_agent(BROWSER_UA),
            net,
        )?;
        Ok(Self {
            http: builder.build()?,
            github_api_base: "https://api.github.com".to_string(),
        })
    }

    /// Overrides the GitHub REST API base URL (used for local mock testing).
    pub fn with_github_api_base(mut self, base: impl Into<String>) -> Self {
        self.github_api_base = base.into().trim_end_matches('/').to_owned();
        self
    }

    /// Routes URL through `GitHubApiExtractor` -> `WeChatExtractor` -> `GenericReadabilityExtractor`.
    pub async fn extract_url(
        &self,
        raw_url: &str,
        github_pat: Option<&str>,
    ) -> Result<ExtractedArticle> {
        let url = validate_outbound_url(raw_url, false)?;
        let canon = canonicalize_url(url.as_str());
        let host = url.host_str().unwrap_or("").to_ascii_lowercase();

        if matches!(host.as_str(), "github.com" | "www.github.com" | "gist.github.com")
            && let Some(gh) = self.try_extract_github(&url, github_pat).await?
        {
            return Ok(gh);
        }

        let resp = self
            .http
            .get(&canon)
            .header(
                reqwest::header::ACCEPT,
                "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            )
            .header(reqwest::header::ACCEPT_LANGUAGE, "zh-CN,zh;q=0.9,en;q=0.8")
            .send()
            .await?
            .error_for_status()?;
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

    fn github_get(&self, path: &str, accept: &str, github_pat: Option<&str>) -> reqwest::RequestBuilder {
        let mut req = self
            .http
            .get(format!("{}{path}", self.github_api_base))
            .header(reqwest::header::USER_AGENT, GITHUB_API_UA)
            .header("Accept", accept)
            .header("X-GitHub-Api-Version", "2022-11-28");
        if let Some(pat) = github_pat.map(str::trim).filter(|s| !s.is_empty()) {
            req = req.bearer_auth(pat);
        }
        req
    }

    async fn check_github_status(
        resp: reqwest::Response,
        has_pat: bool,
    ) -> Result<reqwest::Response> {
        let status = resp.status();
        if status.is_success() {
            return Ok(resp);
        }
        if status == reqwest::StatusCode::FORBIDDEN || status == reqwest::StatusCode::TOO_MANY_REQUESTS {
            let remaining = resp
                .headers()
                .get("x-ratelimit-remaining")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if !has_pat || remaining == "0" {
                bail!("GitHub API 触发匿名限流（60 次/小时），请在剪藏抽屉配置保险库 GitHub Token 提升至 5,000 次/小时");
            }
            bail!("GitHub API 拒绝访问（HTTP {status}），请检查 Token 权限");
        }
        if status == reqwest::StatusCode::NOT_FOUND && !has_pat {
            bail!("未找到该 GitHub 资源（若是私有仓库，请在剪藏抽屉配置 GitHub Token）");
        }
        Err(resp.error_for_status().unwrap_err().into())
    }

    async fn try_extract_github(
        &self,
        url: &Url,
        github_pat: Option<&str>,
    ) -> Result<Option<ExtractedArticle>> {
        let has_pat = github_pat.is_some_and(|s| !s.trim().is_empty());
        let host = url.host_str().unwrap_or("").to_ascii_lowercase();
        let segs: Vec<&str> = url
            .path_segments()
            .map(|s| s.filter(|x| !x.is_empty()).collect())
            .unwrap_or_default();

        // 0. GitHub Gist (`gist.github.com/<user>/<gist_id>` or `gist.github.com/<gist_id>`)
        if host == "gist.github.com" {
            let gist_id = match segs.as_slice() {
                [id] => *id,
                [_, id, ..] => *id,
                _ => return Ok(None),
            };
            let resp = self
                .github_get(&format!("/gists/{gist_id}"), "application/vnd.github+json", github_pat)
                .send()
                .await?;
            let gist: serde_json::Value = Self::check_github_status(resp, has_pat)
                .await?
                .json()
                .await?;
            let owner = gist["owner"]["login"].as_str().unwrap_or("gist").to_owned();
            let desc = gist["description"].as_str().unwrap_or("").trim().to_owned();
            let mut sections = Vec::new();
            let mut first_file = String::new();
            if !desc.is_empty() {
                sections.push(format!("> **GitHub Gist** · `{owner}`\n> {desc}"));
            }
            if let Some(files) = gist["files"].as_object() {
                for (fname, fobj) in files {
                    if first_file.is_empty() {
                        first_file = fname.clone();
                    }
                    let content = fobj["content"].as_str().unwrap_or("");
                    if fname.ends_with(".md") || fname.ends_with(".markdown") {
                        sections.push(format!("## {fname}\n\n{content}"));
                    } else {
                        let lang = detect_code_fence_lang(fname);
                        sections.push(format!("## {fname}\n\n```{lang}\n{content}\n```"));
                    }
                }
            }
            let title = if !desc.is_empty() {
                desc
            } else if !first_file.is_empty() {
                format!("Gist: {first_file}")
            } else {
                format!("Gist {gist_id}")
            };
            return Ok(Some(ExtractedArticle {
                title,
                category: "github".into(),
                author: owner,
                source_name: "GitHub Gist".into(),
                source_url: url.to_string(),
                markdown_body: sections.join("\n\n"),
                image_urls: vec![],
                tags: vec!["github".into(), "gist".into()],
            }));
        }

        if segs.len() < 2 {
            return Ok(None);
        }
        let owner = segs[0];
        let repo = segs[1].strip_suffix(".git").unwrap_or(segs[1]);

        // 1. Repository root (`github.com/owner/repo` or `/tree/<branch>`)
        if segs.len() == 2 || (segs.len() == 4 && segs[2] == "tree") {
            let branch_override = (segs.len() == 4 && segs[2] == "tree").then(|| segs[3]);
            let meta_resp = self
                .github_get(&format!("/repos/{owner}/{repo}"), "application/vnd.github+json", github_pat)
                .send()
                .await?;
            let meta: serde_json::Value = Self::check_github_status(meta_resp, has_pat)
                .await?
                .json()
                .await?;
            let default_branch = branch_override
                .or_else(|| meta["default_branch"].as_str())
                .unwrap_or("main");
            let readme_path = match branch_override {
                Some(b) => format!("/repos/{owner}/{repo}/readme?ref={b}"),
                None => format!("/repos/{owner}/{repo}/readme"),
            };
            let readme_raw = match self
                .github_get(&readme_path, "application/vnd.github.raw+json", github_pat)
                .send()
                .await
            {
                Ok(r) if r.status().is_success() => r.text().await.unwrap_or_default(),
                _ => String::new(),
            };

            let (readme_md, image_urls) =
                resolve_github_markdown_images(&readme_raw, owner, repo, default_branch, "");

            let stars = meta["stargazers_count"].as_u64().unwrap_or(0);
            let forks = meta["forks_count"].as_u64().unwrap_or(0);
            let lang = meta["language"].as_str().unwrap_or("Unknown");
            let license = meta["license"]["spdx_id"]
                .as_str()
                .filter(|s| *s != "NOASSERTION")
                .unwrap_or("");
            let desc = meta["description"].as_str().unwrap_or("").trim();

            let mut tags = vec!["github".to_owned()];
            if !lang.is_empty() && lang != "Unknown" {
                tags.push(lang.to_lowercase());
            }
            if let Some(topics) = meta["topics"].as_array() {
                for t in topics.iter().filter_map(|v| v.as_str()).take(6) {
                    if !tags.iter().any(|x| x.eq_ignore_ascii_case(t)) {
                        tags.push(t.to_owned());
                    }
                }
            }

            let mut meta_bits = vec![
                format!("`{owner}/{repo}`"),
                format!("Stars {stars}"),
                format!("Forks {forks}"),
                format!("Language `{lang}`"),
            ];
            if !license.is_empty() {
                meta_bits.push(format!("License `{license}`"));
            }
            let summary_quote = if desc.is_empty() {
                format!("> {}", meta_bits.join(" · "))
            } else {
                format!("> {}\n> {desc}", meta_bits.join(" · "))
            };
            let body = if readme_md.trim().is_empty() {
                summary_quote
            } else {
                format!("{summary_quote}\n\n---\n\n{readme_md}")
            };

            return Ok(Some(ExtractedArticle {
                title: format!("{owner}/{repo}"),
                category: "github".into(),
                author: owner.to_owned(),
                source_name: "GitHub".into(),
                source_url: url.to_string(),
                markdown_body: body,
                image_urls,
                tags,
            }));
        }

        // 2. Issue or PR thread (including up to 30 discussion comments)
        if segs.len() >= 4 && (segs[2] == "issues" || segs[2] == "pull") {
            let num = segs[3];
            let issue_resp = self
                .github_get(
                    &format!("/repos/{owner}/{repo}/issues/{num}"),
                    "application/vnd.github+json",
                    github_pat,
                )
                .send()
                .await?;
            let issue: serde_json::Value = Self::check_github_status(issue_resp, has_pat)
                .await?
                .json()
                .await?;
            let title = issue["title"].as_str().unwrap_or("GitHub Issue").to_owned();
            let author = issue["user"]["login"].as_str().unwrap_or("").to_owned();
            let state = issue["state"].as_str().unwrap_or("open");
            let created = issue["created_at"]
                .as_str()
                .and_then(|s| s.get(..10))
                .unwrap_or("");
            let body_md = issue["body"].as_str().unwrap_or("").trim().to_owned();

            let mut tags = vec!["github".into(), segs[2].to_owned()];
            if let Some(labels) = issue["labels"].as_array() {
                for l in labels
                    .iter()
                    .filter_map(|v| v["name"].as_str())
                    .take(5)
                {
                    if !tags.iter().any(|x| x.eq_ignore_ascii_case(l)) {
                        tags.push(l.to_owned());
                    }
                }
            }

            let mut full_md = format!(
                "> `{owner}/{repo}#{num}` · 状态 `{state}` · 作者 `@{author}`{}\n\n{body_md}",
                if created.is_empty() {
                    String::new()
                } else {
                    format!(" · {created}")
                }
            );

            // Best-effort fetch discussion comments
            if let Ok(c_resp) = self
                .github_get(
                    &format!("/repos/{owner}/{repo}/issues/{num}/comments?per_page=30"),
                    "application/vnd.github+json",
                    github_pat,
                )
                .send()
                .await
                && c_resp.status().is_success()
                && let Ok(comments) = c_resp.json::<Vec<serde_json::Value>>().await
                && !comments.is_empty()
            {
                full_md.push_str("\n\n## 评论线程\n");
                for c in comments {
                    let c_user = c["user"]["login"].as_str().unwrap_or("unknown");
                    let c_date = c["created_at"]
                        .as_str()
                        .and_then(|s| s.get(..10))
                        .unwrap_or("");
                    let c_body = c["body"].as_str().unwrap_or("").trim();
                    if !c_body.is_empty() {
                        full_md.push_str(&format!("\n### @{c_user} ({c_date})\n\n{c_body}\n"));
                    }
                }
            }

            let (clean_md, image_urls) =
                resolve_github_markdown_images(&full_md, owner, repo, "main", "");

            return Ok(Some(ExtractedArticle {
                title: format!("[{owner}/{repo}#{num}] {title}"),
                category: "github".into(),
                author,
                source_name: "GitHub".into(),
                source_url: url.to_string(),
                markdown_body: clean_md,
                image_urls,
                tags,
            }));
        }

        // 3. Single File (`github.com/owner/repo/blob/<branch>/<path...>`)
        if segs.len() >= 5 && segs[2] == "blob" {
            let branch = segs[3];
            let file_path = segs[4..].join("/");
            let resp = self
                .github_get(
                    &format!("/repos/{owner}/{repo}/contents/{file_path}?ref={branch}"),
                    "application/vnd.github.raw+json",
                    github_pat,
                )
                .send()
                .await?;
            let raw_text = Self::check_github_status(resp, has_pat)
                .await?
                .text()
                .await?;
            let lower_path = file_path.to_ascii_lowercase();
            let (body_md, image_urls) = if lower_path.ends_with(".md") || lower_path.ends_with(".markdown") {
                let parent_dir = file_path.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
                let (resolved, imgs) =
                    resolve_github_markdown_images(&raw_text, owner, repo, branch, parent_dir);
                (
                    format!("> `{owner}/{repo}` · `{file_path}` (`{branch}`)\n\n---\n\n{resolved}"),
                    imgs,
                )
            } else {
                let lang = detect_code_fence_lang(&file_path);
                (
                    format!(
                        "> `{owner}/{repo}` · `{file_path}` (`{branch}`)\n\n```{lang}\n{raw_text}\n```"
                    ),
                    vec![],
                )
            };
            let file_name = segs.last().copied().unwrap_or(&file_path);
            return Ok(Some(ExtractedArticle {
                title: format!("{owner}/{repo}: {file_name}"),
                category: "github".into(),
                author: owner.to_owned(),
                source_name: "GitHub".into(),
                source_url: url.to_string(),
                markdown_body: body_md,
                image_urls,
                tags: vec!["github".into(), "file".into()],
            }));
        }

        // 4. Release (`github.com/owner/repo/releases/tag/<tag>` or `/releases/latest` or `/releases`)
        if segs.len() >= 3 && segs[2] == "releases" {
            let api_path = if segs.len() >= 5 && segs[3] == "tag" {
                format!("/repos/{owner}/{repo}/releases/tags/{}", segs[4])
            } else {
                format!("/repos/{owner}/{repo}/releases/latest")
            };
            let resp = self
                .github_get(&api_path, "application/vnd.github+json", github_pat)
                .send()
                .await?;
            let rel: serde_json::Value = Self::check_github_status(resp, has_pat)
                .await?
                .json()
                .await?;
            let tag_name = rel["tag_name"].as_str().unwrap_or("release");
            let rel_name = rel["name"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(tag_name);
            let published = rel["published_at"]
                .as_str()
                .and_then(|s| s.get(..10))
                .unwrap_or("");
            let notes = rel["body"].as_str().unwrap_or("").trim();
            let mut md = format!(
                "> **Release** `{owner}/{repo}` · `{tag_name}`{}\n\n{notes}",
                if published.is_empty() {
                    String::new()
                } else {
                    format!(" · {published}")
                }
            );
            if let Some(assets) = rel["assets"].as_array()
                && !assets.is_empty()
            {
                md.push_str("\n\n## 发布产物\n");
                for a in assets.iter().take(20) {
                    let name = a["name"].as_str().unwrap_or("");
                    let size_kb = a["size"].as_u64().unwrap_or(0) / 1024;
                    if !name.is_empty() {
                        md.push_str(&format!("\n- `{name}` ({size_kb} KB)"));
                    }
                }
            }
            let (clean_md, image_urls) =
                resolve_github_markdown_images(&md, owner, repo, tag_name, "");
            return Ok(Some(ExtractedArticle {
                title: format!("{owner}/{repo} {rel_name}"),
                category: "github".into(),
                author: owner.to_owned(),
                source_name: "GitHub Release".into(),
                source_url: url.to_string(),
                markdown_body: clean_md,
                image_urls,
                tags: vec!["github".into(), "release".into()],
            }));
        }

        Ok(None)
    }

    /// Downloads up to 30 unique raster images into `<space>/assets/YYYY-MM/<sha256_16>.<ext>`
    /// and rewrites references in Markdown body (handling `&` and `&amp;` variants cleanly).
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
            if is_non_raster_badge_or_svg(img_url) || validate_outbound_url(img_url, false).is_err() {
                continue;
            }
            let Ok(resp) = self
                .http
                .get(img_url)
                .header(
                    reqwest::header::ACCEPT,
                    "image/avif,image/webp,image/apng,image/*,*/*;q=0.8",
                )
                .send()
                .await
            else {
                continue;
            };
            if !resp.status().is_success() {
                continue;
            }
            let content_type = resp
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            if let Some(ct) = content_type.as_deref() {
                let ct_l = ct.to_ascii_lowercase();
                if ct_l.contains("svg") || ct_l.contains("text/html") || ct_l.contains("xml") {
                    continue;
                }
            }
            let ext = guess_img_ext(content_type.as_deref(), img_url);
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
            let rel_md = format!("assets/{month_dir}/{filename}");
            out = out.replace(img_url, &rel_md);
            let amp_encoded = img_url.replace('&', "&amp;");
            if amp_encoded != *img_url {
                out = out.replace(&amp_encoded, &rel_md);
            }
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
        self.clip_url_to_index_in_project(index, raw_url, "", github_pat, localize_images)
            .await
    }

    pub async fn clip_url_to_index_in_project(
        &self,
        index: &mut KnowledgeIndex,
        raw_url: &str,
        project: &str,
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

        let mut fm = Frontmatter::new_note(&extracted.title, project);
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

    /// Converts a pasted/clipboard HTML fragment (e.g. copied directly from WeChat/Browser/Feishu)
    /// into Markdown, normalizes lazy `data-src` images, optionally downloads images locally into
    /// `assets/`, and persists under `clips/YYYY-MM/`.
    pub async fn clip_html_to_index(
        &self,
        index: &mut KnowledgeIndex,
        title_override: Option<&str>,
        raw_html: &str,
        project: &str,
        localize_images: bool,
    ) -> Result<(String, String)> {
        let fragment = extract_clipboard_html_fragment(raw_html);
        let (normalized_html, image_urls) = normalize_lazy_images_in_html(&fragment);
        let md_raw = html2md::parse_html(&normalized_html);
        let body = if localize_images && !image_urls.is_empty() {
            self.localize_images_into_space(&index.space().root_dir, &md_raw, &image_urls)
                .await
        } else {
            md_raw
        };

        let inferred_title = {
            let doc = Html::parse_fragment(&fragment);
            select_text(&doc, "#activity-name")
                .or_else(|| select_text(&doc, "h1"))
                .or_else(|| select_text(&doc, "title"))
        };
        let title = title_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or(inferred_title)
            .unwrap_or_else(|| format!("剪贴板剪藏 {}", Utc::now().format("%m-%d %H:%M")));

        let mut fm = Frontmatter::new_note(&title, project);
        fm.kind = KnowledgeKind::Clip;
        fm.category = "clipboard".into();
        fm.tags = vec!["clip".into(), "clipboard".into()];
        fm.ai_exclude = index.space().default_ai_exclude;

        let month = Utc::now().format("%Y-%m");
        let slug = sanitize_filename(&title);
        let rel_path = format!("clips/{month}/{slug}-{}.md", &fm.id[3..9]);
        let doc_id = index.write_document(&rel_path, &fm, &body)?;
        Ok((doc_id, title))
    }

    /// Re-fetches `source_url` for an existing clipped/feed document while preserving
    /// user metadata (`project`, `tags`, `favorite`, `later`, `archived`, `ai_exclude`, highlights)
    /// and recording a version snapshot before overwriting.
    pub async fn resync_document_from_source(
        &self,
        index: &mut KnowledgeIndex,
        doc_id: &str,
        github_pat: Option<&str>,
        localize_images: bool,
    ) -> Result<String> {
        let rel_path = index
            .get_document_rel_path(doc_id)?
            .with_context(|| format!("document not found: {doc_id}"))?;
        let full_path = index.space().root_dir.join(&rel_path);
        let raw = std::fs::read_to_string(&full_path)
            .with_context(|| format!("read existing document {}", full_path.display()))?;
        let parsed = crate::markdown::parse_markdown_document(
            &raw,
            doc_id,
            &rel_path,
            index.space().default_ai_exclude,
        );
        let source_url = parsed.frontmatter.source_url.trim().to_owned();
        if source_url.is_empty() {
            bail!("当前文档没有来源链接，无法重新抓取");
        }

        let extracted = self.extract_url(&source_url, github_pat).await?;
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

        let mut fm = parsed.frontmatter;
        if !extracted.title.trim().is_empty() {
            fm.title = extracted.title;
        }
        if !extracted.author.is_empty() {
            fm.author = extracted.author;
        }
        if !extracted.source_name.is_empty() {
            fm.source_name = extracted.source_name;
        }
        for tag in extracted.tags {
            if !fm.tags.iter().any(|t| t.eq_ignore_ascii_case(&tag)) {
                fm.tags.push(tag);
            }
        }
        fm.revision += 1;
        fm.updated_at = Utc::now();
        index.write_document(&rel_path, &fm, &body)?;
        Ok(fm.title)
    }
}

/// Rewrites HTML `<img>` tags so lazy-loaded attributes (`data-src`, `data-original`, `data-actualsrc`)
/// take precedence over placeholder `src="data:image/svg+xml,..."` attributes, unescapes `&amp;`,
/// strips pure spacer `data:` images, and collects clean `http(s)://` raster image URLs.
pub fn normalize_lazy_images_in_html(html: &str) -> (String, Vec<String>) {
    let mut image_urls = Vec::new();
    let rewritten = IMG_TAG_RE.replace_all(html, |caps: &regex::Captures<'_>| {
        let tag = &caps[0];
        let mut data_src: Option<String> = None;
        let mut data_original: Option<String> = None;
        let mut data_actualsrc: Option<String> = None;
        let mut src: Option<String> = None;
        let mut alt = String::new();

        for attr in HTML_ATTR_RE.captures_iter(tag) {
            let name = attr[1].to_ascii_lowercase();
            let raw_val = attr
                .get(2)
                .or_else(|| attr.get(3))
                .or_else(|| attr.get(4))
                .map(|m| m.as_str())
                .unwrap_or("");
            let val = unescape_html_url_entities(raw_val).trim().to_owned();
            match name.as_str() {
                "data-src" if !val.is_empty() => data_src = Some(val),
                "data-original" if !val.is_empty() => data_original = Some(val),
                "data-actualsrc" if !val.is_empty() => data_actualsrc = Some(val),
                "src" if !val.is_empty() => src = Some(val),
                "alt" => alt = val,
                _ => {}
            }
        }

        let picked = data_src
            .or(data_original)
            .or(data_actualsrc)
            .or(src)
            .map(|u| {
                if u.starts_with("//") {
                    format!("https:{u}")
                } else {
                    u
                }
            });

        let Some(url) = picked else {
            return String::new();
        };
        let lower = url.to_ascii_lowercase();
        if lower.starts_with("data:") {
            return String::new();
        }
        if (lower.starts_with("http://") || lower.starts_with("https://"))
            && !is_non_raster_badge_or_svg(&url)
            && !image_urls.contains(&url)
        {
            image_urls.push(url.clone());
        }
        let safe_alt = alt.replace('"', "&quot;");
        format!("<img src=\"{url}\" alt=\"{safe_alt}\" />")
    });

    (rewritten.into_owned(), image_urls)
}

/// Resolves relative Markdown and HTML `<img src="...">` image paths inside GitHub README/docs
/// to canonical `https://raw.githubusercontent.com/{owner}/{repo}/{branch}/...` URLs and returns
/// the rewritten Markdown plus all collectible raster `http(s)://` image URLs.
pub fn resolve_github_markdown_images(
    markdown: &str,
    owner: &str,
    repo: &str,
    branch: &str,
    base_dir: &str,
) -> (String, Vec<String>) {
    let mut image_urls = Vec::new();
    let resolve_one = |raw_src: &str| -> Option<String> {
        let cleaned = unescape_html_url_entities(raw_src).trim().to_owned();
        if cleaned.is_empty() || cleaned.starts_with("data:") || cleaned.starts_with('#') {
            return None;
        }
        if cleaned.starts_with("http://") || cleaned.starts_with("https://") {
            // Convert `https://github.com/owner/repo/blob/branch/path` -> raw URL
            if let Ok(u) = Url::parse(&cleaned)
                && u.host_str().is_some_and(|h| h.eq_ignore_ascii_case("github.com"))
            {
                let segs: Vec<&str> = u
                    .path_segments()
                    .map(|s| s.filter(|x| !x.is_empty()).collect())
                    .unwrap_or_default();
                if segs.len() >= 5 && segs[2] == "blob" {
                    return Some(format!(
                        "https://raw.githubusercontent.com/{}/{}/{}/{}",
                        segs[0],
                        segs[1],
                        segs[3],
                        segs[4..].join("/")
                    ));
                }
            }
            return Some(cleaned);
        }
        if cleaned.starts_with("//") {
            return Some(format!("https:{cleaned}"));
        }
        let joined = normalize_repo_rel_path(base_dir, &cleaned);
        Some(format!(
            "https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{joined}"
        ))
    };

    // 1. Rewrite Markdown images `![alt](src)`
    let step1 = MD_IMAGE_RE
        .replace_all(markdown, |caps: &regex::Captures<'_>| {
            let alt = &caps[1];
            let src = &caps[2];
            if let Some(resolved) = resolve_one(src) {
                if !is_non_raster_badge_or_svg(&resolved) && !image_urls.contains(&resolved) {
                    image_urls.push(resolved.clone());
                }
                format!("![{alt}]({resolved})")
            } else {
                caps[0].to_owned()
            }
        })
        .into_owned();

    // 2. Rewrite raw HTML `<img src="...">` blocks commonly found in GitHub READMEs
    let step2 = IMG_TAG_RE
        .replace_all(&step1, |caps: &regex::Captures<'_>| {
            let tag = &caps[0];
            let mut src: Option<String> = None;
            let mut alt = String::new();
            for attr in HTML_ATTR_RE.captures_iter(tag) {
                let name = attr[1].to_ascii_lowercase();
                let val = attr
                    .get(2)
                    .or_else(|| attr.get(3))
                    .or_else(|| attr.get(4))
                    .map(|m| m.as_str())
                    .unwrap_or("");
                match name.as_str() {
                    "src" if !val.is_empty() => src = Some(val.to_owned()),
                    "alt" => alt = val.to_owned(),
                    _ => {}
                }
            }
            if let Some(raw_src) = src
                && let Some(resolved) = resolve_one(&raw_src)
            {
                if !is_non_raster_badge_or_svg(&resolved) && !image_urls.contains(&resolved) {
                    image_urls.push(resolved.clone());
                }
                format!("![{alt}]({resolved})")
            } else {
                tag.to_owned()
            }
        })
        .into_owned();

    (step2, image_urls)
}

fn normalize_repo_rel_path(base_dir: &str, rel: &str) -> String {
    let mut stack: Vec<&str> = Vec::new();
    let trimmed = rel.trim();
    let combined_iter: Vec<&str> = if let Some(abs_in_repo) = trimmed.strip_prefix('/') {
        abs_in_repo.split('/').collect()
    } else {
        let mut parts: Vec<&str> = base_dir
            .split('/')
            .filter(|s| !s.is_empty())
            .collect();
        parts.extend(trimmed.split('/'));
        parts
    };
    for seg in combined_iter {
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            other => stack.push(other),
        }
    }
    stack.join("/")
}

/// Strips Windows `CF_HTML` header (`Version:0.9 ... <!--StartFragment--> ... <!--EndFragment-->`)
/// when reading rich HTML from clipboard.
pub fn extract_clipboard_html_fragment(raw: &str) -> String {
    if let Some(start_idx) = raw.find("<!--StartFragment-->") {
        let after = &raw[start_idx + "<!--StartFragment-->".len()..];
        if let Some(end_idx) = after.find("<!--EndFragment-->") {
            return after[..end_idx].trim().to_owned();
        }
        return after.trim().to_owned();
    }
    raw.trim().to_owned()
}

/// Extracts WeChat Official Account article (`#js_content` + `data-src` lazy images + anti-bot check).
pub fn extract_wechat_html(html: &str, canonical_url: &str) -> Result<ExtractedArticle> {
    let has_content = html.contains("js_content");
    if !has_content
        && (html.contains("环境异常")
            || html.contains("完成验证后即可继续访问")
            || html.contains("当前环境异常"))
    {
        bail!(
            "scrape_blocked: 微信触发访问验证，请在微信或浏览器中复制文章正文后，点击下方「读取剪贴板」富文本导入"
        );
    }
    let doc = Html::parse_document(html);
    let title = select_text(&doc, "#activity-name")
        .or_else(|| select_meta(&doc, "og:title"))
        .or_else(|| select_text(&doc, "title"))
        .unwrap_or_else(|| "微信公众号文章".into());
    let author = select_text(&doc, "#js_name").unwrap_or_default();

    let content_sel = Selector::parse("#js_content").unwrap();
    let raw_inner = doc
        .select(&content_sel)
        .next()
        .map(|el| el.inner_html())
        .unwrap_or_else(|| html.to_owned());

    let (normalized_html, image_urls) = normalize_lazy_images_in_html(&raw_inner);
    let md = html2md::parse_html(&normalized_html);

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
    for s in selectors {
        if let Ok(sel) = Selector::parse(s)
            && let Some(el) = doc.select(&sel).next()
        {
            selected_html = el.inner_html();
            break;
        }
    }

    let (normalized_html, image_urls) = normalize_lazy_images_in_html(&selected_html);
    let md = html2md::parse_html(&normalized_html);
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

/// Paste-HTML-to-Markdown fallback for SPA / authenticated pages (Notion / Feishu / Yuque / WeChat).
pub fn html_fragment_to_markdown(html: &str) -> String {
    let frag = extract_clipboard_html_fragment(html);
    let (normalized, _) = normalize_lazy_images_in_html(&frag);
    html2md::parse_html(&normalized)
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
        let md_body = html_fragment_to_markdown(&item.content_html);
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

/// Explicitly backfills up to `max_items` recent unseen articles from a feed (even if `!feed.primed`),
/// while priming all remaining older entries as baseline to prevent historical floods.
pub fn ingest_feed_xml_backfill(
    index: &mut KnowledgeIndex,
    feed: &mut FeedSubscription,
    xml: &str,
    max_items: usize,
) -> Result<usize> {
    let items = parse_feed_xml(xml)?;
    let mut written = 0usize;
    let month = Utc::now().format("%Y-%m");
    for (idx, item) in items.into_iter().enumerate() {
        if idx < max_items {
            let md_body = html_fragment_to_markdown(&item.content_html);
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
        } else {
            let _ = index.record_feed_entry(&feed.id, &item.entry_key, &item.link, None)?;
        }
    }
    feed.primed = true;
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

fn unescape_html_url_entities(raw: &str) -> String {
    raw.replace("&amp;", "&")
        .replace("&#38;", "&")
        .replace("&#x26;", "&")
        .replace("&#X26;", "&")
}

fn is_non_raster_badge_or_svg(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    if lower.contains("img.shields.io")
        || lower.contains("badgen.net")
        || lower.contains("shields.io/badge")
        || lower.contains("codecov.io")
    {
        return true;
    }
    let path_only = lower.split(['?', '#']).next().unwrap_or(&lower);
    path_only.ends_with(".svg") || path_only.ends_with(".svgz")
}

fn detect_code_fence_lang(path: &str) -> &'static str {
    let ext = Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "rs" => "rust",
        "ts" | "tsx" => "typescript",
        "js" | "jsx" | "mjs" => "javascript",
        "py" => "python",
        "go" => "go",
        "java" => "java",
        "kt" => "kotlin",
        "c" | "h" => "c",
        "cc" | "cpp" | "hpp" => "cpp",
        "sql" => "sql",
        "sh" | "bash" | "zsh" => "bash",
        "toml" => "toml",
        "yml" | "yaml" => "yaml",
        "json" => "json",
        "xml" | "html" => "html",
        "css" => "css",
        "dockerfile" => "dockerfile",
        _ => "",
    }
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
        let ct_l = ct.to_ascii_lowercase();
        if ct_l.contains("png") {
            return "png";
        }
        if ct_l.contains("webp") {
            return "webp";
        }
        if ct_l.contains("gif") {
            return "gif";
        }
        if ct_l.contains("jpeg") || ct_l.contains("jpg") {
            return "jpg";
        }
    }
    let lower = url.to_ascii_lowercase();
    if lower.contains("wx_fmt=png") || lower.contains(".png") {
        "png"
    } else if lower.contains("wx_fmt=webp") || lower.contains(".webp") {
        "webp"
    } else if lower.contains("wx_fmt=gif") || lower.contains(".gif") {
        "gif"
    } else {
        "jpg"
    }
}
