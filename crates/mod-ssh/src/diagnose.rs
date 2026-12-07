//! SSH Terminal AI Error Diagnosis Assistant.
//!
//! Security & privacy guarantees:
//! - Hard `ai_exclude` guard: if `TerminalDiagnoseRequest::ai_exclude == true`, immediately
//!   returns `Err` before constructing or sending any remote AI request.
//! - Automatic terminal redaction (`sanitize_terminal_excerpt`): strips ANSI escape sequences
//!   and masks passwords, tokens, Bearer/Basic headers, PEM private keys, cloud AKSK, JWTs,
//!   and URL userinfo before any text leaves the host.
//! - Generates standard `atelier:ssh` Runbook Markdown (`format_diagnose_as_runbook`);
//!   suggested commands are checked with `SafetyGuard` to set `confirm=true` on risky ops.

use crate::bastion::strip_ansi;
use crate::safety::{SafetyCheckResult, SafetyGuard};
use anyhow::{Result, bail};
use atelier_ai::{
    AiProviderProfile, ChatMessage, ChatRequest, ChatRole, RemoteAiClient,
};
use atelier_vault::SecretValue;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

const MAX_SANITIZED_EXCERPT_CHARS: usize = 16_000;

/// Request payload for diagnosing an SSH terminal error via `RemoteAiClient`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalDiagnoseRequest {
    pub host_label: String,
    pub env: String,
    pub terminal_excerpt: String,
    #[serde(default)]
    pub related_runbook_titles: Vec<String>,
    #[serde(default)]
    pub ai_exclude: bool,
}

/// Structured diagnosis returned by `diagnose_terminal_error`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalDiagnoseResult {
    pub summary: String,
    pub root_cause: String,
    pub suggested_commands: Vec<String>,
    pub matched_runbooks: Vec<String>,
    pub markdown_runbook: String,
}

/// Strips ANSI escape sequences and redacts common credentials & secrets from terminal output
/// before sending it to a remote AI provider.
pub fn sanitize_terminal_excerpt(raw: &str) -> String {
    static PEM_FULL_RE: OnceLock<Regex> = OnceLock::new();
    static PEM_TRUNC_RE: OnceLock<Regex> = OnceLock::new();
    static BEARER_RE: OnceLock<Regex> = OnceLock::new();
    static URL_CRED_RE: OnceLock<Regex> = OnceLock::new();
    static CLOUD_AK_RE: OnceLock<Regex> = OnceLock::new();
    static KNOWN_TOKEN_RE: OnceLock<Regex> = OnceLock::new();
    static JWT_RE: OnceLock<Regex> = OnceLock::new();
    static KV_SECRET_RE: OnceLock<Regex> = OnceLock::new();
    static CLI_FLAG_RE: OnceLock<Regex> = OnceLock::new();
    static MYSQL_P_RE: OnceLock<Regex> = OnceLock::new();

    let pem_full = PEM_FULL_RE.get_or_init(|| {
        Regex::new(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----")
            .expect("valid pem regex")
    });
    let pem_trunc = PEM_TRUNC_RE.get_or_init(|| {
        Regex::new(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*")
            .expect("valid truncated pem regex")
    });
    let bearer = BEARER_RE.get_or_init(|| {
        Regex::new(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{6,}")
            .expect("valid bearer regex")
    });
    let url_cred = URL_CRED_RE.get_or_init(|| {
        Regex::new(r"(?i)([a-z][a-z0-9+.-]*://)([^/\s:@]*):([^/\s@]+)@")
            .expect("valid url userinfo regex")
    });
    let cloud_ak = CLOUD_AK_RE.get_or_init(|| {
        Regex::new(r"\b(?:(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}|LTAI[A-Za-z0-9]{12,24}|AKID[A-Za-z0-9]{16,40})\b")
            .expect("valid cloud ak regex")
    });
    let known_token = KNOWN_TOKEN_RE.get_or_init(|| {
        Regex::new(r"\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{12,}|glpat-[A-Za-z0-9_-]{16,})\b")
            .expect("valid token prefix regex")
    });
    let jwt = JWT_RE.get_or_init(|| {
        Regex::new(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")
            .expect("valid jwt regex")
    });
    let kv_secret = KV_SECRET_RE.get_or_init(|| {
        Regex::new(
            r#"(?i)(^|[\s,;(\[{])("?(?:[a-z0-9_-]*_)?(?:password|passwd|passphrase|secret(?:_access_key|_key)?|access_key(?:_id|_secret)?|api_?key|auth_?token|access_?token|refresh_?token|token|private_?key|aksk|ak|sk)"?\s*[=:]\s*)(?:"[^"\n]*"|'[^'\n]*'|[^\s,;)\]}"']+)"#,
        )
        .expect("valid kv secret regex")
    });
    let cli_flag = CLI_FLAG_RE.get_or_init(|| {
        Regex::new(
            r#"(?i)(--(?:password|passwd|token|api-key|secret|secret-key|access-key))\s+(?:"[^"\n]*"|'[^'\n]*'|[^\s'"]+)"#,
        )
        .expect("valid cli flag regex")
    });
    let mysql_p = MYSQL_P_RE.get_or_init(|| {
        Regex::new(r#"(?i)(\bmysql\b[^\n]*?\s-p)(?:"[^"\n]*"|'[^'\n]*'|[^\s'"]+)"#)
            .expect("valid mysql -p regex")
    });

    let mut text = strip_ansi(raw).replace("\r\n", "\n").replace(['\r', '\0'], "");
    text = pem_full.replace_all(&text, "[REDACTED_PRIVATE_KEY]").into_owned();
    text = pem_trunc.replace_all(&text, "[REDACTED_PRIVATE_KEY]").into_owned();
    text = bearer.replace_all(&text, "$1 [REDACTED]").into_owned();
    text = url_cred.replace_all(&text, "${1}${2}:[REDACTED]@").into_owned();
    text = cloud_ak.replace_all(&text, "[REDACTED_AK]").into_owned();
    text = known_token.replace_all(&text, "[REDACTED_TOKEN]").into_owned();
    text = jwt.replace_all(&text, "[REDACTED_JWT]").into_owned();
    text = kv_secret.replace_all(&text, "${1}${2}[REDACTED]").into_owned();
    text = cli_flag.replace_all(&text, "$1 [REDACTED]").into_owned();
    text = mysql_p.replace_all(&text, "${1}[REDACTED]").into_owned();

    // Keep the tail if the terminal log is exceptionally long (errors appear at the bottom).
    let char_count = text.chars().count();
    if char_count > MAX_SANITIZED_EXCERPT_CHARS {
        let skip = char_count - MAX_SANITIZED_EXCERPT_CHARS;
        if let Some((byte_idx, _)) = text.char_indices().nth(skip) {
            text = text[byte_idx..].to_owned();
        }
    }
    text
}

/// Formats a terminal diagnosis into a standard Atelier Knowledge Hub `atelier:ssh` Runbook Markdown.
pub fn format_diagnose_as_runbook(
    host_label: &str,
    title: &str,
    commands: &[String],
    notes: &str,
) -> String {
    let clean_title = if title.trim().is_empty() {
        format!("{host_label} 报错排查手册")
    } else {
        title.trim().to_owned()
    };
    let escaped_title = clean_title.replace('"', "\\\"").replace(['\r', '\n'], " ");
    let guard = SafetyGuard::default();

    let mut out = String::new();
    out.push_str("---\n");
    out.push_str("kind: runbook\n");
    out.push_str(&format!("title: \"{escaped_title}\"\n"));
    out.push_str("target_app: ssh\n");
    out.push_str("tags: [ssh, diagnose, runbook]\n");
    out.push_str("ai_exclude: false\n");
    out.push_str("---\n\n");

    out.push_str(&format!("# {clean_title}\n\n"));
    out.push_str(&format!("> 目标主机：`{host_label}`\n\n"));

    if !notes.trim().is_empty() {
        out.push_str("## 诊断说明\n\n");
        out.push_str(notes.trim());
        out.push_str("\n\n");
    }

    out.push_str("## 建议排查命令\n\n");
    if commands.is_empty() {
        out.push_str("_暂无可执行排查命令。_\n");
    } else {
        for (idx, raw_cmd) in commands.iter().enumerate() {
            let cmd = raw_cmd.trim();
            if cmd.is_empty() {
                continue;
            }
            let confirm = !matches!(guard.check_command(cmd, "prod"), SafetyCheckResult::Safe);
            out.push_str(&format!(
                "```bash atelier:ssh name=\"排查步骤 #{}\" confirm={confirm}\n{cmd}\n```\n\n",
                idx + 1
            ));
        }
    }
    out
}

#[derive(Debug, Deserialize)]
struct RawDiagnosePayload {
    #[serde(default)]
    summary: String,
    #[serde(default)]
    root_cause: String,
    #[serde(default)]
    suggested_commands: Vec<String>,
    #[serde(default)]
    matched_runbooks: Vec<String>,
}

/// Diagnoses an SSH terminal error using the unified `RemoteAiClient`.
/// Strictly rejects requests where `req.ai_exclude == true` before touching the network.
pub async fn diagnose_terminal_error(
    client: &RemoteAiClient,
    profile: &AiProviderProfile,
    api_key: &SecretValue,
    req: &TerminalDiagnoseRequest,
) -> Result<TerminalDiagnoseResult> {
    if req.ai_exclude {
        bail!(
            "AI terminal diagnosis blocked by ai_exclude privacy guard for host '{}'",
            req.host_label
        );
    }

    let sanitized = sanitize_terminal_excerpt(&req.terminal_excerpt);
    let runbook_list = if req.related_runbook_titles.is_empty() {
        "（无）".to_owned()
    } else {
        req.related_runbook_titles
            .iter()
            .map(|t| format!("- {t}"))
            .collect::<Vec<_>>()
            .join("\n")
    };

    let system_prompt = concat!(
        "你是 Atelier SSH 终端资深 SRE 排障助手。请分析脱敏后的终端报错日志，严格输出一个 JSON 对象（不要额外包裹解释），包含字段：\n",
        "- summary: 字符串，一句话概括故障现象\n",
        "- root_cause: 字符串，根因分析与定位思路\n",
        "- suggested_commands: 字符串数组，优先给出只读排查命令（Atelier 仅填入 Compose Bar，不会自动执行）\n",
        "- matched_runbooks: 字符串数组，从候选知识库 Runbook 标题中选出相关的条目（无则返回空数组）"
    );

    let user_prompt = format!(
        "目标主机: {}\n环境级别: {}\n候选 Runbook:\n{}\n\n脱敏终端日志片段:\n```\n{}\n```",
        req.host_label, req.env, runbook_list, sanitized
    );

    let resp = client
        .chat(
            profile,
            api_key,
            &ChatRequest {
                messages: vec![
                    ChatMessage {
                        role: ChatRole::System,
                        content: system_prompt.into(),
                    },
                    ChatMessage {
                        role: ChatRole::User,
                        content: user_prompt,
                    },
                ],
                temperature: Some(0.2),
                max_tokens: Some(1200),
                ai_exclude: false,
            },
        )
        .await?;

    let parsed = parse_diagnose_response(&resp.content, &req.related_runbook_titles);
    let notes = format!(
        "**摘要**：{}\n\n**根因分析**：{}",
        parsed.summary, parsed.root_cause
    );
    let runbook_title = format!("{} — {}", req.host_label, parsed.summary);
    let markdown_runbook = format_diagnose_as_runbook(
        &req.host_label,
        &runbook_title,
        &parsed.suggested_commands,
        &notes,
    );

    Ok(TerminalDiagnoseResult {
        summary: parsed.summary,
        root_cause: parsed.root_cause,
        suggested_commands: parsed.suggested_commands,
        matched_runbooks: parsed.matched_runbooks,
        markdown_runbook,
    })
}

fn parse_diagnose_response(raw: &str, candidate_runbooks: &[String]) -> RawDiagnosePayload {
    let trimmed = raw.trim();
    if let Some(json_str) = extract_json_object(trimmed)
        && let Ok(mut parsed) = serde_json::from_str::<RawDiagnosePayload>(json_str)
    {
        if parsed.summary.trim().is_empty() {
            parsed.summary = "终端错误诊断完成".into();
        }
        parsed.suggested_commands = parsed
            .suggested_commands
            .into_iter()
            .map(|c| c.trim().to_owned())
            .filter(|c| !c.is_empty())
            .collect();
        if parsed.matched_runbooks.is_empty() {
            parsed.matched_runbooks =
                infer_matched_runbooks(&parsed.summary, &parsed.root_cause, candidate_runbooks);
        }
        return parsed;
    }

    // Fallback: parse plain Markdown output gracefully
    let suggested_commands = extract_shell_commands_from_markdown(trimmed);
    let first_line = trimmed
        .lines()
        .find(|l| !l.trim().is_empty())
        .map(|l| l.trim().trim_start_matches('#').trim().to_owned())
        .unwrap_or_else(|| "终端错误诊断完成".into());
    let matched_runbooks = infer_matched_runbooks(&first_line, trimmed, candidate_runbooks);

    RawDiagnosePayload {
        summary: first_line,
        root_cause: trimmed.to_owned(),
        suggested_commands,
        matched_runbooks,
    }
}

fn extract_json_object(raw: &str) -> Option<&str> {
    if raw.starts_with('{') && raw.ends_with('}') {
        return Some(raw);
    }
    let start = raw.find('{')?;
    let end = raw.rfind('}')?;
    (end > start).then_some(&raw[start..=end])
}

fn extract_shell_commands_from_markdown(md: &str) -> Vec<String> {
    let mut cmds = Vec::new();
    let mut in_shell = false;
    for line in md.lines() {
        let t = line.trim();
        if let Some(info) = t.strip_prefix("```") {
            if in_shell {
                in_shell = false;
            } else {
                let lang = info.split_whitespace().next().unwrap_or("").to_lowercase();
                in_shell = matches!(lang.as_str(), "bash" | "sh" | "zsh" | "shell" | "");
            }
            continue;
        }
        if in_shell && !t.is_empty() && !t.starts_with('#') {
            cmds.push(t.to_owned());
        }
    }
    cmds
}

fn infer_matched_runbooks(summary: &str, root_cause: &str, candidates: &[String]) -> Vec<String> {
    let combined = format!("{summary}\n{root_cause}").to_lowercase();
    candidates
        .iter()
        .filter(|title| !title.trim().is_empty() && combined.contains(&title.to_lowercase()))
        .cloned()
        .collect()
}
