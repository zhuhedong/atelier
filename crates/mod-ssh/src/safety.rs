use regex::Regex;
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SafetyCheckResult {
    Safe,
    NeedsConfirmation {
        reason: String,
        matched_rule: String,
        is_prod: bool,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SafetyRule {
    pub id: String,
    pub pattern: String,
    pub reason: String,
}

#[derive(Debug, Clone)]
pub struct SafetyGuard {
    rules: Vec<(SafetyRule, Regex)>,
}

impl Default for SafetyGuard {
    fn default() -> Self {
        Self::new(default_safety_rules())
    }
}

pub fn default_safety_rules() -> Vec<SafetyRule> {
    vec![
        SafetyRule {
            id: "rm_rf".into(),
            pattern: r"(?i)\brm\s+-[a-zA-Z]*[rf][a-zA-Z]*\b".into(),
            reason: "递归/强制删除文件 (rm -rf)".into(),
        },
        SafetyRule {
            id: "mkfs_dd".into(),
            pattern: r"(?i)\b(mkfs\.[a-z0-9]+|dd\s+.*of=/dev/)".into(),
            reason: "磁盘格式化或裸设备写入 (mkfs / dd)".into(),
        },
        SafetyRule {
            id: "power_ctrl".into(),
            pattern: r"(?i)\b(reboot|shutdown|poweroff|halt|init\s+0)\b".into(),
            reason: "主机重启或关机命令".into(),
        },
        SafetyRule {
            id: "firewall_flush".into(),
            pattern: r"(?i)\b(iptables|nft)\s+.*(-F|--flush|flush\s+ruleset)".into(),
            reason: "清空防火墙规则可能导致 SSH 断连".into(),
        },
        SafetyRule {
            id: "chmod_777".into(),
            pattern: r"(?i)\bchmod\s+-R\s+777\b".into(),
            reason: "全局递归赋权 777 风险操作".into(),
        },
        SafetyRule {
            id: "sql_destructive".into(),
            pattern: r"(?i)\b(DROP\s+(DATABASE|TABLE)|TRUNCATE\s+TABLE)\b".into(),
            reason: "破坏性数据库清理指令".into(),
        },
        SafetyRule {
            id: "fork_bomb".into(),
            pattern: r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:".into(),
            reason: "Fork Bomb 拒绝服务指令".into(),
        },
    ]
}

impl SafetyGuard {
    pub fn new(rules: Vec<SafetyRule>) -> Self {
        let compiled = rules
            .into_iter()
            .filter_map(|r| Regex::new(&r.pattern).ok().map(|re| (r, re)))
            .collect();
        Self { rules: compiled }
    }

    /// Evaluate whether a command requires explicit user confirmation.
    pub fn check_command(&self, command: &str, env: &str) -> SafetyCheckResult {
        let is_prod = env.eq_ignore_ascii_case("prod") || env.eq_ignore_ascii_case("production");
        for (rule, re) in &self.rules {
            if re.is_match(command) {
                return SafetyCheckResult::NeedsConfirmation {
                    reason: if is_prod {
                        format!("[生产环境高危拦截] {}", rule.reason)
                    } else {
                        format!("[高危命令预警] {}", rule.reason)
                    },
                    matched_rule: rule.id.clone(),
                    is_prod,
                };
            }
        }
        SafetyCheckResult::Safe
    }

    /// Knowledge Hub dispatch policy: default fills input/Compose Bar without auto-Enter.
    /// Only allows auto-execution if `auto_run == true` AND command passes `SafetyCheckResult::Safe`.
    pub fn should_auto_execute_dispatch(
        &self,
        command: &str,
        env: &str,
        auto_run: bool,
    ) -> bool {
        if !auto_run {
            return false;
        }
        self.check_command(command, env) == SafetyCheckResult::Safe
    }
}

/// Xshell-style regex Keyword Highlight Sets for zero-latency TerminalSurface coloring.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HighlightColor {
    Red,
    Amber,
    Green,
    Cyan,
    Purple,
    Blue,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HighlightRule {
    pub pattern: String,
    pub color: HighlightColor,
    pub bold: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HighlightSet {
    pub id: String,
    pub name: String,
    pub rules: Vec<HighlightRule>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HighlightSpan {
    pub start: usize,
    pub end: usize,
    pub color: HighlightColor,
    pub bold: bool,
}

pub fn builtin_highlight_sets() -> Vec<HighlightSet> {
    vec![
        HighlightSet {
            id: "nginx-ops".into(),
            name: "Nginx / HTTP 运维高亮".into(),
            rules: vec![
                HighlightRule {
                    pattern: r"\b(ERROR|FATAL|CRIT|50[0-4]|upstream timed out)\b".into(),
                    color: HighlightColor::Red,
                    bold: true,
                },
                HighlightRule {
                    pattern: r"\b(WARN|WARNING|40[134]|429)\b".into(),
                    color: HighlightColor::Amber,
                    bold: true,
                },
                HighlightRule {
                    pattern: r"\b(200|OK|ACTIVE|running|LISTEN)\b".into(),
                    color: HighlightColor::Green,
                    bold: false,
                },
                HighlightRule {
                    pattern: r"\b\d{1,3}(?:\.\d{1,3}){3}\b".into(),
                    color: HighlightColor::Cyan,
                    bold: false,
                },
            ],
        },
        HighlightSet {
            id: "java-spring".into(),
            name: "Java / Spring Boot 排查高亮".into(),
            rules: vec![
                HighlightRule {
                    pattern: r"\b(Exception|Error|OutOfMemoryError|Caused by)\b".into(),
                    color: HighlightColor::Red,
                    bold: true,
                },
                HighlightRule {
                    pattern: r"\bWARN\b".into(),
                    color: HighlightColor::Amber,
                    bold: true,
                },
                HighlightRule {
                    pattern: r"\bINFO\b".into(),
                    color: HighlightColor::Blue,
                    bold: false,
                },
            ],
        },
        HighlightSet {
            id: "linux-sys".into(),
            name: "Linux 系统日志高亮".into(),
            rules: vec![
                HighlightRule {
                    pattern: r"(?i)\b(failed|denied|segfault|killed|oom-killer|error)\b".into(),
                    color: HighlightColor::Red,
                    bold: true,
                },
                HighlightRule {
                    pattern: r"(?i)\b(warning|deprecated|timeout)\b".into(),
                    color: HighlightColor::Amber,
                    bold: false,
                },
                HighlightRule {
                    pattern: r"(?i)\b(started|succeeded|connected|ready)\b".into(),
                    color: HighlightColor::Green,
                    bold: false,
                },
            ],
        },
    ]
}

pub fn apply_highlight_set(set: &HighlightSet, line: &str) -> Vec<HighlightSpan> {
    static CACHE: OnceLock<std::sync::Mutex<std::collections::HashMap<String, Regex>>> =
        OnceLock::new();
    let cache = CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    let mut spans = Vec::new();
    for rule in &set.rules {
        let re = {
            let mut guard = cache.lock().expect("regex cache lock");
            if let Some(existing) = guard.get(&rule.pattern) {
                existing.clone()
            } else if let Ok(compiled) = Regex::new(&rule.pattern) {
                guard.insert(rule.pattern.clone(), compiled.clone());
                compiled
            } else {
                continue;
            }
        };
        for m in re.find_iter(line) {
            spans.push(HighlightSpan {
                start: m.start(),
                end: m.end(),
                color: rule.color,
                bold: rule.bold,
            });
        }
    }
    spans.sort_by_key(|s| (s.start, s.end));
    spans
}
