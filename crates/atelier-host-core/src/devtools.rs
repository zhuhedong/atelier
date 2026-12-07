//! RFC-06 Built-in Zero-Latency Dev Micro-Tools:
//! JSON formatter/minifier, Unix sec/ms timestamp converter, JWT decoder, Base64, UUID v4,
//! Cron expression previewer, RFC 3986 URL codec, and Regex tester.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use chrono::{DateTime, Datelike, Local, LocalResult, NaiveDateTime, TimeZone, Timelike, Utc};
use regex::RegexBuilder;
use std::fmt::Write as _;

pub fn format_json(input: &str, pretty: bool) -> Result<String, String> {
    let val: serde_json::Value =
        serde_json::from_str(input.trim()).map_err(|e| format!("JSON 语法错误: {e}"))?;
    let out = if pretty {
        serde_json::to_string_pretty(&val)
    } else {
        serde_json::to_string(&val)
    };
    out.map_err(|e| e.to_string())
}

/// Converts a Unix timestamp (auto-detecting seconds vs milliseconds) or RFC3339 string
/// into both UTC and Local human-readable representations + numeric epochs.
pub fn convert_timestamp(input: &str) -> Result<String, String> {
    let s = input.trim();
    if s.is_empty() {
        let now_utc = Utc::now();
        let now_local = now_utc.with_timezone(&Local);
        return Ok(format!(
            "当前时间:\n  Local: {}\n  UTC:   {}\n  Unix(s):  {}\n  Unix(ms): {}",
            now_local.format("%Y-%m-%d %H:%M:%S %:z"),
            now_utc.format("%Y-%m-%d %H:%M:%S UTC"),
            now_utc.timestamp(),
            now_utc.timestamp_millis(),
        ));
    }

    if let Ok(num) = s.parse::<i64>() {
        let dt_utc = if num.abs() >= 100_000_000_000 {
            Utc.timestamp_millis_opt(num)
                .single()
                .ok_or_else(|| "毫秒时间戳超出范围".to_owned())?
        } else {
            Utc.timestamp_opt(num, 0)
                .single()
                .ok_or_else(|| "秒级时间戳超出范围".to_owned())?
        };
        let dt_local = dt_utc.with_timezone(&Local);
        return Ok(format!(
            "识别为{}时间戳:\n  Local: {}\n  UTC:   {}\n  Unix(s):  {}\n  Unix(ms): {}",
            if num.abs() >= 100_000_000_000 {
                "毫秒"
            } else {
                "秒级"
            },
            dt_local.format("%Y-%m-%d %H:%M:%S %:z"),
            dt_utc.format("%Y-%m-%d %H:%M:%S UTC"),
            dt_utc.timestamp(),
            dt_utc.timestamp_millis(),
        ));
    }

    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        let dt_utc = dt.with_timezone(&Utc);
        let dt_local = dt.with_timezone(&Local);
        return Ok(format!(
            "解析 RFC3339 成功:\n  Local: {}\n  UTC:   {}\n  Unix(s):  {}\n  Unix(ms): {}",
            dt_local.format("%Y-%m-%d %H:%M:%S %:z"),
            dt_utc.format("%Y-%m-%d %H:%M:%S UTC"),
            dt_utc.timestamp(),
            dt_utc.timestamp_millis(),
        ));
    }

    Err("请输入 10 位秒级 / 13 位毫秒级时间戳，或 RFC3339 时间字符串（如 2026-12-05T20:00:00+08:00）".into())
}

/// Decodes a JWT's Header & Payload locally (without signature verification).
pub fn decode_jwt(token: &str) -> Result<String, String> {
    let parts: Vec<&str> = token.trim().split('.').collect();
    if parts.len() < 2 {
        return Err("无效 JWT：至少需要 header.payload 两段".into());
    }
    let header_bytes = B64_URL
        .decode(parts[0])
        .map_err(|e| format!("Header Base64URL 解码失败: {e}"))?;
    let payload_bytes = B64_URL
        .decode(parts[1])
        .map_err(|e| format!("Payload Base64URL 解码失败: {e}"))?;

    let header_val: serde_json::Value =
        serde_json::from_slice(&header_bytes).map_err(|e| format!("Header JSON 无效: {e}"))?;
    let payload_val: serde_json::Value =
        serde_json::from_slice(&payload_bytes).map_err(|e| format!("Payload JSON 无效: {e}"))?;

    let exp_note = payload_val
        .get("exp")
        .and_then(|v| v.as_i64())
        .and_then(|ts| Utc.timestamp_opt(ts, 0).single())
        .map(|dt| {
            let local = dt.with_timezone(&Local);
            let expired = if dt < Utc::now() { "已过期" } else { "有效" };
            format!("\n--- EXP 过期时间 ---\n{} ({expired})", local.format("%Y-%m-%d %H:%M:%S %:z"))
        })
        .unwrap_or_default();

    Ok(format!(
        "--- HEADER ---\n{}\n\n--- PAYLOAD ---\n{}{exp_note}",
        serde_json::to_string_pretty(&header_val).unwrap_or_default(),
        serde_json::to_string_pretty(&payload_val).unwrap_or_default(),
    ))
}

pub fn base64_encode(input: &str) -> String {
    B64_STD.encode(input.as_bytes())
}

pub fn base64_decode(input: &str) -> Result<String, String> {
    let bytes = B64_STD
        .decode(input.trim())
        .map_err(|e| format!("Base64 解码失败: {e}"))?;
    String::from_utf8(bytes).map_err(|e| format!("解码结果非合法 UTF-8: {e}"))
}

pub fn generate_uuids(count: usize) -> String {
    (0..count.clamp(1, 20))
        .map(|_| uuid::Uuid::new_v4().to_string())
        .collect::<Vec<_>>()
        .join("\n")
}

// ============================================================================
// Cron Expression Parser & Next-Trigger Previewer (Standard 5-Field Vixie Cron)
// ============================================================================

const MONTH_NAMES: &[(&str, u32)] = &[
    ("JAN", 1),
    ("FEB", 2),
    ("MAR", 3),
    ("APR", 4),
    ("MAY", 5),
    ("JUN", 6),
    ("JUL", 7),
    ("AUG", 8),
    ("SEP", 9),
    ("OCT", 10),
    ("NOV", 11),
    ("DEC", 12),
];

const DOW_NAMES: &[(&str, u32)] = &[
    ("SUN", 0),
    ("MON", 1),
    ("TUE", 2),
    ("WED", 3),
    ("THU", 4),
    ("FRI", 5),
    ("SAT", 6),
];

const MAX_CRON_SEARCH_MINUTES: usize = 4 * 366 * 24 * 60;

struct CronSchedule {
    minutes: [bool; 60],
    hours: [bool; 24],
    dom: [bool; 32],
    months: [bool; 13],
    dow: [bool; 7],
    dom_wildcard: bool,
    dow_wildcard: bool,
    normalized_expr: String,
    macro_note: Option<&'static str>,
    raw_fields: [String; 5],
}

impl CronSchedule {
    fn parse(expr: &str) -> Result<Self, String> {
        let trimmed = expr.trim();
        if trimmed.is_empty() {
            return Err("请输入 5 字段 Cron 表达式（如 */15 9-18 * * 1-5 或 @daily）".into());
        }

        let (expanded, macro_note) = if trimmed.starts_with('@') {
            match trimmed.to_ascii_lowercase().as_str() {
                "@hourly" => ("0 * * * *", Some("每小时整点 (@hourly)")),
                "@daily" | "@midnight" => ("0 0 * * *", Some("每天 00:00 (@daily)")),
                "@weekly" => ("0 0 * * 0", Some("每周日 00:00 (@weekly)")),
                "@monthly" => ("0 0 1 * *", Some("每月 1 日 00:00 (@monthly)")),
                "@yearly" | "@annually" => ("0 0 1 1 *", Some("每年 1 月 1 日 00:00 (@yearly)")),
                _ => {
                    return Err(format!(
                        "不支持的 Cron 宏「{trimmed}」，仅支持 @hourly / @daily / @weekly / @monthly / @yearly"
                    ));
                }
            }
        } else {
            (trimmed, None)
        };

        let parts: Vec<&str> = expanded.split_ascii_whitespace().collect();
        if parts.len() != 5 {
            return Err(format!(
                "标准 Cron 必须为 5 个字段（分 时 日 月 周），当前包含 {} 个字段",
                parts.len()
            ));
        }

        let min_vec = parse_cron_field(parts[0], 0, 59, &[], false, "分钟")?;
        let hour_vec = parse_cron_field(parts[1], 0, 23, &[], false, "小时")?;
        let dom_vec = parse_cron_field(parts[2], 1, 31, &[], false, "日期")?;
        let mon_vec = parse_cron_field(parts[3], 1, 12, MONTH_NAMES, false, "月份")?;
        let dow_vec = parse_cron_field(parts[4], 0, 7, DOW_NAMES, true, "星期")?;

        let mut minutes = [false; 60];
        minutes.copy_from_slice(&min_vec[..60]);
        let mut hours = [false; 24];
        hours.copy_from_slice(&hour_vec[..24]);
        let mut dom = [false; 32];
        dom.copy_from_slice(&dom_vec[..32]);
        let mut months = [false; 13];
        months.copy_from_slice(&mon_vec[..13]);
        let mut dow = [false; 7];
        dow.copy_from_slice(&dow_vec[..7]);

        Ok(Self {
            minutes,
            hours,
            dom,
            months,
            dow,
            dom_wildcard: parts[2] == "*",
            dow_wildcard: parts[4] == "*",
            normalized_expr: parts.join(" "),
            macro_note,
            raw_fields: [
                parts[0].to_owned(),
                parts[1].to_owned(),
                parts[2].to_owned(),
                parts[3].to_owned(),
                parts[4].to_owned(),
            ],
        })
    }

    fn matches(&self, dt: &NaiveDateTime) -> bool {
        if !self.minutes[dt.minute() as usize]
            || !self.hours[dt.hour() as usize]
            || !self.months[dt.month() as usize]
        {
            return false;
        }
        let dom_match = self.dom[dt.day() as usize];
        let dow_match = self.dow[dt.weekday().num_days_from_sunday() as usize];
        if !self.dom_wildcard && !self.dow_wildcard {
            dom_match || dow_match
        } else {
            dom_match && dow_match
        }
    }

    fn next_triggers(&self, start_local: DateTime<Local>, count: usize) -> Vec<DateTime<Local>> {
        let limit = count.clamp(1, 20);
        let base_naive = start_local
            .naive_local()
            .with_second(0)
            .and_then(|d| d.with_nanosecond(0))
            .unwrap_or_else(|| start_local.naive_local());
        let mut cursor = match base_naive.checked_add_signed(chrono::Duration::minutes(1)) {
            Some(dt) => dt,
            None => return Vec::new(),
        };

        let mut results = Vec::with_capacity(limit);
        for _ in 0..MAX_CRON_SEARCH_MINUTES {
            if self.matches(&cursor) {
                let resolved = match Local.from_local_datetime(&cursor) {
                    LocalResult::Single(dt) => Some(dt),
                    LocalResult::Ambiguous(earliest, _) => Some(earliest),
                    LocalResult::None => None,
                };
                if let Some(dt) = resolved {
                    results.push(dt);
                    if results.len() >= limit {
                        break;
                    }
                }
            }
            match cursor.checked_add_signed(chrono::Duration::minutes(1)) {
                Some(next) => cursor = next,
                None => break,
            }
        }
        results
    }
}

fn parse_cron_atom(
    token: &str,
    min: u32,
    max: u32,
    names: &[(&str, u32)],
    label: &str,
) -> Result<u32, String> {
    let t = token.trim();
    if t.is_empty() {
        return Err(format!("{label}字段包含空值"));
    }
    let upper = t.to_ascii_uppercase();
    for &(name, val) in names {
        if upper == name {
            return Ok(val);
        }
    }
    let num: u32 = t
        .parse()
        .map_err(|_| format!("{label}字段存在无法解析的值「{t}」"))?;
    if num < min || num > max {
        return Err(format!(
            "{label}字段值 {num} 超出允许范围 [{min}..={max}]"
        ));
    }
    Ok(num)
}

fn parse_cron_field(
    raw: &str,
    min: u32,
    max: u32,
    names: &[(&str, u32)],
    is_dow: bool,
    label: &str,
) -> Result<Vec<bool>, String> {
    let table_len = if is_dow { 7 } else { (max + 1) as usize };
    let mut allowed = vec![false; table_len];

    if raw.is_empty() {
        return Err(format!("{label}字段不能为空"));
    }

    for seg in raw.split(',') {
        if seg.is_empty() {
            return Err(format!("{label}字段「{raw}」包含空逗号分隔项"));
        }
        let slash_parts: Vec<&str> = seg.split('/').collect();
        if slash_parts.len() > 2 {
            return Err(format!("{label}字段「{seg}」步长语法无效"));
        }
        let (base, step_opt) = if slash_parts.len() == 2 {
            let step: u32 = slash_parts[1]
                .parse()
                .map_err(|_| format!("{label}字段步长「{}」无效", slash_parts[1]))?;
            if step == 0 {
                return Err(format!("{label}字段步长不能为 0"));
            }
            (slash_parts[0], Some(step))
        } else {
            (slash_parts[0], None)
        };

        let step = step_opt.unwrap_or(1);
        let effective_max = if is_dow { 6 } else { max };

        if base == "*" {
            let mut v = min;
            while v <= effective_max {
                let idx = if is_dow && v == 7 { 0 } else { v } as usize;
                allowed[idx] = true;
                match v.checked_add(step) {
                    Some(next) => v = next,
                    None => break,
                }
            }
        } else if base.contains('-') {
            let range_parts: Vec<&str> = base.split('-').collect();
            if range_parts.len() != 2 {
                return Err(format!("{label}字段范围「{base}」语法无效"));
            }
            let start = parse_cron_atom(range_parts[0], min, max, names, label)?;
            let mut end = parse_cron_atom(range_parts[1], min, max, names, label)?;
            if is_dow && range_parts[1].trim().eq_ignore_ascii_case("SUN") && start > 0 {
                end = 7;
            }
            if start > end {
                return Err(format!(
                    "{label}字段范围「{base}」起始值 {start} 大于结束值 {end}"
                ));
            }
            let mut v = start;
            while v <= end {
                let idx = if is_dow && v == 7 { 0 } else { v } as usize;
                allowed[idx] = true;
                match v.checked_add(step) {
                    Some(next) => v = next,
                    None => break,
                }
            }
        } else {
            let val = parse_cron_atom(base, min, max, names, label)?;
            if step_opt.is_some() {
                let start = if is_dow && val == 7 { 0 } else { val };
                let mut v = start;
                while v <= effective_max {
                    allowed[v as usize] = true;
                    match v.checked_add(step) {
                        Some(next) => v = next,
                        None => break,
                    }
                }
            } else {
                let idx = if is_dow && val == 7 { 0 } else { val } as usize;
                allowed[idx] = true;
            }
        }
    }

    if !allowed.iter().any(|&b| b) {
        return Err(format!("{label}字段「{raw}」未选中任何有效时间值"));
    }
    Ok(allowed)
}

fn describe_cron_values(allowed: &[bool], min: usize, max: usize, raw: &str, labels: Option<&[&str]>) -> String {
    if raw == "*" {
        return "全部 (*)".to_owned();
    }
    let selected: Vec<String> = (min..=max)
        .filter(|&v| allowed.get(v).copied().unwrap_or(false))
        .map(|v| {
            if let Some(names) = labels {
                names
                    .get(v)
                    .map(|n| format!("{v}({n})"))
                    .unwrap_or_else(|| v.to_string())
            } else {
                v.to_string()
            }
        })
        .collect();
    if selected.len() == (max - min + 1) {
        format!("全部 ({raw})")
    } else if selected.len() <= 12 {
        format!("{}  [{}]", raw, selected.join(", "))
    } else {
        format!(
            "{}  [共 {} 项: {}, ..., {}]",
            raw,
            selected.len(),
            selected[..4].join(", "),
            selected.last().map(String::as_str).unwrap_or("")
        )
    }
}

/// Parses a standard 5-field Cron expression (or `@hourly`/`@daily`/`@weekly`/`@monthly`/`@yearly`)
/// and previews the field meanings plus the next `count.clamp(1, 20)` local and UTC firing times
/// (searching forward up to 4 years minute-by-minute to prevent infinite loops).
pub fn preview_cron(expr: &str, count: usize) -> Result<String, String> {
    preview_cron_from(expr, count, Local::now())
}

fn preview_cron_from(
    expr: &str,
    count: usize,
    start_local: DateTime<Local>,
) -> Result<String, String> {
    let schedule = CronSchedule::parse(expr)?;
    let requested = count.clamp(1, 20);
    let triggers = schedule.next_triggers(start_local, requested);
    if triggers.is_empty() {
        return Err(
            "未来 4 年内无匹配触发时间（请检查日期/月份组合是否合法，例如 2 月 31 日）".into(),
        );
    }

    const DOW_CN: &[&str] = &["周日", "周一", "周二", "周三", "周四", "周五", "周六"];
    const MON_CN: &[&str] = &[
        "", "1月", "2月", "3月", "4月", "5月", "6月", "7月", "8月", "9月", "10月", "11月",
        "12月",
    ];

    let mut out = String::new();
    if let Some(note) = schedule.macro_note {
        let _ = writeln!(out, "Cron 表达式: {}  =>  {} ({note})", expr.trim(), schedule.normalized_expr);
    } else {
        let _ = writeln!(out, "Cron 表达式: {}", schedule.normalized_expr);
    }
    let _ = writeln!(out, "--- 字段解析 ---");
    let _ = writeln!(
        out,
        "  分钟 (0-59): {}",
        describe_cron_values(&schedule.minutes, 0, 59, &schedule.raw_fields[0], None)
    );
    let _ = writeln!(
        out,
        "  小时 (0-23): {}",
        describe_cron_values(&schedule.hours, 0, 23, &schedule.raw_fields[1], None)
    );
    let _ = writeln!(
        out,
        "  日期 (1-31): {}",
        describe_cron_values(&schedule.dom, 1, 31, &schedule.raw_fields[2], None)
    );
    let _ = writeln!(
        out,
        "  月份 (1-12): {}",
        describe_cron_values(&schedule.months, 1, 12, &schedule.raw_fields[3], Some(MON_CN))
    );
    let _ = writeln!(
        out,
        "  星期 (0-7):  {}",
        describe_cron_values(&schedule.dow, 0, 6, &schedule.raw_fields[4], Some(DOW_CN))
    );
    if !schedule.dom_wildcard && !schedule.dow_wildcard {
        let _ = writeln!(out, "  匹配规则:    日期与星期均非 *，按标准 Cron 满足其一即触发");
    }

    let _ = writeln!(out, "\n--- 未来 {} 次触发预览 ---", triggers.len());
    for (idx, local_dt) in triggers.iter().enumerate() {
        let utc_dt = local_dt.with_timezone(&Utc);
        let _ = writeln!(
            out,
            "{:>2}. Local: {}  |  UTC: {}",
            idx + 1,
            local_dt.format("%Y-%m-%d %H:%M:%S %:z"),
            utc_dt.format("%Y-%m-%d %H:%M:%S UTC"),
        );
    }
    if triggers.len() < requested {
        let _ = writeln!(
            out,
            "（提示：已向前搜索 4 年上限，仅找到 {} / {} 次触发）",
            triggers.len(),
            requested
        );
    }
    Ok(out.trim_end().to_owned())
}

// ============================================================================
// RFC 3986 Percent-Encoding URL Codec (Full UTF-8 / CJK Support)
// ============================================================================

/// Encodes `input` using standard RFC 3986 percent-encoding (leaving unreserved ASCII
/// `A-Z a-z 0-9 - . _ ~` unescaped and percent-encoding all other UTF-8 bytes as uppercase `%XX`).
pub fn url_encode(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
    }
    out
}

/// Decodes an RFC 3986 percent-encoded string into valid UTF-8.
pub fn url_decode(input: &str) -> Result<String, String> {
    let bytes = input.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(format!("无效的百分号编码：索引 {i} 处不完整"));
            }
            let hi = decode_hex_nibble(bytes[i + 1]).ok_or_else(|| {
                format!(
                    "无效的百分号编码：索引 {i} 处包含非法十六进制字符 '{}'",
                    bytes[i + 1] as char
                )
            })?;
            let lo = decode_hex_nibble(bytes[i + 2]).ok_or_else(|| {
                format!(
                    "无效的百分号编码：索引 {i} 处包含非法十六进制字符 '{}'",
                    bytes[i + 2] as char
                )
            })?;
            decoded.push((hi << 4) | lo);
            i += 3;
        } else {
            decoded.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(decoded).map_err(|e| format!("URL 解码结果非合法 UTF-8: {e}"))
}

fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

// ============================================================================
// Regex Tester (Memory-Bounded via `RegexBuilder::size_limit`)
// ============================================================================

const REGEX_SIZE_LIMIT_BYTES: usize = 10 * 1024 * 1024;
const MAX_DISPLAY_REGEX_MATCHES: usize = 200;

/// Tests a regular expression against `text`, reporting total match count,
/// byte start..end ranges, matched substrings, and numbered/named capture groups.
pub fn test_regex(pattern: &str, text: &str) -> Result<String, String> {
    if pattern.is_empty() {
        return Err("请输入正则表达式".into());
    }
    let re = RegexBuilder::new(pattern)
        .size_limit(REGEX_SIZE_LIMIT_BYTES)
        .dfa_size_limit(REGEX_SIZE_LIMIT_BYTES)
        .build()
        .map_err(|e| format!("正则表达式编译失败: {e}"))?;

    let cap_names: Vec<Option<&str>> = re.capture_names().collect();
    let group_count = re.captures_len().saturating_sub(1);

    let mut total_matches: usize = 0;
    let mut details = String::new();

    for caps in re.captures_iter(text) {
        total_matches += 1;
        if total_matches <= MAX_DISPLAY_REGEX_MATCHES
            && let Some(full) = caps.get(0)
        {
            let _ = writeln!(
                details,
                "#{total_matches}  bytes [{}..{}]  =>  {:?}",
                full.start(),
                full.end(),
                full.as_str()
            );
            for (idx, cap_name) in cap_names.iter().enumerate().skip(1) {
                let label = match cap_name {
                    Some(name) => format!("${idx} (?<{name}>)"),
                    None => format!("${idx}"),
                };
                match caps.get(idx) {
                    Some(g) => {
                        let _ = writeln!(
                            details,
                            "    组 {label}: [{}..{}] {:?}",
                            g.start(),
                            g.end(),
                            g.as_str()
                        );
                    }
                    None => {
                        let _ = writeln!(details, "    组 {label}: <未参与匹配>");
                    }
                }
            }
        }
    }

    let mut out = String::new();
    let _ = writeln!(out, "模式: /{pattern}/");
    let _ = writeln!(out, "捕获组数: {group_count}  |  共命中 {total_matches} 处");
    if total_matches == 0 {
        out.push_str("（未命中任何匹配）");
    } else {
        out.push_str("\n--- 匹配详情 ---\n");
        out.push_str(details.trim_end());
        if total_matches > MAX_DISPLAY_REGEX_MATCHES {
            let _ = write!(
                out,
                "\n（仅展示前 {MAX_DISPLAY_REGEX_MATCHES} 处，总计命中 {total_matches} 处）"
            );
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::NaiveDate;

    #[test]
    fn micro_tools_work_accurately() {
        let pretty = format_json(r#"{"a":1,"b":"ok"}"#, true).unwrap();
        assert!(pretty.contains('\n'));
        assert!(convert_timestamp("1764900000").unwrap().contains("秒级"));
        assert!(convert_timestamp("1764900000123").unwrap().contains("毫秒"));

        let enc = base64_encode("Atelier 工作台");
        assert_eq!(base64_decode(&enc).unwrap(), "Atelier 工作台");

        // Standard test JWT: {"alg":"HS256","typ":"JWT"}.{"sub":"zhuhd","exp":1900000000}.sig
        let h = B64_URL.encode(r#"{"alg":"HS256","typ":"JWT"}"#);
        let p = B64_URL.encode(r#"{"sub":"zhuhd","exp":1900000000}"#);
        let jwt = format!("{h}.{p}.dummy");
        let decoded = decode_jwt(&jwt).unwrap();
        assert!(decoded.contains("zhuhd"));
        assert!(decoded.contains("HS256"));
    }

    #[test]
    fn cron_standard_fields_ranges_steps_and_names() {
        let start_naive = NaiveDate::from_ymd_opt(2026, 12, 7)
            .unwrap()
            .and_hms_opt(8, 30, 0)
            .unwrap();
        let start_local = Local.from_local_datetime(&start_naive).earliest().unwrap();

        let out = preview_cron_from("*/15 9-10 * DEC MON-FRI", 4, start_local).unwrap();
        assert!(out.contains("2026-12-07 09:00:00"));
        assert!(out.contains("2026-12-07 09:15:00"));
        assert!(out.contains("2026-12-07 09:30:00"));
        assert!(out.contains("2026-12-07 09:45:00"));
        assert!(out.contains("UTC:"));

        // Sunday as 7 and SUN
        let s7 = CronSchedule::parse("0 0 * * 7").unwrap();
        let s_sun = CronSchedule::parse("0 0 * * SUN").unwrap();
        assert_eq!(s7.dow, s_sun.dow);
        assert!(s7.dow[0]);

        // FRI-SUN range wrapping Sunday=7
        let fri_sun = CronSchedule::parse("0 12 * * FRI-SUN").unwrap();
        assert!(fri_sun.dow[5]);
        assert!(fri_sun.dow[6]);
        assert!(fri_sun.dow[0]);
        assert!(!fri_sun.dow[1]);

        // List + range/step combination
        let combo = CronSchedule::parse("0,15-45/15 8,20 1,15 JAN-MAR 1-5").unwrap();
        assert!(combo.minutes[0] && combo.minutes[15] && combo.minutes[30] && combo.minutes[45]);
        assert!(!combo.minutes[10]);
        assert!(combo.months[1] && combo.months[2] && combo.months[3] && !combo.months[4]);
    }

    #[test]
    fn cron_macros_and_edge_cases() {
        for m in ["@hourly", "@daily", "@weekly", "@monthly", "@yearly"] {
            let out = preview_cron(m, 3).unwrap();
            assert!(out.contains("未来 3 次触发预览"), "macro {m} failed: {out}");
        }

        // Clamping count=0 -> 1 and count=99 -> 20
        let one = preview_cron("* * * * *", 0).unwrap();
        assert!(one.contains("未来 1 次触发预览"));
        let twenty = preview_cron("* * * * *", 99).unwrap();
        assert!(twenty.contains("未来 20 次触发预览"));

        // Leap day Feb 29 triggers once in 4 years without infinite loop
        let leap_start = NaiveDate::from_ymd_opt(2026, 1, 1)
            .unwrap()
            .and_hms_opt(0, 0, 0)
            .unwrap();
        let leap_local = Local.from_local_datetime(&leap_start).earliest().unwrap();
        let leap = preview_cron_from("0 0 29 2 *", 3, leap_local).unwrap();
        assert!(leap.contains("2028-02-29 00:00:00"));
        assert!(leap.contains("4 年上限"));

        // Impossible date Feb 31 terminates cleanly with Err
        let impossible = preview_cron_from("0 0 31 2 *", 3, leap_local);
        assert!(impossible.is_err());

        // Invalid syntax errors
        assert!(preview_cron("*/0 * * * *", 3).is_err());
        assert!(preview_cron("60 * * * *", 3).is_err());
        assert!(preview_cron("* * * *", 3).is_err());
        assert!(preview_cron("@unknown", 3).is_err());
        assert!(preview_cron("10-5 * * * *", 3).is_err());
    }

    #[test]
    fn url_encode_decode_rfc3986_and_utf8() {
        let raw = "https://atelier.dev/search?q=中文测试 & a+b=100%~_-.!";
        let encoded = url_encode(raw);
        assert!(encoded.contains("%E4%B8%AD%E6%96%87"));
        assert!(encoded.contains("%20"));
        assert!(encoded.contains("%2B"));
        // Unreserved characters stay literal
        assert!(encoded.contains("~_-."));
        assert_eq!(url_decode(&encoded).unwrap(), raw);

        // Literal '+' remains '+' under RFC 3986
        assert_eq!(url_decode("a+b%20c").unwrap(), "a+b c");

        // Invalid encodings rejected
        assert!(url_decode("%E4%B8").is_err()); // truncated UTF-8 sequence
        assert!(url_decode("abc%2").is_err()); // truncated hex escape
        assert!(url_decode("abc%ZZ").is_err()); // non-hex digits
    }

    #[test]
    fn regex_tester_reports_matches_and_named_groups() {
        let pattern = r"(?P<user>[a-z]+)@(?P<host>[a-z0-9.-]+):(\d+)";
        let text = "connect ops@prod-01.internal:2222 and dba@db-02.internal:5432";
        let out = test_regex(pattern, text).unwrap();
        assert!(out.contains("共命中 2 处"));
        assert!(out.contains("捕获组数: 3"));
        assert!(out.contains("(?<user>)"));
        assert!(out.contains("\"ops\""));
        assert!(out.contains("\"prod-01.internal\""));
        assert!(out.contains("\"2222\""));
        assert!(out.contains("\"dba\""));
        assert!(out.contains("\"5432\""));

        // Zero matches
        let none = test_regex(r"\d{8}", "no digits").unwrap();
        assert!(none.contains("共命中 0 处"));

        // Optional capture group that did not match
        let opt = test_regex(r"(foo)(?P<opt>bar)?", "foo").unwrap();
        assert!(opt.contains("(?<opt>): <未参与匹配>"));

        // Memory-bounded regex compilation rejects gigantic NFA
        assert!(test_regex("a{5000000}", "a").is_err());

        // Invalid regex & empty pattern rejected
        assert!(test_regex("([unclosed", "abc").is_err());
        assert!(test_regex("", "abc").is_err());
    }
}
