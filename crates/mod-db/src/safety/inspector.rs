//! Row inspector: per-column decoded views (Unix timestamps, pretty JSON / XML, Base64 text,
//! UUID), foreign-key jump targets and masking state.

use super::masking::MaskingPolicy;
use atelier_db_proto::{DbValue, QueryColumn, TableSchema};
use serde::{Deserialize, Serialize};
use std::sync::LazyLock;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TsUnit {
    Seconds,
    Millis,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "view", rename_all = "snake_case")]
pub enum DecodedView {
    UnixTimestamp {
        unit: TsUnit,
        utc: String,
        local: String,
    },
    Json {
        pretty: String,
    },
    Xml {
        pretty: String,
    },
    Base64Text {
        text: String,
    },
    Uuid,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FkJump {
    pub ref_table: String,
    pub ref_column: String,
    pub value: DbValue,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct InspectorField {
    pub column: String,
    pub type_name: String,
    pub comment: Option<String>,
    pub display: String,
    pub decoded: Vec<DecodedView>,
    pub fk: Option<FkJump>,
    pub masked: bool,
}

/// 10-digit seconds (`1_000_000_000..=9_999_999_999`) or 13-digit millis; 12 digits and
/// negatives are not timestamps. Integer-only text is recognised too.
pub fn detect_unix_timestamp(v: &DbValue) -> Option<(TsUnit, i64)> {
    let n: i64 = match v {
        DbValue::Int64(i) => *i,
        DbValue::UInt64(u) => i64::try_from(*u).ok()?,
        DbValue::Text(s) | DbValue::Decimal(s) => {
            let s = s.trim();
            if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            s.parse().ok()?
        }
        _ => return None,
    };
    match n {
        1_000_000_000..=9_999_999_999 => Some((TsUnit::Seconds, n)),
        1_000_000_000_000..=9_999_999_999_999 => Some((TsUnit::Millis, n)),
        _ => None,
    }
}

fn ts_view(unit: TsUnit, n: i64) -> Option<DecodedView> {
    let ms = match unit {
        TsUnit::Seconds => n.checked_mul(1000)?,
        TsUnit::Millis => n,
    };
    let utc = chrono::DateTime::<chrono::Utc>::from_timestamp_millis(ms)?;
    let (utc_fmt, local_fmt) = match unit {
        TsUnit::Seconds => ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S%:z"),
        TsUnit::Millis => ("%Y-%m-%dT%H:%M:%S%.3fZ", "%Y-%m-%dT%H:%M:%S%.3f%:z"),
    };
    Some(DecodedView::UnixTimestamp {
        unit,
        utc: utc.format(utc_fmt).to_string(),
        local: utc
            .with_timezone(&chrono::Local)
            .format(local_fmt)
            .to_string(),
    })
}

/// Pretty JSON for object / array text; `None` for scalars and invalid JSON.
pub fn pretty_json(s: &str) -> Option<String> {
    let t = s.trim();
    if !(t.starts_with('{') || t.starts_with('[')) {
        return None;
    }
    let v: serde_json::Value = serde_json::from_str(t).ok()?;
    serde_json::to_string_pretty(&v).ok()
}

enum XmlTok<'a> {
    Open {
        name: &'a str,
        raw: &'a str,
        self_closing: bool,
    },
    Close {
        name: &'a str,
    },
    Text(&'a str),
    Misc(&'a str),
}

fn xml_name_ok(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|c| c.is_alphabetic() || c == '_' || c == ':')
        && chars.all(|c| c.is_alphanumeric() || matches!(c, '_' | ':' | '-' | '.'))
}

fn xml_tokens(s: &str) -> Option<Vec<XmlTok<'_>>> {
    let mut out = Vec::new();
    let mut i = 0;
    let b = s.as_bytes();
    while i < b.len() {
        if b[i] != b'<' {
            let end = s[i..].find('<').map_or(s.len(), |p| i + p);
            let text = s[i..end].trim();
            if !text.is_empty() {
                out.push(XmlTok::Text(text));
            }
            i = end;
            continue;
        }
        let rest = &s[i..];
        let (end, tok) = if let Some(r) = rest.strip_prefix("<!--") {
            let e = r.find("-->")? + 4 + 3;
            (e, XmlTok::Misc(&rest[..e]))
        } else if let Some(r) = rest.strip_prefix("<![CDATA[") {
            let e = r.find("]]>")? + 9 + 3;
            (e, XmlTok::Text(&rest[..e]))
        } else if let Some(r) = rest.strip_prefix("<?") {
            let e = r.find("?>")? + 2 + 2;
            (e, XmlTok::Misc(&rest[..e]))
        } else if rest.starts_with("<!") {
            let e = rest.find('>')? + 1;
            (e, XmlTok::Misc(&rest[..e]))
        } else {
            // Tag: find the closing '>' outside attribute quotes.
            let mut q: Option<u8> = None;
            let mut e = None;
            for (k, &c) in rest.as_bytes().iter().enumerate().skip(1) {
                match (q, c) {
                    (Some(x), c) if c == x => q = None,
                    (Some(_), _) => {}
                    (None, b'"' | b'\'') => q = Some(c),
                    (None, b'<') => return None,
                    (None, b'>') => {
                        e = Some(k + 1);
                        break;
                    }
                    _ => {}
                }
            }
            let e = e?;
            let raw = &rest[..e];
            let inner = &raw[1..raw.len() - 1];
            if let Some(name) = inner.strip_prefix('/') {
                let name = name.trim();
                if !xml_name_ok(name) {
                    return None;
                }
                (e, XmlTok::Close { name })
            } else {
                let self_closing = inner.ends_with('/');
                let body = inner.trim_end_matches('/');
                let name = body.split(|c: char| c.is_whitespace()).next().unwrap_or("");
                if !xml_name_ok(name) {
                    return None;
                }
                (
                    e,
                    XmlTok::Open {
                        name,
                        raw,
                        self_closing,
                    },
                )
            }
        };
        out.push(tok);
        i += end;
    }
    Some(out)
}

/// Pretty-prints XML (2-space indent, text-only elements inline). `None` when the input is
/// not well-formed (unbalanced or mismatched tags, no root element, text outside the root).
pub fn pretty_xml(s: &str) -> Option<String> {
    let t = s.trim();
    if !t.starts_with('<') {
        return None;
    }
    let toks = xml_tokens(t)?;
    let mut stack: Vec<&str> = Vec::new();
    let mut lines: Vec<String> = Vec::new();
    let mut roots = 0;
    let mut k = 0;
    while k < toks.len() {
        let indent = "  ".repeat(stack.len());
        match &toks[k] {
            XmlTok::Open {
                name,
                raw,
                self_closing,
            } => {
                if stack.is_empty() {
                    roots += 1;
                }
                if *self_closing {
                    lines.push(format!("{indent}{raw}"));
                } else if let (Some(XmlTok::Text(text)), Some(XmlTok::Close { name: close })) =
                    (toks.get(k + 1), toks.get(k + 2))
                {
                    if close != name {
                        return None;
                    }
                    lines.push(format!("{indent}{raw}{text}</{name}>"));
                    k += 2;
                } else {
                    lines.push(format!("{indent}{raw}"));
                    stack.push(name);
                }
            }
            XmlTok::Close { name } => {
                if stack.pop() != Some(*name) {
                    return None;
                }
                lines.push(format!("{}</{name}>", "  ".repeat(stack.len())));
            }
            XmlTok::Text(text) => {
                if stack.is_empty() {
                    return None;
                }
                lines.push(format!("{indent}{text}"));
            }
            XmlTok::Misc(m) => lines.push(format!("{indent}{m}")),
        }
        k += 1;
    }
    (stack.is_empty() && roots == 1).then(|| lines.join("\n"))
}

static UUID_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(
        r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$",
    )
    .unwrap()
});

pub(crate) fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if s.is_empty() || !s.len().is_multiple_of(4) {
        return None;
    }
    let val = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        } as u32)
    };
    let bytes = s.as_bytes();
    let pad = bytes.iter().rev().take_while(|&&c| c == b'=').count();
    if pad > 2 || bytes[..bytes.len() - pad].contains(&b'=') {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for chunk in bytes.chunks(4) {
        let mut n = 0u32;
        let mut valid = 0;
        for &c in chunk {
            n <<= 6;
            if c != b'=' {
                n |= val(c)?;
                valid += 1;
            }
        }
        let decoded = [(n >> 16) as u8, (n >> 8) as u8, n as u8];
        out.extend_from_slice(&decoded[..valid - 1]);
    }
    Some(out)
}

fn base64_text(s: &str) -> Option<String> {
    let t = s.trim();
    if t.len() < 8
        || t.bytes().all(|b| b.is_ascii_alphanumeric()) && !t.ends_with('=') && t.len() < 16
    {
        return None;
    }
    let bytes = base64_decode(t)?;
    let text = String::from_utf8(bytes).ok()?;
    let printable = text
        .chars()
        .all(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'));
    (printable && !text.trim().is_empty()).then_some(text)
}

fn decoded_views(v: &DbValue) -> Vec<DecodedView> {
    let mut out = Vec::new();
    if let Some((unit, n)) = detect_unix_timestamp(v)
        && let Some(view) = ts_view(unit, n)
    {
        out.push(view);
    }
    match v {
        DbValue::Uuid(_) => out.push(DecodedView::Uuid),
        DbValue::Json(s) | DbValue::Text(s) => {
            if let Some(pretty) = pretty_json(s) {
                out.push(DecodedView::Json { pretty });
            } else if let Some(pretty) = pretty_xml(s) {
                out.push(DecodedView::Xml { pretty });
            } else if UUID_RE.is_match(s.trim()) {
                out.push(DecodedView::Uuid);
            } else if let Some(text) = base64_text(s) {
                out.push(DecodedView::Base64Text { text });
            }
        }
        _ => {}
    }
    out
}

pub fn inspect_row(
    cols: &[QueryColumn],
    row: &[DbValue],
    table: Option<&TableSchema>,
    masking: &MaskingPolicy,
) -> Vec<InspectorField> {
    cols.iter()
        .zip(row)
        .map(|(col, value)| {
            let table_col = table.and_then(|t| t.columns.iter().find(|c| c.name == col.name));
            let shown = masking.mask_for_display(&col.name, value);
            let masked = shown != *value;
            let fk = table
                .and_then(|t| t.foreign_keys.iter().find(|f| f.column == col.name))
                .filter(|_| !masked && !matches!(value, DbValue::Null))
                .map(|f| FkJump {
                    ref_table: f.ref_table.clone(),
                    ref_column: f.ref_column.clone(),
                    value: value.clone(),
                });
            InspectorField {
                column: col.name.clone(),
                type_name: if col.type_name.is_empty() {
                    table_col.map(|c| c.data_type.clone()).unwrap_or_default()
                } else {
                    col.type_name.clone()
                },
                comment: col
                    .comment
                    .clone()
                    .or_else(|| table_col.and_then(|c| c.comment.clone())),
                display: shown.to_display_string(),
                decoded: if masked {
                    Vec::new()
                } else {
                    decoded_views(value)
                },
                fk,
                masked,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use atelier_db_proto::{ColumnDef, ForeignKeyDef};

    #[test]
    fn unix_timestamps() {
        assert_eq!(
            detect_unix_timestamp(&DbValue::Int64(1_700_000_000)),
            Some((TsUnit::Seconds, 1_700_000_000))
        );
        assert_eq!(
            detect_unix_timestamp(&DbValue::Int64(1_700_000_000_123)),
            Some((TsUnit::Millis, 1_700_000_000_123))
        );
        assert_eq!(
            detect_unix_timestamp(&DbValue::Text("1700000000".into())),
            Some((TsUnit::Seconds, 1_700_000_000))
        );
        assert_eq!(
            detect_unix_timestamp(&DbValue::Int64(170_000_000_000)),
            None,
            "12 digits"
        );
        assert_eq!(detect_unix_timestamp(&DbValue::Int64(-1_700_000_000)), None);
        assert_eq!(
            detect_unix_timestamp(&DbValue::Text("17000000x0".into())),
            None
        );
        match ts_view(TsUnit::Seconds, 1_700_000_000).unwrap() {
            DecodedView::UnixTimestamp { utc, local, .. } => {
                assert_eq!(utc, "2023-11-14T22:13:20Z");
                assert!(local.starts_with("2023-11-1"));
            }
            other => panic!("{other:?}"),
        }
        match ts_view(TsUnit::Millis, 1_700_000_000_123).unwrap() {
            DecodedView::UnixTimestamp { utc, .. } => assert_eq!(utc, "2023-11-14T22:13:20.123Z"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn json_and_xml_pretty() {
        assert_eq!(
            pretty_json(r#"{"a":[1,2]}"#).unwrap(),
            "{\n  \"a\": [\n    1,\n    2\n  ]\n}"
        );
        assert_eq!(pretty_json("42"), None);
        assert_eq!(pretty_json("{bad"), None);
        let xml = r#"<?xml version="1.0"?><root a="x>y"><item id="1">hello</item><!-- c --><empty/><![CDATA[<raw>]]></root>"#;
        assert_eq!(
            pretty_xml(xml).unwrap(),
            "<?xml version=\"1.0\"?>\n<root a=\"x>y\">\n  <item id=\"1\">hello</item>\n  <!-- c -->\n  <empty/>\n  <![CDATA[<raw>]]>\n</root>"
        );
        for bad in [
            "<a><b></a></b>",
            "<a>",
            "<a></a><b></b>",
            "not xml",
            "<a>text</b>",
            "<1a></1a>",
            "<a><b</a>",
        ] {
            assert_eq!(pretty_xml(bad), None, "{bad}");
        }
    }

    #[test]
    fn base64_and_uuid_views() {
        assert_eq!(base64_decode("aGVsbG8gd29ybGQ=").unwrap(), b"hello world");
        for bad in ["====AAAA", "AAAA====AAAA", "AA=AAAAA", "A==="] {
            assert_eq!(base64_decode(bad), None, "{bad}");
        }
        assert_eq!(
            decoded_views(&DbValue::Text("aGVsbG8gd29ybGQ=".into())),
            vec![DecodedView::Base64Text {
                text: "hello world".into()
            }]
        );
        assert_eq!(
            decoded_views(&DbValue::Text(
                "550e8400-e29b-41d4-a716-446655440000".into()
            )),
            vec![DecodedView::Uuid]
        );
        assert!(decoded_views(&DbValue::Text("password".into())).is_empty());
    }

    #[test]
    fn inspect_row_with_fk_comment_and_masking() {
        let cols: Vec<QueryColumn> = ["id", "customer_id", "email", "created_at", "profile"]
            .iter()
            .map(|n| QueryColumn {
                name: (*n).into(),
                type_name: String::new(),
                comment: None,
            })
            .collect();
        let table = TableSchema {
            database: "main".into(),
            name: "orders".into(),
            engine: None,
            row_estimate: None,
            comment: None,
            columns: cols
                .iter()
                .map(|c| ColumnDef {
                    name: c.name.clone(),
                    data_type: "TEXT".into(),
                    nullable: true,
                    primary_key: c.name == "id",
                    default_expr: None,
                    comment: (c.name == "created_at").then(|| "秒级时间戳".to_string()),
                })
                .collect(),
            indexes: vec![],
            foreign_keys: vec![ForeignKeyDef {
                name: "fk".into(),
                column: "customer_id".into(),
                ref_table: "customers".into(),
                ref_column: "id".into(),
            }],
        };
        let row = vec![
            DbValue::Int64(1),
            DbValue::Int64(7),
            DbValue::Text("bob@example.com".into()),
            DbValue::Int64(1_700_000_000),
            DbValue::Json(r#"{"vip":true}"#.into()),
        ];
        let fields = inspect_row(&cols, &row, Some(&table), &MaskingPolicy::enabled());
        assert_eq!(fields[1].fk.as_ref().unwrap().ref_table, "customers");
        assert_eq!(fields[1].fk.as_ref().unwrap().value, DbValue::Int64(7));
        assert!(fields[2].masked);
        assert_eq!(fields[2].display, "b***@example.com");
        assert!(fields[2].decoded.is_empty());
        assert_eq!(fields[3].comment.as_deref(), Some("秒级时间戳"));
        assert!(matches!(
            fields[3].decoded[0],
            DecodedView::UnixTimestamp {
                unit: TsUnit::Seconds,
                ..
            }
        ));
        assert!(matches!(fields[4].decoded[0], DecodedView::Json { .. }));
        assert_eq!(fields[0].type_name, "TEXT");
        let plain = inspect_row(&cols, &row, None, &MaskingPolicy::default());
        assert!(!plain[2].masked);
        assert_eq!(plain[2].display, "bob@example.com");
    }
}
