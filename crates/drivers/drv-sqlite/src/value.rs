//! SQLite storage values ↔ `DbValue` (plan §2.5, §3.5).
//!
//! Reading uses the column's declared type to refine the storage class: `BOOL*` integers become
//! `Bool`, `JSON*` text becomes compact `Json`, `DATE` / `TIME` / `DATETIME` / `TIMESTAMP` text
//! becomes `Date` / `Time` / `Timestamp` when it has the canonical shape. Anything else keeps its
//! storage class (`Int64`, `Float64`, `Text`, `Bytes`).

use atelier_db_proto::DbValue;
use rusqlite::types::{Value, ValueRef};
use std::fmt::Write as _;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeclKind {
    Bool,
    Json,
    Date,
    Time,
    Timestamp,
    Other,
}

/// Classifies a declared column type by its first word (`DATETIME`, `BOOLEAN`, `JSONB`, ...).
pub fn decl_kind(decl: Option<&str>) -> DeclKind {
    let Some(decl) = decl else {
        return DeclKind::Other;
    };
    let word: String = decl
        .trim()
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect::<String>()
        .to_ascii_uppercase();
    match word.as_str() {
        w if w.contains("BOOL") => DeclKind::Bool,
        w if w.starts_with("JSON") => DeclKind::Json,
        "DATETIME" | "TIMESTAMP" | "TIMESTAMPTZ" => DeclKind::Timestamp,
        "DATE" => DeclKind::Date,
        "TIME" | "TIMETZ" => DeclKind::Time,
        _ => DeclKind::Other,
    }
}

pub fn to_db_value(v: ValueRef<'_>, kind: DeclKind) -> DbValue {
    match v {
        ValueRef::Null => DbValue::Null,
        ValueRef::Integer(i) if kind == DeclKind::Bool => DbValue::Bool(i != 0),
        ValueRef::Integer(i) => DbValue::Int64(i),
        ValueRef::Real(f) => DbValue::Float64(f),
        ValueRef::Blob(b) => DbValue::Bytes(b.to_vec()),
        ValueRef::Text(t) => {
            let s = String::from_utf8_lossy(t);
            let refined = match kind {
                DeclKind::Json => compact_json(&s).map(DbValue::Json),
                DeclKind::Date => is_date(&s).then(|| DbValue::Date(s.to_string())),
                DeclKind::Time => is_time(&s).then(|| DbValue::Time(s.to_string())),
                DeclKind::Timestamp => canonical_timestamp(&s).map(DbValue::Timestamp),
                DeclKind::Bool | DeclKind::Other => None,
            };
            refined.unwrap_or_else(|| DbValue::Text(s.into_owned()))
        }
    }
}

/// Bind value for a `DbValue` (staged edits). Text-like variants bind as TEXT, `Bool` as 0/1,
/// out-of-range `UInt64` as decimal text, `Array` as its JSON text.
pub fn to_sql_value(v: &DbValue) -> Value {
    match v {
        DbValue::Null => Value::Null,
        DbValue::Bool(b) => Value::Integer(i64::from(*b)),
        DbValue::Int64(i) => Value::Integer(*i),
        DbValue::UInt64(u) => i64::try_from(*u)
            .map(Value::Integer)
            .unwrap_or_else(|_| Value::Text(u.to_string())),
        DbValue::Float64(f) => Value::Real(*f),
        DbValue::Bytes(b) => Value::Blob(b.clone()),
        DbValue::Array(_) => Value::Text(v.to_json_value().to_string()),
        DbValue::Decimal(s)
        | DbValue::Text(s)
        | DbValue::Date(s)
        | DbValue::Time(s)
        | DbValue::Timestamp(s)
        | DbValue::Uuid(s)
        | DbValue::Json(s)
        | DbValue::BsonObjectId(s) => Value::Text(s.clone()),
    }
}

/// SQLite literal for display only (dry-run previews); execution always binds parameters.
pub fn literal(v: &DbValue) -> String {
    match to_sql_value(v) {
        Value::Null => "NULL".into(),
        Value::Integer(i) => i.to_string(),
        Value::Real(f) if f.is_finite() => format!("{f:?}"),
        Value::Real(_) => "NULL".into(),
        Value::Text(s) => quote_text(&s),
        Value::Blob(b) => {
            let mut out = String::with_capacity(b.len() * 2 + 3);
            out.push_str("X'");
            for byte in b {
                let _ = write!(out, "{byte:02X}");
            }
            out.push('\'');
            out
        }
    }
}

pub fn quote_text(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// `"ident"` with embedded quotes doubled.
pub fn quote_ident(s: &str) -> String {
    format!("\"{}\"", s.replace('"', "\"\""))
}

/// The other textual spelling SQLite users commonly store for a canonical timestamp
/// (`YYYY-MM-DD HH:MM:SS…` for `YYYY-MM-DDTHH:MM:SS…`), used to match old values in staged edits.
pub fn timestamp_space_form(canonical: &str) -> Option<String> {
    (canonical.len() > 10 && canonical.as_bytes()[10] == b'T')
        .then(|| format!("{} {}", &canonical[..10], &canonical[11..]))
}

fn all_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn is_date(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && all_digits(&s[0..4])
        && all_digits(&s[5..7])
        && all_digits(&s[8..10])
}

/// `HH:MM:SS` with an optional `.digits` fraction.
fn is_time(s: &str) -> bool {
    let (hms, frac) = s.split_once('.').unwrap_or((s, "1"));
    let b = hms.as_bytes();
    b.len() == 8
        && b[2] == b':'
        && b[5] == b':'
        && all_digits(&hms[0..2])
        && all_digits(&hms[3..5])
        && all_digits(&hms[6..8])
        && all_digits(frac)
}

/// `YYYY-MM-DD[ T]HH:MM:SS[.f…][Z|±HH:MM]` → same text with a `T` separator; `None` otherwise.
fn canonical_timestamp(s: &str) -> Option<String> {
    if s.len() < 19 || !s.is_char_boundary(10) || !is_date(&s[..10]) {
        return None;
    }
    if !matches!(s.as_bytes()[10], b' ' | b'T') {
        return None;
    }
    let rest = &s[11..];
    let (time, zone) = match rest.find(['Z', '+', '-']) {
        Some(i) => rest.split_at(i),
        None => (rest, ""),
    };
    let zone_ok = match zone.as_bytes() {
        [] | [b'Z'] => true,
        [b'+' | b'-', ..] => {
            let z = &zone[1..];
            z.len() == 5 && z.as_bytes()[2] == b':' && all_digits(&z[..2]) && all_digits(&z[3..])
        }
        _ => false,
    };
    (is_time(time) && zone_ok).then(|| format!("{}T{rest}", &s[..10]))
}

/// Validates JSON and strips insignificant whitespace without re-encoding (numbers keep their
/// exact text). `None` when the text is not valid JSON.
fn compact_json(s: &str) -> Option<String> {
    serde_json::from_str::<serde_json::Value>(s).ok()?;
    let mut out = String::with_capacity(s.len());
    let (mut in_str, mut escaped) = (false, false);
    for c in s.chars() {
        if in_str {
            out.push(c);
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_str = false;
            }
        } else if c == '"' {
            in_str = true;
            out.push(c);
        } else if !c.is_ascii_whitespace() {
            out.push(c);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decl_kinds() {
        assert_eq!(decl_kind(Some("BOOLEAN")), DeclKind::Bool);
        assert_eq!(decl_kind(Some("bool")), DeclKind::Bool);
        assert_eq!(decl_kind(Some("json")), DeclKind::Json);
        assert_eq!(decl_kind(Some("JSONB")), DeclKind::Json);
        assert_eq!(decl_kind(Some("DATETIME")), DeclKind::Timestamp);
        assert_eq!(decl_kind(Some("timestamp(3)")), DeclKind::Timestamp);
        assert_eq!(decl_kind(Some("DATE")), DeclKind::Date);
        assert_eq!(decl_kind(Some("TIME")), DeclKind::Time);
        assert_eq!(decl_kind(Some("INTEGER")), DeclKind::Other);
        assert_eq!(decl_kind(Some("")), DeclKind::Other);
        assert_eq!(decl_kind(None), DeclKind::Other);
    }

    #[test]
    fn refines_by_declared_type() {
        use DeclKind::*;
        assert_eq!(to_db_value(ValueRef::Integer(1), Bool), DbValue::Bool(true));
        assert_eq!(
            to_db_value(ValueRef::Integer(0), Bool),
            DbValue::Bool(false)
        );
        assert_eq!(to_db_value(ValueRef::Integer(7), Other), DbValue::Int64(7));
        assert_eq!(
            to_db_value(ValueRef::Real(1.5), Bool),
            DbValue::Float64(1.5)
        );
        assert_eq!(
            to_db_value(
                ValueRef::Text(b"{ \"a\" : [1, 2.50],\n \"b c\": \"x y\" }"),
                Json
            ),
            DbValue::Json(r#"{"a":[1,2.50],"b c":"x y"}"#.into())
        );
        assert_eq!(
            to_db_value(ValueRef::Text(b"{not json"), Json),
            DbValue::Text("{not json".into())
        );
        assert_eq!(
            to_db_value(ValueRef::Text(b"2024-01-15 10:23:45"), Timestamp),
            DbValue::Timestamp("2024-01-15T10:23:45".into())
        );
        assert_eq!(
            to_db_value(ValueRef::Text(b"2024-01-15T10:23:45.123+08:00"), Timestamp),
            DbValue::Timestamp("2024-01-15T10:23:45.123+08:00".into())
        );
        assert_eq!(
            to_db_value(ValueRef::Text(b"2024-01-15 10:23:45Z"), Timestamp),
            DbValue::Timestamp("2024-01-15T10:23:45Z".into())
        );
        assert_eq!(
            to_db_value(ValueRef::Text(b"yesterday"), Timestamp),
            DbValue::Text("yesterday".into())
        );
        assert_eq!(
            to_db_value(ValueRef::Text(b"2024-02-30"), Date),
            DbValue::Date("2024-02-30".into())
        );
        assert_eq!(
            to_db_value(ValueRef::Text(b"12:00:01.5"), Time),
            DbValue::Time("12:00:01.5".into())
        );
        assert_eq!(
            to_db_value(ValueRef::Text(b"12:00"), Time),
            DbValue::Text("12:00".into())
        );
        assert_eq!(
            to_db_value(ValueRef::Blob(&[0, 255]), Json),
            DbValue::Bytes(vec![0, 255])
        );
        assert_eq!(to_db_value(ValueRef::Null, Bool), DbValue::Null);
    }

    #[test]
    fn bind_values_and_literals() {
        assert_eq!(to_sql_value(&DbValue::Bool(true)), Value::Integer(1));
        assert_eq!(
            to_sql_value(&DbValue::UInt64(u64::MAX)),
            Value::Text(u64::MAX.to_string())
        );
        assert_eq!(to_sql_value(&DbValue::UInt64(3)), Value::Integer(3));
        assert_eq!(
            to_sql_value(&DbValue::Decimal("10.50".into())),
            Value::Text("10.50".into())
        );
        assert_eq!(literal(&DbValue::Text("it's".into())), "'it''s'");
        assert_eq!(literal(&DbValue::Bytes(vec![0xab, 1])), "X'AB01'");
        assert_eq!(literal(&DbValue::Float64(2.0)), "2.0");
        assert_eq!(literal(&DbValue::Null), "NULL");
        assert_eq!(quote_ident("a\"b"), "\"a\"\"b\"");
        assert_eq!(
            timestamp_space_form("2024-01-15T10:23:45").as_deref(),
            Some("2024-01-15 10:23:45")
        );
    }
}
