//! ClickHouse type strings and `JSONCompactEachRow` values → canonical [`DbValue`] (plan §3.8).

use atelier_db_proto::DbValue;
use serde_json::Value as Json;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChType {
    /// Int8..Int64, UInt8..UInt32 (64-bit values arrive quoted).
    Int,
    UInt64,
    /// (U)Int128 / (U)Int256 → `Decimal`.
    BigInt,
    Float,
    Decimal,
    String,
    Date,
    DateTime,
    Uuid,
    Bool,
    Enum,
    Ip,
    Array(Box<ChType>),
    /// Map / Tuple / JSON / Object / Variant / Dynamic / Nested.
    Json,
    /// `Nothing` (type of a bare `NULL`).
    Nothing,
    Other,
}

/// `Name(args)` → `Some(args)` when the outer name is `name`.
fn unwrap<'a>(s: &'a str, name: &str) -> Option<&'a str> {
    s.strip_prefix(name)?
        .strip_prefix('(')?
        .strip_suffix(')')
        .map(str::trim)
}

/// Splits top-level comma-separated type arguments (respects nesting and quotes).
pub fn split_args(s: &str) -> Vec<&str> {
    let (mut out, mut depth, mut start, mut quote) = (Vec::new(), 0i32, 0usize, false);
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'\\' if quote => i += 1,
            b'\'' => quote = !quote,
            b'(' if !quote => depth += 1,
            b')' if !quote => depth -= 1,
            b',' if !quote && depth == 0 => {
                out.push(s[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    out.push(s[start..].trim());
    out
}

/// `true` when values may be NULL (`Nullable(…)`, also inside `LowCardinality`).
pub fn is_nullable(ty: &str) -> bool {
    let ty = ty.trim();
    if let Some(inner) = unwrap(ty, "LowCardinality") {
        return is_nullable(inner);
    }
    ty.starts_with("Nullable(") || ty == "Nothing"
}

pub fn parse_type(ty: &str) -> ChType {
    let ty = ty.trim();
    for wrapper in ["Nullable", "LowCardinality"] {
        if let Some(inner) = unwrap(ty, wrapper) {
            return parse_type(inner);
        }
    }
    if let Some(inner) = unwrap(ty, "SimpleAggregateFunction") {
        return split_args(inner)
            .get(1)
            .map_or(ChType::Other, |t| parse_type(t));
    }
    if let Some(inner) = unwrap(ty, "Array") {
        return ChType::Array(Box::new(parse_type(inner)));
    }
    let name = ty.split('(').next().unwrap_or(ty).trim();
    match name {
        "Int8" | "Int16" | "Int32" | "Int64" | "UInt8" | "UInt16" | "UInt32" => ChType::Int,
        "UInt64" => ChType::UInt64,
        "Int128" | "Int256" | "UInt128" | "UInt256" => ChType::BigInt,
        "Float32" | "Float64" | "BFloat16" => ChType::Float,
        "Decimal" | "Decimal32" | "Decimal64" | "Decimal128" | "Decimal256" => ChType::Decimal,
        "String" | "FixedString" => ChType::String,
        "Date" | "Date32" => ChType::Date,
        "DateTime" | "DateTime32" | "DateTime64" => ChType::DateTime,
        "UUID" => ChType::Uuid,
        "Bool" | "Boolean" => ChType::Bool,
        "Enum" | "Enum8" | "Enum16" => ChType::Enum,
        "IPv4" | "IPv6" => ChType::Ip,
        "Map" | "Tuple" | "JSON" | "Object" | "Variant" | "Dynamic" | "Nested" => ChType::Json,
        "Nothing" => ChType::Nothing,
        _ => ChType::Other,
    }
}

/// `2024-01-02 03:04:05[.fff]` → `2024-01-02T03:04:05[.ffffff]` (fractions shorter than 6
/// digits are padded; DateTime64(7..9) keeps its extra digits).
pub fn fmt_datetime(s: &str) -> String {
    let s = s.replacen(' ', "T", 1);
    match s.split_once('.') {
        Some((head, frac)) if frac.len() < 6 && frac.bytes().all(|b| b.is_ascii_digit()) => {
            format!("{head}.{frac:0<6}")
        }
        _ => s,
    }
}

fn as_text(v: &Json) -> String {
    match v {
        Json::String(s) => s.clone(),
        other => other.to_string(),
    }
}

fn generic(v: Json) -> DbValue {
    match v {
        Json::Null => DbValue::Null,
        Json::Bool(b) => DbValue::Bool(b),
        Json::Number(n) => n
            .as_i64()
            .map(DbValue::Int64)
            .or_else(|| n.as_u64().map(DbValue::UInt64))
            .unwrap_or_else(|| DbValue::Float64(n.as_f64().unwrap_or(f64::NAN))),
        Json::String(s) => DbValue::Text(s),
        other => DbValue::Json(other.to_string()),
    }
}

pub fn to_db_value(ty: &ChType, v: Json) -> DbValue {
    if v.is_null() {
        return DbValue::Null;
    }
    match ty {
        ChType::Int => match as_text(&v).parse() {
            Ok(i) => DbValue::Int64(i),
            Err(_) => generic(v),
        },
        ChType::UInt64 => match as_text(&v).parse() {
            Ok(u) => DbValue::UInt64(u),
            Err(_) => generic(v),
        },
        ChType::BigInt | ChType::Decimal => DbValue::Decimal(as_text(&v)),
        ChType::Float => match &v {
            Json::Number(n) => DbValue::Float64(n.as_f64().unwrap_or(f64::NAN)),
            Json::String(s) => s
                .parse()
                .map_or_else(|_| DbValue::Text(s.clone()), DbValue::Float64),
            _ => generic(v),
        },
        ChType::String | ChType::Enum | ChType::Ip => DbValue::Text(as_text(&v)),
        ChType::Date => DbValue::Date(as_text(&v)),
        ChType::DateTime => DbValue::Timestamp(fmt_datetime(&as_text(&v))),
        ChType::Uuid => DbValue::Uuid(as_text(&v).to_ascii_lowercase()),
        ChType::Bool => match v {
            Json::Bool(b) => DbValue::Bool(b),
            Json::Number(n) => DbValue::Bool(n.as_i64() != Some(0)),
            other => generic(other),
        },
        ChType::Array(inner) => match v {
            Json::Array(items) => {
                DbValue::Array(items.into_iter().map(|x| to_db_value(inner, x)).collect())
            }
            other => generic(other),
        },
        ChType::Json => DbValue::Json(match v {
            Json::String(s) => s,
            other => other.to_string(),
        }),
        ChType::Nothing => DbValue::Null,
        ChType::Other => generic(v),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn type_strings() {
        assert_eq!(parse_type("Nullable(Int32)"), ChType::Int);
        assert_eq!(
            parse_type("LowCardinality(Nullable(String))"),
            ChType::String
        );
        assert_eq!(
            parse_type("Array(Nullable(UInt64))"),
            ChType::Array(Box::new(ChType::UInt64))
        );
        assert_eq!(
            parse_type("Array(Array(LowCardinality(String)))"),
            ChType::Array(Box::new(ChType::Array(Box::new(ChType::String))))
        );
        assert_eq!(parse_type("Decimal(18, 4)"), ChType::Decimal);
        assert_eq!(parse_type("Decimal128(6)"), ChType::Decimal);
        assert_eq!(
            parse_type("DateTime64(3, 'Asia/Shanghai')"),
            ChType::DateTime
        );
        assert_eq!(parse_type("DateTime('UTC')"), ChType::DateTime);
        assert_eq!(parse_type("Int128"), ChType::BigInt);
        assert_eq!(parse_type("UInt256"), ChType::BigInt);
        assert_eq!(parse_type("FixedString(16)"), ChType::String);
        assert_eq!(parse_type("Enum8('a' = 1, 'b,(c)' = 2)"), ChType::Enum);
        assert_eq!(parse_type("Map(String, Array(UInt8))"), ChType::Json);
        assert_eq!(parse_type("Tuple(a Int32, b String)"), ChType::Json);
        assert_eq!(
            parse_type("SimpleAggregateFunction(sum, UInt64)"),
            ChType::UInt64
        );
        assert_eq!(parse_type("Nullable(Nothing)"), ChType::Nothing);
        assert_eq!(parse_type("IPv6"), ChType::Ip);
        assert_eq!(parse_type("IntervalSecond"), ChType::Other);
        assert!(is_nullable("Nullable(String)"));
        assert!(is_nullable("LowCardinality(Nullable(String))"));
        assert!(!is_nullable("Array(Nullable(String))"));
        assert_eq!(
            split_args("sum, Map(String, Tuple(a, b)), 'x,y'"),
            vec!["sum", "Map(String, Tuple(a, b))", "'x,y'"]
        );
    }

    #[test]
    fn row_values() {
        let t = |s: &str| parse_type(s);
        let cases = vec![
            (t("Int32"), json!(-5), DbValue::Int64(-5)),
            (
                t("Int64"),
                json!("-9223372036854775808"),
                DbValue::Int64(i64::MIN),
            ),
            (
                t("UInt32"),
                json!(4294967295u64),
                DbValue::Int64(4_294_967_295),
            ),
            (
                t("UInt64"),
                json!("18446744073709551615"),
                DbValue::UInt64(u64::MAX),
            ),
            (
                t("Int128"),
                json!("-170141183460469231731687303715884105728"),
                DbValue::Decimal("-170141183460469231731687303715884105728".into()),
            ),
            (t("Float64"), json!(1.5), DbValue::Float64(1.5)),
            (
                t("Decimal(10, 2)"),
                json!("10.50"),
                DbValue::Decimal("10.50".into()),
            ),
            (t("Nullable(String)"), json!(null), DbValue::Null),
            (
                t("LowCardinality(String)"),
                json!("x"),
                DbValue::Text("x".into()),
            ),
            (
                t("Date"),
                json!("2024-03-09"),
                DbValue::Date("2024-03-09".into()),
            ),
            (
                t("DateTime"),
                json!("2024-03-09 07:05:03"),
                DbValue::Timestamp("2024-03-09T07:05:03".into()),
            ),
            (
                t("DateTime64(3)"),
                json!("2024-03-09 07:05:03.120"),
                DbValue::Timestamp("2024-03-09T07:05:03.120000".into()),
            ),
            (
                t("DateTime64(9)"),
                json!("2024-03-09 07:05:03.123456789"),
                DbValue::Timestamp("2024-03-09T07:05:03.123456789".into()),
            ),
            (
                t("UUID"),
                json!("550E8400-E29B-41D4-A716-446655440000"),
                DbValue::Uuid("550e8400-e29b-41d4-a716-446655440000".into()),
            ),
            (t("Bool"), json!(true), DbValue::Bool(true)),
            (t("Enum8('a' = 1)"), json!("a"), DbValue::Text("a".into())),
            (
                t("Array(Nullable(Int64))"),
                json!(["1", null]),
                DbValue::Array(vec![DbValue::Int64(1), DbValue::Null]),
            ),
            (
                t("Map(String, UInt64)"),
                json!({"k": "1"}),
                DbValue::Json(r#"{"k":"1"}"#.into()),
            ),
            (
                t("Tuple(Int32, String)"),
                json!([1, "a"]),
                DbValue::Json(r#"[1,"a"]"#.into()),
            ),
            (
                t("IPv4"),
                json!("10.0.0.1"),
                DbValue::Text("10.0.0.1".into()),
            ),
            (t("Nullable(Nothing)"), json!(null), DbValue::Null),
            (t("IntervalSecond"), json!(5), DbValue::Int64(5)),
        ];
        for (i, (ty, v, expected)) in cases.into_iter().enumerate() {
            assert_eq!(to_db_value(&ty, v), expected, "case #{i} {ty:?}");
        }
        assert!(
            matches!(to_db_value(&ChType::Float, json!("nan")), DbValue::Float64(f) if f.is_nan())
        );
    }
}
