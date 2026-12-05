//! BSON → `DbValue` (plan §3.10, §2.5) and document lists → result tables.
//!
//! Lossless by construction: every row carries a trailing `$doc` column with the document's
//! canonical Extended JSON, so ObjectId / DateTime / Decimal128 (with its scale) / Binary
//! subtypes survive even where a grid cell has to simplify.

use atelier_db_proto::{DbValue, QueryColumn};
use drv_common::values;
use mongodb::bson::spec::BinarySubtype;
use mongodb::bson::{Bson, Document};

/// Name of the trailing column holding the whole document as canonical EJSON.
pub const DOC_COLUMN: &str = "$doc";

#[derive(Clone, Debug)]
pub struct Table {
    pub columns: Vec<QueryColumn>,
    pub rows: Vec<Vec<DbValue>>,
}

/// MongoDB `$type` alias of a value.
pub fn type_name(b: &Bson) -> &'static str {
    match b {
        Bson::Double(_) => "double",
        Bson::String(_) => "string",
        Bson::Document(_) => "object",
        Bson::Array(_) => "array",
        Bson::Binary(_) => "binData",
        Bson::Undefined => "undefined",
        Bson::ObjectId(_) => "objectId",
        Bson::Boolean(_) => "bool",
        Bson::DateTime(_) => "date",
        Bson::Null => "null",
        Bson::RegularExpression(_) => "regex",
        Bson::DbPointer(_) => "dbPointer",
        Bson::JavaScriptCode(_) => "javascript",
        Bson::Symbol(_) => "symbol",
        Bson::JavaScriptCodeWithScope(_) => "javascriptWithScope",
        Bson::Int32(_) => "int",
        Bson::Timestamp(_) => "timestamp",
        Bson::Int64(_) => "long",
        Bson::Decimal128(_) => "decimal",
        Bson::MinKey => "minKey",
        Bson::MaxKey => "maxKey",
    }
}

pub fn canonical_json(b: &Bson) -> String {
    b.clone().into_canonical_extjson().to_string()
}

pub fn relaxed_json(b: &Bson) -> String {
    b.clone().into_relaxed_extjson().to_string()
}

pub fn doc_canonical(d: &Document) -> String {
    canonical_json(&Bson::Document(d.clone()))
}

pub fn doc_relaxed(d: &Document) -> String {
    relaxed_json(&Bson::Document(d.clone()))
}

/// Decimal128 text (`to_string()`, which may use exponent notation such as `1.23E+5`) rewritten
/// without exponent while keeping the exact scale: `1.23E+5` → `123000`, `1.0E-3` → `0.0010`.
/// `None` for NaN / ±Infinity.
pub fn plain_decimal(s: &str) -> Option<String> {
    let lower = s.to_ascii_lowercase();
    if lower.contains("nan") || lower.contains("inf") {
        return None;
    }
    let (mantissa, exp) = match lower.split_once('e') {
        Some((m, e)) => (m, e.parse::<i64>().ok()?),
        None => return Some(s.to_string()),
    };
    let (neg, mantissa) = match mantissa.strip_prefix('-') {
        Some(m) => (true, m),
        None => (false, mantissa.strip_prefix('+').unwrap_or(mantissa)),
    };
    let (int_part, frac_part) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let digits = format!("{int_part}{frac_part}");
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let scale = frac_part.len() as i64 - exp;
    let body = if scale <= 0 {
        let zeros = usize::try_from(-scale).ok()?;
        let s = format!("{digits}{}", "0".repeat(zeros));
        let trimmed = s.trim_start_matches('0');
        if trimmed.is_empty() {
            "0".to_string()
        } else {
            trimmed.to_string()
        }
    } else {
        let scale = usize::try_from(scale).ok()?;
        let padded = if digits.len() <= scale {
            format!("{}{digits}", "0".repeat(scale - digits.len() + 1))
        } else {
            digits
        };
        let (i, f) = padded.split_at(padded.len() - scale);
        let i = i.trim_start_matches('0');
        format!("{}.{f}", if i.is_empty() { "0" } else { i })
    };
    Some(if neg { format!("-{body}") } else { body })
}

/// Plan §3.10 mapping table.
pub fn to_db_value(b: &Bson) -> DbValue {
    match b {
        Bson::ObjectId(oid) => DbValue::BsonObjectId(oid.to_hex()),
        Bson::DateTime(dt) => values::fmt_timestamp_utc_millis(dt.timestamp_millis())
            .map(DbValue::Timestamp)
            .unwrap_or_else(|| DbValue::Json(canonical_json(b))),
        Bson::Decimal128(d) => plain_decimal(&d.to_string())
            .map(DbValue::Decimal)
            .unwrap_or_else(|| DbValue::Json(canonical_json(b))),
        Bson::Int32(i) => DbValue::Int64(i64::from(*i)),
        Bson::Int64(i) => DbValue::Int64(*i),
        Bson::Double(f) => DbValue::Float64(*f),
        Bson::String(s) => DbValue::Text(s.clone()),
        Bson::Boolean(v) => DbValue::Bool(*v),
        Bson::Null => DbValue::Null,
        Bson::Binary(bin) => match (bin.subtype, <[u8; 16]>::try_from(bin.bytes.as_slice())) {
            (BinarySubtype::Uuid, Ok(raw)) => DbValue::Uuid(values::fmt_uuid(&raw)),
            _ => DbValue::Bytes(bin.bytes.clone()),
        },
        Bson::Array(items) => DbValue::Array(items.iter().map(to_db_value).collect()),
        Bson::Document(_) => DbValue::Json(relaxed_json(b)),
        _ => DbValue::Json(canonical_json(b)),
    }
}

/// Top-level keys of all documents in first-seen order, `_id` first.
pub fn column_union<'a>(docs: impl IntoIterator<Item = &'a Document>) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    let mut has_id = false;
    for d in docs {
        for k in d.keys() {
            if k == "_id" {
                has_id = true;
            } else if !names.iter().any(|n| n == k) {
                names.push(k.clone());
            }
        }
    }
    if has_id {
        names.insert(0, "_id".to_string());
    }
    names
}

/// Documents → table: union columns (type = first non-null BSON type, `mixed` when they
/// differ) plus the trailing `$doc` (`ejson`) column. Missing fields are `Null`.
pub fn docs_table(docs: &[Document]) -> Table {
    let names = column_union(docs);
    let mut columns: Vec<QueryColumn> = names
        .iter()
        .map(|n| {
            let mut ty: Option<&str> = None;
            for d in docs {
                match d.get(n) {
                    None | Some(Bson::Null) => {}
                    Some(v) => match ty {
                        None => ty = Some(type_name(v)),
                        Some(t) if t != type_name(v) => {
                            ty = Some("mixed");
                            break;
                        }
                        _ => {}
                    },
                }
            }
            QueryColumn {
                name: n.clone(),
                type_name: ty.unwrap_or("null").to_string(),
                comment: None,
            }
        })
        .collect();
    columns.push(QueryColumn {
        name: DOC_COLUMN.into(),
        type_name: "ejson".into(),
        comment: Some("canonical Extended JSON of the whole document".into()),
    });
    let rows = docs.iter().map(|d| doc_row(&names, d)).collect();
    Table { columns, rows }
}

pub fn doc_row(names: &[String], d: &Document) -> Vec<DbValue> {
    let mut row: Vec<DbValue> = names
        .iter()
        .map(|n| d.get(n).map(to_db_value).unwrap_or(DbValue::Null))
        .collect();
    row.push(DbValue::Json(doc_canonical(d)));
    row
}

/// Approximate encoded size of a document row, for the page byte budget.
pub fn doc_size(d: &Document) -> usize {
    // Cells plus the `$doc` copy: roughly twice the BSON size (+ JSON overhead).
    let mut buf = Vec::new();
    d.to_writer(&mut buf).map(|_| buf.len()).unwrap_or(1024) * 3
}

#[cfg(test)]
mod tests {
    use super::*;
    use mongodb::bson::{Binary, DateTime, Decimal128, Timestamp, doc, oid::ObjectId};

    #[test]
    fn plain_decimal_keeps_scale() {
        for (input, expected) in [
            ("123.4500", "123.4500"),
            ("0", "0"),
            ("-0.10", "-0.10"),
            ("1.23E+5", "123000"),
            ("1E+3", "1000"),
            ("0E+3", "0"),
            ("1E-10", "0.0000000001"),
            ("1.000E-7", "0.0000001000"),
            ("-1.5E-2", "-0.015"),
            (
                "12345678901234567890123456789012345E-10",
                "1234567890123456789012345.6789012345",
            ),
        ] {
            assert_eq!(plain_decimal(input).as_deref(), Some(expected), "{input}");
        }
        assert_eq!(plain_decimal("NaN"), None);
        assert_eq!(plain_decimal("-Infinity"), None);
    }

    #[test]
    fn bson_to_db_value_mapping() {
        let oid = ObjectId::parse_str("65a1b2c3d4e5f60718293a4b").unwrap();
        assert_eq!(
            to_db_value(&Bson::ObjectId(oid)),
            DbValue::BsonObjectId("65a1b2c3d4e5f60718293a4b".into())
        );
        assert_eq!(
            to_db_value(&Bson::DateTime(DateTime::from_millis(1_700_000_000_123))),
            DbValue::Timestamp("2023-11-14T22:13:20.123000Z".into())
        );
        let dec: Decimal128 = "123.4500".parse().unwrap();
        assert_eq!(
            to_db_value(&Bson::Decimal128(dec)),
            DbValue::Decimal("123.4500".into())
        );
        let big: Decimal128 = "1.23E+5".parse().unwrap();
        assert_eq!(
            to_db_value(&Bson::Decimal128(big)),
            DbValue::Decimal("123000".into())
        );
        let nan: Decimal128 = "NaN".parse().unwrap();
        assert_eq!(
            to_db_value(&Bson::Decimal128(nan)),
            DbValue::Json(r#"{"$numberDecimal":"NaN"}"#.into())
        );
        assert_eq!(to_db_value(&Bson::Int32(7)), DbValue::Int64(7));
        assert_eq!(to_db_value(&Bson::Int64(-7)), DbValue::Int64(-7));
        assert_eq!(to_db_value(&Bson::Double(0.5)), DbValue::Float64(0.5));
        assert_eq!(
            to_db_value(&Bson::String("文".into())),
            DbValue::Text("文".into())
        );
        assert_eq!(to_db_value(&Bson::Boolean(true)), DbValue::Bool(true));
        assert_eq!(to_db_value(&Bson::Null), DbValue::Null);
        let uuid_bytes = [
            0x55, 0x0e, 0x84, 0x00, 0xe2, 0x9b, 0x41, 0xd4, 0xa7, 0x16, 0x44, 0x66, 0x55, 0x44,
            0x00, 0x00,
        ];
        let uuid = Binary {
            subtype: BinarySubtype::Uuid,
            bytes: uuid_bytes.to_vec(),
        };
        assert_eq!(
            to_db_value(&Bson::Binary(uuid)),
            DbValue::Uuid("550e8400-e29b-41d4-a716-446655440000".into())
        );
        let generic = Binary {
            subtype: BinarySubtype::Generic,
            bytes: vec![1, 2, 3],
        };
        assert_eq!(
            to_db_value(&Bson::Binary(generic)),
            DbValue::Bytes(vec![1, 2, 3])
        );
        assert_eq!(
            to_db_value(&Bson::Array(vec![Bson::Int32(1), Bson::Null])),
            DbValue::Array(vec![DbValue::Int64(1), DbValue::Null])
        );
        assert_eq!(
            to_db_value(&Bson::Document(
                doc! {"a": 1i64, "d": DateTime::from_millis(0)}
            )),
            DbValue::Json(r#"{"a":1,"d":{"$date":"1970-01-01T00:00:00Z"}}"#.into())
        );
        assert_eq!(
            to_db_value(&Bson::Timestamp(Timestamp {
                time: 5,
                increment: 1
            })),
            DbValue::Json(r#"{"$timestamp":{"t":5,"i":1}}"#.into())
        );
        assert_eq!(
            to_db_value(&Bson::MinKey),
            DbValue::Json(r#"{"$minKey":1}"#.into())
        );
    }

    #[test]
    fn doc_column_round_trips_losslessly() {
        let original = doc! {
            "_id": ObjectId::parse_str("65a1b2c3d4e5f60718293a4b").unwrap(),
            "at": DateTime::from_millis(1_700_000_000_123),
            "price": Bson::Decimal128("123.4500".parse().unwrap()),
            "uid": Binary { subtype: BinarySubtype::Uuid, bytes: vec![7; 16] },
            "n32": 5i32,
            "n64": 5i64,
            "nested": { "x": [1.5, "s"] },
        };
        let table = docs_table(std::slice::from_ref(&original));
        let DbValue::Json(ejson) = table.rows[0].last().unwrap() else {
            panic!()
        };
        assert!(ejson.contains(r#""$numberDecimal":"123.4500""#));
        let parsed: serde_json::Value = serde_json::from_str(ejson).unwrap();
        let back = Document::try_from(parsed.as_object().unwrap().clone()).unwrap();
        assert_eq!(back, original);
        assert_eq!(table.columns.last().unwrap().type_name, "ejson");
    }

    #[test]
    fn column_union_order() {
        let docs = vec![
            doc! {"name": "a", "_id": 1, "age": 3},
            doc! {"_id": 2, "email": "e", "name": Bson::Null},
            doc! {"_id": "x", "age": 4.5, "tags": ["t"]},
        ];
        assert_eq!(column_union(&docs), ["_id", "name", "age", "email", "tags"]);
        let t = docs_table(&docs);
        let names: Vec<&str> = t.columns.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, ["_id", "name", "age", "email", "tags", DOC_COLUMN]);
        let types: Vec<&str> = t.columns.iter().map(|c| c.type_name.as_str()).collect();
        assert_eq!(
            types,
            ["mixed", "string", "mixed", "string", "array", "ejson"]
        );
        assert_eq!(t.rows[1][2], DbValue::Null);
        assert_eq!(t.rows[1][1], DbValue::Null);
        assert_eq!(column_union(&[doc! {"b": 1, "a": 2}]), ["b", "a"]);
    }
}
