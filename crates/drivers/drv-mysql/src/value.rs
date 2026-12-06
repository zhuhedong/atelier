//! `mysql_async::Value` × column metadata → canonical [`DbValue`] (plan §2.5 / §3.7), plus the
//! reverse mapping for bound parameters and display literals.
//!
//! Text-protocol results arrive as `Value::Bytes` for every type, so the column type decides.

use atelier_db_proto::DbValue;
use drv_common::values;
use mysql_async::consts::{ColumnFlags, ColumnType};
use mysql_async::{Column, Value};
use std::fmt::Write;

/// `character_set` 63 = `binary` (BLOB / BINARY / VARBINARY; numeric columns too).
pub const BINARY_CHARSET: u16 = 63;

fn f32_to_f64(f: f32) -> f64 {
    if f.is_finite() {
        f.to_string().parse().unwrap_or(f64::from(f))
    } else {
        f64::from(f)
    }
}

fn text_or_bytes(b: Vec<u8>) -> DbValue {
    match String::from_utf8(b) {
        Ok(s) => DbValue::Text(s),
        Err(e) => DbValue::Bytes(e.into_bytes()),
    }
}

fn parsed<T: std::str::FromStr>(b: &[u8], wrap: impl FnOnce(T) -> DbValue) -> Option<DbValue> {
    std::str::from_utf8(b).ok()?.trim().parse().ok().map(wrap)
}

fn fmt_time(neg: bool, days: u32, h: u8, m: u8, s: u8, us: u32) -> String {
    let t = values::fmt_time_parts(days * 24 + u32::from(h), m.into(), s.into(), us);
    if neg { format!("-{t}") } else { t }
}

pub fn to_db_value(col: &Column, v: Value) -> DbValue {
    use ColumnType::*;
    let ct = col.column_type();
    match v {
        Value::NULL => DbValue::Null,
        // The binary protocol may deliver `BIGINT UNSIGNED` as `Int` (raw 64 bits).
        Value::Int(i)
            if ct == MYSQL_TYPE_BIT
                || (ct == MYSQL_TYPE_LONGLONG
                    && col.flags().contains(ColumnFlags::UNSIGNED_FLAG)) =>
        {
            DbValue::UInt64(i as u64)
        }
        Value::Int(i) => DbValue::Int64(i),
        Value::UInt(u) if ct == MYSQL_TYPE_LONGLONG || ct == MYSQL_TYPE_BIT => DbValue::UInt64(u),
        Value::UInt(u) => i64::try_from(u).map_or(DbValue::UInt64(u), DbValue::Int64),
        Value::Float(f) => DbValue::Float64(f32_to_f64(f)),
        Value::Double(d) => DbValue::Float64(d),
        Value::Date(y, mo, d, h, mi, s, us) => {
            if matches!(ct, MYSQL_TYPE_DATE | MYSQL_TYPE_NEWDATE) {
                DbValue::Date(values::fmt_date_parts(y.into(), mo.into(), d.into()))
            } else {
                DbValue::Timestamp(values::fmt_timestamp_parts(
                    (y.into(), mo.into(), d.into()),
                    (h.into(), mi.into(), s.into(), us),
                ))
            }
        }
        Value::Time(neg, days, h, m, s, us) => DbValue::Time(fmt_time(neg, days, h, m, s, us)),
        Value::Bytes(b) => from_bytes(col, b),
    }
}

fn from_bytes(col: &Column, b: Vec<u8>) -> DbValue {
    use ColumnType::*;
    let unsigned = col.flags().contains(ColumnFlags::UNSIGNED_FLAG);
    let typed = match col.column_type() {
        MYSQL_TYPE_TINY | MYSQL_TYPE_SHORT | MYSQL_TYPE_LONG | MYSQL_TYPE_INT24
        | MYSQL_TYPE_YEAR => parsed(&b, DbValue::Int64),
        MYSQL_TYPE_LONGLONG if unsigned => parsed(&b, DbValue::UInt64),
        MYSQL_TYPE_LONGLONG => parsed(&b, DbValue::Int64),
        MYSQL_TYPE_FLOAT | MYSQL_TYPE_DOUBLE => parsed(&b, DbValue::Float64),
        MYSQL_TYPE_DECIMAL | MYSQL_TYPE_NEWDECIMAL => {
            String::from_utf8(b.clone()).ok().map(DbValue::Decimal)
        }
        MYSQL_TYPE_DATE | MYSQL_TYPE_NEWDATE => {
            String::from_utf8(b.clone()).ok().map(DbValue::Date)
        }
        MYSQL_TYPE_DATETIME
        | MYSQL_TYPE_DATETIME2
        | MYSQL_TYPE_TIMESTAMP
        | MYSQL_TYPE_TIMESTAMP2 => String::from_utf8(b.clone())
            .ok()
            .map(|s| DbValue::Timestamp(s.replacen(' ', "T", 1))),
        MYSQL_TYPE_TIME | MYSQL_TYPE_TIME2 => String::from_utf8(b.clone()).ok().map(DbValue::Time),
        MYSQL_TYPE_JSON => String::from_utf8(b.clone()).ok().map(DbValue::Json),
        MYSQL_TYPE_BIT if b.len() <= 8 => Some(DbValue::UInt64(
            b.iter().fold(0u64, |acc, x| (acc << 8) | u64::from(*x)),
        )),
        MYSQL_TYPE_NULL => Some(DbValue::Null),
        MYSQL_TYPE_GEOMETRY | MYSQL_TYPE_VECTOR => Some(DbValue::Bytes(b.clone())),
        _ if col.character_set() == BINARY_CHARSET => Some(DbValue::Bytes(b.clone())),
        _ => None,
    };
    typed.unwrap_or_else(|| text_or_bytes(b))
}

/// `QueryColumn.type_name`, e.g. `INT UNSIGNED`, `VARCHAR`, `VARBINARY`, `ENUM`.
pub fn type_name(col: &Column) -> String {
    use ColumnType::*;
    let flags = col.flags();
    let binary = col.character_set() == BINARY_CHARSET;
    let base = match col.column_type() {
        MYSQL_TYPE_TINY => "TINYINT",
        MYSQL_TYPE_SHORT => "SMALLINT",
        MYSQL_TYPE_INT24 => "MEDIUMINT",
        MYSQL_TYPE_LONG => "INT",
        MYSQL_TYPE_LONGLONG => "BIGINT",
        MYSQL_TYPE_FLOAT => "FLOAT",
        MYSQL_TYPE_DOUBLE => "DOUBLE",
        MYSQL_TYPE_DECIMAL | MYSQL_TYPE_NEWDECIMAL => "DECIMAL",
        MYSQL_TYPE_DATE | MYSQL_TYPE_NEWDATE => "DATE",
        MYSQL_TYPE_DATETIME | MYSQL_TYPE_DATETIME2 => "DATETIME",
        MYSQL_TYPE_TIMESTAMP | MYSQL_TYPE_TIMESTAMP2 => "TIMESTAMP",
        MYSQL_TYPE_TIME | MYSQL_TYPE_TIME2 => "TIME",
        MYSQL_TYPE_YEAR => "YEAR",
        MYSQL_TYPE_BIT => "BIT",
        MYSQL_TYPE_JSON => "JSON",
        MYSQL_TYPE_ENUM => "ENUM",
        MYSQL_TYPE_SET => "SET",
        MYSQL_TYPE_GEOMETRY => "GEOMETRY",
        MYSQL_TYPE_VECTOR => "VECTOR",
        MYSQL_TYPE_NULL => "NULL",
        _ if flags.contains(ColumnFlags::ENUM_FLAG) => "ENUM",
        _ if flags.contains(ColumnFlags::SET_FLAG) => "SET",
        MYSQL_TYPE_STRING => {
            if binary {
                "BINARY"
            } else {
                "CHAR"
            }
        }
        MYSQL_TYPE_VARCHAR | MYSQL_TYPE_VAR_STRING => {
            if binary {
                "VARBINARY"
            } else {
                "VARCHAR"
            }
        }
        MYSQL_TYPE_TINY_BLOB | MYSQL_TYPE_MEDIUM_BLOB | MYSQL_TYPE_LONG_BLOB | MYSQL_TYPE_BLOB => {
            if binary {
                "BLOB"
            } else {
                "TEXT"
            }
        }
        _ => "UNKNOWN",
    };
    if flags.contains(ColumnFlags::UNSIGNED_FLAG) && col.column_type().is_numeric_type() {
        format!("{base} UNSIGNED")
    } else {
        base.to_string()
    }
}

/// Bound-parameter form. Timestamps use a space separator and `+00:00` for `Z`.
pub fn to_my_value(v: &DbValue) -> Value {
    match v {
        DbValue::Null => Value::NULL,
        DbValue::Bool(b) => Value::Int(i64::from(*b)),
        DbValue::Int64(i) => Value::Int(*i),
        DbValue::UInt64(u) => Value::UInt(*u),
        DbValue::Float64(f) => Value::Double(*f),
        DbValue::Bytes(b) => Value::Bytes(b.clone()),
        DbValue::Timestamp(s) => Value::Bytes(mysql_timestamp(s).into_bytes()),
        DbValue::Array(_) => Value::Bytes(v.to_json_value().to_string().into_bytes()),
        DbValue::Decimal(s)
        | DbValue::Text(s)
        | DbValue::Date(s)
        | DbValue::Time(s)
        | DbValue::Uuid(s)
        | DbValue::Json(s)
        | DbValue::BsonObjectId(s) => Value::Bytes(s.clone().into_bytes()),
    }
}

fn mysql_timestamp(s: &str) -> String {
    let s = s.replacen('T', " ", 1);
    match s.strip_suffix('Z') {
        Some(rest) => format!("{rest}+00:00"),
        None => s,
    }
}

/// MySQL string literal for display (`\` and `'` escaped, NUL as `\0`).
pub fn quote_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("''"),
            '\0' => out.push_str("\\0"),
            c => out.push(c),
        }
    }
    out.push('\'');
    out
}

/// Display-only literal for staged-edit previews.
pub fn literal(v: &DbValue) -> String {
    match v {
        DbValue::Null => "NULL".into(),
        DbValue::Bool(b) => if *b { "TRUE" } else { "FALSE" }.into(),
        DbValue::Int64(i) => i.to_string(),
        DbValue::UInt64(u) => u.to_string(),
        DbValue::Float64(f) if f.is_finite() => f.to_string(),
        DbValue::Float64(f) => quote_string(&f.to_string()),
        DbValue::Bytes(b) => {
            let mut s = String::from("X'");
            for x in b {
                let _ = write!(s, "{x:02x}");
            }
            s.push('\'');
            s
        }
        DbValue::Timestamp(s) => quote_string(&mysql_timestamp(s)),
        DbValue::Array(_) => quote_string(&v.to_json_value().to_string()),
        DbValue::Decimal(s)
        | DbValue::Text(s)
        | DbValue::Date(s)
        | DbValue::Time(s)
        | DbValue::Uuid(s)
        | DbValue::Json(s)
        | DbValue::BsonObjectId(s) => quote_string(s),
    }
}

/// Lossy `Value` → string for metadata columns (information_schema, PROCESSLIST).
pub fn value_str(v: &Value) -> Option<String> {
    match v {
        Value::NULL => None,
        Value::Bytes(b) => Some(String::from_utf8_lossy(b).into_owned()),
        Value::Int(i) => Some(i.to_string()),
        Value::UInt(u) => Some(u.to_string()),
        Value::Float(f) => Some(f.to_string()),
        Value::Double(d) => Some(d.to_string()),
        other => Some(other.as_sql(true).trim_matches('\'').to_string()),
    }
}

pub fn value_u64(v: &Value) -> Option<u64> {
    match v {
        Value::UInt(u) => Some(*u),
        Value::Int(i) => u64::try_from(*i).ok(),
        other => value_str(other)?
            .trim()
            .parse::<f64>()
            .ok()
            .map(|f| f.max(0.0) as u64),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ColumnType::*;

    fn col(ct: ColumnType, flags: ColumnFlags, charset: u16) -> Column {
        Column::new(ct)
            .with_flags(flags)
            .with_character_set(charset)
    }

    fn plain(ct: ColumnType) -> Column {
        col(ct, ColumnFlags::empty(), 45)
    }

    fn bytes(s: &str) -> Value {
        Value::Bytes(s.as_bytes().to_vec())
    }

    #[test]
    fn value_by_column_type_table() {
        let unsigned = ColumnFlags::UNSIGNED_FLAG;
        let cases: Vec<(Column, Value, DbValue)> = vec![
            (plain(MYSQL_TYPE_LONG), Value::NULL, DbValue::Null),
            (plain(MYSQL_TYPE_LONG), Value::Int(-5), DbValue::Int64(-5)),
            (
                col(MYSQL_TYPE_LONG, unsigned, 63),
                Value::UInt(7),
                DbValue::Int64(7),
            ),
            (
                col(MYSQL_TYPE_LONGLONG, unsigned, 63),
                Value::UInt(u64::MAX),
                DbValue::UInt64(u64::MAX),
            ),
            (
                col(MYSQL_TYPE_LONGLONG, unsigned, 63),
                Value::Int(1001),
                DbValue::UInt64(1001),
            ),
            (
                col(MYSQL_TYPE_LONGLONG, unsigned, 63),
                Value::Int(-1),
                DbValue::UInt64(u64::MAX),
            ),
            (
                col(MYSQL_TYPE_LONGLONG, ColumnFlags::empty(), 63),
                Value::Int(-1),
                DbValue::Int64(-1),
            ),
            (
                plain(MYSQL_TYPE_FLOAT),
                Value::Float(0.1),
                DbValue::Float64(0.1),
            ),
            (
                plain(MYSQL_TYPE_DOUBLE),
                Value::Double(2.5),
                DbValue::Float64(2.5),
            ),
            (
                plain(MYSQL_TYPE_DATE),
                Value::Date(2024, 3, 9, 0, 0, 0, 0),
                DbValue::Date("2024-03-09".into()),
            ),
            (
                plain(MYSQL_TYPE_DATETIME),
                Value::Date(2024, 3, 9, 7, 5, 3, 120),
                DbValue::Timestamp("2024-03-09T07:05:03.000120".into()),
            ),
            (
                plain(MYSQL_TYPE_TIME),
                Value::Time(true, 1, 2, 3, 4, 0),
                DbValue::Time("-26:03:04".into()),
            ),
            (
                plain(MYSQL_TYPE_NEWDECIMAL),
                bytes("10.50"),
                DbValue::Decimal("10.50".into()),
            ),
            (
                plain(MYSQL_TYPE_JSON),
                bytes("{\"a\":1}"),
                DbValue::Json("{\"a\":1}".into()),
            ),
            (
                col(MYSQL_TYPE_BLOB, ColumnFlags::BINARY_FLAG, 63),
                Value::Bytes(vec![0, 255]),
                DbValue::Bytes(vec![0, 255]),
            ),
            (
                plain(MYSQL_TYPE_BLOB),
                bytes("long text"),
                DbValue::Text("long text".into()),
            ),
            (
                col(MYSQL_TYPE_VAR_STRING, ColumnFlags::empty(), 63),
                Value::Bytes(vec![1, 2]),
                DbValue::Bytes(vec![1, 2]),
            ),
            (
                col(MYSQL_TYPE_BIT, ColumnFlags::empty(), 63),
                Value::Bytes(vec![0x01, 0x02]),
                DbValue::UInt64(258),
            ),
            (
                plain(MYSQL_TYPE_VAR_STRING),
                bytes("héllo"),
                DbValue::Text("héllo".into()),
            ),
            (
                plain(MYSQL_TYPE_VAR_STRING),
                Value::Bytes(vec![0xff]),
                DbValue::Bytes(vec![0xff]),
            ),
            // Text protocol: every value is Bytes.
            (
                col(MYSQL_TYPE_LONG, ColumnFlags::empty(), 63),
                bytes("-12"),
                DbValue::Int64(-12),
            ),
            (
                col(MYSQL_TYPE_LONGLONG, unsigned, 63),
                bytes("18446744073709551615"),
                DbValue::UInt64(u64::MAX),
            ),
            (
                col(MYSQL_TYPE_YEAR, unsigned, 63),
                bytes("2024"),
                DbValue::Int64(2024),
            ),
            (
                col(MYSQL_TYPE_DOUBLE, ColumnFlags::empty(), 63),
                bytes("1.5"),
                DbValue::Float64(1.5),
            ),
            (
                col(MYSQL_TYPE_DATE, ColumnFlags::empty(), 63),
                bytes("0000-00-00"),
                DbValue::Date("0000-00-00".into()),
            ),
            (
                col(MYSQL_TYPE_TIMESTAMP, ColumnFlags::empty(), 63),
                bytes("2024-03-09 07:05:03.5"),
                DbValue::Timestamp("2024-03-09T07:05:03.5".into()),
            ),
            (
                col(MYSQL_TYPE_TIME, ColumnFlags::empty(), 63),
                bytes("-838:59:59"),
                DbValue::Time("-838:59:59".into()),
            ),
            (
                col(MYSQL_TYPE_GEOMETRY, ColumnFlags::empty(), 63),
                Value::Bytes(vec![0, 0]),
                DbValue::Bytes(vec![0, 0]),
            ),
        ];
        for (i, (c, v, expected)) in cases.into_iter().enumerate() {
            assert_eq!(
                to_db_value(&c, v),
                expected,
                "case #{i} ({:?})",
                c.column_type()
            );
        }
    }

    #[test]
    fn type_names() {
        assert_eq!(
            type_name(&col(MYSQL_TYPE_LONG, ColumnFlags::UNSIGNED_FLAG, 63)),
            "INT UNSIGNED"
        );
        assert_eq!(type_name(&plain(MYSQL_TYPE_VAR_STRING)), "VARCHAR");
        assert_eq!(
            type_name(&col(MYSQL_TYPE_VAR_STRING, ColumnFlags::empty(), 63)),
            "VARBINARY"
        );
        assert_eq!(
            type_name(&col(MYSQL_TYPE_STRING, ColumnFlags::ENUM_FLAG, 45)),
            "ENUM"
        );
        assert_eq!(type_name(&plain(MYSQL_TYPE_BLOB)), "TEXT");
    }

    #[test]
    fn params_and_literals() {
        assert_eq!(to_my_value(&DbValue::Bool(true)), Value::Int(1));
        assert_eq!(
            to_my_value(&DbValue::Timestamp("2024-03-09T07:05:03Z".into())),
            bytes("2024-03-09 07:05:03+00:00")
        );
        assert_eq!(to_my_value(&DbValue::Null), Value::NULL);
        assert_eq!(
            literal(&DbValue::Text("it's a \\ path".into())),
            "'it''s a \\\\ path'"
        );
        assert_eq!(literal(&DbValue::Bytes(vec![0xab, 1])), "X'ab01'");
        assert_eq!(literal(&DbValue::Null), "NULL");
        assert_eq!(literal(&DbValue::Text("a\0b".into())), "'a\\0b'");
    }

    #[test]
    fn metadata_helpers() {
        assert_eq!(value_str(&bytes("x")).as_deref(), Some("x"));
        assert_eq!(value_str(&Value::NULL), None);
        assert_eq!(value_u64(&bytes("42")), Some(42));
        assert_eq!(value_u64(&Value::Int(-1)), None);
        assert_eq!(value_u64(&Value::UInt(9)), Some(9));
    }
}
