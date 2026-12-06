//! PostgreSQL binary wire values → canonical [`DbValue`] (plan §2.5 / §3.6), and the text form
//! used to bind staged-edit parameters.

use atelier_db_proto::DbValue;
use chrono::{DateTime, NaiveDate, NaiveDateTime, Utc};
use drv_common::values;
use postgres_protocol::types as wire;
use std::error::Error;
use std::fmt::Write;
use tokio_postgres::fallible_iterator::FallibleIterator;
use tokio_postgres::types::{FromSql, Kind, Type};

/// Accepts every column type and never fails: unknown encodings fall back to UTF-8 text or bytes.
#[derive(Debug, Clone, PartialEq)]
pub struct RawValue(pub DbValue);

impl<'a> FromSql<'a> for RawValue {
    fn from_sql(ty: &Type, raw: &'a [u8]) -> Result<Self, Box<dyn Error + Sync + Send>> {
        Ok(Self(decode(ty, raw)))
    }

    fn from_sql_null(_ty: &Type) -> Result<Self, Box<dyn Error + Sync + Send>> {
        Ok(Self(DbValue::Null))
    }

    fn accepts(_ty: &Type) -> bool {
        true
    }
}

fn pg_epoch() -> NaiveDateTime {
    NaiveDate::from_ymd_opt(2000, 1, 1)
        .expect("valid date")
        .and_hms_opt(0, 0, 0)
        .expect("valid time")
}

fn text(s: &str) -> DbValue {
    DbValue::Text(s.to_string())
}

/// UTF-8 text when possible, raw bytes otherwise.
fn fallback(raw: &[u8]) -> DbValue {
    match std::str::from_utf8(raw) {
        Ok(s) => text(s),
        Err(_) => DbValue::Bytes(raw.to_vec()),
    }
}

/// Decodes one non-NULL binary-format value of type `ty`.
pub fn decode(ty: &Type, raw: &[u8]) -> DbValue {
    match ty.kind() {
        Kind::Array(elem) => return decode_array(elem, raw).unwrap_or_else(|| fallback(raw)),
        Kind::Domain(inner) => return decode(inner, raw),
        Kind::Enum(_) => return fallback(raw),
        Kind::Composite(_) => return DbValue::Bytes(raw.to_vec()),
        _ => {}
    }
    decode_scalar(ty, raw).unwrap_or_else(|| fallback(raw))
}

fn decode_scalar(ty: &Type, raw: &[u8]) -> Option<DbValue> {
    Some(match *ty {
        Type::BOOL => DbValue::Bool(wire::bool_from_sql(raw).ok()?),
        Type::INT2 => DbValue::Int64(wire::int2_from_sql(raw).ok()?.into()),
        Type::INT4 => DbValue::Int64(wire::int4_from_sql(raw).ok()?.into()),
        Type::INT8 => DbValue::Int64(wire::int8_from_sql(raw).ok()?),
        Type::OID | Type::REGCLASS | Type::REGPROC | Type::REGTYPE | Type::XID | Type::CID => {
            DbValue::Int64(wire::oid_from_sql(raw).ok()?.into())
        }
        Type::FLOAT4 => DbValue::Float64(float4_to_f64(wire::float4_from_sql(raw).ok()?)),
        Type::FLOAT8 => DbValue::Float64(wire::float8_from_sql(raw).ok()?),
        Type::NUMERIC => decode_numeric(raw)?,
        Type::MONEY => DbValue::Decimal(fmt_money(wire::int8_from_sql(raw).ok()?)),
        Type::BYTEA => DbValue::Bytes(wire::bytea_from_sql(raw).to_vec()),
        Type::RECORD => DbValue::Bytes(raw.to_vec()),
        Type::CHAR => {
            let c = wire::char_from_sql(raw).ok()? as u8;
            DbValue::Text(char::from(c).to_string())
        }
        Type::DATE => decode_date(wire::date_from_sql(raw).ok()?),
        Type::TIME => DbValue::Time(fmt_time_micros(wire::time_from_sql(raw).ok()?)),
        Type::TIMETZ => decode_timetz(raw)?,
        Type::TIMESTAMP => decode_timestamp(wire::timestamp_from_sql(raw).ok()?, false)?,
        Type::TIMESTAMPTZ => decode_timestamp(wire::timestamp_from_sql(raw).ok()?, true)?,
        Type::INTERVAL => decode_interval(raw)?,
        Type::UUID => DbValue::Uuid(values::fmt_uuid(&wire::uuid_from_sql(raw).ok()?)),
        Type::JSON => DbValue::Json(std::str::from_utf8(raw).ok()?.to_string()),
        Type::JSONB => decode_jsonb(raw)?,
        Type::INET | Type::CIDR => {
            let inet = wire::inet_from_sql(raw).ok()?;
            let full = if inet.addr().is_ipv4() { 32 } else { 128 };
            if inet.netmask() == full && *ty == Type::INET {
                DbValue::Text(inet.addr().to_string())
            } else {
                DbValue::Text(format!("{}/{}", inet.addr(), inet.netmask()))
            }
        }
        Type::BIT | Type::VARBIT => {
            let bits = wire::varbit_from_sql(raw).ok()?;
            let bytes = bits.bytes();
            DbValue::Text(
                (0..bits.len())
                    .map(|i| {
                        if bytes[i / 8] & (0x80 >> (i % 8)) != 0 {
                            '1'
                        } else {
                            '0'
                        }
                    })
                    .collect(),
            )
        }
        _ => return None,
    })
}

/// `f32` → `f64` through its shortest decimal form (avoids `0.1` → `0.10000000149…`).
fn float4_to_f64(f: f32) -> f64 {
    if f.is_finite() {
        f.to_string().parse().unwrap_or(f64::from(f))
    } else {
        f64::from(f)
    }
}

fn fmt_money(cents: i64) -> String {
    let sign = if cents < 0 { "-" } else { "" };
    let abs = cents.unsigned_abs();
    format!("{sign}{}.{:02}", abs / 100, abs % 100)
}

fn decode_date(days: i32) -> DbValue {
    match days {
        i32::MAX => text("infinity"),
        i32::MIN => text("-infinity"),
        d => match pg_epoch()
            .date()
            .checked_add_signed(chrono::Duration::days(d.into()))
        {
            Some(date) => DbValue::Date(values::fmt_date(date)),
            None => DbValue::Int64(d.into()),
        },
    }
}

fn decode_timestamp(micros: i64, zoned: bool) -> Option<DbValue> {
    Some(match micros {
        i64::MAX => text("infinity"),
        i64::MIN => text("-infinity"),
        us => {
            let dt = pg_epoch().checked_add_signed(chrono::Duration::microseconds(us))?;
            if zoned {
                DbValue::Timestamp(values::fmt_timestamp_tz(
                    &DateTime::<Utc>::from_naive_utc_and_offset(dt, Utc),
                ))
            } else {
                DbValue::Timestamp(values::fmt_timestamp(dt))
            }
        }
    })
}

/// `HH:MM:SS[.ffffff]` from microseconds since midnight (`24:00:00` is valid in PG).
fn fmt_time_micros(us: i64) -> String {
    let us = us.max(0) as u64;
    let secs = us / 1_000_000;
    values::fmt_time_parts(
        (secs / 3600) as u32,
        ((secs / 60) % 60) as u32,
        (secs % 60) as u32,
        (us % 1_000_000) as u32,
    )
}

/// `timetz`: 8-byte micros + 4-byte zone offset in seconds **west** of UTC.
fn decode_timetz(raw: &[u8]) -> Option<DbValue> {
    if raw.len() != 12 {
        return None;
    }
    let us = i64::from_be_bytes(raw[0..8].try_into().ok()?);
    let west = i32::from_be_bytes(raw[8..12].try_into().ok()?);
    let east = -i64::from(west);
    let sign = if east < 0 { '-' } else { '+' };
    let abs = east.unsigned_abs();
    let mut s = format!(
        "{}{sign}{:02}:{:02}",
        fmt_time_micros(us),
        abs / 3600,
        (abs % 3600) / 60
    );
    if abs % 60 != 0 {
        let _ = write!(s, ":{:02}", abs % 60);
    }
    Some(DbValue::Time(s))
}

/// `interval` (micros, days, months) in PostgreSQL's default `postgres` output style.
fn decode_interval(raw: &[u8]) -> Option<DbValue> {
    if raw.len() != 16 {
        return None;
    }
    let micros = i64::from_be_bytes(raw[0..8].try_into().ok()?);
    let days = i32::from_be_bytes(raw[8..12].try_into().ok()?);
    let months = i32::from_be_bytes(raw[12..16].try_into().ok()?);
    Some(DbValue::Text(fmt_interval(months, days, micros)))
}

pub fn fmt_interval(months: i32, days: i32, micros: i64) -> String {
    let mut parts = Vec::new();
    let plural = |n: i64, unit: &str, units: &str| {
        format!("{n} {}", if n.abs() == 1 { unit } else { units })
    };
    let (years, mons) = (months / 12, months % 12);
    if years != 0 {
        parts.push(plural(years.into(), "year", "years"));
    }
    if mons != 0 {
        parts.push(plural(mons.into(), "mon", "mons"));
    }
    if days != 0 {
        parts.push(plural(days.into(), "day", "days"));
    }
    if micros != 0 || parts.is_empty() {
        let sign = if micros < 0 { "-" } else { "" };
        parts.push(format!(
            "{sign}{}",
            fmt_time_micros(micros.saturating_abs())
        ));
    }
    parts.join(" ")
}

/// `jsonb` binary format: a version byte (`1`) followed by the JSON text.
pub fn decode_jsonb(raw: &[u8]) -> Option<DbValue> {
    match raw.split_first() {
        Some((1, rest)) => Some(DbValue::Json(std::str::from_utf8(rest).ok()?.to_string())),
        _ => None,
    }
}

/// `numeric` binary format: `ndigits i16, weight i16, sign u16, dscale u16, digits [i16]` in base
/// 10000. Keeps the declared scale (`10.50` stays `10.50`); NaN / ±Infinity become `Text`.
pub fn decode_numeric(raw: &[u8]) -> Option<DbValue> {
    let word =
        |i: usize| -> Option<u16> { Some(u16::from_be_bytes([*raw.get(i)?, *raw.get(i + 1)?])) };
    let ndigits = usize::from(word(0)?);
    let weight = i32::from(word(2)? as i16);
    let sign = word(4)?;
    let dscale = usize::from(word(6)?);
    match sign {
        0xC000 => return Some(text("NaN")),
        0xD000 => return Some(text("Infinity")),
        0xF000 => return Some(text("-Infinity")),
        0x0000 | 0x4000 => {}
        _ => return None,
    }
    let digits = (0..ndigits)
        .map(|i| word(8 + 2 * i))
        .collect::<Option<Vec<u16>>>()?;
    let digit = |idx: i32| -> u16 {
        usize::try_from(idx)
            .ok()
            .and_then(|i| digits.get(i).copied())
            .unwrap_or(0)
    };
    let mut s = String::new();
    if weight < 0 {
        s.push('0');
    } else {
        for i in 0..=weight {
            if i == 0 {
                let _ = write!(s, "{}", digit(i));
            } else {
                let _ = write!(s, "{:04}", digit(i));
            }
        }
    }
    if dscale > 0 {
        let mut frac = String::new();
        for k in 0..dscale.div_ceil(4) {
            let _ = write!(frac, "{:04}", digit(weight + 1 + k as i32));
        }
        frac.truncate(dscale);
        s.push('.');
        s.push_str(&frac);
    }
    if sign == 0x4000 && s.bytes().any(|b| (b'1'..=b'9').contains(&b)) {
        s.insert(0, '-');
    }
    Some(DbValue::Decimal(s))
}

/// Binary array (any dimensionality) → nested `DbValue::Array`.
fn decode_array(elem: &Type, raw: &[u8]) -> Option<DbValue> {
    let arr = wire::array_from_sql(raw).ok()?;
    let dims: Vec<usize> = arr
        .dimensions()
        .map(|d| Ok(usize::try_from(d.len).unwrap_or(0)))
        .collect()
        .ok()?;
    let vals: Vec<DbValue> = arr
        .values()
        .map(|v| Ok(v.map_or(DbValue::Null, |b| decode(elem, b))))
        .collect()
        .ok()?;
    if dims.is_empty() {
        return Some(DbValue::Array(Vec::new()));
    }
    let mut it = vals.into_iter();
    Some(nest(&mut it, &dims))
}

fn nest(it: &mut impl Iterator<Item = DbValue>, dims: &[usize]) -> DbValue {
    match dims {
        [n] => DbValue::Array(it.take(*n).collect()),
        [n, rest @ ..] => DbValue::Array((0..*n).map(|_| nest(it, rest)).collect()),
        [] => DbValue::Array(Vec::new()),
    }
}

/// PostgreSQL text input form of a value (bound as `$n::text` and cast to the column type);
/// `None` is SQL NULL. Bytes use the `\x…` hex form, arrays the `{…}` literal.
pub fn pg_text(v: &DbValue) -> Option<String> {
    Some(match v {
        DbValue::Null => return None,
        DbValue::Bool(b) => if *b { "true" } else { "false" }.into(),
        DbValue::Int64(i) => i.to_string(),
        DbValue::UInt64(u) => u.to_string(),
        DbValue::Float64(f) if f.is_nan() => "NaN".into(),
        DbValue::Float64(f) if f.is_infinite() => {
            if *f > 0.0 { "Infinity" } else { "-Infinity" }.into()
        }
        DbValue::Float64(f) => f.to_string(),
        DbValue::Decimal(s)
        | DbValue::Text(s)
        | DbValue::Date(s)
        | DbValue::Time(s)
        | DbValue::Timestamp(s)
        | DbValue::Uuid(s)
        | DbValue::Json(s)
        | DbValue::BsonObjectId(s) => s.clone(),
        DbValue::Bytes(b) => {
            let mut s = String::with_capacity(2 + b.len() * 2);
            s.push_str("\\x");
            for x in b {
                let _ = write!(s, "{x:02x}");
            }
            s
        }
        DbValue::Array(items) => {
            let inner: Vec<String> = items
                .iter()
                .map(|item| match (item, pg_text(item)) {
                    (_, None) => "NULL".to_string(),
                    (DbValue::Array(_), Some(s)) => s,
                    (_, Some(s)) => format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\"")),
                })
                .collect();
            format!("{{{}}}", inner.join(","))
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn numeric(weight: i16, sign: u16, dscale: u16, digits: &[u16]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&(digits.len() as u16).to_be_bytes());
        b.extend_from_slice(&weight.to_be_bytes());
        b.extend_from_slice(&sign.to_be_bytes());
        b.extend_from_slice(&dscale.to_be_bytes());
        for d in digits {
            b.extend_from_slice(&d.to_be_bytes());
        }
        b
    }

    fn dec(s: &str) -> DbValue {
        DbValue::Decimal(s.into())
    }

    #[test]
    fn numeric_binary_vectors() {
        // SELECT 0::numeric
        assert_eq!(decode_numeric(&numeric(0, 0, 0, &[])), Some(dec("0")));
        // SELECT -1.50::numeric
        assert_eq!(
            decode_numeric(&numeric(0, 0x4000, 2, &[1, 5000])),
            Some(dec("-1.50"))
        );
        // SELECT 123456789.000100::numeric
        assert_eq!(
            decode_numeric(&numeric(2, 0, 6, &[1, 2345, 6789, 1])),
            Some(dec("123456789.000100"))
        );
        // SELECT 'NaN'::numeric / ±Infinity (PG 14+)
        assert_eq!(
            decode_numeric(&numeric(0, 0xC000, 0, &[])),
            Some(DbValue::Text("NaN".into()))
        );
        assert_eq!(
            decode_numeric(&numeric(0, 0xF000, 0, &[])),
            Some(DbValue::Text("-Infinity".into()))
        );
        // 0.0012 -> weight -1, digits [12]; 10000 -> weight 1, digits [1]; 0.00 keeps scale
        assert_eq!(
            decode_numeric(&numeric(-1, 0, 4, &[12])),
            Some(dec("0.0012"))
        );
        assert_eq!(decode_numeric(&numeric(1, 0, 0, &[1])), Some(dec("10000")));
        assert_eq!(decode_numeric(&numeric(0, 0, 2, &[])), Some(dec("0.00")));
        assert_eq!(decode_numeric(&[0, 1]), None, "truncated input");
        assert_eq!(
            decode(&Type::NUMERIC, &[0xff, 1]),
            DbValue::Bytes(vec![0xff, 1])
        );
    }

    #[test]
    fn jsonb_strips_version_byte() {
        let mut raw = vec![1u8];
        raw.extend_from_slice(br#"{"a": 1}"#);
        assert_eq!(
            decode(&Type::JSONB, &raw),
            DbValue::Json(r#"{"a": 1}"#.into())
        );
        assert_eq!(decode(&Type::JSON, br#"[1]"#), DbValue::Json("[1]".into()));
        assert_eq!(decode_jsonb(&[2, b'1']), None, "unknown jsonb version");
    }

    fn array(elem_oid: u32, dims: &[i32], vals: &[Option<&[u8]>]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&(dims.len() as i32).to_be_bytes());
        b.extend_from_slice(&i32::from(vals.iter().any(Option::is_none)).to_be_bytes());
        b.extend_from_slice(&elem_oid.to_be_bytes());
        for d in dims {
            b.extend_from_slice(&d.to_be_bytes());
            b.extend_from_slice(&1i32.to_be_bytes());
        }
        for v in vals {
            match v {
                None => b.extend_from_slice(&(-1i32).to_be_bytes()),
                Some(x) => {
                    b.extend_from_slice(&(x.len() as i32).to_be_bytes());
                    b.extend_from_slice(x);
                }
            }
        }
        b
    }

    #[test]
    fn arrays_decode_recursively() {
        let one = 1i32.to_be_bytes();
        let two = 2i32.to_be_bytes();
        let raw = array(23, &[3], &[Some(&one), None, Some(&two)]);
        assert_eq!(
            decode(&Type::INT4_ARRAY, &raw),
            DbValue::Array(vec![DbValue::Int64(1), DbValue::Null, DbValue::Int64(2)])
        );
        let raw = array(25, &[2, 2], &[Some(b"a"), Some(b"b"), Some(b"c"), None]);
        assert_eq!(
            decode(&Type::TEXT_ARRAY, &raw),
            DbValue::Array(vec![
                DbValue::Array(vec![DbValue::Text("a".into()), DbValue::Text("b".into())]),
                DbValue::Array(vec![DbValue::Text("c".into()), DbValue::Null]),
            ])
        );
        assert_eq!(
            decode(&Type::INT4_ARRAY, &array(23, &[], &[])),
            DbValue::Array(vec![])
        );
    }

    #[test]
    fn scalar_types() {
        assert_eq!(decode(&Type::BOOL, &[1]), DbValue::Bool(true));
        assert_eq!(
            decode(&Type::INT2, &(-7i16).to_be_bytes()),
            DbValue::Int64(-7)
        );
        assert_eq!(
            decode(&Type::INT8, &i64::MAX.to_be_bytes()),
            DbValue::Int64(i64::MAX)
        );
        assert_eq!(
            decode(&Type::FLOAT4, &0.1f32.to_be_bytes()),
            DbValue::Float64(0.1)
        );
        assert_eq!(decode(&Type::VARCHAR, b"hi"), DbValue::Text("hi".into()));
        assert_eq!(
            decode(&Type::BYTEA, &[0, 255]),
            DbValue::Bytes(vec![0, 255])
        );
        assert_eq!(
            decode(&Type::MONEY, &(-1234i64).to_be_bytes()),
            dec("-12.34")
        );
        // 2024-03-09 = 8834 days after 2000-01-01
        assert_eq!(
            decode(&Type::DATE, &8834i32.to_be_bytes()),
            DbValue::Date("2024-03-09".into())
        );
        assert_eq!(
            decode(&Type::DATE, &i32::MAX.to_be_bytes()),
            DbValue::Text("infinity".into())
        );
        let us: i64 = 763_257_600_000_000 + 1_500_000; // 2024-03-09T00:00:01.5
        assert_eq!(
            decode(&Type::TIMESTAMP, &us.to_be_bytes()),
            DbValue::Timestamp("2024-03-09T00:00:01.500000".into())
        );
        assert_eq!(
            decode(&Type::TIMESTAMPTZ, &us.to_be_bytes()),
            DbValue::Timestamp("2024-03-09T00:00:01.500000Z".into())
        );
        let t: i64 = (13 * 3600 + 5 * 60 + 9) * 1_000_000;
        assert_eq!(
            decode(&Type::TIME, &t.to_be_bytes()),
            DbValue::Time("13:05:09".into())
        );
        let mut tz = t.to_be_bytes().to_vec();
        tz.extend_from_slice(&(-8 * 3600i32).to_be_bytes());
        assert_eq!(
            decode(&Type::TIMETZ, &tz),
            DbValue::Time("13:05:09+08:00".into())
        );
        let uuid = [
            0x55, 0x0e, 0x84, 0x00, 0xe2, 0x9b, 0x41, 0xd4, 0xa7, 0x16, 0x44, 0x66, 0x55, 0x44,
            0x00, 0x00,
        ];
        assert_eq!(
            decode(&Type::UUID, &uuid),
            DbValue::Uuid("550e8400-e29b-41d4-a716-446655440000".into())
        );
        assert_eq!(
            decode(&Type::INET, &[2, 32, 0, 4, 10, 0, 0, 1]),
            DbValue::Text("10.0.0.1".into())
        );
        assert_eq!(
            decode(&Type::CIDR, &[2, 8, 1, 4, 10, 0, 0, 0]),
            DbValue::Text("10.0.0.0/8".into())
        );
        assert_eq!(
            decode(&Type::VARBIT, &[0, 0, 0, 5, 0b1010_1000]),
            DbValue::Text("10101".into())
        );
        assert_eq!(
            decode(&Type::BOOL, &[]),
            DbValue::Text(String::new()),
            "fallback"
        );
        assert_eq!(
            decode(&Type::POINT, &[0xff, 0xfe]),
            DbValue::Bytes(vec![0xff, 0xfe])
        );
        // Binary composite tuples (whole-row references) can be valid ASCII/UTF-8 bytes;
        // they must stay opaque Bytes rather than falling back to plain Text.
        let ascii_tuple = b"\x00\x00\x00\x01\x00\x00\x00\x19\x00\x00\x00\x07s3cr3t!";
        let composite = Type::new(
            "users".into(),
            16385,
            Kind::Composite(vec![tokio_postgres::types::Field::new(
                "password".into(),
                Type::TEXT,
            )]),
            "public".into(),
        );
        assert_eq!(
            decode(&composite, ascii_tuple),
            DbValue::Bytes(ascii_tuple.to_vec())
        );
        assert_eq!(
            decode(&Type::RECORD, ascii_tuple),
            DbValue::Bytes(ascii_tuple.to_vec())
        );
    }

    #[test]
    fn intervals() {
        assert_eq!(
            fmt_interval(14, 3, 4 * 3_600_000_000 + 5_000_000),
            "1 year 2 mons 3 days 04:00:05"
        );
        assert_eq!(fmt_interval(0, 1, 0), "1 day");
        assert_eq!(fmt_interval(0, 0, 0), "00:00:00");
        assert_eq!(fmt_interval(0, 0, -1_500_000), "-00:00:01.500000");
    }

    #[test]
    fn text_forms_for_binding() {
        assert_eq!(pg_text(&DbValue::Null), None);
        assert_eq!(pg_text(&DbValue::Bool(false)).unwrap(), "false");
        assert_eq!(
            pg_text(&DbValue::Float64(f64::NEG_INFINITY)).unwrap(),
            "-Infinity"
        );
        assert_eq!(pg_text(&DbValue::Bytes(vec![1, 0xab])).unwrap(), "\\x01ab");
        assert_eq!(
            pg_text(&DbValue::Array(vec![
                DbValue::Text("a\"b\\c".into()),
                DbValue::Null,
                DbValue::Array(vec![DbValue::Int64(1)]),
            ]))
            .unwrap(),
            r#"{"a\"b\\c",NULL,{"1"}}"#
        );
    }
}
