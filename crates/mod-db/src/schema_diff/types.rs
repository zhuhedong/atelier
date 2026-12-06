//! Logical column types: parse a native type string per dialect, render it for another dialect,
//! and convert whole table schemas across engines.

use crate::dialect::Dialect;
use crate::error::DbError;
use atelier_db_proto::{ColumnDef, DbValue, TableSchema};
use serde::{Deserialize, Serialize};
use std::sync::LazyLock;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "args", rename_all = "snake_case")]
pub enum LogicalType {
    Bool,
    Int16,
    Int32,
    Int64,
    UInt64,
    Float32,
    Float64,
    Decimal {
        precision: Option<u8>,
        scale: Option<u8>,
    },
    Char(Option<u32>),
    Varchar(Option<u32>),
    Text,
    Bytes,
    Date,
    Time,
    Timestamp {
        tz: bool,
    },
    Uuid,
    Json,
    Array(Box<LogicalType>),
    Other(String),
}

impl LogicalType {
    pub fn is_integer(&self) -> bool {
        matches!(self, Self::Int16 | Self::Int32 | Self::Int64 | Self::UInt64)
    }

    pub fn is_numeric(&self) -> bool {
        self.is_integer() || matches!(self, Self::Float32 | Self::Float64 | Self::Decimal { .. })
    }
}

/// Splits `name(args)` into the lower-cased base name and the raw argument list.
fn split_args(s: &str) -> (String, Vec<String>) {
    match (s.find('('), s.rfind(')')) {
        (Some(open), Some(close)) if close > open => {
            let base = format!("{} {}", s[..open].trim(), s[close + 1..].trim());
            let args = s[open + 1..close]
                .split(',')
                .map(|a| a.trim().to_string())
                .filter(|a| !a.is_empty())
                .collect();
            (base.trim().to_lowercase(), args)
        }
        _ => (s.trim().to_lowercase(), Vec::new()),
    }
}

fn num<T: std::str::FromStr>(args: &[String], i: usize) -> Option<T> {
    args.get(i).and_then(|a| a.parse().ok())
}

/// Strips ClickHouse `Nullable(...)` / `LowCardinality(...)`; returns `(inner, nullable)`.
pub fn strip_clickhouse_wrappers(native: &str) -> (&str, bool) {
    let mut s = native.trim();
    let mut nullable = false;
    loop {
        let lower = s.to_ascii_lowercase();
        let inner = ["nullable(", "lowcardinality("].iter().find_map(|w| {
            (lower.starts_with(w) && s.ends_with(')'))
                .then(|| (w.starts_with('n'), &s[w.len()..s.len() - 1]))
        });
        match inner {
            Some((is_null, i)) => {
                nullable |= is_null;
                s = i.trim();
            }
            None => return (s, nullable),
        }
    }
}

pub fn parse_type(d: Dialect, native: &str) -> LogicalType {
    use LogicalType as L;
    let raw = native.trim();
    if raw.is_empty() {
        return L::Other(String::new());
    }
    match d {
        Dialect::ClickHouse => {
            let (inner, _) = strip_clickhouse_wrappers(raw);
            let lower = inner.to_ascii_lowercase();
            if lower.starts_with("array(") && inner.ends_with(')') {
                return L::Array(Box::new(parse_type(d, &inner[6..inner.len() - 1])));
            }
            let (base, args) = split_args(inner);
            match base.as_str() {
                "bool" | "boolean" => L::Bool,
                "int8" | "int16" | "uint8" => L::Int16,
                "int32" | "uint16" => L::Int32,
                "int64" | "uint32" => L::Int64,
                "uint64" => L::UInt64,
                "float32" => L::Float32,
                "float64" => L::Float64,
                "decimal" => L::Decimal {
                    precision: num(&args, 0),
                    scale: num(&args, 1),
                },
                "decimal32" => L::Decimal {
                    precision: Some(9),
                    scale: num(&args, 0),
                },
                "decimal64" => L::Decimal {
                    precision: Some(18),
                    scale: num(&args, 0),
                },
                "decimal128" => L::Decimal {
                    precision: Some(38),
                    scale: num(&args, 0),
                },
                "string" => L::Text,
                "fixedstring" => L::Char(num(&args, 0)),
                "date" | "date32" => L::Date,
                "datetime" => L::Timestamp {
                    tz: !args.is_empty(),
                },
                "datetime64" => L::Timestamp { tz: args.len() > 1 },
                "uuid" => L::Uuid,
                "json" | "object" => L::Json,
                _ => L::Other(inner.to_string()),
            }
        }
        _ => {
            let lower = raw.to_ascii_lowercase();
            if d == Dialect::Postgres && lower.ends_with("[]") {
                return L::Array(Box::new(parse_type(d, &raw[..raw.len() - 2])));
            }
            let (base, args) = split_args(raw);
            let unsigned = base.contains("unsigned");
            let base = base
                .replace("unsigned", "")
                .replace("zerofill", "")
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            let decimal = || L::Decimal {
                precision: num(&args, 0),
                scale: num(&args, 1),
            };
            match (d, base.as_str()) {
                (Dialect::MySql, "tinyint") if num::<u32>(&args, 0) == Some(1) && !unsigned => {
                    L::Bool
                }
                (_, "bool" | "boolean") => L::Bool,
                (Dialect::Sqlite, "integer" | "bigint" | "int8") => L::Int64,
                (Dialect::Sqlite, "int" | "mediumint") => L::Int32,
                (_, "tinyint" | "smallint" | "int2" | "smallserial" | "serial2") => {
                    if unsigned {
                        L::Int32
                    } else {
                        L::Int16
                    }
                }
                (_, "int" | "integer" | "int4" | "mediumint" | "serial" | "serial4") => {
                    if unsigned { L::Int64 } else { L::Int32 }
                }
                (_, "bigint" | "int8" | "bigserial" | "serial8") => {
                    if unsigned {
                        L::UInt64
                    } else {
                        L::Int64
                    }
                }
                (Dialect::Sqlite, "real" | "double" | "double precision") => L::Float64,
                (_, "real" | "float4") => L::Float32,
                (Dialect::MySql, "float") => L::Float32,
                (Dialect::Sqlite, "float") => L::Float32,
                (_, "float" | "float8" | "double" | "double precision") => L::Float64,
                (_, "numeric" | "decimal" | "dec" | "number") => decimal(),
                (_, "char" | "character" | "bpchar" | "nchar") => L::Char(num(&args, 0)),
                (_, "varchar" | "character varying" | "nvarchar" | "varchar2") => {
                    L::Varchar(num(&args, 0))
                }
                (
                    _,
                    "text" | "tinytext" | "mediumtext" | "longtext" | "clob" | "citext" | "string",
                ) => L::Text,
                (
                    _,
                    "bytea" | "blob" | "tinyblob" | "mediumblob" | "longblob" | "binary"
                    | "varbinary",
                ) => L::Bytes,
                (_, "date") => L::Date,
                (_, "time" | "time without time zone") => L::Time,
                (Dialect::MySql, "timestamp") => L::Timestamp { tz: true },
                (_, "datetime" | "timestamp" | "timestamp without time zone") => {
                    L::Timestamp { tz: false }
                }
                (_, "timestamptz" | "timestamp with time zone" | "datetimetz") => {
                    L::Timestamp { tz: true }
                }
                (_, "uuid") => L::Uuid,
                (_, "json" | "jsonb") => L::Json,
                _ => L::Other(raw.to_string()),
            }
        }
    }
}

fn prec(p: Option<u8>, s: Option<u8>) -> String {
    match (p, s) {
        (Some(p), Some(s)) => format!("({p},{s})"),
        (Some(p), None) => format!("({p})"),
        _ => String::new(),
    }
}

pub fn render_type(d: Dialect, t: &LogicalType, nullable: bool) -> String {
    use LogicalType as L;
    let base = match d {
        Dialect::Postgres => match t {
            L::Bool => "boolean".into(),
            L::Int16 => "smallint".into(),
            L::Int32 => "integer".into(),
            L::Int64 => "bigint".into(),
            L::UInt64 => "numeric(20,0)".into(),
            L::Float32 => "real".into(),
            L::Float64 => "double precision".into(),
            L::Decimal { precision, scale } => format!("numeric{}", prec(*precision, *scale)),
            L::Char(n) => n.map_or("character(1)".into(), |n| format!("character({n})")),
            L::Varchar(n) => n.map_or("character varying".into(), |n| {
                format!("character varying({n})")
            }),
            L::Text => "text".into(),
            L::Bytes => "bytea".into(),
            L::Date => "date".into(),
            L::Time => "time".into(),
            L::Timestamp { tz: false } => "timestamp".into(),
            L::Timestamp { tz: true } => "timestamptz".into(),
            L::Uuid => "uuid".into(),
            L::Json => "jsonb".into(),
            L::Array(inner) => format!("{}[]", render_type(d, inner, false)),
            L::Other(s) => s.clone(),
        },
        Dialect::MySql => match t {
            L::Bool => "tinyint(1)".into(),
            L::Int16 => "smallint".into(),
            L::Int32 => "int".into(),
            L::Int64 => "bigint".into(),
            L::UInt64 => "bigint unsigned".into(),
            L::Float32 => "float".into(),
            L::Float64 => "double".into(),
            L::Decimal { precision, scale } => format!("decimal{}", prec(*precision, *scale)),
            L::Char(n) => format!("char({})", n.unwrap_or(1)),
            L::Varchar(n) => format!("varchar({})", n.unwrap_or(255)),
            L::Text => "longtext".into(),
            L::Bytes => "longblob".into(),
            L::Date => "date".into(),
            L::Time => "time(6)".into(),
            L::Timestamp { tz: false } => "datetime(6)".into(),
            L::Timestamp { tz: true } => "timestamp(6)".into(),
            L::Uuid => "char(36)".into(),
            L::Json | L::Array(_) => "json".into(),
            L::Other(s) => s.clone(),
        },
        Dialect::Sqlite => match t {
            L::Bool => "BOOLEAN".into(),
            L::Int16 | L::Int32 | L::Int64 | L::UInt64 => "INTEGER".into(),
            L::Float32 => "FLOAT".into(),
            L::Float64 => "REAL".into(),
            L::Decimal { precision, scale } => format!("NUMERIC{}", prec(*precision, *scale)),
            L::Char(n) => n.map_or("CHAR".into(), |n| format!("CHAR({n})")),
            L::Varchar(n) => n.map_or("VARCHAR".into(), |n| format!("VARCHAR({n})")),
            L::Text => "TEXT".into(),
            L::Bytes => "BLOB".into(),
            L::Date => "DATE".into(),
            L::Time => "TIME".into(),
            L::Timestamp { tz: false } => "TIMESTAMP".into(),
            L::Timestamp { tz: true } => "TIMESTAMPTZ".into(),
            L::Uuid => "UUID".into(),
            L::Json | L::Array(_) => "JSON".into(),
            L::Other(s) => s.clone(),
        },
        Dialect::ClickHouse => match t {
            L::Bool => "Bool".into(),
            L::Int16 => "Int16".into(),
            L::Int32 => "Int32".into(),
            L::Int64 => "Int64".into(),
            L::UInt64 => "UInt64".into(),
            L::Float32 => "Float32".into(),
            L::Float64 => "Float64".into(),
            L::Decimal { precision, scale } => {
                format!(
                    "Decimal({},{})",
                    precision.unwrap_or(38),
                    scale.unwrap_or(10)
                )
            }
            L::Char(Some(n)) => format!("FixedString({n})"),
            L::Char(None) | L::Varchar(_) | L::Text | L::Bytes | L::Time | L::Json => {
                "String".into()
            }
            L::Date => "Date32".into(),
            L::Timestamp { tz: false } => "DateTime64(6)".into(),
            L::Timestamp { tz: true } => "DateTime64(6, 'UTC')".into(),
            L::Uuid => "UUID".into(),
            L::Array(inner) => return format!("Array({})", render_type(d, inner, false)),
            L::Other(s) => s.clone(),
        },
    };
    if d == Dialect::ClickHouse && nullable && !base.starts_with("Nullable(") {
        format!("Nullable({base})")
    } else {
        base
    }
}

/// Column nullability including a ClickHouse `Nullable(...)` wrapper.
pub fn column_nullable(d: Dialect, c: &ColumnDef) -> bool {
    c.nullable || (d == Dialect::ClickHouse && strip_clickhouse_wrappers(&c.data_type).1)
}

static NUMBER_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r"^[+-]?([0-9]+(\.[0-9]*)?|\.[0-9]+)([eE][+-]?[0-9]+)?$")
        .expect("number regex")
});
static PG_CAST_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(
        r"(?i)::\s*(text|character varying|varchar|bigint|integer|smallint|numeric|boolean)\s*$",
    )
    .expect("cast regex")
});
static PG_SEQUENCE_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r"(?i)^nextval\(\s*'(?:[^']|'')+'::regclass\s*\)$").expect("sequence regex")
});
static NOW_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r"(?i)^(?:current_timestamp(?:\([0-6]?\))?|localtimestamp(?:\([0-6]\))?|now\(\)|now64\([0-9]?\)|datetime\('now'\))$").expect("now regex")
});

/// The first unknown (engine-specific) type inside `t`.
fn unknown_type(t: &LogicalType) -> Option<&str> {
    match t {
        LogicalType::Other(s) => Some(s),
        LogicalType::Array(inner) => unknown_type(inner),
        _ => None,
    }
}

/// `'…'` literal value: `''` doubling everywhere, plus the usual backslash escapes for MySQL /
/// ClickHouse. `None` for anything else (prefixes, concatenation, unknown escapes).
fn parse_quoted(e: &str, from: Dialect) -> Option<String> {
    // MySQL's driver uses the charset introducer for mode-independent text.
    if from == Dialect::MySql
        && e.get(..11)
            .is_some_and(|p| p.eq_ignore_ascii_case("_utf8mb4 X'"))
    {
        let hex = e[11..].strip_suffix('\'')?;
        if !hex.len().is_multiple_of(2) || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let bytes = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok())
            .collect::<Option<Vec<_>>>()?;
        return String::from_utf8(bytes).ok();
    }
    let pg_escaped =
        from == Dialect::Postgres && e.get(..2).is_some_and(|p| p.eq_ignore_ascii_case("E'"));
    let e = if pg_escaped { &e[1..] } else { e };
    let inner = e.strip_prefix('\'')?.strip_suffix('\'')?;
    let backslash = pg_escaped || matches!(from, Dialect::MySql | Dialect::ClickHouse);
    let mut out = String::with_capacity(inner.len());
    let mut it = inner.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            '\'' if it.peek() == Some(&'\'') => {
                it.next();
                out.push('\'');
            }
            '\'' => return None,
            '\\' if backslash => out.push(match it.next()? {
                'n' => '\n',
                't' => '\t',
                'r' => '\r',
                '0' => '\0',
                c @ ('\\' | '\'' | '"') => c,
                _ => return None,
            }),
            c => out.push(c),
        }
    }
    Some(out)
}

fn unwrap_parens(e: &str) -> &str {
    let mut e = e.trim();
    while e.starts_with('(') && e.ends_with(')') {
        let mut depth = 0i32;
        let closes_last = e.char_indices().all(|(i, c)| {
            match c {
                '(' => depth += 1,
                ')' => depth -= 1,
                _ => {}
            }
            depth > 0 || i == e.len() - 1
        });
        if !closes_last {
            break;
        }
        e = e[1..e.len() - 1].trim();
    }
    e
}

/// Converts a column default for another engine. Only understood defaults are carried over
/// (NULL, numbers, booleans, string literals, the current timestamp); a PG sequence default
/// (`nextval(…)`) is dropped because transfers and syncs write explicit key values. Anything
/// else is an error instead of being copied verbatim into the target DDL.
fn convert_default(
    expr: &str,
    from: Dialect,
    to: Dialect,
    lt: &LogicalType,
) -> Result<Option<String>, String> {
    super::ddl::check_fragment(expr, from)?;
    let mut e = unwrap_parens(expr).to_string();
    if e.is_empty() {
        return Err("empty default expression".into());
    }
    if from == Dialect::Postgres
        && let Some(cast) = PG_CAST_RE.captures(&e)
    {
        let cast_type = parse_type(from, &cast[1]);
        let compatible = match (lt, &cast_type) {
            (LogicalType::Varchar(_), LogicalType::Varchar(_) | LogicalType::Text)
            | (LogicalType::Text, LogicalType::Varchar(_))
            | (LogicalType::Decimal { .. }, LogicalType::Decimal { .. }) => true,
            _ => lt == &cast_type,
        };
        if !compatible {
            return Err("cannot preserve default cast".into());
        }
        e = unwrap_parens(&e[..cast.get(0).unwrap().start()]).to_owned();
    }
    let upper = e.to_ascii_uppercase();
    let boolean = |b: bool| to.literal(&DbValue::Bool(b));
    if upper == "NULL" {
        return Ok(Some("NULL".into()));
    }
    if from == Dialect::Postgres && PG_SEQUENCE_RE.is_match(&e) {
        return Ok(None);
    }
    if NOW_RE.is_match(&e) {
        return match lt {
            LogicalType::Timestamp { .. } => Ok(Some(
                match to {
                    Dialect::Postgres | Dialect::Sqlite => "CURRENT_TIMESTAMP",
                    Dialect::MySql => "CURRENT_TIMESTAMP(6)",
                    Dialect::ClickHouse => "now64(6)",
                }
                .into(),
            )),
            _ => Err(format!("default `{expr}` needs a timestamp column")),
        };
    }
    if matches!(upper.as_str(), "TRUE" | "FALSE") {
        return Ok(Some(boolean(upper == "TRUE")));
    }
    let quoted = parse_quoted(&e, from);
    let number = if NUMBER_RE.is_match(&e) {
        Some(e.clone())
    } else {
        quoted
            .as_deref()
            .filter(|q| lt.is_numeric() && NUMBER_RE.is_match(q))
            .map(String::from)
    };
    if let Some(n) = number {
        return Ok(Some(match lt {
            LogicalType::Bool if matches!(n.as_str(), "0" | "1") => boolean(n == "1"),
            _ => n,
        }));
    }
    let text_like = matches!(
        lt,
        LogicalType::Char(_)
            | LogicalType::Varchar(_)
            | LogicalType::Text
            | LogicalType::Uuid
            | LogicalType::Json
            | LogicalType::Date
            | LogicalType::Time
            | LogicalType::Timestamp { .. }
    );
    if let Some(v) = quoted.filter(|_| text_like) {
        if v.contains('\0') && matches!(to, Dialect::Postgres | Dialect::Sqlite) {
            return Err("target does not support embedded NUL in a text literal".into());
        }
        return Ok(Some(to.string_literal(&v)));
    }

    Err(format!("default `{expr}` cannot be converted to {to:?}"))
}

/// MySQL introspection can give back strings escaped for the default SQL
/// mode. Re-encode them before executing on another session, preserving any
/// outer parentheses (required by MySQL 8.0 expression defaults on TEXT/JSON).
pub(super) fn native_default(expr: &str, d: Dialect) -> String {
    let trimmed = expr.trim();
    let inner = unwrap_parens(trimmed);
    if d == Dialect::MySql
        && let Some(value) = parse_quoted(inner, d)
    {
        let rendered = d.string_literal(&value);
        return if inner != trimmed {
            format!("({rendered})")
        } else {
            rendered
        };
    }
    expr.to_owned()
}

// Preserve common native expressions without allowing extra column definitions
// or constraints after the expression. Other native syntax fails closed.
fn native_scalar(expr: &str, d: Dialect) -> bool {
    use crate::safety::splitter::{Tok, tokens};
    let e = unwrap_parens(expr);
    let upper = e.to_ascii_uppercase();
    if matches!(upper.as_str(), "CURRENT_DATE" | "CURRENT_TIME")
        || matches!(
            (d, upper.as_str()),
            (Dialect::Postgres, "GEN_RANDOM_UUID()" | "RANDOM()")
                | (Dialect::MySql, "UUID()" | "RAND()")
                | (Dialect::Sqlite, "RANDOM()")
        )
    {
        return true;
    }
    if let Some((name, arg)) = e.split_once('(')
        && matches!(name.trim().to_ascii_uppercase().as_str(), "LOWER" | "UPPER")
        && let Some(arg) = arg.strip_suffix(')')
    {
        // An escaped quote in a nested MySQL expression depends on SQL_MODE.
        return !(d == Dialect::MySql && arg.contains('\\'))
            && parse_quoted(arg.trim(), d).is_some();
    }
    let (tokens, _) = tokens(e, d);
    !tokens.is_empty()
        && tokens.len() % 2 == 1
        && tokens.iter().enumerate().all(|(i, t)| {
            if i % 2 == 0 {
                t.kind == Tok::Num && NUMBER_RE.is_match(t.text(e))
            } else {
                matches!(t.kind, Tok::Punct(b'+' | b'-' | b'*' | b'/'))
            }
        })
}

pub(super) fn validate_default(expr: &str, d: Dialect, ty: &str) -> Result<(), String> {
    super::ddl::check_fragment(expr, d)?;
    if native_scalar(expr, d) {
        return Ok(());
    }
    convert_default(expr, d, d, &parse_type(d, ty)).map(|_| ())
}

/// Re-types every column for `to`, converts defaults and drops engine and (for ClickHouse)
/// foreign keys. Same dialect returns a clone. Engine-specific types and defaults that have
/// no equivalent are an error rather than being copied into the target DDL.
pub fn convert_schema(t: &TableSchema, from: Dialect, to: Dialect) -> Result<TableSchema, DbError> {
    if from == to {
        super::ddl::validate_table_ddl(t, from).map_err(DbError::Invalid)?;
        let mut out = t.clone();
        for c in &mut out.columns {
            if let Some(e) = &mut c.default_expr {
                *e = native_default(e, from);
            }
        }
        return Ok(out);
    }
    let mut out = t.clone();
    out.engine = None;
    for c in &mut out.columns {
        let fail = |m: String| DbError::Invalid(format!("column `{}`.`{}`: {m}", t.name, c.name));
        let nullable = column_nullable(from, c);
        let lt = parse_type(from, &c.data_type);
        if let Some(raw) = unknown_type(&lt) {
            return Err(fail(format!("type `{raw}` has no {to:?} equivalent")));
        }
        c.data_type = render_type(to, &lt, nullable && !c.primary_key);
        c.nullable = nullable && !c.primary_key;
        c.default_expr = match c.default_expr.as_deref() {
            None => None,
            Some(e) => convert_default(e, from, to, &lt).map_err(fail)?,
        };
    }
    if to == Dialect::ClickHouse {
        out.foreign_keys.clear();
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use LogicalType as L;

    #[test]
    fn parses_native_types() {
        assert_eq!(
            parse_type(Dialect::Postgres, "character varying(255)"),
            L::Varchar(Some(255))
        );
        assert_eq!(
            parse_type(Dialect::Postgres, "numeric(10,2)"),
            L::Decimal {
                precision: Some(10),
                scale: Some(2)
            }
        );
        assert_eq!(
            parse_type(Dialect::Postgres, "timestamp with time zone"),
            L::Timestamp { tz: true }
        );
        assert_eq!(
            parse_type(Dialect::Postgres, "integer[]"),
            L::Array(Box::new(L::Int32))
        );
        assert_eq!(parse_type(Dialect::Postgres, "jsonb"), L::Json);
        assert_eq!(parse_type(Dialect::MySql, "tinyint(1)"), L::Bool);
        assert_eq!(parse_type(Dialect::MySql, "int unsigned"), L::Int64);
        assert_eq!(parse_type(Dialect::MySql, "bigint(20) unsigned"), L::UInt64);
        assert_eq!(
            parse_type(Dialect::MySql, "datetime"),
            L::Timestamp { tz: false }
        );
        assert_eq!(
            parse_type(Dialect::MySql, "enum('a','b')"),
            L::Other("enum('a','b')".into())
        );
        assert_eq!(parse_type(Dialect::Sqlite, "INTEGER"), L::Int64);
        assert_eq!(
            parse_type(Dialect::Sqlite, "VARCHAR(40)"),
            L::Varchar(Some(40))
        );
        assert_eq!(parse_type(Dialect::Sqlite, ""), L::Other(String::new()));
        assert_eq!(parse_type(Dialect::ClickHouse, "Nullable(String)"), L::Text);
        assert_eq!(
            parse_type(Dialect::ClickHouse, "LowCardinality(Nullable(String))"),
            L::Text
        );
        assert_eq!(
            parse_type(Dialect::ClickHouse, "Array(Nullable(Int32))"),
            L::Array(Box::new(L::Int32))
        );
        assert_eq!(
            parse_type(Dialect::ClickHouse, "DateTime64(3, 'Asia/Shanghai')"),
            L::Timestamp { tz: true }
        );
        assert_eq!(
            parse_type(Dialect::ClickHouse, "Decimal(18, 4)"),
            L::Decimal {
                precision: Some(18),
                scale: Some(4)
            }
        );
        assert_eq!(
            strip_clickhouse_wrappers("LowCardinality(Nullable(String))"),
            ("String", true)
        );
    }

    #[test]
    fn render_parse_round_trip_per_dialect() {
        let common = vec![
            L::Bool,
            L::Int64,
            L::Float64,
            L::Decimal {
                precision: Some(12),
                scale: Some(3),
            },
            L::Varchar(Some(80)),
            L::Text,
            L::Bytes,
            L::Date,
            L::Timestamp { tz: false },
            L::Timestamp { tz: true },
        ];
        for d in Dialect::ALL {
            let mut types = common.clone();
            match d {
                Dialect::Postgres => types.extend([
                    L::Int16,
                    L::Int32,
                    L::Float32,
                    L::Char(Some(3)),
                    L::Time,
                    L::Uuid,
                    L::Json,
                    L::Array(Box::new(L::Text)),
                ]),
                Dialect::MySql => types.extend([
                    L::Int16,
                    L::Int32,
                    L::UInt64,
                    L::Float32,
                    L::Char(Some(3)),
                    L::Time,
                    L::Json,
                ]),
                Dialect::Sqlite => {
                    types.extend([L::Float32, L::Char(Some(3)), L::Time, L::Uuid, L::Json])
                }
                Dialect::ClickHouse => types.extend([
                    L::Int16,
                    L::Int32,
                    L::UInt64,
                    L::Float32,
                    L::Char(Some(3)),
                    L::Uuid,
                    L::Array(Box::new(L::Int64)),
                ]),
            }
            for t in types {
                // CH renders text/bytes/varchar as String: compare after one normalisation.
                let rendered = render_type(d, &t, false);
                let back = parse_type(d, &rendered);
                let expected = match (d, &t) {
                    (Dialect::ClickHouse, L::Varchar(_) | L::Bytes) => L::Text,
                    (Dialect::ClickHouse, L::Date) => L::Date,
                    _ => t.clone(),
                };
                assert_eq!(back, expected, "{d:?}: {t:?} -> {rendered}");
            }
        }
        assert_eq!(
            render_type(Dialect::ClickHouse, &L::Text, true),
            "Nullable(String)"
        );
        assert_eq!(render_type(Dialect::Postgres, &L::Text, true), "text");
    }

    #[test]
    fn convert_schema_across_dialects() {
        let t = TableSchema {
            database: "public".into(),
            name: "orders".into(),
            engine: Some("table".into()),
            row_estimate: None,
            comment: None,
            columns: vec![
                ColumnDef {
                    name: "id".into(),
                    data_type: "bigint".into(),
                    nullable: false,
                    primary_key: true,
                    default_expr: Some("nextval('orders_id_seq'::regclass)".into()),
                    comment: None,
                },
                ColumnDef {
                    name: "total".into(),
                    data_type: "numeric(10,2)".into(),
                    nullable: true,
                    primary_key: false,
                    default_expr: Some("0".into()),
                    comment: None,
                },
                ColumnDef {
                    name: "meta".into(),
                    data_type: "jsonb".into(),
                    nullable: true,
                    primary_key: false,
                    default_expr: None,
                    comment: None,
                },
            ],
            indexes: vec![],
            foreign_keys: vec![atelier_db_proto::ForeignKeyDef {
                name: "fk".into(),
                column: "id".into(),
                ref_table: "x".into(),
                ref_column: "id".into(),
            }],
        };
        let my = convert_schema(&t, Dialect::Postgres, Dialect::MySql).unwrap();
        assert_eq!(my.columns[0].data_type, "bigint");
        assert_eq!(my.columns[0].default_expr, None);
        assert_eq!(my.columns[1].data_type, "decimal(10,2)");
        assert_eq!(my.columns[1].default_expr.as_deref(), Some("0"));
        assert_eq!(my.columns[2].data_type, "json");
        assert_eq!(my.engine, None);
        let ch = convert_schema(&t, Dialect::Postgres, Dialect::ClickHouse).unwrap();
        assert_eq!(ch.columns[1].data_type, "Nullable(Decimal(10,2))");
        assert_eq!(ch.columns[0].data_type, "Int64");
        assert!(ch.foreign_keys.is_empty());
        assert_eq!(
            convert_schema(&t, Dialect::Postgres, Dialect::Postgres).unwrap(),
            t
        );
    }

    #[test]
    fn cross_engine_conversion_rejects_unknown_types_and_defaults() {
        use Dialect::*;
        let column = |ty: &str, def: Option<&str>| ColumnDef {
            name: "c".into(),
            data_type: ty.into(),
            nullable: true,
            primary_key: false,
            default_expr: def.map(Into::into),
            comment: None,
        };
        let table = |c: ColumnDef| TableSchema {
            database: "public".into(),
            name: "t".into(),
            engine: None,
            row_estimate: None,
            comment: None,
            columns: vec![c],
            indexes: vec![],
            foreign_keys: vec![],
        };
        let conv = |from, ty: &str, def: Option<&str>, to| {
            convert_schema(&table(column(ty, def)), from, to).map(|t| t.columns[0].clone())
        };
        for (from, ty, def, to) in [
            (MySql, "enum('a','b')", None, Postgres),
            (Postgres, "tsvector", None, MySql),
            (Sqlite, "", None, Postgres),
            (Postgres, "geometry[]", None, ClickHouse),
            (Postgres, "text", Some("'a' || 'b'"), MySql),
            (Postgres, "text", Some("lower('X')"), Sqlite),
            (Postgres, "text", Some("'x'); DROP TABLE u; --"), MySql),
            (Postgres, "integer", Some("1; DROP TABLE u"), MySql),
            (Postgres, "integer", Some("'Infinity'::integer"), MySql),
            (MySql, "int", Some("(rand())"), Postgres),
            (
                ClickHouse,
                "String",
                Some("MATERIALIZED lower(x)"),
                Postgres,
            ),
            (Postgres, "date", Some("now()"), MySql),
        ] {
            assert!(
                conv(from, ty, def, to).is_err(),
                "{from:?} {ty} {def:?} -> {to:?}"
            );
        }
        for target in [MySql, Postgres] {
            for invalid in ["pending", "NULL UNIQUE", "'x', extra int", "1 AS other"] {
                assert!(conv(MySql, "varchar(10)", Some(invalid), target).is_err());
            }
            for value in ["NULL", "word", r"C:\root"] {
                let source = MySql.string_literal(value);
                let column = conv(MySql, "varchar(10)", Some(&source), target).unwrap();
                assert_eq!(column.default_expr, Some(target.string_literal(value)));
            }
        }
        for expr in ["(lower('ABC'))", "(1+2)", "CURRENT_DATE"] {
            assert_eq!(
                conv(Sqlite, "TEXT", Some(expr), Sqlite)
                    .unwrap()
                    .default_expr
                    .as_deref(),
                Some(expr)
            );
        }
        let native = conv(MySql, "text", Some(r"'C:\\root'"), MySql).unwrap();
        assert_eq!(native.default_expr, Some(MySql.string_literal(r"C:\root")));
        // MySQL 8.0 TEXT/JSON defaults require outer parentheses around expressions/literals.
        assert_eq!(
            conv(MySql, "text", Some("('word')"), MySql)
                .unwrap()
                .default_expr
                .as_deref(),
            Some("('word')")
        );
        assert_eq!(
            conv(MySql, "text", Some(r"('C:\\root')"), MySql)
                .unwrap()
                .default_expr
                .as_deref(),
            Some("(_utf8mb4 X'433a5c726f6f74')")
        );
        let ok =
            |from, ty: &str, def: &str, to| conv(from, ty, Some(def), to).unwrap().default_expr;
        assert_eq!(
            ok(
                Postgres,
                "character varying(20)",
                "'it''s'::character varying",
                MySql
            )
            .as_deref(),
            Some("'it''s'")
        );
        assert_eq!(
            ok(Postgres, "text", r"'C:\dir'::text", MySql).as_deref(),
            Some(r"_utf8mb4 X'433a5c646972'")
        );
        assert_eq!(
            ok(Postgres, "integer", "'-1'::integer", Sqlite).as_deref(),
            Some("-1")
        );
        assert_eq!(
            ok(Postgres, "numeric(10,2)", "(0)::numeric", MySql).as_deref(),
            Some("0")
        );
        assert_eq!(
            ok(Postgres, "integer", "nextval('s'::regclass)", MySql),
            None
        );
        assert_eq!(
            ok(Postgres, "boolean", "true", Sqlite).as_deref(),
            Some("1")
        );
        assert_eq!(
            ok(MySql, "tinyint(1)", "1", Postgres).as_deref(),
            Some("TRUE")
        );
        assert_eq!(
            ok(MySql, "varchar(10)", "'pending'", Postgres).as_deref(),
            Some("'pending'")
        );
        assert_eq!(
            ok(MySql, "varchar(10)", "'it''s'", ClickHouse).as_deref(),
            Some(r"'it\'s'")
        );
        assert_eq!(
            ok(MySql, "datetime", "CURRENT_TIMESTAMP", Postgres).as_deref(),
            Some("CURRENT_TIMESTAMP")
        );
        assert_eq!(
            ok(Postgres, "timestamp without time zone", "now()", MySql).as_deref(),
            Some("CURRENT_TIMESTAMP(6)")
        );
        assert_eq!(
            ok(Sqlite, "DATETIME", "CURRENT_TIMESTAMP", ClickHouse).as_deref(),
            Some("now64(6)")
        );
        assert_eq!(
            ok(ClickHouse, "String", "''", Postgres).as_deref(),
            Some("''")
        );
        assert_eq!(ok(Sqlite, "TEXT", "NULL", MySql).as_deref(), Some("NULL"));
    }
}
