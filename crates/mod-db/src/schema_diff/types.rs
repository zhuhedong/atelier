//! Logical column types: parse a native type string per dialect, render it for another dialect,
//! and convert whole table schemas across engines.

use crate::dialect::Dialect;
use atelier_db_proto::{ColumnDef, TableSchema};
use serde::{Deserialize, Serialize};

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

fn portable_default(expr: &str) -> Option<String> {
    let e = expr.trim();
    let upper = e.to_ascii_uppercase();
    let numeric = e.parse::<f64>().is_ok();
    let quoted = e.len() >= 2
        && e.starts_with('\'')
        && e.ends_with('\'')
        && !e[1..e.len() - 1].contains('\\');
    (numeric
        || quoted
        || matches!(
            upper.as_str(),
            "NULL" | "TRUE" | "FALSE" | "CURRENT_TIMESTAMP"
        ))
    .then(|| e.to_string())
}

/// Re-types every column for `to`; drops engine-specific defaults, engine and (for ClickHouse)
/// foreign keys. Same dialect returns a clone.
pub fn convert_schema(t: &TableSchema, from: Dialect, to: Dialect) -> TableSchema {
    if from == to {
        return t.clone();
    }
    let mut out = t.clone();
    out.engine = None;
    for c in &mut out.columns {
        let nullable = column_nullable(from, c);
        let lt = parse_type(from, &c.data_type);
        c.data_type = render_type(to, &lt, nullable && !c.primary_key);
        c.nullable = nullable && !c.primary_key;
        c.default_expr = c.default_expr.as_deref().and_then(portable_default);
    }
    if to == Dialect::ClickHouse {
        out.foreign_keys.clear();
    }
    out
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
        let my = convert_schema(&t, Dialect::Postgres, Dialect::MySql);
        assert_eq!(my.columns[0].data_type, "bigint");
        assert_eq!(my.columns[0].default_expr, None);
        assert_eq!(my.columns[1].data_type, "decimal(10,2)");
        assert_eq!(my.columns[1].default_expr.as_deref(), Some("0"));
        assert_eq!(my.columns[2].data_type, "json");
        assert_eq!(my.engine, None);
        let ch = convert_schema(&t, Dialect::Postgres, Dialect::ClickHouse);
        assert_eq!(ch.columns[1].data_type, "Nullable(Decimal(10,2))");
        assert_eq!(ch.columns[0].data_type, "Int64");
        assert!(ch.foreign_keys.is_empty());
        assert_eq!(convert_schema(&t, Dialect::Postgres, Dialect::Postgres), t);
    }
}
