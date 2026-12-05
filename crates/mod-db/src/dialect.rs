//! SQL dialects of the relational drivers: identifier quoting and **executable** literal
//! rendering. `DbValue::to_sql_literal` is display-only; every SQL text that `mod-db` sends to
//! an engine (sync plans, transfers, exports) is rendered here.

use atelier_db_proto::DbValue;
use serde::{Deserialize, Serialize};
use std::sync::LazyLock;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Dialect {
    Postgres,
    MySql,
    Sqlite,
    ClickHouse,
}

static DECIMAL_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r"^[+-]?(\d+(\.\d*)?|\.\d+)([eE][+-]?\d+)?$").expect("decimal regex")
});

impl Dialect {
    pub const ALL: [Dialect; 4] = [
        Dialect::Postgres,
        Dialect::MySql,
        Dialect::Sqlite,
        Dialect::ClickHouse,
    ];

    pub fn from_driver_id(id: &str) -> Option<Self> {
        match id {
            "drv-postgres" => Some(Self::Postgres),
            "drv-mysql" => Some(Self::MySql),
            "drv-sqlite" => Some(Self::Sqlite),
            "drv-clickhouse" => Some(Self::ClickHouse),
            _ => None,
        }
    }

    pub fn driver_id(self) -> &'static str {
        match self {
            Self::Postgres => "drv-postgres",
            Self::MySql => "drv-mysql",
            Self::Sqlite => "drv-sqlite",
            Self::ClickHouse => "drv-clickhouse",
        }
    }

    /// PG/SQLite: `"x"` with `"` doubled; MySQL: `` `x` `` with `` ` `` doubled; ClickHouse:
    /// `` `x` `` with `` ` `` doubled and `\` escaped (CH treats backslash as an escape).
    pub fn quote_ident(self, ident: &str) -> String {
        match self {
            Self::Postgres | Self::Sqlite => format!("\"{}\"", ident.replace('"', "\"\"")),
            Self::MySql => format!("`{}`", ident.replace('`', "``")),
            Self::ClickHouse => format!("`{}`", ident.replace('\\', "\\\\").replace('`', "``")),
        }
    }

    /// `ns.name` with both parts quoted; an empty or missing namespace yields just `name`.
    pub fn qualify(self, ns: Option<&str>, name: &str) -> String {
        match ns.filter(|n| !n.is_empty()) {
            Some(ns) => format!("{}.{}", self.quote_ident(ns), self.quote_ident(name)),
            None => self.quote_ident(name),
        }
    }

    /// Quotes a `name` or `ns.name` table reference (split at the first `.`).
    pub fn quote_table_ref(self, table: &str) -> String {
        match table.split_once('.') {
            Some((ns, name)) => self.qualify(Some(ns), name),
            None => self.quote_ident(table),
        }
    }

    /// String literal that keeps its value whatever the session settings are:
    /// - SQLite: `'…'` with `'` doubled;
    /// - PG: `'…'` with `'` doubled, or `E'…'` with `\` escaped when the text contains a
    ///   backslash (independent of `standard_conforming_strings`);
    /// - MySQL: `'…'` with `'` doubled, or `_utf8mb4 X'…'` when the text contains a backslash,
    ///   NUL or another control character (independent of `NO_BACKSLASH_ESCAPES`);
    /// - ClickHouse (always backslash-escaping): `\` and `'` escaped, NUL as `\0`.
    pub fn string_literal(self, s: &str) -> String {
        let doubled = || format!("'{}'", s.replace('\'', "''"));
        match self {
            Self::Sqlite => doubled(),
            Self::Postgres if s.contains('\\') => {
                format!("E'{}'", s.replace('\\', "\\\\").replace('\'', "''"))
            }
            Self::Postgres => doubled(),
            Self::MySql if s.chars().any(|c| c == '\\' || c.is_control()) => {
                format!("_utf8mb4 X'{}'", hex_lower(s.as_bytes()))
            }
            Self::MySql => doubled(),
            Self::ClickHouse => {
                let mut out = String::with_capacity(s.len() + 2);
                out.push('\'');
                for c in s.chars() {
                    match c {
                        '\'' => out.push_str("\\'"),
                        '\\' => out.push_str("\\\\"),
                        '\0' => out.push_str("\\0"),
                        c => out.push(c),
                    }
                }
                out.push('\'');
                out
            }
        }
    }

    /// Executable literal for `v`.
    pub fn literal(self, v: &DbValue) -> String {
        match v {
            DbValue::Null => "NULL".into(),
            DbValue::Bool(b) => match self {
                Self::Sqlite => if *b { "1" } else { "0" }.into(),
                Self::ClickHouse => if *b { "true" } else { "false" }.into(),
                _ => if *b { "TRUE" } else { "FALSE" }.into(),
            },
            DbValue::Int64(i) => i.to_string(),
            DbValue::UInt64(u) => u.to_string(),
            DbValue::Float64(f) => self.float_literal(*f),
            DbValue::Decimal(s) if DECIMAL_RE.is_match(s) => s.clone(),
            DbValue::Timestamp(s) if self == Self::ClickHouse => {
                format!("parseDateTime64BestEffort({}, 6)", self.string_literal(s))
            }
            DbValue::Decimal(s)
            | DbValue::Text(s)
            | DbValue::Date(s)
            | DbValue::Time(s)
            | DbValue::Timestamp(s)
            | DbValue::Uuid(s)
            | DbValue::Json(s)
            | DbValue::BsonObjectId(s) => self.string_literal(s),
            DbValue::Bytes(b) => {
                let hex = hex_lower(b);
                match self {
                    Self::Postgres => format!("decode('{hex}', 'hex')"),
                    Self::MySql | Self::Sqlite => format!("X'{hex}'"),
                    Self::ClickHouse => format!("unhex('{hex}')"),
                }
            }
            DbValue::Array(items) => match self {
                Self::Postgres if items.is_empty() => "'{}'".into(),
                Self::Postgres => format!("ARRAY[{}]", self.join_literals(items)),
                Self::ClickHouse => format!("[{}]", self.join_literals(items)),
                Self::MySql | Self::Sqlite => self.string_literal(
                    &serde_json::Value::Array(items.iter().map(DbValue::to_json_value).collect())
                        .to_string(),
                ),
            },
        }
    }

    fn join_literals(self, items: &[DbValue]) -> String {
        items
            .iter()
            .map(|v| self.literal(v))
            .collect::<Vec<_>>()
            .join(", ")
    }

    fn float_literal(self, f: f64) -> String {
        if f.is_finite() {
            return format!("{f:?}");
        }
        match self {
            Self::Postgres if f.is_nan() => "'NaN'::float8".into(),
            Self::Postgres if f > 0.0 => "'Infinity'::float8".into(),
            Self::Postgres => "'-Infinity'::float8".into(),
            Self::ClickHouse if f.is_nan() => "nan".into(),
            Self::ClickHouse if f > 0.0 => "inf".into(),
            Self::ClickHouse => "-inf".into(),
            Self::Sqlite if f.is_nan() => "NULL".into(),
            Self::Sqlite if f > 0.0 => "9e999".into(),
            Self::Sqlite => "-9e999".into(),
            Self::MySql => "NULL".into(),
        }
    }
}

pub(crate) fn hex_lower(b: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(b.len() * 2);
    for byte in b {
        let _ = write!(s, "{byte:02x}");
    }
    s
}

/// Capability bit missing from `DriverCapabilities`: whether `ApplyStagedEdits` is implemented.
pub fn supports_staged_edits(driver_id: &str) -> bool {
    matches!(
        driver_id,
        "drv-sqlite" | "drv-postgres" | "drv-mysql" | "drv-clickhouse"
    )
}

/// Partition / compression statistics for a ClickHouse table (`system.parts`), sent through
/// `ExecuteQuery` with `read_only = true`.
pub fn clickhouse_table_stats_sql(db: &str, table: &str) -> String {
    let d = Dialect::ClickHouse;
    format!(
        "SELECT partition, count() AS parts, sum(rows) AS rows, \
         sum(data_compressed_bytes) AS compressed_bytes, \
         sum(data_uncompressed_bytes) AS uncompressed_bytes, \
         round(sum(data_uncompressed_bytes) / greatest(sum(data_compressed_bytes), 1), 2) AS compression_ratio \
         FROM system.parts WHERE active AND database = {} AND table = {} \
         GROUP BY partition ORDER BY partition",
        d.string_literal(db),
        d.string_literal(table)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use Dialect::*;

    #[test]
    fn driver_ids_round_trip() {
        for d in Dialect::ALL {
            assert_eq!(Dialect::from_driver_id(d.driver_id()), Some(d));
        }
        assert_eq!(Dialect::from_driver_id("drv-redis"), None);
        assert!(supports_staged_edits("drv-sqlite"));
        assert!(!supports_staged_edits("drv-mongodb"));
    }

    #[test]
    fn identifier_quoting_per_dialect() {
        assert_eq!(Postgres.quote_ident(r#"we"ird"#), r#""we""ird""#);
        assert_eq!(Sqlite.quote_ident("users"), r#""users""#);
        assert_eq!(MySql.quote_ident("a`b"), "`a``b`");
        assert_eq!(ClickHouse.quote_ident(r"a`b\c"), r"`a``b\\c`");
        assert_eq!(Postgres.qualify(Some("public"), "t"), r#""public"."t""#);
        assert_eq!(MySql.qualify(None, "t"), "`t`");
        assert_eq!(MySql.qualify(Some(""), "t"), "`t`");
        assert_eq!(Sqlite.quote_table_ref("main.t"), r#""main"."t""#);
    }

    #[test]
    fn string_literals_do_not_depend_on_session_escaping() {
        let s = r"it's a \' trap";
        assert_eq!(Postgres.string_literal(s), r"E'it''s a \\'' trap'");
        assert_eq!(Sqlite.string_literal(s), r"'it''s a \'' trap'");
        assert_eq!(
            MySql.string_literal(s),
            format!("_utf8mb4 X'{}'", hex_lower(s.as_bytes()))
        );
        assert_eq!(MySql.string_literal("a\0b"), "_utf8mb4 X'610062'");
        assert_eq!(
            MySql.string_literal("line\nnext"),
            "_utf8mb4 X'6c696e650a6e657874'"
        );
        assert_eq!(ClickHouse.string_literal(s), r"'it\'s a \\\' trap'");
        assert_eq!(ClickHouse.string_literal("a\0b"), r"'a\0b'");
        for d in [Postgres, MySql, Sqlite] {
            assert_eq!(d.string_literal("it's é"), "'it''s é'", "{d:?}");
        }
        assert_eq!(Postgres.string_literal(r"C:\x"), r"E'C:\\x'");
    }

    #[test]
    fn bytes_and_bool_literals_per_dialect() {
        let b = DbValue::Bytes(vec![0x00, 0xab, 0x10]);
        assert_eq!(Postgres.literal(&b), "decode('00ab10', 'hex')");
        assert_eq!(MySql.literal(&b), "X'00ab10'");
        assert_eq!(Sqlite.literal(&b), "X'00ab10'");
        assert_eq!(ClickHouse.literal(&b), "unhex('00ab10')");
        let t = DbValue::Bool(true);
        assert_eq!(Sqlite.literal(&t), "1");
        assert_eq!(Sqlite.literal(&DbValue::Bool(false)), "0");
        assert_eq!(Postgres.literal(&t), "TRUE");
        assert_eq!(MySql.literal(&t), "TRUE");
        assert_eq!(ClickHouse.literal(&t), "true");
    }

    #[test]
    fn other_literals() {
        assert_eq!(MySql.literal(&DbValue::Null), "NULL");
        assert_eq!(Postgres.literal(&DbValue::Decimal("10.50".into())), "10.50");
        assert_eq!(
            Postgres.literal(&DbValue::Decimal("1; DROP TABLE x".into())),
            "'1; DROP TABLE x'"
        );
        assert_eq!(Postgres.literal(&DbValue::Float64(1.5)), "1.5");
        assert_eq!(
            Postgres.literal(&DbValue::Float64(f64::NAN)),
            "'NaN'::float8"
        );
        assert_eq!(MySql.literal(&DbValue::Float64(f64::INFINITY)), "NULL");
        assert_eq!(
            Sqlite.literal(&DbValue::Float64(f64::NEG_INFINITY)),
            "-9e999"
        );
        assert_eq!(ClickHouse.literal(&DbValue::Float64(f64::INFINITY)), "inf");
        let arr = DbValue::Array(vec![DbValue::Int64(1), DbValue::Text("a'b".into())]);
        assert_eq!(Postgres.literal(&arr), "ARRAY[1, 'a''b']");
        assert_eq!(ClickHouse.literal(&arr), r"[1, 'a\'b']");
        assert_eq!(Sqlite.literal(&arr), r#"'[1,"a''b"]'"#);
        assert_eq!(Postgres.literal(&DbValue::Array(vec![])), "'{}'");
        assert_eq!(
            ClickHouse.literal(&DbValue::Timestamp("2024-01-02T03:04:05".into())),
            "parseDateTime64BestEffort('2024-01-02T03:04:05', 6)"
        );
        assert_eq!(
            Postgres.literal(&DbValue::Timestamp("2024-01-02T03:04:05".into())),
            "'2024-01-02T03:04:05'"
        );
        assert!(clickhouse_table_stats_sql("d'b", "t").contains(r"database = 'd\'b'"));
    }
}
