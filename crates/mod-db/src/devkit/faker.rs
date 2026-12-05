//! Deterministic fake data (hand-written SplitMix64 + word lists; plan §8 D3): generators are
//! inferred from column names and types, FK columns draw from caller-supplied pools and
//! unique columns get a per-row suffix.

use crate::dialect::Dialect;
use crate::schema_diff::ddl::is_auto_pk;
use crate::schema_diff::types::{LogicalType, parse_type};
use atelier_db_proto::{ColumnDef, DbValue, TableSchema};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// SplitMix64: tiny, fast, reproducible across platforms and versions.
#[derive(Clone, Debug)]
pub struct SplitMix64(u64);

impl SplitMix64 {
    pub fn new(seed: u64) -> Self {
        Self(seed)
    }

    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Uniform in `0..n` (`n > 0`).
    pub fn below(&mut self, n: u64) -> u64 {
        self.next_u64() % n.max(1)
    }

    pub fn range(&mut self, lo: i64, hi: i64) -> i64 {
        lo + self.below((hi - lo).max(1) as u64) as i64
    }

    pub fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len() as u64) as usize]
    }

    pub fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FakerLocale {
    ZhCn,
    EnUs,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FakeKind {
    Email,
    Phone,
    Name,
    Username,
    Url,
    Ip,
    Uuid,
    IdCard,
    Hash,
    Timestamp,
    UnixSeconds,
    UnixMillis,
    Date,
    Time,
    Status,
    Amount,
    Bool,
    Int,
    Float,
    Title,
    Text,
    Word,
    City,
    Address,
    Json,
    Bytes,
}

pub struct FakerSpec<'a> {
    pub table: &'a TableSchema,
    pub rows: usize,
    pub seed: u64,
    pub locale: FakerLocale,
    /// Column name → values to draw from (e.g. existing parent keys).
    pub fk_pools: BTreeMap<String, Vec<DbValue>>,
    /// Leave single-column integer / sequence PKs to the engine.
    pub skip_auto_pk: bool,
}

const ZH_SURNAMES: [&str; 12] = [
    "张", "王", "李", "赵", "刘", "陈", "杨", "黄", "周", "吴", "徐", "孙",
];
const ZH_GIVEN: [&str; 12] = [
    "伟", "芳", "娜", "敏", "静", "磊", "洋", "艳", "勇", "军", "杰", "婷",
];
const EN_FIRST: [&str; 12] = [
    "James", "Mary", "John", "Linda", "Robert", "Emma", "David", "Olivia", "Daniel", "Sophia",
    "Lucas", "Mia",
];
const EN_LAST: [&str; 10] = [
    "Smith", "Johnson", "Brown", "Taylor", "Miller", "Wilson", "Moore", "Clark", "Lewis", "Walker",
];
const ZH_CITIES: [&str; 8] = [
    "北京", "上海", "广州", "深圳", "杭州", "成都", "武汉", "南京",
];
const EN_CITIES: [&str; 8] = [
    "Seattle", "Austin", "Boston", "Denver", "Chicago", "Portland", "Atlanta", "Phoenix",
];
const ZH_STREETS: [&str; 6] = ["建国路", "人民路", "中山路", "解放路", "长江路", "文三路"];
const EN_STREETS: [&str; 6] = [
    "Main St", "Oak Ave", "Pine Rd", "Maple Dr", "Cedar Ln", "Elm St",
];
const WORDS: [&str; 16] = [
    "alpha", "bravo", "cloud", "delta", "ember", "falcon", "garden", "harbor", "island", "jade",
    "kernel", "lumen", "meadow", "nova", "orbit", "prism",
];
const ZH_WORDS: [&str; 12] = [
    "数据", "平台", "订单", "服务", "系统", "用户", "产品", "分析", "云端", "安全", "效率", "体验",
];
const STATUSES: [&str; 4] = ["active", "inactive", "pending", "disabled"];
const DOMAINS: [&str; 3] = ["example.com", "example.org", "mail.test"];

pub fn infer_generator(col: &ColumnDef, d: Dialect) -> FakeKind {
    let raw = col.name.to_lowercase();
    let n: String = raw.chars().filter(|c| c.is_alphanumeric()).collect();
    let t = parse_type(d, &col.data_type);
    let has = |s: &str| n.contains(s);
    let ends = |s: &str| raw.ends_with(s);
    use FakeKind as K;
    if has("email") || has("mail") {
        K::Email
    } else if has("phone") || has("mobile") || raw == "tel" || ends("_tel") {
        K::Phone
    } else if has("idcard") || has("idno") || has("ssn") {
        K::IdCard
    } else if has("password")
        || has("passwd")
        || has("hash")
        || has("secret")
        || has("token")
        || has("salt")
    {
        K::Hash
    } else if has("username") || has("login") || has("nickname") || has("account") {
        K::Username
    } else if ends("name") {
        K::Name
    } else if has("url") || has("website") || has("link") || has("avatar") || has("homepage") {
        K::Url
    } else if raw == "ip" || ends("_ip") || has("ipaddr") || has("ipaddress") {
        K::Ip
    } else if has("uuid") || has("guid") {
        K::Uuid
    } else if has("city") {
        K::City
    } else if has("address") || ends("addr") {
        K::Address
    } else if has("status") || raw == "state" {
        K::Status
    } else if [
        "amount", "price", "total", "balance", "cost", "fee", "salary",
    ]
    .iter()
    .any(|w| has(w))
    {
        K::Amount
    } else if ends("_ms") && t.is_integer() {
        K::UnixMillis
    } else if ends("_at") || ends("_time") || ends("time") || ends("date") || has("timestamp") {
        match t {
            _ if t.is_integer() => K::UnixSeconds,
            LogicalType::Date => K::Date,
            LogicalType::Time => K::Time,
            _ => K::Timestamp,
        }
    } else if has("title") || has("subject") {
        K::Title
    } else if [
        "description",
        "content",
        "comment",
        "note",
        "remark",
        "body",
    ]
    .iter()
    .any(|w| has(w))
    {
        K::Text
    } else {
        match t {
            LogicalType::Bool => K::Bool,
            _ if t.is_integer() => K::Int,
            LogicalType::Float32 | LogicalType::Float64 => K::Float,
            LogicalType::Decimal { .. } => K::Amount,
            LogicalType::Uuid => K::Uuid,
            LogicalType::Json => K::Json,
            LogicalType::Bytes => K::Bytes,
            LogicalType::Date => K::Date,
            LogicalType::Time => K::Time,
            LogicalType::Timestamp { .. } => K::Timestamp,
            LogicalType::Varchar(Some(n)) | LogicalType::Char(Some(n)) if n <= 32 => K::Word,
            LogicalType::Text | LogicalType::Varchar(_) => K::Text,
            _ => K::Word,
        }
    }
}

/// 2020-01-01T00:00:00Z .. 2026-01-01T00:00:00Z.
const TS_RANGE: (i64, i64) = (1_577_836_800, 1_767_225_600);

fn fmt_ts(secs: i64, f: &str) -> String {
    chrono::DateTime::<chrono::Utc>::from_timestamp(secs, 0)
        .map(|t| t.format(f).to_string())
        .unwrap_or_default()
}

fn uuid_v4(rng: &mut SplitMix64) -> String {
    let mut b = [0u8; 16];
    b[..8].copy_from_slice(&rng.next_u64().to_le_bytes());
    b[8..].copy_from_slice(&rng.next_u64().to_le_bytes());
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    uuid::Uuid::from_bytes(b).to_string()
}

struct Ctx<'a> {
    rng: SplitMix64,
    locale: FakerLocale,
    d: Dialect,
    _t: &'a TableSchema,
}

impl Ctx<'_> {
    fn name(&mut self) -> String {
        match self.locale {
            FakerLocale::ZhCn => format!(
                "{}{}",
                self.rng.pick(&ZH_SURNAMES),
                self.rng.pick(&ZH_GIVEN)
            ),
            FakerLocale::EnUs => {
                format!("{} {}", self.rng.pick(&EN_FIRST), self.rng.pick(&EN_LAST))
            }
        }
    }

    fn words(&mut self, n: usize) -> String {
        match self.locale {
            FakerLocale::ZhCn => (0..n)
                .map(|_| *self.rng.pick(&ZH_WORDS))
                .collect::<String>(),
            FakerLocale::EnUs => (0..n)
                .map(|_| *self.rng.pick(&WORDS))
                .collect::<Vec<_>>()
                .join(" "),
        }
    }

    fn phone(&mut self, i: Option<usize>) -> String {
        let tail = match i {
            Some(i) => (i as u64 + 10_000_000) % 1_000_000_000,
            None => self.rng.below(1_000_000_000),
        };
        match self.locale {
            FakerLocale::ZhCn => format!("1{}{tail:09}", self.rng.range(3, 10)),
            FakerLocale::EnUs => format!("+1-555-{:03}-{:04}", tail / 10_000 % 1000, tail % 10_000),
        }
    }

    /// Value for `kind`; `unique` is the row index for unique columns.
    fn value(&mut self, kind: FakeKind, col: &ColumnDef, unique: Option<usize>) -> DbValue {
        let t = parse_type(self.d, &col.data_type);
        let limit = match t {
            LogicalType::Varchar(Some(n)) | LogicalType::Char(Some(n)) => Some(n as usize),
            _ => None,
        };
        let suffix = |s: String| match unique {
            Some(i) => {
                let sfx = format!("_{i}");
                match limit {
                    Some(n) if s.chars().count() + sfx.len() > n => {
                        let keep = n.saturating_sub(sfx.len());
                        format!("{}{sfx}", s.chars().take(keep).collect::<String>())
                    }
                    _ => format!("{s}{sfx}"),
                }
            }
            None => s,
        };
        let text = |s: String| {
            let s = match limit {
                Some(n) => s.chars().take(n.max(1)).collect(),
                None => s,
            };
            DbValue::Text(s)
        };
        use FakeKind as K;
        match kind {
            K::Email => {
                let user = self.rng.pick(&EN_FIRST).to_lowercase();
                let r = self.rng.below(1000);
                let n = unique.map_or_else(|| r.to_string(), |i| format!("{}.{i}", r % 100));
                text(format!("{user}{n}@{}", self.rng.pick(&DOMAINS)))
            }
            K::Phone => {
                let p = self.phone(unique);
                if t.is_integer() {
                    DbValue::Int64(
                        p.chars()
                            .filter(char::is_ascii_digit)
                            .collect::<String>()
                            .parse()
                            .unwrap_or(0),
                    )
                } else {
                    text(p)
                }
            }
            K::IdCard => {
                let base = unique.map_or_else(|| self.rng.below(1_000_000_000_000), |i| i as u64);
                text(
                    format!("11010{}{base:012}", self.rng.range(1, 10))
                        .chars()
                        .take(18)
                        .collect(),
                )
            }
            K::Hash => {
                let h = format!(
                    "{:016x}{:016x}{:016x}{:016x}",
                    self.rng.next_u64(),
                    self.rng.next_u64(),
                    self.rng.next_u64(),
                    self.rng.next_u64()
                );
                text(h)
            }
            K::Name => {
                let n = self.name();
                text(suffix(n))
            }
            K::Username => {
                let u = format!(
                    "{}{}",
                    self.rng.pick(&EN_FIRST).to_lowercase(),
                    self.rng.below(100)
                );
                text(suffix(u))
            }
            K::Url => {
                let w = *self.rng.pick(&WORDS);
                let id = unique.map_or_else(|| self.rng.below(10_000) as usize, |i| i);
                text(format!("https://example.com/{w}/{id}"))
            }
            K::Ip => text(format!(
                "10.{}.{}.{}",
                self.rng.below(256),
                self.rng.below(256),
                self.rng.range(1, 255)
            )),
            K::Uuid => {
                let u = uuid_v4(&mut self.rng);
                if t == LogicalType::Uuid {
                    DbValue::Uuid(u)
                } else {
                    text(u)
                }
            }
            K::Timestamp => DbValue::Timestamp(fmt_ts(
                self.rng.range(TS_RANGE.0, TS_RANGE.1),
                "%Y-%m-%dT%H:%M:%S",
            )),
            K::UnixSeconds => DbValue::Int64(self.rng.range(TS_RANGE.0, TS_RANGE.1)),
            K::UnixMillis => DbValue::Int64(
                self.rng.range(TS_RANGE.0, TS_RANGE.1) * 1000 + self.rng.below(1000) as i64,
            ),
            K::Date => DbValue::Date(fmt_ts(self.rng.range(TS_RANGE.0, TS_RANGE.1), "%Y-%m-%d")),
            K::Time => DbValue::Time(fmt_ts(self.rng.range(0, 86_400), "%H:%M:%S")),
            K::Status => {
                let s = (*self.rng.pick(&STATUSES)).to_string();
                text(suffix(s))
            }
            K::Amount => {
                let cents = self.rng.range(100, 1_000_000);
                match t {
                    _ if t.is_integer() => DbValue::Int64(cents),
                    LogicalType::Float32 | LogicalType::Float64 => {
                        DbValue::Float64(cents as f64 / 100.0)
                    }
                    LogicalType::Decimal { scale, .. } => {
                        let scale = scale.unwrap_or(2) as usize;
                        let whole = cents / 100;
                        let frac = format!("{:02}", cents % 100);
                        let frac: String = frac
                            .chars()
                            .chain(std::iter::repeat('0'))
                            .take(scale)
                            .collect();
                        DbValue::Decimal(if scale == 0 {
                            whole.to_string()
                        } else {
                            format!("{whole}.{frac}")
                        })
                    }
                    _ => text(format!("{}.{:02}", cents / 100, cents % 100)),
                }
            }
            K::Bool => DbValue::Bool(self.rng.chance(50)),
            K::Int => match unique {
                Some(i) => DbValue::Int64(i as i64 + 1),
                None => DbValue::Int64(match t {
                    LogicalType::Int16 => self.rng.range(1, 100),
                    _ => self.rng.range(1, 10_000),
                }),
            },
            K::Float => DbValue::Float64(self.rng.range(0, 100_000) as f64 / 100.0),
            K::Title => {
                let w = self.words(3);
                text(suffix(w))
            }
            K::Text => {
                let n = self.rng.range(4, 10) as usize;
                let w = self.words(n);
                text(suffix(w))
            }
            K::Word => {
                let w = self.words(1);
                text(suffix(w))
            }
            K::City => {
                let c = match self.locale {
                    FakerLocale::ZhCn => *self.rng.pick(&ZH_CITIES),
                    FakerLocale::EnUs => *self.rng.pick(&EN_CITIES),
                };
                text(suffix(c.to_string()))
            }
            K::Address => {
                let no = self.rng.range(1, 999);
                let a = match self.locale {
                    FakerLocale::ZhCn => format!(
                        "{}市{}{no}号",
                        self.rng.pick(&ZH_CITIES),
                        self.rng.pick(&ZH_STREETS)
                    ),
                    FakerLocale::EnUs => format!(
                        "{no} {}, {}",
                        self.rng.pick(&EN_STREETS),
                        self.rng.pick(&EN_CITIES)
                    ),
                };
                text(suffix(a))
            }
            K::Json => DbValue::Json(
                serde_json::json!({ "seed": self.rng.below(1000), "tag": self.rng.pick(&WORDS) })
                    .to_string(),
            ),
            K::Bytes => DbValue::Bytes(
                self.rng
                    .next_u64()
                    .to_le_bytes()
                    .into_iter()
                    .chain(self.rng.next_u64().to_le_bytes())
                    .collect(),
            ),
        }
    }
}

/// Returns `(columns, rows)`. Same spec + seed ⇒ identical output.
pub fn generate_rows(spec: &FakerSpec<'_>, d: Dialect) -> (Vec<String>, Vec<Vec<DbValue>>) {
    let t = spec.table;
    let skip_pk = spec.skip_auto_pk && is_auto_pk(t, d);
    let cols: Vec<&ColumnDef> = t
        .columns
        .iter()
        .filter(|c| !(skip_pk && c.primary_key))
        .collect();
    let pk_count = t.columns.iter().filter(|c| c.primary_key).count();
    let unique: BTreeSet<String> = t
        .indexes
        .iter()
        .filter(|i| i.unique && i.columns.len() == 1)
        .map(|i| i.columns[0].to_lowercase())
        .chain(
            t.columns
                .iter()
                .filter(|c| c.primary_key && pk_count == 1)
                .map(|c| c.name.to_lowercase()),
        )
        .collect();
    let fk_cols: BTreeSet<String> = t
        .foreign_keys
        .iter()
        .map(|f| f.column.to_lowercase())
        .collect();
    let kinds: Vec<FakeKind> = cols.iter().map(|c| infer_generator(c, d)).collect();
    let mut ctx = Ctx {
        rng: SplitMix64::new(spec.seed),
        locale: spec.locale,
        d,
        _t: t,
    };
    let rows = (0..spec.rows)
        .map(|i| {
            cols.iter()
                .zip(&kinds)
                .map(|(c, &kind)| {
                    let lower = c.name.to_lowercase();
                    if let Some(pool) = spec.fk_pools.get(&c.name).filter(|p| !p.is_empty()) {
                        return ctx.rng.pick(pool).clone();
                    }
                    let is_unique = unique.contains(&lower);
                    if c.nullable && !is_unique && (fk_cols.contains(&lower) || ctx.rng.chance(10))
                    {
                        return DbValue::Null;
                    }
                    ctx.value(kind, c, is_unique.then_some(i))
                })
                .collect()
        })
        .collect();
    (cols.iter().map(|c| c.name.clone()).collect(), rows)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema_diff::ddl::tests::{col, fk, table};
    use atelier_db_proto::IndexDef;

    fn customers() -> TableSchema {
        let mut t = table(
            "customers",
            vec![
                col("id", "INTEGER", false, true),
                col("full_name", "VARCHAR(10)", false, false),
                col("email", "TEXT", false, false),
                col("phone", "TEXT", true, false),
                col("password_hash", "TEXT", false, false),
                col("id_card", "TEXT", true, false),
                col("balance", "NUMERIC(12,2)", true, false),
                col("is_vip", "BOOLEAN", false, false),
                col("created_at", "TIMESTAMP", false, false),
                col("created_at_ms", "INTEGER", false, false),
                col("profile", "JSON", true, false),
                col("code", "VARCHAR(6)", false, false),
            ],
        );
        t.indexes.push(IndexDef {
            name: "ux_email".into(),
            columns: vec!["email".into()],
            unique: true,
        });
        t.indexes.push(IndexDef {
            name: "ux_code".into(),
            columns: vec!["code".into()],
            unique: true,
        });
        t
    }

    #[test]
    fn infers_generators() {
        let t = customers();
        let kinds: Vec<FakeKind> = t
            .columns
            .iter()
            .map(|c| infer_generator(c, Dialect::Sqlite))
            .collect();
        use FakeKind as K;
        assert_eq!(
            kinds,
            [
                K::Int,
                K::Name,
                K::Email,
                K::Phone,
                K::Hash,
                K::IdCard,
                K::Amount,
                K::Bool,
                K::Timestamp,
                K::UnixMillis,
                K::Json,
                K::Word
            ]
        );
        assert_eq!(
            infer_generator(
                &col("updated_at", "bigint", false, false),
                Dialect::Postgres
            ),
            K::UnixSeconds
        );
        assert_eq!(
            infer_generator(&col("birth_date", "date", false, false), Dialect::Postgres),
            K::Date
        );
        assert_eq!(
            infer_generator(&col("client_ip", "text", false, false), Dialect::Postgres),
            K::Ip
        );
        assert_eq!(
            infer_generator(&col("trace", "uuid", false, false), Dialect::Postgres),
            K::Uuid
        );
    }

    #[test]
    fn reproducible_and_unique() {
        let t = customers();
        let spec = FakerSpec {
            table: &t,
            rows: 200,
            seed: 42,
            locale: FakerLocale::ZhCn,
            fk_pools: BTreeMap::new(),
            skip_auto_pk: true,
        };
        let (cols, a) = generate_rows(&spec, Dialect::Sqlite);
        let (_, b) = generate_rows(&spec, Dialect::Sqlite);
        assert_eq!(a, b, "same seed, same rows");
        assert!(!cols.contains(&"id".to_string()), "auto PK skipped");
        let other = generate_rows(&FakerSpec { seed: 43, ..spec }, Dialect::Sqlite).1;
        assert_ne!(a, other);
        for name in ["email", "code"] {
            let i = cols.iter().position(|c| c == name).unwrap();
            let set: BTreeSet<String> = a.iter().map(|r| r[i].to_display_string()).collect();
            assert_eq!(set.len(), 200, "{name} must be unique");
        }
        let code = cols.iter().position(|c| c == "code").unwrap();
        assert!(
            a.iter()
                .all(|r| r[code].to_display_string().chars().count() <= 6)
        );
        let name = cols.iter().position(|c| c == "full_name").unwrap();
        assert!(
            a.iter()
                .all(|r| r[name].to_display_string().chars().count() <= 10)
        );
        let email = cols.iter().position(|c| c == "email").unwrap();
        assert!(a.iter().all(|r| r[email].to_display_string().contains('@')));
        let ms = cols.iter().position(|c| c == "created_at_ms").unwrap();
        assert!(a.iter().all(|r| matches!(r[ms], DbValue::Int64(v) if (1_000_000_000_000..10_000_000_000_000).contains(&v))));
        let ts = cols.iter().position(|c| c == "created_at").unwrap();
        assert!(matches!(&a[0][ts], DbValue::Timestamp(s) if s.len() == 19 && &s[10..11] == "T"));
        let bal = cols.iter().position(|c| c == "balance").unwrap();
        assert!(a.iter().any(|r| matches!(&r[bal], DbValue::Decimal(s) if s.split('.').nth(1).is_some_and(|f| f.len() == 2))));
    }

    #[test]
    fn fk_pools_and_explicit_pk() {
        let mut orders = table(
            "orders",
            vec![
                col("order_no", "TEXT", false, true),
                col("customer_id", "INTEGER", false, false),
                col("coupon_id", "INTEGER", true, false),
            ],
        );
        orders
            .foreign_keys
            .push(fk("fk_c", "customer_id", "customers", "id"));
        orders
            .foreign_keys
            .push(fk("fk_p", "coupon_id", "coupons", "id"));
        let pool: Vec<DbValue> = (100..105).map(DbValue::Int64).collect();
        let spec = FakerSpec {
            table: &orders,
            rows: 50,
            seed: 7,
            locale: FakerLocale::EnUs,
            fk_pools: BTreeMap::from([("customer_id".to_string(), pool.clone())]),
            skip_auto_pk: true,
        };
        let (cols, rows) = generate_rows(&spec, Dialect::Sqlite);
        assert_eq!(
            cols,
            ["order_no", "customer_id", "coupon_id"],
            "text PK is not auto"
        );
        assert!(rows.iter().all(|r| pool.contains(&r[1])));
        assert!(
            rows.iter().all(|r| r[2] == DbValue::Null),
            "nullable FK without pool stays NULL"
        );
        let pks: BTreeSet<String> = rows.iter().map(|r| r[0].to_display_string()).collect();
        assert_eq!(pks.len(), 50);
    }
}
