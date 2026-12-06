//! Row-level data diff (hash join in memory; ordered merge for large single-key tables) and
//! data sync plans. Values compare semantically (`1` ≡ `true`, `10.50` ≡ `10.5`, timestamp
//! formatting differences).

use super::ddl::pk_columns;
use super::structure::SyncPlan;
use super::transfer::render_insert_batches;
use super::types::{LogicalType, parse_type};
use crate::dialect::{Dialect, hex_lower};
use crate::driver_hub::{DriverHub, Page, RequestOptions};
use crate::error::DbError;
use atelier_db_proto::{ConnectionConfig, DbValue};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::HashMap;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DataDiffOptions {
    /// Defaults to the source table's primary key.
    pub key_columns: Vec<String>,
    /// Defaults to every source column.
    pub columns: Option<Vec<String>>,
    pub page_size: usize,
    pub max_in_memory_rows: usize,
}

impl Default for DataDiffOptions {
    fn default() -> Self {
        Self {
            key_columns: Vec::new(),
            columns: None,
            page_size: 1000,
            max_in_memory_rows: 200_000,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RowDelta {
    pub key: Vec<DbValue>,
    /// `(column, target value, source value)`.
    pub changes: Vec<(String, DbValue, DbValue)>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct DataDiff {
    pub table: String,
    pub columns: Vec<String>,
    pub key_columns: Vec<String>,
    /// Full source rows (in `columns` order).
    pub only_in_source: Vec<Vec<DbValue>>,
    /// Key values only.
    pub only_in_target: Vec<Vec<DbValue>>,
    pub changed: Vec<RowDelta>,
    pub identical: u64,
}

impl DataDiff {
    pub fn is_identical(&self) -> bool {
        self.only_in_source.is_empty() && self.only_in_target.is_empty() && self.changed.is_empty()
    }
}

/// Exact decimal parsed into sign / integer digits / fraction digits (normalised).
struct Dec {
    neg: bool,
    int: String,
    frac: String,
}

fn parse_dec(s: &str) -> Option<Dec> {
    let s = s.trim();
    let (neg, body) = match s.as_bytes().first()? {
        b'-' => (true, &s[1..]),
        b'+' => (false, &s[1..]),
        _ => (false, s),
    };
    let (int, frac) = body.split_once('.').unwrap_or((body, ""));
    if (int.is_empty() && frac.is_empty())
        || !int.bytes().all(|b| b.is_ascii_digit())
        || !frac.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let int = int.trim_start_matches('0').to_string();
    let frac = frac.trim_end_matches('0').to_string();
    let zero = int.is_empty() && frac.is_empty();
    Some(Dec {
        neg: neg && !zero,
        int,
        frac,
    })
}

fn cmp_dec(a: &Dec, b: &Dec) -> Ordering {
    let mag = || {
        a.int
            .len()
            .cmp(&b.int.len())
            .then_with(|| a.int.cmp(&b.int))
            .then_with(|| a.frac.cmp(&b.frac))
    };
    match (a.neg, b.neg) {
        (false, true) => Ordering::Greater,
        (true, false) => Ordering::Less,
        (false, false) => mag(),
        (true, true) => mag().reverse(),
    }
}

enum Num {
    Exact(Dec),
    Float(f64),
}

fn as_num(v: &DbValue) -> Option<Num> {
    match v {
        DbValue::Bool(b) => Some(Num::Exact(parse_dec(if *b { "1" } else { "0" })?)),
        DbValue::Int64(i) => Some(Num::Exact(parse_dec(&i.to_string())?)),
        DbValue::UInt64(u) => Some(Num::Exact(parse_dec(&u.to_string())?)),
        DbValue::Decimal(s) => parse_dec(s)
            .map(Num::Exact)
            .or_else(|| s.parse().ok().map(Num::Float)),
        DbValue::Float64(f) => Some(Num::Float(*f)),
        _ => None,
    }
}

fn num_f64(n: &Num) -> f64 {
    match n {
        Num::Float(f) => *f,
        Num::Exact(d) => format!(
            "{}{}.{}",
            if d.neg { "-" } else { "" },
            if d.int.is_empty() { "0" } else { &d.int },
            d.frac
        )
        .parse()
        .unwrap_or(f64::NAN),
    }
}

fn cmp_num(a: &Num, b: &Num) -> Ordering {
    match (a, b) {
        (Num::Exact(x), Num::Exact(y)) => cmp_dec(x, y),
        _ => num_f64(a).total_cmp(&num_f64(b)),
    }
}

fn rank(v: &DbValue) -> u8 {
    match v {
        DbValue::Null => 0,
        DbValue::Bool(_) => 1,
        DbValue::Int64(_) | DbValue::UInt64(_) | DbValue::Float64(_) | DbValue::Decimal(_) => 2,
        DbValue::Bytes(_) => 4,
        DbValue::Array(_) => 5,
        _ => 3,
    }
}

fn text_of(v: &DbValue) -> &str {
    match v {
        DbValue::Text(s)
        | DbValue::Date(s)
        | DbValue::Time(s)
        | DbValue::Timestamp(s)
        | DbValue::Uuid(s)
        | DbValue::Json(s)
        | DbValue::BsonObjectId(s)
        | DbValue::Decimal(s) => s,
        _ => "",
    }
}

/// Total order: Null < Bool < numbers (compared numerically) < text-like < Bytes < Array.
pub fn cmp_db_values(a: &DbValue, b: &DbValue) -> Ordering {
    let (ra, rb) = (rank(a), rank(b));
    if ra != rb {
        return ra.cmp(&rb);
    }
    match (a, b) {
        (DbValue::Bool(x), DbValue::Bool(y)) => x.cmp(y),
        (DbValue::Bytes(x), DbValue::Bytes(y)) => x.cmp(y),
        (DbValue::Array(x), DbValue::Array(y)) => {
            for (p, q) in x.iter().zip(y) {
                let o = cmp_db_values(p, q);
                if o != Ordering::Equal {
                    return o;
                }
            }
            x.len().cmp(&y.len())
        }
        _ if ra == 2 => match (as_num(a), as_num(b)) {
            (Some(x), Some(y)) => cmp_num(&x, &y),
            _ => text_of(a).cmp(text_of(b)),
        },
        _ => text_of(a).cmp(text_of(b)),
    }
}

/// `2024-01-02 03:04:05.000000+00:00` → `2024-01-02T03:04:05`; dates gain `T00:00:00`.
fn normalize_temporal(s: &str) -> Option<String> {
    let s = s.trim();
    let b = s.as_bytes();
    if b.len() < 10 || b[4] != b'-' || b[7] != b'-' || !b[..4].iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut out = s.replacen(' ', "T", 1);
    for suffix in ["Z", "+00:00", "+0000", "+00"] {
        if let Some(stripped) = out.strip_suffix(suffix) {
            out = stripped.to_string();
            break;
        }
    }
    if let Some(dot) = out.rfind('.')
        && dot > 10
        && out[dot + 1..].bytes().all(|c| c.is_ascii_digit())
    {
        let frac = out[dot + 1..].trim_end_matches('0').to_string();
        out.truncate(dot);
        if !frac.is_empty() {
            out.push('.');
            out.push_str(&frac);
        }
    }
    if out.len() == 10 {
        out.push_str("T00:00:00");
    }
    Some(out)
}

/// Semantic equality across engines.
pub fn values_equivalent(a: &DbValue, b: &DbValue) -> bool {
    use DbValue as V;
    match (a, b) {
        (V::Null, V::Null) => true,
        (V::Null, _) | (_, V::Null) => false,
        (V::Float64(x), V::Float64(y)) => x == y || (x.is_nan() && y.is_nan()),
        (V::Bytes(x), V::Bytes(y)) => x == y,
        (V::Array(x), V::Array(y)) => {
            x.len() == y.len() && x.iter().zip(y).all(|(p, q)| values_equivalent(p, q))
        }
        (V::Json(x), V::Json(y)) | (V::Json(x), V::Text(y)) | (V::Text(x), V::Json(y)) => {
            match (
                serde_json::from_str::<serde_json::Value>(x),
                serde_json::from_str::<serde_json::Value>(y),
            ) {
                (Ok(p), Ok(q)) => p == q,
                _ => x == y,
            }
        }
        (V::Uuid(x), V::Uuid(y) | V::Text(y)) | (V::Text(x), V::Uuid(y)) => {
            x.eq_ignore_ascii_case(y)
        }
        (V::Text(t), n) | (n, V::Text(t)) if rank(n) <= 2 => {
            match (as_num(n), parse_dec(t).map(Num::Exact)) {
                (Some(p), Some(q)) => cmp_num(&p, &q) == Ordering::Equal,
                _ => false,
            }
        }
        _ if rank(a) <= 2 && rank(b) <= 2 && rank(a) > 0 => match (as_num(a), as_num(b)) {
            (Some(p), Some(q)) => cmp_num(&p, &q) == Ordering::Equal,
            _ => false,
        },
        (
            V::Date(_) | V::Timestamp(_) | V::Time(_) | V::Text(_),
            V::Date(_) | V::Timestamp(_) | V::Time(_) | V::Text(_),
        ) => {
            let (x, y) = (text_of(a), text_of(b));
            x == y
                || matches!((normalize_temporal(x), normalize_temporal(y)), (Some(p), Some(q)) if p == q)
        }
        _ => a == b,
    }
}

/// Canonical hash key (equivalent values produce equal keys).
fn key_repr(v: &DbValue) -> String {
    match v {
        DbValue::Null => "n".into(),
        DbValue::Bytes(b) => format!("b:{}", hex_lower(b)),
        DbValue::Array(items) => format!(
            "a:[{}]",
            items.iter().map(key_repr).collect::<Vec<_>>().join(",")
        ),
        DbValue::Uuid(s) => format!("s:{}", s.to_lowercase()),
        DbValue::Text(s) if parse_dec(s).is_some() => key_repr(&DbValue::Decimal(s.clone())),
        _ if rank(v) <= 2 => match as_num(v) {
            Some(Num::Exact(d)) => {
                format!("d:{}{}.{}", if d.neg { "-" } else { "" }, d.int, d.frac)
            }
            Some(Num::Float(f)) => format!("f:{f:?}"),
            None => format!("s:{}", text_of(v)),
        },
        _ => {
            let t = text_of(v);
            format!(
                "s:{}",
                normalize_temporal(t).unwrap_or_else(|| t.to_string())
            )
        }
    }
}

/// How key values are matched: only declared numeric keys are compared numerically (`1` and
/// `1.0` match), UUID keys case-insensitively; every other key keeps its exact text (`1` and
/// `01` are different keys).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyKind {
    Numeric,
    Uuid,
    Exact,
}

impl KeyKind {
    pub fn of(d: Dialect, data_type: &str) -> Self {
        match parse_type(d, data_type) {
            t if t.is_numeric() => Self::Numeric,
            LogicalType::Uuid => Self::Uuid,
            _ => Self::Exact,
        }
    }
}

fn key_repr_as(v: &DbValue, kind: KeyKind) -> String {
    match (kind, v) {
        (KeyKind::Numeric, _) => key_repr(v),
        (KeyKind::Uuid, DbValue::Text(s) | DbValue::Uuid(s)) => format!("s:{}", s.to_lowercase()),
        (_, DbValue::Text(s)) => format!("t:{s}"),
        _ => key_repr(v),
    }
}

fn collision(side: &str, key: &[DbValue]) -> DbError {
    DbError::Invalid(format!(
        "two {side} rows share the key {key:?} after normalisation; refusing to diff (no sync plan)"
    ))
}

/// Pure diff of two row sets sharing `cols` (key columns at `key_idx`, matched per
/// `key_kinds`, missing kinds are [`KeyKind::Exact`]). Two rows of one side mapping to the
/// same key is an error: pairing them would report wrong inserts and deletes.
pub fn diff_rows(
    cols: &[String],
    key_idx: &[usize],
    key_kinds: &[KeyKind],
    src: &[Vec<DbValue>],
    dst: &[Vec<DbValue>],
) -> Result<DataDiff, DbError> {
    let key_of = |r: &[DbValue]| {
        key_idx
            .iter()
            .enumerate()
            .map(|(n, &i)| key_repr_as(&r[i], key_kinds.get(n).copied().unwrap_or(KeyKind::Exact)))
            .collect::<Vec<_>>()
    };
    let key_vals = |r: &[DbValue]| key_idx.iter().map(|&i| r[i].clone()).collect::<Vec<_>>();
    let mut dst_map: HashMap<Vec<String>, usize> = HashMap::with_capacity(dst.len());
    for (i, r) in dst.iter().enumerate() {
        if dst_map.insert(key_of(r), i).is_some() {
            return Err(collision("target", &key_vals(r)));
        }
    }
    let mut src_keys: std::collections::HashSet<Vec<String>> =
        std::collections::HashSet::with_capacity(src.len());
    let mut out = DataDiff {
        columns: cols.to_vec(),
        key_columns: key_idx.iter().map(|&i| cols[i].clone()).collect(),
        ..DataDiff::default()
    };
    let mut matched = vec![false; dst.len()];
    for s in src {
        let k = key_of(s);
        if !src_keys.insert(k.clone()) {
            return Err(collision("source", &key_vals(s)));
        }
        match dst_map.get(&k) {
            None => out.only_in_source.push(s.clone()),
            Some(&j) => {
                matched[j] = true;
                compare_pair(cols, key_idx, s, &dst[j], &mut out);
            }
        }
    }
    for (j, d) in dst.iter().enumerate() {
        if !matched[j] {
            out.only_in_target.push(key_vals(d));
        }
    }
    Ok(out)
}

fn compare_pair(
    cols: &[String],
    key_idx: &[usize],
    s: &[DbValue],
    d: &[DbValue],
    out: &mut DataDiff,
) {
    let changes: Vec<(String, DbValue, DbValue)> = (0..cols.len())
        .filter(|i| !key_idx.contains(i))
        .filter(|&i| !values_equivalent(&s[i], &d[i]))
        .map(|i| (cols[i].clone(), d[i].clone(), s[i].clone()))
        .collect();
    if changes.is_empty() {
        out.identical += 1;
    } else {
        out.changed.push(RowDelta {
            key: key_idx.iter().map(|&i| s[i].clone()).collect(),
            changes,
        });
    }
}

struct Pager<'a> {
    hub: &'a DriverHub,
    cfg: &'a ConnectionConfig,
    sql: String,
    page_size: usize,
    offset: usize,
    buf: std::collections::VecDeque<Vec<DbValue>>,
    done: bool,
}

impl<'a> Pager<'a> {
    fn new(hub: &'a DriverHub, cfg: &'a ConnectionConfig, sql: String, page_size: usize) -> Self {
        Self {
            hub,
            cfg,
            sql,
            page_size: page_size.clamp(1, 10_000),
            offset: 0,
            buf: Default::default(),
            done: false,
        }
    }

    async fn fill(&mut self) -> Result<(), DbError> {
        if self.done || !self.buf.is_empty() {
            return Ok(());
        }
        let page = self
            .hub
            .execute(
                self.cfg,
                &self.sql,
                Page {
                    limit: self.page_size,
                    offset: self.offset,
                },
                true,
                RequestOptions::default(),
            )
            .await?;
        self.offset += page.rows.len();
        self.done = !page.has_more || page.rows.is_empty();
        self.buf.extend(page.rows);
        Ok(())
    }

    async fn next(&mut self) -> Result<Option<Vec<DbValue>>, DbError> {
        self.fill().await?;
        Ok(self.buf.pop_front())
    }

    /// Reads up to `max` rows; `Ok(true)` when the source was exhausted within the budget.
    async fn collect(&mut self, out: &mut Vec<Vec<DbValue>>, max: usize) -> Result<bool, DbError> {
        while out.len() <= max {
            match self.next().await? {
                Some(r) => out.push(r),
                None => return Ok(true),
            }
        }
        Ok(false)
    }
}

fn dialect_of(c: &ConnectionConfig) -> Result<Dialect, DbError> {
    Dialect::from_driver_id(&c.driver_id)
        .ok_or_else(|| DbError::Invalid(format!("`{}` is not a SQL driver", c.driver_id)))
}

fn select_sql(d: Dialect, table: &str, cols: &[String], keys: &[String]) -> String {
    let list = |v: &[String]| {
        v.iter()
            .map(|c| d.quote_ident(c))
            .collect::<Vec<_>>()
            .join(", ")
    };
    format!(
        "SELECT {} FROM {} ORDER BY {}",
        list(cols),
        d.quote_table_ref(table),
        list(keys)
    )
}

/// Reads both tables ordered by key (read-only, paged). Up to `max_in_memory_rows` per side a
/// hash diff is used; beyond that only a single numeric / UUID key allows an ordered merge
/// (text collations differ across engines, so merging on text keys would be wrong).
pub async fn diff_table_data(
    hub: &DriverHub,
    src: &ConnectionConfig,
    src_table: &str,
    dst: &ConnectionConfig,
    dst_table: &str,
    o: &DataDiffOptions,
) -> Result<DataDiff, DbError> {
    let (sd, dd) = (dialect_of(src)?, dialect_of(dst)?);
    let schema = hub.describe_table(src, src_table).await?;
    let cols: Vec<String> = o
        .columns
        .clone()
        .unwrap_or_else(|| schema.columns.iter().map(|c| c.name.clone()).collect());
    let keys: Vec<String> = if o.key_columns.is_empty() {
        pk_columns(&schema)
    } else {
        o.key_columns.clone()
    };
    if keys.is_empty() {
        return Err(DbError::Invalid(format!(
            "table `{src_table}` has no primary key; pass key_columns"
        )));
    }
    let key_idx: Vec<usize> = keys
        .iter()
        .map(|k| {
            cols.iter()
                .position(|c| c.eq_ignore_ascii_case(k))
                .ok_or_else(|| DbError::Invalid(format!("key column `{k}` is not compared")))
        })
        .collect::<Result<_, _>>()?;
    let mut sp = Pager::new(
        hub,
        src,
        select_sql(sd, src_table, &cols, &keys),
        o.page_size,
    );
    let mut dp = Pager::new(
        hub,
        dst,
        select_sql(dd, dst_table, &cols, &keys),
        o.page_size,
    );
    let key_kinds: Vec<KeyKind> = keys
        .iter()
        .map(|k| {
            schema
                .columns
                .iter()
                .find(|c| c.name.eq_ignore_ascii_case(k))
                .map_or(KeyKind::Exact, |c| KeyKind::of(sd, &c.data_type))
        })
        .collect();
    let (mut srows, mut drows) = (Vec::new(), Vec::new());
    let s_done = sp.collect(&mut srows, o.max_in_memory_rows).await?;
    let d_done = dp.collect(&mut drows, o.max_in_memory_rows).await?;
    if s_done && d_done {
        let mut diff = diff_rows(&cols, &key_idx, &key_kinds, &srows, &drows)?;
        diff.table = dst_table.to_string();
        return Ok(diff);
    }
    let target_schema = hub.describe_table(dst, dst_table).await?;
    let key_type = |schema: &atelier_db_proto::TableSchema, dialect| {
        schema
            .columns
            .iter()
            .find(|c| c.name.eq_ignore_ascii_case(&keys[0]))
            .map(|c| parse_type(dialect, &c.data_type))
    };
    let src_key = key_type(&schema, sd);
    let dst_key = key_type(&target_schema, dd);
    // Integer widths can differ: both sides use exact numeric order. Decimal
    // keys (including varying scale) are checked again on the wire below.
    let numeric = |t: &LogicalType| t.is_integer() || matches!(t, LogicalType::Decimal { .. });
    let numeric_keys =
        src_key.as_ref().is_some_and(numeric) && dst_key.as_ref().is_some_and(numeric);
    let uuid_keys = src_key == Some(LogicalType::Uuid) && dst_key == Some(LogicalType::Uuid);
    if key_idx.len() != 1 || !(numeric_keys || uuid_keys) {
        return Err(DbError::Invalid(format!(
            "`{src_table}` exceeds {} rows; large data diff needs compatible numeric or UUID keys on both tables",
            o.max_in_memory_rows
        )));
    }
    let k = key_idx[0];
    let mut out = DataDiff {
        table: dst_table.into(),
        columns: cols.clone(),
        key_columns: keys,
        ..DataDiff::default()
    };
    let mut s_iter = srows.into_iter();
    let mut d_iter = drows.into_iter();
    let next_s = async |it: &mut std::vec::IntoIter<Vec<DbValue>>,
                        p: &mut Pager<'_>|
           -> Result<Option<Vec<DbValue>>, DbError> {
        match it.next() {
            Some(r) => Ok(Some(r)),
            None => p.next().await,
        }
    };
    let key_ord = |a: &DbValue, b: &DbValue| match (a, b) {
        (DbValue::Uuid(a) | DbValue::Text(a), DbValue::Uuid(b) | DbValue::Text(b)) => {
            a.to_lowercase().cmp(&b.to_lowercase())
        }
        (a, b) => cmp_db_values(a, b),
    };
    let check = |prev: &mut Option<DbValue>, cur: &Option<Vec<DbValue>>, side: &str| {
        if let Some(r) = cur {
            let key = r
                .get(k)
                .ok_or_else(|| DbError::Invalid(format!("missing {side} merge key")))?;
            let valid = if numeric_keys {
                matches!(key, DbValue::Int64(_) | DbValue::UInt64(_))
                    || matches!(key, DbValue::Decimal(s) if parse_dec(s).is_some())
            } else {
                matches!(key, DbValue::Text(_) | DbValue::Uuid(_))
            };
            if !valid {
                return Err(DbError::Invalid(format!(
                    "{side} key value is incompatible with ordered merge"
                )));
            }
            if let Some(p) = prev {
                match key_ord(p, key) {
                    Ordering::Equal => return Err(collision(side, std::slice::from_ref(key))),
                    Ordering::Greater => {
                        return Err(DbError::Invalid(format!(
                            "{side} keys are not in merge order"
                        )));
                    }
                    Ordering::Less => {}
                }
            }
            *prev = Some(r[k].clone());
        }
        Ok(())
    };
    let (mut prev_s, mut prev_d) = (None, None);
    let mut s = next_s(&mut s_iter, &mut sp).await?;
    check(&mut prev_s, &s, "source")?;
    let mut d = next_s(&mut d_iter, &mut dp).await?;
    check(&mut prev_d, &d, "target")?;
    loop {
        match (&s, &d) {
            (None, None) => break,
            (Some(sr), None) => {
                out.only_in_source.push(sr.clone());
                s = next_s(&mut s_iter, &mut sp).await?;
                check(&mut prev_s, &s, "source")?;
            }
            (None, Some(dr)) => {
                out.only_in_target.push(vec![dr[k].clone()]);
                d = next_s(&mut d_iter, &mut dp).await?;
                check(&mut prev_d, &d, "target")?;
            }
            (Some(sr), Some(dr)) => match key_ord(&sr[k], &dr[k]) {
                Ordering::Less => {
                    out.only_in_source.push(sr.clone());
                    s = next_s(&mut s_iter, &mut sp).await?;
                    check(&mut prev_s, &s, "source")?;
                }
                Ordering::Greater => {
                    out.only_in_target.push(vec![dr[k].clone()]);
                    d = next_s(&mut d_iter, &mut dp).await?;
                    check(&mut prev_d, &d, "target")?;
                }
                Ordering::Equal => {
                    compare_pair(&cols, &key_idx, sr, dr, &mut out);
                    s = next_s(&mut s_iter, &mut sp).await?;
                    check(&mut prev_s, &s, "source")?;
                    d = next_s(&mut d_iter, &mut dp).await?;
                    check(&mut prev_d, &d, "target")?;
                }
            },
        }
    }
    Ok(out)
}

fn where_key(d: Dialect, keys: &[String], vals: &[DbValue]) -> String {
    keys.iter()
        .zip(vals)
        .map(|(k, v)| match v {
            DbValue::Null => format!("{} IS NULL", d.quote_ident(k)),
            v => format!("{} = {}", d.quote_ident(k), d.literal(v)),
        })
        .collect::<Vec<_>>()
        .join(" AND ")
}

/// INSERT missing rows, UPDATE changed cells, DELETE target-only rows when `allow_delete`.
/// ClickHouse uses `ALTER TABLE … UPDATE / DELETE` mutations.
pub fn plan_data_sync(
    diff: &DataDiff,
    target: Dialect,
    table: &str,
    allow_delete: bool,
) -> SyncPlan {
    let d = target;
    let t = d.quote_table_ref(table);
    let mut plan = SyncPlan::default();
    plan.statements.extend(render_insert_batches(
        d,
        table,
        &diff.columns,
        &diff.only_in_source,
        1 << 20,
    ));
    for delta in &diff.changed {
        let set = delta
            .changes
            .iter()
            .map(|(c, _, v)| format!("{} = {}", d.quote_ident(c), d.literal(v)))
            .collect::<Vec<_>>()
            .join(", ");
        let w = where_key(d, &diff.key_columns, &delta.key);
        plan.statements.push(match d {
            Dialect::ClickHouse => format!("ALTER TABLE {t} UPDATE {set} WHERE {w}"),
            _ => format!("UPDATE {t} SET {set} WHERE {w}"),
        });
    }
    if allow_delete {
        for key in &diff.only_in_target {
            plan.destructive = true;
            let w = where_key(d, &diff.key_columns, key);
            plan.statements.push(match d {
                Dialect::ClickHouse => format!("ALTER TABLE {t} DELETE WHERE {w}"),
                _ => format!("DELETE FROM {t} WHERE {w}"),
            });
        }
    } else if !diff.only_in_target.is_empty() {
        plan.warnings.push(format!(
            "{} rows exist only in the target and were kept",
            diff.only_in_target.len()
        ));
    }
    if d == Dialect::ClickHouse && !diff.changed.is_empty() {
        plan.warnings
            .push("ClickHouse mutations are asynchronous and not atomic".into());
    }
    plan
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::driver_hub::tests::{caps, test_cfg};
    use crate::secrets::NoSecrets;
    use DbValue as V;

    #[test]
    fn total_order_and_equivalence() {
        assert_eq!(cmp_db_values(&V::Null, &V::Bool(false)), Ordering::Less);
        assert_eq!(
            cmp_db_values(&V::Int64(2), &V::Decimal("10.5".into())),
            Ordering::Less
        );
        assert_eq!(
            cmp_db_values(&V::Decimal("-1.5".into()), &V::Int64(-1)),
            Ordering::Less
        );
        assert_eq!(
            cmp_db_values(
                &V::Decimal("123456789012345678901234567890".into()),
                &V::UInt64(u64::MAX)
            ),
            Ordering::Greater
        );
        assert_eq!(
            cmp_db_values(&V::Float64(0.5), &V::Int64(1)),
            Ordering::Less
        );
        assert_eq!(
            cmp_db_values(&V::Int64(999), &V::Text("a".into())),
            Ordering::Less
        );
        assert_eq!(
            cmp_db_values(&V::Text("z".into()), &V::Bytes(vec![0])),
            Ordering::Less
        );
        assert_eq!(
            cmp_db_values(&V::Bytes(vec![9]), &V::Array(vec![])),
            Ordering::Less
        );

        assert!(values_equivalent(&V::Int64(1), &V::Bool(true)));
        assert!(values_equivalent(&V::Int64(0), &V::Bool(false)));
        assert!(!values_equivalent(&V::Int64(2), &V::Bool(true)));
        assert!(values_equivalent(
            &V::Decimal("10.50".into()),
            &V::Decimal("10.5".into())
        ));
        assert!(values_equivalent(
            &V::Decimal("10.50".into()),
            &V::Text("10.5".into())
        ));
        assert!(values_equivalent(
            &V::Int64(10),
            &V::Decimal("10.000".into())
        ));
        assert!(values_equivalent(
            &V::Float64(0.1),
            &V::Decimal("0.1".into())
        ));
        assert!(values_equivalent(
            &V::Timestamp("2024-01-02T03:04:05".into()),
            &V::Text("2024-01-02 03:04:05.000000".into())
        ));
        assert!(values_equivalent(
            &V::Timestamp("2024-01-02T03:04:05Z".into()),
            &V::Timestamp("2024-01-02 03:04:05+00:00".into())
        ));
        assert!(values_equivalent(
            &V::Date("2024-01-02".into()),
            &V::Timestamp("2024-01-02T00:00:00".into())
        ));
        assert!(!values_equivalent(
            &V::Timestamp("2024-01-02T03:04:05".into()),
            &V::Timestamp("2024-01-02T03:04:06".into())
        ));
        assert!(values_equivalent(
            &V::Json(r#"{"a":1,"b":[1]}"#.into()),
            &V::Text(r#"{ "b": [1], "a": 1 }"#.into())
        ));
        assert!(values_equivalent(
            &V::Uuid("ABC".into()),
            &V::Text("abc".into())
        ));
        assert!(!values_equivalent(&V::Null, &V::Text(String::new())));
        assert!(values_equivalent(&V::Null, &V::Null));
        assert!(!values_equivalent(
            &V::Text("a".into()),
            &V::Text("A".into())
        ));
        assert_eq!(key_repr(&V::Int64(1)), key_repr(&V::Decimal("1.0".into())));
        assert_eq!(key_repr(&V::Text("7".into())), key_repr(&V::Int64(7)));
    }

    #[test]
    fn hash_diff_counts_and_sync_plan() {
        let cols: Vec<String> = ["id", "name", "price"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let row = |id: i64, name: &str, price: &str| {
            vec![V::Int64(id), V::Text(name.into()), V::Decimal(price.into())]
        };
        let src = vec![
            row(1, "a", "1.50"),
            row(2, "b", "2.00"),
            row(3, "c", "3.00"),
            row(4, "d", "4.00"),
        ];
        let dst = vec![
            vec![
                V::Decimal("1".into()),
                V::Text("a".into()),
                V::Text("1.5".into()),
            ],
            row(2, "B", "2.00"),
            row(4, "d", "4"),
            row(9, "z", "9"),
        ];
        let diff = diff_rows(&cols, &[0], &[KeyKind::Numeric], &src, &dst).unwrap();
        assert_eq!(diff.identical, 2);
        assert_eq!(diff.only_in_source, vec![row(3, "c", "3.00")]);
        assert_eq!(diff.only_in_target, vec![vec![V::Int64(9)]]);
        assert_eq!(diff.changed.len(), 1);
        assert_eq!(
            diff.changed[0].changes,
            vec![("name".into(), V::Text("B".into()), V::Text("b".into()))]
        );

        let plan = plan_data_sync(&diff, Dialect::Sqlite, "items", true);
        assert_eq!(
            plan.statements,
            vec![
                "INSERT INTO \"items\" (\"id\", \"name\", \"price\") VALUES\n(3, 'c', 3.00)",
                "UPDATE \"items\" SET \"name\" = 'b' WHERE \"id\" = 2",
                "DELETE FROM \"items\" WHERE \"id\" = 9",
            ]
        );
        assert!(plan.destructive);
        let keep = plan_data_sync(&diff, Dialect::ClickHouse, "items", false);
        assert_eq!(
            keep.statements[1],
            "ALTER TABLE `items` UPDATE `name` = 'b' WHERE `id` = 2"
        );
        assert_eq!(keep.statements.len(), 2);
        assert!(!keep.destructive);
        assert_eq!(keep.warnings.len(), 2);
        // Applying the plan's effect gives an identical diff.
        let synced = vec![
            row(1, "a", "1.5"),
            row(2, "b", "2"),
            row(3, "c", "3"),
            row(4, "d", "4"),
        ];
        assert!(
            diff_rows(&cols, &[0], &[KeyKind::Numeric], &src, &synced)
                .unwrap()
                .is_identical()
        );
    }

    #[test]
    fn text_keys_keep_their_exact_value() {
        let cols: Vec<String> = vec!["code".into(), "v".into()];
        let rows = vec![
            vec![V::Text("1".into()), V::Text("a".into())],
            vec![V::Text("01".into()), V::Text("b".into())],
        ];
        let diff = diff_rows(&cols, &[0], &[KeyKind::Exact], &rows, &rows).unwrap();
        assert!(diff.is_identical(), "{diff:?}");
        assert_eq!(diff.identical, 2);
        let plan = plan_data_sync(&diff, Dialect::Sqlite, "t", true);
        assert!(plan.statements.is_empty());
        assert_eq!(
            diff_rows(&cols, &[0], &[], &rows, &rows).unwrap().identical,
            2,
            "missing kinds default to exact matching"
        );

        let err = diff_rows(&cols, &[0], &[KeyKind::Numeric], &rows, &rows).unwrap_err();
        assert!(err.to_string().contains("share the key"), "{err}");
        let one = vec![rows[0].clone()];
        assert!(diff_rows(&cols, &[0], &[KeyKind::Numeric], &rows, &one).is_err());
        assert!(diff_rows(&cols, &[0], &[KeyKind::Numeric], &one, &rows).is_err());

        let uuid = |s: &str| vec![V::Text(s.into()), V::Text("x".into())];
        let d = diff_rows(
            &cols,
            &[0],
            &[KeyKind::Uuid],
            &[uuid("ABC-1")],
            &[uuid("abc-1")],
        )
        .unwrap();
        assert!(d.is_identical());
        assert_eq!(KeyKind::of(Dialect::Postgres, "integer"), KeyKind::Numeric);
        assert_eq!(
            KeyKind::of(Dialect::MySql, "decimal(10,0)"),
            KeyKind::Numeric
        );
        assert_eq!(KeyKind::of(Dialect::Postgres, "uuid"), KeyKind::Uuid);
        assert_eq!(KeyKind::of(Dialect::Sqlite, "TEXT"), KeyKind::Exact);
        assert_eq!(KeyKind::of(Dialect::MySql, "varchar(20)"), KeyKind::Exact);
    }

    #[tokio::test]
    async fn table_diff_via_hub_uses_read_only_ordered_pages() {
        use atelier_db_proto::{
            ColumnDef, DbDriverRequest, DbDriverResponse, QueryColumn, QueryResultPage,
            TableSchema, read_driver_msg, write_driver_msg,
        };
        use std::sync::{Arc, Mutex};
        type Seen = Arc<Mutex<Vec<(String, usize, usize, bool)>>>;
        let seen: Seen = Arc::default();
        let seen2 = seen.clone();
        let spawner = Arc::new(crate::driver_hub::InMemorySpawner::new(
            move |id, stream| {
                let caps = caps(id);
                let seen = seen2.clone();
                let id = id.to_string();
                tokio::spawn(async move {
                    let (mut r, mut w) = tokio::io::split(stream);
                    while let Ok(Some(req)) = read_driver_msg::<_, DbDriverRequest>(&mut r).await {
                        let resp = match req {
                            DbDriverRequest::Capabilities => {
                                DbDriverResponse::Capabilities(caps.clone())
                            }
                            DbDriverRequest::DescribeTable { table, .. } => {
                                DbDriverResponse::TableDetail(TableSchema {
                                    database: "main".into(),
                                    name: table.clone(),
                                    engine: None,
                                    row_estimate: None,
                                    comment: None,
                                    columns: vec![
                                        ColumnDef {
                                            name: "id".into(),
                                            data_type: if table == "text_keys" {
                                                "TEXT"
                                            } else {
                                                "INTEGER"
                                            }
                                            .into(),
                                            nullable: false,
                                            primary_key: true,
                                            default_expr: None,
                                            comment: None,
                                        },
                                        ColumnDef {
                                            name: "v".into(),
                                            data_type: "TEXT".into(),
                                            nullable: true,
                                            primary_key: false,
                                            default_expr: None,
                                            comment: None,
                                        },
                                    ],
                                    indexes: vec![],
                                    foreign_keys: vec![],
                                })
                            }
                            DbDriverRequest::ExecuteQuery {
                                sql,
                                limit,
                                offset,
                                read_only,
                                ..
                            } => {
                                seen.lock()
                                    .unwrap()
                                    .push((sql.clone(), limit, offset, read_only));
                                // source has ids 0..5, target 1..6 (v differs for id 3 on target)
                                let base: Vec<i64> = if id == "drv-sqlite" {
                                    (0..5).collect()
                                } else {
                                    (1..6).collect()
                                };
                                let rows: Vec<Vec<V>> = base
                                    .iter()
                                    .skip(offset)
                                    .take(limit)
                                    .map(|&i| {
                                        vec![
                                            if sql.contains("text_keys") {
                                                V::Text(i.to_string())
                                            } else {
                                                V::Int64(i)
                                            },
                                            V::Text(if id != "drv-sqlite" && i == 3 {
                                                "x".into()
                                            } else {
                                                format!("v{i}")
                                            }),
                                        ]
                                    })
                                    .collect();
                                DbDriverResponse::QueryResult(QueryResultPage {
                                    columns: vec![
                                        QueryColumn {
                                            name: "id".into(),
                                            type_name: "INTEGER".into(),
                                            comment: None,
                                        },
                                        QueryColumn {
                                            name: "v".into(),
                                            type_name: "TEXT".into(),
                                            comment: None,
                                        },
                                    ],
                                    has_more: offset + rows.len() < base.len(),
                                    rows,
                                    affected_rows: 0,
                                    elapsed_ms: 0,
                                    executed_sql: sql,
                                })
                            }
                            _ => DbDriverResponse::Error {
                                code: "unsupported".into(),
                                message: String::new(),
                            },
                        };
                        if write_driver_msg(&mut w, &resp).await.is_err() {
                            return;
                        }
                    }
                });
            },
        ));
        let hub = crate::driver_hub::DriverHub::new(test_cfg(), Arc::new(NoSecrets))
            .with_spawner(spawner);
        let src = crate::connections::tests::config("s", "drv-sqlite", "dev");
        let dst = crate::connections::tests::config("d", "drv-postgres", "dev");
        for max in [200_000, 2] {
            let o = DataDiffOptions {
                page_size: 2,
                max_in_memory_rows: max,
                ..Default::default()
            };
            let diff = diff_table_data(&hub, &src, "t", &dst, "t2", &o)
                .await
                .unwrap();
            assert_eq!(diff.table, "t2");
            assert_eq!(diff.only_in_source.len(), 1, "max={max}");
            assert_eq!(diff.only_in_target, vec![vec![V::Int64(5)]]);
            assert_eq!(diff.changed.len(), 1);
            assert_eq!(diff.identical, 3);
        }
        let mut options = DataDiffOptions {
            page_size: 2,
            ..Default::default()
        };
        let hash = diff_table_data(&hub, &src, "t", &dst, "text_keys", &options)
            .await
            .unwrap();
        assert_eq!(hash.identical, 3);
        options.max_in_memory_rows = 2;
        let err = diff_table_data(&hub, &src, "t", &dst, "text_keys", &options)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("both tables"));
        let seen = seen.lock().unwrap();
        assert!(seen.iter().all(|(_, l, _, ro)| *ro && *l == 2));
        assert!(
            seen.iter()
                .any(|(s, ..)| s == "SELECT \"id\", \"v\" FROM \"t\" ORDER BY \"id\"")
        );
        assert!(seen.iter().any(|(_, _, off, _)| *off == 4));
    }

    #[tokio::test]
    async fn ordered_merge_rejects_duplicate_keys() {
        use atelier_db_proto::{
            ColumnDef, DbDriverRequest, DbDriverResponse, QueryColumn, QueryResultPage,
            TableSchema, read_driver_msg, write_driver_msg,
        };
        use std::sync::Arc;
        let spawner = Arc::new(crate::driver_hub::InMemorySpawner::new(|id, stream| {
            let caps = caps(id);
            let ids: Vec<i64> = if id == "drv-sqlite" {
                vec![1, 2, 3]
            } else {
                vec![1, 2, 2, 3]
            };
            tokio::spawn(async move {
                let (mut r, mut w) = tokio::io::split(stream);
                while let Ok(Some(req)) = read_driver_msg::<_, DbDriverRequest>(&mut r).await {
                    let resp = match req {
                        DbDriverRequest::Capabilities => {
                            DbDriverResponse::Capabilities(caps.clone())
                        }
                        DbDriverRequest::DescribeTable { table, .. } => {
                            DbDriverResponse::TableDetail(TableSchema {
                                database: "main".into(),
                                name: table,
                                engine: None,
                                row_estimate: None,
                                comment: None,
                                columns: vec![ColumnDef {
                                    name: "id".into(),
                                    data_type: "INTEGER".into(),
                                    nullable: false,
                                    primary_key: true,
                                    default_expr: None,
                                    comment: None,
                                }],
                                indexes: vec![],
                                foreign_keys: vec![],
                            })
                        }
                        DbDriverRequest::ExecuteQuery { limit, offset, .. } => {
                            let rows: Vec<Vec<V>> = ids
                                .iter()
                                .skip(offset)
                                .take(limit)
                                .map(|&i| vec![V::Int64(i)])
                                .collect();
                            DbDriverResponse::QueryResult(QueryResultPage {
                                columns: vec![QueryColumn {
                                    name: "id".into(),
                                    type_name: "INTEGER".into(),
                                    comment: None,
                                }],
                                has_more: offset + rows.len() < ids.len(),
                                rows,
                                affected_rows: 0,
                                elapsed_ms: 0,
                                executed_sql: String::new(),
                            })
                        }
                        _ => DbDriverResponse::Error {
                            code: "unsupported".into(),
                            message: String::new(),
                        },
                    };
                    if write_driver_msg(&mut w, &resp).await.is_err() {
                        return;
                    }
                }
            });
        }));
        let hub = crate::driver_hub::DriverHub::new(test_cfg(), Arc::new(NoSecrets))
            .with_spawner(spawner);
        let src = crate::connections::tests::config("s", "drv-sqlite", "dev");
        let dst = crate::connections::tests::config("d", "drv-postgres", "dev");
        for max in [200_000, 1] {
            let o = DataDiffOptions {
                page_size: 2,
                max_in_memory_rows: max,
                ..Default::default()
            };
            let err = diff_table_data(&hub, &src, "t", &dst, "t", &o)
                .await
                .unwrap_err();
            assert!(
                err.to_string().contains("two target rows"),
                "max={max}: {err}"
            );
        }
        let ok = diff_table_data(
            &hub,
            &src,
            "t",
            &src,
            "t",
            &DataDiffOptions {
                max_in_memory_rows: 1,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert!(ok.is_identical() && ok.identical == 3);
    }
}
