//! AI SQL assistant context with a three-layer `ai_exclude` barrier:
//! 1. [`ensure_ai_allowed`] before any driver request (no schema read, no sampling);
//! 2. again in [`build_chat_request`];
//! 3. `ChatRequest.ai_exclude` is copied from the connection, and `atelier-ai` refuses locally.
//!
//! Samples are read-only, a few rows, with sensitive columns and values masked as `***`.
//! Generated SQL is only ever placed in the editor; execution goes through the guard rails.

use crate::connections::AiSampleMode;
use crate::dialect::Dialect;
use crate::driver_hub::{DriverHub, HubError, Page, RequestOptions};
use crate::error::DbError;
use crate::safety::masking::{MASK, is_sensitive_column, mask_sensitive_values};
use crate::schema_diff::ddl::{bare_name, create_table_sql, group_foreign_keys};
use atelier_ai::{AiError, AiProviderProfile, ChatMessage, ChatRequest, ChatRole, RemoteAiClient};
use atelier_db_proto::{ConnectionConfig, DbValue, QueryColumn, TableSchema};
use atelier_vault::SecretValue;
use serde::{Deserialize, Serialize};

const CELL_MAX_CHARS: usize = 200;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AiSqlOptions {
    /// Clamped to `3..=15`.
    pub max_tables: usize,
    /// Clamped to `3..=5`.
    pub sample_rows: usize,
    pub include_samples: bool,
}

impl Default for AiSqlOptions {
    fn default() -> Self {
        Self {
            max_tables: 8,
            sample_rows: 3,
            include_samples: true,
        }
    }
}

impl AiSqlOptions {
    pub fn effective_max_tables(&self) -> usize {
        self.max_tables.clamp(3, 15)
    }

    pub fn effective_sample_rows(&self) -> usize {
        self.sample_rows.clamp(3, 5)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaskedSample {
    pub table: String,
    pub columns: Vec<String>,
    pub rows: Vec<Vec<String>>,
    pub masked_columns: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AiSqlContext {
    pub connection_id: String,
    pub dialect: Dialect,
    /// `(table, DDL)`.
    pub ddl: Vec<(String, String)>,
    pub samples: Vec<MaskedSample>,
    pub omitted_tables: usize,
}

#[derive(Debug, thiserror::Error)]
pub enum AiSqlError {
    #[error("connection `{connection_id}` is excluded from AI (ai_exclude)")]
    ExcludedByPrivacy { connection_id: String },
    #[error("no tables available for AI context")]
    NoTables,
    #[error(transparent)]
    Hub(#[from] HubError),
    #[error(transparent)]
    Ai(#[from] AiError),
    #[error(transparent)]
    Db(DbError),
}

impl From<DbError> for AiSqlError {
    fn from(e: DbError) -> Self {
        match e {
            DbError::Hub(h) => Self::Hub(h),
            other => Self::Db(other),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiSqlAnswer {
    pub raw: String,
    pub sql_blocks: Vec<String>,
}

/// Barrier 1 / 2: an `ai_exclude` connection never reaches a driver or the AI gateway.
pub fn ensure_ai_allowed(c: &ConnectionConfig) -> Result<(), AiSqlError> {
    if c.ai_exclude {
        Err(AiSqlError::ExcludedByPrivacy {
            connection_id: c.id.clone(),
        })
    } else {
        Ok(())
    }
}

fn mentioned(question: &str, name: &str) -> bool {
    let n = name.to_lowercase();
    if n.len() < 2 {
        return false;
    }
    let singular = n.strip_suffix('s').filter(|s| s.len() >= 3).unwrap_or(&n);
    question.contains(&n) || question.contains(singular)
}

/// Order: explicit targets → 1-hop FK neighbours → tables / columns named in the question →
/// padding to `min(3, all.len())`; at most `max` tables.
pub fn select_tables<'a>(
    question: &str,
    targets: &[String],
    all: &'a [TableSchema],
    max: usize,
) -> Vec<&'a TableSchema> {
    let max = max.max(1);
    let q = question.to_lowercase();
    let mut picked: Vec<usize> = Vec::new();
    let push = |picked: &mut Vec<usize>, i: usize| {
        if !picked.contains(&i) && picked.len() < max {
            picked.push(i);
        }
    };
    let find = |name: &str| {
        all.iter().position(|t| {
            t.name.eq_ignore_ascii_case(name)
                || format!("{}.{}", t.database, t.name).eq_ignore_ascii_case(name)
        })
    };
    for t in targets {
        if let Some(i) = find(t) {
            push(&mut picked, i);
        }
    }
    let seeds = picked.clone();
    for &i in &seeds {
        for g in group_foreign_keys(&all[i]) {
            if let Some(j) = find(bare_name(&g.ref_table)) {
                push(&mut picked, j);
            }
        }
        for (j, other) in all.iter().enumerate() {
            if other
                .foreign_keys
                .iter()
                .any(|f| bare_name(&f.ref_table).eq_ignore_ascii_case(&all[i].name))
            {
                push(&mut picked, j);
            }
        }
    }
    for (i, t) in all.iter().enumerate() {
        if mentioned(&q, &t.name) {
            push(&mut picked, i);
        }
    }
    for (i, t) in all.iter().enumerate() {
        if t.columns
            .iter()
            .any(|c| c.name.len() >= 4 && q.contains(&c.name.to_lowercase()))
        {
            push(&mut picked, i);
        }
    }
    let floor = 3.min(all.len()).min(max);
    for i in 0..all.len() {
        if picked.len() >= floor {
            break;
        }
        push(&mut picked, i);
    }
    picked.into_iter().map(|i| &all[i]).collect()
}

fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(max).collect();
        t.push('…');
        t
    }
}

/// Sensitive column names → `***`; value-pattern fallback; Bytes → `<n bytes>`; cells capped
/// at 200 characters.
pub fn mask_sample(table: &str, cols: &[QueryColumn], rows: &[Vec<DbValue>]) -> MaskedSample {
    let sensitive: Vec<bool> = cols.iter().map(|c| is_sensitive_column(&c.name)).collect();
    MaskedSample {
        table: table.into(),
        columns: cols.iter().map(|c| c.name.clone()).collect(),
        masked_columns: cols
            .iter()
            .zip(&sensitive)
            .filter(|(_, s)| **s)
            .map(|(c, _)| c.name.clone())
            .collect(),
        rows: rows
            .iter()
            .map(|r| {
                r.iter()
                    .enumerate()
                    .map(|(i, v)| match v {
                        _ if sensitive.get(i).copied().unwrap_or(false) => MASK.to_string(),
                        DbValue::Bytes(b) => format!("<{} bytes>", b.len()),
                        v => truncate_chars(
                            &mask_sensitive_values(v).to_display_string(),
                            CELL_MAX_CHARS,
                        ),
                    })
                    .collect()
            })
            .collect(),
    }
}

pub async fn build_context(
    hub: &DriverHub,
    c: &ConnectionConfig,
    mode: AiSampleMode,
    schema: &[TableSchema],
    question: &str,
    targets: &[String],
    o: &AiSqlOptions,
) -> Result<AiSqlContext, AiSqlError> {
    ensure_ai_allowed(c)?;
    let dialect = Dialect::from_driver_id(&c.driver_id).ok_or_else(|| HubError::Unsupported {
        driver_id: c.driver_id.clone(),
        op: "ai_sql",
    })?;
    if schema.is_empty() {
        return Err(AiSqlError::NoTables);
    }
    let picked = select_tables(question, targets, schema, o.effective_max_tables());
    let n = o.effective_sample_rows();
    let mut ddl = Vec::new();
    let mut samples = Vec::new();
    for t in &picked {
        let qualified = if t.database.is_empty() {
            t.name.clone()
        } else {
            format!("{}.{}", t.database, t.name)
        };
        let full = if t.columns.is_empty() {
            hub.describe_table(c, &qualified).await?
        } else {
            (*t).clone()
        };
        let stmts = create_table_sql(&full, dialect, true);
        ddl.push((t.name.clone(), format!("{};", stmts.join(";\n"))));
        if mode == AiSampleMode::MaskedSamples && o.include_samples {
            let sql = format!(
                "SELECT * FROM {} LIMIT {n}",
                dialect.qualify(Some(&t.database), &t.name)
            );
            match hub
                .execute(
                    c,
                    &sql,
                    Page {
                        limit: n,
                        offset: 0,
                    },
                    true,
                    RequestOptions::default(),
                )
                .await
            {
                Ok(page) => {
                    let rows: Vec<Vec<DbValue>> = page.rows.into_iter().take(n).collect();
                    samples.push(mask_sample(&t.name, &page.columns, &rows));
                }
                Err(e) => tracing::debug!(code = e.code(), "AI sample skipped"),
            }
        }
    }
    Ok(AiSqlContext {
        connection_id: c.id.clone(),
        dialect,
        omitted_tables: schema.len() - picked.len(),
        ddl,
        samples,
    })
}

fn dialect_name(d: Dialect) -> &'static str {
    match d {
        Dialect::Postgres => "PostgreSQL",
        Dialect::MySql => "MySQL",
        Dialect::Sqlite => "SQLite",
        Dialect::ClickHouse => "ClickHouse",
    }
}

fn md_cell(s: &str) -> String {
    s.replace('|', "\\|").replace(['\n', '\r'], " ")
}

pub fn build_chat_request(
    ctx: &AiSqlContext,
    question: &str,
    c: &ConnectionConfig,
) -> Result<ChatRequest, AiSqlError> {
    ensure_ai_allowed(c)?;
    let mut system = format!(
        "You are an expert {d} SQL assistant inside a database workbench.\n\
         Answer with {d} SQL in ```sql fenced blocks. Prefer read-only queries; never guess \
         columns that are not in the schema. Values shown as *** are masked.\n\n## Schema\n",
        d = dialect_name(ctx.dialect)
    );
    for (_, ddl) in &ctx.ddl {
        system.push_str("```sql\n");
        system.push_str(ddl);
        system.push_str("\n```\n");
    }
    if ctx.omitted_tables > 0 {
        system.push_str(&format!("({} more tables omitted)\n", ctx.omitted_tables));
    }
    if !ctx.samples.is_empty() {
        system.push_str("\n## Sample rows\n");
        for s in &ctx.samples {
            system.push_str(&format!(
                "\n### {}\n| {} |\n|{}\n",
                s.table,
                s.columns
                    .iter()
                    .map(|c| md_cell(c))
                    .collect::<Vec<_>>()
                    .join(" | "),
                " --- |".repeat(s.columns.len())
            ));
            for r in &s.rows {
                system.push_str(&format!(
                    "| {} |\n",
                    r.iter().map(|v| md_cell(v)).collect::<Vec<_>>().join(" | ")
                ));
            }
        }
    }
    Ok(ChatRequest {
        messages: vec![
            ChatMessage {
                role: ChatRole::System,
                content: system,
            },
            ChatMessage {
                role: ChatRole::User,
                content: question.to_string(),
            },
        ],
        temperature: Some(0.1),
        max_tokens: Some(1024),
        ai_exclude: c.ai_exclude,
    })
}

pub async fn ask(
    client: &RemoteAiClient,
    profile: &AiProviderProfile,
    key: &SecretValue,
    req: &ChatRequest,
) -> Result<AiSqlAnswer, AiSqlError> {
    let resp = client.chat(profile, key, req).await?;
    Ok(AiSqlAnswer {
        sql_blocks: extract_sql_blocks(&resp.content),
        raw: resp.content,
    })
}

/// Fenced blocks tagged `sql` (or a SQL dialect) or untagged.
pub fn extract_sql_blocks(markdown: &str) -> Vec<String> {
    const LANGS: [&str; 9] = [
        "",
        "sql",
        "postgresql",
        "postgres",
        "pgsql",
        "mysql",
        "sqlite",
        "clickhouse",
        "plpgsql",
    ];
    let mut out = Vec::new();
    let mut current: Option<(bool, Vec<&str>)> = None;
    for line in markdown.lines() {
        let t = line.trim_start();
        if let Some(rest) = t.strip_prefix("```") {
            match current.take() {
                Some((keep, lines)) => {
                    let body = lines.join("\n").trim().to_string();
                    if keep && !body.is_empty() {
                        out.push(body);
                    }
                }
                None => {
                    let lang = rest.trim().to_ascii_lowercase();
                    current = Some((LANGS.contains(&lang.as_str()), Vec::new()));
                }
            }
        } else if let Some((_, lines)) = current.as_mut() {
            lines.push(line);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connections::tests::config;
    use crate::driver_hub::InMemorySpawner;
    use crate::driver_hub::tests::{caps, fake_hub, test_cfg};
    use crate::schema_diff::ddl::tests::{col, fk, table};
    use crate::secrets::NoSecrets;
    use atelier_db_proto::{
        DbDriverRequest, DbDriverResponse, QueryResultPage, read_driver_msg, write_driver_msg,
    };
    use std::sync::{Arc, Mutex};

    fn schema() -> Vec<TableSchema> {
        let customers = table(
            "customers",
            vec![
                col("id", "INTEGER", false, true),
                col("email", "TEXT", true, false),
                col("phone", "TEXT", true, false),
            ],
        );
        let mut orders = table(
            "orders",
            vec![
                col("id", "INTEGER", false, true),
                col("customer_id", "INTEGER", false, false),
                col("total_amount", "NUMERIC", true, false),
            ],
        );
        orders
            .foreign_keys
            .push(fk("fk_o_c", "customer_id", "customers", "id"));
        let mut items = table(
            "order_items",
            vec![
                col("order_id", "INTEGER", false, true),
                col("product_id", "INTEGER", false, true),
            ],
        );
        items
            .foreign_keys
            .push(fk("fk_i_o", "order_id", "orders", "id"));
        items
            .foreign_keys
            .push(fk("fk_i_p", "product_id", "products", "id"));
        let products = table(
            "products",
            vec![
                col("id", "INTEGER", false, true),
                col("title", "TEXT", true, false),
            ],
        );
        let audit = table("audit_log", vec![col("id", "INTEGER", false, true)]);
        let cats = table("categories", vec![col("id", "INTEGER", false, true)]);
        vec![audit, cats, customers, orders, items, products]
    }

    fn names(v: &[&TableSchema]) -> Vec<String> {
        v.iter().map(|t| t.name.clone()).collect()
    }

    #[test]
    fn table_selection_rules() {
        let all = schema();
        // targets first, then FK neighbours (parents and children).
        assert_eq!(
            names(&select_tables("", &["orders".into()], &all, 8)),
            ["orders", "customers", "order_items"]
        );
        assert_eq!(
            names(&select_tables("", &["main.order_items".into()], &all, 8)),
            ["order_items", "orders", "products"]
        );
        // question words: table names (singular too) and column names.
        assert_eq!(
            names(&select_tables("top product by total_amount", &[], &all, 8)),
            ["products", "orders", "audit_log"]
        );
        // padding to three tables; max respected.
        assert_eq!(
            names(&select_tables("hello", &[], &all, 8)),
            ["audit_log", "categories", "customers"]
        );
        assert_eq!(select_tables("", &["orders".into()], &all, 2).len(), 2);
        assert_eq!(select_tables("x", &[], &all[..2], 8).len(), 2);
        let o = AiSqlOptions {
            max_tables: 100,
            sample_rows: 1,
            include_samples: true,
        };
        assert_eq!(
            (o.effective_max_tables(), o.effective_sample_rows()),
            (15, 3)
        );
    }

    #[test]
    fn masked_samples() {
        let cols: Vec<QueryColumn> = ["id", "email", "note", "avatar"]
            .iter()
            .map(|n| QueryColumn {
                name: (*n).into(),
                type_name: String::new(),
                comment: None,
            })
            .collect();
        let rows = vec![
            vec![
                DbValue::Int64(1),
                DbValue::Text("a@b.com".into()),
                DbValue::Text(format!("call me 13800001111 {}", "x".repeat(300))),
                DbValue::Bytes(vec![1, 2, 3]),
            ],
            vec![
                DbValue::Int64(2),
                DbValue::Null,
                DbValue::Text("y ".repeat(150)),
                DbValue::Null,
            ],
        ];
        let s = mask_sample("customers", &cols, &rows);
        assert_eq!(s.masked_columns, ["email"]);
        assert_eq!(s.rows[0], ["1", "***", "***", "<3 bytes>"]);
        assert_eq!(s.rows[1][1], "***");
        assert_eq!(s.rows[1][2].chars().count(), 201);
        assert_eq!(s.rows[1][3], "NULL");
    }

    type Seen = Arc<Mutex<Vec<(String, usize, bool)>>>;

    fn sampling_hub() -> (DriverHub, Seen) {
        let seen: Seen = Arc::default();
        let s2 = seen.clone();
        let spawner = Arc::new(InMemorySpawner::new(move |id, stream| {
            let caps = caps(id);
            let seen = s2.clone();
            tokio::spawn(async move {
                let (mut r, mut w) = tokio::io::split(stream);
                while let Ok(Some(req)) = read_driver_msg::<_, DbDriverRequest>(&mut r).await {
                    let resp = match req {
                        DbDriverRequest::Capabilities => {
                            DbDriverResponse::Capabilities(caps.clone())
                        }
                        DbDriverRequest::ExecuteQuery {
                            sql,
                            limit,
                            read_only,
                            ..
                        } => {
                            seen.lock().unwrap().push((sql.clone(), limit, read_only));
                            DbDriverResponse::QueryResult(QueryResultPage {
                                columns: ["id", "email", "phone"]
                                    .iter()
                                    .map(|n| QueryColumn {
                                        name: (*n).into(),
                                        type_name: String::new(),
                                        comment: None,
                                    })
                                    .collect(),
                                rows: (0..10)
                                    .map(|i| {
                                        vec![
                                            DbValue::Int64(i),
                                            DbValue::Text(format!("u{i}@x.io")),
                                            DbValue::Text("13912345678".into()),
                                        ]
                                    })
                                    .collect(),
                                affected_rows: 0,
                                elapsed_ms: 0,
                                has_more: true,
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
        }));
        (
            DriverHub::new(test_cfg(), Arc::new(NoSecrets)).with_spawner(spawner),
            seen,
        )
    }

    #[tokio::test]
    async fn context_samples_read_only_and_truncates_rows() {
        let (hub, seen) = sampling_hub();
        let c = config("demo", "drv-sqlite", "dev");
        let ctx = build_context(
            &hub,
            &c,
            AiSampleMode::MaskedSamples,
            &schema(),
            "orders per customer",
            &[],
            &AiSqlOptions::default(),
        )
        .await
        .unwrap();
        assert_eq!(ctx.dialect, Dialect::Sqlite);
        assert!((3..=15).contains(&ctx.ddl.len()));
        assert_eq!(ctx.omitted_tables, schema().len() - ctx.ddl.len());
        assert_eq!(
            ctx.ddl.iter().map(|(t, _)| t.as_str()).collect::<Vec<_>>(),
            ["customers", "orders", "audit_log"]
        );
        assert!(ctx.ddl[1].1.starts_with("CREATE TABLE \"orders\""));
        assert_eq!(ctx.samples.len(), ctx.ddl.len());
        for s in &ctx.samples {
            assert_eq!(s.rows.len(), 3, "rows truncated to sample_rows");
            assert!(s.rows.iter().all(|r| r[1] == "***" && r[2] == "***"));
        }
        {
            let seen = seen.lock().unwrap();
            assert!(
                seen.iter()
                    .all(|(sql, limit, ro)| *ro && *limit == 3 && sql.ends_with("LIMIT 3"))
            );
            assert!(
                seen.iter()
                    .any(|(sql, ..)| sql == "SELECT * FROM \"main\".\"orders\" LIMIT 3")
            );
        }

        let ddl_only = build_context(
            &hub,
            &c,
            AiSampleMode::DdlOnly,
            &schema(),
            "",
            &[],
            &AiSqlOptions::default(),
        )
        .await
        .unwrap();
        assert!(ddl_only.samples.is_empty());
        let req = build_chat_request(&ctx, "orders per customer", &c).unwrap();
        assert!(!req.ai_exclude);
        assert_eq!(req.messages[1].content, "orders per customer");
        assert!(
            req.messages[0].content.contains("SQLite")
                && req.messages[0].content.contains("| *** |")
        );
        assert!(
            !req.messages[0].content.contains("13912345678")
                && !req.messages[0].content.contains("@x.io")
        );
        assert!(matches!(
            build_context(
                &hub,
                &c,
                AiSampleMode::DdlOnly,
                &[],
                "",
                &[],
                &AiSqlOptions::default()
            )
            .await,
            Err(AiSqlError::NoTables)
        ));
    }

    #[tokio::test]
    async fn ai_exclude_sends_no_driver_request_and_blocks_chat() {
        let (hub, spawner, rec) = fake_hub();
        let mut c = config("secret-db", "drv-sqlite", "prod");
        c.ai_exclude = true;
        let err = build_context(
            &hub,
            &c,
            AiSampleMode::MaskedSamples,
            &schema(),
            "q",
            &[],
            &AiSqlOptions::default(),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, AiSqlError::ExcludedByPrivacy { ref connection_id } if connection_id == "secret-db")
        );
        assert_eq!(hub.total_requests(), 0);
        assert_eq!(spawner.spawn_count(), 0);
        assert!(rec.lock().unwrap().is_empty());
        let ctx = AiSqlContext {
            connection_id: c.id.clone(),
            dialect: Dialect::Sqlite,
            ddl: vec![],
            samples: vec![],
            omitted_tables: 0,
        };
        assert!(matches!(
            build_chat_request(&ctx, "q", &c),
            Err(AiSqlError::ExcludedByPrivacy { .. })
        ));

        // Third barrier: the gateway refuses `ai_exclude` requests locally (no network).
        let client = RemoteAiClient::new(&Default::default()).unwrap();
        let req = ChatRequest {
            messages: vec![],
            temperature: None,
            max_tokens: None,
            ai_exclude: true,
        };
        let err = ask(
            &client,
            &AiProviderProfile::default_openai_template(),
            &SecretValue::new("k"),
            &req,
        )
        .await
        .unwrap_err();
        assert!(matches!(
            err,
            AiSqlError::Ai(AiError::BlockedByPrivacyGuard)
        ));
    }

    #[test]
    fn extracts_sql_blocks() {
        let md = "Here:\n```sql\nSELECT 1;\n```\ntext\n```python\nprint(1)\n```\n```\nSELECT 2\n```\n```PostgreSQL\n  \n```";
        assert_eq!(extract_sql_blocks(md), ["SELECT 1;", "SELECT 2"]);
        assert!(extract_sql_blocks("no code").is_empty());
    }

    #[test]
    fn samples_mask_nested_json_keys() {
        let cols = vec![
            QueryColumn {
                name: "id".into(),
                type_name: "INTEGER".into(),
                comment: None,
            },
            QueryColumn {
                name: "profile".into(),
                type_name: "JSON".into(),
                comment: None,
            },
        ];
        let rows = vec![vec![
            DbValue::Int64(1),
            DbValue::Json(r#"{"theme":"dark","password":"short1","auth":{"token":"t0k"}}"#.into()),
        ]];
        let s = mask_sample("customers", &cols, &rows);
        let cell = &s.rows[0][1];
        assert!(!cell.contains("short1") && !cell.contains("t0k"), "{cell}");
        assert!(cell.contains("dark"), "{cell}");
    }
}
