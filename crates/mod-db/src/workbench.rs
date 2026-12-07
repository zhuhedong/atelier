//! `DbWorkbench`: the façade Track D (library mode) and the Sidecar call. Every statement goes
//! guard → (audit when blocked / unconfirmed) → `DriverHub` → audit; schema snapshots are
//! cached per connection; demo masking and the read-only lock are per-connection toggles.

use crate::ai_sql::{AiSqlContext, AiSqlError, AiSqlOptions, build_context, ensure_ai_allowed};
use crate::connections::{
    ConnectionStore, DbConnectionEntry, QuarantinedConnection, connections_path, db_dir,
};
use crate::dialect::Dialect;
use crate::driver_hub::{DriverHub, HubError, Page, RebuildLease, RequestOptions, SchemaSnapshot};
use crate::error::DbError;
use crate::safety::audit::{AuditEntry, AuditLog, AuditOutcome, safe_statement};
use crate::safety::guard::{
    SafetyGuard, SafetyPolicy, SafetyReason, SafetyVerdict, ScriptVerdict, mongo_statement_info,
    redis_is_read_only, redis_statement_info, redis_words,
};
use crate::safety::inspector::{InspectorField, inspect_row};
use crate::safety::masking::MaskingPolicy;
use crate::safety::splitter::{SqlStatement, StatementInfo, classify, split_sql};
use crate::schema_diff::ddl::pk_columns;
use crate::schema_diff::structure::{SQLITE_FK_ON, SyncPlan, is_sqlite_rebuild_plan};
use crate::schema_diff::transfer::{
    TransferJob, TransferMode, TransferProgress, TransferReport, run_transfer,
};
use atelier_db_proto::{
    ConnectionConfig, DbValue, KvEntryDetail, QueryColumn, QueryResultPage, StagedRowEdit,
    TableSchema,
};
use atelier_protocol::CatalogSearchEntry;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionToggles {
    pub read_only_lock: bool,
    pub demo_masking: bool,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct RunOptions {
    pub page: Page,
    pub confirmed: bool,
    pub timeout: Option<Duration>,
}

#[derive(Clone, Debug)]
pub enum StatementOutcome {
    Rows(QueryResultPage),
    Affected { rows: u64, elapsed_ms: u64 },
    Blocked(Vec<SafetyReason>),
    NeedsConfirmation(Vec<SafetyReason>),
    Failed { code: String, message: String },
    Skipped,
}

#[derive(Clone, Debug)]
pub struct StatementRun {
    pub statement: SqlStatement,
    pub info: StatementInfo,
    pub outcome: StatementOutcome,
}

#[derive(Clone, Debug)]
pub struct ScriptRun {
    pub verdict: ScriptVerdict,
    pub runs: Vec<StatementRun>,
    /// At least one audit entry of this run could not be written.
    pub audit_failed: bool,
}

impl ScriptRun {
    /// Every statement ran successfully.
    pub fn succeeded(&self) -> bool {
        self.runs.iter().all(|r| {
            matches!(
                r.outcome,
                StatementOutcome::Rows(_) | StatementOutcome::Affected { .. }
            )
        })
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StagedPreview {
    pub statements: Vec<String>,
    pub applied: bool,
    pub affected_rows: u64,
    /// The audit entry of the commit could not be written.
    #[serde(default)]
    pub audit_failed: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObjectKind {
    Table,
    View,
    Column,
    Comment,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectHit {
    pub connection_id: String,
    pub connection_name: String,
    pub kind: ObjectKind,
    /// `ns.name` (or `name` when the namespace is empty).
    pub table: String,
    pub column: Option<String>,
    /// The matched text (name or comment).
    pub matched: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Engine {
    Sql(Dialect),
    Redis,
    Mongo,
}

pub(crate) fn engine_of(c: &ConnectionConfig) -> Result<Engine, DbError> {
    if let Some(d) = Dialect::from_driver_id(&c.driver_id) {
        return Ok(Engine::Sql(d));
    }
    match c.driver_id.as_str() {
        "drv-redis" => Ok(Engine::Redis),
        "drv-mongodb" => Ok(Engine::Mongo),
        other => Err(DbError::Invalid(format!(
            "no statement engine for driver `{other}`"
        ))),
    }
}

fn rlock<T>(l: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    l.read().unwrap_or_else(|e| e.into_inner())
}

fn wlock<T>(l: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    l.write().unwrap_or_else(|e| e.into_inner())
}

fn mask_page(page: &mut QueryResultPage, m: &MaskingPolicy) {
    m.mask_page(page);
}

pub struct DbWorkbench {
    data_dir: PathBuf,
    hub: Arc<DriverHub>,
    store: RwLock<ConnectionStore>,
    audit: AuditLog,
    guard: SafetyGuard,
    toggles: RwLock<HashMap<String, SessionToggles>>,
    schema_cache: RwLock<HashMap<String, SchemaSnapshot>>,
}

impl DbWorkbench {
    /// Loads (or creates with the demo connection) `<data_dir>/db/connections.json` and opens
    /// the audit log in `<data_dir>/db/audit/`.
    pub fn open(data_dir: &Path, hub: Arc<DriverHub>) -> Result<Self, DbError> {
        let store = ConnectionStore::load_or_starter(&connections_path(data_dir), data_dir)?;
        let audit = AuditLog::open(&db_dir(data_dir).join("audit"))?;
        Ok(Self {
            data_dir: data_dir.to_path_buf(),
            hub,
            store: RwLock::new(store),
            audit,
            guard: SafetyGuard,
            toggles: RwLock::new(HashMap::new()),
            schema_cache: RwLock::new(HashMap::new()),
        })
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn hub(&self) -> &Arc<DriverHub> {
        &self.hub
    }

    pub fn audit(&self) -> &AuditLog {
        &self.audit
    }

    pub fn connections(&self) -> Vec<DbConnectionEntry> {
        rlock(&self.store).list().cloned().collect()
    }

    /// Reloads `<data_dir>/db/connections.json` from disk (e.g. after E2E Sync pull or backup restore)
    /// and clears stale cached schemas.
    pub fn reload_connections(&self) -> Result<(), DbError> {
        let loaded = ConnectionStore::load_or_starter(&connections_path(&self.data_dir), &self.data_dir)?;
        *wlock(&self.store) = loaded;
        wlock(&self.schema_cache).clear();
        Ok(())
    }

    pub fn connection(&self, id: &str) -> Option<DbConnectionEntry> {
        rlock(&self.store).get(id).cloned()
    }

    pub fn catalog_entries(&self) -> Vec<CatalogSearchEntry> {
        rlock(&self.store).catalog_entries()
    }

    fn entry(&self, id: &str) -> Result<DbConnectionEntry, DbError> {
        self.connection(id)
            .ok_or_else(|| DbError::ConnectionNotFound(id.to_string()))
    }

    /// Validates (no plaintext credentials) and persists the entry.
    pub fn upsert_connection(&self, e: DbConnectionEntry) -> Result<(), DbError> {
        let secret_keys: Vec<String> = self
            .hub
            .cached_capabilities(&e.config.driver_id)
            .map(|c| {
                c.connection_fields
                    .into_iter()
                    .filter(|f| f.secret)
                    .map(|f| f.key)
                    .collect()
            })
            .unwrap_or_default();
        let id = e.config.id.clone();
        {
            let mut store = wlock(&self.store);
            let mut next = store.clone();
            next.upsert(e, &secret_keys)?;
            next.save()?;
            *store = next;
        }
        wlock(&self.schema_cache).remove(&id);
        Ok(())
    }

    /// Stored connections refused on load because they carry plaintext credentials.
    pub fn quarantined_connections(&self) -> Vec<QuarantinedConnection> {
        rlock(&self.store).quarantined().to_vec()
    }

    pub fn remove_connection(&self, id: &str) -> Result<bool, DbError> {
        let removed = {
            let mut store = wlock(&self.store);
            let mut next = store.clone();
            let removed = next.remove(id);
            if removed {
                next.save()?;
                *store = next;
            }
            removed
        };
        wlock(&self.schema_cache).remove(id);
        wlock(&self.toggles).remove(id);
        Ok(removed)
    }

    pub fn toggles(&self, conn_id: &str) -> SessionToggles {
        rlock(&self.toggles)
            .get(conn_id)
            .copied()
            .unwrap_or_default()
    }

    pub fn set_read_only_lock(&self, conn_id: &str, on: bool) {
        wlock(&self.toggles)
            .entry(conn_id.into())
            .or_default()
            .read_only_lock = on;
    }

    pub fn set_demo_masking(&self, conn_id: &str, on: bool) {
        wlock(&self.toggles)
            .entry(conn_id.into())
            .or_default()
            .demo_masking = on;
    }

    fn masking(&self, conn_id: &str) -> MaskingPolicy {
        MaskingPolicy {
            enabled: self.toggles(conn_id).demo_masking,
            extra_patterns: Vec::new(),
        }
    }

    pub fn policy(&self, conn_id: &str) -> Result<SafetyPolicy, DbError> {
        let e = self.entry(conn_id)?;
        Ok(SafetyPolicy::for_connection(
            &e.config,
            self.toggles(conn_id).read_only_lock,
        ))
    }

    pub(crate) fn record(
        &self,
        c: &ConnectionConfig,
        statement: &str,
        read_only: bool,
        verdict: &str,
        outcome: AuditOutcome,
        elapsed_ms: u64,
    ) -> bool {
        let outcome = match outcome {
            AuditOutcome::Error { code, message } => AuditOutcome::Error {
                code,
                message: safe_statement(&message, &c.driver_id),
            },
            o => o,
        };
        let entry = AuditEntry {
            id: uuid::Uuid::new_v4().to_string(),
            ts: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            connection_id: c.id.clone(),
            connection_name: c.name.clone(),
            env: c.env.clone(),
            driver_id: c.driver_id.clone(),
            statement: safe_statement(statement, &c.driver_id),
            read_only,
            verdict: verdict.to_string(),
            outcome,
            elapsed_ms,
        };
        match self.audit.append(&entry) {
            Ok(()) => true,
            Err(e) => {
                tracing::warn!("audit append failed: {e}");
                false
            }
        }
    }

    fn evaluate(&self, engine: Engine, p: &SafetyPolicy, script: &str) -> ScriptVerdict {
        let statements: Vec<(SqlStatement, StatementInfo, SafetyVerdict)> = match engine {
            Engine::Sql(d) => return self.guard.evaluate_sql(p, d, script),
            Engine::Redis => {
                let mut offset = 0;
                script
                    .split_inclusive('\n')
                    .filter_map(|line| {
                        let start = offset + (line.len() - line.trim_start().len());
                        offset += line.len();
                        let text = line.trim();
                        (!text.is_empty() && !text.starts_with('#')).then(|| {
                            let st = SqlStatement {
                                text: text.into(),
                                start,
                                end: start + text.len(),
                            };
                            (
                                st,
                                redis_statement_info(text),
                                self.guard.evaluate_redis(p, text),
                            )
                        })
                    })
                    .collect()
            }
            Engine::Mongo => {
                let text = script.trim();
                if text.is_empty() {
                    Vec::new()
                } else {
                    let start = script.len() - script.trim_start().len();
                    let st = SqlStatement {
                        text: text.into(),
                        start,
                        end: start + text.len(),
                    };
                    vec![(
                        st,
                        mongo_statement_info(text),
                        self.guard.evaluate_mongo_command(p, text),
                    )]
                }
            }
        };
        let overall = SafetyVerdict::combine(statements.iter().map(|(_, _, v)| v));
        ScriptVerdict {
            statements,
            overall,
        }
    }

    /// Splits and evaluates the whole script first: any Block → nothing runs (all audited);
    /// RequireConfirm without `confirmed` → nothing runs; otherwise statements run in order and
    /// the first failure skips the rest. `read_only` is sent as lock ∨ `config.read_only`.
    pub async fn run_script(
        &self,
        conn_id: &str,
        sql: &str,
        o: RunOptions,
    ) -> Result<ScriptRun, DbError> {
        let mut entry = self.entry(conn_id)?;
        entry.config.read_only |= self.toggles(conn_id).read_only_lock;
        let cfg = &entry.config;
        let engine = engine_of(cfg)?;
        let policy = SafetyPolicy::for_connection(cfg, false);
        let verdict = self.evaluate(engine, &policy, sql);
        let read_only = policy.read_only;

        self.run_evaluated(cfg, verdict, read_only, o, None).await
    }

    async fn run_evaluated(
        &self,
        cfg: &ConnectionConfig,
        verdict: ScriptVerdict,
        read_only: bool,
        o: RunOptions,
        mut lease: Option<&mut RebuildLease<'_>>,
    ) -> Result<ScriptRun, DbError> {
        let conn_id = &cfg.id;
        let halt = match &verdict.overall {
            SafetyVerdict::Block(_) => Some(true),
            SafetyVerdict::RequireConfirm(_) if !o.confirmed => Some(false),
            _ => None,
        };
        let mut audit_ok = true;
        if let Some(blocked) = halt {
            let runs = verdict
                .statements
                .iter()
                .map(|(st, info, v)| {
                    let outcome = match v {
                        SafetyVerdict::Block(r) => StatementOutcome::Blocked(r.clone()),
                        SafetyVerdict::RequireConfirm(r) if !blocked => {
                            StatementOutcome::NeedsConfirmation(r.clone())
                        }
                        _ => StatementOutcome::Skipped,
                    };
                    let audit = match &outcome {
                        StatementOutcome::Blocked(r) => {
                            AuditOutcome::Blocked { reasons: r.clone() }
                        }
                        StatementOutcome::NeedsConfirmation(r) => {
                            AuditOutcome::NeedsConfirmation { reasons: r.clone() }
                        }
                        _ if blocked => AuditOutcome::Blocked {
                            reasons: verdict.overall.reasons().to_vec(),
                        },
                        _ => AuditOutcome::NeedsConfirmation {
                            reasons: verdict.overall.reasons().to_vec(),
                        },
                    };
                    audit_ok &= self.record(cfg, &st.text, read_only, v.label(), audit, 0);
                    StatementRun {
                        statement: st.clone(),
                        info: info.clone(),
                        outcome,
                    }
                })
                .collect();
            return Ok(ScriptRun {
                verdict,
                runs,
                audit_failed: !audit_ok,
            });
        }

        let masking = self.masking(conn_id);
        let mut runs = Vec::with_capacity(verdict.statements.len());
        let mut failed = false;
        let mut ddl_ran = false;
        for (st, info, v) in &verdict.statements {
            if failed {
                runs.push(StatementRun {
                    statement: st.clone(),
                    info: info.clone(),
                    outcome: StatementOutcome::Skipped,
                });
                continue;
            }
            let started = Instant::now();
            let res = match lease.as_deref_mut() {
                Some(lease) => lease.execute(&st.text, o.page).await,
                None => {
                    self.hub
                        .execute(
                            cfg,
                            &st.text,
                            o.page,
                            read_only,
                            RequestOptions { timeout: o.timeout },
                        )
                        .await
                }
            };
            let elapsed = started.elapsed().as_millis() as u64;
            let outcome = match res {
                Ok(mut page) => {
                    audit_ok &= self.record(
                        cfg,
                        &st.text,
                        read_only,
                        v.label(),
                        AuditOutcome::Ok {
                            affected_rows: page.affected_rows,
                            rows_returned: page.rows.len() as u64,
                        },
                        elapsed,
                    );
                    ddl_ran |= info.kind.is_ddl();
                    if page.columns.is_empty() {
                        StatementOutcome::Affected {
                            rows: page.affected_rows,
                            elapsed_ms: page.elapsed_ms,
                        }
                    } else {
                        mask_page(&mut page, &masking);
                        StatementOutcome::Rows(page)
                    }
                }
                Err(e) => {
                    failed = true;
                    let (code, message) = hub_error_parts(&e);
                    audit_ok &= self.record(
                        cfg,
                        &st.text,
                        read_only,
                        v.label(),
                        AuditOutcome::Error {
                            code: code.clone(),
                            message: message.clone(),
                        },
                        elapsed,
                    );
                    StatementOutcome::Failed { code, message }
                }
            };
            runs.push(StatementRun {
                statement: st.clone(),
                info: info.clone(),
                outcome,
            });
        }
        if ddl_ran {
            wlock(&self.schema_cache).remove(conn_id);
        }
        Ok(ScriptRun {
            verdict,
            runs,
            audit_failed: !audit_ok,
        })
    }

    /// Read-only re-query of a single statement (DataGrid windows). Writes are refused.
    pub async fn fetch_page(
        &self,
        conn_id: &str,
        sql: &str,
        page: Page,
    ) -> Result<QueryResultPage, DbError> {
        let mut entry = self.entry(conn_id)?;
        entry.config.read_only |= self.toggles(conn_id).read_only_lock;
        let text = single_read_statement(engine_of(&entry.config)?, sql)?;
        let mut result = self
            .hub
            .execute(&entry.config, &text, page, true, RequestOptions::default())
            .await?;
        mask_page(&mut result, &self.masking(conn_id));
        Ok(result)
    }

    pub async fn preview_staged(
        &self,
        conn_id: &str,
        edits: Vec<StagedRowEdit>,
    ) -> Result<StagedPreview, DbError> {
        let entry = self.entry(conn_id)?;
        let (statements, applied, affected_rows) =
            self.hub.apply_staged(&entry.config, edits, true).await?;
        Ok(StagedPreview {
            statements,
            applied,
            affected_rows,
            audit_failed: false,
        })
    }

    /// Validates that every `pk_column` is the table's single-column primary key, applies the
    /// policy (read-only → Block, Prod → confirmation) and commits atomically in the driver.
    pub async fn commit_staged(
        &self,
        conn_id: &str,
        edits: Vec<StagedRowEdit>,
        confirmed: bool,
    ) -> Result<StagedPreview, DbError> {
        let entry = self.entry(conn_id)?;
        let cfg = &entry.config;
        if edits.is_empty() {
            return Ok(StagedPreview::default());
        }
        let mut tables: Vec<&str> = edits.iter().map(|e| e.table.as_str()).collect();
        tables.dedup();
        let summary = format!(
            "-- staged edits: {} cell(s) on {}",
            edits.len(),
            tables.join(", ")
        );
        let policy = self.policy(conn_id)?;
        if policy.read_only {
            let r = vec![SafetyReason::ReadOnlyLocked];
            self.record(
                cfg,
                &summary,
                true,
                "block",
                AuditOutcome::Blocked { reasons: r.clone() },
                0,
            );
            return Err(DbError::Blocked(r));
        }
        if self.toggles(conn_id).demo_masking {
            let r = vec![SafetyReason::ReadOnlyLocked];
            self.record(
                cfg,
                &summary,
                true,
                "block",
                AuditOutcome::Blocked { reasons: r },
                0,
            );
            return Err(DbError::Invalid(
                "demo masking is enabled; disable demo masking before committing staged edits"
                    .into(),
            ));
        }
        let mut described: HashMap<String, TableSchema> = HashMap::new();
        for e in &edits {
            if !described.contains_key(&e.table) {
                let t = self.describe(conn_id, &e.table).await?;
                described.insert(e.table.clone(), t);
            }
            let t = &described[&e.table];
            let pk = pk_columns(t);
            if pk.len() != 1 || !pk[0].eq_ignore_ascii_case(&e.pk_column) {
                return Err(DbError::Invalid(format!(
                    "`{}` is not the single-column primary key of `{}`",
                    e.pk_column, e.table
                )));
            }
            if !t
                .columns
                .iter()
                .any(|c| c.name.eq_ignore_ascii_case(&e.column))
            {
                return Err(DbError::Invalid(format!(
                    "unknown column `{}` in `{}`",
                    e.column, e.table
                )));
            }
        }
        if policy.is_prod() && !confirmed {
            let r = vec![SafetyReason::ProdWrite];
            self.record(
                cfg,
                &summary,
                false,
                "require_confirm",
                AuditOutcome::NeedsConfirmation { reasons: r.clone() },
                0,
            );
            return Err(DbError::NeedsConfirmation(r));
        }
        let verdict = if policy.is_prod() {
            "require_confirm"
        } else {
            "allow"
        };
        let started = Instant::now();
        match self.hub.apply_staged(cfg, edits, false).await {
            Ok((statements, applied, affected_rows)) => {
                let audited = self.record(
                    cfg,
                    &statements.join(";\n"),
                    false,
                    verdict,
                    AuditOutcome::Ok {
                        affected_rows,
                        rows_returned: 0,
                    },
                    started.elapsed().as_millis() as u64,
                );
                Ok(StagedPreview {
                    statements,
                    applied,
                    affected_rows,
                    audit_failed: !audited,
                })
            }
            Err(e) => {
                let (code, message) = hub_error_parts(&e);
                self.record(
                    cfg,
                    &summary,
                    false,
                    verdict,
                    AuditOutcome::Error { code, message },
                    started.elapsed().as_millis() as u64,
                );
                Err(e.into())
            }
        }
    }

    pub async fn schema(&self, conn_id: &str, refresh: bool) -> Result<SchemaSnapshot, DbError> {
        if !refresh && let Some(s) = rlock(&self.schema_cache).get(conn_id) {
            return Ok(s.clone());
        }
        let mut entry = self.entry(conn_id)?;
        entry.config.read_only |= self.toggles(conn_id).read_only_lock;
        let snap = self.hub.list_schemas(&entry.config).await?;
        wlock(&self.schema_cache).insert(conn_id.into(), snap.clone());
        Ok(snap)
    }

    /// Cached schema without any driver request.
    pub fn cached_schema(&self, conn_id: &str) -> Option<SchemaSnapshot> {
        rlock(&self.schema_cache).get(conn_id).cloned()
    }

    pub async fn describe(&self, conn_id: &str, table: &str) -> Result<TableSchema, DbError> {
        let mut entry = self.entry(conn_id)?;
        entry.config.read_only |= self.toggles(conn_id).read_only_lock;
        let t = self.hub.describe_table(&entry.config, table).await?;
        if let Some(snap) = wlock(&self.schema_cache).get_mut(conn_id)
            && let Some(slot) = snap
                .tables
                .iter_mut()
                .find(|x| x.name == t.name && x.database == t.database)
        {
            *slot = t.clone();
        }
        Ok(t)
    }

    /// Case-insensitive search over cached schemas (table / column names, comments).
    pub fn find_in_db(&self, query: &str, limit: usize) -> Vec<ObjectHit> {
        let q = query.trim().to_lowercase();
        if q.is_empty() || limit == 0 {
            return Vec::new();
        }
        let names: HashMap<String, String> = rlock(&self.store)
            .list()
            .map(|e| (e.config.id.clone(), e.config.name.clone()))
            .collect();
        let cache = rlock(&self.schema_cache);
        let mut ids: Vec<&String> = cache.keys().collect();
        ids.sort();
        let mut tables = Vec::new();
        let mut columns = Vec::new();
        let mut comments = Vec::new();
        for id in ids {
            let conn_name = names.get(id).cloned().unwrap_or_default();
            for t in &cache[id].tables {
                let qualified = if t.database.is_empty() {
                    t.name.clone()
                } else {
                    format!("{}.{}", t.database, t.name)
                };
                let hit = |kind, column: Option<String>, matched: String| ObjectHit {
                    connection_id: id.clone(),
                    connection_name: conn_name.clone(),
                    kind,
                    table: qualified.clone(),
                    column,
                    matched,
                };
                if t.name.to_lowercase().contains(&q) {
                    let kind = if t
                        .engine
                        .as_deref()
                        .is_some_and(|e| e.to_lowercase().contains("view"))
                    {
                        ObjectKind::View
                    } else {
                        ObjectKind::Table
                    };
                    tables.push(hit(kind, None, t.name.clone()));
                } else if let Some(c) = t
                    .comment
                    .as_deref()
                    .filter(|c| c.to_lowercase().contains(&q))
                {
                    comments.push(hit(ObjectKind::Comment, None, c.to_string()));
                }
                for c in &t.columns {
                    if c.name.to_lowercase().contains(&q) {
                        columns.push(hit(
                            ObjectKind::Column,
                            Some(c.name.clone()),
                            c.name.clone(),
                        ));
                    } else if let Some(cm) = c
                        .comment
                        .as_deref()
                        .filter(|cm| cm.to_lowercase().contains(&q))
                    {
                        comments.push(hit(
                            ObjectKind::Comment,
                            Some(c.name.clone()),
                            cm.to_string(),
                        ));
                    }
                }
            }
        }
        tables
            .into_iter()
            .chain(columns)
            .chain(comments)
            .take(limit)
            .collect()
    }

    pub fn inspect_row(
        &self,
        conn_id: &str,
        cols: &[QueryColumn],
        row: &[DbValue],
        table: Option<&TableSchema>,
    ) -> Vec<InspectorField> {
        inspect_row(cols, row, table, &self.masking(conn_id))
    }

    /// Runs a structure / data sync plan through [`run_script`](Self::run_script) (same guard
    /// rails; destructive plans need `confirmed`) and drops the schema cache.
    ///
    /// SQLite rebuilds hold one exclusive driver lease. Preflight rejects unrepresentable
    /// target definitions before DDL, and foreign_key_check must pass before COMMIT.
    /// Cancellation or failed cleanup discards the leased process.
    pub async fn apply_sync_plan(
        &self,
        conn_id: &str,
        plan: &SyncPlan,
        confirmed: bool,
    ) -> Result<ScriptRun, DbError> {
        let entry = self.entry(conn_id)?;
        if !plan.errors.is_empty() {
            return Err(DbError::Invalid(format!(
                "the sync plan has errors and is not applied: {}",
                plan.errors.join("; ")
            )));
        }
        let res = if engine_of(&entry.config)? == Engine::Sql(Dialect::Sqlite)
            && is_sqlite_rebuild_plan(plan)
        {
            self.apply_sqlite_rebuild(&entry.config, plan, confirmed)
                .await
        } else {
            self.run_script(conn_id, &plan.statements.join(";\n"), sync_opts(confirmed))
                .await
        };
        wlock(&self.schema_cache).remove(conn_id);
        res
    }

    async fn apply_sqlite_rebuild(
        &self,
        cfg: &ConnectionConfig,
        plan: &SyncPlan,
        confirmed: bool,
    ) -> Result<ScriptRun, DbError> {
        let d = Dialect::Sqlite;
        let o = sync_opts(confirmed);
        let script = plan.statements.join(";\n");
        let policy = SafetyPolicy::for_connection(cfg, self.toggles(&cfg.id).read_only_lock);
        let verdict = self.evaluate(Engine::Sql(d), &policy, &script);
        if verdict.overall.is_blocked()
            || (matches!(verdict.overall, SafetyVerdict::RequireConfirm(_)) && !confirmed)
        {
            return self
                .run_evaluated(cfg, verdict, policy.read_only, o, None)
                .await;
        }
        let mut lease = self.hub.sqlite_rebuild_lease(cfg).await?;
        // BEGIN fails without affecting an existing transaction. Never roll that transaction back.
        if let Err(e) = lease.execute("BEGIN", o.page).await {
            if matches!(e, HubError::Driver { .. }) {
                lease.finish();
            }
            return Err(e.into());
        }
        lease.execute("ROLLBACK", o.page).await?;
        if plan.rebuilt_tables.is_empty() {
            lease.finish();
            return Err(DbError::Invalid(
                "SQLite rebuild plan must identify the tables to inspect".into(),
            ));
        }
        let phase = |sql: &str| self.evaluate(Engine::Sql(d), &policy, sql);
        let n = plan.statements.len();
        let opening = plan.statements[..2].join(";\n");
        let mut run = self
            .run_evaluated(cfg, phase(&opening), false, o, Some(&mut lease))
            .await?;
        if !run.succeeded() {
            // BEGIN failed; no transaction was opened by the rebuild.
            lease.execute(SQLITE_FK_ON, o.page).await?;
            lease.finish();
            return Ok(run);
        }
        let result = async {
            for table in &plan.rebuilt_tables {
                sqlite_check_rebuild_definition(&mut lease, table).await?;
            }
            let body = plan.statements[2..n - 2].join(";\n");
            let body_run = self
                .run_evaluated(cfg, phase(&body), false, o, Some(&mut lease))
                .await?;
            run.runs.extend(body_run.runs);
            run.audit_failed |= body_run.audit_failed;
            if run.succeeded()
                && !lease
                    .execute("PRAGMA foreign_key_check", o.page)
                    .await?
                    .rows
                    .is_empty()
            {
                return Err(DbError::Invalid(
                    "foreign_key_check found violations; the rebuild was rolled back".into(),
                ));
            }
            Ok(())
        }
        .await;
        // A dropped future, transport error, or failed cleanup discards this process.
        if result.is_err() || !run.succeeded() {
            if lease.is_live() {
                lease.execute("ROLLBACK", o.page).await?;
                lease.execute(SQLITE_FK_ON, o.page).await?;
                lease.finish();
            }
            result?;
        } else {
            let closing = plan.statements[n - 2..].join(";\n");
            let tail = self
                .run_evaluated(cfg, phase(&closing), false, o, Some(&mut lease))
                .await?;
            if tail.succeeded() {
                lease.finish();
            }
            run.runs.extend(tail.runs);
            run.audit_failed |= tail.audit_failed;
        }
        run.verdict = verdict;
        Ok(run)
    }

    /// Target policy first: read-only → Block; Prod: `TruncateFirst` → Block, otherwise
    /// `confirmed` required. One summary audit entry per transfer.
    pub async fn transfer(
        &self,
        job: TransferJob,
        confirmed: bool,
        cancel: Arc<AtomicBool>,
        progress: impl FnMut(&TransferProgress) + Send,
    ) -> Result<TransferReport, DbError> {
        let target = &job.target;
        let policy = SafetyPolicy::for_connection(target, self.toggles(&target.id).read_only_lock);
        let source = job
            .source_sql
            .clone()
            .unwrap_or_else(|| job.source_table.clone());
        let summary = format!(
            "-- transfer {}:{} -> {} ({})",
            job.source.id,
            source,
            job.target_table,
            if job.mode == TransferMode::TruncateFirst {
                "truncate first"
            } else {
                "append"
            }
        );
        let deny = |reasons: Vec<SafetyReason>, confirm: bool| {
            let (verdict, outcome) = if confirm {
                (
                    "require_confirm",
                    AuditOutcome::NeedsConfirmation {
                        reasons: reasons.clone(),
                    },
                )
            } else {
                (
                    "block",
                    AuditOutcome::Blocked {
                        reasons: reasons.clone(),
                    },
                )
            };
            self.record(target, &summary, policy.read_only, verdict, outcome, 0);
            if confirm {
                DbError::NeedsConfirmation(reasons)
            } else {
                DbError::Blocked(reasons)
            }
        };
        if policy.read_only {
            return Err(deny(vec![SafetyReason::ReadOnlyLocked], false));
        }
        if policy.is_prod() {
            if job.mode == TransferMode::TruncateFirst {
                return Err(deny(vec![SafetyReason::Truncate], false));
            }
            if !confirmed {
                return Err(deny(vec![SafetyReason::ProdWrite], true));
            }
        }
        let verdict = if policy.is_prod() {
            "require_confirm"
        } else {
            "allow"
        };
        let started = Instant::now();
        let mut res = run_transfer(&self.hub, &job, &cancel, progress).await;
        let elapsed = started.elapsed().as_millis() as u64;
        let audited = match &res {
            Ok(r) => self.record(
                target,
                &summary,
                false,
                verdict,
                AuditOutcome::Ok {
                    affected_rows: r.progress.rows_written,
                    rows_returned: r.progress.rows_read,
                },
                elapsed,
            ),
            Err(e) => {
                let (code, message) = match e {
                    DbError::Hub(h) => hub_error_parts(h),
                    other => ("transfer_failed".to_string(), other.to_string()),
                };
                self.record(
                    target,
                    &summary,
                    false,
                    verdict,
                    AuditOutcome::Error { code, message },
                    elapsed,
                )
            }
        };
        if let (false, Ok(r)) = (audited, &mut res) {
            r.warnings
                .push("the audit entry of this transfer could not be written".into());
        }
        if res.as_ref().is_ok_and(|r| r.created_table) {
            wlock(&self.schema_cache).remove(&target.id);
        }
        res
    }

    /// Terminates an active database session through the safety policy (read-only → Block,
    /// Prod → confirmation) and writes an audit entry for every attempt.
    pub async fn kill_session(
        &self,
        conn_id: &str,
        session_id: &str,
        confirmed: bool,
    ) -> Result<String, DbError> {
        let entry = self.entry(conn_id)?;
        let cfg = &entry.config;
        let sid = session_id.trim();
        if sid.is_empty() {
            return Err(DbError::Invalid("session id is empty".into()));
        }
        let summary = format!("-- kill session {sid}");
        let policy = self.policy(conn_id)?;
        if policy.read_only {
            let r = vec![SafetyReason::ReadOnlyLocked];
            self.record(
                cfg,
                &summary,
                true,
                "block",
                AuditOutcome::Blocked { reasons: r.clone() },
                0,
            );
            return Err(DbError::Blocked(r));
        }
        if policy.is_prod() && !confirmed {
            let r = vec![SafetyReason::ProdWrite];
            self.record(
                cfg,
                &summary,
                false,
                "require_confirm",
                AuditOutcome::NeedsConfirmation { reasons: r.clone() },
                0,
            );
            return Err(DbError::NeedsConfirmation(r));
        }
        let verdict = if policy.is_prod() {
            "require_confirm"
        } else {
            "allow"
        };
        let started = Instant::now();
        match self.hub.kill_session(cfg, sid).await {
            Ok(msg) => {
                self.record(
                    cfg,
                    &summary,
                    false,
                    verdict,
                    AuditOutcome::Ok {
                        affected_rows: 1,
                        rows_returned: 0,
                    },
                    started.elapsed().as_millis() as u64,
                );
                Ok(msg)
            }
            Err(e) => {
                let (code, message) = hub_error_parts(&e);
                self.record(
                    cfg,
                    &summary,
                    false,
                    verdict,
                    AuditOutcome::Error { code, message },
                    started.elapsed().as_millis() as u64,
                );
                Err(e.into())
            }
        }
    }

    /// Reads a KV/Redis key detail and applies demo masking when enabled.
    pub async fn key_detail(&self, conn_id: &str, key: &str) -> Result<KvEntryDetail, DbError> {
        let mut entry = self.entry(conn_id)?;
        entry.config.read_only |= self.toggles(conn_id).read_only_lock;
        let mut detail = self.hub.key_detail(&entry.config, key).await?;
        self.masking(conn_id).mask_kv_detail(&mut detail);
        Ok(detail)
    }

    /// Queries a MongoDB collection with demo masking and audit logging.
    pub async fn find_documents(
        &self,
        conn_id: &str,
        coll: &str,
        filter_json: &str,
        limit: usize,
    ) -> Result<QueryResultPage, DbError> {
        let mut entry = self.entry(conn_id)?;
        let read_only = entry.config.read_only || self.toggles(conn_id).read_only_lock;
        entry.config.read_only = read_only;
        let summary = format!("db.{coll}.find({filter_json})");
        let started = Instant::now();
        match self
            .hub
            .find_documents(&entry.config, coll, filter_json, limit)
            .await
        {
            Ok(mut page) => {
                let rows = page.rows.len() as u64;
                self.masking(conn_id).mask_page(&mut page);
                self.record(
                    &entry.config,
                    &summary,
                    read_only,
                    "allow",
                    AuditOutcome::Ok {
                        affected_rows: 0,
                        rows_returned: rows,
                    },
                    started.elapsed().as_millis() as u64,
                );
                Ok(page)
            }
            Err(e) => {
                let (code, message) = hub_error_parts(&e);
                self.record(
                    &entry.config,
                    &summary,
                    read_only,
                    "allow",
                    AuditOutcome::Error { code, message },
                    started.elapsed().as_millis() as u64,
                );
                Err(e.into())
            }
        }
    }

    /// Runs a MongoDB aggregation pipeline, blocking write stages (`$out` / `$merge`),
    /// applying demo masking, and recording an audit entry.
    pub async fn aggregate(
        &self,
        conn_id: &str,
        coll: &str,
        pipeline_json: &str,
    ) -> Result<QueryResultPage, DbError> {
        let mut entry = self.entry(conn_id)?;
        let read_only = entry.config.read_only || self.toggles(conn_id).read_only_lock;
        entry.config.read_only = read_only;
        let summary = format!("db.{coll}.aggregate({pipeline_json})");
        if crate::doc_tools::contains_write_stage(pipeline_json) {
            let r = vec![SafetyReason::MongoWriteStage];
            self.record(
                &entry.config,
                &summary,
                read_only,
                "block",
                AuditOutcome::Blocked { reasons: r.clone() },
                0,
            );
            return Err(DbError::Blocked(r));
        }
        let started = Instant::now();
        match self
            .hub
            .aggregate(&entry.config, coll, pipeline_json)
            .await
        {
            Ok(mut page) => {
                let rows = page.rows.len() as u64;
                self.masking(conn_id).mask_page(&mut page);
                self.record(
                    &entry.config,
                    &summary,
                    read_only,
                    "allow",
                    AuditOutcome::Ok {
                        affected_rows: 0,
                        rows_returned: rows,
                    },
                    started.elapsed().as_millis() as u64,
                );
                Ok(page)
            }
            Err(e) => {
                let (code, message) = hub_error_parts(&e);
                self.record(
                    &entry.config,
                    &summary,
                    read_only,
                    "allow",
                    AuditOutcome::Error { code, message },
                    started.elapsed().as_millis() as u64,
                );
                Err(e.into())
            }
        }
    }

    /// AI context: `ai_exclude` is checked before the schema is read or any row is sampled.
    pub async fn ai_sql_context(
        &self,
        conn_id: &str,
        question: &str,
        targets: &[String],
        o: &AiSqlOptions,
    ) -> Result<AiSqlContext, AiSqlError> {
        let mut entry = self.entry(conn_id)?;
        entry.config.read_only |= self.toggles(conn_id).read_only_lock;
        ensure_ai_allowed(&entry.config)?;
        let snap = self.schema(conn_id, false).await?;
        build_context(
            &self.hub,
            &entry.config,
            entry.ai_samples,
            &snap.tables,
            question,
            targets,
            o,
        )
        .await
    }
}

/// Inspect on the write connection inside the rebuild transaction, so neither a competing client
/// nor another driver request can replace a checked definition before DROP TABLE.
async fn sqlite_check_rebuild_definition(
    lease: &mut RebuildLease<'_>,
    table: &str,
) -> Result<(), DbError> {
    use crate::safety::splitter::{Tok, tokens};
    let name = Dialect::Sqlite.string_literal(table);
    let tmp = Dialect::Sqlite.string_literal(&format!("_atelier_new_{table}"));
    let page = Page {
        limit: 1,
        offset: 0,
    };
    let exists = format!("SELECT 1 FROM temp.sqlite_master WHERE tbl_name COLLATE NOCASE IN ({name}, {tmp})
        UNION ALL SELECT 1 FROM main.sqlite_master WHERE type = 'trigger' AND tbl_name = {name} COLLATE NOCASE");
    if !lease.execute(&exists, page).await?.rows.is_empty() {
        return Err(DbError::Invalid(format!(
            "rebuilding `{table}` would affect a trigger or a temporary object"
        )));
    }
    let query = format!(
        "SELECT sql FROM main.sqlite_master WHERE type='table' AND name = {name} COLLATE NOCASE"
    );
    let result = lease.execute(&query, page).await?;
    let Some([DbValue::Text(sql)]) = result.rows.first().map(Vec::as_slice) else {
        return Err(DbError::Invalid(format!(
            "missing SQLite table definition for `{table}`"
        )));
    };
    let (toks, unclosed) = tokens(sql, Dialect::Sqlite);
    let unsupported = [
        "CHECK",
        "ON",
        "AS",
        "GENERATED",
        "COLLATE",
        "WITHOUT",
        "STRICT",
        "AUTOINCREMENT",
        "DEFERRABLE",
        "INITIALLY",
        "MATCH",
        "VIRTUAL",
        "ASC",
        "DESC",
    ];
    let bad_constraint = toks.iter().enumerate().any(|(i, t)| {
        t.kind == Tok::Word
            && t.is_word(sql, "CONSTRAINT")
            && !(toks
                .get(i + 1)
                .is_some_and(|n| matches!(n.kind, Tok::Word | Tok::QuotedIdent))
                && toks
                    .get(i + 2)
                    .is_some_and(|f| f.kind == Tok::Word && f.is_word(sql, "FOREIGN")))
    });
    if unclosed
        || bad_constraint
        || toks
            .iter()
            .any(|t| t.kind == Tok::Word && unsupported.iter().any(|kw| t.is_word(sql, kw)))
    {
        return Err(DbError::Invalid(format!(
            "cannot preserve the SQLite definition of `{table}` during rebuild"
        )));
    }
    let query = format!(
        "SELECT 1 FROM pragma_index_list({name}, 'main') i,
        pragma_index_xinfo(i.name, 'main') x WHERE i.partial OR
        (x.key AND (x.cid < 0 OR x.desc OR x.coll != 'BINARY' COLLATE NOCASE))"
    );
    if !lease.execute(&query, page).await?.rows.is_empty() {
        return Err(DbError::Invalid(format!(
            "cannot preserve a partial, expression or ordered index on `{table}`"
        )));
    }
    let query = format!(
        "SELECT 1 FROM pragma_table_xinfo({name}, 'main') a, pragma_table_xinfo({name}, 'main') b
        WHERE a.pk > 0 AND b.pk > a.pk AND b.cid < a.cid"
    );
    if !lease.execute(&query, page).await?.rows.is_empty() {
        return Err(DbError::Invalid(format!(
            "cannot preserve primary key order on `{table}`"
        )));
    }
    Ok(())
}

fn sync_opts(confirmed: bool) -> RunOptions {
    RunOptions {
        confirmed,
        page: Page {
            limit: 1,
            offset: 0,
        },
        ..Default::default()
    }
}

pub(crate) fn hub_error_parts(e: &HubError) -> (String, String) {
    match e {
        HubError::Driver { code, message } => (code.clone(), message.clone()),
        other => (other.code().to_string(), other.to_string()),
    }
}

/// Exactly one statement that does not write; returns its text.
pub(crate) fn single_read_statement(engine: Engine, sql: &str) -> Result<String, DbError> {
    let (text, write) = match engine {
        Engine::Sql(d) => {
            let stmts = split_sql(sql, d);
            let [st] = stmts.as_slice() else {
                return Err(DbError::Blocked(vec![SafetyReason::MultiStatementInMcp]));
            };
            let info = classify(&st.text, d);
            (
                st.text.clone(),
                info.is_write
                    || info.operations().iter().any(|op| {
                        op.effective == crate::safety::splitter::StatementKind::Transaction
                    }),
            )
        }
        Engine::Redis => {
            let t = sql.trim();
            (
                t.to_string(),
                !redis_is_read_only(&redis_words(t)) || t.contains('\n'),
            )
        }
        Engine::Mongo => {
            let t = sql.trim();
            (t.to_string(), mongo_statement_info(t).is_write)
        }
    };
    if write {
        Err(DbError::Blocked(vec![SafetyReason::ReadOnlyLocked]))
    } else {
        Ok(text)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::connections::tests::{config, temp_dir};
    use crate::driver_hub::tests::{Recorded, fake_hub};
    use crate::schema_diff::ddl::tests::{col, table};
    use atelier_db_proto::DbDriverRequest;

    pub(crate) fn workbench() -> (Arc<DbWorkbench>, Recorded, PathBuf) {
        let dir = temp_dir();
        let (hub, _, rec) = fake_hub();
        let wb = DbWorkbench::open(&dir, Arc::new(hub)).unwrap();
        for (id, env) in [("dev", "dev"), ("prod", "prod")] {
            wb.upsert_connection(DbConnectionEntry::new(config(id, "drv-sqlite", env)))
                .unwrap();
        }
        (Arc::new(wb), rec, dir)
    }

    fn executed(rec: &Recorded) -> Vec<(String, bool)> {
        rec.lock()
            .unwrap()
            .iter()
            .filter_map(|r| match r {
                DbDriverRequest::ExecuteQuery { sql, read_only, .. } => {
                    Some((sql.clone(), *read_only))
                }
                _ => None,
            })
            .collect()
    }

    #[tokio::test]
    async fn prod_guard_rails_and_audit() {
        let (wb, rec, dir) = workbench();
        let run = wb
            .run_script(
                "prod",
                "DELETE FROM customers; SELECT 1",
                RunOptions::default(),
            )
            .await
            .unwrap();
        assert!(
            matches!(run.runs[0].outcome, StatementOutcome::Blocked(ref r) if r == &[SafetyReason::UnboundedDelete])
        );
        assert!(matches!(run.runs[1].outcome, StatementOutcome::Skipped));
        let run = wb
            .run_script("prod", "DROP TABLE customers", RunOptions::default())
            .await
            .unwrap();
        assert!(matches!(run.runs[0].outcome, StatementOutcome::Blocked(_)));
        assert!(
            executed(&rec).is_empty(),
            "blocked scripts never reach the driver"
        );

        let upd = "UPDATE customers SET name = 'x' WHERE id = 1";
        let run = wb
            .run_script("prod", upd, RunOptions::default())
            .await
            .unwrap();
        assert!(matches!(
            run.runs[0].outcome,
            StatementOutcome::NeedsConfirmation(_)
        ));
        assert!(executed(&rec).is_empty());
        let run = wb
            .run_script(
                "prod",
                upd,
                RunOptions {
                    confirmed: true,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert!(run.succeeded());
        assert_eq!(executed(&rec), vec![(upd.to_string(), false)]);

        wb.set_read_only_lock("prod", true);
        let run = wb
            .run_script(
                "prod",
                "INSERT INTO t VALUES (1)",
                RunOptions {
                    confirmed: true,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert!(
            matches!(run.runs[0].outcome, StatementOutcome::Blocked(ref r) if r == &[SafetyReason::ReadOnlyLocked])
        );
        wb.run_script("prod", "SELECT 1", RunOptions::default())
            .await
            .unwrap();
        assert_eq!(
            executed(&rec).last().unwrap(),
            &("SELECT 1".to_string(), true),
            "lock sends read_only=true"
        );

        let audit = wb.audit().search("", Some("prod"), 100).unwrap();
        let statuses: Vec<String> = audit
            .iter()
            .rev()
            .map(|e| {
                serde_json::to_value(&e.outcome).unwrap()["status"]
                    .as_str()
                    .unwrap()
                    .to_string()
            })
            .collect();
        assert_eq!(
            statuses,
            [
                "blocked",
                "blocked",
                "blocked",
                "needs_confirmation",
                "ok",
                "blocked",
                "ok"
            ]
        );
        assert!(audit.iter().any(|e| e.statement == "DELETE FROM customers"));
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn failure_stops_script_and_dev_allows_writes() {
        let (wb, rec, dir) = workbench();
        let run = wb
            .run_script("dev", "SELECT 1; FAIL; SELECT 2", RunOptions::default())
            .await
            .unwrap();
        assert!(matches!(run.runs[0].outcome, StatementOutcome::Rows(_)));
        assert!(
            matches!(&run.runs[1].outcome, StatementOutcome::Failed { code, .. } if code == "query_failed")
        );
        assert!(matches!(run.runs[2].outcome, StatementOutcome::Skipped));
        assert!(!run.succeeded());
        assert_eq!(executed(&rec).len(), 2);
        let run = wb
            .run_script(
                "dev",
                "UPDATE t SET a = 1 WHERE id = 2",
                RunOptions::default(),
            )
            .await
            .unwrap();
        assert!(run.succeeded());
        let run = wb
            .run_script("dev", "DELETE FROM t", RunOptions::default())
            .await
            .unwrap();
        assert!(matches!(
            run.runs[0].outcome,
            StatementOutcome::NeedsConfirmation(_)
        ));
        assert!(matches!(
            wb.run_script("nope", "SELECT 1", RunOptions::default())
                .await,
            Err(DbError::ConnectionNotFound(_))
        ));
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn transactions_and_metadata_obey_read_only_intent() {
        let (wb, rec, dir) = workbench();
        wb.set_read_only_lock("dev", true);
        for sql in [
            "BEGIN",
            "COMMIT",
            "ROLLBACK",
            "SAVEPOINT s",
            "RELEASE s",
            "END",
            "SET autocommit=1",
        ] {
            assert!(
                matches!(
                    wb.fetch_page("dev", sql, Page::default()).await,
                    Err(DbError::Blocked(_))
                ),
                "{sql}"
            );
            let run = wb
                .run_script("dev", sql, RunOptions::default())
                .await
                .unwrap();
            assert!(
                matches!(run.verdict.overall, SafetyVerdict::Block(_)),
                "{sql}"
            );
        }
        assert!(executed(&rec).is_empty());
        wb.schema("dev", true).await.unwrap();
        assert!(
            rec.lock().unwrap().iter().any(
                |req| matches!(req, DbDriverRequest::ListSchemas {config} if config.read_only)
            )
        );
        assert!(!wb.connection("dev").unwrap().config.read_only);
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn fetch_page_is_read_only_and_masks_in_demo_mode() {
        let (wb, rec, dir) = workbench();
        assert!(matches!(
            wb.fetch_page("dev", "DELETE FROM t WHERE id = 1", Page::default())
                .await,
            Err(DbError::Blocked(_))
        ));
        assert!(matches!(
            wb.fetch_page("dev", "SELECT 1; SELECT 2", Page::default())
                .await,
            Err(DbError::Blocked(_))
        ));
        let p = wb.fetch_page("dev", "ROWS 2", Page::default()).await;
        assert!(
            matches!(p, Err(DbError::Blocked(_))),
            "unknown statements are treated as writes"
        );
        let page = wb
            .fetch_page(
                "dev",
                "SELECT 13800001111",
                Page {
                    limit: 10,
                    offset: 5,
                },
            )
            .await
            .unwrap();
        assert_eq!(page.rows.len(), 1);
        assert_eq!(
            executed(&rec),
            vec![("SELECT 13800001111".to_string(), true)]
        );
        wb.set_demo_masking("dev", true);
        assert!(wb.toggles("dev").demo_masking);
        let row = [DbValue::Text("a@b.cn".into())];
        let cols = [QueryColumn {
            name: "email".into(),
            type_name: String::new(),
            comment: None,
        }];
        assert!(wb.inspect_row("dev", &cols, &row, None)[0].masked);
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn ai_exclude_context_makes_no_driver_request() {
        let (wb, rec, dir) = workbench();
        let mut c = config("secret", "drv-sqlite", "dev");
        c.ai_exclude = true;
        wb.upsert_connection(DbConnectionEntry::new(c)).unwrap();
        let before = wb.hub().total_requests();
        let err = wb
            .ai_sql_context("secret", "q", &[], &AiSqlOptions::default())
            .await
            .unwrap_err();
        assert!(matches!(err, AiSqlError::ExcludedByPrivacy { .. }));
        assert_eq!(wb.hub().total_requests(), before);
        assert!(rec.lock().unwrap().is_empty());
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn transfer_policy_on_prod_target() {
        let (wb, _, dir) = workbench();
        let prod = wb.connection("prod").unwrap().config;
        let dev = wb.connection("dev").unwrap().config;
        let mut job = TransferJob::new(dev.clone(), "t", prod.clone(), "t2");
        job.mode = TransferMode::TruncateFirst;
        let cancel = Arc::new(AtomicBool::new(false));
        assert!(
            matches!(wb.transfer(job.clone(), true, cancel.clone(), |_| {}).await, Err(DbError::Blocked(ref r)) if r == &[SafetyReason::Truncate])
        );
        job.mode = TransferMode::Append;
        assert!(matches!(
            wb.transfer(job.clone(), false, cancel.clone(), |_| {})
                .await,
            Err(DbError::NeedsConfirmation(_))
        ));
        wb.set_read_only_lock("prod", true);
        assert!(
            matches!(wb.transfer(job, true, cancel, |_| {}).await, Err(DbError::Blocked(ref r)) if r == &[SafetyReason::ReadOnlyLocked])
        );
        assert_eq!(wb.audit().search("transfer", None, 10).unwrap().len(), 3);
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn staged_commit_policy() {
        let (wb, _, dir) = workbench();
        let edit = StagedRowEdit {
            table: "t".into(),
            pk_column: "id".into(),
            pk_value: DbValue::Int64(1),
            column: "v".into(),
            old_value: DbValue::Null,
            new_value: DbValue::Int64(2),
        };
        wb.set_read_only_lock("dev", true);
        assert!(matches!(
            wb.commit_staged("dev", vec![edit.clone()], true).await,
            Err(DbError::Blocked(_))
        ));
        wb.set_read_only_lock("dev", false);
        // The default fake driver cannot describe tables.
        assert!(matches!(
            wb.commit_staged("dev", vec![edit], true).await,
            Err(DbError::Hub(HubError::Unsupported { .. }))
        ));
        assert!(
            wb.commit_staged("dev", vec![], false)
                .await
                .unwrap()
                .statements
                .is_empty()
        );
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn schema_cache_and_find_in_db() {
        let (wb, rec, dir) = workbench();
        wb.schema("dev", false).await.unwrap();
        wb.schema("dev", false).await.unwrap();
        let lists = rec
            .lock()
            .unwrap()
            .iter()
            .filter(|r| matches!(r, DbDriverRequest::ListSchemas { .. }))
            .count();
        assert_eq!(lists, 1, "second call served from cache");
        let mut snap = wb.cached_schema("dev").unwrap();
        let mut t = table(
            "customers",
            vec![
                col("id", "INTEGER", false, true),
                col("email_address", "TEXT", true, false),
            ],
        );
        t.columns[0].comment = Some("客户编号".into());
        snap.tables.push(t);
        wlock(&wb.schema_cache).insert("dev".into(), snap);
        let hits = wb.find_in_db("EMAIL", 10);
        assert_eq!(hits.len(), 1);
        assert_eq!(
            (
                hits[0].kind,
                hits[0].table.as_str(),
                hits[0].column.as_deref()
            ),
            (ObjectKind::Column, "main.customers", Some("email_address"))
        );
        assert_eq!(wb.find_in_db("customer", 10)[0].kind, ObjectKind::Table);
        assert_eq!(wb.find_in_db("客户", 10)[0].kind, ObjectKind::Comment);
        assert!(wb.find_in_db("", 10).is_empty());
        wb.run_script("dev", "CREATE TABLE x (a int)", RunOptions::default())
            .await
            .unwrap();
        assert!(
            wb.cached_schema("dev").is_none(),
            "DDL invalidates the cache"
        );
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn connections_persist_and_reject_plaintext() {
        let (wb, _, dir) = workbench();
        let mut bad = config("pg", "drv-postgres", "dev");
        bad.params.insert("password".into(), "x".into());
        assert!(matches!(
            wb.upsert_connection(DbConnectionEntry::new(bad)),
            Err(DbError::PlaintextSecret(_))
        ));
        assert_eq!(wb.connections().len(), 3);
        assert!(wb.remove_connection("dev").unwrap());
        let reopened = DbWorkbench::open(&dir, wb.hub().clone()).unwrap();
        assert_eq!(reopened.connections().len(), 2);
        assert!(
            reopened
                .connection(crate::connections::DEMO_CONNECTION_ID)
                .is_some()
        );
        assert_eq!(reopened.catalog_entries().len(), 2);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn redis_and_mongo_statements() {
        assert!(single_read_statement(Engine::Redis, "GET a").is_ok());
        assert!(single_read_statement(Engine::Redis, "DEL a").is_err());
        assert!(single_read_statement(Engine::Mongo, r#"{"find":"c"}"#).is_ok());
        assert!(single_read_statement(Engine::Mongo, r#"{"delete":"c","deletes":[]}"#).is_err());
    }

    #[derive(Clone, Copy, PartialEq)]
    enum Rebuild {
        Clean,
        Trigger,
        Violation,
        CopyFails,
    }

    fn rebuild_workbench(
        mode: Rebuild,
    ) -> (DbWorkbench, Arc<std::sync::Mutex<Vec<String>>>, PathBuf) {
        use crate::driver_hub::tests::{caps, test_cfg};
        use crate::driver_hub::{InMemorySpawner, codes};
        use atelier_db_proto::{
            DbDriverResponse, DbValue, QueryResultPage, read_driver_msg, write_driver_msg,
        };
        let sent: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
        let s2 = sent.clone();
        let spawner = Arc::new(InMemorySpawner::new(move |id, stream| {
            let caps = caps(id);
            let sent = s2.clone();
            tokio::spawn(async move {
                let (mut r, mut w) = tokio::io::split(stream);
                while let Ok(Some(req)) = read_driver_msg::<_, DbDriverRequest>(&mut r).await {
                    let page = |rows: Vec<Vec<DbValue>>| {
                        DbDriverResponse::QueryResult(QueryResultPage {
                            columns: vec![],
                            rows,
                            affected_rows: 0,
                            elapsed_ms: 0,
                            has_more: false,
                            executed_sql: String::new(),
                        })
                    };
                    let resp = match req {
                        DbDriverRequest::Capabilities => {
                            DbDriverResponse::Capabilities(caps.clone())
                        }
                        DbDriverRequest::ExecuteQuery { sql, .. } => {
                            sent.lock().unwrap().push(sql.clone());
                            let row =
                                || vec![vec![DbValue::Text("x".into()), DbValue::Text("t".into())]];
                            if sql.contains("type = 'trigger'") {
                                page(if mode == Rebuild::Trigger {
                                    row()
                                } else {
                                    vec![]
                                })
                            } else if sql.starts_with("SELECT sql FROM main.sqlite_master") {
                                page(vec![vec![DbValue::Text(
                                    "CREATE TABLE t (id INTEGER)".into(),
                                )]])
                            } else if sql == "PRAGMA foreign_key_check" {
                                page(if mode == Rebuild::Violation {
                                    row()
                                } else {
                                    vec![]
                                })
                            } else if sql.starts_with("INSERT") && mode == Rebuild::CopyFails {
                                DbDriverResponse::Error {
                                    code: codes::QUERY_FAILED.into(),
                                    message: "NOT NULL constraint failed".into(),
                                }
                            } else {
                                page(vec![])
                            }
                        }
                        _ => DbDriverResponse::Error {
                            code: codes::UNSUPPORTED.into(),
                            message: String::new(),
                        },
                    };
                    if write_driver_msg(&mut w, &resp).await.is_err() {
                        return;
                    }
                }
            });
        }));
        let dir = temp_dir();
        let hub =
            DriverHub::new(test_cfg(), Arc::new(crate::secrets::NoSecrets)).with_spawner(spawner);
        let wb = DbWorkbench::open(&dir, Arc::new(hub)).unwrap();
        wb.upsert_connection(DbConnectionEntry::new(config("dev", "drv-sqlite", "dev")))
            .unwrap();
        (wb, sent, dir)
    }

    fn rebuild_plan() -> SyncPlan {
        SyncPlan {
            statements: [
                "PRAGMA foreign_keys=OFF",
                "BEGIN",
                "CREATE TABLE \"_atelier_new_t\" (\"id\" INTEGER NOT NULL)",
                "INSERT INTO \"_atelier_new_t\" (\"id\") SELECT \"id\" FROM \"t\"",
                "DROP TABLE \"t\"",
                "ALTER TABLE \"_atelier_new_t\" RENAME TO \"t\"",
                "COMMIT",
                "PRAGMA foreign_keys=ON",
            ]
            .map(String::from)
            .to_vec(),
            warnings: vec![],
            destructive: true,
            rebuilt_tables: vec!["t".into()],
            errors: vec![],
        }
    }

    #[tokio::test]
    async fn sqlite_rebuild_is_atomic_and_restores_foreign_keys() {
        use crate::driver_hub::codes;
        let tail = |sent: &[String]| sent[sent.len() - 2..].to_vec();
        let restore = vec!["ROLLBACK".to_string(), "PRAGMA foreign_keys=ON".to_string()];

        let (wb, sent, dir) = rebuild_workbench(Rebuild::Clean);
        let halted = wb
            .apply_sync_plan("dev", &rebuild_plan(), false)
            .await
            .unwrap();
        assert!(!halted.succeeded());
        assert!(
            sent.lock().unwrap().is_empty(),
            "unconfirmed plan sends nothing"
        );
        let run = wb
            .apply_sync_plan("dev", &rebuild_plan(), true)
            .await
            .unwrap();
        assert!(run.succeeded());
        let s = sent.lock().unwrap().clone();
        assert_eq!(
            s[..4],
            ["BEGIN", "ROLLBACK", "PRAGMA foreign_keys=OFF", "BEGIN"]
        );
        assert!(s[4].contains("type = 'trigger'"));
        let check = s
            .iter()
            .position(|x| x == "PRAGMA foreign_key_check")
            .unwrap();
        assert_eq!(s[check + 1..], ["COMMIT", "PRAGMA foreign_keys=ON"]);
        assert!(!s[2..].contains(&"ROLLBACK".to_string()));
        std::fs::remove_dir_all(dir).ok();

        let (wb, sent, dir) = rebuild_workbench(Rebuild::Trigger);
        let err = wb
            .apply_sync_plan("dev", &rebuild_plan(), true)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("trigger"), "{err}");
        let s = sent.lock().unwrap().clone();
        assert_eq!(tail(&s), restore);
        assert!(
            s.iter()
                .all(|sql| !sql.starts_with("DROP ") && !sql.starts_with("CREATE "))
        );
        std::fs::remove_dir_all(dir).ok();

        let (wb, sent, dir) = rebuild_workbench(Rebuild::Violation);
        let err = wb
            .apply_sync_plan("dev", &rebuild_plan(), true)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("foreign_key_check"), "{err}");
        let s = sent.lock().unwrap().clone();
        assert_eq!(tail(&s), restore);
        assert!(!s.contains(&"COMMIT".to_string()));
        std::fs::remove_dir_all(dir).ok();

        let (wb, sent, dir) = rebuild_workbench(Rebuild::CopyFails);
        let run = wb
            .apply_sync_plan("dev", &rebuild_plan(), true)
            .await
            .unwrap();
        assert!(!run.succeeded());
        assert!(run.runs.iter().any(|r| matches!(&r.outcome, StatementOutcome::Failed { code, .. } if code == codes::QUERY_FAILED)));
        let s = sent.lock().unwrap().clone();
        assert_eq!(tail(&s), restore);
        assert!(!s.contains(&"DROP TABLE \"t\"".to_string()));
        assert!(!s.contains(&"COMMIT".to_string()));
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn plans_with_errors_are_not_applied() {
        let (wb, rec, dir) = workbench();
        let plan = SyncPlan {
            statements: vec!["CREATE TABLE x (a INT)".into()],
            errors: vec!["column `x`.`a`: bad".into()],
            ..SyncPlan::default()
        };
        let err = wb.apply_sync_plan("dev", &plan, true).await.unwrap_err();
        assert!(err.to_string().contains("not applied"), "{err}");
        assert!(executed(&rec).is_empty());
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn failed_save_does_not_publish_the_change() {
        let (wb, _, dir) = workbench();
        let path = connections_path(&dir);
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir_all(path.join("blocker")).unwrap();
        let err = wb
            .upsert_connection(DbConnectionEntry::new(config("late", "drv-sqlite", "dev")))
            .unwrap_err();
        assert!(matches!(err, DbError::Io(_)), "{err:?}");
        assert!(wb.connection("late").is_none(), "memory must match disk");
        assert!(wb.remove_connection("dev").is_err());
        assert!(wb.connection("dev").is_some());
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn audit_jsonl_never_holds_credentials() {
        let (wb, _, dir) = workbench();
        for (id, driver, env) in [
            ("pg", "drv-postgres", "dev"),
            ("my", "drv-mysql", "prod"),
            ("rd", "drv-redis", "dev"),
            ("mg", "drv-mongodb", "dev"),
        ] {
            wb.upsert_connection(DbConnectionEntry::new(config(id, driver, env)))
                .unwrap();
        }
        wb.set_read_only_lock("my", true);
        let confirmed = RunOptions {
            confirmed: true,
            ..Default::default()
        };
        let ok = wb
            .run_script(
                "pg",
                "CREATE ROLE r LOGIN PASSWORD $$hunter2-a$$",
                confirmed,
            )
            .await
            .unwrap();
        assert!(ok.succeeded() && !ok.audit_failed);
        let failed = wb
            .run_script(
                "pg",
                "FAIL CREATE ROLE r PASSWORD $pw$hunter2-b$pw$",
                confirmed,
            )
            .await
            .unwrap();
        assert!(matches!(
            failed.runs[0].outcome,
            StatementOutcome::Failed { .. }
        ));
        let blocked = wb
            .run_script("my", "ALTER USER u IDENTIFIED BY 'hunter2-c'", confirmed)
            .await
            .unwrap();
        assert!(matches!(
            blocked.runs[0].outcome,
            StatementOutcome::Blocked(_)
        ));
        let redis = "MIGRATE h 6379 k 0 5000 AUTH hunter2-d\nCONFIG SET masterauth hunter2-e\nACL SETUSER u on >hunter2-f\nAUTH default hunter2-i";
        assert!(
            wb.run_script("rd", redis, confirmed)
                .await
                .unwrap()
                .succeeded()
        );
        let mongo = r#"{"createUser": "u", "pwd": "hunter2-g", "roles": []}"#;
        assert!(
            wb.run_script("mg", mongo, confirmed)
                .await
                .unwrap()
                .succeeded()
        );

        let mut jsonl = String::new();
        for f in std::fs::read_dir(wb.audit().dir()).unwrap() {
            jsonl.push_str(&std::fs::read_to_string(f.unwrap().path()).unwrap());
        }
        assert_eq!(jsonl.lines().count(), 8, "{jsonl}");
        assert!(
            jsonl.contains("CREATE ROLE r LOGIN PASSWORD '***'"),
            "{jsonl}"
        );
        assert!(
            !jsonl.contains("hunter2"),
            "credential in audit JSONL: {jsonl}"
        );
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn unwritable_audit_is_reported_in_results() {
        let (wb, _, dir) = workbench();
        let audit_dir = wb.audit().dir().to_path_buf();
        std::fs::remove_dir_all(&audit_dir).ok();
        std::fs::write(&audit_dir, b"not a directory").unwrap();
        let run = wb
            .run_script("dev", "SELECT 1", RunOptions::default())
            .await
            .unwrap();
        assert!(run.succeeded());
        assert!(run.audit_failed);
        let blocked = wb
            .run_script("prod", "DROP TABLE t", RunOptions::default())
            .await
            .unwrap();
        assert!(blocked.audit_failed);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn open_needs_no_driver() {
        let dir = temp_dir();
        let cfg = crate::driver_hub::DriverHubConfig {
            include_exe_dir: false,
            ..Default::default()
        };
        let hub = DriverHub::new(cfg, Arc::new(crate::secrets::NoSecrets));
        assert!(matches!(
            hub.locate("drv-sqlite"),
            Err(HubError::DriverMissing { .. })
        ));
        let wb = DbWorkbench::open(&dir, Arc::new(hub)).unwrap();
        assert!(
            wb.connection(crate::connections::DEMO_CONNECTION_ID)
                .is_some()
        );
        assert_eq!(wb.hub().total_requests(), 0);
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn kill_session_respects_read_only_prod_confirm_and_audit() {
        let (wb, rec, dir) = workbench();
        wb.upsert_connection(DbConnectionEntry::new(config(
            "pg_prod",
            "drv-postgres",
            "prd",
        )))
        .unwrap();

        // Prod requires explicit confirmation
        let err = wb.kill_session("pg_prod", "ok_42", false).await.unwrap_err();
        assert!(matches!(err, DbError::NeedsConfirmation(ref r) if r == &[SafetyReason::ProdWrite]));
        assert!(
            !rec.lock()
                .unwrap()
                .iter()
                .any(|r| matches!(r, DbDriverRequest::KillSession { .. }))
        );

        // Read-only lock blocks even when confirmed
        wb.set_read_only_lock("pg_prod", true);
        let err = wb.kill_session("pg_prod", "ok_42", true).await.unwrap_err();
        assert!(matches!(err, DbError::Blocked(ref r) if r == &[SafetyReason::ReadOnlyLocked]));

        // Unlocking and confirming succeeds and records audit
        wb.set_read_only_lock("pg_prod", false);
        let msg = wb.kill_session("pg_prod", "ok_42", true).await.unwrap();
        assert_eq!(msg, "killed ok_42");
        let audit = wb
            .audit()
            .search("kill session ok_42", Some("pg_prod"), 20)
            .unwrap();
        assert_eq!(audit.len(), 3);
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn commit_staged_refuses_when_demo_masking_enabled() {
        let (wb, rec, dir) = workbench();
        wb.set_demo_masking("dev", true);
        let edit = StagedRowEdit {
            table: "users".into(),
            pk_column: "id".into(),
            pk_value: DbValue::Int64(1),
            column: "email".into(),
            old_value: DbValue::Text("a***@corp.io".into()),
            new_value: DbValue::Text("a***@corp.io".into()),
        };
        let err = wb.commit_staged("dev", vec![edit], true).await.unwrap_err();
        assert!(matches!(err, DbError::Invalid(_)), "{err}");
        assert!(
            !rec.lock()
                .unwrap()
                .iter()
                .any(|r| matches!(r, DbDriverRequest::ApplyStagedEdits { .. }))
        );
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn mongo_and_redis_workbench_wrappers_mask_and_block_write_stages() {
        let (wb, _, dir) = workbench();
        wb.upsert_connection(DbConnectionEntry::new(config("kv", "drv-redis", "dev")))
            .unwrap();
        wb.upsert_connection(DbConnectionEntry::new(config(
            "doc",
            "drv-mongodb",
            "dev",
        )))
        .unwrap();
        wb.set_demo_masking("kv", true);
        wb.set_demo_masking("doc", true);

        let kv = wb.key_detail("kv", "user:1").await.unwrap();
        assert!(
            !kv.value_preview.contains("alice@corp.io"),
            "redis detail leaked email: {}",
            kv.value_preview
        );
        assert!(kv.value_preview.contains("***"));

        let page = wb.find_documents("doc", "users", "{}", 10).await.unwrap();
        let doc_str = page.rows[0][0].to_display_string();
        assert!(!doc_str.contains("bob@corp.io"), "mongo leaked email: {doc_str}");
        assert!(!doc_str.contains("13812345678"), "mongo leaked phone: {doc_str}");

        let err = wb
            .aggregate("doc", "users", r#"[{"$out":"evil"}]"#)
            .await
            .unwrap_err();
        assert!(matches!(err, DbError::Blocked(ref r) if r == &[SafetyReason::MongoWriteStage]));
        std::fs::remove_dir_all(dir).ok();
    }
}
