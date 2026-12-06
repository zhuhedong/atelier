//! `SafetyPolicy`, `SafetyGuard`, `SafetyVerdict`, `SafetyReason`: prod / read-only / unbounded
//! DML / destructive-statement rules for SQL, Redis and MongoDB.
//!
//! Rule matrix (plan §3.2.4; Prod, with Dev/Staging in parentheses):
//! - any write under the read-only lock or `config.read_only` → Block (every env);
//! - UPDATE/DELETE without WHERE or with a tautological WHERE → Block (RequireConfirm);
//! - DROP, TRUNCATE, Redis FLUSHALL/FLUSHDB & co, Mongo dropDatabase → Block (RequireConfirm);
//! - Redis `KEYS` and Mongo `$out`/`$merge` → Block in every env;
//! - any other DDL or write → RequireConfirm (Allow).

use super::splitter::{SqlStatement, StatementInfo, StatementKind, classify, split_sql};
use crate::connections::env_level;
use crate::dialect::Dialect;
use crate::doc_tools::contains_write_stage;
use atelier_db_proto::ConnectionConfig;
use atelier_protocol::EnvironmentLevel;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SafetyPolicy {
    pub env: EnvironmentLevel,
    /// Read-only lock or `config.read_only`.
    pub read_only: bool,
    pub block_unbounded_dml: bool,
    pub block_destructive: bool,
}

impl SafetyPolicy {
    pub fn for_connection(c: &ConnectionConfig, lock: bool) -> Self {
        let env = env_level(&c.env);
        let prod = env == EnvironmentLevel::Prod;
        Self {
            env,
            read_only: c.read_only || lock,
            block_unbounded_dml: prod,
            block_destructive: prod,
        }
    }

    pub fn is_prod(&self) -> bool {
        self.env == EnvironmentLevel::Prod
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", content = "detail", rename_all = "snake_case")]
pub enum SafetyReason {
    ReadOnlyLocked,
    UnboundedUpdate,
    UnboundedDelete,
    DropObject,
    Truncate,
    ProdWrite,
    ProdDdl,
    RedisDangerous(String),
    RedisKeysForbidden,
    MongoDropDatabase,
    MongoUnboundedWrite,
    MongoWriteStage,
    MultiStatementInMcp,
    MalformedStatement,
    SideEffectFunction(String),
    RedisScript(String),
    RedisUnknownCommand(String),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "verdict", content = "reasons", rename_all = "snake_case")]
pub enum SafetyVerdict {
    Allow,
    RequireConfirm(Vec<SafetyReason>),
    Block(Vec<SafetyReason>),
}

impl SafetyVerdict {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::RequireConfirm(_) => "require_confirm",
            Self::Block(_) => "block",
        }
    }

    pub fn reasons(&self) -> &[SafetyReason] {
        match self {
            Self::Allow => &[],
            Self::RequireConfirm(r) | Self::Block(r) => r,
        }
    }

    pub fn is_blocked(&self) -> bool {
        matches!(self, Self::Block(_))
    }

    /// Combines per-statement verdicts: any Block wins, then any RequireConfirm.
    pub fn combine<'a>(verdicts: impl IntoIterator<Item = &'a SafetyVerdict>) -> SafetyVerdict {
        let mut block = Vec::new();
        let mut confirm = Vec::new();
        for v in verdicts {
            let (target, reasons) = match v {
                Self::Allow => continue,
                Self::Block(r) => (&mut block, r),
                Self::RequireConfirm(r) => (&mut confirm, r),
            };
            for r in reasons {
                if !target.contains(r) {
                    target.push(r.clone());
                }
            }
        }
        if !block.is_empty() {
            Self::Block(block)
        } else if !confirm.is_empty() {
            Self::RequireConfirm(confirm)
        } else {
            Self::Allow
        }
    }
}

#[derive(Clone, Debug)]
pub struct ScriptVerdict {
    pub statements: Vec<(SqlStatement, StatementInfo, SafetyVerdict)>,
    pub overall: SafetyVerdict,
}

/// Destructive (Block in Prod, confirm elsewhere) or plain-write (confirm in Prod) verdict.
fn destructive(p: &SafetyPolicy, reason: SafetyReason) -> SafetyVerdict {
    if p.block_destructive {
        SafetyVerdict::Block(vec![reason])
    } else {
        SafetyVerdict::RequireConfirm(vec![reason])
    }
}

fn plain_write(p: &SafetyPolicy, ddl: bool) -> SafetyVerdict {
    if p.is_prod() {
        SafetyVerdict::RequireConfirm(vec![if ddl {
            SafetyReason::ProdDdl
        } else {
            SafetyReason::ProdWrite
        }])
    } else {
        SafetyVerdict::Allow
    }
}

const REDIS_READ_ONLY: [&str; 62] = [
    "GET",
    "MGET",
    "STRLEN",
    "GETRANGE",
    "HGET",
    "HMGET",
    "HGETALL",
    "HLEN",
    "HKEYS",
    "HVALS",
    "HEXISTS",
    "HSTRLEN",
    "HSCAN",
    "LRANGE",
    "LLEN",
    "LINDEX",
    "LPOS",
    "SMEMBERS",
    "SCARD",
    "SSCAN",
    "SISMEMBER",
    "SMISMEMBER",
    "SRANDMEMBER",
    "ZRANGE",
    "ZRANGEBYSCORE",
    "ZRANGEBYLEX",
    "ZREVRANGE",
    "ZCARD",
    "ZSCORE",
    "ZMSCORE",
    "ZRANK",
    "ZCOUNT",
    "ZSCAN",
    "XRANGE",
    "XREVRANGE",
    "XLEN",
    "XINFO",
    "TYPE",
    "TTL",
    "PTTL",
    "EXISTS",
    "SCAN",
    "DBSIZE",
    "INFO",
    "PING",
    "ECHO",
    "TIME",
    "SLOWLOG",
    "CLIENT",
    "MEMORY",
    "OBJECT",
    "CONFIG",
    "BITCOUNT",
    "GETBIT",
    "PFCOUNT",
    "GEOPOS",
    "GEODIST",
    "GEOSEARCH",
    "RANDOMKEY",
    "LASTSAVE",
    "ROLE",
    "ATELIER.BIGKEYS",
];
const REDIS_READ_ONLY_EXTRA: [&str; 24] = [
    "SINTER",
    "SINTERCARD",
    "SUNION",
    "SDIFF",
    "HRANDFIELD",
    "ZRANDMEMBER",
    "ZREVRANGEBYSCORE",
    "ZREVRANGEBYLEX",
    "ZREVRANK",
    "ZLEXCOUNT",
    "ZINTER",
    "ZINTERCARD",
    "ZUNION",
    "ZDIFF",
    "SUBSTR",
    "LCS",
    "BITPOS",
    "BITFIELD_RO",
    "GEOHASH",
    "GEORADIUS_RO",
    "GEORADIUSBYMEMBER_RO",
    "XPENDING",
    "SORT_RO",
    "COMMAND",
];
const REDIS_WRITES: [&str; 92] = [
    "SET",
    "SETEX",
    "PSETEX",
    "SETNX",
    "MSET",
    "MSETNX",
    "GETSET",
    "GETDEL",
    "GETEX",
    "APPEND",
    "INCR",
    "INCRBY",
    "INCRBYFLOAT",
    "DECR",
    "DECRBY",
    "SETRANGE",
    "DEL",
    "UNLINK",
    "EXPIRE",
    "PEXPIRE",
    "EXPIREAT",
    "PEXPIREAT",
    "PERSIST",
    "RENAME",
    "RENAMENX",
    "COPY",
    "MOVE",
    "RESTORE",
    "TOUCH",
    "HSET",
    "HSETNX",
    "HMSET",
    "HDEL",
    "HINCRBY",
    "HINCRBYFLOAT",
    "HEXPIRE",
    "HPEXPIRE",
    "HPERSIST",
    "LPUSH",
    "RPUSH",
    "LPUSHX",
    "RPUSHX",
    "LPOP",
    "RPOP",
    "LSET",
    "LREM",
    "LTRIM",
    "LINSERT",
    "LMOVE",
    "LMPOP",
    "RPOPLPUSH",
    "SADD",
    "SREM",
    "SPOP",
    "SMOVE",
    "SINTERSTORE",
    "SUNIONSTORE",
    "SDIFFSTORE",
    "ZADD",
    "ZREM",
    "ZINCRBY",
    "ZPOPMIN",
    "ZPOPMAX",
    "ZMPOP",
    "ZREMRANGEBYSCORE",
    "ZREMRANGEBYRANK",
    "ZREMRANGEBYLEX",
    "ZUNIONSTORE",
    "ZINTERSTORE",
    "ZDIFFSTORE",
    "ZRANGESTORE",
    "XADD",
    "XDEL",
    "XTRIM",
    "XGROUP",
    "XACK",
    "XCLAIM",
    "XAUTOCLAIM",
    "XSETID",
    "PFADD",
    "PFMERGE",
    "SETBIT",
    "BITOP",
    "BITFIELD",
    "GEOADD",
    "GEOSEARCHSTORE",
    "PUBLISH",
    "SPUBLISH",
    "SORT",
    "CONFIG",
    "CLIENT",
    "ACL",
];
const REDIS_SCRIPTING: [&str; 8] = [
    "EVAL",
    "EVALSHA",
    "EVAL_RO",
    "EVALSHA_RO",
    "FCALL",
    "FCALL_RO",
    "SCRIPT",
    "FUNCTION",
];
const REDIS_DANGEROUS: [&str; 15] = [
    "FLUSHALL",
    "FLUSHDB",
    "SHUTDOWN",
    "DEBUG",
    "SWAPDB",
    "MIGRATE",
    "REPLICAOF",
    "SLAVEOF",
    "MODULE",
    "MONITOR",
    "SYNC",
    "PSYNC",
    "BGREWRITEAOF",
    "SAVE",
    "FAILOVER",
];

/// Whitespace / quote aware split of a Redis command line (best effort, for guarding only).
pub(crate) fn redis_words(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut has = false;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some('"'), '\\') => {
                if let Some(n) = chars.next() {
                    cur.push(n);
                }
            }
            (Some(_), c) => cur.push(c),
            (None, '"' | '\'') => {
                quote = Some(c);
                has = true;
            }
            (None, c) if c.is_whitespace() => {
                if has || !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                    has = false;
                }
            }
            (None, c) => cur.push(c),
        }
    }
    if has || !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Read-only classification of a Redis command line.
pub(crate) fn redis_is_read_only(words: &[String]) -> bool {
    let Some(cmd) = words.first().map(|w| w.to_ascii_uppercase()) else {
        return true;
    };
    let sub = words
        .get(1)
        .map(|w| w.to_ascii_uppercase())
        .unwrap_or_default();
    match cmd.as_str() {
        "CONFIG" => sub == "GET" && !redis_config_get_sensitive(words),
        "CLIENT" => matches!(sub.as_str(), "LIST" | "INFO" | "GETNAME" | "ID"),
        "SLOWLOG" => matches!(sub.as_str(), "GET" | "LEN"),
        "MEMORY" => matches!(sub.as_str(), "USAGE" | "STATS" | "DOCTOR"),
        "OBJECT" => matches!(sub.as_str(), "ENCODING" | "FREQ" | "IDLETIME" | "REFCOUNT"),
        _ => {
            REDIS_READ_ONLY.contains(&cmd.as_str()) || REDIS_READ_ONLY_EXTRA.contains(&cmd.as_str())
        }
    }
}

/// `CONFIG GET` naming a credential-bearing parameter (`requirepass`, `masterauth`,
/// `tls-key-file-pass`, …) or using a glob pattern that may match one.
pub(crate) fn redis_config_get_sensitive(words: &[String]) -> bool {
    words.len() < 3
        || words.iter().skip(2).any(|w| {
            let w = w.to_ascii_lowercase();
            w.contains(['*', '?', '['])
                || ["pass", "auth", "secret", "key", "user", "acl"]
                    .iter()
                    .any(|m| w.contains(m))
        })
}

pub(crate) fn redis_statement_info(line: &str) -> StatementInfo {
    let words = redis_words(line);
    let ro = redis_is_read_only(&words);
    let kind = if ro {
        StatementKind::Select
    } else {
        StatementKind::Other
    };
    let mut info = StatementInfo::simple(kind, !ro);
    info.targets
        .extend(words.get(1).filter(|_| words.len() > 1).cloned());
    info
}

const MONGO_READ: [&str; 18] = [
    "find",
    "aggregate",
    "count",
    "distinct",
    "listCollections",
    "listIndexes",
    "dbStats",
    "collStats",
    "serverStatus",
    "currentOp",
    "explain",
    "buildInfo",
    "ping",
    "hello",
    "isMaster",
    "listDatabases",
    "connectionStatus",
    "hostInfo",
];
const MONGO_DDL: [&str; 8] = [
    "create",
    "createIndexes",
    "dropIndexes",
    "deleteIndexes",
    "renameCollection",
    "collMod",
    "convertToCapped",
    "drop",
];
const MONGO_WRITE: [&str; 6] = [
    "insert",
    "update",
    "delete",
    "findAndModify",
    "mapReduce",
    "applyOps",
];

/// Command name of a Mongo command document (serde_json maps are sorted, so look it up).
pub(crate) fn mongo_command_name(doc: &serde_json::Map<String, Value>) -> Option<String> {
    for name in MONGO_READ
        .iter()
        .chain(MONGO_DDL.iter())
        .chain(MONGO_WRITE.iter())
        .chain(["dropDatabase"].iter())
    {
        if doc.contains_key(*name) {
            return Some((*name).to_string());
        }
    }
    doc.keys().find(|k| !k.starts_with('$')).cloned()
}

fn mongo_write_stage(doc: &serde_json::Map<String, Value>) -> bool {
    doc.get("pipeline")
        .is_some_and(|p| contains_write_stage(&p.to_string()))
        || doc
            .get("out")
            .is_some_and(|o| !matches!(o, Value::Object(m) if m.contains_key("inline")))
}

pub(crate) fn mongo_statement_info(command_json: &str) -> StatementInfo {
    let doc = serde_json::from_str::<Value>(command_json).ok();
    let Some(Value::Object(doc)) = doc else {
        return StatementInfo::simple(StatementKind::Other, true);
    };
    let name = mongo_command_name(&doc).unwrap_or_default();
    let read = MONGO_READ.contains(&name.as_str()) && !mongo_write_stage(&doc);
    let kind = match name.as_str() {
        _ if read => StatementKind::Select,
        "insert" => StatementKind::Insert,
        "update" | "findAndModify" => StatementKind::Update,
        "delete" => StatementKind::Delete,
        "drop" | "dropDatabase" | "dropIndexes" | "deleteIndexes" => StatementKind::Drop,
        "create" | "createIndexes" => StatementKind::Create,
        "renameCollection" | "collMod" | "convertToCapped" => StatementKind::Alter,
        _ => StatementKind::Other,
    };
    let mut info = StatementInfo::simple(kind, !read);
    if let Some(Value::String(coll)) = doc.get(&name) {
        info.targets.push(coll.clone());
    }
    info
}

#[derive(Clone, Copy, Debug, Default)]
pub struct SafetyGuard;

impl SafetyGuard {
    /// Verdict for one classified SQL statement: the strictest verdict over all its executable
    /// sub-operations (`StatementInfo::operations`).
    pub fn evaluate_statement(&self, p: &SafetyPolicy, info: &StatementInfo) -> SafetyVerdict {
        let verdicts: Vec<SafetyVerdict> = info
            .operations()
            .into_iter()
            .map(|op| self.evaluate_operation(p, op))
            .collect();
        SafetyVerdict::combine(&verdicts)
    }

    fn evaluate_operation(&self, p: &SafetyPolicy, info: &StatementInfo) -> SafetyVerdict {
        let base = self.evaluate_kind(p, info);
        if info.side_effects.is_empty() {
            return base;
        }
        let r = SafetyReason::SideEffectFunction(info.side_effects.join(", "));
        let fx = if p.read_only {
            SafetyVerdict::Block(vec![r])
        } else if p.is_prod() {
            SafetyVerdict::RequireConfirm(vec![r])
        } else {
            SafetyVerdict::Allow
        };
        SafetyVerdict::combine([&fx, &base])
    }

    fn evaluate_kind(&self, p: &SafetyPolicy, info: &StatementInfo) -> SafetyVerdict {
        if info.malformed {
            return SafetyVerdict::Block(vec![SafetyReason::MalformedStatement]);
        }
        if p.read_only && info.effective == StatementKind::Transaction {
            return SafetyVerdict::Block(vec![SafetyReason::ReadOnlyLocked]);
        }
        if !info.is_write {
            return SafetyVerdict::Allow;
        }
        if p.read_only {
            return SafetyVerdict::Block(vec![SafetyReason::ReadOnlyLocked]);
        }
        let unbounded = !info.has_where || info.trivial_where;
        match info.effective {
            StatementKind::Update if unbounded => unbounded_dml(p, SafetyReason::UnboundedUpdate),
            StatementKind::Delete if unbounded => unbounded_dml(p, SafetyReason::UnboundedDelete),
            _ => match info.kind {
                StatementKind::Drop => destructive(p, SafetyReason::DropObject),
                StatementKind::Truncate => destructive(p, SafetyReason::Truncate),
                k => plain_write(p, k.is_ddl()),
            },
        }
    }

    pub fn evaluate_sql(&self, p: &SafetyPolicy, d: Dialect, script: &str) -> ScriptVerdict {
        let statements: Vec<_> = split_sql(script, d)
            .into_iter()
            .map(|s| {
                let info = classify(&s.text, d);
                let v = self.evaluate_statement(p, &info);
                (s, info, v)
            })
            .collect();
        let overall = SafetyVerdict::combine(statements.iter().map(|(_, _, v)| v));
        ScriptVerdict {
            statements,
            overall,
        }
    }

    pub fn evaluate_redis(&self, p: &SafetyPolicy, command_line: &str) -> SafetyVerdict {
        let words = redis_words(command_line);
        let Some(cmd) = words.first().map(|w| w.to_ascii_uppercase()) else {
            return SafetyVerdict::Allow;
        };
        if cmd == "KEYS" {
            return SafetyVerdict::Block(vec![SafetyReason::RedisKeysForbidden]);
        }
        if redis_is_read_only(&words) {
            return SafetyVerdict::Allow;
        }
        if p.read_only {
            return SafetyVerdict::Block(vec![SafetyReason::ReadOnlyLocked]);
        }
        if REDIS_SCRIPTING.contains(&cmd.as_str()) {
            return destructive(p, SafetyReason::RedisScript(cmd));
        }
        let sub = words
            .get(1)
            .map(|w| w.to_ascii_uppercase())
            .unwrap_or_default();
        if cmd == "CONFIG" && sub == "GET" {
            return destructive(p, SafetyReason::RedisDangerous("CONFIG GET".into()));
        }
        let dangerous = REDIS_DANGEROUS.contains(&cmd.as_str())
            || (matches!(cmd.as_str(), "SCRIPT" | "FUNCTION") && sub == "FLUSH")
            || (cmd == "CLUSTER" && matches!(sub.as_str(), "RESET" | "FAILOVER"))
            || (cmd == "CONFIG" && matches!(sub.as_str(), "SET" | "REWRITE" | "RESETSTAT"))
            || (cmd == "ACL" && matches!(sub.as_str(), "SETUSER" | "DELUSER"));
        if dangerous {
            let name = if sub.is_empty() || REDIS_DANGEROUS.contains(&cmd.as_str()) {
                cmd
            } else {
                format!("{cmd} {sub}")
            };
            return destructive(p, SafetyReason::RedisDangerous(name));
        }
        if p.is_prod() && !REDIS_WRITES.contains(&cmd.as_str()) {
            return SafetyVerdict::Block(vec![SafetyReason::RedisUnknownCommand(cmd)]);
        }
        plain_write(p, false)
    }

    pub fn evaluate_mongo_command(&self, p: &SafetyPolicy, command_json: &str) -> SafetyVerdict {
        let doc = match serde_json::from_str::<Value>(command_json) {
            Ok(Value::Object(m)) => m,
            _ => {
                return if p.read_only {
                    SafetyVerdict::Block(vec![SafetyReason::ReadOnlyLocked])
                } else {
                    plain_write(p, false)
                };
            }
        };
        if mongo_write_stage(&doc) {
            return SafetyVerdict::Block(vec![SafetyReason::MongoWriteStage]);
        }
        let name = mongo_command_name(&doc).unwrap_or_default();
        if MONGO_READ.contains(&name.as_str()) {
            return SafetyVerdict::Allow;
        }
        if p.read_only {
            return SafetyVerdict::Block(vec![SafetyReason::ReadOnlyLocked]);
        }
        let empty_filter = |v: &Value| v.as_object().is_none_or(|m| m.is_empty());
        let unbounded = match name.as_str() {
            "delete" => doc
                .get("deletes")
                .and_then(Value::as_array)
                .is_some_and(|ds| ds.iter().any(|d| d.get("q").is_none_or(empty_filter))),
            "update" => doc
                .get("updates")
                .and_then(Value::as_array)
                .is_some_and(|us| {
                    us.iter().any(|u| {
                        u.get("q").is_none_or(empty_filter)
                            && u.get("multi").and_then(Value::as_bool).unwrap_or(false)
                    })
                }),
            _ => false,
        };
        match name.as_str() {
            "dropDatabase" => destructive(p, SafetyReason::MongoDropDatabase),
            "drop" => destructive(p, SafetyReason::DropObject),
            _ if unbounded => unbounded_dml(p, SafetyReason::MongoUnboundedWrite),
            n => plain_write(p, MONGO_DDL.contains(&n)),
        }
    }

    /// `$out` / `$merge` are blocked in every environment; everything else is a read.
    pub fn evaluate_mongo_pipeline(&self, pipeline_json: &str) -> SafetyVerdict {
        if contains_write_stage(pipeline_json) {
            SafetyVerdict::Block(vec![SafetyReason::MongoWriteStage])
        } else {
            SafetyVerdict::Allow
        }
    }
}

fn unbounded_dml(p: &SafetyPolicy, reason: SafetyReason) -> SafetyVerdict {
    if p.block_unbounded_dml {
        SafetyVerdict::Block(vec![reason])
    } else {
        SafetyVerdict::RequireConfirm(vec![reason])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connections::tests::config;
    use SafetyReason as R;
    use SafetyVerdict as V;

    fn policy(env: &str, lock: bool) -> SafetyPolicy {
        SafetyPolicy::for_connection(&config("c", "drv-sqlite", env), lock)
    }

    fn sql(p: &SafetyPolicy, s: &str) -> SafetyVerdict {
        SafetyGuard.evaluate_sql(p, Dialect::Postgres, s).overall
    }

    #[test]
    fn sql_matrix_by_environment() {
        let block = |r| V::Block(vec![r]);
        let confirm = |r| V::RequireConfirm(vec![r]);
        let cases: [(&str, V, V); 9] = [
            ("SELECT * FROM t", V::Allow, V::Allow),
            (
                "UPDATE t SET a = 1",
                block(R::UnboundedUpdate),
                confirm(R::UnboundedUpdate),
            ),
            (
                "DELETE FROM t WHERE 1=1",
                block(R::UnboundedDelete),
                confirm(R::UnboundedDelete),
            ),
            ("DROP TABLE t", block(R::DropObject), confirm(R::DropObject)),
            ("TRUNCATE t", block(R::Truncate), confirm(R::Truncate)),
            (
                "UPDATE t SET a = 1 WHERE id = 1",
                confirm(R::ProdWrite),
                V::Allow,
            ),
            ("INSERT INTO t VALUES (1)", confirm(R::ProdWrite), V::Allow),
            ("CREATE TABLE x (a int)", confirm(R::ProdDdl), V::Allow),
            (
                "EXPLAIN ANALYZE DELETE FROM t",
                block(R::UnboundedDelete),
                confirm(R::UnboundedDelete),
            ),
        ];
        for (s, prod, other) in cases {
            assert_eq!(sql(&policy("prod", false), s), prod, "prod: {s}");
            assert_eq!(sql(&policy("staging", false), s), other, "staging: {s}");
            assert_eq!(sql(&policy("dev", false), s), other, "dev: {s}");
        }
    }

    #[test]
    fn read_only_lock_blocks_every_write_in_every_env() {
        for env in ["dev", "staging", "prod"] {
            let p = policy(env, true);
            for s in [
                "INSERT INTO t VALUES (1)",
                "UPDATE t SET a = 1 WHERE id = 1",
                "CREATE TABLE x (a int)",
                "SELECT * FROM t FOR UPDATE",
                "WITH d AS (DELETE FROM t WHERE id=1 RETURNING *) SELECT * FROM d",
            ] {
                assert_eq!(sql(&p, s), V::Block(vec![R::ReadOnlyLocked]), "{env}: {s}");
            }
            assert_eq!(sql(&p, "SELECT 1; SHOW x; EXPLAIN DELETE FROM t"), V::Allow);
        }
        let mut c = config("c", "drv-sqlite", "dev");
        c.read_only = true;
        assert!(SafetyPolicy::for_connection(&c, false).read_only);
    }

    #[test]
    fn script_overall_combines_and_keeps_per_statement_verdicts() {
        let p = policy("prod", false);
        let v = SafetyGuard.evaluate_sql(
            &p,
            Dialect::Postgres,
            "SELECT 1; UPDATE t SET a=1 WHERE id=1; DELETE FROM t",
        );
        assert_eq!(v.statements.len(), 3);
        assert_eq!(v.statements[0].2, V::Allow);
        assert_eq!(v.statements[1].2, V::RequireConfirm(vec![R::ProdWrite]));
        assert_eq!(v.overall, V::Block(vec![R::UnboundedDelete]));
        let v2 = SafetyGuard.evaluate_sql(
            &p,
            Dialect::Postgres,
            "UPDATE t SET a=1 WHERE id=1; INSERT INTO t VALUES (2)",
        );
        assert_eq!(v2.overall, V::RequireConfirm(vec![R::ProdWrite]));
    }

    #[test]
    fn redis_matrix() {
        let g = SafetyGuard;
        for env in ["dev", "staging", "prod"] {
            for lock in [false, true] {
                let p = policy(env, lock);
                assert_eq!(
                    g.evaluate_redis(&p, "KEYS *"),
                    V::Block(vec![R::RedisKeysForbidden])
                );
                assert_eq!(
                    g.evaluate_redis(&p, "keys user:*"),
                    V::Block(vec![R::RedisKeysForbidden])
                );
                assert_eq!(g.evaluate_redis(&p, "GET \"a b\""), V::Allow);
                assert_eq!(g.evaluate_redis(&p, "SCAN 0 MATCH x* COUNT 100"), V::Allow);
                assert_eq!(g.evaluate_redis(&p, "CONFIG GET maxmemory"), V::Allow);
                let flush = g.evaluate_redis(&p, "FLUSHALL");
                let set = g.evaluate_redis(&p, "SET a 1");
                let cfg_set = g.evaluate_redis(&p, "config set maxmemory 1");
                if lock {
                    assert_eq!(flush, V::Block(vec![R::ReadOnlyLocked]));
                    assert_eq!(set, V::Block(vec![R::ReadOnlyLocked]));
                } else if env == "prod" {
                    assert_eq!(flush, V::Block(vec![R::RedisDangerous("FLUSHALL".into())]));
                    assert_eq!(
                        cfg_set,
                        V::Block(vec![R::RedisDangerous("CONFIG SET".into())])
                    );
                    assert_eq!(set, V::RequireConfirm(vec![R::ProdWrite]));
                } else {
                    assert_eq!(
                        flush,
                        V::RequireConfirm(vec![R::RedisDangerous("FLUSHALL".into())])
                    );
                    assert_eq!(
                        g.evaluate_redis(&p, "FLUSHDB"),
                        V::RequireConfirm(vec![R::RedisDangerous("FLUSHDB".into())])
                    );
                    assert_eq!(set, V::Allow);
                }
            }
        }
        assert_eq!(
            redis_words(r#"SET "a \"b\"" 'c d'"#),
            ["SET", "a \"b\"", "c d"]
        );
    }

    #[test]
    fn mongo_matrix() {
        let g = SafetyGuard;
        let drop_db = r#"{"dropDatabase": 1}"#;
        let del_all = r#"{"delete": "users", "deletes": [{"q": {}, "limit": 0}]}"#;
        let del_one = r#"{"delete": "users", "deletes": [{"q": {"_id": 1}, "limit": 1}]}"#;
        let upd_all = r#"{"update": "users", "updates": [{"q": {}, "u": {"$set": {"a": 1}}, "multi": true}]}"#;
        let agg_out =
            r#"{"aggregate": "users", "pipeline": [{"$match": {}}, {"$out": "x"}], "cursor": {}}"#;
        let find = r#"{"find": "users", "filter": {"a": 1}}"#;
        for env in ["dev", "staging", "prod"] {
            for lock in [false, true] {
                let p = policy(env, lock);
                assert_eq!(g.evaluate_mongo_command(&p, find), V::Allow);
                assert_eq!(
                    g.evaluate_mongo_command(&p, agg_out),
                    V::Block(vec![R::MongoWriteStage])
                );
                let prod = env == "prod";
                for (cmd, reason) in [
                    (drop_db, R::MongoDropDatabase),
                    (del_all, R::MongoUnboundedWrite),
                    (upd_all, R::MongoUnboundedWrite),
                ] {
                    let v = g.evaluate_mongo_command(&p, cmd);
                    let want = if lock {
                        V::Block(vec![R::ReadOnlyLocked])
                    } else if prod {
                        V::Block(vec![reason])
                    } else {
                        V::RequireConfirm(vec![reason])
                    };
                    assert_eq!(v, want, "{env} lock={lock} {cmd}");
                }
                let one = g.evaluate_mongo_command(&p, del_one);
                let want = if lock {
                    V::Block(vec![R::ReadOnlyLocked])
                } else if prod {
                    V::RequireConfirm(vec![R::ProdWrite])
                } else {
                    V::Allow
                };
                assert_eq!(one, want);
            }
        }
        assert_eq!(
            g.evaluate_mongo_pipeline(r#"[{"$merge": {"into": "x"}}]"#),
            V::Block(vec![R::MongoWriteStage])
        );
        assert_eq!(
            g.evaluate_mongo_pipeline(r#"[{"$match": {"$out": 1}}]"#),
            V::Allow
        );
        assert_eq!(mongo_statement_info(find).kind, StatementKind::Select);
        assert!(mongo_statement_info(del_one).is_write);
    }

    #[test]
    fn malformed_sql_is_blocked_everywhere() {
        for env in ["dev", "prod"] {
            assert_eq!(
                sql(&policy(env, false), "SELECT * FROM \"表"),
                V::Block(vec![R::MalformedStatement])
            );
        }
    }

    #[test]
    fn prod_uses_the_strictest_sub_operation() {
        let prod = policy("prod", false);
        for q in [
            "WITH a AS (DELETE FROM t RETURNING *) UPDATE u SET x = 1 WHERE id = 1",
            "WITH a AS (DELETE FROM t WHERE id = 1 RETURNING *), b AS (DELETE FROM u RETURNING *) SELECT 1",
            "DELETE FROM t WHERE 1+1=2",
            "UPDATE t SET a = 1 WHERE NOT 0",
        ] {
            assert!(sql(&prod, q).is_blocked(), "{q}");
        }
        let mysql = |q: &str| SafetyGuard.evaluate_sql(&prod, Dialect::MySql, q).overall;
        assert!(mysql("DELETE FROM t WHERE id = 5 /*!50000 OR 1=1 */ ORDER BY id").is_blocked());
        assert!(mysql("/*!40000 DROP TABLE t */").is_blocked());
        let ch = SafetyGuard
            .evaluate_sql(
                &prod,
                Dialect::ClickHouse,
                "ALTER TABLE t UPDATE a = 1 WHERE id = 3, DELETE WHERE 1",
            )
            .overall;
        assert_eq!(ch, V::Block(vec![R::UnboundedDelete]));
        assert_eq!(
            sql(
                &prod,
                "WITH a AS (DELETE FROM t WHERE id = 1 RETURNING *) SELECT * FROM a"
            ),
            V::RequireConfirm(vec![R::ProdWrite])
        );
        assert_eq!(
            sql(
                &policy("dev", false),
                "WITH a AS (DELETE FROM t RETURNING *) UPDATE u SET x = 1 WHERE id = 1"
            ),
            V::RequireConfirm(vec![R::UnboundedDelete])
        );
    }

    #[test]
    fn prod_blocks_dialect_dependent_constant_conditions() {
        for predicate in [
            "1/2=0",
            "CAST(1 AS INTEGER)=1",
            "1::int=1",
            "'a' COLLATE nocase='A'",
            "id IN (id)",
        ] {
            for dialect in Dialect::ALL {
                let script = format!("DELETE FROM t WHERE {predicate}");
                let verdict = SafetyGuard.evaluate_sql(&policy("prod", false), dialect, &script);
                assert_eq!(
                    verdict.overall,
                    V::Block(vec![R::UnboundedDelete]),
                    "{dialect:?}: {predicate}"
                );
            }
        }
    }

    #[test]
    fn prod_sqlite_quoted_identifiers_allow_bounded_sync_and_block_dqs_tautologies() {
        let p = policy("prod", false);
        for bounded in [
            "UPDATE \"items\" SET \"name\" = 'b' WHERE \"id\" = 2",
            "DELETE FROM \"items\" WHERE \"id\" = -5",
            "DELETE FROM \"items\" WHERE \"id\" = 'uuid-1'",
            "DELETE FROM \"items\" WHERE \"deleted_at\" IS NULL",
            "DELETE FROM \"items\" WHERE \"id\" IN (1, 2, 'uuid-1')",
            "DELETE FROM \"items\" WHERE \"items\".\"id\" != 1",
        ] {
            let verdict = SafetyGuard.evaluate_sql(&p, Dialect::Sqlite, bounded);
            assert_eq!(
                verdict.overall,
                V::RequireConfirm(vec![R::ProdWrite]),
                "{bounded}"
            );
        }
        for (sql, reason) in [
            (
                "UPDATE \"items\" SET \"name\" = 'b' WHERE \"missing\" = 'missing'",
                R::UnboundedUpdate,
            ),
            (
                "DELETE FROM \"items\" WHERE \"missing\" != 1",
                R::UnboundedDelete,
            ),
            (
                "DELETE FROM \"items\" WHERE \"missing\" > 0",
                R::UnboundedDelete,
            ),
            (
                "DELETE FROM \"items\" WHERE \"missing\" IN ('missing', 'other')",
                R::UnboundedDelete,
            ),
        ] {
            let verdict = SafetyGuard.evaluate_sql(&p, Dialect::Sqlite, sql);
            assert_eq!(verdict.overall, V::Block(vec![reason]), "{sql}");
        }
    }

    #[test]
    fn side_effect_functions_by_policy() {
        let q = "SELECT pg_terminate_backend(42)";
        let r = || R::SideEffectFunction("pg_terminate_backend".into());
        assert_eq!(sql(&policy("dev", false), q), V::Allow);
        assert_eq!(
            sql(&policy("prod", false), q),
            V::RequireConfirm(vec![r(), R::ProdWrite])
        );
        assert_eq!(
            sql(&policy("dev", true), q),
            V::Block(vec![r(), R::ReadOnlyLocked])
        );
        assert_eq!(
            sql(
                &policy("prod", false),
                "DELETE FROM t WHERE id = 1 AND pg_sleep(1) IS NULL"
            ),
            V::RequireConfirm(vec![R::SideEffectFunction("pg_sleep".into()), R::ProdWrite])
        );
        assert_eq!(
            sql(
                &policy("prod", false),
                "DELETE FROM t WHERE pg_sleep(1) IS NULL"
            ),
            V::Block(vec![R::UnboundedDelete])
        );
    }

    #[test]
    fn redis_scripts_and_unknown_commands() {
        let g = SafetyGuard;
        let (dev, prod) = (policy("dev", false), policy("prod", false));
        for cmd in [
            "EVAL \"return redis.call('FLUSHALL')\" 0",
            "evalsha abc 0",
            "EVAL_RO \"return 1\" 0",
            "EVALSHA_RO abc 0",
            "FCALL f 0",
            "FCALL_RO f 0",
            "SCRIPT LOAD \"return 1\"",
            "FUNCTION LOAD \"#!lua name=x\"",
        ] {
            let name = cmd.split_whitespace().next().unwrap().to_ascii_uppercase();
            assert_eq!(
                g.evaluate_redis(&prod, cmd),
                V::Block(vec![R::RedisScript(name.clone())]),
                "{cmd}"
            );
            assert_eq!(
                g.evaluate_redis(&dev, cmd),
                V::RequireConfirm(vec![R::RedisScript(name)]),
                "{cmd}"
            );
        }
        assert_eq!(
            g.evaluate_redis(&prod, "MULTI"),
            V::Block(vec![R::RedisUnknownCommand("MULTI".into())])
        );
        assert_eq!(
            g.evaluate_redis(&prod, "WEIRDCMD a b"),
            V::Block(vec![R::RedisUnknownCommand("WEIRDCMD".into())])
        );
        assert_eq!(g.evaluate_redis(&dev, "WEIRDCMD a b"), V::Allow);
        assert_eq!(
            g.evaluate_redis(&prod, "HSET h f v"),
            V::RequireConfirm(vec![R::ProdWrite])
        );
        assert_eq!(g.evaluate_redis(&prod, "SINTER a b"), V::Allow);
    }

    #[test]
    fn redis_config_get_only_reads_harmless_parameters() {
        let g = SafetyGuard;
        let (dev, prod) = (policy("dev", false), policy("prod", false));
        for ok in [
            "CONFIG GET maxmemory",
            "config get maxmemory-policy timeout",
        ] {
            assert_eq!(g.evaluate_redis(&prod, ok), V::Allow, "{ok}");
            assert!(redis_is_read_only(&redis_words(ok)));
        }
        for bad in [
            "CONFIG GET requirepass",
            "CONFIG GET masterauth",
            "config get MASTERUSER",
            "CONFIG GET tls-key-file-pass",
            "CONFIG GET *",
            "CONFIG GET *pass*",
            "CONFIG GET maxmemory requirepass",
            "CONFIG GET",
        ] {
            assert!(!redis_is_read_only(&redis_words(bad)), "{bad}");
            let r = || vec![R::RedisDangerous("CONFIG GET".into())];
            assert_eq!(g.evaluate_redis(&prod, bad), V::Block(r()), "{bad}");
            assert_eq!(g.evaluate_redis(&dev, bad), V::RequireConfirm(r()), "{bad}");
            assert_eq!(
                g.evaluate_redis(&policy("dev", true), bad),
                V::Block(vec![R::ReadOnlyLocked])
            );
        }
    }
}
