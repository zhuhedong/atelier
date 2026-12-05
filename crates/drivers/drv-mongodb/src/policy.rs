//! Request parsing and driver-level policy (plan §3.10):
//! Extended-JSON filters with the `$atelier` envelope, aggregation pipelines (`$out` / `$merge`
//! hard-blocked at any depth), and `ExecuteQuery` command documents (`dropDatabase` hard-blocked,
//! read-only allow list).

use drv_common::{DriverError, DriverResult, codes};
use mongodb::bson::{Bson, Document};

/// Envelope key inside `FindDocuments.filter_json`; never a valid query operator.
pub const ENVELOPE: &str = "$atelier";
/// Optional key in an `ExecuteQuery` command document selecting the target database.
pub const DB_KEY: &str = "$db";
/// Appended to pipelines without a top-level `$limit` (1000 rows + 1 to detect `has_more`).
pub const AGGREGATE_FETCH: i64 = 1001;

/// Write stages blocked inside any pipeline.
const WRITE_STAGES: [&str; 2] = ["$out", "$merge"];
/// Commands blocked regardless of `read_only` (compared case-insensitively).
const BLOCKED_COMMANDS: [&str; 2] = ["dropdatabase", "shutdown"];
/// Commands allowed when `read_only = true` (compared case-insensitively).
const READ_ONLY_COMMANDS: [&str; 14] = [
    "find",
    "aggregate",
    "count",
    "distinct",
    "listcollections",
    "listindexes",
    "dbstats",
    "collstats",
    "serverstatus",
    "currentop",
    "explain",
    "buildinfo",
    "ping",
    "hello",
];

fn invalid(msg: impl std::fmt::Display) -> DriverError {
    DriverError::new(codes::INVALID_REQUEST, msg)
}

/// Parses a JSON object as Extended JSON (canonical or relaxed). Blank input is `{}`.
pub fn parse_doc(text: &str, what: &str) -> DriverResult<Document> {
    if text.trim().is_empty() {
        return Ok(Document::new());
    }
    let value: serde_json::Value = serde_json::from_str(text)
        .map_err(|e| invalid(format!("{what} is not valid JSON: {e}")))?;
    let serde_json::Value::Object(map) = value else {
        return Err(invalid(format!("{what} must be a JSON object")));
    };
    Document::try_from(map).map_err(|e| invalid(format!("{what} is not valid Extended JSON: {e}")))
}

/// Parsed `FindDocuments.filter_json`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FindSpec {
    pub filter: Document,
    pub sort: Option<Document>,
    pub projection: Option<Document>,
    pub skip: Option<u64>,
}

/// `{…filter…, "$atelier": {"sort": {…}, "projection": {…}, "skip": n}}`.
pub fn parse_find(filter_json: &str) -> DriverResult<FindSpec> {
    let mut filter = parse_doc(filter_json, "filter")?;
    let mut spec = FindSpec::default();
    if let Some(env) = filter.remove(ENVELOPE) {
        let Bson::Document(env) = env else {
            return Err(invalid("`$atelier` must be an object"));
        };
        for (k, v) in env {
            match (k.as_str(), v) {
                ("sort", Bson::Document(d)) => spec.sort = Some(d),
                ("projection", Bson::Document(d)) => spec.projection = Some(d),
                ("skip", v) => {
                    let n = match v {
                        Bson::Int32(i) => i64::from(i),
                        Bson::Int64(i) => i,
                        Bson::Double(f) if f.fract() == 0.0 => f as i64,
                        _ => -1,
                    };
                    spec.skip =
                        Some(u64::try_from(n).map_err(|_| {
                            invalid("`$atelier.skip` must be a non-negative integer")
                        })?);
                }
                ("sort" | "projection", _) => {
                    return Err(invalid(format!("`$atelier.{k}` must be an object")));
                }
                (other, _) => return Err(invalid(format!("unknown `$atelier` option `{other}`"))),
            }
        }
    }
    spec.filter = filter;
    Ok(spec)
}

/// Fails with `blocked_by_policy` when `$out` / `$merge` appears anywhere in `b` (top-level
/// stages and nested `$facet` / `$lookup` / `$unionWith` sub-pipelines alike).
pub fn reject_write_stages(b: &Bson) -> DriverResult<()> {
    match b {
        Bson::Document(d) => {
            for (k, v) in d {
                if WRITE_STAGES.contains(&k.as_str()) {
                    return Err(DriverError::new(
                        codes::BLOCKED_BY_POLICY,
                        format!("aggregation stage `{k}` is blocked by the driver policy"),
                    ));
                }
                reject_write_stages(v)?;
            }
            Ok(())
        }
        Bson::Array(items) => items.iter().try_for_each(reject_write_stages),
        _ => Ok(()),
    }
}

/// Parses a JSON array of stage objects, rejects write stages and appends
/// `{"$limit": 1001}` when no top-level `$limit` stage exists.
pub fn parse_pipeline(text: &str) -> DriverResult<Vec<Document>> {
    let value: serde_json::Value = serde_json::from_str(text)
        .map_err(|e| invalid(format!("pipeline is not valid JSON: {e}")))?;
    let serde_json::Value::Array(items) = value else {
        return Err(invalid("pipeline must be a JSON array of stages"));
    };
    let mut stages = items
        .into_iter()
        .map(|v| match v {
            serde_json::Value::Object(m) => Document::try_from(m)
                .map_err(|e| invalid(format!("stage is not valid Extended JSON: {e}"))),
            _ => Err(invalid("each pipeline stage must be a JSON object")),
        })
        .collect::<DriverResult<Vec<Document>>>()?;
    for s in &stages {
        reject_write_stages(&Bson::Document(s.clone()))?;
    }
    if !stages.iter().any(|s| s.contains_key("$limit")) {
        let mut limit = Document::new();
        limit.insert("$limit", AGGREGATE_FETCH);
        stages.push(limit);
    }
    Ok(stages)
}

/// Command name: the first key of the command document.
pub fn command_name(cmd: &Document) -> DriverResult<&str> {
    cmd.keys()
        .next()
        .map(String::as_str)
        .ok_or_else(|| invalid("empty command document"))
}

/// Hard blocks (`dropDatabase`, `shutdown`, write stages in `aggregate` / `explain`), then the
/// read-only allow list (also applied to the command wrapped by `explain`).
pub fn check_command(cmd: &Document, read_only: bool) -> DriverResult<()> {
    let name = command_name(cmd)?.to_ascii_lowercase();
    if BLOCKED_COMMANDS.contains(&name.as_str()) {
        return Err(DriverError::new(
            codes::BLOCKED_BY_POLICY,
            format!(
                "command `{}` is blocked by the driver policy",
                command_name(cmd)?
            ),
        ));
    }
    if read_only && !READ_ONLY_COMMANDS.contains(&name.as_str()) {
        return Err(DriverError::new(
            codes::READ_ONLY_VIOLATION,
            format!(
                "command `{}` is not allowed on a read-only request",
                command_name(cmd)?
            ),
        ));
    }
    match name.as_str() {
        "aggregate" => reject_write_stages(cmd.get("pipeline").unwrap_or(&Bson::Null)),
        "explain" => match cmd.get(command_name(cmd)?) {
            Some(Bson::Document(inner)) => check_command(inner, read_only),
            _ => Err(invalid("`explain` must wrap a command document")),
        },
        _ => Ok(()),
    }
}

/// Parsed `ExecuteQuery` input: the command (without `$db`) and its target database.
#[derive(Clone, Debug, PartialEq)]
pub struct CommandSpec {
    pub db: String,
    pub command: Document,
}

/// `sql` is one JSON command document, e.g. `{"find": "users", "filter": {"age": {"$gt": 30}}}`.
/// Target database: `"$db"` in the document, else the `database` connection param, else `admin`.
pub fn parse_command(
    sql: &str,
    default_db: Option<&str>,
    read_only: bool,
) -> DriverResult<CommandSpec> {
    if sql.trim().is_empty() {
        return Err(invalid("empty command document"));
    }
    let mut command = parse_doc(sql, "command")?;
    let db = match command.remove(DB_KEY) {
        Some(Bson::String(s)) if !s.trim().is_empty() => s,
        Some(_) => return Err(invalid("`$db` must be a non-empty string")),
        None => default_db.unwrap_or("admin").to_string(),
    };
    check_command(&command, read_only)?;
    if command_name(&command)?.eq_ignore_ascii_case("aggregate") && !command.contains_key("cursor")
    {
        command.insert("cursor", Document::new());
    }
    Ok(CommandSpec { db, command })
}

/// Commands whose reply is a cursor (`cursor.firstBatch`): executed with `run_cursor_command`
/// so pages can be streamed.
pub fn returns_cursor(cmd: &Document) -> bool {
    command_name(cmd).is_ok_and(|n| {
        ["find", "aggregate", "listCollections", "listIndexes"]
            .iter()
            .any(|c| c.eq_ignore_ascii_case(n))
    })
}

/// `name` or `db.name` (split at the first `.`, plan §2.4); the database falls back to the
/// `database` connection param.
pub fn split_namespace<'a>(
    table: &'a str,
    default_db: Option<&'a str>,
) -> DriverResult<(&'a str, &'a str)> {
    let (db, coll) = match table.split_once('.') {
        Some((db, coll)) if !db.is_empty() && !coll.is_empty() => (db, coll),
        Some(_) => return Err(invalid("invalid namespace")),
        None => (
            default_db.ok_or_else(|| {
                invalid(
                    "no database: set the `database` connection parameter or use `db.collection`",
                )
            })?,
            table,
        ),
    };
    if coll.trim().is_empty() {
        return Err(invalid("missing collection name"));
    }
    Ok((db, coll))
}

#[cfg(test)]
mod tests {
    use super::*;
    use mongodb::bson::{doc, oid::ObjectId};

    fn code<T: std::fmt::Debug>(r: DriverResult<T>) -> &'static str {
        r.err().map(|e| e.code).unwrap_or("ok")
    }

    #[test]
    fn ejson_filter_and_envelope() {
        let spec = parse_find(
            r#"{"_id": {"$oid": "65a1b2c3d4e5f60718293a4b"},
                "at": {"$gte": {"$date": "2024-01-01T00:00:00Z"}},
                "price": {"$numberDecimal": "10.50"},
                "$atelier": {"sort": {"at": -1}, "projection": {"name": 1}, "skip": 20}}"#,
        )
        .unwrap();
        assert_eq!(
            spec.filter.get_object_id("_id").unwrap(),
            ObjectId::parse_str("65a1b2c3d4e5f60718293a4b").unwrap()
        );
        assert!(matches!(
            spec.filter.get_document("at").unwrap().get("$gte"),
            Some(Bson::DateTime(_))
        ));
        assert!(
            matches!(spec.filter.get("price"), Some(Bson::Decimal128(d)) if d.to_string() == "10.50")
        );
        assert!(!spec.filter.contains_key(ENVELOPE));
        assert_eq!(spec.sort, Some(doc! {"at": -1}));
        assert_eq!(spec.projection, Some(doc! {"name": 1}));
        assert_eq!(spec.skip, Some(20));

        assert_eq!(parse_find("").unwrap(), FindSpec::default());
        assert_eq!(parse_find("  {} ").unwrap(), FindSpec::default());
        for bad in [
            "[1]",
            "{",
            r#"{"$atelier": 1}"#,
            r#"{"$atelier": {"limit": 5}}"#,
            r#"{"$atelier": {"skip": -1}}"#,
            r#"{"$atelier": {"skip": "3"}}"#,
            r#"{"$atelier": {"sort": [1]}}"#,
            r#"{"_id": {"$oid": "nothex"}}"#,
        ] {
            assert_eq!(code(parse_find(bad)), codes::INVALID_REQUEST, "{bad}");
        }
    }

    #[test]
    fn pipeline_write_stages_are_blocked() {
        for bad in [
            r#"[{"$match": {}}, {"$out": "copy"}]"#,
            r#"[{"$merge": {"into": "x"}}]"#,
            r#"[{"$facet": {"a": [{"$out": "x"}]}}]"#,
            r#"[{"$lookup": {"from": "b", "pipeline": [{"$merge": "y"}], "as": "j"}}]"#,
            r#"[{"$unionWith": {"coll": "b", "pipeline": [{"$out": "z"}]}}]"#,
        ] {
            assert_eq!(code(parse_pipeline(bad)), codes::BLOCKED_BY_POLICY, "{bad}");
        }
        for bad in [
            r#"{"$match": {}}"#,
            "[1]",
            "[",
            r#"[{"$match": {"_id": {"$oid": "x"}}}]"#,
        ] {
            assert_eq!(code(parse_pipeline(bad)), codes::INVALID_REQUEST, "{bad}");
        }
    }

    #[test]
    fn pipeline_gets_limit_appended() {
        let p = parse_pipeline(r#"[{"$match": {"a": 1}}]"#).unwrap();
        assert_eq!(p.len(), 2);
        assert_eq!(p[1], doc! {"$limit": AGGREGATE_FETCH});
        let p = parse_pipeline(r#"[{"$limit": 5}, {"$project": {"a": 1}}]"#).unwrap();
        assert_eq!(p.len(), 2);
        assert_eq!(
            parse_pipeline("[]").unwrap(),
            vec![doc! {"$limit": AGGREGATE_FETCH}]
        );
    }

    #[test]
    fn command_allow_and_block_lists() {
        let check = |json: &str, ro: bool| code(parse_command(json, Some("app"), ro));
        for allowed in [
            r#"{"find": "users", "filter": {}}"#,
            r#"{"aggregate": "users", "pipeline": [{"$match": {}}]}"#,
            r#"{"count": "users"}"#,
            r#"{"distinct": "users", "key": "city"}"#,
            r#"{"listCollections": 1}"#,
            r#"{"listIndexes": "users"}"#,
            r#"{"dbStats": 1}"#,
            r#"{"collStats": "users"}"#,
            r#"{"serverStatus": 1}"#,
            r#"{"currentOp": 1}"#,
            r#"{"explain": {"find": "users"}, "verbosity": "queryPlanner"}"#,
            r#"{"buildInfo": 1}"#,
            r#"{"ping": 1}"#,
            r#"{"hello": 1}"#,
        ] {
            assert_eq!(check(allowed, true), "ok", "{allowed}");
        }
        for write in [
            r#"{"insert": "users", "documents": [{}]}"#,
            r#"{"update": "users", "updates": []}"#,
            r#"{"delete": "users", "deletes": []}"#,
            r#"{"drop": "users"}"#,
            r#"{"createIndexes": "users", "indexes": []}"#,
            r#"{"findAndModify": "users"}"#,
            r#"{"explain": {"delete": "users", "deletes": []}}"#,
        ] {
            assert_eq!(check(write, true), codes::READ_ONLY_VIOLATION, "{write}");
            assert_eq!(check(write, false), "ok", "{write}");
        }
        for blocked in [
            r#"{"dropDatabase": 1}"#,
            r#"{"dropdatabase": 1}"#,
            r#"{"$db": "other", "dropDatabase": 1}"#,
            r#"{"shutdown": 1}"#,
            r#"{"aggregate": "users", "pipeline": [{"$out": "copy"}], "cursor": {}}"#,
            r#"{"explain": {"aggregate": "u", "pipeline": [{"$merge": "x"}]}}"#,
        ] {
            assert_eq!(check(blocked, false), codes::BLOCKED_BY_POLICY, "{blocked}");
            assert_eq!(check(blocked, true), codes::BLOCKED_BY_POLICY, "{blocked}");
        }
        for bad in [
            "",
            "{}",
            "[]",
            r#"{"$db": 1, "ping": 1}"#,
            r#"{"explain": 1}"#,
        ] {
            assert_eq!(check(bad, false), codes::INVALID_REQUEST, "{bad}");
        }
    }

    #[test]
    fn command_target_database() {
        let c = parse_command(r#"{"$db": "logs", "ping": 1}"#, Some("app"), true).unwrap();
        assert_eq!(c.db, "logs");
        assert_eq!(c.command, doc! {"ping": 1});
        assert_eq!(
            parse_command(r#"{"ping": 1}"#, Some("app"), true)
                .unwrap()
                .db,
            "app"
        );
        assert_eq!(
            parse_command(r#"{"ping": 1}"#, None, true).unwrap().db,
            "admin"
        );
        let agg = parse_command(r#"{"aggregate": "u", "pipeline": []}"#, None, true).unwrap();
        assert_eq!(
            agg.command.get_document("cursor").unwrap(),
            &Document::new()
        );
        assert!(returns_cursor(&agg.command));
        assert!(!returns_cursor(&doc! {"count": "u"}));
    }

    #[test]
    fn namespaces() {
        assert_eq!(
            split_namespace("users", Some("app")).unwrap(),
            ("app", "users")
        );
        assert_eq!(
            split_namespace("logs.events", Some("app")).unwrap(),
            ("logs", "events")
        );
        assert_eq!(split_namespace("db.a.b", None).unwrap(), ("db", "a.b"));
        assert_eq!(code(split_namespace("users", None)), codes::INVALID_REQUEST);
        assert_eq!(code(split_namespace(".x", None)), codes::INVALID_REQUEST);
        assert_eq!(code(split_namespace("x.", None)), codes::INVALID_REQUEST);
    }
}
