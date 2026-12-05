//! MongoDB helpers: the `$atelier` find envelope understood by `drv-mongodb` (plan §3.10),
//! step-by-step aggregation previews and `$out` / `$merge` detection.

use crate::error::DbError;
use serde_json::{Map, Value, json};

const WRITE_STAGES: [&str; 2] = ["$out", "$merge"];

/// `FindDocuments.filter_json` with the optional `{"$atelier": {sort, projection, skip}}` key.
/// A non-object filter is treated as `{}`.
pub fn find_envelope(
    filter: &Value,
    sort: Option<&Value>,
    projection: Option<&Value>,
    skip: Option<u64>,
) -> String {
    let mut doc = filter.as_object().cloned().unwrap_or_default();
    doc.remove("$atelier");
    let mut opts = Map::new();
    if let Some(s) = sort {
        opts.insert("sort".into(), s.clone());
    }
    if let Some(p) = projection {
        opts.insert("projection".into(), p.clone());
    }
    if let Some(s) = skip.filter(|s| *s > 0) {
        opts.insert("skip".into(), json!(s));
    }
    if !opts.is_empty() {
        doc.insert("$atelier".into(), Value::Object(opts));
    }
    Value::Object(doc).to_string()
}

fn is_write_stage(stage: &Value) -> bool {
    stage
        .as_object()
        .is_some_and(|m| WRITE_STAGES.iter().any(|s| m.contains_key(*s)))
}

/// `true` when a top-level stage is `$out` or `$merge`. Unparseable input is checked textually
/// (conservative: any mention counts).
pub fn contains_write_stage(pipeline_json: &str) -> bool {
    match serde_json::from_str::<Value>(pipeline_json) {
        Ok(Value::Array(stages)) => stages.iter().any(is_write_stage),
        Ok(other @ Value::Object(_)) => is_write_stage(&other),
        Ok(_) => false,
        Err(_) => WRITE_STAGES
            .iter()
            .any(|s| pipeline_json.contains(&format!("\"{s}\""))),
    }
}

/// Preview pipelines: step `k` is the first `k` stages plus `{"$limit": preview_limit}`.
/// Stops before the first write stage, which is never previewed.
pub fn pipeline_step_previews(
    pipeline_json: &str,
    preview_limit: usize,
) -> Result<Vec<String>, DbError> {
    let Value::Array(stages) = serde_json::from_str::<Value>(pipeline_json)? else {
        return Err(DbError::Invalid(
            "aggregation pipeline must be a JSON array".into(),
        ));
    };
    let limit = json!({ "$limit": preview_limit.max(1) });
    Ok((1..=stages.len())
        .take_while(|&k| !is_write_stage(&stages[k - 1]))
        .map(|k| {
            let mut p: Vec<Value> = stages[..k].to_vec();
            p.push(limit.clone());
            Value::Array(p).to_string()
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelope_merges_options() {
        let f = json!({"status": "active", "$atelier": {"skip": 99}});
        let e: Value = serde_json::from_str(&find_envelope(
            &f,
            Some(&json!({"created": -1})),
            None,
            Some(20),
        ))
        .unwrap();
        assert_eq!(e["status"], "active");
        assert_eq!(e["$atelier"]["sort"]["created"], -1);
        assert_eq!(e["$atelier"]["skip"], 20);
        assert!(e["$atelier"].get("projection").is_none());
        assert_eq!(
            find_envelope(&json!({"a": 1}), None, None, None),
            r#"{"a":1}"#
        );
        assert_eq!(find_envelope(&json!([1]), None, None, Some(0)), "{}");
    }

    #[test]
    fn write_stage_detection() {
        assert!(contains_write_stage(r#"[{"$match":{}},{"$out":"x"}]"#));
        assert!(contains_write_stage(r#"[{"$merge":{"into":"x"}}]"#));
        assert!(!contains_write_stage(r#"[{"$match":{"note":"$out"}}]"#));
        assert!(contains_write_stage(r#"[{"$out": "x"} broken"#));
    }

    #[test]
    fn step_previews() {
        let p = r#"[{"$match":{"a":1}},{"$group":{"_id":"$b"}},{"$out":"x"}]"#;
        let steps = pipeline_step_previews(p, 5).unwrap();
        assert_eq!(steps.len(), 2);
        assert_eq!(steps[0], r#"[{"$match":{"a":1}},{"$limit":5}]"#);
        assert_eq!(
            steps[1],
            r#"[{"$match":{"a":1}},{"$group":{"_id":"$b"}},{"$limit":5}]"#
        );
        assert!(pipeline_step_previews(r#"{"a":1}"#, 5).is_err());
    }
}
