//! Append-only JSONL audit log (`<data_dir>/db/audit/audit-YYYYMM[-N].jsonl`, rolled at 20 MiB)
//! and `redact_sql_secrets`. Blocked and unconfirmed statements are audited too.

use super::guard::SafetyReason;
use crate::error::DbError;
use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};

pub const DEFAULT_MAX_FILE_BYTES: u64 = 20 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub id: String,
    /// RFC 3339 UTC.
    pub ts: String,
    pub connection_id: String,
    pub connection_name: String,
    pub env: String,
    pub driver_id: String,
    /// Credential literals are redacted (again) on append.
    pub statement: String,
    pub read_only: bool,
    pub verdict: String,
    pub outcome: AuditOutcome,
    pub elapsed_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum AuditOutcome {
    Ok {
        affected_rows: u64,
        rows_returned: u64,
    },
    Error {
        code: String,
        message: String,
    },
    Blocked {
        reasons: Vec<SafetyReason>,
    },
    NeedsConfirmation {
        reasons: Vec<SafetyReason>,
    },
}

impl AuditOutcome {
    fn status(&self) -> &'static str {
        match self {
            Self::Ok { .. } => "ok",
            Self::Error { .. } => "error",
            Self::Blocked { .. } => "blocked",
            Self::NeedsConfirmation { .. } => "needs_confirmation",
        }
    }
}

struct Current {
    month: String,
    seq: u32,
    file: File,
    size: u64,
}

pub struct AuditLog {
    dir: PathBuf,
    max_file_bytes: u64,
    current: Mutex<Option<Current>>,
}

fn file_name(month: &str, seq: u32) -> String {
    if seq == 0 {
        format!("audit-{month}.jsonl")
    } else {
        format!("audit-{month}-{seq}.jsonl")
    }
}

/// `(month, seq)` from `audit-YYYYMM[-N].jsonl`.
fn parse_file_name(name: &str) -> Option<(String, u32)> {
    let stem = name.strip_prefix("audit-")?.strip_suffix(".jsonl")?;
    let (month, seq) = match stem.split_once('-') {
        Some((m, s)) => (m, s.parse().ok()?),
        None => (stem, 0),
    };
    (month.len() == 6 && month.bytes().all(|b| b.is_ascii_digit()))
        .then(|| (month.to_string(), seq))
}

impl AuditLog {
    pub fn open(dir: &Path) -> Result<Self, DbError> {
        Self::open_with_limit(dir, DEFAULT_MAX_FILE_BYTES)
    }

    pub fn open_with_limit(dir: &Path, max_file_bytes: u64) -> Result<Self, DbError> {
        std::fs::create_dir_all(dir)?;
        Ok(Self {
            dir: dir.to_path_buf(),
            max_file_bytes: max_file_bytes.max(1),
            current: Mutex::new(None),
        })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn files(&self) -> Result<Vec<(String, u32, PathBuf)>, DbError> {
        let mut out = Vec::new();
        for e in std::fs::read_dir(&self.dir)? {
            let e = e?;
            if let Some((m, s)) = e.file_name().to_str().and_then(parse_file_name) {
                out.push((m, s, e.path()));
            }
        }
        out.sort();
        Ok(out)
    }

    fn open_file(&self, month: &str, seq: u32) -> Result<Current, DbError> {
        let path = self.dir.join(file_name(month, seq));
        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        let size = file.metadata()?.len();
        Ok(Current {
            month: month.to_string(),
            seq,
            file,
            size,
        })
    }

    /// Appends one JSON line and flushes; rolls to the next sequence file past the size limit.
    pub fn append(&self, e: &AuditEntry) -> Result<(), DbError> {
        let mut entry = e.clone();
        entry.statement = redact_sql_secrets(&entry.statement);
        if let AuditOutcome::Error { message, .. } = &mut entry.outcome {
            *message = redact_sql_secrets(message);
        }
        let mut line = serde_json::to_vec(&entry)?;
        line.push(b'\n');
        let month = chrono::Utc::now().format("%Y%m").to_string();
        let mut guard = self
            .current
            .lock()
            .map_err(|_| DbError::Invalid("audit mutex poisoned".into()))?;
        if guard.as_ref().is_none_or(|c| c.month != month) {
            let seq = self
                .files()?
                .into_iter()
                .filter(|(m, _, _)| *m == month)
                .map(|(_, s, _)| s)
                .max()
                .unwrap_or(0);
            *guard = Some(self.open_file(&month, seq)?);
        }
        let cur = guard.as_mut().expect("audit file opened above");
        if cur.size > 0 && cur.size + line.len() as u64 > self.max_file_bytes {
            *cur = self.open_file(&month, cur.seq + 1)?;
        }
        cur.file.write_all(&line)?;
        cur.file.flush()?;
        cur.size += line.len() as u64;
        Ok(())
    }

    /// Newest first. `query` is a case-insensitive substring over statement, connection,
    /// driver, env, verdict and outcome; empty matches everything.
    pub fn search(
        &self,
        query: &str,
        connection_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<AuditEntry>, DbError> {
        let q = query.to_lowercase();
        let mut out = Vec::new();
        for (_, _, path) in self.files()?.into_iter().rev() {
            let text = std::fs::read_to_string(&path)?;
            for line in text.lines().rev() {
                if out.len() >= limit {
                    return Ok(out);
                }
                let Ok(e) = serde_json::from_str::<AuditEntry>(line) else {
                    continue;
                };
                if connection_id.is_some_and(|c| c != e.connection_id) {
                    continue;
                }
                let hay = format!(
                    "{}\n{}\n{}\n{}\n{}\n{}\n{}",
                    e.statement,
                    e.connection_id,
                    e.connection_name,
                    e.driver_id,
                    e.env,
                    e.verdict,
                    e.outcome.status()
                )
                .to_lowercase();
                if q.is_empty() || hay.contains(&q) {
                    out.push(e);
                }
            }
        }
        Ok(out)
    }
}

const QUOTED: &str = r#"(?:'(?:[^'\\]|\\.|'')*'|"(?:[^"\\]|\\.)*")"#;

static REDACTIONS: LazyLock<Vec<(regex::Regex, &'static str)>> = LazyLock::new(|| {
    let re = |p: String| regex::Regex::new(&p).expect("redaction regex");
    vec![
        // scheme://user:pw@host -> scheme://***@host
        (re(r#"(?i)\b([a-z][a-z0-9+.\-]*://)[^/\s@'"`]+@"#.into()), "${1}***@"),
        // IDENTIFIED [WITH plugin] BY '...'
        (re(format!(r"(?i)(\bIDENTIFIED\s+(?:WITH\s+\S+\s+)?BY\s+){QUOTED}")), "${1}'***'"),
        // [ENCRYPTED] PASSWORD '...' / PASSWORD = '...'
        (re(format!(r"(?i)(\bPASSWORD\s*(?:=\s*)?){QUOTED}")), "${1}'***'"),
        // key=value / key: value
        (
            re(r#"(?i)\b(password|passwd|pwd|secret|token|requirepass)(\s*[=:]\s*)("[^"]*"|'[^']*'|[^\s;&,)}\]'"]+)"#.into()),
            "${1}${2}***",
        ),
        // Redis: AUTH [user] pass, CONFIG SET requirepass x, ACL SETUSER u >pass
        (re(r"(?im)^(\s*AUTH)\s+.*$".into()), "${1} ***"),
        (re(r"(?i)(\brequirepass\s+)\S+".into()), "${1}***"),
        (re(r"(?i)(\bACL\s+SETUSER\b.*?\s)>\S+".into()), "${1}>***"),
    ]
});

/// Masks credential literals in SQL / Redis command text and engine messages: URL userinfo,
/// `PASSWORD '…'`, `IDENTIFIED BY '…'`, `password=…`, `AUTH …`, `requirepass …`, `ACL … >pw`.
pub fn redact_sql_secrets(sql: &str) -> String {
    let mut s = sql.to_string();
    for (re, rep) in REDACTIONS.iter() {
        if re.is_match(&s) {
            s = re.replace_all(&s, *rep).into_owned();
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connections::tests::temp_dir;

    fn entry(conn: &str, stmt: &str, outcome: AuditOutcome) -> AuditEntry {
        AuditEntry {
            id: uuid::Uuid::new_v4().to_string(),
            ts: chrono::Utc::now().to_rfc3339(),
            connection_id: conn.into(),
            connection_name: format!("{conn} name"),
            env: "prod".into(),
            driver_id: "drv-sqlite".into(),
            statement: stmt.into(),
            read_only: false,
            verdict: "block".into(),
            outcome,
            elapsed_ms: 1,
        }
    }

    #[test]
    fn redacts_credential_literals() {
        for (input, secret) in [
            ("CREATE USER bob IDENTIFIED BY 'p@ss''w0rd'", "w0rd"),
            (
                "ALTER USER bob IDENTIFIED WITH mysql_native_password BY \"pw1\"",
                "pw1",
            ),
            ("CREATE ROLE r WITH LOGIN PASSWORD 'hunter2'", "hunter2"),
            ("ALTER ROLE r ENCRYPTED PASSWORD 'abc\\'def'", "def"),
            ("SET PASSWORD = 'zz9'", "zz9"),
            ("AUTH default s3cret", "s3cret"),
            ("auth s3cret", "s3cret"),
            ("CONFIG SET requirepass topsecret", "topsecret"),
            ("ACL SETUSER alice on >alicepw ~*", "alicepw"),
            ("connect postgres://app:pgpw@db/x failed", "pgpw"),
            ("failed: password=abc123; host=x", "abc123"),
        ] {
            let out = redact_sql_secrets(input);
            assert!(!out.contains(secret), "{input} -> {out}");
            assert!(out.contains("***"), "{out}");
        }
        assert_eq!(
            redact_sql_secrets("SELECT * FROM users WHERE id = 1"),
            "SELECT * FROM users WHERE id = 1"
        );
        assert_eq!(
            redact_sql_secrets("CREATE USER u IDENTIFIED BY 'x'"),
            "CREATE USER u IDENTIFIED BY '***'"
        );
    }

    #[test]
    fn append_search_and_redact() {
        let dir = temp_dir();
        let log = AuditLog::open(&dir).unwrap();
        log.append(&entry(
            "a",
            "DELETE FROM t",
            AuditOutcome::Blocked {
                reasons: vec![SafetyReason::UnboundedDelete],
            },
        ))
        .unwrap();
        log.append(&entry(
            "b",
            "CREATE USER x IDENTIFIED BY 'leak-me'",
            AuditOutcome::Ok {
                affected_rows: 0,
                rows_returned: 0,
            },
        ))
        .unwrap();
        log.append(&entry(
            "a",
            "UPDATE t SET a=1 WHERE id=1",
            AuditOutcome::Error {
                code: "query_failed".into(),
                message: "password=oops".into(),
            },
        ))
        .unwrap();

        let raw = std::fs::read_to_string(
            dir.join(file_name(&chrono::Utc::now().format("%Y%m").to_string(), 0)),
        )
        .unwrap();
        assert_eq!(raw.lines().count(), 3);
        assert!(!raw.contains("leak-me") && !raw.contains("oops"));

        let all = log.search("", None, 10).unwrap();
        assert_eq!(all.len(), 3);
        assert!(all[0].statement.starts_with("UPDATE"), "newest first");
        assert_eq!(log.search("", Some("a"), 10).unwrap().len(), 2);
        assert_eq!(log.search("delete", None, 10).unwrap().len(), 1);
        assert_eq!(log.search("BLOCKED", None, 10).unwrap().len(), 1);
        assert_eq!(log.search("", None, 2).unwrap().len(), 2);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn rolls_over_by_size() {
        let dir = temp_dir();
        let log = AuditLog::open_with_limit(&dir, 600).unwrap();
        for i in 0..6 {
            log.append(&entry(
                "a",
                &format!("SELECT {i}"),
                AuditOutcome::Ok {
                    affected_rows: 0,
                    rows_returned: 1,
                },
            ))
            .unwrap();
        }
        let files = log.files().unwrap();
        assert!(files.len() >= 2, "{files:?}");
        assert!(
            files
                .iter()
                .all(|(_, _, p)| std::fs::metadata(p).unwrap().len() <= 600)
        );
        assert_eq!(files[1].1, 1);
        let found = log.search("", None, 100).unwrap();
        assert_eq!(found.len(), 6);
        assert_eq!(found[0].statement, "SELECT 5");
        assert_eq!(found[5].statement, "SELECT 0");
        // Reopening continues the last sequence file.
        let again = AuditLog::open_with_limit(&dir, 600).unwrap();
        again
            .append(&entry(
                "a",
                "SELECT 6",
                AuditOutcome::Ok {
                    affected_rows: 0,
                    rows_returned: 1,
                },
            ))
            .unwrap();
        assert_eq!(again.search("", None, 1).unwrap()[0].statement, "SELECT 6");
        assert_eq!(
            parse_file_name("audit-202612-3.jsonl"),
            Some(("202612".into(), 3))
        );
        assert_eq!(parse_file_name("audit-2026.jsonl"), None);
        std::fs::remove_dir_all(dir).ok();
    }
}
