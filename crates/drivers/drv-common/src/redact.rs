//! Credential scrubbing for driver error messages and `executed_sql`.
//!
//! Over-redaction is preferred to leaks: the output is meant for humans and logs, never for
//! re-execution.

const MASK: &str = "***";
/// `key=value` / `key: value` / `"key":"value"` keys whose value is masked (ASCII case-insensitive).
const KV_KEYS: [&str; 5] = ["password", "passwd", "pwd", "secret", "token"];
const URL_STOP: &[u8] = b"\"'`<>";
const VALUE_STOP: &[u8] = b";&,)}]\"'";

/// Masks URL userinfo (`scheme://user:pw@host` → `scheme://***@host`), `password=…`/`pwd=…`
/// (also `passwd`, `secret`, `token`, with `=` or `:`), `PASSWORD '…'` and `IDENTIFIED [WITH x] BY '…'`.
pub fn redact(msg: &str) -> String {
    let bytes = msg.as_bytes();
    let lower = msg.to_ascii_lowercase();
    let lower = lower.as_bytes();
    let mut ranges = Vec::new();
    url_userinfo(bytes, &mut ranges);
    key_values(bytes, lower, &mut ranges);
    quoted_after_keywords(bytes, lower, &mut ranges);
    apply(msg, ranges)
}

fn find_all<'a>(hay: &'a [u8], needle: &'a [u8]) -> impl Iterator<Item = usize> + 'a {
    (0..hay.len().saturating_sub(needle.len() - 1)).filter(move |&i| hay[i..].starts_with(needle))
}

fn skip_ws(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
        i += 1;
    }
    i
}

/// Index of the closing quote matching `bytes[open]` (doubled quotes and backslash escapes are
/// skipped), or `bytes.len()` when unterminated.
fn closing_quote(bytes: &[u8], open: usize) -> usize {
    let q = bytes[open];
    let mut i = open + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 2,
            c if c == q && bytes.get(i + 1) == Some(&q) => i += 2,
            c if c == q => return i,
            _ => i += 1,
        }
    }
    bytes.len()
}

fn is_quote(c: u8) -> bool {
    matches!(c, b'\'' | b'"' | b'`')
}

/// Pushes the masked span of a quoted value starting at `bytes[open]` (quotes are kept).
fn push_quoted(bytes: &[u8], open: usize, ranges: &mut Vec<(usize, usize)>) {
    let close = closing_quote(bytes, open);
    if close > open + 1 {
        ranges.push((open + 1, close.min(bytes.len())));
    }
}

fn url_userinfo(bytes: &[u8], ranges: &mut Vec<(usize, usize)>) {
    for i in find_all(bytes, b"://") {
        let start = i + 3;
        let mut end = start;
        while end < bytes.len()
            && !bytes[end].is_ascii_whitespace()
            && !URL_STOP.contains(&bytes[end])
        {
            end += 1;
        }
        if let Some(at) = bytes[start..end].iter().rposition(|&c| c == b'@')
            && at > 0
        {
            ranges.push((start, start + at));
        }
    }
}

fn key_values(bytes: &[u8], lower: &[u8], ranges: &mut Vec<(usize, usize)>) {
    for key in KV_KEYS {
        for i in find_all(lower, key.as_bytes()) {
            let mut j = i + key.len();
            if j < bytes.len() && (bytes[j] == b'"' || bytes[j] == b'\'') {
                j += 1;
            }
            j = skip_ws(bytes, j);
            if j >= bytes.len() || (bytes[j] != b'=' && bytes[j] != b':') {
                continue;
            }
            j = skip_ws(bytes, j + 1);
            if j >= bytes.len() {
                continue;
            }
            if is_quote(bytes[j]) {
                push_quoted(bytes, j, ranges);
                continue;
            }
            let mut end = j;
            while end < bytes.len()
                && !bytes[end].is_ascii_whitespace()
                && !VALUE_STOP.contains(&bytes[end])
            {
                end += 1;
            }
            if end > j {
                ranges.push((j, end));
            }
        }
    }
}

fn is_word_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

fn quoted_after_keywords(bytes: &[u8], lower: &[u8], ranges: &mut Vec<(usize, usize)>) {
    // PASSWORD '…'  (PG CREATE/ALTER ROLE, MySQL SET PASSWORD = handled by key_values)
    for i in find_all(lower, b"password") {
        let j = skip_ws(bytes, i + 8);
        if j > i + 8 && j < bytes.len() && is_quote(bytes[j]) {
            push_quoted(bytes, j, ranges);
        }
    }
    // IDENTIFIED [WITH plugin] BY '…'
    for i in find_all(lower, b"identified") {
        let window_end = (i + 160).min(lower.len());
        let mut k = i + 10;
        while k + 2 <= window_end {
            let boundary_before = k > 0 && !is_word_byte(lower[k - 1]);
            let boundary_after = k + 2 >= lower.len() || !is_word_byte(lower[k + 2]);
            if &lower[k..k + 2] == b"by" && boundary_before && boundary_after {
                let j = skip_ws(bytes, k + 2);
                if j < bytes.len() && is_quote(bytes[j]) {
                    push_quoted(bytes, j, ranges);
                }
                break;
            }
            k += 1;
        }
    }
}

fn apply(msg: &str, mut ranges: Vec<(usize, usize)>) -> String {
    if ranges.is_empty() {
        return msg.to_string();
    }
    ranges.sort_unstable();
    let mut out = String::with_capacity(msg.len());
    let mut cursor = 0;
    for (start, end) in ranges {
        if end <= cursor {
            continue;
        }
        let start = start.max(cursor);
        out.push_str(&msg[cursor..start]);
        out.push_str(MASK);
        cursor = end;
    }
    out.push_str(&msg[cursor..]);
    out
}

#[cfg(test)]
mod tests {
    use super::redact;

    #[test]
    fn url_userinfo_is_masked() {
        assert_eq!(
            redact("connect postgres://bob:hunter2@db.internal:5432/app failed"),
            "connect postgres://***@db.internal:5432/app failed"
        );
        assert_eq!(
            redact("mongodb://u:p%40ss@h1,h2/db?authSource=admin"),
            "mongodb://***@h1,h2/db?authSource=admin"
        );
        assert_eq!(
            redact("http://127.0.0.1:8123/?query=1"),
            "http://127.0.0.1:8123/?query=1"
        );
        assert_eq!(
            redact("redis://:secretpw@127.0.0.1/0"),
            "redis://***@127.0.0.1/0"
        );
    }

    #[test]
    fn key_value_credentials_are_masked() {
        assert_eq!(
            redact("host=db user=app password=hunter2 dbname=x"),
            "host=db user=app password=*** dbname=x"
        );
        assert_eq!(redact("Server=x;Pwd=abc;Uid=y"), "Server=x;Pwd=***;Uid=y");
        assert_eq!(
            redact("PASSWORD = 'it''s secret' rest"),
            "PASSWORD = '***' rest"
        );
        assert_eq!(
            redact(r#"{"password":"p1","user":"u"}"#),
            r#"{"password":"***","user":"u"}"#
        );
        assert_eq!(redact("client_secret=abc&x=1"), "client_secret=***&x=1");
        assert_eq!(redact("token: eyJhbGciOi"), "token: ***");
        assert_eq!(
            redact("tokens=5 password_secret_id=v1"),
            "tokens=5 password_secret_id=v1"
        );
    }

    #[test]
    fn sql_credential_literals_are_masked() {
        assert_eq!(
            redact("CREATE USER 'a'@'%' IDENTIFIED BY 'S3cr3t!'"),
            "CREATE USER 'a'@'%' IDENTIFIED BY '***'"
        );
        assert_eq!(
            redact("ALTER USER x IDENTIFIED WITH mysql_native_password BY 'pw2'"),
            "ALTER USER x IDENTIFIED WITH mysql_native_password BY '***'"
        );
        assert_eq!(
            redact("ALTER ROLE app WITH LOGIN PASSWORD 'p@ss'"),
            "ALTER ROLE app WITH LOGIN PASSWORD '***'"
        );
        assert_eq!(
            redact("password authentication failed for user \"bob\""),
            "password authentication failed for user \"bob\""
        );
    }

    #[test]
    fn non_ascii_and_untouched_messages() {
        assert_eq!(redact("表不存在: 订单"), "表不存在: 订单");
        assert_eq!(
            redact("密码 password=中文密码 结束"),
            "密码 password=*** 结束"
        );
        assert_eq!(redact(""), "");
        assert_eq!(redact("password="), "password=");
    }
}
