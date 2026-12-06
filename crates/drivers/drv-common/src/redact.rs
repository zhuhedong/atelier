//! Credential scrubbing for driver error messages and `executed_sql`.
//!
//! Over-redaction is preferred to leaks: the output is meant for humans and logs, never for
//! re-execution.

const MASK: &str = "***";
/// `key=value` / `key: value` / `"key":"value"` keys whose value is masked (ASCII case-insensitive).
const KV_KEYS: [&str; 5] = ["password", "passwd", "pwd", "secret", "token"];
const URL_STOP: &[u8] = b"\"'`<>";
const VALUE_STOP: &[u8] = b";&,()}]\"'";

/// Words that may follow a bare `PASSWORD` / `IDENTIFIED … BY` without being a credential
/// (engine messages, SQL keywords and column types); any other unquoted token is masked.
const NOT_A_VALUE: &[&str] = &[
    "a",
    "an",
    "and",
    "are",
    "as",
    "asc",
    "auth",
    "authentication",
    "be",
    "between",
    "bigint",
    "binary",
    "blob",
    "by",
    "bytea",
    "can",
    "cannot",
    "case",
    "change",
    "changed",
    "char",
    "character",
    "check",
    "collate",
    "column",
    "comment",
    "constraint",
    "contains",
    "could",
    "current",
    "default",
    "desc",
    "do",
    "does",
    "else",
    "encryption",
    "end",
    "error",
    "expire",
    "expired",
    "failed",
    "field",
    "file",
    "for",
    "from",
    "given",
    "group",
    "has",
    "hash",
    "have",
    "having",
    "history",
    "ilike",
    "in",
    "incorrect",
    "int",
    "integer",
    "into",
    "invalid",
    "is",
    "join",
    "json",
    "jsonb",
    "length",
    "like",
    "limit",
    "lock",
    "login",
    "lowcardinality",
    "missing",
    "mismatch",
    "mode",
    "must",
    "not",
    "null",
    "nullable",
    "nvarchar",
    "of",
    "offset",
    "on",
    "optional",
    "or",
    "order",
    "password",
    "plugin",
    "policy",
    "primary",
    "random",
    "references",
    "rejected",
    "require",
    "required",
    "reset",
    "returning",
    "reuse",
    "select",
    "set",
    "should",
    "string",
    "supplied",
    "text",
    "the",
    "then",
    "to",
    "too",
    "union",
    "unique",
    "until",
    "using",
    "uuid",
    "valid",
    "value",
    "values",
    "varbinary",
    "varchar",
    "verification",
    "was",
    "were",
    "when",
    "where",
    "will",
    "with",
    "would",
];

/// Masks URL userinfo (`scheme://user:pw@host` → `scheme://***@host`), `password=…`/`pwd=…`
/// (also `passwd`, `secret`, `token`, with `=` or `:`), and the value after the `PASSWORD`
/// keyword or `IDENTIFIED [WITH x] BY|AS`: single / double / backtick quotes, prefixed strings
/// (`E'…'`, `N'…'`, `U&'…'`), PG dollar quotes (`$$…$$`, `$tag$…$tag$`), `PASSWORD('…')` and
/// bare tokens (unless in [`NOT_A_VALUE`]).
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
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

/// End (exclusive) of a PG dollar-quote opening tag at `bytes[i]` (`$$` or `$tag$`).
fn dollar_tag_end(bytes: &[u8], i: usize) -> Option<usize> {
    if bytes.get(i) != Some(&b'$') {
        return None;
    }
    let mut j = i + 1;
    if bytes.get(j).is_some_and(u8::is_ascii_digit) {
        return None;
    }
    while j < bytes.len() && is_word_byte(bytes[j]) {
        j += 1;
    }
    (bytes.get(j) == Some(&b'$')).then_some(j + 1)
}

/// Masks a quoted or dollar-quoted literal starting at `bytes[i]` (optionally prefixed by `E`,
/// `N`, `B`, `X` or `U&`); returns `false` when there is none.
fn push_literal(bytes: &[u8], i: usize, ranges: &mut Vec<(usize, usize)>) -> bool {
    let Some(&c) = bytes.get(i) else {
        return false;
    };
    if is_quote(c) {
        push_quoted(bytes, i, ranges);
        return true;
    }
    if let Some(open_end) = dollar_tag_end(bytes, i) {
        let tag = &bytes[i..open_end];
        let close = bytes[open_end..]
            .windows(tag.len())
            .position(|w| w == tag)
            .map_or(bytes.len(), |p| open_end + p);
        if close > open_end {
            ranges.push((open_end, close));
        }
        return true;
    }
    let prefix = match c.to_ascii_lowercase() {
        b'e' | b'n' | b'b' | b'x' => 1,
        b'u' if bytes.get(i + 1) == Some(&b'&') => 2,
        _ => return false,
    };
    if bytes.get(i + prefix) == Some(&b'\'') && (i == 0 || !is_word_byte(bytes[i - 1])) {
        push_quoted(bytes, i + prefix, ranges);
        return true;
    }
    false
}

/// Masks the credential value that follows a `PASSWORD` keyword / `IDENTIFIED … BY` at `j`:
/// an optional `=` and `(`, then a literal or a bare token not listed in [`NOT_A_VALUE`].
fn push_keyword_value(bytes: &[u8], lower: &[u8], j: usize, ranges: &mut Vec<(usize, usize)>) {
    let mut j = skip_ws(bytes, j);
    for sep in *b"=(" {
        if bytes.get(j) == Some(&sep) {
            j = skip_ws(bytes, j + 1);
        }
    }
    if j >= bytes.len() || push_literal(bytes, j, ranges) {
        return;
    }
    let mut end = j;
    while end < bytes.len() && !bytes[end].is_ascii_whitespace() && !b";,()".contains(&bytes[end]) {
        end += 1;
    }
    let word = std::str::from_utf8(&lower[j..end]).unwrap_or_default();
    let is_word = !word.is_empty() && word.bytes().all(is_word_byte);
    if end > j && !(is_word && NOT_A_VALUE.contains(&word)) {
        ranges.push((j, end));
    }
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
            if j >= bytes.len() || push_literal(bytes, j, ranges) {
                continue;
            }
            let mut end = j;
            while end < bytes.len()
                && !bytes[end].is_ascii_whitespace()
                && !VALUE_STOP.contains(&bytes[end])
            {
                end += 1;
            }
            if bytes.get(end) == Some(&b'(') {
                // `password = PASSWORD('…')`: mask the call's literal argument instead.
                push_literal(bytes, skip_ws(bytes, end + 1), ranges);
            } else if end > j {
                ranges.push((j, end));
            }
        }
    }
}

fn is_word_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// `true` when `lower[i..i + len]` is a whole word.
fn is_whole_word(lower: &[u8], i: usize, len: usize) -> bool {
    (i == 0 || !is_word_byte(lower[i - 1])) && lower.get(i + len).is_none_or(|&c| !is_word_byte(c))
}

fn quoted_after_keywords(bytes: &[u8], lower: &[u8], ranges: &mut Vec<(usize, usize)>) {
    // PASSWORD '…' / $$…$$ / "…" / bare (PG CREATE/ALTER ROLE, MySQL PASSWORD('…'), …)
    for i in find_all(lower, b"password") {
        // `"password":…` is a quoted key (handled by `key_values`), not the keyword.
        if is_whole_word(lower, i, 8) && !lower.get(i + 8).is_some_and(|&c| is_quote(c)) {
            push_keyword_value(bytes, lower, i + 8, ranges);
        }
    }
    // IDENTIFIED [WITH plugin] BY|AS '…'  (`BY PASSWORD '…'` is handled above, `BY RANDOM
    // PASSWORD` has no value)
    for i in find_all(lower, b"identified") {
        if !is_whole_word(lower, i, 10) {
            continue;
        }
        let window_end = (i + 160).min(lower.len());
        let mut k = i + 10;
        while k + 2 <= window_end {
            let kw = &lower[k..k + 2];
            if (kw == b"by" || kw == b"as") && is_whole_word(lower, k, 2) {
                let j = skip_ws(bytes, k + 2);
                let next_is =
                    |w: &[u8]| lower[j..].starts_with(w) && is_whole_word(lower, j, w.len());
                if !next_is(b"password") && !next_is(b"random") {
                    push_keyword_value(bytes, lower, j, ranges);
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
    fn keyword_values_in_every_quoting_style_are_masked() {
        for (input, expected) in [
            (
                "ALTER ROLE app PASSWORD $$hunter2$$",
                "ALTER ROLE app PASSWORD $$***$$",
            ),
            (
                "CREATE ROLE app LOGIN PASSWORD $pw$hun ter2$pw$ VALID UNTIL 'x'",
                "CREATE ROLE app LOGIN PASSWORD $pw$***$pw$ VALID UNTIL 'x'",
            ),
            (
                "ALTER ROLE app PASSWORD $q$unterminated",
                "ALTER ROLE app PASSWORD $q$***",
            ),
            (
                "ALTER ROLE app PASSWORD \"hunter2\"",
                "ALTER ROLE app PASSWORD \"***\"",
            ),
            (
                "ALTER ROLE app PASSWORD `hunter2`",
                "ALTER ROLE app PASSWORD `***`",
            ),
            (
                "ALTER ROLE app PASSWORD hunter2;",
                "ALTER ROLE app PASSWORD ***;",
            ),
            (
                "ALTER ROLE app PASSWORD E'hun\\'ter2'",
                "ALTER ROLE app PASSWORD E'***'",
            ),
            (
                "ALTER ROLE app PASSWORD U&'hunter2'",
                "ALTER ROLE app PASSWORD U&'***'",
            ),
            (
                "ALTER ROLE app\nPASSWORD\n\t'hunter2'",
                "ALTER ROLE app\nPASSWORD\n\t'***'",
            ),
            (
                "SET PASSWORD = PASSWORD('hunter2')",
                "SET PASSWORD = PASSWORD('***')",
            ),
            ("SET PASSWORD = $$hun ter2$$", "SET PASSWORD = $$***$$"),
            (
                "CREATE USER u IDENTIFIED BY \"hunter2\"",
                "CREATE USER u IDENTIFIED BY \"***\"",
            ),
            (
                "CREATE USER u IDENTIFIED BY `hunter2`",
                "CREATE USER u IDENTIFIED BY `***`",
            ),
            (
                "CREATE USER u IDENTIFIED BY hunter2",
                "CREATE USER u IDENTIFIED BY ***",
            ),
            (
                "CREATE USER u IDENTIFIED BY $$hunter2$$",
                "CREATE USER u IDENTIFIED BY $$***$$",
            ),
            (
                "CREATE USER u IDENTIFIED WITH plaintext_password BY 'hunter2'",
                "CREATE USER u IDENTIFIED WITH plaintext_password BY '***'",
            ),
            (
                "CREATE USER u IDENTIFIED WITH caching_sha2_password AS 'hash'",
                "CREATE USER u IDENTIFIED WITH caching_sha2_password AS '***'",
            ),
            (
                "CREATE USER u IDENTIFIED BY PASSWORD '*hash'",
                "CREATE USER u IDENTIFIED BY PASSWORD '***'",
            ),
            ("password=$$a b$$ host=x", "password=$$***$$ host=x"),
        ] {
            assert_eq!(redact(input), expected, "{input}");
        }
    }

    #[test]
    fn non_credential_password_words_are_kept() {
        for msg in [
            "password authentication failed for user \"bob\"",
            "SELECT password FROM users WHERE id = 1",
            "CREATE TABLE u (id int, password varchar(100) NOT NULL)",
            "CREATE TABLE u (password text)",
            "ALTER ROLE app PASSWORD NULL",
            "CREATE USER u IDENTIFIED BY RANDOM PASSWORD",
            "ALTER USER u PASSWORD EXPIRE",
            "SELECT id, password, name FROM t ORDER BY password DESC",
            "IDENTIFIED WITH caching_sha2_password",
            "mysql_native_password plugin",
        ] {
            assert_eq!(redact(msg), msg);
        }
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
