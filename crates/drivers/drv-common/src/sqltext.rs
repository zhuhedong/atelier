//! Lightweight SQL lexer for statement-shape decisions (multi-statement detection, first keyword,
//! top-level clauses). It is not a parser: it only understands quoting, comments and parentheses.
//!
//! Handled per [`Flavor`]:
//! - `'…'` with `''` doubling everywhere; backslash escapes in MySQL/ClickHouse and PG `E'…'`;
//! - `"…"` (MySQL: string, others: identifier), `` `…` ``, SQLite `[…]`;
//! - PG `$tag$…$tag$`;
//! - `-- …` (MySQL only when followed by whitespace/control), `#` (MySQL/ClickHouse),
//!   `/* … */` (nested in PG), MySQL executable comments `/*! … */` whose body is lexed as code.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flavor {
    Postgres,
    MySql,
    Sqlite,
    ClickHouse,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenKind {
    /// Unquoted identifier or keyword (may contain `$` and non-ASCII characters).
    Word,
    Number,
    /// Any string literal, including PG dollar-quoted bodies and MySQL `"…"`.
    String,
    /// `"…"`, `` `…` `` or SQLite `[…]` identifier.
    QuotedIdent,
    /// Single ASCII punctuation byte, e.g. `;`, `(`, `)`, `,`.
    Punct(u8),
    /// MySQL `/*!NNNNN` opener or its matching `*/` (kept so slices stay balanced).
    ExecCommentMarker,
}

/// A lexical token; `start..end` are byte offsets into the lexed SQL. `depth` is the parenthesis
/// depth outside the token (a top-level `(` / `)` pair has depth 0).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Token {
    pub kind: TokenKind,
    pub start: usize,
    pub end: usize,
    pub depth: u32,
}

impl Token {
    pub fn text<'a>(&self, sql: &'a str) -> &'a str {
        &sql[self.start..self.end]
    }

    /// `true` when this is an unquoted word equal to `kw` (ASCII case-insensitive).
    pub fn is_keyword(&self, sql: &str, kw: &str) -> bool {
        self.kind == TokenKind::Word && self.text(sql).eq_ignore_ascii_case(kw)
    }
}

/// Lazy token iterator; whitespace and comments are skipped.
pub struct Tokens<'a> {
    b: &'a [u8],
    i: usize,
    depth: u32,
    f: Flavor,
    exec_comment: bool,
}

pub fn tokenize(sql: &str, f: Flavor) -> Tokens<'_> {
    Tokens {
        b: sql.as_bytes(),
        i: 0,
        depth: 0,
        f,
        exec_comment: false,
    }
}

fn is_word_cont(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c == b'$' || c >= 0x80
}

fn line_end(b: &[u8], from: usize) -> usize {
    b[from..]
        .iter()
        .position(|&c| c == b'\n')
        .map_or(b.len(), |p| from + p)
}

fn block_comment_end(b: &[u8], open: usize, nested: bool) -> usize {
    let mut depth = 1u32;
    let mut j = open + 2;
    while j < b.len() {
        if nested && b[j] == b'/' && b.get(j + 1) == Some(&b'*') {
            depth += 1;
            j += 2;
        } else if b[j] == b'*' && b.get(j + 1) == Some(&b'/') {
            depth -= 1;
            j += 2;
            if depth == 0 {
                return j;
            }
        } else {
            j += 1;
        }
    }
    b.len()
}

/// End (exclusive) of a quoted run opened at `open`; doubled quotes always escape.
fn quoted_end(b: &[u8], open: usize, backslash: bool) -> usize {
    let q = b[open];
    let mut j = open + 1;
    while j < b.len() {
        let c = b[j];
        if backslash && c == b'\\' {
            j += 2;
        } else if c == q {
            if b.get(j + 1) == Some(&q) {
                j += 2;
            } else {
                return j + 1;
            }
        } else {
            j += 1;
        }
    }
    b.len()
}

/// PG dollar quote opened at `open` (`$` or `$tag$`): end (exclusive) of the whole literal.
fn dollar_quote_end(b: &[u8], open: usize) -> Option<usize> {
    let mut j = open + 1;
    if j < b.len() && (b[j].is_ascii_alphabetic() || b[j] == b'_' || b[j] >= 0x80) {
        while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'_' || b[j] >= 0x80) {
            j += 1;
        }
    }
    if b.get(j) != Some(&b'$') {
        return None;
    }
    let delim = &b[open..=j];
    let body = j + 1;
    Some(
        (body..=b.len().saturating_sub(delim.len()))
            .find(|&p| b[p..].starts_with(delim))
            .map_or(b.len(), |p| p + delim.len()),
    )
}

impl Tokens<'_> {
    fn tok(&mut self, kind: TokenKind, start: usize, end: usize) -> Option<Token> {
        self.i = end;
        Some(Token {
            kind,
            start,
            end,
            depth: self.depth,
        })
    }
}

impl Iterator for Tokens<'_> {
    type Item = Token;

    fn next(&mut self) -> Option<Token> {
        let b = self.b;
        let f = self.f;
        loop {
            let i = self.i;
            let &c = b.get(i)?;
            let next = b.get(i + 1).copied();
            if c.is_ascii_whitespace() {
                self.i += 1;
                continue;
            }
            if self.exec_comment && c == b'*' && next == Some(b'/') {
                self.exec_comment = false;
                return self.tok(TokenKind::ExecCommentMarker, i, i + 2);
            }
            if c == b'-'
                && next == Some(b'-')
                && (f != Flavor::MySql || b.get(i + 2).is_none_or(|&n| n <= b' '))
            {
                self.i = line_end(b, i);
                continue;
            }
            if c == b'#' && matches!(f, Flavor::MySql | Flavor::ClickHouse) {
                self.i = line_end(b, i);
                continue;
            }
            if c == b'/' && next == Some(b'*') {
                if f == Flavor::MySql && b.get(i + 2) == Some(&b'!') && !self.exec_comment {
                    let mut j = i + 3;
                    while j < b.len() && j < i + 8 && b[j].is_ascii_digit() {
                        j += 1;
                    }
                    self.exec_comment = true;
                    return self.tok(TokenKind::ExecCommentMarker, i, j);
                }
                self.i = block_comment_end(b, i, f == Flavor::Postgres);
                continue;
            }
            let backslash_strings = matches!(f, Flavor::MySql | Flavor::ClickHouse);
            return match c {
                b'\'' => {
                    let end = quoted_end(b, i, backslash_strings);
                    self.tok(TokenKind::String, i, end)
                }
                b'"' => {
                    let end = quoted_end(b, i, backslash_strings);
                    let kind = if f == Flavor::MySql {
                        TokenKind::String
                    } else {
                        TokenKind::QuotedIdent
                    };
                    self.tok(kind, i, end)
                }
                b'`' => {
                    let end = quoted_end(b, i, f == Flavor::ClickHouse);
                    self.tok(TokenKind::QuotedIdent, i, end)
                }
                b'[' if f == Flavor::Sqlite => {
                    let end = b[i..]
                        .iter()
                        .position(|&x| x == b']')
                        .map_or(b.len(), |p| i + p + 1);
                    self.tok(TokenKind::QuotedIdent, i, end)
                }
                b'$' if f == Flavor::Postgres => match dollar_quote_end(b, i) {
                    Some(end) => self.tok(TokenKind::String, i, end),
                    None => self.tok(TokenKind::Punct(b'$'), i, i + 1),
                },
                b'(' => {
                    let t = self.tok(TokenKind::Punct(b'('), i, i + 1);
                    self.depth += 1;
                    t
                }
                b')' => {
                    self.depth = self.depth.saturating_sub(1);
                    self.tok(TokenKind::Punct(b')'), i, i + 1)
                }
                c if c.is_ascii_digit() => {
                    let mut j = i + 1;
                    while j < b.len()
                        && (b[j].is_ascii_alphanumeric() || b[j] == b'_' || b[j] == b'.')
                    {
                        j += 1;
                    }
                    self.tok(TokenKind::Number, i, j)
                }
                c if c.is_ascii_alphabetic() || c == b'_' || c >= 0x80 || c == b'$' => {
                    let mut j = i + 1;
                    while j < b.len() && is_word_cont(b[j]) {
                        j += 1;
                    }
                    if f == Flavor::Postgres
                        && j == i + 1
                        && (c == b'E' || c == b'e')
                        && b.get(j) == Some(&b'\'')
                    {
                        let end = quoted_end(b, j, true);
                        return self.tok(TokenKind::String, i, end);
                    }
                    self.tok(TokenKind::Word, i, j)
                }
                c => self.tok(TokenKind::Punct(c), i, i + 1),
            };
        }
    }
}

/// First keyword, skipping comments and leading `(`, upper-cased (ASCII). `None` when the
/// statement does not start with an unquoted word.
pub fn first_keyword(sql: &str, f: Flavor) -> Option<String> {
    tokenize(sql, f)
        .find(|t| {
            !matches!(
                t.kind,
                TokenKind::Punct(b'(') | TokenKind::ExecCommentMarker
            )
        })
        .filter(|t| t.kind == TokenKind::Word)
        .map(|t| t.text(sql).to_ascii_uppercase())
}

/// `true` when a top-level `;` is followed by anything other than more `;`, whitespace or comments.
///
/// `;` inside the `BEGIN … END` body of `CREATE TRIGGER/PROCEDURE/FUNCTION/EVENT` does not split
/// (SQLite/MySQL triggers, PG `BEGIN ATOMIC`); `END IF/LOOP/WHILE/REPEAT/FOR` are not block ends.
pub fn is_multi_statement(sql: &str, f: Flavor) -> bool {
    let mut words_in_stmt = 0usize;
    let mut is_create = false;
    let mut routine = false;
    let mut block = 0u32;
    let mut pending_end = false;
    let mut after_boundary = false;
    for t in tokenize(sql, f) {
        if t.kind == TokenKind::ExecCommentMarker {
            continue;
        }
        let is_semicolon = t.kind == TokenKind::Punct(b';') && t.depth == 0;
        if after_boundary && !is_semicolon {
            return true;
        }
        if pending_end {
            pending_end = false;
            let closes_unopened = ["IF", "LOOP", "WHILE", "REPEAT", "FOR"]
                .iter()
                .any(|kw| t.is_keyword(sql, kw));
            if !closes_unopened {
                block = block.saturating_sub(1);
            }
        }
        if t.kind == TokenKind::Word {
            let w = t.text(sql);
            if words_in_stmt == 0 {
                is_create = w.eq_ignore_ascii_case("CREATE");
            }
            words_in_stmt += 1;
            if is_create
                && ["TRIGGER", "PROCEDURE", "FUNCTION", "EVENT"]
                    .iter()
                    .any(|kw| w.eq_ignore_ascii_case(kw))
            {
                routine = true;
            }
            if routine && (w.eq_ignore_ascii_case("BEGIN") || w.eq_ignore_ascii_case("CASE")) {
                block += 1;
            } else if routine && w.eq_ignore_ascii_case("END") {
                pending_end = true;
            }
        }
        if is_semicolon && block == 0 {
            after_boundary = true;
            words_in_stmt = 0;
            is_create = false;
            routine = false;
        }
    }
    false
}

/// `true` when `kw` occurs as an unquoted word outside any parentheses, quotes or comments.
pub fn has_top_level_keyword(sql: &str, kw: &str, f: Flavor) -> bool {
    tokenize(sql, f).any(|t| t.depth == 0 && t.is_keyword(sql, kw))
}

/// Textual trim of trailing whitespace and `;` (no lexing; see [`trim_statement`]).
pub fn strip_trailing_semicolon(sql: &str) -> &str {
    let mut s = sql.trim_end();
    while let Some(rest) = s.strip_suffix(';') {
        s = rest.trim_end();
    }
    s
}

/// Lexer-aware trim: drops leading whitespace and everything after the last significant token
/// (trailing `;`, comments, whitespace). Safe to append clauses to the result.
pub fn trim_statement(sql: &str, f: Flavor) -> &str {
    let end = tokenize(sql, f)
        .filter(|t| !(t.kind == TokenKind::Punct(b';') && t.depth == 0))
        .last()
        .map_or(0, |t| t.end);
    sql[..end].trim_start()
}

#[cfg(test)]
mod tests {
    use super::*;
    use Flavor::*;

    #[test]
    fn multi_statement_quotes_and_comments() {
        for f in [Postgres, MySql, Sqlite, ClickHouse] {
            assert!(!is_multi_statement("SELECT ';' AS x", f), "{f:?}");
            assert!(!is_multi_statement("SELECT 1;", f), "{f:?}");
            assert!(
                !is_multi_statement("SELECT 1 ;; \n -- trailing\n", f),
                "{f:?}"
            );
            assert!(!is_multi_statement("SELECT 1 /* ; */ ", f), "{f:?}");
            assert!(!is_multi_statement("SELECT \"a;b\" FROM t", f), "{f:?}");
            assert!(is_multi_statement("SELECT 1; SELECT 2", f), "{f:?}");
            assert!(
                is_multi_statement("BEGIN; UPDATE t SET a=1; COMMIT", f),
                "{f:?}"
            );
        }
        assert!(!is_multi_statement("SELECT `a;b` FROM t", MySql));
        assert!(!is_multi_statement("SELECT [a;b] FROM t", Sqlite));
    }

    #[test]
    fn multi_statement_pg_dollar_quotes() {
        assert!(!is_multi_statement("SELECT $$a;b$$", Postgres));
        assert!(!is_multi_statement(
            "CREATE FUNCTION f() RETURNS int AS $fn$ BEGIN RETURN 1; END; $fn$ LANGUAGE plpgsql",
            Postgres
        ));
        assert!(!is_multi_statement(
            "SELECT * FROM t WHERE a = $1;",
            Postgres
        ));
        assert!(is_multi_statement("SELECT $1; DROP TABLE t", Postgres));
        // E-strings honour backslash escapes; standard strings do not.
        assert!(!is_multi_statement(r"SELECT E'it\'s;'", Postgres));
        assert!(is_multi_statement(r"SELECT 'it\'s;'", Postgres));
    }

    #[test]
    fn multi_statement_mysql_specifics() {
        assert!(!is_multi_statement(r"SELECT 'it\'s;'", MySql));
        assert!(!is_multi_statement(r#"SELECT "x\";y""#, MySql));
        assert!(!is_multi_statement("SELECT 1 # ; DROP TABLE t\n", MySql));
        assert!(is_multi_statement("SELECT 1 # x; SELECT 2", Postgres));
        // `--` needs trailing whitespace in MySQL.
        assert!(is_multi_statement("SELECT 1--1; SELECT 2", MySql));
        assert!(!is_multi_statement("SELECT 1--1; SELECT 2", Postgres));
        assert!(!is_multi_statement("/*!40101 SET NAMES utf8mb4 */;", MySql));
        assert!(is_multi_statement(
            "/*!40101 SET NAMES utf8mb4 */; SELECT 1",
            MySql
        ));
    }

    #[test]
    fn multi_statement_nested_comments_differ_by_flavor() {
        let sql = "SELECT /* a /* b */ ; */ 1";
        assert!(!is_multi_statement(sql, Postgres));
        assert!(is_multi_statement(sql, MySql));
    }

    #[test]
    fn multi_statement_trigger_bodies() {
        let sqlite = "CREATE TRIGGER trg AFTER INSERT ON t BEGIN UPDATE x SET a = 1; UPDATE y SET b = CASE WHEN 1 THEN 2 END; END;";
        assert!(!is_multi_statement(sqlite, Sqlite));
        assert!(is_multi_statement(&format!("{sqlite} SELECT 1"), Sqlite));
        let mysql = "CREATE TRIGGER t BEFORE INSERT ON x FOR EACH ROW BEGIN IF NEW.a > 0 THEN SET NEW.b = 1; END IF; END";
        assert!(!is_multi_statement(mysql, MySql));
        assert!(is_multi_statement(&format!("{mysql}; SELECT 1"), MySql));
        assert!(!is_multi_statement(
            "CREATE FUNCTION f() RETURNS int LANGUAGE sql BEGIN ATOMIC SELECT 1; SELECT 2; END",
            Postgres
        ));
    }

    #[test]
    fn first_keyword_skips_comments_and_parens() {
        assert_eq!(
            first_keyword("  -- c\n /* x */ ((select 1))", Postgres).as_deref(),
            Some("SELECT")
        );
        assert_eq!(
            first_keyword("with x as (select 1) select * from x", Sqlite).as_deref(),
            Some("WITH")
        );
        assert_eq!(
            first_keyword("# note\nshow tables", MySql).as_deref(),
            Some("SHOW")
        );
        assert_eq!(
            first_keyword("/*!40101 SET NAMES utf8 */", MySql).as_deref(),
            Some("SET")
        );
        assert_eq!(first_keyword("'str'", Postgres), None);
        assert_eq!(first_keyword("", Postgres), None);
    }

    #[test]
    fn top_level_keywords_and_trimming() {
        assert!(!has_top_level_keyword(
            "SELECT * FROM (SELECT 1 LIMIT 1) t",
            "LIMIT",
            Postgres
        ));
        assert!(!has_top_level_keyword(
            "SELECT 'LIMIT', \"limit\" FROM t",
            "LIMIT",
            Postgres
        ));
        assert!(!has_top_level_keyword(
            "SELECT 1 -- LIMIT 5",
            "LIMIT",
            Postgres
        ));
        assert!(has_top_level_keyword(
            "select * from t limit 1",
            "LIMIT",
            ClickHouse
        ));
        assert_eq!(strip_trailing_semicolon("SELECT 1 ;; \n"), "SELECT 1");
        assert_eq!(trim_statement("  SELECT 1; -- c\n", Postgres), "SELECT 1");
        assert_eq!(trim_statement("SELECT 1 /* x */ ;", MySql), "SELECT 1");
        assert_eq!(
            trim_statement("SELECT 1 /*!FOR UPDATE */", MySql),
            "SELECT 1 /*!FOR UPDATE */"
        );
        assert_eq!(trim_statement(" -- only a comment", Postgres), "");
    }

    #[test]
    fn tokens_carry_depth_and_kinds() {
        let sql = "SELECT f(a, 'x') FROM \"T\"";
        let toks: Vec<_> = tokenize(sql, Postgres).collect();
        let kinds: Vec<_> = toks.iter().map(|t| t.kind).collect();
        assert_eq!(
            kinds,
            vec![
                TokenKind::Word,
                TokenKind::Word,
                TokenKind::Punct(b'('),
                TokenKind::Word,
                TokenKind::Punct(b','),
                TokenKind::String,
                TokenKind::Punct(b')'),
                TokenKind::Word,
                TokenKind::QuotedIdent,
            ]
        );
        assert_eq!(toks[2].depth, 0);
        assert_eq!(toks[3].depth, 1);
        assert_eq!(toks[6].depth, 0);
        assert_eq!(toks[8].text(sql), "\"T\"");
        let cn = "SELECT 名称 FROM 订单";
        let words: Vec<_> = tokenize(cn, Sqlite).map(|t| t.text(cn)).collect();
        assert_eq!(words, vec!["SELECT", "名称", "FROM", "订单"]);
    }
}
