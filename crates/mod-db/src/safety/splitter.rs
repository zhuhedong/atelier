//! Dialect-aware statement splitting (`split_sql`) and statement classification (`classify`).
//!
//! Hand-written lexer (plan §8 D2): quotes (`''` doubling; backslash escapes for MySQL /
//! ClickHouse and PG `E'…'`), `"…"`, `` `…` ``, SQLite `[…]`, PG `$tag$…$tag$`, `--` (MySQL
//! needs trailing whitespace), `#` (MySQL / ClickHouse), `/* … */` (nested in PG). The splitter
//! additionally understands MySQL `DELIMITER`, MySQL / SQLite `CREATE TRIGGER|PROCEDURE|FUNCTION
//! … BEGIN … END` bodies and PG `BEGIN ATOMIC … END`.

use crate::dialect::Dialect;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Tok {
    Word,
    QuotedIdent,
    Str,
    Num,
    Punct(u8),
}

/// `depth` is the parenthesis depth outside the token (a top-level `(` / `)` pair has depth 0).
#[derive(Clone, Copy, Debug)]
pub(crate) struct Token {
    pub kind: Tok,
    pub start: usize,
    pub end: usize,
    pub depth: u32,
}

impl Token {
    pub fn text<'a>(&self, sql: &'a str) -> &'a str {
        &sql[self.start..self.end]
    }

    pub fn is_word(&self, sql: &str, kw: &str) -> bool {
        self.kind == Tok::Word && self.text(sql).eq_ignore_ascii_case(kw)
    }
}

#[derive(Clone)]
pub(crate) struct Lexer<'a> {
    b: &'a [u8],
    pub pos: usize,
    pub depth: u32,
    d: Dialect,
    /// A quote, identifier, dollar-quoted body or block comment ran to the end of the input.
    pub unclosed: bool,
}

fn is_word_start(c: u8) -> bool {
    c.is_ascii_alphabetic() || c == b'_' || c >= 0x80
}

fn is_word_cont(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c == b'$' || c >= 0x80
}

fn quoted_end(b: &[u8], open: usize, backslash: bool) -> Option<usize> {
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
                return Some(j + 1);
            }
        } else {
            j += 1;
        }
    }
    None
}

fn dollar_quote_end(b: &[u8], open: usize) -> Option<Option<usize>> {
    let mut j = open + 1;
    if j < b.len() && is_word_start(b[j]) {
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
            .map(|p| p + delim.len()),
    )
}

impl<'a> Lexer<'a> {
    pub fn new(sql: &'a str, d: Dialect) -> Self {
        Self {
            b: sql.as_bytes(),
            pos: 0,
            depth: 0,
            d,
            unclosed: false,
        }
    }

    fn closed(&mut self, end: Option<usize>) -> usize {
        end.unwrap_or_else(|| {
            self.unclosed = true;
            self.b.len()
        })
    }

    /// Skips whitespace and comments.
    pub fn skip_trivia(&mut self) {
        let b = self.b;
        loop {
            let i = self.pos;
            let Some(&c) = b.get(i) else { return };
            let next = b.get(i + 1).copied();
            if c.is_ascii_whitespace() {
                self.pos += 1;
            } else if c == b'-'
                && next == Some(b'-')
                && (self.d != Dialect::MySql || b.get(i + 2).is_none_or(|&n| n <= b' '))
            {
                self.pos = b[i..]
                    .iter()
                    .position(|&x| x == b'\n')
                    .map_or(b.len(), |p| i + p);
            } else if c == b'#' && matches!(self.d, Dialect::MySql | Dialect::ClickHouse) {
                self.pos = b[i..]
                    .iter()
                    .position(|&x| x == b'\n')
                    .map_or(b.len(), |p| i + p);
            } else if c == b'/' && next == Some(b'*') {
                let nested = self.d == Dialect::Postgres;
                let mut depth = 1u32;
                let mut j = i + 2;
                while j < b.len() && depth > 0 {
                    if nested && b[j] == b'/' && b.get(j + 1) == Some(&b'*') {
                        depth += 1;
                        j += 2;
                    } else if b[j] == b'*' && b.get(j + 1) == Some(&b'/') {
                        depth -= 1;
                        j += 2;
                    } else {
                        j += 1;
                    }
                }
                if depth > 0 {
                    self.unclosed = true;
                }
                self.pos = j.min(b.len());
            } else {
                return;
            }
        }
    }

    fn tok(&mut self, kind: Tok, start: usize, end: usize) -> Token {
        self.pos = end;
        Token {
            kind,
            start,
            end,
            depth: self.depth,
        }
    }

    /// Lexes one token at `pos` (call [`skip_trivia`](Self::skip_trivia) first).
    pub fn next_token(&mut self) -> Option<Token> {
        let b = self.b;
        let i = self.pos;
        let &c = b.get(i)?;
        let backslash = matches!(self.d, Dialect::MySql | Dialect::ClickHouse);
        Some(match c {
            b'\'' => {
                let end = self.closed(quoted_end(b, i, backslash));
                self.tok(Tok::Str, i, end)
            }
            b'"' => {
                let end = self.closed(quoted_end(b, i, backslash));
                let kind = if self.d == Dialect::MySql {
                    Tok::Str
                } else {
                    Tok::QuotedIdent
                };
                self.tok(kind, i, end)
            }
            b'`' => {
                let end = self.closed(quoted_end(b, i, self.d == Dialect::ClickHouse));
                self.tok(Tok::QuotedIdent, i, end)
            }
            b'[' if self.d == Dialect::Sqlite => {
                let end = b[i..].iter().position(|&x| x == b']').map(|p| i + p + 1);
                let end = self.closed(end);
                self.tok(Tok::QuotedIdent, i, end)
            }
            b'$' if self.d == Dialect::Postgres => match dollar_quote_end(b, i) {
                Some(end) => {
                    let end = self.closed(end);
                    self.tok(Tok::Str, i, end)
                }
                None => self.tok(Tok::Punct(b'$'), i, i + 1),
            },
            b'(' => {
                let t = self.tok(Tok::Punct(b'('), i, i + 1);
                self.depth += 1;
                t
            }
            b')' => {
                self.depth = self.depth.saturating_sub(1);
                self.tok(Tok::Punct(b')'), i, i + 1)
            }
            c if c.is_ascii_digit() => {
                let mut j = i + 1;
                while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'_' || b[j] == b'.')
                {
                    j += 1;
                }
                self.tok(Tok::Num, i, j)
            }
            c if is_word_start(c) => {
                let mut j = i + 1;
                while j < b.len() && is_word_cont(b[j]) {
                    j += 1;
                }
                if self.d == Dialect::Postgres
                    && j == i + 1
                    && (c == b'E' || c == b'e')
                    && b.get(j) == Some(&b'\'')
                {
                    let end = self.closed(quoted_end(b, j, true));
                    return Some(self.tok(Tok::Str, i, end));
                }
                self.tok(Tok::Word, i, j)
            }
            c => self.tok(Tok::Punct(c), i, i + 1),
        })
    }
}

impl Iterator for Lexer<'_> {
    type Item = Token;

    fn next(&mut self) -> Option<Token> {
        self.skip_trivia();
        self.next_token()
    }
}

pub(crate) fn tokens(sql: &str, d: Dialect) -> (Vec<Token>, bool) {
    let mut lx = Lexer::new(sql, d);
    let toks = lx.by_ref().collect();
    (toks, lx.unclosed)
}

// ---------------------------------------------------------------------------------------------
// Splitting
// ---------------------------------------------------------------------------------------------

/// One statement of a script: `text == script[start..end]`, without the delimiter, leading
/// comments or trailing comments.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SqlStatement {
    pub text: String,
    pub start: usize,
    pub end: usize,
}

#[derive(Default)]
struct StmtState {
    first_code: Option<usize>,
    last_code_end: usize,
    words: Vec<String>,
    block_depth: u32,
    case_depth: u32,
    skip_next_word: bool,
}

impl StmtState {
    fn finish(&mut self, sql: &str, out: &mut Vec<SqlStatement>) {
        if let Some(start) = self.first_code {
            out.push(SqlStatement {
                text: sql[start..self.last_code_end].to_string(),
                start,
                end: self.last_code_end,
            });
        }
        *self = Self::default();
    }

    fn is_routine(&self) -> bool {
        self.words.first().is_some_and(|w| w == "CREATE")
            && self
                .words
                .iter()
                .any(|w| matches!(w.as_str(), "TRIGGER" | "PROCEDURE" | "FUNCTION" | "EVENT"))
    }

    fn on_word(&mut self, word: String, next: Option<String>, d: Dialect) {
        if self.skip_next_word {
            self.skip_next_word = false;
            return;
        }
        match word.as_str() {
            "BEGIN" => {
                let block = match d {
                    Dialect::Postgres => next.as_deref() == Some("ATOMIC"),
                    Dialect::MySql | Dialect::Sqlite => self.is_routine() && !self.words.is_empty(),
                    Dialect::ClickHouse => false,
                };
                if block {
                    self.block_depth += 1;
                }
            }
            "CASE" if self.block_depth > 0 => self.case_depth += 1,
            "END" if self.block_depth > 0 => match next.as_deref() {
                Some("IF" | "LOOP" | "WHILE" | "REPEAT" | "FOR") => self.skip_next_word = true,
                Some("CASE") => {
                    self.case_depth = self.case_depth.saturating_sub(1);
                    self.skip_next_word = true;
                }
                _ if self.case_depth > 0 => self.case_depth -= 1,
                _ => self.block_depth -= 1,
            },
            _ => {}
        }
        if self.words.len() < 8 {
            self.words.push(word);
        }
    }
}

fn upper_word(sql: &str, t: &Token) -> String {
    t.text(sql).to_ascii_uppercase()
}

fn peek_word(lx: &Lexer<'_>, sql: &str) -> Option<String> {
    let mut probe = lx.clone();
    probe
        .next()
        .filter(|t| t.kind == Tok::Word)
        .map(|t| upper_word(sql, &t))
}

/// Splits a script into statements, dropping empty ones (including comment-only ones).
pub fn split_sql(sql: &str, d: Dialect) -> Vec<SqlStatement> {
    let b = sql.as_bytes();
    let mut out = Vec::new();
    let mut lx = Lexer::new(sql, d);
    let mut delim = String::from(";");
    let mut st = StmtState::default();
    loop {
        lx.skip_trivia();
        let pos = lx.pos;
        if pos >= b.len() {
            break;
        }
        if d == Dialect::MySql
            && st.first_code.is_none()
            && b.len() >= pos + 10
            && b[pos..pos + 9].eq_ignore_ascii_case(b"DELIMITER")
            && matches!(b[pos + 9], b' ' | b'\t')
        {
            let line_end = b[pos..]
                .iter()
                .position(|&x| x == b'\n')
                .map_or(b.len(), |p| pos + p);
            if let Some(arg) = sql[pos + 9..line_end].split_whitespace().next() {
                delim = arg.to_string();
            }
            lx.pos = line_end;
            continue;
        }
        let custom = delim != ";";
        if sql[pos..].starts_with(delim.as_str())
            && (custom || (st.block_depth == 0 && lx.depth == 0))
        {
            st.finish(sql, &mut out);
            lx.pos = pos + delim.len();
            lx.depth = 0;
            continue;
        }
        let Some(mut tok) = lx.next_token() else {
            break;
        };
        if custom
            && matches!(tok.kind, Tok::Word | Tok::Num | Tok::Punct(_))
            && let Some(k) = sql[tok.start..tok.end].find(delim.as_str())
            && k > 0
        {
            tok.end = tok.start + k;
            lx.pos = tok.end;
        }
        if st.first_code.is_none() {
            st.first_code = Some(tok.start);
        }
        st.last_code_end = tok.end;
        if tok.kind == Tok::Word && !custom {
            let word = upper_word(sql, &tok);
            let next = if matches!(word.as_str(), "BEGIN" | "END") {
                peek_word(&lx, sql)
            } else {
                None
            };
            st.on_word(word, next, d);
        }
    }
    st.finish(sql, &mut out);
    out
}

// ---------------------------------------------------------------------------------------------
// Classification
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StatementKind {
    Select,
    Insert,
    Update,
    Delete,
    Merge,
    Create,
    Alter,
    Drop,
    Truncate,
    Rename,
    Grant,
    Transaction,
    Explain { analyze: bool },
    Show,
    Pragma,
    Set,
    Use,
    Call,
    Other,
}

impl StatementKind {
    pub fn is_ddl(self) -> bool {
        matches!(
            self,
            Self::Create | Self::Alter | Self::Drop | Self::Truncate | Self::Rename | Self::Grant
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatementInfo {
    pub kind: StatementKind,
    /// The statement that actually runs: inner DML of `WITH … DELETE`, `EXPLAIN ANALYZE …`, a
    /// data-modifying CTE or a ClickHouse `ALTER TABLE … DELETE|UPDATE` mutation.
    pub effective: StatementKind,
    pub is_write: bool,
    pub has_where: bool,
    /// `WHERE 1=1`, `WHERE true`, `WHERE 'a'='a'`, `WHERE x OR 1=1`, …
    pub trivial_where: bool,
    pub targets: Vec<String>,
    /// Incomplete input (unclosed quote, identifier or comment): not classifiable, treated as a
    /// write and refused by the guard.
    #[serde(default)]
    pub malformed: bool,
}

impl StatementInfo {
    pub(crate) fn simple(kind: StatementKind, is_write: bool) -> Self {
        Self {
            kind,
            effective: kind,
            is_write,
            has_where: false,
            trivial_where: false,
            targets: Vec::new(),
            malformed: false,
        }
    }
}

struct Ctx<'a> {
    sql: &'a str,
    toks: &'a [Token],
    d: Dialect,
}

const NAME_SKIP: [&str; 30] = [
    "OR",
    "REPLACE",
    "TEMP",
    "TEMPORARY",
    "UNIQUE",
    "MATERIALIZED",
    "GLOBAL",
    "LOCAL",
    "UNLOGGED",
    "IF",
    "NOT",
    "EXISTS",
    "ONLY",
    "CONCURRENTLY",
    "LOW_PRIORITY",
    "QUICK",
    "IGNORE",
    "DELAYED",
    "HIGH_PRIORITY",
    "OVERWRITE",
    "ROLLBACK",
    "ABORT",
    "FAIL",
    "RECURSIVE",
    "VIRTUAL",
    "EXTERNAL",
    "FOREIGN",
    "OUTER",
    "LIVE",
    "WINDOW",
];
const OBJECT_TYPES: [&str; 16] = [
    "TABLE",
    "VIEW",
    "INDEX",
    "DATABASE",
    "SCHEMA",
    "SEQUENCE",
    "TRIGGER",
    "FUNCTION",
    "PROCEDURE",
    "TYPE",
    "DICTIONARY",
    "USER",
    "ROLE",
    "EXTENSION",
    "EVENT",
    "COLLECTION",
];
const CLAUSE_END: [&str; 11] = [
    "ORDER",
    "LIMIT",
    "RETURNING",
    "OFFSET",
    "FETCH",
    "GROUP",
    "HAVING",
    "WINDOW",
    "SETTINGS",
    "FORMAT",
    "UNION",
];

impl Ctx<'_> {
    fn word(&self, i: usize) -> Option<String> {
        self.toks
            .get(i)
            .filter(|t| t.kind == Tok::Word)
            .map(|t| upper_word(self.sql, t))
    }

    fn is(&self, i: usize, kw: &str) -> bool {
        self.toks.get(i).is_some_and(|t| t.is_word(self.sql, kw))
    }

    fn punct(&self, i: usize, c: u8) -> bool {
        self.toks.get(i).is_some_and(|t| t.kind == Tok::Punct(c))
    }

    /// End (exclusive) of the segment starting at `from` (stops when leaving its paren depth).
    fn segment_end(&self, from: usize) -> usize {
        let base = self.toks[from].depth;
        (from..self.toks.len())
            .find(|&j| {
                self.toks[j].depth < base || (self.punct(j, b';') && self.toks[j].depth == base)
            })
            .unwrap_or(self.toks.len())
    }

    fn unquote(&self, t: &Token) -> String {
        let s = t.text(self.sql);
        if t.kind != Tok::QuotedIdent {
            return s.to_string();
        }
        let Some(q) = s.chars().next() else {
            return String::new();
        };
        let close = if q == '[' { ']' } else { q };
        let body = &s[q.len_utf8()..];
        let inner = body.strip_suffix(close).unwrap_or(body);
        match q {
            '[' => inner.to_string(),
            _ => inner.replace(&format!("{q}{q}"), &q.to_string()),
        }
    }

    /// Parses `a`, `a.b`, `"a"."b"` at `i`; returns the dotted name and the next index.
    fn name_at(&self, mut i: usize) -> Option<(String, usize)> {
        let mut parts = Vec::new();
        loop {
            let t = self.toks.get(i)?;
            if !matches!(t.kind, Tok::Word | Tok::QuotedIdent) {
                return None;
            }
            parts.push(self.unquote(t));
            i += 1;
            if self.punct(i, b'.') {
                i += 1;
            } else {
                break;
            }
        }
        Some((parts.join("."), i))
    }

    /// Name after skipping modifier words starting at `i`.
    fn name_skipping(&self, mut i: usize, end: usize) -> Option<String> {
        while i < end
            && self.word(i).is_some_and(|w| {
                NAME_SKIP.contains(&w.as_str()) || OBJECT_TYPES.contains(&w.as_str())
            })
        {
            i += 1;
        }
        if i >= end {
            return None;
        }
        self.name_at(i).map(|(n, _)| n)
    }

    fn find_word(&self, from: usize, end: usize, depth: u32, kw: &str) -> Option<usize> {
        (from..end).find(|&j| self.toks[j].depth == depth && self.is(j, kw))
    }

    fn select_targets(&self, from: usize, end: usize) -> Vec<String> {
        let mut out = Vec::new();
        let mut j = from;
        while j < end {
            if (self.is(j, "FROM") || self.is(j, "JOIN")) && !self.punct(j + 1, b'(') {
                let mut k = j + 1;
                while let Some((name, next)) = self.name_at(k) {
                    if !out.contains(&name) {
                        out.push(name);
                    }
                    // optional alias, then `,` for another table
                    k = next;
                    if self.is(k, "AS") {
                        k += 1;
                    }
                    if self.toks.get(k).is_some_and(|t| t.kind == Tok::Word)
                        && !self.word(k).is_some_and(|w| is_clause_word(&w))
                    {
                        k += 1;
                    }
                    if self.punct(k, b',') && self.toks[k].depth == self.toks[j].depth {
                        k += 1;
                    } else {
                        break;
                    }
                }
            }
            j += 1;
        }
        out
    }

    fn classify_at(&self, from: usize) -> StatementInfo {
        let mut i = from;
        while self.punct(i, b'(') {
            i += 1;
        }
        let Some(first) = self.word(i) else {
            return StatementInfo::simple(StatementKind::Other, true);
        };
        let end = self.segment_end(i);
        let depth = self.toks[i].depth;
        use StatementKind as K;
        match first.as_str() {
            "SELECT" | "VALUES" | "TABLE" => {
                let into = self.find_word(i + 1, end, depth, "INTO").is_some()
                    || (i + 1..end).any(|j| self.is(j, "OUTFILE") || self.is(j, "DUMPFILE"));
                let locking = (i + 1..end).any(|j| {
                    self.toks[j].depth == depth
                        && ((self.is(j, "FOR")
                            && (self.is(j + 1, "UPDATE")
                                || self.is(j + 1, "SHARE")
                                || self.is(j + 1, "NO")
                                || self.is(j + 1, "KEY")))
                            || (self.is(j, "LOCK") && self.is(j + 1, "IN")))
                });
                let mut info = StatementInfo::simple(K::Select, into || locking);
                info.targets = self.select_targets(i, end);
                info
            }
            "WITH" => self.classify_with(i, end, depth),
            "INSERT" | "REPLACE" | "UPSERT" => {
                let mut info = StatementInfo::simple(K::Insert, true);
                if let Some(into) = self.find_word(i + 1, end, depth, "INTO") {
                    info.targets.extend(self.name_skipping(into + 1, end));
                }
                info
            }
            "UPDATE" => self.dml(K::Update, i, i + 1, end),
            "DELETE" => {
                let name_from = self
                    .find_word(i + 1, end, depth, "FROM")
                    .map_or(i + 1, |f| f + 1);
                self.dml(K::Delete, i, name_from, end)
            }
            "MERGE" => {
                let mut info = StatementInfo::simple(K::Merge, true);
                if let Some(into) = self.find_word(i + 1, end, depth, "INTO") {
                    info.targets.extend(self.name_skipping(into + 1, end));
                }
                info
            }
            "CREATE" | "ALTER" | "DROP" | "TRUNCATE" | "RENAME" => {
                let kind = match first.as_str() {
                    "CREATE" => K::Create,
                    "ALTER" => K::Alter,
                    "DROP" => K::Drop,
                    "TRUNCATE" => K::Truncate,
                    _ => K::Rename,
                };
                let mut info = StatementInfo::simple(kind, true);
                info.targets.extend(self.name_skipping(i + 1, end));
                if kind == K::Alter && self.d == Dialect::ClickHouse {
                    for (kw, eff) in [("DELETE", K::Delete), ("UPDATE", K::Update)] {
                        if let Some(j) = self.find_word(i + 1, end, depth, kw) {
                            let m = self.dml(eff, j, end, end);
                            info.effective = eff;
                            info.has_where = m.has_where;
                            info.trivial_where = m.trivial_where;
                            break;
                        }
                    }
                }
                info
            }
            "GRANT" | "REVOKE" => StatementInfo::simple(K::Grant, true),
            "BEGIN" | "START" | "COMMIT" | "ROLLBACK" | "SAVEPOINT" | "RELEASE" | "ABORT"
            | "END" => StatementInfo::simple(K::Transaction, false),
            "EXPLAIN" => self.classify_explain(i, end, depth),
            "SHOW" | "DESCRIBE" | "DESC" | "EXISTS" => StatementInfo::simple(K::Show, false),
            "PRAGMA" => {
                let assigns = (i + 1..end).any(|j| self.punct(j, b'='));
                let side_effect = self.word(i + 1).is_some_and(|w| {
                    matches!(
                        w.as_str(),
                        "OPTIMIZE" | "WAL_CHECKPOINT" | "INCREMENTAL_VACUUM" | "SHRINK_MEMORY"
                    )
                });
                StatementInfo::simple(K::Pragma, assigns || side_effect)
            }
            "SET" | "RESET" => {
                let global = (i + 1..end).any(|j| {
                    ["GLOBAL", "PERSIST", "PERSIST_ONLY", "PASSWORD"]
                        .iter()
                        .any(|kw| self.is(j, kw))
                });
                StatementInfo::simple(K::Set, global)
            }
            "USE" => StatementInfo::simple(K::Use, false),
            "CALL" | "EXEC" | "EXECUTE" | "DO" => StatementInfo::simple(K::Call, true),
            _ => StatementInfo::simple(K::Other, true),
        }
    }

    fn classify_with(&self, i: usize, end: usize, depth: u32) -> StatementInfo {
        const MAIN: [&str; 7] = [
            "SELECT", "INSERT", "UPDATE", "DELETE", "MERGE", "REPLACE", "VALUES",
        ];
        let main = (i + 1..end).find(|&j| {
            self.toks[j].depth == depth && self.word(j).is_some_and(|w| MAIN.contains(&w.as_str()))
        });
        let main_info = main.map(|m| self.classify_at(m));
        if let Some(info) = &main_info
            && info.effective != StatementKind::Select
        {
            return info.clone();
        }
        // Data-modifying CTE: `WITH d AS (DELETE … RETURNING *) SELECT …`.
        let cte_dml = (i + 1..main.unwrap_or(end)).find(|&j| {
            self.toks[j].depth > depth
                && match self.word(j).as_deref() {
                    Some("DELETE" | "INSERT" | "MERGE") => true,
                    Some("UPDATE") => !j
                        .checked_sub(1)
                        .and_then(|p| self.word(p))
                        .is_some_and(|w| matches!(w.as_str(), "FOR" | "DO" | "KEY" | "NO")),
                    _ => false,
                }
        });
        if let Some(j) = cte_dml {
            return self.classify_at(j);
        }
        main_info.unwrap_or_else(|| StatementInfo::simple(StatementKind::Select, false))
    }

    fn classify_explain(&self, i: usize, end: usize, depth: u32) -> StatementInfo {
        const INNER: [&str; 9] = [
            "SELECT", "INSERT", "UPDATE", "DELETE", "WITH", "MERGE", "REPLACE", "VALUES", "TABLE",
        ];
        let inner = (i + 1..end).find(|&j| {
            self.toks[j].depth == depth && self.word(j).is_some_and(|w| INNER.contains(&w.as_str()))
        });
        let opts_end = inner.unwrap_or(end);
        let analyze = (i + 1..opts_end).any(|j| {
            (self.is(j, "ANALYZE") || self.is(j, "ANALYSE"))
                && !(self.toks[j].depth > depth
                    && self
                        .word(j + 1)
                        .is_some_and(|w| matches!(w.as_str(), "FALSE" | "OFF"))
                    || self
                        .toks
                        .get(j + 1)
                        .is_some_and(|t| t.kind == Tok::Num && t.text(self.sql) == "0"))
        });
        let kind = StatementKind::Explain { analyze };
        let Some(inner) = inner else {
            return StatementInfo::simple(kind, false);
        };
        let inner_info = self.classify_at(inner);
        if analyze {
            StatementInfo { kind, ..inner_info }
        } else {
            StatementInfo {
                kind,
                effective: kind,
                is_write: false,
                has_where: inner_info.has_where,
                trivial_where: inner_info.trivial_where,
                targets: inner_info.targets,
                malformed: inner_info.malformed,
            }
        }
    }

    /// UPDATE / DELETE: target name, top-level WHERE and tautology detection.
    fn dml(&self, kind: StatementKind, kw: usize, name_from: usize, end: usize) -> StatementInfo {
        let mut info = StatementInfo::simple(kind, true);
        info.targets.extend(self.name_skipping(name_from, end));
        let depth = self.toks[kw].depth;
        let seg_end = self.segment_end(kw);
        if let Some(w) = self.find_word(kw + 1, seg_end, depth, "WHERE") {
            info.has_where = true;
            let clause_end = (w + 1..seg_end)
                .find(|&j| {
                    self.toks[j].depth == depth
                        && self
                            .word(j)
                            .is_some_and(|x| CLAUSE_END.contains(&x.as_str()))
                })
                .unwrap_or(seg_end);
            info.trivial_where = self.is_trivial(w + 1, clause_end);
        }
        info
    }

    /// `true` when the condition `toks[from..to]` is a constant tautology.
    fn is_trivial(&self, from: usize, to: usize) -> bool {
        if from >= to {
            return false;
        }
        let depth = self.toks[from].depth;
        split_at_word(self, from, to, depth, "OR")
            .into_iter()
            .any(|(a, b)| {
                split_at_word(self, a, b, depth, "AND")
                    .into_iter()
                    .all(|(x, y)| self.is_trivial_atom(x, y))
            })
    }

    fn is_trivial_atom(&self, from: usize, to: usize) -> bool {
        if from >= to {
            return false;
        }
        // Balanced outer parentheses: recurse.
        if self.punct(from, b'(')
            && self.punct(to - 1, b')')
            && self.toks[to - 1].depth == self.toks[from].depth
        {
            let closes_at_end =
                (from + 1..to - 1).all(|j| self.toks[j].depth > self.toks[from].depth);
            if closes_at_end {
                return self.is_trivial(from + 1, to - 1);
            }
        }
        let t = &self.toks[from..to];
        let txt = |k: usize| t[k].text(self.sql);
        match t.len() {
            1 => {
                t[0].is_word(self.sql, "TRUE")
                    || (t[0].kind == Tok::Num && txt(0).parse::<f64>().is_ok_and(|v| v != 0.0))
            }
            2 => {
                t[0].is_word(self.sql, "NOT")
                    && (t[1].is_word(self.sql, "FALSE")
                        || (t[1].kind == Tok::Num && txt(1).parse::<f64>() == Ok(0.0)))
            }
            _ => {
                let (a, b) = (&t[0], &t[t.len() - 1]);
                let op: String = t[1..t.len() - 1]
                    .iter()
                    .map(|x| match x.kind {
                        Tok::Punct(c) => Some(c as char),
                        _ => None,
                    })
                    .collect::<Option<String>>()
                    .unwrap_or_default();
                if op.is_empty() {
                    // `<literal> IS NOT NULL`
                    return t.len() == 4
                        && matches!(a.kind, Tok::Num | Tok::Str)
                        && t[1].is_word(self.sql, "IS")
                        && t[2].is_word(self.sql, "NOT")
                        && t[3].is_word(self.sql, "NULL");
                }
                if a.kind == Tok::Num && b.kind == Tok::Num {
                    let (Ok(x), Ok(y)) = (
                        a.text(self.sql).parse::<f64>(),
                        b.text(self.sql).parse::<f64>(),
                    ) else {
                        return false;
                    };
                    return match op.as_str() {
                        "=" | "==" | "<=>" => x == y,
                        "<>" | "!=" => x != y,
                        "<" => x < y,
                        ">" => x > y,
                        "<=" => x <= y,
                        ">=" => x >= y,
                        _ => false,
                    };
                }
                matches!(op.as_str(), "=" | "==" | "<=>" | ">=" | "<=")
                    && a.kind == b.kind
                    && matches!(a.kind, Tok::Str | Tok::Word | Tok::QuotedIdent)
                    && a.text(self.sql).eq_ignore_ascii_case(b.text(self.sql))
            }
        }
    }
}

fn is_clause_word(w: &str) -> bool {
    matches!(
        w,
        "WHERE"
            | "JOIN"
            | "INNER"
            | "LEFT"
            | "RIGHT"
            | "FULL"
            | "CROSS"
            | "ON"
            | "USING"
            | "GROUP"
            | "ORDER"
            | "LIMIT"
            | "HAVING"
            | "UNION"
            | "SET"
            | "NATURAL"
            | "WINDOW"
            | "OFFSET"
            | "FETCH"
            | "FOR"
            | "RETURNING"
            | "INTO"
            | "VALUES"
            | "SELECT"
            | "FINAL"
            | "SAMPLE"
            | "PREWHERE"
            | "SETTINGS"
            | "FORMAT"
            | "LATERAL"
            | "OUTER"
    )
}

fn split_at_word(
    ctx: &Ctx<'_>,
    from: usize,
    to: usize,
    depth: u32,
    kw: &str,
) -> Vec<(usize, usize)> {
    let mut parts = Vec::new();
    let mut start = from;
    for j in from..to {
        if ctx.toks[j].depth == depth && ctx.is(j, kw) {
            parts.push((start, j));
            start = j + 1;
        }
    }
    parts.push((start, to));
    parts
}

/// Classifies one statement (as produced by [`split_sql`]).
pub fn classify(stmt: &str, d: Dialect) -> StatementInfo {
    let (toks, unclosed) = tokens(stmt, d);
    if unclosed {
        return StatementInfo {
            malformed: true,
            ..StatementInfo::simple(StatementKind::Other, true)
        };
    }
    if toks.is_empty() {
        return StatementInfo::simple(StatementKind::Other, false);
    }
    Ctx {
        sql: stmt,
        toks: &toks,
        d,
    }
    .classify_at(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use Dialect::*;
    use StatementKind as K;

    fn texts(sql: &str, d: Dialect) -> Vec<String> {
        split_sql(sql, d).into_iter().map(|s| s.text).collect()
    }

    #[test]
    fn splits_simple_and_drops_empty() {
        let sql = "SELECT 1;  ;\n -- only comment\n; SELECT 'a;b' ; /* c; */ SELECT 2";
        assert_eq!(texts(sql, Sqlite), ["SELECT 1", "SELECT 'a;b'", "SELECT 2"]);
        let st = &split_sql(sql, Sqlite)[1];
        assert_eq!(&sql[st.start..st.end], st.text);
    }

    #[test]
    fn strips_leading_and_trailing_comments() {
        let sql = "-- head\nSELECT 1 -- tail\n;";
        assert_eq!(texts(sql, Postgres), ["SELECT 1"]);
    }

    #[test]
    fn pg_dollar_quotes_and_nested_comments() {
        let sql = "CREATE FUNCTION f() RETURNS int AS $body$ BEGIN RETURN 1; END; $body$ LANGUAGE plpgsql;\n\
                   /* outer /* inner; */ still; */ SELECT $$a;b$$; SELECT E'x\\';y'";
        let t = texts(sql, Postgres);
        assert_eq!(t.len(), 3, "{t:?}");
        assert!(t[0].ends_with("LANGUAGE plpgsql"));
        assert_eq!(t[1], "SELECT $$a;b$$");
        assert_eq!(t[2], "SELECT E'x\\';y'");
    }

    #[test]
    fn pg_begin_atomic_and_transaction_begin() {
        let sql = "BEGIN; CREATE FUNCTION f() RETURNS int LANGUAGE sql BEGIN ATOMIC SELECT 1; SELECT 2; END; COMMIT;";
        let t = texts(sql, Postgres);
        assert_eq!(t.len(), 3, "{t:?}");
        assert_eq!(t[0], "BEGIN");
        assert!(t[1].ends_with("SELECT 2; END"));
        assert_eq!(t[2], "COMMIT");
    }

    #[test]
    fn mysql_backslash_hash_comment_and_delimiter() {
        let sql = "SELECT 'it\\'s; fine'; # comment; here\nSELECT 2;\n\
                   DELIMITER //\nCREATE PROCEDURE p() BEGIN SELECT 1; SELECT 2; END//\nDELIMITER ;\nSELECT 3;";
        let t = texts(sql, MySql);
        assert_eq!(t.len(), 4, "{t:?}");
        assert_eq!(t[0], "SELECT 'it\\'s; fine'");
        assert_eq!(t[1], "SELECT 2");
        assert_eq!(t[2], "CREATE PROCEDURE p() BEGIN SELECT 1; SELECT 2; END");
        assert_eq!(t[3], "SELECT 3");
    }

    #[test]
    fn mysql_double_dash_needs_space() {
        // `1--1` is arithmetic in MySQL, not a comment.
        assert_eq!(
            texts("SELECT 1--1; SELECT 2", MySql),
            ["SELECT 1--1", "SELECT 2"]
        );
    }

    #[test]
    fn mysql_routine_without_delimiter_and_end_if() {
        let sql = "CREATE TRIGGER t BEFORE INSERT ON x FOR EACH ROW BEGIN IF NEW.a < 0 THEN SET NEW.a = 0; END IF; END; SELECT 1";
        let t = texts(sql, MySql);
        assert_eq!(t.len(), 2, "{t:?}");
        assert!(t[0].ends_with("END IF; END"));
    }

    #[test]
    fn sqlite_trigger_with_case_end() {
        let sql = "CREATE TABLE a(x);\nCREATE TRIGGER trg AFTER INSERT ON a BEGIN\n  UPDATE a SET x = CASE WHEN x > 0 THEN x ELSE 0 END;\n  INSERT INTO log VALUES ('a;b');\nEND;\nINSERT INTO a VALUES (1);";
        let t = texts(sql, Sqlite);
        assert_eq!(t.len(), 3, "{t:?}");
        assert!(t[1].starts_with("CREATE TRIGGER") && t[1].ends_with("END"));
        assert_eq!(t[2], "INSERT INTO a VALUES (1)");
        // A transaction BEGIN is not a block.
        assert_eq!(texts("BEGIN; SELECT 1; END;", Sqlite).len(), 3);
    }

    #[test]
    fn sqlite_brackets_and_backticks() {
        assert_eq!(texts("SELECT [a;b] FROM `t;`; SELECT 2", Sqlite).len(), 2);
    }

    #[test]
    fn classify_basic_kinds() {
        assert_eq!(classify("SELECT * FROM t", Sqlite).kind, K::Select);
        assert!(!classify("SELECT * FROM t", Sqlite).is_write);
        assert_eq!(
            classify("select * from main.t u join x on 1=1", Sqlite).targets,
            ["main.t", "x"]
        );
        let ins = classify("INSERT OR REPLACE INTO \"we\"\"ird\" VALUES (1)", Sqlite);
        assert_eq!((ins.kind, ins.is_write), (K::Insert, true));
        assert_eq!(ins.targets, ["we\"ird"]);
        assert_eq!(classify("DROP TABLE IF EXISTS t", MySql).targets, ["t"]);
        assert_eq!(classify("TRUNCATE TABLE t", MySql).kind, K::Truncate);
        assert_eq!(classify("BEGIN", Postgres).kind, K::Transaction);
        assert!(!classify("SHOW TABLES", MySql).is_write);
        assert!(!classify("PRAGMA table_info(t)", Sqlite).is_write);
        assert!(classify("PRAGMA foreign_keys=OFF", Sqlite).is_write);
        assert!(!classify("SET search_path TO x", Postgres).is_write);
        assert!(classify("SET GLOBAL max_connections = 1", MySql).is_write);
        assert!(classify("VACUUM", Sqlite).is_write);
        assert!(!classify("USE db", MySql).is_write);
        assert!(classify("(SELECT 1) UNION (SELECT 2)", MySql).kind == K::Select);
    }

    #[test]
    fn classify_with_delete_and_data_modifying_cte() {
        let i = classify(
            "WITH old AS (SELECT id FROM t WHERE x < 1) DELETE FROM t WHERE id IN (SELECT id FROM old)",
            Postgres,
        );
        assert_eq!(i.effective, K::Delete);
        assert!(i.is_write && i.has_where && !i.trivial_where);
        assert_eq!(i.targets, ["t"]);
        let u = classify("WITH x AS (SELECT 1) DELETE FROM t", Postgres);
        assert!(u.is_write && !u.has_where);
        let cte = classify(
            "WITH d AS (DELETE FROM t RETURNING *) SELECT * FROM d",
            Postgres,
        );
        assert_eq!(cte.effective, K::Delete);
        assert!(cte.is_write && !cte.has_where);
        let read = classify("WITH a AS (SELECT 1) SELECT * FROM a", Postgres);
        assert_eq!(read.effective, K::Select);
        assert!(!read.is_write);
    }

    #[test]
    fn classify_explain_analyze() {
        let e = classify("EXPLAIN ANALYZE DELETE FROM t", Postgres);
        assert_eq!(e.kind, K::Explain { analyze: true });
        assert_eq!(e.effective, K::Delete);
        assert!(e.is_write && !e.has_where);
        let e2 = classify(
            "EXPLAIN (ANALYZE, BUFFERS) UPDATE t SET a = 1 WHERE id = 2",
            Postgres,
        );
        assert_eq!(e2.effective, K::Update);
        assert!(e2.is_write && e2.has_where);
        let e3 = classify("EXPLAIN (ANALYZE false) DELETE FROM t", Postgres);
        assert_eq!(e3.kind, K::Explain { analyze: false });
        assert!(!e3.is_write);
        let plain = classify("EXPLAIN DELETE FROM t", MySql);
        assert_eq!(plain.effective, K::Explain { analyze: false });
        assert!(!plain.is_write);
        let sel = classify("EXPLAIN ANALYZE SELECT * FROM t", MySql);
        assert!(!sel.is_write);
        assert!(!classify("EXPLAIN QUERY PLAN SELECT 1", Sqlite).is_write);
    }

    #[test]
    fn classify_select_into_and_for_update_are_writes() {
        assert!(classify("SELECT * INTO backup FROM t", Postgres).is_write);
        assert!(classify("SELECT * FROM t INTO OUTFILE '/tmp/x'", MySql).is_write);
        assert!(classify("SELECT * FROM t WHERE id = 1 FOR UPDATE", Postgres).is_write);
        assert!(classify("SELECT * FROM t FOR SHARE", Postgres).is_write);
        assert!(classify("SELECT * FROM t LOCK IN SHARE MODE", MySql).is_write);
        // `INTO` inside a subquery string is not top-level.
        assert!(!classify("SELECT 'INSERT INTO x' FROM t", Postgres).is_write);
    }

    #[test]
    fn classify_where_tautologies() {
        for (sql, trivial) in [
            ("DELETE FROM t WHERE 1=1", true),
            ("DELETE FROM t WHERE 1 = 1", true),
            ("UPDATE t SET a = 1 WHERE true", true),
            ("UPDATE t SET a = 1 WHERE 'a'='a'", true),
            ("DELETE FROM t WHERE id = 5 OR 1=1", true),
            ("DELETE FROM t WHERE (1=1)", true),
            ("DELETE FROM t WHERE 2 > 1", true),
            ("DELETE FROM t WHERE id = id", true),
            ("DELETE FROM t WHERE 1=1 AND id = 5", false),
            ("DELETE FROM t WHERE id = 5", false),
            ("DELETE FROM t WHERE 1=0", false),
            (
                "UPDATE t SET a = (SELECT 1 FROM u WHERE 1=1) WHERE id = 2",
                false,
            ),
        ] {
            let i = classify(sql, Postgres);
            assert!(i.has_where, "{sql}");
            assert_eq!(i.trivial_where, trivial, "{sql}");
        }
        let sub = classify("UPDATE t SET a = (SELECT 1 FROM u WHERE x = 1)", Postgres);
        assert!(!sub.has_where, "subquery WHERE is not top-level");
    }

    #[test]
    fn classify_clickhouse_mutations() {
        let d = classify("ALTER TABLE t DELETE WHERE 1=1", ClickHouse);
        assert_eq!((d.kind, d.effective), (K::Alter, K::Delete));
        assert!(d.has_where && d.trivial_where);
        let u = classify("ALTER TABLE t UPDATE a = 1 WHERE id = 3", ClickHouse);
        assert_eq!(u.effective, K::Update);
        assert!(u.has_where && !u.trivial_where);
    }

    #[test]
    fn unclosed_multibyte_identifiers_are_malformed_not_panics() {
        for (sql, d) in [
            ("SELECT * FROM \"表", Postgres),
            ("UPDATE \"订单 SET a = 1", Postgres),
            ("DELETE FROM `表", MySql),
            ("SELECT * FROM [表", Sqlite),
            ("INSERT INTO \"表", Sqlite),
            ("SELECT * FROM `数据", ClickHouse),
            ("SELECT 'é", Postgres),
            ("SELECT $x$ é", Postgres),
            ("SELECT 1 /* 注释", MySql),
            ("SELECT E'\\", Postgres),
        ] {
            let info = classify(sql, d);
            assert!(info.malformed, "{sql}");
            assert!(info.is_write, "{sql}");
            assert!(!split_sql(sql, d).is_empty(), "{sql}");
        }
        let ok = classify("SELECT * FROM \"表\" JOIN [x] ON 1 = 1", Postgres);
        assert!(!ok.malformed);
        assert_eq!(ok.targets, ["表"]);
        assert_eq!(classify("SELECT * FROM [数据]", Sqlite).targets, ["数据"]);
        assert_eq!(
            classify("UPDATE `订单` SET a = 1 WHERE id = 1", MySql).targets,
            ["订单"]
        );
    }
}
