//! `ExecuteQuery` command lines: redis-cli style tokenizer, the driver-level hard block list, the
//! read-only allow list and the `ATELIER.BIGKEYS` pseudo command (plan §3.9, D10).

use drv_common::{DriverError, DriverResult, codes};

/// Pseudo command implemented by the driver (SCAN + pipeline + throttling).
pub const BIGKEYS: &str = "ATELIER.BIGKEYS";

/// Splits one command line into arguments.
///
/// - Unquoted whitespace separates arguments; adjacent quoted/unquoted parts are concatenated.
/// - `"…"` supports `\"`, `\\`, `\n`, `\r`, `\t`, `\b`, `\a` and `\xHH` (raw byte) escapes.
/// - `'…'` is literal except `\'`.
/// - Only one command per call: a second non-empty line is `invalid_request`.
pub fn tokenize(line: &str) -> DriverResult<Vec<Vec<u8>>> {
    let invalid = |m: &str| DriverError::new(codes::INVALID_REQUEST, m);
    let bytes = line.as_bytes();
    let mut args: Vec<Vec<u8>> = Vec::new();
    let mut cur: Option<Vec<u8>> = None;
    let mut saw_newline = false;
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        match c {
            b' ' | b'\t' | b'\r' | b'\n' => {
                if let Some(a) = cur.take() {
                    args.push(a);
                }
                if c == b'\n' && !args.is_empty() {
                    saw_newline = true;
                }
                i += 1;
            }
            b'"' => {
                if saw_newline {
                    return Err(invalid("only one command per request"));
                }
                let buf = cur.get_or_insert_with(Vec::new);
                i += 1;
                loop {
                    let Some(&b) = bytes.get(i) else {
                        return Err(invalid("unterminated double quote"));
                    };
                    i += 1;
                    match b {
                        b'"' => break,
                        b'\\' => {
                            let Some(&e) = bytes.get(i) else {
                                return Err(invalid("unterminated double quote"));
                            };
                            i += 1;
                            match e {
                                b'n' => buf.push(b'\n'),
                                b'r' => buf.push(b'\r'),
                                b't' => buf.push(b'\t'),
                                b'b' => buf.push(0x08),
                                b'a' => buf.push(0x07),
                                b'x' => {
                                    let hex = bytes
                                        .get(i..i + 2)
                                        .and_then(|h| std::str::from_utf8(h).ok())
                                        .and_then(|h| u8::from_str_radix(h, 16).ok());
                                    match hex {
                                        Some(v) => {
                                            buf.push(v);
                                            i += 2;
                                        }
                                        None => buf.push(b'x'),
                                    }
                                }
                                other => buf.push(other),
                            }
                        }
                        other => buf.push(other),
                    }
                }
            }
            b'\'' => {
                if saw_newline {
                    return Err(invalid("only one command per request"));
                }
                let buf = cur.get_or_insert_with(Vec::new);
                i += 1;
                loop {
                    let Some(&b) = bytes.get(i) else {
                        return Err(invalid("unterminated single quote"));
                    };
                    i += 1;
                    match b {
                        b'\'' => break,
                        b'\\' if bytes.get(i) == Some(&b'\'') => {
                            buf.push(b'\'');
                            i += 1;
                        }
                        other => buf.push(other),
                    }
                }
            }
            other => {
                if saw_newline {
                    return Err(invalid("only one command per request"));
                }
                cur.get_or_insert_with(Vec::new).push(other);
                i += 1;
            }
        }
    }
    if let Some(a) = cur.take() {
        args.push(a);
    }
    if args.is_empty() {
        return Err(invalid("empty command"));
    }
    Ok(args)
}

/// Uppercased argument `i` (lossy UTF-8), empty when absent.
pub fn upper(args: &[Vec<u8>], i: usize) -> String {
    args.get(i)
        .map(|a| String::from_utf8_lossy(a).to_ascii_uppercase())
        .unwrap_or_default()
}

/// Blocked regardless of `read_only`: destructive, replication/debug, blocking (they would stall
/// the strictly serial driver process) and connection-state commands (they would corrupt the
/// shared multiplexed connection, or carry credentials).
const BLOCKED: &[&str] = &[
    "KEYS",
    "FLUSHALL",
    "FLUSHDB",
    "SHUTDOWN",
    "DEBUG",
    "MONITOR",
    "SYNC",
    "PSYNC",
    "REPLICAOF",
    "SLAVEOF",
    "BLPOP",
    "BRPOP",
    "BRPOPLPUSH",
    "BLMOVE",
    "BLMPOP",
    "BZPOPMIN",
    "BZPOPMAX",
    "BZMPOP",
    "SUBSCRIBE",
    "PSUBSCRIBE",
    "SSUBSCRIBE",
    "UNSUBSCRIBE",
    "PUNSUBSCRIBE",
    "SUNSUBSCRIBE",
    "WAIT",
    "WAITAOF",
    "SELECT",
    "MULTI",
    "EXEC",
    "DISCARD",
    "WATCH",
    "UNWATCH",
    "AUTH",
    "HELLO",
    "RESET",
    "QUIT",
];

/// Blocked `<COMMAND> <SUBCOMMAND>` pairs.
const BLOCKED_SUB: &[(&str, &str)] = &[
    ("SCRIPT", "FLUSH"),
    ("FUNCTION", "FLUSH"),
    ("CLUSTER", "RESET"),
    ("CLUSTER", "FAILOVER"),
    ("CLIENT", "PAUSE"),
    ("CLIENT", "REPLY"),
];

/// Single-word commands allowed when `read_only = true`.
const READ_ONLY: &[&str] = &[
    "GET",
    "MGET",
    "STRLEN",
    "GETRANGE",
    "HGET",
    "HMGET",
    "HGETALL",
    "HLEN",
    "HSCAN",
    "LRANGE",
    "LLEN",
    "LINDEX",
    "SMEMBERS",
    "SCARD",
    "SSCAN",
    "SISMEMBER",
    "ZRANGE",
    "ZCARD",
    "ZSCORE",
    "ZSCAN",
    "XRANGE",
    "XLEN",
    "TYPE",
    "TTL",
    "PTTL",
    "EXISTS",
    "SCAN",
    "DBSIZE",
    "INFO",
    "PING",
    BIGKEYS,
];

/// `<COMMAND> <SUBCOMMAND>` pairs allowed when `read_only = true`.
const READ_ONLY_SUB: &[(&str, &str)] = &[
    ("SLOWLOG", "GET"),
    ("SLOWLOG", "LEN"),
    ("CLIENT", "LIST"),
    ("MEMORY", "USAGE"),
    ("OBJECT", "ENCODING"),
    ("CONFIG", "GET"),
];

/// Script and function entry points: the driver cannot review the commands they run, so they
/// are refused on read-only requests and on prod connections.
const SCRIPTING: &[&str] = &[
    "EVAL",
    "EVALSHA",
    "EVAL_RO",
    "EVALSHA_RO",
    "FCALL",
    "FCALL_RO",
    "SCRIPT",
    "FUNCTION",
];

/// Single-word commands allowed on a prod connection (on top of [`READ_ONLY`]); anything not
/// listed here or in [`PROD_SUB`] is refused there. Server administration (`CONFIG SET`, `ACL`,
/// `MODULE`, `SAVE`, …), key migration (`MIGRATE`, `RESTORE`, `MOVE`, `SWAPDB`) and `PUBLISH`
/// are deliberately absent.
const PROD: &[&str] = &[
    // strings
    "SET",
    "SETNX",
    "SETEX",
    "PSETEX",
    "SETRANGE",
    "GETSET",
    "GETDEL",
    "GETEX",
    "APPEND",
    "INCR",
    "INCRBY",
    "INCRBYFLOAT",
    "DECR",
    "DECRBY",
    "MSET",
    "MSETNX",
    "SUBSTR",
    "LCS",
    // keys
    "DEL",
    "UNLINK",
    "EXPIRE",
    "PEXPIRE",
    "EXPIREAT",
    "PEXPIREAT",
    "EXPIRETIME",
    "PEXPIRETIME",
    "PERSIST",
    "RENAME",
    "RENAMENX",
    "TOUCH",
    "RANDOMKEY",
    "SORT_RO",
    // hashes
    "HSET",
    "HSETNX",
    "HMSET",
    "HDEL",
    "HINCRBY",
    "HINCRBYFLOAT",
    "HEXISTS",
    "HKEYS",
    "HVALS",
    "HSTRLEN",
    "HRANDFIELD",
    // lists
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
    "LPOS",
    "LMOVE",
    "LMPOP",
    "RPOPLPUSH",
    // sets
    "SADD",
    "SREM",
    "SPOP",
    "SMOVE",
    "SRANDMEMBER",
    "SMISMEMBER",
    "SINTER",
    "SINTERCARD",
    "SUNION",
    "SDIFF",
    // sorted sets
    "ZADD",
    "ZREM",
    "ZINCRBY",
    "ZRANK",
    "ZREVRANK",
    "ZCOUNT",
    "ZLEXCOUNT",
    "ZRANGEBYSCORE",
    "ZRANGEBYLEX",
    "ZREVRANGE",
    "ZREVRANGEBYSCORE",
    "ZREVRANGEBYLEX",
    "ZREMRANGEBYRANK",
    "ZREMRANGEBYSCORE",
    "ZREMRANGEBYLEX",
    "ZPOPMIN",
    "ZPOPMAX",
    "ZMPOP",
    "ZMSCORE",
    "ZRANDMEMBER",
    // streams (blocking XREAD / XREADGROUP are hard-blocked above)
    "XADD",
    "XDEL",
    "XTRIM",
    "XREVRANGE",
    "XREAD",
    "XREADGROUP",
    "XACK",
    "XPENDING",
    "XCLAIM",
    "XAUTOCLAIM",
    // hyperloglog, geo, bitmaps
    "PFADD",
    "PFCOUNT",
    "GEOADD",
    "GEOPOS",
    "GEODIST",
    "GEOHASH",
    "GEOSEARCH",
    "BITCOUNT",
    "BITPOS",
    "GETBIT",
    "SETBIT",
    // server (read-only)
    "TIME",
    "LASTSAVE",
    "ECHO",
];

/// `<COMMAND> <SUBCOMMAND>` pairs allowed on a prod connection (on top of [`READ_ONLY_SUB`]).
const PROD_SUB: &[(&str, &str)] = &[
    ("SLOWLOG", "RESET"),
    ("CLIENT", "INFO"),
    ("CLIENT", "ID"),
    ("CLIENT", "GETNAME"),
    ("OBJECT", "FREQ"),
    ("OBJECT", "IDLETIME"),
    ("OBJECT", "REFCOUNT"),
    ("MEMORY", "STATS"),
    ("XINFO", "STREAM"),
    ("XINFO", "GROUPS"),
    ("XINFO", "CONSUMERS"),
    ("XGROUP", "CREATE"),
    ("XGROUP", "CREATECONSUMER"),
    ("XGROUP", "DELCONSUMER"),
    ("XGROUP", "DESTROY"),
    ("XGROUP", "SETID"),
];

/// `true` for the prod environment names `mod-db` recognises (`prod`, `production`, `prd`).
pub fn is_prod_env(env: &str) -> bool {
    matches!(
        env.trim().to_ascii_lowercase().as_str(),
        "prod" | "production" | "prd"
    )
}

/// Applies, in order: the hard block list; the scripting ban (read-only requests and prod
/// connections); the read-only allow list (when `read_only`); the prod allow list (when `prod`,
/// unknown commands are refused).
pub fn check_policy(args: &[Vec<u8>], read_only: bool, prod: bool) -> DriverResult<()> {
    let name = upper(args, 0);
    let sub = upper(args, 1);
    let blocked = |m: String| Err(DriverError::new(codes::BLOCKED_BY_POLICY, m));
    if BLOCKED.contains(&name.as_str())
        || BLOCKED_SUB.contains(&(name.as_str(), sub.as_str()))
        || ((name == "XREAD" || name == "XREADGROUP")
            && (1..args.len()).any(|i| upper(args, i) == "BLOCK"))
    {
        let shown = if BLOCKED_SUB.iter().any(|(c, _)| *c == name) {
            format!("{name} {sub}")
        } else {
            name
        };
        return blocked(format!("`{shown}` is blocked by the driver policy"));
    }
    if (read_only || prod) && SCRIPTING.contains(&name.as_str()) {
        return blocked(format!(
            "`{name}` is blocked on read-only requests and prod connections: scripts and \
             functions cannot be reviewed by the driver"
        ));
    }
    let read_allowed = READ_ONLY.contains(&name.as_str())
        || READ_ONLY_SUB.contains(&(name.as_str(), sub.as_str()));
    if read_only && !read_allowed {
        return Err(DriverError::new(
            codes::READ_ONLY_VIOLATION,
            format!("`{name}` is not allowed on a read-only request"),
        ));
    }
    if prod
        && !read_allowed
        && !PROD.contains(&name.as_str())
        && !PROD_SUB.contains(&(name.as_str(), sub.as_str()))
    {
        let shown = if args.len() > 1
            && PROD_SUB
                .iter()
                .chain(READ_ONLY_SUB)
                .any(|(c, _)| *c == name)
        {
            format!("{name} {sub}")
        } else {
            name
        };
        return blocked(format!(
            "`{shown}` is not on the driver's allow list for prod connections"
        ));
    }
    Ok(())
}

/// Parsed `ATELIER.BIGKEYS [pattern] [max_keys] [top_n]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BigKeysArgs {
    pub pattern: Vec<u8>,
    pub max_keys: usize,
    pub top_n: usize,
}

pub const BIGKEYS_DEFAULT_MAX_KEYS: usize = 10_000;
pub const BIGKEYS_MAX_MAX_KEYS: usize = 1_000_000;
pub const BIGKEYS_DEFAULT_TOP_N: usize = 50;
pub const BIGKEYS_MAX_TOP_N: usize = 1_000;

pub fn parse_bigkeys(args: &[Vec<u8>]) -> DriverResult<BigKeysArgs> {
    let invalid = |m: String| DriverError::new(codes::INVALID_REQUEST, m);
    if args.len() > 4 {
        return Err(invalid(format!(
            "usage: {BIGKEYS} [pattern] [max_keys] [top_n]"
        )));
    }
    let num = |i: usize, default: usize, max: usize, what: &str| -> DriverResult<usize> {
        match args.get(i) {
            None => Ok(default),
            Some(raw) => std::str::from_utf8(raw)
                .ok()
                .and_then(|s| s.parse::<usize>().ok())
                .filter(|n| (1..=max).contains(n))
                .ok_or_else(|| invalid(format!("{what} must be an integer in 1..={max}"))),
        }
    };
    let pattern = match args.get(1) {
        Some(p) if !p.is_empty() => p.clone(),
        _ => b"*".to_vec(),
    };
    Ok(BigKeysArgs {
        pattern,
        max_keys: num(
            2,
            BIGKEYS_DEFAULT_MAX_KEYS,
            BIGKEYS_MAX_MAX_KEYS,
            "max_keys",
        )?,
        top_n: num(3, BIGKEYS_DEFAULT_TOP_N, BIGKEYS_MAX_TOP_N, "top_n")?,
    })
}

/// redis-cli style rendering of one argument: plain when printable ASCII without spaces/quotes,
/// otherwise double-quoted with escapes.
pub fn quote_arg(a: &[u8]) -> String {
    let plain = !a.is_empty()
        && a.iter()
            .all(|&b| b.is_ascii_graphic() && b != b'"' && b != b'\'' && b != b'\\');
    if plain {
        return String::from_utf8_lossy(a).into_owned();
    }
    let mut out = String::from("\"");
    out.push_str(&escape_bytes(a, true));
    out.push('"');
    out
}

/// Escapes control characters, `\`, invalid UTF-8 bytes (`\xHH`) and, optionally, `"`.
pub fn escape_bytes(a: &[u8], escape_quote: bool) -> String {
    let mut out = String::with_capacity(a.len());
    for chunk in a.utf8_chunks() {
        for ch in chunk.valid().chars() {
            match ch {
                '\\' => out.push_str("\\\\"),
                '"' if escape_quote => out.push_str("\\\""),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                    out.push_str(&format!("\\x{:02x}", c as u32))
                }
                c => out.push(c),
            }
        }
        for b in chunk.invalid() {
            out.push_str(&format!("\\x{b:02x}"));
        }
    }
    out
}

/// Command line for `executed_sql`: credential-bearing arguments (`CONFIG SET *pass* <v>`,
/// `ACL SETUSER … >pw`, `MIGRATE … AUTH/AUTH2 …`) are masked before the generic redaction.
pub fn display_command(args: &[Vec<u8>]) -> String {
    let name = upper(args, 0);
    let sub = upper(args, 1);
    let mut masked = vec![false; args.len()];
    match (name.as_str(), sub.as_str()) {
        ("CONFIG", "SET") => {
            let mut i = 2;
            while i + 1 < args.len() {
                if crate::value::is_sensitive_config(&String::from_utf8_lossy(&args[i])) {
                    masked[i + 1] = true;
                }
                i += 2;
            }
        }
        ("ACL", "SETUSER") => {
            for (i, a) in args.iter().enumerate().skip(3) {
                if matches!(a.first(), Some(b'>' | b'<' | b'#' | b'!')) {
                    masked[i] = true;
                }
            }
        }
        ("AUTH", _) => masked[1..].fill(true),
        ("HELLO", _) => {
            for (i, arg) in args.iter().enumerate().skip(1) {
                if arg.eq_ignore_ascii_case(b"AUTH") {
                    for credential in masked.iter_mut().skip(i + 1).take(2) {
                        *credential = true;
                    }
                }
            }
        }
        ("MIGRATE", _) => {
            for i in 0..args.len() {
                match upper(args, i).as_str() {
                    "AUTH" if i + 1 < args.len() => masked[i + 1] = true,
                    "AUTH2" => {
                        for m in masked.iter_mut().skip(i + 1).take(2) {
                            *m = true;
                        }
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }
    let parts: Vec<String> = args
        .iter()
        .zip(&masked)
        .map(|(a, &m)| if m { "***".to_string() } else { quote_arg(a) })
        .collect();
    drv_common::redact(&parts.join(" "))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn toks(line: &str) -> Vec<String> {
        tokenize(line)
            .unwrap()
            .into_iter()
            .map(|a| String::from_utf8(a).unwrap())
            .collect()
    }

    fn code(r: DriverResult<()>) -> &'static str {
        r.err().map(|e| e.code).unwrap_or("ok")
    }

    #[test]
    fn tokenizer_handles_quotes_and_escapes() {
        assert_eq!(toks("GET  user:1 "), ["GET", "user:1"]);
        assert_eq!(
            toks(r#"SET "key with space" 'it\'s'"#),
            ["SET", "key with space", "it's"]
        );
        assert_eq!(toks(r#"SET k "a\"b\\c\n""#), ["SET", "k", "a\"b\\c\n"]);
        assert_eq!(toks(r#"SET k 'no\nescape'"#), ["SET", "k", "no\\nescape"]);
        assert_eq!(toks(r#"GET pre"fix"'ed'"#), ["GET", "prefixed"]);
        assert_eq!(toks("HGET h \"\""), ["HGET", "h", ""]);
        assert_eq!(toks("PING\n"), ["PING"]);
        assert_eq!(toks("\n  PING"), ["PING"]);
        assert_eq!(toks("GET \"line1\nline2\""), ["GET", "line1\nline2"]);
        let raw = tokenize(r#"SET k "\xff\x00z\xZZ""#).unwrap();
        assert_eq!(raw[2], vec![0xff, 0x00, b'z', b'x', b'Z', b'Z']);
        assert_eq!(toks("SET 键 值"), ["SET", "键", "值"]);
    }

    #[test]
    fn tokenizer_rejects_bad_input() {
        for bad in [
            "",
            "   ",
            "GET \"open",
            "GET 'open",
            "GET \"esc\\",
            "GET a\nDEL a",
        ] {
            assert_eq!(
                tokenize(bad).unwrap_err().code,
                codes::INVALID_REQUEST,
                "{bad:?}"
            );
        }
    }

    #[test]
    fn hard_block_list_applies_regardless_of_read_only() {
        for line in [
            "KEYS *",
            "keys user:*",
            "FLUSHALL",
            "flushdb ASYNC",
            "SHUTDOWN NOSAVE",
            "DEBUG SLEEP 10",
            "MONITOR",
            "SYNC",
            "PSYNC ? -1",
            "REPLICAOF host 6379",
            "SLAVEOF NO ONE",
            "SCRIPT FLUSH",
            "function flush",
            "CLUSTER RESET HARD",
            "CLUSTER FAILOVER",
            "BLPOP q 0",
            "BRPOP q 0",
            "BLMOVE a b LEFT RIGHT 0",
            "BZPOPMIN z 0",
            "BZPOPMAX z 0",
            "BZMPOP 0 1 z MIN",
            "XREAD BLOCK 0 STREAMS s $",
            "XREADGROUP GROUP g c BLOCK 100 STREAMS s >",
            "SUBSCRIBE ch",
            "PSUBSCRIBE ch*",
            "WAIT 1 0",
            "SELECT 3",
            "MULTI",
            "AUTH user pw",
        ] {
            let args = tokenize(line).unwrap();
            assert_eq!(
                code(check_policy(&args, false, false)),
                codes::BLOCKED_BY_POLICY,
                "{line}"
            );
            assert_eq!(
                code(check_policy(&args, true, false)),
                codes::BLOCKED_BY_POLICY,
                "{line}"
            );
        }
        let err = check_policy(&tokenize("script flush").unwrap(), false, false).unwrap_err();
        assert!(err.message.contains("SCRIPT FLUSH"));
        // Non-blocking forms stay allowed.
        for line in [
            "XREAD COUNT 5 STREAMS s 0",
            "SCRIPT EXISTS abc",
            "CLUSTER INFO",
        ] {
            assert_eq!(
                code(check_policy(&tokenize(line).unwrap(), false, false)),
                "ok",
                "{line}"
            );
        }
    }

    #[test]
    fn read_only_allow_list() {
        for line in [
            "GET k",
            "mget a b",
            "STRLEN k",
            "GETRANGE k 0 10",
            "HGET h f",
            "HMGET h a b",
            "HGETALL h",
            "HLEN h",
            "HSCAN h 0",
            "LRANGE l 0 -1",
            "LLEN l",
            "LINDEX l 0",
            "SMEMBERS s",
            "SCARD s",
            "SSCAN s 0",
            "SISMEMBER s m",
            "ZRANGE z 0 -1 WITHSCORES",
            "ZCARD z",
            "ZSCORE z m",
            "ZSCAN z 0",
            "XRANGE s - +",
            "XLEN s",
            "TYPE k",
            "TTL k",
            "PTTL k",
            "EXISTS k",
            "SCAN 0 MATCH a:* COUNT 100",
            "DBSIZE",
            "INFO memory",
            "PING",
            "SLOWLOG GET 10",
            "slowlog len",
            "CLIENT LIST",
            "MEMORY USAGE k",
            "OBJECT ENCODING k",
            "CONFIG GET maxmemory",
            "ATELIER.BIGKEYS user:* 100 10",
            "atelier.bigkeys",
        ] {
            assert_eq!(
                code(check_policy(&tokenize(line).unwrap(), true, false)),
                "ok",
                "{line}"
            );
        }
        for line in [
            "SET k v",
            "DEL k",
            "HSET h f v",
            "EXPIRE k 10",
            "SLOWLOG RESET",
            "CLIENT KILL ID 1",
            "CONFIG SET maxmemory 1",
            "MEMORY PURGE",
            "OBJECT FREQ k",
            "SORT l STORE x",
        ] {
            let args = tokenize(line).unwrap();
            assert_eq!(
                code(check_policy(&args, true, false)),
                codes::READ_ONLY_VIOLATION,
                "{line}"
            );
            assert_eq!(code(check_policy(&args, false, false)), "ok", "{line}");
        }
    }

    #[test]
    fn scripts_and_functions_are_blocked_on_read_only_and_prod() {
        for line in [
            "EVAL \"return redis.call('FLUSHALL')\" 0",
            "evalsha abc 0",
            "EVAL_RO \"return 1\" 0",
            "EVALSHA_RO abc 0",
            "FCALL f 0",
            "FCALL_RO f 0",
            "SCRIPT LOAD \"return 1\"",
            "SCRIPT EXISTS abc",
            "FUNCTION LOAD x",
            "FUNCTION LIST",
        ] {
            let args = tokenize(line).unwrap();
            for (ro, prod) in [(true, false), (false, true), (true, true)] {
                assert_eq!(
                    code(check_policy(&args, ro, prod)),
                    codes::BLOCKED_BY_POLICY,
                    "{line} ro={ro} prod={prod}"
                );
            }
            assert_eq!(code(check_policy(&args, false, false)), "ok", "{line}");
        }
    }

    #[test]
    fn prod_allows_only_listed_commands() {
        for line in [
            "GET k",
            "SET k v EX 10",
            "DEL a b",
            "HSET h f v",
            "ZADD z 1 m",
            "XADD s * f v",
            "CONFIG GET maxmemory",
            "SLOWLOG RESET",
            "XINFO STREAM s",
            "ATELIER.BIGKEYS",
            "set k v",
        ] {
            assert_eq!(
                code(check_policy(&tokenize(line).unwrap(), false, true)),
                "ok",
                "{line}"
            );
        }
        for line in [
            "CONFIG SET dir /tmp",
            "CONFIG REWRITE",
            "CONFIG RESETSTAT",
            "ACL SETUSER bob on",
            "MODULE LOAD /tmp/x.so",
            "MIGRATE h 6379 k 0 5000",
            "RESTORE k 0 payload",
            "SWAPDB 0 1",
            "MOVE k 1",
            "SAVE",
            "BGSAVE",
            "CLIENT KILL ID 1",
            "CLIENT NO-EVICT on",
            "PUBLISH ch m",
            "SORT l STORE x",
            "OBJECT HELP",
            "XGROUP HELP",
            "CLUSTER INFO",
            "NOSUCHCOMMAND a b",
            "LATENCY RESET",
        ] {
            let e = check_policy(&tokenize(line).unwrap(), false, true).unwrap_err();
            assert_eq!(e.code, codes::BLOCKED_BY_POLICY, "{line}");
            assert!(e.message.contains("prod"), "{}", e.message);
        }
        // A read-only request on prod still reports the read-only violation for writes.
        assert_eq!(
            code(check_policy(&tokenize("SET k v").unwrap(), true, true)),
            codes::READ_ONLY_VIOLATION
        );
    }

    #[test]
    fn prod_env_names() {
        for env in ["prod", "PROD", " production ", "prd"] {
            assert!(is_prod_env(env), "{env}");
        }
        for env in ["dev", "staging", "test", "", "preprod"] {
            assert!(!is_prod_env(env), "{env}");
        }
    }

    #[test]
    fn bigkeys_arguments() {
        let p = |l: &str| parse_bigkeys(&tokenize(l).unwrap());
        assert_eq!(
            p("ATELIER.BIGKEYS").unwrap(),
            BigKeysArgs {
                pattern: b"*".to_vec(),
                max_keys: BIGKEYS_DEFAULT_MAX_KEYS,
                top_n: BIGKEYS_DEFAULT_TOP_N
            }
        );
        assert_eq!(
            p("ATELIER.BIGKEYS user:* 5000 20").unwrap(),
            BigKeysArgs {
                pattern: b"user:*".to_vec(),
                max_keys: 5000,
                top_n: 20
            }
        );
        assert_eq!(p("ATELIER.BIGKEYS \"\" 10").unwrap().pattern, b"*");
        for bad in [
            "ATELIER.BIGKEYS * 0",
            "ATELIER.BIGKEYS * -1",
            "ATELIER.BIGKEYS * x",
            "ATELIER.BIGKEYS * 2000000",
            "ATELIER.BIGKEYS * 10 0",
            "ATELIER.BIGKEYS * 10 1001",
            "ATELIER.BIGKEYS * 10 10 extra",
        ] {
            assert_eq!(p(bad).unwrap_err().code, codes::INVALID_REQUEST, "{bad}");
        }
    }

    #[test]
    fn display_masks_credentials() {
        let d = |l: &str| display_command(&tokenize(l).unwrap());
        for cmd in [
            "AUTH marker-user marker-pass",
            "HELLO 3 AUTH marker-user marker-pass SETNAME client",
        ] {
            assert!(!d(cmd).contains("marker-"));
        }
        assert_eq!(d("GET \"a b\""), "GET \"a b\"");
        assert_eq!(d("SET k \"\\xff\""), "SET k \"\\xff\"");
        assert_eq!(
            d("CONFIG SET requirepass hunter2 maxmemory 1"),
            "CONFIG SET requirepass *** maxmemory 1"
        );
        assert_eq!(
            d("ACL SETUSER bob on >hunter2 ~* +@all"),
            "ACL SETUSER bob on *** ~* +@all"
        );
        assert_eq!(
            d("MIGRATE h 6379 k 0 5000 AUTH2 bob hunter2 KEYS a"),
            "MIGRATE h 6379 k 0 5000 AUTH2 *** *** KEYS a"
        );
        assert!(!d("MIGRATE h 6379 k 0 5000 AUTH hunter2").contains("hunter2"));
    }
}
