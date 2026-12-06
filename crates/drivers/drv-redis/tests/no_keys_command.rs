//! Static red-line check (plan §3.9): the driver never issues the `KEYS` command. Keys are only
//! enumerated with SCAN; user command lines containing KEYS are hard-blocked by the policy.

const SOURCES: &[(&str, &str)] = &[
    ("lib.rs", include_str!("../src/lib.rs")),
    ("main.rs", include_str!("../src/main.rs")),
    ("command.rs", include_str!("../src/command.rs")),
    ("connect.rs", include_str!("../src/connect.rs")),
    ("introspect.rs", include_str!("../src/introspect.rs")),
    ("keys.rs", include_str!("../src/keys.rs")),
    ("query.rs", include_str!("../src/query.rs")),
    ("sessions.rs", include_str!("../src/sessions.rs")),
    ("value.rs", include_str!("../src/value.rs")),
];

/// Lowercase with all whitespace removed, so `cmd ( "KEYS" )` and `cmd("keys")` look alike.
fn normalize(src: &str) -> String {
    src.chars()
        .filter(|c| !c.is_whitespace())
        .flat_map(char::to_lowercase)
        .collect()
}

#[test]
fn every_source_file_is_scanned() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut on_disk: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".rs"))
        .collect();
    on_disk.sort();
    let mut listed: Vec<String> = SOURCES.iter().map(|(n, _)| n.to_string()).collect();
    listed.sort();
    assert_eq!(on_disk, listed, "add new source files to SOURCES");
}

#[test]
fn no_keys_command_call_in_sources() {
    let keys = ["k", "e", "y", "s"].concat();
    let forbidden = [
        format!("cmd(\"{keys}\""),
        format!("arg(\"{keys}\""),
        // The typed command traits expose a `.keys(pattern)` helper; the driver must not import them.
        "asynccommands".to_string(),
        "typedcommands".to_string(),
        "redis::commands".to_string(),
    ];
    for (name, src) in SOURCES {
        let norm = normalize(src);
        for f in &forbidden {
            assert!(
                !norm.contains(f.as_str()),
                "{name} contains forbidden `{f}`"
            );
        }
    }
}

#[test]
fn keys_is_hard_blocked_for_user_commands() {
    for line in ["KEYS *", "keys user:*", "KeYs \"*\""] {
        let args = drv_redis::command::tokenize(line).unwrap();
        for (read_only, prod) in [(false, false), (true, false), (false, true), (true, true)] {
            let e = drv_redis::command::check_policy(&args, read_only, prod).unwrap_err();
            assert_eq!(e.code, drv_common::codes::BLOCKED_BY_POLICY, "{line}");
        }
    }
}
