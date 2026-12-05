//! Red line (AGENTS.md §3, PLAN.md §2.1): `mod-db` must never depend on a database driver.
//! Engines live in `crates/drivers/drv-*` behind `atelier-db-proto`.

const MANIFEST: &str = include_str!("../Cargo.toml");

const FORBIDDEN: [&str; 11] = [
    "rusqlite",
    "libsqlite3-sys",
    "tokio-postgres",
    "postgres",
    "mysql_async",
    "mysql_common",
    "redis",
    "mongodb",
    "bson",
    "clickhouse",
    "drv-",
];

/// Dependency names declared in every `[*dependencies*]` table (incl. target-specific ones).
fn declared_dependencies() -> Vec<String> {
    let mut deps = Vec::new();
    let mut in_deps = false;
    for line in MANIFEST.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_deps = line
                .trim_matches(|c| c == '[' || c == ']')
                .ends_with("dependencies")
                || line.contains("dependencies.");
            if line.contains("dependencies.") {
                let name = line.rsplit("dependencies.").next().unwrap_or_default();
                deps.push(name.trim_end_matches(']').trim_matches('"').to_string());
            }
            continue;
        }
        if !in_deps || line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((key, _)) = line.split_once('=') {
            let key = key.trim().trim_matches('"');
            deps.push(key.split('.').next().unwrap_or(key).to_string());
        }
    }
    deps
}

#[test]
fn mod_db_declares_no_database_driver() {
    let deps = declared_dependencies();
    assert!(
        deps.iter().any(|d| d == "atelier-db-proto"),
        "parser sanity: {deps:?}"
    );
    for dep in &deps {
        let lower = dep.to_ascii_lowercase();
        for bad in FORBIDDEN {
            assert!(
                !lower.contains(bad),
                "mod-db must not depend on `{dep}` (matches `{bad}`); add engines as crates/drivers/drv-* sidecars"
            );
        }
    }
}

#[test]
fn mod_db_has_no_dev_or_build_driver_backdoor() {
    let lower = MANIFEST.to_ascii_lowercase();
    for bad in [
        "rusqlite",
        "tokio-postgres",
        "mysql_async",
        "mongodb",
        "redis =",
        "drv-sqlite",
    ] {
        let offending: Vec<&str> = lower
            .lines()
            .filter(|l| !l.trim_start().starts_with('#') && l.contains(bad))
            .collect();
        assert!(
            offending.is_empty(),
            "forbidden `{bad}` in mod-db Cargo.toml: {offending:?}"
        );
    }
}
