use broxy_ops::{FormatKind, ValidationReport, validate_syntax};
use std::process::Command;

#[test]
fn sql_dialect_contracts() -> Result<(), Box<dyn std::error::Error>> {
    let mut failures = Vec::new();
    for line in include_str!("conformance/sql.tsv")
        .lines()
        .filter(|s| !s.starts_with('#'))
    {
        let (_, rest) = line.split_once('\t').ok_or("missing oracle")?;
        let (verdict, sql) = rest.split_once('\t').ok_or("missing SQL")?;
        let actual = validate_syntax(FormatKind::Sql, sql);
        if actual.is_valid() != (verdict == "ok") {
            failures.push(format!("{verdict} {sql} => {actual:?}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    Ok(())
}

#[test]
fn json_bom_and_recursion_boundary() {
    for (input, valid) in [
        ("\u{feff}{\"key\":1}", true),
        ("\u{feff}\u{feff}{}", false),
        (" \u{feff}{}", false),
        ("\"\u{feff}\"", true),
        ("\u{feff}", false),
    ] {
        assert_eq!(
            validate_syntax(FormatKind::Json, input).is_valid(),
            valid,
            "{input:?}"
        );
    }
    for depth in [127, 128, 129] {
        let input = format!("{}0{}", "[".repeat(depth), "]".repeat(depth));
        match validate_syntax(FormatKind::Json, &input) {
            ValidationReport::Valid { .. } => assert!(depth < 128),
            ValidationReport::Invalid { error, .. } => {
                assert!(depth >= 128 && error.contains("recursion limit"), "{error}");
            }
        }
    }
}

#[test]
fn live_dialect_oracles() -> Result<(), Box<dyn std::error::Error>> {
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/conformance/oracles.py");
    let output = Command::new("uv")
        .args(["run", "--offline", "--no-project", "python3", script])
        .output()?;
    let summary = std::str::from_utf8(&output.stderr)?;
    assert!(output.status.success(), "{summary}");
    let mut count = 0;
    for line in std::str::from_utf8(&output.stdout)?.lines() {
        let (oracle, format, bytes, expected): (String, String, Vec<u8>, bool) =
            serde_json::from_str(line)?;
        let kind = FormatKind::parse(&format)?;
        // The CLI enforces UTF-8 before passing a &str to the domain validator.
        let actual = std::str::from_utf8(&bytes).map(|s| validate_syntax(kind, s));
        assert_eq!(
            actual.is_ok_and(|v| v.is_valid()),
            expected,
            "{oracle}: {:?}",
            String::from_utf8_lossy(&bytes)
        );
        count += 1;
    }
    assert!(count > 0, "empty oracle output");
    eprint!("{summary}");
    Ok(())
}

#[test]
fn wave3_sql_schema_alias_and_literal_contracts() {
    for (sql, expected) in [
        ("CREATE SCHEMA user", false),
        ("CREATE SCHEMA localtimestamp", false),
        ("CREATE SCHEMA column", false),
        ("CREATE SCHEMA deferrable", false),
        ("CREATE SCHEMA initially", false),
        ("CREATE SCHEMA system_user", false),
        ("CREATE SCHEMA \"user\"", true),
        ("CREATE SCHEMA \"column\"", true),
        ("CREATE SCHEMA IF NOT EXISTS audit", true),
        ("CREATE SCHEMA AUTHORIZATION CURRENT_USER", true),
        ("CREATE SCHEMA AUTHORIZATION CURRENT_ROLE", true),
        ("CREATE SCHEMA AUTHORIZATION SESSION_USER", true),
        ("CREATE SCHEMA AUTHORIZATION USER", false),
        ("CREATE SCHEMA AUTHORIZATION NONE", false),
        ("CREATE SCHEMA AUTHORIZATION \"none\"", false),
        ("CREATE SCHEMA AUTHORIZATION \"NONE\"", true),
        ("CREATE SCHEMA AUTHORIZATION \"\"", false),
        ("CREATE SCHEMA AUTHORIZATION \"user\"", true),
        ("CREATE SCHEMA \"none\"", true),
        ("CREATE SCHEMA \"\"", false),
        ("CREATE SCHEMA [audit]", false),
        ("CREATE SCHEMA []", false),
        ("CREATE SCHEMA `audit`", false),
        ("PRAGMA U&\"cache_size\"", false),
        ("CREATE TABLE U&\"\" (id int)", false),
        ("SELECT u&\"bit\\mask\" FROM (SELECT 3 AS u, 1 AS \"bit\\mask\")", true),
        ("SELECT u&\"a\\b\" FROM t", true),
        ("DROP SCHEMA IF", true),
        ("DROP SCHEMA if", true),
        ("DROP SCHEMA IF EXISTS audit", true),
        ("DROP SCHEMA [audit]", false),
        ("DROP SCHEMA \"\"", false),
        ("DROP SCHEMA column", false),
        ("DROP SCHEMA \"column\"", true),
        ("SELECT 1 FROM (SELECT 1)(col)", false),
        ("SELECT 1 FROM (SELECT 1) t(col)", true),
        ("SELECT 1 FROM (SELECT 1) AS t(col)", true),
        ("SELECT 1 AS left", true),
        ("UPDATE t AS table SET id = 1", false),
        ("UPDATE t AS \"table\" SET id = 1", true),
        ("SELECT 1 FETCH FIRST ROW ONLY OFFSET 1 ROW", true),
        ("SELECT 0b10_01, 0o7_55", true),
        ("PRAGMA cache_size = 0b10", false),
        ("PRAGMA journal_mode = 'WAL'\n'extra'", false),
        ("SELECT 1 WHERE 'a' /*line\nbreak*/ 'b'", false),
        ("SELECT E'a'\n'\\uZZZZ'", false),
        ("SELECT 'ab' 'cd'", false),
    ] {
        assert_eq!(
            validate_syntax(FormatKind::Sql, sql).is_valid(),
            expected,
            "SQL case: {sql:?}"
        );
    }
}
