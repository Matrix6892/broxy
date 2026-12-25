//! Black-box contract. No vault, user configuration or live data.
use serde_json::{Value, json};
use std::{
    fs,
    process::{Command, Output},
};
use tempfile::TempDir;

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;
const TABLE: &[&str] = &["--key", "private_invoice", "--amount", "private_cents"];

fn run(args: &[&str], before: &[u8], after: &[u8]) -> Result<Output> {
    let dir = TempDir::new()?;
    fs::write(dir.path().join("private_before"), before)?;
    fs::write(dir.path().join("private_after"), after)?;
    let out = Command::new(env!("CARGO_BIN_EXE_broxy"))
        .env_clear()
        .env("HOME", dir.path())
        .env("BROXY_FEEDBACK", "0")
        .env("BROXY_AGENT", "1")
        .current_dir(dir.path())
        .arg("reconcile")
        .args(args)
        .args(["private_before", "private_after"])
        .output()?;
    for channel in [&out.stdout, &out.stderr] {
        assert!(!String::from_utf8_lossy(channel).contains("private_"));
    }
    Ok(out)
}

fn report(output: &Output, code: i32) -> Result<Value> {
    assert_eq!(output.status.code(), Some(code));
    assert!(output.stderr.is_empty());
    assert!(output.stdout.len() <= 2048);
    Ok(serde_json::from_slice(&output.stdout)?)
}

#[test]
fn keyed_rows_compare_all_fields_and_pair_only_unique_keys() -> Result {
    let before = br#"[
        {"private_invoice":"private_u","private_cents":9007199254740993,"x":null},
        {"private_invoice":"private_v","private_cents":78},
        {"private_invoice":"private_w","private_cents":11},
        {"private_invoice":"private_x","private_cents":44}
    ]"#;
    let after = br#"{"private_cents":78,"private_invoice":"private_v"}
{"private_invoice":"private_u","private_cents":9007199254740992,"x":null}
{"private_invoice":"private_y","private_cents":77}
{"private_invoice":"private_w","private_cents":11,"x":null}
"#;
    let output = run(TABLE, before, after)?;
    assert_eq!(
        report(&output, 1)?,
        json!({
            "schema":"broxy.reconcile.v1", "verdict":"different",
            "before_rows":4, "after_rows":4, "matched":1, "changed":2,
            "before_only":1, "after_only":1, "before_duplicates":0,
            "after_duplicates":0, "ambiguous_keys":0,
            "amounts":{"mismatches":1,"net_delta_minor":"-1"},
            "samples":[
                {"kind":"changed","before":[1],"after":[2]},
                {"kind":"changed","before":[3],"after":[4]},
                {"kind":"before_only","before":[4],"after":[]},
                {"kind":"after_only","before":[],"after":[3]}
            ], "omitted":0
        })
    );
    Ok(())
}

#[test]
fn equal_reorders_and_identical_duplicates_are_distinct_outcomes() -> Result {
    let equal = run(&[], br#"["private_A",7,"7"]"#, b"7\n\"7\"\n\"private_A\"\n")?;
    let json = report(&equal, 0)?;
    assert_eq!(json["matched"], 3);
    assert_eq!(json["verdict"], "equal");
    assert!(json.get("amounts").is_none());
    let ids = br#"[1,2,1,1]"#;
    let out = run(&[], ids, ids)?;
    let json = report(&out, 1)?;
    assert_eq!(json["verdict"], "ambiguous");
    assert_eq!(json["matched"], 1);
    assert_eq!(json["before_duplicates"], 2);
    assert_eq!(json["after_duplicates"], 2);
    assert_eq!(json["ambiguous_keys"], 1);
    assert_eq!(
        json["samples"],
        json!([{"kind":"ambiguous","before":[1,3],"after":[1,3]}])
    );
    Ok(())
}

#[test]
fn ids_are_literal_and_reports_do_not_reveal_key_sort_order() -> Result {
    let a = run(&[], br#"["Z","case","id ",7]"#, br#"["A","Case","id","7"]"#)?;
    let b = run(&[], br#"["A","Case","id","7"]"#, br#"["Z","case","id ",7]"#)?;
    let result = report(&a, 1)?;
    assert_eq!(result["matched"], 0);
    assert_eq!(result["before_only"], 4);
    assert_eq!(result["after_only"], 4);
    assert_eq!(a.stdout, b.stdout);
    let literal = br#"["$(private_command)","{{ref:private_id}}","\u0061"]"#;
    let decoded = br#"["a","{{ref:private_id}}","$(private_command)"]"#;
    assert_eq!(report(&run(&[], literal, decoded)?, 0)?["matched"], 3);
    Ok(())
}

#[test]
fn reject_invalid_rows_even_when_both_inputs_are_identical() -> Result {
    for invalid in [
        "",
        "[]",
        "null",
        "{}",
        "false",
        r#"["  "]"#,
        "[1.0]",
        "[1e0]",
        "[9223372036854775808]",
        "[-9223372036854775809]",
        "[1]\n[2]",
        "1\n\n2",
    ] {
        let out = run(&[], invalid.as_bytes(), invalid.as_bytes())?;
        assert_eq!(out.status.code(), Some(2));
        assert!(out.stdout.is_empty());
        assert!(!out.stderr.is_empty());
    }
    Ok(())
}

#[test]
fn reject_ambiguous_schema_duplicate_fields_and_lossy_non_key_values() -> Result {
    let good = br#"[{"private_invoice":"private_ok","private_cents":0}]"#;
    for row in [
        r#"{"private_invoice":"u","private_cents":0,"private_\u0069nvoice":"v"}"#,
        r#"{"private_invoice":"u","private_cents":0,"x":1,"\u0078":2}"#,
        r#"{"private_invoice":"u","private_cents":0,"x":{"v":1,"v":2}}"#,
        r#"{"private_invoice":"u","private_cents":0,"x":[1]}"#,
        r#"{"private_invoice":"u","private_cents":0,"x":9223372036854775808}"#,
        r#"{"private_invoice":"u","private_cents":0,"x":9007199254740993.0}"#,
        r#"{"private_invoice":true,"private_cents":0}"#,
        r#"{"private_invoice":null,"private_cents":0}"#,
        r#"{"private_cents":0}"#,
        r#"{"private_invoice":"u"}"#,
        r#"{"private_invoice":"u","private_cents":"1"}"#,
        r#"{"private_invoice":"u","private_cents":-0}"#,
        r#"{"private_invoice":"u","private_cents":1.2}"#,
        r#"{"private_invoice":"u","private_cents":0} broken"#,
    ] {
        let invalid = format!("{row}\n{{\"private_invoice\":\"v\",\"private_cents\":1}}");
        for (left, right) in [
            (invalid.as_bytes(), good.as_slice()),
            (good.as_slice(), invalid.as_bytes()),
        ] {
            let out = run(TABLE, left, right)?;
            assert_eq!(out.status.code(), Some(2));
            assert!(out.stdout.is_empty());
        }
    }
    for flags in [
        &["--key", "private_invoice", "--amount", "private_invoice"][..],
        &["--amount", "private_cents"],
        &["--key", " "],
        &["--key", "private_invoice", "--key", "private_invoice"],
        &["--raw"],
        &["--query", "private_code"],
    ] {
        let out = run(flags, good, good)?;
        assert_eq!(out.status.code(), Some(2));
        assert!(out.stdout.is_empty());
    }
    Ok(())
}

#[test]
fn repeated_ids_are_never_paired_and_money_is_checked() -> Result {
    let min = br#"[{"private_invoice":1,"private_cents":-9223372036854775808}]"#;
    let max = br#"[{"private_invoice":1,"private_cents":9223372036854775807}]"#;
    let zero = br#"[{"private_invoice":1,"private_cents":0}]"#;
    let amounts = &report(&run(TABLE, zero, min)?, 1)?["amounts"];
    assert_eq!(amounts["net_delta_minor"], "-9223372036854775808");
    for pair in [
        (min.as_slice(), max.as_slice()),
        (min.as_slice(), zero.as_slice()),
    ] {
        let out = run(TABLE, pair.0, pair.1)?;
        assert_eq!(out.status.code(), Some(2));
        assert!(out.stdout.is_empty());
        assert_eq!(out.stderr, b"broxy: amount overflow\n");
    }
    let twice =
        br#"[{"private_invoice":1,"private_cents":1},{"private_invoice":1,"private_cents":2},
                    {"private_invoice":2,"private_cents":7}]"#;
    let once =
        br#"[{"private_invoice":2,"private_cents":4},{"private_invoice":1,"private_cents":1}]"#;
    let json = report(&run(TABLE, twice, once)?, 1)?;
    assert_eq!(json["ambiguous_keys"], 1);
    assert_eq!(json["matched"], 0);
    assert_eq!(json["changed"], 1);
    assert_eq!(
        json["amounts"],
        json!({"mismatches":1,"net_delta_minor":"-3"})
    );
    Ok(())
}

#[test]
fn exact_boundaries_and_bounded_samples_preserve_full_counts() -> Result {
    let list = serde_json::to_vec(&(0..8192).collect::<Vec<_>>())?;
    let other = serde_json::to_vec(&(8192..16384).collect::<Vec<_>>())?;
    let out = run(&[], &list, &other)?;
    let json = report(&out, 1)?;
    assert_eq!(json["before_only"], 8192);
    assert_eq!(json["after_only"], 8192);
    assert_eq!(json["omitted"], 16384 - 16);
    assert_eq!(json["samples"][15]["before"], json!([16]));
    assert_eq!(out.stdout, run(&[], &list, &other)?.stdout);
    let too_many = serde_json::to_vec(&(0..8193).collect::<Vec<_>>())?;
    let mut exact = list;
    exact.resize(4 * 1024 * 1024, b' ');
    assert_eq!(report(&run(&[], &exact, &exact)?, 0)?["matched"], 8192);
    exact.push(b' ');
    for bad in [exact, too_many, b"1\n2\n\xff".to_vec()] {
        let out = run(&[], &bad, &other)?;
        assert_eq!(out.status.code(), Some(2));
        assert!(out.stdout.is_empty());
    }
    Ok(())
}

#[test]
fn synthetic_manifest_volume() -> Result {
    let manifest = |changed| {
        let mut bytes = Vec::new();
        for i in 0..4096 {
            let digest = if changed && i == 2026 { 65535 } else { i };
            let line = format!("{{\"id\":{i},\"digest\":\"{digest:064x}\"}}\n");
            bytes.extend_from_slice(line.as_bytes());
        }
        bytes
    };
    let (before, after) = (manifest(false), manifest(true));
    let out = run(&["--key", "id"], &before, &after)?;
    let json = report(&out, 1)?;
    assert_eq!(json["matched"], 4095);
    assert_eq!(json["changed"], 1);
    assert_eq!(
        json["samples"],
        json!([{"kind":"changed","before":[2027],"after":[2027]}])
    );
    let input_bytes = before.len() + after.len();
    assert!(out.stdout.len() * 1000 < input_bytes);
    println!(
        "input_bytes={input_bytes} stdout_bytes={}",
        out.stdout.len()
    );
    Ok(())
}

#[test]
fn field_limits_and_missing_files_are_closed_errors() -> Result {
    let record = |columns| {
        let fields: Vec<_> = (0..columns).map(|n| format!("\"f{n}\":{n}")).collect();
        format!("{{{}}}", fields.join(","))
    };
    let full = record(32);
    let over = record(33);
    let args = &["--key", "f0"];
    assert_eq!(
        report(&run(args, full.as_bytes(), full.as_bytes())?, 0)?["matched"],
        1
    );
    let out = run(args, full.as_bytes(), over.as_bytes())?;
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let dir = TempDir::new()?;
    let missing = Command::new(env!("CARGO_BIN_EXE_broxy"))
        .env_clear()
        .current_dir(dir.path())
        .args(["reconcile", "private_missing", "private_file"])
        .output()?;
    assert_eq!(missing.status.code(), Some(2));
    assert_eq!(missing.stderr, b"broxy: reconcile input unavailable\n");
    assert!(missing.stdout.is_empty());
    Ok(())
}

#[test]
fn sums_distinguish_missing_pairs_cancellation_and_aggregate_overflow() -> Result {
    let records = |a: i64, b: i64| {
        json!([{"private_invoice":1,"private_cents":a},{"private_invoice":2,"private_cents":b}])
            .to_string()
    };
    let zero = records(0, 0);
    let other = br#"{"private_invoice":3,"private_cents":5}"#;
    let absent = report(&run(TABLE, zero.as_bytes(), other)?, 1)?;
    assert_eq!(
        absent["amounts"],
        json!({"mismatches":0,"net_delta_minor":null})
    );
    let balanced = records(42, -42);
    let cancels = report(&run(TABLE, zero.as_bytes(), balanced.as_bytes())?, 1)?;
    assert_eq!(
        cancels["amounts"],
        json!({"mismatches":2,"net_delta_minor":"0"})
    );
    assert_eq!(cancels["changed"], 2);
    let overflow = records(i64::MAX, 1);
    let out = run(TABLE, zero.as_bytes(), overflow.as_bytes())?;
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(out.stderr, b"broxy: amount overflow\n");
    assert!(out.stdout.is_empty());
    Ok(())
}
