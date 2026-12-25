//! Exercise only a self-generated batch. No listener or sidecar is started.
use serde_json::Value;
use std::{error::Error, process::Command};

type TestResult = Result<(), Box<dyn Error>>;

#[test]
fn blocked_batch_has_no_false_successes() -> TestResult {
    let output = Command::new(env!("CARGO_BIN_EXE_visual-lab"))
        .args(["--socket", "/dev/null/missing.sock", "--rounds", "2"])
        .output()?;
    assert!(output.status.success() && output.stderr.is_empty());
    let json: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(json.pointer("/pages").ok_or("missing metric")?, 16);
    assert_eq!(json.pointer("/blocked").ok_or("missing metric")?, 16);
    assert_eq!(json.pointer("/protected").ok_or("missing metric")?, 0);
    assert_eq!(json.pointer("/guard_block").ok_or("missing metric")?, 2);
    assert_eq!(
        json.pointer("/guard_reasons/gate2_marker")
            .ok_or("missing metric")?,
        2
    );
    assert_eq!(
        json.pointer("/guard_reasons/actor_error")
            .ok_or("missing metric")?,
        0
    );
    assert_eq!(json.pointer("/ocr_block").ok_or("missing metric")?, 2);
    assert_eq!(json.pointer("/residue_block").ok_or("missing metric")?, 12);
    assert_eq!(json.pointer("/cpu/pixel_hits").ok_or("missing metric")?, 14);
    assert_eq!(json.pointer("/cpu/tile_hits").ok_or("missing metric")?, 12);
    assert_eq!(
        json.pointer("/restoration/byte_exact")
            .ok_or("missing metric")?,
        0
    );
    assert_eq!(
        json.pointer("/latency_ns/total/n")
            .ok_or("missing metric")?,
        16
    );
    Ok(())
}

#[test]
fn arbitrary_inputs_and_ambiguous_options_are_rejected() -> TestResult {
    for args in [
        ["--input", "dummy.pgm"],
        ["--rounds", "0"],
        ["--rounds", "65"],
        ["--socket", "/dev/null"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_visual-lab"))
            .args(["--socket", "/dev/null"])
            .args(args)
            .output()?;
        assert!(!output.status.success());
        assert!(output.stdout == b"{\"error\":\"Usage\"}\n");
    }
    Ok(())
}

#[test]
#[ignore = "requires an explicitly supplied local Gate 2 v1 socket accepting the synthetic scan"]
fn two_live_gates_and_local_recovery() -> TestResult {
    let socket = std::env::var_os("VISUAL_LAB_TEST_SOCKET").ok_or("socket required")?;
    let output = Command::new(env!("CARGO_BIN_EXE_visual-lab"))
        .arg("--socket")
        .arg(socket)
        .args(["--rounds", "1"])
        .output()?;
    assert!(output.status.success() && output.stderr.is_empty());
    let json: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(json.pointer("/protected").ok_or("missing metric")?, 1);
    assert_eq!(json.pointer("/blocked").ok_or("missing metric")?, 7);
    assert_eq!(
        json.pointer("/verified_substitutions")
            .ok_or("missing metric")?,
        1
    );
    assert_eq!(
        json.pointer("/restoration/byte_exact")
            .ok_or("missing metric")?,
        1
    );
    assert_eq!(
        json.pointer("/restoration/reply_exact")
            .ok_or("missing metric")?,
        1
    );
    assert_eq!(
        json.pointer("/restoration/vault_burned")
            .ok_or("missing metric")?,
        1
    );
    Ok(())
}
