//! The same date in two files is recoverable. A duplicate in one map is not.
use super::{Result, Value, archive, cli, fs, report, state};
use std::{os::unix::fs::PermissionsExt, path::Path};

fn seed(dir: &Path) -> Result<(u64, String)> {
    let run = cli(dir)
        .env("BROXY_EFFICIENCY_PURPOSE", "retry")
        .env("BROXY_EFFICIENCY_REASON", "wrong_request")
        .args(["run", "--", "printf", "fixture"])
        .output()?;
    assert!(run.status.success());
    let step = cli(dir)
        .args(["feedback", "step", "--case", "first_pass"])
        .output()?;
    assert!(step.status.success());
    let now = report(dir)?["utc_day"].as_u64().ok_or("missing day")?;
    let data: Value = serde_json::from_slice(&fs::read(state(dir))?)?;
    Ok((now, data[now.to_string()].to_string()))
}

fn seed_with_failure(dir: &Path) -> Result<(u64, String)> {
    let _ = seed(dir)?;
    fs::write(dir.join("bad_json"), r#"{"token":NaN}"#)?;
    assert_eq!(
        cli(dir).args(["run", "--", "cat", "bad_json"]).output()?.status.code(),
        Some(2)
    );
    let now = report(dir)?["utc_day"].as_u64().ok_or("missing day")?;
    let data: Value = serde_json::from_slice(&fs::read(state(dir))?)?;
    Ok((now, data[now.to_string()].to_string()))
}

fn damaged_rows(day: u64, row: &str) -> Result<Vec<String>> {
    let source: Value = serde_json::from_str(row)?;
    let operation = format!(r#""run":{}"#, source["operations"]["run"]);
    let mut cases = vec![format!(r#"{{"{day}":{row},"{day}":{row}}}"#)];
    for (needle, repeated) in [
        (operation.as_str(), format!("{operation},{operation}")),
        (
            r#""first_pass":1"#,
            r#""first_pass":7,"first_\u0070ass":1"#.to_owned(),
        ),
        (
            r#""wrong_request":1"#,
            r#""wrong_request":7,"wrong_request":1"#.to_owned(),
        ),
        (
            r#""failure_reasons":{"malformed_json":1}"#,
            r#""failure_reasons":{"malformed_json":7,"malformed_json":1}"#.to_owned(),
        ),
        (
            r#""child_zero_failure_reasons":{"malformed_json":1}"#,
            r#""child_zero_failure_reasons":{"malformed_json":7,"malformed_json":1}"#.to_owned(),
        ),
    ] {
        let corrupt = row.replacen(needle, &repeated, 1);
        assert_ne!(row, corrupt);
        cases.push(format!(r#"{{"{day}":{corrupt}}}"#));
    }
    Ok(cases)
}

fn reject_pair(dir: &Path, active: &str, past: &str) -> Result {
    let hot = state(dir);
    let cold = archive(dir);
    fs::write(&hot, active)?;
    fs::write(&cold, past)?;
    fs::set_permissions(&cold, fs::Permissions::from_mode(0o600))?;
    for args in [
        &["feedback", "efficiency"][..],
        &["feedback", "step", "--case", "first_pass"],
    ] {
        let out = cli(dir).args(args).output()?;
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(out.stdout.is_empty());
        assert_eq!(fs::read_to_string(&hot)?, active);
        assert_eq!(fs::read_to_string(&cold)?, past);
    }
    let run = cli(dir)
        .args(["run", "--", "sh", "-c", "printf x >> effects; exit 17"])
        .output()?;
    assert_eq!(run.status.code(), Some(17));
    assert_eq!(fs::read(dir.join("effects"))?, b"x");
    fs::remove_file(dir.join("effects"))?;
    assert_eq!(fs::read_to_string(&cold)?, past);
    Ok(())
}

#[test]
fn duplicate_day_operation_step_and_reason_are_rejected_in_each_file() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let (now, row) = seed_with_failure(dir)?;
    let good = format!(r#"{{"{now}":{row}}}"#);
    for broken in damaged_rows(now, &row)? {
        reject_pair(dir, &broken, "{}")?;
        assert_eq!(fs::read_to_string(state(dir))?, broken);
    }
    for broken in damaged_rows(now - 1, &row)? {
        reject_pair(dir, &good, &broken)?;
        reject_pair(dir, "{}", &broken)?;
        assert_eq!(fs::read_to_string(state(dir))?, "{}");
    }
    Ok(())
}

#[test]
fn duplicate_usage_fields_in_a_packed_legacy_day_are_rejected() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let (now, _) = seed(dir)?;
    let path = state(dir).with_file_name(concat!(env!("CARGO_PKG_VERSION"), "-impact1.json"));
    let row = r#"[[0,0,0,0,0,0,0,0],{},{},{"run":[7,0,0],"run":[1,0,0]}]"#;
    let broken = format!(r#"{{"{now}":{row}}}"#);
    fs::write(&path, &broken)?;
    let out = cli(dir).args(["feedback", "report"]).output()?;
    assert_eq!(out.status.code(), Some(2));
    let command = cli(dir).args(["run", "--", "true"]).output()?;
    assert!(command.status.success());
    assert_eq!(fs::read_to_string(path)?, broken);
    assert_eq!(report(dir)?["last_7_days"]["metrics"]["pairs"]["calls"], 2);
    Ok(())
}
