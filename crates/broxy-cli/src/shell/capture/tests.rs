use super::*;
use proptest::prelude::*;
use std::io::Cursor;

#[test]
fn truncation_drains_and_validates_the_omitted_suffix() -> io::Result<()> {
    let mut input = "ok\n".repeat(LIMIT / 3 + 100).into_bytes();
    let captured = drain(Cursor::new(&input), None)?.expect("UTF-8 fixture");
    assert!(captured.truncated && captured.text.len() <= LIMIT && captured.text.ends_with('\n'));
    let at = u64::try_from(input.len()).expect("fixture offset");
    input.push(0xff);
    assert_eq!(drain(Cursor::new(input), None)?.err(), Some(at));
    let first = Cursor::new(b"abc\xe7");
    let next = Cursor::new(b"\x8c\xab");
    let small = drain(first.chain(next), None)?.expect("UTF-8");
    assert_eq!((small.text.as_str(), small.truncated), ("abc猫", false));
    Ok(())
}

#[test]
fn raw_json_crosses_read_boundaries_without_losing_field_roles() -> io::Result<()> {
    for padding in [0, 255, 257, 8192, 16385, 65536] {
        let json = format!(
            r#"{{"message":"{}","content":"{{\"token\":\"z91\"}}"}}"#,
            ".".repeat(padding)
        );
        let (left, right) = json.as_bytes().split_at(json.len() - 6);
        let mut out = String::new();
        pump(Cursor::new(left).chain(Cursor::new(right)), None, |s| {
            out.push_str(&s)
        })?;
        assert!(!out.contains("z91") && out.contains("{{ref:sec_"));
        assert!(serde_json::from_str::<serde_json::Value>(&out).is_ok());
    }
    Ok(())
}

#[test]
fn mixed_documents_ignore_pipe_splits() -> io::Result<()> {
    let input =
        "INFO start\n{\n\"nested\":[{\"clientSecret\":\"aQ7\",\n\"status\":503}]\n}\r\nWARN end\n";
    for cut in 0..=input.len() {
        let (left, right) = input.as_bytes().split_at(cut);
        let mut out = String::new();
        pump(Cursor::new(left).chain(Cursor::new(right)), None, |s| {
            out.push_str(&s)
        })?;
        assert!(
            !out.contains("aQ7") && out.contains("{{ref:sec_"),
            "split at {cut}"
        );
        assert!(out.starts_with("INFO start\n") && out.ends_with("\r\nWARN end\n"));
        assert!(out.contains("503"));
    }
    Ok(())
}

#[test]
fn a_broken_credential_is_not_plain_text() -> io::Result<()> {
    for suffix in ["", "\n]", ",\n"] {
        let src = format!("WARN\n{{\"clientSecret\":\"mQ7\"{suffix}");
        let mut out = String::new();
        let result = pump(Cursor::new(src), None, |s| out.push_str(&s));
        assert!(result.is_err() && !out.contains("mQ7"));
    }
    let mut out = String::new();
    pump(Cursor::new("[INFO] progress ["), None, |s| out.push_str(&s))?;
    assert_eq!(out, "[INFO] progress [");
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]
    #[test]
    fn pipe_preserves_interleaved_writes(streams in prop::collection::vec(any::<bool>(), 0..30), status in 0..64u8) {
        let mut script = String::new();
        let mut expected = String::new();
        for (i, stderr) in streams.iter().enumerate() {
            let fd = if *stderr { 2 } else { 1 };
            script.push_str(&format!("printf 'r{i} ' >&{fd}; "));
            expected.push_str(&format!("r{i} "));
        }
        script.push_str(&format!("exit {status}"));
        let mut child = Command::new("sh");
        child.args(["-c", &script]);
        let mut terminal = crate::shell::io::ShellIo::new(io::sink(), io::sink());
        let output = run(child, None, &mut terminal, OutputMode::Default)
            .map_err(TestCaseError::fail)?;
        prop_assert_eq!(output.code, status);
        prop_assert_eq!(output.text, expected);
        prop_assert!(!output.truncated);
    }
}
