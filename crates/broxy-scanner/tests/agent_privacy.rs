use broxy_scanner::{
    RehydratePolicy, ScanPolicy, ScannerEngine, StreamScanner, redact_text, rehydrate_text,
};
use broxy_vault::{Vault, VaultConfig};
use std::error::Error;

#[test]
fn roots_and_prompts_are_irreversible_across_frames() -> Result<(), Box<dyn Error>> {
    let engine = ScannerEngine::new()?;
    let policy = ScanPolicy::default();
    let mut vault = Vault::new(VaultConfig::default())?;
    let root = "/srv/agents/fixture-home/.t3-vint/projects/проект-42";
    for offset in [0, 191, 240, 253, 256, 489] {
        let pad = ".".repeat(offset);
        let input = format!(
            "{pad}\nuser_42@node-1:~/src\n{{\"cwd\":\"{root}/src/main.rs:27\"}}\n/srv/agents/fixture-home/cache\n{pad}"
        );
        let expected = format!(
            "{pad}\n$USER@$HOST:~/src\n{{\"cwd\":\"$REPO/src/main.rs:27\"}}\n$HOME/cache\n{pad}"
        );
        let whole = redact_text(&engine, &policy, &mut vault, &input, 1)?;
        assert_eq!(whole, expected);
        assert_eq!(
            rehydrate_text(RehydratePolicy::CleanOnly, &mut vault, &whole, 2)?,
            expected
        );
        let mut stream = StreamScanner::new();
        let mut actual = String::new();
        let mut store = |kind, bytes: &[u8]| vault.put(kind, bytes, 1);
        for byte in input.as_bytes().chunks(1) {
            actual.push_str(&stream.push_bytes(byte, &engine, &policy, &mut store)?);
        }
        actual.push_str(&stream.flush(&engine, &policy, &mut store)?);
        assert_eq!(actual, expected);
    }
    Ok(())
}

#[test]
fn preserve_addresses_versions_and_nearby_paths() -> Result<(), Box<dyn Error>> {
    let engine = ScannerEngine::new()?;
    let mut vault = Vault::new(VaultConfig::default())?;
    let text = "git@example.com:team/project a@b.org alice@node:443 src/foo.rs:15 v1.2.3 /srv/agents-extra/a";
    assert_eq!(
        redact_text(&engine, &ScanPolicy::default(), &mut vault, text, 1)?,
        text
    );
    Ok(())
}

#[test]
fn project_identity_takes_precedence_over_nested_identifiers() -> Result<(), Box<dyn Error>> {
    let engine = ScannerEngine::new()?;
    let mut vault = Vault::new(VaultConfig::default())?;
    for name in [
        "0123456789abcdef0123456789abcdef01234567",
        "demo+tools",
        "demo@org",
        "demo tests",
    ] {
        let input = format!(r#""/srv/agents/user/.t3-vint/projects/{name}/src/lib.rs""#);
        let result = redact_text(&engine, &ScanPolicy::default(), &mut vault, &input, 1)?;
        assert_eq!(result, r#""$REPO/src/lib.rs""#);
    }
    Ok(())
}
