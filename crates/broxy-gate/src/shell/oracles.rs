use super::process::{Result, checked, diagnostic};
use std::{
    fs,
    io::ErrorKind,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::{Command, Output},
};

pub struct OracleDir(PathBuf);

impl OracleDir {
    pub fn new(root: &Path) -> Result<Self> {
        let parent = root.parent().ok_or("missing scratch parent")?;
        let base = root
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or("invalid scratch dir name")?;
        let path = parent.join(format!("{base}-oracles"));
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    pub fn clean(mut self) -> Result<()> {
        let path = std::mem::take(&mut self.0);
        fs::remove_dir_all(path)?;
        Ok(())
    }
}

impl Drop for OracleDir {
    fn drop(&mut self) {
        if !self.0.as_os_str().is_empty()
            && let Err(e) = fs::remove_dir_all(&self.0)
        {
            eprintln!("oracle dir cleanup: {e}");
        }
    }
}

fn broxy(root: &Path, oracle_dir: &Path) -> Command {
    let mut cmd = Command::new(root.join("target/debug/broxy"));
    cmd.current_dir(oracle_dir)
        .env_remove("BROXY_SESSION_ID")
        .env_remove("BROXY_SESSION_FILE")
        .env("XDG_RUNTIME_DIR", oracle_dir);
    cmd
}
fn uv(oracle_dir: &Path) -> Command {
    let mut cmd = Command::new("uv");
    cmd.current_dir(oracle_dir)
        .arg("--no-config")
        .env_remove("UV_CONFIG_FILE")
        .env_remove("UV_PROJECT")
        .env_remove("UV_ENV_FILE")
        .env_remove("UV_PROJECT_ENVIRONMENT")
        .env_remove("UV_NO_CONFIG");
    cmd
}
fn python(oracle_dir: &Path) -> Result<Command> {
    let mut cmd = match uv(oracle_dir).arg("--version").output() {
        Ok(out) if out.status.success() => {
            let mut runner = uv(oracle_dir);
            runner.args(["run", "--offline", "--no-project", "--no-env-file", "python3"]);
            runner
        }
        Ok(out) => return Err(diagnostic(&out).into()),
        Err(e) if e.kind() == ErrorKind::NotFound => Command::new("python3"),
        Err(e) => return Err(e.into()),
    };
    cmd.current_dir(oracle_dir).arg("-I");
    Ok(cmd)
}
pub fn available(name: &str, oracle_dir: &Path) -> Result<bool> {
    let probe = match name {
        "json" | "tomllib" | "sqlite3" => {
            let script = format!(
                "import importlib.util, sys; sys.exit(43 if importlib.util.find_spec('{name}') is None else 0)"
            );
            python(oracle_dir)?.args(["-c", &script]).output()
        }
        other => Command::new(other)
            .current_dir(oracle_dir)
            .arg("--version")
            .output(),
    };
    match probe {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
        Ok(out)
            if out.status.code() == Some(43) && matches!(name, "json" | "tomllib" | "sqlite3") =>
        {
            Ok(false)
        }
        Ok(out) if !out.status.success() => Err(diagnostic(&out).into()),
        Ok(_) => Ok(true),
    }
}
fn verdict(out: &Output, expected: i32, prefix: &str) -> Result<()> {
    if out.status.code() == Some(expected) && out.stdout.starts_with(prefix.as_bytes()) {
        return Ok(());
    }
    Err(format!(
        "expected exit {expected}, {prefix:?}; got {}: {}",
        out.status,
        diagnostic(out)
    )
    .into())
}
fn syntax(root: &Path, oracle_dir: &Path, name: &str, valid: &str, invalid: &str) -> Result<()> {
    let fixture = oracle_dir.join("input");
    for (input, expected) in [(valid, 0), (invalid, 1)] {
        fs::write(&fixture, input)?;
        let (kind, parse, exception) = match name {
            "sqlite3" => (
                "sql",
                "sqlite3.connect(':memory:').executescript(data.decode())",
                "OperationalError",
            ),
            "json" => ("json", "json.loads(data)", "JSONDecodeError"),
            "tomllib" => ("toml", "tomllib.loads(data.decode())", "TOMLDecodeError"),
            other => return Err(format!("unknown validator {other}").into()),
        };
        let script = format!(
            "import {name}, pathlib, sys\ndata = pathlib.Path(sys.argv[1]).read_bytes()\ntry:\n    {parse}\nexcept {name}.{exception}:\n    sys.exit(42)"
        );
        let reference = python(oracle_dir)?
            .args(["-c", &script])
            .arg(&fixture)
            .output()?;
        verdict(&reference, if expected == 0 { 0 } else { 42 }, "")?;
        let actual = broxy(root, oracle_dir)
            .args(["validate", kind])
            .arg(&fixture)
            .output()?;
        verdict(
            &actual,
            expected,
            if expected == 0 {
                "VALID ("
            } else {
                "INVALID ("
            },
        )?;
    }
    Ok(())
}
fn sha256(oracle_dir: &Path, path: &Path) -> Result<String> {
    let reference = checked(Command::new("sha256sum").current_dir(oracle_dir).arg(path))?;
    let text = std::str::from_utf8(&reference.stdout)?;
    let hex = text.split_whitespace().next().ok_or("empty sha256sum")?;
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid reference digest".into());
    }
    Ok(hex.to_owned())
}
fn digest(root: &Path, oracle_dir: &Path) -> Result<()> {
    let fixture = oracle_dir.join("input");
    let original = b"Broxy\0\xff\n";
    fs::write(&fixture, original)?;
    let hex = sha256(oracle_dir, &fixture)?;
    let verify = || {
        broxy(root, oracle_dir)
            .arg("verify-file")
            .arg(&fixture)
            .arg(&hex)
            .output()
    };
    verdict(&verify()?, 0, &format!("MATCH sha256={hex}\n"))?;
    fs::write(&fixture, b"Broxy\0\xfe\n")?;
    // verify-file knows only the expected digest. Compare both files for the payload coordinate.
    let before = oracle_dir.join("original");
    fs::write(&before, original)?;
    let payload_diff = broxy(root, oracle_dir)
        .arg("diff")
        .arg(before)
        .arg(&fixture)
        .output()?;
    verdict(
        &payload_diff,
        1,
        "BINARY DIFFER len_a=8 len_b=8 kind=Byte byte_index=6 bit_in_byte=7 global_bit=55\n",
    )?;
    let actual = sha256(oracle_dir, &fixture)?;
    let (nibble, (a, b)) = hex
        .chars()
        .zip(actual.chars())
        .enumerate()
        .find(|(_, (a, b))| a != b)
        .ok_or("changed fixture has identical digest")?;
    let xor = a.to_digit(16).ok_or("invalid hex")? ^ b.to_digit(16).ok_or("invalid hex")?;
    let bit = nibble * 4 + usize::try_from(xor.leading_zeros() - 28)?;
    let message = format!(
        "MISMATCH first_diff_hex_char={nibble} first_diff_digest_byte={} first_diff_bit_in_byte={} first_diff_digest_bit={bit} expected={hex} actual={actual}\n",
        bit / 8,
        bit % 8
    );
    let changed = verify()?;
    verdict(&changed, 1, &message)?;
    if changed.stdout != message.as_bytes() {
        return Err("unexpected mismatch output".into());
    }
    Ok(())
}
fn diff(root: &Path, oracle_dir: &Path) -> Result<()> {
    fs::write(oracle_dir.join("a"), "old\nfirst\n")?;
    fs::write(oracle_dir.join("b"), "new\nsecond\n")?;
    let reference = Command::new("diff")
        .current_dir(oracle_dir)
        .args(["-U0", "--label", "a", "--label", "b", "a", "b"])
        .output()?;
    let actual = broxy(root, oracle_dir)
        .args(["diff", "a", "b"])
        .output()?;
    verdict(&reference, 1, "--- a")?;
    verdict(&actual, 1, std::str::from_utf8(&reference.stdout)?)?;
    if actual.stdout != reference.stdout {
        return Err("unified patch differs".into());
    }
    Ok(())
}
pub fn compare(root: &Path, oracle_dir: &Path, name: &str) -> Result<()> {
    match name {
        "sqlite3" => syntax(root, oracle_dir, name, "SELECT 1;", "SELECT FROM;"),
        "json" => syntax(root, oracle_dir, name, r#"{"x": [1]}"#, r#"{"x": [1,]}"#),
        "tomllib" => syntax(root, oracle_dir, name, "[x]\ny = 1", "[x\ny = 1"),
        "diff" => diff(root, oracle_dir),
        "sha256sum" => digest(root, oracle_dir),
        other => Err(format!("unknown oracle {other}").into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    #[test]
    fn uv_command_strips_config_env_and_passes_no_config() {
        let dir = Path::new("/tmp/broxy-oracle-check");
        let cmd = uv(dir);
        assert_eq!(cmd.get_current_dir(), Some(dir));
        assert!(cmd.get_args().any(|a| a == OsStr::new("--no-config")));
        let envs: Vec<_> = cmd.get_envs().collect();
        for key in [
            "UV_CONFIG_FILE",
            "UV_PROJECT",
            "UV_ENV_FILE",
            "UV_PROJECT_ENVIRONMENT",
            "UV_NO_CONFIG",
        ] {
            assert!(
                envs.iter().any(|(k, v)| *k == OsStr::new(key) && v.is_none()),
                "uv must clear {key}"
            );
        }
    }
}
