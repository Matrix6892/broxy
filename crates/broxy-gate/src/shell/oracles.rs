use super::process::{Result, checked, diagnostic};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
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
    if let Ok(out) = Command::new("python3")
        .current_dir(oracle_dir)
        .args(["-I", "--version"])
        .output()
        && out.status.success()
    {
        let mut cmd = Command::new("python3");
        cmd.current_dir(oracle_dir).arg("-I");
        return Ok(cmd);
    }
    let mut cmd = match uv(oracle_dir).arg("--version").output() {
        Ok(out) if out.status.success() => {
            let mut runner = uv(oracle_dir);
            runner.args([
                "run",
                "--offline",
                "--no-project",
                "--no-env-file",
                "python3",
            ]);
            runner
        }
        Ok(out) => return Err(diagnostic(&out).into()),
        Err(e) if e.kind() == ErrorKind::NotFound => Command::new("python3"),
        Err(e) => return Err(e.into()),
    };
    cmd.current_dir(oracle_dir).arg("-I");
    Ok(cmd)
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

const BATCH_PY_SCRIPT: &str = r#"
import importlib.util, json, sys
out = {}
specs = [
    ("sqlite3", "SELECT 1;", "SELECT FROM;"),
    ("json", '{"x": [1]}', '{"x": [1,]}'),
    ("tomllib", "[x]\ny = 1", "[x\ny = 1"),
]
for name, good, bad in specs:
    if importlib.util.find_spec(name) is None:
        out[name] = "unavailable"
        continue
    mod = __import__(name)
    try:
        if name == "sqlite3":
            mod.connect(":memory:").executescript(good)
            exc = mod.OperationalError
            parse = lambda s: mod.connect(":memory:").executescript(s)
        elif name == "json":
            mod.loads(good)
            exc = mod.JSONDecodeError
            parse = mod.loads
        else:
            mod.loads(good)
            exc = mod.TOMLDecodeError
            parse = mod.loads
        try:
            parse(bad)
            out[name] = "error:bad-accepted"
        except exc:
            out[name] = "ok"
    except Exception as e:
        out[name] = f"error:{e}"
print(json.dumps(out))
"#;

fn run_python_oracles(root: &Path, oracle_dir: &Path) -> BTreeMap<&'static str, Value> {
    let mut results = BTreeMap::new();
    let py_status = python(oracle_dir)
        .and_then(|mut cmd| {
            let out = cmd.args(["-c", BATCH_PY_SCRIPT]).output()?;
            if !out.status.success() {
                return Err(diagnostic(&out).into());
            }
            let parsed: BTreeMap<String, String> = serde_json::from_slice(&out.stdout)?;
            Ok(parsed)
        });
    let specs = [
        ("sqlite3", "sql", "SELECT 1;", "SELECT FROM;"),
        ("json", "json", r#"{"x": [1]}"#, r#"{"x": [1,]}"#),
        ("tomllib", "toml", "[x]\ny = 1", "[x\ny = 1"),
    ];
    let fixture = oracle_dir.join("input");
    for (name, kind, valid, invalid) in specs {
        let entry = match &py_status {
            Err(e) => json!({"status": "fail", "error": e.to_string()}),
            Ok(map) => match map.get(name).map(String::as_str) {
                Some("unavailable") => json!({"status": "unavailable"}),
                Some("ok") => match verify_broxy_validate(root, oracle_dir, &fixture, kind, valid, invalid) {
                    Ok(()) => json!({"status": "pass"}),
                    Err(e) => json!({"status": "fail", "error": e.to_string()}),
                },
                other => json!({"status": "fail", "error": format!("python oracle {name}: {other:?}")}),
            },
        };
        results.insert(name, entry);
    }
    results
}

fn verify_broxy_validate(
    root: &Path,
    oracle_dir: &Path,
    fixture: &Path,
    kind: &str,
    valid: &str,
    invalid: &str,
) -> Result<()> {
    for (input, expected, prefix) in [(valid, 0, "VALID ("), (invalid, 1, "INVALID (")] {
        fs::write(fixture, input)?;
        let actual = broxy(root, oracle_dir)
            .args(["validate", kind])
            .arg(fixture)
            .output()?;
        verdict(&actual, expected, prefix)?;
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

pub fn run_all(root: &Path, oracle_dir: &Path) -> BTreeMap<&'static str, Value> {
    let mut results = run_python_oracles(root, oracle_dir);
    for tool in ["diff", "sha256sum"] {
        let avail = Command::new(tool)
            .current_dir(oracle_dir)
            .arg("--version")
            .output();
        let entry = match avail {
            Err(e) if e.kind() == ErrorKind::NotFound => json!({"status": "unavailable"}),
            Err(e) => json!({"status": "fail", "error": e.to_string()}),
            Ok(out) if !out.status.success() => {
                json!({"status": "fail", "error": diagnostic(&out)})
            }
            Ok(_) => {
                let res = if tool == "diff" {
                    diff(root, oracle_dir)
                } else {
                    digest(root, oracle_dir)
                };
                match res {
                    Ok(()) => json!({"status": "pass"}),
                    Err(e) => json!({"status": "fail", "error": e.to_string()}),
                }
            }
        };
        results.insert(tool, entry);
    }
    results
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
