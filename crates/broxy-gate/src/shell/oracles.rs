use super::process::{Result, checked, diagnostic};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    ffi::OsStr,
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
        let base = root.file_name().and_then(OsStr::to_str).ok_or("invalid scratch dir name")?;
        let path = parent.join(format!("{base}-oracles"));
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }
    pub fn path(&self) -> &Path {
        &self.0
    }
    pub fn clean(mut self) -> Result<()> {
        fs::remove_dir_all(std::mem::take(&mut self.0))?;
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

fn broxy(target_dir: &Path, oracle_dir: &Path) -> Command {
    let mut cmd = Command::new(target_dir.join("debug/broxy"));
    cmd.current_dir(oracle_dir)
        .env_remove("BROXY_SESSION_ID")
        .env_remove("BROXY_SESSION_FILE")
        .env("XDG_RUNTIME_DIR", oracle_dir);
    cmd
}
fn uv_with(program: &Path, oracle_dir: &Path) -> Command {
    let mut cmd = Command::new(program);
    cmd.current_dir(oracle_dir)
        .arg("--no-config")
        .env_remove("UV_CONFIG_FILE")
        .env_remove("UV_PROJECT")
        .env_remove("UV_ENV_FILE")
        .env_remove("UV_PROJECT_ENVIRONMENT")
        .env_remove("UV_NO_CONFIG");
    cmd
}
fn uv_python_cmd(program: &Path, oracle_dir: &Path) -> Command {
    let mut runner = uv_with(program, oracle_dir);
    runner.args(["run", "--offline", "--no-project", "--no-env-file", "python3", "-I"]);
    runner
}
fn uv_programs() -> Vec<PathBuf> {
    let mut programs = vec![PathBuf::from("uv")];
    if let Some(home) = std::env::var_os("HOME") {
        let local = PathBuf::from(home).join(".local/bin/uv");
        if local.is_file() {
            programs.push(local);
        }
    }
    programs
}
/// Prefers offline `uv run --no-project python3 -I` whenever `uv` is installed.
/// Falls back to bare `python3 -I` ONLY when every `uv` candidate is absent (`NotFound`);
/// any execution error from an installed `uv` fails closed with its diagnostic.
fn python_with(
    oracle_dir: &Path,
    uv_candidates: &[PathBuf],
    python3: &Path,
    path_override: Option<&OsStr>,
) -> Result<Command> {
    let apply = |mut cmd: Command| {
        if let Some(p) = path_override { cmd.env("PATH", p); }
        cmd
    };
    for program in uv_candidates {
        match apply(uv_python_cmd(program, oracle_dir)).arg("--version").output() {
            Ok(out) if out.status.success() => return Ok(apply(uv_python_cmd(program, oracle_dir))),
            Ok(out) => return Err(format!("uv python probe failed ({}): {}", program.display(), diagnostic(&out)).into()),
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("uv python probe error ({}): {e}", program.display()).into()),
        }
    }
    let out = apply(Command::new(python3)).current_dir(oracle_dir).args(["-I", "--version"]).output()?;
    if !out.status.success() { return Err(diagnostic(&out).into()); }
    let mut cmd = apply(Command::new(python3));
    cmd.current_dir(oracle_dir).arg("-I");
    Ok(cmd)
}
fn python(oracle_dir: &Path) -> Result<Command> {
    python_with(oracle_dir, &uv_programs(), Path::new("python3"), None)
}
fn verdict(out: &Output, expected: i32, prefix: &str) -> Result<()> {
    if out.status.code() == Some(expected) && out.stdout.starts_with(prefix.as_bytes()) {
        return Ok(());
    }
    Err(format!("expected exit {expected}, {prefix:?}; got {}: {}", out.status, diagnostic(out)).into())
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
    let py_status = python(oracle_dir).and_then(|mut cmd| {
        let out = cmd.args(["-c", BATCH_PY_SCRIPT]).output()?;
        if !out.status.success() {
            return Err(diagnostic(&out).into());
        }
        Ok(serde_json::from_slice::<BTreeMap<String, String>>(&out.stdout)?)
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
        let actual = broxy(root, oracle_dir).args(["validate", kind]).arg(fixture).output()?;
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
    let verify = || broxy(root, oracle_dir).arg("verify-file").arg(&fixture).arg(&hex).output();
    verdict(&verify()?, 0, &format!("MATCH sha256={hex}\n"))?;
    fs::write(&fixture, b"Broxy\0\xfe\n")?;
    let before = oracle_dir.join("original");
    fs::write(&before, original)?;
    let payload_diff = broxy(root, oracle_dir).arg("diff").arg(before).arg(&fixture).output()?;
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
    let actual = broxy(root, oracle_dir).args(["diff", "a", "b"]).output()?;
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
        let avail = Command::new(tool).current_dir(oracle_dir).arg("--version").output();
        let entry = match avail {
            Err(e) if e.kind() == ErrorKind::NotFound => json!({"status": "unavailable"}),
            Err(e) => json!({"status": "fail", "error": e.to_string()}),
            Ok(out) if !out.status.success() => json!({"status": "fail", "error": diagnostic(&out)}),
            Ok(_) => {
                let res = if tool == "diff" { diff(root, oracle_dir) } else { digest(root, oracle_dir) };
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
    use std::os::unix::fs::PermissionsExt;

    fn write_exec(path: &Path, body: &str) -> Result<()> {
        fs::write(path, body)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
        Ok(())
    }

    #[test]
    fn uv_command_strips_config_env_and_passes_no_config() {
        let dir = Path::new("/tmp/broxy-oracle-check");
        let cmd = uv_with(Path::new("uv"), dir);
        assert_eq!(cmd.get_current_dir(), Some(dir));
        assert!(cmd.get_args().any(|a| a == OsStr::new("--no-config")));
        let envs: Vec<_> = cmd.get_envs().collect();
        for key in ["UV_CONFIG_FILE", "UV_PROJECT", "UV_ENV_FILE", "UV_PROJECT_ENVIRONMENT", "UV_NO_CONFIG"] {
            assert!(envs.iter().any(|(k, v)| *k == OsStr::new(key) && v.is_none()), "uv must clear {key}");
        }
        let py_cmd = uv_python_cmd(Path::new("uv"), dir);
        let py_args: Vec<&OsStr> = py_cmd.get_args().collect();
        assert_eq!(py_args, ["--no-config", "run", "--offline", "--no-project", "--no-env-file", "python3", "-I"].map(OsStr::new));
    }

    #[test]
    fn python_probe_falls_back_only_on_missing_uv_and_fails_closed_on_uv_error() -> Result<()> {
        let base = std::env::temp_dir().join(format!("broxy-oracle-probe-{}", std::process::id()));
        if base.exists() { fs::remove_dir_all(&base)?; }
        let res = (|| -> Result<()> {
            let (d_ok, d_miss, d_fail) = (base.join("ok"), base.join("miss"), base.join("fail"));
            for d in [&d_ok, &d_miss, &d_fail] { fs::create_dir_all(d)?; }
            let py_ok = "#!/bin/sh\necho Python 3.12.0\n";
            write_exec(&d_ok.join("uv"), "#!/bin/sh\necho uv-stub-ok\n")?;
            write_exec(&d_ok.join("python3"), "#!/bin/sh\nexit 99\n")?;
            write_exec(&d_miss.join("python3"), py_ok)?;
            write_exec(&d_fail.join("uv"), "#!/bin/sh\necho 'uv-probe-broken' >&2\nexit 2\n")?;
            write_exec(&d_fail.join("python3"), py_ok)?;
            let uv_list = [PathBuf::from("uv")];
            let chosen_uv = python_with(&d_ok, &uv_list, Path::new("python3"), Some(d_ok.as_os_str()))?;
            assert_eq!(chosen_uv.get_program(), OsStr::new("uv"));
            let chosen_py = python_with(&d_miss, &uv_list, Path::new("python3"), Some(d_miss.as_os_str()))?;
            assert_eq!(chosen_py.get_program(), OsStr::new("python3"));
            let err = python_with(&d_fail, &uv_list, Path::new("python3"), Some(d_fail.as_os_str()))
                .err()
                .ok_or("broken uv must fail closed instead of falling back to python3")?;
            assert!(err.to_string().contains("uv-probe-broken"), "missing uv diagnostic: {err}");
            Ok(())
        })();
        let clean = fs::remove_dir_all(&base);
        res?;
        clean?;
        Ok(())
    }
}
