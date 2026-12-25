use super::{
    build_slot,
    process::{Result, checked, diagnostic},
    static_checks::{count_rust_allow_attrs, fplint_bin},
};
use crate::domain::{cli::StandaloneMode, ratchet};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    env, fs,
    path::{Path, PathBuf},
    process::Command,
    time::Instant,
};

const MAX_SRC_FILE_LOC: i64 = 350;

pub struct GitStamp {
    pub commit_sha: String,
    pub tree_sha: String,
    pub dirty: bool,
}

fn git_readonly(repo: &Path, args: &[&str]) -> Result<String> {
    let mut cmd = Command::new("git");
    cmd.current_dir(repo)
        .env("GIT_OPTIONAL_LOCKS", "0")
        .arg("--no-optional-locks")
        .args(args);
    Ok(String::from_utf8(checked(&mut cmd)?.stdout)?)
}

fn is_valid_git_oid(oid: &str) -> bool {
    matches!(oid.len(), 40 | 64)
        && oid.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl GitStamp {
    pub fn capture(repo: &Path) -> Result<Self> {
        let commit_sha = git_readonly(repo, &["rev-parse", "--verify", "--end-of-options", "HEAD^{commit}"])?
            .trim()
            .to_owned();
        if !is_valid_git_oid(&commit_sha) {
            return Err(format!("invalid git commit sha: {commit_sha}").into());
        }
        let tree_ref = format!("{commit_sha}^{{tree}}");
        let tree_sha = git_readonly(repo, &["rev-parse", "--verify", "--end-of-options", &tree_ref])?
            .trim()
            .to_owned();
        if !is_valid_git_oid(&tree_sha) {
            return Err(format!("invalid git tree sha: {tree_sha}").into());
        }
        let status = git_readonly(repo, &["status", "--porcelain", "--untracked-files=normal"])?;
        Ok(Self { commit_sha, tree_sha, dirty: !status.trim().is_empty() })
    }

    pub fn stamp_into(&self, value: &mut Value) {
        if let Some(obj) = value.as_object_mut() {
            obj.insert("git_commit_sha".into(), json!(self.commit_sha));
            obj.insert("git_tree_sha".into(), json!(self.tree_sha));
            obj.insert("git_dirty".into(), json!(self.dirty));
        }
    }
}

pub struct StandaloneSpec {
    pub name: &'static str,
    pub rel_dir: &'static str,
    pub manifest_rel_path: &'static str,
}

pub const STANDALONE_MANIFESTS: &[StandaloneSpec] = &[
    StandaloneSpec {
        name: "bench-v2-engine",
        rel_dir: "tools/bench_v2/engine",
        manifest_rel_path: "tools/bench_v2/engine/Cargo.toml",
    },
    StandaloneSpec {
        name: "visual-lab",
        rel_dir: "tools/visual-lab",
        manifest_rel_path: "tools/visual-lab/Cargo.toml",
    },
    StandaloneSpec {
        name: "bitwarden-lab",
        rel_dir: "tools/bitwarden-lab",
        manifest_rel_path: "tools/bitwarden-lab/Cargo.toml",
    },
];

#[derive(Default)]
struct StaticAudit {
    manifest_present: bool,
    fs_ready: bool,
    src_file_count: usize,
    max_src_file_loc: i64,
    fplint_allow_count: i64,
    rust_allow_count: i64,
    unsafe_in_domain_count: i64,
    static_ok: bool,
    error: Option<String>,
}

fn failed_audit(manifest_present: bool, error: String) -> StaticAudit {
    StaticAudit {
        manifest_present,
        error: Some(error),
        ..StaticAudit::default()
    }
}

fn ensure_real_dir_chain(root: &Path, rel: &str) -> Result<PathBuf> {
    let mut cur = root.to_path_buf();
    for comp in Path::new(rel).components() {
        cur.push(comp);
        let meta = fs::symlink_metadata(&cur)
            .map_err(|_| format!("missing standalone directory {}", cur.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!("unsupported symlink directory {}", cur.display()).into());
        }
        if !meta.file_type().is_dir() {
            return Err(format!("expected standalone directory {}", cur.display()).into());
        }
    }
    Ok(cur)
}

fn collect_src_files(dir: &Path, files: &mut Vec<PathBuf>) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        let path = entry.path();
        if kind.is_symlink() {
            return Err(format!("unsupported symlink in standalone src: {}", path.display()).into());
        }
        if kind.is_dir() {
            collect_src_files(&path, files)?;
        } else if kind.is_file() && path.extension().is_some_and(|e| e == "rs") {
            files.push(path);
        }
    }
    Ok(())
}

fn audit_static_inner(root: &Path, spec: &StandaloneSpec) -> Result<StaticAudit> {
    let tool_dir = ensure_real_dir_chain(root, spec.rel_dir)?;
    let manifest_path = root.join(spec.manifest_rel_path);
    match fs::symlink_metadata(&manifest_path) {
        Ok(m) if m.file_type().is_symlink() => {
            return Ok(failed_audit(false, format!("unsupported symlink manifest {}", spec.manifest_rel_path)));
        }
        Ok(m) if m.file_type().is_file() => {}
        _ => return Ok(failed_audit(false, format!("missing manifest {}", spec.manifest_rel_path))),
    }
    let src_dir = tool_dir.join("src");
    match fs::symlink_metadata(&src_dir) {
        Ok(m) if m.file_type().is_symlink() => {
            return Ok(failed_audit(true, format!("unsupported symlink src directory {}/src", spec.rel_dir)));
        }
        Ok(m) if m.file_type().is_dir() => {}
        _ => return Ok(failed_audit(true, format!("missing src directory {}/src", spec.rel_dir))),
    }
    let mut files = Vec::new();
    collect_src_files(&src_dir, &mut files)?;
    files.sort();
    let mut table = ratchet::Table::new();
    let mut rust_allow_count = 0i64;
    for path in &files {
        let rel = path
            .strip_prefix(&tool_dir)?
            .to_str()
            .ok_or("non-UTF8 standalone source path")?;
        let content = fs::read_to_string(path)?;
        ratchet::add(&mut table, &format!("crates/{}/{rel}", spec.name), &content)?;
        rust_allow_count += count_rust_allow_attrs(&content)?;
    }
    let m = table.remove(spec.name).unwrap_or_default();
    let static_ok = !files.is_empty()
        && m.max_src_file_loc <= MAX_SRC_FILE_LOC
        && m.fplint_allow_count == 0
        && rust_allow_count == 0
        && m.unsafe_in_domain_count == 0;
    let error = (!static_ok).then(|| {
        format!(
            "static invariants failed (files={}, max_loc={}, fplint_allow={}, rust_allow={}, unsafe_domain={})",
            files.len(),
            m.max_src_file_loc,
            m.fplint_allow_count,
            rust_allow_count,
            m.unsafe_in_domain_count,
        )
    });
    Ok(StaticAudit {
        manifest_present: true,
        fs_ready: true,
        src_file_count: files.len(),
        max_src_file_loc: m.max_src_file_loc,
        fplint_allow_count: m.fplint_allow_count,
        rust_allow_count,
        unsafe_in_domain_count: m.unsafe_in_domain_count,
        static_ok,
        error,
    })
}

fn resolve_target_dir(tool_dir: &Path) -> PathBuf {
    if let Some(env_dir) = env::var_os("CARGO_TARGET_DIR")
        && !env_dir.is_empty()
    {
        return PathBuf::from(env_dir);
    }
    tool_dir.join("target")
}

fn run_check_cmd(tool_dir: &Path, target_dir: &Path, program: &Path, args: &[&str]) -> (bool, Value) {
    let start = Instant::now();
    let mut cmd = Command::new(program);
    cmd.current_dir(tool_dir)
        .args(args)
        .env("CARGO_TARGET_DIR", target_dir)
        .env_remove("CARGO_BUILD_BUILD_DIR")
        .env_remove("CARGO_BUILD_TARGET_DIR")
        .env_remove("CARGO_BUILD_OUT_DIR")
        .env("CARGO_BUILD_JOBS", "1")
        .env("CARGO_NET_OFFLINE", "true")
        .env("RUSTC_WRAPPER", "");
    if env::var_os("CARGO_INCREMENTAL").is_none() {
        cmd.env("CARGO_INCREMENTAL", "0");
    }
    if env::var_os("CARGO_PROFILE_DEV_DEBUG").is_none() {
        cmd.env("CARGO_PROFILE_DEV_DEBUG", "0");
    }
    match cmd.output() {
        Ok(out) if out.status.success() => (
            true,
            json!({"status": "pass", "exit_code": out.status.code(), "elapsed_ms": start.elapsed().as_millis()}),
        ),
        Ok(out) => (
            false,
            json!({"status": "fail", "exit_code": out.status.code(), "elapsed_ms": start.elapsed().as_millis(), "error": diagnostic(&out)}),
        ),
        Err(e) => (
            false,
            json!({"status": "fail", "exit_code": Value::Null, "elapsed_ms": start.elapsed().as_millis(), "error": e.to_string()}),
        ),
    }
}

fn run_tool_checks(
    repo: &Path,
    tool_dir: &Path,
    target_dir: &Path,
    mode: StandaloneMode,
    ready: bool,
) -> (bool, Value) {
    match mode {
        StandaloneMode::StaticOnly => {
            let skip = json!({"status": "skipped", "reason": "static_only"});
            (true, json!({"fplint": skip, "clippy": skip, "test": skip}))
        }
        StandaloneMode::Full if !ready => {
            let err = json!({"status": "fail", "exit_code": Value::Null, "error": "missing or unsafe standalone manifest or directory"});
            (false, json!({"fplint": err, "clippy": err, "test": err}))
        }
        StandaloneMode::Full => {
            if let Err(reason) = build_slot::managed_tmp(Some(repo)) {
                let err = json!({"status": "fail", "exit_code": Value::Null, "error": reason.to_string()});
                return (false, json!({"fplint": err, "clippy": err, "test": err}));
            }
            let (fp_bin, cargo) = (fplint_bin(), Path::new("cargo"));
            let (fp_ok, fp) = run_check_cmd(tool_dir, target_dir, &fp_bin, &["--", "--offline", "--locked"]);
            let (cl_ok, cl) = run_check_cmd(
                tool_dir,
                target_dir,
                cargo,
                &["clippy", "--offline", "--locked", "--all-targets", "--", "-D", "warnings"],
            );
            let (ts_ok, ts) = run_check_cmd(tool_dir, target_dir, cargo, &["test", "--offline", "--locked"]);
            (fp_ok && cl_ok && ts_ok, json!({"fplint": fp, "clippy": cl, "test": ts}))
        }
    }
}

fn verify_one(root: &Path, spec: &StandaloneSpec, mode: StandaloneMode) -> (bool, Value) {
    let tool_dir = root.join(spec.rel_dir);
    let target_dir = resolve_target_dir(&tool_dir);
    let audit = audit_static_inner(root, spec).unwrap_or_else(|e| failed_audit(false, e.to_string()));
    let (checks_ok, checks) = run_tool_checks(root, &tool_dir, &target_dir, mode, audit.fs_ready);
    let passed = audit.static_ok && checks_ok;
    let mut entry = json!({
        "name": spec.name,
        "manifest_path": spec.manifest_rel_path,
        "manifest_present": audit.manifest_present,
        "status": if passed { "pass" } else { "fail" },
        "src_file_count": audit.src_file_count,
        "max_src_file_loc": audit.max_src_file_loc,
        "fplint_allow_count": audit.fplint_allow_count,
        "rust_allow_count": audit.rust_allow_count,
        "unsafe_in_domain_count": audit.unsafe_in_domain_count,
        "static_ok": audit.static_ok,
        "target_dir": target_dir.display().to_string(),
        "checks": checks,
    });
    if let Some(msg) = audit.error && let Some(obj) = entry.as_object_mut() {
        obj.insert("static_error".into(), json!(msg));
    }
    (passed, entry)
}

pub fn verify_standalone_manifests(repo: &Path, mode: StandaloneMode) -> (bool, Value) {
    let start = Instant::now();
    let mut tools = BTreeMap::new();
    let mut all_passed = true;
    for spec in STANDALONE_MANIFESTS {
        let (ok, entry) = verify_one(repo, spec, mode);
        all_passed &= ok;
        tools.insert(spec.name, entry);
    }
    let mode_label = match mode {
        StandaloneMode::Full => "full",
        StandaloneMode::StaticOnly => "static_only",
    };
    let report = json!({
        "schema_version": 1,
        "status": if all_passed { "pass" } else { "fail" },
        "verdict": if all_passed { "PASS" } else { "FAIL" },
        "mode": mode_label,
        "elapsed_ms": start.elapsed().as_millis(),
        "tools": tools,
    });
    (all_passed, report)
}
