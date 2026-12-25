use crate::domain::cli::LinkerMode;
use std::{
    env, io,
    path::Path,
    process::{Command, Output},
};
pub type Error = Box<dyn std::error::Error + Send + Sync>;
pub type Result<T> = std::result::Result<T, Error>;

pub const MOLD_PATH: &str = "/usr/bin/mold";
const MOLD_FLAG: &str = "-C link-arg=-fuse-ld=mold";

pub fn checked(cmd: &mut Command) -> Result<Output> {
    let result = cmd.output()?;
    if !result.status.success() {
        return Err(format!("{cmd:?}: {}", diagnostic(&result)).into());
    }
    Ok(result)
}
pub fn diagnostic(output: &Output) -> String {
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    combined
        .lines()
        .rev()
        .take(18)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect::<Vec<_>>()
        .join("\n")
}
pub fn git(root: &Path, args: &[&str]) -> Result<String> {
    Ok(String::from_utf8(
        checked(Command::new("git").current_dir(root).args(args))?.stdout,
    )?)
}
pub fn detect_mold(mode: LinkerMode) -> Result<Option<&'static str>> {
    match mode {
        LinkerMode::Default => Ok(None),
        LinkerMode::Auto => Ok(Path::new(MOLD_PATH).is_file().then_some(MOLD_FLAG)),
        LinkerMode::Mold => {
            if Path::new(MOLD_PATH).is_file() {
                Ok(Some(MOLD_FLAG))
            } else {
                Err(format!("requested mold linker not found at {MOLD_PATH}").into())
            }
        }
    }
}
pub fn merged_rustflags(extra: Option<&str>) -> Option<String> {
    let existing = env::var_os("RUSTFLAGS")
        .and_then(|val| val.into_string().ok())
        .unwrap_or_default();
    let Some(flag) = extra else {
        return (!existing.is_empty()).then_some(existing);
    };
    if existing.contains("-fuse-ld=") || existing.contains("linker=") {
        return Some(existing);
    }
    if existing.trim().is_empty() {
        Some(flag.to_owned())
    } else {
        Some(format!("{existing} {flag}"))
    }
}
/// Constructs a `cargo` command honoring PATH (including any arena shim; never forces bypass flags)
/// and keeping `RUSTC_WRAPPER=""` safe by default.
pub fn cargo_with_target(
    root: &Path,
    target_dir: &Path,
    verb: &str,
    linker_flag: Option<&str>,
) -> Command {
    let mut cmd = Command::new("cargo");
    cmd.current_dir(root)
        .args([verb, "--offline", "--locked"])
        .env("CARGO_TARGET_DIR", target_dir)
        .env_remove("CARGO_BUILD_BUILD_DIR")
        .env_remove("CARGO_BUILD_TARGET_DIR")
        .env_remove("CARGO_BUILD_OUT_DIR")
        .env("RUSTC_WRAPPER", "");
    if let Some(flags) = merged_rustflags(linker_flag) {
        cmd.env("RUSTFLAGS", flags);
    }
    cmd
}
pub fn cargo(root: &Path, target_dir: &Path, verb: &str) -> Command {
    cargo_with_target(root, target_dir, verb, None)
}
pub fn worker_count(requested: Option<usize>) -> usize {
    if let Some(n) = requested {
        return n.clamp(1, 16);
    }
    std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(4)
        .clamp(1, 6)
}
/// Runs owned items across `workers` threads using lock-free `AtomicUsize` work-stealing
/// (zero `Mutex`, zero shared mutable output; each worker owns its local result vector).
pub fn run_parallel<T, R, F>(items: Vec<T>, workers: usize, work: F) -> Result<Vec<R>>
where
    T: Sync,
    R: Send,
    F: Fn(&T) -> R + Sync,
{
    use std::sync::atomic::{AtomicUsize, Ordering};
    if items.is_empty() {
        return Ok(Vec::new());
    }
    let count = workers.clamp(1, items.len());
    if count == 1 {
        return Ok(items.iter().map(&work).collect());
    }
    let cursor = AtomicUsize::new(0);
    let slice = items.as_slice();
    let cursor_ref = &cursor;
    let work_ref = &work;
    let joined: Vec<std::thread::Result<Vec<R>>> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..count)
            .map(|_| {
                s.spawn(move || {
                    let mut local = Vec::new();
                    loop {
                        let idx = cursor_ref.fetch_add(1, Ordering::Relaxed);
                        let Some(item) = slice.get(idx) else {
                            break;
                        };
                        local.push(work_ref(item));
                    }
                    local
                })
            })
            .collect();
        handles
            .into_iter()
            .map(std::thread::ScopedJoinHandle::join)
            .collect()
    });
    let mut out = Vec::with_capacity(items.len());
    for res in joined {
        let part = res.map_err(|_| "worker thread panicked")?;
        out.extend(part);
    }
    Ok(out)
}
pub fn output_file(repo: &Path, path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let absolute = std::path::absolute(path)?;
    let parent = absolute
        .parent()
        .ok_or("missing output parent")?
        .canonicalize()?;
    if parent.starts_with(repo) {
        return Err("output must be outside the repository".into());
    }
    let name = absolute.file_name().ok_or("missing output filename")?;
    let mut file = std::fs::File::create_new(parent.join(name))?;
    file.write_all(bytes)?;
    file.flush().map_err(io::Error::into)
}
