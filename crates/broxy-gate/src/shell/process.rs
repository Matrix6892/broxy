use std::{
    io,
    path::Path,
    process::{Command, Output},
};
pub type Error = Box<dyn std::error::Error>;
pub type Result<T> = std::result::Result<T, Error>;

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
pub fn cargo(root: &Path, verb: &str) -> Command {
    let mut cmd = Command::new("cargo");
    cmd.current_dir(root)
        .args([verb, "--offline", "--locked"])
        .env("CARGO_TARGET_DIR", root.join("target"));
    cmd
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
