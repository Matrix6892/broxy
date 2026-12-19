//! Armored Lock policies for Git commands, hook-bypass environment variables,
//! and sensitive `.git` metadata paths (INV-6, INV-7).

use super::effects::Effect;
use super::options::Options;
use super::{TaintEnv, Word};

const GIT_CONFIG_ENV_VARS: &[&str] = &[
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM",
];

const HOOK_SENSITIVE_SUBCOMMANDS: &[&str] = &[
    "commit",
    "push",
    "merge",
    "add",
    "config",
    "update-index",
];

const SENSITIVE_FORCE_ADD_NAMES: &[&str] = &[
    ".env",
    ".netrc",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "id_dsa",
    "broxy.toml",
    ".broxy.toml",
];

const SENSITIVE_FORCE_ADD_EXTS: &[&str] = &[".pem", ".key", ".p12", ".pfx", ".kdbx"];

/// Additional policy-tampering effects for `git` invocations beyond destructive ref/worktree ops.
pub(super) fn effects(global: &Options, args: &[Word]) -> Vec<Effect> {
    let mut out = Vec::new();
    if let Some(reason) = forbidden_global_config(global, args) {
        out.push(Effect::UnverifiedWrite(reason));
    }
    let Some(&index) = global.operands.first() else {
        return out;
    };
    let Some(sub) = args.get(index).and_then(Word::literal) else {
        return out;
    };
    if HOOK_SENSITIVE_SUBCOMMANDS.contains(&sub) && has_external_git_dir(global, args) {
        out.push(Effect::UnverifiedWrite(
            "overriding `--git-dir` on hook/index-sensitive git command is forbidden",
        ));
    }
    let sub_args = args.get(index + 1..).unwrap_or(&[]);
    let opts = Options::parse(sub, sub_args);
    match sub {
        "commit" if no_verify_active(&opts, true) => out.push(Effect::UnverifiedWrite(
            "bypassing git commit hooks (`-n`/`--no-verify`) is forbidden",
        )),
        "push" | "merge" if no_verify_active(&opts, false) => out.push(Effect::UnverifiedWrite(
            "bypassing git hooks (`--no-verify`) is forbidden",
        )),
        "config" if mutates_protected_config_key(&opts, sub_args) => out.push(
            Effect::UnverifiedWrite("modifying protected git hook/ignore config is forbidden"),
        ),
        "add" if opts.has(&["-f", "--force"])
            && !opts.dry_run()
            && (opts.has(&["--pathspec-from-file"])
                || opts.operands.iter().any(|&i| {
                    sub_args
                        .get(i)
                        .is_some_and(|w| is_sensitive_force_add_target(w.spelling()))
                })) =>
        {
            out.push(Effect::UnverifiedWrite(
                "forcing `git add -f` on a sensitive or unverified file list is forbidden",
            ));
        }
        "update-index" if touches_sensitive_index_path(sub_args) => out.push(
            Effect::UnverifiedWrite("staging a sensitive or unverified path via `git update-index` is forbidden"),
        ),
        _ => {}
    }
    out
}

/// Checks exported variables and `env VAR=VAL` wrappers for Git hook/config bypass overrides.
pub(super) fn env_bypass(
    words: &[Word],
    exec_index: usize,
    args: &[Word],
    env: &TaintEnv,
) -> Option<String> {
    for &var in GIT_CONFIG_ENV_VARS {
        if env.is_exported(var) {
            return Some(format!(
                "setting `{var}` before `git` can bypass hook/config policy"
            ));
        }
    }
    if env.is_exported("HUSKY") && env.get_value("HUSKY") != Some("1") {
        return Some("disabling git hooks via `HUSKY` is forbidden".into());
    }
    let sensitive_sub = git_subcommand(args).is_some_and(|s| HOOK_SENSITIVE_SUBCOMMANDS.contains(&s));
    if sensitive_sub
        && env.is_exported("GIT_DIR")
        && !env.get_value("GIT_DIR").is_some_and(is_local_dot_git)
    {
        return Some("overriding `GIT_DIR` before a hook/index-sensitive git command is forbidden".into());
    }
    for word in words.iter().take(exec_index) {
        let Some((name, val)) = word.spelling().split_once('=') else {
            continue;
        };
        if GIT_CONFIG_ENV_VARS.contains(&name) {
            return Some(format!(
                "setting `{name}` via wrapper before `git` can bypass hook/config policy"
            ));
        }
        if name == "HUSKY" && val != "1" {
            return Some("disabling git hooks via `HUSKY` is forbidden".into());
        }
        if sensitive_sub && name == "GIT_DIR" && !is_local_dot_git(val) {
            return Some("overriding `GIT_DIR` via wrapper before git is forbidden".into());
        }
    }
    None
}

/// Returns true when `raw` (after collapsing `.` and duplicate `/`) targets `.git/config`,
/// `.git/config.worktree`, `.git/hooks/...`, `.git/worktrees/*/config[.worktree]|hooks`,
/// or `.git/modules/*/hooks|config`.
pub(super) fn is_protected_git_path(raw: &str) -> bool {
    let normalized = normalize_git_path(raw);
    let clean = normalized.as_str();
    if matches_git_config_or_hooks(clean) {
        return true;
    }
    let after_git = clean
        .strip_prefix(".git/")
        .or_else(|| clean.rsplit_once("/.git/").map(|(_, rest)| rest));
    let Some(rest) = after_git else {
        return false;
    };
    if let Some(wt) = rest.strip_prefix("worktrees/") {
        return matches_subdir_config_or_hooks(wt);
    }
    if let Some(sub) = rest.strip_prefix("modules/") {
        return matches_subdir_config_or_hooks(sub);
    }
    false
}

fn normalize_git_path(raw: &str) -> String {
    let mut parts = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        parts.push(seg);
    }
    parts.join("/")
}

fn matches_git_config_or_hooks(clean: &str) -> bool {
    clean == ".git/config"
        || clean.ends_with("/.git/config")
        || clean == ".git/config.worktree"
        || clean.ends_with("/.git/config.worktree")
        || clean == ".git/hooks"
        || clean.ends_with("/.git/hooks")
        || clean.starts_with(".git/hooks/")
        || clean.contains("/.git/hooks/")
}

fn matches_subdir_config_or_hooks(sub: &str) -> bool {
    sub.ends_with("/config")
        || sub.ends_with("/config.worktree")
        || sub.ends_with("/hooks")
        || sub.contains("/hooks/")
}

fn git_subcommand(args: &[Word]) -> Option<&str> {
    let global = Options::parse("git", args);
    let &index = global.operands.first()?;
    args.get(index)?.literal()
}

fn is_local_dot_git(val: &str) -> bool {
    let clean = val.trim().trim_matches(['"', '\'']).trim_end_matches('/');
    clean == ".git" || clean == "./.git"
}

fn has_external_git_dir(global: &Options, args: &[Word]) -> bool {
    global.flags.iter().any(|flag| {
        flag.name == "--git-dir"
            && !flag.spelling(args).is_some_and(is_local_dot_git)
    })
}

fn forbidden_global_config(global: &Options, args: &[Word]) -> Option<&'static str> {
    for flag in &global.flags {
        if !matches!(flag.name.as_str(), "-c" | "--config-env") {
            continue;
        }
        let Some(raw) = flag.spelling(args) else {
            continue;
        };
        let clean = raw.trim().trim_matches(['"', '\'']);
        let key = clean.split_once('=').map_or(clean, |(k, _)| k).trim();
        if key.eq_ignore_ascii_case("core.hookspath") {
            return Some("overriding `core.hooksPath` via git global flags is forbidden");
        }
        if key.eq_ignore_ascii_case("core.excludesfile") {
            return Some("overriding `core.excludesFile` via git global flags is forbidden");
        }
        if key.len() > 6 && key.get(..6).is_some_and(|p| p.eq_ignore_ascii_case("alias.")) {
            return Some("defining inline `alias.*` via `git -c` is forbidden");
        }
    }
    None
}

fn no_verify_active(opts: &Options, allow_short_n: bool) -> bool {
    opts.flags
        .iter()
        .rev()
        .find_map(|flag| match flag.name.as_str() {
            "--no-verify" => Some(true),
            "-n" if allow_short_n => Some(true),
            "--verify" => Some(false),
            _ => None,
        })
        == Some(true)
}

fn mutates_protected_config_key(opts: &Options, args: &[Word]) -> bool {
    let read_only = opts.has(&["--get", "--get-all", "--get-regexp", "--list", "-l"]);
    if read_only {
        return false;
    }
    opts.operands.iter().any(|&i| {
        args.get(i).is_some_and(|w| {
            let k = w.spelling().trim();
            k.eq_ignore_ascii_case("core.hookspath") || k.eq_ignore_ascii_case("core.excludesfile")
        })
    })
}

fn touches_sensitive_index_path(args: &[Word]) -> bool {
    args.iter().any(|w| {
        let raw = w.spelling();
        if matches!(raw, "--stdin" | "--index-info") || is_sensitive_force_add_target(raw) {
            return true;
        }
        raw.rsplit_once(',')
            .is_some_and(|(_, path)| is_sensitive_force_add_target(path))
    })
}

fn is_sensitive_force_add_target(raw: &str) -> bool {
    let clean = raw.trim_matches(['"', '\'']).trim_end_matches('/');
    let base = clean.rsplit('/').next().unwrap_or(clean);
    let lower = base.to_ascii_lowercase();
    SENSITIVE_FORCE_ADD_NAMES.contains(&lower.as_str())
        || lower.starts_with(".env.")
        || lower.starts_with("id_rsa.")
        || lower.starts_with("id_ed25519.")
        || SENSITIVE_FORCE_ADD_EXTS
            .iter()
            .any(|ext| lower.ends_with(ext))
}
