//! Subcommand names, operands and owned options, shared with the usage renderer.
use std::{ffi::OsStr, fmt};

const FORBIDDEN: &[&str] = &[
    "--no-mitm",
    "--no-tool-guard",
    "--no-ast",
    "--disable-ast",
    "--skip-ast",
    "--disable-guard",
    "--no-redact",
    "--disable-scanner",
    "--no-scanner",
    "--no-vault",
    "--disable-vault",
    "--no-fingerprint",
    "--disable-security",
    "--unsafe",
    "--bypass",
];

pub(super) fn option_error(word: &OsStr) -> String {
    if word.to_str().is_some_and(|s| FORBIDDEN.contains(&s)) {
        format!("armored lock: forbidden option {word:?}")
    } else {
        "unknown option or command. See broxy --help".to_owned()
    }
}

const SOCKET: &str = "--socket PATH";
const CONFIG: &str = "--config FILE";
const SNAPSHOT: &str = "--snapshot FILE";
const TX: &str = "--tx-dir DIR";
const ROOT: &str = "--root DIR";
const CA: &str = "--ca-dir DIR";

pub struct Syntax {
    pub name: &'static str,
    operands: &'static str,
    pub(super) options: &'static [&'static str],
}

const fn command(
    name: &'static str,
    operands: &'static str,
    options: &'static [&'static str],
) -> Syntax {
    Syntax {
        name,
        operands,
        options,
    }
}

pub const GRAMMAR: &[Syntax] = &[
    command(
        "proxy",
        "",
        &[
            CONFIG,
            "--listen ADDR",
            "--upstream URL",
            SOCKET,
            "--profile strict|dev|minimal",
            "--session-scope NAME",
        ],
    ),
    command(
        "contour serve",
        "",
        &[
            CONFIG,
            SOCKET,
            "--listen ADDR",
            "--upstream URL",
            "--sink ID",
            "--mode draft-only|read-only",
            "--max-rows N",
            "--dict FILE",
            "--clinical",
        ],
    ),
    command(
        "run",
        "[--] <program> [args...] | <script>",
        &[
            CONFIG, SOCKET, SNAPSHOT, TX, "--legacy", "--exec", "--shell", "--raw", "--stdin",
            "--triage",
        ],
    ),
    command(
        "ast check",
        "[--] <program> [args...] | <script>",
        &["--exec", "--shell"],
    ),
    command("feedback", "<bug|suggestion|report|efficiency|step>", &["--case CODE"]),
    command("session", "", &[CONFIG]),
    command(
        "scan",
        "",
        &["--rehydrate", "--handoff", "--project", "--records", "--compare FILE", SOCKET],
    ),
    command(
        "check",
        "[file...]",
        &[
            "--staged",
            "--diff",
            "--commit-msg FILE",
            "--privacy",
            "--json",
            "--hook-snippet",
            SOCKET,
        ],
    ),
    command("burn", "", &[SOCKET]),
    command("stats", "", &[SOCKET]),
    command("log slice", "<ref> <start..end>", &[SOCKET, "--raw", "--max-bytes N"]),
    command("log grep", "<ref> <pattern>", &[
        SOCKET, "--limit N", "--raw", "-C N", "--context N", "--max-bytes N", "--from N",
    ]),
    command("log facts", "<ref> <key>", &[
        SOCKET, "--field NAME", "--limit N", "-C N", "--context N", "--max-bytes N", "--from N",
    ]),
    command("log triage", "<ref>", &[SOCKET]),
    command("eq", "<a_or_ref> <b_or_ref>", &[SOCKET]),
    command("verify-file", "<path> <sha256_or_ref>", &[SOCKET]),
    command("diff", "<file_a> <file_b>", &["--summary"]),
    command(
        "reconcile",
        "<before> <after>",
        &["--key FIELD", "--amount FIELD", "--field FIELD"],
    ),
    command("validate", "<json|yaml|toml|sql> [file]", &[]),
    command("snapshot", "<path>", &[TX, "--legacy"]),
    command("rollback", "[tx_id]", &[TX, "--legacy"]),
    command("ca init", "", &["--dir DIR"]),
    command("ca path", "", &["--dir DIR"]),
    command("ca info", "", &["--dir DIR"]),
    command("install", "", &["--hardened", "--dry-run", ROOT, CA]),
    command("uninstall", "", &["--hardened", "--dry-run", ROOT]),
    command("doctor", "", &[CONFIG, SOCKET]),
    command("demo", "", &[]),
    command("bench", "", &[]),
    command("--version", "", &[]),
    command("--help", "", &[]),
];

impl fmt::Display for Syntax {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "broxy {}", self.name)?;
        for opt in self.options {
            write!(f, " [{opt}]")?;
        }
        if !self.operands.is_empty() {
            write!(f, " {}", self.operands)?;
        }
        Ok(())
    }
}
