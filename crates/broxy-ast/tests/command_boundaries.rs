//! Cross-check the shell and literal-argv entry points using inert command descriptions.
use broxy_ast::{AstGuard, GuardVerdict, ViolationKind};
use proptest::prelude::*;

fn argv(guard: &AstGuard, args: &[&str]) -> GuardVerdict {
    guard.analyze_argv(&args.iter().map(|s| s.to_string()).collect::<Vec<_>>())
}

fn has(verdict: &GuardVerdict, kind: ViolationKind) -> bool {
    verdict.violations().iter().any(|v| v.kind == kind)
}

#[test]
fn field_regressions() {
    let guard = AstGuard::default();
    for target in [
        "/",
        "/*",
        "/.",
        "~",
        "~/",
        "~root",
        "$HOME",
        r#""$HOME""#,
        r#""${HOME}""#,
        r#""${HOME}/""#,
        r#"""$HOME"""#,
        "${HOME:-/}",
        "${HOME:+/}",
        "$HOME/.",
        r#"$(printf %s "$HOME")"#,
        "$PWD",
        r#""$TARGET""#,
        r#""$DIR/""#,
        r#""$(cat path)""#,
        "/etc",
        "/usr",
        "/var",
        "/boot",
        "/home",
        "/root",
    ] {
        let script = format!("rm -rf {target}");
        assert!(
            has(&guard.check(&script), ViolationKind::DestructiveCommand),
            "protected-location rejected: [{script}]"
        );
    }
    for script in [
        r#"d=$HOME; rm -rf "$d""#,
        r#"d=tmp rm -rf "$d""#,
        r#"chmod -R -w "$dest""#,
        "rsync --delete src/ host:/ --exclude cache",
        "rsync --delete src/ / --compress-level 3",
        "bash -o pipefail -c 'rm -rf /'",
        "git push --force-with-lease",
        "git push --force",
        "git push -f",
        "git reset --hard",
        "git clean -fdx",
        "git clean -fd",
        "rsync --delete src/ /",
        r#"rsync --delete src/ "$dst""#,
    ] {
        assert!(
            has(&guard.check(script), ViolationKind::DestructiveCommand),
            "destructive-script rejected: [{script}]"
        );
    }
    for script in [
        "rm -rf ./target/tmp",
        "rm -rf /tmp/broxy-test",
        "rm -rf build/cache",
        "chmod -R 700 ./target/tmp",
        "dd if=broxy.toml of=build/copy",
        "find build/cache -name file -delete",
        "rsync -an --delete src/ /",
        "rsync --delete /etc --archive backup/",
        "git diff",
        "git push",
        "git log",
        "git status",
        "git reset HEAD file",
        "git clean -ndf",
        "rsync -a src/ dst/",
        "rsync --delete src/ dst/",
    ] {
        assert!(
            guard.check(script).is_allowed(),
            "allowed-script rejected: [{script}]"
        );
    }
    let verdict = guard.check("sh -c 'echo {{ref:sec_deadbeef}}'");
    assert_eq!(verdict.violations().len(), 1);
    assert!(has(&verdict, ViolationKind::TaintExfiltration));
    assert!(verdict.violations()[0].reason.contains("sh"));
    assert!(verdict.violations()[0].reason.contains("echo"));
}

#[test]
fn literal_invocations_share_policy() {
    let guard = AstGuard::default();
    assert!(has(
        &argv(&guard, &["cp", "f", "broxy.toml"]),
        ViolationKind::PolicyTampering
    ));
    for command in ["eval", "python", "perl", "node", "echo"] {
        assert!(has(
            &argv(&guard, &[command, "-e", "{{ref:sec_deadbeef}}"]),
            ViolationKind::TaintExfiltration
        ));
    }
    for shell in ["sh", "dash", "bash", "/bin/zsh", "ksh", "ash"] {
        assert!(has(
            &argv(&guard, &["env", shell, "-lc", "rm -rf /"]),
            ViolationKind::DestructiveCommand
        ));
    }
}

#[derive(Clone, Debug)]
enum Target {
    SafeLiteral(String),
    ProtectedSymbolic(String),
    Indeterminate(String),
}

impl Target {
    fn forms(&self) -> Vec<String> {
        match self {
            Self::SafeLiteral(path) | Self::ProtectedSymbolic(path) => vec![
                path.clone(),
                format!("'{path}'"),
                format!("\"{path}/\""),
                format!("{path}/."),
                format!("\"\"{path}\"\""),
            ],
            Self::Indeterminate(name) => vec![
                format!("${name}"),
                format!("\"${{{name}}}/\""),
                format!("\"\"${name}\"\""),
            ],
        }
    }
}

fn gate_cases(default: u32) -> u32 {
    std::env::var("BROXY_GATE_CASES").map_or(default, |value| {
        default.max(value.parse().expect("BROXY_GATE_CASES must be a u32"))
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(gate_cases(ProptestConfig::default().cases)))]
    #[test]
    fn equivalent_targets(
        target in prop_oneof![
            "[a-z]{1,10}".prop_map(|s| Target::SafeLiteral(format!("./build/{s}"))),
            prop::sample::select(vec!["/", "/etc", "/usr", "/boot", "~root", "$HOME"])
                .prop_map(|s| Target::ProtectedSymbolic(s.into())),
            "V[A-Z]{1,8}".prop_map(Target::Indeterminate),
        ],
        operation in prop::sample::select(vec![("rm -rf ", ""), ("chmod -R 700 ", ""),
            ("chown -R user ", ""), ("dd of=", ""), ("find ", " -delete"), ("rsync --delete src/ ", "")]),
    ) {
        let guard = AstGuard::default();
        let expected = !matches!(target, Target::SafeLiteral(_));
        for word in target.forms() {
            let (prefix, suffix) = operation;
            for script in [
                format!("{prefix}{word}{suffix}"),
                format!("d={word}; {prefix}\"$d\"{suffix}"),
            ] {
                let verdict = guard.check(&script);
                prop_assert_eq!(verdict.is_allowed(), !expected, "{}", script);
                prop_assert_eq!(has(&verdict, ViolationKind::DestructiveCommand), expected, "{}", script);
            }
        }
    }

    #[test]
    fn nested_interpreters_report_each_sink_once(
        shells in prop::collection::vec(prop::sample::select(vec!["sh", "bash"]), 0..=4),
        sinks in prop::collection::vec(prop::sample::select(vec!["echo", "curl", "printf"]), 1..=3),
    ) {
        let mut script = sinks.iter().map(|s| format!("{s} {{{{ref:sec_deadbeef}}}}")).collect::<Vec<_>>().join("; ");
        for shell in shells {
            script = format!("{shell} -c '{}'", script.replace('\'', "'\\''"));
        }
        let verdict = AstGuard::default().check(&script);
        prop_assert_eq!(verdict.violations().iter().filter(|v| v.kind == ViolationKind::TaintExfiltration).count(), sinks.len(), "{}", script);
    }

    #[test]
    fn argv_preserves_data(
        executable in prop::sample::select(vec!["printf", "echo", "grep"]),
        args in prop::collection::vec(prop_oneof![prop::sample::select(vec![";", "|", "$(rm -rf /)", "`id`", "'",
             "a b", "--unsafe", "\"x", ""]).prop_map(str::to_owned), ".{0,40}"], 0..12),
        target in prop::sample::select(vec!["/", "/etc", "$HOME", "~root"]),
    ) {
        let guard = AstGuard::default();
        let mut words = vec![executable];
        words.extend(args.iter().map(String::as_str));
        prop_assert!(argv(&guard, &words).is_allowed());
        let script = format!("rm -rf {target}");
        prop_assert!(has(&argv(&guard, &["bash", "-ec", &script]), ViolationKind::DestructiveCommand));
        prop_assert!(has(&argv(&guard, &["rm", "-rf", target]), ViolationKind::DestructiveCommand));
    }
}
