use broxy_gate::domain::{
    cli::{Action, Scope, parse},
    mutants::{CATALOG, patch},
    ratchet::{Table, add},
};
use std::{collections::BTreeSet, fs, path::Path, process::Command};
type TestResult = Result<(), Box<dyn std::error::Error>>;
fn args(cmd: &str) -> Vec<String> {
    cmd.split_whitespace().map(str::to_owned).collect()
}

#[test]
fn profiles_and_scope() -> TestResult {
    for (line, cases, scope) in [
        ("run", 256, Scope::All),
        (
            "run --profile full --mutants-only",
            1000,
            Scope::OnlyMutants,
        ),
        ("run --cases 3 --skip-mutants", 3, Scope::WithoutMutants),
    ] {
        let Action::Run(opts) = parse(args(line))?.action else {
            return Err("missing run".into());
        };
        assert_eq!((opts.cases, opts.scope), (cases, scope));
    }
    for cmd in [
        "run --cases 0",
        "run --profile daily",
        "run --mutants-only --skip-mutants",
        "ratchet --seed 1",
        "run --seed --cases 15",
        "run --baseline HEAD",
        "run --jobs 0",
        "run --jobs 17",
        "run --linker unknown",
        "run --changed-since --json",
    ] {
        assert!(parse(args(cmd)).is_err(), "{cmd}");
    }
    let Action::Run(inc) = parse(args("run --changed-since HEAD~1 --jobs 4 --linker mold"))?.action
    else {
        return Err("missing incremental run".into());
    };
    assert!(inc.incremental);
    assert_eq!(inc.changed_since.as_deref(), Some("HEAD~1"));
    assert_eq!(inc.jobs, Some(4));
    assert_eq!(inc.linker, broxy_gate::domain::cli::LinkerMode::Mold);

    let Action::Run(prof_inc) = parse(args("run --profile incremental"))?.action else {
        return Err("missing incremental profile".into());
    };
    assert!(prof_inc.incremental);
    assert_eq!(prof_inc.cases, 256);
    Ok(())
}
#[test]
fn every_mutant_has_one_independent_source_line() -> TestResult {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut seen = BTreeSet::new();
    let mut packages = BTreeSet::new();
    for m in CATALOG {
        let original = fs::read_to_string(root.join(m.path))?;
        let changed = patch(&original, m)?;
        let differences = original
            .lines()
            .zip(changed.lines())
            .filter(|(a, b)| a != b)
            .count();
        assert_eq!(differences, 1);
        assert_eq!(original.lines().count(), changed.lines().count());
        assert!(seen.insert((m.path, m.before)));
        assert!(patch("", m).is_err());
        assert!(patch(&format!("{original}\n{}", original), m).is_err());
        packages.insert(m.package);
    }
    assert_eq!(seen.len(), 42);
    assert_eq!(packages.len(), 10);
    Ok(())
}
#[test]
fn ratchet_counts_source_and_ignores_literal_keywords() -> TestResult {
    let mut totals = Table::new();
    let code = "r###\"unsafe //\"###\n/* x /* unsafe */ */ unsafe { go() }\n\"unsafe\" // unsafe\n";
    add(&mut totals, "crates/sample/src/domain/code.rs", code)?;
    add(
        &mut totals,
        "crates/sample/src/shell/io.rs",
        "// fplint: allow(rule): test\n",
    )?;
    add(&mut totals, "crates/sample/tests/check.rs", "one\ntwo")?;
    let m = totals.get("sample").ok_or("missing sample")?;
    assert_eq!((m.domain_loc, m.shell_loc, m.tests_loc), (3, 1, 2));
    assert_eq!(m.domain_share_pct, 75.0);
    assert_eq!(
        (
            m.max_src_file_loc,
            m.fplint_allow_count,
            m.unsafe_in_domain_count
        ),
        (3, 1, 1)
    );
    let change = m.delta(m);
    assert_eq!(
        (change.domain_loc, change.shell_loc, change.tests_loc),
        (0, 0, 0)
    );
    let mut edge = Table::new();
    let edge_code = concat!(
        "#!/usr/bin/env unsafe\n",
        "let a = '\\x27'; let b = '\\u{0027}'; let c = r#unsafe; // fplint:",
        " allow(p1): inline\n",
        "/* fplint:",
        "allow(p2) */ unsafe { 1 }\n",
    );
    add(&mut edge, "crates/edge/src/domain.rs", edge_code)?;
    let em = edge.get("edge").ok_or("missing edge")?;
    assert_eq!(
        (
            em.domain_loc,
            em.fplint_allow_count,
            em.unsafe_in_domain_count
        ),
        (3, 2, 1)
    );
    let empty_report = broxy_gate::domain::report::Report {
        cleanup_error: None,
        schema_version: 1,
        verdict: "FAIL",
        git_head: "deadbeef".into(),
        profile: "quick".into(),
        seed: 1,
        cases: 256,
        layers: std::collections::BTreeMap::from([(
            'A',
            broxy_gate::domain::report::Layer {
                status: broxy_gate::domain::report::Status::Skipped,
                elapsed_ms: 0,
                details: serde_json::Value::Null,
            },
        )]),
    };
    assert!(!empty_report.passed());
    Ok(())
}
#[test]
fn ratchet_subcommand_rejects_unknown_baseline() -> TestResult {
    let bin = env!("CARGO_BIN_EXE_broxy-gate");
    let bad = Command::new(bin)
        .args(["ratchet", "--baseline", "no-such-ironclad-baseline"])
        .output()?;
    assert!(!bad.status.success());
    Ok(())
}

#[test]
fn bom_shebang_and_combining_identifiers_preserve_token_boundaries() -> TestResult {
    let mut table = Table::new();
    let source = "\u{feff}#!/usr/bin/env unsafe\na\u{301}unsafe a\u{203f}unsafe unsafe {}";
    add(&mut table, "crates/example/src/domain.rs", source)?;
    assert_eq!(table["example"].unsafe_in_domain_count, 1);
    Ok(())
}

#[test]
fn required_mutant_inventory_is_complete_and_unique() {
    use broxy_gate::domain::mutants::{REQUIRED_MUTANT_IDS, validate};
    assert_eq!(REQUIRED_MUTANT_IDS.len(), 42);
    let duplicate: Vec<_> = CATALOG
        .iter()
        .map(|m| broxy_gate::domain::mutants::Mutant {
            id: CATALOG[0].id,
            ..*m
        })
        .collect();
    assert!(validate(&duplicate).is_err());
    assert!(validate(CATALOG).is_ok());
    assert!(validate(&CATALOG[1..]).is_err());
    assert!(validate(&[]).is_err());
}

#[test]
fn dangling_workspace_symlink_fails_scratch_setup() -> TestResult {
    let repo = std::env::temp_dir().join(format!("broxy-gate-link-test-{} ", std::process::id()));
    fs::create_dir(&repo)?;
    let result = (|| -> TestResult {
        assert!(
            Command::new("git")
                .args(["init", "-q"])
                .current_dir(&repo)
                .status()?
                .success()
        );
        assert!(
            Command::new("git")
                .args([
                    "-c",
                    "user.name=test",
                    "-c",
                    "user.email=test@localhost",
                    "commit",
                    "--allow-empty",
                    "-qm",
                    "fixture"
                ])
                .current_dir(&repo)
                .status()?
                .success()
        );
        std::os::unix::fs::symlink("absent", repo.join("dangling"))?;
        let out = Command::new(env!("CARGO_BIN_EXE_broxy-gate"))
            .args(["run", "--json"])
            .current_dir(&repo)
            .output()?;
    assert!(!out.status.success());
    assert!(String::from_utf8(out.stdout)?.contains("unsupported workspace entry dangling"));
    Ok(())
})();
    fs::remove_dir_all(repo)?;
    result
}

#[test]
fn bom_commented_inner_attribute_is_not_discarded_as_shebang() -> TestResult {
    for valid_attr in [
        "\u{feff}#!/* note */[allow(dead_code)] const _: &str = stringify!(unsafe);\n",
        "#!\u{200e}[allow(dead_code)] const _: &str = stringify!(unsafe);\n",
        "#!\u{200f}[allow(dead_code)] const _: &str = stringify!(unsafe);\n",
        "#!/**/[allow(dead_code)] const _: &str = stringify!(unsafe);\n",
        "#!/*** ok */[allow(dead_code)] const _: &str = stringify!(unsafe);\n",
        "#!//// ok\n[allow(dead_code)] const _: &str = stringify!(unsafe);\n",
    ] {
        let mut totals = Table::new();
        add(&mut totals, "crates/attr/src/domain/code.rs", valid_attr)?;
        assert_eq!(totals["attr"].unsafe_in_domain_count, 1, "{valid_attr:?}");
    }
    for doc_shebang in [
        "#!/// unsafe\nfn ok() {}\n",
        "#!//! unsafe\nfn ok() {}\n",
        "#!/** doc */ [allow(dead_code)] const _: &str = stringify!(unsafe);\nfn ok() {}\n",
        "#!/*! doc */ [allow(dead_code)] const _: &str = stringify!(unsafe);\nfn ok() {}\n",
    ] {
        let mut totals = Table::new();
        add(&mut totals, "crates/sheb/src/domain/code.rs", doc_shebang)?;
        assert_eq!(totals["sheb"].unsafe_in_domain_count, 0, "{doc_shebang:?}");
    }
    Ok(())
}
