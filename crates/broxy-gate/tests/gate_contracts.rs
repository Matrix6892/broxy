use broxy_gate::domain::{
    cli::{Action, Scope, StandaloneMode, parse},
    mutants::{CATALOG, patch},
    ratchet::{Table, add},
};
use serde_json::Value;
use std::{collections::BTreeSet, fs, path::Path, process::Command};
type TestResult = Result<(), Box<dyn std::error::Error>>;
fn args(cmd: &str) -> Vec<String> {
    cmd.split_whitespace().map(str::to_owned).collect()
}

#[test]
fn build_writers_must_not_name_unmanaged_arena_paths() -> TestResult {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    // Gate also runs these tests from a frozen scratch copy without .git.
    let mode = if repo.join(".git").exists() {
        "--untracked"
    } else {
        "--no-index"
    };
    let output = Command::new("git")
        .current_dir(repo)
        .args([
            "grep",
            mode,
            "-lE",
            "/mnt/vint-build-arena/agent|broxy-(main-r5|w3-visual|r5-work-)",
            "--",
            "crates/broxy-gate/src",
            "tools/*.py",
            "tools/*.sh",
            "tools/*.rs",
            // Frozen code is verified by the E4, E6 and E7 evidence manifests.
            ":(exclude)tools/gate2_lab/e4/run.sh",
            ":(exclude)tools/gate2_lab/r5/freeze_e6.sh",
            ":(exclude)tools/gate2_lab/r5/freeze_e7.sh",
            // Network poller runs outside build scopes and does not invoke Cargo.
            ":(exclude)tools/gate2_lab/poll45.sh",
            // These consumers only read an existing executable.
            ":(exclude)tools/data_sourcing/build_ood_exam_v3.py",
            ":(exclude)tools/data_sourcing/gate.py",
            ":(exclude)tools/gate2_lab/r7/test_viterbi_parity_r7.py",
        ])
        .output()?;
    assert_eq!(
        output.status.code(),
        Some(1),
        "legacy paths or git grep failure: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    Ok(())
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
        "standalone --baseline HEAD",
        "standalone --cases 1",
        "run --static-only",
        "ratchet --static-only",
    ] {
        assert!(parse(args(cmd)).is_err(), "{cmd}");
    }
    let standalone_full = parse(args("standalone"))?;
    assert_eq!(standalone_full.action, Action::Standalone(StandaloneMode::Full));
    assert!(!standalone_full.json);
    let standalone_static = parse(args("standalone --static-only --json"))?;
    assert_eq!(
        standalone_static.action,
        Action::Standalone(StandaloneMode::StaticOnly)
    );
    assert!(standalone_static.json);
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
        .current_dir(git_workspace_root())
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

fn git_workspace_root() -> std::path::PathBuf {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    if root.join(".git").exists() {
        root
    } else if let Some(src) = std::env::var_os("BROXY_GATE_SOURCE_REPO") {
        std::path::PathBuf::from(src)
    } else {
        root
    }
}

fn git_stdout(repo: &Path, args: &[&str]) -> Result<String, Box<dyn std::error::Error>> {
    let out = Command::new("git").args(args).current_dir(repo).output()?;
    if !out.status.success() {
        return Err(format!("git {args:?} failed").into());
    }
    Ok(String::from_utf8(out.stdout)?)
}

fn assert_git_stamp(repo: &Path, report: &Value) -> TestResult {
    let head = git_stdout(repo, &["rev-parse", "HEAD"])?;
    let tree = git_stdout(repo, &["rev-parse", "HEAD^{tree}"])?;
    let dirty = !git_stdout(repo, &["status", "--porcelain"])?.trim().is_empty();
    assert_eq!(report["git_commit_sha"].as_str(), Some(head.trim()));
    assert_eq!(report["git_tree_sha"].as_str(), Some(tree.trim()));
    assert_eq!(report["git_dirty"].as_bool(), Some(dirty));
    Ok(())
}

#[test]
fn standalone_static_only_covers_three_manifests_and_stamps_git() -> TestResult {
    let root = git_workspace_root();
    let target = std::env::temp_dir().join("unused-static-only-target");
    let out = Command::new(env!("CARGO_BIN_EXE_broxy-gate"))
        .args(["standalone", "--static-only", "--json"])
        .env("CARGO_TARGET_DIR", &target)
        .env_remove("VINT_ARENA_SHIM_ACTIVE")
        .current_dir(&root)
        .output()?;
    let report: Value = serde_json::from_slice(&out.stdout)?;
    assert_git_stamp(&root, &report)?;
    assert_eq!(report["mode"].as_str(), Some("static_only"));
    let tools = report["tools"].as_object().ok_or("missing tools map")?;
    assert_eq!(tools.len(), 3);
    for (name, manifest) in [
        ("bench-v2-engine", "tools/bench_v2/engine/Cargo.toml"),
        ("visual-lab", "tools/visual-lab/Cargo.toml"),
        ("bitwarden-lab", "tools/bitwarden-lab/Cargo.toml"),
    ] {
        let entry = tools.get(name).ok_or(format!("missing tool {name}"))?;
        assert_eq!(entry.get("target_dir").and_then(Value::as_str), target.to_str());
        assert_eq!(entry["manifest_path"].as_str(), Some(manifest));
        assert_eq!(entry["manifest_present"].as_bool(), Some(true));
        assert!(entry["src_file_count"].as_u64().unwrap_or(0) > 0);
        assert_eq!(entry["fplint_allow_count"].as_i64(), Some(0));
        assert_eq!(entry["rust_allow_count"].as_i64(), Some(0));
        assert_eq!(entry["unsafe_in_domain_count"].as_i64(), Some(0));
        assert!(
            entry["max_src_file_loc"].as_i64().is_some_and(|n| (1..=350).contains(&n)),
            "{name}: {:?}",
            entry
        );
    }
    assert!(out.status.success(), "standalone report failed: {report}");
    assert_eq!(report["verdict"].as_str(), Some("PASS"));
    Ok(())
}

#[test]
fn standalone_static_only_fails_closed_on_loc_and_allow_violations() -> TestResult {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos();
    let repo = std::env::temp_dir().join(format!("broxy-standalone-fixture-{}-{nanos}", std::process::id()));
    let bin = env!("CARGO_BIN_EXE_broxy-gate");
    let run_fixture = || -> TestResult {
        let allow_literal = concat!("fn main() { let _ = \"#[", "allow(dead_code)]\"; }\n");
        let allow_comment = concat!(
            "// #[", "allow(dead_code)]\n",
            "#[doc = \"", "allow(dead_code)\"]\n",
            "#[doc = r#\"r#", "allow(dead_code)\"#]\n",
            "pub fn r#", "allow() {}\n",
        );
        for (dir, src_rel, code) in [
            ("tools/bench_v2/engine", "src/main.rs", allow_literal),
            ("tools/visual-lab", "src/domain/lib.rs", allow_comment),
            ("tools/bitwarden-lab", "src/domain/lib.rs", "pub fn ok() {}\n"),
        ] {
            let full = repo.join(dir);
            fs::create_dir_all(full.join(src_rel).parent().ok_or("bad path")?)?;
            fs::write(full.join("Cargo.toml"), "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\n")?;
            fs::write(full.join(src_rel), code)?;
        }
        let _ = git_stdout(&repo, &["init", "-q"])?;
        let _ = git_stdout(&repo, &["add", "."])?;
        let _ = git_stdout(
            &repo,
            &["-c", "user.name=test", "-c", "user.email=test@localhost", "commit", "-qm", "init"],
        )?;

        let clean = Command::new(bin).args(["standalone", "--static-only", "--json"]).current_dir(&repo).output()?;
        let clean_json: Value = serde_json::from_slice(&clean.stdout)?;
        assert!(clean.status.success(), "clean fixture failed: {clean_json}");
        assert_eq!(clean_json["verdict"].as_str(), Some("PASS"));
        assert_eq!(clean_json["git_dirty"].as_bool(), Some(false));
        assert_git_stamp(&repo, &clean_json)?;

        let bench_main = repo.join("tools/bench_v2/engine/src/main.rs");
        fs::write(&bench_main, "fn main() {}\n".repeat(351))?;
        let over_loc = Command::new(bin).args(["standalone", "--static-only", "--json"]).current_dir(&repo).output()?;
        let over_json: Value = serde_json::from_slice(&over_loc.stdout)?;
        assert!(!over_loc.status.success());
        assert_eq!(over_json["verdict"].as_str(), Some("FAIL"));
        assert_eq!(over_json["git_dirty"].as_bool(), Some(true));
        assert_eq!(over_json["tools"]["bench-v2-engine"]["status"].as_str(), Some("fail"));
        assert_eq!(over_json["tools"]["bench-v2-engine"]["max_src_file_loc"].as_i64(), Some(351));
        fs::write(&bench_main, "fn main() {}\n")?;

        let visual_src = repo.join("tools/visual-lab/src/domain/lib.rs");
        fs::write(
            &visual_src,
            concat!(
                "#[", "allow(dead_code)]\n",
                "#![", "allow(unused)]\n",
                "# ! [", "allow(dead_code)]\n",
                "#[cfg_attr(all(), ", "allow(dead_code))]\n",
                "#[cfg_attr(not(test), cfg_attr(any(), ", "allow(unused)))]\n",
                "#![r#", "allow(dead_code)]\n",
                "#[r#", "allow(clippy::all)]\n",
                "#![cfg_attr(all(), r#", "allow(dead_code))]\n",
                "#[r#cfg_attr(all(), r#", "allow(unused))]\n",
                "#[r#cfg_attr(all(), ", "allow(dead_code))]\n",
                "pub fn bad() {}\n",
            ),
        )?;
        let allow_out = Command::new(bin).args(["standalone", "--static-only", "--json"]).current_dir(&repo).output()?;
        let allow_json: Value = serde_json::from_slice(&allow_out.stdout)?;
        assert!(!allow_out.status.success());
        assert_eq!(allow_json["verdict"].as_str(), Some("FAIL"));
        assert_eq!(allow_json["tools"]["visual-lab"]["status"].as_str(), Some("fail"));
        assert_eq!(allow_json["tools"]["visual-lab"]["rust_allow_count"].as_i64(), Some(10));
        fs::write(&visual_src, "pub fn ok() {}\n")?;

        let bw_src = repo.join("tools/bitwarden-lab/src/domain/lib.rs");
        fs::write(&bw_src, concat!("// fplint:", " allow(p1): test\npub fn bad() { unsafe {} }\n"))?;
        let pragma_out = Command::new(bin).args(["standalone", "--static-only", "--json"]).current_dir(&repo).output()?;
        let pragma_json: Value = serde_json::from_slice(&pragma_out.stdout)?;
        assert!(!pragma_out.status.success());
        assert_eq!(pragma_json["tools"]["bitwarden-lab"]["fplint_allow_count"].as_i64(), Some(1));
        assert_eq!(pragma_json["tools"]["bitwarden-lab"]["unsafe_in_domain_count"].as_i64(), Some(1));
        fs::write(&bw_src, "pub fn ok() {}\n")?;

        fs::remove_file(repo.join("tools/bitwarden-lab/Cargo.toml"))?;
        let missing = Command::new(bin).args(["standalone", "--static-only", "--json"]).current_dir(&repo).output()?;
        let missing_json: Value = serde_json::from_slice(&missing.stdout)?;
        assert!(!missing.status.success());
        assert_eq!(missing_json["tools"]["bitwarden-lab"]["manifest_present"].as_bool(), Some(false));
        Ok(())
    };
    let result = run_fixture();
    let _ = fs::remove_dir_all(&repo);
    result
}

#[test]
fn ratchet_baseline_stamps_git_commit_tree_and_dirty() -> TestResult {
    let root = git_workspace_root();
    let out = Command::new(env!("CARGO_BIN_EXE_broxy-gate"))
        .args(["ratchet", "--baseline", "fbe4178", "--json"])
        .current_dir(&root)
        .output()?;
    assert!(out.status.success(), "ratchet failed: {}", String::from_utf8_lossy(&out.stderr));
    let report: Value = serde_json::from_slice(&out.stdout)?;
    assert_git_stamp(&root, &report)?;
    assert!(
        report["baseline"]
            .as_str()
            .is_some_and(|sha| sha.starts_with("fbe4178"))
    );
    assert!(report["crates"].as_object().is_some_and(|m| !m.is_empty()));
    assert!(report["delta"].as_object().is_some());
    Ok(())
}

#[test]
fn run_report_stamps_git_commit_tree_and_dirty() -> TestResult {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos();
    let repo = std::env::temp_dir().join(format!("broxy-gate-run-stamp-{}-{nanos}", std::process::id()));
    fs::create_dir(&repo)?;
    let run_check = || -> TestResult {
        let _ = git_stdout(&repo, &["init", "-q"])?;
        let _ = git_stdout(
            &repo,
            &["-c", "user.name=test", "-c", "user.email=test@localhost", "commit", "--allow-empty", "-qm", "init"],
        )?;
        std::os::unix::fs::symlink("absent", repo.join("dangling"))?;
        let out = Command::new(env!("CARGO_BIN_EXE_broxy-gate"))
            .args(["run", "--json"])
            .current_dir(&repo)
            .output()?;
        assert!(!out.status.success());
        let report: Value = serde_json::from_slice(&out.stdout)?;
        assert_git_stamp(&repo, &report)?;
        assert_eq!(report["git_commit_sha"], report["git_head"]);
        assert_eq!(report["git_dirty"].as_bool(), Some(true));
        Ok(())
    };
    let result = run_check();
    let _ = fs::remove_dir_all(&repo);
    result
}

#[test]
fn standalone_rejects_symlink_manifest_and_src_root_and_ignores_git_untracked_hide() -> TestResult {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos();
    let base = std::env::temp_dir().join(format!("broxy-standalone-p1-{}-{nanos}", std::process::id()));
    let repo = base.join("repo");
    let external = base.join("external");
    let bin = env!("CARGO_BIN_EXE_broxy-gate");
    let run_check = || -> TestResult {
        fs::create_dir_all(&external)?;
        fs::write(external.join("Cargo.toml"), "[package]\nname = \"ext\"\nversion = \"0.1.0\"\n")?;
        fs::create_dir_all(external.join("src"))?;
        fs::write(external.join("src/lib.rs"), "pub fn ext() {}\n")?;
        for (dir, src_rel) in [
            ("tools/bench_v2/engine", "src/main.rs"),
            ("tools/visual-lab", "src/domain/lib.rs"),
            ("tools/bitwarden-lab", "src/domain/lib.rs"),
        ] {
            let full = repo.join(dir);
            fs::create_dir_all(full.join(src_rel).parent().ok_or("bad path")?)?;
            fs::write(full.join("Cargo.toml"), "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\n")?;
            fs::write(full.join(src_rel), "pub fn ok() {}\n")?;
        }
        let _ = git_stdout(&repo, &["init", "-q"])?;
        let _ = git_stdout(&repo, &["add", "."])?;
        let _ = git_stdout(
            &repo,
            &["-c", "user.name=test", "-c", "user.email=test@localhost", "commit", "-qm", "init"],
        )?;

        // Local status.showUntrackedFiles=no + existing index.lock must NOT break or hide dirty state.
        let _ = git_stdout(&repo, &["config", "status.showUntrackedFiles", "no"])?;
        fs::write(repo.join(".git/index.lock"), "lock")?;
        fs::write(repo.join("hidden-untracked.txt"), "dirty\n")?;
        let dirty_out = Command::new(bin)
            .args(["standalone", "--static-only", "--json"])
            .current_dir(&repo)
            .output()?;
        let dirty_json: Value = serde_json::from_slice(&dirty_out.stdout)?;
        assert!(dirty_out.status.success(), "lock/untracked check failed: {dirty_json}");
        assert_eq!(dirty_json["git_dirty"].as_bool(), Some(true));
        fs::remove_file(repo.join("hidden-untracked.txt"))?;
        fs::remove_file(repo.join(".git/index.lock"))?;

        // Symlinked Cargo.toml manifest must fail closed.
        let bw_manifest = repo.join("tools/bitwarden-lab/Cargo.toml");
        fs::remove_file(&bw_manifest)?;
        std::os::unix::fs::symlink(external.join("Cargo.toml"), &bw_manifest)?;
        let sym_manifest = Command::new(bin)
            .args(["standalone", "--static-only", "--json"])
            .current_dir(&repo)
            .output()?;
        let sym_m_json: Value = serde_json::from_slice(&sym_manifest.stdout)?;
        assert!(!sym_manifest.status.success());
        assert_eq!(sym_m_json["verdict"].as_str(), Some("FAIL"));
        assert_eq!(sym_m_json["tools"]["bitwarden-lab"]["manifest_present"].as_bool(), Some(false));
        assert!(
            sym_m_json["tools"]["bitwarden-lab"]["static_error"]
                .as_str()
                .is_some_and(|e| e.contains("symlink"))
        );
        fs::remove_file(&bw_manifest)?;
        fs::write(&bw_manifest, "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\n")?;

        // Symlinked src/ root directory must fail closed.
        let vl_src = repo.join("tools/visual-lab/src");
        fs::remove_dir_all(&vl_src)?;
        std::os::unix::fs::symlink(external.join("src"), &vl_src)?;
        let sym_src = Command::new(bin)
            .args(["standalone", "--static-only", "--json"])
            .current_dir(&repo)
            .output()?;
        let sym_s_json: Value = serde_json::from_slice(&sym_src.stdout)?;
        assert!(!sym_src.status.success());
        assert_eq!(sym_s_json["verdict"].as_str(), Some("FAIL"));
        assert_eq!(sym_s_json["tools"]["visual-lab"]["status"].as_str(), Some("fail"));
        assert!(
            sym_s_json["tools"]["visual-lab"]["static_error"]
                .as_str()
                .is_some_and(|e| e.contains("symlink"))
        );
        Ok(())
    };
    let result = run_check();
    let _ = fs::remove_dir_all(&base);
    result
}

#[test]
fn standalone_pattern_whitespace_inner_attrs_and_shebang() -> TestResult {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos();
    let repo = std::env::temp_dir().join(format!("broxy-standalone-pws-{}-{nanos}", std::process::id()));
    let bin = env!("CARGO_BIN_EXE_broxy-gate");
    let run_check = || -> TestResult {
        for (dir, src_rel, code) in [
            ("tools/bench_v2/engine", "src/main.rs", "#!/usr/bin/env rustc\nfn main() {}\n"),
            (
                "tools/visual-lab",
                "src/domain/lib.rs",
                concat!("#!/usr/bin/env #[", "allow(dead_code)]\npub fn ok() {}\n"),
            ),
            ("tools/bitwarden-lab", "src/domain/lib.rs", "pub fn ok() {}\n"),
        ] {
            let full = repo.join(dir);
            fs::create_dir_all(full.join(src_rel).parent().ok_or("bad path")?)?;
            fs::write(full.join("Cargo.toml"), "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\n")?;
            fs::write(full.join(src_rel), code)?;
        }
        let _ = git_stdout(&repo, &["init", "-q"])?;
        let _ = git_stdout(&repo, &["add", "."])?;
        let _ = git_stdout(
            &repo,
            &["-c", "user.name=test", "-c", "user.email=test@localhost", "commit", "-qm", "init"],
        )?;

        let shebang_ok = Command::new(bin)
            .args(["standalone", "--static-only", "--json"])
            .current_dir(&repo)
            .output()?;
        let shebang_json: Value = serde_json::from_slice(&shebang_ok.stdout)?;
        assert!(shebang_ok.status.success(), "valid shebang failed: {shebang_json}");
        assert_eq!(shebang_json["verdict"].as_str(), Some("PASS"));
        assert_eq!(shebang_json["tools"]["bench-v2-engine"]["rust_allow_count"].as_i64(), Some(0));
        assert_eq!(shebang_json["tools"]["visual-lab"]["rust_allow_count"].as_i64(), Some(0));

        let target = repo.join("tools/visual-lab/src/domain/lib.rs");
        for case in [
            concat!("#!\u{200e}[", "allow(dead_code)]\npub fn bad() {}\n"),
            concat!("\u{feff}#!\u{200e}[", "allow(dead_code)]\npub fn bad() {}\n"),
            concat!("#!\u{200f}[", "allow(dead_code)]\npub fn bad() {}\n"),
            concat!("#\u{200e}!\u{200f}[", "allow(dead_code)]\npub fn bad() {}\n"),
            concat!("#[", "allow\u{200e}(dead_code)]\npub fn bad() {}\n"),
        ] {
            fs::write(&target, case)?;
            let out = Command::new(bin)
                .args(["standalone", "--static-only", "--json"])
                .current_dir(&repo)
                .output()?;
            let report: Value = serde_json::from_slice(&out.stdout)?;
            assert!(!out.status.success(), "case did not fail closed: {case:?}");
            assert_eq!(report["verdict"].as_str(), Some("FAIL"), "{case:?}");
            assert_eq!(
                report["tools"]["visual-lab"]["rust_allow_count"].as_i64(),
                Some(1),
                "{case:?}"
            );
        }
        Ok(())
    };
    let result = run_check();
    let _ = fs::remove_dir_all(&repo);
    result
}

#[test]
fn standalone_and_shell_guard_reject_conflicting_cargo_build_dir() -> TestResult {
    let root = git_workspace_root();
    if !Path::new("/mnt/vint-build-arena").exists() {
        return Ok(());
    }
    let out = Command::new(env!("CARGO_BIN_EXE_broxy-gate"))
        .args(["standalone", "--json"])
        .env("CARGO_BUILD_BUILD_DIR", "bad-build")
        .current_dir(&root)
        .output()?;
    assert!(!out.status.success(), "CARGO_BUILD_BUILD_DIR must be rejected");
    let report: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(report["verdict"].as_str(), Some("FAIL"));
    let err = report["tools"]["bench-v2-engine"]["checks"]["clippy"]["error"]
        .as_str()
        .unwrap_or("");
    assert!(
        err.contains("~/.local/bin/vint-ramshift --pool 2 -- <command>"),
        "unexpected error: {report}"
    );

    let sh = Command::new("bash")
        .arg(root.join("tools/build-slot.sh"))
        .env("CARGO_BUILD_BUILD_DIR", "bad-build")
        .current_dir(&root)
        .output()?;
    assert!(!sh.status.success(), "build-slot.sh must reject CARGO_BUILD_BUILD_DIR");
    assert!(
        String::from_utf8_lossy(&sh.stderr)
            .contains("~/.local/bin/vint-ramshift --pool 2 -- <command>")
    );
    Ok(())
}

#[test]
fn cached_scratch_avoids_symlinks_and_survives_sigkill_cleanly() -> TestResult {
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::process::Stdio;

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos();
    let base = std::env::temp_dir()
        .canonicalize()?
        .join(format!("broxy-sigkill-cache-{}-{nanos}", std::process::id()));
    let repo = base.join("repo");
    let cache = base.join("cache");
    let fake_bin = base.join("bin");
    let marker = base.join("marker.txt");
    fs::create_dir_all(&repo)?;
    fs::create_dir_all(&cache)?;
    fs::create_dir_all(&fake_bin)?;

    let run = (|| -> TestResult {
        assert!(Command::new("git").args(["init", "-q"]).current_dir(&repo).status()?.success());
        fs::write(repo.join("Cargo.toml"), "[package]\nname=\"p\"\nversion=\"0.1.0\"\nedition=\"2021\"\n")?;
        assert!(Command::new("git").args(["add", "."]).current_dir(&repo).status()?.success());
        assert!(
            Command::new("git")
                .args(["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "init"])
                .current_dir(&repo)
                .status()?
                .success()
        );
        let fake_cargo = fake_bin.join("cargo");
        fs::write(
            &fake_cargo,
            format!(
                "#!/bin/sh\nprintf '%s\\n%s\\n%s\\n%s\\n' \"$PWD\" \"${{CARGO_TARGET_DIR:-}}\" \"${{CARGO_BUILD_BUILD_DIR:-}}\" \"$$\" > '{}'\nexec sleep 30\n",
                marker.display()
            ),
        )?;
        fs::set_permissions(&fake_cargo, fs::Permissions::from_mode(0o700))?;
        let path_env = format!("{}:{}", fake_bin.display(), std::env::var("PATH")?);
        let mut child = Command::new(env!("CARGO_BIN_EXE_broxy-gate"))
            .args(["run", "--profile", "quick", "--json"])
            .current_dir(&repo)
            .env("PATH", path_env)
            .env("BROXY_GATE_CACHE", &cache)
            .env_remove("CARGO_BUILD_BUILD_DIR")
            .env_remove("CARGO_BUILD_TARGET_DIR")
            .env_remove("CARGO_BUILD_OUT_DIR")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !marker.exists() && std::time::Instant::now() < deadline {
            if child.try_wait()?.is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        if !marker.exists() {
            let out = child.wait_with_output()?;
            return Err(format!(
                "gate exited before fake cargo: status={} stdout={} stderr={}",
                out.status,
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr),
            )
            .into());
        }
        child.kill()?;
        let _ = child.wait()?;

        let recorded = fs::read_to_string(&marker)?;
        let mut lines = recorded.lines();
        let scratch_dir = PathBuf::from(lines.next().ok_or("missing scratch pwd")?);
        let cargo_target = PathBuf::from(lines.next().ok_or("missing cargo target")?);
        let build_dir = lines.next().unwrap_or("");
        if let Some(fake_pid) = lines.next().filter(|p| p.bytes().all(|b| b.is_ascii_digit())) {
            let _ = Command::new("kill").args(["-9", fake_pid]).status();
            let proc_path = PathBuf::from("/proc").join(fake_pid);
            let wait_deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
            while proc_path.exists() && std::time::Instant::now() < wait_deadline {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            assert!(!proc_path.exists(), "fake cargo pid {fake_pid} survived cleanup");
        }
        assert_eq!(cargo_target, cache.join("gate-target"));
        assert!(build_dir.is_empty(), "CARGO_BUILD_BUILD_DIR leaked: {build_dir}");
        assert!(scratch_dir.is_dir(), "expected orphaned scratch after SIGKILL");

        let mut stack = vec![scratch_dir.clone()];
        while let Some(dir) = stack.pop() {
            for entry in fs::read_dir(&dir)? {
                let entry = entry?;
                let ft = entry.file_type()?;
                assert!(!ft.is_symlink(), "symlink left in cached scratch: {}", entry.path().display());
                if ft.is_dir() {
                    stack.push(entry.path());
                }
            }
        }
        let _ = fs::remove_dir_all(&scratch_dir);
        Ok(())
    })();
    let _ = fs::remove_dir_all(&base);
    run
}

#[test]
fn non_frozen_tools_cargo_scripts_source_build_slot_guard() -> TestResult {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mode = if repo.join(".git").exists() {
        "--untracked"
    } else {
        "--no-index"
    };
    // Scripts SHA-pinned by frozen evidence manifests under .broxy/gate2-round* are immutable.
    let output = Command::new("git")
        .current_dir(&repo)
        .args([
            "grep",
            mode,
            "-lE",
            "(^|[[:space:];&|(])cargo([[:space:]]|$)",
            "--",
            "tools/*.sh",
            "tools/**/*.sh",
            ":(exclude)tools/build-slot.sh",
            ":(exclude)tools/gate2_lab/cross-r4.sh",
            ":(exclude)tools/gate2_lab/e4/freeze.sh",
            ":(exclude)tools/gate2_lab/e4/run.sh",
            ":(exclude)tools/gate2_lab/gliner4/check.sh",
            ":(exclude)tools/gate2_lab/matrix.sh",
            ":(exclude)tools/gate2_lab/names-r3.sh",
            ":(exclude)tools/gate2_lab/oeg4/check.sh",
            ":(exclude)tools/gate2_lab/r45/assemble.sh",
            ":(exclude)tools/gate2_lab/r45/bench.sh",
            ":(exclude)tools/gate2_lab/r45/calibrate.sh",
            ":(exclude)tools/gate2_lab/r45/compare-e5.sh",
            ":(exclude)tools/gate2_lab/r45/diagnose.sh",
            ":(exclude)tools/gate2_lab/r45/flash.sh",
            ":(exclude)tools/gate2_lab/r45/independent.sh",
            ":(exclude)tools/gate2_lab/r45/live.sh",
            ":(exclude)tools/gate2_lab/r45/replay.sh",
            ":(exclude)tools/gate2_lab/r5/freeze_e6.sh",
            ":(exclude)tools/gate2_lab/r5/freeze_e7.sh",
            ":(exclude)tools/gate2_lab/r6/eval_r6.sh",
            ":(exclude)tools/gate2_lab/round4.sh",
        ])
        .output()?;
    assert!(
        matches!(output.status.code(), Some(0 | 1)),
        "git grep failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let mut unguarded = Vec::new();
    for rel in String::from_utf8(output.stdout)?.lines() {
        let text = fs::read_to_string(repo.join(rel))?;
        let invokes_cargo = text.lines().any(|line| {
            let trimmed = line.trim_start();
            !trimmed.starts_with('#')
                && (trimmed.starts_with("cargo ")
                    || trimmed.contains(" cargo ")
                    || trimmed.contains(";cargo ")
                    || trimmed.contains("&& cargo "))
        });
        let sources_guard = text.lines().any(|line| {
            let trimmed = line.trim_start();
            !trimmed.starts_with('#')
                && (trimmed.starts_with("source ") || trimmed.starts_with(". "))
                && trimmed.contains("build-slot.sh")
        });
        if invokes_cargo && !sources_guard {
            unguarded.push(rel.to_owned());
        }
    }
    assert!(
        unguarded.is_empty(),
        "non-frozen cargo scripts missing tools/build-slot.sh guard: {unguarded:?}"
    );
    // Exercise individual unleased build branches to ensure none reach Cargo without a pool lease.
    if Path::new("/mnt/vint-build-arena").exists() {
        use std::os::unix::fs::PermissionsExt;
        let spy_dir = std::env::temp_dir().join(format!("broxy-cargo-spy-{}", std::process::id()));
        let _ = fs::remove_dir_all(&spy_dir);
        let fake_home = spy_dir.join("home");
        let home_cargo_bin = fake_home.join(".cargo/bin");
        fs::create_dir_all(&home_cargo_bin)?;
        let spy_hit = spy_dir.join("cargo-called");
        let spy_script = format!("#!/bin/sh\necho hit >> '{}'\nexit 0\n", spy_hit.display());
        for fake_cargo in [spy_dir.join("cargo"), home_cargo_bin.join("cargo")] {
            fs::write(&fake_cargo, &spy_script)?;
            fs::set_permissions(&fake_cargo, fs::Permissions::from_mode(0o700))?;
        }
        let path_env = format!("{}:{}", spy_dir.display(), std::env::var("PATH")?);
        let cases: &[&[&str]] = &[
            &["tools/gate2_lab/factory.sh", "build-data", ".broxy/gate2-test"],
            &["tools/gate2_lab/factory.sh", "build-freeze", ".broxy/gate2-test"],
            &["tools/gate2_lab/bench-onnx.sh", "/tmp", "/tmp", "/tmp"],
            &["tools/gate2_lab/bench-gguf.sh", "/tmp", "0.8B", "/tmp"],
        ];
        for argv in cases {
            let out = Command::new("bash")
                .args(*argv)
                .current_dir(&repo)
                .env("HOME", &fake_home)
                .env("PATH", &path_env)
                .env_remove("VINT_ARENA_SHIM_ACTIVE")
                .env_remove("VINT_RAMSHIFT_ACTIVE")
                .env_remove("CARGO_TARGET_DIR")
                .output()?;
            assert!(!out.status.success(), "unleased branch unexpectedly succeeded: {argv:?}");
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                stderr.contains("vint-ramshift --pool 2"),
                "missing pool lease diagnostic for {argv:?}: {stderr}"
            );
        }
        let hit = spy_hit.exists();
        let _ = fs::remove_dir_all(&spy_dir);
        assert!(!hit, "unleased gate2_lab build branch invoked Cargo");
    }
    Ok(())
}
