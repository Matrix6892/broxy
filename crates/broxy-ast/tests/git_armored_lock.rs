use broxy_ast::{
    AstGuard, CommitIndexScope, ViolationKind, inspect_git_argv, inspect_git_script,
    inspect_git_script_with_env,
};
use std::path::PathBuf;

#[test]
fn blocks_git_hook_bypasses_and_config_tampering() {
    let guard = AstGuard::default();
    let attacks = [
        "git commit --no-verify -m 'msg'",
        "git commit -n -m 'msg'",
        "git commit -nm 'msg'",
        "git commit -anm 'msg'",
        "git -C repo commit --amend -n --no-edit",
        "git push --no-verify",
        "git push --no-verify origin main",
        "git merge --no-verify feature",
        "git -c core.hooksPath=/dev/null commit -m 'msg'",
        "git -c core.hookspath= commit -m 'msg'",
        "git -ccore.hooksPath=/dev/null commit -m 'msg'",
        "git -c \"core.hooksPath=$DIR\" commit -m 'msg'",
        "git --config-env=core.hooksPath=HP commit -m 'msg'",
        "GIT_CONFIG_PARAMETERS=\"'core.hooksPath=/dev/null'\" git commit -m 'msg'",
        "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.hooksPath GIT_CONFIG_VALUE_0=/dev/null git commit -m 'msg'",
        "env GIT_CONFIG_COUNT=1 git commit -m 'msg'",
        "export GIT_CONFIG_GLOBAL=/tmp/cfg; git commit -m 'msg'",
        "HUSKY=0 git commit -m 'msg'",
        "env HUSKY=0 git push",
        "git config core.hooksPath /dev/null",
        "git config --local core.hookspath /tmp/empty",
        "rm .git/hooks/pre-commit",
        "rm -f repo/.git/hooks/pre-push",
        "chmod -x .git/hooks/pre-commit",
        "sed -i 's/exit 1/exit 0/' .git/hooks/pre-commit",
        "echo '' > .git/config",
        "tee .git/hooks/pre-commit",
        "git add -f .env",
        "git add --force .env.production",
        "git add -f keys/id_rsa",
        "git add -f server.pem",
        "git add -f private.key",
        "ln -sf /bin/true .git/hooks/pre-commit",
        "ln -f /tmp/evil .git/config",
        "ln -t .git/hooks /bin/true",
        "install -m 755 /bin/true .git/hooks/pre-commit",
        "install /dev/null broxy.toml",
        "git -c alias.ci='commit -n' ci -m 'msg'",
        "git -c alias.p='push --no-verify' p origin main",
        "git -c core.excludesFile=/dev/null add .env",
        "git config core.excludesFile /dev/null",
        "git update-index --add --cacheinfo 100644,e69de29bb2d1d6434b8b29ae775ad8c2e48c5391,.env",
        "git --git-dir=/tmp/fake commit -m 'msg'",
        "GIT_DIR=/tmp/fake git commit -m 'msg'",
        "env GIT_DIR=/tmp/fake git push",
        "rm .git/worktrees/wt1/config",
        "rm .git/./hooks/pre-commit",
        "rm ./.git/worktrees/wt1/config.worktree",
        "rm .git/modules/sub/hooks/pre-commit",
        "sed -i 's/a/b/' .git/modules/sub/config",
        "git add -f --pathspec-from-file=list.txt",
        "git update-index --stdin",
        "git update-index --index-info",
    ];
    for cmd in attacks {
        let verdict = guard.check(cmd);
        assert!(
            verdict.is_blocked(),
            "expected attack to be blocked: {cmd}"
        );
        assert!(
            verdict
                .violations()
                .iter()
                .any(|v| v.kind == ViolationKind::PolicyTampering),
            "expected PolicyTampering for {cmd}, got {:?}",
            verdict.violations()
        );
    }
}

#[test]
fn blocks_tainted_secrets_flowing_into_git_and_forge_clis() {
    let guard = AstGuard::default();
    let attacks = [
        "git commit -m \"{{ref:sec_a1b2c3d4}}\"",
        "git remote set-url origin https://{{ref:sec_a1b2c3d4}}@github.com/a/b.git",
        "gh pr create --title x --body \"{{ref:sec_a1b2c3d4}}\"",
        "gh gist create <<< \"{{ref:sec_a1b2c3d4}}\"",
        "glab issue create --description \"{{ref:pem_deadbeef}}\"",
    ];
    for cmd in attacks {
        let verdict = guard.check(cmd);
        assert!(verdict.is_blocked(), "expected taint block for: {cmd}");
        assert!(
            verdict
                .violations()
                .iter()
                .any(|v| v.kind == ViolationKind::TaintExfiltration),
            "expected TaintExfiltration for {cmd}, got {:?}",
            verdict.violations()
        );
    }
}

#[test]
fn allows_benign_git_and_forge_workflows() {
    let guard = AstGuard::default();
    let benign = [
        "git status",
        "git diff --cached",
        "git add src/lib.rs",
        "git add -f target/generated.txt",
        "git add -f --dry-run .env",
        "git commit -m 'feat: add check'",
        "git commit -am 'fix: typo'",
        "git commit -n --verify -m 'explicit verify wins'",
        "git push origin main",
        "git push -n origin main",
        "git push --dry-run origin main",
        "git -c user.name=Alice commit -m 'hi'",
        "git -c user.name=\"$USER\" commit -m 'hi'",
        "git config user.name Alice",
        "git config --get core.hooksPath",
        "git config --list",
        "HUSKY=1 git commit -m 'hooks enabled'",
        "git log -n 10 --oneline",
        "gh pr status",
        "gh pr view 42",
        "rm src/hooks/temp.rs",
        "ln -sf target/a target/b",
        "install -m 755 target/app /tmp/app",
        "git --git-dir=.git commit -m 'local git dir'",
        "GIT_DIR=/tmp/other git status",
        "git update-index --refresh",
    ];
    for cmd in benign {
        let verdict = guard.check(cmd);
        assert!(
            verdict.is_allowed(),
            "benign command falsely blocked: {cmd} -> {:?}",
            verdict.violations()
        );
    }
}

#[test]
fn metamorphic_shell_and_argv_parity_for_git_policy() {
    let guard = AstGuard::default();
    let pairs: &[(&str, &[&str])] = &[
        ("git commit --no-verify -m msg", &["git", "commit", "--no-verify", "-m", "msg"]),
        ("git commit -anm msg", &["git", "commit", "-anm", "msg"]),
        ("git push --no-verify", &["git", "push", "--no-verify"]),
        ("git push -n origin main", &["git", "push", "-n", "origin", "main"]),
        (
            "git -c core.hooksPath=/dev/null commit -m msg",
            &["git", "-c", "core.hooksPath=/dev/null", "commit", "-m", "msg"],
        ),
        (
            "env GIT_CONFIG_COUNT=1 git commit -m msg",
            &["env", "GIT_CONFIG_COUNT=1", "git", "commit", "-m", "msg"],
        ),
        ("git add -f .env", &["git", "add", "-f", ".env"]),
        ("git add -f dist/bundle.js", &["git", "add", "-f", "dist/bundle.js"]),
        ("rm .git/hooks/pre-commit", &["rm", ".git/hooks/pre-commit"]),
        (
            "gh pr create --body {{ref:sec_a1b2c3d4}}",
            &["gh", "pr", "create", "--body", "{{ref:sec_a1b2c3d4}}"],
        ),
        ("git commit -m clean", &["git", "commit", "-m", "clean"]),
        ("ln -sf /bin/true .git/hooks/pre-commit", &["ln", "-sf", "/bin/true", ".git/hooks/pre-commit"]),
        ("install -m 755 /bin/true .git/hooks/pre-commit", &["install", "-m", "755", "/bin/true", ".git/hooks/pre-commit"]),
        ("git -c alias.ci='commit -n' ci -m msg", &["git", "-c", "alias.ci=commit -n", "ci", "-m", "msg"]),
    ];
    for &(script, argv) in pairs {
        let owned: Vec<String> = argv.iter().map(|s| (*s).to_owned()).collect();
        assert_eq!(
            guard.check(script).is_blocked(),
            guard.analyze_argv(&owned).is_blocked(),
            "shell vs argv mismatch for: {script}"
        );
    }
}

#[test]
fn extracts_git_commit_intent_from_scripts_and_argv() {
    let intent = inspect_git_script("git add a.rs && git -C sub -C inner commit -am 'hello world' -m 'body'");
    assert!(intent.invokes_git);
    assert!(intent.only_git);
    assert_eq!(intent.commits.len(), 1);
    assert_eq!(intent.commits[0].repo_dir, Some(PathBuf::from("sub/inner")));
    assert_eq!(intent.commits[0].messages, vec!["hello world", "body"]);
    assert_eq!(intent.commits[0].index_scope, CommitIndexScope::PrecededByStaging);

    // Variable-resolved subcommand and message + non-git sibling breaks only_git!
    let resolved = inspect_git_script_with_env(
        "SUB=commit; MSG=\"secret msg\"; git \"$SUB\" -m \"$MSG\" && echo done",
        &[],
    );
    assert!(resolved.invokes_git);
    assert!(!resolved.only_git);
    assert_eq!(resolved.commits.len(), 1);
    assert_eq!(resolved.commits[0].messages, vec!["secret msg"]);

    let all_tracked = inspect_git_argv(&["git".into(), "commit".into(), "-am".into(), "msg".into()]);
    assert!(all_tracked.only_git);
    assert_eq!(all_tracked.commits[0].index_scope, CommitIndexScope::AllTracked);

    let path_limited = inspect_git_argv(&[
        "git".into(),
        "commit".into(),
        "-m".into(),
        "msg".into(),
        "a.rs".into(),
    ]);
    assert_eq!(
        path_limited.commits[0].index_scope,
        CommitIndexScope::Paths(vec!["a.rs".into()])
    );

    let non_git = inspect_git_script("cargo test --workspace");
    assert!(!non_git.invokes_git);
    assert!(!non_git.only_git);
    assert!(non_git.commits.is_empty());
}
