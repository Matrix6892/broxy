use broxy_ast::AstGuard;

#[test]
fn approval_preserves_exact_source_and_argument_boundaries() {
    let guard = AstGuard::default();
    let script = "printf '%s' 'two words'";
    assert_eq!(
        guard
            .authorize_script(script)
            .expect("allowed")
            .into_script(),
        script
    );
    let args = vec!["%s".into(), "two words;".into(), String::new()];
    assert_eq!(
        guard
            .authorize_argv("printf", &args)
            .expect("allowed")
            .into_parts(),
        ("printf".into(), args)
    );
}

#[test]
fn denied_approvals_return_the_policy_findings() {
    let guard = AstGuard::default();
    let script = "printf test | sh";
    let args: Vec<String> = vec!["-c".into(), script.into()];
    let blocked = guard.check(script);
    assert!(blocked.is_blocked());
    assert_eq!(
        guard
            .authorize_script(script)
            .err()
            .expect("script approval must be blocked"),
        blocked.violations()
    );
    let blocked = guard.analyze_argv(&["sh".into(), args[0].clone(), args[1].clone()]);
    assert!(blocked.is_blocked());
    assert_eq!(
        guard
            .authorize_argv("sh", &args)
            .err()
            .expect("argv approval must be blocked"),
        blocked.violations()
    );
}

#[test]
fn shell_approval_owns_the_bindings_it_checked() {
    let script = r#"rm -rf "$BROXY_REF_0""#;
    let guard = AstGuard::default();
    let bindings = |v: &str| vec![("BROXY_REF_0".to_owned(), v.to_owned())];
    assert!(
        guard
            .authorize_script_with_env(script, bindings("/"))
            .is_err()
    );
    let approved = guard
        .authorize_script_with_env(script, bindings("./tmp_build"))
        .expect("local build");
    assert_eq!(
        approved.into_parts(),
        (script.to_owned(), bindings("./tmp_build"))
    );
}
