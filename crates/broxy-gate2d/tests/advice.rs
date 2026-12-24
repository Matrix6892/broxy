use broxy_gate2d::domain::{
    advice::options,
    vault::{Action, plan},
};

#[test]
fn related_accounts_do_not_imply_identical_secrets() -> broxy_gate2d::shell::Result<()> {
    let rows = concat!(
        r#"[{"account":"bank","priority":"old","site":"live","service_group":4,"handle":"{{"#,
        r#"ref:sec_aa00}}"},"#,
        r#"{"account":"standard","priority":"routine","site":"live","service_group":4,"handle":"{{"#,
        r#"ref:sec_aa01}}"}]"#,
    )
    .as_bytes();
    let suggestions = plan(rows)?;
    let [one, two] = suggestions.as_slice() else {
        return Err("expected two accounts".into());
    };
    assert_eq!((one.duplicates, one.related), (0, 1));
    assert_eq!(one.action, Action::HumanReview);
    assert_eq!(two.action, Action::HumanReview);
    let choices = options(one);
    let valid = serde_json::json!({"folder":choices.folders.first().ok_or("folders")?,"tag":choices.tags.first().ok_or("tags")?,
        "comment":choices.comments.first().ok_or("comments")?,"comparison":choices.comparisons.first().ok_or("comparisons")?});
    assert!(choices.check(&valid.to_string()).is_ok());
    assert!(!serde_json::to_string(&choices)?.contains("aa00"));
    let mut invalid = valid;
    invalid
        .as_object_mut()
        .ok_or("object")?
        .insert("action".into(), "Keep".into());
    assert!(choices.check(&invalid.to_string()).is_err());
    invalid.as_object_mut().ok_or("object")?.remove("action");
    *invalid.get_mut("comment").ok_or("missing comment")? = "Объедините автоматически".into();
    assert!(choices.check(&invalid.to_string()).is_err());
    Ok(())
}
