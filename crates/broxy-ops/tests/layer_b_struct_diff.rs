use broxy_ops::structural_diff_summary;

#[test]
fn toml_diff_exposes_safe_port_change_and_withholds_private_values() {
    let old = b"tenant = \"helvetia_bank\"\nendpoint = \"https://db-01.acme.net:5432\"\nssh_user = \"marta_ops\"\nport = 8080\n";
    let new = b"tenant = \"helvetia_bank\"\nendpoint = \"https://db-02.acme.net:5432\"\nssh_user = \"marta_ops\"\nport = 8443\n";
    let (identical, out) = structural_diff_summary(old, new, "a.toml", "b.toml").expect("diff");
    assert!(!identical);
    for private in ["helvetia_bank", "db-01.acme.net", "db-02.acme.net", "marta_ops", "same_len"] {
        assert!(!out.contains(private), "leaked {private} in {out}");
    }
    assert!(out.contains("\"path\":\"port\"") && out.contains("\"old\":8080") && out.contains("\"new\":8443"));
    assert!(out.contains("\"path\":\"endpoint\"") && out.contains("\"redacted\":true"));
}

#[test]
fn yaml_diff_tracks_nested_k8s_changes_without_leaking_registry_or_email() {
    let old = b"metadata:\n  maintainer: alice@acme.example\nspec:\n  replicas: 2\n  containers:\n    - image: registry.acme.net/helvetia/pay:v1\n      port: 8080\n      mode: strict\n";
    let new = b"metadata:\n  maintainer: bob@acme.example\nspec:\n  replicas: 4\n  containers:\n    - image: registry.acme.net/helvetia/pay:v2\n      port: 9090\n      mode: dev\n";
    let (identical, out) = structural_diff_summary(old, new, "a.yaml", "b.yaml").expect("yaml");
    assert!(!identical);
    for private in ["alice@acme.example", "bob@acme.example", "registry.acme.net", "helvetia"] {
        assert!(!out.contains(private), "leaked {private} in {out}");
    }
    assert!(out.contains("\"path\":\"spec.replicas\"") && out.contains("\"old\":2") && out.contains("\"new\":4"));
    assert!(out.contains("\"path\":\"spec.containers[0].port\"") && out.contains("\"old\":\"strict\"") && out.contains("\"new\":\"dev\""));
}

#[test]
fn identical_files_and_text_diff_coordinates() {
    let (identical, out) = structural_diff_summary(b"same\n", b"same\n", "a.txt", "b.txt").expect("eq");
    assert!(identical && out.contains("\"identical\":true"));

    let (identical, out) = structural_diff_summary(
        b"alpha secret-tenant-one\nbeta\n",
        b"alpha secret-tenant-two\nbeta\n",
        "a.txt",
        "b.txt",
    ).expect("text diff");
    assert!(!identical && !out.contains("secret-tenant-one") && !out.contains("secret-tenant-two"));
    assert!(out.contains("\"format\":\"text\"") && out.contains("\"added_lines\":1") && out.contains("\"removed_lines\":1"));
}

#[test]
fn a_private_container_hides_its_descendants_but_not_neighbors() {
    let a = br#"{"credentials":{"private_label":[{"value":45013}]},"server":{"port":8080}}"#;
    let b = br#"{"credentials":{"private_label":[{"value":72081}]},"server":{"port":8090}}"#;
    let (_, out) = structural_diff_summary(a, b, "a.json", "b.json").expect("summary");
    assert!(["45013", "72081", "private_label"].iter().all(|s| !out.contains(s)));
    assert!(["credentials", "redacted", "8080", "8090"].iter().all(|s| out.contains(s)));
}
