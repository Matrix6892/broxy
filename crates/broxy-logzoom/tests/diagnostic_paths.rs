use broxy_logzoom::{DigestConfig, build_digest};
use proptest::prelude::*;

fn errors(line: &str) -> usize {
    build_digest(line, "", &DigestConfig::default()).unique_errors
}

#[test]
fn file_listings_and_diagnostics_from_the_field() {
    for path in [
        "apps/partner-dsh/plugins/backend/src/run-rpc-error.mjs",
        "apps/partner-dsh/tests/run-rpc-error.test.mjs",
        "docs/verification/r3-8-critic/k4-load-failure-counted.patch",
        "workspace/apps/rw-cli/src/error.rs",
        "./fatal/exception/",
        "/fatal:archive/errors.rs",
    ] {
        assert_eq!(errors(path), 0, "{path}");
    }
    for message in [
        "workspace/apps/rw-cli/src/error.rs:42:5: error[E0308]: mismatched types",
        "/usr/bin/worker cannot open config.toml",
        "ERROR: failed to open src/error.rs",
        "sh: ./foo/error.sh: Permission denied",
        "FAILED tests/run-rpc-error.test.mjs",
        "PANIC in src/main.rs",
        "ERR:src/main.rs",
        "error:src/main.rs",
        "java.io.IOException:/tmp/file",
        "error[E0308]:src/main.rs",
        "src/error.rs:42:5",
    ] {
        assert_eq!(errors(message), 1, "{message}");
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
    fn diagnostic_words_in_path_segments_are_data(
        directories in prop::collection::vec("[a-zA-Z0-9_λ-]{1,12}", 1..5),
        word in prop::sample::select(vec!["error", "fail", "failure", "panic", "exception", "fatal", "denied"]),
        suffix in "[a-z0-9._-]{0,16}", file in any::<bool>(),
    ) {
        let dir = directories.join("/");
        let path = if file { format!("{dir}/run-{word}{suffix}.rs") }
                   else { format!("{dir}/{word}/{suffix}") };
        prop_assert_eq!(errors(&path), 0);
        for message in [
            format!("{path}:42:5: error[E0308]: mismatched types"),
            format!("sh: {path}: Permission denied"),
            format!("FAILED {path}"),
        ] {
            prop_assert_eq!(errors(&message), 1, "{}", message);
        }
    }
}
