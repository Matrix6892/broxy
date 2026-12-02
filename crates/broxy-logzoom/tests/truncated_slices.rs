use broxy_logzoom::{
    CommandLogInput, DigestConfig, ExitOutcome, LogStore, RedactedTranscript, TranscriptCapture,
};
use broxy_vault::{RefHandle, RefKind};
use proptest::prelude::*;

#[test]
fn omitted_line_8223_discloses_capture_boundary() {
    let mut store = LogStore::new();
    let handle = RefHandle::build(RefKind::Log, "cafe", b"log").expect("handle");
    let input = CommandLogInput {
        stdout: "entry\n".repeat(7970),
        stderr: String::new(),
        outcome: ExitOutcome::Success,
    };
    store.ingest_captured_command_at(handle.clone(), &input, true, &DigestConfig::default(), 3);
    let notice = "[broxy log truncated: retained lines 1..=7970]\n";
    assert_eq!(
        store
            .slice_at(handle.as_str(), 8223, 8223, 4)
            .expect("live"),
        notice,
        "omitted-only slice boundary notice"
    );
    assert_eq!(
        store
            .slice_at(handle.as_str(), 7970, 8223, 4)
            .expect("live"),
        format!("7970: entry\n{notice}"),
        "spanning slice line number and boundary notice"
    );
    assert_eq!(
        store
            .slice_at(handle.as_str(), 7970, 7970, 4)
            .expect("live"),
        "7970: entry\n",
        "exact retained end line must omit truncation notice"
    );
}

#[test]
fn partial_retained_last_line_is_disclosed_on_exact_line_slice() {
    use broxy_logzoom::LogStoreConfig;
    let mut store = LogStore::with_config(LogStoreConfig {
        max_total_bytes: 6,
        ..LogStoreConfig::default()
    });
    let handle = RefHandle::build(RefKind::Log, "beef", b"log").expect("handle");
    let digest = store.ingest_at(handle.clone(), "exit=10\n", &DigestConfig::default(), 1);
    assert!(digest.digest.contains("last line partial"), "{}", digest.digest);
    let sliced = store.slice_at(handle.as_str(), 1, 1, 2).expect("slice");
    assert_eq!(
        sliced,
        "1: exit=1\n[broxy log truncated: retained lines 1..=1]\n",
        "partial last line slice must include truncation notice"
    );
}

fn gate_cases(default: u32) -> u32 {
    std::env::var("BROXY_GATE_CASES").map_or(default, |value| {
        default.max(value.parse().expect("BROXY_GATE_CASES must be a u32"))
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(gate_cases(ProptestConfig::default().cases)))]
    #[test]
    fn slice_discloses_only_missing_truncated_rows(
        count in 0usize..80, extra in 1usize..150, distance in 1usize..150,
    ) {
        let handle = RefHandle::build(RefKind::Log, "abcd", b"log").expect("handle");
        let mut store = LogStore::new();
        for truncated in [true, false] {
            let transcript = RedactedTranscript {
                capture: TranscriptCapture::Combined("λ\n".repeat(count)),
                outcome: ExitOutcome::Success, truncated,
            };
            store.ingest_transcript(handle.clone(), &transcript, &Default::default());
            let bounds = if count == 0 { "none".to_string() } else { format!("1..={count}") };
            let notice = if truncated { format!("[broxy log truncated: retained lines {bounds}]\n") }
                         else { String::new() };
            let end = count + distance + extra;
            prop_assert_eq!(store.slice(handle.as_str(), count + distance, end).expect("slice"), notice.as_str());
            if count > 0 {
                let last = format!("{count}: λ\n");
                prop_assert_eq!(store.slice(handle.as_str(), count, count).expect("slice"), last.as_str());
                prop_assert_eq!(store.slice(handle.as_str(), count, end).expect("slice"), last + &notice);
            }
        }
    }
}
