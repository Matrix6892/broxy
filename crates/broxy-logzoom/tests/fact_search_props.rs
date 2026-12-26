//! Property-based and metamorphic invariants for key-linked fact search.
use broxy_logzoom::{
    ByteBudget, ExitOutcome, FactKey, FactQuery, FieldName, LogStore, RedactedTranscript,
    TranscriptCapture, domain::window::LineMap, facts_from_view_page,
};
use broxy_vault::{RefHandle, RefKind};
use proptest::prelude::*;

fn gate_cases(default: u32) -> u32 {
    std::env::var("BROXY_GATE_CASES")
        .ok()
        .and_then(|v| v.parse::<u32>().ok())
        .filter(|&n| n > 0)
        .map_or(default, |n| n.max(default))
}

fn synth_key() -> impl Strategy<Value = String> {
    prop_oneof![
        "[0-9]{2,4}",
        "[a-z]{2,4}-[0-9]{2,3}",
        "[a-z][+*.?$^]{1,2}[0-9]{2}",
        "\\([a-z0-9]{2,4}\\)",
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(gate_cases(256)))]

    #[test]
    fn prop_exact_key_never_merges_close_ids_and_matches_ipc_metamorphically(
        key in synth_key(),
        distance in 0usize..=40,
        reverse in any::<bool>(),
        separate in any::<bool>(),
        budget in 16usize..=2048,
    ) {
        let close_suffix = format!("{key}0");
        let close_prefix = format!("1{key}");
        let close_under = format!("{key}_x");

        let ev = if separate {
            vec![format!("event {key}"), "  status=ok_val".to_owned()]
        } else {
            vec![format!("event {key} status=ok_val")]
        };
        let pr = if separate {
            vec![format!("proof {key}"), "  amount=777".to_owned()]
        } else {
            vec![format!("proof {key} amount=777")]
        };

        let mut rows = vec![
            format!("event {close_suffix} status=bad_suffix"),
            format!("event {close_prefix} status=bad_prefix"),
            format!("event {close_under} status=bad_under"),
        ];
        let (first, second) = if reverse { (pr, ev) } else { (ev, pr) };
        rows.extend(first);
        for i in 0..distance {
            rows.push(format!("2026-01-15T10:01:05Z noise=row_{i} proof {close_suffix} amount=999"));
        }
        rows.extend(second);
        let body = format!("{}\n", rows.join("\n"));

        let mut store = LogStore::new();
        let Ok(handle) = RefHandle::build(RefKind::Log, "cafe", b"log") else {
            return Err(TestCaseError::fail("valid handle"));
        };
        let wire_handle = handle.as_str().to_owned();
        let capture = RedactedTranscript {
            capture: TranscriptCapture::Combined(body),
            outcome: ExitOutcome::Success,
            truncated: false,
        };
        let Ok(map) = LineMap::new(vec![], rows.len()) else {
            return Err(TestCaseError::fail("valid map"));
        };
        capture.render(map, Some((&mut store, handle, 0)));

        let Ok(fk) = FactKey::try_from(key.as_str()) else {
            return Err(TestCaseError::fail("valid key"));
        };
        let Ok(f_status) = FieldName::try_from("status") else {
            return Err(TestCaseError::fail("valid field"));
        };
        let Ok(f_amount) = FieldName::try_from("amount") else {
            return Err(TestCaseError::fail("valid field"));
        };
        let Ok(bb) = ByteBudget::try_from(budget) else {
            return Err(TestCaseError::fail("valid budget"));
        };
        let Ok(q) = FactQuery::try_new(fk, vec![f_status, f_amount], None, None, None, Some(bb)) else {
            return Err(TestCaseError::fail("valid query"));
        };

        let Ok(direct) = store.facts_at("log_cafe", &q, 1) else {
            return Err(TestCaseError::fail("direct facts_at failed"));
        };
        let Ok(view) = q.daemon_view() else {
            return Err(TestCaseError::fail("daemon_view failed"));
        };
        let Ok(wire) = store.view_at("log_cafe", view, 1) else {
            return Err(TestCaseError::fail("view_at failed"));
        };
        let Ok(via_ipc) = facts_from_view_page(&wire_handle, &q, &wire) else {
            return Err(TestCaseError::fail("facts_from_view_page failed"));
        };

        // 1. Metamorphic equivalence: direct store == existing IPC LogView::Grep path.
        prop_assert_eq!(&direct, &via_ipc);
        // 2. Strict byte budget respected on every UTF-8 output.
        prop_assert!(direct.text.len() <= budget);
        // 3. Zero false merges with close IDs.
        prop_assert!(!direct.text.contains("bad_suffix"));
        prop_assert!(!direct.text.contains("bad_prefix"));
        prop_assert!(!direct.text.contains("bad_under"));
        prop_assert!(!direct.text.contains("amount=999"));
        // 4. When budget is ample, both event and proof facts are delivered cleanly.
        if budget >= 256 {
            prop_assert!(direct.text.contains("status=ok_val"));
            prop_assert!(direct.text.contains("amount=777"));
            prop_assert_eq!(direct.truncation_notice.as_deref(), None);
        }
        // 5. Key is never echoed in notices (when key is not a plain line number substring).
        if let Some(note) = &direct.truncation_notice
            && !key.bytes().all(|b| b.is_ascii_digit())
        {
            prop_assert!(!note.contains(&key));
        }
    }
}
