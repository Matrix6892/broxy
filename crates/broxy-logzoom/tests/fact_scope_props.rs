//! Property-based invariants for JSON scope isolation, duplicate-key disclosure,
//! quoted/foreign-ID rejection, continuation barriers, and exact multiline coordinates.
use broxy_logzoom::{
    Context, ExitOutcome, FactKey, FactQuery, FieldName, LogStore, RawSlice, RedactedTranscript,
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

fn run_both(body: &str, key: &str, field: &str, ctx: usize) -> std::result::Result<RawSlice, TestCaseError> {
    let mut store = LogStore::new();
    let Ok(handle) = RefHandle::build(RefKind::Log, "cafe", b"log") else {
        return Err(TestCaseError::fail("valid handle"));
    };
    let wire_handle = handle.as_str().to_owned();
    let capture = RedactedTranscript {
        capture: TranscriptCapture::Combined(body.to_owned()),
        outcome: ExitOutcome::Success,
        truncated: false,
    };
    let Ok(map) = LineMap::new(vec![], body.lines().count()) else {
        return Err(TestCaseError::fail("valid map"));
    };
    capture.render(map, Some((&mut store, handle, 0)));

    let Ok(fk) = FactKey::try_from(key) else {
        return Err(TestCaseError::fail("valid key"));
    };
    let Ok(ff) = FieldName::try_from(field) else {
        return Err(TestCaseError::fail("valid field"));
    };
    let Ok(cc) = Context::try_from(ctx) else {
        return Err(TestCaseError::fail("valid context"));
    };
    let Ok(q) = FactQuery::try_new(fk, vec![ff], None, None, Some(cc), None) else {
        return Err(TestCaseError::fail("valid query"));
    };

    let Ok(direct) = store.facts_at("log_cafe", &q, 1) else {
        return Err(TestCaseError::fail("facts_at failed"));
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
    prop_assert_eq!(&direct, &via_ipc);
    Ok(direct)
}

fn id_strat() -> impl Strategy<Value = String> {
    prop_oneof!["[0-9]{2,4}", "[a-z]{2,3}-[0-9]{2,3}"]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(gate_cases(256)))]

    #[test]
    fn prop_json_sibling_isolation_and_duplicate_identity_never_false_confirm(
        k1 in id_strat(),
        k2 in id_strat(),
        a1 in 10u32..900,
        a2 in 1000u32..9000,
        id_key in prop_oneof![Just("id"), Just("proof"), Just("event"), Just("order_id")],
        multiline in any::<bool>(),
    ) {
        prop_assume!(k1 != k2);
        let sibling_leak_log = if multiline {
            format!(
                "{{\n  \"a\": {{\n    \"{id_key}\": \"{k1}\"\n  }},\n  \"b\": {{\n    \"{id_key}\": \"{k2}\",\n    \"amount\": {a2}\n  }}\n}}\n"
            )
        } else {
            format!(
                "{{\"a\":{{\"{id_key}\":\"{k1}\"}},\"b\":{{\"{id_key}\":\"{k2}\",\"amount\":{a2}}}}}\n"
            )
        };
        let a2_needle = format!("amount={a2}");
        let a1_needle = format!("amount={a1}");
        let p_leak = run_both(&sibling_leak_log, &k1, "amount", 8)?;
        prop_assert!(!p_leak.text.contains(&a2_needle));
        prop_assert!(p_leak.truncation_notice.as_deref().unwrap_or("").contains("missing fields: amount"));

        let both_log = format!(
            "{{\"a\":{{\"{id_key}\":\"{k1}\",\"amount\":{a1}}},\"b\":{{\"{id_key}\":\"{k2}\",\"amount\":{a2}}}}}\n"
        );
        let p_ok = run_both(&both_log, &k1, "amount", 4)?;
        prop_assert!(p_ok.text.contains(&a1_needle));
        prop_assert!(!p_ok.text.contains(&a2.to_string()));
        prop_assert_eq!(p_ok.truncation_notice.as_deref(), None);

        let dup_id_log = format!(
            "{{\"{id_key}\":\"{k1}\",\"{id_key}\":\"{k2}\",\"amount\":{a2}}}\n"
        );
        let p_dup = run_both(&dup_id_log, &k1, "amount", 4)?;
        prop_assert!(!p_dup.text.contains(&a2_needle));
        prop_assert!(p_dup.truncation_notice.as_deref().unwrap_or("").contains("incomplete block at line 1"));
    }

    #[test]
    fn prop_kv_quoted_mentions_and_continuation_foreign_ids_never_false_confirm(
        k1 in id_strat(),
        k2 in id_strat(),
        val in 100u32..9999,
        prose_field in prop_oneof![Just("msg"), Just("note"), Just("detail"), Just("comment")],
        quote_ch in prop_oneof![Just('"'), Just('\'')],
        cont_form in 0u8..5,
    ) {
        prop_assume!(k1 != k2);
        let val_needle = format!("amount={val}");
        let mention_log = format!(
            "proof {k2} {prose_field}={quote_ch}see proof {k1}{quote_ch} amount={val}\n"
        );
        let p_mention = run_both(&mention_log, &k1, "amount", 4)?;
        prop_assert!(!p_mention.text.contains(&val_needle));
        prop_assert!(p_mention.truncation_notice.as_deref().unwrap_or("").contains("missing fields: amount"));

        let cont_line = match cont_form {
            0 => format!("  id: {k2} amount={val}"),
            1 => format!("  id: \"{k2}\" amount={val}"),
            2 => format!("  id = {k2} amount={val}"),
            3 => format!("  \"id\": \"{k2}\", \"amount\": {val}"),
            _ => format!("  amount={val} id: {k2}"),
        };
        let cont_log = format!("proof {k1}\n{cont_line}\n");
        let p_cont = run_both(&cont_log, &k1, "amount", 4)?;
        prop_assert!(!p_cont.text.contains(&val_needle));
        prop_assert!(p_cont.truncation_notice.as_deref().unwrap_or("").contains("missing fields: amount"));

        let valid_log = format!(
            "proof {k1} {prose_field}={quote_ch}see proof {k2}{quote_ch} amount={val}\n"
        );
        let p_valid = run_both(&valid_log, &k1, "amount", 4)?;
        prop_assert!(p_valid.text.contains(&val_needle));
        prop_assert_eq!(p_valid.truncation_notice.as_deref(), None);
    }

    #[test]
    fn prop_multiline_json_duplicate_fields_preserve_exact_line_coordinates(
        k1 in id_strat(),
        v1 in 10u32..500,
        v2 in 10u32..500,
        pad_lines in 0usize..=2,
        include_decoy in any::<bool>(),
    ) {
        let mut rows = vec!["{".to_owned()];
        for i in 0..pad_lines {
            rows.push(format!("  \"pad_{i}\": {i},"));
        }
        if include_decoy {
            rows.push("  \"note\": \"decoy \\\"amount\\\": 99999\",".to_owned());
        }
        rows.push(format!("  \"proof\": \"{k1}\","));
        let line1 = rows.len() + 1;
        rows.push(format!("  \"amount\": {v1},"));
        let line2 = rows.len() + 1;
        rows.push(format!("  \"amount\": {v2}"));
        rows.push("}".to_owned());
        let body = format!("{}\n", rows.join("\n"));

        let page = run_both(&body, &k1, "amount", 8)?;
        let expected_first = format!("amount={v1} (@{line1})");
        let expected_second = format!("amount={v2} (@{line2})");
        let expected_lines = format!("lines {line1}, {line2}");
        prop_assert!(page.text.contains(&expected_first));
        prop_assert!(page.text.contains(&expected_second));
        let note = page.truncation_notice.as_deref().unwrap_or("");
        prop_assert!(note.contains(&expected_lines));
        if v1 == v2 {
            prop_assert!(note.contains("duplicate: field 'amount' repeated 2x"));
        } else {
            prop_assert!(note.contains("ambiguous: conflicting field 'amount'"));
        }
    }
}
