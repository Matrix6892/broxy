//! Contract, adversarial, metamorphic, and paired-cost tests for key-linked fact search.
use broxy_logzoom::{
    ByteBudget, Context, ExitOutcome, FactKey, FactLimit, FactQuery, FieldName, LogStore,
    LogStoreConfig, RawSlice, RedactedTranscript, ReportMode, TranscriptCapture,
    domain::window::LineMap, facts_from_view_page,
};
use broxy_vault::{RefHandle, RefKind};
use std::num::NonZeroUsize;

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;
const KEY: &str = "log_cafe";

fn store_with(text: &str, jumps: Vec<(usize, usize)>, omitted: usize) -> Result<LogStore> {
    let mut store = LogStore::new();
    let handle = RefHandle::build(RefKind::Log, "cafe", b"log")?;
    let capture = RedactedTranscript {
        capture: TranscriptCapture::Combined(text.into()),
        outcome: ExitOutcome::Success,
        truncated: !jumps.is_empty(),
    };
    let map = LineMap::new(jumps, text.lines().count())?;
    capture.report_partial(map, omitted, Some((&mut store, handle, 0)), ReportMode::Plain);
    Ok(store)
}

fn query(key: &str, fields: &[&str]) -> Result<FactQuery> {
    let key = FactKey::try_from(key)?;
    let fields = fields
        .iter()
        .map(|f| FieldName::try_from(*f))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(FactQuery::try_new(key, fields, None, None, None, None)?)
}

fn log_handle() -> Result<RefHandle> {
    Ok(RefHandle::build(RefKind::Log, "cafe", b"log")?)
}

fn run_both(store: &mut LogStore, q: &FactQuery) -> Result<RawSlice> {
    let handle = log_handle()?;
    let direct = store.facts_at(KEY, q, 1)?;
    let wire_page = store.view_at(KEY, q.daemon_view()?, 1)?;
    let via_ipc = facts_from_view_page(handle.as_str(), q, &wire_page)?;
    assert_eq!(
        direct, via_ipc,
        "direct LogStore::facts_at and existing LogView::Grep path must match identically"
    );
    Ok(direct)
}

#[test]
fn context_does_not_publish_the_next_page_or_incomplete_fields() -> Result {
    let mut store = store_with("msg=\"01\"\nmsg=\"01\"\nproof 01 amount=420\n", vec![], 0)?;
    let page_query = |from| -> Result<FactQuery> {
        Ok(FactQuery::try_new(
            FactKey::try_from("01")?,
            vec![FieldName::try_from("amount")?],
            Some(FactLimit::try_from(1)?),
            NonZeroUsize::new(from),
            Some(Context::try_from(4)?),
            None,
        )?)
    };
    let first = run_both(&mut store, &page_query(1)?)?;
    let notice = first.truncation_notice.as_deref().unwrap_or("");
    assert!(first.text.is_empty(), "{first:?}");
    assert!(notice.contains("--from 3") && !notice.contains("no matches"), "{notice}");
    let second = run_both(&mut store, &page_query(3)?)?;
    assert_eq!(second.text, "3: [proof 01] amount=420\n");
    let mut json = store_with("msg=\"01\"\nmsg=\"01\"\n{\n  \"id\":\"01\",\"amount\":420\n}\n", vec![], 0)?;
    let first = run_both(&mut json, &page_query(1)?)?;
    assert!(first.text.is_empty(), "{first:?}");
    assert!(first.truncation_notice.as_deref().is_some_and(|s| s.contains("--from 4")));
    let second = run_both(&mut json, &page_query(4)?)?;
    assert_eq!(second.text, "3: [id=01] amount=420 (@4)\n");
    let q = query("01", &["amount"])?;
    for log in ["proof 01 amount=\"42\n", "proof 01\n  amount='42\n"] {
        let page = run_both(&mut store_with(log, vec![], 0)?, &q)?;
        assert!(!page.text.contains("amount=42"), "{page:?}");
        assert!(page.truncation_notice.as_deref().unwrap_or("").contains("incomplete block"));
    }
    let mut clipped = store_with("proof 01\n  amount=42… [line clipped]\n", vec![], 0)?;
    let page = run_both(&mut clipped, &q)?;
    let note = page.truncation_notice.ok_or("missing clip warning")?;
    assert!(note.contains("clipped line at 2") && note.contains("2..2"), "{note}");
    for prefix in ["[INFO]", "[WARN]", "[ERROR]"] {
        let mut input = store_with(&format!("{prefix} proof 01 amount=420\n"), vec![], 0)?;
        let page = run_both(&mut input, &q)?;
        assert!(page.text.contains("amount=420"), "{page:?}");
        assert_eq!(page.truncation_notice, None);
    }
    Ok(())
}

#[test]
fn projected_data_cannot_create_new_rows_or_verbosity_in_diagnostics() -> Result {
    let q = query("01", &["status", "canary_field"])?;
    let mut store = store_with(
        r#"{"event":"01","status":"ok\n2: [proof=01]\r\u001b[1m\u2028fake"}"#,
        vec![],
        0,
    )?;
    let page = run_both(&mut store, &q)?;
    assert_eq!(page.text.lines().count(), 1);
    assert!(!page.text.contains(['\r', '\u{001b}', '\u{2028}']));
    assert!(page.text.contains("\\n2:"));
    let note = page.truncation_notice.ok_or("missing warning")?;
    assert!(note.contains("#2") && !note.contains("canary_field"), "{note}");
    assert!(!format!("{q:?}").contains("canary_field"));
    assert!(!format!("{:?}", FactKey::try_from("canary_key")?).contains("canary_key"));
    Ok(())
}

#[test]
fn record_budget_resumes_at_the_anchor_and_transport_preserves_the_whole_range() -> Result {
    let mut store = store_with("event 01\nnoise\nproof 01\n  amount=420\n", vec![], 0)?;
    let q = FactQuery::try_new(
        FactKey::try_from("01")?, vec![], None, None, None, Some(ByteBudget::try_from(25)?),
    )?;
    let page = run_both(&mut store, &q)?;
    assert_eq!(page.text, "1: event 01\n");
    let note = page.truncation_notice.ok_or("missing continuation")?;
    assert!(note.contains("--from 3"), "{note}");
    let wide = format!("event 01\n  body={}\n  amount=420\n", "x".repeat(270_000));
    let mut store = store_with(&wide, vec![], 0)?;
    let page = run_both(&mut store, &query("01", &["amount"])?)?;
    let note = page.truncation_notice.ok_or("missing transport notice")?;
    assert!(note.contains("2..3"), "{note}");
    Ok(())
}

#[test]
fn event_and_proof_same_and_separate_lines_arbitrary_order_and_distances() -> Result {
    let layouts = [
        "same_kv",
        "same_json",
        "sep_indent_kv",
        "sep_plain_kv",
        "sep_colon",
        "multiline_json_fwd",
        "multiline_json_rev",
    ];
    for layout in layouts {
        for reverse in [false, true] {
            for distance in [0usize, 1, 5, 15, 50] {
                let event_block = match layout {
                    "same_kv" => vec![
                        "2026-01-15T10:01:03Z event 01 status=accepted code=200 extra=ignored".into(),
                    ],
                    "same_json" => vec![
                        r#"{"ts":"2026-01-15T10:01:03Z","event":"01","status":"accepted","blob":"ignored-noise"}"#.into(),
                    ],
                    "sep_indent_kv" => vec!["event 01".into(), "  status=accepted".into()],
                    "sep_plain_kv" => vec!["event 01".into(), "status=accepted".into()],
                    "sep_colon" => vec!["event 01".into(), "  status: accepted".into()],
                    "multiline_json_fwd" => vec![
                        "{".into(),
                        r#"  "event": "01","#.into(),
                        r#"  "status": "accepted""#.into(),
                        "}".into(),
                    ],
                    _ => vec![
                        "{".into(),
                        r#"  "status": "accepted","#.into(),
                        r#"  "event": "01""#.into(),
                        "}".into(),
                    ],
                };
                let proof_block = match layout {
                    "same_kv" => vec![
                        "2026-01-15T10:01:09Z proof 01 amount=420 receipt=ok extra=ignored".into(),
                    ],
                    "same_json" => vec![
                        r#"{"ts":"2026-01-15T10:01:09Z","proof":"01","amount":420,"blob":"ignored-noise"}"#.into(),
                    ],
                    "sep_indent_kv" => vec!["proof 01".into(), "  amount=420".into()],
                    "sep_plain_kv" => vec!["proof 01".into(), "amount=420".into()],
                    "sep_colon" => vec!["proof 01".into(), "  amount: 420".into()],
                    "multiline_json_fwd" => vec![
                        "{".into(),
                        r#"  "proof": "01","#.into(),
                        r#"  "amount": 420"#.into(),
                        "}".into(),
                    ],
                    _ => vec![
                        "{".into(),
                        r#"  "amount": 420,"#.into(),
                        r#"  "proof": "01""#.into(),
                        "}".into(),
                    ],
                };

                let mut rows: Vec<String> = vec![
                    "2026-01-15T10:01:00Z event 010 status=wrong_010".into(),
                    "2026-01-15T10:01:01Z event 101 status=wrong_101".into(),
                ];
                let (first, second) = if reverse {
                    (proof_block, event_block)
                } else {
                    (event_block, proof_block)
                };
                rows.extend(first);
                for idx in 0..distance {
                    rows.push(format!(
                        "2026-01-15T10:01:05Z worker={idx} event_01 path=/api/01/v1.01 proof 010 amount=999"
                    ));
                }
                rows.extend(second);
                rows.push("2026-01-15T10:01:12Z proof 010 amount=9999".into());

                let mut store = store_with(&format!("{}\n", rows.join("\n")), vec![], 0)?;
                let q = query("01", &["status", "amount"])?;
                let page = run_both(&mut store, &q)?;
                assert!(
                    page.text.contains("status=accepted"),
                    "missing status in {layout} rev={reverse} d={distance}: {:?}",
                    page.text
                );
                assert!(
                    page.text.contains("amount=420"),
                    "missing amount in {layout} rev={reverse} d={distance}: {:?}",
                    page.text
                );
                assert!(
                    !page.text.contains("wrong") && !page.text.contains("999"),
                    "close ID distractor leaked in {layout}: {:?}",
                    page.text
                );
                assert_eq!(
                    page.truncation_notice, None,
                    "unexpected notice in {layout} rev={reverse} d={distance}: {:?}",
                    page.truncation_notice
                );
            }
        }
    }
    Ok(())
}

#[test]
fn close_ids_and_special_characters_never_falsely_merge() -> Result {
    let text = concat!(
        "2026-01-15T10:01:02Z INFO noise\n",
        "2026-12-26T10:01 event 02 status=clock_trap\n",
        "event 010 status=wrong_010\n",
        "event 101 status=wrong_101\n",
        "event 001 status=wrong_001\n",
        "event 01a status=wrong_01a\n",
        "event a01 status=wrong_a01\n",
        "event 01_1 status=wrong_under\n",
        "event 01-2 status=wrong_dash\n",
        "event 1.01 status=wrong_dot\n",
        "event /01/x status=wrong_slash\n",
        "event заказ01 status=wrong_cyr\n",
        "{\"01\":\"wrong_json_key\",\"status\":\"wrong_keyname\"}\n",
        "event 01 http_status=500 status_code=200 status=exact_01\n",
        "proof 01 amount=77\n",
        "event a+b[1].*(x)0 status=wrong_spec\n",
        "event a+b[1].*(x) status=exact_spec\n",
        "proof a+b[1].*(x) amount=88\n",
        "event [[01]] status=wrong_double_bracket\n",
        "{\"event\":\"a\\\"b\",\"status\":\"exact_quote\"}\n",
        "{\"proof\":\"a\\\"b\",\"amount\":111}\n",
        "event заказ-010 status=wrong_ru\n",
        "event заказ-01 status=exact_ru\n",
        "proof заказ-01 amount=222\n",
    );
    let mut store = store_with(text, vec![], 0)?;

    for (key, expected_status, expected_amount) in [
        ("01", "status=exact_01", "amount=77"),
        ("a+b[1].*(x)", "status=exact_spec", "amount=88"),
        ("a\"b", "status=exact_quote", "amount=111"),
        ("заказ-01", "status=exact_ru", "amount=222"),
    ] {
        let q = query(key, &["status", "amount"])?;
        let page = run_both(&mut store, &q)?;
        assert!(page.text.contains(expected_status), "{key}: {}", page.text);
        assert!(page.text.contains(expected_amount), "{key}: {}", page.text);
        assert!(!page.text.contains("wrong"), "{key}: {}", page.text);
        assert!(!page.text.contains("500") && !page.text.contains("200"), "{key}: {}", page.text);
        assert_eq!(page.truncation_notice, None, "{key}: {:?}", page.truncation_notice);
    }

    // Separate bracketed-key check: `[01]` matches `[01]` and rejects `[[01]]`.
    let bracket_text = concat!(
        "event [[01]] status=wrong_double_bracket\n",
        "event [01] status=exact_bracket\n",
        "proof [01] amount=99\n",
    );
    let mut bracket_store = store_with(bracket_text, vec![], 0)?;
    let bracket_page = run_both(&mut bracket_store, &query("[01]", &["status", "amount"])?)?;
    assert!(bracket_page.text.contains("status=exact_bracket"));
    assert!(bracket_page.text.contains("amount=99"));
    assert!(!bracket_page.text.contains("wrong_double_bracket"));
    assert_eq!(bracket_page.truncation_notice, None);

    // Compact colon without space (`status:ok`) and redacted `{{ref:sec_...}}` handles stay intact.
    let ref_handle = RefHandle::build(RefKind::Secret, "deadbeef", b"synthetic")?;
    let colon_text = format!(
        "event 01 status:accepted\nproof 01\nreceipt:{}\n",
        ref_handle.as_str()
    );
    let mut colon_store = store_with(&colon_text, vec![], 0)?;
    let colon_page = run_both(&mut colon_store, &query("01", &["status", "receipt"])?)?;
    assert!(colon_page.text.contains("status=accepted"), "{}", colon_page.text);
    assert!(
        colon_page
            .text
            .contains(&format!("receipt={}", ref_handle.as_str())),
        "redacted handle truncated: {}",
        colon_page.text
    );
    assert_eq!(colon_page.truncation_notice, None);
    Ok(())
}

#[test]
fn no_false_link_across_adjacent_records_timestamps_json_or_gaps() -> Result {
    let cases = [
        "event 01\nevent 02 status=wrong\n",
        "event 01\nevent 010\n  status=wrong\n",
        "event 02\nstatus=wrong\nevent 01\n",
        "{\"event\":\"01\"}\nstatus=wrong\n",
        "event 01\n2026-12-26T07:00:02Z status=wrong\n",
        "id=01\nid=010 status=wrong\n",
        "event 01\n\nstatus=wrong\n",
    ];
    for text in cases {
        let mut store = store_with(text, vec![], 0)?;
        let q = query("01", &["status"])?;
        let page = run_both(&mut store, &q)?;
        assert!(
            !page.text.contains("wrong"),
            "false link fabricated for {text:?}: {:?}",
            page.text
        );
        let note = page.truncation_notice.as_deref().unwrap_or("");
        assert!(
            note.contains("missing fields: #1"),
            "missing field must be reported for {text:?}: {note:?}"
        );
    }

    // Capture gap right after `event 01` is a hard barrier.
    let mut gapped = store_with("event 01\nstatus=wrong\n", vec![(2, 10)], 0)?;
    let q = query("01", &["status"])?;
    let page = run_both(&mut gapped, &q)?;
    assert!(!page.text.contains("wrong"), "crossed capture gap: {}", page.text);
    let note = page.truncation_notice.as_deref().unwrap_or("");
    assert!(note.contains("capture incomplete") && note.contains("missing fields: #1"), "{note}");
    Ok(())
}

#[test]
fn explicit_ambiguity_duplicates_omissions_long_lines_and_incomplete_pages() -> Result {
    // 1. Conflicting duplicate field + identical duplicate field + omitted malformed JSON line.
    let dup_text = concat!(
        "event 01 status=pending\n",
        "event 01 status=accepted\n",
        "proof 01 amount=420\n",
        "proof 01 amount=420\n",
    );
    let mut store = store_with(dup_text, vec![], 2)?;
    let q = query("01", &["status", "amount"])?;
    let page = run_both(&mut store, &q)?;
    let note = page.truncation_notice.as_deref().unwrap_or("");
    assert!(note.contains("omitted 2 malformed private JSON lines"), "{note}");
    assert!(note.contains("ambiguous") && note.contains("field #1"), "{note}");
    assert!(note.contains("duplicate") && note.contains("field #2"), "{note}");
    assert!(!note.contains("01"), "key leaked in notice: {note}");

    // 2. Duplicate JSON key on the SAME line must also be detected as ambiguous!
    let same_line_dup = "{\"event\":\"01\",\"status\":\"a\",\"status\":\"b\"}\n";
    let mut dup_json_store = store_with(same_line_dup, vec![], 0)?;
    let q_status = query("01", &["status"])?;
    let dup_page = run_both(&mut dup_json_store, &q_status)?;
    let dup_note = dup_page.truncation_notice.as_deref().unwrap_or("");
    assert!(dup_note.contains("ambiguous") && dup_note.contains("field #1"), "{dup_note}");

    // 3. Long intact line (20 KiB) projects compactly, clipped line & long value are disclosed.
    let big_noise = "x".repeat(19_500);
    let long_val = "ё".repeat(200);
    let long_text = format!(
        "event 01 blob={big_noise} status=found_at_end\n\
         proof 01 amount=420 note={long_val}\n\
         event 01 tail=cut… [line clipped]\n"
    );
    let mut long_store = store_with(&long_text, vec![], 0)?;
    let q_long = query("01", &["status", "amount", "note"])?;
    let long_page = run_both(&mut long_store, &q_long)?;
    assert!(long_page.text.contains("status=found_at_end"), "{}", long_page.text);
    assert!(long_page.text.contains("amount=420"), "{}", long_page.text);
    assert!(long_page.text.len() < 600, "wide line not projected: {} bytes", long_page.text.len());
    let long_note = long_page.truncation_notice.as_deref().unwrap_or("");
    assert!(long_note.contains("long value truncated at line 2"), "{long_note}");
    assert!(long_note.contains("clipped line at 3"), "{long_note}");
    assert!(long_note.contains("broxy log slice --raw"), "{long_note}");

    // 4. Incomplete page via --limit 1 and via --max-bytes and --from > 1.
    let paged_text = "event 01 status=ok\nnoise\nproof 01 amount=420\n";
    let mut paged_store = store_with(paged_text, vec![], 0)?;
    let q_lim = FactQuery::try_new(
        FactKey::try_from("01")?,
        vec![FieldName::try_from("status")?, FieldName::try_from("amount")?],
        Some(FactLimit::try_from(1)?),
        None,
        None,
        None,
    )?;
    let p1 = run_both(&mut paged_store, &q_lim)?;
    assert!(p1.text.contains("status=ok") && !p1.text.contains("amount=420"));
    let n1 = p1.truncation_notice.as_deref().unwrap_or("");
    assert!(n1.contains("match limit") && n1.contains("--from 3") && n1.contains("\"$key\""), "{n1}");
    assert!(n1.contains("missing fields: #2"), "{n1}");
    assert!(!n1.contains("01"), "key leaked in continuation: {n1}");

    let q_from = FactQuery::try_new(
        FactKey::try_from("01")?,
        vec![FieldName::try_from("amount")?],
        None,
        NonZeroUsize::new(3),
        None,
        None,
    )?;
    let p2 = run_both(&mut paged_store, &q_from)?;
    assert!(p2.text.contains("amount=420"));
    assert!(p2.truncation_notice.as_deref().unwrap_or("").contains("partial scan: started at line 3"));

    let q_tiny = FactQuery::try_new(
        FactKey::try_from("01")?,
        vec![FieldName::try_from("status")?, FieldName::try_from("amount")?],
        None,
        None,
        None,
        Some(ByteBudget::try_from(30)?),
    )?;
    let pt = run_both(&mut paged_store, &q_tiny)?;
    assert!(pt.text.len() <= 30, "exceeded budget: {}", pt.text.len());
    let nt = pt.truncation_notice.as_deref().unwrap_or("");
    assert!(nt.contains("byte limit at line 3"), "{nt}");
    assert!(!nt.contains("01"), "key leaked in budget notice: {nt}");

    // 5. Store-truncated log with partial last line is explicitly disclosed.
    let mut tiny_store = LogStore::with_config(LogStoreConfig {
        max_total_bytes: 25,
        ..Default::default()
    });
    let h = RefHandle::build(RefKind::Log, "cafe", b"log")?;
    tiny_store.ingest(h, "event 01 status=ok\nproof 01 amount=420\n", &Default::default());
    let trunc_page = run_both(&mut tiny_store, &query("01", &["status", "amount"])?)?;
    assert!(trunc_page.truncation_notice.as_deref().unwrap_or("").contains("capture incomplete"));

    // 6. Key-only mode (no --field) flags duplicate identical hits and enforces byte limits.
    let key_only_text = "event 01 identical_row\nnoise\nevent 01 identical_row\n";
    let mut key_only_store = store_with(key_only_text, vec![], 0)?;
    let ko = run_both(&mut key_only_store, &query("01", &[])?)?;
    assert!(ko.text.contains("1: event 01 identical_row\n3: event 01 identical_row\n"));
    let ko_note = ko.truncation_notice.as_deref().unwrap_or("");
    assert!(ko_note.contains("duplicate: identical hit at lines 1, 3"), "{ko_note}");

    // 7. Incomplete multi-line JSON block (cut off by small -C) and daemon byte-limit notice.
    let tall_json = "{\n  \"a\": 1,\n  \"b\": 2,\n  \"event\": \"01\",\n  \"status\": \"ok\"\n}\n";
    let mut tall_store = store_with(tall_json, vec![], 0)?;
    let q_c1 = FactQuery::try_new(
        FactKey::try_from("01")?,
        vec![FieldName::try_from("status")?],
        None,
        None,
        Some(Context::try_from(1)?),
        None,
    )?;
    let tall_page = run_both(&mut tall_store, &q_c1)?;
    assert!(
        tall_page
            .truncation_notice
            .as_deref()
            .unwrap_or("")
            .contains("incomplete block at line 4"),
        "{:?}",
        tall_page.truncation_notice
    );

    let wire_handle = log_handle()?;
    let simulated_wire = RawSlice {
        text: "1: event 01 status=ok\n".into(),
        truncation_notice: Some(format!(
            "byte limit at line 9 (match 10), next: broxy log slice --raw '{}' 9..12 | more matches, reuse pattern: broxy log grep --from 20 -C 4 --max-bytes 262144 --limit 100 -- '{}' \"$pattern\"",
            wire_handle.as_str(),
            wire_handle.as_str(),
        )),
    };
    let decoded = facts_from_view_page(wire_handle.as_str(), &query("01", &["status"])?, &simulated_wire)?;
    let dec_note = decoded.truncation_notice.as_deref().unwrap_or("");
    assert!(
        dec_note.contains("incomplete page (byte limit at line 9)")
            && dec_note.contains("9..12")
            && dec_note.contains("or retry -C 0 --from 10")
            && dec_note.contains("match limit, reuse key: broxy log facts")
            && dec_note.contains("--from 20")
            && !dec_note.contains("$pattern"),
        "{dec_note}"
    );
    Ok(())
}

#[test]
fn validation_errors_never_leak_keys_or_field_names() -> Result {
    let marker = "OPAQUE_MARKER_998877";
    for bad_key in [
        "".to_owned(),
        "   ".to_owned(),
        format!("{marker}\nline2"),
        format!("{marker}\0nul"),
        format!("{marker}{}", "a".repeat(260)),
    ] {
        let Err(err) = FactKey::try_from(bad_key) else {
            return Err("invalid key accepted".into());
        };
        assert!(!err.contains(marker), "key leaked in error: {err}");
    }
    for bad_field in [
        "".to_owned(),
        " ".to_owned(),
        format!(" {marker}"),
        format!("{marker} x"),
        format!("{marker}{}", "f".repeat(130)),
    ] {
        let Err(err) = FieldName::try_from(bad_field) else {
            return Err("invalid field accepted".into());
        };
        assert!(!err.contains(marker), "field leaked in error: {err}");
    }
    let key = FactKey::try_from("valid-key")?;
    let dup = vec![FieldName::try_from(marker)?, FieldName::try_from(marker)?];
    let Err(err) = FactQuery::try_new(key, dup, None, None, None, None) else {
        return Err("duplicate fields accepted".into());
    };
    assert!(!err.contains(marker), "duplicate field leaked: {err}");
    assert!(FactLimit::try_from(0).is_err());
    assert!(FactLimit::try_from(501).is_err());
    assert!(Context::try_from(33).is_err());
    Ok(())
}

#[test]
fn paired_comparison_with_ordinary_slice_and_recovery_proves_10x_gain_and_floor() -> Result {
    #[derive(Default)]
    struct Totals {
        calls: usize,
        bytes: usize,
    }
    let (mut oracle_slice_far, mut recovery_slice_far, mut facts_far) =
        (Totals::default(), Totals::default(), Totals::default());
    let (mut oracle_slice_d0_short, mut facts_d0_short) = (Totals::default(), Totals::default());
    let (mut oracle_slice_d0_wide, mut facts_d0_wide) = (Totals::default(), Totals::default());

    let wide_pad = "p".repeat(520);
    for (label, distance, wide, separate, reverse) in [
        ("d0_short_same", 0usize, false, false, false),
        ("d0_wide_same", 0, true, false, false),
        ("d15_short_same_fwd", 15, false, false, false),
        ("d15_short_sep_rev", 15, false, true, true),
        ("d15_wide_same_fwd", 15, true, false, false),
        ("d50_short_same_rev", 50, false, false, true),
        ("d50_wide_sep_fwd", 50, true, true, false),
        ("d200_short_same_fwd", 200, false, false, false),
        ("d200_wide_sep_rev", 200, true, true, true),
    ] {
        let pad = if wide { wide_pad.as_str() } else { "meta=ok" };
        let ev = if separate {
            vec![format!("event 01 {pad}"), "  status=accepted".into()]
        } else {
            vec![format!("event 01 {pad} status=accepted")]
        };
        let pr = if separate {
            vec![format!("proof 01 {pad}"), "  amount=420".into()]
        } else {
            vec![format!("proof 01 {pad} amount=420")]
        };
        let mut rows = vec![format!("event 010 {pad} status=wrong")];
        let start_line = rows.len() + 1;
        let (first, second) = if reverse { (pr, ev) } else { (ev, pr) };
        rows.extend(first);
        for i in 0..distance {
            rows.push(format!(
                "2026-01-15T10:01:05Z worker={i:03} info=background_noise_row_{i:03} {pad}"
            ));
        }
        rows.extend(second);
        let end_line = rows.len();
        rows.push(format!("proof 010 {pad} amount=999"));

        let mut store = store_with(&format!("{}\n", rows.join("\n")), vec![], 0)?;

        // Baseline A: Oracle single plain `log slice` spanning exact [start_line..=end_line].
        let oracle = store.slice(KEY, start_line, end_line)?;
        assert!(oracle.contains("status=accepted") && oracle.contains("amount=420"));

        // Baseline B: Realistic `log slice` with recovery when initial local window (±5) misses partner.
        let initial_end = (start_line + 5).min(end_line);
        let initial = store.slice(KEY, start_line, initial_end)?;
        let (rec_calls, rec_bytes) = if initial.contains("status=accepted") && initial.contains("amount=420") {
            (1, initial.len())
        } else {
            let recovery = store.slice(KEY, initial_end + 1, end_line)?;
            assert!(
                (initial.contains("status=accepted") || recovery.contains("status=accepted"))
                    && (initial.contains("amount=420") || recovery.contains("amount=420"))
            );
            (2, initial.len() + recovery.len())
        };

        // New single protected read over existing `log_view.v1` protocol.
        let q = query("01", &["status", "amount"])?;
        let fact_page = run_both(&mut store, &q)?;
        assert!(fact_page.text.contains("status=accepted") && fact_page.text.contains("amount=420"));
        assert!(!fact_page.text.contains("wrong") && !fact_page.text.contains("999"));
        assert_eq!(fact_page.truncation_notice, None);

        let fact_bytes = fact_page.text.len();
        let ratio_x10 = oracle.len().saturating_mul(10) / fact_bytes.max(1);
        println!(
            "{label}: oracle_slice={}B (1 call) recovery_slice={}B ({rec_calls} calls) facts={}B (1 call) ratio={}.{}x",
            oracle.len(),
            rec_bytes,
            fact_bytes,
            ratio_x10 / 10,
            ratio_x10 % 10,
        );

        if distance >= 15 {
            assert!(
                oracle.len() >= fact_bytes * 10,
                "{label}: expected >=10x vs oracle slice, got {}B vs {}B ({}.{}x)",
                oracle.len(),
                fact_bytes,
                ratio_x10 / 10,
                ratio_x10 % 10,
            );
            oracle_slice_far.calls += 1;
            oracle_slice_far.bytes += oracle.len();
            recovery_slice_far.calls += rec_calls;
            recovery_slice_far.bytes += rec_bytes;
            facts_far.calls += 1;
            facts_far.bytes += fact_bytes;
        } else if wide {
            assert!(
                oracle.len() >= fact_bytes * 10,
                "{label}: expected >=10x on wide d=0 lines, got {}B vs {}B",
                oracle.len(),
                fact_bytes
            );
            oracle_slice_d0_wide.calls += 1;
            oracle_slice_d0_wide.bytes += oracle.len();
            facts_d0_wide.calls += 1;
            facts_d0_wide.bytes += fact_bytes;
        } else {
            // Physical floor at d=0 on minimal short lines: no noise exists to remove.
            assert!(fact_bytes < oracle.len(), "{label}: facts should still be smaller");
            oracle_slice_d0_short.calls += 1;
            oracle_slice_d0_short.bytes += oracle.len();
            facts_d0_short.calls += 1;
            facts_d0_short.bytes += fact_bytes;
        }
    }

    assert!(oracle_slice_far.bytes >= facts_far.bytes * 10);
    assert_eq!(facts_far.calls, oracle_slice_far.calls);
    assert!(recovery_slice_far.calls > facts_far.calls);
    println!(
        "FAR(d>=15) oracle={}B/{}c recovery={}B/{}c facts={}B/{}c | D0_WIDE oracle={}B facts={}B | D0_SHORT oracle={}B facts={}B",
        oracle_slice_far.bytes,
        oracle_slice_far.calls,
        recovery_slice_far.bytes,
        recovery_slice_far.calls,
        facts_far.bytes,
        facts_far.calls,
        oracle_slice_d0_wide.bytes,
        facts_d0_wide.bytes,
        oracle_slice_d0_short.bytes,
        facts_d0_short.bytes,
    );
    Ok(())
}
