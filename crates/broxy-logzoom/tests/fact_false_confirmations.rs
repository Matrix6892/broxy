//! Empirical false-confirmation benchmark, blocker regressions, recall preservation,
//! and measured irreducible limits for `broxy-logzoom` key-linked fact search.
use broxy_logzoom::{
    Context, ExitOutcome, FactKey, FactQuery, FieldName, LogStore, RawSlice, RedactedTranscript,
    ReportMode, TranscriptCapture, domain::window::LineMap, facts_from_view_page,
};
use broxy_vault::{RefHandle, RefKind};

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

fn query_with_ctx(key: &str, fields: &[&str], context: Option<usize>) -> Result<FactQuery> {
    let fk = FactKey::try_from(key)?;
    let parsed_fields = fields
        .iter()
        .map(|f| FieldName::try_from(*f))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let ctx = match context {
        Some(n) => Some(Context::try_from(n)?),
        None => None,
    };
    Ok(FactQuery::try_new(fk, parsed_fields, None, None, ctx, None)?)
}

fn run_both(store: &mut LogStore, q: &FactQuery) -> Result<RawSlice> {
    let handle = RefHandle::build(RefKind::Log, "cafe", b"log")?;
    let direct = store.facts_at(KEY, q, 1)?;
    let wire_page = store.view_at(KEY, q.daemon_view()?, 1)?;
    let via_ipc = facts_from_view_page(handle.as_str(), q, &wire_page)?;
    assert_eq!(
        direct, via_ipc,
        "direct LogStore::facts_at and existing LogView::Grep IPC path must match identically"
    );
    Ok(direct)
}

struct NegativeCase {
    family: &'static str,
    name: &'static str,
    log: &'static str,
    key: &'static str,
    fields: &'static [&'static str],
    context: Option<usize>,
    forbidden_snippet: &'static str,
    require_notice_substr: Option<&'static str>,
}

struct PositiveCase {
    name: &'static str,
    log: &'static str,
    key: &'static str,
    fields: &'static [&'static str],
    context: Option<usize>,
    required_snippets: &'static [&'static str],
    forbidden_snippets: &'static [&'static str],
    expect_clean_notice: bool,
}

fn negative_cases() -> Vec<NegativeCase> {
    vec![
        NegativeCase {
            family: "json_scope",
            name: "structured_value_continues_across_three_lines",
            log: "proof 01 payload={\"id\":\"02\",\n  \"amount\": 420,\n  \"x\": 1}\n",
            key: "01",
            fields: &["amount"],
            context: Some(3),
            forbidden_snippet: "amount=420",
            require_notice_substr: None,
        },
        // Family 1: JSON Sibling, Ancestor, Child-Entity & Container Scope Leaks
        NegativeCase {
            family: "json_scope",
            name: "sibling_with_foreign_id",
            log: "{\"a\":{\"id\":\"01\"},\"b\":{\"id\":\"02\",\"amount\":420}}\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("missing fields: #1"),
        },
        NegativeCase {
            family: "json_scope",
            name: "sibling_without_id",
            log: "{\"a\":{\"id\":\"01\"},\"b\":{\"amount\":420}}\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("missing fields: #1"),
        },
        NegativeCase {
            family: "json_scope",
            name: "sibling_dotted_path_rejected",
            log: "{\"a\":{\"id\":\"01\"},\"b\":{\"id\":\"02\",\"amount\":420}}\n",
            key: "01",
            fields: &["b.amount"],
            context: None,
            forbidden_snippet: "b.amount=420",
            require_notice_substr: Some("missing fields: #1"),
        },
        NegativeCase {
            family: "json_scope",
            name: "nested_foreign_child_entity",
            log: "{\"id\":\"01\",\"child\":{\"id\":\"02\",\"amount\":420}}\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("missing fields: #1"),
        },
        NegativeCase {
            family: "json_scope",
            name: "ancestor_field_owned_by_foreign_parent",
            log: "{\"id\":\"02\",\"amount\":420,\"ref\":{\"id\":\"01\"}}\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("missing fields: #1"),
        },
        NegativeCase {
            family: "json_scope",
            name: "envelope_amount_across_two_entities",
            log: "{\"amount\":420,\"a\":{\"id\":\"01\"},\"b\":{\"id\":\"02\"}}\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("missing fields: #1"),
        },
        NegativeCase {
            family: "json_scope",
            name: "top_level_json_array_sibling",
            log: "[{\"id\":\"01\"},{\"id\":\"02\",\"amount\":420}]\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("missing fields: #1"),
        },
        NegativeCase {
            family: "json_scope",
            name: "nested_array_sibling",
            log: "{\"items\":[{\"id\":\"01\"},{\"id\":\"02\",\"amount\":420}]}\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("missing fields: #1"),
        },
        NegativeCase {
            family: "json_scope",
            name: "prefixed_jsonl_sibling",
            log: "2026-01-15T10:01:09Z INFO {\"a\":{\"id\":\"01\"},\"b\":{\"id\":\"02\",\"amount\":420}}\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("missing fields: #1"),
        },
        NegativeCase {
            family: "json_scope",
            name: "multiline_nested_json_sibling",
            log: "{\n  \"a\": {\n    \"id\": \"01\"\n  },\n  \"b\": {\n    \"id\": \"02\",\n    \"amount\": 420\n  }\n}\n",
            key: "01",
            fields: &["amount"],
            context: Some(8),
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("missing fields: #1"),
        },
        NegativeCase {
            family: "json_scope",
            name: "multiline_nested_json_sibling_small_ctx",
            log: "{\n  \"a\": {\n    \"id\": \"01\"\n  },\n  \"b\": {\n    \"id\": \"02\",\n    \"amount\": 420\n  }\n}\n",
            key: "01",
            fields: &["amount"],
            context: Some(4),
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("incomplete block"),
        },
        NegativeCase {
            family: "json_scope",
            name: "sibling_foreign_order_id_beats_indirect_trace_id",
            log: "{\"a\":{\"event\":\"01\"},\"b\":{\"order_id\":\"02\",\"trace_id\":\"01\",\"amount\":420}}\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("missing fields: #1"),
        },
        NegativeCase {
            family: "json_scope",
            name: "standalone_foreign_order_id_beats_correlation_id",
            log: "{\"order_id\":\"02\",\"correlation_id\":\"01\",\"amount\":420}\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("missing fields: #1"),
        },
        NegativeCase {
            family: "json_scope",
            name: "nested_trace_id_under_foreign_order_id",
            log: "{\"order_id\":\"02\",\"nested\":{\"trace_id\":\"01\",\"amount\":420}}\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("missing fields: #1"),
        },
        NegativeCase {
            family: "json_scope",
            name: "child_foreign_order_id_beats_trace_id",
            log: "{\"id\":\"01\",\"child\":{\"order_id\":\"02\",\"trace_id\":\"01\",\"amount\":420}}\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("missing fields: #1"),
        },
        // Family 2: JSON Duplicate Identity Keys & Batch Lists
        NegativeCase {
            family: "json_dup_id",
            name: "duplicate_proof_key_same_object",
            log: "{\"proof\":\"01\",\"proof\":\"02\",\"amount\":420}\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("incomplete block at line 1"),
        },
        NegativeCase {
            family: "json_dup_id",
            name: "duplicate_id_key_same_object",
            log: "{\"id\":\"01\",\"id\":\"02\",\"amount\":420}\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("incomplete block at line 1"),
        },
        NegativeCase {
            family: "json_dup_id",
            name: "duplicate_proof_key_reversed_order",
            log: "{\"proof\":\"02\",\"proof\":\"01\",\"amount\":420}\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("incomplete block at line 1"),
        },
        NegativeCase {
            family: "json_dup_id",
            name: "duplicate_container_key_ancestor",
            log: "{\"a\":{\"id\":\"01\",\"amount\":420},\"a\":{\"id\":\"02\",\"amount\":999}}\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("incomplete block at line 1"),
        },
        NegativeCase {
            family: "json_dup_id",
            name: "multiline_duplicate_proof_key",
            log: "{\n  \"proof\": \"01\",\n  \"proof\": \"02\",\n  \"amount\": 420\n}\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("incomplete block at line 1"),
        },
        NegativeCase {
            family: "json_dup_id",
            name: "multi_entity_id_array_batch",
            log: "{\"ids\":[\"01\",\"02\"],\"amount\":420}\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("missing fields: #1"),
        },
        // Family 3: JSON Prose / Reference Mentions & Clipped JSON
        NegativeCase {
            family: "json_mention",
            name: "json_msg_mention_with_foreign_proof",
            log: "{\"proof\":\"02\",\"msg\":\"see proof 01\",\"amount\":420}\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("missing fields: #1"),
        },
        NegativeCase {
            family: "json_mention",
            name: "json_note_exact_key_with_foreign_id",
            log: "{\"id\":\"02\",\"note\":\"01\",\"amount\":420}\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("missing fields: #1"),
        },
        NegativeCase {
            family: "json_mention",
            name: "json_parent_id_with_foreign_proof",
            log: "{\"proof\":\"02\",\"parent_id\":\"01\",\"amount\":420}\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("missing fields: #1"),
        },
        NegativeCase {
            family: "json_mention",
            name: "json_refs_array_with_foreign_id",
            log: "{\"id\":\"02\",\"refs\":[\"01\"],\"amount\":420}\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("missing fields: #1"),
        },
        NegativeCase {
            family: "json_mention",
            name: "json_prose_only_without_id",
            log: "{\"msg\":\"see proof 01\",\"amount\":420}\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("missing fields: #1"),
        },
        NegativeCase {
            family: "json_mention",
            name: "clipped_json_sibling_never_kv_scraped",
            log: "{\"a\":{\"id\":\"01\"},\"b\":{\"id\":\"02\",\"amount\":420… [line clipped]\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("clipped line at 1"),
        },
        // Family 4: Plain/KV Quoted & Free-Text Mentions with Foreign ID + Fake Quoted Fields
        NegativeCase {
            family: "kv_mention",
            name: "proof_02_double_quoted_msg_see_proof_01",
            log: "proof 02 msg=\"see proof 01\" amount=420\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("missing fields: #1"),
        },
        NegativeCase {
            family: "kv_mention",
            name: "proof_02_single_quoted_msg_see_proof_01",
            log: "proof 02 msg='see proof 01' amount=420\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("missing fields: #1"),
        },
        NegativeCase {
            family: "kv_mention",
            name: "id_eq_02_quoted_msg_see_proof_01",
            log: "id=02 msg=\"see proof 01\" amount=420\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("missing fields: #1"),
        },
        NegativeCase {
            family: "kv_mention",
            name: "id_colon_space_02_quoted_msg",
            log: "id: 02 msg=\"see proof 01\" amount=420\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("missing fields: #1"),
        },
        NegativeCase {
            family: "kv_mention",
            name: "id_quoted_02_quoted_msg",
            log: "id=\"02\" msg=\"see proof 01\" amount=420\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("missing fields: #1"),
        },
        NegativeCase {
            family: "kv_mention",
            name: "quoted_msg_before_foreign_proof_02",
            log: "msg=\"see proof 01\" proof 02 amount=420\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("missing fields: #1"),
        },
        NegativeCase {
            family: "kv_mention",
            name: "proof_02_free_text_key_01",
            log: "proof 02 retry after 01 failed amount=420\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("missing fields: #1"),
        },
        NegativeCase {
            family: "kv_mention",
            name: "id_colon_02_free_text_supersedes_proof_01",
            log: "id: 02 supersedes proof 01 amount=420\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("missing fields: #1"),
        },
        NegativeCase {
            family: "kv_mention",
            name: "proof_02_parent_id_01",
            log: "proof 02 parent_id=01 amount=420\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("missing fields: #1"),
        },
        NegativeCase {
            family: "kv_mention",
            name: "quoted_prose_only_no_foreign_id",
            log: "msg=\"see proof 01\" amount=420\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("missing fields: #1"),
        },
        NegativeCase {
            family: "kv_mention",
            name: "fake_field_inside_quoted_msg",
            log: "proof 01 msg=\"see amount=420\"\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("missing fields: #1"),
        },
        NegativeCase {
            family: "kv_mention",
            name: "embedded_foreign_json_in_kv_value",
            log: "proof 01 payload={\"id\":\"02\",\"amount\":420}\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("missing fields: #1"),
        },
        NegativeCase {
            family: "kv_mention",
            name: "conflicting_duplicate_kv_id_same_line",
            log: "id=01 id=02 amount=420\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("incomplete block at line 1"),
        },
        NegativeCase {
            family: "kv_mention",
            name: "conflicting_prefix_before_json",
            log: "proof 02 {\"id\":\"01\",\"amount\":420}\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("incomplete block at line 1"),
        },
        NegativeCase {
            family: "kv_mention",
            name: "kv_foreign_order_id_beats_trace_id",
            log: "order_id=02 trace_id=01 amount=420\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("missing fields: #1"),
        },
        NegativeCase {
            family: "kv_mention",
            name: "kv_payload_json_quoted_closing_brace",
            log: "proof 01 payload={\"id\":\"02\",\"note\":\"}\",\"amount\":420}\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("missing fields: #1"),
        },
        NegativeCase {
            family: "kv_mention",
            name: "kv_payload_json_escaped_quotes_around_brace",
            log: "proof 01 payload={\"id\":\"02\",\"note\":\"\\\"}\\\"\",\"amount\":420}\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("missing fields: #1"),
        },
        NegativeCase {
            family: "kv_mention",
            name: "kv_payload_single_quoted_dict_closing_brace",
            log: "proof 01 payload={'id':'02','note':'}','amount':420}\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("missing fields: #1"),
        },
        NegativeCase {
            family: "kv_mention",
            name: "kv_payload_array_and_paren_quoted_closers",
            log: "proof 01 items=[{\"id\":\"02\",\"note\":\"]\"},\"amount=420\"] meta=(note=\")\", amount=420)\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("missing fields: #1"),
        },
        NegativeCase {
            family: "kv_mention",
            name: "kv_inline_embedded_json_before_tail",
            log: "proof 01 {\"id\":\"02\",\"note\":\"}\",\"amount\":420} tail=ok\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("missing fields: #1"),
        },
        NegativeCase {
            family: "kv_mention",
            name: "see_proof_01_header_mention_not_reused_as_bare",
            log: "see proof 01 amount=420\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("missing fields: #1"),
        },
        NegativeCase {
            family: "kv_mention",
            name: "duplicate_of_event_01_mention_not_reused",
            log: "duplicate of event 01 amount=420\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("missing fields: #1"),
        },
        NegativeCase {
            family: "kv_mention",
            name: "see_also_proof_01_bridge_mention_not_reused",
            log: "see also proof 01 amount=420\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("missing fields: #1"),
        },
        NegativeCase {
            family: "kv_mention",
            name: "see_order_id_01_compound_mention_not_reused",
            log: "see order id 01 amount=420\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("missing fields: #1"),
        },
        NegativeCase {
            family: "kv_mention",
            name: "replaces_proof_eq_01_strong_cross_ref_kv",
            log: "replaces proof=01 amount=420\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("missing fields: #1"),
        },
        // Family 5: Continuation-Line & Multiline Line-Break Leaks
        NegativeCase {
            family: "continuation",
            name: "indented_id_colon_space_02_amount",
            log: "proof 01\n  id: 02 amount=420\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("missing fields: #1"),
        },
        NegativeCase {
            family: "continuation",
            name: "indented_id_colon_quoted_02_amount",
            log: "proof 01\n  id: \"02\" amount=420\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("missing fields: #1"),
        },
        NegativeCase {
            family: "continuation",
            name: "indented_id_colon_single_quoted_02",
            log: "proof 01\n  id: '02' amount=420\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("missing fields: #1"),
        },
        NegativeCase {
            family: "continuation",
            name: "indented_id_spaces_around_equals",
            log: "proof 01\n  id = 02 amount=420\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("missing fields: #1"),
        },
        NegativeCase {
            family: "continuation",
            name: "indented_amount_before_id_colon_02",
            log: "proof 01\n  amount=420 id: 02\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("missing fields: #1"),
        },
        NegativeCase {
            family: "continuation",
            name: "indented_json_fragment_foreign_id",
            log: "proof 01\n  \"id\": \"02\", \"amount\": 420\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("missing fields: #1"),
        },
        NegativeCase {
            family: "continuation",
            name: "indented_multiline_json_fragment_foreign_id",
            log: "proof 01\n  \"id\": \"02\",\n  \"amount\": 420\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("missing fields: #1"),
        },
        NegativeCase {
            family: "continuation",
            name: "indented_id_colon_02_then_next_line_amount",
            log: "proof 01\n  id: 02\n  amount=420\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("missing fields: #1"),
        },
        NegativeCase {
            family: "continuation",
            name: "wrapped_dangling_id_colon_next_line_02",
            log: "proof 01\n  id:\n    02\n  amount=420\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("missing fields: #1"),
        },
        NegativeCase {
            family: "continuation",
            name: "multiline_quoted_msg_with_foreign_header",
            log: "proof 02 msg=\"start\nproof 01\namount=420\"\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("missing fields: #1"),
        },
        NegativeCase {
            family: "continuation",
            name: "multiline_quoted_msg_fake_amount_continuation",
            log: "proof 01 msg=\"start\n  amount=420\"\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("missing fields: #1"),
        },
        NegativeCase {
            family: "continuation",
            name: "indented_prose_mention_under_foreign_proof_02",
            log: "proof 02\n  see proof 01\n  amount=420\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("missing fields: #1"),
        },
        NegativeCase {
            family: "continuation",
            name: "indented_trace_id_under_foreign_proof_02",
            log: "proof 02\n  trace_id=01 amount=420\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("missing fields: #1"),
        },
        NegativeCase {
            family: "continuation",
            name: "kv_payload_unclosed_quote_masks_next_line_amount",
            log: "proof 01 payload={\"id\":\"02\",\"note\":\"start\n  amount=420\"}\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("missing fields: #1"),
        },
        NegativeCase {
            family: "continuation",
            name: "kv_payload_unclosed_quote_json_tail_amount",
            log: "proof 01 payload={\"id\":\"02\",\"note\":\"start\n  end\",\"amount\":420}\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("missing fields: #1"),
        },
        NegativeCase {
            family: "continuation",
            name: "closed_foreign_json_blocks_indented_continuation",
            log: "proof 01 {\"id\":\"02\"}\n  amount=420\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("missing fields: #1"),
        },
        NegativeCase {
            family: "continuation",
            name: "closed_ownerless_json_blocks_indented_continuation",
            log: "proof 01 {\"note\":\"ok\"}\n  amount=420\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("missing fields: #1"),
        },
        NegativeCase {
            family: "continuation",
            name: "closed_foreign_json_blocks_unindented_continuation",
            log: "proof 01 {\"id\":\"02\"}\namount=420\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("missing fields: #1"),
        },
        NegativeCase {
            family: "continuation",
            name: "closed_foreign_json_array_blocks_continuation",
            log: "proof 01 [{\"id\":\"02\"}]\n  amount=420\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("missing fields: #1"),
        },
        NegativeCase {
            family: "continuation",
            name: "closed_multiple_json_objects_block_continuation",
            log: "proof 01 {\"a\":1} {\"id\":\"02\"}\n  amount=420\n",
            key: "01",
            fields: &["amount"],
            context: None,
            forbidden_snippet: "amount=420",
            require_notice_substr: Some("missing fields: #1"),
        },
    ]
}

fn positive_cases() -> Vec<PositiveCase> {
    vec![
        PositiveCase {
            name: "nested_json_same_object",
            log: "{\"a\":{\"id\":\"01\",\"amount\":420}}\n",
            key: "01",
            fields: &["amount"],
            context: None,
            required_snippets: &["amount=420"],
            forbidden_snippets: &[],
            expect_clean_notice: true,
        },
        PositiveCase {
            name: "nested_json_with_isolated_sibling",
            log: "{\"a\":{\"id\":\"01\",\"amount\":420},\"b\":{\"id\":\"02\",\"amount\":999}}\n",
            key: "01",
            fields: &["amount"],
            context: None,
            required_snippets: &["amount=420"],
            forbidden_snippets: &["999"],
            expect_clean_notice: true,
        },
        PositiveCase {
            name: "json_non_foreign_descendant_bare_and_dotted",
            log: "{\"id\":\"01\",\"payload\":{\"amount\":420}}\n",
            key: "01",
            fields: &["amount", "payload.amount"],
            context: None,
            required_snippets: &["amount=420", "payload.amount=420"],
            forbidden_snippets: &[],
            expect_clean_notice: true,
        },
        PositiveCase {
            name: "json_nested_object_full_and_relative_dotted_path",
            log: "{\"a\":{\"id\":\"01\",\"detail\":{\"amount\":420}},\"b\":{\"id\":\"02\",\"detail\":{\"amount\":999}}}\n",
            key: "01",
            fields: &["amount", "detail.amount", "a.detail.amount"],
            context: None,
            required_snippets: &["amount=420", "detail.amount=420", "a.detail.amount=420"],
            forbidden_snippets: &["999"],
            expect_clean_notice: true,
        },
        PositiveCase {
            name: "top_level_json_array_target_element",
            log: "[{\"id\":\"01\",\"amount\":420},{\"id\":\"02\",\"amount\":999}]\n",
            key: "01",
            fields: &["amount"],
            context: None,
            required_snippets: &["amount=420"],
            forbidden_snippets: &["999"],
            expect_clean_notice: true,
        },
        PositiveCase {
            name: "nested_array_target_element",
            log: "{\"batch\":\"b1\",\"items\":[{\"id\":\"01\",\"amount\":420},{\"id\":\"02\",\"amount\":999}]}\n",
            key: "01",
            fields: &["amount"],
            context: None,
            required_snippets: &["amount=420"],
            forbidden_snippets: &["999"],
            expect_clean_notice: true,
        },
        PositiveCase {
            name: "prefixed_jsonl_same_object",
            log: "2026-01-15T10:01:09Z INFO {\"a\":{\"id\":\"01\",\"amount\":420},\"b\":{\"id\":\"02\",\"amount\":999}}\n",
            key: "01",
            fields: &["amount"],
            context: None,
            required_snippets: &["amount=420"],
            forbidden_snippets: &["999"],
            expect_clean_notice: true,
        },
        PositiveCase {
            name: "json_with_orthogonal_trace_id_and_prose_mention_of_02",
            log: "{\"proof\":\"01\",\"trace_id\":\"tr-99\",\"msg\":\"see proof 02\",\"amount\":420}\n",
            key: "01",
            fields: &["amount"],
            context: None,
            required_snippets: &["amount=420"],
            forbidden_snippets: &[],
            expect_clean_notice: true,
        },
        PositiveCase {
            name: "multiline_nested_json_same_object_exact_line",
            log: "{\n  \"a\": {\n    \"id\": \"01\",\n    \"amount\": 420\n  },\n  \"b\": {\n    \"id\": \"02\",\n    \"amount\": 999\n  }\n}\n",
            key: "01",
            fields: &["amount"],
            context: Some(8),
            required_snippets: &["amount=420 (@4)"],
            forbidden_snippets: &["999"],
            expect_clean_notice: true,
        },
        PositiveCase {
            name: "kv_proof_01_quoted_mention_of_02",
            log: "proof 01 msg=\"see proof 02\" amount=420\n",
            key: "01",
            fields: &["amount"],
            context: None,
            required_snippets: &["amount=420"],
            forbidden_snippets: &[],
            expect_clean_notice: true,
        },
        PositiveCase {
            name: "kv_proof_01_parent_id_02",
            log: "proof 01 parent_id=02 amount=420\n",
            key: "01",
            fields: &["amount"],
            context: None,
            required_snippets: &["amount=420"],
            forbidden_snippets: &[],
            expect_clean_notice: true,
        },
        PositiveCase {
            name: "kv_quoted_id_equals_01",
            log: "id=\"01\" amount=420\n",
            key: "01",
            fields: &["amount"],
            context: None,
            required_snippets: &["amount=420"],
            forbidden_snippets: &[],
            expect_clean_notice: true,
        },
        PositiveCase {
            name: "kv_colon_quoted_id_01",
            log: "id: \"01\" amount=420\n",
            key: "01",
            fields: &["amount"],
            context: None,
            required_snippets: &["amount=420"],
            forbidden_snippets: &[],
            expect_clean_notice: true,
        },
        PositiveCase {
            name: "kv_spaces_around_equals_id_01",
            log: "id = 01 amount = 420\n",
            key: "01",
            fields: &["amount"],
            context: None,
            required_snippets: &["amount=420"],
            forbidden_snippets: &[],
            expect_clean_notice: true,
        },
        PositiveCase {
            name: "kv_continuation_quoted_msg_with_id_02_does_not_break",
            log: "proof 01\n  msg=\"see id=02\"\n  amount=420\n",
            key: "01",
            fields: &["amount"],
            context: None,
            required_snippets: &["amount=420 (@3)"],
            forbidden_snippets: &[],
            expect_clean_notice: true,
        },
        PositiveCase {
            name: "kv_english_verb_after_header_word_with_explicit_id",
            log: "2026-01-15T10:01:09Z INFO order created id=01 amount=420\n",
            key: "01",
            fields: &["amount"],
            context: None,
            required_snippets: &["amount=420"],
            forbidden_snippets: &[],
            expect_clean_notice: true,
        },
        PositiveCase {
            name: "kv_same_line_event_and_proof_same_key",
            log: "event k01 status=ok proof k01 amount=420\n",
            key: "k01",
            fields: &["status", "amount"],
            context: None,
            required_snippets: &["[event k01] status=ok amount=420"],
            forbidden_snippets: &[],
            expect_clean_notice: true,
        },
        PositiveCase {
            name: "kv_colon_key_with_header_prefix",
            log: "event k01: status=ok\n",
            key: "k01",
            fields: &["status"],
            context: None,
            required_snippets: &["status=ok"],
            forbidden_snippets: &[],
            expect_clean_notice: true,
        },
        PositiveCase {
            name: "json_sibling_own_event_ignores_foreign_order_trace_id",
            log: "{\"a\":{\"event\":\"01\",\"amount\":100},\"b\":{\"order_id\":\"02\",\"trace_id\":\"01\",\"amount\":420}}\n",
            key: "01",
            fields: &["amount"],
            context: None,
            required_snippets: &["amount=100"],
            forbidden_snippets: &["420"],
            expect_clean_notice: true,
        },
        PositiveCase {
            name: "json_trace_id_matches_without_foreign_primary",
            log: "{\"trace_id\":\"01\",\"span_id\":\"sp-9\",\"amount\":420}\n",
            key: "01",
            fields: &["amount"],
            context: None,
            required_snippets: &["amount=420"],
            forbidden_snippets: &[],
            expect_clean_notice: true,
        },
        PositiveCase {
            name: "kv_trace_id_matches_without_foreign_primary",
            log: "trace_id=01 span_id=sp-9 amount=420\n",
            key: "01",
            fields: &["amount"],
            context: None,
            required_snippets: &["amount=420"],
            forbidden_snippets: &[],
            expect_clean_notice: true,
        },
        PositiveCase {
            name: "kv_payload_json_quoted_braces_preserve_following_amount",
            log: "proof 01 payload={\"note\":\"{\",\"esc\":\"\\\\\"} amount=420\n",
            key: "01",
            fields: &["amount"],
            context: None,
            required_snippets: &["amount=420"],
            forbidden_snippets: &[],
            expect_clean_notice: true,
        },
        PositiveCase {
            name: "kv_paren_apostrophe_does_not_swallow_following_amount",
            log: "proof 01 note=(don't fail) amount=420\n",
            key: "01",
            fields: &["amount"],
            context: None,
            required_snippets: &["amount=420"],
            forbidden_snippets: &[],
            expect_clean_notice: true,
        },
        PositiveCase {
            name: "kv_cross_ref_before_real_proof_01_still_matches",
            log: "see proof 02 proof 01 amount=420\n",
            key: "01",
            fields: &["amount"],
            context: None,
            required_snippets: &["amount=420"],
            forbidden_snippets: &[],
            expect_clean_notice: true,
        },
        PositiveCase {
            name: "kv_payment_for_order_id_01_still_matches",
            log: "payment settled for order_id=01 amount=420\n",
            key: "01",
            fields: &["amount"],
            context: None,
            required_snippets: &["amount=420"],
            forbidden_snippets: &[],
            expect_clean_notice: true,
        },
        PositiveCase {
            name: "kv_sealed_prefix_keeps_same_line_field_before_closed_json",
            log: "proof 01 status=ok {\"id\":\"02\"}\n  amount=420\n",
            key: "01",
            fields: &["status"],
            context: None,
            required_snippets: &["status=ok"],
            forbidden_snippets: &["420"],
            expect_clean_notice: true,
        },
        PositiveCase {
            name: "kv_bracketed_status_tag_still_allows_continuation",
            log: "proof 01 [200]\n  amount=420\n",
            key: "01",
            fields: &["amount"],
            context: None,
            required_snippets: &["amount=420 (@2)"],
            forbidden_snippets: &[],
            expect_clean_notice: true,
        },
    ]
}

#[test]
fn empirical_false_confirmation_matrix_proves_over_10x_reduction_without_recall_loss() -> Result {
    let neg = negative_cases();
    let mut false_confirmations = 0usize;
    let mut missing_notices = 0usize;

    for case in &neg {
        let mut store = store_with(case.log, vec![], 0)?;
        let q = query_with_ctx(case.key, case.fields, case.context)?;
        let page = run_both(&mut store, &q)?;
        let leaked = page.text.contains(case.forbidden_snippet);
        let note = page.truncation_notice.as_deref().unwrap_or("");
        let notice_ok = case
            .require_notice_substr
            .is_none_or(|req| note.contains(req));
        if leaked {
            false_confirmations += 1;
        }
        if !notice_ok {
            missing_notices += 1;
        }
        println!(
            "NEG family={:<12} name={:<46} leaked={} notice_ok={} out={:?} note={:?}",
            case.family, case.name, leaked, notice_ok, page.text, note
        );
    }

    let pos = positive_cases();
    let mut true_positives = 0usize;
    for case in &pos {
        let mut store = store_with(case.log, vec![], 0)?;
        let q = query_with_ctx(case.key, case.fields, case.context)?;
        let page = run_both(&mut store, &q)?;
        let all_req = case
            .required_snippets
            .iter()
            .all(|s| page.text.contains(s));
        let no_forb = case
            .forbidden_snippets
            .iter()
            .all(|s| !page.text.contains(s));
        let notice_ok = !case.expect_clean_notice || page.truncation_notice.is_none();
        let ok = all_req && no_forb && notice_ok;
        if ok {
            true_positives += 1;
        }
        println!(
            "POS name={:<48} ok={} out={:?} note={:?}",
            case.name, ok, page.text, page.truncation_notice
        );
    }

    println!(
        "MATRIX_SUMMARY neg_total={} false_confirmations={} missing_notices={} pos_total={} true_positives={}",
        neg.len(),
        false_confirmations,
        missing_notices,
        pos.len(),
        true_positives
    );

    assert_eq!(
        false_confirmations, 0,
        "false confirmations must be eliminated across structural corpus"
    );
    assert_eq!(
        missing_notices, 0,
        "all rejected/ambiguous cases must emit explicit diagnostic notices"
    );
    assert_eq!(
        true_positives,
        pos.len(),
        "true positive recall must remain 100%"
    );
    Ok(())
}

#[test]
fn multiline_json_duplicate_and_tricky_field_coordinates_are_exact() -> Result {
    // 1. Conflicting duplicate amount on lines 3 and 4 must report @3 and @4 (NOT @3 twice).
    let dup_conflict = concat!(
        "{\n",
        "  \"proof\": \"01\",\n",
        "  \"amount\": 100,\n",
        "  \"amount\": 420\n",
        "}\n",
    );
    let mut store = store_with(dup_conflict, vec![], 0)?;
    let page = run_both(&mut store, &query_with_ctx("01", &["amount"], None)?)?;
    println!("COORD conflict out={:?} note={:?}", page.text, page.truncation_notice);
    assert!(
        page.text.contains("amount=100 (@3)") && page.text.contains("amount=420 (@4)"),
        "expected distinct @3 and @4: {:?}",
        page.text
    );
    let note = page.truncation_notice.as_deref().unwrap_or("");
    assert!(
        note.contains("ambiguous: conflicting field #1 at lines 3, 4"),
        "expected lines 3, 4 in notice: {note:?}"
    );

    // 2. Identical duplicate amount on lines 3 and 4 must report @3 and @4.
    let dup_same = concat!(
        "{\n",
        "  \"proof\": \"01\",\n",
        "  \"amount\": 420,\n",
        "  \"amount\": 420\n",
        "}\n",
    );
    let mut store2 = store_with(dup_same, vec![], 0)?;
    let page2 = run_both(&mut store2, &query_with_ctx("01", &["amount"], None)?)?;
    assert!(
        page2.text.contains("amount=420 (@3) amount=420 (@4)"),
        "expected @3 and @4: {:?}",
        page2.text
    );
    let note2 = page2.truncation_notice.as_deref().unwrap_or("");
    assert!(
        note2.contains("duplicate: field #1 repeated 2x at lines 3, 4"),
        "{note2:?}"
    );

    // 3. String value containing `"amount":` on line 2 must NOT hijack coordinate of real line 4.
    let decoy_str = concat!(
        "{\n",
        "  \"note\": \"fake \\\"amount\\\": 999\",\n",
        "  \"proof\": \"01\",\n",
        "  \"amount\": 420\n",
        "}\n",
    );
    let mut store3 = store_with(decoy_str, vec![], 0)?;
    let page3 = run_both(&mut store3, &query_with_ctx("01", &["amount"], None)?)?;
    assert!(page3.text.contains("amount=420 (@4)"), "{:?}", page3.text);
    assert_eq!(page3.truncation_notice, None);

    // 4. Escaped JSON key name `\u0061mount` on line 4 must report @4, not fallback @2.
    let escaped_key = concat!(
        "{\n",
        "  \"proof\": \"01\",\n",
        "  \"amount\": 100,\n",
        "  \"\\u0061mount\": 420\n",
        "}\n",
    );
    let mut store4 = store_with(escaped_key, vec![], 0)?;
    let page4 = run_both(&mut store4, &query_with_ctx("01", &["amount"], None)?)?;
    assert!(
        page4.text.contains("amount=100 (@3)") && page4.text.contains("amount=420 (@4)"),
        "{:?}",
        page4.text
    );
    let note4 = page4.truncation_notice.as_deref().unwrap_or("");
    assert!(note4.contains("lines 3, 4"), "{note4:?}");

    // 5. Dotted path `a.amount` on line 7 must NOT borrow line 3 from sibling `b.amount`.
    let dotted = concat!(
        "{\n",
        "  \"b\": {\n",
        "    \"amount\": 999\n",
        "  },\n",
        "  \"a\": {\n",
        "    \"id\": \"01\",\n",
        "    \"amount\": 420\n",
        "  }\n",
        "}\n",
    );
    let mut store5 = store_with(dotted, vec![], 0)?;
    let page5 = run_both(&mut store5, &query_with_ctx("01", &["a.amount"], Some(8))?)?;
    assert!(page5.text.contains("a.amount=420 (@7)"), "{:?}", page5.text);
    assert!(!page5.text.contains("999"), "{:?}", page5.text);
    assert_eq!(page5.truncation_notice, None);

    // 6. Multiline JSON with capture gap inside block refuses to fabricate coordinates.
    let gapped = "{\n  \"proof\": \"01\",\n  \"amount\": 420\n}\n";
    let mut store6 = store_with(gapped, vec![(3, 10)], 0)?;
    let page6 = run_both(&mut store6, &query_with_ctx("01", &["amount"], None)?)?;
    assert!(!page6.text.contains("amount=420"), "{:?}", page6.text);
    let note6 = page6.truncation_notice.as_deref().unwrap_or("");
    assert!(note6.contains("incomplete block"), "{note6:?}");
    Ok(())
}

#[test]
fn documents_measured_irreducible_false_confirmation_floor() -> Result {
    // Irreducible limit 1: Same bare numeric ID in an unrelated domain entity (`shift 01`)
    // without external schema; `log facts` cannot infer domain semantics of `shift` vs `order`.
    let mut s1 = store_with("shift 01 amount=420\n", vec![], 0)?;
    let p1 = run_both(&mut s1, &query_with_ctx("01", &["amount"], None)?)?;
    assert!(p1.text.contains("amount=420"));

    // Irreducible limit 2: `-C 0` physically omits line 1 (`proof 02 msg="start`) from the
    // daemon grep page, leaving only line 2 (`proof 01 amount=420"`).
    let mut s2 = store_with("proof 02 msg=\"start\nproof 01 amount=420\"\n", vec![], 0)?;
    let p2 = run_both(&mut s2, &query_with_ctx("01", &["amount"], Some(0))?)?;
    assert!(p2.text.contains("proof 01"));

    // Irreducible limit 3: Upstream omitted the header for record 02 entirely, leaving an
    // unlabeled indented field directly under `proof 01`.
    let mut s3 = store_with("proof 01\n  amount=420\n", vec![], 0)?;
    let p3 = run_both(&mut s3, &query_with_ctx("01", &["amount"], None)?)?;
    assert!(p3.text.contains("amount=420 (@2)"));

    println!("IRREDUCIBLE_FLOOR documented=3 (domain_id_collision, ctx0_missing_opener, omitted_header)");
    Ok(())
}

#[test]
fn closed_trailing_json_seals_record_even_in_key_only_mode() -> Result {
    let mut store = store_with("proof 01 {\"id\":\"02\"}\n  amount=420\n", vec![], 0)?;
    let page = run_both(&mut store, &query_with_ctx("01", &[], None)?)?;
    assert!(page.text.contains("proof 01 {\"id\":\"02\"}"), "{:?}", page.text);
    assert!(!page.text.contains("amount=420"), "{:?}", page.text);
    assert_eq!(page.truncation_notice, None);
    Ok(())
}
