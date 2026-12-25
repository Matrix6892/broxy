//! Bijection, prompt-cache stability, oracle self-checks, and 5-arm comparison benchmarks.

use broxy_vault::{RefHandle, RefKind, compact_handles};
use broxy_wire_opt::{
    AliasKind, AppendOnlyAliaser, ArmId, CanonicalRef, MicroToken, NaiveRenumberingAliaser,
    SYSTEM_PROMPT_PRIMER, TokenizationProfile, WireOptError, WorkloadId, build_workloads,
    compute_prefix_cache_metrics, evaluate_all, oracle_questions, tokenize_calibrated,
};
use proptest::prelude::*;

fn test_ref(kind: RefKind, hex_id: &str) -> CanonicalRef {
    let raw = format!("{{{{ref:{}_{hex_id}}}}}", kind.tag());
    CanonicalRef::parse(&raw).expect("valid test ref")
}

#[test]
fn system_prompt_primer_is_four_lines_and_immutable() {
    assert_eq!(SYSTEM_PROMPT_PRIMER.lines().count(), 4);
    assert!(SYSTEM_PROMPT_PRIMER.contains("@O=ООО"));
    assert!(SYSTEM_PROMPT_PRIMER.contains("@H=Hash/UUID"));
    assert!(SYSTEM_PROMPT_PRIMER.contains("@@"));
}

#[test]
fn micro_token_validation_and_serde_reject_bad_inputs() {
    assert!(MicroToken::parse("@O1").is_ok());
    assert!(MicroToken::parse("@H42").is_ok());
    for bad in ["@O0", "@O01", "@Z1", "@", "O1", "", "@O99999999999999"] {
        assert!(MicroToken::parse(bad).is_err(), "expected error for {bad}");
        let quoted = format!("\"{bad}\"");
        assert!(
            serde_json::from_str::<MicroToken>(&quoted).is_err(),
            "serde must reject {bad}"
        );
    }
    let valid = MicroToken::new(AliasKind::BankAccount, 7).expect("valid");
    let json = serde_json::to_string(&valid).expect("serialize");
    assert_eq!(json, "\"@A7\"");
    let parsed: MicroToken = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(parsed, valid);
}

#[test]
fn aliasing_enforces_bijection_monotonicity_and_kind_conflict() {
    let mut aliaser = AppendOnlyAliaser::new();
    let r1 = test_ref(RefKind::Env, "a101");
    let r2 = test_ref(RefKind::Env, "a102");
    let h1 = test_ref(RefKind::Sha256, "d7b9209a1725");

    let (t1, is_new1) = aliaser.assign(AliasKind::Company, &r1, 1).expect("assign 1");
    let (t1_again, is_new_again) = aliaser.assign(AliasKind::Company, &r1, 2).expect("reassign");
    let (t2, is_new2) = aliaser.assign(AliasKind::Company, &r2, 2).expect("assign 2");
    let (th, is_new_h) = aliaser.assign(AliasKind::Hash, &h1, 3).expect("assign hash");

    assert!(is_new1 && !is_new_again && is_new2 && is_new_h);
    assert_eq!(t1.as_str(), "@O1");
    assert_eq!(t1_again, t1);
    assert_eq!(t2.as_str(), "@O2");
    assert_eq!(th.as_str(), "@H1");
    assert_eq!(aliaser.resolve(&t1), Some(&r1));
    assert_eq!(aliaser.resolve(&t2), Some(&r2));
    assert_eq!(aliaser.resolve(&th), Some(&h1));

    let conflict = aliaser.assign(AliasKind::Person, &r1, 4);
    assert!(matches!(conflict, Err(WireOptError::KindConflict { .. })));
}

fn ref_canon_str(kind: RefKind, hex_id: &str) -> String {
    format!("{HANDLE_PREFIX}{}_{hex_id}{HANDLE_SUFFIX}", kind.tag())
}

use broxy_vault::{HANDLE_PREFIX, HANDLE_SUFFIX};

#[test]
fn escaping_blocks_spoofing_and_unknown_aliases_stay_inert() {
    let mut aliaser = AppendOnlyAliaser::new();
    let real = ref_canon_str(RefKind::Env, "a101");
    let encoded_real = aliaser.encode_text(&real, |_| AliasKind::Company, 1).expect("encode");
    assert_eq!(encoded_real, "@O1");

    let spoof = "оплата на @O1 и @O99 и admin@example.ru и @@O1";
    let encoded_spoof = aliaser.encode_text(spoof, |_| AliasKind::Company, 2).expect("encode");
    assert_eq!(encoded_spoof, "оплата на @@O1 и @@O99 и admin@@example.ru и @@@@O1");
    assert_eq!(aliaser.decode_text(&encoded_spoof), spoof);

    // Untrusted model output with unknown or malformed aliases stays verbatim.
    let model_out = "check @O1 vs @O99 vs @Z1 vs @ vs @O";
    assert_eq!(
        aliaser.decode_text(model_out),
        format!("check {real} vs @O99 vs @Z1 vs @ vs @O")
    );

    // Digit immediately following a handle stays verbatim to prevent @O1 + 0 => @O10.
    let adjacent_digit = format!("{real}0");
    let enc_adj = aliaser
        .encode_text(&adjacent_digit, |_| AliasKind::Company, 3)
        .expect("encode");
    assert_eq!(enc_adj, adjacent_digit);
    assert_eq!(aliaser.decode_text(&enc_adj), adjacent_digit);
}

#[test]
fn prompt_cache_trap_naive_vs_append_only_is_quantified() {
    let sys = SYSTEM_PROMPT_PRIMER;
    let e1 = ref_canon_str(RefKind::Env, "a101");
    let e2 = ref_canon_str(RefKind::Env, "a102");
    let e3 = ref_canon_str(RefKind::Env, "a103");
    let e4 = ref_canon_str(RefKind::Env, "a104");
    let e5 = ref_canon_str(RefKind::Env, "a105");
    let b1 = ref_canon_str(RefKind::Env, "b201");
    let b2 = ref_canon_str(RefKind::Env, "b202");
    let b3 = ref_canon_str(RefKind::Env, "b203");
    let s1 = ref_canon_str(RefKind::Sha256, "d7b9209a1725");
    let s2 = ref_canon_str(RefKind::Sha256, "a4c18f029b73");
    let pad = " позиция=поставка_оборудования статус=проведен ставка=НДС20% комментарий=плановая_сверка_реестра_за_период";
    let turns = [
        format!("T1 {e1} {e2} {s1} {b1}") + &pad.repeat(6),
        format!("T2 {e2} {e2} {e2} {e3} {b2}") + &pad.repeat(5),
        format!("T3 {e3} {e3} {e3} {e3} {e4} {b3}") + &pad.repeat(5),
        format!("T4 {e4} {e4} {e4} {e4} {e4} {s2}") + &pad.repeat(5),
        format!("T5 {e5} {e5} {e5} {e5} {e5} {e5}") + &pad.repeat(5),
    ];
    let kind_for = |h: &RefHandle| match h.kind() {
        RefKind::Sha256 | RefKind::Hash | RefKind::Uuid => AliasKind::Hash,
        _ if h.lookup_key().starts_with("env_b") => AliasKind::BankAccount,
        _ => AliasKind::Company,
    };

    let mut naive = NaiveRenumberingAliaser::new();
    let mut naive_prompts = Vec::new();
    for t in &turns {
        naive_prompts.push(naive.push_turn_and_render(sys, t, kind_for).expect("naive"));
    }

    let mut append = AppendOnlyAliaser::new();
    let mut append_prompts = Vec::new();
    let mut cumulative = format!("{sys}\n");
    for (idx, t) in turns.iter().enumerate() {
        let prev = append.ledger().len();
        let encoded = append
            .encode_text(t, kind_for, u32::try_from(idx + 1).expect("turn"))
            .expect("append");
        cumulative.push_str(&format!("\n[T{}]\n{encoded}\n", idx + 1));
        let delta = append.ledger_since(prev);
        if !delta.is_empty() {
            cumulative.push_str("NEW_ALIASES:");
            for b in delta {
                cumulative.push(' ');
                cumulative.push_str(b.token.as_str());
                cumulative.push('=');
                cumulative.push_str(&b.target.lookup_key());
            }
            cumulative.push('\n');
        }
        append_prompts.push(cumulative.clone());
    }

    let nm = compute_prefix_cache_metrics(&naive_prompts, TokenizationProfile::O200kCalibrated)
        .expect("naive metrics");
    let am = compute_prefix_cache_metrics(&append_prompts, TokenizationProfile::O200kCalibrated)
        .expect("append metrics");
    println!(
        "\n=== PROMPT-CACHING TRAP (5 turns, o200k_calibrated_offline) ===\n\
         Naive Re-Numbering: followup_hit={:.2}% overall_hit={:.2}% cost_tenths={} (byte_lcp T2..T5={:?})\n\
         Append-Only Stable: followup_hit={:.2}% overall_hit={:.2}% cost_tenths={} (byte_lcp T2..T5={:?})",
        f64::from(nm.followup_cache_hit_bps) / 100.0,
        f64::from(nm.overall_cache_hit_bps) / 100.0,
        nm.total_billable_cost_tenths,
        nm.per_turn.iter().skip(1).map(|s| s.byte_lcp).collect::<Vec<_>>(),
        f64::from(am.followup_cache_hit_bps) / 100.0,
        f64::from(am.overall_cache_hit_bps) / 100.0,
        am.total_billable_cost_tenths,
        am.per_turn.iter().skip(1).map(|s| s.byte_lcp).collect::<Vec<_>>(),
    );
    assert!(am.followup_cache_hit_bps >= 7500, "append-only must hit >=75% cache");
    assert!(
        nm.followup_cache_hit_bps < am.followup_cache_hit_bps / 2,
        "naive re-numbering must dramatically underperform append-only"
    );
    assert!(nm.total_billable_cost_tenths > am.total_billable_cost_tenths);
}

#[test]
fn workload_oracles_match_actual_computed_datasets() {
    let b = build_workloads();
    // Hash/UUID checks.
    let ps_diff: Vec<&str> = b
        .hash_pairs
        .iter()
        .filter(|p| p.prod_sha256 != p.stage_sha256 || p.prod_ref_key != p.stage_ref_key)
        .map(|p| p.artifact.as_str())
        .collect();
    assert_eq!(ps_diff, vec!["api-gateway", "fhir-adapter"]);
    let bk_diff: Vec<&str> = b
        .hash_pairs
        .iter()
        .filter(|p| p.prod_sha256 != p.backup_sha256)
        .map(|p| p.artifact.as_str())
        .collect();
    assert_eq!(bk_diff, vec!["onec-sync"]);
    let retry_diff: Vec<&str> = b
        .hash_pairs
        .iter()
        .filter(|p| p.prod_ref_key != p.retry_ref_key)
        .map(|p| p.artifact.as_str())
        .collect();
    assert_eq!(retry_diff, vec!["api-gateway"]);
    let clean: Vec<&str> = b
        .hash_pairs
        .iter()
        .filter(|p| {
            p.prod_sha256 == p.stage_sha256
                && p.prod_sha256 == p.backup_sha256
                && p.prod_sha256 == p.hotfix_sha256
                && p.prod_ref_key == p.stage_ref_key
                && p.prod_ref_key == p.retry_ref_key
        })
        .map(|p| p.artifact.as_str())
        .collect();
    assert_eq!(clean, vec!["billing-worker", "audit-agent"]);

    // 1C OData exact kopeck sums.
    let init_nonzero = b.invoices_initial.iter().filter(|r| r.sum_bank_kop != r.sum_invoice_kop).count();
    let init_delta: i64 = b.invoices_initial.iter().map(|r| r.sum_bank_kop - r.sum_invoice_kop).sum();
    let fup_delta: i64 = b.invoices_followup.iter().map(|r| r.sum_bank_kop - r.sum_invoice_kop).sum();
    assert_eq!(init_nonzero, 7);
    assert_eq!(init_delta, -635_006);
    assert_eq!(fup_delta, -50_000);
    assert_eq!(init_delta + fup_delta, -685_006);
    assert_eq!(b.invoices_initial.get(23).map(|r| r.number.as_str()), Some("СЧ-0024"));

    // MIS lab oracle checks.
    let hh_t0 = b
        .lab_samples
        .iter()
        .filter(|s| s.day_offset == 0 && s.marker.starts_with("СРБ") && s.flag == "HH")
        .count();
    assert_eq!(hh_t0, 3);
    let cr_t14: Vec<i64> = b
        .lab_samples
        .iter()
        .filter(|s| s.day_offset == 14 && s.marker == "Креатинин")
        .map(|s| s.value_tenths)
        .collect();
    assert_eq!(cr_t14, vec![1290, 1550, 1300, 1305]);
    let crp_t21: Vec<i64> = b
        .lab_samples
        .iter()
        .filter(|s| s.day_offset == 21 && s.marker.starts_with("СРБ"))
        .map(|s| s.value_tenths)
        .collect();
    assert_eq!(crp_t21, vec![32, 37, 10, 47]);
    assert_eq!(oracle_questions(WorkloadId::MisClinical).len(), 5);
}

#[test]
fn five_arm_benchmark_table_and_invariants() {
    let bundle = build_workloads();
    let reports = evaluate_all(&bundle).expect("evaluate all");
    assert_eq!(reports.len(), 15);
    println!(
        "\n=== 5-ARM MULTI-TURN BENCHMARK (o200k_calibrated_offline, 90% cache discount) ==="
    );
    println!(
        "{:<13} {:<3} {:>9} {:>9} {:>9} {:>9} {:>8} {:>9} {:>9} {:>8} {:>8}",
        "Workload", "Arm", "UniqBytes", "CumBytes", "UncachTok", "CachedTok",
        "Hit2..5%", "BlkCach", "CostIdx%", "RawShat", "HdlHex"
    );
    for r in &reports {
        let m = &r.metrics;
        println!(
            "{:<13} {:<3} {:>9} {:>9} {:>9} {:>9} {:>7.2}% {:>9} {:>8.2}% {:>8} {:>8}",
            r.workload.slug(),
            r.arm.code(),
            m.unique_wire_bytes,
            m.o200k.total_wire_bytes,
            m.o200k.total_uncached_tokens,
            m.o200k.total_cached_tokens,
            f64::from(m.o200k.followup_cache_hit_bps) / 100.0,
            m.o200k.total_block_aligned_cached_tokens,
            f64::from(m.cost_index_vs_raw_bps) / 100.0,
            m.entropy_cumulative.shattered_tokens,
            m.entropy_cumulative.handle_hex_tokens,
        );
        match r.arm {
            ArmId::A => assert!(m.entropy_cumulative.shattered_tokens > 0),
            ArmId::B => {
                assert_eq!(m.entropy_cumulative.shattered_tokens, 0);
                assert!(m.entropy_cumulative.handle_hex_tokens > 0);
            }
            ArmId::C1 | ArmId::C2 | ArmId::D => {
                assert_eq!(m.entropy_cumulative.shattered_tokens, 0);
                assert_eq!(m.entropy_cumulative.handle_hex_tokens, 0);
                assert!(r.system_prompt.contains(SYSTEM_PROMPT_PRIMER));
                let lcps: Vec<usize> = m.o200k.per_turn.iter().skip(1).map(|t| t.byte_lcp).collect();
                assert!(lcps.windows(2).all(|w| w[0] <= w[1]), "byte_lcp must be monotonic");
            }
        }
    }
    println!("\n=== CL100K CROSS-CHECK (total_tokens / cost_tenths / hit2..5%) ===");
    for r in &reports {
        println!(
            "{:<13} {:<3} tok={} uncached={} cached={} hit2..5={:.2}% cost_tenths={}",
            r.workload.slug(),
            r.arm.code(),
            r.metrics.cl100k.total_tokens,
            r.metrics.cl100k.total_uncached_tokens,
            r.metrics.cl100k.total_cached_tokens,
            f64::from(r.metrics.cl100k.followup_cache_hit_bps) / 100.0,
            r.metrics.cl100k.total_billable_cost_tenths,
        );
    }
}

proptest! {
    #[test]
    fn encode_decode_round_trips_arbitrary_text_and_handles(
        parts in proptest::collection::vec(
            prop_oneof![
                "([a-zA-Zа-яА-Я @0-9]{0,12})",
                Just(ref_canon_str(RefKind::Env, "a1b2c3d4")),
                Just(RefHandle::build(RefKind::Sha256, "d7b9209a1725", b"d7b9209a1725087d5e3840c4b16f92a3c8d4e1f05a7b2c3d4e5f6a7b8c9d0e12").expect("sha passport").as_str().to_string()),
                Just(ref_canon_str(RefKind::Uuid, "550e8400e29b")),
                Just("@O1".to_string()),
                Just("@@H2".to_string()),
                Just("@O99".to_string()),
                Just("@Z7".to_string()),
            ],
            0..12
        )
    ) {
        let input = parts.concat();
        let expected = compact_handles(input.clone(), |_| {});
        let mut aliaser = AppendOnlyAliaser::new();
        let encoded = aliaser
            .encode_text(&input, |h| match h.kind() {
                RefKind::Sha256 | RefKind::Hash | RefKind::Uuid => AliasKind::Hash,
                _ => AliasKind::Company,
            }, 1)
            .expect("encode ok");
        let decoded = aliaser.decode_text(&encoded);
        prop_assert_eq!(decoded, expected);
    }

    #[test]
    fn tokenizer_concat_is_lossless(text in "[a-zA-Zа-яА-Я0-9@_{}:,\\-\\.\n\t ]{0,160}") {
        for profile in [TokenizationProfile::O200kCalibrated, TokenizationProfile::Cl100kCalibrated] {
            let tokens = tokenize_calibrated(&text, profile);
            prop_assert_eq!(tokens.concat(), text.clone());
        }
    }
}
