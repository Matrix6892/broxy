use super::process::Result;
type Suite = (&'static str, &'static str);

pub const INVENTORY_VERSION: u8 = 4;

const LAYER_A: &[Suite] = &[
    ("broxy-ast", "layer_a_contracts"),
    ("broxy-cli", "layer_a_contracts"),
    ("broxy-gate", "gate_contracts"),
    ("broxy-proxy", "layer_a_contracts"),
    ("broxy-ru-pii", "layer_a_contracts"),
    ("broxy-vault", "layer_a_contracts"),
];

const LAYER_B: &[Suite] = &[
    ("broxy-adversary", "adversary_matrix"),
    ("broxy-adversary", "coverage"),
    ("broxy-ast", "ast_guard_tests"),
    ("broxy-ast", "command_boundaries"),
    ("broxy-ast", "git_armored_lock"),
    ("broxy-ast", "semantic_effects"),
    ("broxy-cli", "action_coverage"),
    ("broxy-cli", "action_signal"),
    ("broxy-cli", "armored_lock_props"),
    ("broxy-cli", "auto_session"),
    ("broxy-cli", "capture_raw_and_abort"),
    ("broxy-cli", "check_git_e2e"),
    ("broxy-cli", "cli_e2e"),
    ("broxy-cli", "command_recovery"),
    ("broxy-cli", "doctor_egress_e2e"),
    ("broxy-cli", "efficiency"),
    ("broxy-cli", "efficiency_attribution"),
    ("broxy-cli", "efficiency_reasons"),
    ("broxy-cli", "feedback"),
    ("broxy-cli", "layer_b_projection"),
    ("broxy-cli", "log_facts"),
    ("broxy-cli", "log_navigation"),
    ("broxy-cli", "mixed_recovery_and_reasons"),
    ("broxy-cli", "proxy_session_scope_e2e"),
    ("broxy-cli", "raw_log_and_json"),
    ("broxy-cli", "reconcile"),
    ("broxy-cli", "recovery_soundness"),
    ("broxy-cli", "ru_compliance_e2e"),
    ("broxy-cli", "storage_contention"),
    ("broxy-cli", "terminal_output"),
    ("broxy-cli", "trusted_recovery_state"),
    ("broxy-cli", "v02_cli"),
    ("broxy-contour", "action_guard_tests"),
    ("broxy-contour", "contour_props"),
    ("broxy-contour", "reconcile_tests"),
    ("broxy-contour", "schema_tests"),
    ("broxy-exp", "exp_invariants"),
    ("broxy-gate2d", "adjudicate_hygiene"),
    ("broxy-gate2d", "advice"),
    ("broxy-gate2d", "arbiter"),
    ("broxy-gate2d", "audit"),
    ("broxy-gate2d", "cascade"),
    ("broxy-gate2d", "check_policy"),
    ("broxy-gate2d", "contracts"),
    ("broxy-gate2d", "defense"),
    ("broxy-gate2d", "documents"),
    ("broxy-gate2d", "multinational"),
    ("broxy-gate2d", "prose"),
    ("broxy-gate2d", "rotation"),
    ("broxy-gate2d", "session_risk"),
    ("broxy-gate2d", "slice"),
    ("broxy-gate2d", "spm"),
    ("broxy-gate2d", "stack"),
    ("broxy-gate2d", "tag"),
    ("broxy-gate2d", "vault"),
    ("broxy-gate2d", "window"),
    ("broxy-logzoom", "compact_composition"),
    ("broxy-logzoom", "diagnostic_ownership"),
    ("broxy-logzoom", "diagnostic_paths"),
    ("broxy-logzoom", "diagnostic_truth"),
    ("broxy-logzoom", "digest_boundaries"),
    ("broxy-logzoom", "fact_false_confirmations"),
    ("broxy-logzoom", "fact_scope_props"),
    ("broxy-logzoom", "fact_search"),
    ("broxy-logzoom", "fact_search_props"),
    ("broxy-logzoom", "first_answer_matrix"),
    ("broxy-logzoom", "layer_b_root_cause"),
    ("broxy-logzoom", "layer_b_triage"),
    ("broxy-logzoom", "logzoom_props"),
    ("broxy-logzoom", "navigation"),
    ("broxy-logzoom", "navigation_matrix"),
    ("broxy-logzoom", "partial_omissions"),
    ("broxy-logzoom", "raw_slice_and_json"),
    ("broxy-logzoom", "transcript"),
    ("broxy-logzoom", "triage_boundaries"),
    ("broxy-logzoom", "truncated_slices"),
    ("broxy-logzoom", "trusted_log_ref"),
    ("broxy-medical", "clinical_corpus"),
    ("broxy-medical", "clinical_isolation_props"),
    ("broxy-medical", "timeline_properties"),
    ("broxy-ops", "conformance"),
    ("broxy-ops", "coordinates"),
    ("broxy-ops", "diff_model"),
    ("broxy-ops", "layer_b_struct_diff"),
    ("broxy-ops", "ops_props"),
    ("broxy-ops", "store_history"),
    ("broxy-ops", "streaming"),
    ("broxy-ops", "syntax_model"),
    ("broxy-ops", "tx_nodes"),
    ("broxy-proxy", "astra_cloud_envelope_props"),
    ("broxy-proxy", "astra_contour_gate2_props"),
    ("broxy-proxy", "astra_session_burn_props"),
    ("broxy-proxy", "certificates"),
    ("broxy-proxy", "contour_gateway_e2e"),
    ("broxy-proxy", "gate2_lock"),
    ("broxy-proxy", "layer_b_resilience"),
    ("broxy-proxy", "mixed_recovery_and_reasons"),
    ("broxy-proxy", "policy"),
    ("broxy-proxy", "presented_log_ref_wire"),
    ("broxy-proxy", "proxy_e2e"),
    ("broxy-proxy", "ru_contour_proxy"),
    ("broxy-proxy", "ru_residual"),
    ("broxy-proxy", "scoped_ipc"),
    ("broxy-proxy", "session_risk"),
    ("broxy-proxy", "stream_policy"),
    ("broxy-proxy", "track1a_regressions"),
    ("broxy-proxy", "vault_check_ipc"),
    ("broxy-proxy", "visual_hardening"),
    ("broxy-proxy", "visual_sidecar"),
    ("broxy-ru-pii", "anchored"),
    ("broxy-ru-pii", "checksum_props"),
    ("broxy-ru-pii", "confusable_anchors"),
    ("broxy-ru-pii", "detectors_and_1c"),
    ("broxy-ru-pii", "dictionary_and_session"),
    ("broxy-ru-pii", "dirty_formats"),
    ("broxy-ru-pii", "multinational"),
    ("broxy-ru-pii", "orthography"),
    ("broxy-ru-pii", "residual"),
    ("broxy-ru-pii", "secrets"),
    ("broxy-ru-pii", "session_props"),
    ("broxy-scanner", "agent_privacy"),
    ("broxy-scanner", "check_diff"),
    ("broxy-scanner", "interval_oracle"),
    ("broxy-scanner", "layer_b_resilience"),
    ("broxy-scanner", "scanner_props"),
    ("broxy-scanner", "structural_context"),
    ("broxy-vault", "scoped_lifecycle"),
    ("broxy-vault", "vault_leak_check"),
    ("broxy-vault", "vault_props"),
    ("broxy-wire-opt", "wire_opt_bench"),
];

const LAYER_C: &[Suite] = &[
    ("broxy-ops", "dst_ops_chaos"),
    ("broxy-proxy", "dst_simulation"),
];

const LAYER_D: &[Suite] = &[
    ("broxy-cli", "bmc_install"),
    ("broxy-ops", "bmc_tx"),
    ("broxy-vault", "bmc_vault_sessions"),
];

const LAYER_E: &[Suite] = &[
    ("broxy-ast", "git_armored_lock"),
    ("broxy-ast", "semantic_effects"),
    ("broxy-medical", "clinical_isolation_props"),
    ("broxy-ops", "tx_nodes"),
    ("broxy-scanner", "scanner_props"),
    ("broxy-vault", "vault_props"),
];

/// Required package/target pairs, reconciled against workspace tests.
pub fn required(layer: char) -> Result<&'static [Suite]> {
    match layer {
        'A' => Ok(LAYER_A),
        'B' => Ok(LAYER_B),
        'C' => Ok(LAYER_C),
        'D' => Ok(LAYER_D),
        'E' => Ok(LAYER_E),
        other => Err(format!("unknown suite {other}").into()),
    }
}

pub fn additional(layer: char, name: &str) -> bool {
    match layer {
        'A' => name == "layer_a_contracts",
        'B' => name.ends_with("_props") || name.starts_with("layer_b"),
        'C' => name.starts_with("dst_"),
        'D' => name.starts_with("bmc_"),
        'E' => name.contains("metamorph"),
        _ => false,
    }
}

/// Explicit bounded exclusion list for workspace Cargo test targets that must not run in Layer B.
/// Currently empty: every workspace integration test target runs in its designated layer.
pub const EXPLICIT_EXCLUDED: &[Suite] = &[];

pub fn is_excluded(package: &str, target: &str) -> bool {
    EXPLICIT_EXCLUDED.contains(&(package, target))
}

pub fn is_registered(package: &str, target: &str) -> bool {
    if is_excluded(package, target) {
        return true;
    }
    for layer in ['A', 'B', 'C', 'D', 'E'] {
        if let Ok(req) = required(layer)
            && req.contains(&(package, target))
        {
            return true;
        }
        if additional(layer, target) {
            return true;
        }
    }
    false
}

/// Assigns every non-excluded workspace integration test binary to its runnable layer.
/// Layer B automatically executes any newly discovered Cargo integration target that is not
/// claimed by A/C/D or `EXPLICIT_EXCLUDED`, preventing silent inventory drift.
pub fn runs_in_layer(layer: char, package: &str, target: &str) -> bool {
    if is_excluded(package, target) {
        return false;
    }
    let in_explicit = |l: char| -> bool {
        required(l).is_ok_and(|req| req.contains(&(package, target))) || additional(l, target)
    };
    match layer {
        'A' | 'C' | 'D' => in_explicit(layer),
        'E' => additional('E', target),
        'B' => in_explicit('B') || (!in_explicit('A') && !in_explicit('C') && !in_explicit('D')),
        _ => false,
    }
}

pub fn is_covered(package: &str, target: &str) -> bool {
    is_excluded(package, target)
        || ['A', 'B', 'C', 'D']
            .iter()
            .any(|&l| runs_in_layer(l, package, target))
}

/// Explicit ignored ONNX live-socket test cases in `broxy-gate2d`.
/// Any other ignored test in any workspace test binary fails closed.
pub fn expected_ignored(package: &str, target: &str) -> &'static [&'static str] {
    match (package, target) {
        ("broxy-gate2d", "adjudicate_hygiene") => {
            &["live_onnx_protects_ood_cal_snils_11_and_obfuscated_variants"]
        }
        ("broxy-gate2d", "stack") => &["cancelled_peer_frees_the_worker", "live_model"],
        _ => &[],
    }
}

pub fn budget(name: &str) -> &'static str {
    match name {
        "v02_cli" | "terminal_output" | "check_git_e2e" | "certificates" | "proxy_e2e"
        | "stream_policy" | "tx_nodes" | "store_history" | "streaming" | "ru_contour_proxy"
        | "contour_gateway_e2e" | "ru_compliance_e2e" | "proxy_session_scope_e2e"
        | "doctor_egress_e2e" | "adversary_matrix" => {
            "bounded_io_exception"
        }
        _ => "gate_cases",
    }
}

#[cfg(test)]
mod tests {
    use super::expected_ignored;

    #[test]
    fn expected_ignored_matches_exact_live_onnx_whitelist() {
        assert_eq!(
            expected_ignored("broxy-gate2d", "adjudicate_hygiene"),
            &["live_onnx_protects_ood_cal_snils_11_and_obfuscated_variants"]
        );
        assert_eq!(
            expected_ignored("broxy-gate2d", "stack"),
            &["cancelled_peer_frees_the_worker", "live_model"]
        );
        assert!(expected_ignored("broxy-gate2d", "documents").is_empty());
        assert!(expected_ignored("broxy-cli", "adjudicate_hygiene").is_empty());
    }
}
