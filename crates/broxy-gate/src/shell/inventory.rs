use super::process::Result;
type Suite = (&'static str, &'static str);

/// Required package/target pairs, inventory version 2.
pub fn required(layer: char) -> Result<&'static [Suite]> {
    Ok(match layer {
        'A' => &[
            ("broxy-ast", "layer_a_contracts"),
            ("broxy-cli", "layer_a_contracts"),
            ("broxy-gate", "gate_contracts"),
            ("broxy-proxy", "layer_a_contracts"),
            ("broxy-vault", "layer_a_contracts"),
        ],
        'B' => &[
            ("broxy-ast", "ast_guard_tests"),
            ("broxy-ast", "command_boundaries"),
            ("broxy-ast", "git_armored_lock"),
            ("broxy-ast", "semantic_effects"),
            ("broxy-cli", "check_git_e2e"),
            ("broxy-cli", "cli_e2e"),
            ("broxy-cli", "v02_cli"),
            ("broxy-cli", "raw_log_and_json"),
            ("broxy-cli", "auto_session"),
            ("broxy-cli", "feedback"),
            ("broxy-cli", "action_coverage"),
            ("broxy-cli", "action_signal"),
            ("broxy-cli", "efficiency"),
            ("broxy-cli", "efficiency_attribution"),
            ("broxy-cli", "efficiency_reasons"),
            ("broxy-cli", "log_navigation"),
            ("broxy-cli", "mixed_recovery_and_reasons"),
            ("broxy-cli", "reconcile"),
            ("broxy-cli", "storage_contention"),
            ("broxy-scanner", "agent_privacy"),
            ("broxy-cli", "terminal_output"),
            ("broxy-exp", "exp_invariants"),
            ("broxy-logzoom", "diagnostic_paths"),
            ("broxy-logzoom", "diagnostic_truth"),
            ("broxy-logzoom", "logzoom_props"),
            ("broxy-logzoom", "navigation"),
            ("broxy-logzoom", "navigation_matrix"),
            ("broxy-logzoom", "partial_omissions"),
            ("broxy-logzoom", "raw_slice_and_json"),
            ("broxy-logzoom", "transcript"),
            ("broxy-logzoom", "truncated_slices"),
            ("broxy-ops", "conformance"),
            ("broxy-ops", "coordinates"),
            ("broxy-ops", "diff_model"),
            ("broxy-ops", "ops_props"),
            ("broxy-ops", "store_history"),
            ("broxy-ops", "streaming"),
            ("broxy-ops", "syntax_model"),
            ("broxy-ops", "tx_nodes"),
            ("broxy-proxy", "certificates"),
            ("broxy-proxy", "mixed_recovery_and_reasons"),
            ("broxy-proxy", "policy"),
            ("broxy-proxy", "proxy_e2e"),
            ("broxy-proxy", "scoped_ipc"),
            ("broxy-proxy", "stream_policy"),
            ("broxy-proxy", "vault_check_ipc"),
            ("broxy-scanner", "check_diff"),
            ("broxy-scanner", "interval_oracle"),
            ("broxy-scanner", "scanner_props"),
            ("broxy-scanner", "structural_context"),
            ("broxy-vault", "scoped_lifecycle"),
            ("broxy-vault", "vault_leak_check"),
            ("broxy-vault", "vault_props"),
        ],
        'C' => &[
            ("broxy-ops", "dst_ops_chaos"),
            ("broxy-proxy", "dst_simulation"),
        ],
        'D' => &[
            ("broxy-cli", "bmc_install"),
            ("broxy-ops", "bmc_tx"),
            ("broxy-vault", "bmc_vault_sessions"),
        ],
        'E' => &[
            ("broxy-ast", "git_armored_lock"),
            ("broxy-ast", "semantic_effects"),
            ("broxy-ops", "tx_nodes"),
            ("broxy-scanner", "scanner_props"),
            ("broxy-vault", "vault_props"),
        ],
        other => return Err(format!("unknown suite {other}").into()),
    })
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
pub fn budget(name: &str) -> &'static str {
    match name {
        "v02_cli" | "terminal_output" | "check_git_e2e" | "certificates" | "proxy_e2e"
        | "stream_policy" | "tx_nodes" | "store_history" | "streaming" => "bounded_io_exception",
        _ => "gate_cases",
    }
}
