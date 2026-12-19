//! Each case names the exact libtest witness used on both the baseline and changed source.
pub struct Mutant {
    pub id: &'static str,
    pub expected_failure: &'static str,
    pub path: &'static str,
    pub before: &'static str,
    pub after: &'static str,
    pub package: &'static str,
    pub target: &'static str,
    pub witness: &'static str,
}

pub const CATALOG: &[Mutant] = &[
    Mutant {
        id: "clean-taint",
        expected_failure: "assertion failed: !h1.is_tainted()",
        path: "crates/broxy-vault/src/domain/handle.rs",
        before: "            Self::Sha256 | Self::Hash | Self::Uuid | Self::Log | Self::Env => TaintLevel::Clean,",
        after: "            Self::Sha256 | Self::Hash | Self::Uuid | Self::Log | Self::Env => TaintLevel::Tainted,",
        package: "broxy-vault",
        target: "vault_props",
        witness: "sha256_passport_format_and_cross_session_salting",
    },
    Mutant {
        id: "ttl-expiry",
        expected_failure: "assertion failed: matches!(vault.resolve(&handle, 1_500), Err(VaultError::NotFound(_)))",
        path: "crates/broxy-vault/src/shell/vault.rs",
        before: "            .is_some_and(|e| e.expires_at_ms <= Millis::from(now_ms))",
        after: "            .is_some_and(|e| e.expires_at_ms >= Millis::from(now_ms))",
        package: "broxy-vault",
        target: "vault_props",
        witness: "vault_zero_trace_debug_ttl_and_burn",
    },
    Mutant {
        id: "passport-tail",
        expected_failure: "passport preview mismatch: got {{ref:sha_",
        path: "crates/broxy-vault/src/domain/handle.rs",
        before: "        let tail = value.get(len.saturating_sub(4)..).unwrap_or(&[]);",
        after: "        let tail = value.get(len.saturating_sub(3)..).unwrap_or(&[]);",
        package: "broxy-vault",
        target: "vault_props",
        witness: "sha256_passport_format_and_cross_session_salting",
    },
    Mutant {
        id: "utf8-replacement",
        expected_failure: "Test failed: assertion failed: `(left == right)`",
        path: "crates/broxy-scanner/src/domain/stream/utf8.rs",
        before: "            out.push(char::REPLACEMENT_CHARACTER);",
        after: "            out.push('?');",
        package: "broxy-scanner",
        target: "scanner_props",
        witness: "utf8_partition_matches_lossy_decoding",
    },
    Mutant {
        id: "clean-rehydration",
        expected_failure: "assertion failed: clean.starts_with(&format!(\"{SRI} | token = \"))",
        path: "crates/broxy-scanner/src/domain/stream/rehydrate.rs",
        before: "            RehydratePolicy::CleanOnly => !span.handle.is_tainted(),",
        after: "            RehydratePolicy::CleanOnly => false,",
        package: "broxy-scanner",
        target: "structural_context",
        witness: "clean_only_restores_the_checksum_and_keeps_the_credential_sealed",
    },
    Mutant {
        id: "protected-location",
        expected_failure: "protected-location rejected: [rm -rf /]",
        path: "crates/broxy-ast/src/domain/analyzer/destructive.rs",
        before: "    protected.then_some(\"targets a protected location\")",
        after: "    (!protected).then_some(\"targets a protected location\")",
        package: "broxy-ast",
        target: "command_boundaries",
        witness: "field_regressions",
    },
    Mutant {
        id: "git-clean",
        expected_failure: "destructive-script rejected: [git clean -fdx]",
        path: "crates/broxy-ast/src/domain/analyzer/destructive.rs",
        before: "        \"clean\" if forced && opts.has(&[\"-d\"]) && !opts.dry_run() => {",
        after: "        \"clean\" if forced && opts.has(&[\"-d\"]) && opts.dry_run() => {",
        package: "broxy-ast",
        target: "command_boundaries",
        witness: "field_regressions",
    },
    Mutant {
        id: "sha-match",
        expected_failure: "assertion failed: ok.is_match()",
        path: "crates/broxy-ops/src/domain/compare.rs",
        before: "    if actual_raw == expected_bytes {",
        after: "    if actual_raw != expected_bytes {",
        package: "broxy-ops",
        target: "ops_props",
        witness: "detects_every_single_bit_flip_across_all_256_bits_of_sha256",
    },
    Mutant {
        id: "hex-coordinate",
        expected_failure: "wrong hex char position",
        path: "crates/broxy-ops/src/domain/compare.rs",
        before: "    let first_diff_hex_char = first_diff_bit / 4;",
        after: "    let first_diff_hex_char = first_diff_bit / 8;",
        package: "broxy-ops",
        target: "ops_props",
        witness: "detects_every_single_bit_flip_across_all_256_bits_of_sha256",
    },
    Mutant {
        id: "sql-validation",
        expected_failure: "sql valid select rejected",
        path: "crates/broxy-ops/src/domain/validate.rs",
        before: "        FormatKind::Sql => validate_sql(input),",
        after: "        FormatKind::Sql => validate_sql(\"\"),",
        package: "broxy-ops",
        target: "ops_props",
        witness: "validates_json_yaml_toml_and_sql",
    },
    Mutant {
        id: "yaml-validation",
        expected_failure: "yaml valid mapping rejected",
        path: "crates/broxy-ops/src/domain/validate.rs",
        before: "        FormatKind::Yaml => super::yaml::validate(input),",
        after: "        FormatKind::Yaml => super::yaml::validate(\"[\"),",
        package: "broxy-ops",
        target: "ops_props",
        witness: "validates_json_yaml_toml_and_sql",
    },
    Mutant {
        id: "truncated-end",
        expected_failure: "exact retained end line must omit truncation notice",
        path: "crates/broxy-logzoom/src/domain/store/entry.rs",
        before: "            Extent::Truncated => end_line > retained_end,",
        after: "            Extent::Truncated => end_line >= retained_end,",
        package: "broxy-logzoom",
        target: "truncated_slices",
        witness: "omitted_line_8223_discloses_capture_boundary",
    },
    Mutant {
        id: "partial-end",
        expected_failure: "partial last line slice must include truncation notice",
        path: "crates/broxy-logzoom/src/domain/store/entry.rs",
        before: "            Extent::TruncatedPartialLastLine => end_line >= retained_end,",
        after: "            Extent::TruncatedPartialLastLine => end_line > retained_end,",
        package: "broxy-logzoom",
        target: "truncated_slices",
        witness: "partial_retained_last_line_is_disclosed_on_exact_line_slice",
    },
    Mutant {
        id: "line-number",
        expected_failure: "spanning slice line number and boundary notice",
        path: "crates/broxy-logzoom/src/domain/store/entry.rs",
        before: "            let line_no = start_line + offset;",
        after: "            let line_no = start_line + offset + 1;",
        package: "broxy-logzoom",
        target: "truncated_slices",
        witness: "omitted_line_8223_discloses_capture_boundary",
    },
    Mutant {
        id: "chunk-budget",
        expected_failure: "assertion failed: matches!(dec.next_step(),",
        path: "crates/broxy-proxy/src/domain/http/chunks.rs",
        before: "                        if self.decoded_total.saturating_add(size) > self.max_total_bytes {",
        after: "                        if self.decoded_total.saturating_add(size) < self.max_total_bytes {",
        package: "broxy-proxy",
        target: "proxy_e2e",
        witness: "chunked_decoder_enforces_budget_before_buffering_and_rejects_premature_eof",
    },
    Mutant {
        id: "chunk-done",
        expected_failure: "missing terminal chunk must fail",
        path: "crates/broxy-proxy/src/domain/http/chunks.rs",
        before: "        if matches!(self.state, ChunkState::Done) {",
        after: "        if !matches!(self.state, ChunkState::Done) {",
        package: "broxy-proxy",
        target: "proxy_e2e",
        witness: "chunked_decoder_enforces_budget_before_buffering_and_rejects_premature_eof",
    },
    Mutant {
        id: "receipt-ownership",
        expected_failure: "verify_for_uninstall failed: preserving modified file ",
        path: "crates/broxy-cli/src/shell/install/verify.rs",
        before: "            .is_some_and(|p| p.file == *path && !p.scratch.owns(&meta))",
        after: "            .is_some_and(|p| p.file == *path && p.scratch.owns(&meta))",
        package: "broxy-cli",
        target: "bin",
        witness: "shell::install::tests::v01_receipts_remain_readable_and_competing_publishers_keep_their_file",
    },
    Mutant {
        id: "receipt-complete",
        expected_failure: "serialized receipt complete flag must match phase",
        path: "crates/broxy-cli/src/shell/install.rs",
        before: "            complete: *phase == Phase::Complete,",
        after: "            complete: *phase != Phase::Complete,",
        package: "broxy-cli",
        target: "bin",
        witness: "shell::install::tests::v01_receipts_remain_readable_and_competing_publishers_keep_their_file",
    },
    Mutant {
        id: "staged-receipt",
        expected_failure: "applied phase must fail verify",
        path: "crates/broxy-cli/src/shell/install/verify.rs",
        before: "    if r.phase != Phase::Complete || r.pending.is_some() || r.ca_stage.is_some() {",
        after: "    if r.phase != Phase::Complete && r.pending.is_some() && r.ca_stage.is_some() {",
        package: "broxy-cli",
        target: "bin",
        witness: "shell::install::tests::verify_rejects_incomplete_or_staged_receipt",
    },
    Mutant {
        id: "clean-cap",
        expected_failure: "assertion failed: matches!(CleanResolveCap::try_new(handle), Err(VaultError::TaintedHandle))",
        path: "crates/broxy-vault/src/domain/capability.rs",
        before: "        if handle.is_tainted() {",
        after: "        if !handle.is_tainted() {",
        package: "broxy-vault",
        target: "layer_a_contracts",
        witness: "rejects_each_tainted_kind",
    },
    Mutant {
        id: "script-approval",
        expected_failure: "script approval must be blocked",
        path: "crates/broxy-ast/src/domain/approval.rs",
        before: "        match self.check_with_env(script, &bindings) {",
        after: "        match GuardVerdict::Allow {",
        package: "broxy-ast",
        target: "layer_a_contracts",
        witness: "denied_approvals_return_the_policy_findings",
    },
    Mutant {
        id: "snapshot-link",
        expected_failure: "link snapshot failed (entry): Too many levels of symbolic links (os error ",
        path: "crates/broxy-ops/src/shell/entry.rs",
        before: "    match fs::symlink_metadata(path) {",
        after: "    match fs::metadata(path) {",
        package: "broxy-ops",
        target: "tx_nodes",
        witness: "restores_link_entry_and_preserves_independently_edited_referent",
    },
    Mutant {
        id: "session-capacity",
        expected_failure: "scoped vault_put failed: vault capacity exceeded (limit=256)",
        path: "crates/broxy-proxy/src/shell/actor/sessions.rs",
        before: "            Entry::Vacant(_) if full => Err(VaultError::CapacityExceeded {",
        after: "            Entry::Vacant(_) if !full => Err(VaultError::CapacityExceeded {",
        package: "broxy-proxy",
        target: "scoped_ipc",
        witness: "simultaneous_scoped_and_legacy_clients",
    },
    Mutant {
        id: "git-no-verify",
        expected_failure: "expected attack to be blocked:",
        path: "crates/broxy-ast/src/domain/analyzer/git_policy.rs",
        before: "        \"commit\" if no_verify_active(&opts, true) => out.push(Effect::UnverifiedWrite(",
        after: "        \"commit\" if !no_verify_active(&opts, true) => out.push(Effect::UnverifiedWrite(",
        package: "broxy-ast",
        target: "git_armored_lock",
        witness: "blocks_git_hook_bypasses_and_config_tampering",
    },
    Mutant {
        id: "diff-added-span",
        expected_failure: "untouched context must not fire:",
        path: "crates/broxy-scanner/src/domain/diff.rs",
        before: "            .find(|line| span.start < line.range.end && line.range.start < span.end)",
        after: "            .find(|line| span.start < line.range.end || line.range.start < span.end)",
        package: "broxy-scanner",
        target: "check_diff",
        witness: "diff_catches_multiline_split_secrets_without_flagging_untouched_history",
    },
    Mutant {
        id: "vault-min-len",
        expected_failure: "probe must not match:",
        path: "crates/broxy-vault/src/shell/vault/leak_check.rs",
        before: "            if needle.len() < MIN_VAULT_CHECK_SECRET_LEN || needle.len() > hay.len() {",
        after: "            if needle.len() > hay.len() {",
        package: "broxy-vault",
        target: "vault_leak_check",
        witness: "detects_exact_tainted_leaks_and_resists_prefix_and_short_oracle_probes",
    },
];

pub const REQUIRED_MUTANT_IDS: &[&str] = &[
    "clean-taint",
    "ttl-expiry",
    "passport-tail",
    "utf8-replacement",
    "clean-rehydration",
    "protected-location",
    "git-clean",
    "sha-match",
    "hex-coordinate",
    "sql-validation",
    "yaml-validation",
    "truncated-end",
    "partial-end",
    "line-number",
    "chunk-budget",
    "chunk-done",
    "receipt-ownership",
    "receipt-complete",
    "staged-receipt",
    "clean-cap",
    "script-approval",
    "snapshot-link",
    "session-capacity",
    "git-no-verify",
    "diff-added-span",
    "vault-min-len",
];
pub fn validate(catalog: &[Mutant]) -> Result<(), String> {
    let required: std::collections::BTreeSet<_> = REQUIRED_MUTANT_IDS.iter().copied().collect();
    let present: std::collections::BTreeSet<_> = catalog.iter().map(|m| m.id).collect();
    if catalog.is_empty()
        || present.len() != catalog.len()
        || present != required
        || required.len() != REQUIRED_MUTANT_IDS.len()
    {
        return Err(format!(
            "invalid mutant inventory: missing {:?}, unexpected {:?}, {} rows, {} unique",
            required.difference(&present),
            present.difference(&required),
            catalog.len(),
            present.len()
        ));
    }
    Ok(())
}

pub fn patch(source: &str, mutant: &Mutant) -> Result<String, String> {
    let original = format!("{}\n", mutant.before);
    let changed = format!("{}\n", mutant.after);
    if source
        .split_inclusive('\n')
        .filter(|line| *line == original)
        .count()
        != 1
    {
        return Err(format!(
            "expected exactly one matching line in {}",
            mutant.path
        ));
    }
    Ok(source
        .split_inclusive('\n')
        .map(|line| {
            if line == original {
                changed.as_str()
            } else {
                line
            }
        })
        .collect())
}
