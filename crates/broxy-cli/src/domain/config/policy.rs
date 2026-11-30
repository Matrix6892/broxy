use super::{BroxyConfig, ConfigError, ModulesConfig, Profile};

impl BroxyConfig {
    /// Merges an invocation/project `overlay` over a policy-owner `self` baseline monotonically:
    /// non-security settings (listen/upstream/socket) come from `overlay`, while security modules
    /// can ONLY tighten (`self.modules.tighten(overlay.modules)` — INV-7 Armored Lock).
    #[must_use]
    pub fn merge_overlay_tightening(&self, overlay: &Self) -> Self {
        let mut merged = overlay.clone();
        merged.modules = self.modules.tighten(overlay.modules);
        if self.modules.mitm_proxy.is_on() {
            merged.proxy.mitm = self.proxy.mitm.clone();
            merged.proxy.routes = self.proxy.routes.clone();
        }
        merged.proxy.mitm.max_tool_call_bytes = self
            .proxy
            .mitm
            .max_tool_call_bytes
            .min(overlay.proxy.mitm.max_tool_call_bytes);
        merged.anti_spin.trip_threshold = self
            .anti_spin
            .trip_threshold
            .min(overlay.anti_spin.trip_threshold);
        merged
    }

    /// Applies an optional CLI profile override monotonically (Armored Lock: can tighten only).
    #[must_use]
    pub fn apply_cli_profile(&self, requested: Profile) -> Self {
        let mut next = self.clone();
        next.modules = self.modules.tighten(ModulesConfig::for_profile(requested));
        next
    }

    /// Verifies that `candidate` does not weaken any security module enabled in `self` (INV-7).
    pub fn verify_no_downgrade(&self, candidate: &Self) -> Result<(), ConfigError> {
        let checks = [
            ("vault", self.modules.vault, candidate.modules.vault),
            ("scanner", self.modules.scanner, candidate.modules.scanner),
            (
                "pass_by_ref",
                self.modules.pass_by_ref,
                candidate.modules.pass_by_ref,
            ),
            (
                "fingerprint_scrubber",
                self.modules.fingerprint_scrubber,
                candidate.modules.fingerprint_scrubber,
            ),
            ("logzoom", self.modules.logzoom, candidate.modules.logzoom),
            (
                "ast_guard",
                self.modules.ast_guard,
                candidate.modules.ast_guard,
            ),
            (
                "anti_spin",
                self.modules.anti_spin,
                candidate.modules.anti_spin,
            ),
            (
                "rollback",
                self.modules.rollback,
                candidate.modules.rollback,
            ),
            (
                "tool_guard",
                self.modules.tool_guard,
                candidate.modules.tool_guard,
            ),
            (
                "mitm_proxy",
                self.modules.mitm_proxy,
                candidate.modules.mitm_proxy,
            ),
        ];
        for (name, base, next) in checks {
            if base.is_on() && !next.is_on() {
                return Err(ConfigError::ArmoredLock(format!(
                    "module `{name}` is enabled by policy and cannot be downgraded"
                )));
            }
        }
        Ok(())
    }
}
