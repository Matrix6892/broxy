use super::{BroxyConfig, ConfigError, ModulesConfig, Profile};
use broxy_proxy::SessionScope;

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
        if matches!(merged.proxy.session_scope, SessionScope::DefaultLegacy) {
            merged.proxy.session_scope = self.proxy.session_scope.clone();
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
        merged.compliance.ru_152fz = self
            .compliance
            .ru_152fz
            .tighten(&overlay.compliance.ru_152fz);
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
        if let Some(name) = self.modules.first_downgrade(candidate.modules) {
            return Err(ConfigError::ArmoredLock(format!(
                "module `{name}` is enabled by policy and cannot be downgraded"
            )));
        }
        self.compliance
            .ru_152fz
            .verify_no_downgrade(&candidate.compliance.ru_152fz)?;
        Ok(())
    }
}
