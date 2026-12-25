//! Monotonic Armored Lock verification and tightening for RU-152FZ compliance policy (`P0-11`).

use super::{ConfigError, FreeTextPolicy, Ru152FzConfig, RuEgressMode, Toggle};

impl Ru152FzConfig {
    /// Monotonic Armored Lock merge (`P0-11`): an overlay can ONLY tighten effective RU controls.
    #[must_use]
    pub fn tighten(&self, overlay: &Self) -> Self {
        let enabled = self.enabled.or_tighter(overlay.enabled);
        let egress = if self.enabled.is_on() {
            self.egress.tighten(overlay.egress)
        } else {
            overlay.egress
        };
        let free_text = if self.enabled.is_on() {
            self.free_text.tighten(overlay.free_text)
        } else {
            overlay.free_text
        };
        let gate2_socket = if self.enabled.is_on() {
            if overlay.gate2_socket.is_empty()
                && overlay.free_text == FreeTextPolicy::StrictDrop
                && !self.gate2_socket.is_empty()
            {
                String::new()
            } else {
                self.gate2_socket.clone()
            }
        } else {
            overlay.gate2_socket.clone()
        };
        let visual_socket = if self.enabled.is_on() {
            self.visual_socket.clone()
        } else {
            overlay.visual_socket.clone()
        };
        let visual_timeout_ms = self.visual_timeout_ms.min(overlay.visual_timeout_ms);
        let sovereign_allow_hosts = if self.enabled.is_on() {
            self.sovereign_allow_hosts.clone()
        } else {
            overlay.sovereign_allow_hosts.clone()
        };
        let authorized_sinks = if self.enabled.is_on() {
            self.authorized_sinks
                .iter()
                .filter(|s| overlay.authorized_sinks.contains(s))
                .cloned()
                .collect()
        } else {
            overlay.authorized_sinks.clone()
        };
        let audit_log_path = if !self.audit_log_path.is_empty() {
            self.audit_log_path.clone()
        } else {
            overlay.audit_log_path.clone()
        };
        Self {
            enabled,
            egress,
            sovereign_allow_hosts,
            free_text,
            acknowledge_free_text_leak_liability: if free_text == FreeTextPolicy::StrictDrop {
                Toggle::Off
            } else {
                self.acknowledge_free_text_leak_liability
                    .or_tighter(overlay.acknowledge_free_text_leak_liability)
            },
            gate2_socket,
            visual_socket,
            visual_timeout_ms,
            wire_micro_tokens: self.wire_micro_tokens.or_tighter(overlay.wire_micro_tokens),
            draft_only_guard: self.draft_only_guard.or_tighter(overlay.draft_only_guard),
            clinical: self.clinical.or_tighter(overlay.clinical),
            contour_read_only: self.contour_read_only.or_tighter(overlay.contour_read_only),
            contour_max_rows: self.contour_max_rows.min(overlay.contour_max_rows),
            authorized_sinks,
            audit_log_path,
        }
    }

    /// Rejects any attempt by a caller config to weaken the policy owner's effective RU controls.
    pub fn verify_no_downgrade(&self, candidate: &Self) -> Result<(), ConfigError> {
        if self.enabled.is_on() && !candidate.enabled.is_on() {
            return Err(ConfigError::ArmoredLock(
                "compliance.ru_152fz.enabled is locked".into(),
            ));
        }
        if !self.enabled.is_on() {
            return Ok(());
        }
        if self.egress == RuEgressMode::RuSovereign && candidate.egress != RuEgressMode::RuSovereign
        {
            return Err(ConfigError::ArmoredLock(
                "compliance.ru_152fz.egress is locked to `ru_sovereign`".into(),
            ));
        }
        if self.free_text == FreeTextPolicy::StrictDrop
            && self.gate2_socket.is_empty()
            && (candidate.free_text != FreeTextPolicy::StrictDrop
                || !candidate.gate2_socket.is_empty())
        {
            return Err(ConfigError::ArmoredLock(
                "compliance.ru_152fz effective free-text policy is locked to `strict_drop`".into(),
            ));
        }
        if !self.gate2_socket.is_empty()
            && !candidate.gate2_socket.is_empty()
            && candidate.gate2_socket != self.gate2_socket
        {
            return Err(ConfigError::ArmoredLock(
                "compliance.ru_152fz.gate2_socket is owner-pinned".into(),
            ));
        }
        if self.visual_socket.is_empty() && !candidate.visual_socket.is_empty() {
            return Err(ConfigError::ArmoredLock(
                "compliance.ru_152fz.visual_socket is locked off (BLOCK_BINARY)".into(),
            ));
        }
        if !self.visual_socket.is_empty()
            && !candidate.visual_socket.is_empty()
            && candidate.visual_socket != self.visual_socket
        {
            return Err(ConfigError::ArmoredLock(
                "compliance.ru_152fz.visual_socket is owner-pinned".into(),
            ));
        }
        if self.draft_only_guard.is_on() && !candidate.draft_only_guard.is_on() {
            return Err(ConfigError::ArmoredLock(
                "compliance.ru_152fz.draft_only_guard is locked".into(),
            ));
        }
        if self.clinical.is_on() && !candidate.clinical.is_on() {
            return Err(ConfigError::ArmoredLock(
                "compliance.ru_152fz.clinical is locked".into(),
            ));
        }
        if self.contour_read_only.is_on() && !candidate.contour_read_only.is_on() {
            return Err(ConfigError::ArmoredLock(
                "compliance.ru_152fz.contour_read_only is locked".into(),
            ));
        }
        if candidate.contour_max_rows > self.contour_max_rows {
            return Err(ConfigError::ArmoredLock(
                "compliance.ru_152fz.contour_max_rows cannot exceed owner limit".into(),
            ));
        }
        Ok(())
    }
}
