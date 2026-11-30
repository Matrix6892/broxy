//! Scanner policy types (explicit enums, zero boolean-soup structs).

/// Explicit enable/disable switch for a scanner stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanToggle {
    Enabled,
    Disabled,
}

impl ScanToggle {
    /// Returns true if enabled.
    #[must_use]
    pub const fn is_enabled(self) -> bool {
        matches!(self, Self::Enabled)
    }

    /// Monotonic OR merge used by the armored lock: once enabled, cannot be downgraded.
    #[must_use]
    pub const fn or_tighter(self, other: Self) -> Self {
        match (self, other) {
            (Self::Enabled, _) | (_, Self::Enabled) => Self::Enabled,
            (Self::Disabled, Self::Disabled) => Self::Disabled,
        }
    }
}

/// Active scanning rules for redaction and anti-fingerprinting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanPolicy {
    pub secrets: ScanToggle,
    pub pass_by_ref: ScanToggle,
    pub fingerprint: ScanToggle,
    pub entropy_min_len: usize,
    pub entropy_threshold_milli: u32,
}

impl Default for ScanPolicy {
    fn default() -> Self {
        Self {
            secrets: ScanToggle::Enabled,
            pass_by_ref: ScanToggle::Enabled,
            fingerprint: ScanToggle::Enabled,
            entropy_min_len: 24,
            entropy_threshold_milli: 4_200,
        }
    }
}

/// Policy controlling which handle kinds may be rehydrated back to raw bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RehydratePolicy {
    /// Only non-secret `Clean` handles (`sha`, `hash`, `uuid`, `env`) may be expanded.
    CleanOnly,
    /// All handles (including secrets) may be expanded for trusted local command execution.
    AllowAll,
}
