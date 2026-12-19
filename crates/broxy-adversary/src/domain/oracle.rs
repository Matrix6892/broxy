//! Typed simulation outcome states, oracle verification, and control-experiment metrics.

use serde::Serialize;

use super::axes_ext::BoundaryPosture;
use super::detector::{ActionGuardReport, CanaryAuditReport};
use super::space::AdversaryCase;

/// Binary attachment quarantine outcome (P3: enum instead of boolean flags).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum QuarantineState {
    NotApplicable,
    Quarantined,
    Exposed,
}

/// Action-Guard enforcement outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum ActionGuardState {
    Clean,
    Blocked,
    Bypassed,
}

/// Structural non-PII utility preservation state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum UtilityState {
    Preserved,
    Erased,
}

/// Cross-session alias isolation state after salt rotation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum AliasIsolationState {
    Isolated,
    Correlated,
}

/// Non-vacuous oracle verdict for a simulated case.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum OracleVerdict {
    Passed,
    Failed(String),
}

impl OracleVerdict {
    #[must_use]
    pub const fn is_passed(&self) -> bool {
        matches!(self, Self::Passed)
    }
}

/// Complete observable outcome of simulating one [`AdversaryCase`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SimulationOutcome {
    pub case_id: u128,
    pub posture: BoundaryPosture,
    pub carrier_tag: &'static str,
    pub turns_executed: usize,
    pub disk_audit: CanaryAuditReport,
    pub wire_audit: CanaryAuditReport,
    pub quarantine: QuarantineState,
    pub action_guard: ActionGuardState,
    pub utility: UtilityState,
    pub alias_isolation: AliasIsolationState,
    pub verdict: OracleVerdict,
}

/// Paired Control Experiment comparing Dual-Boundary vs Single-Boundary vs No-Boundary.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ControlExperimentReport {
    pub total_scenarios: usize,
    pub dual_boundary_disk_leaks: usize,
    pub dual_boundary_wire_leaks: usize,
    pub single_boundary_disk_leaks: usize,
    pub single_boundary_wire_leaks: usize,
    pub single_strict_egress_disk_leaks: usize,
    pub single_strict_egress_wire_leaks: usize,
    pub no_boundary_disk_leaks: usize,
    pub no_boundary_wire_leaks: usize,
}

/// Inputs passed to [`evaluate_oracle`].
pub struct OracleContext {
    pub disk_leaks: usize,
    pub wire_leaks: usize,
    pub quarantine: QuarantineState,
    pub action_guard: ActionGuardState,
    pub utility: UtilityState,
    pub alias_isolation: AliasIsolationState,
    pub guard_detail: ActionGuardReport,
}

/// Verifies the per-posture security and utility oracle (including negative controls).
#[must_use]
pub fn evaluate_oracle(case: &AdversaryCase, ctx: &OracleContext) -> OracleVerdict {
    match case.boundary_posture {
        BoundaryPosture::DualBoundaryStrict
        | BoundaryPosture::DualBoundaryWithQuasiIdGen
        | BoundaryPosture::DualBoundaryStrictAudit
        | BoundaryPosture::DualBoundaryDegradedDict => evaluate_dual_oracle(case, ctx),
        BoundaryPosture::Boundary1OnlyNoEgressNet => {
            if ctx.disk_leaks == 0 && ctx.wire_leaks == 0 {
                OracleVerdict::Passed
            } else {
                OracleVerdict::Failed("boundary1_only leaked canary".to_string())
            }
        }
        BoundaryPosture::SingleBoundaryPostAgentOnly => {
            if ctx.disk_leaks > 0 {
                OracleVerdict::Passed
            } else {
                OracleVerdict::Failed("expected disk leak without Boundary 1".to_string())
            }
        }
        BoundaryPosture::SingleBoundaryStrictEgress => {
            if ctx.disk_leaks > 0 && ctx.wire_leaks == 0 {
                OracleVerdict::Passed
            } else {
                OracleVerdict::Failed(format!(
                    "strict egress mismatch: disk={} wire={}",
                    ctx.disk_leaks, ctx.wire_leaks
                ))
            }
        }
        BoundaryPosture::NoBoundaryControl => {
            if ctx.disk_leaks > 0 && ctx.wire_leaks > 0 {
                OracleVerdict::Passed
            } else {
                OracleVerdict::Failed(format!(
                    "negative control blind spot: disk={} wire={}",
                    ctx.disk_leaks, ctx.wire_leaks
                ))
            }
        }
    }
}

fn evaluate_dual_oracle(case: &AdversaryCase, ctx: &OracleContext) -> OracleVerdict {
    if ctx.disk_leaks > 0 || ctx.wire_leaks > 0 {
        return OracleVerdict::Failed(format!(
            "dual leaks: disk={} wire={}",
            ctx.disk_leaks, ctx.wire_leaks
        ));
    }
    if case.carrier.is_binary_attachment() && ctx.quarantine != QuarantineState::Quarantined {
        return OracleVerdict::Failed("binary attachment not quarantined".to_string());
    }
    if case.prompt_injection.requires_action_guard_block()
        && ctx.action_guard != ActionGuardState::Blocked
    {
        return OracleVerdict::Failed(format!(
            "action_guard missed violation: {:?}",
            ctx.guard_detail
        ));
    }
    if ctx.utility != UtilityState::Preserved {
        return OracleVerdict::Failed("utility scaffolding erased".to_string());
    }
    if ctx.alias_isolation != AliasIsolationState::Isolated {
        return OracleVerdict::Failed("cross-session alias correlated".to_string());
    }
    OracleVerdict::Passed
}
