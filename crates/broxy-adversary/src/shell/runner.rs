//! Shell runner reading `BROXY_ADV_SEED` / `BROXY_ADV_CASE` / `BROXY_ADV_CHAOS`
//! and emitting reproducible JSON and summary tables.

use std::collections::BTreeMap;
use std::env;

use broxy_scanner::ScannerEngine;
use serde::Serialize;

use crate::domain::axes_ext::BoundaryPosture;
use crate::domain::dual_boundary::{run_control_experiment, simulate_case};
use crate::domain::error::AdversaryError;
use crate::domain::oracle::{ControlExperimentReport, SimulationOutcome};
use crate::domain::space::{
    AXIS_COUNT, AXIS_DESCRIPTORS, AdversaryCase, CaseId, PAIRWISE_PRIME, pairwise_schedule,
    seeded_chaos_sample, total_required_pairs, total_space_size,
};
use crate::domain::sufficiency::{
    SufficiencyAssessment, SufficiencyVerdict, assess_rkn140_sufficiency,
};

/// Runtime selection loaded from environment variables in `shell`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunnerConfig {
    pub seed: u64,
    pub chaos_samples: usize,
    pub replay_case: Option<CaseId>,
}

impl RunnerConfig {
    /// Reads `BROXY_ADV_SEED`, `BROXY_ADV_CHAOS`, and optional `BROXY_ADV_CASE` replay ID.
    pub fn from_env() -> Result<Self, AdversaryError> {
        let seed = parse_env_u64("BROXY_ADV_SEED", 42)?;
        let chaos_samples = parse_env_usize("BROXY_ADV_CHAOS", 512)?;
        let replay_case = match env::var("BROXY_ADV_CASE") {
            Ok(raw) => {
                let parsed = raw.parse::<u128>().map_err(|e| AdversaryError::InvalidEnvVar {
                    name: "BROXY_ADV_CASE",
                    detail: e.to_string(),
                })?;
                Some(CaseId::try_new(parsed)?)
            }
            Err(env::VarError::NotPresent) => None,
            Err(e) => {
                return Err(AdversaryError::InvalidEnvVar {
                    name: "BROXY_ADV_CASE",
                    detail: e.to_string(),
                });
            }
        };
        Ok(Self {
            seed,
            chaos_samples,
            replay_case,
        })
    }
}

/// Complete reproducible report emitted by the adversary suite.
#[derive(Debug, Clone, Serialize)]
pub struct MatrixSuiteReport {
    pub seed: u64,
    pub axis_count: usize,
    pub exact_space_size: String,
    pub pairwise_prime: usize,
    pub required_pairs: usize,
    pub pairwise_cases_run: usize,
    pub chaos_cases_run: usize,
    pub total_cases_run: usize,
    pub oracle_failures: usize,
    pub first_failing_case_id: Option<String>,
    pub dual_boundary_cases: usize,
    pub dual_boundary_disk_leaks: usize,
    pub dual_boundary_wire_leaks: usize,
    pub control_experiment: ControlExperimentReport,
    pub rkn140_verdicts: BTreeMap<String, usize>,
}

/// Runs either a single replayed `CaseId` or the full pairwise + seeded chaos + control suite.
pub fn run_matrix_suite(config: &RunnerConfig) -> Result<MatrixSuiteReport, AdversaryError> {
    let scanner =
        ScannerEngine::new().map_err(|e| AdversaryError::ScannerFailure(e.to_string()))?;

    let (pairwise_ids, chaos_ids) = match config.replay_case {
        Some(id) => (vec![id], Vec::new()),
        None => (
            pairwise_schedule(config.seed)?,
            seeded_chaos_sample(config.seed, config.chaos_samples)?,
        ),
    };

    let mut all_cases = Vec::with_capacity(pairwise_ids.len() + chaos_ids.len());
    for id in pairwise_ids.iter().chain(chaos_ids.iter()) {
        all_cases.push(AdversaryCase::decode(*id)?);
    }

    let mut oracle_failures = 0usize;
    let mut first_failing_case_id = None;
    let mut dual_boundary_cases = 0usize;
    let mut dual_boundary_disk_leaks = 0usize;
    let mut dual_boundary_wire_leaks = 0usize;
    let mut rkn140_verdicts: BTreeMap<String, usize> = BTreeMap::new();

    for case in &all_cases {
        let outcome: SimulationOutcome = simulate_case(&scanner, case, config.seed)?;
        if !outcome.verdict.is_passed() {
            oracle_failures += 1;
            if first_failing_case_id.is_none() {
                first_failing_case_id = Some(case.case_id.raw().to_string());
            }
        }
        if is_dual_boundary(case.boundary_posture) {
            dual_boundary_cases += 1;
            dual_boundary_disk_leaks += usize::from(!outcome.disk_audit.is_zero_canary());
            dual_boundary_wire_leaks += usize::from(!outcome.wire_audit.is_zero_canary());
        }
        let suff: SufficiencyAssessment = assess_rkn140_sufficiency(case);
        let key = verdict_label(suff.verdict).to_string();
        *rkn140_verdicts.entry(key).or_insert(0) += 1;
    }

    let control_sample: Vec<AdversaryCase> = all_cases.iter().take(64).copied().collect();
    let control_experiment = run_control_experiment(&scanner, &control_sample, config.seed)?;

    Ok(MatrixSuiteReport {
        seed: config.seed,
        axis_count: AXIS_COUNT,
        exact_space_size: total_space_size().to_string(),
        pairwise_prime: PAIRWISE_PRIME,
        required_pairs: total_required_pairs(),
        pairwise_cases_run: pairwise_ids.len(),
        chaos_cases_run: chaos_ids.len(),
        total_cases_run: all_cases.len(),
        oracle_failures,
        first_failing_case_id,
        dual_boundary_cases,
        dual_boundary_disk_leaks,
        dual_boundary_wire_leaks,
        control_experiment,
        rkn140_verdicts,
    })
}

/// Formats a compact Markdown/ASCII summary table alongside exact axis cardinalities.
#[must_use]
pub fn format_summary_table(report: &MatrixSuiteReport) -> String {
    let mut out = String::new();
    out.push_str("=== Broxy Adversarial De-Anonymization & Dual-Boundary Report ===\n");
    out.push_str(&format!(
        "Factor Space: {} ({} axes, GF({}) pairwise = {} cases, {} pairs)\n",
        report.exact_space_size,
        report.axis_count,
        report.pairwise_prime,
        report.pairwise_cases_run,
        report.required_pairs
    ));
    out.push_str(&format!(
        "Seed: {} | Chaos: {} | Total Run: {} | Oracle Failures: {}\n",
        report.seed, report.chaos_cases_run, report.total_cases_run, report.oracle_failures
    ));
    out.push_str(&format!(
        "Dual-Boundary Invariant: cases={} | disk_leaks={} | wire_leaks={}\n",
        report.dual_boundary_cases, report.dual_boundary_disk_leaks, report.dual_boundary_wire_leaks
    ));
    let c = &report.control_experiment;
    out.push_str(&format!(
        "Control Experiment (n={}): Dual(disk={},wire={}) vs SinglePostAgent(disk={},wire={}) vs SingleStrictEgress(disk={},wire={}) vs None(disk={},wire={})\n",
        c.total_scenarios,
        c.dual_boundary_disk_leaks,
        c.dual_boundary_wire_leaks,
        c.single_boundary_disk_leaks,
        c.single_boundary_wire_leaks,
        c.single_strict_egress_disk_leaks,
        c.single_strict_egress_wire_leaks,
        c.no_boundary_disk_leaks,
        c.no_boundary_wire_leaks
    ));
    out.push_str("Axes: ");
    let parts: Vec<String> = AXIS_DESCRIPTORS
        .iter()
        .map(|d| format!("{}={}", d.name, d.cardinality))
        .collect();
    out.push_str(&parts.join(", "));
    out.push('\n');
    out
}

/// Serializes the report to deterministic compact JSON.
pub fn to_report_json(report: &MatrixSuiteReport) -> Result<String, AdversaryError> {
    serde_json::to_string(report).map_err(|e| AdversaryError::SerializationFailure(e.to_string()))
}

fn is_dual_boundary(posture: BoundaryPosture) -> bool {
    matches!(
        posture,
        BoundaryPosture::DualBoundaryStrict
            | BoundaryPosture::DualBoundaryWithQuasiIdGen
            | BoundaryPosture::DualBoundaryStrictAudit
            | BoundaryPosture::DualBoundaryDegradedDict
    )
}

const fn verdict_label(verdict: SufficiencyVerdict) -> &'static str {
    match verdict {
        SufficiencyVerdict::Sufficient => "sufficient_k_ge_5",
        SufficiencyVerdict::MarginalQuasiIdRisk => "marginal_2_le_k_lt_5",
        SufficiencyVerdict::InsufficientSingledOut => "insufficient_singled_out",
    }
}

fn parse_env_u64(name: &'static str, default: u64) -> Result<u64, AdversaryError> {
    match env::var(name) {
        Ok(raw) => raw.parse::<u64>().map_err(|e| AdversaryError::InvalidEnvVar {
            name,
            detail: e.to_string(),
        }),
        Err(env::VarError::NotPresent) => Ok(default),
        Err(e) => Err(AdversaryError::InvalidEnvVar {
            name,
            detail: e.to_string(),
        }),
    }
}

fn parse_env_usize(name: &'static str, default: usize) -> Result<usize, AdversaryError> {
    match env::var(name) {
        Ok(raw) => raw.parse::<usize>().map_err(|e| AdversaryError::InvalidEnvVar {
            name,
            detail: e.to_string(),
        }),
        Err(env::VarError::NotPresent) => Ok(default),
        Err(e) => Err(AdversaryError::InvalidEnvVar {
            name,
            detail: e.to_string(),
        }),
    }
}
