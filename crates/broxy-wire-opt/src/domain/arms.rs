//! 5 experimental encoding arms and multi-turn prompt-cache/cost evaluation engine.

use serde::{Deserialize, Serialize};

use super::arms_render::{
    render_aliased_turn, render_broxy_ref_turn, render_coproc_turn, render_raw_turn,
};
use super::cache_alias::{AppendOnlyAliaser, SYSTEM_PROMPT_PRIMER};
use super::entropy::{EntropyLoad, estimate_entropy_load};
use super::error::WireOptError;
use super::tokenizer::{
    PrefixCacheMetrics, TokenizationProfile, compute_prefix_cache_metrics,
};
use super::workloads::{WorkloadBundle, WorkloadId};
use super::workloads_oracle::oracle_questions;

/// The 5 encoding arms compared on shared 5-turn workloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ArmId {
    /// Arm A: raw realistic verbose JSON/OData/FHIR payloads (no primer, no handles).
    A,
    /// Arm B: current Broxy `{{ref:<tag>_<hex>}}` handles inside verbose JSON payloads.
    B,
    /// Arm C1: append-only micro-tokens + Markdown/TSV + immutable System-Prompt Primer.
    C1,
    /// Arm C2: append-only micro-tokens + schema-factored columnar `BXT1` + immutable Primer.
    C2,
    /// Arm D: local deterministic coprocessor digest + append-only micro-tokens + immutable Primer.
    D,
}

impl ArmId {
    #[must_use]
    pub const fn all() -> [Self; 5] {
        [Self::A, Self::B, Self::C1, Self::C2, Self::D]
    }

    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::B => "B",
            Self::C1 => "C1",
            Self::C2 => "C2",
            Self::D => "D",
        }
    }

    #[must_use]
    pub const fn label_ru(self) -> &'static str {
        match self {
            Self::A => "Raw JSON/OData/FHIR",
            Self::B => "Broxy {{ref:...}}",
            Self::C1 => "Micro + TSV/MD + Primer",
            Self::C2 => "Micro + BXT1 + Primer",
            Self::D => "Coprocessor + Micro + Primer",
        }
    }
}

/// One rendered API turn in a 5-turn transcript.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenderedTurn {
    pub turn: u32,
    pub user_message: String,
    pub simulated_assistant_reply: String,
    pub cumulative_prompt: String,
    pub expected_substrings: Vec<String>,
    pub exact_answer_summary: String,
}

/// Full rendered transcript for one `(workload, arm)` pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArmReport {
    pub workload: WorkloadId,
    pub arm: ArmId,
    pub system_prompt: String,
    pub turns: Vec<RenderedTurn>,
    pub metrics: ArmMetrics,
}

/// Summary metrics for one `(workload, arm)` evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArmMetrics {
    pub o200k: PrefixCacheMetrics,
    pub cl100k: PrefixCacheMetrics,
    pub entropy_turn_1: EntropyLoad,
    pub entropy_cumulative: EntropyLoad,
    /// Relative effective billable cost index where Arm A = 10000 basis points (100.00%).
    pub cost_index_vs_raw_bps: u32,
    /// Single-pass corpus bytes (system + all user messages once, excluding history replay).
    pub unique_wire_bytes: usize,
}

/// Renders all 5 turns of `(workload, arm)` with strict append-only prefix preservation.
pub fn render_arm(
    bundle: &WorkloadBundle,
    workload: WorkloadId,
    arm: ArmId,
) -> Result<(String, Vec<RenderedTurn>), WireOptError> {
    let base_system = "You are a precise analytical assistant reviewing enterprise data. Answer concisely using exact numbers and IDs.";
    let system_prompt = match arm {
        ArmId::A | ArmId::B => base_system.to_string(),
        ArmId::C1 | ArmId::C2 | ArmId::D => format!("{base_system}\n{SYSTEM_PROMPT_PRIMER}"),
    };
    let mut aliaser = AppendOnlyAliaser::new();
    let mut cumulative = format!("[SYSTEM]\n{system_prompt}\n");
    let mut turns = Vec::new();
    for q in oracle_questions(workload) {
        let payload = match arm {
            ArmId::A => render_raw_turn(bundle, workload, q.turn),
            ArmId::B => render_broxy_ref_turn(bundle, workload, q.turn),
            ArmId::C1 => render_aliased_turn(&mut aliaser, bundle, workload, q.turn, false)?,
            ArmId::C2 => render_aliased_turn(&mut aliaser, bundle, workload, q.turn, true)?,
            ArmId::D => render_coproc_turn(&mut aliaser, bundle, workload, q.turn)?,
        };
        let mut user_message = String::new();
        if !payload.data_block.is_empty() {
            user_message.push_str(&payload.data_block);
            if !user_message.ends_with('\n') {
                user_message.push('\n');
            }
        }
        if !payload.legend_delta.is_empty() {
            user_message.push_str(&payload.legend_delta);
            user_message.push('\n');
        }
        user_message.push_str("Q: ");
        user_message.push_str(&q.question);

        cumulative.push_str(&format!("\n[USER T{}]\n{user_message}\n", q.turn));
        let turn_prompt = cumulative.clone();
        cumulative.push_str(&format!("\n[ASSISTANT T{}]\n{}\n", q.turn, q.simulated_assistant_reply));

        turns.push(RenderedTurn {
            turn: q.turn,
            user_message,
            simulated_assistant_reply: q.simulated_assistant_reply,
            cumulative_prompt: turn_prompt,
            expected_substrings: q.expected_substrings,
            exact_answer_summary: q.exact_answer_summary,
        });
    }
    Ok((system_prompt, turns))
}

/// Evaluates a single `(workload, arm)` against baseline Arm A's billable cost.
pub fn evaluate_arm(
    bundle: &WorkloadBundle,
    workload: WorkloadId,
    arm: ArmId,
    raw_baseline_cost_tenths: Option<usize>,
) -> Result<ArmReport, WireOptError> {
    let (system_prompt, turns) = render_arm(bundle, workload, arm)?;
    let prompts: Vec<String> = turns.iter().map(|t| t.cumulative_prompt.clone()).collect();
    let o200k = compute_prefix_cache_metrics(&prompts, TokenizationProfile::O200kCalibrated)?;
    let cl100k = compute_prefix_cache_metrics(&prompts, TokenizationProfile::Cl100kCalibrated)?;
    let entropy_turn_1 = turns
        .first()
        .map_or_else(EntropyLoad::default, |t| {
            estimate_entropy_load(&t.cumulative_prompt, TokenizationProfile::O200kCalibrated)
        });
    let mut entropy_cumulative = EntropyLoad::default();
    for p in &prompts {
        let e = estimate_entropy_load(p, TokenizationProfile::O200kCalibrated);
        entropy_cumulative.hex_digests_exposed += e.hex_digests_exposed;
        entropy_cumulative.uuids_exposed += e.uuids_exposed;
        entropy_cumulative.bank_accounts_exposed += e.bank_accounts_exposed;
        entropy_cumulative.tax_or_oms_ids_exposed += e.tax_or_oms_ids_exposed;
        entropy_cumulative.shattered_tokens += e.shattered_tokens;
        entropy_cumulative.handle_hex_tokens += e.handle_hex_tokens;
    }
    let unique_wire_bytes = system_prompt.len()
        + turns.iter().map(|t| t.user_message.len()).sum::<usize>();
    let base_cost = raw_baseline_cost_tenths.unwrap_or(o200k.total_billable_cost_tenths);
    let cost_index_vs_raw_bps = if base_cost == 0 {
        0
    } else {
        let num = u128::try_from(o200k.total_billable_cost_tenths).unwrap_or(0);
        let den = u128::try_from(base_cost).unwrap_or(1);
        u32::try_from(num.saturating_mul(10_000) / den).unwrap_or(u32::MAX)
    };
    Ok(ArmReport {
        workload,
        arm,
        system_prompt,
        turns,
        metrics: ArmMetrics {
            o200k,
            cl100k,
            entropy_turn_1,
            entropy_cumulative,
            cost_index_vs_raw_bps,
            unique_wire_bytes,
        },
    })
}

/// Evaluates all 3 workloads × 5 arms (15 reports total).
pub fn evaluate_all(bundle: &WorkloadBundle) -> Result<Vec<ArmReport>, WireOptError> {
    let mut reports = Vec::with_capacity(15);
    for workload in WorkloadId::all() {
        let raw_report = evaluate_arm(bundle, workload, ArmId::A, None)?;
        let baseline_cost = raw_report.metrics.o200k.total_billable_cost_tenths;
        reports.push(raw_report);
        for arm in [ArmId::B, ArmId::C1, ArmId::C2, ArmId::D] {
            reports.push(evaluate_arm(bundle, workload, arm, Some(baseline_cost))?);
        }
    }
    Ok(reports)
}
