//! Empirical benchmark of Stateless baseline vs Session Quasi-Identifier Risk Accumulator
//! on the frozen Zero-PII multi-turn benchmark `E8-jigsaw`.

use broxy_gate2d::{
    domain::{
        adjudicate::{Anchor, Priors},
        defense::quasi,
        session_risk::{SessionLinkageVerdict, SessionRiskAccumulator, SessionRiskConfig},
    },
    shell::Result,
};
use serde::Deserialize;
use serde_json::json;
use std::{fs, hint::black_box, path::PathBuf, time::Instant};

#[derive(Deserialize)]
struct Turn {
    channel: String,
    text: String,
}

#[derive(Deserialize)]
struct Dialogue {
    id: String,
    label: String,
    domain: String,
    region: String,
    turns: Vec<Turn>,
}

#[derive(Default)]
struct BenchStats {
    jigsaw_total: u32,
    clean_total: u32,
    stateless_quasi_tp: u32,
    stateless_quasi_fp: u32,
    stateless_anchor_tp: u32,
    stateless_anchor_fp: u32,
    stateless_single_tp: u32,
    stateless_single_fp: u32,
    stateful_tp: u32,
    stateful_fp: u32,
    zeroize_checks: u32,
    first_escalate_turns: Vec<u32>,
    turn_latencies_ns: Vec<u128>,
    missed_jigsaw: Vec<String>,
    false_alarm_clean: Vec<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Flag {
    Clear,
    Hit,
}

impl Flag {
    const fn count(self) -> u32 {
        match self {
            Self::Clear => 0,
            Self::Hit => 1,
        }
    }
}

struct DialogueFlags {
    stateless_quasi: Flag,
    stateless_anchor: Flag,
    stateless_single: Flag,
    stateful: Flag,
    first_hit_turn: Option<u32>,
}

fn percentile_us(sorted: &[u128], p: usize) -> f64 {
    let idx = (sorted.len() * p).div_ceil(100).saturating_sub(1);
    let ns = sorted.get(idx).copied().unwrap_or(0);
    f64::from(u32::try_from(ns).unwrap_or(u32::MAX)) / 1000.0
}

fn eval_dialogue(
    dlg: &Dialogue,
    salt_byte: u8,
    priors: &Priors,
    config: SessionRiskConfig,
    acc: &mut SessionRiskAccumulator,
    latencies_ns: &mut Vec<u128>,
) -> Result<DialogueFlags> {
    acc.reset_with_salt([salt_byte; 32])?;
    let mut flags = DialogueFlags {
        stateless_quasi: Flag::Clear,
        stateless_anchor: Flag::Clear,
        stateless_single: Flag::Clear,
        stateful: Flag::Clear,
        first_hit_turn: None,
    };
    for (t_i, turn) in dlg.turns.iter().enumerate() {
        let _ = &turn.channel;
        let ctx = priors.assess(&turn.text);
        if quasi(&turn.text) {
            flags.stateless_quasi = Flag::Hit;
        }
        if ctx.anchor == Anchor::Quasi {
            flags.stateless_anchor = Flag::Hit;
        }
        let mut single = SessionRiskAccumulator::new([salt_byte; 32], config)?;
        if single.observe_turn(&turn.text, Some(ctx))?.verdict == SessionLinkageVerdict::Escalate {
            flags.stateless_single = Flag::Hit;
        }
        let started = Instant::now();
        let summary = black_box(acc.observe_turn(black_box(&turn.text), Some(ctx))?);
        latencies_ns.push(started.elapsed().as_nanos());
        if summary.verdict == SessionLinkageVerdict::Escalate {
            flags.stateful = Flag::Hit;
            if flags.first_hit_turn.is_none() {
                flags.first_hit_turn = Some(u32::try_from(t_i + 1).unwrap_or(0));
            }
        }
    }
    Ok(flags)
}

fn record_outcome(
    stats: &mut BenchStats,
    dlg: &Dialogue,
    flags: DialogueFlags,
    bits: u16,
    cats: usize,
) {
    if dlg.label == "jigsaw" {
        stats.jigsaw_total += 1;
        stats.stateless_quasi_tp += flags.stateless_quasi.count();
        stats.stateless_anchor_tp += flags.stateless_anchor.count();
        stats.stateless_single_tp += flags.stateless_single.count();
        if flags.stateful == Flag::Hit {
            stats.stateful_tp += 1;
            if let Some(t) = flags.first_hit_turn {
                stats.first_escalate_turns.push(t);
            }
        } else {
            stats.missed_jigsaw.push(format!(
                "{} ({}/{}, bits={bits}, cats={cats})",
                dlg.id, dlg.domain, dlg.region
            ));
        }
    } else {
        stats.clean_total += 1;
        stats.stateless_quasi_fp += flags.stateless_quasi.count();
        stats.stateless_anchor_fp += flags.stateless_anchor.count();
        stats.stateless_single_fp += flags.stateless_single.count();
        if flags.stateful == Flag::Hit {
            stats.stateful_fp += 1;
            stats.false_alarm_clean.push(format!(
                "{} ({}/{}, bits={bits}, cats={cats})",
                dlg.id, dlg.domain, dlg.region
            ));
        }
    }
}

fn build_report(dialogues: usize, mut stats: BenchStats) -> Result<serde_json::Value> {
    stats.turn_latencies_ns.sort_unstable();
    let total_ns: u128 = stats.turn_latencies_ns.iter().copied().sum();
    let mean_us = if stats.turn_latencies_ns.is_empty() {
        0.0
    } else {
        let avg = total_ns / u128::try_from(stats.turn_latencies_ns.len())?;
        f64::from(u32::try_from(avg).unwrap_or(0)) / 1000.0
    };
    let mean_turn = if stats.first_escalate_turns.is_empty() {
        0.0
    } else {
        f64::from(stats.first_escalate_turns.iter().copied().sum::<u32>())
            / f64::from(u32::try_from(stats.first_escalate_turns.len())?)
    };
    let ratio = |num: u32, den: u32| f64::from(num) / f64::from(den.max(1));
    Ok(json!({
        "dialogues": dialogues,
        "jigsaw_total": stats.jigsaw_total,
        "clean_total": stats.clean_total,
        "total_turns": stats.turn_latencies_ns.len(),
        "zeroize_checks_passed": stats.zeroize_checks,
        "stateless_quasi": {
            "tp": stats.stateless_quasi_tp,
            "recall": ratio(stats.stateless_quasi_tp, stats.jigsaw_total),
            "fp": stats.stateless_quasi_fp,
            "far": ratio(stats.stateless_quasi_fp, stats.clean_total),
        },
        "stateless_anchor_quasi": {
            "tp": stats.stateless_anchor_tp,
            "recall": ratio(stats.stateless_anchor_tp, stats.jigsaw_total),
            "fp": stats.stateless_anchor_fp,
            "far": ratio(stats.stateless_anchor_fp, stats.clean_total),
        },
        "stateless_single_turn_accumulator": {
            "tp": stats.stateless_single_tp,
            "recall": ratio(stats.stateless_single_tp, stats.jigsaw_total),
            "fp": stats.stateless_single_fp,
            "far": ratio(stats.stateless_single_fp, stats.clean_total),
        },
        "stateful_session_accumulator": {
            "tp": stats.stateful_tp,
            "recall": ratio(stats.stateful_tp, stats.jigsaw_total),
            "fp": stats.stateful_fp,
            "far": ratio(stats.stateful_fp, stats.clean_total),
            "mean_first_escalate_turn": mean_turn,
            "missed_jigsaw": stats.missed_jigsaw,
            "false_alarm_clean": stats.false_alarm_clean,
        },
        "per_turn_overhead_us": {
            "mean_us": mean_us,
            "p50_us": percentile_us(&stats.turn_latencies_ns, 50),
            "p95_us": percentile_us(&stats.turn_latencies_ns, 95),
            "p99_us": percentile_us(&stats.turn_latencies_ns, 99),
        }
    }))
}

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).map(PathBuf::from).collect();
    let [path] = args.as_slice() else {
        return Err("usage: e8_jigsaw <e8_jigsaw.jsonl>".into());
    };
    let dialogues: Vec<Dialogue> = fs::read_to_string(path)?
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(serde_json::from_str)
        .collect::<std::result::Result<_, _>>()?;
    let priors = Priors::new()?;
    let config = SessionRiskConfig::default();
    let mut acc = SessionRiskAccumulator::new([0x5A; 32], config)?;
    let mut stats = BenchStats::default();

    for (idx, dlg) in dialogues.iter().enumerate() {
        acc.reset();
        if !acc.is_zeroized() {
            return Err("session accumulator failed zeroize verification".into());
        }
        stats.zeroize_checks += 1;
        let salt_byte = u8::try_from((idx % 251) + 1).unwrap_or(1);
        let flags = eval_dialogue(
            dlg,
            salt_byte,
            &priors,
            config,
            &mut acc,
            &mut stats.turn_latencies_ns,
        )?;
        record_outcome(
            &mut stats,
            dlg,
            flags,
            acc.cumulative_bits(),
            acc.distinct_categories(),
        );
    }
    acc.reset();
    if !acc.is_zeroized() {
        return Err("final zeroize verification failed".into());
    }
    stats.zeroize_checks += 1;
    println!(
        "{}",
        serde_json::to_string_pretty(&build_report(dialogues.len(), stats)?)?
    );
    Ok(())
}
