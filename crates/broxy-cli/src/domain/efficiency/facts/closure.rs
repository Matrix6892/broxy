//! Per-day accounting closure checks between legacy `Operation::GrepView` and companion `LogViewDay`.

use std::collections::BTreeMap;

use super::{LogViewDay, LogViewKind, window::ExactTriple};
use crate::domain::efficiency::{Day, Operation, Reason, wide::DayAccounting};

pub(super) fn legacy_triple(eff: Option<&Day>) -> ExactTriple {
    let Some(totals) = eff.and_then(|day| day.operations.get(&Operation::GrepView)) else {
        return ExactTriple::default();
    };
    ExactTriple {
        calls: u128::from(totals.calls),
        complete: u128::from(totals.complete),
        output_bytes: u128::from(totals.output_bytes),
    }
}

fn companion_triple_if_valid(day: &LogViewDay) -> Option<ExactTriple> {
    let mut sum = ExactTriple::default();
    for (&kind, &totals) in &day.views {
        if totals.complete > totals.calls || (totals.complete == 0 && totals.output_bytes > 0) {
            return None;
        }
        let followups = sum_kind_reasons(day.retry_reasons.get(&kind))
            + sum_kind_reasons(day.drill_reasons.get(&kind));
        if followups > u128::from(totals.calls) {
            return None;
        }
        sum.calls += u128::from(totals.calls);
        sum.complete += u128::from(totals.complete);
        sum.output_bytes += u128::from(totals.output_bytes);
    }
    for kind in day.retry_reasons.keys().chain(day.drill_reasons.keys()) {
        if !day.views.contains_key(kind) {
            let n = sum_kind_reasons(day.retry_reasons.get(kind))
                + sum_kind_reasons(day.drill_reasons.get(kind));
            if n > 0 {
                return None;
            }
        }
    }
    Some(sum)
}

fn sum_kind_reasons(row: Option<&BTreeMap<Reason, u64>>) -> u128 {
    row.map_or(0, |m| m.values().fold(0u128, |acc, &n| acc + u128::from(n)))
}

fn collapse_reasons(
    table: &BTreeMap<LogViewKind, BTreeMap<Reason, u64>>,
) -> BTreeMap<Reason, u128> {
    let mut out = BTreeMap::new();
    for row in table.values() {
        for (&reason, &count) in row {
            if count > 0 {
                *out.entry(reason).or_default() += u128::from(count);
            }
        }
    }
    out
}

fn reasons_fit(
    legacy: Option<&BTreeMap<Reason, u64>>,
    companion: &BTreeMap<Reason, u128>,
    exact_match: bool,
) -> bool {
    let max = u128::from(u64::MAX);
    for (&reason, &c_val) in companion {
        let l_val = u128::from(legacy.and_then(|m| m.get(&reason)).copied().unwrap_or(0));
        if l_val < max && c_val > l_val {
            return false;
        }
        if exact_match && c_val != l_val {
            return false;
        }
    }
    if exact_match && let Some(map) = legacy {
        for (&reason, &l_val) in map {
            if l_val > 0 && companion.get(&reason).copied().unwrap_or(0) != u128::from(l_val) {
                return false;
            }
        }
    }
    true
}

fn totals_contradict(legacy: ExactTriple, comp: ExactTriple) -> bool {
    let max = u128::from(u64::MAX);
    let (calls_sat, comp_sat, bytes_sat) = (
        legacy.calls == max,
        legacy.complete == max,
        legacy.output_bytes == max,
    );
    (!calls_sat && comp.calls > legacy.calls)
        || (!comp_sat && comp.complete > legacy.complete)
        || (!bytes_sat && comp.output_bytes > legacy.output_bytes)
        || (!calls_sat
            && !comp_sat
            && comp.calls.saturating_sub(comp.complete)
                > legacy.calls.saturating_sub(legacy.complete))
        || (!comp_sat
            && !bytes_sat
            && comp.complete == legacy.complete
            && comp.output_bytes != legacy.output_bytes)
}

pub(super) fn check_day_closure(
    eff: Option<&Day>,
    legacy: ExactTriple,
    facts: Option<&LogViewDay>,
) -> (DayAccounting, bool) {
    let empty = LogViewDay::default();
    let day = facts.unwrap_or(&empty);
    let Some(comp) = companion_triple_if_valid(day) else {
        return (DayAccounting::Contradictory, false);
    };
    if totals_contradict(legacy, comp) {
        return (DayAccounting::Contradictory, false);
    }
    let calls_sat = legacy.calls == u128::from(u64::MAX);
    let l_retry = eff.and_then(|d| d.retry_reasons.get(&Operation::GrepView));
    let l_drill = eff.and_then(|d| d.drill_reasons.get(&Operation::GrepView));
    let c_retry = collapse_reasons(&day.retry_reasons);
    let c_drill = collapse_reasons(&day.drill_reasons);
    if !reasons_fit(l_retry, &c_retry, false) || !reasons_fit(l_drill, &c_drill, false) {
        return (DayAccounting::Contradictory, false);
    }
    if !calls_sat {
        let l_follow = sum_kind_reasons(l_retry) + sum_kind_reasons(l_drill);
        let c_follow: u128 = c_retry.values().chain(c_drill.values()).copied().sum();
        if l_follow.saturating_sub(c_follow) > legacy.calls.saturating_sub(comp.calls) {
            return (DayAccounting::Contradictory, false);
        }
    }
    let exact_triples = comp.calls == legacy.calls
        && comp.complete == legacy.complete
        && comp.output_bytes == legacy.output_bytes;
    if exact_triples && reasons_fit(l_retry, &c_retry, true) && reasons_fit(l_drill, &c_drill, true)
    {
        return (DayAccounting::Exact, false);
    }
    if comp.calls == legacy.calls && !calls_sat {
        return (DayAccounting::Contradictory, false);
    }
    let overflowed_sat = comp.calls > legacy.calls
        || comp.complete > legacy.complete
        || comp.output_bytes > legacy.output_bytes;
    (DayAccounting::Incomplete, overflowed_sat)
}
