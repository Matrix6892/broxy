//! Closed-world local diagnostic projection, O(1)-bounded aggregation, and sound comparison.
//! Zero daemon state, zero reverse lookup, zero arbitrary text crossing the boundary.
mod parse;

use crate::domain::handoff::{alias, alias_ip};
use parse::{DiagFields, Fact, Health, INVALID, parse_facts};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap};

const TOP_PORTS: usize = 8;
const MAX_GROUPS: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProjectMode { Summary, Records }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "UPPERCASE")]
enum Verdict { Healthy, Improved, #[default] Unchanged, Regressed, Incomplete, Uncertain }

#[derive(Serialize)]
struct SummaryReport {
    schema: &'static str, verdict: &'static str, total: usize, healthy: usize, failing: usize, unknown: usize,
    distinct_nodes: usize, failing_nodes: usize,
    #[serde(skip_serializing_if = "Option::is_none")] unknown_nodes: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")] conflicting_nodes: Option<usize>,
    distinct_addresses: usize, distinct_digests: usize, distinct_ports: usize,
    by_status: BTreeMap<&'static str, usize>, by_http: BTreeMap<u16, usize>,
    by_error: BTreeMap<String, usize>, by_port: BTreeMap<u16, usize>,
    #[serde(skip_serializing_if = "Option::is_none")] by_port_omitted: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")] by_port_omitted_records: Option<usize>,
    groups: Vec<GroupSummary>,
    #[serde(skip_serializing_if = "Option::is_none")] groups_omitted: Option<usize>,
}

#[derive(Serialize)]
struct GroupSummary { #[serde(flatten)] diag: DiagFields, count: usize, nodes: usize, digests: usize }

#[derive(Default)]
struct GroupAcc { count: usize, nodes: BTreeSet<String>, digests: BTreeSet<String> }

#[derive(Default)]
struct NodeAgg { has_healthy: bool, has_failing: bool, has_unknown: bool, digests: BTreeSet<String> }

impl NodeAgg {
    fn record(&mut self, fact: &Fact) {
        match fact.diag.health {
            Health::Failing => self.has_failing = true,
            Health::Unknown => self.has_unknown = true,
            Health::Healthy => self.has_healthy = true,
        }
        if let Some(d) = &fact.sha256 { self.digests.insert(d.clone()); }
    }
    fn health(&self) -> Health {
        if self.has_failing { Health::Failing }
        else if self.has_unknown || !self.has_healthy { Health::Unknown }
        else { Health::Healthy }
    }
    fn is_conflicting(&self) -> bool { self.has_healthy && (self.has_failing || self.has_unknown) }
}

#[derive(Serialize)]
struct CanonicalRecord {
    #[serde(flatten)] diag: DiagFields,
    #[serde(skip_serializing_if = "Option::is_none")] port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")] node: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")] address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")] digest: Option<String>,
}

#[derive(Default, Serialize)]
struct CompareReport {
    schema: &'static str, before_total: usize, after_total: usize, before_failing: usize, after_failing: usize,
    after_unknown: usize, resolved_nodes: usize, regressed_nodes: usize, unchanged_failing_nodes: usize,
    still_healthy_nodes: usize, uncertain_nodes: usize, added_nodes: usize, added_failing_nodes: usize,
    removed_nodes: usize, missing_failing_nodes: usize, conflicting_nodes: usize, digest_changed_nodes: usize,
    verdict: Verdict,
}

impl CompareReport {
    fn compute_verdict(&self, after_healthy: usize) -> Verdict {
        if self.regressed_nodes > 0 || self.added_failing_nodes > 0 || self.after_failing > self.before_failing {
            Verdict::Regressed
        } else if self.missing_failing_nodes > 0 {
            Verdict::Incomplete
        } else if self.after_failing > 0 {
            if self.resolved_nodes > 0 && self.removed_nodes == 0 && self.after_unknown == 0 && self.uncertain_nodes == 0 {
                Verdict::Improved
            } else { Verdict::Unchanged }
        } else if self.removed_nodes > 0 {
            Verdict::Incomplete
        } else if self.after_unknown > 0 || self.uncertain_nodes > 0 || after_healthy == 0
            || (self.before_failing > 0 && self.resolved_nodes == 0)
        { Verdict::Uncertain } else { Verdict::Healthy }
    }
}

/// Projects a raw JSON/nested/NDJSON diagnostic batch into a closed-world summary or canonical records.
pub fn project(input: &[u8], mode: ProjectMode, salt: u64) -> Result<String, &'static str> {
    let facts = parse_facts(input)?;
    match mode {
        ProjectMode::Summary => render_summary(&facts),
        ProjectMode::Records => render_records(&facts, salt),
    }
}

/// Compares a baseline batch against an updated batch locally with positive-proof recovery rules.
pub fn compare(before_input: &[u8], after_input: &[u8]) -> Result<String, &'static str> {
    let (before, after) = (parse_facts(before_input)?, parse_facts(after_input)?);
    let after_healthy = after.iter().filter(|f| f.diag.health == Health::Healthy).count();
    let (map_before, map_after) = (aggregate_nodes(&before), aggregate_nodes(&after));
    let mut r = CompareReport {
        schema: "broxy.compare.v2", before_total: before.len(), after_total: after.len(),
        before_failing: before.iter().filter(|f| f.diag.health == Health::Failing).count(),
        after_failing: after.iter().filter(|f| f.diag.health == Health::Failing).count(),
        after_unknown: after.iter().filter(|f| f.diag.health == Health::Unknown).count(),
        conflicting_nodes: map_after.values().filter(|a| a.is_conflicting()).count(),
        ..CompareReport::default()
    };
    for (node, b) in &map_before {
        match map_after.get(node) {
            None => { r.removed_nodes += 1; if b.health() == Health::Failing { r.missing_failing_nodes += 1; } }
            Some(a) => {
                match (b.health(), a.health()) {
                    (Health::Failing, Health::Healthy) => r.resolved_nodes += 1,
                    (Health::Failing, Health::Failing) => r.unchanged_failing_nodes += 1,
                    (Health::Healthy | Health::Unknown, Health::Healthy) => r.still_healthy_nodes += 1,
                    (Health::Healthy | Health::Unknown, Health::Failing) => r.regressed_nodes += 1,
                    (Health::Failing | Health::Healthy | Health::Unknown, Health::Unknown) => r.uncertain_nodes += 1,
                }
                if !b.digests.is_empty() && !a.digests.is_empty() && b.digests != a.digests { r.digest_changed_nodes += 1; }
            }
        }
    }
    for (node, a) in &map_after {
        if !map_before.contains_key(node) {
            r.added_nodes += 1;
            match a.health() { Health::Failing => r.added_failing_nodes += 1, Health::Unknown => r.uncertain_nodes += 1, Health::Healthy => {} }
        }
    }
    // A named recovery cannot account for an unrelated, anonymous failure.
    let verdict = r.compute_verdict(after_healthy);
    r.verdict = if matches!(verdict, Verdict::Healthy | Verdict::Improved)
        && before.iter().any(|f| f.node.is_none() && f.diag.health == Health::Failing)
    { Verdict::Uncertain } else { verdict };
    serde_json::to_string(&r).map_err(|_| INVALID)
}

fn aggregate_nodes(facts: &[Fact]) -> HashMap<String, NodeAgg> {
    let mut out: HashMap<String, NodeAgg> = HashMap::new();
    for fact in facts {
        if let Some(node) = &fact.node { out.entry(node.clone()).or_default().record(fact); }
    }
    out
}

fn bound_ports(all: BTreeMap<u16, usize>) -> (BTreeMap<u16, usize>, usize, usize) {
    if all.len() <= TOP_PORTS { return (all, 0, 0); }
    let mut ranked: Vec<_> = all.iter().filter(|(_, c)| **c >= 2).map(|(&p, &c)| (p, c)).collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let kept: BTreeMap<u16, usize> = ranked.into_iter().take(TOP_PORTS).collect();
    let omitted = all.len() - kept.len();
    let omitted_records = all.iter().filter(|(p, _)| !kept.contains_key(*p)).map(|(_, c)| *c).sum();
    (kept, omitted, omitted_records)
}

fn render_summary(facts: &[Fact]) -> Result<String, &'static str> {
    let (mut by_status, mut by_http, mut by_error, mut all_ports) =
        (BTreeMap::new(), BTreeMap::new(), BTreeMap::new(), BTreeMap::new());
    let (mut all_addrs, mut all_digests) = (BTreeSet::new(), BTreeSet::new());
    let (mut groups, mut nodes): (BTreeMap<DiagFields, GroupAcc>, HashMap<String, NodeAgg>) = (BTreeMap::new(), HashMap::new());
    let (mut healthy, mut failing, mut unknown) = (0usize, 0usize, 0usize);
    for fact in facts {
        match fact.diag.health { Health::Healthy => healthy += 1, Health::Failing => failing += 1, Health::Unknown => unknown += 1 }
        if let Some(s) = fact.diag.status { *by_status.entry(s).or_insert(0) += 1; }
        if let Some(h) = fact.diag.http { *by_http.entry(h).or_insert(0) += 1; }
        if let Some(e) = &fact.diag.error { *by_error.entry(e.clone()).or_insert(0) += 1; }
        if let Some(p) = fact.port { *all_ports.entry(p).or_insert(0) += 1; }
        if let Some(ip) = fact.ip { all_addrs.insert(ip); }
        if let Some(d) = &fact.sha256 { all_digests.insert(d.clone()); }
        let acc = groups.entry(fact.diag.clone()).or_default();
        acc.count += 1;
        if let Some(n) = &fact.node { acc.nodes.insert(n.clone()); nodes.entry(n.clone()).or_default().record(fact); }
        if let Some(d) = &fact.sha256 { acc.digests.insert(d.clone()); }
    }
    let distinct_ports = all_ports.len();
    let (by_port, by_port_omitted, by_port_omitted_records) = bound_ports(all_ports);
    let mut rendered: Vec<GroupSummary> = groups.into_iter().map(|(diag, acc)| GroupSummary {
        diag, count: acc.count, nodes: acc.nodes.len(), digests: acc.digests.len(),
    }).collect();
    rendered.sort_by(|a, b| a.diag.health.cmp(&b.diag.health).then_with(|| b.count.cmp(&a.count)).then_with(|| a.diag.cmp(&b.diag)));
    let groups_omitted = rendered.len().saturating_sub(MAX_GROUPS);
    let nz = |n: usize| (n > 0).then_some(n);
    let verdict = if failing > 0 { "FAILING" } else if unknown > 0 || healthy == 0 { "UNCERTAIN" } else { "HEALTHY" };
    serde_json::to_string(&SummaryReport {
        schema: "broxy.project.v2", verdict, total: facts.len(), healthy, failing, unknown,
        distinct_nodes: nodes.len(),
        failing_nodes: nodes.values().filter(|n| n.health() == Health::Failing).count(),
        unknown_nodes: nz(nodes.values().filter(|n| n.health() == Health::Unknown).count()),
        conflicting_nodes: nz(nodes.values().filter(|n| n.is_conflicting()).count()),
        distinct_addresses: all_addrs.len(), distinct_digests: all_digests.len(), distinct_ports,
        by_status, by_http, by_error, by_port,
        by_port_omitted: nz(by_port_omitted), by_port_omitted_records: nz(by_port_omitted_records),
        groups: rendered.into_iter().take(MAX_GROUPS).collect(), groups_omitted: nz(groups_omitted),
    }).map_err(|_| INVALID)
}

fn salted_key(salt: u64, value: Option<&str>) -> Option<String> {
    let raw = value?;
    let mut buf = Vec::with_capacity(8 + raw.len());
    buf.extend_from_slice(&salt.to_le_bytes());
    buf.extend_from_slice(raw.as_bytes());
    Some(broxy_ops::domain::compare::sha256_hex(&buf))
}

fn render_records(facts: &[Fact], salt: u64) -> Result<String, &'static str> {
    let mut ordered: Vec<(&Fact, Option<String>, Option<String>)> = facts.iter()
        .map(|f| (f, salted_key(salt, f.node.as_deref()), salted_key(salt, f.sha256.as_deref()))).collect();
    ordered.sort_by(|(a, an, ad), (b, bn, bd)| a.diag.cmp(&b.diag).then_with(|| an.cmp(bn)).then_with(|| ad.cmp(bd)));
    let (mut nodes, mut addrs, mut digests) = (HashMap::new(), HashMap::new(), HashMap::new());
    let rows: Vec<CanonicalRecord> = ordered.into_iter().map(|(fact, _, _)| CanonicalRecord {
        diag: fact.diag.clone(), port: fact.port,
        node: fact.node.as_ref().map(|n| alias(&mut nodes, "node", n.clone())),
        address: fact.ip.map(|ip| alias_ip(&mut addrs, ip)),
        digest: fact.sha256.as_ref().map(|d| alias(&mut digests, "sha256", d.clone())),
    }).collect();
    serde_json::to_string(&rows).map_err(|_| INVALID)
}
