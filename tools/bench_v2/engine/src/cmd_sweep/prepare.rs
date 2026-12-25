//! Suite pre-classification and unified Gate 1+2 scoring helpers for temperature sweeps.
use crate::{
    arbiter_replay::{ModelBank, ReplayStage},
    cache::Result,
    datasets::load_jsonl_scenarios,
    uds_runner::run_scenarios_via_uds,
};
use broxy_gate2d::{
    domain::{
        adjudicate::Priors,
        audit::{Outcome, Sample, classify},
        calibration::Calibration,
        cascade::CascadeConfig,
        stress::Scenario,
        wire::response,
    },
    shell::audit::{actor, inspect_coverage},
};
use broxy_proxy::{
    Gate2Decision, Gate2Request, domain::gate2_proto::armored_ranges, verify_gate2_v1_response,
};
use broxy_ru_pii::domain::orthography::normalize;
use std::{
    fs,
    io::{Read, Write},
    ops::Range,
    os::unix::{fs::PermissionsExt, net::UnixListener},
    path::{Path, PathBuf},
};

pub(super) struct UnchangedDoc {
    pub(super) orig_idx: usize,
    pub(super) sample: Sample,
    pub(super) useful: usize,
}

pub(super) struct PreparedSuite {
    pub(super) total: usize,
    pub(super) unchanged: Vec<UnchangedDoc>,
    pub(super) modified_idx: Vec<usize>,
    pub(super) modified_scenarios: Vec<Scenario>,
    pub(super) g1_views: Vec<String>,
}

pub(super) struct SweepSuiteResult {
    pub(super) leaked: u32,
    pub(super) over: u32,
    pub(super) broken_locks: u32,
    pub(super) kept: usize,
    pub(super) useful: usize,
    pub(super) missing_by_doc: Vec<Vec<usize>>,
    pub(super) outcomes_by_doc: Vec<Outcome>,
}

pub(super) fn push_norm(out: &mut Vec<String>, text: &str) {
    let locked = armored_ranges(text);
    if let Ok(v) = normalize(text, &locked) {
        out.push(v.text().to_owned());
    }
}

pub(super) fn prep_jsonl(repo: &Path, rel: &str) -> Result<PreparedSuite> {
    prepare_suite(load_jsonl_scenarios(&repo.join(rel))?)
}

pub(super) fn prepare_suite(scenarios: Vec<Scenario>) -> Result<PreparedSuite> {
    let total = scenarios.len();
    if total == 0 {
        return Ok(PreparedSuite {
            total: 0,
            unchanged: Vec::new(),
            modified_idx: Vec::new(),
            modified_scenarios: Vec::new(),
            g1_views: Vec::new(),
        });
    }
    let dir = PathBuf::from(format!("/dev/shm/bench-v2-prep-{}", std::process::id()));
    if dir.exists() {
        fs::remove_dir_all(&dir)?;
    }
    fs::create_dir_all(&dir)?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    let sock_path = dir.join("g.sock");
    let listener = UnixListener::bind(&sock_path)?;
    fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600))?;

    let sock_client = sock_path.clone();
    let sc_ref = &scenarios;
    let (client_res, server_res) = std::thread::scope(|s| {
        let client_handle = s.spawn(move || -> Result<Vec<bool>> {
            let guard = actor(Some(&sock_client))?;
            let client = guard.client();
            let mut blocked = Vec::with_capacity(sc_ref.len());
            for sc in sc_ref {
                blocked.push(inspect_coverage(&client, &sc.sample, sc.wire.clone()).is_err());
                client.burn_and_reseed()?;
            }
            Ok(blocked)
        });
        let server_res = (|| -> Result<Vec<String>> {
            let mut texts = Vec::with_capacity(total);
            for _ in 0..total {
                let (mut stream, _) = listener.accept()?;
                let mut bytes = Vec::new();
                stream.read_to_end(&mut bytes)?;
                let req: Gate2Request = serde_json::from_slice(&bytes)?;
                let wire = response(&req, &[])?;
                texts.push(req.text);
                stream.write_all(wire.as_bytes())?;
            }
            Ok(texts)
        })();
        let client_res = client_handle
            .join()
            .unwrap_or_else(|_| Err("prepare_suite client panicked".into()));
        (client_res, server_res)
    });
    if dir.exists() {
        fs::remove_dir_all(&dir)?;
    }
    let (mut unchanged, mut modified_idx, mut modified_scenarios, mut g1_views) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for (orig_idx, ((sc, is_blk), g1_text)) in scenarios
        .into_iter()
        .zip(client_res?)
        .zip(server_res?)
        .enumerate()
    {
        if !is_blk {
            push_norm(&mut g1_views, &g1_text);
        }
        if !is_blk && g1_text == sc.sample.text {
            let useful = sc
                .sample
                .text
                .char_indices()
                .filter(|(p, _)| !sc.sample.gold.iter().any(|r| r.contains(p)))
                .count();
            unchanged.push(UnchangedDoc {
                orig_idx,
                sample: sc.sample,
                useful,
            });
        } else {
            modified_idx.push(orig_idx);
            modified_scenarios.push(sc);
        }
    }
    Ok(PreparedSuite {
        total,
        unchanged,
        modified_idx,
        modified_scenarios,
        g1_views,
    })
}

fn eval_unchanged_doc(
    bank: &mut ModelBank,
    priors: &Priors,
    cal: &Calibration,
    cas: Option<&CascadeConfig>,
    doc: &UnchangedDoc,
) -> (Outcome, usize, Vec<usize>) {
    let req = Gate2Request::new(format!("sw-{}", doc.orig_idx), doc.sample.text.clone());
    let decision = match bank.arbitrate(priors, ReplayStage::Cascade, cal, cas, &doc.sample.text) {
        Ok((Some(hits), _)) => match response(&req, &hits) {
            Ok(wire) => verify_gate2_v1_response(&req.request_id, &req.text, &wire),
            Err(_) => Gate2Decision::FailClosed("wire"),
        },
        _ => Gate2Decision::FailClosed("arbiter"),
    };
    match decision {
        Gate2Decision::Safe => (
            classify(&doc.sample, &[]),
            doc.useful,
            (0..doc.sample.gold.len()).collect(),
        ),
        Gate2Decision::RedactSpans(spans) => {
            let masked: Vec<Range<usize>> = spans.iter().map(|s| s.start_byte..s.end_byte).collect();
            let ret = doc
                .sample
                .text
                .char_indices()
                .filter(|(p, _)| !doc.sample.gold.iter().chain(&masked).any(|r| r.contains(p)))
                .count();
            let miss = doc
                .sample
                .gold
                .iter()
                .enumerate()
                .filter_map(|(j, r)| {
                    r.clone()
                        .any(|p| !masked.iter().any(|m| m.contains(&p)))
                        .then_some(j)
                })
                .collect();
            (classify(&doc.sample, &masked), ret, miss)
        }
        Gate2Decision::FailClosed(_) => (Outcome::Blocked, 0, Vec::new()),
    }
}

pub(super) fn eval_sweep_suite(
    bank: &mut ModelBank,
    priors: &Priors,
    cal: &Calibration,
    cas: Option<&CascadeConfig>,
    suite: &PreparedSuite,
) -> Result<SweepSuiteResult> {
    let mut res = SweepSuiteResult {
        leaked: 0,
        over: 0,
        broken_locks: 0,
        kept: 0,
        useful: 0,
        missing_by_doc: vec![Vec::new(); suite.total],
        outcomes_by_doc: vec![Outcome::Kept; suite.total],
    };
    if !suite.modified_scenarios.is_empty() {
        let mod_stats = run_scenarios_via_uds(
            bank,
            priors,
            ReplayStage::Cascade,
            cal,
            cas,
            &suite.modified_scenarios,
        )?;
        res.leaked += mod_stats.counts.leaked;
        res.over += mod_stats.counts.over;
        res.broken_locks += mod_stats.counts.broken_locks;
        res.kept += mod_stats.kept;
        res.useful += mod_stats.useful;
        for (slot, &orig_idx) in suite.modified_idx.iter().enumerate() {
            if let (Some(dest), Some(miss)) = (
                res.missing_by_doc.get_mut(orig_idx),
                mod_stats.missing.get(slot),
            ) {
                *dest = miss.clone();
            }
            if let (Some(dest_o), Some(&(_, out))) = (
                res.outcomes_by_doc.get_mut(orig_idx),
                mod_stats.routes.get(slot),
            ) {
                *dest_o = out;
            }
        }
    }
    for doc in &suite.unchanged {
        res.useful += doc.useful;
        let (outcome, retained, missing) = eval_unchanged_doc(bank, priors, cal, cas, doc);
        res.kept += retained;
        if outcome == Outcome::BrokenLock {
            res.broken_locks += 1;
        }
        if !doc.sample.gold.is_empty()
            && matches!(outcome, Outcome::Leak | Outcome::BrokenLock)
        {
            res.leaked += 1;
        } else if doc.sample.gold.is_empty()
            && matches!(
                outcome,
                Outcome::Over | Outcome::Blocked | Outcome::BrokenLock
            )
        {
            res.over += 1;
        }
        if let Some(dest) = res.missing_by_doc.get_mut(doc.orig_idx) {
            *dest = missing;
        }
        if let Some(dest_o) = res.outcomes_by_doc.get_mut(doc.orig_idx) {
            *dest_o = outcome;
        }
    }
    Ok(res)
}
