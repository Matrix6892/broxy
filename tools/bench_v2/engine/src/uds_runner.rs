//! Full Gate 1 + private UDS + cached `ModelBank` + `inspect_coverage` runner matching `r3.rs` 1:1.
use crate::{
    arbiter_replay::{ModelBank, ReplayStage},
    cache::Result,
    datasets::{DOCTOR_PROBE, DiagonalSet, LIVE8_SCENARIOS},
    residual_check::{micros_to_ms_rounded, ratio_rounded},
};
use broxy_gate2d::{
    domain::{
        adjudicate::Priors,
        audit::{Counts, Outcome, upper95},
        calibration::Calibration,
        cascade::CascadeConfig,
        stress::Scenario,
        wire::{blocked, response},
    },
    shell::audit::{actor, inspect_coverage},
};
use broxy_proxy::{BLOCKED_GATE2_MARKER, Gate2Request};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Write},
    os::unix::{fs::PermissionsExt, net::UnixListener},
    path::PathBuf,
    time::Instant,
};

pub struct ClientRow {
    pub positive: bool,
    pub outcome: Outcome,
    pub missing: Vec<usize>,
    pub kept: usize,
    pub useful: usize,
    pub elapsed_us: u128,
}

#[derive(Default)]
pub struct SuiteStats {
    pub missing: Vec<Vec<usize>>,
    pub routes: Vec<(u8, Outcome)>,
    pub counts: Counts,
    pub kept: usize,
    pub useful: usize,
    pub times_us: Vec<u128>,
    pub protected_a: u32,
    pub protected_b: u32,
    pub blocked: u32,
}

impl SuiteStats {
    pub fn add(&mut self, row: ClientRow, route: u8) {
        self.missing.push(row.missing);
        self.routes.push((route, row.outcome));
        self.counts.observe(row.positive, row.outcome);
        self.kept += row.kept;
        self.useful += row.useful;
        self.times_us.push(row.elapsed_us);
        match row.outcome {
            Outcome::Blocked => self.blocked += 1,
            Outcome::Protected if route == b'A' => self.protected_a += 1,
            Outcome::Protected if route == b'B' => self.protected_b += 1,
            Outcome::Kept
            | Outcome::Over
            | Outcome::Leak
            | Outcome::Protected
            | Outcome::BrokenLock => {}
        }
    }

    pub fn percentiles_ms(&self) -> Result<(f64, f64)> {
        let mut sorted = self.times_us.clone();
        sorted.sort_unstable();
        let pct = |p: usize| -> Result<f64> {
            if sorted.is_empty() {
                return Ok(0.0);
            }
            let idx = (p * sorted.len()).div_ceil(100).saturating_sub(1);
            let us = sorted.get(idx).copied().ok_or("percentile index")?;
            Ok(micros_to_ms_rounded(us)?)
        };
        Ok((pct(50)?, pct(95)?))
    }

    pub fn to_json(&self) -> Result<Value> {
        let n = self.routes.len();
        let fast = self.routes.iter().filter(|(r, _)| *r == b'F').count();
        let (p50_ms, p95_ms) = self.percentiles_ms()?;
        let upper = if self.counts.sensitive == 0 {
            None
        } else {
            upper95(self.counts.leaked, self.counts.sensitive).ok()
        };
        Ok(json!({
            "n": n,
            "counts": self.counts,
            "missing": self.missing,
            "routes": self.routes,
            "kept": self.kept,
            "useful": self.useful,
            "protected_a": self.protected_a,
            "protected_b": self.protected_b,
            "blocked": self.blocked,
            "fast_exit": fast,
            "fast_exit_pct": ratio_rounded(fast, n, 100.0, 100.0)?,
            "p50_ms": p50_ms,
            "p95_ms": p95_ms,
            "upper95": upper,
        }))
    }
}

fn serve_n_requests(
    listener: &UnixListener,
    count: usize,
    bank: &mut ModelBank,
    priors: &Priors,
    stage: ReplayStage,
    cal: &Calibration,
    cascade_cfg: Option<&CascadeConfig>,
) -> Result<Vec<u8>> {
    let mut routes = Vec::with_capacity(count);
    for _ in 0..count {
        let (mut stream, _) = listener.accept()?;
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes)?;
        let req: Gate2Request = serde_json::from_slice(&bytes)?;
        let (wire, code) = match bank.arbitrate(priors, stage, cal, cascade_cfg, &req.text) {
            Ok((Some(hits), code)) => match response(&req, &hits) {
                Ok(w) => (w, code),
                Err(_) => (blocked(&req)?, b'X'),
            },
            Ok((None, code)) => (blocked(&req)?, code),
            Err(_) => (blocked(&req)?, b'X'),
        };
        routes.push(code);
        stream.write_all(wire.as_bytes())?;
    }
    Ok(routes)
}

pub fn run_scenarios_via_uds(
    bank: &mut ModelBank,
    priors: &Priors,
    stage: ReplayStage,
    cal: &Calibration,
    cascade_cfg: Option<&CascadeConfig>,
    scenarios: &[Scenario],
) -> Result<SuiteStats> {
    if scenarios.is_empty() {
        return Ok(SuiteStats::default());
    }
    let dir = PathBuf::from(format!("/dev/shm/bench-v2-uds-{}", std::process::id()));
    if dir.exists() {
        fs::remove_dir_all(&dir)?;
    }
    fs::create_dir_all(&dir)?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    let sock_path = dir.join("g.sock");
    let listener = UnixListener::bind(&sock_path)?;
    fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600))?;

    let sock_client = sock_path.clone();
    let (client_res, server_res) = std::thread::scope(|s| {
        let client_handle = s.spawn(move || -> Result<Vec<ClientRow>> {
            let guard = actor(Some(&sock_client))?;
            let client = guard.client();
            let mut rows = Vec::with_capacity(scenarios.len());
            for item in scenarios {
                let clock = Instant::now();
                let cov = inspect_coverage(&client, &item.sample, item.wire.clone())?;
                let elapsed_us = clock.elapsed().as_micros();
                let useful = item
                    .sample
                    .text
                    .char_indices()
                    .filter(|(i, _)| !item.sample.gold.iter().any(|r| r.contains(i)))
                    .count();
                client.burn_and_reseed()?;
                rows.push(ClientRow {
                    positive: !item.sample.gold.is_empty(),
                    outcome: cov.outcome,
                    missing: cov.missing,
                    kept: cov.retained,
                    useful,
                    elapsed_us,
                });
            }
            Ok(rows)
        });
        let routes =
            serve_n_requests(&listener, scenarios.len(), bank, priors, stage, cal, cascade_cfg);
        let rows = client_handle
            .join()
            .map_err(|_| "client thread panicked".into())
            .and_then(|r| r);
        (rows, routes)
    });

    fs::remove_dir_all(&dir)?;
    let rows = client_res?;
    let routes = server_res?;
    if rows.len() != routes.len() {
        return Err("route count skew".into());
    }
    let mut stats = SuiteStats::default();
    for (row, route) in rows.into_iter().zip(routes) {
        stats.add(row, route);
    }
    Ok(stats)
}

struct Live8Row {
    name: &'static str,
    verdict: &'static str,
    elapsed_ms: f64,
}

pub fn run_live8_and_doctor(
    bank: &mut ModelBank,
    priors: &Priors,
    stage: ReplayStage,
    cal: &Calibration,
    cascade_cfg: Option<&CascadeConfig>,
) -> Result<(bool, Vec<Value>)> {
    let dir = PathBuf::from(format!("/dev/shm/bench-v2-live8-{}", std::process::id()));
    if dir.exists() {
        fs::remove_dir_all(&dir)?;
    }
    fs::create_dir_all(&dir)?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    let sock_path = dir.join("g.sock");
    let listener = UnixListener::bind(&sock_path)?;
    fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600))?;

    let sock_client = sock_path.clone();
    let total_reqs = 1 + LIVE8_SCENARIOS.len();

    let (client_res, server_res) = std::thread::scope(|s| {
        let client_handle = s.spawn(move || -> Result<(bool, Vec<Live8Row>)> {
            let guard = actor(Some(&sock_client))?;
            let client = guard.client();
            let doc_out = client.redact_outbound_text(DOCTOR_PROBE.as_bytes().to_vec())?;
            let doctor_ok = doc_out == DOCTOR_PROBE.as_bytes();
            client.burn_and_reseed()?;
            let mut out = Vec::with_capacity(LIVE8_SCENARIOS.len());
            for (name, input) in LIVE8_SCENARIOS {
                let started = Instant::now();
                let verdict = match client.redact_outbound_text(input.as_bytes().to_vec()) {
                    Ok(bytes) => {
                        let text = String::from_utf8(bytes)?;
                        if text == BLOCKED_GATE2_MARKER {
                            "BLOCKED (C)"
                        } else if text == input {
                            "PASS (S)"
                        } else {
                            "REDACTED (A/B)"
                        }
                    }
                    Err(err) if err.is_residual_pii() => "BLOCKED (C)",
                    Err(err) => return Err(format!("live8 {name}: {err}").into()),
                };
                let elapsed_ms = micros_to_ms_rounded(started.elapsed().as_micros())?;
                client.burn_and_reseed()?;
                out.push(Live8Row {
                    name,
                    verdict,
                    elapsed_ms,
                });
            }
            Ok((doctor_ok, out))
        });
        let routes = serve_n_requests(&listener, total_reqs, bank, priors, stage, cal, cascade_cfg);
        let c = client_handle
            .join()
            .map_err(|_| "live8 client panic".into())
            .and_then(|r| r);
        (c, routes)
    });

    fs::remove_dir_all(&dir)?;
    let (doctor_ok, rows) = client_res?;
    let routes = server_res?;
    let mut live8_json = Vec::with_capacity(rows.len());
    for (i, row) in rows.into_iter().enumerate() {
        let r = routes.get(i + 1).copied().unwrap_or(b'?');
        live8_json.push(json!({
            "scenario": row.name,
            "verdict": row.verdict,
            "elapsed_ms": row.elapsed_ms,
            "route": char::from(r).to_string(),
        }));
    }
    Ok((doctor_ok, live8_json))
}

pub fn diagonal_by_risk_json(diag: &DiagonalSet, stats: &SuiteStats) -> Result<Value> {
    let mut groups: BTreeMap<usize, Counts> = BTreeMap::new();
    for ((risk, is_priv, _), (_, outcome)) in diag.items.iter().zip(&stats.routes) {
        groups.entry(*risk).or_default().observe(*is_priv, *outcome);
    }
    let mut by_class = BTreeMap::new();
    for (risk, c) in groups {
        by_class.insert(
            risk.to_string(),
            json!({"leaked": c.leaked, "over": c.over, "sensitive": c.sensitive, "clean": c.clean}),
        );
    }
    let (p50_ms, p95_ms) = stats.percentiles_ms()?;
    Ok(json!({
        "leaked": stats.counts.leaked,
        "sensitive": stats.counts.sensitive,
        "clean_over": stats.counts.over,
        "clean": stats.counts.clean,
        "by_class": by_class,
        "fast_exit": stats.routes.iter().filter(|(r, _)| *r == b'F').count(),
        "total": stats.routes.len(),
        "p50_ms": p50_ms,
        "p95_ms": p95_ms,
    }))
}
