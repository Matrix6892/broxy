//! Bit-exact live UDS parity verifier: compares unmodified live `broxy-gate2d` against
//! cold & warm `bench-v2-engine` model-evidence replay on verdict, ordered spans, and route byte.
use crate::{
    arbiter_replay::{ModelBank, ReplayStage},
    cache::{EvidenceCache, Result},
    calibration_ops::verify_astra_counterexample,
    model_pool::{ModelAssets, load_ort_env},
};
use broxy_gate2d::domain::{
    adjudicate::Priors,
    calibration::Calibration,
    cascade::CascadeConfig,
    wire::{blocked, response},
};
use broxy_proxy::{Gate2Request, verify_gate2_v1_response};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    fs,
    io::{Read, Seek, SeekFrom, Write},
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
};

pub struct ParityArgs {
    pub small_dir: PathBuf,
    pub base_dir: PathBuf,
    pub runtime: PathBuf,
    pub policy: PathBuf,
    pub live_socket: PathBuf,
    pub live_trace: PathBuf,
    pub cases: PathBuf,
    pub r4_coeff: Option<PathBuf>,
}

#[derive(Deserialize)]
struct PolicyFile {
    stage: String,
    calibration: Calibration,
    #[serde(default)]
    cascade: Option<CascadeConfig>,
}

#[derive(Deserialize)]
struct ParityCase {
    id: String,
    text: String,
    #[serde(default)]
    category: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct WireSpan {
    start: usize,
    end: usize,
    kind: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct WireOutcome {
    verdict: String,
    spans: Vec<WireSpan>,
    route: u8,
}

impl WireOutcome {
    fn to_json(&self) -> Value {
        let spans: Vec<Value> = self
            .spans
            .iter()
            .map(|s| json!([s.start, s.end, s.kind]))
            .collect();
        json!({
            "verdict": self.verdict,
            "spans": spans,
            "route": (self.route as char).to_string(),
        })
    }
}

fn parse_wire_reply(wire_str: &str, route: u8) -> Result<WireOutcome> {
    let parsed: Value = serde_json::from_str(wire_str)?;
    let verdict = parsed
        .get("verdict")
        .and_then(Value::as_str)
        .ok_or("missing verdict")?
        .to_owned();
    let mut spans = Vec::new();
    if let Some(arr) = parsed.get("spans").and_then(Value::as_array) {
        for sp in arr {
            let start = sp.get("start_byte").and_then(Value::as_u64).ok_or("start")? as usize;
            let end = sp.get("end_byte").and_then(Value::as_u64).ok_or("end")? as usize;
            let kind = sp.get("kind").and_then(Value::as_str).ok_or("kind")?.to_owned();
            spans.push(WireSpan { start, end, kind });
        }
    }
    Ok(WireOutcome {
        verdict,
        spans,
        route,
    })
}

fn query_live_uds(socket: &Path, trace: &Path, req_id: &str, text: &str) -> Result<WireOutcome> {
    let mut trace_f = fs::File::open(trace)?;
    let before = trace_f.seek(SeekFrom::End(0))?;
    let req = Gate2Request::new(req_id.to_owned(), text.to_owned());
    let mut wire_in = serde_json::to_vec(&req)?;
    wire_in.push(b'\n');
    let mut stream = UnixStream::connect(socket)?;
    stream.write_all(&wire_in)?;
    stream.shutdown(std::net::Shutdown::Write)?;
    let mut reply_bytes = Vec::new();
    stream.read_to_end(&mut reply_bytes)?;
    let reply_str = String::from_utf8(reply_bytes)?;

    trace_f.seek(SeekFrom::Start(before))?;
    let mut route_buf = Vec::new();
    trace_f.read_to_end(&mut route_buf)?;
    let route = *route_buf.first().ok_or("missing live route byte")?;
    let _ = verify_gate2_v1_response(req_id, text, &reply_str);
    parse_wire_reply(&reply_str, route)
}

fn eval_replay_one(
    bank: &mut ModelBank,
    priors: &Priors,
    stage: ReplayStage,
    pol: &PolicyFile,
    req_id: String,
    text: &str,
) -> Result<WireOutcome> {
    let req = Gate2Request::new(req_id, text.to_owned());
    let (wire, code) = match bank.arbitrate(priors, stage, &pol.calibration, pol.cascade.as_ref(), text) {
        Ok((Some(hits), code)) => match response(&req, &hits) {
            Ok(w) => (w, code),
            Err(_) => (blocked(&req)?, b'X'),
        },
        Ok((None, code)) => (blocked(&req)?, code),
        Err(_) => (blocked(&req)?, b'Z'),
    };
    parse_wire_reply(&wire, code)
}

pub fn cmd_parity(args: &ParityArgs) -> Result<Value> {
    let pol: PolicyFile = serde_json::from_slice(&fs::read(&args.policy)?)?;
    let stage = match pol.stage.as_str() {
        "precision" => ReplayStage::Precision,
        "cascade" => ReplayStage::Cascade,
        other => return Err(format!("unsupported parity stage {other}").into()),
    };
    let cases: Vec<ParityCase> = fs::read_to_string(&args.cases)?
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(serde_json::from_str)
        .collect::<std::result::Result<_, _>>()?;

    let (env, runtime_id) = load_ort_env(&args.runtime)?;
    let small_assets = ModelAssets::load(&args.small_dir, &runtime_id)?;
    let base_assets = ModelAssets::load(&args.base_dir, &runtime_id)?;
    let small_cache = EvidenceCache::open(None, small_assets.identity.clone())?;
    let base_cache = EvidenceCache::open(None, base_assets.identity.clone())?;
    let priors = Priors::new()?;
    let mut bank = ModelBank::new(env, small_assets, base_assets, small_cache, base_cache);

    let mut mismatches = Vec::new();
    let mut live_results = Vec::with_capacity(cases.len());

    // Pass 1: Live unmodified broxy-gate2d vs COLD cache replay.
    for (idx, case) in cases.iter().enumerate() {
        let req_id = format!("par-{idx}");
        let live = query_live_uds(&args.live_socket, &args.live_trace, &req_id, &case.text)?;
        let cold = eval_replay_one(&mut bank, &priors, stage, &pol, req_id, &case.text)?;
        if live != cold {
            mismatches.push(json!({
                "phase": "cold",
                "id": case.id,
                "category": case.category,
                "live": live.to_json(),
                "replay": cold.to_json(),
            }));
        }
        live_results.push(live);
    }
    let cold_stats = json!({
        "small": bank.stats[0],
        "base": bank.stats[1],
        "residual_misses": bank.residual_misses,
    });

    // Pass 2: WARM cache replay (must have 0 cache misses and 0 mismatches!).
    bank.reset_counters();
    let mut per_case = Vec::with_capacity(cases.len());
    for (idx, (case, live)) in cases.iter().zip(&live_results).enumerate() {
        let warm = eval_replay_one(&mut bank, &priors, stage, &pol, format!("par-w-{idx}"), &case.text)?;
        let matched = live == &warm;
        if !matched {
            mismatches.push(json!({
                "phase": "warm",
                "id": case.id,
                "category": case.category,
                "live": live.to_json(),
                "replay": warm.to_json(),
            }));
        }
        per_case.push(json!({
            "id": case.id,
            "category": case.category,
            "verdict": live.verdict,
            "route": (live.route as char).to_string(),
            "span_count": live.spans.len(),
            "match": matched,
        }));
    }
    let warm_stats = json!({
        "small": bank.stats[0],
        "base": bank.stats[1],
        "residual_misses": bank.residual_misses,
    });
    let warm_zero_misses = bank.stats[0].misses == 0 && bank.stats[1].misses == 0;
    let counterexample = match &args.r4_coeff {
        Some(p) => Some(verify_astra_counterexample(&fs::read_to_string(p)?)?),
        None => None,
    };

    Ok(json!({
        "stage": pol.stage,
        "cases_total": cases.len(),
        "mismatches": mismatches,
        "mismatch_count": mismatches.len(),
        "warm_zero_misses": warm_zero_misses,
        "cold_cache_stats": cold_stats,
        "warm_cache_stats": warm_stats,
        "astra_counterexample": counterexample,
        "per_case": per_case,
        "passed": mismatches.is_empty() && warm_zero_misses,
    }))
}
