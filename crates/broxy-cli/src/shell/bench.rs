//! Built-in microsecond p50/p95/p99 benchmark suite verifying all Broxy acceptance metrics.

use super::io::Terminal;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::time::{Duration, Instant};

use broxy_ast::AstGuard;
use broxy_logzoom::{DigestConfig, LogStore};
use broxy_ops::TxStore;
use broxy_scanner::{RehydratePolicy, ScanPolicy, ScannerEngine, redact_text};
use broxy_vault::{RefHandle, RefKind, SessionSalt, Vault, VaultConfig};

mod network;
use network::{bench_http_proxy_8kb, bench_sse_proxy_e2e};

/// Runs all core benchmarks (with warmup) and prints measured p50/p95/p99 latency tables.
pub fn run_all_benchmarks(terminal: &mut dyn Terminal) -> Result<(), String> {
    bench_scanner(terminal, "scanner_8kb", &build_8kb_payload())?;
    let mut unique = String::new();
    for index in 0..64 {
        let record = format!(
            "record={index:04} host=worker-{index}.internal key=sk-proj-BenchUnique{index:016x} status=200"
        );
        unique.push_str(&format!("{record:<127}\n"));
    }
    bench_scanner(terminal, "scanner_8kb_unique", &unique)?;
    bench_mitm_and_firewall(terminal).map_err(|e| e.to_string())?;
    bench_ast_guard(terminal)?;
    bench_logzoom_10k(terminal)?;
    bench_rollback(terminal)?;
    bench_http_proxy_8kb(terminal)?;
    bench_sse_proxy_e2e(terminal)?;
    Ok(())
}

fn bench_scanner(terminal: &mut dyn Terminal, label: &str, payload: &str) -> Result<(), String> {
    let engine = ScannerEngine::new().map_err(|e| e.to_string())?;
    let policy = ScanPolicy::default();
    let mut vault = Vault::with_salt(VaultConfig::default(), SessionSalt::from_bytes([9u8; 32]));

    // Warmup
    for _ in 0..20 {
        let _r =
            redact_text(&engine, &policy, &mut vault, payload, 100).map_err(|e| e.to_string())?;
    }
    let mut samples = Vec::with_capacity(200);
    for i in 0..200u64 {
        let t0 = Instant::now();
        let _r = redact_text(&engine, &policy, &mut vault, payload, 100 + i)
            .map_err(|e| e.to_string())?;
        samples.push(t0.elapsed());
    }
    print_stats(terminal, label, &mut samples);
    Ok(())
}

fn bench_ast_guard(terminal: &mut dyn Terminal) -> Result<(), String> {
    let guard = AstGuard::default();
    let cmd = "K={{ref:sec_a1b2c3d4}}; echo \"hello\" && cargo test --workspace | head -n 20";
    for _ in 0..20 {
        let _v = guard.check(cmd);
    }
    let mut samples = Vec::with_capacity(200);
    for _ in 0..200 {
        let t0 = Instant::now();
        let _v = guard.check(cmd);
        samples.push(t0.elapsed());
    }
    print_stats(terminal, "ast_guard_bash", &mut samples);
    Ok(())
}

fn bench_logzoom_10k(terminal: &mut dyn Terminal) -> Result<(), String> {
    let mut raw = String::with_capacity(900_000);
    for i in 1..=9_996usize {
        raw.push_str(&format!(
            "\x1b[32mINFO\x1b[0m 2026-11-29T13:00:{:02}Z req_id={} status=200 latency={}ms ok\n",
            i % 60,
            i,
            (i % 15) + 1
        ));
        if i == 4_200 {
            raw.push_str(
                "\x1b[31mERROR\x1b[0m db timeout after 3000ms\n  at pool::connect (src/db.rs:42)\n",
            );
        }
        if i == 8_400 {
            raw.push_str("PANIC invalid frame header\n  --> src/net.rs:91:5\n");
        }
    }
    let handle = RefHandle::build(RefKind::Log, "b30c", b"log").map_err(|e| e.to_string())?;
    let mut store = LogStore::new();
    let res = store.ingest(handle.clone(), &raw, &DigestConfig::default());

    let mut slice_samples = Vec::with_capacity(100);
    let mut grep_samples = Vec::with_capacity(100);
    for _ in 0..100 {
        let t0 = Instant::now();
        let _s = store
            .slice(handle.as_str(), 4198, 4205)
            .map_err(|e| e.to_string())?;
        slice_samples.push(t0.elapsed());

        let t1 = Instant::now();
        let _g = store
            .grep(handle.as_str(), "invalid frame header", 10)
            .map_err(|e| e.to_string())?;
        grep_samples.push(t1.elapsed());
    }
    terminal.out_line(format_args!(
        "BENCH logzoom_10k_compress: lines={} unique_errors={} reduction={}% raw_chars={} digest_chars={}",
        res.total_lines, res.unique_errors, res.reduction_percent, res.raw_chars, res.digest_chars
    ));
    print_stats(terminal, "logzoom_10k_slice", &mut slice_samples);
    print_stats(terminal, "logzoom_10k_grep", &mut grep_samples);
    Ok(())
}

fn bench_rollback(terminal: &mut dyn Terminal) -> Result<(), String> {
    let tmp = tempfile::tempdir().map_err(|e| e.to_string())?;
    let dir = tmp.path();
    let target = dir.join("sample.rs");
    let content = vec![b'a'; 8192];
    fs::write(&target, &content).map_err(|e| e.to_string())?;
    fs::set_permissions(&target, fs::Permissions::from_mode(0o750)).map_err(|e| e.to_string())?;

    let store = TxStore::new(dir.join("tx"));
    let mut samples = Vec::with_capacity(50);
    for _ in 0..50 {
        let t0 = Instant::now();
        let snap = store.snapshot(&target).map_err(|e| e.to_string())?;
        let _r = store.rollback_id(&snap.tx_id).map_err(|e| e.to_string())?;
        samples.push(t0.elapsed());
    }
    print_stats(terminal, "tx_snapshot_and_rollback_8kb", &mut samples);
    tmp.close().map_err(|e| e.to_string())
}

fn build_8kb_payload() -> String {
    let block = "rustc 1.100.1 build log on /Users/alice/repo host=devbox.internal ip=10.0.4.22 \
                 token=sk-proj-BenchSecretKey1234567890ABCDEF \
                 sha=d7b90123456789abcdef0123456789abcdef0123456789abcdef01234567e22b \
                 status=200 ok local=127.0.0.1\n";
    let mut out = String::with_capacity(8192);
    while out.len() + block.len() <= 8192 {
        out.push_str(block);
    }
    out
}

fn print_stats(terminal: &mut dyn Terminal, name: &str, samples: &mut [Duration]) {
    samples.sort();
    let len = samples.len();
    let Some(last) = len.checked_sub(1) else {
        return;
    };
    let percentile = |p| {
        let rank = last / 100 * p + (last % 100 * p) / 100;
        samples
            .get(rank)
            .map(|t: &Duration| t.as_secs_f64() * 1000.0)
    };
    let (Some(p50), Some(p95), Some(p99)) = (percentile(50), percentile(95), percentile(99)) else {
        return;
    };
    terminal.out_line(format_args!(
        "BENCH {name}: p50={p50:.6}ms p95={p95:.6}ms p99={p99:.6}ms (n={len})"
    ));
}

fn bench_mitm_and_firewall(terminal: &mut dyn Terminal) -> super::Outcome {
    use broxy_proxy::{CaAuthority, CaSigner, SseMode, SseStreamProcessor, ToolGuardPolicy};
    use broxy_vault::VaultError;
    let ca = CaAuthority::generate()?;
    let mut signer = CaSigner::new();
    let policy = ToolGuardPolicy::default();
    let engine = ScannerEngine::new()?;
    let frame = super::demo_tls::simulated_response(true, "hello");
    let json = super::demo_tls::simulated_response(false, "hello");
    let mut fresh = Vec::new();
    let mut cached = Vec::new();
    let mut buffered = Vec::new();
    let mut stream = Vec::new();
    for i in 0..200 {
        let host = format!("site{i}.example.test");
        let t = Instant::now();
        signer.config_for(&ca, &host)?;
        fresh.push(t.elapsed());
        let t = Instant::now();
        signer.config_for(&ca, &host)?;
        cached.push(t.elapsed());
        let t = Instant::now();
        policy.filter_json(json.as_bytes().to_vec())?;
        buffered.push(t.elapsed());
        let t = Instant::now();
        let mut sse = SseStreamProcessor::with_tool_guard(
            SseMode::Rehydrate(RehydratePolicy::CleanOnly),
            policy.clone(),
        );
        let scan = ScanPolicy::default();
        let mut save = |_: broxy_vault::RefKind, _: &[u8]| Err(VaultError::Sealed);
        let mut resolve = |_: &RefHandle| Err(VaultError::Sealed);
        sse.push_bytes(frame.as_bytes(), &engine, &scan, &mut save, &mut resolve)?;
        sse.flush(&engine, &scan, &mut save, &mut resolve)?;
        stream.push(t.elapsed());
    }
    for (label, mut samples) in [
        ("mitm_leaf_cert_fresh", fresh),
        ("mitm_leaf_cert_cached", cached),
        ("tool_call_firewall_json", buffered),
        ("tool_call_firewall_sse", stream),
    ] {
        print_stats(terminal, label, &mut samples);
    }
    Ok(())
}
