//! Pareto ablation benchmark runner for `tools/exp_gate_pareto/run_pareto.py`
//! executing directly against the consolidated `broxy-ru-pii` crate.

use std::env;
use std::fs;
use std::path::Path;
use std::time::Instant;

use broxy_ru_pii::{
    DecodedInput, DetectedRuSpan, RuEntityKind, SessionDictionary, SessionDictionaryBuilder,
    decode_bytes, normalize_for_match, resolve_non_overlapping, scan_ru_pii, strip_invisibles,
};
use serde_json::{Value, json};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        return Err("usage: pareto_scan <inspect-file|scan-tsv> ...".into());
    };
    let rest = args.get(1..).unwrap_or(&[]);
    match cmd {
        "inspect-file" => cmd_inspect_file(rest),
        "scan-tsv" => cmd_scan_tsv(rest),
        other => Err(format!("unknown subcommand: {other}").into()),
    }
}

fn cmd_inspect_file(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let path = args.first().ok_or("missing file path")?;
    let dict = load_dict(args.get(1..).unwrap_or(&[]))?;
    let bytes = fs::read(path)?;
    let started = Instant::now();
    let report = scan_one(&bytes, &dict);
    let elapsed_us = started.elapsed().as_micros();
    println!(
        "{}",
        json!({
            "decision": report.decision,
            "encoding": report.encoding,
            "binary": report.binary,
            "dates_1c": report.dates_1c,
            "schema": report.schema,
            "free_text_danger": report.free_text_danger,
            "findings": report.findings,
            "elapsed_us": elapsed_us,
        })
    );
    Ok(())
}

fn cmd_scan_tsv(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let path = args.first().ok_or("missing tsv path")?;
    let rest = args.get(1..).unwrap_or(&[]);
    let dict = load_dict(rest)?;
    let iters = parse_flag(rest, "--iters")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(1)
        .max(1);
    let content = fs::read_to_string(path)?;
    let mut rows: Vec<(String, Vec<u8>)> = Vec::new();
    for line in content.lines().filter(|l| !l.trim().is_empty()) {
        let mut parts = line.splitn(3, '\t');
        let id = parts.next().unwrap_or_default().to_owned();
        let mode = parts.next().unwrap_or("utf8");
        let payload = unescape_tsv(parts.next().unwrap_or_default());
        let bytes = match mode {
            "bin" => fs::read(&payload)?,
            "cp1251" => encode_cp1251(&payload),
            _ => payload.into_bytes(),
        };
        rows.push((id, bytes));
    }

    let mut timings_ns: Vec<u128> = Vec::with_capacity(rows.len().saturating_mul(iters));
    let mut records: Vec<Value> = Vec::with_capacity(rows.len());
    for iter in 0..iters {
        for (id, bytes) in &rows {
            let t0 = Instant::now();
            let rep = scan_one(bytes, &dict);
            timings_ns.push(t0.elapsed().as_nanos());
            if iter == 0 {
                records.push(json!({
                    "id": id,
                    "decision": rep.decision,
                    "free_text_danger": rep.free_text_danger,
                    "findings": rep.findings,
                }));
            }
        }
    }
    timings_ns.sort_unstable();
    let (rss_kb, hwm_kb) = read_proc_mem();
    let bench = json!({
        "items": rows.len(),
        "iters": iters,
        "p50_us": ns_to_us(percentile(&timings_ns, 50)),
        "p95_us": ns_to_us(percentile(&timings_ns, 95)),
        "p99_us": ns_to_us(percentile(&timings_ns, 99)),
        "mean_us": mean_us(&timings_ns),
        "max_us": ns_to_us(timings_ns.last().copied().unwrap_or(0)),
        "rss_kb": rss_kb,
        "hwm_kb": hwm_kb,
    });
    println!("{}", json!({ "records": records, "bench": bench }));
    Ok(())
}

struct ScanReport {
    decision: &'static str,
    encoding: Option<&'static str>,
    binary: Option<&'static str>,
    dates_1c: Vec<String>,
    schema: &'static str,
    free_text_danger: bool,
    findings: Vec<Value>,
}

fn scan_one(bytes: &[u8], dict: &SessionDictionary) -> ScanReport {
    match decode_bytes(bytes) {
        DecodedInput::BinaryBlocked(kind) => ScanReport {
            decision: "BLOCK_BINARY",
            encoding: None,
            binary: Some(kind.as_str()),
            dates_1c: Vec::new(),
            schema: "binary",
            free_text_danger: false,
            findings: Vec::new(),
        },
        DecodedInput::Text(decoded) => {
            let spans = detect_spans(&decoded.text, dict);
            let findings = spans
                .iter()
                .filter_map(|s| {
                    let matched = decoded.text.get(s.start..s.end)?;
                    Some(json!({
                        "kind": format!("{:?}", s.kind),
                        "detail": format!("{:?}", s.basis),
                        "matched": matched,
                    }))
                })
                .collect();
            let schema = detect_schema(&decoded.text, decoded.is_client_bank);
            let free_text_danger = is_free_text_danger(&decoded.text, decoded.is_client_bank);
            let dates_1c = decoded
                .dates_1c
                .into_iter()
                .map(|m| m.normalized)
                .collect();
            ScanReport {
                decision: "PASS",
                encoding: Some(decoded.source_encoding.as_str()),
                binary: None,
                dates_1c,
                schema,
                free_text_danger,
                findings,
            }
        }
    }
}

fn detect_spans(text: &str, dict: &SessionDictionary) -> Vec<DetectedRuSpan> {
    let mut cands = scan_ru_pii(text);
    cands.extend(dict.find_matches(text));
    let stripped = strip_invisibles(text);
    if stripped.stripped_invisibles > 0 {
        for mut sp in scan_ru_pii(&stripped.text) {
            if let Some((a, b)) = stripped.map_span(sp.start, sp.end) {
                sp.start = a;
                sp.end = b;
                cands.push(sp);
            }
        }
    }
    let folded = normalize_for_match(text);
    if folded.obfuscated_chars > 0 || folded.stripped_invisibles > 0 {
        for mut sp in dict.find_matches(&folded.text) {
            if let Some((a, b)) = folded.map_span(sp.start, sp.end) {
                sp.start = a;
                sp.end = b;
                cands.push(sp);
            }
        }
    }
    resolve_non_overlapping(text, cands)
}

fn detect_schema(text: &str, client_bank: bool) -> &'static str {
    if client_bank {
        "1c_client_bank"
    } else if text.contains("1.2.643.5.1.13") || text.contains("ClinicalDocument") {
        "semd_cda_r2"
    } else if text.contains("StandardODATA") || text.contains("Ref_Key") {
        "1c_odata"
    } else if text.contains("_Reference") || text.contains("Context=") {
        "1c_pg_tj"
    } else {
        "free_text"
    }
}

fn is_free_text_danger(text: &str, client_bank: bool) -> bool {
    let lower = text.to_lowercase();
    let has_marker = client_bank
        || [
            "комментарий",
            "назначениеплатежа",
            "анамнез",
            "допсвинф",
            "descr=",
            "context=",
            "примечание",
            "hr-заметки",
            "жалобы",
            "со слов пациент",
        ]
        .iter()
        .any(|m| lower.contains(m));
    if has_marker {
        return true;
    }
    let words = text.split_whitespace().count();
    let has_cyrillic = text.chars().any(|c| matches!(c, '\u{0400}'..='\u{04FF}'));
    let is_code = text.contains("КонецФункции")
        || text.contains("КонецЦикла")
        || text.contains("КонецЕсли")
        || text.contains("ВЫБРАТЬ");
    let is_norm = text.contains("152-ФЗ")
        || text.contains("НК РФ")
        || text.contains("402-ФЗ")
        || text.contains("МКБ-10")
        || text.contains("мм рт. ст.")
        || text.contains("Без налога (НДС)")
        || text.contains("В том числе НДС");
    has_cyrillic && words >= 5 && !is_code && !is_norm
}

fn load_dict(args: &[String]) -> Result<SessionDictionary, Box<dyn std::error::Error>> {
    let mut builder = SessionDictionaryBuilder::new();
    if let Some(path) = parse_flag(args, "--dict") {
        let raw = fs::read_to_string(Path::new(&path))?;
        for line in raw.lines().filter(|l| !l.trim().is_empty()) {
            if let Some((kind, val)) = line.split_once('\t') {
                match kind {
                    "person" => {
                        let _b = builder.add_person(RuEntityKind::EmployeeName, val)?;
                    }
                    "org" => {
                        let _b = builder.add_organization(val)?;
                    }
                    _ => {}
                }
            }
        }
    }
    Ok(builder.build()?)
}

fn parse_flag(args: &[String], flag: &str) -> Option<String> {
    args.windows(2)
        .find(|w| w.first().map(String::as_str) == Some(flag))
        .and_then(|w| w.get(1).cloned())
}

fn unescape_tsv(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('t') => out.push('\t'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn encode_cp1251(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    for ch in s.chars() {
        if ch.is_ascii() {
            out.push(u8::try_from(u32::from(ch)).unwrap_or(b'?'));
        } else if let Some(b) = cyrillic_to_cp1251(ch) {
            out.push(b);
        } else {
            out.push(b'?');
        }
    }
    out
}

fn cyrillic_to_cp1251(ch: char) -> Option<u8> {
    match ch {
        'Ё' => Some(0xA8),
        'ё' => Some(0xB8),
        '№' => Some(0xB9),
        '«' => Some(0xAB),
        '»' => Some(0xBB),
        'А'..='Я' => u8::try_from(u32::from(ch) - u32::from('А') + 0xC0).ok(),
        'а'..='я' => u8::try_from(u32::from(ch) - u32::from('а') + 0xE0).ok(),
        _ => None,
    }
}

fn percentile(sorted: &[u128], pct: usize) -> u128 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = (sorted.len().saturating_sub(1)).saturating_mul(pct) / 100;
    sorted.get(idx).copied().unwrap_or(0)
}

fn ns_to_us(ns: u128) -> f64 {
    let micros_x100 = u32::try_from(ns / 10).unwrap_or(u32::MAX);
    f64::from(micros_x100) / 100.0
}

fn mean_us(sorted: &[u128]) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let sum: u128 = sorted.iter().copied().sum();
    let count = u128::try_from(sorted.len()).unwrap_or(1);
    ns_to_us(sum / count)
}

fn read_proc_mem() -> (u64, u64) {
    let Ok(status) = fs::read_to_string("/proc/self/status") else {
        return (0, 0);
    };
    let parse = |key: &str| -> u64 {
        status
            .lines()
            .find_map(|l| l.strip_prefix(key))
            .and_then(|rest| rest.split_whitespace().next())
            .and_then(|n| n.parse::<u64>().ok())
            .unwrap_or(0)
    };
    (parse("VmRSS:"), parse("VmHWM:"))
}
