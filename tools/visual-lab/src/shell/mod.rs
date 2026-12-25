pub mod barcode_io;
pub mod dinov2_io;
pub mod doc_ori_io;
mod export;
pub mod forms_bench;
mod guard;
pub mod live_gate;
pub mod ocr_hard_ab;
pub mod ocr_orient;
pub mod ort_ocr;
pub mod ort_vision;
pub mod pdf_cdr;
pub mod pdf_hostile;
pub mod raster_clean;
mod report;
pub mod visual_daemon;
pub mod visual_pipeline;
pub mod w3_bench;
pub mod w3_extras;
pub mod w3_metrics;
pub mod w3_orient_bench;
pub mod w3_scenarios;
pub mod w4_mobile_bench;
pub mod w4_mobile_eval;
pub mod w4_pdf_eval;

use crate::{
    Failure, Result,
    domain::{
        fixtures::{CASES, Sample, generate},
        scan,
    },
};
use serde_json::Value;
use std::path::PathBuf;
use std::time::Instant;

struct Args {
    socket: PathBuf,
    rounds: u8,
    export: export::Export,
}
fn parse() -> Result<Args> {
    let mut input = std::env::args_os().skip(1);
    let mut socket = None;
    let mut rounds = 8;
    let mut seen = std::collections::BTreeSet::new();
    let mut pgm = None;
    while let Some(flag) = input.next() {
        if !seen.insert(flag.to_str().ok_or(Failure::Usage)?.to_owned()) {
            return Err(Failure::Usage);
        }
        if flag == "--socket" {
            let path = PathBuf::from(input.next().ok_or(Failure::Usage)?);
            if !path.is_absolute() {
                return Err(Failure::Usage);
            }
            socket = Some(path);
        } else if flag == "--rounds" {
            let value = input.next().ok_or(Failure::Usage)?;
            let count = value
                .to_str()
                .ok_or(Failure::Usage)?
                .parse::<u8>()
                .map_err(|_| Failure::Usage)?;
            if !(1..=64).contains(&count) {
                return Err(Failure::Usage);
            }
            rounds = count;
        } else if flag == "--export-pgm" {
            pgm = Some(());
        } else {
            return Err(Failure::Usage);
        }
    }
    let socket = socket.ok_or(Failure::Usage)?;
    let export = match pgm {
        Some(()) => export::Export::create()?,
        None => export::Export::Off,
    };
    Ok(Args {
        socket,
        rounds,
        export,
    })
}
pub fn run() -> Result<Value> {
    let mut peek = std::env::args_os().skip(1);
    if let Some(first) = peek.next() {
        if first == "w3-bench" {
            let w3_args = w3_bench::parse_w3_args(peek)?;
            return w3_bench::run_w3_bench(&w3_args);
        }
        if first == "serve-visual" {
            let serve_args = visual_daemon::parse_serve_args(peek)?;
            return visual_daemon::run_serve_visual(&serve_args);
        }
        if first == "ocr-hard-ab" {
            let ab_args = ocr_hard_ab::parse_args(peek)?;
            return ocr_hard_ab::run_ocr_hard_ab(&ab_args);
        }
        if first == "w4-mobile-bench" {
            let w4_args = w4_mobile_bench::parse_w4_args(peek)?;
            return w4_mobile_bench::run_w4_mobile_bench(&w4_args);
        }
        if first == "forms-bench" {
            let f_args = forms_bench::parse_forms_args(peek)?;
            return forms_bench::run_forms_bench(&f_args);
        }
    }
    let args = parse()?;
    let mut stats = report::Stats::default();
    for family in CASES {
        let mut group = report::Counts::default();
        for index in 0..args.rounds {
            let sample = generate(family, index)?;
            let start = Instant::now();
            let trial = examine(&sample, &args, &mut stats)?;
            stats.total.push(start.elapsed().as_nanos());
            group.add(&trial);
            stats.counts.add(&trial);
            let name = format!("{family:?}-{index:03}").to_lowercase();
            args.export.save(&format!("{name}-raw"), &sample.page)?;
            args.export
                .save(&format!("{name}-residual"), &trial.residual)?;
            if let report::Outcome::Protected(masked) = trial.outcome {
                args.export.save(&format!("{name}-masked"), &masked)?;
            }
        }
        stats.groups.push(group.group(family));
    }
    Ok(stats.finish())
}
fn examine(sample: &Sample, args: &Args, report: &mut report::Stats) -> Result<report::Trial> {
    let start = Instant::now();
    let reading = scan::read(&sample.page);
    report.ocr.push(start.elapsed().as_nanos());
    let mut residual = sample.page;
    if let Ok(recognized) = &reading {
        if recognized.bounds.origin() != (sample.x, sample.y) || recognized.text != sample.text {
            return Err(Failure::Oracle);
        }
        recognized.bounds.wipe(&mut residual, 255)?;
    }
    let start = Instant::now();
    let pixels = scan::pixels(&residual);
    report.pixels.push(start.elapsed().as_nanos());
    let start = Instant::now();
    let tiles = scan::tiles(&residual);
    report.tiles.push(start.elapsed().as_nanos());

    let outcome = match reading {
        Err(Failure::Ocr) => report::Outcome::Unclear,
        Err(error) => return Err(error),
        Ok(_) if pixels != 0 || tiles != 0 => report::Outcome::Residue,
        Ok(field) => {
            let start = Instant::now();
            let result = guard::roundtrip(&args.socket, &sample.page, &field);
            report.guard.push(start.elapsed().as_nanos());
            match result {
                Ok(masked) => report::Outcome::Protected(Box::new(masked)),
                Err(Failure::Gate2) => report::Outcome::Gate2Marker,
                Err(Failure::Guard) => report::Outcome::ActorError,
                Err(Failure::Unverified) => report::Outcome::NoAlias,
                Err(error) => return Err(error),
            }
        }
    };
    Ok(report::Trial {
        outcome,
        residual,
        pixels,
        tiles,
    })
}
