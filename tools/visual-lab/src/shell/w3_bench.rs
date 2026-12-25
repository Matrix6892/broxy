//! Wave 3 CLI benchmark orchestrator (`visual-lab w3-bench ...`).

use super::{
    dinov2_io::Dinov2VisualGuard,
    ort_ocr::{OnnxOcrEngine, init_ort_env},
    ort_vision::OnnxVisionGuard,
    w3_extras::{build_barcode_scenarios, eval_exif_strip, eval_hostile_pdf_cdr},
    w3_metrics::{
        SHA_DET_V5, SHA_REC_V5_ONNX, SHA_REC_V5_YML, SHA_REC_V6_ONNX, SHA_REC_V6_TINY_ONNX,
        SHA_REC_V6_TINY_YML, SHA_REC_V6_YML, SHA_RF_DETR, SHA_YUNET, load_rgb_image, pinned,
        read_vm_hwm_mib, record_stage_times, run_ocr_ab, summarize_ms,
    },
    w3_orient_bench::run_orient_and_dinov2_suite,
    w3_scenarios::eval_standard_doc,
};
use crate::{
    Failure, Result,
    domain::synth_docs::{
        FontPack, SynthDocument, build_clean_public_doc, build_face_doc, build_invoice_doc,
        build_medical_doc, build_procedural_face,
    },
};
use ort::environment::Environment;
use serde_json::{Value, json};
use std::path::PathBuf;

pub struct W3Args {
    pub socket: PathBuf,
    pub models_dir: PathBuf,
    pub runtime: PathBuf,
    pub face_fixture: Option<PathBuf>,
    pub dinov2_model: Option<PathBuf>,
    pub out_dir: Option<PathBuf>,
    pub threads: usize,
    pub rounds: usize,
    pub run_rf_detr: bool,
}

pub fn parse_w3_args(mut input: impl Iterator<Item = std::ffi::OsString>) -> Result<W3Args> {
    let mut socket = None;
    let mut models_dir = None;
    let mut runtime = None;
    let mut face_fixture = None;
    let mut dinov2_model = None;
    let mut out_dir = None;
    let mut threads = 4_usize;
    let mut rounds = 3_usize;
    let mut run_rf_detr = true;

    while let Some(flag) = input.next() {
        let key = flag.to_str().ok_or(Failure::Usage)?;
        match key {
            "--socket" => socket = Some(PathBuf::from(input.next().ok_or(Failure::Usage)?)),
            "--models-dir" => models_dir = Some(PathBuf::from(input.next().ok_or(Failure::Usage)?)),
            "--runtime" => runtime = Some(PathBuf::from(input.next().ok_or(Failure::Usage)?)),
            "--face-fixture" => {
                face_fixture = Some(PathBuf::from(input.next().ok_or(Failure::Usage)?))
            }
            "--dinov2-model" => {
                dinov2_model = Some(PathBuf::from(input.next().ok_or(Failure::Usage)?))
            }
            "--out-dir" => out_dir = Some(PathBuf::from(input.next().ok_or(Failure::Usage)?)),
            "--threads" => threads = parse_bounded_usize(input.next(), 1, 12)?,
            "--rounds" => rounds = parse_bounded_usize(input.next(), 1, 20)?,
            "--no-rf-detr" => run_rf_detr = false,
            _ => return Err(Failure::Usage),
        }
    }
    Ok(W3Args {
        socket: socket.ok_or(Failure::Usage)?,
        models_dir: models_dir.ok_or(Failure::Usage)?,
        runtime: runtime.ok_or(Failure::Usage)?,
        face_fixture,
        dinov2_model,
        out_dir,
        threads,
        rounds,
        run_rf_detr,
    })
}

fn parse_bounded_usize(raw: Option<std::ffi::OsString>, lo: usize, hi: usize) -> Result<usize> {
    let val = raw
        .ok_or(Failure::Usage)?
        .to_str()
        .ok_or(Failure::Usage)?
        .parse::<usize>()
        .map_err(|_| Failure::Usage)?;
    if !(lo..=hi).contains(&val) {
        return Err(Failure::Usage);
    }
    Ok(val)
}

pub(super) struct CoreDocs {
    pub(super) invoice: SynthDocument,
    pub(super) barcodes_good: SynthDocument,
    pub(super) barcodes_corrupt: SynthDocument,
    pub(super) medical: SynthDocument,
    pub(super) proc_face: SynthDocument,
    pub(super) blurred: SynthDocument,
    pub(super) upside_down: SynthDocument,
    pub(super) clean_pub: SynthDocument,
    pub(super) synth_face: Option<SynthDocument>,
}

fn load_system_fonts() -> Result<FontPack> {
    Ok(FontPack {
        sans: std::fs::read("/usr/share/fonts/truetype/LiberationSans-Regular.ttf")
            .map_err(|_| Failure::Oracle)?,
        serif: std::fs::read("/usr/share/fonts/truetype/LiberationSerif-Regular.ttf")
            .map_err(|_| Failure::Oracle)?,
        mono_bold: std::fs::read("/usr/share/fonts/truetype/LiberationMono-Bold.ttf")
            .map_err(|_| Failure::Oracle)?,
    })
}

fn build_core_docs(fonts: &FontPack, face_fixture: Option<&PathBuf>) -> Result<CoreDocs> {
    let invoice = build_invoice_doc(fonts)?;
    let (barcodes_good, barcodes_corrupt) = build_barcode_scenarios(fonts)?;
    let medical = build_medical_doc(fonts)?;
    let clean_pub = build_clean_public_doc(fonts)?;
    let proc_face = build_face_doc(fonts, &build_procedural_face()?, "procedural_face_probe")?;
    let blurred = SynthDocument {
        name: "blurred_scan_fail_closed",
        image: invoice.image.box_blur(4)?,
        expected_lines: invoice.expected_lines.clone(),
        canaries: invoice.canaries.clone(),
        requisites_block: None,
        requisites_text: None,
    };
    let upside_down = SynthDocument {
        name: "upside_down_fail_closed",
        image: invoice.image.rotate_180()?,
        expected_lines: invoice.expected_lines.clone(),
        canaries: invoice.canaries.clone(),
        requisites_block: None,
        requisites_text: None,
    };
    let synth_face = match face_fixture {
        Some(path) => Some(build_face_doc(
            fonts,
            &load_rgb_image(path)?,
            "passport_face_synthetic",
        )?),
        None => None,
    };
    Ok(CoreDocs {
        invoice,
        barcodes_good,
        barcodes_corrupt,
        medical,
        proc_face,
        blurred,
        upside_down,
        clean_pub,
        synth_face,
    })
}

fn run_ocr_ab_suite(
    env: &Environment,
    args: &W3Args,
    docs: &CoreDocs,
) -> Result<(OnnxOcrEngine, Value)> {
    let m = &args.models_dir;
    let det_asset = pinned(&m.join("ppocrv5_det/inference.onnx"), SHA_DET_V5);
    let rec5_onnx = pinned(&m.join("ppocrv5_eslav_rec/inference.onnx"), SHA_REC_V5_ONNX);
    let rec5_yml = pinned(&m.join("ppocrv5_eslav_rec/inference.yml"), SHA_REC_V5_YML);
    let rec6_onnx = pinned(
        &m.join("ppocrv6_small_cyr_rec/inference.onnx"),
        SHA_REC_V6_ONNX,
    );
    let rec6_yml = pinned(
        &m.join("ppocrv6_small_cyr_rec/inference.yml"),
        SHA_REC_V6_YML,
    );
    let rec6t_onnx = pinned(
        &m.join("ppocrv6_tiny_cyr_rec/inference.onnx"),
        SHA_REC_V6_TINY_ONNX,
    );
    let rec6t_yml = pinned(
        &m.join("ppocrv6_tiny_cyr_rec/inference.yml"),
        SHA_REC_V6_TINY_YML,
    );

    let mut ocr = OnnxOcrEngine::load(env, &det_asset, &rec5_onnx, &rec5_yml, 640, args.threads)?;
    let ab_docs = [&docs.invoice, &docs.medical, &docs.clean_pub];
    let ab_v5 = run_ocr_ab("ppocrv5_eslav_mobile", &mut ocr, &ab_docs)?;

    ocr.swap_recognizer(env, &rec6t_onnx, &rec6t_yml, 640, args.threads)?;
    let ab_v6_tiny = run_ocr_ab("ppocrv6_tiny_cyrillic", &mut ocr, &ab_docs)?;

    ocr.swap_recognizer(env, &rec6_onnx, &rec6_yml, 640, args.threads)?;
    let ab_v6_small = run_ocr_ab("ppocrv6_small_cyrillic", &mut ocr, &ab_docs)?;

    let summary = json!({
        "ppocrv5_eslav_mobile": ab_v5,
        "ppocrv6_tiny_cyrillic": ab_v6_tiny,
        "ppocrv6_small_cyrillic": ab_v6_small,
        "selected": "ppocrv6_small_cyrillic",
    });
    Ok((ocr, summary))
}

pub fn run_w3_bench(args: &W3Args) -> Result<Value> {
    if let Some(dir) = &args.out_dir {
        std::fs::create_dir_all(dir).map_err(|_| Failure::Export)?;
    }
    let fonts = load_system_fonts()?;
    let docs = build_core_docs(&fonts, args.face_fixture.as_ref())?;
    let env = init_ort_env(&args.runtime)?;
    let (mut ocr, ocr_ab) = run_ocr_ab_suite(&env, args, &docs)?;

    let yunet_asset = pinned(
        &args
            .models_dir
            .join("yunet/face_detection_yunet_2023mar.onnx"),
        SHA_YUNET,
    );
    let rf_asset = pinned(
        &args.models_dir.join("rf_detr_stamp/model.onnx"),
        SHA_RF_DETR,
    );
    let mut vision = OnnxVisionGuard::load(
        &env,
        &yunet_asset,
        args.run_rf_detr.then_some(&rf_asset),
        args.threads,
    )?;

    let (final_scenarios, stage_latency) =
        run_benchmark_rounds(args, &docs, &fonts.sans, &mut ocr, &mut vision)?;
    let mut dinov2 = match &args.dinov2_model {
        Some(path) => Some(Dinov2VisualGuard::load(&env, path, args.threads)?),
        None => None,
    };
    let orient_and_dinov2 = run_orient_and_dinov2_suite(
        &docs,
        &mut ocr,
        &mut vision,
        dinov2.as_mut(),
        (&args.socket, &fonts.sans, args.run_rf_detr),
    )?;

    Ok(json!({
        "schema": "visual-lab-w3.v3",
        "threads": args.threads,
        "rounds": args.rounds,
        "rf_detr_enabled": args.run_rf_detr,
        "dinov2_enabled": dinov2.is_some(),
        "ocr_ab": ocr_ab,
        "stage_latency_ms": stage_latency,
        "scenarios": final_scenarios,
        "autorotate_and_dinov2": orient_and_dinov2,
        "peak_rss_vmhwm_mib": read_vm_hwm_mib(),
    }))
}

fn run_benchmark_rounds(
    args: &W3Args,
    docs: &CoreDocs,
    sans: &[u8],
    ocr: &mut OnnxOcrEngine,
    vision: &mut OnnxVisionGuard,
) -> Result<(Vec<Value>, Value)> {
    let mut buckets: Vec<(String, Vec<f64>)> = vec![
        ("ocr_det_ms".into(), Vec::new()),
        ("ocr_rec_ms".into(), Vec::new()),
        ("ocr_total_ms".into(), Vec::new()),
        ("barcodes_ms".into(), Vec::new()),
        ("yunet_ms".into(), Vec::new()),
        ("rf_detr_ms".into(), Vec::new()),
        ("residual_ms".into(), Vec::new()),
        ("gate1_gate2_ms".into(), Vec::new()),
        ("page_total_ms".into(), Vec::new()),
    ];
    let mut final_rows = Vec::new();
    for round in 0..args.rounds {
        let save_dir = (round + 1 == args.rounds)
            .then_some(args.out_dir.as_deref())
            .flatten();
        let mut rows = Vec::new();
        for doc in [
            &docs.invoice,
            &docs.barcodes_good,
            &docs.barcodes_corrupt,
            &docs.medical,
            &docs.proc_face,
            &docs.blurred,
            &docs.upside_down,
            &docs.clean_pub,
        ] {
            let row = eval_standard_doc(
                doc,
                ocr,
                vision,
                &args.socket,
                sans,
                args.run_rf_detr,
                save_dir,
            )?;
            record_stage_times(&row, &mut buckets);
            rows.push(row);
        }
        if let Some(ref fdoc) = docs.synth_face {
            let row = eval_standard_doc(
                fdoc,
                ocr,
                vision,
                &args.socket,
                sans,
                args.run_rf_detr,
                save_dir,
            )?;
            record_stage_times(&row, &mut buckets);
            rows.push(row);
        }
        rows.push(eval_exif_strip(&docs.invoice.image)?);
        rows.push(eval_hostile_pdf_cdr(sans, ocr, &args.socket, save_dir)?);
        if round + 1 == args.rounds {
            final_rows = rows;
        }
    }
    let mut percentiles = serde_json::Map::new();
    for (name, vals) in buckets {
        percentiles.insert(name, summarize_ms(vals));
    }
    Ok((final_rows, Value::Object(percentiles)))
}
