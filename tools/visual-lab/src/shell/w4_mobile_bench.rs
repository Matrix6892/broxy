//! Wave 4 Axis D CLI benchmark (`visual-lab w4-mobile-bench ...`):
//! strict BEFORE (W3.1 without Axis D) vs AFTER (Axis D enabled) comparison on CPU.

use super::{
    barcode_io::encode_qr_rgb,
    doc_ori_io::DocOrientationClassifier,
    ocr_orient::AxisDMode,
    ort_ocr::{OnnxOcrEngine, init_ort_env},
    ort_vision::OnnxVisionGuard,
    raster_clean::encode_clean_jpeg,
    w3_metrics::{
        SHA_DET_V5, SHA_REC_V6_ONNX, SHA_REC_V6_YML, SHA_RF_DETR, SHA_YUNET, pinned,
        read_vm_hwm_mib,
    },
    w4_mobile_eval::{MobileEvalEngines, eval_mobile_raster_doc},
    w4_pdf_eval::eval_multipage_5p_hostile_pdf,
};
use crate::{
    Failure, Result,
    domain::{
        image_buf::RgbImageBuf,
        synth_docs::{FontPack, SynthDocument, build_invoice_doc, synth_requisites},
        synth_mobile::{
            build_mobile_clean_tilted_shadow_offer, build_mobile_extreme_blur,
            build_mobile_shadow_crease_medical, build_mobile_stamp_over_digits_invoice,
            build_mobile_tilted_9deg_invoice, build_mobile_tilted_neg12_rot90,
        },
    },
};
use serde_json::{Value, json};
use std::path::PathBuf;

pub struct W4MobileArgs {
    pub socket: PathBuf,
    pub models_dir: PathBuf,
    pub doc_ori_model: PathBuf,
    pub runtime: PathBuf,
    pub threads: usize,
    pub run_rf_detr: bool,
}

pub fn parse_w4_args(mut input: impl Iterator<Item = std::ffi::OsString>) -> Result<W4MobileArgs> {
    let mut socket = None;
    let mut models_dir = None;
    let mut doc_ori_model = None;
    let mut runtime = None;
    let mut threads = 4_usize;
    let mut run_rf_detr = false;

    while let Some(flag) = input.next() {
        let key = flag.to_str().ok_or(Failure::Usage)?;
        match key {
            "--socket" => socket = Some(PathBuf::from(input.next().ok_or(Failure::Usage)?)),
            "--models-dir" => models_dir = Some(PathBuf::from(input.next().ok_or(Failure::Usage)?)),
            "--doc-ori-model" => {
                doc_ori_model = Some(PathBuf::from(input.next().ok_or(Failure::Usage)?))
            }
            "--runtime" => runtime = Some(PathBuf::from(input.next().ok_or(Failure::Usage)?)),
            "--threads" => threads = parse_usize(input.next(), 1, 12)?,
            "--with-rf-detr" => run_rf_detr = true,
            _ => return Err(Failure::Usage),
        }
    }
    Ok(W4MobileArgs {
        socket: socket.ok_or(Failure::Usage)?,
        models_dir: models_dir.ok_or(Failure::Usage)?,
        doc_ori_model: doc_ori_model.ok_or(Failure::Usage)?,
        runtime: runtime.ok_or(Failure::Usage)?,
        threads,
        run_rf_detr,
    })
}

fn parse_usize(raw: Option<std::ffi::OsString>, lo: usize, hi: usize) -> Result<usize> {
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

fn load_fonts() -> Result<FontPack> {
    Ok(FontPack {
        sans: std::fs::read("/usr/share/fonts/truetype/LiberationSans-Regular.ttf")
            .map_err(|_| Failure::Oracle)?,
        serif: std::fs::read("/usr/share/fonts/truetype/LiberationSerif-Regular.ttf")
            .map_err(|_| Failure::Oracle)?,
        mono_bold: std::fs::read("/usr/share/fonts/truetype/LiberationMono-Bold.ttf")
            .map_err(|_| Failure::Oracle)?,
    })
}

fn roundtrip_jpeg(img: &RgbImageBuf, quality: u8) -> Result<RgbImageBuf> {
    let bytes = encode_clean_jpeg(img, quality)?;
    let rgb = image::load_from_memory(&bytes)
        .map_err(|_| Failure::Ocr)?
        .to_rgb8();
    RgbImageBuf::from_raw(rgb.width(), rgb.height(), rgb.into_raw())
}

fn build_e8_raster_suite(fonts: &FontPack) -> Result<Vec<SynthDocument>> {
    let req = synth_requisites()?;
    let qr_payload = format!(
        "ST00012|Name=ООО Байкал-ПлатТест|PersonalAcc={}|BankName=АО ТестБанк|BIC={}|CorrespAcc={}|PayeeINN={}",
        req.rs, req.bik, req.ks, req.inn
    );
    let qr_utf8 = encode_qr_rgb(&qr_payload, "utf-8", 300)?;

    let mut tilted_9 = build_mobile_tilted_9deg_invoice(fonts)?;
    tilted_9.image = roundtrip_jpeg(&tilted_9.image, 50)?;
    let tilted_neg12_rot90 = build_mobile_tilted_neg12_rot90(fonts)?;
    let shadow_med = build_mobile_shadow_crease_medical(fonts)?;
    let stamp_inv = build_mobile_stamp_over_digits_invoice(fonts, &qr_utf8)?;
    let clean_offer = build_mobile_clean_tilted_shadow_offer(fonts)?;
    let mut blur_fc = build_mobile_extreme_blur(fonts)?;
    blur_fc.image = roundtrip_jpeg(&blur_fc.image, 35)?;

    Ok(vec![
        tilted_9,
        tilted_neg12_rot90,
        shadow_med,
        stamp_inv,
        clean_offer,
        blur_fc,
    ])
}

/// Runs strict BEFORE vs AFTER E8-mobile-photo + 0°/90°/180°/270° rotation + 5-page PDF benchmark.
pub fn run_w4_mobile_bench(args: &W4MobileArgs) -> Result<Value> {
    let fonts = load_fonts()?;
    let env = init_ort_env(&args.runtime)?;
    let m = &args.models_dir;

    let ocr = OnnxOcrEngine::load(
        &env,
        &pinned(&m.join("ppocrv5_det/inference.onnx"), SHA_DET_V5),
        &pinned(
            &m.join("ppocrv6_small_cyr_rec/inference.onnx"),
            SHA_REC_V6_ONNX,
        ),
        &pinned(
            &m.join("ppocrv6_small_cyr_rec/inference.yml"),
            SHA_REC_V6_YML,
        ),
        640,
        args.threads,
    )?;
    let rf_asset = pinned(&m.join("rf_detr_stamp/model.onnx"), SHA_RF_DETR);
    let vision = OnnxVisionGuard::load(
        &env,
        &pinned(
            &m.join("yunet/face_detection_yunet_2023mar.onnx"),
            SHA_YUNET,
        ),
        args.run_rf_detr.then_some(&rf_asset),
        args.threads,
    )?;
    let doc_ori = DocOrientationClassifier::load(&env, &args.doc_ori_model, args.threads)?;

    let e8_rasters = build_e8_raster_suite(&fonts)?;
    let clean_invoice = build_invoice_doc(&fonts)?;
    let rot_docs = build_rotation_probe_docs(&clean_invoice)?;

    let mut eng = MobileEvalEngines {
        ocr,
        vision,
        doc_ori: Some(doc_ori),
        socket: args.socket.clone(),
        ttf_sans: fonts.sans,
        run_rf_detr: args.run_rf_detr,
    };

    // Strict BEFORE (W3.1 baseline without Axis D) vs AFTER (Axis D enabled).
    let before = run_one_mode(&e8_rasters, &rot_docs, &mut eng, AxisDMode::Disabled)?;
    let after = run_one_mode(&e8_rasters, &rot_docs, &mut eng, AxisDMode::Enabled)?;

    Ok(json!({
        "schema": "visual-lab-w4-axis-d.v1",
        "threads": args.threads,
        "rf_detr_enabled": args.run_rf_detr,
        "before_w31": before,
        "after_axis_d": after,
        "peak_rss_vmhwm_mib": read_vm_hwm_mib(),
    }))
}

fn build_rotation_probe_docs(base: &SynthDocument) -> Result<Vec<SynthDocument>> {
    let mk = |name: &'static str, turns: u8| -> Result<SynthDocument> {
        Ok(SynthDocument {
            name,
            image: base.image.rotate_cw(turns)?,
            expected_lines: base.expected_lines.clone(),
            canaries: base.canaries.clone(),
            requisites_block: None,
            requisites_text: None,
        })
    };
    Ok(vec![
        mk("rot_probe_0deg", 0)?,
        mk("rot_probe_90cw", 1)?,
        mk("rot_probe_180deg", 2)?,
        mk("rot_probe_270cw", 3)?,
    ])
}

fn run_one_mode(
    e8_rasters: &[SynthDocument],
    rot_docs: &[SynthDocument],
    eng: &mut MobileEvalEngines,
    mode: AxisDMode,
) -> Result<Value> {
    let mut e8_rows = Vec::with_capacity(e8_rasters.len());
    let mut readable_ok = 0_usize;
    let mut readable_total = 0_usize;
    let mut blur_fail_closed = false;

    for doc in e8_rasters {
        let row = eval_mobile_raster_doc(doc, eng, mode)?;
        let status = row.get("status").and_then(Value::as_str).unwrap_or("");
        if doc.name == "extreme_unreadable_blur_fail_closed" {
            blur_fail_closed = status == "fail_closed";
        } else {
            readable_total = readable_total.saturating_add(1);
            if status == "readable" {
                readable_ok = readable_ok.saturating_add(1);
            }
        }
        e8_rows.push(row);
    }

    let mut rot_rows = Vec::with_capacity(rot_docs.len());
    for rdoc in rot_docs {
        rot_rows.push(eval_mobile_raster_doc(rdoc, eng, mode)?);
    }
    let pdf_5p = eval_multipage_5p_hostile_pdf(eng, mode)?;

    Ok(json!({
        "readable_mobile_success": {
            "passed": readable_ok,
            "total": readable_total,
            "rate": f64::from(u32::try_from(readable_ok).unwrap_or(0))
                / f64::from(u32::try_from(readable_total.max(1)).unwrap_or(1)),
        },
        "extreme_blur_fail_closed": blur_fail_closed,
        "e8_mobile_rasters": e8_rows,
        "rotation_probe_0_90_180_270": rot_rows,
        "multipage_5p_hostile_pdf": pdf_5p,
    }))
}
