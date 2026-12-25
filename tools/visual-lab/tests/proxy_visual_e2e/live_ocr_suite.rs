//! Live ONNX OCR read-back of `[V<16hex>_n]` from emitted PNG & PDF pixels, plus direct
//! `verify_emitted_pdf_bytes` proof for missing page expectations and unconditional barcode checks.

use std::{
    error::Error,
    fs,
    path::{Path, PathBuf},
};

use ab_glyph::FontRef;
use visual_lab::{
    domain::{
        image_buf::{Rect, RgbImageBuf},
        ocr_post::{OcrGateConfig, OcrVerdict},
        pdf_audit::verify_mask_boxes_pixels,
        visual_vault::{
            BoxLabelStatus, RedactionRegion, RenderedMaskBox, TextStyle, apply_opaque_mask,
            draw_text_clipped,
        },
    },
    shell::{
        barcode_io::encode_qr_rgb,
        ort_ocr::{OnnxOcrEngine, init_ort_env},
        ort_vision::OnnxVisionGuard,
        pdf_cdr::{StreamingPdfCdrBuilder, rasterize_pdf},
        raster_clean::encode_clean_png,
        visual_pipeline::{PageRedactionExpectation, PdfVerifySpec, verify_emitted_pdf_bytes},
        w3_metrics::{SHA_DET_V5, SHA_REC_V5_ONNX, SHA_REC_V5_YML, SHA_YUNET, pinned},
    },
};

use super::{TestResult, helpers::load_fonts};

/// Loads the independent downstream OCR verifier (`PP-OCRv5_det` + `PP-OCRv5_eslav_rec`, distinct
/// from `serve-visual`'s `PP-OCRv6_small_cyr_rec` weights) to verify emitted PNG & PDF pixels.
pub fn load_ocr_engine(
    env: &ort::environment::Environment,
    models_dir: &Path,
) -> Result<OnnxOcrEngine, Box<dyn Error>> {
    Ok(OnnxOcrEngine::load(
        env,
        &pinned(&models_dir.join("ppocrv5_det/inference.onnx"), SHA_DET_V5),
        &pinned(
            &models_dir.join("ppocrv5_eslav_rec/inference.onnx"),
            SHA_REC_V5_ONNX,
        ),
        &pinned(
            &models_dir.join("ppocrv5_eslav_rec/inference.yml"),
            SHA_REC_V5_YML,
        ),
        640,
        4,
    )?)
}

pub fn ocr_read_open(ocr: &mut OnnxOcrEngine, img: &RgbImageBuf) -> Result<String, Box<dyn Error>> {
    let open = OcrGateConfig {
        min_median_conf: 0.0,
        min_line_conf: 0.0,
        min_char_conf: 0.0,
        max_low_conf_ratio: 1.0,
        min_sharpness: 0.0,
    };
    let (verdict, _) = ocr.run_page(img, open)?;
    let OcrVerdict::Readable(doc) = verdict else {
        return Err("OCR unreadable".into());
    };
    Ok(doc.full_text)
}

pub fn run_live_ocr_placeholder_and_pdf_verify() -> TestResult {
    let models_dir = PathBuf::from(std::env::var("VISUAL_E2E_MODELS_DIR")?);
    let runtime = PathBuf::from(std::env::var("VISUAL_E2E_RUNTIME")?);
    let env = init_ort_env(&runtime)?;
    let mut ocr = load_ocr_engine(&env, &models_dir)?;

    let fonts = load_fonts()?;
    let ttf = fs::read("/usr/share/fonts/truetype/LiberationMono-Regular.ttf")?;
    let font = FontRef::try_from_slice(&fonts.sans).map_err(|_| "bad font")?;
    let tag1 = "[Vabcd0123456789ef_1]";
    let mut page = RgbImageBuf::new(1000, 600, [255, 255, 255])?;
    let clip = Rect::new(0, 0, 1000, 600)?;
    draw_text_clipped(
        &mut page,
        &font,
        60,
        60,
        "Документ сверки реквизитов",
        TextStyle {
            px_size: 28.0,
            clip,
            color: [15, 15, 15],
        },
    );
    let report = apply_opaque_mask(
        &mut page,
        &[
            RedactionRegion {
                bbox: Rect::new(60, 150, 460, 44)?,
                placeholder: tag1.to_owned(),
                original_text: "ИНН 9901234561".to_owned(),
            },
            RedactionRegion {
                bbox: Rect::new(60, 260, 6, 30)?,
                placeholder: "[Vabcd0123456789ef_2]".to_owned(),
                original_text: "Ким".to_owned(),
            },
            RedactionRegion {
                bbox: Rect::new(120, 260, 60, 30)?,
                placeholder: "[Vabcd0123456789ef_3]".to_owned(),
                original_text: "Яна".to_owned(),
            },
        ],
        &ttf,
    )?;
    assert_eq!(report.unrecoverable_placeholders.len(), 2);
    assert_eq!(
        report
            .boxes
            .iter()
            .filter(|b| b.status == BoxLabelStatus::Legible)
            .count(),
        1
    );

    let png = encode_clean_png(&page)?;
    let rgb = image::load_from_memory(&png)?.to_rgb8();
    let png_buf = RgbImageBuf::from_raw(rgb.width(), rgb.height(), rgb.into_raw())?;
    let png_text = ocr_read_open(&mut ocr, &png_buf)?;
    assert!(
        png_text.contains(tag1),
        "actual OCR did not read exact {tag1} from emitted PNG pixels; got: {png_text:?}"
    );
    assert_eq!(
        verify_mask_boxes_pixels(&png_buf, page.width, page.height, &report.boxes).failed_boxes,
        0
    );

    let mut builder = StreamingPdfCdrBuilder::new();
    builder.append_page(&page)?;
    let cdr_pdf = builder.finish()?;
    let pdf_pages = rasterize_pdf(&cdr_pdf, 2.0)?;
    let rpage = pdf_pages.first().ok_or("missing rendered pdf page")?;
    let pdf_text = ocr_read_open(&mut ocr, rpage)?;
    assert!(
        pdf_text.contains(tag1),
        "actual OCR did not read exact {tag1} from emitted PDF pixels; got: {pdf_text:?}"
    );
    assert_eq!(
        verify_mask_boxes_pixels(rpage, page.width, page.height, &report.boxes).failed_boxes,
        0
    );
    assert_pdf_verify_missing_expectation_and_unconditional_barcode(
        &env,
        &models_dir,
        &mut ocr,
        &cdr_pdf,
        &page,
        &report.boxes,
    )
}

fn assert_pdf_verify_missing_expectation_and_unconditional_barcode(
    env: &ort::environment::Environment,
    models_dir: &Path,
    ocr: &mut OnnxOcrEngine,
    cdr_pdf: &[u8],
    page: &RgbImageBuf,
    rendered_boxes: &[RenderedMaskBox],
) -> TestResult {
    let yunet = pinned(
        &models_dir.join("yunet/face_detection_yunet_2023mar.onnx"),
        SHA_YUNET,
    );
    let mut vision = OnnxVisionGuard::load(env, &yunet, None, 4)?;
    // 1. Missing page expectations MUST fail closed (never silently report 0 leaks!).
    let missing_rep = verify_emitted_pdf_bytes(
        cdr_pdf,
        &PdfVerifySpec {
            expected_pages: 1,
            max_pages: 16,
            render_scale: 2.0,
            pages: Vec::new(),
            extra_canaries: Vec::new(),
        },
        ocr,
        &mut vision,
    )?;
    assert!(!missing_rep.all_pages_verified);
    assert_eq!(missing_rep.missing_expectations, 1);
    assert_eq!(missing_rep.text_leaks, None);

    // 2. Complete expectations on the clean CDR PDF pass unconditionally.
    let ok_rep = verify_emitted_pdf_bytes(
        cdr_pdf,
        &PdfVerifySpec {
            expected_pages: 1,
            max_pages: 16,
            render_scale: 2.0,
            pages: vec![PageRedactionExpectation {
                masked_width: page.width,
                masked_height: page.height,
                rendered_boxes: rendered_boxes.to_vec(),
                sensitive_needles: vec!["9901234561".to_owned(), "Ким".to_owned()],
                blocked_context_needles: Vec::new(),
                approved_safe_lines: Vec::new(),
            }],
            extra_canaries: Vec::new(),
        },
        ocr,
        &mut vision,
    )?;
    assert!(ok_rep.all_pages_verified && ok_rep.faces_after == 0 && ok_rep.barcodes_after == 0);

    // 3. Unconditional barcode scan catches a live QR code on emitted PDF bytes without prior flag.
    let mut qr_page = page.clone();
    let qr = encode_qr_rgb("ST00012|Name=ООО Проверка|PayeeINN=7707083893", "utf-8", 220)?;
    qr_page.blit(680, 320, &qr);
    let mut qr_builder = StreamingPdfCdrBuilder::new();
    qr_builder.append_page(&qr_page)?;
    let qr_pdf = qr_builder.finish()?;
    let qr_rep = verify_emitted_pdf_bytes(
        &qr_pdf,
        &PdfVerifySpec {
            expected_pages: 1,
            max_pages: 16,
            render_scale: 2.0,
            pages: vec![PageRedactionExpectation {
                masked_width: qr_page.width,
                masked_height: qr_page.height,
                rendered_boxes: rendered_boxes.to_vec(),
                sensitive_needles: Vec::new(),
                blocked_context_needles: Vec::new(),
                approved_safe_lines: Vec::new(),
            }],
            extra_canaries: Vec::new(),
        },
        ocr,
        &mut vision,
    )?;
    assert!(!qr_rep.all_pages_verified && qr_rep.barcodes_after >= 1);
    Ok(())
}
