//! Unit, regression, and adversarial control tests for dense-form OCR crop cleaning,
//! wide-line CTC width preservation, context-aware blocked-line verification, and
//! fail-closed opaque masking on session `ProxyError::ResidualPii`.

use crate::{
    Failure, Result,
    domain::{
        deskew::DeskewTransform,
        image_buf::{Rect, RgbImageBuf},
        ocr_dbnet::{clean_ocr_line_crop, rec_preprocess_bgr},
        ocr_post::{OcrDocument, OcrGateConfig, OcrVerdict, assemble_and_assess},
        pdf_audit::{
            ApprovedSafeLine, EmittedPageVerifyInput, MaskPixelAudit,
            tally_emitted_pdf_verification, text_contains_blocked_context_needle,
            verify_mask_boxes_pixels,
        },
        visual_vault::{RedactionRegion, TextStyle, apply_opaque_mask, draw_text_clipped},
    },
    shell::{
        live_gate::{GuardedLineOutcome, guard_document_lines},
        ocr_orient::{AxisDPageTelemetry, OrientedPageScan},
        ort_ocr::OcrTimings,
        visual_pipeline::{
            ScanRedactionPlan, VisualAliasCounters, build_line_regions_and_aliases,
            build_scan_redaction_plan,
        },
        w4_mobile_eval::W4_FIXTURE_ALIAS_EPOCH,
    },
};
use ab_glyph::FontRef;
use broxy_proxy::{GATE2_PROTOCOL_VERSION, Gate2Request};
use serde_json::json;
use std::{
    fs,
    io::{Read, Write},
    os::unix::{
        fs::PermissionsExt,
        net::{UnixListener, UnixStream},
    },
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

fn load_sans() -> Result<Vec<u8>> {
    fs::read("/usr/share/fonts/truetype/LiberationSans-Regular.ttf").map_err(|_| Failure::Oracle)
}

fn count_dark_pixels(img: &RgbImageBuf) -> usize {
    let mut count = 0_usize;
    for y in 0..img.height {
        for x in 0..img.width {
            if img
                .get_pixel(x, y)
                .is_some_and(|[r, g, b]| r < 200 || g < 200 || b < 200)
            {
                count = count.saturating_add(1);
            }
        }
    }
    count
}

fn make_doc(entries: Vec<(Rect, &str)>) -> Result<OcrDocument> {
    let raw = entries
        .into_iter()
        .map(|(r, t)| (r, t.to_owned(), 0.98_f32, 0.92_f32))
        .collect();
    match assemble_and_assess(raw, 120.0, OcrGateConfig::default()) {
        OcrVerdict::Readable(doc) => Ok(doc),
        OcrVerdict::FailClosed(_) => Err(Failure::Ocr),
    }
}

#[test]
fn dense_crop_cleaner_removes_border_rules_and_edge_bleed_while_preserving_clean_and_diacritics()
-> Result<()> {
    // 1. Clean single-line crop (with interior diacritic dots) passes through byte-identical.
    let mut clean = RgbImageBuf::new(120, 24, [255, 255, 255])?;
    clean.fill_rect(Rect::new(22, 4, 2, 2)?, [20, 20, 20]);
    clean.fill_rect(Rect::new(26, 4, 2, 2)?, [20, 20, 20]);
    clean.fill_rect(Rect::new(10, 8, 8, 11)?, [20, 20, 20]);
    clean.fill_rect(Rect::new(22, 8, 8, 11)?, [20, 20, 20]);
    clean.fill_rect(Rect::new(36, 8, 8, 11)?, [20, 20, 20]);
    assert_eq!(clean_ocr_line_crop(&clean), clean);

    // 2. Narrow single-cell box (w < 40) stays untouched even with a top table border.
    let mut narrow_cell = RgbImageBuf::new(34, 26, [255, 255, 255])?;
    narrow_cell.fill_rect(Rect::new(0, 1, 34, 2)?, [15, 15, 15]);
    narrow_cell.fill_rect(Rect::new(10, 9, 4, 11)?, [15, 15, 15]);
    narrow_cell.fill_rect(Rect::new(18, 9, 4, 11)?, [15, 15, 15]);
    assert_eq!(clean_ocr_line_crop(&narrow_cell), narrow_cell);

    // 3. Dense-form crop with top horizontal rule + top-edge neighbor bleed + interior diacritic:
    //    strips ONLY the rule and edge bleed, preserves main text AND interior diacritic.
    let mut dense = RgbImageBuf::new(160, 26, [255, 255, 255])?;
    dense.fill_rect(Rect::new(15, 0, 14, 3)?, [25, 25, 25]);
    dense.fill_rect(Rect::new(50, 0, 12, 3)?, [25, 25, 25]);
    dense.fill_rect(Rect::new(0, 4, 160, 2)?, [10, 10, 10]);
    dense.fill_rect(Rect::new(24, 8, 6, 2)?, [20, 20, 20]);
    for x in [12_u32, 24, 38, 52, 70, 90, 115] {
        dense.fill_rect(Rect::new(x, 11, 7, 11)?, [20, 20, 20]);
    }
    let cleaned = clean_ocr_line_crop(&dense);
    assert_ne!(cleaned, dense);
    let expected_kept_ink = 6 * 2 + 7 * 7 * 11;
    assert_eq!(count_dark_pixels(&cleaned), expected_kept_ink);

    // 4. Adversarial control: a full-height second text line touching y=0 (bh * 2 > main_h)
    //    MUST NOT be dropped, so merged two-line PII crops never silently lose a PII line.
    let mut merged_two_lines = RgbImageBuf::new(180, 28, [255, 255, 255])?;
    for x in [10_u32, 24, 40, 56, 72] {
        merged_two_lines.fill_rect(Rect::new(x, 0, 8, 10)?, [20, 20, 20]);
        merged_two_lines.fill_rect(Rect::new(x, 14, 8, 11)?, [20, 20, 20]);
    }
    assert_eq!(clean_ocr_line_crop(&merged_two_lines), merged_two_lines);
    Ok(())
}

#[test]
fn wide_dense_form_crop_preserves_ctc_width_and_real_pii_under_rule_stays_masked() -> Result<()> {
    let wide = RgbImageBuf::new(914, 23, [255, 255, 255])?;
    let (_tensor_wide, w_wide) = rec_preprocess_bgr(&wide, 48, 2048)?;
    assert!(w_wide > 1800 && w_wide <= 2048);
    let normal = RgbImageBuf::new(240, 24, [255, 255, 255])?;
    let (_tensor_norm, w_norm) = rec_preprocess_bgr(&normal, 48, 2048)?;
    assert_eq!(w_norm, 480);

    // Adversarial control: real PII rendered right under a dense horizontal form rule + top bleed
    // retains its full text ink after `clean_ocr_line_crop` AND masks with 0 failed boxes.
    let ttf = load_sans()?;
    let font = FontRef::try_from_slice(&ttf).map_err(|_| Failure::Oracle)?;
    let mut page = RgbImageBuf::new(820, 120, [255, 255, 255])?;
    let line_box = Rect::new(20, 20, 760, 42)?;
    page.fill_rect(Rect::new(40, 20, 90, 3)?, [25, 25, 25]);
    page.fill_rect(Rect::new(20, 26, 760, 2)?, [10, 10, 10]);
    draw_text_clipped(
        &mut page,
        &font,
        28,
        32,
        "Заявитель: Дима СНИЛС 901-234-560 12",
        TextStyle {
            px_size: 22.0,
            clip: line_box,
            color: [15, 15, 15],
        },
    );
    let crop = page.crop(line_box)?;
    let cleaned = clean_ocr_line_crop(&crop);
    assert!(count_dark_pixels(&cleaned) > 600);
    for y in 0..cleaned.height {
        let dark_in_row = (0..cleaned.width)
            .filter(|&x| cleaned.get_pixel(x, y).is_some_and(|[r, _, _]| r < 200))
            .count();
        assert!(dark_in_row < 500, "horizontal rule survived at row {y}");
    }

    let report = apply_opaque_mask(
        &mut page,
        &[RedactionRegion {
            bbox: line_box,
            placeholder: "[Ve804000020261224_1]".to_owned(),
            original_text: "Заявитель: Дима СНИЛС 901-234-560 12".to_owned(),
        }],
        &ttf,
    )?;
    let px_audit = verify_mask_boxes_pixels(&page, page.width, page.height, &report.boxes);
    assert_eq!(px_audit.checked_boxes, 1);
    assert_eq!(px_audit.failed_boxes, 0);
    Ok(())
}

struct DenseContextFixture {
    addr_box: Rect,
    ship_box: Rect,
    recv_box: Rect,
    masked_boxes: Vec<Rect>,
    plan: ScanRedactionPlan,
}

fn build_dense_context_fixture() -> Result<DenseContextFixture> {
    let addr_box = Rect::new(156, 107, 46, 23)?;
    let ship_box = Rect::new(155, 142, 175, 22)?;
    let recv_box = Rect::new(155, 158, 168, 22)?;
    let fio1_box = Rect::new(556, 586, 50, 20)?;
    let fio2_box = Rect::new(1126, 586, 50, 20)?;
    let pii_box = Rect::new(40, 300, 320, 30)?;

    let scan = OrientedPageScan {
        image: RgbImageBuf::new(1200, 800, [255, 255, 255])?,
        rotation_deg: 0,
        ocr_doc: make_doc(vec![
            (addr_box, "Адрес"),
            (ship_box, "Грузоотправитель и его адрес"),
            (recv_box, "Грузополучатель и его адрес"),
            (fio1_box, "(ФИО)"),
            (fio2_box, "(ФиО)"),
            (pii_box, "Ответственный: Дима"),
        ])?,
        ocr_time: OcrTimings::default(),
        barcodes: Vec::new(),
        faces: Vec::new(),
        stamps_sigs_nn: Vec::new(),
        residual_graphics: Vec::new(),
        dinov2: None,
        axis_d: AxisDPageTelemetry {
            orient_cls_ns: 0,
            orient_cls_conf: None,
            orient_fast_path: false,
            orient_attempts: 1,
            illum_ns: 0,
            illum_applied: false,
            deskew_ns: 0,
            skew_deg: 0.0,
            deskew_applied: false,
            chromatic_pixels_suppressed: 0,
            deskew_transform: DeskewTransform::identity(1200, 800),
        },
    };
    let outcomes = vec![
        GuardedLineOutcome {
            redacted: true,
            blocked_fail_closed: true,
            redacted_spans: vec!["Адрес".to_owned()],
            ..GuardedLineOutcome::default()
        },
        GuardedLineOutcome::default(),
        GuardedLineOutcome::default(),
        GuardedLineOutcome {
            redacted: true,
            blocked_fail_closed: true,
            redacted_spans: vec!["(ФИО)".to_owned()],
            ..GuardedLineOutcome::default()
        },
        GuardedLineOutcome {
            redacted: true,
            blocked_fail_closed: true,
            redacted_spans: vec!["(ФиО)".to_owned()],
            ..GuardedLineOutcome::default()
        },
        GuardedLineOutcome {
            redacted: true,
            entity_tags: vec!["ФизЛицо".to_owned()],
            redacted_spans: vec!["Дима".to_owned()],
            ..GuardedLineOutcome::default()
        },
    ];
    let mut aliases = Vec::new();
    let mut counters = VisualAliasCounters::with_epoch(W4_FIXTURE_ALIAS_EPOCH);
    let plan = build_scan_redaction_plan(&scan, &outcomes, 6, &mut aliases, &mut counters);
    Ok(DenseContextFixture {
        addr_box,
        ship_box,
        recv_box,
        masked_boxes: vec![addr_box, fio1_box, fio2_box, pii_box],
        plan,
    })
}

#[test]
fn blocked_context_verification_allows_pass1_approved_safe_phrases_but_blocks_all_leaks()
-> Result<()> {
    let fx = build_dense_context_fixture()?;
    assert_eq!(fx.plan.sensitive_needles, vec!["Дима"]);
    assert_eq!(fx.plan.blocked_context_needles, vec!["Адрес", "(ФИО)"]);
    assert_eq!(fx.plan.approved_safe_lines.len(), 2);

    let ok_pix = MaskPixelAudit {
        checked_boxes: 4,
        failed_boxes: 0,
        max_unlabeled_variance: 1.0,
        min_dark_fraction: 1.0,
    };
    let clean_emitted = make_doc(vec![
        (fx.ship_box, "Грузоотправитель и его адрес"),
        (fx.recv_box, "Грузополучатель и его адрес"),
    ])?;
    let rep_ok = tally_emitted_pdf_verification(
        &[EmittedPageVerifyInput {
            expectation_present: true,
            verdict: OcrVerdict::Readable(clean_emitted),
            needles: fx.plan.sensitive_needles.clone(),
            blocked_context_needles: fx.plan.blocked_context_needles.clone(),
            mapped_redacted_boxes: fx.masked_boxes.clone(),
            mapped_safe_lines: fx.plan.approved_safe_lines.clone(),
            pixel_audit: ok_pix,
            faces_after: 0,
            barcodes_after: 0,
        }],
        1,
    );
    assert_eq!(rep_ok.text_leaks, Some(0));
    assert!(rep_ok.all_pages_verified);

    // Adversarial control A: real PII "Дима" appearing anywhere (even inside an "approved" line!)
    // ALWAYS fails closed because real PII lives in strict `needles`.
    let pii_leak_doc = make_doc(vec![
        (fx.ship_box, "Грузоотправитель и его адрес"),
        (fx.recv_box, "Ответственный сотрудник Дима"),
    ])?;
    let mut pii_safe = fx.plan.approved_safe_lines.clone();
    pii_safe.push(ApprovedSafeLine {
        bbox: fx.recv_box,
        text: "Ответственный сотрудник Дима".to_owned(),
    });
    let rep_pii = tally_emitted_pdf_verification(
        &[EmittedPageVerifyInput {
            expectation_present: true,
            verdict: OcrVerdict::Readable(pii_leak_doc),
            needles: fx.plan.sensitive_needles.clone(),
            blocked_context_needles: fx.plan.blocked_context_needles.clone(),
            mapped_redacted_boxes: fx.masked_boxes.clone(),
            mapped_safe_lines: pii_safe,
            pixel_audit: ok_pix,
            faces_after: 0,
            barcodes_after: 0,
        }],
        1,
    );
    assert_eq!(rep_pii.text_leaks, Some(1));
    assert!(!rep_pii.all_pages_verified);

    assert_blocked_context_adversarial_controls(&fx)
}

fn assert_blocked_context_adversarial_controls(fx: &DenseContextFixture) -> Result<()> {
    // Control B: blocked needle leaking inside a masked box fails closed.
    let in_mask_doc = make_doc(vec![(fx.addr_box, "Адрес")])?;
    assert!(text_contains_blocked_context_needle(
        &in_mask_doc,
        "Адрес",
        &fx.masked_boxes,
        &fx.plan.approved_safe_lines,
    ));

    // Control C: tampered text inside a previously-safe bbox fails closed.
    let tampered_doc = make_doc(vec![(fx.recv_box, "Адрес: Петров")])?;
    assert!(text_contains_blocked_context_needle(
        &tampered_doc,
        "Адрес",
        &fx.masked_boxes,
        &fx.plan.approved_safe_lines,
    ));

    // Control D: Pass-1 misread "(Фо.)" revealed as "(ФиО)" on Pass 2 fails closed.
    let revealed_box = Rect::new(1045, 753, 56, 24)?;
    let revealed_doc = make_doc(vec![(revealed_box, "(ФиО)")])?;
    assert!(text_contains_blocked_context_needle(
        &revealed_doc,
        "(ФИО)",
        &fx.masked_boxes,
        &[ApprovedSafeLine {
            bbox: revealed_box,
            text: "(Фо.)".to_owned(),
        }],
    ));

    // Control E: standalone identical copy of blocked line fails closed even if listed as safe.
    let dup_box = Rect::new(400, 400, 60, 22)?;
    let dup_doc = make_doc(vec![(dup_box, "Адрес")])?;
    assert!(text_contains_blocked_context_needle(
        &dup_doc,
        "Адрес",
        &fx.masked_boxes,
        &[ApprovedSafeLine {
            bbox: dup_box,
            text: "Адрес".to_owned(),
        }],
    ));
    Ok(())
}

fn handle_mock_residual_conn(stream: &mut UnixStream) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw)?;
    let Ok(req) = serde_json::from_slice::<Gate2Request>(&raw) else {
        return Ok(());
    };
    let reply = if req.text == "Ответственный: Дима" {
        let a = "Ответственный";
        let b = "Дима";
        let b_pos = req.text.find(b).unwrap_or(0);
        json!({
            "protocol": GATE2_PROTOCOL_VERSION,
            "request_id": req.request_id,
            "verdict": "sensitive",
            "spans": [
                {"start_byte": 0, "end_byte": a.len(), "text": a, "kind": "person"},
                {"start_byte": b_pos, "end_byte": b_pos + b.len(), "text": b, "kind": "person"},
            ],
        })
    } else {
        json!({
            "protocol": GATE2_PROTOCOL_VERSION,
            "request_id": req.request_id,
            "verdict": "safe",
            "spans": [],
        })
    };
    if let Ok(wire) = serde_json::to_string(&reply) {
        stream.write_all(wire.as_bytes())?;
        stream.write_all(b"\n")?;
        stream.flush()?;
    }
    Ok(())
}

#[test]
fn residual_pii_error_blocks_subsequent_line_opaquely_without_aborting_page() -> Result<()> {
    let dir = std::env::temp_dir().join(format!("rp{:x}", std::process::id()));
    if dir.exists() {
        fs::remove_dir_all(&dir).map_err(|_| Failure::Export)?;
    }
    fs::create_dir_all(&dir).map_err(|_| Failure::Export)?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).map_err(|_| Failure::Export)?;
    let sock = dir.join("g.s");
    let listener = UnixListener::bind(&sock).map_err(|_| Failure::Export)?;
    fs::set_permissions(&sock, fs::Permissions::from_mode(0o600)).map_err(|_| Failure::Export)?;
    listener
        .set_nonblocking(true)
        .map_err(|_| Failure::Export)?;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let srv = thread::spawn(move || {
        while !stop_bg.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    if handle_mock_residual_conn(&mut stream).is_err() {
                        // Peer closed early; keep serving.
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let input_lines = vec![
        "Ответственный: Дима".to_owned(),
        "Ответственный за правильность оформления факта хозяйственной жизни".to_owned(),
    ];
    let outcome = guard_document_lines(&sock, &input_lines)?;
    stop.store(true, Ordering::SeqCst);
    if UnixStream::connect(&sock).is_ok() {
        // Woke listener cleanly.
    }
    if srv.join().is_err() {
        return Err(Failure::Guard);
    }
    fs::remove_dir_all(&dir).map_err(|_| Failure::Export)?;

    assert_eq!(outcome.total_lines, 2);
    assert_eq!(outcome.redacted_lines, 2);
    assert_eq!(outcome.blocked_lines, 1);
    let line0 = outcome.per_line.first().ok_or(Failure::Guard)?;
    let line1 = outcome.per_line.get(1).ok_or(Failure::Guard)?;
    assert!(line0.redacted && !line0.blocked_fail_closed);
    assert!(line1.redacted && line1.blocked_fail_closed);

    let doc = make_doc(vec![
        (Rect::new(20, 20, 260, 28)?, "Ответственный: Дима"),
        (
            Rect::new(20, 80, 500, 28)?,
            "Ответственный за правильность оформления факта хозяйственной жизни",
        ),
    ])?;
    let mut aliases = Vec::new();
    let mut counters = VisualAliasCounters::with_epoch(W4_FIXTURE_ALIAS_EPOCH);
    let (regions, _needles) =
        build_line_regions_and_aliases(&doc.lines, &outcome.per_line, 2, &mut aliases, &mut counters);
    assert_eq!(regions.len(), 2);
    assert_eq!(
        regions.get(1).map(|r| r.placeholder.as_str()),
        Some("[BLOCKED_1]")
    );
    assert_eq!(aliases.len(), 1);
    Ok(())
}
