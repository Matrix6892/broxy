//! Regression tests for Track 1B visual-lab cleanup (A5 socket lifecycle & box width, B5/C5
//! unified mask/alias builder & unreadable PDF OCR counting, D2 pre-decode raster & PDF OOM guard).

use crate::{
    Failure, Result,
    domain::{
        deskew::DeskewTransform,
        image_buf::{Rect, RgbImageBuf},
        ocr_post::{
            OcrBlockReason, OcrDocument, OcrGateConfig, OcrLine, OcrVerdict, assemble_and_assess,
        },
        pdf_audit::tally_rebuilt_pdf_ocr,
        vision_post::{VisualDetection, VisualPiiKind},
        visual_vault::{
            BoxLabelStatus, MIN_LEGIBLE_LABEL_PX, RedactionRegion, apply_opaque_mask,
            fit_label_px_size, measure_text_width,
        },
    },
    shell::{
        live_gate::GuardedLineOutcome,
        ocr_orient::{AxisDPageTelemetry, OrientedPageScan},
        ort_ocr::OcrTimings,
        pdf_cdr::{StreamingPdfCdrBuilder, stream_pdf_pages, stream_pdf_pages_with_budget},
        raster_clean::{
            MAX_RASTER_DIM, MAX_RASTER_PIXELS, decode_raster_bounded, encode_clean_png,
            inspect_raster_dimensions,
        },
        visual_daemon::BoundUnixSocket,
        visual_pipeline::{
            VisualAliasCounters, build_scan_regions_and_aliases, prune_unrecoverable_aliases,
        },
        w4_mobile_eval::W4_FIXTURE_ALIAS_EPOCH,
    },
};
use ab_glyph::FontRef;
use lopdf::{Dictionary, Document, Object, Stream, xref::XrefType};
use std::{
    fs,
    os::unix::{
        fs::{MetadataExt, PermissionsExt, symlink},
        net::{UnixListener, UnixStream},
    },
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn fresh_private_dir(tag: &str) -> Result<PathBuf> {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "broxy-vis-t1b-{tag}-{}-{seq}",
        std::process::id()
    ));
    if dir.exists() {
        fs::remove_dir_all(&dir).map_err(|_| Failure::Export)?;
    }
    fs::create_dir_all(&dir).map_err(|_| Failure::Export)?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).map_err(|_| Failure::Export)?;
    Ok(dir)
}

fn load_sans() -> Result<Vec<u8>> {
    fs::read("/usr/share/fonts/truetype/LiberationSans-Regular.ttf").map_err(|_| Failure::Oracle)
}

/// Builds a minimal valid PNG header (8-byte sig + 25-byte IHDR + 12-byte IEND) with arbitrary
/// declared width/height and valid CRC32 so `image::ImageReader::into_dimensions()` reads it
/// cleanly without allocating any pixel buffer.
fn minimal_png_header(width: u32, height: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]);
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]); // 8-bit RGB, deflate, standard filter, non-interlaced
    push_png_chunk(&mut out, b"IHDR", &ihdr);
    push_png_chunk(&mut out, b"IDAT", &[0x78, 0x9c, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01]);
    push_png_chunk(&mut out, b"IEND", &[]);
    out
}

fn push_png_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    let len = u32::try_from(data.len()).unwrap_or(0);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let mut crc = 0xFFFF_FFFF_u32;
    for &b in kind.iter().chain(data.iter()) {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    out.extend_from_slice(&(!crc).to_be_bytes());
}

fn build_pdf_with_mediaboxes(boxes: &[(i64, i64)]) -> Result<Vec<u8>> {
    let mut doc = Document::with_version("1.4");
    doc.reference_table.cross_reference_type = XrefType::CrossReferenceTable;
    let pages_id = doc.new_object_id();
    let mut kids = Vec::with_capacity(boxes.len());
    for &(w, h) in boxes {
        let cid = doc.add_object(Object::Stream(Stream::new(
            Dictionary::new(),
            b"q Q".to_vec(),
        )));
        let mut page = Dictionary::new();
        page.set("Type", Object::Name(b"Page".to_vec()));
        page.set("Parent", Object::Reference(pages_id));
        page.set(
            "MediaBox",
            Object::Array(vec![0.into(), 0.into(), w.into(), h.into()]),
        );
        page.set("Contents", Object::Reference(cid));
        let pid = doc.add_object(Object::Dictionary(page));
        kids.push(Object::Reference(pid));
    }
    let count = i64::try_from(kids.len()).map_err(|_| Failure::Export)?;
    let mut pages = Dictionary::new();
    pages.set("Type", Object::Name(b"Pages".to_vec()));
    pages.set("Kids", Object::Array(kids));
    pages.set("Count", Object::Integer(count));
    doc.objects.insert(pages_id, Object::Dictionary(pages));
    let mut cat = Dictionary::new();
    cat.set("Type", Object::Name(b"Catalog".to_vec()));
    cat.set("Pages", Object::Reference(pages_id));
    let cat_id = doc.add_object(Object::Dictionary(cat));
    doc.trailer.set("Root", Object::Reference(cat_id));
    let mut out = Vec::new();
    doc.save_to(&mut out).map_err(|_| Failure::Export)?;
    Ok(out)
}

#[test]
fn a5_socket_lifecycle_enforces_parent_mode_flock_refuses_files_and_checks_inode() -> Result<()> {
    // 1. Non-0700 parent dirs (0o755, 0o300, 0o1700) MUST ALL fail closed.
    for bad_mode in [0o755_u32, 0o300_u32, 0o1700_u32] {
        let bad_dir = fresh_private_dir("badmode")?;
        fs::set_permissions(&bad_dir, fs::Permissions::from_mode(bad_mode))
            .map_err(|_| Failure::Export)?;
        assert_eq!(
            BoundUnixSocket::bind(&bad_dir.join("vis.sock")).err(),
            Some(Failure::Export),
            "parent mode {bad_mode:#o} MUST fail closed"
        );
        fs::set_permissions(&bad_dir, fs::Permissions::from_mode(0o700))
            .map_err(|_| Failure::Export)?;
        fs::remove_dir_all(&bad_dir).map_err(|_| Failure::Export)?;
    }

    let dir = fresh_private_dir("sock")?;

    // 2. Existing regular file at socket path MUST fail closed and NEVER be unlinked.
    let reg_path = dir.join("regular.sock");
    fs::write(&reg_path, b"KEEP_ME_INTACT").map_err(|_| Failure::Export)?;
    assert_eq!(BoundUnixSocket::bind(&reg_path).err(), Some(Failure::Export));
    assert_eq!(
        fs::read(&reg_path).map_err(|_| Failure::Export)?,
        b"KEEP_ME_INTACT"
    );

    // 3. Existing symlink at socket path OR at sibling `<socket>.lock` MUST fail closed via
    //    `O_NOFOLLOW` and NEVER touch or unlink target!
    let link_path = dir.join("sym.sock");
    symlink(&reg_path, &link_path).map_err(|_| Failure::Export)?;
    assert_eq!(
        BoundUnixSocket::bind(&link_path).err(),
        Some(Failure::Export)
    );
    assert!(
        fs::symlink_metadata(&link_path)
            .map_err(|_| Failure::Export)?
            .file_type()
            .is_symlink()
    );
    let lock_sym_sock = dir.join("locksym.sock");
    let lock_sym_path = dir.join("locksym.sock.lock");
    symlink(&reg_path, &lock_sym_path).map_err(|_| Failure::Export)?;
    assert_eq!(
        BoundUnixSocket::bind(&lock_sym_sock).err(),
        Some(Failure::Export)
    );
    assert_eq!(
        fs::read(&reg_path).map_err(|_| Failure::Export)?,
        b"KEEP_ME_INTACT"
    );
    // Pre-existing `.lock` with loose mode 0o644 MUST also fail closed.
    let loose_lock_sock = dir.join("looselock.sock");
    let loose_lock_path = dir.join("looselock.sock.lock");
    fs::write(&loose_lock_path, b"").map_err(|_| Failure::Export)?;
    fs::set_permissions(&loose_lock_path, fs::Permissions::from_mode(0o644))
        .map_err(|_| Failure::Export)?;
    assert_eq!(
        BoundUnixSocket::bind(&loose_lock_sock).err(),
        Some(Failure::Export)
    );

    // 4. Exclusive lock blocks second daemon while first stays live and connectable.
    let sock_path = dir.join("visual.sock");
    let first = BoundUnixSocket::bind(&sock_path)?;
    let sock_meta = fs::symlink_metadata(&sock_path).map_err(|_| Failure::Export)?;
    assert_eq!(sock_meta.mode() & 0o777, 0o600);
    assert_eq!(
        first.bound_inode(),
        (sock_meta.dev(), sock_meta.ino())
    );
    assert_eq!(
        BoundUnixSocket::bind(&sock_path).err(),
        Some(Failure::Export)
    );
    assert!(UnixStream::connect(&sock_path).is_ok());

    // Normal drop unlinks our exact bound socket inode.
    drop(first);
    assert!(fs::symlink_metadata(&sock_path).is_err());

    // 5. Stale socket (dead listener left behind) owned by us IS recovered cleanly.
    {
        let raw_listener = UnixListener::bind(&sock_path).map_err(|_| Failure::Export)?;
        // While raw_listener is live (even without lockfile), BoundUnixSocket MUST fail closed!
        assert_eq!(
            BoundUnixSocket::bind(&sock_path).err(),
            Some(Failure::Export)
        );
        drop(raw_listener);
    }
    assert!(fs::symlink_metadata(&sock_path).is_ok());
    let recovered = BoundUnixSocket::bind(&sock_path)?;
    assert!(UnixStream::connect(&sock_path).is_ok());
    drop(recovered);

    // 6. Inode-pinned shutdown: if socket path is replaced by a different inode, dropping
    //    the original guard MUST NOT unlink the replacement!
    let swapped = BoundUnixSocket::bind(&sock_path)?;
    let moved_aside = dir.join("moved_aside.sock");
    fs::rename(&sock_path, &moved_aside).map_err(|_| Failure::Export)?;
    let replacement = UnixListener::bind(&sock_path).map_err(|_| Failure::Export)?;
    let repl_meta = fs::symlink_metadata(&sock_path).map_err(|_| Failure::Export)?;
    assert_ne!(swapped.bound_inode(), (repl_meta.dev(), repl_meta.ino()));
    drop(swapped);
    let after_drop = fs::symlink_metadata(&sock_path).map_err(|_| Failure::Export)?;
    assert_eq!(
        (after_drop.dev(), after_drop.ino()),
        (repl_meta.dev(), repl_meta.ino())
    );
    drop(replacement);

    fs::remove_dir_all(&dir).map_err(|_| Failure::Export)?;
    Ok(())
}

#[test]
fn a5_box_width_check_flags_unrecoverable_narrow_boxes_and_keeps_64bit_epoch() -> Result<()> {
    let ttf = load_sans()?;
    let font = FontRef::try_from_slice(&ttf).map_err(|_| Failure::Oracle)?;
    let tag1 = "[Vabcd0123456789ef_1]";
    let tag2 = "[Vabcd0123456789ef_2]";
    assert_eq!(tag1.len(), 21);
    assert!(measure_text_width(&font, tag1, MIN_LEGIBLE_LABEL_PX) > 80.0);

    // 1. Wide box (260x32) fits full 64-bit epoch placeholder legibly.
    let mut img_ok = RgbImageBuf::new(400, 100, [255, 255, 255])?;
    let wide_box = Rect::new(20, 20, 260, 32)?;
    assert!(fit_label_px_size(&font, tag1, wide_box).is_some());
    let rep_ok = apply_opaque_mask(
        &mut img_ok,
        &[RedactionRegion {
            bbox: wide_box,
            placeholder: tag1.to_owned(),
            original_text: "ИНН 9901234561".to_owned(),
        }],
        &ttf,
    )?;
    assert!(rep_ok.all_legible());
    assert_eq!(
        rep_ok.boxes.first().map(|b| &b.status),
        Some(&BoxLabelStatus::Legible)
    );
    // Confirm white text pixels were actually drawn inside the wide box.
    let mut bright_in_wide = 0_usize;
    for y in (wide_box.y + 3)..wide_box.bottom() {
        for x in wide_box.x..wide_box.right() {
            if let Some(px) = img_ok.get_pixel(x, y)
                && px[0] > 180
                && px[1] > 180
                && px[2] > 180
            {
                bright_in_wide += 1;
            }
        }
    }
    assert!(bright_in_wide > 50);

    // 2. Tiny (<= 16 px) and narrow (72 px) boxes MUST stay opaquely masked and report
    //    `OpaqueUnrecoverable` with ZERO clipped label text drawn!
    let mut img_narrow = RgbImageBuf::new(400, 160, [255, 255, 255])?;
    let tiny = Rect::new(10, 10, 16, 24)?;
    let narrow = Rect::new(50, 10, 72, 26)?;
    let overlap_a = Rect::new(10, 70, 130, 28)?;
    let overlap_b = Rect::new(40, 70, 110, 28)?; // coalesced w=140, too narrow for tag1 + " / " + tag2
    let rep_bad = apply_opaque_mask(
        &mut img_narrow,
        &[
            RedactionRegion {
                bbox: tiny,
                placeholder: tag1.to_owned(),
                original_text: "A".to_owned(),
            },
            RedactionRegion {
                bbox: narrow,
                placeholder: "[Vabcd0123456789ef_3]".to_owned(),
                original_text: "B".to_owned(),
            },
            RedactionRegion {
                bbox: overlap_a,
                placeholder: "[Vabcd0123456789ef_4]".to_owned(),
                original_text: "C".to_owned(),
            },
            RedactionRegion {
                bbox: overlap_b,
                placeholder: tag2.to_owned(),
                original_text: "D".to_owned(),
            },
        ],
        &ttf,
    )?;
    assert!(!rep_bad.all_legible());
    assert_eq!(rep_bad.boxes.len(), 3);
    assert!(
        rep_bad
            .boxes
            .iter()
            .all(|b| b.status == BoxLabelStatus::OpaqueUnrecoverable)
    );
    assert_eq!(rep_bad.unrecoverable_placeholders.len(), 4);
    assert!(rep_bad.unrecoverable_placeholders.iter().any(|p| p == tag1));
    assert!(rep_bad.unrecoverable_placeholders.iter().any(|p| p == tag2));

    // Verify opaque fill + blue top border intact and ZERO clipped white glyph pixels drawn!
    for rect in [tiny, narrow, overlap_a.union(overlap_b)] {
        assert_eq!(img_narrow.get_pixel(rect.x, rect.y), Some([64, 156, 255]));
        for y in (rect.y + 2)..rect.bottom() {
            for x in rect.x..rect.right() {
                assert_eq!(img_narrow.get_pixel(x, y), Some([18, 22, 32]));
            }
        }
    }
    Ok(())
}

#[test]
fn c5_unified_scan_builder_and_unreadable_pdf_ocr_page_counting() -> Result<()> {
    let scan = OrientedPageScan {
        image: RgbImageBuf::new(600, 400, [255, 255, 255])?,
        rotation_deg: 0,
        ocr_doc: OcrDocument {
            lines: vec![
                OcrLine {
                    bbox: Rect::new(20, 20, 320, 30)?,
                    text: "ИНН 9901234561".to_owned(),
                    mean_conf: 0.99,
                    min_conf: 0.95,
                    byte_start: 0,
                    byte_end: 17,
                },
                OcrLine {
                    bbox: Rect::new(20, 70, 320, 30)?,
                    text: "Конфиденциально".to_owned(),
                    mean_conf: 0.99,
                    min_conf: 0.95,
                    byte_start: 18,
                    byte_end: 48,
                },
            ],
            full_text: "ИНН 9901234561\nКонфиденциально".to_owned(),
            median_conf: 0.99,
            min_line_conf: 0.99,
            min_char_conf: 0.95,
            sharpness: 120.0,
        },
        ocr_time: OcrTimings {
            det_ns: 0,
            rec_ns: 0,
            total_ns: 0,
            line_count: 2,
        },
        barcodes: Vec::new(),
        faces: Vec::new(),
        stamps_sigs_nn: vec![VisualDetection {
            kind: VisualPiiKind::Stamp,
            bbox: Rect::new(400, 200, 120, 120)?,
            score: 0.95,
        }],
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
            deskew_transform: DeskewTransform::identity(600, 400),
        },
    };
    let outcomes = vec![
        GuardedLineOutcome {
            redacted: true,
            blocked_fail_closed: false,
            contains_secret: false,
            entity_tags: vec!["ИНН-ЮЛ".to_owned()],
        },
        GuardedLineOutcome {
            redacted: true,
            blocked_fail_closed: true,
            contains_secret: false,
            entity_tags: Vec::new(),
        },
    ];
    let mut aliases = Vec::new();
    let mut counters = VisualAliasCounters::with_epoch(W4_FIXTURE_ALIAS_EPOCH);
    let (regions, needles) =
        build_scan_regions_and_aliases(&scan, &outcomes, 2, &mut aliases, &mut counters);

    // Must use production `[V<16hex>_1]` + `[BLOCKED_1]` + `[Stamp_1]`, never legacy `@V`.
    assert_eq!(regions.len(), 3);
    assert_eq!(aliases.len(), 1);
    assert_eq!(
        regions.first().map(|r| r.placeholder.as_str()),
        Some("[Ve804000020261224_1]")
    );
    assert_eq!(
        regions.get(1).map(|r| r.placeholder.as_str()),
        Some("[BLOCKED_1]")
    );
    assert_eq!(
        regions.get(2).map(|r| r.placeholder.as_str()),
        Some("[Stamp_1]")
    );
    assert!(!needles.is_empty());

    // Unreadable PDF OCR pages MUST yield `canary_leaks == None` (JSON `null`) and NEVER `Some(0)`!
    let clean_page = assemble_and_assess(
        vec![(Rect::new(10, 10, 200, 30)?, "Раздел чистый".to_owned(), 0.98, 0.95)],
        120.0,
        OcrGateConfig::default(),
    );
    let leaked_page = assemble_and_assess(
        vec![(Rect::new(10, 10, 200, 30)?, "ИНН 9901234561".to_owned(), 0.98, 0.95)],
        120.0,
        OcrGateConfig::default(),
    );
    let unreadable = OcrVerdict::FailClosed(OcrBlockReason::EmptyText);
    let canaries = vec!["9901234561".to_owned()];

    let partial = tally_rebuilt_pdf_ocr(&[clean_page.clone(), unreadable], 2, &canaries);
    assert_eq!(partial.total_pages, 2);
    assert_eq!(partial.readable_pages, 1);
    assert_eq!(partial.unreadable_pages, 1);
    assert_eq!(partial.canary_leaks, None);
    assert!(serde_json::json!(partial.canary_leaks).is_null());
    assert!(!partial.all_pages_verified);

    let missing_page = tally_rebuilt_pdf_ocr(std::slice::from_ref(&clean_page), 2, &canaries);
    assert_eq!(missing_page.canary_leaks, None);
    assert!(!missing_page.all_pages_verified);

    let with_leak = tally_rebuilt_pdf_ocr(&[clean_page.clone(), leaked_page], 2, &canaries);
    assert_eq!(with_leak.unreadable_pages, 0);
    assert_eq!(with_leak.canary_leaks, Some(1));
    assert!(!with_leak.all_pages_verified);

    let full_ok = tally_rebuilt_pdf_ocr(&[clean_page.clone(), clean_page], 2, &canaries);
    assert_eq!(full_ok.readable_pages, 2);
    assert_eq!(full_ok.unreadable_pages, 0);
    assert_eq!(full_ok.canary_leaks, Some(0));
    assert!(full_ok.all_pages_verified);

    // Production + eval alias pruning MUST drop unrecoverable placeholders while preserving legible ones.
    let mut prune_aliases = vec![
        broxy_proxy::VisualAlias {
            placeholder: "[Ve804000020261224_1]".to_owned(),
            original: "wide".to_owned(),
            kind: Some("org".to_owned()),
        },
        broxy_proxy::VisualAlias {
            placeholder: "[Ve804000020261224_2]".to_owned(),
            original: "narrow".to_owned(),
            kind: Some("person".to_owned()),
        },
    ];
    let ttf = load_sans()?;
    let mut img = RgbImageBuf::new(400, 120, [255, 255, 255])?;
    let report = apply_opaque_mask(
        &mut img,
        &[
            RedactionRegion {
                bbox: Rect::new(10, 10, 260, 32)?,
                placeholder: "[Ve804000020261224_1]".to_owned(),
                original_text: "wide".to_owned(),
            },
            RedactionRegion {
                bbox: Rect::new(10, 60, 40, 24)?,
                placeholder: "[Ve804000020261224_2]".to_owned(),
                original_text: "narrow".to_owned(),
            },
        ],
        &ttf,
    )?;
    prune_unrecoverable_aliases(&mut prune_aliases, &report);
    assert_eq!(prune_aliases.len(), 1);
    assert_eq!(
        prune_aliases.first().map(|a| a.placeholder.as_str()),
        Some("[Ve804000020261224_1]")
    );
    Ok(())
}

#[test]
fn d2_pre_decode_oom_guard_rejects_oversized_png_and_pdf_pixel_budget() -> Result<()> {
    // 1. Oversized single-dimension PNG headers (20000x20000 and 9000x1000) fail closed BEFORE
    //    any pixel allocation.
    for (w, h) in [(20_000, 20_000), (9_000, 1_000)] {
        let huge_dim_png = minimal_png_header(w, h);
        assert_eq!(
            inspect_raster_dimensions(&huge_dim_png, MAX_RASTER_DIM, MAX_RASTER_PIXELS).err(),
            Some(Failure::CanvasOverflow)
        );
        assert_eq!(
            decode_raster_bounded(&huge_dim_png, MAX_RASTER_DIM, MAX_RASTER_PIXELS).err(),
            Some(Failure::CanvasOverflow)
        );
    }

    // 2. Each dim <= 8192 (6000x5000 = 30 MP) exceeds 24 MP budget -> fails closed cleanly.
    let huge_px_png = minimal_png_header(6_000, 5_000);
    assert_eq!(
        decode_raster_bounded(&huge_px_png, MAX_RASTER_DIM, MAX_RASTER_PIXELS).err(),
        Some(Failure::CanvasOverflow)
    );

    // 3. Valid small PNG decodes cleanly through the bounded path.
    let small = RgbImageBuf::new(32, 24, [120, 140, 160])?;
    let small_png = encode_clean_png(&small)?;
    let decoded = decode_raster_bounded(&small_png, MAX_RASTER_DIM, MAX_RASTER_PIXELS)?;
    assert_eq!(decoded, small);

    // 4. Giant MediaBox PDF fails BEFORE rendering page 0 (0 callback invocations).
    let giant_pdf = build_pdf_with_mediaboxes(&[(10_000, 10_000)])?;
    let mut giant_calls = 0_usize;
    let giant_res = stream_pdf_pages(&giant_pdf, 2.0, 16, |_idx, _img| {
        giant_calls += 1;
        Ok(())
    });
    assert_eq!(giant_res.err(), Some(Failure::CanvasOverflow));
    assert_eq!(giant_calls, 0);

    // 5. Cumulative PDF pixel budget: 4 pages of 2000x2000 (16 MP total) fails closed under 10 MP
    //    budget BEFORE rendering page 0.
    let multi_pdf = build_pdf_with_mediaboxes(&[(2_000, 2_000); 4])?;
    let mut multi_calls = 0_usize;
    let multi_res = stream_pdf_pages_with_budget(&multi_pdf, 1.0, 16, 10_000_000, |_idx, _img| {
        multi_calls += 1;
        Ok(())
    });
    assert_eq!(multi_res.err(), Some(Failure::CanvasOverflow));
    assert_eq!(multi_calls, 0);

    // 6. StreamingPdfCdrBuilder rejects running output byte overflow before unbounded growth.
    let mut tiny_builder = StreamingPdfCdrBuilder::with_max_output_bytes(64);
    assert_eq!(tiny_builder.append_page(&small).err(), Some(Failure::Export));
    Ok(())
}
