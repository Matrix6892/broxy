//! Local `0600` UDS deterministic `broxy.visual.v1` server backed by real `visual-lab` Gate-1/2
//! bridging, `[V<16hex>_n]` masking + alias pruning, streaming PDF CDR, and emitted-PDF pixel audit.

use std::{
    error::Error,
    fs,
    io::{Read, Write},
    os::unix::{
        fs::PermissionsExt,
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

use broxy_proxy::{
    MAX_VISUAL_INPUT_BYTES, VISUAL_PROTOCOL_VERSION, VisualAlias, VisualMediaKind, VisualRequest,
    VisualResponse, decode_base64_bounded, probe_gate2_v1_socket, verify_gate2_socket_security,
};
use visual_lab::{
    domain::{
        image_buf::RgbImageBuf,
        ocr_post::OcrLine,
        pdf_audit::verify_mask_boxes_pixels,
        visual_vault::{MaskRenderReport, apply_opaque_mask},
    },
    shell::{
        live_gate::guard_document_lines,
        pdf_cdr::{StreamingPdfCdrBuilder, audit_cdr_pdf_pages, rasterize_pdf, stream_pdf_pages},
        raster_clean::{
            MAX_RASTER_DIM, MAX_RASTER_PIXELS, decode_raster_bounded, encode_clean_png,
            inspect_raster_metadata,
        },
        visual_pipeline::{
            VisualAliasCounters, build_line_regions_and_aliases, prune_unrecoverable_aliases,
        },
    },
};

#[derive(Clone)]
pub struct DeterministicVisualLayout {
    pub png_lines: Vec<OcrLine>,
    pub pdf_page_lines: Vec<Vec<OcrLine>>,
    pub ttf_sans: Vec<u8>,
}

pub struct DeterministicVisualServer {
    socket: PathBuf,
    epoch: String,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl DeterministicVisualServer {
    pub fn spawn(
        socket: PathBuf,
        gate2_socket: PathBuf,
        layout: DeterministicVisualLayout,
    ) -> Result<Self, Box<dyn Error>> {
        if socket.exists() {
            fs::remove_file(&socket)?;
        }
        let counters = VisualAliasCounters::from_os_random()?;
        let epoch = counters.epoch_hex().to_owned();
        let listener = UnixListener::bind(&socket)?;
        fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))?;
        listener.set_nonblocking(true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            run_visual_loop(listener, stop_bg, gate2_socket, layout, counters);
        });
        Ok(Self {
            socket,
            epoch,
            stop,
            handle: Some(handle),
        })
    }

    pub fn epoch(&self) -> &str {
        &self.epoch
    }
}

impl Drop for DeterministicVisualServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if UnixStream::connect(&self.socket).is_ok() {
            // Woke listener cleanly.
        }
        if let Some(h) = self.handle.take()
            && h.join().is_err()
        {
            // Listener thread already exited.
        }
        if self.socket.exists() && fs::remove_file(&self.socket).is_err() {
            // Socket already unlinked.
        }
    }
}

fn run_visual_loop(
    listener: UnixListener,
    stop: Arc<AtomicBool>,
    gate2_socket: PathBuf,
    layout: DeterministicVisualLayout,
    mut counters: VisualAliasCounters,
) {
    while !stop.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((mut stream, _)) => {
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                if handle_visual_conn(&mut stream, &gate2_socket, &layout, &mut counters).is_err() {
                    // Peer closed early; keep serving.
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(5));
            }
            Err(_) => break,
        }
    }
}

fn handle_visual_conn(
    stream: &mut UnixStream,
    gate2_socket: &Path,
    layout: &DeterministicVisualLayout,
    counters: &mut VisualAliasCounters,
) -> std::io::Result<()> {
    let timeout = Some(Duration::from_secs(10));
    stream.set_read_timeout(timeout)?;
    stream.set_write_timeout(timeout)?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw)?;
    let reply = match serde_json::from_slice::<VisualRequest>(&raw) {
        Ok(req) if req.protocol == VISUAL_PROTOCOL_VERSION => {
            process_deterministic_visual(&req, gate2_socket, layout, counters)
        }
        Ok(req) => VisualResponse::fail_closed(req.request_id, "unsupported_protocol"),
        Err(_) => VisualResponse::fail_closed(String::new(), "malformed_request"),
    };
    if let Ok(wire) = serde_json::to_string(&reply) {
        stream.write_all(wire.as_bytes())?;
        stream.write_all(b"\n")?;
        stream.flush()?;
    }
    Ok(())
}

fn process_deterministic_visual(
    req: &VisualRequest,
    gate2_socket: &Path,
    layout: &DeterministicVisualLayout,
    counters: &mut VisualAliasCounters,
) -> VisualResponse {
    let id = req.request_id.clone();
    let Some(raw) = decode_base64_bounded(&req.payload_b64, MAX_VISUAL_INPUT_BYTES) else {
        return VisualResponse::fail_closed(id, "bad_b64");
    };
    if !req.media.validate_magic(&raw) {
        return VisualResponse::fail_closed(id, "bad_magic");
    }
    if verify_gate2_socket_security(gate2_socket).is_err()
        || probe_gate2_v1_socket(gate2_socket, 1_500).is_err()
    {
        return VisualResponse::fail_closed(id, "gate2_unavailable");
    }
    match req.media {
        VisualMediaKind::Png | VisualMediaKind::Jpeg => {
            sanitize_det_png(id, &raw, gate2_socket, layout, counters)
        }
        VisualMediaKind::Pdf => sanitize_det_pdf(id, &raw, gate2_socket, layout, counters),
    }
}

fn sanitize_det_png(
    id: String,
    raw: &[u8],
    gate2_socket: &Path,
    layout: &DeterministicVisualLayout,
    counters: &mut VisualAliasCounters,
) -> VisualResponse {
    let Ok(mut img) = decode_raster_bounded(raw, MAX_RASTER_DIM, MAX_RASTER_PIXELS) else {
        return VisualResponse::fail_closed(id, "decode_failed");
    };
    let mut aliases = Vec::new();
    let Ok((report, _)) = mask_lines_with_gate2(
        &mut img,
        &layout.png_lines,
        gate2_socket,
        &layout.ttf_sans,
        &mut aliases,
        counters,
    ) else {
        return VisualResponse::fail_closed(id, "mask_failed");
    };
    let Ok(png) = encode_clean_png(&img) else {
        return VisualResponse::fail_closed(id, "png_encode_failed");
    };
    if !inspect_raster_metadata(&png).is_clean() {
        return VisualResponse::fail_closed(id, "residual_meta");
    }
    let Ok(decoded) = decode_raster_bounded(&png, MAX_RASTER_DIM, MAX_RASTER_PIXELS) else {
        return VisualResponse::fail_closed(id, "redecode_failed");
    };
    if verify_mask_boxes_pixels(&decoded, img.width, img.height, &report.boxes).failed_boxes > 0 {
        return VisualResponse::fail_closed(id, "mask_pixels_failed");
    }
    VisualResponse::sanitized(id, VisualMediaKind::Png, &png, aliases)
}

fn sanitize_det_pdf(
    id: String,
    raw: &[u8],
    gate2_socket: &Path,
    layout: &DeterministicVisualLayout,
    counters: &mut VisualAliasCounters,
) -> VisualResponse {
    let mut aliases = Vec::new();
    let mut all_needles = Vec::new();
    let mut page_boxes = Vec::new();
    let mut builder = StreamingPdfCdrBuilder::new();
    let streamed = stream_pdf_pages(raw, 2.0, 16, |idx, mut page| {
        let ocr_lines = layout
            .pdf_page_lines
            .get(idx)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let (report, needles) = mask_lines_with_gate2(
            &mut page,
            ocr_lines,
            gate2_socket,
            &layout.ttf_sans,
            &mut aliases,
            counters,
        )?;
        all_needles.extend(needles);
        page_boxes.push((page.width, page.height, report.boxes));
        builder.append_page(&page)
    });
    let Ok(page_count) = streamed else {
        return VisualResponse::fail_closed(id, "pdf_stream_failed");
    };
    let Ok(cdr_pdf) = builder.finish() else {
        return VisualResponse::fail_closed(id, "pdf_finish_failed");
    };
    let needle_refs: Vec<&str> = all_needles.iter().map(String::as_str).collect();
    let Ok(audit) = audit_cdr_pdf_pages(&cdr_pdf, page_count, &needle_refs) else {
        return VisualResponse::fail_closed(id, "pdf_audit_err");
    };
    if !audit.passed {
        return VisualResponse::fail_closed(id, "pdf_audit_failed");
    }
    let Ok(re_rendered) = rasterize_pdf(&cdr_pdf, 2.0) else {
        return VisualResponse::fail_closed(id, "pdf_reraster_failed");
    };
    if re_rendered.len() != page_count {
        return VisualResponse::fail_closed(id, "pdf_page_mismatch");
    }
    for (rpage, (sw, sh, boxes)) in re_rendered.iter().zip(&page_boxes) {
        if verify_mask_boxes_pixels(rpage, *sw, *sh, boxes).failed_boxes > 0 {
            return VisualResponse::fail_closed(id, "pdf_mask_pixels_failed");
        }
    }
    VisualResponse::sanitized(id, VisualMediaKind::Pdf, &cdr_pdf, aliases)
}

fn mask_lines_with_gate2(
    img: &mut RgbImageBuf,
    ocr_lines: &[OcrLine],
    gate2_socket: &Path,
    ttf_sans: &[u8],
    aliases: &mut Vec<VisualAlias>,
    counters: &mut VisualAliasCounters,
) -> visual_lab::Result<(MaskRenderReport, Vec<String>)> {
    let raw_texts: Vec<String> = ocr_lines.iter().map(|l| l.text.clone()).collect();
    let gate = guard_document_lines(gate2_socket, &raw_texts)?;
    let (regions, needles) = build_line_regions_and_aliases(
        ocr_lines,
        &gate.per_line,
        ocr_lines.len(),
        aliases,
        counters,
    );
    let report = if !regions.is_empty() {
        apply_opaque_mask(img, &regions, ttf_sans)?
    } else {
        MaskRenderReport::default()
    };
    prune_unrecoverable_aliases(aliases, &report);
    Ok((report, needles))
}
