//! Non-ignored fast deterministic E2E fixtures and assertions over real `broxy-proxy`.

use std::{
    error::Error,
    fs,
    io::{ErrorKind, Write},
    net::{SocketAddr, TcpListener},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

use ab_glyph::FontRef;
use broxy_proxy::{SessionDaemon, decode_base64_bounded, parse_data_uri_attachment};
use serde_json::Value;
use visual_lab::{
    domain::{
        image_buf::{Rect, RgbImageBuf},
        ocr_post::OcrLine,
        synth_docs::synth_requisites,
        visual_vault::{TextStyle, draw_text_clipped, measure_text_width},
    },
    shell::{
        pdf_cdr::{audit_cdr_pdf_pages, rasterize_pdf},
        pdf_hostile::{HostilePageSpec, MultiPageHostilePdfSpec, build_multipage_hostile_pdf},
        raster_clean::{encode_clean_png, inspect_raster_metadata},
    },
};

use super::{
    PDF_CANARIES, TestResult,
    helpers::{
        anthropic_pdf_payload, bind_proxy, create_private_tmp_dir, load_fonts, openai_png_payload,
        post_json, read_http_body,
    },
    mock_gate2::MockGate2Server,
    mock_visual::{DeterministicVisualLayout, DeterministicVisualServer},
};

struct FastFixtures {
    png: Vec<u8>,
    pdf_2p: Vec<u8>,
    layout: DeterministicVisualLayout,
    inn: String,
    secret_tok: String,
}

pub fn run_fast_deterministic_e2e() -> TestResult {
    let dir = create_private_tmp_dir("fast-e2e")?;
    let gate2_sock = dir.join("gate2.sock");
    let visual_sock = dir.join("visual.sock");

    let gate2 = MockGate2Server::spawn(gate2_sock.clone())?;
    let fx = build_fast_fixtures()?;
    let visual =
        DeterministicVisualServer::spawn(visual_sock.clone(), gate2_sock.clone(), fx.layout.clone())?;
    let epoch = visual.epoch().to_owned();
    assert_eq!(epoch.len(), 16);

    let (upstream_addr, upstream_stop, srv) = spawn_fast_mock_upstream(epoch.clone())?;
    let session = SessionDaemon::spawn_default()?;
    let proxy = bind_proxy(
        upstream_addr,
        &gate2_sock,
        Some(visual_sock),
        session.client(),
    )?;

    let r_png = post_json(proxy.local_addr(), &openai_png_payload(&fx.png))?;
    assert!(r_png.starts_with("HTTP/1.1 200 OK"), "{r_png}");
    assert!(
        r_png.contains(&fx.inn)
            && !r_png.contains(&format!("[V{epoch}_1]"))
            && r_png.contains(&format!("[V{epoch}_2]"))
            && r_png.contains("[SECRET_1]")
            && r_png.contains("[BLOCKED_1]"),
        "wide alias must restore while narrow/secret/blocked remain non-reversible: {r_png}"
    );
    assert!(!r_png.contains(&fx.secret_tok) && !r_png.contains("ЗАБЛОКИРОВАНО"));

    let r_pdf = post_json(proxy.local_addr(), &anthropic_pdf_payload(&fx.pdf_2p))?;
    assert!(r_pdf.starts_with("HTTP/1.1 200 OK"), "{r_pdf}");
    assert!(
        r_pdf.contains("Соколова") && !r_pdf.contains(&format!("[V{epoch}_3]")),
        "PDF alias must restore cleanly: {r_pdf}"
    );

    // Keep mock upstream listener LIVE across both Gate-2 outage requests so `received.len() == 2`
    // proves zero leaked upstream connections during fail-closed outage handling.
    gate2.shutdown();
    for payload in [openai_png_payload(&fx.png), anthropic_pdf_payload(&fx.pdf_2p)] {
        let resp = post_json(proxy.local_addr(), &payload)?;
        assert!(
            resp.starts_with("HTTP/1.1 415 Unsupported Media Type"),
            "unavailable Gate 2 must fail closed 415: {resp}"
        );
    }

    proxy.shutdown();
    session.shutdown();
    drop(visual);
    upstream_stop.store(true, Ordering::SeqCst);

    let received = srv.join().map_err(|_| "fast upstream panicked")?;
    verify_fast_upstream_payloads(&received, &fx)?;
    fs::remove_dir_all(&dir)?;
    Ok(())
}

fn build_fast_fixtures() -> Result<FastFixtures, Box<dyn Error>> {
    let fonts = load_fonts()?;
    let req = synth_requisites()?;
    let font = FontRef::try_from_slice(&fonts.sans).map_err(|_| "bad font")?;
    let secret_tok = format!("{}-live-test-00112233445566778899", "sk");

    let mut img = RgbImageBuf::new(900, 420, [255, 255, 255])?;
    let clip = Rect::new(0, 0, 900, 420)?;
    let line_wide = format!("ИНН {} КПП {}", req.inn, req.kpp);
    let line_narrow = "Ким".to_owned();
    let line_secret = format!("KEY={secret_tok}");
    let line_blocked = "ЗАБЛОКИРОВАНО: внутренний гриф".to_owned();
    for (y, txt) in [
        (40_u32, line_wide.as_str()),
        (120, line_narrow.as_str()),
        (200, line_secret.as_str()),
        (280, line_blocked.as_str()),
    ] {
        draw_text_clipped(
            &mut img,
            &font,
            40,
            y,
            txt,
            TextStyle {
                px_size: 26.0,
                clip,
                color: [15, 15, 15],
            },
        );
    }
    let mk = |x, y, w, h, text: String| -> visual_lab::Result<OcrLine> {
        let len = text.len();
        Ok(OcrLine {
            bbox: Rect::new(x, y, w, h)?,
            text,
            mean_conf: 0.99,
            min_conf: 0.96,
            byte_start: 0,
            byte_end: len,
        })
    };
    assert!(
        measure_text_width(&font, &line_narrow, 26.0) + 8.0 <= 60.0,
        "narrow mask box must cover 100% of rendered short-span ink"
    );
    let png_lines = vec![
        mk(36, 36, 460, 38, line_wide)?,
        mk(36, 116, 60, 34, line_narrow)?,
        mk(36, 196, 520, 38, line_secret)?,
        mk(36, 276, 520, 38, line_blocked)?,
    ];
    let pdf_2p = build_multipage_hostile_pdf(&MultiPageHostilePdfSpec {
        ttf_bytes: fonts.sans.clone(),
        pages: vec![
            HostilePageSpec {
                visible_lines: vec![
                    "Страница 1: Договор тестовый".to_owned(),
                    "Директор: Соколова Наталья Викторовна".to_owned(),
                ],
                hidden_tr3_canary: Some(PDF_CANARIES[0].to_owned()),
                annot_canary: Some(PDF_CANARIES[2].to_owned()),
            },
            HostilePageSpec {
                visible_lines: vec![
                    "Страница 2: Контактное лицо".to_owned(),
                    "Контакт: Ким".to_owned(),
                ],
                hidden_tr3_canary: None,
                annot_canary: None,
            },
        ],
        info_canary: PDF_CANARIES[1].to_owned(),
        embed_canary: PDF_CANARIES[3].to_owned(),
        xmp_canary: PDF_CANARIES[4].to_owned(),
    })?;
    let pdf_page_lines = vec![
        vec![mk(
            70,
            140,
            560,
            40,
            "Директор: Соколова Наталья Викторовна".to_owned(),
        )?],
        vec![mk(70, 140, 380, 40, "Контакт: Ким".to_owned())?],
    ];
    Ok(FastFixtures {
        png: encode_clean_png(&img)?,
        pdf_2p,
        layout: DeterministicVisualLayout {
            png_lines,
            pdf_page_lines,
            ttf_sans: fonts.sans,
        },
        inn: req.inn,
        secret_tok,
    })
}

type FastUpstreamHandle = (SocketAddr, Arc<AtomicBool>, thread::JoinHandle<Vec<String>>);

fn spawn_fast_mock_upstream(epoch: String) -> Result<FastUpstreamHandle, Box<dyn Error>> {
    let upstream = TcpListener::bind("127.0.0.1:0")?;
    upstream.set_nonblocking(true)?;
    let addr = upstream.local_addr()?;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let handle = thread::spawn(move || -> Vec<String> {
        let mut received = Vec::new();
        while !stop_bg.load(Ordering::SeqCst) {
            match upstream.accept() {
                Ok((mut c, _)) => {
                    if c.set_nonblocking(false).is_err()
                        || c.set_read_timeout(Some(Duration::from_secs(10))).is_err()
                    {
                        break;
                    }
                    let idx = received.len();
                    received.push(read_http_body(&mut c));
                    let reply = match idx {
                        0 => format!(
                            r#"{{"choices":[{{"message":{{"content":"OK [V{epoch}_1] / [V{epoch}_2] / [SECRET_1] / [BLOCKED_1]"}}}}]}}"#
                        ),
                        1 => format!(
                            r#"{{"choices":[{{"message":{{"content":"PDF OK [V{epoch}_3]"}}}}]}}"#
                        ),
                        _ => r#"{"choices":[{"message":{"content":"UNEXPECTED_OUTAGE_HIT"}}]}"#
                            .to_owned(),
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                        reply.len()
                    );
                    if c.write_all(resp.as_bytes()).is_err() {
                        break;
                    }
                }
                Err(err) if err.kind() == ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
        received
    });
    Ok((addr, stop, handle))
}

fn verify_fast_upstream_payloads(received: &[String], fx: &FastFixtures) -> TestResult {
    assert_eq!(received.len(), 2);
    let png_json: Value = serde_json::from_str(received.first().ok_or("missing req0")?)?;
    let uri = png_json
        .get("messages")
        .and_then(Value::as_array)
        .and_then(|arr| {
            arr.iter()
                .find(|m| m.get("role").and_then(Value::as_str) == Some("user"))
        })
        .and_then(|m| m.pointer("/content/0/image_url/url"))
        .and_then(Value::as_str)
        .ok_or("missing png uri")?;
    let (_media, png_b64) = parse_data_uri_attachment(uri).ok_or("bad png uri")?;
    let png_bytes = decode_base64_bounded(png_b64, 16 * 1024 * 1024).ok_or("bad png b64")?;
    assert!(inspect_raster_metadata(&png_bytes).is_clean());
    assert!(!png_bytes.windows(fx.inn.len()).any(|w| w == fx.inn.as_bytes()));
    assert!(
        !png_bytes
            .windows(fx.secret_tok.len())
            .any(|w| w == fx.secret_tok.as_bytes())
    );

    let rgb = image::load_from_memory(&png_bytes)?.to_rgb8();
    let img = RgbImageBuf::from_raw(rgb.width(), rgb.height(), rgb.into_raw())?;
    // Narrow unrecoverable box covering 100% of "Ким" MUST be uniform [18, 22, 32] (no blue stripe,
    // no clipped label) AND zero original dark pixels of "Ким" may survive anywhere in y=110..160.
    for y in 110..160_u32 {
        for x in 0..img.width {
            let inside_mask = (36..96).contains(&x) && (116..150).contains(&y);
            if inside_mask {
                assert_eq!(img.get_pixel(x, y), Some([18, 22, 32]));
            } else {
                assert_eq!(
                    img.get_pixel(x, y),
                    Some([255, 255, 255]),
                    "unmasked pixel survived at ({x}, {y}) in short-span row"
                );
            }
        }
    }

    let pdf_json: Value = serde_json::from_str(received.get(1).ok_or("missing req1")?)?;
    let pdf_b64 = pdf_json
        .get("messages")
        .and_then(Value::as_array)
        .and_then(|arr| {
            arr.iter()
                .find(|m| m.get("role").and_then(Value::as_str) == Some("user"))
        })
        .and_then(|m| m.pointer("/content/0/source/data"))
        .and_then(Value::as_str)
        .ok_or("missing pdf b64")?;
    let cdr_bytes = decode_base64_bounded(pdf_b64, 16 * 1024 * 1024).ok_or("bad pdf b64")?;
    let canaries = [
        PDF_CANARIES[0],
        PDF_CANARIES[1],
        PDF_CANARIES[2],
        PDF_CANARIES[3],
        PDF_CANARIES[4],
        "Соколова",
        "Ким",
    ];
    let audit = audit_cdr_pdf_pages(&cdr_bytes, 2, &canaries)?;
    assert!(audit.passed && audit.canary_hits == 0 && audit.structure.text_operator_count == 0);
    assert_eq!(rasterize_pdf(&cdr_bytes, 2.0)?.len(), 2);
    Ok(())
}
