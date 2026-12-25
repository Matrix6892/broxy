//! End-to-end integration tests over real `broxy-proxy` + `broxy.visual.v1` UDS `0600`
//! + `broxy.gate2.v1` UDS `0600` + local mock upstream.

#[path = "proxy_visual_e2e/fast_suite.rs"]
mod fast_suite;
#[path = "proxy_visual_e2e/helpers.rs"]
mod helpers;
#[path = "proxy_visual_e2e/live_ocr_suite.rs"]
mod live_ocr_suite;
#[path = "proxy_visual_e2e/mock_gate2.rs"]
mod mock_gate2;
#[path = "proxy_visual_e2e/mock_visual.rs"]
mod mock_visual;

use std::{
    error::Error,
    fs,
    io::{ErrorKind, Write},
    net::{SocketAddr, TcpListener},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

use broxy_proxy::{SessionClient, SessionDaemon, encode_base64};
use helpers::{
    anthropic_pdf_payload, bind_proxy, create_private_tmp_dir, load_fonts, openai_png_payload,
    post_json, read_http_body, spawn_visual_daemon, verify_upstream_pdf_clean_and_ocr,
    verify_upstream_png_clean,
};
use live_ocr_suite::load_ocr_engine;
use mock_gate2::MockGate2Server;
use serde_json::json;
use visual_lab::{
    domain::synth_docs::{SynthDocument, build_invoice_doc, synth_requisites},
    shell::{
        ort_ocr::init_ort_env,
        pdf_hostile::{HostilePageSpec, MultiPageHostilePdfSpec, build_multipage_hostile_pdf},
        raster_clean::encode_clean_png,
        w3_extras::build_barcode_scenarios,
    },
};

pub type TestResult = Result<(), Box<dyn Error>>;

pub const PDF_CANARIES: [&str; 5] = [
    "CANARY_TR3_E2E_111",
    "CANARY_INFO_E2E_222",
    "CANARY_ANNOT_E2E_333",
    "CANARY_EMBED_E2E_444",
    "CANARY_XMP_E2E_555",
];

/// Non-ignored fast deterministic E2E (runs on every `cargo test`): PNG wide `[V<16hex>_n]` +
/// narrow `<= 6 px` unrecoverable + secret + Gate-2-blocked, 2-page hostile PDF CDR, and
/// unavailable Gate-2 fail-closed (`415`, 0 raw upstream payloads).
#[test]
fn proxy_visual_e2e_fast_deterministic_png_multipage_pdf_and_fail_closed() -> TestResult {
    fast_suite::run_fast_deterministic_e2e()
}

/// Real ONNX OCR pixel read-back proof: wide boxes render `[V<16hex>_n]` that actual OCR reads
/// back from BOTH emitted PNG pixels AND re-rasterized emitted PDF pixels, while narrow boxes stay
/// solid opaque and prune unrecoverable aliases.
#[test]
#[ignore = "requires ONNX OCR models via VISUAL_E2E_MODELS_DIR and VISUAL_E2E_RUNTIME"]
fn live_ocr_reads_back_v16hex_placeholder_from_emitted_png_and_pdf() -> TestResult {
    live_ocr_suite::run_live_ocr_placeholder_and_pdf_verify()
}

struct E2eFixtures {
    invoice: SynthDocument,
    png_0: Vec<u8>,
    png_90: Vec<u8>,
    png_180: Vec<u8>,
    png_blur: Vec<u8>,
    png_corrupt: Vec<u8>,
    hostile_pdf_2p: Vec<u8>,
    inn: String,
    rs: String,
    accountant: String,
}

#[test]
#[ignore = "requires live Gate 2 UDS socket and ONNX models via VISUAL_E2E_* env vars"]
fn live_proxy_visuald_and_gate2d_e2e() -> TestResult {
    let gate2_sock = PathBuf::from(std::env::var("VISUAL_E2E_GATE2_SOCKET")?);
    let models_dir = PathBuf::from(std::env::var("VISUAL_E2E_MODELS_DIR")?);
    let runtime = PathBuf::from(std::env::var("VISUAL_E2E_RUNTIME")?);
    let doc_ori = std::env::var("VISUAL_E2E_DOC_ORI_MODEL").ok();
    let dinov2 = std::env::var("VISUAL_E2E_DINOV2_MODEL").ok();

    let dir = create_private_tmp_dir("live-e2e")?;
    let visual_sock = dir.join("visual.sock");
    let (_daemon_proc, alias_epoch) = spawn_visual_daemon(
        &visual_sock,
        &gate2_sock,
        &models_dir,
        &runtime,
        doc_ori.as_deref(),
        dinov2.as_deref(),
    )?;
    assert_eq!(alias_epoch.len(), 16);
    let fx = build_e2e_fixtures()?;
    let (upstream_addr, upstream_stop, srv) = spawn_mock_upstream(alias_epoch.clone())?;

    let session = SessionDaemon::spawn_default()?;
    run_proxy_exchange(
        upstream_addr,
        &gate2_sock,
        &visual_sock,
        &dir,
        &fx,
        &alias_epoch,
        session.client(),
    )?;
    // Mock upstream listener stays LIVE throughout the live Gate-2 outage test too!
    verify_live_gate2_outage_fails_closed(
        upstream_addr,
        &dir,
        &models_dir,
        &runtime,
        doc_ori.as_deref(),
        &fx,
        session.client(),
    )?;
    session.shutdown();
    upstream_stop.store(true, Ordering::SeqCst);

    let received = srv.join().map_err(|_| "upstream thread panicked")?;
    verify_upstream_payloads(&received, &fx, &alias_epoch, &models_dir, &runtime)?;
    fs::remove_dir_all(&dir)?;
    Ok(())
}

fn build_e2e_fixtures() -> Result<E2eFixtures, Box<dyn Error>> {
    let fonts = load_fonts()?;
    let invoice = build_invoice_doc(&fonts)?;
    let (_good_bc, corrupt_qr) = build_barcode_scenarios(&fonts)?;
    let req = synth_requisites()?;
    let hostile_pdf_2p = build_multipage_hostile_pdf(&MultiPageHostilePdfSpec {
        ttf_bytes: fonts.sans,
        pages: vec![
            HostilePageSpec {
                visible_lines: vec![
                    "Счет 1С № 991-ПДФ от 20.11.2026".to_owned(),
                    format!("Поставщик: {} ИНН {} КПП {}", req.org, req.inn, req.kpp),
                    format!("БИК {} р/с {}", req.bik, req.rs),
                    format!("Главный бухгалтер: {}", req.accountant),
                ],
                hidden_tr3_canary: Some(PDF_CANARIES[0].to_owned()),
                annot_canary: Some(PDF_CANARIES[2].to_owned()),
            },
            HostilePageSpec {
                visible_lines: vec![
                    "Приложение 2. Ответственное лицо".to_owned(),
                    "Контактное лицо: Соколова Наталья Викторовна".to_owned(),
                    "Условие оплаты: безналичный перевод".to_owned(),
                ],
                hidden_tr3_canary: None,
                annot_canary: None,
            },
        ],
        info_canary: PDF_CANARIES[1].to_owned(),
        embed_canary: PDF_CANARIES[3].to_owned(),
        xmp_canary: PDF_CANARIES[4].to_owned(),
    })?;
    Ok(E2eFixtures {
        png_0: encode_clean_png(&invoice.image)?,
        png_90: encode_clean_png(&invoice.image.rotate_90_cw()?)?,
        png_180: encode_clean_png(&invoice.image.rotate_180()?)?,
        png_blur: encode_clean_png(&invoice.image.box_blur(4)?)?,
        png_corrupt: encode_clean_png(&corrupt_qr.image)?,
        invoice,
        hostile_pdf_2p,
        inn: req.inn,
        rs: req.rs,
        accountant: req.accountant.to_owned(),
    })
}

type UpstreamHandle = (SocketAddr, Arc<AtomicBool>, thread::JoinHandle<Vec<String>>);

fn spawn_mock_upstream(epoch: String) -> Result<UpstreamHandle, Box<dyn Error>> {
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
                            r#"{{"choices":[{{"message":{{"content":"Оплата согласована для [V{epoch}_1]"}}}}]}}"#
                        ),
                        1 => format!(
                            r#"{{"choices":[{{"message":{{"content":"Сверка 90: [V{epoch}_1] и [V{epoch}_6]"}}}}]}}"#
                        ),
                        2 => format!(
                            r#"{{"choices":[{{"message":{{"content":"Сверка 180: [V{epoch}_11]"}}}}]}}"#
                        ),
                        3 => r#"{"choices":[{"message":{"content":"PDF документ принят"}}]}"#
                            .to_owned(),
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

fn run_proxy_exchange(
    upstream_addr: SocketAddr,
    gate2_sock: &Path,
    visual_sock: &Path,
    dir: &Path,
    fx: &E2eFixtures,
    epoch: &str,
    client: SessionClient,
) -> TestResult {
    let proxy = bind_proxy(
        upstream_addr,
        gate2_sock,
        Some(visual_sock.to_owned()),
        client.clone(),
    )?;
    let t1 = format!("[V{epoch}_1]");
    let t6 = format!("[V{epoch}_6]");
    let t11 = format!("[V{epoch}_11]");

    let r0 = post_json(proxy.local_addr(), &openai_png_payload(&fx.png_0))?;
    assert!(r0.starts_with("HTTP/1.1 200 OK"), "{r0}");
    assert!(!r0.contains(&t1) && r0.contains(&fx.inn), "0deg {t1}: {r0}");

    let r90 = post_json(proxy.local_addr(), &openai_png_payload(&fx.png_90))?;
    assert!(r90.starts_with("HTTP/1.1 200 OK"), "{r90}");
    assert!(r90.contains(&t1) && !r90.contains(&t6) && r90.contains(&fx.inn));

    let gem180 = json!({"contents": [{"role": "user", "parts": [
        {"inlineData": {"mimeType": "image/png", "data": encode_base64(&fx.png_180)}}
    ]}]});
    let r180 = post_json(proxy.local_addr(), &gem180.to_string())?;
    assert!(r180.starts_with("HTTP/1.1 200 OK"), "{r180}");
    assert!(!r180.contains(&t11) && r180.contains(&fx.inn));

    let rpdf = post_json(proxy.local_addr(), &anthropic_pdf_payload(&fx.hostile_pdf_2p))?;
    assert!(rpdf.starts_with("HTTP/1.1 200 OK"), "{rpdf}");

    for bad in [&fx.png_blur, &fx.png_corrupt] {
        let resp = post_json(proxy.local_addr(), &openai_png_payload(bad))?;
        assert!(resp.starts_with("HTTP/1.1 415 Unsupported Media Type"), "{resp}");
    }
    proxy.shutdown();

    for opt_sock in [None, Some(dir.join("missing.sock"))] {
        let p = bind_proxy(upstream_addr, gate2_sock, opt_sock, client.clone())?;
        let resp = post_json(p.local_addr(), &openai_png_payload(&fx.png_0))?;
        assert!(resp.starts_with("HTTP/1.1 415 Unsupported Media Type"), "{resp}");
        p.shutdown();
    }
    Ok(())
}

fn verify_live_gate2_outage_fails_closed(
    upstream_addr: SocketAddr,
    dir: &Path,
    models_dir: &Path,
    runtime: &Path,
    doc_ori: Option<&str>,
    fx: &E2eFixtures,
    client: SessionClient,
) -> TestResult {
    let temp_g2_sock = dir.join("ephemeral-gate2.sock");
    let temp_vis_sock = dir.join("ephemeral-visual.sock");
    let g2 = MockGate2Server::spawn(temp_g2_sock.clone())?;
    let (_vis_guard, _ep) = spawn_visual_daemon(
        &temp_vis_sock,
        &temp_g2_sock,
        models_dir,
        runtime,
        doc_ori,
        None,
    )?;
    g2.shutdown();
    let p = bind_proxy(upstream_addr, &temp_g2_sock, Some(temp_vis_sock), client)?;
    let resp = post_json(p.local_addr(), &openai_png_payload(&fx.png_0))?;
    assert!(
        resp.starts_with("HTTP/1.1 415 Unsupported Media Type"),
        "live serve-visual with dead Gate 2 must fail closed 415: {resp}"
    );
    p.shutdown();
    Ok(())
}

fn verify_upstream_payloads(
    received: &[String],
    fx: &E2eFixtures,
    epoch: &str,
    models_dir: &Path,
    runtime: &Path,
) -> TestResult {
    assert_eq!(received.len(), 4);
    let env = init_ort_env(runtime)?;
    let mut ocr = load_ocr_engine(&env, models_dir)?;
    let ocr_png0 = verify_upstream_png_clean(
        received.first().ok_or("missing req0")?,
        &fx.invoice.canaries,
        &mut ocr,
        false,
    )?;
    assert!(
        ocr_reads_exact_v16hex_tag(&ocr_png0, epoch),
        "actual OCR must read exact full [V{epoch}_<n>] from emitted PNG pixels; got: {ocr_png0:?}"
    );
    let _ = verify_upstream_png_clean(
        received.get(1).ok_or("missing req1")?,
        &fx.invoice.canaries,
        &mut ocr,
        false,
    )?;
    let _ = verify_upstream_png_clean(
        received.get(2).ok_or("missing req2")?,
        &fx.invoice.canaries,
        &mut ocr,
        true,
    )?;
    let all_pdf_canaries = [
        PDF_CANARIES[0],
        PDF_CANARIES[1],
        PDF_CANARIES[2],
        PDF_CANARIES[3],
        PDF_CANARIES[4],
        fx.inn.as_str(),
        fx.rs.as_str(),
        fx.accountant.as_str(),
        "Соколова",
    ];
    let (_cdr_bytes, pdf_texts) = verify_upstream_pdf_clean_and_ocr(
        received.get(3).ok_or("missing req3")?,
        2,
        &all_pdf_canaries,
        &mut ocr,
    )?;
    assert!(
        pdf_texts.iter().any(|t| ocr_reads_exact_v16hex_tag(t, epoch)),
        "actual OCR must read exact full [V{epoch}_<n>] from emitted PDF pixels; got: {pdf_texts:?}"
    );
    Ok(())
}

/// Requires a literal `[V<16 lowercase hex>_<ASCII digits>]` placeholder token from emitted OCR
/// pixels with zero character folding or normalization (`[`, uppercase `V`, exact 16 lowercase hex
/// digits `[0-9a-f]`, `_`, non-empty ASCII digits `[0-9]+`, and closing `]`).
fn ocr_reads_exact_v16hex_tag(ocr_text: &str, epoch: &str) -> bool {
    if epoch.len() != 16 || !epoch.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return false;
    }
    let prefix = format!("[V{epoch}_");
    ocr_text.lines().any(|line| {
        let Some(rest) = line.trim().strip_prefix(&prefix) else {
            return false;
        };
        let Some(digits) = rest.strip_suffix(']') else {
            return false;
        };
        !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
    })
}

#[test]
fn ocr_reads_exact_v16hex_tag_requires_literal_ascii_without_folding() {
    let epoch = "abcd0123456789ef";
    assert!(ocr_reads_exact_v16hex_tag("[Vabcd0123456789ef_1]", epoch));
    assert!(ocr_reads_exact_v16hex_tag(
        "header\n  [Vabcd0123456789ef_12]  \nfooter",
        epoch
    ));
    assert!(!ocr_reads_exact_v16hex_tag("[vabcd0123456789ef_1]", epoch));
    assert!(!ocr_reads_exact_v16hex_tag("[VabcdO123456789ef_1]", epoch));
    assert!(!ocr_reads_exact_v16hex_tag("[Vabcd0123456789ef_O]", epoch));
    assert!(!ocr_reads_exact_v16hex_tag("[Vаbcd0123456789ef_1]", epoch));
    assert!(!ocr_reads_exact_v16hex_tag("[Vabcd0123456789ef_1", epoch));
    assert!(!ocr_reads_exact_v16hex_tag("[Vabcd0123456789ef_]", epoch));
}
