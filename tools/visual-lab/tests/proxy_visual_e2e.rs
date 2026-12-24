//! Live end-to-end integration test: real `broxy-proxy` + live `visual-lab serve-visual` UDS 0600
//! + live `broxy-gate2d` UDS 0600 covering 0°/90°/180° invoices, hostile PDF CDR, and 415 blocks.

#[path = "proxy_visual_e2e/helpers.rs"]
mod helpers;

use std::{
    error::Error,
    fs,
    io::Write,
    net::{SocketAddr, TcpListener},
    path::{Path, PathBuf},
    thread,
    time::Duration,
};

use broxy_proxy::{SessionClient, SessionDaemon, decode_base64_bounded, encode_base64};
use helpers::{
    bind_proxy, load_fonts, openai_png_payload, post_json, read_http_body, spawn_visual_daemon,
    verify_upstream_png_clean,
};
use serde_json::{Value, json};
use visual_lab::{
    domain::synth_docs::{SynthDocument, build_invoice_doc, synth_requisites},
    shell::{
        ort_ocr::{OnnxOcrEngine, init_ort_env},
        pdf_cdr::audit_cdr_pdf,
        pdf_hostile::{HostilePdfSpec, build_hostile_cyrillic_pdf},
        raster_clean::encode_clean_png,
        w3_extras::build_barcode_scenarios,
        w3_metrics::{SHA_DET_V5, SHA_REC_V6_ONNX, SHA_REC_V6_YML, pinned},
    },
};

type TestResult = Result<(), Box<dyn Error>>;

const PDF_CANARIES: [&str; 5] = [
    "CANARY_TR3_E2E_111",
    "CANARY_INFO_E2E_222",
    "CANARY_ANNOT_E2E_333",
    "CANARY_EMBED_E2E_444",
    "CANARY_XMP_E2E_555",
];

struct E2eFixtures {
    invoice: SynthDocument,
    png_0: Vec<u8>,
    png_90: Vec<u8>,
    png_180: Vec<u8>,
    png_blur: Vec<u8>,
    png_corrupt: Vec<u8>,
    hostile_pdf: Vec<u8>,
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

    let dir = std::env::temp_dir().join(format!("broxy-vis-live-e2e-{}", std::process::id()));
    if dir.exists() {
        fs::remove_dir_all(&dir)?;
    }
    fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    }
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
    let (upstream_addr, srv) = spawn_mock_upstream(alias_epoch.clone())?;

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
    session.shutdown();

    let received = match srv.join() {
        Ok(v) => v,
        Err(_) => return Err("upstream thread panicked".into()),
    };
    verify_upstream_payloads(&received, &fx, &models_dir, &runtime)?;
    fs::remove_dir_all(&dir)?;
    Ok(())
}

fn build_e2e_fixtures() -> Result<E2eFixtures, Box<dyn Error>> {
    let fonts = load_fonts()?;
    let invoice = build_invoice_doc(&fonts)?;
    let (_good_bc, corrupt_qr) = build_barcode_scenarios(&fonts)?;
    let req = synth_requisites()?;
    let hostile_pdf = build_hostile_cyrillic_pdf(&HostilePdfSpec {
        ttf_bytes: fonts.sans,
        visible_lines: vec![
            "Счет 1С № 991-ПДФ от 20.11.2026".to_owned(),
            format!("Поставщик: {} ИНН {} КПП {}", req.org, req.inn, req.kpp),
            format!("БИК {} р/с {}", req.bik, req.rs),
            format!("Главный бухгалтер: {}", req.accountant),
        ],
        hidden_tr3_canary: PDF_CANARIES[0].to_owned(),
        info_canary: PDF_CANARIES[1].to_owned(),
        annot_canary: PDF_CANARIES[2].to_owned(),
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
        hostile_pdf,
        inn: req.inn,
        rs: req.rs,
        accountant: req.accountant.to_owned(),
    })
}

type UpstreamHandle = (SocketAddr, thread::JoinHandle<Vec<String>>);

fn spawn_mock_upstream(epoch: String) -> Result<UpstreamHandle, Box<dyn Error>> {
    let upstream = TcpListener::bind("127.0.0.1:0")?;
    let addr = upstream.local_addr()?;
    let handle = thread::spawn(move || -> Vec<String> {
        let mut received = Vec::new();
        for idx in 0..4_usize {
            let Ok((mut c, _)) = upstream.accept() else {
                break;
            };
            if c.set_read_timeout(Some(Duration::from_secs(10))).is_err() {
                break;
            }
            received.push(read_http_body(&mut c));
            // Each invoice has 1 Gate-2 blocked line (NOT aliased) + 5 reversible [V<epoch>_<n>] aliases.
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
                _ => r#"{"choices":[{"message":{"content":"PDF документ принят"}}]}"#.to_owned(),
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                reply.len()
            );
            if c.write_all(resp.as_bytes()).is_err() {
                break;
            }
        }
        received
    });
    Ok((addr, handle))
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

    // (a1) Normal 0°, (a2) rotated 90° CW, (a3) rotated 180° Cyrillic invoices + 64-bit [V<16hex>_<n>].
    let r0 = post_json(proxy.local_addr(), &openai_png_payload(&fx.png_0))?;
    assert!(r0.starts_with("HTTP/1.1 200 OK"), "{r0}");
    assert!(
        !r0.contains(&t1) && r0.contains(&fx.inn),
        "0deg {t1} not restored to INN: {r0}"
    );
    let r90 = post_json(proxy.local_addr(), &openai_png_payload(&fx.png_90))?;
    assert!(r90.starts_with("HTTP/1.1 200 OK"), "{r90}");
    assert!(
        r90.contains(&t1) && !r90.contains(&t6) && r90.contains(&fx.inn),
        "90deg must restore own {t6} to INN while keeping prior request {t1} isolated: {r90}"
    );
    let gem180 = json!({"contents": [{"role": "user", "parts": [
        {"inlineData": {"mimeType": "image/png", "data": encode_base64(&fx.png_180)}}
    ]}]});
    let r180 = post_json(proxy.local_addr(), &gem180.to_string())?;
    assert!(r180.starts_with("HTTP/1.1 200 OK"), "{r180}");
    assert!(
        !r180.contains(&t11) && r180.contains(&fx.inn),
        "180deg {t11} not restored: {r180}"
    );

    // (b) Hostile Cyrillic PDF via Anthropic document block -> image-only CDR PDF.
    let anth_pdf = json!({"model": "claude-4", "max_tokens": 64, "messages": [{"role": "user", "content": [{
        "type": "document",
        "source": {"type": "base64", "media_type": "application/pdf", "data": encode_base64(&fx.hostile_pdf)}
    }]}]});
    let rpdf = post_json(proxy.local_addr(), &anth_pdf.to_string())?;
    assert!(rpdf.starts_with("HTTP/1.1 200 OK"), "{rpdf}");

    // (c1) Blurry scan & (c2) corrupt QR -> hard 415 BLOCK_BINARY.
    let rblur = post_json(proxy.local_addr(), &openai_png_payload(&fx.png_blur))?;
    assert!(
        rblur.starts_with("HTTP/1.1 415 Unsupported Media Type"),
        "{rblur}"
    );
    let rcorrupt = post_json(proxy.local_addr(), &openai_png_payload(&fx.png_corrupt))?;
    assert!(
        rcorrupt.starts_with("HTTP/1.1 415 Unsupported Media Type"),
        "{rcorrupt}"
    );
    proxy.shutdown();

    // (c3) Disabled visual_socket & (c4) dead visual_socket -> hard 415 BLOCK_BINARY.
    let p_off = bind_proxy(upstream_addr, gate2_sock, None, client.clone())?;
    let roff = post_json(p_off.local_addr(), &openai_png_payload(&fx.png_0))?;
    assert!(
        roff.starts_with("HTTP/1.1 415 Unsupported Media Type"),
        "{roff}"
    );
    p_off.shutdown();

    let p_dead = bind_proxy(
        upstream_addr,
        gate2_sock,
        Some(dir.join("missing.sock")),
        client,
    )?;
    let rdead = post_json(p_dead.local_addr(), &openai_png_payload(&fx.png_0))?;
    assert!(
        rdead.starts_with("HTTP/1.1 415 Unsupported Media Type"),
        "{rdead}"
    );
    p_dead.shutdown();
    Ok(())
}

fn verify_upstream_payloads(
    received: &[String],
    fx: &E2eFixtures,
    models_dir: &Path,
    runtime: &Path,
) -> TestResult {
    assert_eq!(
        received.len(),
        4,
        "upstream must receive only the 4 sanitized requests"
    );
    let env = init_ort_env(runtime)?;
    let mut ocr = OnnxOcrEngine::load(
        &env,
        &pinned(&models_dir.join("ppocrv5_det/inference.onnx"), SHA_DET_V5),
        &pinned(
            &models_dir.join("ppocrv6_small_cyr_rec/inference.onnx"),
            SHA_REC_V6_ONNX,
        ),
        &pinned(
            &models_dir.join("ppocrv6_small_cyr_rec/inference.yml"),
            SHA_REC_V6_YML,
        ),
        640,
        4,
    )?;
    verify_upstream_png_clean(
        received.first().ok_or("missing req0")?,
        &fx.invoice.canaries,
        &mut ocr,
        false,
    )?;
    verify_upstream_png_clean(
        received.get(1).ok_or("missing req1")?,
        &fx.invoice.canaries,
        &mut ocr,
        false,
    )?;
    verify_upstream_png_clean(
        received.get(2).ok_or("missing req2")?,
        &fx.invoice.canaries,
        &mut ocr,
        true,
    )?;

    let pdf_json: Value = serde_json::from_str(received.get(3).ok_or("missing req3")?)?;
    let pdf_b64 = pdf_json
        .get("messages")
        .and_then(Value::as_array)
        .and_then(|arr| {
            arr.iter()
                .find(|m| m.get("role").and_then(Value::as_str) == Some("user"))
        })
        .and_then(|m| m.pointer("/content/0/source/data"))
        .and_then(Value::as_str)
        .ok_or("missing upstream pdf b64")?;
    let cdr_bytes = decode_base64_bounded(pdf_b64, 16 * 1024 * 1024).ok_or("bad pdf b64")?;
    let all_pdf_canaries = [
        PDF_CANARIES[0],
        PDF_CANARIES[1],
        PDF_CANARIES[2],
        PDF_CANARIES[3],
        PDF_CANARIES[4],
        fx.inn.as_str(),
        fx.rs.as_str(),
        fx.accountant.as_str(),
    ];
    let audit = audit_cdr_pdf(&cdr_bytes, &all_pdf_canaries)?;
    assert!(audit.passed && audit.canary_hits == 0 && audit.structure.text_operator_count == 0);
    Ok(())
}
