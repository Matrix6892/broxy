//! Helpers for `proxy_visual_e2e` live UDS + HTTP proxy verification.

use std::{
    error::Error,
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpStream},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::Duration,
};

use broxy_proxy::{
    ContourToggle, FreeTextGuardMode, ProxyConfig, ProxyError, ProxyRuntimeOptions, ProxyServer,
    RuEgressPolicy, RuGuardConfig, SessionClient, WireMicroTokens, decode_base64_bounded,
    encode_base64, parse_data_uri_attachment,
};
use serde_json::{Value, json};
use visual_lab::{
    domain::{
        image_buf::RgbImageBuf,
        ocr_post::{OcrGateConfig, OcrVerdict},
        pdf_audit::text_contains_sensitive_needle,
        synth_docs::FontPack,
    },
    shell::{
        ort_ocr::OnnxOcrEngine,
        pdf_cdr::{audit_cdr_pdf_pages, rasterize_pdf},
    },
};

pub struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if self.0.kill().is_ok() && self.0.wait().is_ok() {
            // Child terminated cleanly.
        }
    }
}

pub fn spawn_visual_daemon(
    visual_sock: &Path,
    gate2_sock: &Path,
    models_dir: &Path,
    runtime: &Path,
    doc_ori: Option<&str>,
    dinov2: Option<&str>,
) -> Result<(ChildGuard, String), Box<dyn Error>> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_visual-lab"));
    cmd.args(["serve-visual", "--socket"])
        .arg(visual_sock)
        .arg("--gate2-socket")
        .arg(gate2_sock)
        .arg("--models-dir")
        .arg(models_dir)
        .arg("--runtime")
        .arg(runtime)
        .args(["--threads", "4", "--no-rf-detr"])
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    if let Some(ori) = doc_ori {
        cmd.arg("--doc-ori-model").arg(ori);
    }
    if let Some(d) = dinov2 {
        cmd.arg("--dinov2-model").arg(d);
    }
    let mut child = cmd.spawn()?;
    let stderr = child.stderr.take().ok_or("missing visuald stderr")?;
    let guard = ChildGuard(child);
    let mut line = String::new();
    let _bytes = BufReader::new(stderr).read_line(&mut line)?;
    let ready: Value = serde_json::from_str(line.trim())
        .map_err(|_| format!("visuald did not start cleanly: {line}"))?;
    if ready.get("status").and_then(Value::as_str) != Some("ready") {
        return Err(format!("visuald not ready: {line}").into());
    }
    let epoch = ready
        .get("alias_epoch")
        .and_then(Value::as_str)
        .ok_or("missing alias_epoch in ready JSON")?
        .to_owned();
    Ok((guard, epoch))
}

pub fn verify_upstream_png_clean(
    body: &str,
    canaries: &[String],
    ocr: &mut OnnxOcrEngine,
    is_gemini: bool,
) -> Result<String, Box<dyn Error>> {
    let val: Value = serde_json::from_str(body)?;
    let b64 = if is_gemini {
        val.pointer("/contents/0/parts/0/inlineData/data")
            .and_then(Value::as_str)
            .ok_or("missing gemini b64")?
            .to_owned()
    } else {
        let user_msg = val
            .get("messages")
            .and_then(Value::as_array)
            .and_then(|arr| {
                arr.iter()
                    .find(|m| m.get("role").and_then(Value::as_str) == Some("user"))
            })
            .ok_or("missing openai user message")?;
        let uri = user_msg
            .pointer("/content/0/image_url/url")
            .and_then(Value::as_str)
            .ok_or("missing openai uri")?;
        let (_media, raw_b64) = parse_data_uri_attachment(uri).ok_or("bad data uri")?;
        raw_b64.to_owned()
    };
    let png = decode_base64_bounded(&b64, 16 * 1024 * 1024).ok_or("bad png b64")?;
    for c in canaries {
        assert!(
            !png.windows(c.len()).any(|w| w == c.as_bytes()),
            "raw canary {c} in PNG"
        );
    }
    let rgb = image::load_from_memory(&png)?.to_rgb8();
    let buf = RgbImageBuf::from_raw(rgb.width(), rgb.height(), rgb.into_raw())?;
    let open = OcrGateConfig {
        min_median_conf: 0.0,
        min_line_conf: 0.0,
        min_char_conf: 0.0,
        max_low_conf_ratio: 1.0,
        min_sharpness: 0.0,
    };
    let (verdict, _) = ocr.run_page(&buf, open)?;
    let OcrVerdict::Readable(doc) = verdict else {
        return Err("upstream masked PNG OCR unreadable".into());
    };
    for c in canaries {
        assert!(
            !text_contains_sensitive_needle(&doc, c, &[]),
            "OCR canary {c} leaked: {}",
            doc.full_text
        );
    }
    Ok(doc.full_text)
}

pub fn verify_upstream_pdf_clean_and_ocr(
    body: &str,
    expected_pages: usize,
    canaries: &[&str],
    ocr: &mut OnnxOcrEngine,
) -> Result<(Vec<u8>, Vec<String>), Box<dyn Error>> {
    let pdf_json: Value = serde_json::from_str(body)?;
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
    let audit = audit_cdr_pdf_pages(&cdr_bytes, expected_pages, canaries)?;
    assert!(
        audit.passed && audit.canary_hits == 0 && audit.structure.text_operator_count == 0,
        "emitted PDF audit failed: {audit:?}"
    );
    let rendered = rasterize_pdf(&cdr_bytes, 2.0)?;
    assert_eq!(rendered.len(), expected_pages);
    let open = OcrGateConfig {
        min_median_conf: 0.0,
        min_line_conf: 0.0,
        min_char_conf: 0.0,
        max_low_conf_ratio: 1.0,
        min_sharpness: 0.0,
    };
    let mut page_texts = Vec::with_capacity(expected_pages);
    for (idx, page) in rendered.iter().enumerate() {
        let (verdict, _) = ocr.run_page(page, open)?;
        let OcrVerdict::Readable(doc) = verdict else {
            return Err(format!("emitted PDF page {} OCR unreadable", idx + 1).into());
        };
        for c in canaries {
            assert!(
                !text_contains_sensitive_needle(&doc, c, &[]),
                "emitted PDF page {} leaked canary {c}: {}",
                idx + 1,
                doc.full_text
            );
        }
        page_texts.push(doc.full_text);
    }
    Ok((cdr_bytes, page_texts))
}

pub fn anthropic_pdf_payload(pdf: &[u8]) -> String {
    json!({"model": "claude-4", "max_tokens": 64, "messages": [{"role": "user", "content": [{
        "type": "document",
        "source": {"type": "base64", "media_type": "application/pdf", "data": encode_base64(pdf)}
    }]}]})
    .to_string()
}

pub fn create_private_tmp_dir(tag: &str) -> Result<PathBuf, Box<dyn Error>> {
    let short = tag.bytes().next().map_or('t', char::from);
    let dir = std::env::temp_dir().join(format!("v{short}{:x}", std::process::id()));
    if dir.exists() {
        fs::remove_dir_all(&dir)?;
    }
    fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(dir)
}

pub fn load_fonts() -> Result<FontPack, Box<dyn Error>> {
    Ok(FontPack {
        sans: fs::read("/usr/share/fonts/truetype/LiberationSans-Regular.ttf")?,
        serif: fs::read("/usr/share/fonts/truetype/LiberationSerif-Regular.ttf")?,
        mono_bold: fs::read("/usr/share/fonts/truetype/LiberationMono-Bold.ttf")?,
    })
}

pub fn openai_png_payload(png: &[u8]) -> String {
    json!({"model": "gpt-5", "messages": [{"role": "user", "content": [
        {"type": "image_url", "image_url": {"url": format!("data:image/png;base64,{}", encode_base64(png))}}
    ]}]})
    .to_string()
}

pub fn bind_proxy(
    upstream_addr: SocketAddr,
    gate2_sock: &Path,
    visual_socket: Option<PathBuf>,
    session: SessionClient,
) -> Result<ProxyServer, ProxyError> {
    ProxyServer::bind_with_options(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".into(),
            upstream_url: format!("http://{upstream_addr}"),
            ..ProxyConfig::default()
        },
        ProxyRuntimeOptions {
            ru_egress: RuEgressPolicy::RuDeidentifiedCloud,
            wire_micro_tokens: WireMicroTokens::On,
            ru_guard: RuGuardConfig {
                enabled: ContourToggle::On,
                free_text: FreeTextGuardMode::Gate2UnixSocket(gate2_sock.to_owned()),
                wire_micro_tokens: ContourToggle::On,
                visual_socket,
                visual_timeout_ms: 25_000,
                ..RuGuardConfig::default()
            },
            ..Default::default()
        },
        session,
    )
}

pub fn post_json(addr: SocketAddr, body: &str) -> std::io::Result<String> {
    let mut s = TcpStream::connect(addr)?;
    s.set_read_timeout(Some(Duration::from_secs(30)))?;
    let wire = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(wire.as_bytes())?;
    s.flush()?;
    let mut out = Vec::new();
    let _bytes = s.read_to_end(&mut out)?;
    Ok(String::from_utf8_lossy(&out).to_string())
}

pub fn read_http_body(stream: &mut TcpStream) -> String {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 8192];
    let mut header_end = None;
    let mut content_len = 0_usize;
    while let Ok(n) = stream.read(&mut tmp) {
        if n == 0 {
            break;
        }
        if let Some(chunk) = tmp.get(..n) {
            buf.extend_from_slice(chunk);
        }
        if header_end.is_none()
            && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
        {
            header_end = Some(pos + 4);
            let head = String::from_utf8_lossy(buf.get(..pos).unwrap_or(&[]));
            for line in head.lines() {
                if let Some((k, v)) = line.split_once(':')
                    && k.trim().eq_ignore_ascii_case("content-length")
                {
                    content_len = v.trim().parse().unwrap_or(0);
                }
            }
        }
        if let Some(end) = header_end
            && buf.len() >= end + content_len
        {
            return String::from_utf8_lossy(buf.get(end..end + content_len).unwrap_or(&[]))
                .to_string();
        }
    }
    String::new()
}
