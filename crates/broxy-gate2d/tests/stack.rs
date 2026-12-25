//! Integration through the same actor used for cloud-bound text.
use broxy_gate2d::domain::wire::{Hit, Kind, response};
use broxy_proxy::{
    BLOCKED_GATE2_MARKER, ContourToggle, FreeTextGuardMode, Gate2Request, RuGuardActor,
    RuGuardConfig, probe_gate2_v1_socket,
};
use broxy_vault::VaultConfig;
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    os::unix::{fs::PermissionsExt, net::UnixListener},
    path::Path,
};

fn guard(path: &Path) -> Result<RuGuardActor, broxy_proxy::ProxyError> {
    RuGuardActor::spawn(
        RuGuardConfig {
            enabled: ContourToggle::On,
            free_text: FreeTextGuardMode::Gate2UnixSocket(path.to_owned()),
            ..RuGuardConfig::default()
        },
        VaultConfig::default(),
    )
}

#[test]
fn gate1_then_verified_masks_or_blocks() -> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("g2-{}", std::process::id()));
    fs::create_dir(&dir)?;
    let path = dir.join("gate.sock");
    let listener = UnixListener::bind(&path)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    let inn = (0..100)
        .map(|x| format!("9900001234{x:02}"))
        .find(|s| broxy_ru_pii::is_valid_inn_12(s))
        .ok_or("synthetic checksum")?;
    assert!(!broxy_ru_pii::scan_ru_pii(&format!("ИНН {inn}")).is_empty());
    let text = format!("ИНН {inn}. Автор Везлин Георгий");
    let worker = std::thread::spawn(move || -> broxy_gate2d::shell::Result<()> {
        let (mut stream, _) = listener.accept()?;
        let mut line = String::new();
        BufReader::new(&stream).read_line(&mut line)?;
        let req: Gate2Request = serde_json::from_str(&line)?;
        assert!(!req.text.contains(&inn));
        let wire = response(
            &req,
            &[Hit {
                substring: "Везлин Георгий".into(),
                kind: Kind::Person,
            }],
        )?;
        stream.write_all(wire.as_bytes())?;
        Ok(())
    });
    let actor = guard(&path)?;
    let out = String::from_utf8(actor.client().redact_outbound_text(text.into_bytes())?)?;
    worker
        .join()
        .map_err(|_| "worker panic")?
        .map_err(|e| e.to_string())?;
    fs::remove_file(&path)?;
    fs::remove_dir(dir)?;
    assert!(!out.contains("Везлин"));
    assert!(out.contains("Автор"));
    let blocked = actor
        .client()
        .redact_outbound_text("Нет сокета".as_bytes().to_vec())?;
    assert_eq!(blocked, BLOCKED_GATE2_MARKER.as_bytes());
    assert!(probe_gate2_v1_socket(&path, 500).is_err());
    Ok(())
}

#[test]
#[ignore = "requires the separately trained local ONNX model and a private socket"]
fn live_model() -> Result<(), Box<dyn std::error::Error>> {
    let socket = std::env::var("GATE2_TEST_SOCKET")?;
    let path = Path::new(&socket);
    probe_gate2_v1_socket(path, 500)?;
    let actor = guard(path)?;
    let normal = "Норма: глюкоза 3.9–5.5 ммоль/л. Таблица 81.";
    assert_eq!(
        actor
            .client()
            .redact_outbound_text(normal.as_bytes().to_vec())?,
        normal.as_bytes()
    );
    let name = "Ромзенин Лев Иванович";
    let text = format!("Передать документы {name} до конца дня. №735");
    let out = String::from_utf8(actor.client().redact_outbound_text(text.into_bytes())?)?;
    assert!(!out.contains("Ромзенин"));
    assert!(out.contains("документы") && out.contains("до конца дня"));
    Ok(())
}

#[test]
fn cloud_bank_message_fails_closed_as_one_document() -> Result<(), Box<dyn std::error::Error>> {
    let actor = guard(Path::new("/dev/null/nonexistent.sock"))?;
    let client = actor.client();
    for input in [
        "1CClientBankExchange\nНазначениеПлатежа=Оплата\nДополнение=личная запись",
        "Свободное примечание к формату 1CClientBankExchange",
    ] {
        let out = client.redact_outbound_text(input.as_bytes().to_vec())?;
        assert_eq!(out, BLOCKED_GATE2_MARKER.as_bytes());
    }
    Ok(())
}

#[test]
#[ignore = "uses an isolated ONNX server and measures the next request after a disconnect"]
fn cancelled_peer_frees_the_worker() -> Result<(), Box<dyn std::error::Error>> {
    use std::{
        os::unix::net::UnixStream,
        time::{Duration, Instant},
    };
    let socket = std::env::var("GATE2_TEST_SOCKET")?;
    let path = Path::new(&socket);
    probe_gate2_v1_socket(path, 1500)?;
    let request = Gate2Request::new("cancel-review".into(), "Сводка за день. ".repeat(1600));
    let mut bytes = serde_json::to_vec(&request)?;
    bytes.push(b'\n');
    assert!(bytes.len() < 65536);
    let mut stream = UnixStream::connect(path)?;
    stream.write_all(&bytes)?;
    stream.shutdown(std::net::Shutdown::Write)?;
    std::thread::sleep(Duration::from_millis(80));
    drop(stream);
    let clock = Instant::now();
    probe_gate2_v1_socket(path, 1500)?;
    let elapsed = clock.elapsed();
    println!("probe_after_disconnect_us={}", elapsed.as_micros());
    assert!(elapsed < Duration::from_millis(1000));
    Ok(())
}
