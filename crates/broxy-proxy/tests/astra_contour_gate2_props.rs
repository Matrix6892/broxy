//! Class-level property & live E2E tests closing Astra P0-06, P0-08, P0-09, P1-01, P1-02,
//! P1-05, P1-07, and P2-02:
//! - Linear `ApprovedODataAction::synthesize_call` escapes arbitrary quotes/JSON injection.
//! - Duplicate `$top`, `$expand`, forbidden read entities (`Catalog_Users`), SQL `LIMIT a+b`,
//!   and upstream row-budget overflow are blocked fail-closed.
//! - Perimeter check blocks every public IP address for local sinks.
//! - Unified `broxy.gate2.v1` closes ALL repeat occurrences (`"Test Test"`) and rejects
//!   protocol/request_id drift or empty sensitive spans.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::thread;
use std::time::Duration;

use broxy_contour::{ActionGuard, Kopecks, ODataRequest, RowBudget, VatRate};
use broxy_proxy::{
    ContourGateway, ContourGatewayConfig, ContourGuardConfig, ContourToggle, Gate2Decision,
    RuGuardActor, RuGuardConfig, is_local_perimeter_addr, verify_gate2_v1_response,
};
use broxy_vault::{SinkId, VaultConfig};
use proptest::prelude::*;

fn gate_cases(default: u32) -> u32 {
    std::env::var("BROXY_GATE_CASES")
        .ok()
        .and_then(|v| v.parse::<u32>().ok())
        .filter(|&n| n > 0)
        .map_or(default, |n| n.max(default))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(gate_cases(256)))]

    #[test]
    fn prop_linear_draft_rehydration_always_produces_valid_json_with_posted_false(
        evil_name in r#"([A-Za-zА-Яа-я0-9 "\\\n{},:]{1,40})"#
    ) {
        let guard = ActionGuard::draft_only(RowBudget::DEFAULT_SAFE);
        let req = ODataRequest {
            method: "POST".into(),
            path: "/Document_АктСверки".into(),
            body: Some(r#"{"Posted":false,"Контрагент":"@O1"}"#.into()),
        };
        let approved = guard.authorize_odata_request(&req).expect("valid draft");
        let call = approved
            .synthesize_call(
                |leaf| Ok::<String, String>(leaf.replace("@O1", &evil_name)),
                |e| e,
            )
            .expect("synthesize");
        let body = call.body.expect("draft body");
        let parsed: serde_json::Value = serde_json::from_str(&body).expect("must be valid JSON!");
        prop_assert_eq!(parsed["Posted"].as_bool(), Some(false));
        prop_assert_eq!(parsed["Контрагент"].as_str(), Some(evil_name.as_str()));
    }

    #[test]
    fn prop_odata_and_sql_guards_block_duplicate_top_expand_forbidden_reads_and_limit_math(
        big_top in 501u32..5000,
        small_top in 1u32..100,
        add_n in 1u32..50,
    ) {
        let guard = ActionGuard::draft_only(RowBudget::new(500).expect("500"));
        for bad_path in [
            format!("/Catalog_Контрагенты?$top={big_top}&$top={small_top}"),
            format!("/Catalog_Контрагенты?$top={small_top}&$expand=Owner"),
            format!("/Catalog_Users?$top={small_top}"),
            format!("/Catalog_Пользователи?$top={small_top}"),
            format!("/Catalog_Контрагенты?$top={small_top}&$unknown=1"),
        ] {
            let res = guard.authorize_odata_request(&ODataRequest {
                method: "GET".into(),
                path: bad_path.clone(),
                body: None,
            });
            prop_assert!(res.is_err(), "OData bypass accepted: {bad_path}");
        }
        // Encoded %24top=1 MUST still work cleanly when single and valid.
        let ok = guard.authorize_odata_request(&ODataRequest {
            method: "GET".into(),
            path: format!("/Catalog_Контрагенты?%24top={small_top}"),
            body: None,
        });
        prop_assert!(ok.is_ok(), "valid %24top rejected");

        // SQL arithmetic LIMIT 500 + N MUST be rejected.
        let bad_sql = format!("SELECT id FROM invoices LIMIT 500 + {add_n}");
        prop_assert!(guard.authorize_sql(&bad_sql).is_err());
    }

    #[test]
    fn prop_perimeter_check_blocks_public_ipv4_and_allows_loopback_and_rfc1918(
        a in any::<u8>(),
        b in any::<u8>(),
        c in any::<u8>(),
        d in any::<u8>(),
        port in 1u16..65535,
    ) {
        let ip = Ipv4Addr::new(a, b, c, d);
        let addr = SocketAddr::new(IpAddr::V4(ip), port);
        let expected_local = ip.is_loopback() || ip.is_private() || ip.is_link_local();
        prop_assert_eq!(is_local_perimeter_addr(addr), expected_local, "perimeter ip mismatch");
    }

    #[test]
    fn prop_gate2_v1_closes_every_repeat_occurrence_and_rejects_protocol_drift(
        secret in "[А-Я][а-я]{4,10}",
        req_id in "[0-9a-f]{8,16}",
    ) {
        let text = format!("Заметка: {secret} и снова {secret} (повтор {secret})");
        let start = text.find(&secret).expect("pos");
        let end = start + secret.len();
        let reply = serde_json::json!({
            "protocol": "broxy.gate2.v1",
            "request_id": req_id,
            "verdict": "sensitive",
            "spans": [{"start_byte": start, "end_byte": end, "text": secret, "kind": "org"}]
        })
        .to_string();

        let decision = verify_gate2_v1_response(&req_id, &text, &reply);
        match decision {
            Gate2Decision::RedactSpans(spans) => {
                prop_assert_eq!(spans.len(), 3, "all 3 occurrences must be closed: {:?}", spans);
            }
            other => prop_assert!(false, "expected RedactSpans, got {:?}", other),
        }

        // Wrong request_id or empty sensitive spans MUST fail closed!
        prop_assert!(
            matches!(
                verify_gate2_v1_response("wrong-id", &text, &reply),
                Gate2Decision::FailClosed(_)
            ),
            "request_id drift not rejected"
        );
        let empty_sens = serde_json::json!({
            "protocol": "broxy.gate2.v1",
            "request_id": req_id,
            "verdict": "sensitive",
            "spans": []
        })
        .to_string();
        prop_assert!(matches!(
            verify_gate2_v1_response(&req_id, &text, &empty_sens),
            Gate2Decision::FailClosed(_)
        ));
    }
}

#[test]
fn live_contour_enforces_response_row_cap_204_header_strip_tsv_and_22pct_vat()
-> Result<(), Box<dyn std::error::Error>> {
    // 1. P1-07: 2026 RF 22% VAT exact integer-kopeck math (122_000.00 RUB inclusive => 22_000.00 VAT).
    let vat22 = VatRate::Vat22.expected_inclusive_vat(Kopecks::new(12_200_000))?;
    assert_eq!(vat22, Kopecks::new(2_200_000));

    // 2. P0-06: ContourGateway refuses public IP upstream at bind time.
    let mut actor = RuGuardActor::spawn(
        RuGuardConfig {
            enabled: ContourToggle::On,
            wire_micro_tokens: ContourToggle::On,
            authorized_sinks: vec!["1c-odata-local".into()],
            ..RuGuardConfig::default()
        },
        VaultConfig::default(),
    )?;
    let public_attempt = ContourGateway::bind(
        ContourGatewayConfig {
            listen_addr: "127.0.0.1:0".into(),
            upstream_url: "http://8.8.8.8:80".into(),
            sink_id: SinkId::parse("1c-odata-local")?,
            guard: ContourGuardConfig::default(),
            max_body_bytes: 1024 * 1024,
            caller_token: None,
        },
        actor.client(),
    );
    assert!(public_attempt.is_err(), "public internet sink must be rejected at bind");

    // 3. Live mock backend testing: row-cap overflow 502, custom header stripped, TSV projection, 204 No Content.
    let backend = TcpListener::bind("127.0.0.1:0")?;
    let backend_addr = backend.local_addr()?;
    let srv = thread::spawn(move || {
        for idx in 0..3 {
            let Ok((mut c, _)) = backend.accept() else { break };
            let mut buf = [0u8; 4096];
            let _ = c.read(&mut buf);
            let wire = match idx {
                // Case 0: returns 2 rows despite $top=1 -> MUST fail closed 502!
                0 => {
                    let b = r#"{"value":[{"id":1},{"id":2}]}"#;
                    format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Internal-Leak: secret\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}", b.len())
                }
                // Case 1: returns 1 row + custom header; client asks Accept: text/tab-separated-values
                1 => {
                    let b = r#"{"value":[{"Контрагент":"ООО «Альфа»","СчетДт":"60.01"}]}"#;
                    format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Internal-Leak: secret\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}", b.len())
                }
                // Case 2: 204 No Content
                _ => "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned(),
            };
            let _ = c.write_all(wire.as_bytes());
        }
    });

    let gw = ContourGateway::bind(
        ContourGatewayConfig {
            listen_addr: "127.0.0.1:0".into(),
            upstream_url: format!("http://{backend_addr}"),
            sink_id: SinkId::parse("1c-odata-local")?,
            guard: ContourGuardConfig::default(),
            max_body_bytes: 1024 * 1024,
            caller_token: None,
        },
        actor.client(),
    )?;

    let overflow = send_http(gw.local_addr(), "GET /Catalog_A?$top=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")?;
    assert!(overflow.starts_with("HTTP/1.1 502 Bad Gateway"), "row overflow not blocked: {overflow}");

    let tsv = send_http(
        gw.local_addr(),
        "GET /Catalog_A?$top=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept: text/tab-separated-values\r\nConnection: close\r\n\r\n",
    )?;
    assert!(tsv.starts_with("HTTP/1.1 200 OK"), "{tsv}");
    assert!(!tsv.contains("X-Internal-Leak"), "custom upstream header leaked: {tsv}");
    assert!(!tsv.contains("Альфа"), "org leaked in TSV: {tsv}");
    assert!(tsv.contains("text/tab-separated-values") && tsv.contains("@O1") && tsv.contains("60.01"), "{tsv}");

    let no_content = send_http(gw.local_addr(), "GET /Catalog_A?$top=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")?;
    assert!(no_content.starts_with("HTTP/1.1 204 No Content"), "{no_content}");

    gw.shutdown();
    actor.shutdown();
    let _ = srv.join();
    Ok(())
}

fn send_http(addr: SocketAddr, wire: &str) -> std::io::Result<String> {
    let mut s = TcpStream::connect(addr)?;
    s.set_read_timeout(Some(Duration::from_secs(3)))?;
    s.write_all(wire.as_bytes())?;
    s.flush()?;
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out)?;
    Ok(String::from_utf8_lossy(&out).to_string())
}
