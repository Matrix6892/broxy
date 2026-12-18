use broxy_logzoom::{ExitOutcome, triage_transcript};

#[test]
fn triage_extracts_typed_codes_and_repo_paths_while_dropping_private_prose() {
    let log = concat!(
        "INFO starting build for Helvetia Bank on eu-pay-01.acme.net (owner elena@acme.example)\n",
        "src/lib.rs:42:13: error[E0308]: mismatched types in tenant helvetia_bank\n",
        "grep: /opt/tenants/helvetia/secret.conf: No such file or directory\n",
        "ERROR upstream eu-pay-01.acme.net returned HTTP 503 ETIMEDOUT\n",
    );
    let out = triage_transcript(log, ExitOutcome::ExitCode(1), Some("{{ref:log_0123456789abcdef}}"));
    for private in ["Helvetia", "eu-pay-01.acme.net", "elena@acme.example", "/opt/tenants/helvetia"] {
        assert!(!out.contains(private), "leaked {private} in {out}");
    }
    assert!(out.contains("\"code\":\"E0308\"") && out.contains("\"file\":\"src/lib.rs\"") && out.contains("\"line\":42") && out.contains("\"col\":13"));
    assert!(out.contains("\"code\":\"ENOENT\"") && out.contains("\"code\":\"HTTP_503\"") && out.contains("\"drill_needed\":false"));
}

#[test]
fn triage_scrubs_unclassified_prose_without_losing_cause_or_leaking_entities() {
    let log = concat!(
        "FATAL custom domain check ledger_balance_drift_3 for tenant=helvetia_bank_h4 token={{ref:sec_deadbeef}}\n",
        "ERROR custom ledger invariant diverged for customer Acme Corp on prod-01.acme-eu.net by ops@acme-eu.example at /opt/tenants/helvetia/svc\n",
    );
    let out = triage_transcript(log, ExitOutcome::ExitCode(1), Some("{{ref:log_abcdef0123456789}}"));
    for private in ["helvetia_bank_h4", "Acme Corp", "prod-01.acme-eu.net", "ops@acme-eu.example", "/opt/tenants/helvetia"] {
        assert!(!out.contains(private), "leaked {private} in {out}");
    }
    assert!(out.contains("ledger_balance_drift_3"), "lost cause in {out}");
    assert!(out.contains("custom ledger invariant diverged"), "lost prose cause in {out}");
    assert!(out.contains("\"unclassified_errors\":2") && out.contains("\"drill_needed\":false"));

    // Silent or substance-free failures still require drill-down honestly.
    let silent = triage_transcript("all quiet\n", ExitOutcome::ExitCode(1), Some("{{ref:log_1111111111111111}}"));
    assert!(silent.contains("\"drill_needed\":true"));
    let empty_err = triage_transcript("FATAL tenant=helvetia_bank\n", ExitOutcome::ExitCode(1), None);
    assert!(!empty_err.contains("helvetia_bank") && empty_err.contains("\"drill_needed\":true"));
}

#[test]
fn triage_recovers_preceding_traceback_file_and_line() {
    let log = "  File \"src/mod_2.py\", line 2\n    def broken(:\n               ^\nSyntaxError: invalid syntax\n";
    let out = triage_transcript(log, ExitOutcome::ExitCode(1), None);
    assert!(out.contains("\"code\":\"SYNTAX_ERROR\"") && out.contains("\"file\":\"src/mod_2.py\"") && out.contains("\"line\":2"));
    assert!(out.contains("\"drill_needed\":false"));
}

#[test]
fn replay_never_invents_success_and_exposes_gaps_and_omitted_frames() {
    use broxy_logzoom::{LogStore, DigestConfig, RedactedTranscript, TranscriptCapture, domain::{command::ReportMode, window::LineMap}};
    use broxy_vault::{RefHandle, RefKind};
    let handle = || RefHandle::build(RefKind::Log, "123456789abcdef0", b"log").expect("handle");
    let mut logs = LogStore::new();
    logs.ingest(handle(), "INFO ready", &DigestConfig::default());
    let replay = |logs: &mut LogStore| logs.triage_at(handle().as_str(), 1).expect("retained");
    assert!(replay(&mut logs).contains("\"outcome\":\"unknown\""));
    for signal in [false, true] {
        let t = RedactedTranscript {
            capture: TranscriptCapture::Combined("INFO ready\nFATAL drift for tenant Demo\n".into()),
            outcome: if signal { ExitOutcome::Signal(9) } else { ExitOutcome::ExitCode(9) },
            truncated: true,
        };
        let map = LineMap::new(vec![(2, 800)], 2).expect("gap");
        let report = t.report(map, Some((&mut logs, handle(), 0)), ReportMode::Triage);
        assert_eq!(report, replay(&mut logs));
        assert!(report.contains(if signal { "\"signal\"" } else { "\"outcome\":\"exit_code\"" }));
        for marker in ["\"exit_code\":9", "\"line\":802", "\"truncated\":true", "\"drill_needed\":true"] {
            assert!(report.contains(marker), "{marker}");
        }
    }
    let many: String = (1..=33).map(|n| format!("src/lib.rs:{n}:2: error[E0308]\n")).collect();
    assert!(triage_transcript(&many, ExitOutcome::ExitCode(2), None).contains("\"drill_needed\":true"));
}

#[test]
fn private_fields_end_at_their_actual_boundary_and_hints_survive() {
    for field in ["tenant='River delta group'", "customer: \"River delta group\"",
        "for user 'River delta group'", "account=River,owner=delta", "tenant = River", "user:River"] {
        let text = format!("FATAL balance_drift {field} retry");
        let out = triage_transcript(&text, ExitOutcome::ExitCode(1), None);
        assert!(out.contains("balance_drift") && out.contains("retry"));
        assert!(!out.contains("River") && !out.contains("delta") && !out.contains("group"), "{field}");
    }
}

#[test]
fn compact_views_keep_interleaved_evidence_and_private_fields_have_finite_scope() {
    use broxy_logzoom::{RedactedTranscript, ReportMode, TranscriptCapture, domain::window::LineMap};
    for n in [3, 31, 512] {
        let noise = "INFO poll ready\r\n".repeat(n);
        for (label, scope) in [
            ("INFO", "for tenant 'Cobalt Unit'"),
            ("DEBUG", "owner=Cobalt"),
            ("WARN", "account: Cobalt"),
            ("ERROR", "customer Cobalt"),
            ("FATAL", "contact Cobalt"),
        ] {
            for outcome in [ExitOutcome::Success, ExitOutcome::ExitCode(7)] {
                let log = format!("{noise}{label} checkpoint=17 {scope} retry=8\n{noise}ERROR HTTP 503 retry=9\n");
                let t = RedactedTranscript { capture: TranscriptCapture::Combined(log), outcome, truncated: false };
                let out = t.report(LineMap::default(), None, ReportMode::Agent);
                assert!(!out.contains("Cobalt") && !out.contains("Unit"), "{n} {label}");
                assert_eq!(out.matches(&format!("[x{n}] INFO poll ready")).count(), 2);
                assert_eq!(out.contains("FAILED"), outcome.failure().is_some());
                let (_, rest) = out.split_once("checkpoint=17").expect("middle");
                let (_, rest) = rest.split_once("retry=8").expect("first hint");
                assert!(rest.contains("HTTP 503 retry=9") && out.len() < 256);
            }
        }
    }
}

#[test]
fn triage_cannot_infer_a_file_or_cause_from_an_unrelated_record() {
    let log = "src/x.rs:3:4: error[E0308]\nERROR cannot open input: Permission denied\nERROR HTTP 503 peer=cache.invalid:443\nERROR cannot access input";
    let json: serde_json::Value = serde_json::from_str(&triage_transcript(log, ExitOutcome::ExitCode(1), None)).expect("JSON");
    let frames = json["frames"].as_array().expect("frames");
    assert!(frames.iter().any(|f| f["code"] == "EACCES"));
    assert!(frames.iter().any(|f| f["code"] == "UNCLASSIFIED"));
    assert!(!frames.iter().any(|f| f["code"] == "ENOENT"));
    for f in frames.iter().filter(|f| f["code"] != "E0308") {
        assert!(f["file"].is_null() && f["line"] != 443);
    }
}

proptest::proptest! {
    #[test]
    fn adjacent_runs_round_trip_without_merging_similar_records(
        rows in proptest::collection::vec((0_u8..4, 1_usize..20), 1..20),
        crlf in proptest::bool::ANY,
    ) {
        let nl = if crlf { "\r\n" } else { "\n" };
        let text: String = rows.into_iter().map(|(i, n)| format!("WARN retry {i}{nl}").repeat(n)).collect();
        let folded = broxy_logzoom::fold_diagnostics(&text).unwrap_or_else(|| text.clone());
        let mut restored = String::new();
        for line in folded.split_inclusive('\n') {
            if let Some((count, rest)) = line.strip_prefix("[x").and_then(|s| s.split_once("] ")) {
                restored.push_str(&rest.repeat(count.parse().expect("count")));
            } else {
                restored.push_str(line);
            }
        }
        proptest::prop_assert_eq!(restored, text);
        proptest::prop_assert!(broxy_logzoom::fold_diagnostics(&folded).is_none());
    }
}

#[test]
fn roles_in_diagnostics_are_not_necessarily_names() {
    for hint in ["host unreachable", "user not found", "server refused connection",
        "client disconnected", "peer reset", "node is down", "owner missing", "owner of relation", "owner of type"] {
        let text = format!("FATAL {hint} owner=Quartz retry=3");
        let out = triage_transcript(&text, ExitOutcome::ExitCode(1), None);
        assert!(out.contains(hint) && out.contains("retry=3") && !out.contains("Quartz"), "{hint}");
    }
}

#[test]
fn compact_diagnostics_keep_validated_anchors_and_path_suffixes() {
    use broxy_logzoom::{RedactedTranscript, ReportMode, TranscriptCapture, domain::window::LineMap};
    let noise = "INFO wait\n".repeat(80);
    let digest = "{{ref:sha_123456789abcdef0}}";
    let path = "/home/{{ref:env_123456789abcdef0}}/src/unavailable.rs";
    let log = format!("{noise}cat: {path}: No such file or directory\nERROR digest={digest} retry=5 host={{{{ref:sec_123456789abcdef0}}}}:5432 host=localhost:8090\n{noise}");
    let t = RedactedTranscript {
        capture: TranscriptCapture::Combined(log), outcome: ExitOutcome::ExitCode(1), truncated: false,
    };
    let out = t.report(LineMap::default(), None, ReportMode::Agent);
    for signal in ["/src/unavailable.rs:", "No such file", digest, "retry=5", ":5432", "localhost:8090"] {
        assert!(out.contains(signal), "{signal}");
    }
}

#[test]
fn only_uninformative_repeated_heartbeats_may_be_absorbed_into_the_line_total() {
    use broxy_logzoom::{RedactedTranscript, ReportMode, TranscriptCapture, domain::window::LineMap};
    let routine = "INFO heartbeat for tenant Alpine\n".repeat(32);
    let alert = "INFO heartbeat missed retry=2\n".repeat(8);
    let text = format!("{routine}{alert}ERROR HTTP 503 for tenant Alpine\n{routine}[x4] INFO heartbeat on standby\n");
    let out = RedactedTranscript {
        capture: TranscriptCapture::Combined(text), outcome: ExitOutcome::ExitCode(2), truncated: false,
    }.report(LineMap::default(), None, ReportMode::Agent);
    assert!(out.contains("lines=74") && out.contains("[x8] INFO heartbeat missed retry=2"));
    assert!(out.contains("HTTP 503") && out.contains("[x4] INFO heartbeat on standby"));
    assert!(!out.contains("[x32]") && !out.contains("Alpine"));
}

proptest::proptest! {
    #[test]
    fn progress_never_absorbs_the_witness(
        n in 8usize..75, cut in 0usize..75, kind in 0u8..4,
        failed in proptest::bool::ANY, crlf in proptest::bool::ANY
    ) {
        use broxy_logzoom::{LogStore, RedactedTranscript, ReportMode, TranscriptCapture, domain::window::LineMap};
        use broxy_vault::{RefHandle, RefKind};
        let nl = if crlf { "\r\n" } else { "\n" };
        let at = cut.min(n);
        let mut input = String::new();
        let facts = ["test a::edge ... FAILED", "  --> src/lib.rs:41:7", "help: retry=11",
            "   Checking pkg v1.2.3 (src/changed)", "test result: FAILED. 1 passed; 1 failed;"];
        for i in 0..=n {
            if i == at {
                for fact in facts { input.push_str(fact); input.push_str(nl); }
            }
            if i == n { break; }
            input.push_str(&match kind {
                0 => format!("test check_{i} ... ok{nl}"),
                1 => format!("   Compiling check_{i} v1.0.0{nl}"),
                2 => format!("    Checking check_{i} v1.0.0{nl}"),
                _ => format!("warning: check_{i} at src/lib.rs:42:3{nl}"),
            });
        }
        let t = RedactedTranscript {
            capture: TranscriptCapture::Combined(input.clone()),
            outcome: if failed { ExitOutcome::ExitCode(17) } else { ExitOutcome::Success }, truncated: false,
        };
        let mut store = LogStore::new();
        let h = RefHandle::build(RefKind::Log, "beef", b"log").expect("handle");
        let key = h.as_str().to_owned();
        let mut expired = LogStore::with_config(broxy_logzoom::LogStoreConfig {
            ttl_ms: 0, ..Default::default()
        });
        let offline = t.report(LineMap::default(), Some((&mut expired, h.clone(), 1)), ReportMode::Agent);
        proptest::prop_assert_eq!(offline.matches("check_").count(), n);
        for live in [false, true] {
            let out = t.report(LineMap::default(), live.then(|| (&mut store, h.clone(), 1)), ReportMode::Agent);
            let mut rest = out.as_str();
            for f in facts {
                let Some((_, tail)) = rest.split_once(f) else { return Err(proptest::test_runner::TestCaseError::fail(f)); };
                rest = tail;
            }
            proptest::prop_assert_eq!(out.contains("exit code 17"), failed);
            if live && kind != 3 {
                proptest::prop_assert!(out.contains(&key));
                let full = store.slice_raw_at(&key, 1, n+facts.len(), 2).expect("slice");
                proptest::prop_assert_eq!(full.text.replace("\r\n","\n"), input.replace("\r\n","\n"));
            } else {
                proptest::prop_assert_eq!(out.matches("check_").count(), n);
            }
        }
    }
}
