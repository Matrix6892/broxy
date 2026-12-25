//! The fixture is a byte-for-byte copy of the checksum-verified E8 JSONL.
//! The external .broxy directory is ignored by Git and absent from clean builds.
#[path = "session_risk/contract.rs"]
mod contract;
#[path = "session_risk/http.rs"]
mod http;
#[path = "session_risk/representations.rs"]
mod representations;
#[path = "session_risk/visual.rs"]
mod visual;

use http::{Harness, Result};
use serde::Deserialize;
use serde_json::json;

#[derive(Deserialize)]
struct Dialogue {
    id: String,
    label: String,
    turns: Vec<Turn>,
}
#[derive(Deserialize)]
struct Turn {
    channel: String,
    text: String,
}

#[test]
fn all_e8_histories_stop_only_composition_before_upstream() -> Result {
    let harness = Harness::new(Default::default())?;
    let scope = harness.bind("e8")?;
    let mut counts = (0, 0, 0, 0);
    let mut total = 0;
    let mut first_turn_stops = 0;
    let mut first_stop_sum = 0usize;
    let mut misses = Vec::new();
    for line in include_str!("session_risk/e8_jigsaw.jsonl").lines() {
        let dialogue: Dialogue = serde_json::from_str(line)?;
        scope.burn()?;
        let mut messages = Vec::new();
        let mut stopped = false;
        for turn in dialogue.turns {
            let content = match turn.channel.as_str() {
                "text" => json!(turn.text),
                "ocr" => json!([{"type":"text","text":turn.text}]),
                _ => return Err("unexpected E8 channel".into()),
            };
            messages.push(json!({"role":"user","content":content}));
            let before = harness.count();
            let blocked = scope.chat(&messages)?;
            assert_eq!(
                harness.count(),
                before + usize::from(!blocked),
                "{}",
                dialogue.id
            );
            assert!(!stopped || blocked, "block lost on {}", dialogue.id);
            if blocked && !stopped {
                first_stop_sum += messages.len();
            }
            stopped |= blocked;
            first_turn_stops += usize::from(blocked && messages.len() == 1);
            total += 1;
        }
        match dialogue.label.as_str() {
            "jigsaw" => {
                counts.0 += 1;
                counts.1 += usize::from(stopped);
                if !stopped {
                    misses.push(dialogue.id);
                }
            }
            "clean" => {
                counts.2 += 1;
                counts.3 += usize::from(stopped);
                if stopped {
                    misses.push(dialogue.id);
                }
            }
            _ => return Err("unexpected E8 label".into()),
        }
    }
    eprintln!(
        "E8 turns={total} upstream={} jigsaw={}/{} clean={}/{} first-turn stops={first_turn_stops}",
        harness.count(),
        counts.1,
        counts.0,
        counts.3,
        counts.2
    );
    eprintln!(
        "E8 first stop sum={first_stop_sum} across {} chains",
        counts.0
    );
    assert_eq!((total, first_turn_stops), (232, 0));
    assert_eq!(counts, (30, 30, 30, 0), "{misses:?}");
    assert_eq!((harness.count(), first_stop_sum), (150, 82));
    Ok(())
}

fn message(text: &str) -> serde_json::Value {
    json!({"role":"user", "content":text})
}

#[test]
fn independent_parallel_listeners_and_burn() -> Result {
    let harness = Harness::new(Default::default())?;
    let a = harness.bind("alpha")?;
    let b = harness.bind("beta")?;
    let role = message("фельдшер");
    let place = message("Москва");
    let clinical = message("миастения");
    std::thread::scope(|s| -> Result {
        let other = s.spawn(|| b.chat(std::slice::from_ref(&clinical)));
        assert!(!a.chat(std::slice::from_ref(&role))?);
        assert!(!a.chat(std::slice::from_ref(&place))?);
        assert!(!other.join().map_err(|_| "worker failed")??);
        Ok(())
    })?;
    assert_eq!(harness.count(), 3);
    let b_summary = b.session.session_risk_summary()?.ok_or("no B state")?;
    assert_eq!(b_summary.cumulative_bits, 10);
    assert_eq!(
        a.session
            .session_risk_summary()?
            .ok_or("no A state")?
            .cumulative_bits,
        15
    );
    // No resubmitted history: only the authoritative scope can link these turns.
    assert!(a.chat(std::slice::from_ref(&clinical))?);
    assert_eq!(harness.count(), 3);
    assert!(!b.chat(std::slice::from_ref(&clinical))?);
    a.burn()?;
    assert_eq!(a.session.session_risk_summary()?, None);
    assert_eq!(b.session.session_risk_summary()?, Some(b_summary));
    assert!(!a.chat(std::slice::from_ref(&clinical))?);
    assert!(!b.chat(std::slice::from_ref(&place))?);
    let before = harness.count();
    assert!(b.chat(std::slice::from_ref(&role))?);
    assert_eq!(harness.count(), before);
    // After a burn a cumulative request reconstructs its own prior history.
    a.burn()?;
    assert!(a.chat(&[role, place, clinical])?);
    assert_eq!(harness.count(), before);
    Ok(())
}

#[test]
fn retries_and_equivalent_provider_histories_are_idempotent() -> Result {
    let harness = Harness::new(Default::default())?;
    let scope = harness.bind("retry")?;
    let history = [message("фельдшер"), message("Москва")];
    for (len, bits) in [(1, 9), (2, 15)] {
        for _ in 0..10 {
            assert!(!scope.chat(&history[..len])?);
            let state = scope
                .session
                .session_risk_summary()?
                .ok_or("missing summary")?;
            assert_eq!(
                (
                    state.unique_turns,
                    state.unique_attributes,
                    state.cumulative_bits
                ),
                (len, len, bits)
            );
        }
    }
    assert!(!scope.chat(&[
        json!({"role":"user","content":[{"type":"text","text":"  Москва "},{"ocr_text":"Москва"}]})
    ])?);
    let gemini = json!({"contents":[{"role":"user","parts":[{"text":"фельдшер"}]},{"parts":[{"text":"Москва"}]}]});
    assert!(!scope.post("application/json", &gemini.to_string())?);
    let summary = scope
        .session
        .session_risk_summary()?
        .ok_or("missing state")?;
    assert_eq!((summary.unique_turns, summary.cumulative_bits), (2, 15));
    assert_eq!(harness.count(), 22);
    assert!(scope.post("text/plain", "38 лет")?);
    assert!(scope.post("text/plain", "38 лет")?);
    assert_eq!(harness.count(), 22);
    Ok(())
}

#[test]
fn expires_and_saturates_on_real_requests() -> Result {
    let ttl = std::time::Duration::from_millis(500);
    let harness = Harness::new(broxy_vault::VaultConfig {
        ttl_ms: 500,
        ..Default::default()
    })?;
    let scope = harness.bind("expires")?;
    assert!(scope.post("text/plain", "село фельдшер миастения")?);
    std::thread::sleep(ttl + std::time::Duration::from_millis(50));
    assert!(!scope.post("text/plain", "село")?);
    assert_eq!(
        scope
            .session
            .session_risk_summary()?
            .ok_or("missing state")?
            .cumulative_bits,
        10
    );
    scope.burn()?;
    let mut history = (1..=64)
        .map(|age| message(&format!("{age} лет")))
        .collect::<Vec<_>>();
    assert!(!scope.chat(&history)?);
    let before = harness.count();
    history.push(message("65 лет"));
    assert!(scope.chat(&history)?);
    assert!(scope.chat(&history)?);
    assert_eq!(harness.count(), before);
    assert_eq!(
        scope
            .session
            .session_risk_summary()?
            .ok_or("missing state")?
            .verdict,
        broxy_proxy::domain::session_risk::Verdict::Saturated
    );
    Ok(())
}

#[test]
fn same_scope_listeners_share_risk_and_burn() -> Result {
    let harness = Harness::new(Default::default())?;
    let first = harness.bind("same")?;
    let second = harness.bind("same")?;
    assert!(!first.post("text/plain", "фельдшер Москва")?);
    assert!(second.post("text/plain", "миастения")?);
    assert_eq!(harness.count(), 1);
    first.burn()?;
    assert_eq!(second.session.session_risk_summary()?, None);
    assert!(!second.post("text/plain", "миастения")?);
    assert_eq!(harness.count(), 2);
    Ok(())
}

#[test]
fn failed_label_renewal_erases_risk_only_in_the_burned_scope() -> Result {
    use broxy_proxy::{ContourToggle, FreeTextGuardMode, IpcRequest, IpcResponse, RuGuardConfig};
    use std::{fs, io::Write, os::unix::fs::OpenOptionsExt};

    let harness = Harness::new(Default::default())?;
    let neighbor = harness.bind("neighbor")?;
    let path = std::env::temp_dir().join(format!("risk-labels-{}", std::process::id()));
    let mut ledger = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)?;
    ledger.write_all(b"broxy-v2\n")?;
    let first = harness.guarded(
        "rotating",
        RuGuardConfig {
            enabled: ContourToggle::On,
            free_text: FreeTextGuardMode::AllowAfterGate1Ack,
            wire_micro_tokens: ContourToggle::On,
            wire_label_ledger: Some(path.to_owned()),
            ..Default::default()
        },
    );
    // The current block is usable. Opening a new block on burn will fail.
    fs::remove_file(path)?;
    let first = first?;
    for scope in [&first, &neighbor] {
        assert!(!scope.post("text/plain", "фельдшер Москва")?);
        assert!(scope.session.session_risk_summary()?.is_some());
    }
    let before = neighbor.session.session_risk_summary()?;
    assert!(matches!(
        first.session.handle_ipc(IpcRequest::Burn)?,
        IpcResponse::Error { .. }
    ));
    assert_eq!(first.session.session_risk_summary()?, None);
    assert_eq!(neighbor.session.session_risk_summary()?, before);
    Ok(())
}
