use super::{Harness, Result, message};
use broxy_proxy::{
    ContourToggle, RuGuardConfig, VisualAlias, VisualMediaKind, VisualRequest, VisualResponse,
    encode_base64,
};
use serde_json::json;
use std::io::{Read, Write};
use std::os::unix::{fs::PermissionsExt, net::UnixListener};

const IMAGE: &[u8] = b"\x89PNG\r\n\x1a\nsynthetic";

#[test]
fn visual_original_and_text_share_one_turn_even_in_replayed_history() -> Result {
    let path = std::env::temp_dir().join(format!("risk-{}.sock", std::process::id()));
    let socket = UnixListener::bind(&path)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    let harness = Harness::new(Default::default())?;
    let scope = harness.guarded(
        "visual",
        RuGuardConfig {
            enabled: ContourToggle::On,
            visual_socket: Some(path.clone()),
            ..Default::default()
        },
    )?;
    let picture = json!({"role":"user", "content":[
        {"type":"text","text":"Москва"},
        {"type":"image_url","image_url":{"url":format!("data:image/png;base64,{}", encode_base64(IMAGE))}}
    ]});
    let mut history = vec![picture];
    for added in [false, true] {
        if added {
            history.push(message("фельдшер"));
        }
        let (send, recv) = std::sync::mpsc::channel();
        std::thread::scope(|s| -> Result {
            s.spawn(|| {
                let result = scope.chat(&history);
                let _sent = send.send(result);
            });
            socket.set_nonblocking(true)?;
            let (mut stream, _) = loop {
                match socket.accept() {
                    Ok(pair) => break pair,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        if let Ok(result) = recv.recv_timeout(std::time::Duration::from_millis(5)) {
                            let _ = result?;
                            return Err("proxy bypassed visual verification".into());
                        }
                    }
                    Err(e) => return Err(e.into()),
                }
            };
            stream.set_nonblocking(false)?;
            stream.set_read_timeout(Some(std::time::Duration::from_secs(5)))?;
            let mut wire = String::new();
            stream.read_to_string(&mut wire)?;
            let request: VisualRequest = serde_json::from_str(&wire)?;
            let response = VisualResponse::sanitized(
                request.request_id,
                VisualMediaKind::Png,
                IMAGE,
                vec![VisualAlias {
                    placeholder: "@O1".into(),
                    original: "миастения".into(),
                    kind: None,
                }],
            );
            writeln!(stream, "{}", serde_json::to_string(&response)?)?;
            drop(stream);
            assert_eq!(recv.recv()??, added);
            Ok(())
        })?;
        let summary = scope
            .session
            .session_risk_summary()?
            .ok_or("missing risk")?;
        assert_eq!(summary.unique_turns, history.len());
        assert_eq!(summary.cumulative_bits, if added { 25 } else { 16 });
        assert_eq!(harness.count(), 1);
    }
    std::fs::remove_file(path)?;
    Ok(())
}
