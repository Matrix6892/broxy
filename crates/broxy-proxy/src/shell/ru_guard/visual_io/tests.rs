use super::*;
use crate::domain::visual_proto::VisualResponse;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::thread;

const PNG_BYTES: &[u8] = b"\x89PNG\r\n\x1a\nUNIT_TEST_PNG";

#[test]
fn rejects_0700_mode_and_verifies_peercred_uid() -> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("broxy-vis-io-p03-{}", std::process::id()));
    if dir.exists() {
        fs::remove_dir_all(&dir)?;
    }
    fs::create_dir_all(&dir)?;
    let sock = dir.join("visual.sock");
    let listener = UnixListener::bind(&sock)?;

    fs::set_permissions(&sock, fs::Permissions::from_mode(0o700))?;
    assert!(verify_visual_socket_security(&sock).is_err());

    fs::set_permissions(&sock, fs::Permissions::from_mode(0o600))?;
    verify_visual_socket_security(&sock)?;

    let srv = thread::spawn(move || listener.accept().ok());
    let stream = UnixStream::connect(&sock)?;
    verify_visual_peer_credentials(&stream)?;
    let bogus_uid = broxy_ops::shell::effective_uid().wrapping_add(1);
    assert!(verify_peer_uid(&stream, bogus_uid).is_err());
    drop(stream);
    if srv.join().is_err() {
        return Err("mock listener thread panicked".into());
    }
    fs::remove_dir_all(&dir)?;
    Ok(())
}

#[test]
fn rejects_limit_plus_one_reply_and_expired_total_deadline()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("broxy-vis-io-p12-{}", std::process::id()));
    if dir.exists() {
        fs::remove_dir_all(&dir)?;
    }
    fs::create_dir_all(&dir)?;
    let sock = dir.join("visual.sock");
    let listener = UnixListener::bind(&sock)?;
    fs::set_permissions(&sock, fs::Permissions::from_mode(0o600))?;

    let srv = thread::spawn(move || {
        for (idx, mut s) in listener.incoming().take(3).flatten().enumerate() {
            let mut buf = Vec::new();
            if s.read_to_end(&mut buf).is_err() {
                continue;
            }
            let Ok(req) = serde_json::from_slice::<VisualRequest>(&buf) else {
                continue;
            };
            let ok = VisualResponse::sanitized(
                req.request_id,
                VisualMediaKind::Png,
                PNG_BYTES,
                Vec::new(),
            );
            let Ok(wire) = serde_json::to_string(&ok) else {
                continue;
            };
            match idx {
                0 => {
                    drop(s.write_all(wire.as_bytes()));
                }
                1 => {
                    if s.write_all(wire.as_bytes()).is_ok() {
                        drop(s.write_all(b" "));
                    }
                }
                _ => {
                    for b in wire.as_bytes() {
                        if s.write_all(&[*b]).is_err() {
                            break;
                        }
                        thread::sleep(Duration::from_millis(25));
                    }
                }
            }
        }
    });

    let probe_wire = serde_json::to_string(&VisualResponse::sanitized(
        "0123456789abcdef01234567".into(),
        VisualMediaKind::Png,
        PNG_BYTES,
        Vec::new(),
    ))?;
    let exact_limit = u64::try_from(probe_wire.len())?;

    // Exact limit succeeds.
    let ok = query_visual_v1_with_limits(
        &sock,
        VisualMediaKind::Png,
        PNG_BYTES,
        Duration::from_secs(2),
        exact_limit,
    )?;
    assert!(matches!(ok, VisualDecision::Sanitized { .. }));

    // Exact limit + 1 trailing byte MUST fail closed instead of silently truncating.
    let overflow = query_visual_v1_with_limits(
        &sock,
        VisualMediaKind::Png,
        PNG_BYTES,
        Duration::from_secs(2),
        exact_limit,
    );
    assert!(overflow.is_err(), "limit + 1 reply must fail closed");

    // Slow-drip peer sending 1 byte / 25ms MUST hit the single monotonic total deadline.
    let started = Instant::now();
    let slow = query_visual_v1_with_limits(
        &sock,
        VisualMediaKind::Png,
        PNG_BYTES,
        Duration::from_millis(90),
        exact_limit.saturating_add(16),
    );
    assert!(slow.is_err(), "slow-drip peer must trip total deadline");
    assert!(started.elapsed() < Duration::from_secs(2));

    // Already-expired zero deadline fails immediately without contacting sidecar.
    let zero = query_visual_v1_with_limits(
        &sock,
        VisualMediaKind::Png,
        PNG_BYTES,
        Duration::ZERO,
        exact_limit,
    );
    assert!(zero.is_err(), "zero deadline must fail closed immediately");

    if srv.join().is_err() {
        return Err("mock listener thread panicked".into());
    }
    fs::remove_dir_all(&dir)?;
    Ok(())
}
