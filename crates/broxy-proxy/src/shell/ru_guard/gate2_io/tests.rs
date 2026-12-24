use super::*;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::net::UnixListener;
use std::thread;

#[test]
fn gate2_socket_security_enforces_exact_0600_no_symlink_and_peercred()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("broxy-g2-io-sec-{}", std::process::id()));
    if dir.exists() {
        fs::remove_dir_all(&dir)?;
    }
    fs::create_dir_all(&dir)?;
    let sock = dir.join("gate2.sock");
    let listener = UnixListener::bind(&sock)?;

    for bad_mode in [0o700, 0o640, 0o644, 0o660] {
        fs::set_permissions(&sock, fs::Permissions::from_mode(bad_mode))?;
        assert!(
            verify_gate2_socket_security(&sock).is_err(),
            "mode {bad_mode:o} must be rejected"
        );
    }
    fs::set_permissions(&sock, fs::Permissions::from_mode(0o600))?;
    verify_gate2_socket_security(&sock)?;

    let link = dir.join("gate2-link.sock");
    symlink(&sock, &link)?;
    assert!(verify_gate2_socket_security(&link).is_err());

    let srv = thread::spawn(move || listener.accept().ok());
    let stream = UnixStream::connect(&sock)?;
    verify_owner_peer_credentials(&stream, "gate2")?;
    drop(stream);
    if srv.join().is_err() {
        return Err("mock listener thread panicked".into());
    }
    fs::remove_dir_all(&dir)?;
    Ok(())
}

#[test]
fn gate2_io_rejects_limit_plus_one_overflow_and_enforces_single_monotonic_deadline()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("broxy-g2-io-lim-{}", std::process::id()));
    if dir.exists() {
        fs::remove_dir_all(&dir)?;
    }
    fs::create_dir_all(&dir)?;
    let sock = dir.join("gate2.sock");
    let listener = UnixListener::bind(&sock)?;
    fs::set_permissions(&sock, fs::Permissions::from_mode(0o600))?;

    let srv = thread::spawn(move || {
        for (idx, mut s) in listener.incoming().take(3).flatten().enumerate() {
            let mut buf = Vec::new();
            if s.read_to_end(&mut buf).is_err() {
                continue;
            }
            let Ok(req) = serde_json::from_slice::<Gate2Request>(&buf) else {
                continue;
            };
            let wire = serde_json::json!({
                "protocol": "broxy.gate2.v1",
                "request_id": req.request_id,
                "verdict": "safe",
                "spans": []
            })
            .to_string();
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

    let probe_wire = serde_json::json!({
        "protocol": "broxy.gate2.v1",
        "request_id": "0123456789abcdef01234567",
        "verdict": "safe",
        "spans": []
    })
    .to_string();
    let exact_limit = u64::try_from(probe_wire.len())?;

    let ok = query_gate2_v1_with_limits(&sock, "OK", Duration::from_secs(2), exact_limit)?;
    assert_eq!(ok, Gate2Decision::Safe);

    let overflow = query_gate2_v1_with_limits(&sock, "OK", Duration::from_secs(2), exact_limit);
    assert!(overflow.is_err(), "limit + 1 reply must fail closed");

    let started = Instant::now();
    let slow = query_gate2_v1_with_limits(
        &sock,
        "OK",
        Duration::from_millis(90),
        exact_limit.saturating_add(16),
    );
    assert!(slow.is_err(), "slow-drip peer must trip monotonic deadline");
    assert!(started.elapsed() < Duration::from_secs(2));

    let zero = query_gate2_v1_with_limits(&sock, "OK", Duration::ZERO, exact_limit);
    assert!(zero.is_err(), "zero deadline must fail closed immediately");

    if srv.join().is_err() {
        return Err("mock listener thread panicked".into());
    }
    fs::remove_dir_all(&dir)?;
    Ok(())
}
