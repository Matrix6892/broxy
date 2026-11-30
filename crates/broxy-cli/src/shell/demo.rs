use super::{Outcome, io::Terminal};
use broxy_logzoom::{DigestConfig, LogStore};
use broxy_ops::{HashVerdict, TxStore, compare_bytes, verify_file_sha256};
use broxy_vault::{RefHandle, RefKind};
use std::{fs, os::unix::fs::PermissionsExt, path::Path, time::Instant};

pub fn run(terminal: &mut dyn Terminal) -> Outcome {
    super::demo_tls::prove(terminal)?;
    log_proof(terminal)?;
    #[cfg(feature = "exp-persona")]
    persona_proof(terminal)?;
    #[cfg(feature = "exp-voice")]
    voice_proof(terminal)?;
    let tmp = tempfile::tempdir()?;
    let target = tmp.path().join("fixture");
    fs::write(&target, b"abc")?;
    let t = Instant::now();
    // Published SHA-256("abc") ends in ad; ac flips its least significant bit.
    let result = verify_file_sha256(
        &target,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ac",
    )?;
    if !matches!(
        result,
        HashVerdict::Mismatch {
            first_diff_bit: 255,
            ..
        }
    ) {
        return Err("digest mismatch not located".into());
    }
    terminal.out_line(format_args!(
        "SHA-256 | one bit flipped -> bit 255 located in one call, 0 LLM tokens ({} us)",
        t.elapsed().as_micros()
    ));
    rollback(terminal, &target, tmp.path())?;
    tmp.close()?;
    Ok(())
}
#[cfg(feature = "exp-persona")]
fn persona_proof(terminal: &mut dyn Terminal) -> Outcome {
    use broxy_exp::{PersonaConfig, PersonaScrubber};
    let fixture_salt = broxy_vault::SessionSalt::from_bytes([1; 32]);
    let mut scrubber = PersonaScrubber::new(fixture_salt, PersonaConfig::default());
    let result = scrubber.scrub("!Example pays 12 EUR");
    if result.replacements != 1
        || !result.text.starts_with("@p_")
        || !result.text.ends_with(" pays 12 EUR")
    {
        return Err("experimental persona proof failed".into());
    }
    terminal.out_line(format_args!(
        "Persona | masked one name and preserved 12 EUR"
    ));
    Ok(())
}
#[cfg(feature = "exp-voice")]
fn voice_proof(terminal: &mut dyn Terminal) -> Outcome {
    let (clean, removed) = broxy_exp::scrub_fillers("um keep this");
    if clean != "keep this" || removed != 1 {
        return Err("experimental voice proof failed".into());
    }
    terminal.out_line(format_args!(
        "Voice | removed one filler and preserved the transcript"
    ));
    Ok(())
}
fn log_proof(terminal: &mut dyn Terminal) -> Outcome {
    let mut raw = "INFO build step completed\n".repeat(9998);
    raw.push_str("ERROR invalid frame header\nERROR missing build dependency\n");
    let handle = RefHandle::build(RefKind::Log, "b30c", b"log")?;
    let t = Instant::now();
    let mut store = LogStore::new();
    let digest = store.ingest(handle.clone(), &raw, &DigestConfig::default());
    let ingest = t.elapsed();
    let t = Instant::now();
    let hits = store.grep(handle.as_str(), "invalid frame header", 10)?;
    let grep = t.elapsed();
    if hits.len() != 1
        || digest.unique_errors != 2
        || !digest.digest.contains("invalid frame header")
        || !digest.digest.contains("missing build dependency")
    {
        return Err("missing log evidence".into());
    }
    terminal.out_line(format_args!(
        "LogZoom | {} lines -> {}% reduction, both errors preserved ({} us ingest, {} us grep)",
        digest.total_lines,
        digest.reduction_percent,
        ingest.as_micros(),
        grep.as_micros()
    ));
    Ok(())
}
fn rollback(terminal: &mut dyn Terminal, target: &Path, tmp: &Path) -> Outcome {
    let store = TxStore::new(tmp.join("tx"));
    fs::set_permissions(target, fs::Permissions::from_mode(0o750))?;
    let snap = store.snapshot(target)?;
    fs::write(target, b"changed")?;
    fs::set_permissions(target, fs::Permissions::from_mode(0o600))?;
    let t = Instant::now();
    store.rollback_id(&snap.tx_id)?;
    let elapsed = t.elapsed();
    if !compare_bytes(&fs::read(target)?, b"abc").is_equal()
        || fs::metadata(target)?.permissions().mode() & 0o777 != 0o750
    {
        return Err("rollback verification failed".into());
    }
    terminal.out_line(format_args!(
        "Rollback | modified bytes and mode 0600 -> exact bytes and mode 0750 ({} us)",
        elapsed.as_micros()
    ));
    Ok(())
}
