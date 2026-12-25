//! Live Gate 1 + Gate 2 UDS `0600` per-line shared-session bridge and reversible visual Vault (`MlockPolicy::Strict`).

use crate::{
    Failure, Result,
    domain::{
        image_buf::RgbImageBuf,
        pdf_audit::extract_replaced_spans,
        visual_vault::{RedactionRegion, apply_opaque_mask, encode_regions, restore_regions},
    },
};
use broxy_proxy::{
    BLOCKED_GATE2_MARKER, ContourToggle, FreeTextGuardMode, RuGuardActor, RuGuardClient,
    RuGuardConfig, SessionClient, SessionDaemon,
};
use broxy_ru_pii::{LocalSink, LocalUserUi, TypedScopedCap, iter_semantic_tokens, scan_ru_pii};
use broxy_vault::{
    MlockPolicy, MonotonicClock, RefKind, SinkPolicy, Vault, VaultConfig, iter_handles,
};
use std::{path::Path, time::Instant};

/// Explicit provenance for fail-closed blocked lines so session `ResidualPii` hits always
/// stay in strict `sensitive_needles` with zero context exemptions (P3).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum GuardBlockReason {
    #[default]
    None,
    /// Gate 2 returned `FailClosed` on an ambiguous/low-confidence line.
    Gate2FailClosed,
    /// `RuGuardActor` rejected the line via `ProxyError::ResidualPii` against vaulted PII.
    ResidualPii,
}

/// Outcome of one OCR/barcode line checked through live Gate 1 + Gate 2 (`broxy.gate2.v1`).
#[derive(Clone, Debug, Default)]
pub struct GuardedLineOutcome {
    pub redacted: bool,
    pub blocked_fail_closed: bool,
    pub block_reason: GuardBlockReason,
    /// True when Gate 1 replaced an irreversible secret/credential (`sec_*`, `pem_*`, `jwt_*`).
    /// Secret-bearing lines MUST be masked opaquely and NEVER registered as reversible aliases.
    pub contains_secret: bool,
    pub entity_tags: Vec<String>,
    /// Exact sensitive substrings (`>= 3` alnum chars) replaced on this line by Gate 1 / Gate 2.
    pub redacted_spans: Vec<String>,
}

/// Detects whether Gate 1 output contains any irreversible secret/credential handle (`sec_*`/`pem_*`/`jwt_*`).
#[must_use]
pub fn wire_line_contains_irreversible_secret(wire_line: &str) -> bool {
    iter_handles(wire_line).any(|span| span.handle.is_strictly_tainted())
        || wire_line.contains("{{ref:sec_")
        || wire_line.contains("{{ref:pem_")
        || wire_line.contains("{{ref:jwt_")
}

/// Outcome of checking all lines of a document through one shared `RuGuardActor` session.
#[derive(Clone, Debug)]
pub struct LiveGateOutcome {
    pub blocked_lines: usize,
    pub redacted_lines: usize,
    pub total_lines: usize,
    pub wire_text: String,
    pub semantic_token_count: usize,
    pub entity_tags: Vec<String>,
    pub per_line: Vec<GuardedLineOutcome>,
    pub elapsed_ns: u128,
}

/// Outcome of reversible visual masking + `TypedScopedCap<LocalUserUi>` local restoration.
#[derive(Clone, Debug)]
pub struct ReversibleRoundtripOutcome {
    pub masked_image: RgbImageBuf,
    pub byte_exact_image: bool,
    pub exact_reply: bool,
    pub mlocked_entries: usize,
    pub vault_burned_clean: bool,
    pub elapsed_ns: u128,
}

fn strict_vault_cfg() -> VaultConfig {
    VaultConfig {
        mlock_policy: MlockPolicy::Strict,
        ..VaultConfig::default()
    }
}

/// Runs document lines through ONE shared live `RuGuardActor` (Gate 1 + Gate 2 UDS `0600`).
/// When Gate 1 detects a cross-line correlation (e.g. `БИК` on the previous line + `к/с` on the
/// current line), pairs them with the shared session so Gate 1 + Gate 2 both validate cleanly.
pub fn guard_document_lines(socket: &Path, lines: &[String]) -> Result<LiveGateOutcome> {
    let start = Instant::now();
    let cfg = RuGuardConfig {
        enabled: ContourToggle::On,
        free_text: FreeTextGuardMode::Gate2UnixSocket(socket.to_owned()),
        wire_micro_tokens: ContourToggle::On,
        ..RuGuardConfig::default()
    };
    let actor = RuGuardActor::spawn(cfg, strict_vault_cfg()).map_err(|_| Failure::Guard)?;
    let client = actor.client();
    let scanner_daemon = SessionDaemon::spawn_default().map_err(|_| Failure::Guard)?;
    let scanner_client = scanner_daemon.client();

    let joined = lines.join("\n");
    let doc_spans = scan_ru_pii(&joined);
    let mut per_line = Vec::with_capacity(lines.len());
    let mut wire_lines = Vec::with_capacity(lines.len());
    let mut all_tags = Vec::new();
    let mut blocked_lines = 0_usize;
    let mut redacted_lines = 0_usize;

    let mut offset = 0_usize;
    for (idx, raw_line) in lines.iter().enumerate() {
        let line_end = offset + raw_line.len();
        if raw_line.trim().is_empty() {
            offset = line_end + 1;
            continue;
        }
        let doc_hits = doc_spans
            .iter()
            .filter(|s| s.start >= offset && s.end <= line_end)
            .count();
        let local_hits = scan_ru_pii(raw_line).len();
        let query = if doc_hits > local_hits
            && let Some(prev) = idx.checked_sub(1).and_then(|p| lines.get(p))
        {
            format!("{prev}; {raw_line}")
        } else {
            raw_line.clone()
        };
        offset = line_end + 1;

        let (wire_line, outcome) = guard_one_line(raw_line, &query, &client, &scanner_client)?;
        if outcome.blocked_fail_closed {
            blocked_lines = blocked_lines.saturating_add(1);
        }
        if outcome.redacted {
            redacted_lines = redacted_lines.saturating_add(1);
        }
        all_tags.extend(outcome.entity_tags.iter().cloned());
        wire_lines.push(wire_line);
        per_line.push(outcome);
    }
    scanner_daemon.shutdown();
    Ok(LiveGateOutcome {
        blocked_lines,
        redacted_lines,
        total_lines: per_line.len(),
        wire_text: wire_lines.join("\n"),
        semantic_token_count: all_tags.len(),
        entity_tags: all_tags,
        per_line,
        elapsed_ns: start.elapsed().as_nanos(),
    })
}

fn guard_one_line(
    raw_line: &str,
    query: &str,
    client: &RuGuardClient,
    scanner_client: &SessionClient,
) -> Result<(String, GuardedLineOutcome)> {
    let scanned_bytes = scanner_client
        .redact_text_body(query.as_bytes().to_vec())
        .map_err(|_| Failure::Guard)?;
    let scanned_wire = String::from_utf8(scanned_bytes).map_err(|_| Failure::Unverified)?;
    let tainted_hit = wire_line_contains_irreversible_secret(&scanned_wire);
    let (wire_line, residual_pii_hit) =
        match client.redact_outbound_text(scanned_wire.as_bytes().to_vec()) {
            Ok(wire_bytes) => (
                String::from_utf8(wire_bytes).map_err(|_| Failure::Unverified)?,
                false,
            ),
            // Session residual-PII hit means this line matched previously vaulted PII -> fail-closed
            // opaque mask (`[BLOCKED_n]`, never reversible) routed to strict `sensitive_needles`.
            Err(err) if err.is_residual_pii() => (BLOCKED_GATE2_MARKER.to_owned(), true),
            Err(_) => return Err(Failure::Guard),
        };
    let is_blocked = residual_pii_hit
        || wire_line == BLOCKED_GATE2_MARKER
        || wire_line.contains(BLOCKED_GATE2_MARKER);
    let block_reason = if residual_pii_hit {
        GuardBlockReason::ResidualPii
    } else if is_blocked {
        GuardBlockReason::Gate2FailClosed
    } else {
        GuardBlockReason::None
    };
    let has_tainted = tainted_hit || wire_line_contains_irreversible_secret(&wire_line);
    let mut line_tags = Vec::new();
    if !is_blocked {
        let decoded_bytes = client
            .decode_inbound_text(wire_line.as_bytes().to_vec())
            .map_err(|_| Failure::Guard)?;
        let decoded = String::from_utf8(decoded_bytes).map_err(|_| Failure::Unverified)?;
        for tok in iter_semantic_tokens(&decoded) {
            line_tags.push(tok.token.kind().semantic_tag().to_owned());
        }
    }
    let redacted = is_blocked || has_tainted || !line_tags.is_empty() || wire_line != query;
    let mut redacted_spans = if redacted {
        extract_replaced_spans(raw_line, query, &wire_line, is_blocked)
    } else {
        Vec::new()
    };
    if tainted_hit {
        for span in extract_replaced_spans(raw_line, query, &scanned_wire, false) {
            if !redacted_spans.iter().any(|s| s == &span) {
                redacted_spans.push(span);
            }
        }
    }
    Ok((
        wire_line,
        GuardedLineOutcome {
            redacted,
            blocked_fail_closed: is_blocked,
            block_reason,
            contains_secret: has_tainted,
            entity_tags: line_tags,
            redacted_spans,
        },
    ))
}

/// Seals original RGB patches + coords + texts in an `mlock` Vault, masks image with placeholders
/// (`$реквизиты_компании_1` / `@O1`), redeems `TypedScopedCap<LocalUserUi>` by value, and verifies
/// byte-exact image and reply restoration + complete vault burn.
pub fn reversible_visual_roundtrip(
    original: &RgbImageBuf,
    regions: &[RedactionRegion],
    ttf_bytes: &[u8],
    simulated_reply: &str,
    expected_restored_reply: &str,
) -> Result<ReversibleRoundtripOutcome> {
    let start = Instant::now();
    let clock = MonotonicClock::new();
    let sink = LocalUserUi::sink_id().map_err(|_| Failure::Vault)?;
    let mut vault = Vault::new(strict_vault_cfg())
        .map_err(|_| Failure::Vault)?
        .with_sink_policy(SinkPolicy::from_allowed([sink]));

    let record = encode_regions(original, regions)?;
    let handle = vault
        .put(RefKind::Org, &record, clock.now_ms())
        .map_err(|_| Failure::Vault)?;
    let mlocked_entries = vault.stats().mlocked_entries;
    let cap = TypedScopedCap::<LocalUserUi>::mint(&vault, handle).map_err(|_| Failure::Vault)?;

    let mut masked = original.clone();
    apply_opaque_mask(&mut masked, regions, ttf_bytes)?;
    let masked_snapshot = masked.clone();

    let vault_bytes = cap
        .resolve(&mut vault, clock.now_ms())
        .map_err(|_| Failure::Vault)?;
    let restored_reply = restore_regions(&mut masked, vault_bytes, simulated_reply)?;
    let burned = vault.burn();
    let vault_burned_clean = burned == 1 && vault.entry_count() == 0;

    let byte_exact_image = masked == *original && masked_snapshot != *original;
    let exact_reply = *restored_reply == expected_restored_reply;
    if !byte_exact_image || !exact_reply || !vault_burned_clean {
        return Err(Failure::Restore);
    }
    Ok(ReversibleRoundtripOutcome {
        masked_image: masked_snapshot,
        byte_exact_image,
        exact_reply,
        mlocked_entries,
        vault_burned_clean,
        elapsed_ns: start.elapsed().as_nanos(),
    })
}
