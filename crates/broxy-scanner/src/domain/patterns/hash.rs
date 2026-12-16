use super::{DetectedSpan, Left, RefKind, ScanPolicy, is_field_name};

/// Fast linear single-pass detector for SHA-256 (64 hex), SHA-512 (128 hex), SHA-1 (40 hex),
/// and RFC-4122 UUIDs (36 chars `8-4-4-4-12`).
pub(super) fn find_hashes_and_uuids(
    text: &str,
    policy: &ScanPolicy,
    left: Left,
    out: &mut Vec<DetectedSpan>,
) {
    let bytes = text.as_bytes();
    for run in crate::domain::runs::candidates(bytes, 36, |b| b.is_ascii_hexdigit() || b == b'-') {
        let mut at = run.start;
        while at < run.end {
            let start = at;
            while bytes.get(at).is_some_and(u8::is_ascii_hexdigit) {
                at += 1;
            }
            if at == start {
                at += 1;
                continue;
            }
            if start == 0 && left == Left::AsciiWord
                || start
                    .checked_sub(1)
                    .and_then(|i| bytes.get(i))
                    .is_some_and(|&b| is_word_byte(b))
            {
                continue;
            }
            let kind = match at - start {
                8 => {
                    let Some(end) = match_uuid_at(bytes, start) else {
                        continue;
                    };
                    if bytes.get(end).is_some_and(|&b| is_word_byte(b)) {
                        continue;
                    }
                    at = end;
                    RefKind::Uuid
                }
                64 => RefKind::Sha256,
                40 | 128 => RefKind::Hash,
                _ => continue,
            };
            if bytes.get(at).is_some_and(|&b| is_word_byte(b)) {
                continue;
            }
            let assignment = (kind != RefKind::Uuid && policy.secrets.is_enabled())
                .then(|| ambiguous_hex_assignment(&text[..start]))
                .flatten();
            let (kind, context_start) = assignment.map_or((kind, start), |key| (RefKind::Secret, key));
            out.push(DetectedSpan {
                start,
                end: at,
                context_start,
                kind,
            });
        }
    }
}

/// Clean digest handles include a preview. Only give a hash-shaped field value
/// that treatment when the field identifies it as a digest or Git object.
fn ambiguous_hex_assignment(prefix: &str) -> Option<usize> {
    let value = prefix.strip_suffix(['"', '\'']).unwrap_or(prefix).trim_end();
    let name = value.strip_suffix(['=', ':'])?.trim_end();
    let left = name.strip_suffix(['"', '\'']).unwrap_or(name);
    let key = left
        .rsplit(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')))
        .next()?;
    let digest_labels = [
        "sha", "sha1", "sha256", "sha512", "hash", "digest", "checksum", "commit", "oid",
    ];
    if !is_field_name(key.as_bytes()) || digest_labels.iter().any(|label| key.eq_ignore_ascii_case(label)) {
        return None;
    }
    Some(left.len() - key.len())
}

fn match_uuid_at(bytes: &[u8], start: usize) -> Option<usize> {
    if bytes.get(start.checked_add(8)?) != Some(&b'-') {
        return None;
    }
    let end = start.checked_add(36)?;
    let slice = bytes.get(start..end)?;
    for (offset, &b) in slice.iter().enumerate() {
        let expect_dash = matches!(offset, 8 | 13 | 18 | 23);
        if expect_dash {
            if b != b'-' {
                return None;
            }
        } else if !b.is_ascii_hexdigit() {
            return None;
        }
    }
    Some(end)
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}
