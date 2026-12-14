use super::{DetectedSpan, RefHandle, RefKind, ScanPolicy, ScannerEngine, ScannerError, Store, VaultError};

/// Whole-string redaction, vaulting full values even when they exceed streaming carry limits.
/// Applies through-delimiter extension for oversized tainted credentials so every emission path
/// (whole scan, streaming normal cut, PEM prefix emit, and EOF flush) is protected uniformly.
pub fn redact_whole<F>(
    engine: &ScannerEngine,
    policy: &ScanPolicy,
    text: &str,
    store: &mut F,
) -> Result<String, ScannerError>
where
    F: FnMut(RefKind, &[u8]) -> Result<RefHandle, VaultError>,
{
    redact_with(engine, policy, text, write_handles(store))
}

pub(super) fn write_handles<'text, F>(
    mut store: F,
) -> impl FnMut(RefKind, &'text [u8], &mut String) -> Result<(), VaultError>
where
    F: FnMut(RefKind, &'text [u8]) -> Result<RefHandle, VaultError>,
{
    move |kind, raw, out| {
        out.push_str(store(kind, raw)?.as_str());
        Ok(())
    }
}

pub(crate) fn redact_with<'text, F>(
    engine: &ScannerEngine,
    policy: &ScanPolicy,
    text: &'text str,
    write: F,
) -> Result<String, ScannerError>
where
    F: FnMut(RefKind, &'text [u8], &mut String) -> Result<(), VaultError>,
{
    let spans = engine.find_spans(text, policy);
    let mut out = String::with_capacity(text.len());
    render(text, &spans, 0..text.len(), write, &mut out)?;
    Ok(out)
}

/// Render the intersection with an input window. Every offset comes from a validated UTF-8
/// boundary. The byte slice passed to the store borrows the original input.
pub(super) fn render<'text, F>(
    text: &'text str,
    spans: &[DetectedSpan],
    window: std::ops::Range<usize>,
    mut write: F,
    out: &mut String,
) -> Result<(), ScannerError>
where
    F: FnMut(RefKind, &'text [u8], &mut String) -> Result<(), VaultError>,
{
    let mut cursor = window.start;
    for span in spans.iter().take_while(|s| s.start < window.end) {
        let end = span.end.min(window.end);
        if end <= cursor {
            continue;
        }
        let start = span.start.max(cursor);
        out.push_str(text.get(cursor..start).ok_or(ScannerError::InvalidSpan)?);
        let value = text.get(start..end).ok_or(ScannerError::InvalidSpan)?;
        if span.kind == RefKind::Env && let Some(alias) = crate::domain::fingerprint::alias(value) {
            out.push_str(alias);
        } else {
            write(span.kind, value.as_bytes(), out)?;
        }
        cursor = end;
    }
    out.push_str(text.get(cursor..window.end).ok_or(ScannerError::InvalidSpan)?);
    Ok(())
}

pub(super) fn render_protected(
    text: &str,
    holes: &[(usize, usize)],
    kind: RefKind,
    store: &mut Store<'_>,
    out: &mut String,
) -> Result<(), ScannerError> {
    let mut cursor = 0;
    for gap in crate::domain::patterns::gaps(0..text.len(), holes) {
        out.push_str(text.get(cursor..gap.start).ok_or(ScannerError::InvalidSpan)?);
        cursor = gap.end;
        out.push_str(store(kind, text.get(gap).ok_or(ScannerError::InvalidSpan)?.as_bytes())?.as_str());
    }
    out.push_str(text.get(cursor..).ok_or(ScannerError::InvalidSpan)?);
    Ok(())
}
