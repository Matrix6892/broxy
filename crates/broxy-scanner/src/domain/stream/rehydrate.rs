use super::{RefHandle, ScannerError, Utf8Carry, VaultError, find_partial_handle_start};
use crate::domain::config::RehydratePolicy;
use broxy_vault::extract_handles;

/// Streaming reverse translator expanding `{{ref:...}}` across arbitrary chunk boundaries.
/// Implements redacted [`std::fmt::Debug`] so pending text never leaks into logs.
pub struct StreamRehydrator {
    policy: RehydratePolicy,
    utf8: Utf8Carry,
    pending: String,
}

impl std::fmt::Debug for StreamRehydrator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamRehydrator")
            .field("policy", &self.policy)
            .field("pending_len", &self.pending.len())
            .field("utf8_tail_len", &self.utf8.tail.len())
            .finish()
    }
}

impl StreamRehydrator {
    /// Creates a new streaming rehydrator with `policy`.
    #[must_use]
    pub fn new(policy: RehydratePolicy) -> Self {
        Self {
            policy,
            utf8: Utf8Carry::default(),
            pending: String::new(),
        }
    }

    /// Feeds an arbitrary byte chunk and emits rehydrated text while holding back partial handles.
    pub fn push_bytes<F>(&mut self, chunk: &[u8], resolve: &mut F) -> Result<String, ScannerError>
    where
        F: FnMut(&RefHandle) -> Result<Vec<u8>, VaultError>,
    {
        self.utf8.push_into(chunk, &mut self.pending);
        let hold_from = find_partial_handle_start(&self.pending);
        if hold_from == 0 {
            return Ok(String::new());
        }
        let ready = rehydrate_whole(self.policy, &self.pending[..hold_from], resolve)?;
        self.pending = self.pending[hold_from..].to_string();
        Ok(ready)
    }

    /// Flushes all remaining buffered text at end of stream.
    pub fn flush<F>(&mut self, resolve: &mut F) -> Result<String, ScannerError>
    where
        F: FnMut(&RefHandle) -> Result<Vec<u8>, VaultError>,
    {
        self.utf8.flush_into(&mut self.pending);
        if self.pending.is_empty() {
            return Ok(String::new());
        }
        let rest = std::mem::take(&mut self.pending);
        rehydrate_whole(self.policy, &rest, resolve)
    }
}

/// Rehydrates all permitted handles in `text` according to `policy`.
pub fn rehydrate_whole<F>(
    policy: RehydratePolicy,
    text: &str,
    resolve: &mut F,
) -> Result<String, ScannerError>
where
    F: FnMut(&RefHandle) -> Result<Vec<u8>, VaultError>,
{
    let spans = extract_handles(text);
    if spans.is_empty() {
        return Ok(text.to_string());
    }
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    for span in spans {
        if let Some(prefix) = text.get(cursor..span.start) {
            out.push_str(prefix);
        }
        let allowed = match policy {
            RehydratePolicy::AllowAll => true,
            RehydratePolicy::CleanOnly => !span.handle.is_tainted(),
        };
        if allowed {
            match resolve(&span.handle) {
                Ok(bytes) => {
                    let s = String::from_utf8(bytes)
                        .map_err(|_| ScannerError::NonUtf8Replacement(span.handle.as_str().to_string()))?;
                    out.push_str(&s);
                }
                Err(VaultError::NotFound(_)) => {
                    out.push_str(span.handle.as_str());
                }
                Err(err) => return Err(ScannerError::Vault(err)),
            }
        } else {
            out.push_str(span.handle.as_str());
        }
        cursor = span.end;
    }
    if let Some(tail) = text.get(cursor..) {
        out.push_str(tail);
    }
    Ok(out)
}
