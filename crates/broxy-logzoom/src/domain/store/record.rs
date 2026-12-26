//! Apply retention limits and return the handle confirmed by the store.
use super::{Evidence, Extent, LogStore, RefHandle};

impl LogStore {
    pub(in super::super) fn record<T>(
        &mut self, handle: RefHandle, evidence: Evidence, now_ms: u64,
        present: impl FnOnce(&Evidence, &str) -> T,
    ) -> T {
        self.record_with_ref(handle, evidence, now_ms, present).0
    }

    pub(in super::super) fn record_with_ref<T>(
        &mut self, handle: RefHandle, mut evidence: Evidence, now_ms: u64,
        present: impl FnOnce(&Evidence, &str) -> T,
    ) -> (T, Option<RefHandle>) {
        let cap = if self.config.max_entries == 0 { 0 } else { self.config.max_total_bytes };
        let end = evidence.text.floor_char_boundary(cap.min(evidence.text.len()));
        if end < evidence.text.len() || cap == 0 {
            let (prefix, omitted) = evidence.text.split_at(end);
            let count = prefix.lines().count();
            let range = if count == 0 { "none".into() } else { format!("1..={count}") };
            evidence.note.push_str(&format!(" | store truncated, retained lines={range}"));
            let at_separator = omitted.starts_with('\n') || omitted.starts_with("\r\n");
            let partial_last = count > 0 && !prefix.ends_with('\n') && !at_separator;
            evidence.retained_lines = Some(count.saturating_sub(usize::from(partial_last)));
            evidence.extent = if partial_last {
                evidence.note.push_str(" (last line partial)");
                Extent::TruncatedPartialLastLine
            } else {
                Extent::Truncated
            };
        }
        let readable = now_ms.saturating_add(self.config.ttl_ms) > now_ms && cap > 0;
        let key = handle.lookup_key();
        let result = present(&evidence, if readable { handle.as_str() } else { "" });
        evidence.text.truncate(end);
        evidence.text.shrink_to_fit();
        self.retain(handle, evidence, now_ms);
        let stored = readable
            .then(|| self.entries.get(&key).map(|entry| entry.handle().clone()))
            .flatten();
        (result, stored)
    }
}
