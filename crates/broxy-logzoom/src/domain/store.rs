//! Single-owner indexed log store with unified ANSI strip, TTL expiration, and byte-budget eviction.

use std::collections::{HashMap, VecDeque};

use broxy_vault::RefHandle;
mod entry;
mod facts;
mod view;
pub use facts::{FactKey, FactLimit, FactQuery, FieldName, facts_from_view_page};
pub use view::{ByteBudget, Context, LineRange, LogView, ViewFormat};
pub use entry::{GrepMatch, LogEntry, RawSlice, SliceFormat, parse_numbered_slice};

use super::command::{CommandLogInput, Evidence, ExitOutcome, Extent, Presentation, RedactedTranscript};
use super::digest::{DigestConfig, DigestResult};
use super::error::LogZoomError;

/// Retention limits for [`LogStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogStoreConfig {
    /// Entry time-to-live in milliseconds (matches vault TTL).
    pub ttl_ms: u64,
    /// Maximum total cleaned bytes retained across all stored logs (default 32 MiB).
    pub max_total_bytes: usize,
    /// Maximum number of concurrent log entries.
    pub max_entries: usize,
}

impl Default for LogStoreConfig {
    fn default() -> Self {
        Self {
            ttl_ms: 30 * 60 * 1000,
            max_total_bytes: 32 * 1024 * 1024,
            max_entries: 256,
        }
    }
}

/// Single-owner in-memory store for captured logs with TTL + byte-budget retention.
#[derive(Debug, Default)]
pub struct LogStore {
    config: LogStoreConfig,
    entries: HashMap<String, LogEntry>,
    order: VecDeque<String>,
    total_bytes: usize,
}

impl LogStore {
    /// Creates an empty log store with default retention limits.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an empty log store with explicit TTL and byte-budget limits.
    #[must_use]
    pub fn with_config(config: LogStoreConfig) -> Self {
        Self { config, ..Self::default() }
    }

    /// Strips ANSI once, stores one owned indexed entry bounded strictly by `max_total_bytes`
    /// with TTL, and returns its compressed digest.
    pub fn ingest_at(
        &mut self,
        handle: RefHandle,
        raw: &str,
        config: &DigestConfig,
        now_ms: u64,
    ) -> DigestResult {
        let mut evidence = Evidence::new(raw, "", ExitOutcome::Success);
        evidence.outcome = None;
        self.record(handle, evidence, now_ms, |e, h| e.digest(h, config))
    }

    /// Stores the captured streams in digest line order and includes execution evidence.
    pub fn ingest_command_at(
        &mut self,
        handle: RefHandle,
        input: &CommandLogInput,
        config: &DigestConfig,
        now_ms: u64,
    ) -> DigestResult {
        self.ingest_captured_command_at(handle, input, false, config, now_ms)
    }

    /// Stores a command with the caller's observation of capture truncation.
    pub fn ingest_captured_command_at(
        &mut self, handle: RefHandle, input: &CommandLogInput, truncated: bool,
        config: &DigestConfig, now_ms: u64,
    ) -> DigestResult {
        let evidence = input.evidence().with_capture_truncation(truncated);
        self.record(handle, evidence, now_ms, |e, h| e.digest(h, config))
    }

    /// Stores the indexed capture at time zero and selects its final presentation.
    pub fn ingest_transcript(
        &mut self, handle: RefHandle, transcript: &RedactedTranscript, cfg: &DigestConfig,
    ) -> Presentation {
        self.ingest_transcript_at(handle, transcript, cfg, 0)
    }

    /// Uses the supplied clock for retention. The presentation reports the resulting drill-down bounds.
    pub fn ingest_transcript_at(
        &mut self, handle: RefHandle, transcript: &RedactedTranscript, cfg: &DigestConfig, now_ms: u64,
    ) -> Presentation {
        self.record(handle, transcript.evidence(), now_ms, |e, h| transcript.present(e, e.digest(h, cfg)))
    }

    pub(super) fn record<T>(
        &mut self, handle: RefHandle, evidence: Evidence, now_ms: u64,
        present: impl FnOnce(&Evidence, &str) -> T,
    ) -> T {
        self.record_with_ref(handle, evidence, now_ms, present).0
    }

    pub(super) fn record_with_ref<T>(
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

    /// Reuse retained evidence and its original line coordinates, including incomplete captures.
    pub fn triage_at(&mut self, handle: &str, now: u64) -> Result<String, LogZoomError> {
        let entry = self.lookup(handle, now)?;
        let ctx = super::triage::TriageContext {
            outcome: entry.outcome,
            stderr_start: entry.stderr_start,
            extent: entry.extent,
            omitted_lines: entry.omitted_lines,
        };
        super::triage::diagnose(
            &entry.cleaned,
            Some(entry.handle().as_str()),
            &entry.map,
            ctx,
            super::command::ReportMode::Triage,
        )
        .ok_or(LogZoomError::InvalidSliceFormat)
    }

    /// Convenience command ingest at time zero.
    pub fn ingest_command(
        &mut self,
        handle: RefHandle,
        input: &CommandLogInput,
        config: &DigestConfig,
    ) -> DigestResult {
        self.ingest_command_at(handle, input, config, 0)
    }

    fn retain(&mut self, handle: RefHandle, evidence: Evidence, now_ms: u64) {
        let _evicted = self.evict_expired(now_ms);
        let key = handle.lookup_key();
        let expires_at_ms = now_ms.saturating_add(self.config.ttl_ms);

        if let Some(prev) = self.entries.remove(&key) {
            self.total_bytes = self.total_bytes.saturating_sub(prev.byte_len());
            self.order.retain(|k| k != &key);
        }
        if self.config.max_total_bytes == 0 || self.config.max_entries == 0 {
            return;
        }
        let mut entry = LogEntry::indexed(handle, evidence.text, expires_at_ms, evidence.extent);
        entry.map = evidence.map.retained(entry.line_count());
        entry.stderr_start = evidence.stderr_start.min(entry.cleaned.len());
        entry.outcome = evidence.outcome;
        entry.omitted_lines = evidence.omitted_lines;
        let entry_bytes = entry.byte_len();
        self.evict_for_budget(entry_bytes);
        self.total_bytes = self.total_bytes.saturating_add(entry_bytes);
        self.entries.insert(key.clone(), entry);
        self.order.push_back(key);
    }

    /// Returns true if a live entry with `handle`'s lookup key is currently stored.
    #[must_use]
    pub fn contains_handle(&self, handle: &RefHandle) -> bool {
        self.entries.contains_key(&handle.lookup_key())
    }

    /// Convenience ingest with `now_ms = 0` for standalone tests.
    pub fn ingest(&mut self, handle: RefHandle, raw: &str, config: &DigestConfig) -> DigestResult {
        self.ingest_at(handle, raw, config, 0)
    }

    /// Slices 1-based inclusive lines `start..=end` if live and unexpired at `now_ms`.
    pub fn slice_at(
        &mut self,
        handle_or_key: &str,
        start_line: usize,
        end_line: usize,
        now_ms: u64,
    ) -> Result<String, LogZoomError> {
        self.lookup(handle_or_key, now_ms)?.slice(start_line, end_line)
    }

    /// Convenience slice at `now_ms = 0` for standalone tests.
    pub fn slice(
        &mut self,
        handle_or_key: &str,
        start_line: usize,
        end_line: usize,
    ) -> Result<String, LogZoomError> {
        self.slice_at(handle_or_key, start_line, end_line, 0)
    }

    /// Slices 1-based inclusive lines `start..=end` without `N: ` prefixes at `now_ms`.
    pub fn slice_raw_at(
        &mut self,
        handle_or_key: &str,
        start_line: usize,
        end_line: usize,
        now_ms: u64,
    ) -> Result<RawSlice, LogZoomError> {
        self.lookup(handle_or_key, now_ms)?
            .slice_raw(start_line, end_line)
    }

    /// Convenience raw slice at `now_ms = 0` for standalone tests.
    pub fn slice_raw(
        &mut self,
        handle_or_key: &str,
        start_line: usize,
        end_line: usize,
    ) -> Result<RawSlice, LogZoomError> {
        self.slice_raw_at(handle_or_key, start_line, end_line, 0)
    }

    /// Searches a stored log entry and also returns any unremovable incompleteness notice.
    pub fn grep_with_notice_at(
        &mut self,
        handle_or_key: &str,
        pattern: &str,
        max_matches: usize,
        now_ms: u64,
    ) -> Result<(Vec<GrepMatch>, Option<String>), LogZoomError> {
        let entry = self.lookup(handle_or_key, now_ms)?;
        let hits = entry.grep(pattern, max_matches)?;
        Ok((hits, entry.omission_notice()))
    }

    /// Searches a stored log entry if live and unexpired at `now_ms`.
    pub fn grep_at(
        &mut self,
        handle_or_key: &str,
        pattern: &str,
        max_matches: usize,
        now_ms: u64,
    ) -> Result<Vec<GrepMatch>, LogZoomError> {
        self.lookup(handle_or_key, now_ms)?.grep(pattern, max_matches)
    }

    /// Convenience grep at `now_ms = 0` for standalone tests.
    pub fn grep(
        &mut self,
        handle_or_key: &str,
        pattern: &str,
        max_matches: usize,
    ) -> Result<Vec<GrepMatch>, LogZoomError> {
        self.grep_at(handle_or_key, pattern, max_matches, 0)
    }

    /// Evicts all logs whose TTL has elapsed at `now_ms`.
    pub fn evict_expired(&mut self, now_ms: u64) -> usize {
        let before = self.entries.len();
        for (_, entry) in self.entries.extract_if(|_, entry| entry.expires_at_ms <= now_ms) {
            self.total_bytes = self.total_bytes.saturating_sub(entry.byte_len());
        }
        let count = before - self.entries.len();
        if count > 0 {
            self.order.retain(|k| self.entries.contains_key(k));
        }
        count
    }

    /// Clears all stored logs (called alongside `broxy burn`).
    pub fn clear(&mut self) -> usize {
        let count = self.entries.len();
        *self = Self::with_config(self.config);
        count
    }

    /// Number of logs currently held in memory.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Total cleaned bytes retained across all logs.
    #[must_use]
    pub const fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Total heap byte capacity retained by stored cleaned log buffers.
    #[must_use]
    pub fn total_capacity_bytes(&self) -> usize {
        self.entries.values().map(|e| e.cleaned.capacity()).sum()
    }

    /// Returns true when no logs are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn evict_for_budget(&mut self, incoming_bytes: usize) {
        while self.entries.len() >= self.config.max_entries
            || self.total_bytes.saturating_add(incoming_bytes) > self.config.max_total_bytes {
            let Some(oldest) = self.order.pop_front() else { break };
            if let Some(removed) = self.entries.remove(&oldest) {
                self.total_bytes = self.total_bytes.saturating_sub(removed.byte_len());
            }
        }
    }

    fn lookup(&mut self, handle_or_key: &str, now_ms: u64) -> Result<&LogEntry, LogZoomError> {
        self.evict_expired(now_ms);
        let key = match RefHandle::parse(handle_or_key) {
            Ok(parsed) => parsed.lookup_key(),
            Err(_) => handle_or_key.to_string(),
        };
        self.entries
            .get(&key)
            .ok_or_else(|| LogZoomError::NotFound(handle_or_key.to_string()))
    }
}
