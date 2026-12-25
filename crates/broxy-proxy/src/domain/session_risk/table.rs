//! The key is the vault namespace allocated after admission by the single
//! session actor. Namespace zero is legacy, scoped IDs are never recycled.
//! Recency is observation order, even when two reads of the clock tie.
use std::collections::VecDeque;
use std::num::NonZeroUsize;

use super::{RiskSummary, SessionRiskAccumulator, SessionRiskConfig};

struct Entry {
    namespace: u32,
    expires: u64,
    risk: SessionRiskAccumulator,
}

pub struct SessionRiskTable {
    entries: VecDeque<Entry>,
    capacity: NonZeroUsize,
    ttl_ms: u64,
    config: SessionRiskConfig,
}

impl SessionRiskTable {
    #[must_use]
    pub fn new(capacity: NonZeroUsize, ttl_ms: u64, config: SessionRiskConfig) -> Self {
        Self {
            entries: VecDeque::new(),
            capacity,
            ttl_ms,
            config,
        }
    }

    pub fn sweep(&mut self, now: u64) {
        while self
            .entries
            .front()
            .is_some_and(|entry| entry.expires <= now)
        {
            self.entries.pop_front();
        }
    }

    pub fn burn(&mut self, namespace: u32) {
        self.entries.retain(|entry| entry.namespace != namespace);
    }

    #[must_use]
    pub fn summary(&self, namespace: u32, now: u64) -> Option<RiskSummary> {
        self.entries
            .iter()
            .find(|entry| entry.namespace == namespace && now < entry.expires)
            .map(|entry| entry.risk.summary())
    }

    /// Time is monotonic. Validate a new key before evicting anything live.
    pub fn access(
        &mut self,
        namespace: u32,
        now: u64,
        fresh_salt: [u8; 32],
    ) -> Result<&mut SessionRiskAccumulator, &'static str> {
        self.sweep(now);
        let existing = self
            .entries
            .iter()
            .position(|entry| entry.namespace == namespace)
            .and_then(|pos| self.entries.remove(pos));
        let risk = match existing {
            Some(entry) => entry.risk,
            None => SessionRiskAccumulator::new(fresh_salt, self.config)?,
        };
        if self.entries.len() >= self.capacity.get() {
            self.entries.pop_front();
        }
        self.entries.push_back(Entry {
            namespace,
            expires: now.saturating_add(self.ttl_ms),
            risk,
        });
        self.entries
            .back_mut()
            .map(|entry| &mut entry.risk)
            .ok_or("missing session risk entry")
    }
}
