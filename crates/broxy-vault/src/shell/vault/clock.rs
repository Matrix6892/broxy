use std::time::Instant;

/// Monotonic millisecond clock anchored at process/daemon startup (immune to wall-clock jumps).
#[derive(Debug, Clone, Copy)]
pub struct MonotonicClock {
    origin: Instant,
}

impl Default for MonotonicClock {
    fn default() -> Self {
        Self::new()
    }
}

impl MonotonicClock {
    /// Creates a new monotonic clock anchored at `Instant::now()`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
        }
    }

    /// Returns elapsed monotonic milliseconds since clock creation (at least 1 so `0` is sentinel).
    #[must_use]
    pub fn now_ms(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_millis())
            .unwrap_or(u64::MAX)
            .saturating_add(1)
    }
}

/// A monotonic millisecond count.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Millis(u64);

impl From<u64> for Millis {
    fn from(value: u64) -> Self {
        Self(value)
    }
}

impl From<Millis> for u64 {
    fn from(value: Millis) -> Self {
        value.0
    }
}
