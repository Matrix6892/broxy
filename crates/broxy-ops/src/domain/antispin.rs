//! Anti-Spin deterministic O(1) FSM preventing repetitive agent error loops (INV-10).
//!
//! Tracks the current consecutive failure signature and streak directly (no bounded queue
//! that could silently cap counts below `trip_threshold`).

use super::compare::sha256_hex;

/// Configuration for [`AntiSpinDetector`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AntiSpinConfig {
    /// Consecutive matching failures before breaking the loop (default 3, minimum 2).
    pub trip_threshold: usize,
}

impl Default for AntiSpinConfig {
    fn default() -> Self {
        Self { trip_threshold: 3 }
    }
}

/// One executed command outcome fed to the Anti-Spin FSM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpinObservation {
    pub command: String,
    pub exit_code: i32,
    pub stderr_sample: String,
}

/// Current FSM state of [`AntiSpinDetector`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpinState {
    Healthy,
    Warning { count: usize },
    Tripped { count: usize },
}

/// Decision emitted by [`AntiSpinDetector::observe`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpinVerdict {
    Continue,
    Warn {
        count: usize,
        signature: String,
        hint: String,
    },
    BreakLoop {
        count: usize,
        signature: String,
        hint: String,
    },
}

/// Pure O(1)-space Anti-Spin FSM tracking consecutive `(command, exit_code, error_signature)` repeats.
#[derive(Debug, Clone)]
pub struct AntiSpinDetector {
    trip_threshold: usize,
    state: SpinState,
    last_signature: Option<String>,
    streak: usize,
}

impl Default for AntiSpinDetector {
    fn default() -> Self {
        Self::new(AntiSpinConfig::default())
    }
}

impl AntiSpinDetector {
    /// Creates a new Anti-Spin FSM starting in [`SpinState::Healthy`].
    #[must_use]
    pub const fn new(config: AntiSpinConfig) -> Self {
        let trip_threshold = if config.trip_threshold < 2 {
            2
        } else {
            config.trip_threshold
        };
        Self {
            trip_threshold,
            state: SpinState::Healthy,
            last_signature: None,
            streak: 0,
        }
    }

    /// Returns the current FSM state.
    #[must_use]
    pub const fn state(&self) -> SpinState {
        self.state
    }

    /// Evaluates one observation and transitions the FSM.
    pub fn observe(&mut self, obs: &SpinObservation) -> SpinVerdict {
        if obs.exit_code == 0 {
            self.reset();
            return SpinVerdict::Continue;
        }

        let signature = compute_signature(obs);
        if self.last_signature.as_deref() == Some(signature.as_str()) {
            self.streak = self.streak.saturating_add(1);
        } else {
            self.last_signature = Some(signature.clone());
            self.streak = 1;
        }

        let warn_at = self.trip_threshold.saturating_sub(1);
        if self.streak >= self.trip_threshold {
            self.state = SpinState::Tripped { count: self.streak };
            SpinVerdict::BreakLoop {
                count: self.streak,
                signature,
                hint: "Identical failure repeated; stop retrying this command, inspect error with `broxy log slice/grep` or restore with `broxy rollback`.".to_string(),
            }
        } else if self.streak >= warn_at {
            self.state = SpinState::Warning { count: self.streak };
            SpinVerdict::Warn {
                count: self.streak,
                signature,
                hint: "Same error repeated; change strategy before retrying.".to_string(),
            }
        } else {
            self.state = SpinState::Healthy;
            SpinVerdict::Continue
        }
    }

    /// Resets the detector back to [`SpinState::Healthy`].
    pub fn reset(&mut self) {
        self.state = SpinState::Healthy;
        self.last_signature = None;
        self.streak = 0;
    }
}

fn compute_signature(obs: &SpinObservation) -> String {
    let norm_cmd = normalize_ws(&obs.command);
    let norm_err = normalize_numbers(&obs.stderr_sample);
    let payload = format!("{norm_cmd}|{}|{norm_err}", obs.exit_code);
    let digest = sha256_hex(payload.as_bytes());
    digest.get(..12).unwrap_or(&digest).to_string()
}

fn normalize_ws(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for word in s.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(word);
    }
    out
}

fn normalize_numbers(s: &str) -> String {
    let mut out = String::with_capacity(s.len().min(256));
    let mut prev_digit = false;
    for ch in s.chars().take(512) {
        if ch.is_ascii_digit() {
            if !prev_digit {
                out.push('#');
                prev_digit = true;
            }
        } else {
            prev_digit = false;
            out.push(ch);
        }
    }
    normalize_ws(&out)
}
