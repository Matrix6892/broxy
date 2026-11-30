//! `exp-voice`: pure filler-word scrubber and offline voice pipeline types.

use std::fmt;

/// Errors returned by offline voice transcription and prefiltering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VoiceError {
    /// Audio buffer was empty.
    EmptyAudio,
    /// OS refused to `mlock` raw audio pages under strict zero-swap policy.
    MlockRequired { errno: i32 },
    /// Offline STT backend failed locally.
    TranscriberFailed(String),
}

impl fmt::Display for VoiceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyAudio => f.write_str("audio buffer is empty"),
            Self::MlockRequired { errno } => write!(
                f,
                "failed to lock raw audio pages in RAM via mlock (errno={errno})"
            ),
            Self::TranscriberFailed(msg) => write!(f, "offline transcriber failed: {msg}"),
        }
    }
}

impl std::error::Error for VoiceError {}

/// Cleaned transcript ready to enter `broxy-core` (with raw audio already zeroized).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VoiceOutput {
    pub clean_text: String,
    pub fillers_removed: usize,
    pub audio_bytes_burned: usize,
}

const SINGLE_FILLERS: &[&str] = &[
    "ну",
    "типа",
    "короче",
    "эээ",
    "ээ",
    "ммм",
    "мм",
    "ага",
    "собственно",
    "um",
    "umm",
    "uh",
    "uhh",
    "erm",
    "er",
];

const TWO_WORD_FILLERS: &[(&str, &str)] = &[
    ("как", "бы"),
    ("в", "общем"),
    ("you", "know"),
    ("i", "mean"),
];

/// Removes spoken Russian/English hesitation fillers before passing transcript into `broxy-core`.
#[must_use]
pub fn scrub_fillers(raw: &str) -> (String, usize) {
    let mut tokens = raw.split_whitespace().peekable();
    let mut kept: Vec<&str> = Vec::new();
    let mut removed = 0usize;

    while let Some(token) = tokens.next() {
        let clean_cur = strip_edge_punct(token).to_lowercase();
        if let Some(next) = tokens.peek() {
            let clean_next = strip_edge_punct(next).to_lowercase();
            let is_two_word = TWO_WORD_FILLERS
                .iter()
                .any(|&(a, b)| a == clean_cur && b == clean_next);
            if is_two_word {
                removed += 1;
                tokens.next();
                continue;
            }
        }
        if SINGLE_FILLERS.contains(&clean_cur.as_str()) {
            removed += 1;
            continue;
        }
        kept.push(token);
    }
    (kept.join(" "), removed)
}

fn strip_edge_punct(word: &str) -> &str {
    word.trim_matches(|c: char| matches!(c, ',' | '.' | ';' | ':' | '!' | '?' | '…' | '-'))
}
