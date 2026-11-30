//! Experimental privacy modules for Broxy (OFF by default; gated behind Cargo features
//! `exp-persona` and `exp-voice`).

pub mod domain;
pub mod shell;

#[cfg(feature = "exp-persona")]
pub use domain::persona::{
    NumericDecision, NumericPolicy, PersonaConfig, PersonaEntity, PersonaKind, PersonaReport,
    PersonaScrubber,
};

#[cfg(feature = "exp-voice")]
pub use domain::voice::{VoiceError, VoiceOutput, scrub_fillers};
#[cfg(feature = "exp-voice")]
pub use shell::audio::{AudioFrameBuffer, OfflineTranscriber, VoicePipeline};
