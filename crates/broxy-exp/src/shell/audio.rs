//! `mlock`-backed zero-trace offline audio buffer & transcription pipeline (INV-11).
//! 0 bytes of raw audio leave local RAM; buffer is immediately zeroized after transcription.

use broxy_vault::{LockStatus, MlockPolicy, MlockedBuffer, VaultError};

use crate::domain::voice::{VoiceError, VoiceOutput, scrub_fillers};

/// Offline speech-to-text backend interface (e.g., local whisper.cpp / sherpa-onnx).
pub trait OfflineTranscriber {
    /// Transcribes local PCM bytes strictly offline (never performs network I/O).
    fn transcribe_pcm(&self, pcm_bytes: &[u8], sample_rate_hz: u32) -> Result<String, VoiceError>;
}

/// Swap-locked raw audio buffer guaranteed to zeroize immediately on burn or drop.
pub struct AudioFrameBuffer {
    buffer: MlockedBuffer,
    sample_rate_hz: u32,
}

impl AudioFrameBuffer {
    /// Captures raw PCM audio bytes into a strictly `mlock`-pinned, zeroized memory buffer.
    /// Fails closed with [`VoiceError::MlockRequired`] if the OS refuses to lock pages against swap.
    pub fn capture(pcm_bytes: &[u8], sample_rate_hz: u32) -> Result<Self, VoiceError> {
        Self::capture_with_policy(pcm_bytes, sample_rate_hz, MlockPolicy::Strict)
    }

    /// Captures raw PCM audio bytes using an explicit [`MlockPolicy`].
    pub fn capture_with_policy(
        pcm_bytes: &[u8],
        sample_rate_hz: u32,
        policy: MlockPolicy,
    ) -> Result<Self, VoiceError> {
        if pcm_bytes.is_empty() {
            return Err(VoiceError::EmptyAudio);
        }
        let buffer = MlockedBuffer::try_new(pcm_bytes, policy).map_err(|err| match err {
            VaultError::MlockFailed { errno } => VoiceError::MlockRequired { errno },
            VaultError::EmptyValue => VoiceError::EmptyAudio,
            VaultError::InvalidHandleFormat(_)
            | VaultError::UnknownKind(_)
            | VaultError::InvalidSinkId(_)
            | VaultError::NotFound(_)
            | VaultError::CapacityExceeded { .. }
            | VaultError::EntropyUnavailable(_)
            | VaultError::Sealed
            | VaultError::TaintedHandle
            | VaultError::NotScopedPii
            | VaultError::SinkNotAuthorized
            | VaultError::SinkMismatch => VoiceError::TranscriberFailed(err.to_string()),
        })?;
        Ok(Self {
            buffer,
            sample_rate_hz,
        })
    }

    /// Returns the OS `mlock` status of the underlying audio pages.
    #[must_use]
    pub const fn lock_status(&self) -> LockStatus {
        self.buffer.lock_status()
    }

    /// Returns the length of buffered audio in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.buffer.len()
    }

    /// Returns true if the audio buffer is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.buffer.is_empty()
    }

    /// Immediately zeroizes raw audio bytes and releases `mlock`.
    pub fn burn(&mut self) {
        self.buffer.burn();
    }
}

/// Offline voice prefilter pipeline guaranteeing immediate audio zeroization.
pub struct VoicePipeline;

impl VoicePipeline {
    /// Transcribes `audio` offline, burns all raw audio bytes immediately (even on error),
    /// and scrubs spoken filler words before returning clean text for `broxy-core`.
    pub fn transcribe_and_burn(
        mut audio: AudioFrameBuffer,
        transcriber: &impl OfflineTranscriber,
    ) -> Result<VoiceOutput, VoiceError> {
        let byte_count = audio.len();
        let raw_result = transcriber.transcribe_pcm(audio.buffer.as_bytes(), audio.sample_rate_hz);
        // Zeroize raw audio unconditionally before returning!
        audio.burn();
        let raw_transcript = raw_result?;
        let (clean_text, fillers_removed) = scrub_fillers(&raw_transcript);
        Ok(VoiceOutput {
            clean_text,
            fillers_removed,
            audio_bytes_burned: byte_count,
        })
    }
}
