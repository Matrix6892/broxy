//! Shared/exclusive directory locks, bounded backoff, validated raw reads, and typed storage errors.
use crate::domain::counter_map::Unique;
use crate::shell::effective_uid;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    collections::BTreeMap,
    fmt,
    fs::{self, File},
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    thread,
    time::{Duration, Instant, SystemTime},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(in crate::shell) enum DropReason {
    LockTimeout,
    StoreInvalid,
    ClockSkew,
    SizeLimit,
    IoError,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::shell) enum ErrorText {
    PrivateFeedback,
    InvalidFeedback,
    FeedbackClock,
    EfficiencyClock,
    OversizedEfficiency,
    OversizedStorage,
    InvalidStorage,
    StorageClock,
    LockBusy,
    IoFailure,
}

impl ErrorText {
    const fn as_str(self) -> &'static str {
        match self {
            Self::PrivateFeedback => "expected private feedback counters",
            Self::InvalidFeedback => "invalid feedback counters",
            Self::FeedbackClock => "feedback clock moved backwards",
            Self::EfficiencyClock => "efficiency clock moved backwards",
            Self::OversizedEfficiency => "oversized efficiency counters",
            Self::OversizedStorage => "oversized storage health counters",
            Self::InvalidStorage => "invalid storage health counters",
            Self::StorageClock => "storage health clock moved backwards",
            Self::LockBusy => "feedback state lock timed out",
            Self::IoFailure => "feedback storage I/O failed",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::shell) struct StorageError {
    pub(in crate::shell) reason: DropReason,
    text: ErrorText,
}

impl StorageError {
    pub(in crate::shell) const fn invalid(text: ErrorText) -> Self {
        Self {
            reason: DropReason::StoreInvalid,
            text,
        }
    }

    pub(in crate::shell) const fn clock(text: ErrorText) -> Self {
        Self {
            reason: DropReason::ClockSkew,
            text,
        }
    }

    pub(in crate::shell) const fn oversized(text: ErrorText) -> Self {
        Self {
            reason: DropReason::SizeLimit,
            text,
        }
    }

    pub(in crate::shell) const fn lock_busy() -> Self {
        Self {
            reason: DropReason::LockTimeout,
            text: ErrorText::LockBusy,
        }
    }

    pub(in crate::shell) const fn io() -> Self {
        Self {
            reason: DropReason::IoError,
            text: ErrorText::IoFailure,
        }
    }
}

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.text.as_str())
    }
}

impl std::error::Error for StorageError {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::shell) enum LockMode {
    Shared,
    Exclusive,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::shell) enum LockBudget {
    AutoFast,
    Wait,
    FallbackFast,
    Until(Instant),
    Probe(Instant),
}

impl LockBudget {
    pub(in crate::shell) fn deadline(self) -> Instant {
        match self {
            Self::AutoFast | Self::FallbackFast => Instant::now() + Duration::from_millis(2),
            Self::Wait => Instant::now() + Duration::from_millis(250),
            Self::Until(deadline) | Self::Probe(deadline) => deadline,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::shell) enum WriteMode {
    Explicit,
    Automatic,
}

enum Backoff {
    YieldFirst,
    Sleep(Duration),
}

pub(in crate::shell) fn try_lock_once(file: &File, mode: LockMode) -> Result<bool, StorageError> {
    let attempt = match mode {
        LockMode::Shared => file.try_lock_shared(),
        LockMode::Exclusive => file.try_lock(),
    };
    match attempt {
        Ok(()) => Ok(true),
        Err(fs::TryLockError::WouldBlock) => Ok(false),
        Err(fs::TryLockError::Error(_)) => Err(StorageError::io()),
    }
}

pub(in crate::shell) fn acquire_lock(
    file: &File,
    mode: LockMode,
    budget: LockBudget,
) -> Result<(), StorageError> {
    let deadline = budget.deadline();
    let mut backoff = Backoff::YieldFirst;
    loop {
        if matches!(budget, LockBudget::Until(_) | LockBudget::Probe(_))
            && Instant::now() >= deadline
        {
            return Err(StorageError::lock_busy());
        }
        if try_lock_once(file, mode)? {
            return Ok(());
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() || matches!(budget, LockBudget::Probe(_)) {
            return Err(StorageError::lock_busy());
        }
        backoff = match backoff {
            Backoff::YieldFirst => {
                thread::yield_now();
                Backoff::Sleep(Duration::from_micros(100))
            }
            Backoff::Sleep(step) => {
                thread::sleep(step.min(remaining));
                let next = step.saturating_mul(2).min(Duration::from_millis(2));
                Backoff::Sleep(next)
            }
        };
    }
}

/// Level-1 lock guard on the private feedback directory inode.
pub(in crate::shell) struct DirLock(File);

impl Drop for DirLock {
    fn drop(&mut self) {
        let _unlocked = self.0.unlock();
    }
}

impl DirLock {
    fn open(dir: &Path, mode: LockMode, budget: LockBudget) -> Result<Self, StorageError> {
        let file = File::options()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(dir)
            .map_err(|err| match err.raw_os_error() {
                Some(libc::ELOOP | libc::ENOTDIR) => {
                    StorageError::invalid(ErrorText::PrivateFeedback)
                }
                _ => StorageError::io(),
            })?;
        acquire_lock(&file, mode, budget)?;
        Ok(Self(file))
    }

    pub(in crate::shell) fn shared(dir: &Path, budget: LockBudget) -> Result<Self, StorageError> {
        Self::open(dir, LockMode::Shared, budget)
    }

    pub(in crate::shell) fn exclusive(
        dir: &Path,
        budget: LockBudget,
    ) -> Result<Self, StorageError> {
        Self::open(dir, LockMode::Exclusive, budget)
    }
}

pub(in crate::shell) fn utc_day_now(clock_text: ErrorText) -> Result<u64, StorageError> {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs() / 86400)
        .map_err(|_| StorageError::clock(clock_text))
}

pub(in crate::shell) fn validate_private_file(
    file: &File,
    text: ErrorText,
) -> Result<u64, StorageError> {
    let m = file.metadata().map_err(|_| StorageError::io())?;
    if !m.is_file() || m.uid() != effective_uid() || m.mode() & 0o077 != 0 || m.nlink() != 1 {
        return Err(StorageError::invalid(text));
    }
    Ok(m.len())
}

pub(in crate::shell) fn read_private_bytes(
    path: &Path,
    max_bytes: usize,
    invalid_text: ErrorText,
    oversized_text: ErrorText,
) -> Result<Option<Vec<u8>>, StorageError> {
    let file = match File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            return Err(StorageError::invalid(invalid_text));
        }
        Err(_) => return Err(StorageError::io()),
    };
    let len = match validate_private_file(&file, invalid_text) {
        // A concurrently replaced inode may no longer have a name. Retry the
        // whole snapshot within its existing deadline, never read unlinked data.
        Err(err)
            if err.reason == DropReason::StoreInvalid
                && file.metadata().is_ok_and(|meta| meta.nlink() == 0) =>
        {
            return Err(StorageError::lock_busy());
        }
        result => result?,
    };
    let limit = u64::try_from(max_bytes).map_err(|_| StorageError::oversized(oversized_text))?;
    if len > limit {
        return Err(StorageError::oversized(oversized_text));
    }
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|_| StorageError::io())?;
    if bytes.len() > max_bytes {
        return Err(StorageError::oversized(oversized_text));
    }
    Ok(Some(bytes))
}

pub(in crate::shell) fn parse_unique_map<T: DeserializeOwned>(
    raw: Option<&[u8]>,
    text: ErrorText,
) -> Result<BTreeMap<u64, T>, StorageError> {
    let Some(bytes) = raw else {
        return Ok(BTreeMap::new());
    };
    serde_json::from_slice::<Unique<u64, T>>(bytes)
        .map(|history| history.0)
        .map_err(|_| StorageError::invalid(text))
}

pub(in crate::shell) fn replace(path: &Path, bytes: &[u8]) -> Result<(), StorageError> {
    let parent = path.parent().ok_or_else(StorageError::io)?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent).map_err(|_| StorageError::io())?;
    tmp.write_all(bytes).map_err(|_| StorageError::io())?;
    tmp.persist(path).map_err(|_| StorageError::io())?;
    Ok(())
}

pub(in crate::shell) fn check_clock<T>(
    history: &BTreeMap<u64, T>,
    now: u64,
    text: ErrorText,
) -> Result<(), StorageError> {
    if history.last_key_value().is_some_and(|(&day, _)| day > now) {
        return Err(StorageError::clock(text));
    }
    Ok(())
}
