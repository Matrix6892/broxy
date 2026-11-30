//! Dedicated page-owned, `mlock`-before-copy, zeroized secret buffer (INV-1).
//!
//! Each non-empty buffer owns its own anonymous `mmap` page range so burning/unlocking one secret
//! can NEVER unlock an OS page shared with another live secret. Pages are locked with `mlock`
//! BEFORE copying plaintext bytes into them, volatile-zeroed with `zeroize` on burn/drop, then
//! `munlock`ed and `munmap`ped.

use std::fmt;
use std::ptr::{self, NonNull};
use std::slice;

use zeroize::Zeroize;

use crate::domain::error::VaultError;

/// Controls behavior when OS `RLIMIT_MEMLOCK` refuses `mlock`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MlockPolicy {
    /// Pin pages when permitted; continue with volatile zeroing if `mlock` returns `EPERM`/`ENOMEM`.
    BestEffort,
    /// Fail closed: reject insertion if OS refuses to pin pages in physical RAM.
    Strict,
}

/// Result of attempting `libc::mlock` on a dedicated page range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockStatus {
    /// Dedicated pages are pinned in physical RAM via `mlock`.
    Locked,
    /// `mlock` returned an OS error under [`MlockPolicy::BestEffort`]; dedicated page + zeroize active.
    UnlockedFallback { errno: i32 },
    /// Buffer is empty or already burned and unmapped.
    Empty,
}

/// Page-isolated secret memory buffer (never reallocates, never shares an OS page with another buffer).
pub struct MlockedBuffer {
    ptr: Option<NonNull<u8>>,
    mapped_len: usize,
    data_len: usize,
    lock_status: LockStatus,
}

// SAFETY: `MlockedBuffer` uniquely owns its anonymous `mmap` mapping; no aliased pointers exist.
#[expect(
    unsafe_code,
    reason = "MlockedBuffer uniquely owns its private mmap allocation and may transfer between threads (INV-1)"
)]
unsafe impl Send for MlockedBuffer {}

impl MlockedBuffer {
    /// Allocates dedicated page-aligned anonymous memory, calls `mlock` BEFORE copying `data`,
    /// and copies `data` into the locked region.
    pub fn try_new(data: &[u8], policy: MlockPolicy) -> Result<Self, VaultError> {
        if data.is_empty() {
            return Ok(Self {
                ptr: None,
                mapped_len: 0,
                data_len: 0,
                lock_status: LockStatus::Empty,
            });
        }
        let page_size = os_page_size();
        let mapped_len = align_up(data.len(), page_size);
        let ptr = mmap_private_pages(mapped_len)?;

        // Pin pages BEFORE copying plaintext so secret bytes never touch an unlocked page.
        let lock_status = mlock_region(ptr, mapped_len);
        if let LockStatus::UnlockedFallback { errno } = lock_status
            && matches!(policy, MlockPolicy::Strict)
        {
            munmap_region(ptr, mapped_len);
            return Err(VaultError::MlockFailed { errno });
        }

        copy_into_region(ptr, data);
        Ok(Self {
            ptr: Some(ptr),
            mapped_len,
            data_len: data.len(),
            lock_status,
        })
    }

    /// Convenience constructor with [`MlockPolicy::BestEffort`].
    #[must_use]
    pub fn new(data: &[u8]) -> Self {
        match Self::try_new(data, MlockPolicy::BestEffort) {
            Ok(buf) => buf,
            Err(_) => Self {
                ptr: None,
                mapped_len: 0,
                data_len: 0,
                lock_status: LockStatus::Empty,
            },
        }
    }

    /// Borrows the raw secret bytes without copying or exposing them to logs.
    #[must_use]
    #[expect(unsafe_code, reason = "The borrow of self keeps its initialized mmap bytes alive for the returned slice")]
    pub fn as_bytes(&self) -> &[u8] {
        match self.ptr {
            Some(ptr) => unsafe { slice::from_raw_parts(ptr.as_ptr(), self.data_len) },
            None => &[],
        }
    }

    /// Returns the raw base pointer address (for page-isolation verification in tests).
    #[must_use]
    pub fn base_addr(&self) -> usize {
        self.ptr.map_or(0, |p| p.as_ptr().addr())
    }

    /// Returns the length of live secret bytes.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.data_len
    }

    /// Returns true if the buffer holds zero bytes.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.data_len == 0
    }

    /// Returns whether the dedicated pages are currently `mlock`ed.
    #[must_use]
    pub const fn lock_status(&self) -> LockStatus {
        self.lock_status
    }

    /// Volatile-zeroes the entire mapped page range, unlocks it, and unmaps it from the process.
    pub fn burn(&mut self) {
        if let Some(ptr) = self.ptr.take() {
            zeroize_region(ptr, self.mapped_len);
            if matches!(self.lock_status, LockStatus::Locked) {
                munlock_region(ptr, self.mapped_len);
            }
            munmap_region(ptr, self.mapped_len);
        }
        self.mapped_len = 0;
        self.data_len = 0;
        self.lock_status = LockStatus::Empty;
    }
}

impl Drop for MlockedBuffer {
    fn drop(&mut self) {
        self.burn();
    }
}

impl fmt::Debug for MlockedBuffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "MlockedBuffer([REDACTED], len={}, status={:?})",
            self.data_len, self.lock_status
        )
    }
}

fn align_up(len: usize, page_size: usize) -> usize {
    let rem = len % page_size;
    if rem == 0 {
        len.max(page_size)
    } else {
        len.saturating_add(page_size - rem)
    }
}

#[expect(
    unsafe_code,
    reason = "libc::sysconf(_SC_PAGESIZE) queries OS page size for page-isolated mlock allocation (INV-1)"
)]
fn os_page_size() -> usize {
    let raw = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    usize::try_from(raw).ok().filter(|&n| n >= 4096).unwrap_or(4096)
}

#[expect(
    unsafe_code,
    reason = "libc::mmap allocates dedicated private anonymous pages per secret so munlock cannot affect other secrets (INV-1)"
)]
fn mmap_private_pages(mapped_len: usize) -> Result<NonNull<u8>, VaultError> {
    let raw = unsafe {
        libc::mmap(
            ptr::null_mut(),
            mapped_len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if raw == libc::MAP_FAILED {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        return Err(VaultError::MlockFailed { errno });
    }
    NonNull::new(raw.cast::<u8>()).ok_or(VaultError::MlockFailed { errno: 0 })
}

#[expect(
    unsafe_code,
    reason = "libc::mlock pins dedicated pages BEFORE plaintext is copied in (INV-1)"
)]
fn mlock_region(ptr: NonNull<u8>, mapped_len: usize) -> LockStatus {
    let rc = unsafe { libc::mlock(ptr.as_ptr().cast::<libc::c_void>(), mapped_len) };
    if rc == 0 {
        LockStatus::Locked
    } else {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        LockStatus::UnlockedFallback { errno }
    }
}

#[expect(
    unsafe_code,
    reason = "Copies secret bytes into uniquely owned, page-aligned mmap region bounded by data.len() <= mapped_len"
)]
fn copy_into_region(ptr: NonNull<u8>, data: &[u8]) {
    unsafe {
        ptr::copy_nonoverlapping(data.as_ptr(), ptr.as_ptr(), data.len());
    }
}

#[expect(
    unsafe_code,
    reason = "Volatile-zeroes entire uniquely owned mapped page range before munlock/munmap (INV-1)"
)]
fn zeroize_region(ptr: NonNull<u8>, mapped_len: usize) {
    let full = unsafe { slice::from_raw_parts_mut(ptr.as_ptr(), mapped_len) };
    full.zeroize();
}

#[expect(
    unsafe_code,
    reason = "libc::munlock releases dedicated page range after volatile zeroize completes (INV-1)"
)]
fn munlock_region(ptr: NonNull<u8>, mapped_len: usize) {
    let _rc = unsafe { libc::munlock(ptr.as_ptr().cast::<libc::c_void>(), mapped_len) };
}

#[expect(
    unsafe_code,
    reason = "libc::munmap releases dedicated private page range after zeroize and munlock (INV-1)"
)]
fn munmap_region(ptr: NonNull<u8>, mapped_len: usize) {
    let _rc = unsafe { libc::munmap(ptr.as_ptr().cast::<libc::c_void>(), mapped_len) };
}
