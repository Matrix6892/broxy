//! Command-scoped daemon capture lease with P5-pure idle keepalive and guaranteed abort on drop.
//!
//! - Short commands finish before the first keepalive timeout and send zero extra IPC frames.
//! - Long quiet pauses (during pipe reads or while waiting on a child that already closed stdout)
//!   periodically send an empty `CaptureChunk` to refresh the daemon's 60 s TTL.
//! - Dropping an undisarmed lease stops the keepalive worker first and always issues `CaptureAbort`.

use std::{
    sync::mpsc::{self, RecvTimeoutError, SyncSender},
    thread::{self, JoinHandle},
    time::Duration,
};

use broxy_proxy::CaptureId;

use super::super::endpoint::KeepaliveTarget;

/// Keepalive refresh cadence (< half of daemon `CAPTURE_TTL_MS = 60 s`).
pub(super) const CAPTURE_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(20);

/// Owns a live daemon overflow capture session and its idle keepalive worker.
pub struct CaptureLease {
    id: Option<CaptureId>,
    target: KeepaliveTarget,
    stop_tx: Option<SyncSender<()>>,
    join: Option<JoinHandle<()>>,
}

impl CaptureLease {
    #[must_use]
    pub(super) fn start(target: KeepaliveTarget, id: CaptureId) -> Self {
        Self::start_with_interval(target, id, CAPTURE_KEEPALIVE_INTERVAL)
    }

    #[must_use]
    pub(super) fn start_with_interval(
        target: KeepaliveTarget,
        id: CaptureId,
        interval: Duration,
    ) -> Self {
        let (stop_tx, stop_rx) = mpsc::sync_channel::<()>(0);
        let worker_target = target.clone();
        let worker_id = id.clone();
        let join = thread::Builder::new()
            .name("broxy-capture-keepalive".into())
            .spawn(move || {
                loop {
                    match stop_rx.recv_timeout(interval) {
                        Ok(()) | Err(RecvTimeoutError::Disconnected) => break,
                        Err(RecvTimeoutError::Timeout) => {
                            if !worker_target.ping(&worker_id) {
                                break;
                            }
                        }
                    }
                }
            })
            .ok();
        Self {
            id: Some(id),
            target,
            stop_tx: join.as_ref().map(|_| stop_tx),
            join,
        }
    }

    /// Returns the active capture identifier if still armed.
    #[must_use]
    pub fn id(&self) -> Option<&CaptureId> {
        self.id.as_ref()
    }

    /// Stops and joins the keepalive worker before issuing `CaptureFinish`, while keeping
    /// `Drop` abort protection armed until `CaptureFinish` succeeds.
    pub fn stop_keepalive(&mut self) {
        drop(self.stop_tx.take());
        if let Some(handle) = self.join.take() {
            let _joined = handle.join();
        }
    }

    /// Disarms `Drop` abort after `CaptureFinish` has succeeded on the daemon.
    pub fn disarm(mut self) {
        self.stop_keepalive();
        let _ = self.id.take();
    }
}

impl Drop for CaptureLease {
    fn drop(&mut self) {
        self.stop_keepalive();
        if let Some(capture_id) = self.id.take() {
            self.target.abort(capture_id);
        }
    }
}
