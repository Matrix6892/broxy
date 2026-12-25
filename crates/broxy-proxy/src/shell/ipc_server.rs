//! Local Unix Domain Socket (`0600`) IPC server and client:
//! - Refuses to steal a live daemon's socket path.
//! - Tracks exact `(dev, ino)` so cleanup never removes another instance's socket.
//! - Multiplexes `UnixListener` + a private `UnixStream::pair()` shutdown pipe via `libc::poll`,
//!   so shutdown wakes immediately even if the public socket path was unlinked or rebound.
//! - Enforces a strict lock-free active-worker cap (`MAX_IPC_WORKERS`) plus per-client byte and
//!   timeout bounds so hostile or stalled clients cannot exhaust threads or hang shutdown.

use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::domain::error::ProxyError;
use crate::domain::ipc::{
    CommandCapture, CommandFrame, CommandIngestResult, CommandReply, DaemonCapabilities,
    DaemonQuery, IpcEnvelope, IpcErrorCode, IpcRequest, IpcResponse, IpcTermination,
};
use crate::shell::actor::SessionClient;
use broxy_vault::{SessionId, SessionScope, Zeroizing};
use serde::{Serialize, de::DeserializeOwned};

const MAX_IPC_LINE_BYTES: u64 = 4 * 1024 * 1024;
const IPC_IO_TIMEOUT: Duration = Duration::from_secs(5);
const BUSY_REPLY_TIMEOUT: Duration = Duration::from_millis(50);
const MAX_IPC_WORKERS: usize = 32;

mod client;
mod wire;
pub use client::{
    SessionBinding, contour_key_path_for_socket, mint_contour_token, probe, read_contour_key_file,
    send_check_token_request, send_contour_rpc, send_ipc_capabilities, send_ipc_command_ingest,
    send_ipc_request, send_scoped_ipc_request, write_contour_key_file,
};
use wire::{handle_ipc_connection, write_ipc_response};

/// Background Unix Domain Socket IPC listener exposing RAM session operations to `broxy-cli`.
pub struct IpcServer {
    socket_path: PathBuf,
    bound_identity: (u64, u64),
    stop: Arc<AtomicBool>,
    wake_tx: Option<UnixStream>,
    join: Option<JoinHandle<()>>,
}

impl IpcServer {
    /// Binds an owner-only `0600` Unix socket at `socket_path` without disturbing a live listener.
    pub fn bind(socket_path: PathBuf, session: SessionClient) -> Result<Self, ProxyError> {
        if let Some(parent) = socket_path.parent() {
            fs::create_dir_all(parent).map_err(|err| ProxyError::Io(err.to_string()))?;
        }
        prepare_socket_path(&socket_path)?;

        let listener =
            UnixListener::bind(&socket_path).map_err(|err| ProxyError::Io(err.to_string()))?;
        listener
            .set_nonblocking(true)
            .map_err(|err| ProxyError::Io(err.to_string()))?;
        fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600))
            .map_err(|err| ProxyError::Io(err.to_string()))?;
        let meta =
            fs::symlink_metadata(&socket_path).map_err(|err| ProxyError::Io(err.to_string()))?;
        let bound_identity = (meta.dev(), meta.ino());

        let (wake_rx, wake_tx) =
            UnixStream::pair().map_err(|err| ProxyError::Io(err.to_string()))?;
        wake_rx
            .set_nonblocking(true)
            .map_err(|err| ProxyError::Io(err.to_string()))?;

        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let active_workers = Arc::new(AtomicUsize::new(0));

        let join = thread::Builder::new()
            .name("broxy-ipc-listener".to_string())
            .spawn(move || accept_loop(listener, wake_rx, session, stop_flag, active_workers))
            .map_err(|err| ProxyError::Io(err.to_string()))?;

        Ok(Self {
            socket_path,
            bound_identity,
            stop,
            wake_tx: Some(wake_tx),
            join: Some(join),
        })
    }

    /// Returns the bound Unix socket path.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Return false after unbinding or replacement, even if the path still exists.
    #[must_use]
    pub fn is_bound(&self) -> bool {
        fs::symlink_metadata(&self.socket_path)
            .is_ok_and(|m| (m.dev(), m.ino()) == self.bound_identity)
    }

    /// Stops the IPC server immediately and removes only the socket inode it bound.
    pub fn shutdown(mut self) {
        self.stop_and_cleanup();
    }

    fn stop_and_cleanup(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Signal private shutdown pipe directly — never depends on public socket path still existing.
        if let Some(mut tx) = self.wake_tx.take() {
            let _signaled = tx.write_all(&[1u8]);
            drop(tx);
        }
        if let Some(handle) = self.join.take() {
            let _joined = handle.join();
        }
        if self.is_bound() {
            let _removed = fs::remove_file(&self.socket_path);
        }
    }
}

impl Drop for IpcServer {
    fn drop(&mut self) {
        self.stop_and_cleanup();
    }
}

fn prepare_socket_path(socket_path: &Path) -> Result<(), ProxyError> {
    let Ok(meta) = fs::symlink_metadata(socket_path) else {
        return Ok(());
    };
    if !meta.file_type().is_socket() {
        return Err(ProxyError::Io(format!(
            "refusing to overwrite non-socket path {}",
            socket_path.display()
        )));
    }
    match UnixStream::connect(socket_path) {
        Ok(_) => Err(ProxyError::Io(format!(
            "another live broxy daemon is already listening on {}", socket_path.display()
        ))),
        Err(err) if err.kind() == io::ErrorKind::ConnectionRefused => {
            let current = fs::symlink_metadata(socket_path).map_err(client::ipc_io)?;
            if (current.dev(), current.ino()) != (meta.dev(), meta.ino()) {
                return Err(ProxyError::Io("socket changed during startup".into()));
            }
            fs::remove_file(socket_path).map_err(client::ipc_io)
        }
        Err(err) => Err(client::ipc_io(err)),
    }
}

enum PollOutcome {
    WakeShutdown,
    AcceptReady,
    Retry,
}

#[expect(
    unsafe_code,
    reason = "libc::poll multiplexes UnixListener and private shutdown pipe without polling delay or socket-path unlink races"
)]
fn wait_for_listener_or_wake(listener_fd: i32, wake_fd: i32) -> PollOutcome {
    let mut fds = [
        libc::pollfd {
            fd: listener_fd,
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: wake_fd,
            events: libc::POLLIN,
            revents: 0,
        },
    ];
    let rc = unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) };
    if rc <= 0 {
        return PollOutcome::Retry;
    }
    let [listener, wake] = fds;
    if (wake.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0 {
        return PollOutcome::WakeShutdown;
    }
    if (listener.revents & (libc::POLLIN | libc::POLLERR | libc::POLLHUP)) != 0 {
        return PollOutcome::AcceptReady;
    }
    PollOutcome::Retry
}

struct WorkerSlotGuard {
    counter: Arc<AtomicUsize>,
}

impl WorkerSlotGuard {
    fn try_acquire(counter: &Arc<AtomicUsize>, limit: usize) -> Option<Self> {
        let mut current = counter.load(Ordering::Acquire);
        loop {
            if current >= limit {
                return None;
            }
            match counter.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(Self {
                        counter: Arc::clone(counter),
                    });
                }
                Err(observed) => current = observed,
            }
        }
    }
}

impl Drop for WorkerSlotGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

fn accept_loop(
    listener: UnixListener,
    wake_rx: UnixStream,
    session: SessionClient,
    stop: Arc<AtomicBool>,
    active_workers: Arc<AtomicUsize>,
) {
    let listener_fd = listener.as_raw_fd();
    let wake_fd = wake_rx.as_raw_fd();

    while !stop.load(Ordering::Relaxed) {
        match wait_for_listener_or_wake(listener_fd, wake_fd) {
            PollOutcome::WakeShutdown => break,
            PollOutcome::Retry => continue,
            PollOutcome::AcceptReady => {
                drain_pending_accepts(&listener, &session, &stop, &active_workers);
            }
        }
    }
}

fn drain_pending_accepts(
    listener: &UnixListener,
    session: &SessionClient,
    stop: &Arc<AtomicBool>,
    active_workers: &Arc<AtomicUsize>,
) {
    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((mut stream, _addr)) => {
                let _blocking = stream.set_nonblocking(false);
                let Some(slot_guard) =
                    WorkerSlotGuard::try_acquire(active_workers, MAX_IPC_WORKERS)
                else {
                    let _wt = stream.set_write_timeout(Some(BUSY_REPLY_TIMEOUT));
                    let resp = IpcResponse::error(
                        IpcErrorCode::IpcError,
                        "IPC server busy: maximum concurrent workers reached",
                    );
                    let _sent = write_ipc_response(&mut stream, &resp);
                    continue;
                };
                let worker_session = session.clone();
                let spawn_res = thread::Builder::new()
                    .name("broxy-ipc-worker".to_string())
                    .spawn(move || {
                        let _guard = slot_guard;
                        if let Err(err) = handle_ipc_connection(stream, &worker_session) {
                            let _ignored = err;
                        }
                    });
                if spawn_res.is_err() {
                    break;
                }
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
            Err(_) => {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                break;
            }
        }
    }
}
