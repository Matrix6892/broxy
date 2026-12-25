//! Stop ONNX work on deadline or when the reader of the response disappears.
use super::Result;
use rustix::event::{PollFd, PollFlags, poll};
use std::{
    os::unix::net::UnixStream,
    sync::mpsc,
    time::{Duration, Instant},
};
pub struct Deadline {
    pub options: ort::session::RunOptions,
    pub until: Instant,
}
impl Deadline {
    pub fn new(start: Instant) -> Result<Self> {
        Ok(Self {
            options: ort::session::RunOptions::new()?,
            until: start + Duration::from_millis(1450),
        })
    }
    pub fn check(&self) -> Result<()> {
        if Instant::now() >= self.until {
            return Err("request deadline".into());
        }
        Ok(())
    }
    fn monitor(&self, stream: &UnixStream, done: &mpsc::Receiver<()>) -> Result<()> {
        loop {
            let left = self.until.saturating_duration_since(Instant::now());
            if left.is_zero() || !connected(stream)? {
                self.options.terminate()?;
                // A cancelled secondary pass may still return a broader mask.
                return Ok(());
            }
            match done.recv_timeout(left.min(Duration::from_millis(10))) {
                Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(()),
                Err(mpsc::RecvTimeoutError::Timeout) => {}
            }
        }
    }
    pub fn watch<T>(&self, stream: &UnixStream, work: impl FnOnce() -> Result<T>) -> Result<T> {
        self.check()?;
        if !connected(stream)? {
            return Err("closed peer".into());
        }
        std::thread::scope(|scope| {
            let (tx, rx) = mpsc::channel();
            let worker = std::thread::Builder::new()
                .spawn_scoped(scope, move || self.monitor(stream, &rx))?;
            let output = work();
            drop(tx);
            worker.join().map_err(|_| "deadline monitor stopped")??;
            if !connected(stream)? || Instant::now() >= self.until + Duration::from_millis(30) {
                return Err("reply deadline".into());
            }
            output
        })
    }
}
pub fn connected(stream: &UnixStream) -> Result<bool> {
    // A client shuts down just its write half at the end of a valid request.
    // POLLRDHUP would reject every valid frame. Only POLLHUP means both halves.
    let mut fds = [PollFd::new(stream, PollFlags::empty())];
    let count = poll(&mut fds, Some(&Duration::ZERO.try_into()?))?;
    Ok(count == 0)
}
