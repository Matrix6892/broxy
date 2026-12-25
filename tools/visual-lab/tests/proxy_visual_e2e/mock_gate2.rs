//! Local `0600` UDS mock `broxy.gate2.v1` server for deterministic E2E and outage tests.

use std::{
    error::Error,
    fs,
    io::{Read, Write},
    os::unix::{
        fs::PermissionsExt,
        net::{UnixListener, UnixStream},
    },
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

use broxy_proxy::{GATE2_PROTOCOL_VERSION, Gate2Request};
use serde_json::json;

pub struct MockGate2Server {
    socket: PathBuf,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl MockGate2Server {
    pub fn spawn(socket: PathBuf) -> Result<Self, Box<dyn Error>> {
        if socket.exists() {
            fs::remove_file(&socket)?;
        }
        let listener = UnixListener::bind(&socket)?;
        fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))?;
        listener.set_nonblocking(true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let handle = thread::spawn(move || run_mock_gate2_loop(listener, stop_bg));
        Ok(Self {
            socket,
            stop,
            handle: Some(handle),
        })
    }

    pub fn shutdown(mut self) {
        self.stop_inner();
    }

    fn stop_inner(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if UnixStream::connect(&self.socket).is_ok() {
            // Woke listener cleanly.
        }
        if let Some(h) = self.handle.take()
            && h.join().is_err()
        {
            // Listener thread already exited.
        }
        if self.socket.exists() && fs::remove_file(&self.socket).is_err() {
            // Socket already unlinked.
        }
    }
}

impl Drop for MockGate2Server {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

fn run_mock_gate2_loop(listener: UnixListener, stop: Arc<AtomicBool>) {
    while !stop.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((mut stream, _)) => {
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                if handle_gate2_conn(&mut stream).is_err() {
                    // Peer closed early; keep serving.
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(5));
            }
            Err(_) => break,
        }
    }
}

fn handle_gate2_conn(stream: &mut UnixStream) -> std::io::Result<()> {
    let timeout = Some(Duration::from_secs(5));
    stream.set_read_timeout(timeout)?;
    stream.set_write_timeout(timeout)?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw)?;
    let Ok(req) = serde_json::from_slice::<Gate2Request>(&raw) else {
        return Ok(());
    };
    let reply = build_gate2_reply(&req);
    if let Ok(wire) = serde_json::to_string(&reply) {
        stream.write_all(wire.as_bytes())?;
        stream.write_all(b"\n")?;
        stream.flush()?;
    }
    Ok(())
}

fn build_gate2_reply(req: &Gate2Request) -> serde_json::Value {
    if req.text.contains("ЗАБЛОКИРОВАНО") {
        return json!({
            "protocol": GATE2_PROTOCOL_VERSION,
            "request_id": req.request_id,
            "verdict": "block",
            "spans": [],
        });
    }
    let targets = [
        ("Соколова Наталья Викторовна", "person"),
        ("Петров Иван Николаевич", "person"),
        ("Ким", "person"),
        ("Яна", "person"),
    ];
    let mut spans = Vec::new();
    for (needle, kind) in targets {
        if let Some(pos) = req.text.find(needle) {
            spans.push(json!({
                "start_byte": pos,
                "end_byte": pos + needle.len(),
                "text": needle,
                "kind": kind,
            }));
        }
    }
    let verdict = if spans.is_empty() {
        "safe"
    } else {
        "sensitive"
    };
    json!({
        "protocol": GATE2_PROTOCOL_VERSION,
        "request_id": req.request_id,
        "verdict": verdict,
        "spans": spans,
    })
}
