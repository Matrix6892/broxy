use super::*;
use std::{
    fs::{self, DirBuilder},
    io::Read,
    net::Shutdown,
    os::unix::{fs::DirBuilderExt, net::UnixStream},
    process::{Child, Command},
    time::{Duration, Instant},
};

struct Sidecar(Child);

impl Drop for Sidecar {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn call(socket: &Path, text: &str) -> Result<serde_json::Value> {
    let mut stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    let request = Gate2Request::new("lab".to_owned(), text.to_owned());
    serde_json::to_writer(&mut stream, &request)?;
    stream.write_all(b"\n")?;
    stream.shutdown(Shutdown::Write)?;
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf)?;
    let reply: serde_json::Value = serde_json::from_slice(&buf)?;
    assert_eq!(
        reply.get("request_id").and_then(|v| v.as_str()),
        Some("lab")
    );
    Ok(reply)
}

#[test]
#[ignore = "requires GLINER4_EXE and a verified local FP32 export"]
fn socket_routes() -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let bin = std::env::var_os("GLINER4_EXE").ok_or("GLINER4_EXE not set")?;
    let folder = std::env::temp_dir().join(format!("g4-{}", std::process::id()));
    DirBuilder::new().mode(0o700).create(&folder)?;
    let socket = folder.join("s");
    let trace = folder.join("trace");
    let mut child = Sidecar(
        Command::new(&bin)
            .current_dir(&root)
            .arg(&socket)
            .arg(&trace)
            .spawn()?,
    );
    let started = Instant::now();
    while !socket.exists() {
        if child.0.try_wait()?.is_some() || started.elapsed() > Duration::from_secs(60) {
            return Err("startup failed".into());
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let safe = call(&socket, ".")?;
    assert_eq!(safe.get("verdict").and_then(|v| v.as_str()), Some("safe"));
    let positive = call(&socket, "Иван Петров, телефон +7 999 123-45-67")?;
    assert_eq!(
        positive.get("verdict").and_then(|v| v.as_str()),
        Some("sensitive")
    );
    let found = positive
        .get("spans")
        .and_then(|v| v.as_array())
        .ok_or("spans")?;
    assert_eq!(found.len(), 2);
    assert!(
        found
            .iter()
            .any(|s| s.get("text").and_then(|v| v.as_str()) == Some("Иван Петров"))
    );
    assert!(
        found
            .iter()
            .any(|s| s.get("text").and_then(|v| v.as_str()) == Some("+7 999 123-45-67"))
    );
    let oversized = call(&socket, &"и ".repeat(4200))?;
    assert_eq!(
        oversized.get("verdict").and_then(|v| v.as_str()),
        Some("uncertain")
    );
    drop(child);
    assert_eq!(fs::read(&trace)?, b"SAC");
    let second = Command::new(bin)
        .current_dir(root)
        .arg(&socket)
        .arg(&trace)
        .output()?;
    assert!(!second.status.success());
    assert_eq!(fs::read(&trace)?, b"SAC");
    fs::remove_file(socket)?;
    fs::remove_file(trace)?;
    fs::remove_dir(folder)?;
    Ok(())
}
