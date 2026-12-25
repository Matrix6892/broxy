use super::{Result, deadline::Deadline, model::Model};
use crate::domain::wire::Hit;
use crate::domain::wire::{blocked, response};
use broxy_proxy::Gate2Request;
use std::{
    fs,
    io::{Read, Write},
    os::unix::{
        fs::{MetadataExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    path::Path,
    time::Duration,
};

fn frame(stream: &mut UnixStream, until: std::time::Instant) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut part = [0; 4096];
    loop {
        let left = until
            .checked_duration_since(std::time::Instant::now())
            .ok_or("read deadline")?;
        stream.set_read_timeout(Some(left))?;
        let n = stream.read(&mut part)?;
        if n == 0 {
            break;
        }
        if bytes.len() + n > 65536 {
            return Err("oversized frame".into());
        }
        bytes.extend_from_slice(part.get(..n).ok_or("read length")?);
    }
    if bytes.last() != Some(&b'\n') {
        return Err("invalid frame".into());
    }
    Ok(bytes)
}

fn request(
    mut stream: UnixStream,
    classify: &mut impl FnMut(&str, &Deadline) -> Result<Option<Vec<Hit>>>,
) -> Result<()> {
    let started = std::time::Instant::now();
    let bytes = frame(&mut stream, started + Duration::from_millis(1200))?;
    let req: Gate2Request = serde_json::from_slice(&bytes)?;
    if req.request_id.len() > 128 || req.protocol != broxy_proxy::GATE2_PROTOCOL_VERSION {
        return Err("protocol".into());
    }
    let budget = Deadline::new(started)?;
    let reply = match budget
        .watch(&stream, || classify(&req.text, &budget))
        .and_then(|hits| Ok(response(&req, &hits.ok_or("uncertain risk")?)?))
    {
        Ok(wire) => wire,
        Err(_) => blocked(&req)?,
    };
    let left = (started + Duration::from_millis(1490))
        .checked_duration_since(std::time::Instant::now())
        .ok_or("write deadline")?;
    stream.set_write_timeout(Some(left))?;
    stream.write_all(reply.as_bytes())?;
    Ok(())
}
pub fn serve(socket: &Path, model: &mut Model, escalation: Option<&Path>) -> Result<()> {
    serve_with(socket, |text, deadline| {
        model.timed(text, escalation, model.variant(), deadline)
    })
}
pub fn serve_with(
    socket: &Path,
    mut classify: impl FnMut(&str, &Deadline) -> Result<Option<Vec<Hit>>>,
) -> Result<()> {
    let parent = socket.parent().ok_or("missing socket parent")?;
    let meta = fs::symlink_metadata(parent)?;
    if !meta.is_dir() || meta.uid() != fs::metadata("/proc/self")?.uid() || meta.mode() & 0o077 != 0
    {
        return Err("use an owned private directory".into());
    }
    let listener = UnixListener::bind(socket)?;
    fs::set_permissions(socket, fs::Permissions::from_mode(0o600))?;
    broxy_proxy::verify_gate2_socket_security(socket)?;
    for incoming in listener.incoming() {
        let stream = incoming?;
        // A broken peer must never terminate the service or write its payload to logs.
        if request(stream, &mut classify).is_err() {
            continue;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;
    #[test]
    fn one_frame_deadline_includes_already_buffered_data() -> Result<()> {
        let (mut client, mut server) = UnixStream::pair()?;
        client.write_all(b"{}\n")?;
        drop(client);
        assert!(frame(&mut server, Instant::now()).is_err());
        assert_eq!(
            frame(&mut server, Instant::now() + Duration::from_secs(1))?,
            b"{}\n"
        );
        Ok(())
    }
}
