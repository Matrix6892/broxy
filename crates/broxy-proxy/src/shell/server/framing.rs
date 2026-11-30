//! Apply the HTTP message boundary before passing payload bytes to a consumer.
use super::{
    ChunkStep, ChunkedDecoder, HttpResponseHead, ProxyError, Read, find_header_end,
};

use crate::domain::http::BodyPlan;

const MAX_HEAD_BYTES: usize = 64 * 1024;
const MAX_INTERIM_RESPONSES: usize = 8;

/// Reads HTTP response heads until a final (`>= 200`) response arrives, discarding
/// interim `1xx` heads while preserving coalesced bytes that belong to the next response.
pub(super) fn read_response_head<R: Read>(
    stream: &mut R,
) -> Result<(HttpResponseHead, BodyPlan, Vec<u8>), ProxyError> {
    let mut buf = Vec::with_capacity(16_384);
    for _ in 0..=MAX_INTERIM_RESPONSES {
        let (head_bytes, leftover) = read_until_header_end_with_prefix(stream, buf)?;
        let head = HttpResponseHead::parse_head(&head_bytes)?;
        if head.status_code == 101 {
            return Err(ProxyError::InvalidHttp(
                "unexpected 101 Switching Protocols response from upstream".into(),
            ));
        }
        if (100..=199).contains(&head.status_code) {
            buf = leftover;
            continue;
        }
        let plan = BodyPlan::from_headers(&head.headers, BodyPlan::UntilEof)?;
        return Ok((head, plan, leftover));
    }
    Err(ProxyError::InvalidHttp(
        "too many interim 1xx upstream responses".into(),
    ))
}

pub(super) fn read_until_header_end<R: Read>(
    stream: &mut R,
) -> Result<(Vec<u8>, Vec<u8>), ProxyError> {
    read_until_header_end_with_prefix(stream, Vec::with_capacity(16_384))
}

fn read_until_header_end_with_prefix<R: Read>(
    stream: &mut R,
    mut buf: Vec<u8>,
) -> Result<(Vec<u8>, Vec<u8>), ProxyError> {
    let mut tmp = [0u8; 16_384];
    loop {
        if let Some(end) = find_header_end(&buf) {
            if end > MAX_HEAD_BYTES {
                return Err(ProxyError::InvalidHttp(
                    "HTTP header exceeded 64 KiB".to_string(),
                ));
            }
            let leftover = buf.split_off(end);
            return Ok((buf, leftover));
        }
        if buf.len() >= MAX_HEAD_BYTES {
            return Err(ProxyError::InvalidHttp(
                "HTTP header exceeded 64 KiB".to_string(),
            ));
        }
        let read = stream
            .read(&mut tmp)
            .map_err(|err| ProxyError::Io(err.to_string()))?;
        if read == 0 {
            return Err(ProxyError::InvalidHttp(
                "unexpected EOF before header end".to_string(),
            ));
        }
        if let Some(slice) = tmp.get(..read) {
            buf.extend_from_slice(slice);
        }
    }
}

pub(super) fn collect(
    plan: BodyPlan,
    initial: Vec<u8>,
    stream: &mut impl Read,
    limit: usize,
) -> Result<Vec<u8>, ProxyError> {
    let mut body = Vec::new();
    consume(plan, initial, stream, limit, |part| {
        if body.is_empty() {
            body = std::mem::take(part);
        } else {
            body.append(part);
        }
        Ok(())
    })?;
    Ok(body)
}

pub(super) fn consume(
    plan: BodyPlan,
    mut part: Vec<u8>,
    stream: &mut impl Read,
    limit: usize,
    mut emit: impl FnMut(&mut Vec<u8>) -> Result<(), ProxyError>,
) -> Result<(), ProxyError> {
    let mut remaining = match plan {
        BodyPlan::Empty => return Ok(()),
        BodyPlan::Fixed(n) => usize::try_from(n)
            .ok()
            .filter(|&n| n <= limit)
            .ok_or(ProxyError::BodyTooLarge { limit })?,
        BodyPlan::Chunked | BodyPlan::UntilEof => limit,
    };
    let mut decoder = ChunkedDecoder::new(limit);
    loop {
        if plan == BodyPlan::Chunked {
            decoder.push(&part)?;
            loop {
                match decoder.next_step()? {
                    ChunkStep::Complete => return Ok(()),
                    ChunkStep::Data(mut bytes) => emit(&mut bytes)?,
                    ChunkStep::NeedMore => break,
                }
            }
        } else {
            if matches!(plan, BodyPlan::Fixed(_)) {
                part.truncate(remaining);
            }
            remaining = remaining
                .checked_sub(part.len())
                .ok_or(ProxyError::BodyTooLarge { limit })?;
            if !part.is_empty() {
                emit(&mut part)?;
            }
            if matches!(plan, BodyPlan::Fixed(_)) && remaining == 0 {
                return Ok(());
            }
        }
        let size = if matches!(plan, BodyPlan::Fixed(_)) {
            remaining.min(8192)
        } else {
            8192
        };
        part.resize(size, 0);
        let count = stream
            .read(&mut part)
            .map_err(|e| ProxyError::Io(e.to_string()))?;
        part.truncate(count);
        if count == 0 {
            return match plan {
                BodyPlan::Chunked => decoder.finish(),
                BodyPlan::Fixed(_) => Err(ProxyError::InvalidHttp(
                    "truncated fixed-length HTTP body".into(),
                )),
                BodyPlan::UntilEof | BodyPlan::Empty => Ok(()),
            };
        }
    }
}
