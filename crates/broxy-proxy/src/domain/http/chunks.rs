use super::ProxyError;

const MAX_CHUNK_SIZE_LINE: usize = 64;

/// Output of one step of [`ChunkedDecoder`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChunkStep {
    /// Decoded payload bytes (bounded by `max_total_bytes` before allocation).
    Data(Vec<u8>),
    /// Need more wire bytes before the next frame is ready.
    NeedMore,
    /// Terminal `0\r\n` chunk and final CRLF/trailers validated completely.
    Complete,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChunkState {
    SizeLine,
    Data { remaining: usize },
    DataCrlf,
    Trailers,
    Done,
}

/// Unified, memory-bounded incremental HTTP/1.1 chunked transfer-encoding decoder
/// shared by buffered bodies and live SSE streams (Simplification #1 + P1 framing fix).
#[derive(Debug)]
pub struct ChunkedDecoder {
    state: ChunkState,
    buf: Vec<u8>,
    max_total_bytes: usize,
    decoded_total: usize,
}

impl ChunkedDecoder {
    /// Creates a new decoder capped at `max_total_bytes` total payload bytes.
    #[must_use]
    pub fn new(max_total_bytes: usize) -> Self {
        Self {
            state: ChunkState::SizeLine,
            buf: Vec::new(),
            max_total_bytes,
            decoded_total: 0,
        }
    }

    /// Feeds raw wire bytes into the decoder.
    pub fn push(&mut self, bytes: &[u8]) -> Result<(), ProxyError> {
        if !bytes.is_empty() {
            self.buf.extend_from_slice(bytes);
        }
        if self.state == ChunkState::SizeLine {
            bounded_line_end(&self.buf, MAX_CHUNK_SIZE_LINE)?;
        }
        Ok(())
    }

    /// Advances the chunked state machine by one step.
    pub fn next_step(&mut self) -> Result<ChunkStep, ProxyError> {
        loop {
            match self.state {
                ChunkState::Done => return Ok(ChunkStep::Complete),
                ChunkState::SizeLine => {
                    let Some(crlf) = bounded_line_end(&self.buf, MAX_CHUNK_SIZE_LINE)? else {
                        return Ok(ChunkStep::NeedMore);
                    };
                    let size = parse_chunk_size(self.buf.get(..crlf).unwrap_or(&[]))?;
                    self.buf.drain(..crlf + 2);
                    if size == 0 {
                        self.state = ChunkState::Trailers;
                    } else {
                        // Enforce body cap IMMEDIATELY upon reading declared chunk size.
                        if self.decoded_total.saturating_add(size) > self.max_total_bytes {
                            return Err(ProxyError::BodyTooLarge {
                                limit: self.max_total_bytes,
                            });
                        }
                        self.state = ChunkState::Data { remaining: size };
                    }
                }
                ChunkState::Data { remaining } => {
                    if self.buf.is_empty() {
                        return Ok(ChunkStep::NeedMore);
                    }
                    let take = remaining.min(self.buf.len());
                    let data: Vec<u8> = self.buf.drain(..take).collect();
                    self.decoded_total = self.decoded_total.saturating_add(take);
                    let left = remaining - take;
                    self.state = if left == 0 {
                        ChunkState::DataCrlf
                    } else {
                        ChunkState::Data { remaining: left }
                    };
                    return Ok(ChunkStep::Data(data));
                }
                ChunkState::DataCrlf => {
                    if self.buf.len() < 2 {
                        return Ok(ChunkStep::NeedMore);
                    }
                    if self.buf.get(..2) != Some(b"\r\n".as_slice()) {
                        return Err(ProxyError::InvalidHttp(
                            "missing CRLF delimiter after chunk payload".to_string(),
                        ));
                    }
                    self.buf.drain(..2);
                    self.state = ChunkState::SizeLine;
                }
                ChunkState::Trailers => {
                    if self.buf.len() >= 2 && self.buf.get(..2) == Some(b"\r\n".as_slice()) {
                        self.buf.drain(..2);
                        self.state = ChunkState::Done;
                        return Ok(ChunkStep::Complete);
                    }
                    let Some(crlf) = bounded_line_end(&self.buf, 8192)? else {
                        return Ok(ChunkStep::NeedMore);
                    };
                    self.buf.drain(..crlf + 2);
                }
            }
        }
    }

    /// Validates that the terminal chunk was received cleanly; rejects premature EOF.
    pub fn finish(&self) -> Result<(), ProxyError> {
        if matches!(self.state, ChunkState::Done) {
            Ok(())
        } else {
            Err(ProxyError::InvalidHttp(
                "truncated chunked HTTP body: missing terminal 0-length chunk".to_string(),
            ))
        }
    }
}

/// Encodes one HTTP/1.1 chunked-transfer frame (`<hex>\r\n<bytes>\r\n`).
#[must_use]
pub fn encode_http_chunk(bytes: &[u8]) -> Vec<u8> {
    let header = format!("{:x}\r\n", bytes.len());
    let mut out = Vec::with_capacity(header.len() + bytes.len() + 2);
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(bytes);
    out.extend_from_slice(b"\r\n");
    out
}

fn bounded_line_end(buf: &[u8], limit: usize) -> Result<Option<usize>, ProxyError> {
    let end = buf.windows(2).position(|w| w == b"\r\n");
    let len = end.unwrap_or_else(|| buf.strip_suffix(b"\r").unwrap_or(buf).len());
    if len > limit {
        return Err(ProxyError::InvalidHttp(
            "oversized HTTP chunk framing line".into(),
        ));
    }
    Ok(end)
}

fn parse_chunk_size(line_bytes: &[u8]) -> Result<usize, ProxyError> {
    let line = std::str::from_utf8(line_bytes)
        .map_err(|_| ProxyError::InvalidHttp("invalid chunk size encoding".to_string()))?;
    let hex_part = line.split(';').next().unwrap_or("").trim();
    if hex_part.is_empty() {
        return Err(ProxyError::InvalidHttp("empty chunk size".to_string()));
    }
    usize::from_str_radix(hex_part, 16)
        .map_err(|_| ProxyError::InvalidHttp(format!("invalid hex chunk size `{hex_part}`")))
}
