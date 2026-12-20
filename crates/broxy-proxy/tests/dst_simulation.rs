//! Single-seed component simulation with three independently salted vaults and a virtual millisecond clock.
use broxy_logzoom::{DigestConfig, LogStore, LogStoreConfig};
use broxy_proxy::{
    BodyMedia, ChunkStep, ChunkedDecoder, HttpResponseHead, ProxyConfig, ProxyError, ProxyServer,
    SessionDaemon, SseMode, SseStreamProcessor,
};
use broxy_scanner::{
    RehydratePolicy, ScanPolicy, ScannerEngine, ScannerError, redact_text, rehydrate_text,
};
use broxy_vault::{RefHandle, RefKind, SessionSalt, Vault, VaultConfig, VaultError};
use serde_json::json;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Duration;

struct SplitMix64(u64);
impl SplitMix64 {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e3779b97f4a7c15);
        let mut n = self.0;
        n = (n ^ (n >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        n = (n ^ (n >> 27)).wrapping_mul(0x94d049bb133111eb);
        n ^ (n >> 31)
    }

    fn index(&mut self, bound: usize) -> usize {
        let n = self.next() % u64::try_from(bound).expect("positive fixture bound");
        usize::try_from(n).expect("less than bound")
    }
}

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const TTL: u64 = 12;
const CAP: usize = 5;
const LOG_CAP: usize = 2;
const CLEAN: RehydratePolicy = RehydratePolicy::CleanOnly;

struct Session {
    vault: Vault,
    logs: LogStore,
}

struct Item {
    owner: usize,
    raw: String,
    handle: RefHandle,
    clean: bool,
    until: u64,
    log_resident: bool,
}

fn salt(rng: &mut SplitMix64) -> SessionSalt {
    let mut bytes = [0; 32];
    for word in bytes.as_chunks_mut::<8>().0 {
        *word = rng.next().to_le_bytes();
    }
    SessionSalt::from_bytes(bytes)
}

fn session(initial: SessionSalt) -> Session {
    let cfg = VaultConfig {
        ttl_ms: TTL,
        max_entries: CAP,
        ..Default::default()
    };
    Session {
        vault: Vault::with_salt(cfg, initial),
        logs: LogStore::with_config(LogStoreConfig {
            ttl_ms: TTL,
            max_entries: LOG_CAP,
            ..Default::default()
        }),
    }
}

fn sample(kind: RefKind, n: u64) -> String {
    match kind {
        RefKind::Secret => format!("sk-proj-aBcDeFgHiJkLmNoPqRsT{n:016x}"),
        RefKind::Jwt => format!("eyJaaaaaaaa.eyJbbbbbbbb.sig{n:x}"),
        RefKind::Pem => {
            format!("-----BEGIN PRIVATE KEY-----\nTEST{n:016x}\n-----END PRIVATE KEY-----")
        }
        RefKind::Sha256 => format!("{n:016x}").repeat(4),
        RefKind::Uuid => format!("f47ac10b-58cc-4372-a567-{:012x}", n & 0xffffffffffff),
        RefKind::Log => format!("fixture event {n}"),
        _ => unreachable!("outside sample inventory"),
    }
}

// The reference inventory tracks only labels, observed opaque handles and deadlines.
fn store_item(
    engine: &ScannerEngine,
    s: &mut Session,
    history: &mut Vec<Item>,
    owner: usize,
    kind: RefKind,
    raw: String,
    now: u64,
) -> TestResult {
    let full = history
        .iter()
        .filter(|i| i.owner == owner && now < i.until)
        .count()
        == CAP;
    let result = if kind == RefKind::Log {
        s.vault
            .put(kind, raw.as_bytes(), now)
            .map_err(ScannerError::from)
    } else {
        redact_text(engine, &ScanPolicy::default(), &mut s.vault, &raw, now)
            .and_then(|wire| Ok(RefHandle::parse(&wire)?))
    };
    if full {
        assert!(matches!(
            result,
            Err(ScannerError::Vault(VaultError::CapacityExceeded { .. }))
        ));
        return Ok(());
    }
    let handle = result?;
    assert_eq!(handle.kind(), kind);
    assert!(!handle.as_str().contains(&raw));
    if kind == RefKind::Log {
        let mut live = history
            .iter_mut()
            .filter(|i| i.owner == owner && i.log_resident && now < i.until);
        if let Some(oldest) = live.next()
            && live.count() + 1 == LOG_CAP
        {
            oldest.log_resident = false;
        }
        s.logs
            .ingest_at(handle.clone(), &raw, &DigestConfig::default(), now);
    }
    history.push(Item {
        owner,
        raw,
        handle,
        clean: matches!(kind, RefKind::Sha256 | RefKind::Uuid | RefKind::Log),
        until: now + TTL,
        log_resident: kind == RefKind::Log,
    });
    Ok(())
}

fn audit(sessions: &mut [Session], history: &[Item], now: u64) -> TestResult {
    for (owner, s) in sessions.iter_mut().enumerate() {
        for item in history {
            let live = item.owner == owner && now < item.until;
            let token = item.handle.as_str();
            let expected = if live && item.clean { &item.raw } else { token };
            assert_eq!(rehydrate_text(CLEAN, &mut s.vault, token, now)?, expected);
            match s.vault.verify_stored_eq(&item.handle, item.raw.as_bytes(), now) {
                Ok(matched) => {
                    assert!(live);
                    assert!(matched);
                }
                Err(VaultError::NotFound(_)) => assert!(!live),
                Err(e) => return Err(e.into()),
            }
            if item.handle.kind() == RefKind::Log {
                let slice = s.logs.slice_at(token, 1, 1, now);
                if live && item.log_resident {
                    assert_eq!(slice?, format!("1: {}\n", item.raw));
                } else {
                    assert!(matches!(
                        slice,
                        Err(broxy_logzoom::LogZoomError::NotFound(_))
                    ));
                }
            }
        }
        let live = history.iter().filter(|i| i.owner == owner && now < i.until);
        assert_eq!(s.vault.entry_count(), live.clone().count());
        assert_eq!(s.logs.len(), live.filter(|i| i.log_resident).count());
    }
    Ok(())
}

fn frame(text: &str) -> Vec<u8> {
    let event = json!({"choices":[{"index":0,"delta":{"content":text},"finish_reason":null}]});
    format!("data: {event}\n\ndata: [DONE]\n\n").into_bytes()
}

fn chunked(payload: &[u8], rng: &mut SplitMix64) -> Vec<u8> {
    let mut wire = Vec::new();
    let mut rest = payload;
    while !rest.is_empty() {
        let (chunk, tail) = rest.split_at(rest.len().min(1 + rng.index(48)));
        wire.extend(format!("{:x}\r\n", chunk.len()).bytes());
        wire.extend(chunk);
        wire.extend(b"\r\n");
        rest = tail;
    }
    wire.extend(b"0\r\n\r\n");
    wire
}

// Each direction has independent transport and SSE buffering. Both use the same
// session at the same clock tick and can advance while the other is mid-frame.
struct Pipe {
    decoder: ChunkedDecoder,
    stream: SseStreamProcessor,
    mode: SseMode,
    output: Vec<u8>,
}

impl Pipe {
    fn new(mode: SseMode) -> Self {
        Self {
            decoder: ChunkedDecoder::new(4096),
            stream: SseStreamProcessor::new(mode),
            mode,
            output: Vec::new(),
        }
    }

    fn transform(
        &mut self,
        data: Option<&[u8]>,
        engine: &ScannerEngine,
        vault: &mut Vault,
        now: u64,
    ) -> Result<(), ProxyError> {
        let policy = ScanPolicy::default();
        let out = match self.mode {
            SseMode::Redact => {
                let mut put = |k, b: &[u8]| vault.put(k, b, now);
                let mut unused = |_: &RefHandle| panic!("outbound resolver");
                match data {
                    Some(d) => self
                        .stream
                        .push_bytes(d, engine, &policy, &mut put, &mut unused),
                    None => self.stream.flush(engine, &policy, &mut put, &mut unused),
                }
            }
            SseMode::Rehydrate(_) => {
                let mut get = |h: &RefHandle| {
                    let cap = broxy_vault::CleanResolveCap::try_new(h.clone())?;
                    vault.resolve_clean(cap, now).map(<[u8]>::to_vec)
                };
                let mut unused = |_, _: &[u8]| panic!("inbound writer");
                match data {
                    Some(d) => self
                        .stream
                        .push_bytes(d, engine, &policy, &mut unused, &mut get),
                    None => self.stream.flush(engine, &policy, &mut unused, &mut get),
                }
            }
        }?;
        self.output.extend(out);
        Ok(())
    }

    fn feed(
        &mut self,
        wire: &[u8],
        engine: &ScannerEngine,
        vault: &mut Vault,
        now: u64,
    ) -> Result<(), ProxyError> {
        self.decoder.push(wire)?;
        while let ChunkStep::Data(bytes) = self.decoder.next_step()? {
            self.transform(Some(&bytes), engine, vault, now)?;
        }
        Ok(())
    }

    fn finish(
        &mut self,
        engine: &ScannerEngine,
        vault: &mut Vault,
        now: u64,
    ) -> Result<(), ProxyError> {
        self.decoder.finish()?;
        self.transform(None, engine, vault, now)
    }
}

fn duplex(
    engine: &ScannerEngine,
    s: &mut Session,
    history: &[Item],
    now: u64,
    rng: &mut SplitMix64,
) -> TestResult {
    let item = history.last().ok_or("expected newly stored item")?;
    let modes = [SseMode::Redact, SseMode::Rehydrate(CLEAN)];
    let wires = [
        chunked(&frame(&item.raw), rng),
        chunked(&frame(item.handle.as_str()), rng),
    ];
    let mut pipes = modes.map(Pipe::new);
    let mut offsets = [0; 2];
    while offsets[0] < wires[0].len() || offsets[1] < wires[1].len() {
        let mut d = rng.index(2);
        if offsets[d] == wires[d].len() {
            d = 1 - d;
        }
        let end = wires[d].len().min(offsets[d] + 1 + rng.index(31));
        pipes[d].feed(&wires[d][offsets[d]..end], engine, &mut s.vault, now)?;
        offsets[d] = end;
    }
    for (d, mut pipe) in pipes.into_iter().enumerate() {
        pipe.finish(engine, &mut s.vault, now)?;
        let expected = if d == 1 && item.clean {
            item.raw.as_str()
        } else {
            item.handle.as_str()
        };
        assert_eq!(pipe.output, frame(expected));
        let wire = std::str::from_utf8(&pipe.output)?;
        for secret in history.iter().filter(|i| !i.clean) {
            // SSE JSON escapes newlines inside PEM blocks.
            let encoded = serde_json::to_string(&secret.raw)?;
            assert!(!wire.contains(&secret.raw) && !wire.contains(&encoded[1..encoded.len() - 1]));
        }
        let mut batch = Pipe::new(modes[d]);
        batch.feed(&wires[d], engine, &mut s.vault, now)?;
        batch.finish(engine, &mut s.vault, now)?;
        assert_eq!(pipe.output, batch.output);
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Transport {
    BadJson,
    BadUtf8,
    Drop,
    Oversize,
}

// BodyPlan and interim-head consumption are private. Enter through ProxyServer so
// the forwarded status, framing and body all come from the real dispatcher.
fn forwarded_responses(rng: &mut SplitMix64) -> TestResult {
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let daemon = SessionDaemon::spawn(Default::default(), Default::default(), Default::default())?;
    let proxy = ProxyServer::bind(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".into(),
            upstream_url: format!("http://{}", listener.local_addr()?),
            ..Default::default()
        },
        daemon.client(),
    )?;
    for status in [200, 304, 503] {
        let mut wire = b"HTTP/1.1 103 Early Hints\r\nLink: </hint>\r\n\r\n".to_vec();
        let expected = frame(&format!("ready-{:x}", rng.next()));
        if status == 304 {
            // Representation length without a message body.
            wire.extend(b"HTTP/1.1 304 Not Modified\r\nContent-Length: 97\r\n\r\n");
        } else {
            wire.extend(format!("HTTP/1.1 {status} final\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n").bytes());
            wire.extend(chunked(&expected, rng));
        }
        let mut client = TcpStream::connect(proxy.local_addr())?;
        client.set_read_timeout(Some(Duration::from_secs(5)))?;
        client.write_all(b"GET /events HTTP/1.1\r\nHost: localhost\r\n\r\n")?;
        listener.set_nonblocking(true)?;
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let (mut upstream, _) = loop {
            match listener.accept() {
                Ok(pair) => break pair,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if std::time::Instant::now() >= deadline {
                        return Err("timed out waiting for proxy upstream connection".into());
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(e) => return Err(e.into()),
            }
        };
        upstream.set_nonblocking(false)?;
        upstream.set_read_timeout(Some(Duration::from_secs(5)))?;
        let mut request = BufReader::new(&upstream);
        let mut line = String::new();
        loop {
            line.clear();
            if request.read_line(&mut line)? == 0 {
                return Err("incomplete request".into());
            }
            if line == "\r\n" {
                break;
            }
        }
        let mut rest = wire.as_slice();
        while !rest.is_empty() {
            let (part, tail) = rest.split_at(rest.len().min(1 + rng.index(17)));
            upstream.write_all(part)?;
            rest = tail;
        }
        drop(upstream);
        let mut out = Vec::new();
        client.read_to_end(&mut out)?;
        let end = broxy_proxy::domain::http::find_header_end(&out).ok_or("no forwarded head")?;
        let (head, body) = out.split_at(end);
        let head = HttpResponseHead::parse_head(head)?;
        assert_eq!(head.status_code, status);
        assert!(
            !head
                .headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("link"))
        );
        if status == 304 {
            assert_eq!(head.content_length()?, Some(97));
            assert!(!head.is_chunked() && body.is_empty());
        } else {
            assert_eq!(head.body_media(), BodyMedia::Sse);
            assert!(head.is_chunked());
            let mut decoder = ChunkedDecoder::new(4096);
            decoder.push(body)?;
            let mut payload = Vec::new();
            while let ChunkStep::Data(data) = decoder.next_step()? {
                payload.extend(data);
            }
            decoder.finish()?;
            assert_eq!(payload, expected);
        }
    }
    Ok(())
}

fn transport_fault(
    engine: &ScannerEngine,
    s: &mut Session,
    now: u64,
    fault: Transport,
    rng: &mut SplitMix64,
) -> TestResult {
    use Transport::*;
    let payload: &[u8] = match fault {
        BadJson => b"data: {broken\n\n",
        BadUtf8 => b"data: hello\xff\n\ndata: [DONE]\n\n",
        Drop => b"data: unfinished\n\n",
        Oversize => b"",
    };
    let mut wire = chunked(payload, rng);
    if fault == Drop {
        wire.truncate(1 + rng.index(wire.len() - 1));
    } else if fault == Oversize {
        wire = b"1001\r\n".to_vec();
    }
    let mut pipe = Pipe::new(SseMode::Rehydrate(CLEAN));
    let result = (|| {
        let mut rest = wire.as_slice();
        while !rest.is_empty() {
            let (part, tail) = rest.split_at(rest.len().min(1 + rng.index(17)));
            pipe.feed(part, engine, &mut s.vault, now)?;
            rest = tail;
        }
        pipe.finish(engine, &mut s.vault, now)
    })();
    match fault {
        BadJson | Drop => assert!(matches!(result, Err(ProxyError::InvalidHttp(_)))),
        Oversize => assert!(matches!(
            result,
            Err(ProxyError::BodyTooLarge { limit: 4096 })
        )),
        BadUtf8 => {
            result?;
            assert_eq!(pipe.output, "data: hello�\n\ndata: [DONE]\n\n".as_bytes());
        }
    }
    // A second connection immediately exercises both processors against the same state.
    let healthy = chunked(&frame("ready"), rng);
    let mut probe = Pipe::new(SseMode::Rehydrate(CLEAN));
    probe.feed(&healthy, engine, &mut s.vault, now)?;
    probe.finish(engine, &mut s.vault, now)?;
    assert_eq!(probe.output, frame("ready"));
    Ok(())
}

#[derive(Clone, Copy)]
enum Step {
    Store(RefKind),
    Response(Transport),
    Jump(u64),
    EntropyFailure,
    Fill,
}

fn simulate(engine: &ScannerEngine, seed: u64) -> TestResult {
    use Step::*;
    use Transport::*;
    let mut rng = SplitMix64(seed);
    let mut sessions = std::array::from_fn::<_, 3, _>(|_| session(salt(&mut rng)));
    let mut history: Vec<Item> = Vec::new();
    let mut now = 0;
    // Equal payloads must stay isolated across deterministic session salts.
    let shared_value = sample(RefKind::Sha256, rng.next());
    for owner in 0..sessions.len() {
        store_item(
            engine,
            &mut sessions[owner],
            &mut history,
            owner,
            RefKind::Sha256,
            shared_value.clone(),
            now,
        )?;
        audit(&mut sessions, &history, now)?;
    }
    for _ in 0..3 {
        // Shuffle complete decks so even a single replay covers every fault.
        let mut deck = [
            Store(RefKind::Secret),
            Store(RefKind::Jwt),
            Store(RefKind::Pem),
            Store(RefKind::Sha256),
            Store(RefKind::Uuid),
            Store(RefKind::Log),
            Response(BadJson),
            Response(BadUtf8),
            Response(Drop),
            Response(Oversize),
            Jump(TTL),
            Jump(1),
            EntropyFailure,
            Fill,
        ];
        for i in (1..deck.len()).rev() {
            deck.swap(i, rng.index(i + 1));
        }
        for op in deck {
            let owner = rng.index(sessions.len());
            let s = &mut sessions[owner];
            match op {
                Store(kind) => {
                    let before = history.len();
                    store_item(
                        engine,
                        s,
                        &mut history,
                        owner,
                        kind,
                        sample(kind, rng.next()),
                        now,
                    )?;
                    if before < history.len() && kind != RefKind::Log {
                        duplex(engine, s, &history, now, &mut rng)?;
                    }
                }
                Response(fault) => transport_fault(engine, s, now, fault, &mut rng)?,
                Jump(delta) => now += delta,
                EntropyFailure => {
                    let result = s.vault.burn_and_reseed_with(|| {
                        Err(VaultError::EntropyUnavailable("injected".into()))
                    });
                    assert!(matches!(result, Err(VaultError::EntropyUnavailable(_))));
                    s.logs.clear();
                    for item in history.iter_mut().filter(|i| i.owner == owner) {
                        item.until = now;
                    }
                    assert!(matches!(
                        s.vault.put(RefKind::Log, b"test", now),
                        Err(VaultError::Sealed)
                    ));
                    audit(&mut sessions, &history, now)?;
                    sessions[owner]
                        .vault
                        .burn_and_reseed_with(|| Ok(salt(&mut rng)))?;
                    store_item(
                        engine,
                        &mut sessions[owner],
                        &mut history,
                        owner,
                        RefKind::Log,
                        sample(RefKind::Log, rng.next()),
                        now,
                    )?;
                }
                Fill => {
                    for _ in 0..=CAP {
                        store_item(
                            engine,
                            &mut sessions[owner],
                            &mut history,
                            owner,
                            RefKind::Log,
                            sample(RefKind::Log, rng.next()),
                            now,
                        )?;
                        audit(&mut sessions, &history, now)?;
                    }
                }
            }
            audit(&mut sessions, &history, now)?;
        }
    }
    Ok(())
}

fn run_seeds(simulation: impl Fn(u64) -> TestResult + std::panic::RefUnwindSafe) {
    let run = |seed| {
        let outcome = std::panic::catch_unwind(|| simulation(seed).expect("simulation step"));
        assert!(
            outcome.is_ok(),
            "Replay: BROXY_DST_SEED=0x{seed:016x} cargo test -p broxy-proxy --test dst_simulation"
        );
    };
    if let Ok(raw) = std::env::var("BROXY_DST_SEED") {
        let seed = match raw.strip_prefix("0x") {
            Some(hex) => u64::from_str_radix(hex, 16),
            None => raw.parse(),
        }
        .expect("BROXY_DST_SEED must be decimal or 0x-prefixed hexadecimal");
        run(seed);
    } else {
        let count: std::num::NonZeroU32 = std::env::var("BROXY_DST_SEEDS")
            .unwrap_or_else(|_| "16".into())
            .parse()
            .expect("positive BROXY_DST_SEEDS");
        let mut seeds = SplitMix64(0x42524f5859);
        for _ in 0..count.get() {
            run(seeds.next());
        }
    }
}

// The loopback server owns its own actor. Its opaque salt is never an input to
// the HTTP fixtures; the component simulation uses only PRNG-derived salts.
#[test]
fn seeded_forwarding() {
    run_seeds(|seed| forwarded_responses(&mut SplitMix64(seed)));
}

#[test]
fn seeded_simulation() {
    let engine = ScannerEngine::new().expect("compile scanner");
    run_seeds(|seed| simulate(&engine, seed));
}
