# Broxy — Recon, Invariants, and Architecture

## Step 0. Competitive Reconnaissance & 10x–100x Thesis

### Market & Open-Source Landscape Matrix

| Tool / Stack | Category | Measured / Structural Weaknesses | Broxy 10x–100x Advantage |
|---|---|---|---|
| **Microsoft Presidio + LiteLLM Proxy** | LLM PII redaction gateway (Python + Docker + spaCy) | 15–80 ms p99 overhead per request (Python GIL + NER cold start + extra HTTP hop); 1–2 GB RAM + Docker stack; buffers streams or leaks secrets split across SSE chunks; static `<PERSON>` placeholders destroy referential integrity / poison memory; no `mlock`/`zeroize`; no shell AST guard, log zoom, or coprocessor. | **20–100x lower latency** (p99 < 1.0 ms in compiled Rust DFA); **100x smaller footprint** (< 8 MB static `musl` binary, 0 runtime deps); mathematically chunk-invariant SSE streaming FSM; zero-trace `mlock`+`zeroize` RAM vault; closed security loop covering HTTP + CLI + AST + rollback. |
| **llm-redactor / PasteGuard / Occludra** | Local secret redaction proxies | Regex-only or naive body scanning (vulnerable to JSON Unicode/newline escapes and cross-chunk SSE splits); no `mlock`/swap pinning; no environment fingerprint scrubbing (macOS/Linux home dirs, RFC1918 IPs, hostnames, headers); blind to local shell execution — an agent can still `echo` or `curl` a secret handle locally. | **Closed-loop taint containment**: HTTP proxy, terminal wrapper, and `tree-sitter-bash` AST guard share one single-owner in-memory vault (`sec_*` taint cannot leave via stdout, subshell, base64, or network). Structural JSON string walking defeats escape bypasses. |
| **agentgateway (Solo.io) / Bifrost / Docker MCP Gateway** | Enterprise MCP & LLM control planes | Heavy enterprise routing/RBAC/OAuth control plane; zero local deterministic precision coprocessor (`eq`/`verify-file`/`diff`/`validate`); no lossless log zoom; no Bash AST taint guard on local execution; no transactional file rollback; no anti-spin loop breaker. | **Zero-config local-first single binary** (`broxy.toml` profiles `strict`/`dev`/`minimal`) running in microseconds directly in the agent's inner loop, cutting token burn and eliminating precision hallucinations. |
| **sh-guard / agentsh / Safeguard.sh** | Shell command firewall / container sandboxes | Blind to LLM HTTP/SSE traffic and session secret handles (`ref:sec_*`); no pass-by-reference vault; no log zoom; container/microVM sandboxes add 100 ms–2 s cold startup per action; no deterministic `eq`/`diff`/`validate` coprocessor. | **Sub-millisecond AST + taint analysis** bound directly to `broxy-vault` secret handles (`sec_*`) with zero container overhead, paired with instant atomic rollback (< 20 ms) and anti-spin loop detection. |
| **RTK (Rust Token Reducer)** | CLI output token compressor | Lossy compression only — once lines are dropped, the agent must re-run expensive builds/tests to inspect details; no secret redaction, no fingerprint scrubbing, no AST guard, no precision coprocessor, no rollback. | **Lossless LogZoom**: stores full raw log in RAM under `ref:log_*`, emits >= 85% compressed digest (ANSI-stripped, deduplicated with counts, 100% unique errors/stacktraces preserved), and serves any line range (`log slice`) or regex search (`log grep`) in < 5 ms. |
| **Lakera Guard / Nightfall AI** | Cloud AI Firewall / DLP SaaS | Ships raw secrets and PII to a *second* third-party cloud over the network; 50–250 ms network RTT; recurring SaaS fees; violates Zero-Trace by architecture. | **100% offline local Zero-Trace**: 0 bytes of raw secrets leave localhost or touch disk/swap; **50–250x lower latency** (< 1.0 ms p99). |

### Core Philosophy (Zero-Compromise Specialization)

Broxy increases **privacy**, **safety**, and **output quality** simultaneously:
- The user can speak and paste freely (even raw API keys or hashes) without worrying about leaking secrets to the LLM provider.
- The LLM never wastes tokens or hallucinates on 64-char hashes, byte-exact comparisons, syntax checks, or 10,000-line logs — deterministic CPU work runs locally in microseconds.
- Security policies follow the **Armored Lock** principle: an AI agent can never downgrade or disable human-enabled security modules.

---

## Step 1. Hidden Invariants, FSMs, Crate Graph & Benchmark Plan

### Explicit System Invariants (INV-1 .. INV-11)

| ID | Hidden Invariant | Failure Mode Without Proof | Enforcement & Verification Strategy |
|---|---|---|---|
| **INV-1** | **Zero-Trace Secret Containment** | Secret bytes leak to disk, swap, `{:?}` debug logs, panic traces, or freed heap memory. | `MlockedBuffer` (`libc::mlock` + `zeroize::Zeroize` on `Drop`/`burn`/TTL), opaque `Debug` (`[REDACTED]`), single-owner RAM vault, explicit `LockState` reporting on `RLIMIT_MEMLOCK`. Unit + memory-zeroing tests. |
| **INV-2** | **Streaming Chunk-Boundary & UTF-8 Atomicity** | A secret, PEM block, handle `{{ref:...}}`, or multi-byte UTF-8 char split across arbitrary TCP/SSE chunks leaks unredacted or corrupts UTF-8. | Pure streaming FSM (`Normal`, `InPemBlock`, `InHandle`) with bounded tail carry-over buffer. **Proptest theorem:** `stream(arbitrary_partition(S)) == scan_whole(S)` for all inputs including 1-byte chunks and multi-byte UTF-8. |
| **INV-3** | **JSON Escape Bypass Resistance** | `\u0073k-...` or `-----BEGIN PRIVATE KEY-----\n...` inside JSON API payloads evades raw wire-byte scanners or breaks JSON syntax on replacement. | Structural JSON string-value traversal in `broxy-proxy`: decodes JSON strings before scanning and re-encodes valid JSON after redaction/scrubbing. Adversarial JSON escape tests. |
| **INV-4** | **1-Bit Hash Sensitivity & Lossless Pass-by-Reference** | LLM flips 1 hex nibble (1 bit) in SHA-256 or pass-by-reference alters a byte during round-trip. | Typed passport `{{ref:sha_<id>\|len=64\|<first4>..<last4>}}`; exact byte storage in vault; `broxy eq` / `verify-file` report exact first differing nibble/bit in 1 call (0 LLM char-counting tokens). Proptest over all 256 bit positions of SHA-256. |
| **INV-5** | **Anti-Fingerprint Without Diagnostic Loss** | Scrubber either leaks OS home user paths, private RFC1918 IPs, `.internal` hosts, `Accept-Language` OR destroys `rustc 1.85.0`, `127.0.0.1`, HTTP status codes, and stack frames. | Explicit scrub grammar (home dirs, RFC1918/CGNAT/link-local 4-octet IPs, internal domains, privacy headers) + preservation invariants (3-part semver, loopback `127.0.0.1`, error codes, exit codes). Proptest + corpus tests. |
| **INV-6** | **Bash AST + Taint Soundness (0% Bypass, 0% FP)** | Obfuscated destructive commands (`r"m" -rf /`, `$CMD`, `eval`, `base64 -d \| sh`) bypass regexes; `ref:sec_*` exfiltrated via vars/subshells/base64/`curl`/`echo`; OR benign `echo "rm -rf /"` / `# rm -rf /` triggers false positives. | Full `tree-sitter-bash` AST walker with `TaintEnv` variable propagation, command-word static unquoting/concatenation, recursive `sh -c`/`bash -c` inspection, fail-closed dynamic `eval`/decode sinks, and AST distinction between command nodes, literal data args, and comments. Adversarial bypass suite + benign corpus. |
| **INV-7** | **Armored Lock Monotonicity** | AI agent passes `--no-ast` or edits `broxy.toml` to disable human-enabled security modules. | Monotonic config merge (`effective = file_enabled \|\| cli_strict`), zero disable flags in CLI, and `broxy-ast` blocks commands targeting `broxy.toml` mutation/deletion. Unit + CLI + AST tests. |
| **INV-8** | **LogZoom Compression & O(1) Drill-Down** | 10k-line logs burn context tokens OR compression drops unique errors / forces slow re-scans. | Single-pass ANSI stripper + normalized repeat dedup keeping 100% unique error lines and stack traces (>= 85% token reduction), raw byte buffer with `Vec<usize>` line-offset index for O(1) `slice` and linear DFA `grep` (< 5 ms). |
| **INV-9** | **Transactional Rollback Atomicity & Mode Preservation** | Failed mutation leaves corrupt file, loses executable/private mode bits, or fails to delete newly created files. | Pre-snapshot captures exact bytes + Unix mode + existence flag; restore writes sibling temp file, sets exact mode bits, and atomically `rename`s (< 20 ms). |
| **INV-10** | **Anti-Spin Determinism** | Agent repeats identical failing command/error indefinitely. | Pure sliding-window FSM keyed by normalized `(command, exit_code, error_signature)` transitioning `Healthy -> Warning -> Tripped`. |
| **INV-11** | **Experimental Privacy Invariants (OFF by default)** | Static `@P1` poisons cross-session LLM memory; scrubbing breaks payment rails/corridors; blind `* k` scaling crosses tax/legal brackets; raw audio leaks to cloud or heap. | Gated behind Cargo features (`exp-persona`, `exp-voice`, default OFF) and `broxy.toml` `enabled = false`. Enforces: (a) session-salted `@p_<hex>`, (b) corridor/currency/rail preservation + `!word`/`#word` inline overrides, (c) tax/legal threshold scaling ban, (d) `mlock`+`zeroize` offline audio buffer + filler scrubbing. |

### Key State Machines (FSMs)

#### 1. Streaming Scanner FSM (`broxy-scanner`)

| State | Event | Condition | Next State | Effects / Output |
|---|---|---|---|---|
| `Normal` | `Chunk(bytes)` | Valid UTF-8 prefix + no partial PEM/handle/token at tail | `Normal` | Emit redacted/scrubbed safe prefix; keep bounded tail carry (`<= MAX_CARRY`). |
| `Normal` | `Chunk(bytes)` | `-----BEGIN ` header encountered without closing `-----END ` | `InPemBlock` | Emit everything strictly before PEM header; buffer PEM body (up to `MAX_PEM_BYTES`). |
| `Normal` | `Chunk(bytes)` | Trailing `{{ref:` prefix without closing `}}` | `InHandle` | Emit prefix before `{{`; buffer candidate handle (up to `MAX_HANDLE_LEN`). |
| `InPemBlock` | `Chunk(bytes)` | Matching `-----END ...-----` arrives within cap | `Normal` | Store full PEM in vault, emit `{{ref:pem_<salt>}}`, continue scanning remainder. |
| `InPemBlock` | `Chunk(bytes)` | Cap (`16 KiB`) exceeded before closing footer | `DrainingOversizedPem` | Store & redact buffered PEM prefix (`{{ref:pem_<salt>}}`), keep only rolling footer overlap (`< 80 B`), suppress all remaining body bytes fail-closed. |
| `DrainingOversizedPem` | `Chunk(bytes)` / `Flush` | Matching `-----END ...-----` arrives or EOF | `Normal` | Discard suppressed bytes through footer (or to EOF on unclosed block), then resume scanning trailing text normally. |
| `Normal` | `Chunk(bytes)` | Non-delimited credential span reaches `4 KiB` carry cap | `DrainingOversizedToken` | Store & redact buffered credential prefix (`{{ref:sec_<salt>}}`), suppress all continuing credential bytes fail-closed. |
| `DrainingOversizedToken` | `Chunk(bytes)` / `Flush` | Terminating delimiter (` `, `\t`, `\n`, `"`, `'`, `,`, `;`, `}`, `]`) or EOF | `Normal` | Discard suppressed continuation bytes up to delimiter (or EOF), preserve delimiter, and resume normal scanning. |
| `InHandle` | `Chunk(bytes)` | `}}` arrives within cap | `Normal` | Validate/preserve or rehydrate handle atomically; continue scanning remainder. |
| `InHandle` | `Flush` | EOF before `}}` | `Normal` | Scan and emit buffered bytes normally. |

#### 2. Anti-Spin FSM (`broxy-ops`)

| State | Event | Condition | Next State | Output |
|---|---|---|---|---|
| `Healthy` | `Observation(sig)` | `repeat_count(sig) < warn_at` | `Healthy` | `Continue` |
| `Healthy` | `Observation(sig)` | `repeat_count(sig) == warn_at` | `Warning` | `Warn { count, suggestion }` |
| `Warning` | `Observation(sig)` | `repeat_count(sig) >= trip_at` | `Tripped` | `BreakLoop { count, signature, hint }` |
| `Warning \| Tripped` | `Observation(new_sig)` | New distinct signature succeeds or breaks streak | `Healthy` | `Continue` |

### Crate Dependency Graph (Strict Acyclic DAG)

Every crate separates pure deterministic logic (`src/domain/`, enforced by `fplint` P6 `pure-io`) from OS/network/clock adapters (`src/shell/`).

```
                 ┌──────────────┐
                 │  broxy-cli   │  (binary `broxy`, config, armored lock)
                 └──────┬───────┘
       ┌────────┬───────┼───────┬──────────┬─────────────┐
       ▼        ▼       ▼       ▼          ▼             ▼ (optional Cargo features)
  broxy-proxy broxy-ops broxy-ast broxy-logzoom broxy-scanner  broxy-exp
       │        │       │       │          │             │
       └────────┴───────┴───────┴────┬─────┴─────────────┘
                                     ▼
                              ┌─────────────┐
                              │ broxy-vault │ (mlock + zeroize + typed refs + taint)
                              └─────────────┘
```

### Minimal External Dependencies (Each Justified)

| Crate | Purpose | Justification & Size Impact |
|---|---|---|
| `libc` | `mmap`/`mlock`/`munlock`/`munmap` and `poll` syscalls | Mandatory for INV-1 page-isolated swap pinning (`broxy-vault`) and race-free IPC shutdown multiplexing (`broxy-proxy`); ~5 KB. |
| `zeroize` | Volatile memory wiping | Compiler-fence zeroing on `Drop`/`burn`; ~2 KB. |
| `getrandom` | OS CSPRNG for session salt | Cryptographically unpredictable per-session handle salts; ~5 KB. |
| `aho-corasick` | O(n) multi-pattern prefilter | Required by spec for sub-microsecond prefix scanning; ~100 KB. |
| `regex-automata` | Linear-time DFA/NFA engine | Required by spec; ReDoS-proof structured secret, IP, and log grep scanning; ~300 KB. |
| `tree-sitter` + `tree-sitter-bash` | Real Bash AST parser | Required by spec; eliminates regex-bypass classes in `broxy-ast`; ~800 KB. |
| `sha2` | Pure-Rust SHA-256 | Exact file verification, 1-bit hash diagnostics, anti-spin & config fingerprints; ~20 KB. |
| `serde` + `serde_json` + `toml` | JSON/TOML parsing & walking | Structural JSON string walking in proxy + `broxy.toml` + `broxy validate`; ~350 KB. |
| `saphyr-parser` | Lightweight YAML 1.2 parser | Zero-bloat YAML validation for `broxy validate`; ~80 KB. |
| `rustls` + `webpki-roots` | Pure-Rust TLS client for HTTPS upstreams | Zero OpenSSL/glibc dependency for static `musl` binary; ~600 KB. |
| *Dev-only*: `proptest` | Property-based testing | Mandatory per spec; 0 bytes in release binary. |

**Deliberately Omitted to Beat < 8 MB & < 1.0 ms Targets:**
- No `tokio` / `hyper` / `reqwest` (~4–5 MB bloat + async wakeup jitter): `broxy-proxy` uses a lean synchronous `std::net` HTTP/1.1 + SSE streaming engine with a single-owner Vault actor (`std::sync::mpsc` — satisfies `fplint` P5 with zero `Mutex`!).
- No `clap` (~1 MB bloat): hand-written zero-dep CLI parser (`broxy-cli/src/domain/args.rs`).
- No `sqlparser` (~5 MB bloat): compact, strict recursive-descent SQL validator in `broxy-ops/src/domain/sql.rs`.

### Benchmark & Verification Plan

All benchmarks run in `--release` mode with warmup and report p50 / p95 / p99 latencies in microseconds:
1. **Scanner & Fingerprint Scrubber (`<= 8 KB` payload):** target p99 < 1.0 ms (p50 < 0.3 ms).
2. **HTTP/SSE Proxy end-to-end (local loopback, `<= 8 KB`, excluding external RTT):** target p99 < 1.0 ms.
3. **AST + Taint Guard (`tree-sitter-bash`):** target p99 < 0.5 ms + 0% bypass on adversarial suite + 0% FP on benign suite.
4. **LogZoom (10,000 lines):** token compression >= 85%, 100% unique errors preserved, `slice` < 1 ms, `grep` < 5 ms.
5. **Transactional Rollback (snapshot + restore + mode preservation):** target < 20 ms.
6. **Static Binary Size (`x86_64-unknown-linux-musl`, `--release`, default features):** < 8 MB, `ldd` confirms statically linked (0 runtime deps).
7. **Discipline & Linter:** `fplint` exit code 0 (0 violations, 0 warnings), `cargo test --workspace --all-features` 100% pass including `proptest`.

---

## Step 3. Radical Simplification & Hardening Record

Following the initial adversarial review, the codebase went through a simplification and invariant-hardening round:
1. **Single HTTP chunked framing decoder (`ChunkedDecoder`)**: unified buffered and SSE chunked decoding, enforcing `max_body_bytes` upfront and rejecting premature EOF / missing terminal chunks.
2. **Single-owner LogZoom storage**: removed duplicate raw log storage from `Vault` and eliminated double ANSI stripping; unified log TTL and 32 MiB byte-budget eviction with the single session actor.
3. **O(1) Anti-Spin FSM**: replaced `VecDeque` + `window_size` with `(last_signature, streak)`, deleting dead queue state and making `trip_threshold > window_size` impossible by construction.
4. **Atomic `burn_and_reseed` transition**: eliminated double burn and silent entropy failure; vault seals cleanly on entropy failure.
5. **Zero-polling blocking listeners & race-free IPC shutdown**: removed 2 ms / 5 ms `WouldBlock` sleep loops in HTTP proxy and IPC listeners (~3x lower proxy p99 latency); `IpcServer` multiplexes its `UnixListener` with a private `UnixStream::pair()` shutdown pipe via `libc::poll` (immune to socket unlink/rebind) and enforces a lock-free `MAX_IPC_WORKERS` cap.
6. **AST-backed shell binding & linear SSE templates**: replaced ad-hoc shell quote scanning with `tree-sitter-bash` span classification (`broxy-ast::classify_shell_spans`), reduced SSE per-slot templates to O(1) single-choice stubs capped at 64 slots, expanded `RefKind::Log` to collision-checked 64-bit IDs with strict byte-budget admission, and hardened `sed`/`cp`, JSON short/numeric credentials, streaming >16 KiB PEMs, SQL DDL/`WITH`, and experimental privacy checks.
7. **Zero non-FFI lint exceptions**: eliminated all `too_many_arguments` exceptions across `broxy-ast` and `broxy-proxy`; the only `#[expect(unsafe_code)]` annotations in the entire workspace are strictly scoped to Linux FFI syscalls in `crates/broxy-vault/src/shell/mlock.rs` (`mmap`/`mlock`/`munlock`/`munmap`) and `crates/broxy-proxy/src/shell/ipc_server.rs` (`libc::poll`).


## v0.2 proxy and host protection

The Level 2 user service loads a private signing key from a mode-0700 directory.
Clients sourcing the generated env.sh use a loopback proxy and a bundle containing
both system roots and the local CA. For watched CONNECT hosts the daemon terminates
client TLS, scans the request, and authenticates the upstream in a separate TLS
session. Other hosts tunnel unchanged. Ordered reverse-proxy routes match a host or
path prefix. Buffered JSON and SSE tool calls are checked before delivery to the
harness when the tool guard is enabled. The policy-owner baseline controls
inspection settings and bounds tool argument size.

Level 3 installs a root-owned policy, separate service identity and OS trust anchor.
Systemd delivers the private signing key to the service via credentials. A separate
oneshot unit loads the inet output chain after daemon startup and deletes that
table on stop. The rules reject direct TCP 80/443 and UDP 443 for local users,
with loopback, DNS and daemon UID exceptions. Other ports and pass-through hosts
remain reachable. Use the dry run to inspect the files and system actions first.
The installer holds the config-directory lock. Before publishing each file it records
its destination, digest, mode, owner and staging inode in a Pending receipt. Applied
acknowledges publication. Complete acknowledges installation. Uninstall records
Removing before the first removal and verifies ownership and content on retry.
The private CA staging directory is recorded before key generation. Older receipts
remain readable. Live file and directory updates are synced. Staging confines writes
to the supplied root. On macOS the Level 2 config, client bundle and environment
support manual startup or a user LaunchAgent.

## v0.2.0 CLI execution

The grammar owns options up to the child boundary. One child operand is a shell
script by default. Multiple operands, or explicit `--exec`, retain native argument
boundaries through AST inspection, clean-handle resolution, reinspection and spawn.
Both output streams write to one pipe. The reader drains it to EOF, validates
UTF-8 and keeps at most 512 KiB. Truncation omits the last incomplete line.
The child status distinguishes exit, signal and spawn failure. Both local LogZoom
and protocol 2 command ingest use the final digest size to choose a presentation.

An explicit session negotiates daemon capabilities before dispatch. The invoked
program receives neither the session bearer nor the session-file environment
variable. A private transaction store is selected by working directory, and its
path is printed with each snapshot or rollback.

Optional protocol-2 capabilities `capture_window.v1`, `log_grep_notice.v1`, and
`failure_reason.v1` preserve compatibility with existing sessions
(`protocol_version = 2`, `identity.v6`) without invalidating live handles:
- When `capture_window.v1` is advertised and command output exceeds 512 KiB,
  the daemon owns the streaming redactor and bounded excerpt window
  (`CaptureChunk` / `CaptureFinish` / `CaptureAbort`), eliminating post-clip
  re-redaction without trusting client-supplied flags. Oversized streamed JSON
  documents (`> 1 MiB`) fail closed with `size_limit` while ordinary long
  non-JSON lines stream linearly. A command-scoped `CaptureLease` keeps active
  captures alive during quiet pauses (including post-EOF `child.wait()`) via
  idle empty `CaptureChunk` frames (zero overhead on short commands) and always
  emits `CaptureAbort` on failed final chunks, failed `CaptureFinish`, wait
  errors, or drop. When `logzoom` storage is disabled, `Diagnose` with
  `store_log = false` keeps mixed-output isolation without weakening `Redact`.
- On local mixed command transcripts (`run` and `run --triage`), conservative
  single-line isolation buffers complete physical lines up to 64 KiB, routes
  fixed omission markers through `StreamScanner` to preserve FIFO line order
  and whole-line omission, and propagates unremovable incompleteness disclosures
  across plain, digest, triage, slice, and grep views. Pure malformed documents,
  pure JSONL (including booleans, numbers, `null`, strings, and multi-line JSON),
  ambiguous boundaries (multi-line JSON/PEM/raw strings/triple quotes/JS backtick
  templates, or >64 KiB non-LF lines right after an omission), `--raw`, `scan`,
  and cloud `Surface::Provider` traffic remain strictly fail-closed.
- Legacy `LogGrep` remains supported for complete logs and old handles, but the
  new daemon refuses legacy `LogGrep` on partial logs so older clients cannot
  silently drop incompleteness notices; new clients negotiate `log_grep_notice.v1`
  and use `LogGrepDisclosed` (falling back to `LogGrep` on older daemons).
- Daemon error replies carry an optional closed `code` (`IpcErrorCode`) with no
  raw payloads or identifiers; replies from older daemons without `code` map to
  `unknown` without parsing error text, and `safe_summary=none` refusal
  diagnostics emit only fixed category descriptions rather than raw IPC messages.
