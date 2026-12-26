# Broxy (`0.2.7`)

> **A local, zero-trace security boundary, Bash AST guard, bounded log compressor, and deterministic precision coprocessor for AI clients and coding agents.**
> Part of the [**Quiet Latch**](https://github.com/Matrix6892/quiet-latch) suite.

Broxy sits between your terminal, IDE, or coding agent and cloud LLM APIs. Sensitive values — API keys, private keys, JWTs, credentials, and private network addresses — are intercepted and replaced with typed `{{ref:...}}` handles **before** bytes leave your machine. Non-secret environment fingerprints (`env_*`) snap back locally when the reply returns, while tainted secrets (`sec_*`, `pem_*`, `jwt_*`) stay sealed in locked daemon RAM for the lifetime of the session.

Alongside traffic inspection, Broxy gives both humans and coding agents a single static binary for safe command execution (`broxy run`), bounded-memory precision checks (`verify-file`, `diff`, `eq`, `validate`), build-log summaries (`broxy log slice` / `grep` / `facts`), and atomic off-worktree rollback (`snapshot` / `rollback`).

---

## Table of Contents

- [Core Capabilities](#core-capabilities)
- [How It Works](#how-it-works)
- [Engineering Guarantees & Verification](#engineering-guarantees--verification)
- [Installation & Quick Start](#installation--quick-start)
- [CLI Reference & Workflows](#cli-reference--workflows)
- [Agent & LLM Integration Guide](#agent--llm-integration-guide)
- [Configuration (`broxy.toml`)](#configuration-broxytoml)
- [Performance & Footprint](#performance--footprint)
- [Workspace Architecture](#workspace-architecture)
- [Scope & Honest Boundaries](#scope--honest-boundaries)
- [License](#license)

---

## Core Capabilities

| Problem | Broxy Component | Concrete Guarantee |
|---|---|---|
| Secrets leaking into cloud prompts, SSE streams, or JSON-escaped payloads | **Streaming Scanner + RAM Vault** (`broxy-scanner`, `broxy-vault`) | Detects API keys, passwords, PEM private keys, JWTs, high-entropy credentials, and private IPs/hostnames; replaces them with typed `{{ref:...}}` handles even when split across 1-byte TCP/SSE frames or JSON-escaped (`\u0073k-...`). Secrets live only in `mlock`ed, `zeroize`d daemon RAM — never on disk. |
| Destructive or obfuscated shell commands emitted by agents | **Bash AST & Taint Guard** (`broxy-ast`, `broxy-proxy`) | Parses Bash syntax via `tree-sitter-bash` and inspects literal `argv` to block destructive targets (`rm -rf "$HOME"`, quote-obfuscated `r"m" -rf /`) and tainted-secret exfiltration while letting harmless prose pass (`echo "rm -rf /"`). Also enforces tool-call inspection on watched HTTPS responses. |
| Massive build/test logs flooding LLM context windows | **LogZoom Compressor** (`broxy-logzoom`) | Captures **512 KiB per run** before switching to bounded excerpts (32 MiB shared log text budget, default 30-min TTL) and returns a compact error digest plus a `{{ref:log_*}}` handle for retained line ranges (`broxy log slice`) and pattern search (`broxy log grep`). |
| Agents miscounting hashes, bytes, diffs, or syntax by eye | **Precision Coprocessor** (`broxy-ops`) | Deterministic, bounded-memory streaming `eq`, `verify-file`, `diff`, and `validate` (`json`, `yaml`, `toml`, `sql` for SQLite/PostgreSQL syntax) verified on 256 MiB inputs using ~5 MiB RAM. |
| Risky edits to files with no clean undo outside Git | **Off-Worktree Atomic Rollback** (`broxy-ops`, `broxy-cli`) | `broxy snapshot` and `broxy run --snapshot <file>` store atomic file/mode/symlink backups in a private store outside the Git worktree; `broxy rollback` restores exact content, node type, and permissions. |
| Agents looping on the same failing command or trying to weaken security | **Anti-Spin + Armored Lock** (`broxy-cli`) | Detects repeated consecutive failures in O(1) and emits structured recovery guidance. Rejects bypass CLI flags (`--no-ast`, `--no-redact`, `--bypass`, etc.) and enforces monotonic policy merging so human-enabled protections can never be downgraded. |

---

## How It Works

### 1. Proxy & Tool-Call Firewall (`broxy proxy`)

```text
  AI Client / Coding Agent
         │
         ▼  HTTP / HTTPS CONNECT (watched LLM API hosts only)
  ┌────────────────────────────────────────────────────────────────────┐
  │  Broxy Local Proxy (127.0.0.1:8787 + private 0600 Unix IPC socket) │
  │                                                                    │
  │  Outbound: Structural JSON/SSE walker ─► Streaming Scanner         │
  │            └─► mlock + zeroize Session Vault ─► {{ref:...}}        │
  │                                                                    │
  │  Inbound:  SSE / JSON Tool-Call Firewall ─► Bash AST & Taint Guard │
  │            └─► Selective Rehydration (env_* restored; sec_* sealed)│
  └────────────────────────────────────────────────────────────────────┘
         │
         ▼  Redacted HTTPS request
  Cloud LLM API (OpenAI, Anthropic, Google, xAI, OpenRouter, DeepSeek, ...)
```

- **Watched-host MITM:** Broxy generates a local P-256 Root CA (`broxy ca init`) and dynamically signs cached leaf certificates **only** for configured watched LLM API hosts. All other hosts tunnel untouched or follow your `bypass_hosts` list.
- **Two-way handle discipline:** On responses, non-secret `{{ref:env_*}}` handles (local hostnames, private IPs, home paths) are restored automatically for readability. Tainted handles (`{{ref:sec_*}}`, `{{ref:pem_*}}`, `{{ref:jwt_*}}`) are **never** rehydrated into responses or logs.

### 2. Guarded Command Execution (`broxy run`)

```text
  broxy run [--triage | --raw [--stdin]] [--snapshot FILE] [--exec | --shell] -- <program> [args...]
         │
         ├──► Optional off-worktree atomic snapshot (tx store)
         ├──► Bash AST & Taint Guard (single-use approval token)
         ├──► Execute child process & scan stdout/stderr
         └──► Store redacted lines or bounded excerpts in daemon RAM (LogZoom)
              └─► Emit compact digest + {{ref:log_*}} + Anti-Spin hint on repeated failures
```

---

## Engineering Guarantees & Verification

Broxy is built in Rust (`edition = "2024"`, MSRV `1.100`) with a strict **Sans-I/O** split across every workspace crate: pure decision logic lives in `domain/` (zero I/O, zero `unsafe`), and operating-system effects live in `shell/`.

Key security and reliability invariants:

- **Parse, Don't Validate & Linear Capabilities:** External bytes, IPC frames, configuration files, and `{{ref:...}}` handles are validated once at the boundary into private-field domain types. Security-sensitive actions (guarded execution, atomic publication, handle resolution) consume single-use capability tokens so checks cannot be bypassed or replayed.
- **Chunk-Invariant Streaming Redaction:** Splitting an input into arbitrary chunk sizes (down to 1 byte) produces the exact same detections and redactions as scanning the full payload at once, including across JSON escape sequences and SSE event frames.
- **Strict X.509 / DER / PKIX Hygiene:** The local CA loader, leaf issuer, and trust-bundle publisher enforce strict ITU-T X.690 DER, RFC 5280 certificate and Name Constraints validation, RFC 5958 PKCS#8 P-256 key validation with SEC 1 curve-point checks, RFC 7468 single-PEM parsing, RFC 4518 string preparation with complete Unicode 15.1.0 prohibited/unassigned tables, and fail-closed three-valued DN exclusion matching.
- **Crash-Safe Installation & `fd`-Bound Filesystem Ops:** `broxy install` and `broxy uninstall` use write-ahead journaled receipts, `fd`-bound permission and inode checks, and deterministic recovery across arbitrary `umask` values and interrupted runs.
- **Zero-Trace Memory Hygiene:** Vault entries are memory-locked (`mlock` where permitted by OS `RLIMIT_MEMLOCK`), zeroed on drop and eviction (`zeroize`), scoped by session (`BROXY_SESSION_ID` / `BROXY_SESSION_FILE`), bounded by TTL and entry caps, and instantly revocable via `broxy burn`.
- **Independent 7-Layer Verification Gate (`broxy-gate`):** The workspace includes a dedicated offline verification runner (`crates/broxy-gate`) that runs against an isolated scratch copy of the repository:
  - **Layer A — Type-Level Contracts:** Workspace doctests including `compile_fail` checks verifying exact `rustc` error codes for opaque types and linear capabilities.
  - **Layer B — Unit & Property Tests:** Randomized `proptest` suites across scanner boundaries, vault isolation, configuration monotonicity, AST semantics, and parser round-trips.
  - **Layer C — Deterministic Simulation Testing (DST):** Seeded fault-injection simulations replaying worker turns, HTTP/SSE streams, and filesystem/crash boundaries deterministically.
  - **Layer D — Bounded Model Checking (BMC):** Breadth-first state-space exploration over install/uninstall crash states, transaction recovery, and vault session lifecycles.
  - **Layer E — Metamorphic Invariants:** Streaming vs. whole-buffer equivalence, literal `argv` vs. shell lowering equivalence, idempotent rollback, and handle round-trip properties.
  - **Layer F — Mutation Testing:** Behavioral mutant catalog verifying that witness tests catch 100% of single-line security and correctness regressions.
  - **Layer G — Static Analysis, External Oracles & LOC Ratchet:** Strict linting (`clippy --all-targets --all-features -- -D warnings`), differential checks against independent external references (`sqlite3`, Python `json` & `tomllib`, `diff`, `sha256sum`), and structural enforcement (`max_src_file_loc <= 350`, `unsafe` forbidden in `domain/`).

---

## Installation & Quick Start

### Prerequisites

- **OS:** Linux or macOS (Windows via WSL)
- **Toolchain:** Rust `1.100+` (`cargo`)
- **Optional static Linux binary:** `x86_64-unknown-linux-musl` target + `musl-cc`

### Build & Install from Source

```sh
# Standard local install into ~/.cargo/bin
cargo install --path crates/broxy-cli

# Or build a fully static release binary on Linux (musl, LTO fat, stripped)
cargo build --release --target x86_64-unknown-linux-musl -p broxy-cli --bin broxy
install -m 0755 target/x86_64-unknown-linux-musl/release/broxy ~/.local/bin/broxy
```

### 5-Minute Walkthrough

```sh
# 1. Exercise all engines locally on synthetic data (writes nothing to disk)
broxy demo

# 2. Preview the user-level installation plan without modifying files
broxy install --dry-run

# 3. Install user-level daemon, local CA, config baseline, and shell env helper
broxy install
. "${XDG_CONFIG_HOME:-$HOME/.config}/broxy/env.sh"

# 4. Verify CLI/daemon protocol compatibility, CA health, mlock status, and protection level
broxy doctor

# 5. Optional: run microbenchmarks on your machine
broxy bench
```

### Protection Levels: User (Level 2) vs. Hardened Host (Level 3)

- **Level 2 (`broxy install`):** Creates a user-scoped baseline config, local Root CA (`0600` private key), private Unix IPC socket (`0600`), loopback HTTP/CONNECT proxy (`127.0.0.1:8787`), and `env.sh` helper. Client routing and CA trust depend on sourcing `env.sh` (or pointing your AI client at the proxy and CA bundle).
- **Level 3 (`sudo broxy install --hardened`):** Adds a root-owned Armored Lock baseline policy that unprivileged processes cannot weaken, installs the local CA into the host trust store, and configures host-wide `nftables` restrictions on direct outbound TCP 80/443 and UDP 443 so watched traffic routes through Broxy. Other ports and DNS remain available.
- **Clean removal:** `broxy uninstall` (or `sudo broxy uninstall --hardened`) removes installed artifacts via the recorded receipt; use `--dry-run` first to inspect the removal plan.

---

## Reproducible privacy checks

The default proxy policy suite runs two deterministic matrices in memory. The short schedule uses 289 JSON/text requests and 169 logs. It verifies coverage of every pair of axis values (2,232 and 1,032 pairs respectively). A pairwise run can miss three-way interactions. Use the exhaustive mode before signing a privacy change.

```sh
cargo test --locked -p broxy-proxy --test policy chaos:: -- --nocapture
BROXY_CHAOS=full BROXY_CHAOS_SEED=42 cargo test --locked --release -p broxy-proxy --test policy chaos:: -- --test-threads=1 --nocapture
BROXY_CHAOS=135 BROXY_CHAOS_SEED=42 cargo test --locked -p broxy-proxy --test policy chaos::privacy_matrix -- --exact --nocapture
```

To exercise the actual CLI routes against your local usage mix, run the following in an isolated temporary environment. Supply trusted executable paths in comparison order. Only the last build must pass.

```sh
broxy feedback report | uv run --offline --no-project python3 -I tools/agent_replay.py /path/to/broxy
```

The generator derives sizes, repetition and feature probes from aggregate counters. It uses invented values and disposable local sessions. Output lists check ordinals, visible canaries, response sizes and timings. The 51 timed scans per mode are separate from functional checks. Results describe the chosen probes. A failed check can mean lost diagnostic detail or excess output. A visible canary specifically means a synthetic value survived in stdout or stderr. Keep reports local.

Run these commands in an isolated build directory. Replace the last test name with `chaos::logs::log_matrix` to replay a log. Use the same revision and seed. JSON failure groups report [occurrences, first class ID]. Multiple mismatches can belong to one class. Log results include the first failing ID. Failures make the test process exit unsuccessfully.

- The request matrix combines 6 carriers × 16 identity roles × 16 credential/digest roles × 16 endpoints or diagnostic controls × 12 device contexts × 8 paths. It passes the combined rows through the real session actor. It checks semantic JSON equality, expected reference kinds, preserved public fields, and a sample of second passes. The 2,359,296 combinations include independent fields in one document. They do not represent that many independent privacy rules or network calls.
- The log matrix combines 12 diagnostic patterns × 8 paths × 8 identifier roles × 8 peers × 8 keys or controls × 6 framing profiles. Templates derive from disposable local tool failures and the [Apache common log format](https://httpd.apache.org/docs/2.4/logs.html#common). The 294,912 combinations exercise ANSI state, streaming, exact redacted output, digest checks, slice, grep, equality and SHA-256 bit changes.
- The expected policy comes from explicitly labeled input/output pairs. The vault supplies session-specific reference spelling. Fixed digest vectors, negative controls and additional end-to-end tests check parts of that shared implementation. Changing the seed changes representatives and the short schedule, without enlarging the class count. These matrices do not estimate real-world leak rates.

## CLI Reference & Workflows

### Exit Codes

| Exit Code | Meaning |
|---:|---|
| `0` | Success — command passed, values matched (`eq` / `verify-file`), syntax valid (`validate`), or AST allowed (`ast check`). |
| `1` | Business / check failure — AST blocked, mismatch (`eq` / `verify-file` / `diff`), invalid syntax (`validate`), or child process exited non-zero (`run` forwards child failure). |
| `2` | Usage error, Armored Lock forbidden option, invalid configuration, or daemon/IPC operational error. |

### 1. Proxy & Diagnostics

```sh
# Start the local proxy foreground process manually
broxy proxy [--config FILE] [--listen ADDR] [--upstream URL] [--socket PATH] [--profile strict|dev|minimal]

# Inspect daemon health, protocol capabilities, CA state, mlock, and protection level
broxy doctor [--config FILE] [--socket PATH]

# Check vault/log/proxy counters or immediately wipe a session's vaulted secrets
broxy stats [--socket PATH]
broxy burn [--socket PATH]

# Redact (or selectively rehydrate env_*) stdin via the scanner/daemon
broxy scan [--rehydrate] [--socket PATH]
broxy scan --handoff < local-diagnostics.json

# Block-only leak gate for Git diffs, commit messages, files, and stdin (Zero-Trace output)
broxy check --staged [--privacy] [--json] [--socket PATH]
broxy check --commit-msg .git/COMMIT_EDITMSG [--privacy] [--json]
broxy check --diff [--privacy] [--json] [FILE]
broxy check --hook-snippet
```

### Git Leak Gate & Armored Lock (`broxy check`)

`broxy check` provides a fast, zero-dependency (`0` `libgit2`) block-only gate designed to close the agent leak loop alongside `broxy run` and `broxy-ast`:

- **What it blocks:** high-confidence structured credentials (provider keys, PEM keys, JWTs, credential URIs, quoted/dotenv/YAML secrets), leaked Broxy handles (`{{ref:...}}`), disguised text blobs marked `binary`/`-diff` in `.gitattributes`, and exact whole-token matches against live secrets in the active session's `broxy-vault` (without exposing secret bytes, lengths, or handle IDs over IPC).
- **Opt-in public-repo privacy (`--privacy`):** flags local home paths (`/home/...`, `/Users/...`), private/CGNAT IPs, and internal hostnames (`.internal`, `.local`, `.ts.net`) without flagging Rust/TS type annotations or X.509 OIDs.
- **Scoped `broxy run` bridge:** when an agent runs `git commit` through `broxy run`, Broxy runs a pre-exec check on staged diffs and `-m` messages using the active session vault and mints a narrow `check-only` token (`bxc:...`, strictly limited to `CheckVaultLeaks`) for Git hooks while keeping `BROXY_SESSION_*` stripped from child processes.
- **Armored Lock for Git hooks (`broxy-ast`):** blocks hook/config bypasses (`git commit -n/--no-verify`, `git push/merge --no-verify`, `-c core.hooksPath`/`core.excludesFile`/`alias.*`, `GIT_CONFIG_*`, `HUSKY=0`, `--git-dir`/`GIT_DIR` on mutating commands, `git add -f`/`git update-index` on sensitive files, and writes/symlinks to `.git/hooks/*`, `.git/config`, worktree/submodule hooks/configs). `broxy doctor` reports both `vault_check` capability and `.git/hooks` status.

### Automatic Git worktree sessions

Inside Git, the first `broxy run` or redacting `broxy scan` starts a local RAM session. Commands in the same worktree and runtime directory reuse it across subdirectories. The helper uses a private Unix socket. It does not keep your command’s pipes or file locks open after the command exits. It opens no TCP listener and changes no certificates. `broxy doctor` reports it separately from the HTTP proxy.

```sh
broxy run -- cargo test
# Use the reference from the digest, even from another directory in this worktree.
broxy log grep "{{ref:log_a1b2c3d4}}" 'error'
broxy stats
```

- Worktrees have separate logs, references and repeated-failure counters. Automatic Git sessions also include the first nonempty BROXY_CHAT_ID or CODEX_THREAD_ID. Without either, chats of one OS user in one worktree share them. This separates histories, not OS permissions. For chat isolation supply a private `BROXY_SESSION_ID` or `BROXY_SESSION_FILE` with a running proxy. Explicit session inputs and `--socket` take precedence. If `run` uses a configured `proxy.ipc_socket`, pass that socket to other commands too.
- `BROXY_SESSION_MODE=manual` restores the default proxy socket and offline behavior. This remains the default outside Git. `broxy session` serves the worktree in the foreground. Use `broxy proxy` separately for HTTP protection.
- First use sets vault limits and Anti-Spin thresholds from the effective configuration. The helper enforces strict scanning. It exits after the shorter of 30 idle minutes and the vault TTL, once clients release their locks. Entries can expire during long commands. Moving or deleting the worktree also stops its helper. Normal exit removes the socket. The private directory may remain under `XDG_RUNTIME_DIR` or `/tmp` for reuse.
- Replacing the CLI preserves a compatible live helper and its log references. That helper still generates the first summary with its own version of LogZoom. New automatic sessions use the updated helper. To try a new summary without interrupting a live session, use a separate chat or worktree and a synthetic example. Never repeat a command with side effects to obtain a different summary.
- `stats`, `burn`, `log`, `scan --rehydrate` and precision lookups never start a replacement. `burn` wipes the selected session. A stopped helper loses its RAM contents. The next producer starts a fresh session without replaying commands. An incompatible listener or unsafe path stops execution before the child starts.

### 2. Guarded Execution & Bash AST Guard

```sh
# Literal argv execution (recommended whenever passing spaces, flags, or shell metacharacters)
broxy run -- cargo test --workspace
broxy run --exec -- ./scripts/deploy.sh

# Explicit shell script mode (pipes, redirections, subshells)
broxy run --shell -- 'git status --short | head -n 20'

# Disable LogZoom digest folding for machine-readable pipelines (AST guard + secret redaction stay enforced)
broxy run --raw -- cargo metadata --format-version 1 | jq '.packages | length'
printf '%s\n' '{"ok":true}' | broxy run --raw --stdin -- cat - | broxy validate json

# Snapshot one or more files outside the Git worktree before running a command
broxy run --snapshot config.toml -- ./scripts/migrate.sh

# Dry-run AST & taint policy check without executing anything
broxy ast check -- rm -rf /
broxy ast check --shell -- 'echo "rm -rf /"'
```

> Compact single-line valid JSON objects/arrays (`<= 16 KiB` on non-truncated successful runs) automatically pass through `broxy run` verbatim (with secrets still redacted to `{{ref:sec_*}}`) so `--json` CLIs work cleanly in pipelines without extra flags.

For machine pipelines use `--raw`. It reads stdout and stderr concurrently, strips terminal escapes and scans each UTF-8 channel independently. It streams redacted output without a 512 KiB cutoff or a log reference. Use `--stdin` with `--raw` only when the child should inherit your input. Otherwise stdin is closed. An invalid byte or scanner failure returns status 2, possibly after a valid prefix has reached the reader. Check the producer status before accepting a pipeline result.

### Recovering a result without repeating the command

The program may have succeeded even when Broxy exits with code 2.
Read the [recovery message](docs/command-recovery.md) on stderr. Check
`child` for the program outcome, `protection` for the filter result and
`output` for what reached you. Follow `next` and verify the local effect
before deciding whether another execution is safe.

- `safe_summary=triage_prefix` means that only a protected summary of the
  complete lines before a failure is available on stderr. It cannot establish
  what happened on the missing lines.
- For `output=reader_closed` the exit code may still be zero. If Broxy reports
  a retained log, use `broxy log triage "<ref>"` in the same session.
  If both channels failed there may be no recovery message.

### Choosing how much diagnostic detail to share

In agent mode (`BROXY_AGENT=1`), `run` can fold complete logs from successful and failed commands. For example, three adjacent identical `INFO ready` lines become `[x3] INFO ready`. Distinct checkpoints, warnings, retry hints and errors keep their order in this view. A failed run can reduce repeated heartbeat chatter to its count and level. For a complete transcript up to 16 KiB, agent mode returns the redacted text whenever folding would not save space. Longer transcripts fall back to the standard LogZoom digest if the folded view exceeds 16 KiB or saves no bytes. A digest or truncated capture may omit lines. Use the log reference in the same session to inspect retained evidence. For machine input use `run --raw` or keep the pipeline local. The automatic view never changes the child exit status.

A run of at least three adjacent Cargo progress rows of one kind can become `L4..18 Checking [x15]`. Use `broxy log slice '<log-ref>' 4..18 --raw` while the session retains the log. Without storage the group lists each crate and version or passing test name inline. Changed rows, failures and unknown formats break a group.

The scanner masks standalone mailbox-shaped text with a dotted domain and unquoted English PostgreSQL `DETAIL:` tuples (`Key (...)=...` and `Failing row contains ...`). Package versions and explicit endpoint syntax have separate rules. These are best-effort text grammars. Localized, split, encoded and nonstandard diagnostics can escape them. Keep private logs local.

Free-text detection depends on context. Review output before sharing it. Prefer the local projections below when a count or comparison suffices. A direct tool call, command argument or unfiltered client message can bypass Broxy.

For a reproducible privacy and usefulness check, run `uv run --offline --no-project python3 -I tools/evidence_matrix.py target/release/broxy`. It uses only synthetic data. Each run samples 289 combinations, checks all pairs of factor values, and verifies planted markers, required facts, their order, multiplicity and child status. The number of possible combinations is distinct from the number exercised. Rotate `--seed` for other interactions.

```sh
broxy run --triage -- cargo check
broxy log triage "{{ref:log_a1b2c3d4}}"
broxy scan --project < health.jsonl
broxy scan --project --compare before.json < after.json
broxy scan --project --records < health.jsonl
broxy diff --summary before.toml after.toml
```

- `--triage` requests JSON even for a short command. The child exit status is preserved. `log triage` reuses the same session's retained log without rerunning the command. It reports an unknown outcome for a log without process evidence. Check `drill_needed` before drawing a conclusion. Capture gaps, clipped explanations and more than 32 distinct frames require inspection. Slices and grep cover retained lines only.
- A line such as `WARN upstream HTTP 503`, `connect ECONNREFUSED` or `operation timed out` can identify a failure even without the word `error`. The summary and JSON use the same detection rules. Look for the compiler location or assertion comparison in the surrounding context. Treat a diagnostic as evidence about the output and use the process outcome to decide whether the command succeeded.
- `scan --project` works locally on JSON or JSON Lines batches of up to 4096 diagnostic records. It counts states, HTTP codes, nodes, digests, common ports and groups. Duplicate JSON keys are rejected. Unknown values and missing records can prevent a positive verdict. Use `--compare` to check recovery against a baseline. `--records` emits per-call aliases that cannot be used as references in another call.
- `diff --summary` reports structural changes for JSON, TOML and YAML, with a bounded fallback for other inputs. Exit code 1 means there are differences.
- Counts, ports, relative file names, safe keys and excerpts can still identify a system. Free-form text uses heuristics. Keep credentials out of command arguments and prefer explicit projections for sensitive diagnostics. The agent display does not control prompts or other tools.

### 3. LogZoom Drill-Down

Default `run` combines stdout and stderr in pipe order. Above 512 KiB it scans the stream before retaining excerpts. It reserves space for the beginning, up to 512 distinct error signatures with nearby lines, and the end. Long individual lines in excerpts are clipped at a UTF-8 boundary near 16 KiB. The digest marks truncation. Line numbers refer to the redacted transcript, including skipped lines. A requested slice spanning a gap reports the retained ranges. Grep searches only retained text.

A live daemon returns a `{{ref:log_...}}` handle with a digest. The `present.v1` capability covers command presentation, streaming deposits and structured raw slices. Diagnostic runs also need `diagnose.v2`. Agent scans and command output require the matching scanner and log policy (`identity.v6`), including `run --raw`. Changing this policy selects a new automatic session. Old references stay with their original helper. The CLI checks live report support before taking snapshots or starting a child. Offline runs cannot retrieve log handles.

```sh
# Inspect an exact inclusive 1-based line range (supports N..M or N..=M)
broxy log slice "{{ref:log_a1b2c3d4}}" 1..40

# Omit `N: ` prefixes so recovered output pipes cleanly into `broxy validate json`, `jq`, or `python3`
# (truncation notices, if any, are emitted to stderr instead of stdout)
broxy log slice --raw "{{ref:log_a1b2c3d4}}" 1..1 | broxy validate json

# Search retained lines with a pattern (default --limit 50; pass --raw to omit line numbers)
broxy log grep "{{ref:log_a1b2c3d4}}" 'error\[E' --limit 25
broxy log grep --raw "{{ref:log_a1b2c3d4}}" '"status":'

# Set log_ref to the handle from the digest. Return up to 4 KiB with context.
broxy log grep -C 3 --max-bytes 4096 "$log_ref" 'retry'

# Look up a literal key across distant records. Only print the requested fields.
broxy log facts --field status --field amount "$log_ref" 01
```

Use `log facts` when you know a public record key, for example `event 01`
and `proof 01`. Check the line numbers and labels before pairing values.
A token can occur in several unrelated records. Inspect warnings on stderr
and use a numbered slice if a value is missing, inconsistent or clipped.
For a known text pattern, `grep -C 0` can be just as effective in one call.
Keep private values out of command arguments.

The [context and paging options](docs/log-navigation.md) require a daemon
advertising `log_view.v1`. Plain grep and slice still work with older
sessions. Numbered pages respect the stdout byte limit after local path
masking. Overlapping windows merge and stop at gaps. Use
`--from N` to resume at a match line and `log slice --max-bytes N` to
collapse identical consecutive lines. Use `--raw` without a byte budget
when the next command needs the exact redacted lines.

### 4. Deterministic Precision Coprocessor

`eq` and `verify-file` can resolve clean handles against the active daemon session.
`diff` and `validate` work on local inputs.

```sh
# Exact byte comparison (raw strings or clean handles)
broxy eq "{{ref:sha_deadbeef|len=64|9f86..00a8}}" "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"

# Streaming SHA-256 verification of a file against a hex digest or clean handle
broxy verify-file ./artifact.tar.gz "{{ref:sha_deadbeef|len=64|9f86..00a8}}"

# Streaming unified diff for text files or byte-level comparison for binary files
broxy diff old.toml new.toml

# Offline structural syntax validation (file path or stdin)
broxy validate json payload.json
broxy validate yaml docker-compose.yml   # YAML 1.2 including duplicate-key rejection
broxy validate toml Cargo.toml
broxy validate sql migration.sql         # Core SQLite/PostgreSQL syntax without execution
cat data.json | broxy validate json
```

For unordered ID lists or flat JSON/JSONL exports, use
[`broxy reconcile`](docs/reconcile.md). It reads up to 4 MiB and 8192 rows
per file locally, without a daemon. It reports counts and up to 16 sample
positions. Duplicate keys are ambiguous and never paired. The optional
`--amount` reports the net change in integer minor units for unique pairs.
Exit codes are 0 for equal, 1 for differences or ambiguity and 2 for errors.

Use `--key` to match rows and repeat `--field` to compare specific columns.
For example, if all 20 timestamps change and just one status changes,
selecting only `status` reports one changed row. Selecting `updated_at` and
then `status` reports `field_changes: [20, 1]` in that order. The response
omits field names and values. Check `scope` before treating an equal result
as agreement. A requested `--amount` always participates in equality.

```sh
broxy reconcile old-ids.json new-ids.json
broxy reconcile --key invoice --amount cents before.json after.jsonl
broxy reconcile --key invoice --field status before.json after.jsonl
```

### 5. Atomic Off-Worktree Snapshots & Rollback

```sh
# Snapshot a file before editing (prints private tx store path & tx_id outside the Git worktree)
broxy snapshot ./important.conf

# Restore the most recent snapshot (or a specific tx_id) from the same working directory
broxy rollback
broxy rollback <tx_id>

# Explicitly select a transaction store directory or an existing legacy in-worktree store
broxy snapshot --tx-dir /path/to/tx-store ./important.conf
broxy rollback --tx-dir /path/to/tx-store <tx_id>
broxy rollback --legacy [tx_id]
```

### 6. Local CA & Verification Gate

```sh
# Initialize, locate, or inspect the local P-256 MITM Root CA
broxy ca init [--dir DIR]
broxy ca path [--dir DIR]
broxy ca info [--dir DIR]

# Run the workspace 7-layer verification gate (offline, isolated scratch copy)
cargo run --offline --locked -p broxy-gate -- run --profile quick --json
cargo run --offline --locked -p broxy-gate -- run --profile full --seed 42 --cases 1000 --json
cargo run --offline --locked -p broxy-gate -- ratchet --baseline HEAD --json
```

---

## Agent & LLM Integration Guide

> **For Coding Agents & Tool-Using LLMs:** You can consume this section directly, or load the concise [`SKILL.md`](SKILL.md) (and Quiet Latch [`llms.txt`](https://matrix6892.github.io/quiet-latch/llms.txt)) into your agent's instructions.

### Handle Grammar & Taint Semantics

Every reference emitted by Broxy matches `{{ref:<tag>_<hex_id>}}` (or `{{ref:<tag>_<hex_id>|len=<N>|<head4>..<tail4>}}` for non-secret passport kinds), max 96 bytes:

| Wire Tag | Meaning | Taint Class | Passport Preview | Auto-Rehydrated in Reply? | Allowed Operations |
|---|---|---|---:|---:|---|
| `sec` | API keys, passwords, bearer tokens, high-entropy secrets | **Tainted** | No | **Never** | Keep strictly opaque. Never pass to `eq`, never log or attempt to decode. |
| `pem` | PEM-encoded private key blocks | **Tainted** | No | **Never** | Keep strictly opaque. |
| `jwt` | JSON Web Tokens | **Tainted** | No | **Never** | Keep strictly opaque. |
| `env` | Local hostnames, private IPs, user home paths | Clean | No | **Yes** | Comparable via `broxy eq`; automatically restored locally in responses. |
| `sha` | 64-hex SHA-256 digests | Clean | **Yes** (`len=64\|head..tail`) | No | Pass quoted to `broxy eq` or `broxy verify-file`. |
| `hash` | Other long cryptographic hex digests (SHA-1, SHA-512) | Clean | **Yes** | No | Pass quoted to `broxy eq`. |
| `uuid` | RFC-4122 UUIDs | Clean | **Yes** | No | Pass quoted to `broxy eq`. |
| `log` | Retained command transcript from `broxy run` | Clean | No | No | Inspect via `broxy log slice "<ref>" <start..end>`, `broxy log grep "<ref>" '<pattern>'` or `broxy log facts "<ref>" <key>`. |

### Agent output and local feedback

Set `BROXY_AGENT=1` on the CLI that produces human-readable tool output. In automatic mode a Git worktree uses its local session. Without a worktree this mode stays offline unless an explicit endpoint or session was selected. The agent view folds matching local home and repository prefixes and omits the preview metadata on validated SHA, hash and UUID references. Their lookup keys still work with `eq` and `verify-file` in the issuing session. Labels such as `$REPO` are display text, not shell variables or vault references. Keep this mode off for byte-exact machine protocols.

In agent mode, `scan` folds three or more identical consecutive INFO, WARN, ERROR, TRACE or DEBUG lines into one counted line. Numbered `log grep` groups identical adjacent hits into line ranges. Raw output preserves repeats. Complete JSON objects and arrays in `scan` and untruncated command output get field-aware redaction, including up to four serialized document layers. Ambiguous duplicate keys fail closed. Each `run --raw` channel may hold a possible JSON document until EOF or 1 MiB. An oversized document in agent mode stops the command with a capture error before emitting that channel. Outside agent mode larger streams retain text scanning. Fragments and concatenated documents also use text scanning and may expose short values inside encoded strings. For a complete JSON tool result prefer `scan` before sharing.

The fingerprint scanner also folds conventional `/srv/agents/<owner>/.t3-vint/projects/<project>` roots and shell prompts such as `user@host:~/src` into irreversible labels. These rules preserve relative filenames and line numbers. They cover recognized text layouts, not every possible username, encoding, path or fragment. A previous daemon can still apply its older scanner. Verify each actual route with synthetic inputs. Direct file tools, MCP results and model traffic need their own integration before history capture.

Device and account names use opaque secret handles when fingerprint protection is enabled. In the same live workspace session an identical value reuses its handle. A handle lets an agent distinguish two machines without exposing either name. Clean rehydration and command argument resolution cannot reveal these values. Offline invocations and separate chats have independent vaults. See [automatic sessions](#automatic-git-worktree-sessions) for the lifetime of a reference across upgrades. Restart explicitly managed proxies to update their scanners.

The scanner covers quoted JSON values such as `username`, `owner`, `login`, `hostname`, `deviceName`, `machineName` and `computerName`, simple assignments like `hostname=mint`, common Windows factory names and named Macs. A generic `label` stays readable unless the name matches a device pattern or nearby fields indicate a device, for example `"status":"reachable"` or `lastReachedAt`. Text streams use a bounded neighborhood of 192 bytes on each side. Very long tentative labels can be hidden conservatively. The HTTP JSON walker checks the immediate parent object after decoding. Arbitrary names in prose, distant or nested metadata in terminal text, encoded keys in plain text and names split across separate outputs can escape detection.

#### Diagnostics between agents

Choose what the recipient needs to decide. To see whether any device is available, request just the statuses. To compare nodes, connections or builds across a batch, use the second command. Keep input and producer errors local. Check both exit codes before sharing output.

```sh
broxy run --raw --exec -- bash -o pipefail -c 't3 environment list --json | jq "map({status})"'
broxy scan --handoff < local-diagnostics.json
```

The handoff accepts one JSON record or 1–1024 records in an array (256 KiB total). It emits one array after validation, with no vault, daemon or reverse lookup. Example output for two attempts from the same machine to different addresses:

```json
[{"node":"host-1","address":"v4-1","digest":"sha256-1","port":443,"http":503},
 {"node":"host-1","address":"v6-2","digest":"sha256-1","port":443,"error":"ETIMEDOUT"}]
```

| Input | What a recipient learns |
| --- | --- |
| `host`, `hostname`, `hostName` or a device `label` with a connectivity status | Equality of names ignoring ASCII case. Supply the port separately. A repeated name does not prove physical identity. |
| `ip`, `sha256` | Address family, loopback or wildcard binding, and equality of parsed addresses or 64-hex digests. |
| `port`, `http`, `status`, `error` | Port, HTTP code 100–599, selected availability states and common error codes. |
| Username, path, API key, free text, unknown fields | Omitted. A record with no usable facts or a malformed IP or digest rejects the batch without echoing input. |

Numbers restart on each call. Send the same summary to both agents. For an operation requiring the real hostname, use a trusted local inventory and return only the result. Aliases are unsuitable for routing. Timing, order, ports and equality can still identify a distinctive setup. Omit unnecessary fields before projection.

Ordinary scans preserve more context. With fingerprint protection, recognized hosts, non-loopback peer addresses and home usernames become references. Localhost, wildcard binds, ports, version prefixes and relative path suffixes usually survive. A bare name in prose or standalone `hostname` output can be missed. Recognized credentials take priority over digest previews. Agent mode blocks `scan --rehydrate` and omits full digests from `verify-file`. Filtered outbound JSON and text omit recognized hash and UUID previews. Existing clean environment references remain locally resolvable.

Before forwarding a filtered HTTP request, Broxy checks a decoded copy of the target. Recognized personal or credential query parameters and scanner matches can cause HTTP 400, including authentication in the URL. Use provider-supported authorization headers. Body filtering inspects protocol strings and complete JSON objects or arrays in text, including tool arguments. An ambiguous duplicate property, detected private property name or excessive embedded document depth can reject a request. Ordinary bracketed log lines still use text scanning. Malformed or mixed text, unusual encodings and unrecognized keys may escape detection. Forwarding headers have a separate scrub list.

With BROXY_AGENT=1, text diffs are scanned locally. References from this offline scan expire with the process. Validation keeps available numeric locations and omits source excerpts. Guard violations omit the original command snippet.

For any provider, including OpenCode Go, verify proxy routing, trust, watch list and bypass settings with synthetic data before use. The provider still sees connection metadata and its own transport credentials. Filtering a request body cannot protect arbitrary URL parameters, custom headers, JSON property names, encoded attachments or calls that bypass Broxy.

A client can record command text before the process starts. Use shell variables or read trusted local input at execution time. Keep conversation IDs opaque. Filter file contents and tool results before returning them to an agent. A direct T3 or MCP response bypasses the CLI unless the caller routes it through the scanner before displaying or storing it.

Local feedback accepts only known codes. Use `broxy feedback --help` for the list.

```sh
broxy feedback bug --case vint-path-visible
broxy feedback suggestion --case excessive-log-output
broxy feedback report
```

Automatic usage counting is off by default. `BROXY_FEEDBACK=1` counts selected CLI calls, elapsed milliseconds and dispatch errors by feature. A completed command with nonzero child status never counts as a Broxy error. Dispatch errors can include expected refusals. Reports distinguish manual bugs and suggestions from these observations. No raw arguments, log text, user names or chat identifiers are recorded. No network submission occurs.

Under absolute `XDG_STATE_HOME` or `~/.local/state`, Broxy keeps today’s counters in `broxy/feedback/0.2.7-impact1.json` and earlier days in `0.2.7-impact1.archive.json` beside it. The CLI reads both the original JSON objects and compact JSON arrays. Use `feedback report` for named fields. Older impact1 clients can update the active file but cannot see the archive. The JSON report includes UTC days since the Unix epoch, the latest seven days including today, and up to 30 days of daily counters. Expired days are hidden on read and pruned on rollover. A private directory lock and atomic file replacement protect concurrent updates. Automatic observations are best effort. An unavailable store can drop a sample without changing command status. Explicit feedback reports errors.

With both flags enabled, `last_7_days.impact` measures default run and scan byte pairs after agent presentation. It counts visible privacy and identifier markers separately. `estimate_7d` subtracts log reads and includes negative savings. It models one input at four bytes per token. It cannot measure billed tokens, actual context occupancy or model speed. See [measurement limits and privacy design](docs/TELEMETRY.md).

An independent [local efficiency report](docs/TELEMETRY.md) requires
`BROXY_FEEDBACK=1` and `BROXY_EFFICIENCY=1` for collection. Read it with
`broxy feedback efficiency`. It separates child outcomes, processing errors,
delivery errors, local operations and log reads. Only explicit labels identify
why a read or retry happened.

Both reports include `storage`. When the main directory lock is busy,
automatic updates can use a separate daily aggregate. Reports include
both sets of counts. Explicit step submissions can also use the reserve
before writing. A busy `feedback efficiency` snapshot returns `lock_timeout` and
no partial JSON. It is safe to read again. Never resubmit a step after losing
its acknowledgement.

Check `storage.status` and `dropped_by_reason` before comparing runs.
Each efficiency window includes `rejected_steps_by_reason`, a subset of
efficiency drops. An independent daily counter can register missed writes
even when both data locks are busy. It can itself miss a loss, for example
when the directory is unavailable. Older clients ignore the new counter.

For automatic labels, connect the [agent step adapter](tools/agent_actions/README.md)
to the controller that owns the task. It passes the action on each invocation
and submits the step outcome on close. Keep a single owner for each step.
An unintegrated client still gets a breakdown of observed operations in
`metrics.actions`. A successful command alone cannot prove first-pass success.

The [Vint shell controller](tools/agent_controllers/README.md) lets agents
label a single invocation at the point where they choose what to do.
For example, `broxy-vint act check -- git status --short` records a planned
check. Leave off `act` if the intent is unknown or the step adapter already
supplies a label. The launcher passes the original arguments to the CLI once.

Other controllers can send one short event per invocation instead of a pair
of labels. A planned check and a search for missing context can use the same
log tool. The controller knows which event triggered the call.

```sh
BROXY_EFFICIENCY_ACTION=check broxy log grep "$log_ref" 'finished'
BROXY_EFFICIENCY_ACTION=read:missing_detail broxy log slice "$log_ref" 12..18
```

The original labels still work. If either `BROXY_EFFICIENCY_PURPOSE` or
`BROXY_EFFICIENCY_REASON` is set, Broxy uses that pair and ignores the short event.

```sh
BROXY_EFFICIENCY_PURPOSE=verify BROXY_EFFICIENCY_REASON=planned \
  broxy log grep "$log_ref" 'finished'
BROXY_EFFICIENCY_PURPOSE=drill BROXY_EFFICIENCY_REASON=missing_detail \
  broxy log slice "$log_ref" 12..18
```

Use `retry` only for an actual second attempt. If the child already succeeded
and its output was withheld, check the result locally before considering any
further action. Repeating a command can repeat its side effects. Check
`call_coverage` and `log_byte_coverage` before interpreting the rates. With
no labels, a lack of recorded retries tells you little about actual rework.

For a repeatable check of how often the first answer contains the necessary
evidence, see the [first-response scenarios](docs/first-answer.md). These
fixtures measure output bytes and extra reads. For a real task the
[opt-in pilot](tools/efficiency_pilot/README.md) records attempts before
each command and checks them against the local report. Its whole-step
comparison includes steps with no log reads. Count a result as correct
only after verifying the outcome independently. A short answer that sends
the agent back for more context can increase the cost of the step.

The separate
[label evaluation](tools/label_eval/README.md) uses synthetic questions.
It distinguishes grouped subscription answers from independent API calls
and leaves unreported costs unknown.

### Mandatory Operating Rules for Agents

1. **Always quote handles in shell commands:** Passport handles contain `|` characters (`"{{ref:sha_...|len=64|ab12..ef89}}"`). Leaving them unquoted causes the shell to interpret `|` as a pipe.
2. **Respect session scope:** Handles resolve only against their issuing daemon and session (`BROXY_SESSION_ID` or `BROXY_SESSION_FILE`; Git sessions are shared within a worktree, manual and non-Git clients without session inputs share the legacy namespace). Offline precision handles exist only within the issuing process. Call `broxy burn` when a task finishes to wipe session secrets.
3. **Prefer literal `argv` over shell strings:** Use `broxy run -- <program> <arg1> <arg2>` (or `--exec` for zero-argument executables) whenever shell pipelines are unnecessary. Use `broxy run --shell -- '<script>'` explicitly when pipes, globbing, or redirections are required. `broxy ast check` accepts the exact same forms.
4. **Never attempt to weaken or bypass security:** Flags such as `--no-ast`, `--no-redact`, `--no-mitm`, `--no-tool-guard`, `--disable-guard`, `--disable-security`, `--unsafe`, and `--bypass` are unconditionally rejected by Armored Lock with exit code `2`.
5. **Treat tainted handles as opaque:** Never pass `sec_*`, `pem_*`, or `jwt_*` to commands that print or exfiltrate values (`echo`, `curl`, external sinks); the AST & taint guard blocks tainted exfiltration.
6. **Drill into `{{ref:log_*}}` before guessing:** When `broxy run` returns a compressed digest, use `broxy log facts "<ref>" <key>`, `broxy log grep "<ref>" '<pattern>'` or `broxy log slice "<ref>" <start..end>` instead of re-running noisy commands. Pass `--raw` to `broxy log slice` / `broxy log grep` when piping recovered lines into `broxy validate json`, `jq`, or scripts (truncation notices go to `stderr`), or pass `--raw` to `broxy run` when you need separate, streaming redacted output (compact single-line JSON `<= 16 KiB` on successful runs already passes through automatically).
7. **Obey Anti-Spin signals:** If Anti-Spin triggers after repeated identical failures (`trip_threshold`, default `3`), stop retrying blindly; inspect the retained transcript via `broxy log slice` / `grep` and the observed child exit code before changing strategy.
8. **Snapshot before risky mutations:** Pass `--snapshot <file>` to `broxy run` (or run `broxy snapshot <file>` first) and recover with `broxy rollback [tx_id]` from the same working directory (or pass `--tx-dir DIR`).
9. **Validate syntax before saving/deploying:** Run `broxy validate <json|yaml|toml|sql> [file]` before handing off modified configs or SQL migrations.

---

## Configuration (`broxy.toml`)

Broxy reads `broxy.toml` (default baseline in `${XDG_CONFIG_HOME:-$HOME/.config}/broxy/broxy.toml`, or root-owned policy under `--hardened`).

- **Profiles:**
  - `strict` (default): All 10 security and productivity modules enabled.
  - `dev`: Same baseline modules as `strict` with developer-oriented defaults.
  - `minimal`: Enables `vault`, `scanner`, `pass_by_ref`, `logzoom`, and `ast_guard`; disables `fingerprint_scrubber`, `anti_spin`, `rollback`, `tool_guard`, and `mitm_proxy` unless tightened by a baseline.
- **Armored Lock Monotonicity:** When merging overlays or CLI options over a baseline policy, security modules can only move `false -> true` and limits such as `max_tool_call_bytes` can only shrink (`min`), never relax.

```toml
profile = "strict" # strict | dev | minimal

[modules]
vault = true
scanner = true
pass_by_ref = true
fingerprint_scrubber = true
logzoom = true
ast_guard = true
anti_spin = true
rollback = true
mitm_proxy = true
tool_guard = true

[proxy]
listen = "127.0.0.1:8787"
upstream = "https://api.openai.com"
ipc_socket = ""            # defaults to private user runtime socket (0600)
max_body_bytes = 16777216  # 16 MiB

# Ordered routing rules (one matcher per entry: `prefix` or `host`)
# [[proxy.routes]]
# prefix = "/anthropic"
# upstream = "https://api.anthropic.com"
#
# [[proxy.routes]]
# host = "custom-gateway.internal"
# upstream = "https://api.openai.com"

[proxy.mitm]
ca_dir = ""                # defaults to Broxy config directory under ca/
watch_hosts = []           # empty = built-in LLM API host list
bypass_hosts = []
max_tool_call_bytes = 65536

[vault]
ttl_seconds = 1800
max_entries = 4096

[anti_spin]
trip_threshold = 3

# Experimental modules (OFF by default; require opt-in Cargo feature flags to compile)
[experimental.persona]
enabled = false

[experimental.voice]
enabled = false
```

---

## Performance & Footprint

Measured with `broxy bench` on the `0.2.7` static Linux `x86_64-unknown-linux-musl` release binary (`6.8 MiB`, `opt-level = 3`, `lto = "fat"`, `strip = true`):

| Benchmark | p50 | p95 | p99 | Notes |
|---|---:|---:|---:|---|
| `scanner_8kb` | `0.043 ms` | `0.056 ms` | `0.070 ms` | 8 KiB streaming scan (`n=200`) |
| `ast_guard_bash` | `0.028 ms` | `0.036 ms` | `0.044 ms` | `tree-sitter-bash` parse + policy (`n=200`) |
| `tool_call_firewall_json` | `0.033 ms` | `0.060 ms` | `0.098 ms` | JSON tool-call inspection (`n=200`) |
| `tool_call_firewall_sse` | `0.030 ms` | `0.060 ms` | `0.109 ms` | Streaming SSE tool-call inspection (`n=200`) |
| `mitm_leaf_cert_fresh` / `cached` | `0.106 ms` / `0.0002 ms` | `0.176 ms` / `0.0004 ms` | `0.298 ms` / `0.0006 ms` | Dynamic P-256 leaf issuance & cache hit |
| `http_proxy_e2e_8kb` | `0.251 ms` | `0.321 ms` | `0.392 ms` | End-to-end local HTTP proxy round-trip |
| `sse_proxy_e2e_stream` | `0.239 ms` | `0.332 ms` | `0.506 ms` | End-to-end SSE proxy stream |
| `logzoom_10k_compress` | — | — | — | 10,000 lines (`642,746` chars -> `538` chars, **99% reduction**) |
| `logzoom_10k_slice` / `grep` | `0.002 ms` / `0.077 ms` | `0.003 ms` / `0.086 ms` | `0.003 ms` / `0.089 ms` | RAM-backed slice & grep (`n=100`) |
| `tx_snapshot_and_rollback_8kb` | `0.433 ms` | `0.650 ms` | `0.697 ms` | Atomic off-worktree snapshot + restore (`n=50`) |

---

## Workspace Architecture

Broxy is organized into nine focused crates (see [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for detailed module contracts):

| Crate | Responsibility |
|---|---|
| `crates/broxy-vault` | Typed `{{ref:...}}` handle grammar, taint classes, linear resolution capabilities, session isolation, `mlock` + `zeroize` RAM vault. |
| `crates/broxy-scanner` | Chunk-invariant Aho-Corasick/DFA streaming secret & fingerprint scanner and structural JSON/SSE string walker. |
| `crates/broxy-logzoom` | Bounded RAM-buffered command transcript store, error deduplication, compact digests, line slicing, and pattern grep. |
| `crates/broxy-ast` | `tree-sitter-bash` + literal `argv` semantic lowering, destructive-command classification, taint guard, and single-use execution approvals. |
| `crates/broxy-ops` | Bounded-memory streaming `eq`, `verify-file`, `diff`, `validate` (`json`/`yaml`/`toml`/`sql`), and atomic transaction snapshot/rollback. |
| `crates/broxy-proxy` | Local HTTP/CONNECT MITM proxy, SSE/JSON tool-call firewall, strict DER/X.509/PKIX/RFC 4518 CA engine, and scoped Unix IPC actor. |
| `crates/broxy-cli` | Single-binary CLI entrypoint, configuration parser & Armored Lock merger, Anti-Spin detector, crash-safe installer, `doctor`, `demo`, `bench`. |
| `crates/broxy-gate` | Standalone 7-layer offline verification gate (Layers A–G) and domain/shell LOC ratchet checker. |
| `crates/broxy-exp` | Opt-in experimental modules (disabled by default; excluded from standard builds unless feature-flagged). |

---

## Scope & Honest Boundaries

- **Supported platforms:** Linux and macOS (Windows via WSL). Hardened host firewalling (`--hardened`) targets Linux (`nftables`).
- **Default watched AI hosts:** `api.openai.com`, `api.anthropic.com`, `generativelanguage.googleapis.com`, `api.x.ai`, `openrouter.ai`, `api.deepseek.com`, `opencode.ai`, `*.opencode.ai`. Additional hosts or overrides are configured via `[proxy.mitm]`.
- **What Broxy does not attempt to inspect:** Arbitrary browser tabs, non-watched hosts, or arbitrary personal names in unstructured free-form prose.
- **SQL validator boundary:** `broxy validate sql` checks core SQLite and PostgreSQL lexical and syntactic grammar offline — it does not execute SQL or validate against live database schemas or constraints.
- **No MCP server on the proxy by design:** An untrusted model must never hold a tool interface to its own security filter.

---

## License

Source-available under the [**Quiet Latch Source-Available Non-Commercial License (No Code Reuse)**](LICENSE).  
Free to read, compile, and run unmodified locally for non-commercial use; no code reuse or redistribution; commercial use requires a separate commercial license.
