# Broxy v0.2 — Ambitious Architecture Plan & Review Standards

> Guiding thesis ("a little delusional"):
> 1. **Make the hot path dramatically faster** — attack algorithmic waste, not micro-hacks.
> 2. **Delete half the accidental complexity without breaking a single guarantee** — replace ad-hoc patch stacks with minimal orthogonal state algebras.
> 3. **Turn every bug we have ever fixed (v1–v19) into a generative property test** — never rely on fixed examples alone.
> 4. **Expose every implicit invariant and either formally prove it or construct a counterexample.**

---

## 1. Strategic Architecture (v0.2)

### Pillar A — Scanner Simplification, Speedup & Formal Invariants (`broxy-scanner`)
- **Radical simplification:** `crates/broxy-scanner/src/domain/stream.rs` grew to **2,184 lines** across 19 hardening rounds. Decompose and collapse accidental case-splitting into a minimal, orthogonal, mathematically provable state algebra targeting **<= 1,100 lines** (at least ~50% cut in `stream.rs` or clean modular decomposition with dramatically lower total LOC) with **0 regressions** across all 24 existing tests.
- **Speed target:** cut `scanner_8kb` latency by **>= 3x** (stretch goal **5x–10x**: p50 **< 0.10 ms**, p99 **< 0.25 ms**, down from 0.26–0.28 ms p50 / 0.55–0.86 ms p99) while preserving exact byte-for-byte security invariants and Unicode folding soundness.
- **Formal invariants & total property tests:**
  - Document explicit state-machine invariants (`S-INV-1..S-INV-8`) directly in `broxy-scanner` (chunk invariance, zero-disclosure across arbitrary cuts, enclosing quote monotonicity across PEM/handles/escapes, O(N) time and bounded carry memory).
  - Convert **every single v1–v19 disclosure bug class** (split UTF-8, PEM/credential overlap, handle-split chains, >4 KiB tokens, >16 KiB PEMs, unfinished DB URIs with mixed case & apostrophe, quoted values with spaces/escapes, multiline RFC 8259 JSON whitespace, nested JWT/URI/SendGrid inside quotes, inline PEMs inside quotes, closed quoted values ending inside PEMs, long whitespace before quoted nested credentials) into **generative `proptest` properties** over arbitrary payloads and chunk partitions.

### Pillar B — Zero-Bloat Level 2 Forward HTTPS MITM + SafeAgents-Grade LLM Tool-Call AST Firewall (`broxy-proxy`)
- **Zero new external crates (pure `ring 0.17` + `rustls 0.23` already in `Cargo.lock`):**
  - Pure-Rust ASN.1 DER X.509 v3 certificate generator & signer using `ring::signature::EcdsaKeyPair` (ECDSA P-256 + SHA-256):
    - Generates a local **Broxy Root CA** (BasicConstraints `CA:TRUE`, KeyUsage `keyCertSign | cRLSign`, SubjectKeyIdentifier, PEM cert + `0600` private key loaded into `MlockedBuffer`/`Zeroizing`).
    - Signs on-the-fly **leaf certificates** per target host (SAN `dNSName` / `iPAddress`, KeyUsage `digitalSignature`, ExtKeyUsage `serverAuth`, AuthorityKeyIdentifier, bounded TTL) with an in-memory bounded LRU cache (`< 0.2 ms` fresh sign, `< 0.01 ms` cache hit).
  - **Level 2 Forward Proxy (`HTTP CONNECT`):**
    - Accepts `CONNECT host:port HTTP/1.1` on the proxy listener alongside existing reverse-proxy requests.
    - Configurable `watch_hosts` policy: matching domains (default LLM/AI APIs + user-configured domains, wildcard `*.example.com`) undergo local TLS termination (`rustls::ServerConfig` with dynamically signed leaf cert) → full Broxy outbound scanning + response rehydration + LLM Tool-Call Firewall → upstream TLS (`rustls::ClientConfig`); non-watched hosts or pinned bypass hosts transparently tunnel TCP bytes (`passthrough`) with zero TLS interference.
    - **SSRF / Loopback / Smuggling protection:** strict `CONNECT` host/port validation, refuse self-connect loops to proxy listen address, reject malformed authority/extra bytes, enforce `max_body_bytes` and idle timeouts on tunneled streams.
  - **Multi-Upstream Reverse Routing:** support named path/host upstream routes (OpenAI, Anthropic, Gemini, OpenCode, custom) inside one `broxy proxy` process so Level 1 `BASE_URL` clients work simultaneously without extra ports.
- **SafeAgents-Grade LLM Tool-Call AST Firewall (0.04 ms, zero agent consent required):**
  - Inspects **inbound LLM responses** (both buffered JSON and **streaming SSE**!) for OpenAI (`choices[].message.tool_calls` + `choices[].delta.tool_calls` + legacy `function_call`) AND Anthropic (`content[]` `type == "tool_use"` + SSE `content_block_start` / `content_block_delta` `input_json_delta` / `content_block_stop`).
  - Assembles each tool call's arguments incrementally in bounded memory and runs `broxy-ast::AstGuard` on shell/command tool invocations (and tainted-secret exfiltration checks across ALL tool arguments, including URL/file/code parameters!).
  - **Fail-closed interception:** if a tool call is blocked (e.g. `rm -rf /`, `echo {{ref:sec_*}}`, `curl` with tainted handle, `broxy.toml` tampering, dynamic `eval`/`base64|sh`), the proxy **strips/replaces the blocked tool call in the HTTP/SSE response with a clear policy notice** BEFORE the agent harness ever sees or executes it. Safe tool calls pass through unmodified!
  - **Zero-trace:** blocked events emit structured metadata only (no raw secrets ever written to disk or stderr).

### Pillar C — Level 2 Default Install, Level 3 `sudo` Kernel Hardening & Undeniable Proof UX (`broxy-cli`)
- **Level 2 Default (`broxy install`, zero `sudo`):**
  - Initializes local Broxy Root CA (`broxy ca init` / `broxy ca path`), writes `0600` policy baseline (`~/.config/broxy/broxy.toml`), installs/updates `systemd --user` service, prints/writes portable env profile (`~/.config/broxy/env.sh` with `HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY`, `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`), and syncs `SKILL.md` into detected agent profiles.
- **Level 3 Opt-In Kernel Hardening (`sudo broxy install --hardened` + `--dry-run` + `sudo broxy uninstall --hardened`):**
  - Cleanly separates pure plan/script/config generation (`src/domain/hardening.rs`, unit- and property-tested without root!) from privileged execution (`src/shell/`).
  - Generates and verifies:
    1. **System CA trust installation** (auto-detecting `update-ca-trust` on SUSE/Fedora/RHEL and `update-ca-certificates` on Debian/Ubuntu).
    2. **Kernel-enforced Armored Lock:** `/etc/broxy/broxy.toml` (`root:root 0644`) so agent processes running as the user physically receive `EACCES` on any tampering attempt.
    3. **Global binary & system daemon:** `/usr/local/bin/broxy` + systemd unit with dedicated service account / `LimitMEMLOCK`.
    4. **Zero-Bypass `nftables` Egress Policy:** blocks direct IPv4 **and** IPv6 outbound TCP 80/443 **and** UDP 443 (QUIC bypass!) for agent processes while permitting loopback, DNS, and outbound egress exclusively for the `broxy` service UID/cgroup.
    5. **Exact, transparent diff + full rollback (`uninstall --hardened`)** shown BEFORE any `sudo` action.
- **Undeniable User Value UX (`broxy demo` & `broxy doctor`):**
  - **`broxy demo`** (< 1 s, 100% synthetic offline loopback proof): runs 5 live real-engine demonstrations with measured microsecond timings and clear Before/After output:
    1. Outbound API key + PEM secret → redacted to `{{ref:sec_*}}` (`0 bytes leaked`).
    2. Malicious LLM `tool_call` (`curl` exfiltrating `{{ref:sec_*}}` / `rm -rf /`) → neutralized in the HTTP/SSE response before harness execution.
    3. 10,000-line noisy build log → compressed ~99% with 100% unique errors preserved + sub-ms `log grep`.
    4. 1-bit SHA-256 flip → pinpointed (`byte`, `bit`) in 1 deterministic call (`0 LLM tokens`).
    5. Atomic `snapshot` + `rollback` restoring exact bytes + Unix mode bits.
  - **`broxy doctor`** (live security posture audit): actively probes the current machine and reports exact active protection tier (**Level 1 / Level 2 / Level 3**), checking live proxy, IPC socket permissions (`0600`), CA trust status, whether `unset HTTPS_PROXY` bypass is currently open or blocked, whether policy baseline is writable by the current user or root-locked, and `mlock` capacity — explicitly showing the concrete attack each upgrade closes.

### Pillar D — Live Dogfooding Loop During v0.2 Construction
- Every builder and reviewer uses the installed `~/.local/bin/broxy` during v0.2 work (`broxy run`, `broxy validate`, `broxy verify-file`, `broxy eq`, `broxy diff`, `broxy ast check`) and logs real UX/reliability friction in a `Dogfooding Feedback` section so Wave 2 fixes real agent-discovered rough edges immediately.

---

## 2. Ambitiously Strict Review Standards (Wave 3 Dual Astra 6.2 xhigh Gate)

Every release candidate MUST pass **two independent Astra 6.2 xhigh reviewers** with **zero P0 and zero P1 findings** across ALL six gates:

1. **Gate 1 — Formal Counterexample & Zero-Disclosure Proof:**
   - Reviewers actively try to break every invariant with custom adversarial probes and counterexamples (not just running existing tests).
   - Zero bytes of raw secrets, CA private keys, or buffered plaintext may leak via outbound wire bytes, MITM passthrough errors, SSE buffers, `Debug` output, logs, or disk files.
2. **Gate 2 — Zero-Bypass Tool-Call Firewall (OpenAI + Anthropic, JSON + SSE):**
   - Attempt bypasses using: 1-byte SSE chunks, split JSON keys/strings across `input_json_delta` / `delta.tool_calls`, escaped quotes/Unicode `\u00XX` inside command strings, mixed safe+dangerous parallel tool calls in one response, legacy `function_call`, non-shell tools carrying `{{ref:sec_*}}` handles, and oversized tool-call payloads (> `max_body_bytes` / slot caps).
   - Any bypass or dropped-blocking failure is an automatic **P0/P1 BLOCK RELEASE**.
3. **Gate 3 — Zero-Bypass HTTPS MITM & Protocol Framing:**
   - Verify X.509 v3 DER conformance (real `rustls` + `openssl x509` / `curl --cacert` validation against dynamically signed certs for DNS names, wildcards, and IP literals).
   - Attempt `CONNECT` request smuggling, Host/SNI mismatch, loopback/self-connect SSRF loops, IPv6 literal handling, premature EOF, header > 64 KiB, body > `max_body_bytes`, and CA private key permissions/zeroization.
4. **Gate 4 — Level 3 Hardening Soundness & Reversibility:**
   - Audit generated `nftables`, systemd units, CA trust commands, and uninstall plans for footguns (blocking `broxy` itself, breaking DNS/loopback, leaving IPv6 or UDP/443 QUIC bypass holes, non-idempotent installs, incomplete uninstall).
5. **Gate 5 — Property-Test Completeness & Code Simplification:**
   - Every v1–v19 scanner bug class and every new v0.2 invariant must have generative `proptest` coverage.
   - `stream.rs` complexity must be materially reduced (no regression into spaghetti state), with **0** `fplint` violations/warnings (`--workspace` and `--all-features`), **0** new `unsafe_code` attributes, and **0** `fplint: allow` directives.
6. **Gate 6 — Hard Quantitative Budgets (Measured on Static `musl` Release Binary):**
   - Binary size (`x86_64-unknown-linux-musl`, `--release`, default features): **< 8 MB**, `ldd` → `not a dynamic executable`.
   - Core latency (p99, <= 8 KB): `scanner_8kb` **< 0.25 ms** (target >= 3x faster than v0.1's 0.28 ms p50), `http_proxy_e2e_8kb` **< 1.0 ms**, `sse_proxy_e2e_stream` **< 1.0 ms**, `ast_guard_bash` **< 0.5 ms**, `tool_call_firewall` **< 0.5 ms**, `leaf_cert_sign` **< 1.0 ms** (cache hit **< 0.05 ms**), `logzoom` >= 85% compression + `< 5 ms` drill-down, `rollback` **< 20 ms**.
   - `SKILL.md` in repo **<= 25 lines**, engineering verifier `verify.verify(...)` **OK**.
