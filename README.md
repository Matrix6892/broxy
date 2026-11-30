# Broxy (`0.2.7`)

> Talk to AI completely relaxed — detected API keys, passwords, and private IPs stay on your laptop while safe addresses return locally in the reply. Part of the [**Quiet Latch**](https://github.com/Matrix6892/quiet-latch) suite.

---

## What Broxy Does

Broxy sits locally between your AI client (or CLI coding agent) and the cloud model API:

1. **Secrets stay home:** Detected API keys, database URLs, JWTs, passwords, and private IPs are replaced with handles before leaving your machine — even when split across TCP/SSE packets or JSON-escaped (`\u0073k-...`).
2. **Safe addresses snap back:** Internal IPs and hostnames (`env_*`) are automatically restored on your screen when the reply comes back; secrets (`sec_*`) remain sealed permanently.
3. **Noise stays small:** `broxy run` keeps up to **512 KiB of build output per run in daemon RAM** (32 MiB/session budget, 30-min TTL — secrets never touch disk) and hands the model a compact error digest.
4. **Precision offline utilities:** `broxy verify-file`, `broxy diff`, `broxy eq`, and `broxy validate <json|yaml|toml|sql>` stream files in bounded memory (verified on 256 MiB using ~5 MiB RAM).
5. **Bash AST guard & atomic snapshots:** Parses shell syntax via `tree-sitter-bash` to block destructive commands (`rm -rf "$HOME"`, quote-obfuscated `r"m" -rf /`) while letting prose pass (`echo "rm -rf /"`). Rejects bypass flags (`--no-ast`, `--disable-guard`) and snapshots files outside the Git worktree (`broxy run --snapshot <file> -- <cmd>`, `broxy rollback`).

## Scope & Honest Boundaries

- **Platforms:** Linux and macOS (Windows via WSL).
- **Default watched AI hosts:** `api.openai.com`, `api.anthropic.com`, `generativelanguage.googleapis.com`, `api.x.ai`, `openrouter.ai`, `api.deepseek.com`, `opencode.ai`, `*.opencode.ai`.
- **What it does not touch:** Arbitrary browser tabs and arbitrary personal names in free-form prose.
- **No MCP on the proxy by design:** An untrusted model should never hold a tool handle to its own security filter.
- **Measured latency:** `0.057 ms` p50 scanner and `0.440 ms` HTTP e2e via `broxy bench` on the `0.2.0` 6.5 MiB static Linux musl release build.

## Quick Start

```sh
# Build and install locally from source
cargo install --path crates/broxy-cli

# 1. Try offline on synthetic data (writes nothing to disk)
broxy demo

# 2. Preview installation plan
broxy install --dry-run

# 3. Install, load shell env, and verify (on macOS, start the proxy as prompted first)
broxy install
. "${XDG_CONFIG_HOME:-$HOME/.config}/broxy/env.sh"
broxy doctor

# 4. Isolate sessions or wipe immediately
BROXY_SESSION_ID="session-1" broxy burn
broxy uninstall
```

## Agent Integration

Give your coding agent this repository's verbatim [`SKILL.md`](SKILL.md) (or point it at Quiet Latch's [`llms.txt`](https://matrix6892.github.io/quiet-latch/llms.txt)).

## License

Source-available under the [**Quiet Latch Source-Available Non-Commercial License (No Code Reuse)**](LICENSE). Free to read, compile, and run locally for non-commercial use; no code reuse or redistribution; commercial use requires a paid commercial license.
