# Broxy 0.2.7 agent skill

- Run `broxy doctor` to compare CLI and daemon capabilities and inspect live protection. `broxy demo` exercises the engines locally. Preview installation with `broxy install --dry-run`.
- Use `broxy run -- <program> <arg> ...` for literal arguments, including spaces, shell operators and child flags. `--exec` also forces direct execution of a program with no arguments. Pass `--raw` on `broxy run` to bypass digest folding while keeping AST guard and secret redaction active (compact single-line valid JSON `<= 16 KiB` on successful runs passes through automatically).
- A single command string is a shell script. Use `broxy run --shell -- 'command | filter'` to select this explicitly. `broxy ast check` accepts the same forms.
- Quote clean handles like `"{{ref:sha_...|len=64|head..tail}}"` in the calling shell. Broxy resolves them with their issuing daemon and session. Offline precision handles are local to the issuing process.
- Keep secret, PEM and JWT handles opaque. Use clean SHA, hash, UUID and environment handles for comparisons. Use log handles with `broxy log slice "<ref>" 1..5` or `broxy log grep "<ref>" 'pattern'`; add `--raw` to omit `N: ` line-number prefixes when piping into `broxy validate json`, `jq`, or scripts (truncation notices go to stderr).
- `broxy eq <a> <b>` compares bytes. `broxy verify-file <file> <sha256_or_ref>` reports digest coordinates. `broxy diff <a> <b>` compares text and binary files.
- `broxy validate <json|yaml|toml|sql> [file]` validates a file or stdin.
- `broxy run --snapshot <file> -- <command>` and `broxy snapshot <file>` print the private transaction store outside the worktree. Restore with `broxy rollback [tx_id]` from the same working directory.
- Select an explicit store with `--tx-dir DIR` on run, snapshot or rollback. `--legacy` selects an existing worktree store.
- Supply a fresh private `BROXY_SESSION_ID` or a private token file via `BROXY_SESSION_FILE`. `broxy burn` clears the selected session. Clients without either setting share the legacy namespace.
- AntiSpin gives advice after repeated failures. Inspect the transcript and observed child status before retrying.
