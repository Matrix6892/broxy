#!/usr/bin/env bash
# GET-only check for a previously attempted assignment. Never manufactures a release marker.
set -euo pipefail
umask 077
[[ $1 =~ ^[a-z][a-z0-9_-]+$ && $2 =~ ^[0-9a-f]{64}$ ]]
cd ".broxy/gate2-round4/$1"
exec 9<.
flock -n 9
echo "$2  review.sha256" | sha256sum -c - --quiet
sha256sum --strict --quiet -c review.sha256 inputs.sha256
export UV_CACHE_DIR="${TMPDIR:?}/uv" JOB_CONFIG="$TMPDIR/colab-check.json"
export COLAB_CLI_REQUEST_TIMEOUT=35 COLAB_CLI_ASSIGN_RETRIES=0
sed '/^def digest(endpoint):/,$d' lease.py > "$TMPDIR/inspect4.py"
cat >> "$TMPDIR/inspect4.py" <<'PY'
import json
if operation != "inspect":
    raise SystemExit(2)
result = client._get_assignment(job, *options)
if not isinstance(result, (Assignment, GetAssignmentResponse)):
    raise SystemExit(3)
live = len(client.list_assignments())
present = isinstance(result, Assignment)
print(json.dumps(dict(assignment=present, live=live, assignment_recorded=record.exists(),
                      empty=not present and not live, timestamp=int(time.time()))))
PY
timeout -k 5 110 "$HOME/.local/bin/uv" run --offline --no-project --python "$HOME/.local/share/uv/tools/google-colab-cli/bin/python" \
    python -I "$TMPDIR/inspect4.py" --auth=adc inspect </dev/null > "$TMPDIR/answer" 2>/dev/null
file=inventory-$(date +%s).json
[[ ! -e $file ]]
cp "$TMPDIR/answer" "$file"
jq -e 'if .empty then . else error("assignment or other active VM") end' "$file"
