"""Round 7 Colab CLI 0.8.0 launcher for the training job only. No local ML or credential I/O.

Compatible with `r6/lease.py` and `colab_r7.sh`:
- Session name strictly uses `"broxy-" + job.hex` (matching `colab_r7.sh` `broxy-$(tr -d '\\n-' < session.id)`).
- Retries transient GET / unassign / list_assignments errors instead of aborting before unassign.
- Extended 27-second late-allocation observation window (delays 0, 3, 6, 8, 10 s) catches late
  server-side assignments after timed-out allocation POSTs.
"""
import hashlib
import os
import sys
import time
import tomllib
import uuid
from importlib.metadata import version
from pathlib import Path
from requests.exceptions import ReadTimeout, RequestException

from colab_cli.auth import AuthProvider
from colab_cli.client import Assignment, GetAssignmentResponse, TooManyAssignmentsError, ColabRequestError, get_status_code
from colab_cli.commands import session
from colab_cli.common import state

if version("google-colab-cli") != "0.8.0" or sys.argv[1] != "--auth=adc":
    raise SystemExit(2)
state.auth_provider = AuthProvider.ADC
state.config_path = os.environ["JOB_CONFIG"]
operation = sys.argv[2]
job = uuid.UUID(Path("session.id").read_text().strip())
name = "broxy-" + job.hex
gpu = tomllib.loads(Path("experiment.toml").read_text()).get("gpu", "T4")
if gpu not in ("T4", "L4", "A100"):
    raise SystemExit(2)
options = session.resolve_runtime_options(gpu, None, high_mem=False)
client = state.client
record = Path("endpoint.sha256")


def digest(endpoint):
    return hashlib.sha256(endpoint.encode()).hexdigest()


def remember(endpoint):
    value = digest(endpoint)
    if record.exists() and record.read_text() != value:
        raise ValueError("assignment changed")
    interim = record.with_suffix(".part")
    interim.write_text(value)
    interim.replace(record)


def retry_call(fn, *args, delays=(0, 1, 3, 6)):
    """Bounded retry for idempotent GET/unassign/list calls during release."""
    last_exc = None
    for delay in delays:
        if delay:
            time.sleep(delay)
        try:
            return fn(*args)
        except (RequestException, ColabRequestError) as exc:
            last_exc = exc
    raise last_exc


class TrainingAssignment:
    # Supply our durable UUID to the official command before its first POST.
    def assign(self, unused, **kwargs):
        try:
            result = client.assign(job, **kwargs)
        except TooManyAssignmentsError:
            Path("allocation-status").write_text("quota")
            Path("refused").write_text("quota")
            raise
        except ColabRequestError as exc:
            Path("allocation-status").write_text(f"http-{get_status_code(exc)}")
            if get_status_code(exc) in (400, 401, 403, 429):
                Path("refused").write_text("allocation refused")
            raise
        except ReadTimeout:
            Path("allocation-status").write_text("read-timeout")
            raise
        except RequestException:
            Path("allocation-status").write_text("request-error")
            raise
        remember(result.endpoint)
        return result


if operation == "new":
    if record.exists() or isinstance(client._get_assignment(job, *options), Assignment):
        raise SystemExit(3)
    state._client = TrainingAssignment()
    session.new(session=name, gpu=gpu, tpu=None, high_mem=False)
elif operation == "release":
    # GET never assigns. Unassign exclusively the endpoint linked to this UUID.
    # Observe over 27s (0+3+6+8+10) and tolerate transient GET errors so late allocations are still unassigned.
    for delay in (0, 3, 6, 8, 10):
        if delay:
            time.sleep(delay)
        try:
            current = client._get_assignment(job, *options)
        except (RequestException, ColabRequestError):
            continue
        if isinstance(current, Assignment):
            remember(current.endpoint)
            retry_call(client.unassign, current.endpoint)
        elif not isinstance(current, GetAssignmentResponse):
            raise SystemExit(4)
    # Final verified GET (with bounded retry); if a late allocation just landed, unassign and re-verify.
    final = retry_call(client._get_assignment, job, *options)
    if isinstance(final, Assignment):
        remember(final.endpoint)
        retry_call(client.unassign, final.endpoint)
        final = retry_call(client._get_assignment, job, *options)
    if not isinstance(final, GetAssignmentResponse):
        raise SystemExit(5)
    live = {digest(a.endpoint) for a in retry_call(client.list_assignments)}
    if record.exists() and record.read_text() in live:
        raise SystemExit(6)
    if not record.exists() and not Path("refused").exists():
        # No server-side bound exists for a late POST after a timeout.
        # Empty GETs alone must never be described as a confirmed release.
        raise SystemExit(7)
else:
    raise SystemExit(2)
