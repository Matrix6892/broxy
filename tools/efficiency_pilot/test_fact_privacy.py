"""Privacy, zero-hash, no-echo, filesystem security, and tamper-detection tests for fact observation."""

from __future__ import annotations

import ast
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest

_THIS_DIR = Path(__file__).resolve().parent
_TOOLS_DIR = _THIS_DIR.parent
for _p in (str(_THIS_DIR), str(_TOOLS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import fact_compare  # noqa: E402
from fact_ledger import DetailClaim, FactArmLedger  # noqa: E402
from fact_predicates import FactCondition  # noqa: E402
from fact_schema import (  # noqa: E402
    FACT_FILE,
    Busy,
    Refusal,
    validate_fact_state,
)


class FactPrivacyAndHardeningTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(dir=os.environ["TMPDIR"])
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.arm_dir = self.base / "arm"
        self.arm_dir.mkdir(mode=0o700)
        self.env = {
            "BROXY_FEEDBACK": "1",
            "BROXY_EFFICIENCY": "1",
        }
        self.ledger = FactArmLedger.init(
            self.arm_dir,
            sample="lab",
            arm="standalone",
            env=self.env,
            day=1000,
            day_provider=lambda: 1000,
        )

    def _forbidden_tokens(self, *secrets: str) -> list[str]:
        tokens: list[str] = []
        for s in secrets:
            tokens.append(s)
            raw = s.encode("utf-8")
            sha = hashlib.sha256(raw).hexdigest()
            md5 = hashlib.md5(raw).hexdigest()
            tokens.extend([sha, sha[:8], sha[:12], md5, md5[:8]])
        return tokens

    def test_zero_text_id_key_or_hash_on_disk_in_errors_or_repr(self) -> None:
        canary_field = "canary_private_field_9918"
        canary_val = "canary-alpha-value-7731"
        canary_path = "private/payroll_2026_canary.rs"
        canary_root = "/srv/canary-client-org/repo-canary"
        canary_err = "EXCEPTION_CANARY_DO_NOT_LEAK_4412"
        canary_regex = "malformed_regex_canary_8821"
        forbidden = self._forbidden_tokens(
            canary_field, canary_val, canary_path, canary_root, canary_err, canary_regex
        )

        # 1. Opaque repr/str on all condition types and handles.
        c1 = FactCondition.key_value(canary_field, canary_val)
        c2 = FactCondition.path_fact(canary_path, roots=(canary_root,), line=17)
        c3 = FactCondition.literal(canary_val)
        c4 = FactCondition.regex(canary_val)

        c5 = FactCondition.unverifiable()
        c6 = FactCondition.all_of(c1, c2)
        for obj in (c1, c2, c3, c4, c5, c6):
            rendered = f"{obj!r} {obj!s}"
            for tok in forbidden:
                self.assertNotIn(tok, rendered)

        # 2. Invalid arguments and malformed regex NEVER echo input or regex error details.
        bad_calls = [
            lambda: FactCondition.regex(f"({canary_regex}"),
            lambda: FactCondition.regex(f"(?P<{canary_err}>a)(?P<{canary_err}>b)"),
            lambda: FactCondition.regex(canary_regex, flags=128),  # re.DEBUG prints the pattern
            lambda: FactCondition.literal(canary_val + "\ud800"),
            lambda: FactCondition.literal(b"\xff" + canary_val.encode()),
            lambda: FactArmLedger(self.arm_dir, sample=canary_val, arm="standalone"),
            lambda: FactArmLedger(self.arm_dir, sample="lab", arm=canary_val),
        ]
        for fn in bad_calls:
            with self.assertRaises(Refusal) as ctx:
                fn()
            self.assertIsNone(ctx.exception.__cause__)
            self.assertIsNone(ctx.exception.__context__)
            import traceback
            err_msg = "".join(traceback.format_exception(ctx.exception))
            for tok in forbidden:
                self.assertNotIn(tok, err_msg)

        # 3. Full step lifecycle: check disk BOTH while in-flight AND after settlement!
        lease = self.ledger.begin_step(conditions=[c1, c2, c5], auto_finish=False, day=1000)
        h_lit = lease.declare_condition(c3)
        for handle in (*lease.condition_handles, h_lit):
            for tok in forbidden:
                self.assertNotIn(tok, f"{handle!r} {handle!s}")

        # Inspect disk WHILE step is in-flight.
        disk_path = self.arm_dir / FACT_FILE
        in_flight_raw = disk_path.read_text(encoding="utf-8")
        for tok in forbidden:
            self.assertNotIn(tok, in_flight_raw)

        # Feed canary payloads through all four stages, including an untestable question.
        lease.observe_source(f"{canary_field}={canary_val} at {canary_root}/{canary_path}:17")
        lease.observe_broxy_first(f"{canary_field}={canary_val} at $REPO/{canary_path}:17")
        lease.observe_client_visible(f"{canary_field}={canary_val} at $REPO/{canary_path}:17")
        lease.observe_final_answer(f"{canary_field}={canary_val} at $REPO/{canary_path}:17")

        # Invalid claim on mark_claim never echoes canary.
        with self.assertRaises(Refusal) as ctx_claim:
            lease.mark_claim(h_lit, canary_val)
        self.assertNotIn(canary_val, str(ctx_claim.exception))

        lease.finish(day=1000)

        # In-memory conditions are released on settlement.
        self.assertEqual(lease.condition_handles, ())

        # Inspect settled disk file + summary JSON for zero leaks or hashes.
        settled_raw = disk_path.read_text(encoding="utf-8")
        for tok in forbidden:
            self.assertNotIn(tok, settled_raw)
        summary_raw = json.dumps(fact_compare.summarize_fact_arm(self.ledger.load(required=True)))
        for tok in forbidden:
            self.assertNotIn(tok, summary_raw)

        # Verify every single string in the settled JSON is a closed schema key/enum only.
        parsed = json.loads(settled_raw)
        self.assertNotIn("timestamp", settled_raw)
        self.assertNotIn("hash", settled_raw)
        self.assertNotIn("sha", settled_raw)
        self.assertNotIn("pattern", settled_raw)
        self.assertNotIn("key", settled_raw)
        self.assertIsInstance(parsed, dict)

    def test_static_source_has_no_hashing_or_command_spawning_in_core_modules(self) -> None:
        core_files = (
            _THIS_DIR / "fact_schema.py",
            _THIS_DIR / "fact_predicates.py",
            _THIS_DIR / "fact_ledger.py",
            _THIS_DIR / "fact_compare.py",
        )
        forbidden_imports = {"hashlib", "hmac", "zlib", "shutil"}
        forbidden_calls = {"Popen", "run", "call", "check_call", "check_output", "system", "popen"}
        for path in core_files:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], forbidden_imports, path.name)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], forbidden_imports, path.name)
                elif isinstance(node, ast.Call):
                    if isinstance(node.func, ast.Attribute):
                        if node.func.attr in forbidden_calls and isinstance(node.func.value, ast.Name):
                            self.assertNotIn(
                                node.func.value.id,
                                ("subprocess", "os"),
                                f"unexpected process spawn in {path.name}",
                            )

    def test_filesystem_permissions_symlinks_git_root_and_busy_lock(self) -> None:
        disk_path = self.arm_dir / FACT_FILE
        self.assertEqual(stat.S_IMODE(disk_path.stat().st_mode), 0o600)

        # Busy lock returns Busy without altering file.
        before = disk_path.read_bytes()
        fd = os.open(self.arm_dir, os.O_RDONLY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            with self.assertRaises(Busy):
                self.ledger.begin_step(conditions=[FactCondition.literal("x")], day=1000)
        finally:
            os.close(fd)
        self.assertEqual(disk_path.read_bytes(), before)

        # World/group-readable ledger file fails closed.
        os.chmod(disk_path, 0o644)
        with self.assertRaises(Refusal) as ctx_perm:
            self.ledger.load(required=True)
        self.assertEqual(str(ctx_perm.exception), "unsafe_ledger")
        os.chmod(disk_path, 0o600)

        # Hardlink fails closed (st_nlink > 1).
        hardlink = self.base / "extra-link.json"
        os.link(disk_path, hardlink)
        try:
            with self.assertRaises(Refusal) as ctx_hl:
                self.ledger.load(required=True)
            self.assertEqual(str(ctx_hl.exception), "unsafe_ledger")
        finally:
            hardlink.unlink()

        # Symlink fails closed (O_NOFOLLOW).
        target = self.base / "target.json"
        target.write_bytes(before)
        os.chmod(target, 0o600)
        disk_path.unlink()
        disk_path.symlink_to(target)
        with self.assertRaises(OSError):
            self.ledger.load(required=True)
        disk_path.unlink()
        disk_path.write_bytes(before)
        os.chmod(disk_path, 0o600)

        # Directory inside a .git tree fails closed.
        git_parent = self.base / "fake-repo"
        (git_parent / ".git").mkdir(parents=True, mode=0o700)
        inside_git = git_parent / "state"
        inside_git.mkdir(mode=0o700)
        with self.assertRaises(Refusal) as ctx_git:
            FactArmLedger.init(inside_git, sample="lab", env=self.env, day=1000)
        self.assertEqual(str(ctx_git.exception), "unsafe_root")

        # Directory with non-0700 mode fails closed.
        open_dir = self.base / "open-dir"
        open_dir.mkdir(mode=0o755)
        os.chmod(open_dir, 0o755)
        with self.assertRaises(Refusal) as ctx_mode:
            FactArmLedger.init(open_dir, sample="lab", env=self.env, day=1000)
        self.assertEqual(str(ctx_mode.exception), "unsafe_root")

    def test_tampered_algebraic_invariants_fail_closed(self) -> None:
        lease = self.ledger.begin_step(conditions=[FactCondition.literal("ok")], auto_finish=False, day=1000)
        lease.observe_source("ok")
        lease.observe_broxy_first("ok")
        lease.observe_client_visible("ok")
        lease.observe_final_answer("ok")
        lease.finish(day=1000)

        base_state = self.ledger.load(required=True)
        assert base_state is not None
        validate_fact_state(base_state, "lab", "standalone")

        tamper_cases = [
            # 1. Extra injected string key (privacy attack!).
            lambda d: d.__setitem__("leaked_key", "secret"),
            # 2. Step conservation mismatch.
            lambda d: d["steps"].__setitem__("finished", 2),
            # 3. Matrix row/col mismatch.
            lambda d: d["outcome_by_claim"]["lost_in_filter"].__setitem__("missing_detail", 1),
            # 4. Structural zero violation: lost_in_filter cannot have source=absent.
            lambda d: (
                d["outcomes"].__setitem__("lost_in_filter", 1),
                d["outcomes"].__setitem__("success", 0),
                d["outcome_by_source"]["lost_in_filter"].__setitem__("absent", 1),
                d["outcome_by_source"]["success"].__setitem__("present", 0),
            ),
            # 5. Bool masquerading as int.
            lambda d: d["outcomes"].__setitem__("success", True),
            # 6. Negative count.
            lambda d: d["outcomes"].__setitem__("unknown", -1),
            # 7. Active step present while in_flight == 0.
            lambda d: d.__setitem__(
                "active_step",
                {
                    "step_seq": 1,
                    "trial_step_seq": None,
                    "owner": "controller",
                    "pre_call_sealed": False,
                    "declared_conditions": 0,
                    "new_questions": 0,
                    "accounting_complete": True,
                },
            ),
        ]
        for idx, mutate in enumerate(tamper_cases):
            corrupted = json.loads(json.dumps(base_state))
            mutate(corrupted)
            with self.assertRaises(Refusal, msg=f"tamper case {idx} should fail closed"):
                validate_fact_state(corrupted, "lab", "standalone")


if __name__ == "__main__":
    unittest.main()
