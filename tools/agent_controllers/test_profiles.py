"""Unit tests for tools/agent_controllers/profiles.py on fictional inputs."""

from __future__ import annotations

import ast
from pathlib import Path
import re
import sys
import unittest

_MODULE_DIR = Path(__file__).resolve().parent
if str(_MODULE_DIR) not in sys.path:
    sys.path.insert(0, str(_MODULE_DIR))

import profiles  # noqa: E402


CANARY = b"SECRET_CANARY_PAYLOAD_7f9a3c"
CANARY_STR = CANARY.decode("ascii")

SAMPLE_AGENTS_DOC = (
    b"# Fictional Agent Profile\n\n"
    b"- Keep workspace tidy.\n"
    b"<!-- broxy-vint:begin -->\n"
    b"- Existing Russian rule for `~/.local/bin/broxy-vint -- cmd arg`.\n"
    b"<!-- broxy-vint:end -->\n"
    b"- Trailing section.\n"
)

SAMPLE_SKILL_DOC = (
    b"---\n"
    b"name: fictional-broxy\n"
    b"---\n\n"
    b"On Vint use `~/.local/bin/broxy-vint`.\n\n"
    b"<!-- broxy-vint:begin -->\n"
    b"Existing line with `broxy-vint -- CMD`, `feedback bug --case CODE`, "
    b"`feedback suggestion --case CODE`, `feedback report`, BROXY_FEEDBACK=0.\n"
    b"Existing second line with `broxy-vint scan --handoff`.\n"
    b"Existing third line with `broxy-vint log triage`, drill_needed and capture gaps.\n"
    b"<!-- broxy-vint:end -->\n"
)


class RenderHappyPathTests(unittest.TestCase):
    def setUp(self) -> None:
        self.agents_snippet = (_MODULE_DIR / "agents.md").read_bytes().rstrip(b"\r\n")
        self.skill_snippet = (_MODULE_DIR / "skill.md").read_bytes().rstrip(b"\r\n")

    def test_renders_agents_block_and_preserves_old_rules_and_outer_bytes(self) -> None:
        rendered = profiles.render(SAMPLE_AGENTS_DOC, "agents")
        expected = (
            b"# Fictional Agent Profile\n\n"
            b"- Keep workspace tidy.\n"
            b"<!-- broxy-vint:begin -->\n"
            b"- Existing Russian rule for `~/.local/bin/broxy-vint -- cmd arg`.\n"
            + self.agents_snippet
            + b"\n"
            b"<!-- broxy-vint:end -->\n"
            b"- Trailing section.\n"
        )
        self.assertEqual(rendered, expected)
        self.assertEqual(profiles.render(rendered, "agents"), rendered)

    def test_renders_skill_block_without_false_conflict_on_existing_feedback_rules(self) -> None:
        rendered = profiles.render(SAMPLE_SKILL_DOC, "skill")
        expected = (
            b"---\n"
            b"name: fictional-broxy\n"
            b"---\n\n"
            b"On Vint use `~/.local/bin/broxy-vint`.\n\n"
            b"<!-- broxy-vint:begin -->\n"
            b"Existing line with `broxy-vint -- CMD`, `feedback bug --case CODE`, "
            b"`feedback suggestion --case CODE`, `feedback report`, BROXY_FEEDBACK=0.\n"
            b"Existing second line with `broxy-vint scan --handoff`.\n"
            b"Existing third line with `broxy-vint log triage`, drill_needed and capture gaps.\n"
            + self.skill_snippet
            + b"\n"
            b"<!-- broxy-vint:end -->\n"
        )
        self.assertEqual(rendered, expected)
        self.assertEqual(profiles.render(rendered, "skill"), rendered)

    def test_empty_block_and_no_trailing_eof_newline(self) -> None:
        doc = b"header\n<!-- broxy-vint:begin -->\n<!-- broxy-vint:end -->"
        rendered = profiles.render(doc, "agents")
        self.assertEqual(
            rendered,
            b"header\n<!-- broxy-vint:begin -->\n"
            + self.agents_snippet
            + b"\n<!-- broxy-vint:end -->",
        )
        self.assertEqual(profiles.render(rendered, "agents"), rendered)

    def test_preserves_crlf_line_endings(self) -> None:
        doc = (
            b"Intro\r\n"
            b"<!-- broxy-vint:begin -->\r\n"
            b"- Existing rule.\r\n"
            b"<!-- broxy-vint:end -->\r\n"
            b"Outro\r\n"
        )
        rendered = profiles.render(doc, "agents")
        self.assertEqual(
            rendered,
            b"Intro\r\n"
            b"<!-- broxy-vint:begin -->\r\n"
            b"- Existing rule.\r\n"
            + self.agents_snippet
            + b"\r\n"
            b"<!-- broxy-vint:end -->\r\n"
            b"Outro\r\n",
        )
        self.assertEqual(profiles.render(rendered, "agents"), rendered)

    def test_preserves_arbitrary_bytes_outside_block_verbatim(self) -> None:
        prefix = b"\xef\xbb\xbf# Fictional\x00\x80\xff\rnote\n"
        suffix = b"tail\xff\xfe\x00"
        doc = (
            prefix
            + b"<!-- broxy-vint:begin -->\n"
            + b"- Old rule.\n"
            + b"<!-- broxy-vint:end -->\n"
            + suffix
        )
        rendered = profiles.render(doc, "agents")
        self.assertTrue(rendered.startswith(prefix + b"<!-- broxy-vint:begin -->\n"))
        self.assertTrue(rendered.endswith(b"<!-- broxy-vint:end -->\n" + suffix))
        self.assertEqual(profiles.render(rendered, "agents"), rendered)

    def test_allows_prose_with_colon_and_tokens_outside_block(self) -> None:
        doc = (
            b"Note about broxy-vint: unrelated prose with broxy-vint act check "
            b"and feedback step --case first_pass outside the block.\n"
            b"<!-- broxy-vint:begin -->\n"
            b"Existing rule.\n"
            b"<!-- broxy-vint:end -->\n"
        )
        rendered = profiles.render(doc, "skill")
        self.assertIn(self.skill_snippet, rendered)
        self.assertEqual(profiles.render(rendered, "skill"), rendered)

    def test_idempotent_when_unrelated_rule_follows_inserted_snippet(self) -> None:
        doc = (
            b"<!-- broxy-vint:begin -->\n"
            b"- First rule.\n"
            + self.agents_snippet
            + b"\n"
            b"- Later unrelated rule.\n"
            b"<!-- broxy-vint:end -->\n"
        )
        self.assertEqual(profiles.render(doc, "agents"), doc)

    def test_multiple_distinct_fictional_profiles(self) -> None:
        profile_docs = [
            (b"# Common\n<!-- broxy-vint:begin -->\n- A.\n<!-- broxy-vint:end -->\n", "agents"),
            (b"# Codex\n<!-- broxy-vint:begin -->\n- B.\n<!-- broxy-vint:end -->\n", "agents"),
            (b"# Antigravity\n<!-- broxy-vint:begin -->\n- C.\n<!-- broxy-vint:end -->\n", "agents"),
            (b"# OpenCode-1\n<!-- broxy-vint:begin -->\n- D.\n<!-- broxy-vint:end -->\n", "agents"),
            (b"# OpenCode-2\n<!-- broxy-vint:begin -->\n- E.\n<!-- broxy-vint:end -->\n", "agents"),
            (b"# Claude-Profile\n<!-- broxy-vint:begin -->\n- F.\n<!-- broxy-vint:end -->\n", "agents"),
            (b"# Skill\n<!-- broxy-vint:begin -->\nG.\n<!-- broxy-vint:end -->\n", "skill"),
        ]
        for doc, kind in profile_docs:
            with self.subTest(kind=kind, header=doc.splitlines()[0]):
                once = profiles.render(doc, kind)
                self.assertNotEqual(once, doc)
                self.assertEqual(profiles.render(once, kind), once)


class MarkerAndInputRejectionTests(unittest.TestCase):
    def assertRejectsWithoutLeak(self, original: object, kind: object) -> str:
        with self.assertRaises(profiles.ProfileRenderError) as ctx:
            profiles.render(original, kind)  # type: ignore[arg-type]
        message = str(ctx.exception)
        self.assertIsInstance(ctx.exception, ValueError)
        self.assertNotIn(CANARY_STR, message)
        self.assertNotIn(CANARY_STR, repr(ctx.exception))
        self.assertNotRegex(message, r"(?:^|\s)/[a-zA-Z0-9._-]+/")
        return message

    def test_rejects_invalid_types_and_kinds_without_leak(self) -> None:
        self.assertRejectsWithoutLeak(CANARY_STR, "agents")
        self.assertRejectsWithoutLeak(bytearray(CANARY), "agents")
        self.assertRejectsWithoutLeak(None, "skill")
        self.assertRejectsWithoutLeak(SAMPLE_AGENTS_DOC, CANARY_STR)
        self.assertRejectsWithoutLeak(SAMPLE_AGENTS_DOC, b"agents")
        self.assertRejectsWithoutLeak(SAMPLE_AGENTS_DOC, "AGENTS")
        self.assertRejectsWithoutLeak(SAMPLE_AGENTS_DOC, "")
        self.assertRejectsWithoutLeak(SAMPLE_AGENTS_DOC, None)

    def test_rejects_missing_markers(self) -> None:
        cases = [
            b"",
            CANARY + b"\nno markers here\n",
            CANARY + b"\n<!-- broxy-vint:begin -->\nonly begin\n",
            CANARY + b"\nonly end\n<!-- broxy-vint:end -->\n",
        ]
        for payload in cases:
            with self.subTest(payload=payload[:32]):
                msg = self.assertRejectsWithoutLeak(payload, "agents")
                self.assertIn("missing", msg)

    def test_rejects_duplicate_markers(self) -> None:
        cases = [
            (
                CANARY + b"\n"
                b"<!-- broxy-vint:begin -->\n"
                b"<!-- broxy-vint:begin -->\n"
                b"<!-- broxy-vint:end -->\n"
            ),
            (
                CANARY + b"\n"
                b"<!-- broxy-vint:begin -->\n"
                b"<!-- broxy-vint:end -->\n"
                b"<!-- broxy-vint:end -->\n"
            ),
            (
                CANARY + b"\n"
                b"<!-- broxy-vint:begin -->\n- A\n<!-- broxy-vint:end -->\n"
                b"<!-- broxy-vint:begin -->\n- B\n<!-- broxy-vint:end -->\n"
            ),
        ]
        for payload in cases:
            with self.subTest(count=payload.count(b"broxy-vint:")):
                msg = self.assertRejectsWithoutLeak(payload, "agents")
                self.assertIn("duplicate", msg)

    def test_rejects_reversed_markers(self) -> None:
        payload = (
            CANARY + b"\n"
            b"<!-- broxy-vint:end -->\n"
            b"- Swapped.\n"
            b"<!-- broxy-vint:begin -->\n"
        )
        msg = self.assertRejectsWithoutLeak(payload, "agents")
        self.assertIn("reversed", msg)

    def test_rejects_malformed_markers(self) -> None:
        cases = [
            CANARY + b" <!-- broxy-vint:begin -->\n<!-- broxy-vint:end -->\n",
            b"<!-- broxy-vint:begin --> " + CANARY + b"\n<!-- broxy-vint:end -->\n",
            b"<!-- broxy-vint:begin --><!-- broxy-vint:end -->\n" + CANARY,
            b"  <!-- broxy-vint:begin -->\n" + CANARY + b"\n<!-- broxy-vint:end -->\n",
            b"<!-- broxy-vint:begin -->\n" + CANARY + b"\n<!-- broxy-vint:end --> \n",
            b"<!--broxy-vint:begin-->\n" + CANARY + b"\n<!--broxy-vint:end-->\n",
            b"<!-- broxy-vint:BEGIN -->\n" + CANARY + b"\n<!-- broxy-vint:end -->\n",
            b"<!-- broxy-vint:begin\n" + CANARY + b"\n<!-- broxy-vint:end -->\n",
            b"broxy-vint:begin -->\n" + CANARY + b"\n<!-- broxy-vint:end -->\n",
            (
                b"<!-- broxy-vint:begin -->\n" + CANARY + b"\n<!-- broxy-vint:end -->\n"
                b"<!-- broxy-vint:extra -->\n"
            ),
            (
                b"<!-- broxy-vint:begin -->\n" + CANARY + b"\n<!-- broxy-vint:end -->\n"
                b"<!--\nbroxy-vint:begin\n-->\n"
            ),
            b"<!-- broxy-vint:begin -->\r" + CANARY + b"\n<!-- broxy-vint:end -->\n",
            b"<!-- broxy-vint:begin -->\n" + CANARY + b"\n<!-- broxy-vint:end -->\r",
        ]
        for idx, payload in enumerate(cases):
            with self.subTest(case=idx):
                msg = self.assertRejectsWithoutLeak(payload, "skill")
                self.assertIn("malformed", msg)


class ConflictDetectionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.agents_snippet = (_MODULE_DIR / "agents.md").read_bytes().rstrip(b"\r\n")
        self.skill_snippet = (_MODULE_DIR / "skill.md").read_bytes().rstrip(b"\r\n")

    def assertRejectsConflictWithoutLeak(self, inner: bytes, kind: str) -> str:
        doc = (
            b"Header " + CANARY + b"\n"
            b"<!-- broxy-vint:begin -->\n"
            + inner
            + b"<!-- broxy-vint:end -->\n"
        )
        with self.assertRaises(profiles.ProfileRenderError) as ctx:
            profiles.render(doc, kind)
        msg = str(ctx.exception)
        self.assertNotIn(CANARY_STR, msg)
        self.assertNotIn(CANARY_STR, repr(ctx.exception))
        return msg

    def test_rejects_duplicate_exact_fragment(self) -> None:
        inner = self.agents_snippet + b"\n" + self.agents_snippet + b"\n"
        msg = self.assertRejectsConflictWithoutLeak(inner, "agents")
        self.assertIn("duplicate", msg)

    def test_rejects_cross_kind_fragment(self) -> None:
        msg1 = self.assertRejectsConflictWithoutLeak(self.agents_snippet + b"\n", "skill")
        self.assertIn("conflicting", msg1)
        msg2 = self.assertRejectsConflictWithoutLeak(self.skill_snippet + b"\n", "agents")
        self.assertIn("conflicting", msg2)

    def test_rejects_modified_or_partial_fragments(self) -> None:
        cases = [
            (self.agents_snippet + b" \n", "agents"),
            (self.agents_snippet.replace(b"git status --short", b"git diff") + b"\n", "agents"),
            (self.skill_snippet.replace(b"--case CODE", b"--case first_pass") + b"\n", "skill"),
            (b"- " + self.skill_snippet + b"\n", "skill"),
            (self.agents_snippet[2:] + b"\n", "agents"),
            (b"- Manual rule with broxy-vint act start " + CANARY + b"\n", "agents"),
            (b"Manual rule with broxy act check " + CANARY + b"\n", "skill"),
            (b"- Manual rule with feedback step --case first_pass " + CANARY + b"\n", "agents"),
            (b"- Manual rule with feedback --case unknown step " + CANARY + b"\n", "agents"),
            (b"Manual BROXY_EFFICIENCY_ACTION=check " + CANARY + b"\n", "skill"),
            (b"Manual BROXY_EFFICIENCY_PURPOSE=drill " + CANARY + b"\n", "skill"),
            (b"- Partial rule read:missing_detail " + CANARY + b"\n", "agents"),
            (b"- Partial rule repeat:child_failure " + CANARY + b"\n", "agents"),
            (b"- Partial rule first_pass|recovered " + CANARY + b"\n", "agents"),
            (
                self.agents_snippet + b"\n"
                b"- Extra conflicting rule broxy-vint act check " + CANARY + b"\n",
                "agents",
            ),
        ]
        for idx, (inner, kind) in enumerate(cases):
            with self.subTest(case=idx, kind=kind):
                msg = self.assertRejectsConflictWithoutLeak(inner, kind)
                self.assertIn("conflicting", msg)


class SnippetAndPurityContractTests(unittest.TestCase):
    EXPECTED_REASONS = (
        "missing_detail",
        "capture_gap",
        "reference_unavailable",
        "filter_failure",
        "child_failure",
        "wrong_request",
        "changed_input",
        "planned",
        "other",
        "unknown",
    )

    def test_snippet_files_are_compact_clean_and_complete(self) -> None:
        for name, expects_bullet in (("agents.md", True), ("skill.md", False)):
            raw = (_MODULE_DIR / name).read_bytes()
            self.assertTrue(raw.endswith(b"\n"), f"{name} must end with LF")
            self.assertNotIn(b"\r", raw, f"{name} must use LF")
            lines = raw.splitlines()
            self.assertEqual(len(lines), 1, f"{name} must be exactly one short item")
            text = lines[0].decode("utf-8")
            self.assertLessEqual(len(text), 1050, f"{name} must stay compact")
            self.assertLessEqual(len(raw), 1600, f"{name} UTF-8 bytes must stay compact")
            self.assertEqual(text.startswith("- "), expects_bullet)
            self.assertNotIn("\u2014", text, f"{name} must not use em-dash")
            self.assertNotIn("<!-- broxy-vint:", text)
            self.assertIsNone(
                re.search(r"(?:^|[\s(`\"'])/[a-zA-Z0-9._-]+/", text),
                f"{name} must not contain absolute filesystem paths",
            )
            numbers = re.findall(r"\d+", text)
            self.assertEqual(
                numbers,
                ["1", "20"],
                f"{name} must not embed arbitrary metrics or personal numbers",
            )

            for required in (
                "~/.local/bin/broxy-vint act EVENT",
                "act check -- git status --short",
                'act read:missing_detail log slice "<ref>" 1..20',
                "`start`",
                "`check`",
                "`read[:REASON]`",
                "`repeat[:REASON]`",
                "feedback step --case CODE",
                "`feedback` без `act`" if expects_bullet else "`feedback` without `act`",
                "`first_pass`",
                "`recovered`",
                "`unresolved`",
                "`abandoned`",
                "`unknown`",
            ):
                self.assertIn(required, text, f"{name} missing {required}")
            self.assertNotRegex(text, r"feedback step --case [^`]*\|")

            for reason in self.EXPECTED_REASONS:
                self.assertIn(reason, text, f"{name} missing reason {reason}")

    def test_profiles_module_has_no_writes_subprocesses_or_home_traversal(self) -> None:
        source = (_MODULE_DIR / "profiles.py").read_text(encoding="utf-8")
        tree = ast.parse(source)

        banned_imports = {
            "subprocess",
            "os",
            "shutil",
            "glob",
            "tempfile",
            "socket",
            "http",
            "urllib",
        }
        banned_calls = {
            "open",
            "write_bytes",
            "write_text",
            "expanduser",
            "home",
            "walk",
            "glob",
            "rglob",
            "iterdir",
            "system",
            "popen",
            "exec",
            "eval",
        }

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], banned_imports)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], banned_imports)
            elif isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name):
                    self.assertNotIn(node.func.id, banned_calls)
                elif isinstance(node.func, ast.Attribute):
                    self.assertNotIn(node.func.attr, banned_calls)


if __name__ == "__main__":
    unittest.main()
