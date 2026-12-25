"""Offline regression tests. The transport is always mocked."""
import contextlib
import io
import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from batch_common import Batch


def render(job, idx, private, public):
    return {"text": private}, {"text": public}, "ok"


class ReplayTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.batch = Batch(self.root, "v1", "id", "x", render, count=2)
        self.jobs = [{"id": i, "user": str(i)} for i in (1, 2)]
        self.transport = self.root / "unused"
        self.transport.touch()
        mock = patch("batch_common.subprocess.run")
        self.send = mock.start()
        self.addCleanup(mock.stop)
        body = {"pairs": [{"private": "А", "public": "Б"}] * 2}
        choice = {"finish_reason": "stop", "message": {"content": json.dumps(body)}}
        self.send.return_value.returncode = 0
        self.send.return_value.stdout = json.dumps({"choices": [choice]}).encode()
        self.assertEqual(self.batch.submit(self.jobs, self.transport, 2), {"ok": 2})
        self.outputs = [self.root / name for name in ("pairs.jsonl", "decode.json")]
        for path in self.outputs:
            path.write_bytes(b"previous")
        self.sent, self.answer, _, _ = self.batch.task(self.jobs[-1])

    def test_clean_replay(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.batch.decode(self.jobs)
            first = [p.read_bytes() for p in self.outputs]
            self.batch.decode(self.jobs)
        self.assertEqual(first, [p.read_bytes() for p in self.outputs])
        self.assertEqual(json.loads(first[1])["accepted_pairs"], 4)
        self.assertEqual(json.loads(first[0].splitlines()[-1])["id"], "pair-r6-x0002-1-public")
        self.assertEqual(self.send.call_count, 2)

    def test_invalid_last_response_keeps_previous_outputs(self):
        for data in (b'{"choices":[]}', b'{"choices":', (self.root / "0001.json").read_bytes()):
            with self.subTest(data=data):
                self.answer.write_bytes(data)
                with self.assertRaises(SystemExit):
                    self.batch.decode(self.jobs)
                for path in self.outputs:
                    self.assertEqual(path.read_bytes(), b"previous")

    def test_digest_and_prompt(self):
        with self.assertRaisesRegex(SystemExit, "catalog mismatch"):
            replace(self.batch, prompt="v2").decode(self.jobs)
        self.sent.write_text("0" * 64)
        with self.assertRaisesRegex(SystemExit, "catalog mismatch"):
            self.batch.decode(self.jobs)
        self.assertEqual(self.outputs[0].read_bytes(), b"previous")

    def test_unmatched_response(self):
        (self.root / "9999.json").write_bytes(self.answer.read_bytes())
        with self.assertRaisesRegex(SystemExit, "unexpected response"):
            self.batch.decode(self.jobs)
        self.assertEqual(self.outputs[0].read_bytes(), b"previous")

    def test_only_one_concurrent_submit(self):
        job = {"id": 3, "user": "new"}
        results = self.batch.submit([job] * 8, self.transport, 4)
        self.assertEqual(results["ok"], 1)
        self.assertEqual(self.send.call_count, 3)

    def test_marked_job_never_resent(self):
        self.answer.unlink()
        self.assertEqual(self.batch.submit(self.jobs, self.transport, 2), {"cached": 1, "already_marked": 1})
        self.assertEqual(self.send.call_count, 2)
        with self.assertRaises(SystemExit):
            self.batch.decode(self.jobs)
        self.assertEqual(self.outputs[0].read_bytes(), b"previous")


if __name__ == "__main__":
    unittest.main()
