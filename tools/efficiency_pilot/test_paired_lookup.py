"""The answer checker is independent of CLI exit status and lookup strategy."""

from subprocess import CompletedProcess
from unittest import TestCase

from paired_lookup import answer, fixture, resolve


class LookupEvidence(TestCase):
    def test_exact_pair_in_plain_numbered_or_projected_form(self):
        self.assertTrue(answer(fixture(48, 1)))
        self.assertTrue(answer(b"312: proof k07 value=cobalt\n313: event k07 status=ready\n"))
        self.assertTrue(answer(b"312: [proof k07] value=cobalt\n313: [event k07] status=ready\n"))

    def test_counterexamples(self):
        event = b"event k07 status=ready\n"
        proof = b"proof k07 value=cobalt\n"
        for value in (event, proof, event + proof.replace(b"k07", b"k070"),
                      event + proof + b"proof k07 value=other\n", event + event + proof,
                      event + proof + b"event k07 status=failed retry=yes\n",
                      event + proof + b"proof k07 value=wrong result\n",
                      event + proof + b"333: [event k07] status=wrong side=other\n",
                      event.replace(b"ready", b"readyish") + proof):
            self.assertFalse(answer(value))

    def test_unusable_projection_pays_for_one_fallback(self):
        class Reads:
            def __init__(self):
                self.views = []

            def read(self, args, *, reason):
                self.views.append(args[1])
                payload = fixture(48, 8) if args[1] == "slice" else b"event k07 status=ready\n"
                return CompletedProcess([], 0, payload, b"")

        initial = CompletedProcess([], 0, b"{{ref:log_synthetic}}", b"")
        step = Reads()
        self.assertTrue(resolve(step, initial, True))
        self.assertEqual(step.views, ["facts", "slice"])

    def test_first_answer_and_no_reference_are_terminal(self):
        self.assertTrue(resolve(None, CompletedProcess([], 0, fixture(48, 1), b""), True))
        self.assertFalse(resolve(None, CompletedProcess([], 0, b"other", b""), True))
