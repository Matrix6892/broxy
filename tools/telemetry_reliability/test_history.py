"""Exact history linearizability and strict parser regression tests.

Verifies `check_linearizability` in `telemetry_reliability.model` against:
1. A completely independent Herlihy-Wing brute-force permutation oracle
   (itself cross-checked against literal `itertools.permutations`) across
   exhaustive single-code and multi-code small history spaces (161,031 histories)
   plus 15,000 dense randomized 2-, 3-, and 5-code histories.
2. Explicit adversarial counterexamples:
   - Astra's trapped-write history: two confirmed `first_pass` writes [1, 8] and
     [4, 5] with reads [2, 3] and [6, 7] both observing 1 and a final read observing 2.
   - Multi-hop cross-code cascading constraints (2-round and 5-round across all
     5 `STEP_CODES`) that defeat one-pass pairwise trapped-write checks.
   - Multi-gap Hall overload, exact touching boundaries, negative/64-bit timestamps,
     inverted intervals, and audit-counter contract checks.
3. Large-scale polynomial-time performance + independent constructive witness
   verification (explicit Herlihy-Wing total order + sequential replay) at N=250 writes.
4. Strict `storage.status` string-type validation regression in
   `parse_efficiency_snapshot` (rejecting unhashable `[]`/`{}` without `TypeError`).
"""

from __future__ import annotations

from bisect import bisect_left
import heapq
import itertools
import json
from pathlib import Path
import random
import sys
import time
import unittest
from typing import Mapping, Sequence


_TOOLS_DIR = Path(__file__).resolve().parent.parent
if str(_TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(_TOOLS_DIR))

from telemetry_reliability.model import (  # noqa: E402
    LinearizabilityAudit,
    ReadOutcomeClass as Read,
    ReadTraceEntry,
    STEP_CODES,
    StepLedgerEntry,
    StepOutcomeClass as Write,
    check_linearizability,
    classify_efficiency_response,
    parse_efficiency_snapshot,
    zero_steps,
)


def _steps_from_vec(vec: Sequence[int], base: Mapping[str, int] | None = None) -> dict[str, int]:
    out = zero_steps()
    if base is not None:
        for code in STEP_CODES:
            out[code] = base.get(code, 0)
    for idx, val in enumerate(vec):
        out[STEP_CODES[idx]] += val
    return out


def _make_ledger(writes: Sequence[tuple[int, int, int]]) -> list[StepLedgerEntry]:
    return [
        StepLedgerEntry(
            seq=seq,
            code=STEP_CODES[code_idx],
            t_start_ns=start,
            t_end_ns=end,
            outcome=Write.CONFIRMED,
        )
        for seq, (code_idx, start, end) in enumerate(writes)
    ]


def _make_reads(
    reads: Sequence[tuple[int, int, Sequence[int]]],
    base: Mapping[str, int] | None = None,
) -> list[ReadTraceEntry]:
    out: list[ReadTraceEntry] = []
    for seq, (start, end, vec) in enumerate(reads):
        snap = _steps_from_vec(vec, base)
        out.append(
            ReadTraceEntry(
                seq=seq,
                reader_id=seq,
                r_start_ns=start,
                r_end_ns=end,
                outcome=Read.READ_OK,
                steps_7d=snap,
                steps_30d=dict(snap),
            )
        )
    return out


def _extract_checked_ops(
    base_steps: Mapping[str, int],
    ledger: Sequence[StepLedgerEntry],
    reads: Sequence[ReadTraceEntry],
) -> tuple[bool, list[tuple[int, int, int]], list[tuple[int, int, tuple[int, ...]]]]:
    """Extract confirmed writes and checked reads; return (preconditions_ok, writes, reads)."""
    code_to_idx = {code: idx for idx, code in enumerate(STEP_CODES)}
    writes: list[tuple[int, int, int]] = []
    for entry in ledger:
        if entry.outcome != Write.CONFIRMED:
            continue
        if entry.t_start_ns > entry.t_end_ns:
            return False, [], []
        idx = code_to_idx.get(entry.code)
        if idx is None:
            return False, [], []
        writes.append((idx, entry.t_start_ns, entry.t_end_ns))

    checked_reads: list[tuple[int, int, tuple[int, ...]]] = []
    for read in reads:
        if read.outcome != Read.READ_OK:
            continue
        for snapshot in (read.steps_7d, read.steps_30d):
            if snapshot is None or set(snapshot) != set(STEP_CODES):
                return False, [], []
            if any(type(v) is not int or not 0 <= v < 2**64 for v in snapshot.values()):
                return False, [], []
        if read.steps_7d != read.steps_30d:
            return False, [], []
        if read.r_start_ns > read.r_end_ns:
            return False, [], []
        vec = tuple(read.steps_7d.get(code, 0) - base_steps.get(code, 0) for code in STEP_CODES)
        checked_reads.append((read.r_start_ns, read.r_end_ns, vec))

    return True, writes, checked_reads


def brute_force_linearizable(
    base_steps: Mapping[str, int],
    ledger: Sequence[StepLedgerEntry],
    reads: Sequence[ReadTraceEntry],
) -> bool:
    """Independent Herlihy-Wing linearizability oracle via exact backtracking search.

    Searches directly for a total order pi over all confirmed writes and checked reads
    such that:
      1. Real-time precedence: for every x, y, e_x < s_y implies x precedes y in pi.
      2. Sequential counter specification: starting from base_steps, each write increments
         its counter by 1, and each read observes the exact current counter vector.
    """
    ok_pre, writes, checked_reads = _extract_checked_ops(base_steps, ledger, reads)
    if not ok_pre:
        return False

    # (kind, payload, start, end) with kind=0 for write (code_idx), kind=1 for read (delta_vec)
    ops: list[tuple[int, object, int, int]] = [
        (0, code_idx, start, end) for code_idx, start, end in writes
    ]
    ops.extend((1, vec, start, end) for start, end, vec in checked_reads)
    n = len(ops)
    if n == 0:
        return True

    used = [False] * n
    counts = [0] * len(STEP_CODES)

    def _dfs(depth: int, max_start: int | None) -> bool:
        if depth == n:
            return True
        for i in range(n):
            if used[i]:
                continue
            kind, payload, start, end = ops[i]
            if max_start is not None and end < max_start:
                continue
            if kind == 1:
                if tuple(counts) != payload:
                    continue
                used[i] = True
                next_max = start if max_start is None or start > max_start else max_start
                if _dfs(depth + 1, next_max):
                    return True
                used[i] = False
            else:
                assert isinstance(payload, int)
                used[i] = True
                counts[payload] += 1
                next_max = start if max_start is None or start > max_start else max_start
                if _dfs(depth + 1, next_max):
                    return True
                counts[payload] -= 1
                used[i] = False
        return False

    return _dfs(0, None)


def literal_permutations_linearizable(
    base_steps: Mapping[str, int],
    ledger: Sequence[StepLedgerEntry],
    reads: Sequence[ReadTraceEntry],
) -> bool:
    """Zero-pruning literal `itertools.permutations` definition (for tiny histories n <= 7)."""
    ok_pre, writes, checked_reads = _extract_checked_ops(base_steps, ledger, reads)
    if not ok_pre:
        return False
    ops: list[tuple[int, object, int, int]] = [
        (0, code_idx, start, end) for code_idx, start, end in writes
    ]
    ops.extend((1, vec, start, end) for start, end, vec in checked_reads)
    for perm in itertools.permutations(ops):
        if verify_linearization_order(perm):
            return True
    return False


def verify_linearization_order(perm: Sequence[tuple[int, object, int, int]]) -> bool:
    """Independently verify that a concrete total order satisfies Herlihy-Wing + counter spec."""
    max_start: int | None = None
    counts = [0] * len(STEP_CODES)
    for kind, payload, start, end in perm:
        if start > end:
            return False
        if max_start is not None and end < max_start:
            return False
        if max_start is None or start > max_start:
            max_start = start
        if kind == 0:
            assert isinstance(payload, int)
            counts[payload] += 1
        else:
            if tuple(counts) != payload:
                return False
    return True


def construct_and_verify_witness(
    base_steps: Mapping[str, int],
    ledger: Sequence[StepLedgerEntry],
    reads: Sequence[ReadTraceEntry],
) -> bool:
    """Construct an explicit valid permutation pi via EDF matching and independently verify it.

    A `True` return is an unconditional certificate (via `verify_linearization_order`)
    that the history is linearizable, even at scales where factorial search is infeasible.
    """
    ok_pre, writes, checked_reads = _extract_checked_ops(base_steps, ledger, reads)
    if not ok_pre:
        return False
    if not checked_reads:
        perm = [(0, c, s, e) for c, s, e in sorted(writes, key=lambda item: (item[1], item[2]))]
        return verify_linearization_order(perm)

    num_codes = len(STEP_CODES)
    writes_by_code: list[list[tuple[int, int]]] = [[] for _ in range(num_codes)]
    for c, s, e in writes:
        writes_by_code[c].append((s, e))
    starts_by_code = [sorted(s for s, _ in ivs) for ivs in writes_by_code]
    by_end_by_code = [sorted(ivs, key=lambda iv: (iv[1], iv[0])) for ivs in writes_by_code]
    ends_by_code = [[e for _, e in ivs] for ivs in by_end_by_code]
    totals = [len(ivs) for ivs in writes_by_code]

    buckets_reads: dict[tuple[int, ...], list[tuple[int, int]]] = {}
    for s, e, vec in checked_reads:
        for c in range(num_codes):
            if vec[c] < 0 or vec[c] > totals[c]:
                return False
        buckets_reads.setdefault(vec, []).append((s, e))

    vecs = sorted(buckets_reads.keys(), key=lambda v: (sum(v), v))
    m = len(vecs)
    for i in range(m - 1):
        if any(a > b for a, b in zip(vecs[i], vecs[i + 1])):
            return False

    lower: list[int | None] = [None] * m
    upper: list[int] = [max(s for s, _ in buckets_reads[v]) for v in vecs]
    max_lower: list[int] = [min(e for _, e in buckets_reads[v]) for v in vecs]
    max_upper: list[int | None] = [None] * m

    for idx, vec in enumerate(vecs):
        lo: int | None = None
        hi: int | None = None
        for c in range(num_codes):
            cnt = vec[c]
            if cnt > 0:
                sv = starts_by_code[c][cnt - 1]
                lo = sv if lo is None or sv > lo else lo
            if cnt < totals[c]:
                ev = ends_by_code[c][cnt]
                hi = ev if hi is None or ev < hi else hi
        lower[idx] = lo
        max_upper[idx] = hi

    last_k = [[0] * num_codes for _ in range(m)]
    while True:
        for i in range(m):
            if lower[i] is not None:
                if lower[i] > max_lower[i]:
                    return False
                if lower[i] > upper[i]:
                    upper[i] = lower[i]
            if max_upper[i] is not None and upper[i] > max_upper[i]:
                return False
            if i + 1 < m:
                if lower[i + 1] is None or upper[i] > lower[i + 1]:
                    lower[i + 1] = upper[i]
        changed = False
        for q in range(m):
            for c in range(num_codes):
                k = bisect_left(ends_by_code[c], upper[q])
                if k == last_k[q][c]:
                    continue
                last_k[q][c] = k
                if k > vecs[q][c]:
                    return False
                sp = sorted(by_end_by_code[c][j][0] for j in range(k))
                for p in range(q, -1, -1):
                    delta = vecs[q][c] - vecs[p][c]
                    if k <= delta:
                        break
                    req = sp[k - delta - 1]
                    if lower[p] is None or req > lower[p]:
                        lower[p] = req
                        if req > max_lower[p]:
                            return False
                        changed = True
        if not changed:
            break

    # Finalize finite L_i values (only L_0 may be None when vecs[0] == zero).
    fin_lower: list[int] = [
        min(max_lower[i], upper[i]) if bound is None else bound
        for i, bound in enumerate(lower)
    ]

    # Glover EDF greedy assignment of writes to gaps 0..m per code.
    gap_writes: list[list[tuple[int, int, int, int]]] = [[] for _ in range(m + 1)]
    for c in range(num_codes):
        sorted_w = sorted(writes_by_code[c], key=lambda iv: (iv[0], iv[1]))
        ptr = 0
        heap: list[tuple[int, int]] = []
        for gap in range(m + 1):
            prev_v = 0 if gap == 0 else vecs[gap - 1][c]
            next_v = totals[c] if gap == m else vecs[gap][c]
            need = next_v - prev_v
            lo_cap = None if gap == 0 else upper[gap - 1]
            hi_cap = None if gap == m else fin_lower[gap]
            while ptr < len(sorted_w) and (hi_cap is None or sorted_w[ptr][0] <= hi_cap):
                s_w, e_w = sorted_w[ptr]
                heapq.heappush(heap, (e_w, s_w))
                ptr += 1
            for _ in range(need):
                if not heap:
                    return False
                e_w, s_w = heapq.heappop(heap)
                if lo_cap is not None and e_w < lo_cap:
                    return False
                tau = s_w if lo_cap is None or s_w >= lo_cap else lo_cap
                gap_writes[gap].append((tau, c, s_w, e_w))
        if ptr != len(sorted_w) or heap:
            return False

    # Assemble total order: gap_0, bucket_0, gap_1, bucket_1, ..., bucket_{m-1}, gap_m.
    perm: list[tuple[int, object, int, int]] = []
    for gap in range(m + 1):
        for _, c, s_w, e_w in sorted(gap_writes[gap], key=lambda item: item[0]):
            perm.append((0, c, s_w, e_w))
        if gap < m:
            vec = vecs[gap]
            lo_g = fin_lower[gap]
            bucket_ops = sorted(
                ((s_r if s_r >= lo_g else lo_g, s_r, e_r) for s_r, e_r in buckets_reads[vec]),
                key=lambda item: item[0],
            )
            for _, s_r, e_r in bucket_ops:
                perm.append((1, vec, s_r, e_r))

    return verify_linearization_order(perm)


def _valid_efficiency_doc(status: object = "best_effort") -> dict[str, object]:
    win = {
        "counts": {"operations": {}, "steps": {"first_pass": 1}},
        "reasons": {},
        "metrics": {
            "first_pass_rate": 1.0,
            "steps": {
                "total": 1,
                "evaluable": 1,
                "solved": 1,
                "first_pass": 1,
                "recovered": 0,
                "unresolved": 0,
                "abandoned": 0,
                "unknown": 0,
                "coverage": 1.0,
                "abandoned_share": 0.0,
                "unknown_share": 0.0,
                "first_pass_bounds": {"lower": 1.0, "upper": 1.0},
            },
        },
        "storage": {
            "status": status,
            "efficiency": {"fallback_writes": 0, "dropped": 0, "dropped_by_reason": {}},
            "reasons": {"fallback_writes": 0, "dropped": 0, "dropped_by_reason": {}},
        },
    }
    return {
        "build": "0.2.7-efficiency1",
        "utc_day": 20812,
        "last_7_days": win,
        "last_30_days": win,
    }


def _assert_audit_consistent(test: unittest.TestCase, audit: LinearizabilityAudit) -> None:
    expected_ok = (
        audit.lower_bound_violations == 0
        and audit.upper_bound_violations == 0
        and audit.monotonicity_violations == 0
        and audit.cross_window_violations == 0
    )
    test.assertEqual(audit.ok, expected_ok)


class TestHistoryConsistency(unittest.TestCase):
    def test_reference_oracle_matches_literal_permutations(self) -> None:
        base = zero_steps()
        samples = [
            # Astra counterexample (5 ops)
            ([(0, 1, 8), (0, 4, 5)], [(2, 3, (1,)), (6, 7, (1,)), (9, 10, (2,))]),
            # Touching boundary (linearizable)
            ([(0, 1, 8), (0, 3, 5)], [(2, 3, (1,)), (6, 7, (1,)), (9, 10, (2,))]),
            # Touching right boundary (linearizable)
            ([(0, 1, 8), (0, 4, 6)], [(2, 3, (1,)), (6, 7, (1,)), (9, 10, (2,))]),
            # Zero-duration coincident ops
            ([(0, 5, 5), (1, 5, 5)], [(5, 5, (1, 0)), (5, 5, (1, 1)), (5, 5, (0, 0))]),
            # Cross-code conflict
            ([(0, 10, 20), (1, 1, 5)], [(0, 30, (1, 0))]),
            # 2-code valid interleaving
            ([(0, 1, 5), (1, 2, 6), (0, 4, 8)], [(3, 4, (1, 0)), (5, 7, (1, 1)), (7, 9, (2, 1))]),
            # 2-code invalid ordering
            ([(0, 1, 2), (1, 3, 4), (0, 5, 6)], [(0, 10, (1, 1)), (0, 10, (2, 0))]),
        ]
        for writes, reads in samples:
            ledger = _make_ledger(writes)
            r_entries = _make_reads(reads, base)
            bf = brute_force_linearizable(base, ledger, r_entries)
            lit = literal_permutations_linearizable(base, ledger, r_entries)
            audit = check_linearizability(base, ledger, r_entries)
            self.assertEqual(bf, lit)
            self.assertEqual(audit.ok, lit)
            _assert_audit_consistent(self, audit)
            if lit:
                self.assertTrue(construct_and_verify_witness(base, ledger, r_entries))

    def test_astra_trapped_write_counterexample_and_boundaries(self) -> None:
        # Exact Astra scenario: two confirmed first_pass [1,8] and [4,5],
        # reads [2,3] and [6,7] both see 1, final [9,10] sees 2 -> IMPOSSIBLE.
        base = zero_steps()
        for code_idx, code_name in enumerate(STEP_CODES):
            with self.subTest(code=code_name):
                custom_base = {**zero_steps(), code_name: 7}
                vec1 = tuple(1 if i == code_idx else 0 for i in range(len(STEP_CODES)))
                vec2 = tuple(2 if i == code_idx else 0 for i in range(len(STEP_CODES)))
                writes = [(code_idx, 1, 8), (code_idx, 4, 5)]
                reads_with_final = [(2, 3, vec1), (6, 7, vec1), (9, 10, vec2)]
                reads_no_final = [(2, 3, vec1), (6, 7, vec1)]

                ledger = _make_ledger(writes)
                for reads in (reads_with_final, reads_no_final):
                    r_entries = _make_reads(reads, custom_base)
                    audit = check_linearizability(custom_base, ledger, r_entries)
                    self.assertFalse(audit.ok)
                    self.assertGreater(audit.monotonicity_violations, 0)
                    self.assertFalse(brute_force_linearizable(custom_base, ledger, r_entries))
                    _assert_audit_consistent(self, audit)

        # Boundary relaxations that MUST pass (and admit an explicit witness):
        for w2_iv, r2_cnt, label in (
            ((3, 5), 1, "touching_left_boundary"),
            ((4, 6), 1, "touching_right_boundary"),
            ((3, 6), 1, "touching_both_boundaries"),
            ((4, 5), 2, "second_read_observes_trapped_write"),
        ):
            with self.subTest(case=label):
                ledger = _make_ledger([(0, 1, 8), (0, w2_iv[0], w2_iv[1])])
                r_entries = _make_reads([(2, 3, (1,)), (6, 7, (r2_cnt,)), (9, 10, (2,))], base)
                audit = check_linearizability(base, ledger, r_entries)
                self.assertTrue(audit.ok)
                self.assertTrue(brute_force_linearizable(base, ledger, r_entries))
                self.assertTrue(construct_and_verify_witness(base, ledger, r_entries))
                _assert_audit_consistent(self, audit)

        # If [4,5] timed out (not CONFIRMED), observing 1, 1, 1 is linearizable.
        timeout_ledger = [
            StepLedgerEntry(0, "first_pass", 1, 8, Write.CONFIRMED),
            StepLedgerEntry(1, "first_pass", 4, 5, Write.LOCK_TIMEOUT),
        ]
        reads_111 = _make_reads([(2, 3, (1,)), (6, 7, (1,)), (9, 10, (1,))], base)
        audit_to = check_linearizability(base, timeout_ledger, reads_111)
        self.assertTrue(audit_to.ok)
        self.assertTrue(brute_force_linearizable(base, timeout_ledger, reads_111))

    def test_multi_hop_cascading_counterexamples_across_codes(self) -> None:
        base = zero_steps()

        # 2-round cross-code cascade that defeats a one-pass pairwise trapped-write check:
        # r3 forces w_B2=[20,21] before r2 (so r2 >= 20), which then traps w_A2=[10,11]
        # between r1 <= 5 and r2 >= 20, contradicting A(r1) == A(r2) == 1.
        writes_2r = [(0, 1, 100), (0, 10, 11), (1, 1, 100), (1, 20, 21)]
        reads_2r = [(2, 5, (1, 0)), (2, 100, (1, 1)), (25, 30, (2, 1))]
        ledger_2r = _make_ledger(writes_2r)
        r_entries_2r = _make_reads(reads_2r, base)
        audit_2r = check_linearizability(base, ledger_2r, r_entries_2r)
        self.assertFalse(audit_2r.ok)
        self.assertFalse(brute_force_linearizable(base, ledger_2r, r_entries_2r))
        _assert_audit_consistent(self, audit_2r)

        # Relax r1 end from 5 to 10 (touching w_A2 start=10) -> becomes linearizable!
        reads_2r_ok = [(2, 10, (1, 0)), (2, 100, (1, 1)), (25, 30, (2, 1))]
        r_entries_2r_ok = _make_reads(reads_2r_ok, base)
        audit_2r_ok = check_linearizability(base, ledger_2r, r_entries_2r_ok)
        self.assertTrue(audit_2r_ok.ok)
        self.assertTrue(brute_force_linearizable(base, ledger_2r, r_entries_2r_ok))
        self.assertTrue(construct_and_verify_witness(base, ledger_2r, r_entries_2r_ok))

        # 5-round cascade spanning all 5 STEP_CODES:
        # Code c in 0..4 has a wide write [1, 1000] and a narrow write [10*(c+1), 10*(c+1)+1].
        # Read 0: [2, 9] sees (1, 0, 0, 0, 0)
        # Read k (1..4): [2, 1000] sees 1 for codes 0..k and 0 for k+1..4
        # Read 5: [55, 60] sees (2, 1, 1, 1, 1) -> forces code 4's [50,51] before read 4 (>=50),
        # which forces code 3's [40,41] before read 3 (>=40), ..., down to code 0's [10,11]
        # before read 0 (>=10 > 9) -> IMPOSSIBLE!
        writes_5r = []
        for c in range(5):
            writes_5r.append((c, 1, 1000))
            writes_5r.append((c, 10 * (c + 1), 10 * (c + 1) + 1))
        reads_5r = [
            (2, 9, (1, 0, 0, 0, 0)),
            (2, 1000, (1, 1, 0, 0, 0)),
            (2, 1000, (1, 1, 1, 0, 0)),
            (2, 1000, (1, 1, 1, 1, 0)),
            (2, 1000, (1, 1, 1, 1, 1)),
            (55, 60, (2, 1, 1, 1, 1)),
        ]
        ledger_5r = _make_ledger(writes_5r)
        audit_5r = check_linearizability(base, ledger_5r, _make_reads(reads_5r, base))
        self.assertFalse(audit_5r.ok)
        _assert_audit_consistent(self, audit_5r)

        # Relax read 0's end from 9 to 10 -> linearizable with explicit witness!
        reads_5r_ok = [(2, 10, (1, 0, 0, 0, 0)), *reads_5r[1:]]
        r_entries_5r_ok = _make_reads(reads_5r_ok, base)
        audit_5r_ok = check_linearizability(base, ledger_5r, r_entries_5r_ok)
        self.assertTrue(audit_5r_ok.ok)
        self.assertTrue(construct_and_verify_witness(base, ledger_5r, r_entries_5r_ok))

        # Single-code Hall multi-gap overload: 3 narrow writes trapped across 2 adjacent gaps
        # whose combined increment is only 2.
        writes_hall = [(0, 0, 100), (0, 5, 6), (0, 8, 9), (0, 12, 13)]
        reads_hall = [(1, 2, (1,)), (7, 7, (2,)), (15, 16, (3,)), (20, 21, (4,))]
        ledger_hall = _make_ledger(writes_hall)
        r_entries_hall = _make_reads(reads_hall, base)
        audit_hall = check_linearizability(base, ledger_hall, r_entries_hall)
        self.assertFalse(audit_hall.ok)
        self.assertFalse(brute_force_linearizable(base, ledger_hall, r_entries_hall))
        _assert_audit_consistent(self, audit_hall)

    def test_exhaustive_small_space_1code_exact_match(self) -> None:
        """Exhaustively match `check_linearizability` against brute force over 66,315 histories."""
        base = zero_steps()
        ivs4 = [(s, e) for s in range(4) for e in range(s, 4)]
        ivs3 = [(s, e) for s in range(3) for e in range(s, 3)]

        spaces = [
            # 25,575 histories: 2 writes + 2 reads on T={0,1,2,3}
            (
                "1code_2W_2R_T4",
                list(itertools.combinations_with_replacement(ivs4, 2)),
                list(
                    itertools.combinations_with_replacement(
                        [(s, e, (v,)) for s, e in ivs4 for v in range(3)], 2
                    )
                ),
            ),
            # 16,800 histories: 3 writes + 2 reads on T={0,1,2}
            (
                "1code_3W_2R_T3",
                list(itertools.combinations_with_replacement(ivs3, 3)),
                list(
                    itertools.combinations_with_replacement(
                        [(s, e, (v,)) for s, e in ivs3 for v in range(4)], 2
                    )
                ),
            ),
            # 23,940 histories: 2 writes + 3 reads on T={0,1,2}
            (
                "1code_2W_3R_T3",
                list(itertools.combinations_with_replacement(ivs3, 2)),
                list(
                    itertools.combinations_with_replacement(
                        [(s, e, (v,)) for s, e in ivs3 for v in range(3)], 3
                    )
                ),
            ),
        ]

        total_checked = 0
        for label, write_combos, read_combos in spaces:
            with self.subTest(space=label):
                # Prebuild ReadTraceEntry objects once per unique read option to keep the loop fast.
                unique_reads = {r for rc in read_combos for r in rc}
                read_cache = {
                    (s, e, v): ReadTraceEntry(
                        0, 0, s, e, Read.READ_OK, _steps_from_vec(v), _steps_from_vec(v)
                    )
                    for s, e, v in unique_reads
                }
                for w_tup in write_combos:
                    ledger = _make_ledger([(0, s, e) for s, e in w_tup])
                    for r_tup in read_combos:
                        r_entries = [read_cache[r] for r in r_tup]
                        expected = brute_force_linearizable(base, ledger, r_entries)
                        audit = check_linearizability(base, ledger, r_entries)
                        total_checked += 1
                        if audit.ok != expected:
                            self.fail(
                                f"Mismatch in {label}: writes={w_tup}, reads={r_tup}, "
                                f"expected={expected}, got={audit}"
                            )
        self.assertEqual(total_checked, 66315)

    def test_exhaustive_small_space_multicode_and_dense_fuzz_exact_match(self) -> None:
        """Exhaustively verify 2-code small space + 15,000 dense 2/3/5-code histories."""
        base = zero_steps()
        ivs3 = [(s, e) for s in range(3) for e in range(s, 3)]

        # 1) Exhaustive 2-code: 1 write of code 0 + 1 write of code 1 + 2 reads on T={0,1,2}.
        # 6 * 6 * C(6*4 + 1, 2) = 36 * 300 = 10,800 histories.
        r2_opts = [(s, e, (v0, v1)) for s, e in ivs3 for v0 in range(2) for v1 in range(2)]
        read_cache = {
            (s, e, v): ReadTraceEntry(
                0, 0, s, e, Read.READ_OK, _steps_from_vec(v), _steps_from_vec(v)
            )
            for s, e, v in r2_opts
        }
        r2_pairs = list(itertools.combinations_with_replacement(r2_opts, 2))
        exhaustive_2c = 0
        for w0 in ivs3:
            for w1 in ivs3:
                ledger = _make_ledger([(0, w0[0], w0[1]), (1, w1[0], w1[1])])
                for r_a, r_b in r2_pairs:
                    r_entries = [read_cache[r_a], read_cache[r_b]]
                    expected = brute_force_linearizable(base, ledger, r_entries)
                    audit = check_linearizability(base, ledger, r_entries)
                    exhaustive_2c += 1
                    if audit.ok != expected:
                        self.fail(
                            f"2-code mismatch: w0={w0}, w1={w1}, reads={(r_a, r_b)}, "
                            f"expected={expected}, got={audit}"
                        )
        self.assertEqual(exhaustive_2c, 10800)

        # 1b) Exhaustive 2-code: 2 writes of code 0 + 1 write of code 1 + 2 reads on T={0,1,2}.
        # C(6+1, 2) * 6 * C(6*6 + 1, 2) = 21 * 6 * 666 = 83,916 histories.
        w0_pairs = list(itertools.combinations_with_replacement(ivs3, 2))
        r2b_opts = [(s, e, (v0, v1)) for s, e in ivs3 for v0 in range(3) for v1 in range(2)]
        read_cache_2b = {
            (s, e, v): ReadTraceEntry(
                0, 0, s, e, Read.READ_OK, _steps_from_vec(v), _steps_from_vec(v)
            )
            for s, e, v in r2b_opts
        }
        r2b_pairs = list(itertools.combinations_with_replacement(r2b_opts, 2))
        exhaustive_2c_b = 0
        for w0a, w0b in w0_pairs:
            for w1 in ivs3:
                ledger = _make_ledger(
                    [(0, w0a[0], w0a[1]), (0, w0b[0], w0b[1]), (1, w1[0], w1[1])]
                )
                for r_a, r_b in r2b_pairs:
                    r_entries = [read_cache_2b[r_a], read_cache_2b[r_b]]
                    expected = brute_force_linearizable(base, ledger, r_entries)
                    audit = check_linearizability(base, ledger, r_entries)
                    exhaustive_2c_b += 1
                    if audit.ok != expected:
                        self.fail(
                            f"2-code (2W0+1W1) mismatch: w0={(w0a, w0b)}, w1={w1}, "
                            f"reads={(r_a, r_b)}, expected={expected}, got={audit}"
                        )
        self.assertEqual(exhaustive_2c_b, 83916)

        # 2) Deterministic dense multi-code histories (2, 3, and 5 codes; 2..5 writes; 2..4 reads)
        # heavily weighted toward chain-ordered read vectors where subtle bugs hide.
        rng = random.Random(20261225)
        for trial in range(15000):
            num_codes = rng.choice((2, 3, 5))
            horizon = rng.choice((3, 4, 5, 6, 8))
            num_writes = rng.randint(2, 5)
            num_reads = rng.randint(2, 4) if num_writes <= 4 else rng.randint(2, 3)

            writes = []
            totals = [0] * num_codes
            for _ in range(num_writes):
                c = rng.randrange(num_codes)
                a, b = rng.randrange(horizon), rng.randrange(horizon)
                if a > b:
                    a, b = b, a
                writes.append((c, a, b))
                totals[c] += 1

            reads = []
            cur = [0] * num_codes
            for _ in range(num_reads):
                if rng.random() < 0.85:
                    for c in range(num_codes):
                        if cur[c] < totals[c]:
                            cur[c] = rng.randint(cur[c], totals[c])
                    vec = tuple(cur)
                else:
                    vec = tuple(rng.randint(0, totals[c]) for c in range(num_codes))
                a, b = rng.randrange(horizon), rng.randrange(horizon)
                if a > b:
                    a, b = b, a
                reads.append((a, b, vec))

            ledger = _make_ledger(writes)
            r_entries = _make_reads(reads, base)
            expected = brute_force_linearizable(base, ledger, r_entries)
            audit = check_linearizability(base, ledger, r_entries)
            if audit.ok != expected:
                self.fail(
                    f"Multi-code fuzz mismatch on trial {trial}: "
                    f"writes={writes}, reads={reads}, expected={expected}, got={audit}"
                )
            _assert_audit_consistent(self, audit)

    def test_edge_cases_and_audit_contract(self) -> None:
        base = zero_steps()

        # Empty ledger & reads
        audit_empty = check_linearizability(base, [], [])
        self.assertTrue(audit_empty.ok)
        self.assertEqual(audit_empty.reads_checked, 0)

        # Writes only, no reads
        audit_w_only = check_linearizability(base, _make_ledger([(0, 10, 20), (1, 1, 5)]), [])
        self.assertTrue(audit_w_only.ok)
        self.assertEqual(audit_w_only.reads_checked, 0)

        # Reads only (observing 0 across disjoint times), no writes
        audit_r_only = check_linearizability(
            base, [], _make_reads([(1, 2, (0,)), (100, 200, (0,))], base)
        )
        self.assertTrue(audit_r_only.ok)
        self.assertEqual(audit_r_only.reads_checked, 2)

        # Negative timestamps and large 64-bit timestamps
        for offset in (-1000, 10**18):
            ledger = _make_ledger([(0, offset + 1, offset + 8), (0, offset + 4, offset + 5)])
            bad_reads = _make_reads(
                [(offset + 2, offset + 3, (1,)), (offset + 6, offset + 7, (1,))], base
            )
            good_reads = _make_reads(
                [(offset + 2, offset + 3, (1,)), (offset + 6, offset + 7, (2,))], base
            )
            self.assertFalse(check_linearizability(base, ledger, bad_reads).ok)
            self.assertTrue(check_linearizability(base, ledger, good_reads).ok)

        # Inverted write interval t_start_ns > t_end_ns
        inv_w = check_linearizability(base, _make_ledger([(0, 10, 5)]), [])
        self.assertFalse(inv_w.ok)
        self.assertGreater(inv_w.monotonicity_violations, 0)
        _assert_audit_consistent(self, inv_w)

        # Inverted read interval r_start_ns > r_end_ns
        inv_r = check_linearizability(base, [], _make_reads([(10, 5, (0,))], base))
        self.assertFalse(inv_r.ok)
        self.assertGreater(inv_r.monotonicity_violations, 0)
        _assert_audit_consistent(self, inv_r)

        # Cross-window mismatch
        mismatch_read = ReadTraceEntry(
            0, 0, 1, 2, Read.READ_OK, _steps_from_vec((1,)), _steps_from_vec((0,))
        )
        cw = check_linearizability(base, _make_ledger([(0, 0, 3)]), [mismatch_read])
        self.assertFalse(cw.ok)
        self.assertEqual(cw.cross_window_violations, 1)
        _assert_audit_consistent(self, cw)

        # Out-of-range counts (below base and above total confirmed writes)
        high_base = {**zero_steps(), "first_pass": 5}
        neg_seen = ReadTraceEntry(
            0, 0, 1, 2, Read.READ_OK, {**zero_steps(), "first_pass": 4}, {**zero_steps(), "first_pass": 4}
        )
        audit_neg = check_linearizability(high_base, [], [neg_seen])
        self.assertFalse(audit_neg.ok)
        self.assertEqual(audit_neg.lower_bound_violations, 1)
        _assert_audit_consistent(self, audit_neg)

        over_seen = _make_reads([(1, 2, (2,))], base)
        audit_over = check_linearizability(base, _make_ledger([(0, 0, 3)]), over_seen)
        self.assertFalse(audit_over.ok)
        self.assertEqual(audit_over.upper_bound_violations, 1)
        _assert_audit_consistent(self, audit_over)

        # Incomparable multi-code vectors
        incomp = check_linearizability(
            base,
            _make_ledger([(0, 1, 10), (1, 1, 10)]),
            _make_reads([(2, 8, (1, 0)), (2, 8, (0, 1))], base),
        )
        self.assertFalse(incomp.ok)
        self.assertGreater(incomp.monotonicity_violations, 0)
        _assert_audit_consistent(self, incomp)

        # A timeout has no snapshot. A reported success must have both windows.
        ignored = [ReadTraceEntry(0, 0, 1, 2, Read.READ_LOCK_TIMEOUT, None, None)]
        audit_ign = check_linearizability(base, _make_ledger([(0, 1, 2)]), ignored)
        self.assertTrue(audit_ign.ok)
        self.assertEqual(audit_ign.reads_checked, 0)

    def test_success_without_evidence_is_not_a_valid_snapshot(self) -> None:
        base = zero_steps()
        for week, month in ((None, None), (None, base), (base, None), ({}, {}),
                            (base, {**base, "first_pass": False})):
            with self.subTest(week=week, month=month):
                read = ReadTraceEntry(1, 0, 3, 4, Read.READ_OK, week, month)
                self.assertFalse(check_linearizability(base, [], [read]).ok)
                self.assertFalse(brute_force_linearizable(base, [], [read]))
        unknown = StepLedgerEntry(0, "unsupported", 1, 2, Write.CONFIRMED)
        self.assertFalse(check_linearizability(base, [unknown], []).ok)
        self.assertFalse(brute_force_linearizable(base, [unknown], []))

    def test_large_history_polynomial_performance_and_witness(self) -> None:
        """Verify polynomial speed (no factorial blowup) and witness validity at N=250 writes."""
        base = zero_steps()
        rng = random.Random(777)

        # Synthesize a true concurrent history from a ground-truth linearization of 250 writes + 120 reads.
        num_writes = 250
        num_reads = 120
        events: list[tuple[int, int]] = []  # (tau, kind: 0..4 write code or -1 read)
        for i in range(num_writes):
            events.append((rng.randrange(10000), i % len(STEP_CODES)))
        for _ in range(num_reads):
            events.append((rng.randrange(10000), -1))
        events.sort(key=lambda item: item[0])

        cur = [0] * len(STEP_CODES)
        writes: list[tuple[int, int, int]] = []
        reads: list[tuple[int, int, tuple[int, ...]]] = []
        for tau, kind in events:
            lo = tau - rng.randint(0, 400)
            hi = tau + rng.randint(0, 400)
            if kind >= 0:
                cur[kind] += 1
                writes.append((kind, lo, hi))
            else:
                reads.append((lo, hi, tuple(cur)))

        ledger = _make_ledger(writes)
        r_entries = _make_reads(reads, base)

        t0 = time.monotonic()
        audit = check_linearizability(base, ledger, r_entries)
        elapsed = time.monotonic() - t0
        self.assertTrue(audit.ok)
        self.assertLess(elapsed, 2.0)
        self.assertTrue(construct_and_verify_witness(base, ledger, r_entries))

        # Inject a 20-hop cross-code cascade (40 writes + 21 reads) -> infeasible in milliseconds.
        hops = 20
        casc_writes: list[tuple[int, int, int]] = []
        casc_reads: list[tuple[int, int, tuple[int, ...]]] = []
        base_vec = [0] * len(STEP_CODES)
        for step in range(hops):
            c = step % len(STEP_CODES)
            casc_writes.append((c, 0, 100000))
            casc_writes.append((c, 10 * (step + 1), 10 * (step + 1) + 1))
            base_vec[c] += 1
            if step == 0:
                casc_reads.append((1, 9, tuple(base_vec)))
            else:
                casc_reads.append((1, 100000, tuple(base_vec)))
        final_vec = list(base_vec)
        final_vec[0] += 1
        casc_reads.append((10 * hops + 5, 10 * hops + 10, tuple(final_vec)))

        t1 = time.monotonic()
        casc_audit = check_linearizability(base, _make_ledger(casc_writes), _make_reads(casc_reads, base))
        casc_elapsed = time.monotonic() - t1
        self.assertFalse(casc_audit.ok)
        self.assertLess(casc_elapsed, 1.0)
        _assert_audit_consistent(self, casc_audit)

        # Relax read 0's end from 9 to 10 -> becomes feasible and passes independent witness check!
        casc_reads_ok = [(1, 10, casc_reads[0][2]), *casc_reads[1:]]
        casc_audit_ok = check_linearizability(
            base, _make_ledger(casc_writes), _make_reads(casc_reads_ok, base)
        )
        self.assertTrue(casc_audit_ok.ok)
        self.assertTrue(
            construct_and_verify_witness(base, _make_ledger(casc_writes), _make_reads(casc_reads_ok, base))
        )

    def test_storage_status_strict_string_type_regression(self) -> None:
        """`storage.status` must be strictly `str` before set lookup (no TypeError on `[]`/`{}`)."""
        for valid_status in ("best_effort", "degraded"):
            with self.subTest(valid_status=valid_status):
                raw = (json.dumps(_valid_efficiency_doc(valid_status)) + "\n").encode("utf-8")
                snap = parse_efficiency_snapshot(raw)
                self.assertIsNotNone(snap)
                assert snap is not None
                self.assertEqual(snap.last_7_days.storage_status, valid_status)

        bad_statuses: tuple[object, ...] = (
            [],
            {},
            ["best_effort"],
            {"status": "best_effort"},
            None,
            True,
            False,
            0,
            1,
            1.5,
            "",
            "unknown",
            "BEST_EFFORT",
        )
        for bad_status in bad_statuses:
            with self.subTest(bad_status=bad_status):
                raw = (json.dumps(_valid_efficiency_doc(bad_status)) + "\n").encode("utf-8")
                self.assertIsNone(parse_efficiency_snapshot(raw))
                outcome, snap = classify_efficiency_response(0, raw, b"")
                self.assertEqual(outcome, Read.INVALID_JSON_OR_SCHEMA)
                self.assertIsNone(snap)


if __name__ == "__main__":
    unittest.main()
