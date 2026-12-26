"""Local deterministic verifiable conditions for 4-stage fact-gap observation.

Only built-in tests can be declared. They run on caller-supplied surfaces
in memory. Invalid declarations return closed codes without chaining errors.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import re
import warnings
from typing import Callable, Sequence

if __package__:
    from .fact_schema import Refusal, require
else:
    from fact_schema import Refusal, require  # type: ignore[no-redef]


_MAX_NEEDLE_BYTES = 16 * 1024
_MAX_CONDITIONS_PER_COMBINATOR = 64


def _validate_text_no_surrogates(value: str, code: str = "invalid_condition") -> str:
    require(type(value) is str and len(value) > 0, code)
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError:
        encoded = b""
    require(bool(encoded), code)
    require(len(encoded) <= _MAX_NEEDLE_BYTES, code)
    return value


def _normalize_needle(value: str | bytes, code: str = "invalid_condition") -> str:
    if type(value) is str:
        return _validate_text_no_surrogates(value, code)
    if type(value) is bytes:
        require(0 < len(value) <= _MAX_NEEDLE_BYTES, code)
        try:
            decoded = value.decode("utf-8")
        except UnicodeDecodeError:
            decoded = ""
        return _validate_text_no_surrogates(decoded, code)
    raise Refusal(code)


def _decode_stage_bytes(data: bytes) -> str:
    # Surrogateescape is lossless and maps invalid UTF-8 bytes to U+DC80..U+DCFF,
    # which can never match any validated UTF-8 needle or pattern.
    return data.decode("utf-8", errors="surrogateescape")


def _normalize_payload(payload: bytes | str) -> tuple[bytes, str]:
    if type(payload) is bytes:
        return payload, _decode_stage_bytes(payload)
    if type(payload) is str:
        try:
            raw = payload.encode("utf-8", errors="surrogateescape")
        except UnicodeEncodeError:
            raw = None
        if raw is None:
            raise Refusal("invalid_payload")
        return raw, payload
    raise Refusal("invalid_payload")


def _is_token_char(ch: str) -> bool:
    # Lone surrogates from invalid bytes are never token characters.
    code = ord(ch)
    if 0xDC80 <= code <= 0xDCFF:
        return False
    return ch.isalnum() or ch == "_"


def _whole_word_contains(haystack: str, needle: str, *, case_sensitive: bool) -> bool:
    h = haystack if case_sensitive else haystack.casefold()
    n = needle if case_sensitive else needle.casefold()
    n_len = len(n)
    if n_len == 0:
        return False
    start = 0
    h_len = len(h)
    while True:
        pos = h.find(n, start)
        if pos == -1:
            return False
        left_ok = pos == 0 or not _is_token_char(h[pos - 1])
        end = pos + n_len
        right_ok = end == h_len or not _is_token_char(h[end])
        # Also block numeric/path/date gluing like 01 inside 2026-01-15, 1.01, /01/ when
        # needle is purely ASCII digits (matching Broxy `log facts` key boundary hygiene).
        if left_ok and right_ok and n.isascii() and n.isdigit():
            if pos > 0 and h[pos - 1] in ("-", ":", ".", "/"):
                left_ok = False
            if end < h_len and h[end] in ("-", ":", ".", "/"):
                right_ok = False
        if left_ok and right_ok:
            return True
        start = pos + 1


def _kv_match(haystack: str, key: str, value: str, *, case_sensitive: bool) -> bool:
    flags = 0 if case_sensitive else re.IGNORECASE
    ek = re.escape(key)
    ev = re.escape(value)
    # Match plain `key=value`, `key: value`, `key="value"`, `key: "value"`,
    # and JSON `"key": "value"` / `"key": value` with strict token boundaries.
    plain_pat = re.compile(
        rf"(?<!\w){ek}\s*[:=]\s*\"?{ev}\"?(?!\w|\.[0-9])",
        flags,
    )
    if plain_pat.search(haystack) is not None:
        return True
    json_key = re.escape(json.dumps(key, ensure_ascii=False))
    json_val_str = re.escape(json.dumps(value, ensure_ascii=False))
    json_pat = re.compile(
        rf"{json_key}\s*:\s*(?:{json_val_str}|{ev}(?!\w|\.[0-9]))",
        flags,
    )
    return json_pat.search(haystack) is not None


@dataclass(frozen=True)
class StageEvaluation:
    """Result of evaluating one FactCondition against one local stage payload."""

    state: str  # "present" | "absent" | "unknown"
    error: bool = False
    incomplete_capture: bool = False

    def __repr__(self) -> str:
        return (
            f"<StageEvaluation:{self.state}"
            f" error={self.error} incomplete={self.incomplete_capture}>"
        )


_FACTORY = object()


@dataclass(frozen=True, slots=True, init=False, repr=False, eq=False)
class FactCondition:
    """Immutable, privacy-safe local verifiable condition declared BEFORE the first call.

    The exact same `evidence` evaluator is always applied to `source`,
    `broxy_first`, and `client_visible` to detect conflicting evidence.
    An optional separate `answer` evaluator may be declared upfront for
    `final_answer` (for example when logs contain `proof k07 value=cobalt` and
    the final answer only states `cobalt`).
    """

    _kind: str
    _verifiable: bool
    _evidence_fn: Callable[[bytes, str], bool] | None
    _answer_fn: Callable[[bytes, str], bool] | None

    def __init_subclass__(cls, **kwargs):
        raise TypeError("closed_conditions")

    def __init__(
        self,
        factory,
        *,
        kind: str,
        verifiable: bool,
        evidence_fn: Callable[[bytes, str], bool] | None,
        answer_fn: Callable[[bytes, str], bool] | None = None,
    ) -> None:
        if factory is not _FACTORY:
            raise TypeError("closed_conditions")
        object.__setattr__(self, "_kind", kind)
        object.__setattr__(self, "_verifiable", verifiable)
        object.__setattr__(self, "_evidence_fn", evidence_fn)
        object.__setattr__(self, "_answer_fn", answer_fn if answer_fn is not None else evidence_fn)

    def __repr__(self) -> str:
        return f"<FactCondition:{self._kind}>"

    __str__ = __repr__

    @property
    def kind(self) -> str:
        return self._kind

    @property
    def is_verifiable(self) -> bool:
        return self._verifiable

    def evaluate_evidence(
        self,
        payload: bytes | str | None,
        *,
        complete: bool = True,
    ) -> StageEvaluation:
        """Evaluate on `source`, `broxy_first`, or `client_visible` without retaining payload."""
        return self._eval_with(self._evidence_fn, payload, complete=complete)

    def evaluate_answer(
        self,
        payload: bytes | str | None,
        *,
        complete: bool = True,
    ) -> StageEvaluation:
        """Evaluate on `final_answer` without retaining payload."""
        return self._eval_with(self._answer_fn, payload, complete=complete)

    def _eval_with(
        self,
        fn: Callable[[bytes, str], bool] | None,
        payload: bytes | str | None,
        *,
        complete: bool,
    ) -> StageEvaluation:
        require(type(complete) is bool, "invalid_payload")
        if not self._verifiable or fn is None:
            return StageEvaluation(state="unknown")
        if payload is None:
            return StageEvaluation(state="unknown", incomplete_capture=not complete)
        raw, text = _normalize_payload(payload)
        if not complete:
            # Fail closed on incomplete observer capture: neither presence nor
            # absence is universally sound across arbitrary predicates (e.g.
            # negated or exact-count checks) when observer capture truncated.
            return StageEvaluation(state="unknown", incomplete_capture=True)
        try:
            res = fn(raw, text)
        except Exception:
            return StageEvaluation(state="unknown", error=True)
        if type(res) is not bool:
            return StageEvaluation(state="unknown", error=True)
        return StageEvaluation(state="present" if res else "absent")

    @classmethod
    def literal(
        cls,
        needle: str | bytes,
        *,
        case_sensitive: bool = True,
        whole_word: bool = False,
    ) -> FactCondition:
        require(type(case_sensitive) is bool and type(whole_word) is bool, "invalid_condition")
        norm = _normalize_needle(needle)
        norm_cf = norm.casefold()

        def _check(_raw: bytes, text: str) -> bool:
            if whole_word:
                return _whole_word_contains(text, norm, case_sensitive=case_sensitive)
            if case_sensitive:
                return norm in text
            return norm_cf in text.casefold()

        return cls(_FACTORY, kind="literal", verifiable=True, evidence_fn=_check)

    @classmethod
    def all_literals(
        cls,
        *needles: str | bytes,
        case_sensitive: bool = True,
        whole_word: bool = False,
    ) -> FactCondition:
        require(1 <= len(needles) <= _MAX_CONDITIONS_PER_COMBINATOR, "invalid_condition")
        subs = tuple(
            cls.literal(n, case_sensitive=case_sensitive, whole_word=whole_word)
            for n in needles
        )
        return cls.all_of(*subs)

    @classmethod
    def any_literal(
        cls,
        *needles: str | bytes,
        case_sensitive: bool = True,
        whole_word: bool = False,
    ) -> FactCondition:
        require(1 <= len(needles) <= _MAX_CONDITIONS_PER_COMBINATOR, "invalid_condition")
        subs = tuple(
            cls.literal(n, case_sensitive=case_sensitive, whole_word=whole_word)
            for n in needles
        )
        return cls.any_of(*subs)

    @classmethod
    def key_value(
        cls,
        key: str,
        value: str,
        *,
        case_sensitive: bool = True,
    ) -> FactCondition:
        require(type(case_sensitive) is bool, "invalid_condition")
        k = _validate_text_no_surrogates(key)
        v = _validate_text_no_surrogates(value)

        def _check(_raw: bytes, text: str) -> bool:
            return _kv_match(text, k, v, case_sensitive=case_sensitive)

        return cls(_FACTORY, kind="key_value", verifiable=True, evidence_fn=_check)

    @classmethod
    def _compile(cls, pattern: str, flags: int) -> re.Pattern[str]:
        pat_str = _validate_text_no_surrogates(pattern)
        # DEBUG writes the pattern to stdout, including literal character codes.
        allowed = int(re.IGNORECASE | re.MULTILINE | re.DOTALL | re.ASCII)
        require(type(flags) is int and flags & ~allowed == 0, "invalid_condition")
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("error")
                compiled = re.compile(pat_str, flags)
        except (re.error, ValueError, OverflowError, RecursionError, Warning):
            compiled = None
        if compiled is None:
            raise Refusal("invalid_condition")
        return compiled

    @classmethod
    def unique_record(cls, selector: str, value: str) -> FactCondition:
        """Exactly one matching record, whose captured field equals value."""
        rows = cls._compile(selector, int(re.MULTILINE))
        require(rows.groups == 1, "invalid_condition")
        expected = _validate_text_no_surrogates(value)

        def _check(_raw: bytes, text: str) -> bool:
            matches = rows.finditer(text)
            row = next(matches, None)
            return (row is not None and row.group(1) == expected
                    and next(matches, None) is None)

        return cls(_FACTORY, kind="unique_record", verifiable=True, evidence_fn=_check)

    @classmethod
    def regex(cls, pattern: str, *, flags: int = 0) -> FactCondition:
        compiled = cls._compile(pattern, flags)

        def _check(_raw: bytes, text: str) -> bool:
            return compiled.search(text) is not None

        return cls(_FACTORY, kind="regex", verifiable=True, evidence_fn=_check)

    @classmethod
    def path_fact(
        cls,
        rel_path: str,
        *,
        roots: Sequence[str] = (),
        line: int | None = None,
    ) -> FactCondition:
        """Match a repo/home path symmetrically across raw source and Broxy $REPO/$HOME aliases."""
        rel = _validate_text_no_surrogates(rel_path).lstrip("/")
        require(bool(rel), "invalid_condition")
        if line is not None:
            require(type(line) is int and not isinstance(line, bool) and line >= 1, "invalid_condition")
        require(
            isinstance(roots, Sequence) and not isinstance(roots, (str, bytes, bytearray)),
            "invalid_condition",
        )
        suffix = f":{line}" if line is not None else ""
        candidates: list[str] = [
            f"{rel}{suffix}",
            f"$REPO/{rel}{suffix}",
            f"$HOME/{rel}{suffix}",
        ]
        for root in roots:
            cleaned = _validate_text_no_surrogates(root).rstrip("/")
            if cleaned:
                candidates.append(f"{cleaned}/{rel}{suffix}")
        paths = "|".join(re.escape(c) for c in dict.fromkeys(candidates))
        pattern = re.compile(rf"(?<![\w./$-])(?:{paths})(?![\w./-])")

        def _check(_raw: bytes, text: str) -> bool:
            return pattern.search(text) is not None

        return cls(_FACTORY, kind="path_fact", verifiable=True, evidence_fn=_check)

    @classmethod
    def all_of(cls, *conditions: FactCondition) -> FactCondition:
        require(1 <= len(conditions) <= _MAX_CONDITIONS_PER_COMBINATOR, "invalid_condition")
        for c in conditions:
            require(isinstance(c, FactCondition) and c.is_verifiable, "invalid_condition")
        ev_fns = tuple(c._evidence_fn for c in conditions)
        ans_fns = tuple(c._answer_fn for c in conditions)

        def _ev(raw: bytes, text: str) -> bool:
            for fn in ev_fns:
                assert fn is not None
                res = fn(raw, text)
                if type(res) is not bool:
                    raise TypeError("non-bool")
                if not res:
                    return False
            return True

        def _ans(raw: bytes, text: str) -> bool:
            for fn in ans_fns:
                assert fn is not None
                res = fn(raw, text)
                if type(res) is not bool:
                    raise TypeError("non-bool")
                if not res:
                    return False
            return True

        return cls(_FACTORY, kind="all_of", verifiable=True, evidence_fn=_ev, answer_fn=_ans)

    @classmethod
    def any_of(cls, *conditions: FactCondition) -> FactCondition:
        require(1 <= len(conditions) <= _MAX_CONDITIONS_PER_COMBINATOR, "invalid_condition")
        for c in conditions:
            require(isinstance(c, FactCondition) and c.is_verifiable, "invalid_condition")
        ev_fns = tuple(c._evidence_fn for c in conditions)
        ans_fns = tuple(c._answer_fn for c in conditions)

        def _ev(raw: bytes, text: str) -> bool:
            for fn in ev_fns:
                assert fn is not None
                res = fn(raw, text)
                if type(res) is not bool:
                    raise TypeError("non-bool")
                if res:
                    return True
            return False

        def _ans(raw: bytes, text: str) -> bool:
            for fn in ans_fns:
                assert fn is not None
                res = fn(raw, text)
                if type(res) is not bool:
                    raise TypeError("non-bool")
                if res:
                    return True
            return False

        return cls(_FACTORY, kind="any_of", verifiable=True, evidence_fn=_ev, answer_fn=_ans)

    @classmethod
    def negate(cls, condition: FactCondition) -> FactCondition:
        require(isinstance(condition, FactCondition) and condition.is_verifiable, "invalid_condition")
        ev_fn = condition._evidence_fn
        ans_fn = condition._answer_fn
        assert ev_fn is not None and ans_fn is not None

        def _ev(raw: bytes, text: str) -> bool:
            res = ev_fn(raw, text)
            if type(res) is not bool:
                raise TypeError("non-bool")
            return not res

        def _ans(raw: bytes, text: str) -> bool:
            res = ans_fn(raw, text)
            if type(res) is not bool:
                raise TypeError("non-bool")
            return not res

        return cls(_FACTORY, kind="negate", verifiable=True, evidence_fn=_ev, answer_fn=_ans)

    @classmethod
    def for_stages(
        cls,
        *,
        evidence: FactCondition,
        answer: FactCondition,
    ) -> FactCondition:
        """Use one monotone evidence predicate on source/broxy/client and a separate answer predicate."""
        require(
            isinstance(evidence, FactCondition)
            and evidence.is_verifiable
            and isinstance(answer, FactCondition)
            and answer.is_verifiable,
            "invalid_condition",
        )
        return cls(
            _FACTORY, kind="for_stages",
            verifiable=True,
            evidence_fn=evidence._evidence_fn,
            answer_fn=answer._answer_fn,
        )

    @classmethod
    def unverifiable(cls) -> FactCondition:
        """Explicitly mark a question that cannot be verified locally (always `unknown`)."""
        return cls(_FACTORY, kind="unverifiable", verifiable=False, evidence_fn=None)
