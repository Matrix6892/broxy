"""Exact PyTorch/NumPy replica of Rust `broxy-gate2d` structured Viterbi decoding pipeline.

Implements bit/span-exact parity with:
- `crates/broxy-proxy/src/domain/gate2_proto.rs`: `armored_ranges`
- `crates/broxy-ru-pii/src/domain/orthography.rs` + `homoglyph.rs`: `normalize` + `original`
- `crates/broxy-gate2d/src/domain/window.rs`: `chunks`, `project_with`, `merge_with`
- `crates/broxy-gate2d/src/domain/tag.rs`: `content_offsets`, `regions`, `trailing_preposition`
- `crates/broxy-gate2d/src/domain/adjudicate.rs`: `viterbi` (-0.75 B-* opening cost), `strictest`

Zero `assert` statements: all invariant violations raise explicit `ValueError` so `python3 -O`
never weakens validation.
"""
from __future__ import annotations

import bisect
from dataclasses import dataclass
from typing import Callable, Sequence

import numpy as np
import torch

CLASSES = ("outside", "person", "address", "patient", "employee", "commercial_secret")
LABELS: tuple[str | None, ...] = (None, "person", "address", "patient", "employee", "commercial_secret")
KIND_RANK: dict[str, int] = {
    "person": 0,
    "address": 1,
    "employee": 2,
    "commercial_secret": 3,
    "patient": 4,
}
B_OPENING_COST = np.float32(0.75)

# Matches `crates/broxy-ru-pii/src/domain/homoglyph.rs`
INVISIBLE_CHARS = frozenset({"\u200b", "\u200c", "\u200d", "\u2060", "\ufeff", "\u00ad"})
CONFUSABLE_TO_CYRILLIC: dict[str, str] = {
    "A": "А", "B": "В", "C": "С", "E": "Е", "H": "Н", "K": "К",
    "M": "М", "O": "О", "P": "Р", "T": "Т", "X": "Х",
    "a": "а", "c": "с", "e": "е", "o": "о", "p": "р", "x": "х", "y": "у",
}

# Matches `crates/broxy-ru-pii/src/domain/types.rs` (`from_semantic_tag` + `ref_kind`)
SEMANTIC_TAG_TO_REF_TAG: dict[str, str] = {
    "ИНН-ФЛ": "pii", "СНИЛС": "pii", "Паспорт-РФ": "pii", "КодПодр": "pii",
    "Телефон-РФ": "pii", "Кадастр": "pii", "ФизЛицо": "pii", "Сотрудник": "pii",
    "Адрес": "pii", "ДатаРожд": "pii", "Документ": "pii", "Сеть": "pii",
    "ИНН-ЮЛ": "org", "ОГРН": "org", "ОГРНИП": "org", "КПП": "org",
    "ООО": "org", "АО": "org", "ИП": "org", "Организация": "org",
    "Пациент": "patient", "ОМС": "patient",
    "БИК": "account", "Р/С": "account", "К/С": "account",
    "Карта-МИР": "account", "Карта-Visa": "account", "Карта-MC": "account",
}
ALIAS_PREFIXES = frozenset({"O", "I", "P", "M", "A", "H"})
MAX_SEMANTIC_TOKEN_BYTES = 128
MAX_HANDLE_BYTES = 128
TRAILING_PREPS = frozenset({"до", "из", "по", "от", "для", "при", "после", "без"})
PATRONYMIC_SUFFIXES = ("ович", "евич", "овна", "евна", "ична")


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise ValueError(msg)


@dataclass(frozen=True)
class Hit:
    substring: str
    kind: str


@dataclass(frozen=True)
class CharSpan:
    norm_start: int
    norm_end: int
    orig_start: int
    orig_end: int


def strictest(left: str, right: str) -> str:
    return left if KIND_RANK[left] >= KIND_RANK[right] else right


def combine_kinds(left: str, right: str) -> str:
    if left in ("person", "address"):
        return right
    if right in ("person", "address"):
        return left
    if left == right:
        return left
    raise ValueError("conflicting context classes")


def _utf8_char_boundary(raw: bytes, idx: int) -> bool:
    if idx == 0 or idx == len(raw):
        return True
    if idx < 0 or idx > len(raw):
        return False
    return (raw[idx] & 0xC0) != 0x80


def _ceil_char_boundary(raw: bytes, idx: int) -> int:
    n = len(raw)
    if idx >= n:
        return n
    pos = max(0, idx)
    while pos < n and (raw[pos] & 0xC0) == 0x80:
        pos += 1
    return pos


def _floor_char_boundary(raw: bytes, idx: int) -> int:
    n = len(raw)
    if idx >= n:
        return n
    pos = max(0, idx)
    while pos > 0 and (raw[pos] & 0xC0) == 0x80:
        pos -= 1
    return pos


def _slice_utf8(raw: bytes, start: int, end: int) -> str:
    if start < 0 or end < start or end > len(raw):
        raise ValueError("bad byte range")
    if not _utf8_char_boundary(raw, start) or not _utf8_char_boundary(raw, end):
        raise ValueError("bad byte range")
    return raw[start:end].decode("utf-8")


def _is_valid_hex_id(hex_id: str) -> bool:
    return 4 <= len(hex_id) <= 64 and all(c in "0123456789abcdef" for c in hex_id)


def _parse_semantic_token(raw_tok: str) -> bool:
    b = raw_tok.encode("utf-8")
    if len(b) > MAX_SEMANTIC_TOKEN_BYTES:
        return False
    if not (raw_tok.startswith("[") and raw_tok.endswith("]")):
        return False
    inner = raw_tok[1:-1]
    if ":" not in inner:
        return False
    tag, handle_raw = inner.split(":", 1)
    expected_ref_tag = SEMANTIC_TAG_TO_REF_TAG.get(tag)
    if expected_ref_tag is None:
        return False
    if len(handle_raw.encode("utf-8")) > MAX_HANDLE_BYTES:
        return False
    if not (handle_raw.startswith("{{ref:") and handle_raw.endswith("}}")):
        return False
    body = handle_raw[len("{{ref:") : -2]
    head = body.split("|", 1)[0]
    if "_" not in head:
        return False
    ref_tag, hex_id = head.split("_", 1)
    if ref_tag != expected_ref_tag or not _is_valid_hex_id(hex_id):
        return False
    # ScopedPii ref kinds (pii, org, patient, account) never allow passport preview metadata (`|`).
    if "|" in body:
        return False
    return True


def _iter_semantic_token_ranges(text: str) -> list[tuple[int, int]]:
    raw = text.encode("utf-8")
    n = len(raw)
    out: list[tuple[int, int]] = []
    cursor = 0
    prefix_bytes = b"{{ref:"
    suffix_close = b"}}]"
    while cursor < n:
        rel = raw.find(b"[", cursor)
        if rel < 0:
            break
        start = rel
        cursor = start + 1
        limit = _floor_char_boundary(raw, min(n, start + MAX_SEMANTIC_TOKEN_BYTES))
        window = raw[start:limit]
        if prefix_bytes not in window:
            continue
        close_rel = window.find(suffix_close)
        if close_rel >= 0:
            end = start + close_rel + len(suffix_close)
            candidate = raw[start:end].decode("utf-8")
            if _parse_semantic_token(candidate):
                cursor = end
                out.append((start, end))
    return out


def armored_ranges(text: str) -> list[tuple[int, int]]:
    """Exact UTF-8 byte ranges matching `broxy_proxy::domain::gate2_proto::armored_ranges`."""
    raw = text.encode("utf-8")
    n = len(raw)
    ranges: list[tuple[int, int]] = []
    cursor = 0
    ref_prefix = b"{{ref:"
    while cursor < n:
        pos = raw.find(ref_prefix, cursor)
        if pos < 0:
            break
        body = pos + len(ref_prefix)
        close = raw.find(b"}}", body)
        end = n if close < 0 else close + 2
        ranges.append((pos, end))
        cursor = end

    # `@[OIPMAH]\d+`
    pos = 0
    while pos < n:
        at = raw.find(b"@", pos)
        if at < 0:
            break
        pos = at + 1
        if at + 1 >= n:
            break
        # Check prefix char (ASCII single byte)
        ch = chr(raw[at + 1])
        if ch in ALIAS_PREFIXES:
            d = 0
            while at + 2 + d < n and 48 <= raw[at + 2 + d] <= 57:
                d += 1
            if d > 0:
                ranges.append((at, at + 2 + d))

    ranges.extend(_iter_semantic_token_ranges(text))
    ranges.sort(key=lambda r: r[0])
    return ranges


def _is_cyrillic(ch: str) -> bool:
    cp = ord(ch)
    return 0x0400 <= cp <= 0x04FF


def _fold_confusable(ch: str) -> tuple[str, bool]:
    mapped = CONFUSABLE_TO_CYRILLIC.get(ch)
    if mapped is not None:
        return mapped, True
    return ch, False


def _cyrillic_word(word: str) -> bool:
    anchored = False
    for ch in word:
        if _is_cyrillic(ch) and ch.isalpha():
            anchored = True
        elif ch not in INVISIBLE_CHARS and ch not in ("\r", "\n") and not _fold_confusable(ch)[1]:
            return False
    return anchored


def _soft_wrap(s: str, char_idx: int, ch: str) -> bool:
    if ch not in ("\r", "\n"):
        return False
    before = s[:char_idx]
    return before.endswith("\u00ad") or (ch == "\n" and before.endswith("\u00ad\r"))


def _validate_byte_span(raw: bytes, start: int, end: int) -> None:
    if start >= end or start < 0 or end > len(raw):
        raise ValueError("invalid UTF-8 byte range")
    if not _utf8_char_boundary(raw, start) or not _utf8_char_boundary(raw, end):
        raise ValueError("invalid UTF-8 byte range")


def _barriers(text: str, spans: Sequence[tuple[int, int]]) -> list[tuple[int, int]]:
    raw = text.encode("utf-8")
    sorted_spans = sorted(spans, key=lambda r: r[0])
    merged: list[tuple[int, int]] = []
    for start, end in sorted_spans:
        _validate_byte_span(raw, start, end)
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


class NormalizedView:
    """Exact replica of `broxy_ru_pii::domain::orthography::Normalized`."""

    def __init__(self, text: str, edits: list[CharSpan], protected: list[tuple[int, int]]):
        self._text = text
        self._bytes = text.encode("utf-8")
        self._edits = edits
        self._edit_norm_ends = [e.norm_end for e in edits]
        self._edit_norm_starts = [e.norm_start for e in edits]
        self._protected = protected
        self._prot_ends = [r[1] for r in protected]

    @property
    def text(self) -> str:
        return self._text

    def original(self, start: int, end: int) -> tuple[int, int]:
        _validate_byte_span(self._bytes, start, end)
        # partition_point(|e| e.norm_end <= span.start)
        left = bisect.bisect_right(self._edit_norm_ends, start)
        # partition_point(|e| e.norm_start < span.end)
        right = bisect.bisect_left(self._edit_norm_starts, end)
        orig_start = self._source_offset(self._edits[left - 1] if left > 0 else None, start)
        orig_end = self._source_offset(self._edits[right - 1] if right > 0 else None, end)
        # partition_point(|r| r.end <= start)
        nxt = bisect.bisect_right(self._prot_ends, orig_start)
        if nxt < len(self._protected) and self._protected[nxt][0] < orig_end:
            raise ValueError("prediction overlaps a protected range")
        return orig_start, orig_end

    @staticmethod
    def _source_offset(edit: CharSpan | None, offset: int) -> int:
        if edit is None:
            return offset
        return edit.orig_end + (offset - edit.norm_end)


def orthography_normalize(text: str, protected: Sequence[tuple[int, int]]) -> NormalizedView:
    """Exact replica of `broxy_ru_pii::domain::orthography::normalize`."""
    prot = _barriers(text, protected)
    raw = text.encode("utf-8")
    out_parts: list[str] = []
    out_byte_len = 0
    edits: list[CharSpan] = []

    def emit_word(word: str, base_byte: int) -> None:
        nonlocal out_byte_len
        if not _cyrillic_word(word):
            out_parts.append(word)
            out_byte_len += len(word.encode("utf-8"))
            return
        # Find first and end byte offsets after trimming gap chars
        is_gap = lambda c: (c in INVISIBLE_CHARS) or (c in ("\r", "\n"))
        word_bytes = word.encode("utf-8")
        # char_indices in UTF-8 bytes
        char_byte_pos: list[tuple[int, str, int]] = []
        bpos = 0
        for ch in word:
            blen = len(ch.encode("utf-8"))
            char_byte_pos.append((bpos, ch, blen))
            bpos += blen
        trimmed_start = word.lstrip("".join(INVISIBLE_CHARS) + "\r\n")
        first = len(word_bytes) - len(trimmed_start.encode("utf-8"))
        trimmed_end = word.rstrip("".join(INVISIBLE_CHARS) + "\r\n")
        end = len(trimmed_end.encode("utf-8"))
        for i_byte, ch, blen in char_byte_pos:
            mapped, changed = _fold_confusable(ch)
            removed = first <= i_byte < end and is_gap(ch)
            norm_start = out_byte_len
            if not removed:
                out_parts.append(mapped)
                out_byte_len += len(mapped.encode("utf-8"))
            if removed or changed:
                edits.append(CharSpan(
                    norm_start=norm_start,
                    norm_end=out_byte_len,
                    orig_start=base_byte + i_byte,
                    orig_end=base_byte + i_byte + blen,
                ))

    def project_segment(seg: str, base_byte: int) -> None:
        nonlocal out_byte_len
        start_char = 0
        start_byte = 0
        cur_byte = 0
        n_chars = len(seg)
        for idx, ch in enumerate(seg):
            blen = len(ch.encode("utf-8"))
            if (
                ch.isalnum()
                or ch in ("_", "&", "@", "#")
                or ch in INVISIBLE_CHARS
                or _soft_wrap(seg, idx, ch)
            ):
                cur_byte += blen
                continue
            if ch in (".", "-") and start_char < idx and idx + 1 < n_chars and seg[idx + 1].isalnum():
                cur_byte += blen
                continue
            emit_word(seg[start_char:idx], base_byte + start_byte)
            out_parts.append(ch)
            out_byte_len += blen
            cur_byte += blen
            start_char = idx + 1
            start_byte = cur_byte
        emit_word(seg[start_char:], base_byte + start_byte)

    cursor = 0
    for p_start, p_end in prot:
        free = _slice_utf8(raw, cursor, p_start)
        project_segment(free, cursor)
        locked = _slice_utf8(raw, p_start, p_end)
        out_parts.append(locked)
        out_byte_len += len(locked.encode("utf-8"))
        cursor = p_end
    project_segment(_slice_utf8(raw, cursor, len(raw)), cursor)
    return NormalizedView("".join(out_parts), edits, prot)


def chunks(total: int, capacity: int = 512, overlap: int = 96) -> list[tuple[int, int]]:
    """Exact replica of `broxy_gate2d::domain::window::chunks`."""
    if capacity < 2:
        raise ValueError("special tokens")
    width = capacity - 2
    if total < 2 or overlap >= width:
        raise ValueError("window geometry")
    left = 1
    result: list[tuple[int, int]] = []
    while True:
        end = min(left + width, total - 1)
        result.append((left, end))
        if end == total - 1:
            break
        left = end - overlap
    return result


def char_offsets_to_utf8_byte_offsets(text: str, char_offsets: Sequence[tuple[int, int]]) -> list[tuple[int, int]]:
    """Convert Python `tokenizers` Unicode-char offsets into Rust-compatible UTF-8 byte offsets."""
    char_to_byte = [0] * (len(text) + 1)
    acc = 0
    for i, ch in enumerate(text):
        acc += len(ch.encode("utf-8"))
        char_to_byte[i + 1] = acc
    out: list[tuple[int, int]] = []
    for a, b in char_offsets:
        if a < 0 or b < a or b > len(text):
            raise ValueError(f"char offset out of bounds: {(a, b)}")
        out.append((char_to_byte[a], char_to_byte[b]))
    return out


def content_offsets(pieces: Sequence[str], offsets: Sequence[tuple[int, int]]) -> list[tuple[int, int]]:
    """Exact replica of `broxy_gate2d::domain::tag::content_offsets`."""
    if len(pieces) != len(offsets):
        raise ValueError("token count mismatch")
    out = list(offsets)
    n = len(out)
    for i, (piece, pos) in enumerate(zip(pieces, out)):
        if piece == "▁" and pos[0] < pos[1] and i + 1 < n:
            na, nb = offsets[i + 1]
            if na == pos[0] and nb >= pos[1]:
                out[i] = (0, 0)
    return out


def _f32_total_order_key(val: np.float32) -> int:
    """Exact IEEE-754 `f32::total_cmp` total ordering key as a signed int32."""
    bits = int(np.asarray(val, dtype=np.float32).view(np.uint32))
    if bits & 0x8000_0000:
        return ~(bits ^ 0x8000_0000)
    return bits


def _argmax_rust_total_cmp(row: np.ndarray) -> int:
    """Exact replica of Rust `row.iter().enumerate().max_by(|a, b| a.1.total_cmp(b.1))` (last max wins)."""
    best_idx = -1
    best_key = 0
    for idx in range(len(row)):
        val = row[idx]
        if not np.isfinite(val):
            continue
        key = _f32_total_order_key(val)
        if best_idx < 0 or key >= best_key:
            best_idx = idx
            best_key = key
    if best_idx < 0:
        raise ValueError("no legal path")
    return best_idx


def viterbi_numpy(scores: np.ndarray, positions: Sequence[tuple[int, int]]) -> np.ndarray:
    """Exact IEEE-754 f32 replica of `broxy_gate2d::domain::adjudicate::viterbi`.

    Returns a (T, 11) float32 one-hot array matching Rust's output vector.
    """
    arr = np.asarray(scores, dtype=np.float32)
    if arr.ndim == 1:
        if arr.size != len(positions) * 11:
            raise ValueError("bad emissions")
        arr = arr.reshape(len(positions), 11)
    elif arr.shape != (len(positions), 11):
        raise ValueError("bad emissions")
    if not np.isfinite(arr).all():
        raise ValueError("bad emissions")

    t_len = len(positions)
    if t_len == 0:
        raise ValueError("no legal path")

    neg_inf = np.float32(-np.inf)
    zero = np.float32(0.0)
    open_cost = B_OPENING_COST
    best = np.full(11, neg_inf, dtype=np.float32)
    best[0] = zero
    back = np.zeros((t_len, 11), dtype=np.int64)

    for step in range(t_len):
        a, b = positions[step]
        row = arr[step]
        nxt = np.full(11, neg_inf, dtype=np.float32)
        prev = np.zeros(11, dtype=np.int64)
        for j in range(11):
            if j != 0 and a == b:
                continue
            logit = row[j]
            cost = open_cost if (j % 2 == 1) else zero
            best_next = neg_inf
            pred = 0
            for k in range(11):
                if j != 0 and j % 2 == 0 and k != j and k + 1 != j:
                    continue
                # Match Rust left-to-right `value + logit - cost` in f32
                candidate = np.float32(np.float32(best[k] + logit) - cost)
                if candidate > best_next:
                    best_next = candidate
                    pred = k
            nxt[j] = best_next
            prev[j] = pred
        best = nxt
        back[step] = prev

    at = _argmax_rust_total_cmp(best)
    out = np.zeros((t_len, 11), dtype=np.float32)
    for step in range(t_len - 1, -1, -1):
        out[step, at] = np.float32(1.0)
        at = int(back[step, at])
    return out


# Precomputed legal transition mask [11, 11] where mask[k, j] == True iff k -> j is legal.
_LEGAL_TRANS = torch.ones((11, 11), dtype=torch.bool)
for _j in range(1, 11):
    if _j % 2 == 0:
        _LEGAL_TRANS[:, _j] = False
        _LEGAL_TRANS[_j - 1, _j] = True
        _LEGAL_TRANS[_j, _j] = True
_COST_VEC = torch.tensor([0.75 if (j % 2 == 1) else 0.0 for j in range(11)], dtype=torch.float32)


def viterbi_torch(scores: torch.Tensor, positions: Sequence[tuple[int, int]]) -> torch.Tensor:
    """Vectorized PyTorch float32 Viterbi guaranteed bit-identical to Rust `adjudicate::viterbi`.

    Matches:
    - `-0.75` `B-*` opening cost in exact float32 `(best + logit) - cost`
    - strict `>` tie-breaking in predecessor `k` (smallest `k` wins)
    - `total_cmp` `max_by` tie-breaking in final tag `j` (largest `j` wins, +0.0 > -0.0)
    - zero-width `(a == b)` tokens forced to `O` (0)
    - invalid `I-*` transitions forbidden (`-inf`)
    """
    t = scores.detach().to(device="cpu", dtype=torch.float32)
    if t.ndim == 1:
        if t.numel() != len(positions) * 11:
            raise ValueError("bad emissions")
        t = t.reshape(len(positions), 11)
    elif tuple(t.shape) != (len(positions), 11):
        raise ValueError("bad emissions")
    if not torch.isfinite(t).all().item():
        raise ValueError("bad emissions")

    t_len = len(positions)
    if t_len == 0:
        raise ValueError("no legal path")

    neg_inf = float("-inf")
    best = torch.full((11,), neg_inf, dtype=torch.float32)
    best[0] = 0.0
    back = torch.zeros((t_len, 11), dtype=torch.long)

    for step in range(t_len):
        a, b = positions[step]
        row = t[step]  # [11]
        # Candidate matrix [11, 11] with left-to-right f32 `(best[k] + row[j]) - cost[j]`
        cand = (best[:, None] + row[None, :]) - _COST_VEC[None, :]
        cand = cand.masked_fill(~_LEGAL_TRANS, neg_inf)
        if a == b:
            cand[:, 1:] = neg_inf
        # torch.max returns the FIRST (smallest) index on tie -> matches Rust `candidate > *best_next`!
        # Guard all--inf columns so predecessor stays 0 matching Rust `prev = [0; 11]`.
        best_next, pred = cand.max(dim=0)
        all_neginf = torch.isneginf(best_next)
        pred = torch.where(all_neginf, torch.zeros_like(pred), pred)
        best = best_next
        back[step] = pred

    at = _argmax_rust_total_cmp(best.numpy())
    out = torch.zeros((t_len, 11), dtype=torch.float32)
    for step in range(t_len - 1, -1, -1):
        out[step, at] = 1.0
        at = int(back[step, at].item())
    return out


def _trailing_preposition(raw: bytes, head: int, tail: int, start: int, end: int) -> bool:
    if tail >= start:
        return False
    word = raw[start:end].decode("utf-8")
    if word not in TRAILING_PREPS:
        return False
    after = raw[end:].decode("utf-8")
    if not (after and after[0].isspace()):
        return False
    name = raw[head:tail].decode("utf-8")
    words = name.split()
    if len(words) != 3:
        return False
    if not all(w[0].isupper() for w in words):
        return False
    return words[2].endswith(PATRONYMIC_SUFFIXES)


def regions(text: str, offsets: Sequence[tuple[int, int]], scores: np.ndarray | torch.Tensor) -> list[Hit]:
    """Exact replica of `broxy_gate2d::domain::tag::regions` (UTF-8 byte offsets)."""
    arr = scores.detach().cpu().numpy().astype(np.float32, copy=False) if isinstance(scores, torch.Tensor) else np.asarray(scores, dtype=np.float32)
    if arr.ndim == 1:
        if arr.size != len(offsets) * 11:
            raise ValueError("invalid BIO shape")
        arr = arr.reshape(len(offsets), 11)
    elif arr.shape != (len(offsets), 11):
        raise ValueError("invalid BIO shape")
    if not np.isfinite(arr).all():
        raise ValueError("invalid BIO shape")

    raw = text.encode("utf-8")
    spans: list[list] = []  # [kind, start, end]
    previous = 0
    for (a, b), values in zip(offsets, arr):
        token = _slice_utf8(raw, a, b)
        if not token.strip():
            continue
        tok_bytes = token.encode("utf-8")
        trimmed_l = token.lstrip().encode("utf-8")
        trimmed_r = token.rstrip().encode("utf-8")
        start = a + len(tok_bytes) - len(trimmed_l)
        end = a + len(trimmed_r)
        label = _argmax_rust_total_cmp(values)
        prediction = LABELS[(label + 1) // 2]
        if start < previous:
            shared = _slice_utf8(raw, start, previous)
            if end < previous or shared.isascii() or len(shared) != 1:
                raise ValueError("token ordering")
            if spans and spans[-1][2] == previous:
                if prediction is not None:
                    spans[-1][0] = strictest(spans[-1][0], prediction)
                if end == previous:
                    continue
                start = previous
        previous = end
        if prediction is None:
            continue
        if (
            label % 2 == 0
            and spans
            and spans[-1][0] == prediction
            and _slice_utf8(raw, spans[-1][2], start).strip() == ""
        ):
            if prediction != "person" or not _trailing_preposition(raw, spans[-1][1], spans[-1][2], start, end):
                spans[-1][2] = end
        else:
            spans.append([prediction, start, end])

    return [Hit(substring=_slice_utf8(raw, s, e), kind=k) for k, s, e in spans]


def merge_with(
    source: str,
    spans: Sequence[tuple[tuple[int, int], str]],
    resolve: Callable[[str, str], str] = combine_kinds,
) -> list[Hit]:
    """Exact replica of `broxy_gate2d::domain::window::merge_with`."""
    raw = source.encode("utf-8")
    ordered = sorted(spans, key=lambda item: item[0][0])
    merged: list[list] = []  # [[start, end], kind]
    for (start, end), kind in ordered:
        if start >= end or start < 0 or end > len(raw) or not _utf8_char_boundary(raw, start) or not _utf8_char_boundary(raw, end):
            raise ValueError("bad byte range")
        if merged and start < merged[-1][0][1]:
            merged[-1][1] = resolve(merged[-1][1], kind)
            merged[-1][0][1] = max(merged[-1][0][1], end)
        else:
            merged.append([[start, end], kind])

    seen: dict[str, int] = {}
    result: list[Hit] = []
    for (start, end), kind in merged:
        val = _slice_utf8(raw, start, end)
        if val in seen:
            idx = seen[val]
            result[idx] = Hit(substring=result[idx].substring, kind=resolve(result[idx].kind, kind))
        else:
            seen[val] = len(result)
            result.append(Hit(substring=val, kind=kind))
    return result


def project_with(
    source: str,
    view: NormalizedView,
    hits: Sequence[Hit],
    resolve: Callable[[str, str], str] = strictest,
) -> list[Hit]:
    """Exact replica of `broxy_gate2d::domain::window::project_with`."""
    view_bytes = view.text.encode("utf-8")
    spans: list[tuple[tuple[int, int], str]] = []
    seen: dict[str, str] = {}
    for hit in hits:
        val = hit.substring
        if not val:
            raise ValueError("empty model text")
        if seen.get(val) == hit.kind:
            continue
        seen[val] = hit.kind
        val_bytes = val.encode("utf-8")
        cursor = 0
        found = False
        while cursor <= len(view_bytes):
            pos = view_bytes.find(val_bytes, cursor)
            if pos < 0:
                break
            found = True
            try:
                orig = view.original(pos, pos + len(val_bytes))
            except ValueError as exc:
                raise ValueError("armored lock violation in gate2 span") from exc
            spans.append((orig, hit.kind))
            if len(spans) > 8192:
                raise ValueError("too many spans")
            cursor = _ceil_char_boundary(view_bytes, pos + 1)
        if not found:
            raise ValueError("unmatched model text")
    return merge_with(source, spans, resolve)


def decode_structured_document(
    text: str,
    tokenizer,
    forward_fn: Callable[[list[int]], tuple[np.ndarray | torch.Tensor, np.ndarray | torch.Tensor]],
    capacity: int = 512,
    overlap: int = 96,
) -> tuple[list[Hit], float]:
    """Full end-to-end Rust-parity structured inference on one document.

    Executes: `armored_ranges` -> `orthography_normalize` -> untruncated tokenize ->
    `content_offsets` -> `chunks(512, 96)` -> per-window `forward_fn` -> `viterbi_torch` ->
    `regions` -> `project_with(..., strictest)`.

    Returns `(projected_hits, peak_risk_prob)`.
    """
    locked = armored_ranges(text)
    view = orthography_normalize(text, locked)
    view_text = view.text
    enc = tokenizer.encode(view_text, add_special_tokens=True)
    ids = list(enc.ids)
    # HF `tokenizers` Python API returns Unicode char offsets; convert to exact UTF-8 byte offsets.
    byte_offsets = char_offsets_to_utf8_byte_offsets(view_text, enc.offsets)
    offsets = content_offsets(enc.tokens, byte_offsets)
    win_ranges = chunks(len(ids), capacity=capacity, overlap=overlap)
    begin_id, end_id = ids[0], ids[-1]

    raw_hits: list[Hit] = []
    peak = np.float32(0.0)
    for start, end in win_ranges:
        win_ids = [begin_id] + ids[start:end] + [end_id]
        win_pos = [(0, 0)] + offsets[start:end] + [(0, 0)]
        logits, risk = forward_fn(win_ids)
        risk_arr = (
            risk.detach().cpu().numpy().astype(np.float32, copy=False)
            if isinstance(risk, torch.Tensor)
            else np.asarray(risk, dtype=np.float32)
        ).reshape(-1)
        if risk_arr.size != 2 or not np.isfinite(risk_arr).all():
            raise ValueError("bad risk")
        clean, pos = np.float32(risk_arr[0]), np.float32(risk_arr[1])
        prob = np.float32(1.0) / (np.float32(1.0) + np.exp(np.float32(clean - pos), dtype=np.float32))
        if prob > peak:
            peak = prob
        logits_t = logits if isinstance(logits, torch.Tensor) else torch.from_numpy(np.asarray(logits, dtype=np.float32))
        if logits_t.ndim == 3:
            logits_t = logits_t[0]
        path = viterbi_torch(logits_t, win_pos)
        raw_hits.extend(regions(view_text, win_pos, path))

    projected = project_with(text, view, raw_hits, resolve=strictest)
    return projected, float(peak)
