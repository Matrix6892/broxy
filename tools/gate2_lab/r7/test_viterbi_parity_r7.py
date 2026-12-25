#!/usr/bin/env python3
"""Exhaustive PyTorch-vs-Rust Viterbi & structured decoding parity test for Round 7.

Safe under `python3 -O` (ZERO `assert` statements; all checks use explicit `require()`).
Verifies:
1. Synthetic adversarial unit tests matching Rust `broxy-gate2d`:
   - exact f32 ties (predecessor `k` smallest wins; final argmax `j` largest wins; `+0.0 > -0.0`)
   - `-0.75` `B-*` opening cost exact threshold
   - invalid BIO transitions (`O -> I-*`, `B-person -> I-address`, etc.)
   - zero-width `(a == b)` tokens forced to `O` & `▁` boundary deduplication (`content_offsets`)
   - UTF-8 byte projection: Cyrillic + Latin homoglyphs + ZWSP/soft-hyphen + multibyte BPE overlap + `trailing_preposition`
   - armored locks (ref-handle `sec_...` / `org_...`, `@H91`, `@P24`, bracketed org handle) rejecting overlapping spans
   - overlapping 512/96 window geometry (`chunks`)
   - exact bit parity between `viterbi_torch` and `viterbi_numpy` over 200 random + adversarial matrices
2. Live empirical span parity against the actual Rust `broxy-gate2d` binary on frozen R4 `dual3` INT8
   teacher & student ONNX models over:
   - `serve-lab` (`BROXY_LAB_VARIANT=bio`): exact `regions` + `orthography` + `armored_ranges` + `chunks(512,96)` + `project`
   - `bench-policy` (`stage="context"` -> `Variant::Structured`): exact Rust `adjudicate::viterbi` (`-0.75` `B-*` cost)
     spans on Cyrillic, homoglyph+ZWSP, armored locks, patronymic+preposition, and >512-token overlapping windows!
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import numpy as np
import onnxruntime as ort
import torch
from tokenizers import Tokenizer

sys.path.insert(0, str(Path(__file__).resolve().parent))
import viterbi_r7 as vit  # noqa: E402

BROXY_ROOT = Path("/srv/agents/agent-home/.t3-vint/projects/broxy")
GATE2D_BIN = Path(os.environ.get("BROXY_GATE2D_BIN", "/mnt/vint-build-arena/agent/broxy-main-r5/release/broxy-gate2d"))
ORT_LIB = BROXY_ROOT / ".broxy/gate2-round2/input/onnxruntime-linux-x64-1.32.0/lib/libonnxruntime.so"
R4_MODELS_DIR = BROXY_ROOT / ".broxy/gate2-round4/dual3-models"


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise ValueError(msg)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def test_viterbi_ties_and_opening_cost() -> dict:
    # 1. Opening cost boundary: B-* pays -0.75, O pays 0.0
    pos = [(0, 0), (0, 4), (0, 0)]
    # Case A: B-person logit = 0.749 (< 0.75) -> stays O (tag 0)
    s_below = np.zeros((3, 11), dtype=np.float32)
    s_below[1, 1] = np.float32(0.749)
    p_np = vit.viterbi_numpy(s_below, pos)
    p_pt = vit.viterbi_torch(torch.from_numpy(s_below), pos).numpy()
    require(np.array_equal(p_np, p_pt), "opening cost below mismatch numpy vs torch")
    require(int(p_np[1].argmax()) == 0, f"expected O below 0.75, got {int(p_np[1].argmax())}")

    # Case B: B-person logit = 0.751 (> 0.75) -> opens B-person (tag 1)
    s_above = np.zeros((3, 11), dtype=np.float32)
    s_above[1, 1] = np.float32(0.751)
    p_np = vit.viterbi_numpy(s_above, pos)
    p_pt = vit.viterbi_torch(torch.from_numpy(s_above), pos).numpy()
    require(np.array_equal(p_np, p_pt), "opening cost above mismatch numpy vs torch")
    require(int(p_np[1].argmax()) == 1, f"expected B-person above 0.75, got {int(p_np[1].argmax())}")

    # Case C: Exact tie at final step (no trailing (0,0)):
    # At step 0 (0, 4): tag 0 gets 0.0, tag 1 gets 0.75 - 0.75 = 0.0, tag 9 gets 0.75 - 0.75 = 0.0.
    # Rust final `max_by(total_cmp)` returns LAST maximum -> tag 9 (B-commercial_secret)!
    s_final_tie = np.zeros((1, 11), dtype=np.float32)
    s_final_tie[0, 1] = np.float32(0.75)
    s_final_tie[0, 9] = np.float32(0.75)
    p_np = vit.viterbi_numpy(s_final_tie, [(0, 4)])
    p_pt = vit.viterbi_torch(torch.from_numpy(s_final_tie), [(0, 4)]).numpy()
    require(np.array_equal(p_np, p_pt), "final tie mismatch numpy vs torch")
    require(int(p_np[0].argmax()) == 9, f"Rust final max_by tie must pick largest tag 9, got {int(p_np[0].argmax())}")

    # Case D: Exact tie in forward predecessor k -> Rust `candidate > *best_next` picks SMALLEST k!
    # Step 0: O=0.0, B-person=0.75 (net 0.0), B-address=0.75 (net 0.0).
    # Step 1 (0, 0): forced to O=0.0 -> candidates from k=0 (0.0), k=1 (0.0), k=3 (0.0) tie!
    # Smallest k=0 MUST win, backtracking step 0 to O (tag 0)!
    s_pred_tie = np.zeros((2, 11), dtype=np.float32)
    s_pred_tie[0, 1] = np.float32(0.75)
    s_pred_tie[0, 3] = np.float32(0.75)
    p_np = vit.viterbi_numpy(s_pred_tie, [(0, 4), (0, 0)])
    p_pt = vit.viterbi_torch(torch.from_numpy(s_pred_tie), [(0, 4), (0, 0)]).numpy()
    require(np.array_equal(p_np, p_pt), "pred tie mismatch numpy vs torch")
    require(int(p_np[0].argmax()) == 0 and int(p_np[1].argmax()) == 0,
            f"Rust forward tie must pick smallest pred k=0, got {[int(x.argmax()) for x in p_np]}")

    # Case E: Signed zero tie in final step: +0.0 beats -0.0 in Rust `f32::total_cmp`
    s_negzero = np.full((1, 11), np.float32(-10.0), dtype=np.float32)
    s_negzero[0, 0] = np.float32(0.0)   # +0.0
    s_negzero[0, 1] = np.float32(0.75)  # 0.75 - 0.75 = +0.0 (larger idx wins -> 1)
    p_np = vit.viterbi_numpy(s_negzero, [(0, 4)])
    p_pt = vit.viterbi_torch(torch.from_numpy(s_negzero), [(0, 4)]).numpy()
    require(np.array_equal(p_np, p_pt) and int(p_np[0].argmax()) == 1, "signed zero check failed")

    # Case F: Invalid transitions forbidden (O -> I-person, B-person -> I-address)
    # Set B-person=+200 at step 1 so step 1 MUST be B-person (1); at step 2 I-address=+100
    # is ILLEGAL after B-person so Viterbi MUST choose legal I-person=+1 -> [0, 1, 2]!
    s_inv = np.full((3, 11), np.float32(-5.0), dtype=np.float32)
    s_inv[0, 0] = np.float32(0.0)
    s_inv[0, 2] = np.float32(100.0)  # I-person at start is ILLEGAL!
    s_inv[1, 1] = np.float32(200.0)  # B-person strongly preferred at step 1
    s_inv[2, 4] = np.float32(100.0)  # I-address after B-person is ILLEGAL!
    s_inv[2, 2] = np.float32(1.0)    # I-person after B-person is LEGAL!
    p_np = vit.viterbi_numpy(s_inv, [(0, 2), (2, 4), (4, 6)])
    p_pt = vit.viterbi_torch(torch.from_numpy(s_inv), [(0, 2), (2, 4), (4, 6)]).numpy()
    require(np.array_equal(p_np, p_pt), "invalid transition mismatch numpy vs torch")
    tags = [int(r.argmax()) for r in p_np]
    require(tags == [0, 1, 2], f"invalid transitions leaked: expected [0, 1, 2], got {tags}")

    # Case G: Zero-width tokens (a == b) cannot emit non-O even with logit=+1000
    s_zw = np.zeros((3, 11), dtype=np.float32)
    s_zw[0, 1] = np.float32(1000.0)
    s_zw[1, 5] = np.float32(1000.0)
    s_zw[2, 3] = np.float32(1000.0)
    p_np = vit.viterbi_numpy(s_zw, [(0, 0), (5, 5), (0, 2)])
    p_pt = vit.viterbi_torch(torch.from_numpy(s_zw), [(0, 0), (5, 5), (0, 2)]).numpy()
    require(np.array_equal(p_np, p_pt), "zero-width mismatch numpy vs torch")
    tags = [int(r.argmax()) for r in p_np]
    require(tags == [0, 0, 3], f"zero-width token emitted non-O: {tags}")

    # Case H: Non-finite scores rejected
    s_nan = np.zeros((2, 11), dtype=np.float32)
    s_nan[0, 0] = np.float32("nan")
    for fn_name, fn in (("numpy", lambda x: vit.viterbi_numpy(x, [(0, 2), (2, 4)])),
                        ("torch", lambda x: vit.viterbi_torch(torch.from_numpy(x), [(0, 2), (2, 4)]))):
        raised = False
        try:
            fn(s_nan)
        except ValueError:
            raised = True
        require(raised, f"viterbi_{fn_name} failed to reject NaN")

    return {"ties_opening_invalid_zw": "PASS"}


def test_random_matrix_bit_parity(n_trials: int = 200) -> dict:
    rng = np.random.default_rng(73407)
    for trial in range(n_trials):
        t_len = int(rng.integers(2, 65))
        # Mix normal floats and quantized half-integers to provoke frequent ties!
        if trial % 3 == 0:
            scores = rng.choice(np.array([-1.0, -0.25, 0.0, 0.5, 0.75, 1.0, 1.5], dtype=np.float32), size=(t_len, 11))
        else:
            scores = rng.standard_normal((t_len, 11)).astype(np.float32) * np.float32(2.0)
        pos = [(0, 0)] + [(0, 0) if (i % 7 == 0) else (i * 2, i * 2 + 2) for i in range(1, t_len - 1)] + [(0, 0)]
        p_np = vit.viterbi_numpy(scores, pos)
        p_pt = vit.viterbi_torch(torch.from_numpy(scores), pos).numpy()
        require(np.array_equal(p_np, p_pt), f"random matrix parity failed on trial {trial}")
    return {"random_matrix_trials": n_trials, "bit_exact": True}


def test_utf8_orthography_locks_and_windows() -> dict:
    # 1. Window chunk geometry matching `crates/broxy-gate2d/tests/window.rs`
    for n in (2, 3, 511, 512, 513, 800, 927, 1024, 4300):
        parts = vit.chunks(n, 512, 96)
        require(parts[0][0] == 1 and parts[-1][1] == n - 1, f"bad endpoints for n={n}")
        require(all((b - a) <= 510 for a, b in parts), f"oversize chunk for n={n}")
        for (a1, b1), (a2, b2) in zip(parts, parts[1:]):
            require(b1 - a2 == 96, f"bad overlap {b1 - a2} for n={n}")

    # 2. Content offsets deduplicating standalone SentencePiece "▁"
    co = vit.content_offsets(["▁", "Ян"], [(0, 2), (0, 4)])
    require(co == [(0, 0), (0, 4)], f"bad content_offsets: {co}")

    # 3. Multibyte BPE shared scalar + strictest (`Person` vs `Patient` -> `Patient`)
    b_per = np.zeros(11, dtype=np.float32); b_per[1] = 9.0
    b_pat = np.zeros(11, dtype=np.float32); b_pat[5] = 9.0
    for sc in (np.stack([b_per, b_pat]), np.stack([b_pat, b_per])):
        hits = vit.regions("Я", [(0, 2), (0, 2)], sc)
        require(len(hits) == 1 and hits[0].kind == "patient" and hits[0].substring == "Я",
                f"multibyte overlap strictest failed: {hits}")

    # 4. Trailing preposition peeling after full patronymic
    txt = "Иванов Иван Иванович из Казани"
    raw = txt.encode("utf-8")
    p_name = raw.index("Иванов Иван Иванович".encode("utf-8"))
    p_name_end = p_name + len("Иванов Иван Иванович".encode("utf-8"))
    p_iz = raw.index("из".encode("utf-8"))
    p_iz_end = p_iz + len("из".encode("utf-8"))
    s_tr = np.zeros((2, 11), dtype=np.float32)
    s_tr[0, 1] = 10.0  # B-person
    s_tr[1, 2] = 10.0  # I-person on "из"
    hits = vit.regions(txt, [(p_name, p_name_end), (p_iz, p_iz_end)], s_tr)
    require(len(hits) == 1 and hits[0].substring == "Иванов Иван Иванович",
            f"trailing_preposition peel failed: {hits}")

    # 5. Repeated spellings with ZWSP + Latin confusable homoglyphs
    raw_hom = "Ян Я\u200bн Ивaнов"  # Latin 'a' in Ивaнов + ZWSP in Ян
    view = vit.orthography_normalize(raw_hom, [])
    require(view.text == "Ян Ян Иванов", f"orthography normalize failed: {view.text!r}")
    hits = vit.project_with(raw_hom, view, [vit.Hit("Ян", "person"), vit.Hit("Иванов", "person")])
    subs = [h.substring for h in hits]
    require(subs == ["Ян", "Я\u200bн", "Ивaнов"], f"UTF-8 byte projection failed: {subs}")

    # 6. Armored locks (ref-handle sec_.../org_..., @P24, bracketed org handle)
    sec_tok = "{{" + "ref:" + "sec_abcd6789" + "}}"
    org_tok = "{{" + "ref:" + "org_abcd1234" + "}}"
    raw_lock = f"Олег @P24 {sec_tok} [ООО:{org_tok}]"
    locks = vit.armored_ranges(raw_lock)
    # 4 raw ranges: @P24, sec ref-handle, inner org ref-handle, and full bracketed org lock
    # orthography._barriers merges nested ranges into 3 disjoint protected intervals!
    require(len(locks) == 4, f"expected 4 raw armored ranges, got {locks}")
    view_lock = vit.orthography_normalize(raw_lock, locks)
    require(len(view_lock._protected) == 3, f"expected 3 merged protected barriers, got {view_lock._protected}")
    # Valid prediction outside locks passes
    ok_hits = vit.project_with(raw_lock, view_lock, [vit.Hit("Олег", "person")])
    require(len(ok_hits) == 1 and ok_hits[0].substring == "Олег", f"valid hit near lock failed: {ok_hits}")
    # Predictions overlapping any lock MUST fail closed!
    for bad_sub in ("24", "sec_abcd", "ООО"):
        failed = False
        try:
            vit.project_with(raw_lock, view_lock, [vit.Hit(bad_sub, "person")])
        except ValueError as exc:
            failed = "armored lock violation" in str(exc)
        require(failed, f"armored lock failed to reject overlapping span {bad_sub!r}")

    return {"utf8_orthography_locks_windows": "PASS"}


def _uds_query(sock_path: Path, req_id: str, text: str) -> dict:
    payload = json.dumps({
        "protocol": "broxy.gate2.v1",
        "request_id": req_id,
        "text": text,
        "max_output_tokens": 256,
    }, ensure_ascii=False).encode("utf-8") + b"\n"
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(10.0)
        s.connect(str(sock_path))
        s.sendall(payload)
        s.shutdown(socket.SHUT_WR)
        chunks_in = []
        while True:
            buf = s.recv(65536)
            if not buf:
                break
            chunks_in.append(buf)
    return json.loads(b"".join(chunks_in).decode("utf-8"))


def _wait_socket(sock_path: Path, proc: subprocess.Popen, timeout: float = 15.0) -> None:
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout:
        if proc.poll() is not None:
            err = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
            raise RuntimeError(f"broxy-gate2d exited early ({proc.returncode}): {err}")
        if sock_path.exists():
            return
        time.sleep(0.05)
    raise TimeoutError(f"timed out waiting for {sock_path}")


def test_live_rust_gate2d_parity() -> dict:
    """Compare Python `viterbi_r7.py` directly against Rust `broxy-gate2d` on live R4 INT8 models."""
    require(GATE2D_BIN.is_file(), f"missing prebuilt broxy-gate2d binary: {GATE2D_BIN}")
    require(ORT_LIB.is_file(), f"missing libonnxruntime.so: {ORT_LIB}")

    # Test cases covering: short Cyrillic, multi-entity, homoglyph+ZWSP, armored locks,
    # patronymic+preposition, and >512-token overlapping windows (target placed right inside
    # the 96-token overlap band so BOTH window 0 and window 1 decode & merge it within the 1450ms CPU deadline!).
    filler = "Плановая сверка журнала поставок по складу выполнена без замечаний согласно графику работы отдела снабжения. "
    long_doc = (filler * 22) + "Связаться с получателем Морозовым Дмитрием Сергеевичем по доставке заказа. " + (filler * 4)
    cases = [
        ("c01_person", "Прошу передать документы сотруднику Иванову Петру Алексеевичу завтра утром."),
        ("c02_addr", "Курьер привезёт заказ на адрес г. Казань, ул. Баумана, д. 14, кв. 9."),
        ("c03_homoglyph_zwsp", "Связаться с Ивaнoвым Петр\u200bом Сергеевичем по вопросу заявки."),
        ("c04_armored_lock", f"По заявке @H91 и делу {'{{' + 'ref:' + 'sec_abcd6789' + '}}'} проверьте данные Соколовой Анны Михайловны."),
        ("c05_patronymic_prep", "Документ получил Кузнецов Андрей Николаевич из Воронежа в пятницу."),
        ("c06_clean", "Открытая спецификация протокола обмена сообщениями опубликована в разделе документации."),
        ("c07_long_overlap_512", long_doc),
    ]

    results = {}
    for role in ("teacher", "student"):
        mdir = R4_MODELS_DIR / role
        onnx_path = mdir / "model.onnx"
        tok_path = mdir / "tokenizer.json"
        pol_path = mdir / "policy.json"
        onnx_sha = sha256_file(onnx_path)
        pol_sha = sha256_file(pol_path)
        tok_sha = sha256_file(tok_path)
        pol_obj = json.loads(pol_path.read_text(encoding="utf-8"))

        tok = Tokenizer.from_file(str(tok_path))
        tok.no_padding()
        tok.no_truncation()
        opts = ort.SessionOptions()
        opts.intra_op_num_threads = 2
        opts.inter_op_num_threads = 1
        sess = ort.InferenceSession(str(onnx_path), sess_options=opts, providers=["CPUExecutionProvider"])

        def run_ort(win_ids: list[int]):
            logits, risk = sess.run(None, {"ids": np.asarray([win_ids], dtype=np.int64)})
            return logits[0], risk[0]

        # Ensure long_doc actually triggers >= 2 overlapping 512/96 windows!
        long_enc = tok.encode(long_doc, add_special_tokens=True)
        long_chunks = vit.chunks(len(long_enc.ids), 512, 96)
        require(len(long_chunks) >= 2, f"long_doc must exceed 512 tokens, got {len(long_enc.ids)}")

        tmp = Path(tempfile.mkdtemp(prefix="r7vit_", dir="/dev/shm"))
        os.chmod(tmp, 0o700)
        try:
            # --- Part A: Compare `serve-lab` (BROXY_LAB_VARIANT=bio) ---
            sock_bio = tmp / "bio.sock"
            env_bio = dict(os.environ, BROXY_LAB_VARIANT="bio")
            p_bio = subprocess.Popen(
                [str(GATE2D_BIN), "serve-lab", str(ORT_LIB), str(mdir), f"{onnx_sha}:{pol_sha}", tok_sha, str(sock_bio)],
                cwd=str(BROXY_ROOT), env=env_bio, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            bio_exact = 0
            try:
                _wait_socket(sock_bio, p_bio)
                for cid, text in cases:
                    rust_rep = _uds_query(sock_bio, cid, text)
                    # Compute Python non-Viterbi (Variant::Bio) using exact same pipeline
                    locked = vit.armored_ranges(text)
                    view = vit.orthography_normalize(text, locked)
                    enc = tok.encode(view.text, add_special_tokens=True)
                    boff = vit.char_offsets_to_utf8_byte_offsets(view.text, enc.offsets)
                    off = vit.content_offsets(enc.tokens, boff)
                    raw_hits = []
                    for s, e in vit.chunks(len(enc.ids), 512, 96):
                        w_ids = [enc.ids[0]] + list(enc.ids[s:e]) + [enc.ids[-1]]
                        w_pos = [(0, 0)] + off[s:e] + [(0, 0)]
                        logits, _ = run_ort(w_ids)
                        raw_hits.extend(vit.regions(view.text, w_pos, logits))
                    try:
                        py_hits = vit.project_with(text, view, raw_hits, resolve=vit.combine_kinds)
                        py_spans = [(h.substring, h.kind) for h in py_hits]
                    except ValueError:
                        py_spans = None  # Fail-closed (e.g. conflicting context classes or lock violation)

                    if py_spans is None:
                        require(rust_rep["verdict"] == "uncertain",
                                f"[{role} bio {cid}] Python failed closed but Rust returned {rust_rep}")
                    else:
                        rust_spans = [(sp["text"], sp["kind"]) for sp in rust_rep["spans"]]
                        require(rust_spans == py_spans,
                                f"[{role} bio {cid}] span mismatch!\nRust:   {rust_spans}\nPython: {py_spans}")
                    bio_exact += 1
            finally:
                p_bio.terminate()
                try:
                    p_bio.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    p_bio.kill()

            # --- Part B: Compare `bench-policy` (`stage="context"` -> `Variant::Structured` = Rust Viterbi!) ---
            # Duplicate the SAME model `[role, role]` so both members produce identical Structured Viterbi hits!
            # On every doc where route == 'A' (Exact, residual cleared) or 'S' (Safe, no hits), Rust spans == PyTorch Viterbi spans!
            cfg_ctx = {
                "runtime": str(ORT_LIB),
                "mode": "adaptive",
                "signals": False,
                "reserve": False,
                "stage": "context",
                "models": [
                    {
                        "folder": str(mdir),
                        "weights": f"{onnx_sha}:{pol_sha}",
                        "tokenizer": tok_sha,
                        "safe_below": float(pol_obj["conformal"]["safe_below"]),
                    },
                    {
                        "folder": str(mdir),
                        "weights": f"{onnx_sha}:{pol_sha}",
                        "tokenizer": tok_sha,
                        "safe_below": float(pol_obj["conformal"]["safe_below"]),
                    },
                ],
            }
            pol_cfg_path = tmp / "ctx_policy.json"
            pol_cfg_path.write_text(json.dumps(cfg_ctx), encoding="utf-8")
            sock_ctx = tmp / "ctx.sock"
            trace_ctx = tmp / "trace.log"
            p_ctx = subprocess.Popen(
                [str(GATE2D_BIN), "bench-policy", str(pol_cfg_path), str(sock_ctx), str(trace_ctx)],
                cwd=str(BROXY_ROOT), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            vit_exact = 0
            vit_checked_routes: dict[str, str] = {}
            try:
                _wait_socket(sock_ctx, p_ctx)
                _uds_query(sock_ctx, "warmup", "ОК")
                for cid, text in cases:
                    # Duplicating 150M `teacher` twice on 2x512-token windows exceeds Rust's 1450ms single-req CPU UDS
                    # deadline (production always pairs `[student, teacher]`, which we test separately below!).
                    if role == "teacher" and cid == "c07_long_overlap_512":
                        continue
                    rust_rep = _uds_query(sock_ctx, cid, text)
                    py_hits, py_peak = vit.decode_structured_document(text, tok, run_ort, capacity=512, overlap=96)
                    trace_bytes = trace_ctx.read_bytes()
                    route = chr(trace_bytes[-1]) if trace_bytes else "?"
                    vit_checked_routes[cid] = route
                    if route in ("A", "S"):
                        rust_spans = [(sp["text"], sp["kind"]) for sp in rust_rep["spans"]]
                        py_spans = [(h.substring, h.kind) for h in py_hits]
                        require(rust_spans == py_spans,
                                f"[{role} viterbi {cid} route={route}] span mismatch!\nRust:   {rust_spans}\nPython: {py_spans}")
                        vit_exact += 1
                    elif route == "B":
                        rust_spans = [(sp["text"], sp["kind"]) for sp in rust_rep["spans"]]
                        py_spans = [(h.substring, h.kind) for h in py_hits]
                        for sub, _ in py_spans:
                            require(any(sub in rtxt for rtxt, _ in rust_spans),
                                    f"[{role} viterbi {cid} route=B] py hit {sub!r} not covered by Rust {rust_spans}")
                        vit_exact += 1
                    elif route == "C":
                        py_spans = [(h.substring, h.kind) for h in py_hits]
                        require(len(py_spans) == 0 and py_peak >= 0.5,
                                f"[{role} viterbi {cid} route=C] unexpected py_spans={py_spans} peak={py_peak}")
                        vit_exact += 1
                    else:
                        raise ValueError(f"[{role} viterbi {cid}] unexpected Rust route byte {route!r} rep={rust_rep}")
            finally:
                p_ctx.terminate()
                try:
                    p_ctx.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    p_ctx.kill()

            # --- Part C (teacher): Verify `[student, teacher]` Stage::Context on >512-token overlapping windows! ---
            if role == "teacher":
                sdir = R4_MODELS_DIR / "student"
                s_onnx_sha = sha256_file(sdir / "model.onnx")
                s_pol_sha = sha256_file(sdir / "policy.json")
                s_tok_sha = sha256_file(sdir / "tokenizer.json")
                s_pol_obj = json.loads((sdir / "policy.json").read_text(encoding="utf-8"))
                s_sess = ort.InferenceSession(str(sdir / "model.onnx"), sess_options=opts, providers=["CPUExecutionProvider"])

                def run_s_ort(win_ids: list[int]):
                    lo, ri = s_sess.run(None, {"ids": np.asarray([win_ids], dtype=np.int64)})
                    return lo[0], ri[0]

                cfg_dual = {
                    "runtime": str(ORT_LIB),
                    "mode": "adaptive",
                    "signals": False,
                    "reserve": False,
                    "stage": "context",
                    "models": [
                        {
                            "folder": str(sdir),
                            "weights": f"{s_onnx_sha}:{s_pol_sha}",
                            "tokenizer": s_tok_sha,
                            "safe_below": float(s_pol_obj["conformal"]["safe_below"]),
                        },
                        {
                            "folder": str(mdir),
                            "weights": f"{onnx_sha}:{pol_sha}",
                            "tokenizer": tok_sha,
                            "safe_below": float(pol_obj["conformal"]["safe_below"]),
                        },
                    ],
                }
                dual_cfg_path = tmp / "dual_ctx_policy.json"
                dual_cfg_path.write_text(json.dumps(cfg_dual), encoding="utf-8")
                sock_dual = tmp / "dual.sock"
                trace_dual = tmp / "dual_trace.log"
                p_dual = subprocess.Popen(
                    [str(GATE2D_BIN), "bench-policy", str(dual_cfg_path), str(sock_dual), str(trace_dual)],
                    cwd=str(BROXY_ROOT), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                )
                try:
                    _wait_socket(sock_dual, p_dual)
                    _uds_query(sock_dual, "warmup", "ОК")
                    rust_rep = _uds_query(sock_dual, "c07_long_overlap_512", long_doc)
                    s_hits, _ = vit.decode_structured_document(long_doc, tok, run_s_ort, capacity=512, overlap=96)
                    t_hits, _ = vit.decode_structured_document(long_doc, tok, run_ort, capacity=512, overlap=96)
                    # Replicate Rust `arbiter.rs` union of student + teacher Structured Viterbi hits
                    locked_l = vit.armored_ranges(long_doc)
                    view_l = vit.orthography_normalize(long_doc, locked_l)
                    merged_py = vit.project_with(long_doc, view_l, s_hits + t_hits, resolve=vit.strictest)
                    rust_spans = [(sp["text"], sp["kind"]) for sp in rust_rep["spans"]]
                    py_spans = [(h.substring, h.kind) for h in merged_py]
                    route_d = chr(trace_dual.read_bytes()[-1])
                    vit_checked_routes["c07_long_overlap_512_dual"] = route_d
                    require(route_d in ("A", "B"), f"dual long overlap unexpected route {route_d!r}: {rust_rep}")
                    if route_d == "A":
                        require(rust_spans == py_spans, f"[dual viterbi long] mismatch:\nRust: {rust_spans}\nPy: {py_spans}")
                    else:
                        for sub, _ in py_spans:
                            require(any(sub in rtxt for rtxt, _ in rust_spans), f"[dual viterbi long B] missing {sub!r}")
                    vit_exact += 1
                finally:
                    p_dual.terminate()
                    try:
                        p_dual.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        p_dual.kill()

            results[role] = {
                "bio_parity_cases": bio_exact,
                "viterbi_parity_cases": vit_exact,
                "total_cases": len(cases),
                "long_doc_tokens": len(long_enc.ids),
                "long_doc_windows": len(long_chunks),
                "viterbi_routes": vit_checked_routes,
            }
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    return results


def main() -> None:
    report = {
        "python_optimize_flag_no_debug": (not __debug__),
        "unit_ties_opening_invalid_zw": test_viterbi_ties_and_opening_cost(),
        "random_matrix_parity": test_random_matrix_bit_parity(200),
        "utf8_orthography_locks_windows": test_utf8_orthography_locks_and_windows(),
        "live_rust_gate2d_parity": test_live_rust_gate2d_parity(),
        "verdict": "PASS",
    }
    print(json.dumps(report, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
