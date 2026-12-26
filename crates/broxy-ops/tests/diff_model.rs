use broxy_ops::{DiffKind, DiffOutcome, diff_bytes, unified_diff};
use proptest::prelude::*;
use proptest::test_runner::RngSeed;

// Decoder written from the unified format: a nonempty range counts from one,
// an empty range counts preceding lines. Validate BOTH source and output cursors.
fn range(raw: &str, sign: char) -> Result<(usize, usize), String> {
    let raw = raw.strip_prefix(sign).ok_or("range sign")?;
    let (start, count) = raw.split_once(',').unwrap_or((raw, "1"));
    let start = start.parse::<usize>().map_err(|e| e.to_string())?;
    let count = count.parse::<usize>().map_err(|e| e.to_string())?;
    let index = start
        .checked_sub(usize::from(count != 0))
        .ok_or("line zero")?;
    Ok((index, count))
}

fn apply_unified_patch(original: &str, patch: &str) -> Result<String, String> {
    if patch.is_empty() {
        return Ok(original.into());
    }
    let old: Vec<_> = original.split_inclusive('\n').collect();
    let mut records = patch.split_inclusive('\n').peekable();
    if records.next() != Some("--- A\n") || records.next() != Some("+++ B\n") {
        return Err("file labels".into());
    }
    let mut result = String::new();
    let (mut i, mut j) = (0, 0);
    while let Some(header) = records.next() {
        let header = header
            .strip_prefix("@@ ")
            .and_then(|s| s.strip_suffix(" @@\n"))
            .ok_or("header")?;
        let (from, to) = header.split_once(' ').ok_or("two ranges")?;
        let (src, removed) = range(from, '-')?;
        let (dst, added) = range(to, '+')?;
        let gap = old.get(i..src).ok_or("source coordinate")?;
        if j + gap.len() != dst {
            return Err("destination coordinate".into());
        }
        for line in gap {
            result.push_str(line);
        }
        (i, j) = (src, dst);
        while records.peek().is_some_and(|s| !s.starts_with("@@ ")) {
            let line = records.next().ok_or("missing edit")?;
            let (sign, mut payload) = line.split_at_checked(1).ok_or("bad edit")?;
            if records
                .next_if_eq(&"\\ No newline at end of file\n")
                .is_some()
            {
                payload = payload.strip_suffix('\n').ok_or("newline marker")?;
            }
            if !matches!(sign, "-" | "+" | " ") {
                return Err("bad edit".into());
            }
            if sign != "+" {
                if old.get(i) != Some(&payload) {
                    return Err("mismatched source".into());
                }
                i += 1;
            }
            if sign != "-" {
                result.push_str(payload);
                j += 1;
            }
        }
        if (i - src, j - dst) != (removed, added) {
            return Err("hunk counts".into());
        }
    }
    for line in &old[i..] {
        result.push_str(line);
    }
    Ok(result)
}

fn lines() -> impl Strategy<Value = String> {
    let line = prop::sample::select(vec![
        "",
        "x",
        "y",
        "λ",
        "+",
        "@@ ",
        "\r",
        "\\ No newline at end of file",
    ]);
    (
        prop::collection::vec((line, any::<bool>()), 0..20),
        any::<bool>(),
    )
        .prop_map(|(rows, final_lf)| {
            let mut text = String::new();
            for (body, crlf) in rows {
                text.push_str(body);
                text.push_str(if crlf { "\r\n" } else { "\n" });
            }
            if !final_lf {
                text.pop();
            }
            text
        })
}

fn gate_cases(default: u32) -> u32 {
    std::env::var("BROXY_GATE_CASES").map_or(default, |value| {
        default.max(value.parse().expect("BROXY_GATE_CASES must be a u32"))
    })
}

proptest! {
    #![proptest_config(ProptestConfig { cases: gate_cases(512), rng_seed: RngSeed::Fixed(0xd1ff), ..ProptestConfig::default() })]
    #[test]
    fn patch_round_trip(a in lines(), b in lines(), prefix in lines(), suffix in lines()) {
        let a = format!("{prefix}{a}{suffix}");
        let b = format!("{prefix}{b}{suffix}");
        let patch = unified_diff(&a, &b, "A", "B");
        prop_assert_eq!(patch.identical, a == b);
        prop_assert_eq!(apply_unified_patch(&a, &patch.unified).map_err(TestCaseError::fail)?, b.as_str());
        let outcome = diff_bytes(a.as_bytes(), b.as_bytes(), "A", "B");
        if a == b { prop_assert_eq!(outcome, DiffOutcome::Identical); }
        else { prop_assert_eq!(outcome, DiffOutcome::TextUnified(patch.unified)); }
    }

    #[test]
    fn every_byte_string_has_a_total_verdict(prefix in prop::collection::vec(any::<u8>(), 0..96),
        x in prop::collection::vec(any::<u8>(), 0..64), y in prop::collection::vec(any::<u8>(), 0..64)) {
        let mut a = prefix.clone(); a.extend(x);
        let mut b = prefix; b.extend(y);
        prop_assert_eq!(diff_bytes(&a, &a, "A", "B"), DiffOutcome::Identical);
        let actual = diff_bytes(&a, &b, "A", "B");
        if a == b { prop_assert_eq!(actual, DiffOutcome::Identical); }
        else if a.contains(&0) || b.contains(&0) || std::str::from_utf8(&a).is_err() || std::str::from_utf8(&b).is_err() {
            let first_diff = if let Some(i) = a.iter().zip(&b).position(|(x,y)| x != y) {
                let bit = (0u8..8).find(|k| (a[i] ^ b[i]) & (0x80 >> k) != 0).ok_or_else(|| TestCaseError::fail("missing bit"))?;
                DiffKind::Byte { byte_index: i, bit_in_byte: bit, global_bit: i * 8 + usize::from(bit) }
            } else { DiffKind::LengthOnly { common_prefix_bytes: a.len().min(b.len()) } };
            prop_assert_eq!(actual, DiffOutcome::BinaryDiffer { len_a:a.len(), len_b:b.len(), first_diff });
        } else {
            let DiffOutcome::TextUnified(text) = actual else { return Err(TestCaseError::fail("text expected")) };
            prop_assert_eq!(apply_unified_patch(std::str::from_utf8(&a)?, &text).map_err(TestCaseError::fail)?, std::str::from_utf8(&b)?);
        }
    }
}

#[test]
fn gnu_zero_context_corpus() {
    // Captured with GNU diff -U0 --label A --label B. GNU omits ",1";
    // both spellings denote one line. Compare every header and payload.
    for (a, b, gnu_body) in [
        ("", "y\n", "@@ -0,0 +1 @@\n+y\n"),
        ("x\n", "", "@@ -1 +0,0 @@\n-x\n"),
        ("x\nz\n", "x\ny\nz\n", "@@ -1,0 +2 @@\n+y\n"),
        ("x\ny\nz\n", "x\nz\n", "@@ -2 +1,0 @@\n-y\n"),
        ("z\n", "x\nz\n", "@@ -0,0 +1 @@\n+x\n"),
        ("x\nz\n", "z\n", "@@ -1 +0,0 @@\n-x\n"),
        (
            "x\n",
            "x\nz",
            "@@ -1,0 +2 @@\n+z\n\\ No newline at end of file\n",
        ),
        (
            "a\nb\nc\n",
            "x\nb\ny\n",
            "@@ -1 +1 @@\n-a\n+x\n@@ -3 +3 @@\n-c\n+y\n",
        ),
        (
            "a\r\nb",
            "a\nb\n",
            "@@ -1,2 +1,2 @@\n-a\r\n-b\n\\ No newline at end of file\n+a\n+b\n",
        ),
    ] {
        let patch = unified_diff(a, b, "A", "B").unified;
        let mut normalized = String::new();
        for row in patch
            .strip_prefix("--- A\n+++ B\n")
            .expect("labels")
            .split_inclusive('\n')
        {
            if row.starts_with("@@ ") {
                normalized.push_str(&row.replace(",1 ", " "));
            } else {
                normalized.push_str(row);
            }
        }
        assert_eq!(normalized, gnu_body);
        assert_eq!(apply_unified_patch(a, &patch).expect("apply"), b);
    }
}

#[test]
fn patch_decoder_rejects_false_coordinates_on_either_side() {
    for header in ["@@ -2,0 +2,1 @@", "@@ -1,0 +1,1 @@", "@@ -1,1 +2,1 @@"] {
        assert!(apply_unified_patch("x\nz\n", &format!("--- A\n+++ B\n{header}\n+y\n")).is_err());
    }
}

#[test]
fn deletion_breaks_lcs_ties_and_edit_budget_is_inclusive() -> Result<(), String> {
    let tie = unified_diff("a\nb\n", "b\na\n", "A", "B");
    assert_eq!(
        tie.unified,
        "--- A\n+++ B\n@@ -1,1 +0,0 @@\n-a\n@@ -2,0 +2,1 @@\n+a\n"
    );
    // Bounded linear-space Myers solves small edits across arbitrarily long files
    // instead of blowing up at the old 250,000-cell DP limit (500 lines).
    for lines in [499, 500, 501, 1_000, 10_000, 50_000] {
        let mut old = String::with_capacity(lines * 28);
        let mut new = String::with_capacity(lines * 28);
        for idx in 0..lines {
            let line = format!("record {idx:06} value alpha\n");
            old.push_str(&line);
            if idx == 0 {
                new.push_str("begin updated\n");
            } else if idx + 1 == lines {
                new.push_str("end updated\n");
            } else {
                new.push_str(&line);
            }
        }
        let patch = unified_diff(&old, &new, "A", "B");
        assert_eq!((patch.removed_lines, patch.added_lines), (2, 2));
        assert_eq!(apply_unified_patch(&old, &patch.unified)?, new);
    }
    Ok(())
}

#[test]
fn binary_identity_and_first_difference_are_explicit() {
    assert_eq!(
        diff_bytes(b"\xff\0", b"\xff\0", "A", "B"),
        DiffOutcome::Identical
    );
    assert_eq!(
        diff_bytes(b"x\0", b"x\0y", "A", "B"),
        DiffOutcome::BinaryDiffer {
            len_a: 2,
            len_b: 3,
            first_diff: DiffKind::LengthOnly {
                common_prefix_bytes: 2
            }
        }
    );
    assert_eq!(
        diff_bytes(b"x\xff", b"x\xfe", "A", "B"),
        DiffOutcome::BinaryDiffer {
            len_a: 2,
            len_b: 2,
            first_diff: DiffKind::Byte {
                byte_index: 1,
                bit_in_byte: 7,
                global_bit: 15
            }
        }
    );
}

// A byte offset can fit usize even when the corresponding bit offset doesn't
// (on a 32-bit target this boundary is only 512 MiB).
#[test]
fn large_byte_offsets_keep_their_exact_global_bit() {
    let index = usize::MAX / 8 + 1;
    let comparison = broxy_ops::EqVerdict::Different {
        len_a: index + 1,
        len_b: index + 1,
        first_diff_byte: index,
        first_diff_bit: 7,
        byte_a: Some(0),
        byte_b: Some(1),
    };
    assert_eq!(
        comparison.diff_kind(),
        Some(DiffKind::WideByte {
            byte_index: index,
            bit_in_byte: 7,
            global_bit: u128::try_from(index).expect("usize fits") * 8 + 7,
        })
    );
}

#[test]
fn large_shift_repeat_and_trailing_newline_families_stay_minimal() -> Result<(), String> {
    const N: usize = 10_000;
    let base: Vec<String> = (0..N)
        .map(|idx| format!("record {idx:06} value alpha\n"))
        .collect();
    let old_base: String = base.concat();

    // shift: insert 1 line at top, drop 1 line at bottom -> exact D = 2 (1 delete, 1 insert).
    let mut shifted = String::with_capacity(old_base.len() + 16);
    shifted.push_str("first new\n");
    for line in base.iter().take(N - 1) {
        shifted.push_str(line);
    }
    let shift_patch = unified_diff(&old_base, &shifted, "A", "B");
    assert_eq!((shift_patch.removed_lines, shift_patch.added_lines), (1, 1));
    assert_eq!(
        apply_unified_patch(&old_base, &shift_patch.unified)?,
        shifted
    );

    // repeat: 10,000 identical lines with both edges replaced -> exact D = 4 (2, 2).
    let repeated_middle = "repeat value\n".repeat(N - 2);
    let old_repeat = format!("repeat value\n{repeated_middle}repeat value\n");
    let new_repeat = format!("begin updated\n{repeated_middle}end updated\n");
    let repeat_patch = unified_diff(&old_repeat, &new_repeat, "A", "B");
    assert_eq!(
        (repeat_patch.removed_lines, repeat_patch.added_lines),
        (2, 2)
    );
    assert_eq!(
        apply_unified_patch(&old_repeat, &repeat_patch.unified)?,
        new_repeat
    );

    // lf: 10,000 lines without trailing LF and edge replacements -> exact D = 4 (2, 2).
    let mut old_lf = old_base;
    old_lf.pop();
    let mut new_lf = String::with_capacity(old_lf.len());
    new_lf.push_str("begin updated\n");
    for line in base.iter().skip(1).take(N - 2) {
        new_lf.push_str(line);
    }
    new_lf.push_str("end updated");
    let lf_patch = unified_diff(&old_lf, &new_lf, "A", "B");
    assert_eq!((lf_patch.removed_lines, lf_patch.added_lines), (2, 2));
    assert!(lf_patch.unified.contains("\\ No newline at end of file\n"));
    assert_eq!(apply_unified_patch(&old_lf, &lf_patch.unified)?, new_lf);

    Ok(())
}

#[test]
fn dense_mismatch_falls_back_safely_with_exact_round_trip() -> Result<(), String> {
    const N: usize = 10_000;
    let mut old = String::with_capacity(N * 28);
    let mut new = String::with_capacity(N * 28);
    for idx in 0..N {
        old.push_str(&format!("record {idx:06} value alpha\n"));
        new.push_str(&format!("record {idx:06} value bravo\n"));
    }
    let patch = unified_diff(&old, &new, "A", "B");
    assert_eq!((patch.removed_lines, patch.added_lines), (N, N));
    assert_eq!(apply_unified_patch(&old, &patch.unified)?, new);
    Ok(())
}

#[test]
fn myers_edit_distance_budget_boundary_is_exact() -> Result<(), String> {
    const MYERS_MAX_D: usize = 2_048;
    const SHARED: usize = 100;

    let build = |old_head: usize, new_head: usize, old_tail: usize, new_tail: usize| {
        let mut old = String::new();
        let mut new = String::new();
        for idx in 0..old_head {
            old.push_str(&format!("old-head-{idx}\n"));
        }
        for idx in 0..new_head {
            new.push_str(&format!("new-head-{idx}\n"));
        }
        for idx in 0..SHARED {
            let line = format!("shared-{idx}\n");
            old.push_str(&line);
            new.push_str(&line);
        }
        for idx in 0..old_tail {
            old.push_str(&format!("old-tail-{idx}\n"));
        }
        for idx in 0..new_tail {
            new.push_str(&format!("new-tail-{idx}\n"));
        }
        (old, new)
    };

    // Even exact boundary: D = 2048 == MYERS_MAX_D keeps the 100 shared middle lines.
    let (old_eq, new_eq) = build(512, 512, 512, 512);
    let eq_patch = unified_diff(&old_eq, &new_eq, "A", "B");
    assert_eq!(eq_patch.removed_lines + eq_patch.added_lines, MYERS_MAX_D);
    assert_eq!((eq_patch.removed_lines, eq_patch.added_lines), (1_024, 1_024));
    assert_eq!(apply_unified_patch(&old_eq, &eq_patch.unified)?, new_eq);

    // Even over budget: D = 2050 == MYERS_MAX_D + 2 falls back to whole-range replacement.
    let (old_over, new_over) = build(513, 513, 512, 512);
    let over_patch = unified_diff(&old_over, &new_over, "A", "B");
    assert_eq!(
        (over_patch.removed_lines, over_patch.added_lines),
        (1_025 + SHARED, 1_025 + SHARED)
    );
    assert_eq!(
        apply_unified_patch(&old_over, &over_patch.unified)?,
        new_over
    );

    // Odd exact boundary: D = 2047 (<= MAX_D) stays minimal; D = 2049 (> MAX_D) falls back.
    let (old_odd_ok, new_odd_ok) = build(512, 512, 512, 511);
    let odd_ok_patch = unified_diff(&old_odd_ok, &new_odd_ok, "A", "B");
    assert_eq!(
        (odd_ok_patch.removed_lines, odd_ok_patch.added_lines),
        (1_024, 1_023)
    );
    assert_eq!(
        apply_unified_patch(&old_odd_ok, &odd_ok_patch.unified)?,
        new_odd_ok
    );

    let (old_odd_over, new_odd_over) = build(514, 512, 512, 511);
    let odd_over_patch = unified_diff(&old_odd_over, &new_odd_over, "A", "B");
    assert_eq!(
        (odd_over_patch.removed_lines, odd_over_patch.added_lines),
        (1_026 + SHARED, 1_023 + SHARED)
    );
    assert_eq!(
        apply_unified_patch(&old_odd_over, &odd_over_patch.unified)?,
        new_odd_over
    );

    // Extreme length delta boundary: |n - m| == MAX_D keeps the single matching line,
    // while |n - m| == MAX_D + 1 triggers immediate fallback.
    let mut old_skew_ok = String::new();
    for idx in 0..1_024 {
        old_skew_ok.push_str(&format!("before-{idx}\n"));
    }
    old_skew_ok.push_str("anchor\n");
    for idx in 0..1_024 {
        old_skew_ok.push_str(&format!("after-{idx}\n"));
    }
    let skew_ok = unified_diff(&old_skew_ok, "anchor\n", "A", "B");
    assert_eq!((skew_ok.removed_lines, skew_ok.added_lines), (MYERS_MAX_D, 0));
    assert_eq!(apply_unified_patch(&old_skew_ok, &skew_ok.unified)?, "anchor\n");

    let old_skew_over = format!("extra\n{old_skew_ok}");
    let skew_over = unified_diff(&old_skew_over, "anchor\n", "A", "B");
    assert_eq!(
        (skew_over.removed_lines, skew_over.added_lines),
        (MYERS_MAX_D + 2, 1)
    );
    assert_eq!(
        apply_unified_patch(&old_skew_over, &skew_over.unified)?,
        "anchor\n"
    );

    Ok(())
}

fn reference_min_edit_distance(old: &[&str], new: &[&str]) -> usize {
    let mut dp = vec![0usize; new.len() + 1];
    for a in old {
        let mut prev_diag = 0usize;
        for (j, b) in new.iter().enumerate() {
            let saved = dp[j + 1];
            dp[j + 1] = if a == b {
                prev_diag + 1
            } else {
                dp[j + 1].max(dp[j])
            };
            prev_diag = saved;
        }
    }
    let lcs = dp[new.len()];
    old.len() + new.len() - 2 * lcs
}

#[test]
fn small_corpus_matches_reference_lcs_optimality() -> Result<(), String> {
    let cases = [
        ("", ""),
        ("", "\n"),
        ("\n", ""),
        ("a", "a\n"),
        ("a\n", "a"),
        ("a\nb\n", "b\na\n"),
        ("a\nb\nc\n", "c\nb\na\n"),
        ("x\na\nb\n", "b\na\n"),
        ("a\na\na\n", "b\na\na\nc\n"),
        ("a\nb\na\nb\na\n", "b\na\nb\na\nb\n"),
        ("a\nc\na\np\n", "z\na\nq\n"),
        ("\n\na\n\n", "\na\n\n\n"),
        ("a\nb\nc", "b\nc\nd"),
        ("a\na\nb\na\n", "a\nb\nb\na"),
    ];
    for (old, new) in cases {
        let old_lines: Vec<_> = old.split_inclusive('\n').collect();
        let new_lines: Vec<_> = new.split_inclusive('\n').collect();
        let expected_d = reference_min_edit_distance(&old_lines, &new_lines);
        let patch = unified_diff(old, new, "A", "B");
        assert_eq!(
            patch.removed_lines + patch.added_lines,
            expected_d,
            "non-optimal diff for {old:?} -> {new:?}: {}",
            patch.unified
        );
        assert_eq!(apply_unified_patch(old, &patch.unified)?, new);
    }

    // Deterministic sweep across short repetitive and shifted line sequences.
    let alphabet = ["a\n", "b\n", "c\n", "\n"];
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next_usize = |bound: usize| -> usize {
        state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        usize::try_from((state >> 33) % u64::try_from(bound).expect("bound fits u64"))
            .expect("index fits usize")
    };
    for _ in 0..400 {
        let len_a = next_usize(18);
        let len_b = next_usize(18);
        let mut old = String::new();
        let mut new = String::new();
        for _ in 0..len_a {
            old.push_str(alphabet[next_usize(alphabet.len())]);
        }
        for _ in 0..len_b {
            new.push_str(alphabet[next_usize(alphabet.len())]);
        }
        if next_usize(4) == 0 && !old.is_empty() {
            old.pop();
        }
        if next_usize(4) == 0 && !new.is_empty() {
            new.pop();
        }
        let old_lines: Vec<_> = old.split_inclusive('\n').collect();
        let new_lines: Vec<_> = new.split_inclusive('\n').collect();
        let expected_d = reference_min_edit_distance(&old_lines, &new_lines);
        let patch = unified_diff(&old, &new, "A", "B");
        assert_eq!(patch.identical, old == new);
        assert_eq!(
            patch.removed_lines + patch.added_lines,
            expected_d,
            "non-optimal diff for {old:?} -> {new:?}"
        );
        assert_eq!(apply_unified_patch(&old, &patch.unified)?, new);
    }
    Ok(())
}
