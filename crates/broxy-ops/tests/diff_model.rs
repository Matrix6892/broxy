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
fn deletion_breaks_lcs_ties_and_matrix_budget_is_inclusive() -> Result<(), String> {
    let tie = unified_diff("a\nb\n", "b\na\n", "A", "B");
    assert_eq!(
        tie.unified,
        "--- A\n+++ B\n@@ -1,1 +0,0 @@\n-a\n@@ -2,0 +2,1 @@\n+a\n"
    );
    // The existing 250,000-cell budget includes the empty suffix row and column.
    for (lines, changes) in [(499, 2), (500, 500)] {
        let middle = "shared\n".repeat(lines - 2);
        let old = format!("old\n{middle}before\n");
        let new = format!("new\n{middle}after\n");
        let patch = unified_diff(&old, &new, "A", "B");
        assert_eq!((patch.removed_lines, patch.added_lines), (changes, changes));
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
