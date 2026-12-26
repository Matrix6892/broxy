use broxy_logzoom::{
    ByteBudget, Context, ExitOutcome, LineRange, LogStore, LogView, RawSlice, RedactedTranscript,
    TranscriptCapture, ViewFormat, domain::window::LineMap,
};
use broxy_vault::{RefHandle, RefKind};
use std::num::NonZeroUsize;

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;
const KEY: &str = "log_cafe";

#[test]
fn final_budget_keeps_whole_rows_and_prior_notices() -> Result {
    let mut page = RawSlice {
        text: "1: ok\n2..4: ёж\n9: end\n".into(),
        truncation_notice: Some("capture incomplete".into()),
    };
    let mut request = LogView::Slice {
        lines: LineRange::try_from((1, 9))?,
        budget: ByteBudget::try_from(13)?,
    };
    request.limit_rendered(&mut page);
    assert_eq!(page.text, "1: ok\n");
    let note = page.truncation_notice.as_deref().ok_or("missing continuation")?;
    assert!(note.contains("line 2 through 9") && note.contains("capture incomplete"));
    assert!(note.contains("2..2") && !note.contains('ё'));
    request = LogView::Grep {
        pattern: String::new(),
        max_matches: 1,
        from: NonZeroUsize::MIN,
        context: Context::try_from(0)?,
        output: ViewFormat::Raw,
    };
    let before = page.clone();
    request.limit_rendered(&mut page);
    assert_eq!(before, page);
    Ok(())
}

fn log(text: &str, jumps: Vec<(usize, usize)>) -> Result<LogStore> {
    let mut store = LogStore::new();
    let handle = RefHandle::build(RefKind::Log, "cafe", b"log")?;
    let capture = RedactedTranscript {
        capture: TranscriptCapture::Combined(text.into()),
        outcome: ExitOutcome::Success,
        truncated: !jumps.is_empty(),
    };
    capture.render(
        LineMap::new(jumps, text.lines().count())?,
        Some((&mut store, handle, 0)),
    );
    Ok(store)
}

fn grep(
    store: &mut LogStore,
    pattern: &str,
    radius: usize,
    output: ViewFormat,
) -> Result<RawSlice> {
    Ok(store.view_at(
        KEY,
        LogView::Grep {
            pattern: pattern.into(),
            max_matches: 50,
            from: NonZeroUsize::MIN,
            context: Context::try_from(radius)?,
            output,
        },
        1,
    )?)
}

#[test]
fn a_starting_row_covers_its_longest_match_before_paging() -> Result {
    let mut store = log("x BEGIN\nEND\nz\nx\n", vec![(4, 2)])?;
    for (output, expected) in [
        (ViewFormat::Raw, "x BEGIN\nEND\n"),
        (
            ViewFormat::Numbered(ByteBudget::try_from(128)?),
            "1: x BEGIN\n2: END\n",
        ),
        (
            ViewFormat::Numbered(ByteBudget::try_from(11)?),
            "1: x BEGIN\n",
        ),
    ] {
        let page = store.view_at(
            KEY,
            LogView::Grep {
                pattern: r"x|BEGIN\nEND".into(),
                max_matches: 1,
                from: NonZeroUsize::MIN,
                context: Context::try_from(0)?,
                output,
            },
            1,
        )?;
        assert_eq!(page.text, expected);
        let notice = page.truncation_notice.ok_or("missing continuation")?;
        assert_eq!(notice.contains("2..2"), expected == "1: x BEGIN\n");
        assert!(notice.contains("--from 6"));
        assert!(notice.contains("--limit 1 -- '"));
    }
    let mut last = log("x BEGIN\nEND\nz\n", vec![])?;
    let page = grep(&mut last, r"x|BEGIN\nEND", 0, ViewFormat::Raw)?;
    assert_eq!(page.text, "x BEGIN\nEND\n");
    assert_eq!(page.truncation_notice, None);
    Ok(())
}

#[test]
fn context_finds_the_fact_missing_from_hits_and_merges_overlaps() -> Result {
    let mut store = log(
        "outside\nstart\nhit hit\nanswer\nhit\nend\noutside\n",
        vec![],
    )?;
    let baseline = store.grep(KEY, "hit", 50)?;
    assert_eq!(baseline.len(), 2);
    assert!(baseline.iter().all(|hit| !hit.text.contains("answer")));
    let view = grep(
        &mut store,
        "hit",
        1,
        ViewFormat::Numbered(ByteBudget::try_from(256)?),
    )?;
    assert_eq!(
        view.text,
        "2: start\n3: hit hit\n4: answer\n5: hit\n6: end\n"
    );
    assert_eq!(view.truncation_notice, None);
    Ok(())
}

#[test]
fn gaps_are_barriers_even_for_raw_and_multiline_matches() -> Result {
    let mut store = log("near\nhit\nfar\nfar\n", vec![(3, 1)])?;
    let page = grep(&mut store, "hit", 3, ViewFormat::Raw)?;
    assert_eq!(page.text, "near\nhit\n");
    assert!(page.truncation_notice.is_some());
    assert!(
        grep(&mut store, "hit\nfar", 1, ViewFormat::Raw)?
            .text
            .is_empty()
    );
    let slice = store.view_at(
        KEY,
        LogView::Slice {
            lines: LineRange::try_from((1, 5))?,
            budget: ByteBudget::try_from(128)?,
        },
        1,
    )?;
    assert_eq!(slice.text, "1: near\n2: hit\n4..5: far\n");
    assert!(slice.truncation_notice.is_some());
    Ok(())
}

#[test]
fn greedy_search_finds_each_retained_match_instead_of_swallowing_both() -> Result {
    let mut store = log("BEGIN a\nend\nBEGIN b\nend\n", vec![(3, 9)])?;
    let pattern = "(?s)BEGIN.*end";
    let page = grep(
        &mut store,
        pattern,
        0,
        ViewFormat::Numbered(ByteBudget::try_from(256)?),
    )?;
    assert_eq!(page.text, "1: BEGIN a\n2: end\n12: BEGIN b\n13: end\n");
    assert!(page.truncation_notice.is_some());
    let found = store.grep(KEY, pattern, 50)?;
    assert_eq!(
        found.iter().map(|m| m.line_number).collect::<Vec<_>>(),
        [1, 12]
    );
    assert!(
        grep(&mut store, "end\\nBEGIN", 0, ViewFormat::Raw)?
            .text
            .is_empty()
    );
    assert_eq!(
        grep(&mut store, "^BEGIN", 0, ViewFormat::Raw)?.text,
        "BEGIN a\n"
    );
    Ok(())
}

#[test]
fn byte_limit_keeps_a_route_to_the_next_hit_without_echoing_the_query() -> Result {
    let mut store = log("hit\nanswer\noutside\nhit\nmore\n", vec![])?;
    let page = grep(
        &mut store,
        "hit",
        1,
        ViewFormat::Numbered(ByteBudget::try_from(7)?),
    )?;
    assert_eq!(page.text, "1: hit\n");
    let note = page.truncation_notice.ok_or("missing continuation")?;
    assert!(note.contains("2..2") && !note.contains("hit"));
    assert!(note.contains("--from 4") && note.contains("-C 1") && note.contains("--max-bytes 7"));
    let mut last = log("hit\nanswer\n", vec![])?;
    let only = grep(
        &mut last,
        "hit",
        1,
        ViewFormat::Numbered(ByteBudget::try_from(7)?),
    )?;
    assert!(
        only.truncation_notice
            .is_some_and(|n| !n.contains("--from"))
    );
    Ok(())
}

#[test]
fn drill_hint_reuses_one_reference_and_only_advertises_addressable_views() {
    let raw = "sample detail\n".repeat(400);
    let digest = |reference| broxy_logzoom::build_digest(&raw, reference, &Default::default()).digest;
    let live = digest(KEY);
    assert_eq!(live.matches(KEY).count(), 1);
    for hint in ["slice <ref> <a..b>", "grep <ref> <pat>", "facts <ref> <key>"] {
        assert!(live.contains(hint), "{live}");
        assert!(!digest("").contains(hint));
    }
}

#[test]
fn large_digest_indexes_only_addressable_sections_without_their_payload() -> Result {
    let body = "diff --git private/path hidden\n@@ -1 +1 @@\n+private\nrunning 1 test\ntest private ... ok\ntest result: ok\nerror: E42\n  --> src/main.rs:1:2\n";
    let digest = |text: &str| broxy_logzoom::build_digest(text, KEY, &Default::default()).digest;
    assert!(!digest(body).contains("[SECTIONS]"));
    let text = format!("{body}{}", "filler row\n".repeat(420));
    let report = digest(&text);
    assert!(
        report.contains("[SECTIONS] diff 1..3 | tests 4..6 | diagnostic 7..8\n"),
        "{report}"
    );
    assert!(!report.contains("private"));
    let cap = broxy_logzoom::LogStoreConfig {
        max_total_bytes: 64,
        ..Default::default()
    };
    let mut store = LogStore::with_config(cap);
    let handle = RefHandle::build(RefKind::Log, "cafe", b"log")?;
    let short = store.ingest(handle, &text, &Default::default());
    assert!(!short.digest.contains("tests 4..6"));
    assert_eq!(short.digest.len(), short.digest_chars);
    Ok(())
}

#[test]
fn budget_uses_whole_rows_and_suggests_progress_at_utf8_boundaries() -> Result {
    let mut store = log("λ\nabc\nabc\nabc\nd\n", vec![])?;
    let page = |store: &mut LogStore, first, cap| -> Result<RawSlice> {
        Ok(store.view_at(
            KEY,
            LogView::Slice {
                lines: LineRange::try_from((first, 5))?,
                budget: ByteBudget::try_from(cap)?,
            },
            1,
        )?)
    };
    let too_small = page(&mut store, 1, 5)?;
    assert!(too_small.text.is_empty());
    assert!(
        too_small
            .truncation_notice
            .is_some_and(|n| n.contains("--raw") && n.contains("1..1"))
    );
    let exact = page(&mut store, 1, 6)?;
    assert_eq!(exact.text, "1: λ\n");
    assert!(exact.truncation_notice.is_some_and(|n| n.contains("2..5")));
    let rest = page(&mut store, 2, 15)?;
    assert_eq!(rest.text, "2..4: abc\n5: d\n");
    assert_eq!(rest.truncation_notice, None);
    let search = grep(
        &mut store,
        "abc",
        1,
        ViewFormat::Numbered(ByteBudget::try_from(13)?),
    )?;
    assert_eq!(search.text, "1: λ\n2: abc\n");
    let note = search.truncation_notice.ok_or("missing continuation")?;
    assert!(note.contains("3..3") && !note.contains("abc"));
    assert_eq!(store.slice_raw(KEY, 1, 5)?.text, "λ\nabc\nabc\nabc\nd\n");
    Ok(())
}

#[test]
fn fragmented_matching_context_never_folds_across_gaps_or_loses_the_last_coordinate() -> Result {
    let mut store = log("same\nsame\nsame\nsame\n", vec![(3, usize::MAX - 4)])?;
    let last = usize::MAX;
    let previous = last - 1;
    let page = store.view_at(
        KEY,
        LogView::Slice {
            lines: LineRange::try_from((1, last))?,
            budget: ByteBudget::try_from(128)?,
        },
        1,
    )?;
    assert_eq!(page.text, format!("1..2: same\n{previous}..{last}: same\n"));
    let found = grep(
        &mut store,
        "same",
        32,
        ViewFormat::Numbered(ByteBudget::try_from(128)?),
    )?;
    assert_eq!(
        found.text,
        format!("1: same\n2: same\n{previous}: same\n{last}: same\n")
    );
    let missing = store.view_at(
        KEY,
        LogView::Slice {
            lines: LineRange::try_from((3, 42))?,
            budget: ByteBudget::try_from(128)?,
        },
        1,
    )?;
    assert!(missing.text.is_empty() && missing.truncation_notice.is_some());
    Ok(())
}

#[test]
fn multiline_match_context_is_ordered_and_errors_hide_the_pattern() -> Result {
    let mut store = log("left\na\nb\nright\n\nλ\n", vec![])?;
    let found = grep(&mut store, "(?m)^a\\nb$", 1, ViewFormat::Raw)?;
    assert_eq!(found.text, "left\na\nb\nright\n");
    let blank = grep(&mut store, "(?m)^$", 1, ViewFormat::Raw)?;
    assert_eq!(blank.text, "right\n\nλ\n");
    let Err(err) = grep(&mut store, "private-marker[", 1, ViewFormat::Raw) else {
        return Err("invalid pattern accepted".into());
    };
    assert!(!err.to_string().contains("private-marker"));
    assert!(
        grep(&mut store, "missing", 3, ViewFormat::Raw)?
            .text
            .is_empty()
    );
    Ok(())
}

#[test]
fn section_index_obeys_gaps_and_a_constant_size_limit() -> Result {
    let mut store = LogStore::new();
    let text = "diff --git left right\n+line\n+line\n".repeat(180);
    let map = LineMap::new(vec![(2, 100)], text.lines().count())?;
    let handle = RefHandle::build(RefKind::Log, "cafe", b"log")?;
    let input = RedactedTranscript {
        capture: TranscriptCapture::Combined(text),
        outcome: ExitOutcome::Success,
        truncated: true,
    };
    let report = input.render(map, Some((&mut store, handle, 0)));
    let index = report
        .lines()
        .find(|line| line.starts_with("[SECTIONS]"))
        .ok_or("no index")?;
    assert!(index.starts_with("[SECTIONS] diff 104..106"));
    assert_eq!(index.matches("diff ").count(), 6);
    assert!(index.len() <= 222 && index.ends_with("..."));
    Ok(())
}

#[test]
fn retention_before_a_later_jump_must_not_create_empty_context_rows() -> Result {
    let mut store = LogStore::with_config(broxy_logzoom::LogStoreConfig {
        max_total_bytes: 6,
        ..Default::default()
    });
    let capture = RedactedTranscript {
        capture: TranscriptCapture::Combined("a\nhit\nc\nd\ne\n".into()),
        outcome: ExitOutcome::Success,
        truncated: true,
    };
    let handle = RefHandle::build(RefKind::Log, "cafe", b"log")?;
    capture.render(
        LineMap::new(vec![(5, 40)], 5)?,
        Some((&mut store, handle, 0)),
    );
    let budget = ByteBudget::try_from(128)?;
    let page = grep(&mut store, "hit", 3, ViewFormat::Numbered(budget))?;
    assert_eq!(page.text, "1: a\n2: hit\n");
    assert!(page.truncation_notice.is_some());
    let slice = store.view_at(
        KEY,
        LogView::Slice {
            lines: LineRange::try_from((1, 4))?,
            budget,
        },
        1,
    )?;
    assert_eq!(slice.text, page.text);
    assert!(slice.truncation_notice.is_some());
    Ok(())
}
