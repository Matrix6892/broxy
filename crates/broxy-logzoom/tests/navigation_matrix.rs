//! Offline cost of a successful lookup, measured in returned UTF-8 bytes and requests.
//! The old path asks for the smallest single slice covering the same ±3 neighborhoods.
use broxy_logzoom::{
    ByteBudget, Context, ExitOutcome, LogStore, LogView, RedactedTranscript, TranscriptCapture,
    ViewFormat, domain::window::LineMap,
};
use broxy_vault::{RefHandle, RefKind};
use std::num::NonZeroUsize;

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;
const KEY: &str = "log_cafe";

// Literal anchors and independent facts. The stored inputs have already passed redaction.
const TASKS: [(&str, &str, i32); 6] = [
    ("error[E0308]", "  --> src/cache.rs:17:4", 101),
    ("diff --git a/main b/main", "+timeout = 45", 0),
    ("running 6 tests", "test cache::insert ... ok", 0),
    ("retrying", "interval 240 ms", 0),
    ("остановка", "предел 32 МБ", 9),
    ("request rejected", "HTTP 429", 22),
];

#[derive(Default)]
struct Cost {
    calls: usize,
    bytes: usize,
}

impl Cost {
    fn record(&mut self, text: &str, note: Option<&str>) {
        self.calls += 1;
        self.bytes += text.len() + note.map_or(0, |s| s.len() + "broxy: \n".len());
    }
}

#[test]
fn twenty_four_fact_lookups() -> Result {
    let (mut old, mut new) = (Cost::default(), Cost::default());
    for (anchor, gold, code) in TASKS {
        // Coordinates in the small retained region, with an optional gap BEFORE row 4.
        for (position, second, gap) in [
            (1usize, None, 0usize),
            (7, None, 0),
            (3, Some(6), 0),
            (5, None, 40),
        ] {
            let mut rows = ["repeat"; 10];
            let redacted = RefHandle::build(RefKind::Secret, "cafe", b"synthetic")?;
            let value = format!("token={}", redacted.as_str());
            rows[5] = &value;
            *rows.get_mut(position - 1).ok_or("bad anchor")? = anchor;
            if let Some(n) = second {
                *rows.get_mut(n - 1).ok_or("bad second anchor")? = anchor;
            }
            rows[3] = gold;
            let first = if gap > 0 {
                4
            } else {
                position.saturating_sub(3).max(1)
            };
            let last = (second.unwrap_or(position) + 3).min(rows.len());
            let mut expected = String::new();
            for n in first..=last {
                let line = rows.get(n - 1).ok_or("bad expected range")?;
                expected.push_str(&format!("{}: {line}\n", n + gap));
            }
            let mut store = LogStore::new();
            let handle = RefHandle::build(RefKind::Log, "cafe", b"log")?;
            let jumps = if gap == 0 { vec![] } else { vec![(4, gap)] };
            let map = LineMap::new(jumps, rows.len() + 80)?;
            let input = RedactedTranscript {
                capture: TranscriptCapture::Combined(format!(
                    "{}\n{}",
                    rows.join("\n"),
                    "background\n".repeat(80)
                )),
                outcome: ExitOutcome::ExitCode(code),
                truncated: gap != 0,
            };
            let digest = input.render(map, Some((&mut store, handle, 0)));
            assert_eq!(digest.starts_with("FAILED"), code != 0);
            if code != 0 {
                assert!(digest.contains(&format!("exit code {code}")));
            }
            let pattern = anchor.replace('[', "\\[").replace(']', "\\]");
            let hits = store.grep(KEY, &pattern, 50)?;
            let mut baseline = String::new();
            for hit in &hits {
                baseline.push_str(&format!("{}: {}\n", hit.line_number, hit.text));
            }
            assert_eq!(hits.len(), 1 + usize::from(second.is_some()));
            assert!(!baseline.contains(gold));
            old.record(&baseline, None);
            let begin = hits
                .first()
                .ok_or("missing anchor")?
                .line_number
                .saturating_sub(3)
                .max(1);
            let end = hits.last().ok_or("missing anchor")?.line_number + 3;
            let slice = store.slice(KEY, begin, end)?;
            assert!(slice.contains(gold));
            old.record(&slice, None);

            let view = LogView::Grep {
                pattern,
                max_matches: 50,
                from: NonZeroUsize::MIN,
                context: Context::try_from(3)?,
                output: ViewFormat::Numbered(ByteBudget::try_from(16 * 1024)?),
            };
            let page = store.view_at(KEY, view, 1)?;
            assert_eq!(page.text, expected, "{anchor} at {position}");
            assert_eq!(page.text.matches(gold).count(), 1);
            assert_eq!(page.truncation_notice.is_some(), gap != 0);
            assert!(!page.text.contains("background"));
            new.record(&page.text, page.truncation_notice.as_deref());
        }
    }
    assert_eq!((old.calls, new.calls), (48, 24));
    println!(
        "facts=24 before_calls={} after_calls={} before_bytes={} after_bytes={}",
        old.calls, new.calls, old.bytes, new.bytes
    );
    Ok(())
}
