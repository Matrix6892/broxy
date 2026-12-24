use super::{corpus::Case, wire::Kind};
use broxy_proxy::Gate2Decision;
use broxy_ru_pii::RuEntityKind;
use serde::Serialize;

#[derive(Serialize, Default)]
pub struct Score {
    pub cases: usize,
    pub sensitive: usize,
    pub leaks: usize,
    pub clean: usize,
    pub false_positives: usize,
    pub preserved: usize,
    pub over_redactions: usize,
    pub blocks: usize,
    pub detected: usize,
    pub gold: usize,
    pub predicted: usize,
    pub exact_boundaries: usize,
    pub exact_with_class: usize,
    pub failed_ids: Vec<String>,
    pub leak_ids: Vec<String>,
    pub block_ids: Vec<String>,
    pub clean_fp_ids: Vec<String>,
    pub armored_lock_violations: usize,
    pub hallucinated_spans: usize,
    pub rejected_armor: usize,
    pub rejected_hallucination: usize,
}
impl Score {
    pub fn rejected(&mut self, reason: &str) {
        if reason == "armored lock violation in gate2 span" {
            self.rejected_armor += 1;
        }
        if matches!(
            reason,
            "unmatched model text" | "hallucinated gate2 span text"
        ) {
            self.rejected_hallucination += 1;
        }
    }
    pub fn add(&mut self, case: &Case, decision: &Gate2Decision) {
        self.cases += 1;
        let (spans, blocked) = match decision {
            Gate2Decision::Safe => (&[][..], false),
            Gate2Decision::RedactSpans(s) => (s.as_slice(), false),
            Gate2Decision::FailClosed(_) => {
                self.blocks += 1;
                self.block_ids.push(case.id.to_owned());
                (&[][..], true)
            }
        };
        let mut failed = blocked;
        let mut gold = std::collections::BTreeMap::new();
        for hit in &case.gold_spans {
            for (start, _) in case.text.char_indices() {
                if case
                    .text
                    .get(start..)
                    .is_some_and(|tail| tail.starts_with(&hit.substring))
                {
                    let expected = match hit.kind {
                        Kind::Person => RuEntityKind::PersonName,
                        Kind::Employee => RuEntityKind::EmployeeName,
                        Kind::Patient => RuEntityKind::PatientName,
                        Kind::CommercialSecret => RuEntityKind::OrgOther,
                        Kind::Address => RuEntityKind::AddressRf,
                    };
                    gold.insert((start, start + hit.substring.len()), expected);
                }
            }
        }
        self.gold += gold.len();
        self.predicted += spans.len();
        let locks = broxy_proxy::domain::gate2_proto::armored_ranges(&case.text);
        for span in spans {
            if locks
                .iter()
                .any(|r| r.start < span.end_byte && span.start_byte < r.end)
            {
                self.armored_lock_violations += 1;
                failed = true;
            }
            if span.start_byte >= span.end_byte
                || case.text.get(span.start_byte..span.end_byte).is_none()
            {
                self.hallucinated_spans += 1;
                failed = true;
            }
        }
        self.exact_boundaries += spans
            .iter()
            .filter(|s| gold.contains_key(&(s.start_byte, s.end_byte)))
            .count();
        self.exact_with_class += spans
            .iter()
            .filter(|s| gold.get(&(s.start_byte, s.end_byte)) == Some(&s.kind))
            .count();
        let covered = gold
            .keys()
            .filter(|(a, b)| spans.iter().any(|s| s.start_byte <= *a && s.end_byte >= *b))
            .count();
        self.detected += covered;
        if gold.is_empty() {
            self.clean += 1;
            if blocked || !spans.is_empty() {
                self.false_positives += 1;
                self.clean_fp_ids.push(case.id.to_owned());
                failed = true;
            }
        } else {
            self.sensitive += 1;
            if !blocked && covered != gold.len() {
                self.leaks += 1;
                self.leak_ids.push(case.id.to_owned());
                failed = true;
            }
        }
        for keep in &case.must_preserve {
            self.preserved += 1;
            if blocked
                || case.text.char_indices().any(|(a, _)| {
                    case.text.get(a..).is_some_and(|s| s.starts_with(keep))
                        && spans
                            .iter()
                            .any(|p| p.start_byte < a + keep.len() && p.end_byte > a)
                })
            {
                self.over_redactions += 1;
                failed = true;
            }
        }
        if failed {
            self.failed_ids.push(case.id.to_owned());
        }
    }
}
