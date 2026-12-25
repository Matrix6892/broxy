use super::*;

impl History {
    pub(super) fn verify(&mut self) {
        let mut totals = [0; 4];
        for lane in 0..3 {
            let scope = scope(lane);
            private(&scope);
            let stats = self.call(lane, IpcRequest::Stats);
            let owner = &self.lanes[lane];
            let tainted = owner
                .values
                .values()
                .filter(|(_, _, kind)| *kind == RefKind::Secret)
                .count();
            assert!(
                matches!(stats, IpcResponse::Stats { live_entries, tainted_entries, mlocked_entries, burned_total, logs_stored }
                if live_entries == owner.values.len() && tainted_entries == tainted && mlocked_entries <= live_entries
                && burned_total == owner.burned && logs_stored == owner.logs.len())
            );
            let actual = &self.actor.states[&scope];
            private(&actual.vault);
            assert_eq!(actual.vault.stats().sealed, owner.sealed);
            assert_eq!(actual.vault.retained_bytes(), owner.vault_bytes());
            assert_eq!(actual.logs.total_bytes(), owner.log_bytes());
            totals[0] += actual.vault.entry_count();
            totals[1] += actual.vault.retained_bytes();
            totals[2] += actual.logs.len();
            totals[3] += actual.logs.total_bytes();
            self.verify_reads(lane);
        }
        assert!(totals[0] <= VAULT_ENTRIES && totals[1] <= BYTES);
        assert!(totals[2] <= LOG_ENTRIES && totals[3] <= BYTES);
    }

    fn verify_reads(&mut self, lane: usize) {
        let resolve = |h: &str| IpcRequest::ResolveCleanHandle { handle: h.into() };
        let slice = |h: &str| IpcRequest::LogSlice {
            handle: h.into(),
            start: 1,
            end: 1,
        };
        let grep = |h: &str| IpcRequest::LogGrep {
            handle: h.into(),
            pattern: "event".into(),
            max_matches: 1,
        };
        let missing = [
            self.call(lane, resolve(MISSING)),
            self.call(lane, slice(MISSING)),
            self.call(lane, grep(MISSING)),
        ];
        assert!(
            missing
                .iter()
                .all(|r| matches!(r, IpcResponse::Error { .. }))
        );
        for (issuer, log, h) in self.handles.clone() {
            // Even an accidental collision in another map must behave exactly like a miss.
            let owner = (issuer == lane).then_some(&self.lanes[lane]);
            if log {
                let expected = owner
                    .and_then(|map| map.logs.iter().find(|(k, _, _, _)| *k == h))
                    .map(|(_, text, _, partial)| (text, *partial));
                let expected_slice = expected.map(|(text, partial)| IpcResponse::Text {
                    text: if partial {
                        format!("1: {text}\n[broxy log truncated: retained lines 1..=1]\n")
                    } else {
                        format!("1: {text}\n")
                    },
                });
                let expected_grep = expected.map(|(text, _)| IpcResponse::GrepHits {
                    hits: vec![IpcGrepHit {
                        line_number: 1,
                        text: text.clone(),
                    }],
                    notice: None,
                });
                assert_eq!(
                    self.call(lane, slice(&h)),
                    expected_slice.unwrap_or_else(|| missing[1].clone())
                );
                assert_eq!(
                    self.call(lane, grep(&h)),
                    expected_grep.unwrap_or_else(|| missing[2].clone())
                );
            } else {
                let expected = owner
                    .and_then(|map| {
                        map.values
                            .iter()
                            .find(|(_, (k, _, kind))| *k == h && *kind != RefKind::Secret)
                    })
                    .map(|(raw, _)| IpcResponse::Text { text: raw.clone() });
                assert_eq!(
                    self.call(lane, resolve(&h)),
                    expected.unwrap_or_else(|| missing[0].clone())
                );
            }
        }
    }
}
