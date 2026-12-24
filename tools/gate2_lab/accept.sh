#!/usr/bin/env bash
# Never activate a model here. Return 3 for a working classifier that fails admission.
set -euo pipefail
umask 077
evidence="$1/evidence"
key=$2
[[ $key =~ ^[A-Za-z0-9_-]+$ ]]
grep -q 'Gate 2 local verifier: READY' "$evidence/$key-doctor.txt"
jq -s -e '
    def valid:
        .score.cases > 0 and .score.sensitive > 0 and .score.clean > 0
        and .score.preserved > 0 and .score.gold > 0
        and .score.cases == (.score.sensitive + .score.clean);
    def metrics: {
        cases: .score.cases,
        leak_rate: (.score.leaks / .score.sensitive),
        over_redaction_rate: (.score.over_redactions / .score.preserved),
        clean_fp: .score.false_positives,
        coverage: (.score.detected / .score.gold),
        blocks: .score.blocks,
        lock_violations: .score.armored_lock_violations,
        hallucinations: .score.hallucinated_spans,
        p95_ms: (.p95_us / 1000),
        refused: .invalid_predictions,
        errors: .errors
    };
    def pass:
        .leak_rate == 0 and .over_redaction_rate <= 0.03 and .clean_fp == 0
        and .lock_violations == 0 and .hallucinations == 0 and .coverage >= 0.95
        and .refused == 0 and .errors == 0 and .p95_ms <= 1500;
    if length != 3 or any(.[]; valid|not) then error("bad report") else
        map(metrics) | {baseline:.[0], holdout:.[1], challenge:.[2], eligible:all(.[]; pass)}
    end' "$evidence/$key-ru_gray_zone_corpus.json" "$evidence/$key-holdout.json" "$evidence/$key-challenge.json" |
    tee "$evidence/$key-admission.json"
jq -e '.eligible == true' "$evidence/$key-admission.json" >/dev/null || exit 3
