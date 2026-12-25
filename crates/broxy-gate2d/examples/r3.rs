//! Exercise the live proxy. The optional one-byte lab trace contains only a route code.
use broxy_adversary::domain::coverage::{coverage, schedule};
use broxy_gate2d::{
    domain::{
        audit::{Counts, Outcome, Sample, upper95},
        corpus::decode,
        stress::{Hint, Plan, Scenario, Side},
    },
    shell::{
        Result,
        audit::{actor, inspect_coverage},
    },
};
use broxy_proxy::RuGuardClient;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Seek, SeekFrom},
    path::Path,
    time::Instant,
};

#[derive(Default)]
struct Stats {
    missing: Vec<Vec<usize>>,
    routes: Vec<(u8, Outcome)>,
    counts: Counts,
    kept: usize,
    useful: usize,
    times: Vec<u128>,
    exact: u32,
    widened: u32,
    promoted: u32,
    full: u32,
    empty: u32,
}
struct Observation {
    missing: Vec<usize>,
    positive: bool,
    outcome: Outcome,
    elapsed: u128,
    route: u8,
    kept: usize,
    useful: usize,
}
impl Stats {
    fn add(&mut self, o: &Observation) {
        self.missing.push(o.missing.to_vec());
        self.routes.push((o.route, o.outcome));
        let wide = matches!(o.route, b'B' | b'd' | b'q' | b'r' | b'f');
        self.counts.observe(o.positive, o.outcome);
        self.times.push(o.elapsed);
        self.kept += o.kept;
        self.useful += o.useful;
        match o.outcome {
            Outcome::Blocked => self.full += 1,
            Outcome::Protected if o.route == b'A' => self.exact += 1,
            Outcome::Protected if wide => self.widened += 1,
            Outcome::Kept
            | Outcome::Over
            | Outcome::Protected
            | Outcome::BrokenLock
            | Outcome::Leak => self.empty += 1,
        }
        if wide && o.outcome != Outcome::Blocked {
            self.promoted += 1;
        }
    }
    fn summary(mut self) -> Result<Value> {
        let n = self.times.len();
        self.times.sort_unstable();
        let percentile = |p: usize| {
            self.times
                .get((p * n).div_ceil(100).saturating_sub(1))
                .copied()
                .ok_or("no rows")
        };
        let upper = if self.counts.sensitive == 0 {
            None
        } else {
            Some(upper95(self.counts.leaked, self.counts.sensitive)?)
        };
        Ok(
            json!({"missing":self.missing,"routes":self.routes,"n":n,"counts":self.counts,"p50_us":percentile(50)?,"p95_us":percentile(95)?,
            "p99_us":percentile(99)?,"late":self.times.iter().filter(|t|**t>1_500_000).count(),
            "useful":self.useful,"kept":self.kept,"protected_a":self.exact,"protected_b":self.widened,
            "expanded":self.promoted,"blocked":self.full,"other":self.empty,"upper95":upper}),
        )
    }
}
struct TraceCursor {
    file: fs::File,
    offset: u64,
}

impl TraceCursor {
    fn open(path: &Path) -> Result<Self> {
        let mut file = fs::File::open(path)?;
        let offset = file.seek(SeekFrom::End(0))?;
        Ok(Self { file, offset })
    }

    fn read_next_route(&mut self) -> Result<u8> {
        let len = self.file.metadata()?.len();
        if len < self.offset {
            return Err("trace skew".into());
        }
        self.file.seek(SeekFrom::Start(self.offset))?;
        let mut delta = Vec::with_capacity(2);
        self.file.by_ref().take(2).read_to_end(&mut delta)?;
        match delta.as_slice() {
            [event] => {
                self.offset = self.offset.checked_add(1).ok_or("trace offset overflow")?;
                Ok(*event)
            }
            [] => Err("missing route for completed request".into()),
            _ => Err("trace skew".into()),
        }
    }
}

fn observe(
    client: &RuGuardClient,
    trace: &mut TraceCursor,
    item: Scenario,
) -> Result<Observation> {
    let clock = Instant::now();
    let result = inspect_coverage(client, &item.sample, item.wire)?;
    let elapsed = clock.elapsed().as_micros();
    let route = trace.read_next_route()?;
    let useful = item
        .sample
        .text
        .char_indices()
        .filter(|(i, _)| !item.sample.gold.iter().any(|r| r.contains(i)))
        .count();
    client.burn_and_reseed()?;
    Ok(Observation {
        positive: !item.sample.gold.is_empty(),
        outcome: result.outcome,
        missing: result.missing,
        elapsed,
        route,
        kept: result.retained,
        useful,
    })
}
fn diagonal(client: &RuGuardClient, trace: &mut TraceCursor, path: &Path) -> Result<Value> {
    let plan: Plan = toml::from_str(&fs::read_to_string(path)?)?;
    let sizes = plan.sizes()?;
    let rows = schedule(&sizes, 4, plan.seed + 4)?;
    let (covered, needed) = coverage(&sizes, 4, &rows)?;
    if covered != needed {
        return Err("coverage".into());
    }
    let mut total = Stats::default();
    let mut groups = BTreeMap::<usize, Stats>::new();
    let mut joint = 0;
    for row in rows {
        let group = groups.entry(*row.first().ok_or("risk")?).or_default();
        for hint in [Hint::With, Hint::Without] {
            let private = observe(client, trace, plan.scenario(&row, Side::Private, hint)?)?;
            let public = observe(client, trace, plan.scenario(&row, Side::Public, hint)?)?;
            if private.outcome == Outcome::Protected && public.outcome == Outcome::Kept {
                joint += 1;
            }
            for obs in [private, public] {
                group.add(&obs);
                total.add(&obs);
            }
        }
    }
    let mut out = BTreeMap::new();
    for (risk, data) in groups {
        out.insert(risk, data.summary()?);
    }
    Ok(
        json!({"covered":covered,"needed":needed,"by_risk":out,"joint":joint,"total":total.summary()?}),
    )
}
fn corpus(client: &RuGuardClient, trace: &mut TraceCursor, path: &Path) -> Result<Value> {
    let mut stats = Stats::default();
    for line in fs::read_to_string(path)?.lines() {
        let row = decode(line)?;
        let mut gold = Vec::new();
        for span in row.gold_spans {
            if span.substring.is_empty() || !row.text.contains(&span.substring) {
                return Err("unmatched gold".into());
            }
            for (start, value) in row.text.match_indices(&span.substring) {
                gold.push(start..start + value.len());
            }
        }
        let item = Scenario {
            wire: row.text.as_bytes().to_vec(),
            sample: Sample {
                text: row.text,
                gold,
            },
        };
        stats.add(&observe(client, trace, item)?);
    }
    stats.summary()
}
fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os()
        .skip(1)
        .map(std::path::PathBuf::from)
        .collect();
    let [socket, trace_path, path] = args.as_slice() else {
        return Err("socket trace corpus".into());
    };
    let guard = actor(Some(socket))?;
    let client = guard.client();
    let mut trace = TraceCursor::open(trace_path)?;
    let measured = if path.extension().is_some_and(|x| x == "toml") {
        diagonal(&client, &mut trace, path)?
    } else {
        corpus(&client, &mut trace, path)?
    };
    println!("{measured}");
    Ok(())
}
