use broxy_gate2d::{
    domain::{adjudicate::Priors, calibration::Observation},
    shell::{Result, defense::fit},
};
use std::{fs, hint::black_box, path::PathBuf, time::Instant};
fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).map(PathBuf::from).collect();
    let [cfg, source] = args.as_slice() else {
        return Err("policy calibration.tsv".into());
    };
    let model = fit(cfg, source)?;
    let priors = Priors::new()?;
    let mut prior_time = Vec::new();
    let mut vote_time = Vec::new();
    let input = fs::read_to_string(source)?;
    for line in input.lines() {
        let (_, text) = line.split_once('\t').ok_or("missing label")?;
        let start = Instant::now();
        let ctx = black_box(priors.assess(black_box(text)));
        prior_time.push(start.elapsed().as_nanos());
        let row = Observation {
            ctx,
            peaks: [0.51, 0.3],
            kinds: [None, None],
        };
        let start = Instant::now();
        for _ in 0..100 {
            black_box(model.predict(black_box(row)));
        }
        vote_time.push(start.elapsed().as_nanos() / 100);
    }
    prior_time.sort_unstable();
    vote_time.sort_unstable();
    let i = (prior_time.len() * 95)
        .div_ceil(100)
        .checked_sub(1)
        .ok_or("empty timings")?;
    eprintln!(
        "rows={} prior_p95_ns={} logistic_p95_ns={}",
        prior_time.len(),
        prior_time.get(i).ok_or("prior")?,
        vote_time.get(i).ok_or("vote")?
    );
    println!("{}", serde_json::to_string(&model)?);
    Ok(())
}
