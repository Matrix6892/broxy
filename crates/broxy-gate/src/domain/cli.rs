use std::path::PathBuf;

#[derive(Debug, PartialEq)]
pub enum Action {
    Run(Options),
    Ratchet(Option<String>),
}
#[derive(Debug, PartialEq)]
pub struct Cli {
    pub action: Action,
    pub output: Option<PathBuf>,
    pub json: bool,
}
#[derive(Debug, PartialEq)]
pub enum Scope {
    All,
    WithoutMutants,
    OnlyMutants,
}
#[derive(Debug, PartialEq)]
pub struct Options {
    pub profile: String,
    pub seed: u64,
    pub cases: u32,
    pub scope: Scope,
}

pub fn parse(args: Vec<String>) -> Result<Cli, String> {
    let mut args = args.into_iter();
    let cmd = args.next().ok_or("expected run or ratchet")?;
    let mut profile = String::from("quick");
    let mut seed = 1;
    let mut cases = None;
    let mut json = false;
    let mut output = None;
    let mut baseline = None;
    let mut scope = Scope::All;
    while let Some(key) = args.next() {
        let mut value = || {
            args.next()
                .filter(|s| !s.starts_with("--"))
                .ok_or_else(|| format!("missing value for {key}"))
        };
        match (cmd.as_str(), key.as_str()) {
            ("ratchet" | "run", "--json") => json = true,
            ("ratchet", "--baseline") => baseline = Some(value()?),
            ("run", "--output") => output = Some(value()?.into()),
            ("run", "--profile") => profile = value()?,
            ("run", "--seed") => seed = value()?.parse().map_err(|_| "invalid seed")?,
            ("run", "--cases") => cases = Some(value()?.parse().map_err(|_| "invalid cases")?),
            ("run", "--skip-mutants") if scope == Scope::All => scope = Scope::WithoutMutants,
            ("run", "--mutants-only") if scope == Scope::All => scope = Scope::OnlyMutants,
            _ => return Err(format!("invalid option: {cmd} {key}")),
        }
    }
    let defaults = match profile.as_str() {
        "quick" => 256,
        "full" => 1000,
        other => return Err(format!("unknown profile {other}")),
    };
    let cases = cases.unwrap_or(defaults);
    if cases == 0 {
        return Err("cases must be positive".into());
    }
    let action = match cmd.as_str() {
        "run" => Action::Run(Options {
            profile,
            seed,
            cases,
            scope,
        }),
        "ratchet" => Action::Ratchet(baseline),
        other => return Err(format!("unknown command {other}")),
    };
    Ok(Cli {
        action,
        output,
        json,
    })
}
