use std::path::PathBuf;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum StandaloneMode {
    Full,
    StaticOnly,
}
#[derive(Debug, PartialEq)]
pub enum Action {
    Run(Options),
    Ratchet(Option<String>),
    Standalone(StandaloneMode),
}
#[derive(Debug, PartialEq)]
pub struct Cli {
    pub action: Action,
    pub output: Option<PathBuf>,
    pub json: bool,
}
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Scope {
    All,
    WithoutMutants,
    OnlyMutants,
}
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum LinkerMode {
    Auto,
    Mold,
    Default,
}
#[derive(Debug, PartialEq)]
pub struct Options {
    pub profile: String,
    pub seed: u64,
    pub cases: u32,
    pub scope: Scope,
    pub incremental: bool,
    pub changed_since: Option<String>,
    pub jobs: Option<usize>,
    pub linker: LinkerMode,
}

pub fn parse(args: Vec<String>) -> Result<Cli, String> {
    let mut args = args.into_iter();
    let cmd = args.next().ok_or("expected run, ratchet, or standalone")?;
    let mut profile = String::from("quick");
    let mut seed = 1;
    let mut cases = None;
    let mut json = false;
    let mut output = None;
    let mut baseline = None;
    let mut scope = Scope::All;
    let mut incremental = false;
    let mut changed_since = None;
    let mut jobs = None;
    let mut linker = LinkerMode::Auto;
    let mut standalone_mode = StandaloneMode::Full;
    while let Some(key) = args.next() {
        let mut value = || {
            args.next()
                .filter(|s| !s.starts_with("--"))
                .ok_or_else(|| format!("missing value for {key}"))
        };
        match (cmd.as_str(), key.as_str()) {
            ("ratchet" | "run" | "standalone", "--json") => json = true,
            ("ratchet", "--baseline") => baseline = Some(value()?),
            ("run" | "standalone", "--output") => output = Some(value()?.into()),
            ("standalone", "--static-only") => standalone_mode = StandaloneMode::StaticOnly,
            ("run", "--profile") => profile = value()?,
            ("run", "--seed") => seed = value()?.parse().map_err(|_| "invalid seed")?,
            ("run", "--cases") => cases = Some(value()?.parse().map_err(|_| "invalid cases")?),
            ("run", "--skip-mutants") if scope == Scope::All => scope = Scope::WithoutMutants,
            ("run", "--mutants-only") if scope == Scope::All => scope = Scope::OnlyMutants,
            ("run", "--incremental") => incremental = true,
            ("run", "--changed-since") => {
                let rev = value()?;
                if rev.is_empty() || rev.starts_with('-') {
                    return Err("invalid revision for --changed-since".into());
                }
                incremental = true;
                changed_since = Some(rev);
            }
            ("run", "--jobs") => {
                let n: usize = value()?.parse().map_err(|_| "invalid jobs")?;
                if !(1..=16).contains(&n) {
                    return Err("jobs must be in 1..=16".into());
                }
                jobs = Some(n);
            }
            ("run", "--linker") => {
                linker = match value()?.as_str() {
                    "auto" => LinkerMode::Auto,
                    "mold" => LinkerMode::Mold,
                    "default" => LinkerMode::Default,
                    other => return Err(format!("unknown linker {other}")),
                };
            }
            _ => return Err(format!("invalid option: {cmd} {key}")),
        }
    }
    if profile == "incremental" {
        incremental = true;
    }
    let defaults = match profile.as_str() {
        "quick" | "incremental" => 256,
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
            incremental,
            changed_since,
            jobs,
            linker,
        }),
        "ratchet" => Action::Ratchet(baseline),
        "standalone" => Action::Standalone(standalone_mode),
        other => return Err(format!("unknown command {other}")),
    };
    Ok(Cli {
        action,
        output,
        json,
    })
}
