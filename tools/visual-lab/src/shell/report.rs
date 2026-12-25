use crate::domain::{Page, fixtures::Family};
use serde_json::{Value, json};

#[derive(Default)]
pub struct Stats {
    pub total: Vec<u128>,
    pub ocr: Vec<u128>,
    pub pixels: Vec<u128>,
    pub tiles: Vec<u128>,
    pub guard: Vec<u128>,
    pub groups: Vec<Value>,
    pub counts: Counts,
}
#[derive(Default)]
pub struct Counts {
    pub protected: usize,
    pub unclear: usize,
    pub residue: usize,
    pub marker: usize,
    pub actor_error: usize,
    pub no_alias: usize,
    pub pixel_hits: usize,
    pub tile_hits: usize,
}

pub enum Outcome {
    Protected(Box<Page>),
    Unclear,
    Residue,
    Gate2Marker,
    ActorError,
    NoAlias,
}
pub struct Trial {
    pub outcome: Outcome,
    pub residual: Page,
    pub pixels: usize,
    pub tiles: usize,
}

impl Counts {
    pub fn add(&mut self, trial: &Trial) {
        match trial.outcome {
            Outcome::Protected(_) => self.protected += 1,
            Outcome::Unclear => self.unclear += 1,
            Outcome::Residue => self.residue += 1,
            Outcome::Gate2Marker => self.marker += 1,
            Outcome::ActorError => self.actor_error += 1,
            Outcome::NoAlias => self.no_alias += 1,
        }
        self.pixel_hits += usize::from(trial.pixels != 0);
        self.tile_hits += usize::from(trial.tiles != 0);
    }
    pub fn group(&self, family: Family) -> Value {
        json!({"family": format!("{family:?}").to_lowercase(),
            "protected": self.protected, "ocr_block": self.unclear, "residue_block": self.residue,
            "guard_block": self.marker + self.actor_error + self.no_alias,
            "pixel_hits": self.pixel_hits, "tile_hits": self.tile_hits})
    }
}

pub fn times(mut ns: Vec<u128>) -> Value {
    if ns.is_empty() {
        return Value::Null;
    }
    ns.sort_unstable();
    let n = ns.len();
    json!({"n": n, "p50": ns.get(n.div_ceil(2)-1), "p95": ns.get((n*95).div_ceil(100)-1)})
}
impl Stats {
    pub fn finish(self) -> Value {
        let c = self.counts;
        let guard_block = c.marker + c.actor_error + c.no_alias;
        json!({
            "schema": "visual-lab.v1", "synthetic_only": true,
            "pages": self.total.len(), "protected": c.protected,
            "blocked": c.unclear + c.residue + guard_block,
            "ocr_block": c.unclear, "residue_block": c.residue, "guard_block": guard_block,
            "guard_reasons": {"gate2_marker": c.marker, "actor_error": c.actor_error,
                              "unverified_alias": c.no_alias},
            "verified_substitutions": c.protected,
            "restoration": {"byte_exact": c.protected, "reply_exact": c.protected,
                            "vault_burned": c.protected},
            "cpu": {"pixel_hits": c.pixel_hits, "tile_hits": c.tile_hits},
            "latency_ns": {"total": times(self.total), "ocr": times(self.ocr),
                "pixel": times(self.pixels), "tile": times(self.tiles),
                "guard_and_roundtrip": times(self.guard)},
            "by_family": self.groups
        })
    }
}
