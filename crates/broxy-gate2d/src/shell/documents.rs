use super::Result;
use crate::domain::corpus::Case;
use std::path::Path;
use tokenizers::Tokenizer;

pub struct Prose {
    lines: Vec<String>,
    tok: Tokenizer,
}
impl Prose {
    pub fn load(root: &Path, tokenizer: &Path) -> Result<Self> {
        let lines: Vec<_> = std::fs::read_to_string(root.join("prose-r2.txt"))?
            .lines()
            .map(String::from)
            .collect();
        if lines.len() != 20 || lines.iter().any(|s| s.trim().is_empty()) {
            return Err("expected 20 prose blocks".into());
        }
        let mut tok = Tokenizer::from_file(tokenizer)?;
        tok.with_truncation(None)?.with_padding(None);
        Ok(Self { lines, tok })
    }
    pub fn decorate(&self, case: &mut Case, seed: usize) -> Result<usize> {
        let target = 350 + (seed * 43) % 675;
        let mut prose = Vec::new();
        let mut len = self.tok.encode(case.text.as_str(), true)?.len();
        for n in 0..20 {
            let line = self.lines.get((seed + n * 7) % 20).ok_or("paragraph")?;
            let next = len + self.tok.encode(line.as_str(), false)?.len() + 1;
            if next > 1006 || (len >= 365 && next > target) {
                break;
            }
            len = next;
            prose.push(line.as_str());
        }
        let index = match seed % 3 {
            0 => 0,
            1 => prose.len() / 2,
            _ => prose.len(),
        };
        prose.insert(index, case.text.as_str());
        let full = prose.join("\n\n");
        let actual = self.tok.encode(full.as_str(), true)?.len();
        if !(350..=1024).contains(&actual) {
            return Err("document token range".into());
        }
        case.text = full;
        Ok(actual)
    }
}

pub fn compare(dir: &Path, corpus: &Path) -> Result<()> {
    let rows = std::fs::read_to_string(corpus)?;
    let mut reports = Vec::new();
    for arch in ["RuModernBERT-base", "RuModernBERT-small"] {
        for version in ["main-tokenizer.json", "tokenizer.json"] {
            let mut tok = Tokenizer::from_file(dir.join(arch).join(version))?;
            tok.with_padding(None).with_truncation(None)?;
            let (mut pieces, mut shared, mut cases, mut hit) = (0usize, 0usize, 0usize, 0usize);
            for row in rows.lines() {
                let case = crate::domain::corpus::decode(row)?;
                let encoded = tok.encode(case.text.as_str(), true)?;
                let mut last = 0;
                let mut count = 0;
                for &(a, b) in encoded.get_offsets() {
                    if b > a && a < last {
                        count += 1;
                    }
                    last = b;
                }
                pieces += encoded.len();
                shared += count;
                hit += usize::from(count > 0);
                cases += 1;
            }
            reports.push(serde_json::json!({"model":arch,"file":version,"rows":cases,"tokens":pieces,"overlap":shared,"affected":hit}));
        }
    }
    println!("{}", serde_json::to_string(&reports)?);
    Ok(())
}
