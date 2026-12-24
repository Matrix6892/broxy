use broxy_gate2d::shell::Result;
use tokenizers::{Tokenizer, utils::SysRegex};

pub struct Input {
    pub ids: Vec<i64>,
    pub words: Vec<i64>,
    pub queries: Vec<i64>,
    pub offsets: Vec<(usize, usize)>,
}

pub struct Processor {
    tokenizer: Tokenizer,
    split: SysRegex,
}

impl Processor {
    pub fn open(path: &std::path::Path) -> Result<Self> {
        // GLiNER2's WhitespaceTokenSplitter. Keep the original byte ranges,
        // even when Unicode lowercasing changes the encoded length.
        let split = SysRegex::new(concat!(
            r"(?i)(?:https?://\S+|www\.\S+)|",
            r"[a-zİı0-9._%+-]+@[a-zİı0-9.-]+\.[a-zİı]{2,}|@[a-zİı0-9_]+|",
            r"[\p{L}\p{N}\p{M}_\u200c\u200d]+(?:-[\p{L}\p{N}\p{M}_\u200c\u200d]+)*|\S"
        ))?;
        let mut tokenizer = Tokenizer::from_file(path)?;
        tokenizer.with_truncation(None)?.with_padding(None);
        Ok(Self { tokenizer, split })
    }
    fn push(&self, ids: &mut Vec<i64>, token: &str) -> Result<()> {
        let piece = self.tokenizer.encode(token, false)?;
        ids.extend(piece.get_ids().iter().copied().map(i64::from));
        if ids.len() > 4096 {
            return Err("model token limit".into());
        }
        Ok(())
    }
    fn prompt(&self, labels: &[String]) -> Result<Input> {
        let mut ids = Vec::new();
        let mut queries = Vec::new();
        for piece in ["(", "[P]", "entities", "("] {
            self.push(&mut ids, piece)?;
        }
        for label in labels {
            queries.push(i64::try_from(ids.len())?);
            self.push(&mut ids, "[E]")?;
            self.push(&mut ids, label)?;
        }
        for piece in [")", ")", "[SEP_TEXT]"] {
            self.push(&mut ids, piece)?;
        }
        Ok(Input {
            ids,
            queries,
            words: Vec::new(),
            offsets: Vec::new(),
        })
    }
    pub fn encode(&self, text: &str, labels: &[String]) -> Result<Input> {
        let mut input = self.prompt(labels)?;
        let mut normalized = text.to_owned();
        if !text.ends_with(['.', '!', '?']) {
            normalized.push('.');
        }
        let mut cursor = 0;
        for (start, end) in self.split.find_iter(&normalized) {
            if !normalized
                .get(cursor..start)
                .is_some_and(|gap| gap.trim().is_empty())
            {
                return Err("incomplete tokenization".into());
            }
            let token = normalized.get(start..end).ok_or("word boundary")?;
            input.offsets.push((start, end.min(text.len())));
            input.words.push(i64::try_from(input.ids.len())?);
            self.push(&mut input.ids, &token.to_lowercase())?;
            cursor = end;
        }
        if cursor != normalized.len() || input.words.is_empty() {
            return Err("incomplete input".into());
        }
        // A normalized-away character can share the following word's slot.
        let last = i64::try_from(input.ids.len())? - 1;
        for index in &mut input.words {
            *index = (*index).min(last);
        }
        Ok(input)
    }
}
