//! Lab-only OEG PII RU Lite 0.1.0. Run from the repository root as oeg4 SOCKET TRACE.
use broxy_gate2d::{
    domain::wire::{self, Hit, Kind},
    shell::{Result, deadline::Deadline, uds::serve_with},
};
use broxy_proxy::Gate2Request;
use ort::{session::Session, value::Tensor};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::File,
    io::Write,
    path::{Path, PathBuf},
};
use tokenizers::{Encoding, Tokenizer, TruncationParams, utils::SysRegex};

const ROOT: &str = ".broxy/gate2-round4/oeg4";
const ORT: &str = ".broxy/gate2-round2/input/onnxruntime-linux-x64-1.32.0/lib/libonnxruntime.so";
const ORT_SHA: &str = "4213d6d8c42ac4754865849cb139d31fc39127db6a326babf90bbc81a6eb52fc";
const WEIGHTS_SHA: &str = "d1b055c96c012d01242a9b0b255eb884164c7baf56b694ef9826fe5c37ab263c";
const TOKENIZER_SHA: &str = "a88b1299f12a43b0a0f3b8bf9e7eedd60291a418d09b57f5aee5db1731c8f575";
const CONFIG_SHA: &str = "6c2becddafefc9cbbb076c9fa98db1c1fa0b4da7693bab8686e22e6a50944218";
// Python's Unicode \w is letters, numbers and underscore. Keep source byte offsets.
const WORD: &str = r"@?[\p{L}\p{N}_]+(?:[-'.@/:_][\p{L}\p{N}_]+)*/?|[^\p{L}\p{N}_\s\x1c-\x1f]";
const CLASSES: usize = 57;

#[derive(serde::Deserialize)]
struct Config {
    id2label: BTreeMap<usize, String>,
}
struct Oeg {
    words: SysRegex,
    config: Config,
    tokenizer: Tokenizer,
    session: Session,
}

fn check(path: &Path, sha: &str) -> Result<()> {
    let mut digest = Sha256::new();
    std::io::copy(&mut File::open(path)?, &mut digest)?;
    if format!("{:x}", digest.finalize()) != sha {
        return Err("OEG asset digest mismatch".into());
    }
    Ok(())
}

fn label(scores: &[f32]) -> Result<usize> {
    // The published decision is P(any entity) >= 0.5, then the best non-O label.
    if scores.len() != CLASSES || !scores.iter().all(|v| v.is_finite()) {
        return Err("invalid logits".into());
    }
    let (outside, entities) = scores.split_first().ok_or("missing O")?;
    let mut best = f32::NEG_INFINITY;
    let mut id = 0;
    for (i, &value) in entities.iter().enumerate() {
        if value > best {
            best = value;
            id = i + 1;
        }
    }
    let peak = best.max(*outside);
    let mass: f32 = entities.iter().map(|value| (value - peak).exp()).sum();
    Ok(if mass >= (outside - peak).exp() {
        id
    } else {
        0
    })
}

fn assign(ids: &[Option<u32>], scores: &[f32], labels: &mut [Option<usize>]) -> Result<()> {
    let (rows, rest) = scores.as_chunks::<CLASSES>();
    if rows.len() != ids.len() || !rest.is_empty() {
        return Err("misaligned logits".into());
    }
    for (word, row) in ids.iter().zip(rows) {
        if let Some(index) = word {
            let slot = labels.get_mut(usize::try_from(*index)?).ok_or("word id")?;
            if slot.is_none() {
                *slot = Some(label(row)?);
            }
        }
    }
    Ok(())
}

fn hits(
    text: &str,
    ranges: &[(usize, usize)],
    labels: &[usize],
    config: &Config,
) -> Result<Vec<Hit>> {
    if ranges.len() != labels.len() {
        return Err("word and label count".into());
    }
    let mut out = Vec::<Hit>::new();
    let mut last = None;
    for (&(start, end), id) in ranges.iter().zip(labels) {
        if *id == 0 {
            last = None;
            continue;
        }
        let tag = config.id2label.get(id).ok_or("class id")?;
        let (_, name) = tag.split_once('-').ok_or("BIO tag")?;
        // Consecutive words of the same entity type merge for I and B alike.
        if let Some((previous, offset)) = last
            && previous == name
        {
            let hit = out.last_mut().ok_or("missing entity")?;
            hit.substring
                .push_str(text.get(offset..end).ok_or("word gap")?);
        } else {
            let kind = if matches!(
                name,
                "CITY" | "COUNTRY" | "DISTRICT" | "HOUSE" | "REGION" | "STREET"
            ) {
                Kind::Address
            } else {
                Kind::Person
            };
            let substring = text.get(start..end).ok_or("word bounds")?.to_owned();
            out.push(Hit { substring, kind });
        }
        last = Some((name, end));
    }
    Ok(out)
}

impl Oeg {
    fn open() -> Result<Self> {
        let dir = Path::new(ROOT);
        let graph = dir.join("model.onnx");
        let vocab = dir.join("input/tokenizer.json");
        let classes = dir.join("input/config.json");
        let runtime = Path::new(ORT).canonicalize()?;
        check(&runtime, ORT_SHA)?;
        let manifest = std::fs::read_to_string(dir.join("outputs.sha256"))?;
        let graph_sha = manifest
            .lines()
            .find_map(|s| s.strip_suffix("  model.onnx"))
            .ok_or("graph manifest")?;
        check(&graph, graph_sha)?;
        check(&dir.join("input/model.safetensors"), WEIGHTS_SHA)?;
        check(&classes, CONFIG_SHA)?;
        check(&vocab, TOKENIZER_SHA)?;
        let config = serde_json::from_reader(File::open(classes)?)?;
        let mut tokenizer = Tokenizer::from_file(vocab)?;
        tokenizer
            .with_truncation(Some(TruncationParams {
                max_length: 512,
                stride: 128,
                ..TruncationParams::default()
            }))?
            .with_padding(None);
        let env = ort::init_from(runtime)?.build()?;
        let mut builder = Session::builder(&env)?
            .with_intra_op_spinning(false)
            .map_err(|e| e.to_string())?
            .with_intra_threads(4)
            .map_err(|e| e.to_string())?
            .with_inter_threads(1)
            .map_err(|e| e.to_string())?;
        let session = builder.commit_from_file(graph)?;
        Ok(Self {
            words: SysRegex::new(WORD)?,
            tokenizer,
            config,
            session,
        })
    }

    fn infer(
        &mut self,
        enc: &Encoding,
        labels: &mut [Option<usize>],
        limit: &Deadline,
    ) -> Result<()> {
        let length = i64::try_from(enc.get_ids().len())?;
        let ids: Vec<_> = enc.get_ids().iter().copied().map(i64::from).collect();
        let input = Tensor::from_array(([1, length], ids))?;
        limit.check()?;
        let outputs = self
            .session
            .run_with_options(ort::inputs![input], &limit.options)?;
        limit.check()?;
        let (shape, scores) = outputs
            .get("logits")
            .ok_or("missing logits")?
            .try_extract_tensor::<f32>()?;
        if **shape != [1, length, i64::try_from(CLASSES)?] {
            return Err("logit shape".into());
        }
        assign(enc.get_word_ids(), scores, labels)
    }

    fn predict(&mut self, words: &[&str], limit: &Deadline) -> Result<Vec<usize>> {
        if words.is_empty() {
            return Ok(Vec::new());
        }
        let encoding = self.tokenizer.encode(words, true)?;
        let mut labels = vec![None; words.len()];
        self.infer(&encoding, &mut labels, limit)?;
        for chunk in encoding.get_overflowing() {
            self.infer(chunk, &mut labels, limit)?;
        }
        labels
            .into_iter()
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| "word lost during tokenization".into())
    }

    fn classify(&mut self, text: &str, limit: &Deadline) -> Result<Vec<Hit>> {
        limit.check()?;
        let ranges: Vec<_> = self.words.find_iter(text).collect();
        let words = ranges
            .iter()
            .map(|&(a, b)| text.get(a..b))
            .collect::<Option<Vec<_>>>()
            .ok_or("bad boundaries")?;
        let labels = self.predict(&words, limit)?;
        let found = hits(text, &ranges, &labels, &self.config)?;
        // The shared wire layer rejects locked spans and overflows. Count those as C.
        if !found.is_empty() {
            // Match the proxy's 12-byte request ID encoded as 24 hex characters.
            let req = Gate2Request::new("0".repeat(24), text.to_owned());
            wire::response(&req, &found)?;
        }
        limit.check()?;
        Ok(found)
    }
}

fn traced(file: &mut File, reply: Result<Vec<Hit>>) -> Result<Option<Vec<Hit>>> {
    let code = match &reply {
        Ok(found) if found.is_empty() => b'S',
        Ok(_) => b'A',
        Err(_) => b'C',
    };
    file.write_all(&[code])?;
    reply.map(Some)
}

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).map(PathBuf::from).collect();
    let (socket, trace, adapter) = match args.as_slice() {
        [socket, trace] => (socket, trace, None),
        [socket, trace, mode] if mode == Path::new("--join") => (socket, trace, Some(mode)),
        _ => return Err("usage: oeg4 SOCKET TRACE [--join]".into()),
    };
    let mut model = Oeg::open()?;
    let mut file = File::create_new(trace)?;
    serve_with(socket, |text, limit| {
        let reply = model.classify(text, limit).and_then(|hits| {
            use broxy_gate2d::domain::reverify::{Markers, structured};
            if adapter.is_none() {
                return Ok(hits);
            }
            let (joined, _) = structured(text, hits, Markers::Blank, |_| true)?;
            Ok(joined)
        });
        traced(&mut file, reply)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probability_mass_and_first_tie_win() -> Result<()> {
        let mut row = [-100.; CLASSES];
        row[0] = 0.;
        assert_eq!(label(&row)?, 0);
        row[1] = -0.2;
        row[2] = -0.2;
        assert_eq!(label(&row)?, 1);
        row[0] = f32::NAN;
        assert!(label(&row).is_err());
        assert!(label(&[]).is_err());
        Ok(())
    }

    #[test]
    fn first_subtoken_survives_window_overlap() -> Result<()> {
        let mut first = [0.; CLASSES];
        first[21] = 12.;
        let mut second = [0.; CLASSES];
        second[0] = 12.;
        let mut labels = [None, None];
        assign(&[Some(0)], &first, &mut labels)?;
        assign(&[Some(0), Some(1)], &[second, second].concat(), &mut labels)?;
        assert_eq!(labels, [Some(21), Some(0)]);
        assert!(assign(&[Some(2)], &first, &mut labels).is_err());
        Ok(())
    }

    #[test]
    fn word_and_address_boundaries() -> Result<()> {
        let config = Config {
            id2label: BTreeMap::from([(1, "B-CITY".into()), (2, "B-COUNTRY".into())]),
        };
        let text = "🧪 Ростов-на-Дону\tДон Россия";
        let ranges: Vec<_> = SysRegex::new(WORD)?.find_iter(text).collect();
        let found = hits(text, &ranges, &[0, 1, 1, 2], &config)?;
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].substring, "Ростов-на-Дону\tДон");
        assert_eq!(found[0].kind, Kind::Address);
        assert_eq!(found[1].substring, "Россия");
        assert!(hits(text, &ranges, &[0], &config).is_err());
        Ok(())
    }

    #[derive(serde::Deserialize)]
    struct Fixture {
        text: String,
        words: Vec<String>,
        labels: Vec<usize>,
        hits: Vec<Hit>,
    }

    #[test]
    #[ignore = "requires the pinned FP32 bundle and ORT, run from repo root"]
    fn synthetic_parity() -> Result<()> {
        let mut model = Oeg::open()?;
        let file = File::open(Path::new(ROOT).join("synthetic.json"))?;
        let fixtures: Vec<Fixture> = serde_json::from_reader(file)?;
        assert_eq!(fixtures.len(), 9);
        for item in fixtures {
            let limit = Deadline::new(std::time::Instant::now())?;
            let ranges: Vec<_> = model.words.find_iter(&item.text).collect();
            let words: Vec<_> = ranges.iter().map(|&(a, b)| &item.text[a..b]).collect();
            assert_eq!(words, item.words);
            let labels = model.predict(&words, &limit)?;
            assert_eq!(labels, item.labels);
            let actual = hits(&item.text, &ranges, &labels, &model.config)?;
            assert_eq!(
                serde_json::to_value(actual)?,
                serde_json::to_value(item.hits)?
            );
        }
        Ok(())
    }

    #[test]
    #[ignore = "requires an isolated live oeg4 server, see check.sh"]
    fn socket_routes() -> Result<()> {
        use std::{io::Read, net::Shutdown, os::unix::net::UnixStream, time::Duration};
        let socket = PathBuf::from(std::env::var_os("OEG4_SOCKET").ok_or("socket")?);
        let trace = PathBuf::from(std::env::var_os("OEG4_TRACE").ok_or("trace")?);
        broxy_proxy::probe_gate2_v1_socket(&socket, 1500)?;
        assert_eq!(std::fs::read(&trace)?, b"S");
        for (text, verdict, events) in [
            (
                "Меня зовут Марина Лунная, живу в Туле на улице Садовой, дом 7.",
                "sensitive",
                "SA",
            ),
            // BERT removes an isolated zero-width space. A missing word must block.
            ("\u{200b}", "uncertain", "SAC"),
            ("Да.", "safe", "SACS"),
        ] {
            let mut client = UnixStream::connect(&socket)?;
            client.set_read_timeout(Some(Duration::from_secs(2)))?;
            let req = Gate2Request::new("synthetic".into(), text.into());
            serde_json::to_writer(&mut client, &req)?;
            client.write_all(b"\n")?;
            client.shutdown(Shutdown::Write)?;
            let mut reply = String::new();
            client.read_to_string(&mut reply)?;
            let value: serde_json::Value = serde_json::from_str(&reply)?;
            assert_eq!(value["verdict"], verdict);
            assert_eq!(value["request_id"], "synthetic");
            assert_eq!(std::fs::read(&trace)?, events.as_bytes());
        }
        Ok(())
    }
}
