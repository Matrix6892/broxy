//! Local evaluation only. Run from the repository root.
#[path = "gliner4/decode.rs"]
mod decode;
#[path = "gliner4/engine.rs"]
mod engine;
#[path = "gliner4/input.rs"]
mod input;

use broxy_gate2d::{
    domain::wire::{Hit, Kind, response},
    shell::{Result, uds::serve_with},
};
use broxy_proxy::Gate2Request;
use decode::Span;
use engine::Model;
use std::{fs::File, io::Write, path::Path};

const DIR: &str = ".broxy/gate2-round4/gliner4/output";
const LABELS: &str = "ru_pii_person,ru_pii_location,ru_pii_date,ru_pii_phone,ru_pii_email,ru_pii";
const USAGE: &str = "gliner4 SOCKET TRACE [--labels LABEL,LABEL,...] [--threshold P]";

struct Settings {
    labels: Vec<String>,
    threshold: f32,
}

impl Settings {
    fn parse(mut args: impl Iterator<Item = String>) -> Result<Self> {
        let mut names = LABELS.to_owned();
        let mut threshold = 0.5_f32;
        while let Some(flag) = args.next() {
            let value = args.next().ok_or(USAGE)?;
            if flag == "--labels" {
                names = value;
            } else if flag == "--threshold" {
                threshold = value.parse()?;
            } else {
                return Err(USAGE.into());
            }
        }
        let labels: Vec<_> = names.split(',').map(str::trim).map(String::from).collect();
        if labels.is_empty() || labels.len() > 32 || !(threshold > 0. && threshold <= 1.) {
            return Err(USAGE.into());
        }
        let mut seen = std::collections::BTreeSet::new();
        for name in &labels {
            if name.is_empty()
                || name.len() > 128
                || name.contains(['[', ']'])
                || name.chars().any(char::is_control)
                || !seen.insert(name)
            {
                return Err("invalid or duplicate label".into());
            }
        }
        Ok(Self { labels, threshold })
    }
}

fn hits(text: &str, labels: &[String], spans: Vec<Span>) -> Result<Vec<Hit>> {
    // Gate 2 has no generic PII kind. Keep all labels and prefer Address
    // over Person when the same surface also received the general label.
    let mut seen = std::collections::BTreeMap::new();
    for span in spans {
        let substring = text
            .get(span.start..span.end)
            .ok_or("invalid byte span")?
            .trim();
        let label = labels.get(span.label).ok_or("missing label")?;
        if !substring.is_empty() {
            let kind = seen.entry(substring).or_insert(Kind::Person);
            if label == "ru_pii_location" {
                *kind = Kind::Address;
            }
        }
    }
    let hits = seen
        .into_iter()
        .map(|(s, kind)| Hit {
            substring: s.to_owned(),
            kind,
        })
        .collect::<Vec<_>>();
    // Match the wire verifier's protected ranges, size and repeat limits
    // before recording the classifier's route.
    let request = Gate2Request::new("r".repeat(128), text.to_owned());
    response(&request, &hits)?;
    Ok(hits)
}

fn record(trace: &mut impl Write, outcome: Result<Vec<Hit>>) -> Result<Option<Vec<Hit>>> {
    let (code, result) = match outcome {
        Ok(hits) if hits.is_empty() => (b'S', Some(hits)),
        Ok(hits) => (b'A', Some(hits)),
        Err(_) => (b'C', None),
    };
    trace.write_all(&[code])?;
    Ok(result)
}

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let socket = args.next().ok_or(USAGE)?;
    let trace_path = args.next().ok_or(USAGE)?;
    let settings = Settings::parse(args)?;
    let mut trace = File::create_new(trace_path)?;
    let mut model = Model::open(Path::new("."))?;
    serve_with(Path::new(&socket), |text, deadline| {
        let outcome = (|| {
            let input = model.processor.encode(text, &settings.labels)?;
            let spans = model.predict(input, &settings, deadline)?;
            let found = hits(text, &settings.labels, spans)?;
            deadline.check()?;
            Ok(found)
        })();
        record(&mut trace, outcome)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_byte_even_on_error() -> Result<()> {
        let mut trace = vec![];
        assert!(record(&mut trace, Ok(vec![]))?.is_some());
        let hit = Hit {
            substring: "А".to_owned(),
            kind: Kind::Person,
        };
        assert!(record(&mut trace, Ok(vec![hit]))?.is_some());
        assert!(record(&mut trace, Err("deadline".into()))?.is_none());
        assert_eq!(trace, b"SAC");
        Ok(())
    }

    #[test]
    fn labels_are_ordered_and_invalid_settings_fail() -> Result<()> {
        let settings = Settings::parse(
            ["--labels", "ru_pii,номер документа", "--threshold", "0.2"]
                .map(String::from)
                .into_iter(),
        )?;
        assert_eq!(settings.labels, ["ru_pii", "номер документа"]);
        assert_eq!(settings.threshold, 0.2);
        for values in [
            ["--labels", "x,x"],
            ["--threshold", "NaN"],
            ["--labels", "x,"],
            ["--threshold", "1.2"],
        ] {
            assert!(Settings::parse(values.map(String::from).into_iter()).is_err());
        }
        Ok(())
    }

    #[test]
    fn union_preserves_the_specific_address_and_rejects_armored_hits() -> Result<()> {
        let settings = Settings::parse(std::iter::empty())?;
        let span = |label| Span {
            label,
            start: 0,
            end: 3,
        };
        let out = hits("ABC", &settings.labels, vec![span(5), span(1)])?;
        assert!(matches!(
            out.as_slice(),
            [Hit {
                kind: Kind::Address,
                ..
            }]
        ));
        assert!(hits("@P1", &settings.labels, vec![span(5)]).is_err());
        Ok(())
    }
}

#[cfg(test)]
#[path = "gliner4/socket.rs"]
mod socket;
