//! Fixed synthetic fixture. Emit coordinates only, never input strings or logits.
use broxy_gate2d::shell::{
    Result,
    model::{Model, Variant},
};
use std::path::Path;
fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [runtime, folder, weights, tok] = args.as_slice() else {
        return Err("assets".into());
    };
    let mut model = Model::open(runtime.as_ref(), folder.as_ref(), weights, tok)?;
    let text = "Передать документы Ромзенин Лев Иванович до конца дня. №735";
    let mut tokenizer = tokenizers::Tokenizer::from_file(Path::new(folder).join("tokenizer.json"))?;
    tokenizer.with_truncation(None)?.with_padding(None);
    let enc = tokenizer.encode(text, true)?;
    let spans = enc.get_offsets();
    let name = "Ромзенин Лев Иванович";
    let start = text.find(name).ok_or("name")?;
    println!("goal {}..{}, offsets {spans:?}", start, start + name.len());
    for variant in [Variant::Bio, Variant::Deployed] {
        let Some(hits) = model.predict_variant(text, None, variant)? else {
            println!("blocked");
            continue;
        };
        for hit in hits {
            let start = text.find(&hit.substring).ok_or("missing")?;
            println!("{:?} {}..{}", hit.kind, start, start + hit.substring.len());
        }
    }
    // Attribute rejected synthetic rows without printing the text or the error.
    let Some(cases) = std::env::var_os("GATE2_EDGE_CASES") else {
        return Ok(());
    };
    for (i, line) in std::fs::read_to_string(cases)?.lines().enumerate() {
        let input = broxy_gate2d::domain::corpus::decode(line)?;
        if let Err(reason) = model.predict(&input.text, None) {
            let code = match reason.to_string().as_str() {
                "conflicting context classes" => "conflict",
                "armored lock violation in gate2 span" => "lock",
                "bad byte range" | "token ordering" | "non-contiguous BIO" => "offsets",
                _ => "other",
            };
            println!("row={i} rejection={code}");
        }
    }
    Ok(())
}
