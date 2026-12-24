use broxy_gate2d::shell::{self, eval, model, uds};
use std::io::Read;

fn organize(socket: Option<&std::path::Path>) -> shell::Result<()> {
    let mut input = Vec::new();
    std::io::stdin().take(1048577).read_to_end(&mut input)?;
    let suggestions = broxy_gate2d::domain::vault::plan(&input)?;
    if let Some(socket) = socket {
        if suggestions.len() > 64 {
            return Err("batch too large for local model".into());
        }
        let mut results = Vec::new();
        for item in suggestions {
            let advice = eval::suggest(socket, &item).ok();
            results.push(serde_json::json!({"policy":item,"advice":advice}));
        }
        serde_json::to_writer(std::io::stdout(), &results)?;
    } else {
        serde_json::to_writer(std::io::stdout(), &suggestions)?;
    }
    Ok(())
}

fn main() -> shell::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [cmd, runtime, folder, weights, tokenizer, path] if cmd=="calibrate" => {
            let mut model=model::Model::open(runtime.as_ref(),folder.as_ref(),weights,tokenizer)?;
            shell::defense::calibrate(&mut model,path.as_ref())
        }
        [cmd,config] if cmd=="check-policy" => shell::defense::check_policy(config.as_ref()),
        [cmd,config,socket] if cmd=="serve-policy" => shell::defense::serve(config.as_ref(),socket.as_ref(),None),
        [cmd,config,socket,trace] if cmd=="bench-policy" => shell::defense::serve(config.as_ref(),socket.as_ref(),Some(trace.as_ref())),
        [cmd, socket, config, bundle, inputs, output, previous, sha] if cmd == "stress" => {
            let paths = shell::stress::AuditPaths {
                config: config.into(), bundle: bundle.into(), exclusions: inputs.into(),
                output: output.into(), previous: (previous != "-").then(|| previous.into()),
                previous_sha: sha.to_owned(),
            };
            shell::stress::campaign(socket.as_ref(), paths)
        }
        [cmd,runtime,folder,weights,tokenizer,path] if cmd=="ablate" => {
            let mut model=model::Model::open(runtime.as_ref(),folder.as_ref(),weights,tokenizer)?;
            shell::ablate::compare(&mut model,path.as_ref())
        }
        [cmd, socket, folder, train, val, manifest] if cmd=="sealed" => {
            shell::audit::sealed(socket.as_ref(), folder.as_ref(), train.as_ref(), val.as_ref(), manifest.as_ref())
        },
        [cmd] | [cmd, _] if cmd == "organize" => organize(args.get(1).map(std::path::Path::new)),
        [cmd, runtime, folder, weights, tokenizer, path, rest @ ..]
            if rest.len() <= 1 && matches!(cmd.as_str(), "serve" | "serve-lab" | "eval") =>
        {
            let escalation = rest.first().map(std::path::Path::new);
            let mut model = model::Model::open(
                runtime.as_ref(), folder.as_ref(), weights, tokenizer,
            )?;
            if cmd == "serve-lab" {
            match std::env::var("BROXY_LAB_VARIANT").as_deref(){
                Ok("raw")=>model.select(model::Variant::Raw),
                Ok("conformal")=>model.select(model::Variant::Conformal),
                Ok("bio")=>model.select(model::Variant::Bio),
                Err(std::env::VarError::NotPresent)=>return Err("explicit variant required".into()),
                Ok(_)|Err(std::env::VarError::NotUnicode(_))=>return Err("unknown lab setting".into()),
            }
            }
            if cmd != "eval" {
                uds::serve(path.as_ref(), &mut model, escalation)
            } else {
                eval::evaluate(path.as_ref(), |text| model.predict(text, escalation))
            }
        }
        [cmd, path, corpus] if cmd == "gguf" => {
            eval::evaluate(corpus.as_ref(), |text| eval::gguf(path.as_ref(), text).map(Some))
        }
        [cmd, tokenizer, dataset, limit] if cmd == "preflight" => {
            model::preflight(tokenizer.as_ref(), dataset.as_ref(), limit.parse()?)
        }
        [cmd, root, out, tok @ ..] if cmd == "generate" && tok.len()<=1 => shell::generate(root.as_ref(), out.as_ref(),tok.first().map(std::path::Path::new)),
        [cmd,dir,corpus] if cmd=="tokenizer-ab" =>shell::documents::compare(dir.as_ref(),corpus.as_ref()),
        _ => Err(concat!(
            "expected check-policy POLICY, serve-policy POLICY SOCKET, bench-policy POLICY SOCKET TRACE, ",
            "organize [SOCKET], generate ROOT OUTPUT, preflight TOKENIZER DATASET MAX_LEN, ",
            "gguf SOCKET CORPUS, or serve|eval RUNTIME BUNDLE MODEL_SHA TOKENIZER_SHA SOCKET_OR_CORPUS [SLM_SOCKET]"
        ).into()),
    }
}
