use super::{
    DIR, Settings,
    decode::{Span, decode},
    input::{Input, Processor},
};
use broxy_gate2d::shell::{Result, deadline::Deadline};
use ort::{session::Session, value::Tensor};
use std::path::Path;

const RUNTIME: &str =
    ".broxy/gate2-round2/input/onnxruntime-linux-x64-1.32.0/lib/libonnxruntime.so";

pub struct Model {
    pub processor: Processor,
    session: Session,
}

fn tensor(values: Vec<i64>) -> Result<Tensor<i64>> {
    let columns = i64::try_from(values.len())?;
    Ok(Tensor::from_array(([1, columns], values))?)
}

impl Model {
    pub fn open(root: &Path) -> Result<Self> {
        let dir = root.join(DIR);
        let processor = Processor::open(&dir.join("tokenizer.json"))?;
        let env = ort::init_from(root.join(RUNTIME).canonicalize()?)?.build()?;
        let mut builder = Session::builder(&env)?
            .with_intra_op_spinning(false)
            .map_err(|error| error.to_string())?
            .with_intra_threads(4)
            .map_err(|error| error.to_string())?
            .with_inter_threads(1)
            .map_err(|error| error.to_string())?;
        let session = builder.commit_from_file(dir.join("model.onnx").canonicalize()?)?;
        Ok(Self { processor, session })
    }
    pub fn predict(
        &mut self,
        input: Input,
        settings: &Settings,
        deadline: &Deadline,
    ) -> Result<Vec<Span>> {
        let ids = tensor(input.ids)?;
        let words = tensor(input.words)?;
        let queries = tensor(input.queries)?;
        deadline.check()?;
        let outputs = self
            .session
            .run_with_options(ort::inputs![ids, words, queries], &deadline.options)?;
        deadline.check()?;
        let spans = decode(&outputs, &input.offsets, settings)?;
        deadline.check()?;
        Ok(spans)
    }
}

#[cfg(test)]
#[path = "parity.rs"]
mod parity;
