//! Offline Gate2 audit. Only the output directory is created by this command.
#[path = "quality4/mod.rs"]
mod quality;

use broxy_gate2d::shell::Result;
use quality::{Audit, Group};
use std::{
    fs::{self, File},
    io::{BufWriter, Read, Write},
    path::Path,
};

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [input, output] = args.as_slice() else {
        return Err("usage: quality4 INPUT.jsonl OUTDIR".into());
    };
    run(Path::new(input), Path::new(output))
}

fn run(input: &Path, output: &Path) -> Result<()> {
    let mut buf = String::new();
    File::open(input)?
        .take(quality::MAX_BYTES + 1)
        .read_to_string(&mut buf)?;
    let audit = quality::assess(&buf)?;
    publish(audit, output)
}

fn writer(output: &Path, name: &str) -> Result<BufWriter<File>> {
    Ok(BufWriter::new(File::create_new(output.join(name))?))
}

fn write_groups(groups: &[Group], output: &Path) -> Result<()> {
    let mut kept = writer(output, "accepted.jsonl")?;
    let mut flagged = writer(output, "flagged.jsonl")?;
    for group in groups {
        for row in &group.rows {
            if let Some(issue) = &group.issue {
                let record = serde_json::json!({
                    "line": row.line, "id": row.id, "issue": issue, "raw": row.raw
                });
                serde_json::to_writer(&mut flagged, &record)?;
                writeln!(flagged)?;
            } else {
                kept.write_all(row.raw.as_bytes())?;
            }
        }
    }
    kept.flush()?;
    flagged.flush()?;
    Ok(())
}

fn publish(audit: Audit, output: &Path) -> Result<()> {
    fs::create_dir(output)?;
    write_groups(&audit.groups, output)?;
    let mut predictions = writer(output, "predictions.jsonl")?;
    for row in &audit.predictions {
        serde_json::to_writer(&mut predictions, row)?;
        writeln!(predictions)?;
    }
    predictions.flush()?;
    // Create the report only after all three JSONL streams succeeded.
    let mut report = writer(output, "report.json")?;
    serde_json::to_writer_pretty(&mut report, &audit.report)?;
    writeln!(report)?;
    report.flush()?;
    Ok(())
}
