//! Compare two releases on the scanner workloads from the CLI benchmark.
//! Build this example against both revisions with the same release profile, then run
//! `scanner_latency /path/to/baseline/scanner_latency`. Child processes inherit CPU affinity.
//! Only redact_text is timed. Setup, IPC, formatting and output destruction are outside the timer.
use broxy_scanner::{ScanPolicy, ScannerEngine, redact_text};
use broxy_vault::{SessionSalt, Vault, VaultConfig};
use std::error::Error;
use std::io::{self, BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::Instant;

type Result<T> = std::result::Result<T, Box<dyn Error>>;

fn repeated() -> String {
    let line = "rustc 1.100.1 build log on /Users/alice/repo host=devbox.internal ip=10.0.4.22 \
                token=sk-proj-BenchSecretKey1234567890ABCDEF \
                sha=d7b90123456789abcdef0123456789abcdef0123456789abcdef01234567e22b \
                status=200 ok local=127.0.0.1\n";
    line.repeat(8192 / line.len())
}

fn unique() -> String {
    let mut out = String::with_capacity(8192);
    for index in 0..64 {
        let record = format!(
            "record={index:04} host=worker-{index}.internal key=sk-proj-BenchUnique{index:016x} status=200"
        );
        out.push_str(&format!("{record:<127}\n"));
    }
    out
}

fn serve() -> Result<()> {
    let engine = ScannerEngine::new()?;
    let policy = ScanPolicy::default();
    let vault = || Vault::with_salt(VaultConfig::default(), SessionSalt::from_bytes([9; 32]));
    let mut repeated = (repeated(), vault());
    let mut unique = (unique(), vault());
    for _ in 0..20 {
        for (text, vault) in [&mut repeated, &mut unique] {
            std::hint::black_box(redact_text(&engine, &policy, vault, text, 100)?);
        }
    }
    println!("ready");
    for (i, line) in io::stdin().lock().lines().enumerate() {
        let (text, vault) = match line?.as_str() {
            "scanner_8kb" => &mut repeated,
            "scanner_8kb_unique" => &mut unique,
            _ => return Err("unknown workload".into()),
        };
        let now = 100 + u64::try_from(i)?;
        let start = Instant::now();
        let wire = redact_text(&engine, &policy, vault, text, now)?;
        let elapsed = start.elapsed().as_nanos();
        std::hint::black_box(wire);
        println!("{elapsed}");
    }
    Ok(())
}

struct Worker {
    process: Child,
    send: ChildStdin,
    reply: BufReader<ChildStdout>,
    samples: [Vec<u64>; 2],
}

impl Worker {
    fn start(exe: &Path) -> Result<Self> {
        let mut process = Command::new(exe)
            .arg("--worker")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let send = process.stdin.take().ok_or("worker stdin")?;
        let mut reply = BufReader::new(process.stdout.take().ok_or("worker stdout")?);
        let mut ready = String::new();
        reply.read_line(&mut ready)?;
        if ready.trim_end() != "ready" {
            return Err("worker failed to warm up".into());
        }
        Ok(Self {
            process,
            send,
            reply,
            samples: Default::default(),
        })
    }

    fn sample(&mut self, workload: &str) -> Result<()> {
        writeln!(self.send, "{workload}")?;
        self.send.flush()?;
        let mut ns = String::new();
        self.reply.read_line(&mut ns)?;
        let [repeated, unique] = &mut self.samples;
        let samples = if workload == "scanner_8kb" {
            repeated
        } else {
            unique
        };
        samples.push(ns.trim_end().parse()?);
        Ok(())
    }

    fn finish(mut self, revision: &str) -> Result<()> {
        drop(self.send);
        if !self.process.wait()?.success() {
            return Err("timing worker failed".into());
        }
        for (label, samples) in ["scanner_8kb", "scanner_8kb_unique"]
            .into_iter()
            .zip(&mut self.samples)
        {
            samples.sort_unstable();
            let percentile = |p: usize| -> Result<String> {
                let last = samples.len().checked_sub(1).ok_or("no samples")?;
                let ns = samples.get(last * p / 100).ok_or("percentile")?;
                Ok(format!("{}.{:06}", ns / 1_000_000, ns % 1_000_000))
            };
            println!(
                "{revision} {label} p50={}ms p95={}ms p99={}ms n={}",
                percentile(50)?,
                percentile(95)?,
                percentile(99)?,
                samples.len()
            );
        }
        Ok(())
    }
}

fn main() -> Result<()> {
    let arg = std::env::args_os()
        .nth(1)
        .ok_or("supply the baseline scanner_latency executable")?;
    if arg == "--worker" {
        return serve();
    }
    let mut baseline = Worker::start(Path::new(&arg))?;
    let mut updated = Worker::start(&std::env::current_exe()?)?;
    for i in 0..1000 {
        let mut workloads = ["scanner_8kb", "scanner_8kb_unique"];
        if i % 2 == 1 {
            workloads.reverse();
        }
        for workload in workloads {
            if i % 2 == 0 {
                baseline.sample(workload)?;
                updated.sample(workload)?;
            } else {
                updated.sample(workload)?;
                baseline.sample(workload)?;
            }
        }
    }
    baseline.finish("baseline")?;
    updated.finish("updated")
}
