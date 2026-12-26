//! Exercise the installed CLI contract with real file descriptors and direct child wait statuses.
use broxy_ops::AntiSpinConfig;
use broxy_proxy::{IpcRequest, IpcResponse, IpcServer, SessionDaemon, send_ipc_request};
use broxy_scanner::ScanPolicy;
use broxy_vault::VaultConfig;
use std::{
    collections::BTreeSet,
    fs::{self, File},
    io::{self, BufRead, BufReader, Read, Seek, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    os::unix::process::{CommandExt, ExitStatusExt},
    path::Path,
    process::{Child, Command, ExitStatus, Stdio},
    thread,
    time::{Duration, Instant},
};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;
const BIN: &str = env!("CARGO_BIN_EXE_broxy");
const TIMEOUT: Duration = Duration::from_secs(120);
const NETWORK_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Sink {
    Preclosed,
    True,
    Head,
    #[cfg(target_os = "linux")]
    Full,
}

const SINKS: &[Sink] = &[
    Sink::Preclosed,
    Sink::True,
    Sink::Head,
    #[cfg(target_os = "linux")]
    Sink::Full,
];

struct Process(Child);

impl Process {
    fn wait(&mut self, label: &str) -> Result<ExitStatus> {
        self.wait_with_timeout(label, TIMEOUT)
    }

    fn wait_with_timeout(&mut self, label: &str, timeout: Duration) -> Result<ExitStatus> {
        let start = Instant::now();
        loop {
            if let Some(status) = self.0.try_wait()? {
                assert_eq!(status.signal(), None, "{label}: {status}");
                assert!(!status.core_dumped(), "{label}: {status}");
                return Ok(status);
            }
            if start.elapsed() >= timeout {
                return Err(format!("timed out after {timeout:?} waiting for {label}").into());
            }
            thread::sleep(Duration::from_millis(5));
        }
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            let _killed = self.0.kill();
            let _reaped = self.0.wait();
        }
    }
}

fn preclosed() -> io::Result<Stdio> {
    let (reader, writer) = io::pipe()?;
    drop(reader);
    Ok(writer.into())
}

impl Sink {
    fn attach(self, first_line: &File) -> Result<(Stdio, Option<Process>)> {
        match self {
            Self::Preclosed => Ok((preclosed()?, None)),
            #[cfg(target_os = "linux")]
            Self::Full => Ok((File::options().write(true).open("/dev/full")?.into(), None)),
            Self::Head | Self::True => {
                let (reader, writer) = io::pipe()?;
                let mut command = if self == Self::Head {
                    let mut head = Command::new("head");
                    head.args(["-n", "1"]);
                    head
                } else {
                    Command::new("true")
                };
                let mut consumer = Process(
                    command
                        .stdin(reader)
                        .stdout(first_line.try_clone()?)
                        .spawn()?,
                );
                // Select the unhappy scheduling order of `broxy ... | true` deterministically.
                if self == Self::True {
                    assert!(consumer.wait("true")?.success());
                }
                Ok((writer.into(), Some(consumer)))
            }
        }
    }

    fn exit(self, business: i32) -> i32 {
        match self {
            #[cfg(target_os = "linux")]
            Self::Full => 2,
            Self::Preclosed | Self::True | Self::Head => business,
        }
    }
}

fn cli(dir: &Path) -> Command {
    let mut cmd = Command::new(BIN);
    cmd.current_dir(dir)
        .env("XDG_CONFIG_HOME", dir.join("config"))
        .env("XDG_STATE_HOME", dir.join("state"))
        .env("XDG_RUNTIME_DIR", dir)
        .env("TMPDIR", dir.join("scratch"))
        .env_remove("BROXY_POLICY_PATH")
        .env_remove("BROXY_SESSION_ID")
        .env_remove("BROXY_SESSION_TOKEN")
        .env_remove("BROXY_SESSION_TOKEN_FILE")
        .process_group(0);
    cmd
}

fn contents(file: &mut File) -> io::Result<String> {
    file.rewind()?;
    let mut text = String::new();
    file.read_to_string(&mut text)?;
    Ok(text)
}

fn check_case(
    dir: &Path,
    sink: Sink,
    args: &[&str],
    business: i32,
    after_head: impl FnOnce(&str) -> Result,
) -> Result {
    let label = format!("{args:?} {sink:?}");
    // The benchmark still completes its workload after losing a reader. An
    // unoptimized build on a busy host can take longer than an ordinary CLI call.
    let timeout = if args == ["bench"] {
        Duration::from_secs(600)
    } else {
        TIMEOUT
    };
    let mut first_line = tempfile::tempfile()?;
    let mut errors = tempfile::tempfile()?;
    let (stdout, reader) = sink.attach(&first_line)?;
    let mut child = Process(
        cli(dir)
            .args(args)
            .stdin(File::open(dir.join("input"))?)
            .stdout(stdout)
            .stderr(errors.try_clone()?)
            .spawn()?,
    );
    if let Some(mut reader) = reader {
        assert!(reader.wait_with_timeout(&label, timeout)?.success());
    }
    if sink == Sink::Head {
        let line = contents(&mut first_line)?;
        assert!(
            !line.is_empty(),
            "{label} produced no output: {}",
            contents(&mut errors)?
        );
        after_head(&line)?;
    }
    let status = child.wait_with_timeout(&label, timeout)?;
    let diagnostic = contents(&mut errors)?;
    assert_eq!(
        status.code(),
        Some(sink.exit(business)),
        "{label}: {diagnostic}"
    );
    #[cfg(target_os = "linux")]
    if sink == Sink::Full {
        assert_eq!(
            diagnostic.matches("broxy: stdout output failed:").count(),
            1,
            "{label}: {diagnostic}"
        );
        assert!(diagnostic.contains("os error 28"), "{label}: {diagnostic}");
    } else {
        assert!(
            diagnostic
                .lines()
                .all(|line| args[0] == "run" && line.starts_with("broxy anti-spin ")),
            "{label}: unexpected diagnostic: {diagnostic}"
        );
    }
    // An unreaped or surviving command child would retain the producer's process group.
    let group = format!("-{}", child.0.id());
    let probe = Command::new("kill").args(["-0", "--", &group]).output()?;
    assert_eq!(
        probe.status.code(),
        Some(1),
        "{label}: process group {group} survived"
    );
    Ok(())
}

fn accept_request(upstream: &TcpListener) -> Result<TcpStream> {
    let start = Instant::now();
    loop {
        match upstream.accept() {
            Ok((stream, _)) => {
                stream.set_read_timeout(Some(NETWORK_TIMEOUT))?;
                stream.set_write_timeout(Some(NETWORK_TIMEOUT))?;
                let mut reader = BufReader::new(&stream);
                let mut line = String::new();
                while reader.read_line(&mut line)? > 0 && line != "\r\n" {
                    line.clear();
                }
                return Ok(stream);
            }
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock && start.elapsed() < NETWORK_TIMEOUT =>
            {
                thread::sleep(Duration::from_millis(5));
            }
            Err(e) => return Err(e.into()),
        }
    }
}

fn disconnect_then_serve_another(banner: &str, upstream: &TcpListener) -> Result {
    let address = banner
        .split_whitespace()
        .find_map(|word| word.strip_prefix("listening="))
        .ok_or("missing proxy address")?
        .parse::<SocketAddr>()?;
    let request = b"GET /fixture HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    let mut first = TcpStream::connect_timeout(&address, NETWORK_TIMEOUT)?;
    first.write_all(request)?;
    let mut origin = accept_request(upstream)?;
    // Leave unread response bytes at close, then make the proxy write to the departed client.
    origin.write_all(
        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
    )?;
    first.set_read_timeout(Some(NETWORK_TIMEOUT))?;
    first.read_exact(&mut [0u8; 1])?;
    drop(first);
    origin.write_all(b"data: [DONE]\n\n")?;
    drop(origin);

    let mut second = TcpStream::connect_timeout(&address, NETWORK_TIMEOUT)?;
    second.set_read_timeout(Some(NETWORK_TIMEOUT))?;
    second.write_all(request)?;
    let mut origin = accept_request(upstream)?;
    origin.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")?;
    drop(origin);
    let mut response = String::new();
    second.read_to_string(&mut response)?;
    assert!(
        response.starts_with("HTTP/1.1 200") && response.ends_with("\r\n\r\nok"),
        "{response}"
    );
    Ok(())
}

fn advertised(dir: &Path) -> Result<BTreeSet<String>> {
    let help = cli(dir).arg("--help").output()?;
    assert!(help.status.success());
    let mut names = BTreeSet::from(["--help".to_owned(), "--version".to_owned()]);
    for usage in String::from_utf8(help.stdout)?
        .lines()
        .filter_map(|s| s.strip_prefix("  broxy "))
    {
        let mut words = usage.split_whitespace();
        let name = words.next().ok_or("empty help entry")?;
        match name {
            "ast" | "log" | "ca" => {
                names.insert(format!("{name} {}", words.next().ok_or("missing action")?));
            }
            _ => {
                names.insert(name.to_owned());
            }
        }
    }
    Ok(names)
}

fn exercise(dir: &Path, sink: Sink, handle: &str) -> Result<BTreeSet<String>> {
    let upstream = TcpListener::bind("127.0.0.1:0")?;
    upstream.set_nonblocking(true)?;
    let url = format!("http://{}", upstream.local_addr()?);
    let sha = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    let flipped = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ac";
    let cases: &[(&[&str], i32)] = &[
        (&["--version"], 0),
        // The foreground session and contour daemons are silent after startup; `--help` is the stdout contract.
        (&["session", "--help"], 0),
        (&["contour", "--help"], 0),
        (&["feedback", "report"], 0),
        (&["--help"], 0),
        (
            &[
                "proxy",
                "--listen",
                "127.0.0.1:0",
                "--upstream",
                &url,
                "--socket",
                "proxy.sock",
            ],
            0,
        ),
        (
            &[
                "run",
                "--socket",
                "ipc.sock",
                "--",
                "sh", "-c", "echo completed > marker; echo result; exit 37",
            ],
            37,
        ),
        (&["ast", "check", "--exec", "--", "pwd"], 0),
        (&["ast", "check", "rm -rf /"], 2),
        (&["scan", "--socket", "ipc.sock"], 0),
        (&["check", "input", "--socket", "ipc.sock"], 0),
        (&["stats", "--socket", "ipc.sock"], 0),
        (&["log", "slice", handle, "1..2", "--socket", "ipc.sock"], 0),
        (
            &["log", "grep", handle, "fixture", "--socket", "ipc.sock"],
            0,
        ),
        (&["log", "facts", "--socket", "ipc.sock", handle, "fixture"], 0),
        (&["log", "triage", handle, "--socket", "ipc.sock"], 0),
        (&["burn", "--socket", "ipc.sock"], 0),
        (&["eq", "a", "a"], 0),
        (&["eq", "a", "b"], 1),
        (&["reconcile", "before.json", "before.json"], 0),
        (&["reconcile", "before.json", "after.json"], 1),
        (&["verify-file", "input", sha], 0),
        (&["verify-file", "input", flipped], 1),
        (&["diff", "input", "input"], 0),
        (&["diff", "input", "large"], 1),
        (&["validate", "json", "valid"], 0),
        (&["validate", "json", "input"], 1),
        (&["snapshot", "input", "--tx-dir", "tx"], 0),
        (&["rollback", "--tx-dir", "tx"], 0),
        (&["ca", "path", "--dir", "ca"], 0),
        (&["ca", "init", "--dir", "ca"], 0),
        (&["ca", "info", "--dir", "ca"], 0),
        (&["install", "--dry-run", "--root", "stage"], 0),
        (&["install", "--root", "stage"], 0),
        (&["uninstall", "--dry-run", "--root", "stage"], 0),
        (&["uninstall", "--root", "stage"], 0),
        (&["doctor", "--socket", "ipc.sock"], 0),
        (&["demo"], 0),
        (&["bench"], 0),
    ];
    let mut covered = BTreeSet::new();
    for &(args, business) in cases {
        if args[0] == "rollback" {
            fs::write(dir.join("input"), "mutated")?;
        }
        check_case(dir, sink, args, business, |line| {
            if args[0] == "proxy" {
                disconnect_then_serve_another(line, &upstream)?;
                let stopped = send_ipc_request(&dir.join("proxy.sock"), &IpcRequest::Shutdown)?;
                assert_eq!(stopped, IpcResponse::Ok);
            } else if args == ["diff", "input", "large"] {
                assert_eq!(line, "--- input\n");
            }
            Ok(())
        })?;
        check_effects(dir, args)?;
        let name = match args[0] {
            "ast" | "log" | "ca" => args[..2].join(" "),
            name => name.to_owned(),
        };
        covered.insert(name);
    }
    Ok(covered)
}

fn check_effects(dir: &Path, args: &[&str]) -> Result {
    let config = dir.join("stage/home/broxy/.config/broxy");
    match args {
        ["proxy", ..] => assert!(!dir.join("proxy.sock").try_exists()?),
        ["run", ..] => {
            assert_eq!(fs::read(dir.join("marker"))?, b"completed\n");
            fs::remove_file(dir.join("marker"))?;
        }
        ["snapshot", ..] | ["rollback", ..] => {
            assert_eq!(fs::read(dir.join("input"))?, b"abc");
            File::open(dir.join("tx/manifest.lock"))?.try_lock()?;
        }
        ["install", "--dry-run", ..] | ["uninstall", "--root", ..] => {
            assert!(!config.try_exists()?)
        }
        ["install", "--root", ..] | ["uninstall", "--dry-run", ..] => {
            let receipt: serde_json::Value =
                serde_json::from_slice(&fs::read(config.join("install-receipt.json"))?)?;
            assert_eq!(receipt["complete"], true);
            File::open(config)?.try_lock()?;
        }
        ["bench"] | ["demo"] => assert!(dir.join("scratch").read_dir()?.next().is_none()),
        _ => (),
    }
    Ok(())
}

#[test]
fn every_emitting_command_survives_terminal_failures() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    fs::create_dir(dir.join("scratch"))?;
    fs::create_dir(dir.join("stage"))?;
    fs::write(dir.join("broxy.toml"), "[proxy]\nlisten='127.0.0.1:0'\n")?;
    fs::write(dir.join("input"), b"abc")?;
    fs::write(dir.join("valid"), b"{}")?;
    fs::write(dir.join("before.json"), b"[1,2]")?;
    fs::write(dir.join("after.json"), b"[1,3]")?;
    fs::write(dir.join("large"), vec![b'x'; 2 * 1024 * 1024])?;
    let full_diff = cli(dir).args(["diff", "input", "large"]).output()?;
    assert_eq!(full_diff.status.code(), Some(1));
    assert!(full_diff.stdout.len() > 128 * 1024);
    let expected = advertised(dir)?;
    let daemon = SessionDaemon::spawn(
        VaultConfig::default(),
        ScanPolicy::default(),
        AntiSpinConfig::default(),
    )?;
    let socket = dir.join("ipc.sock");
    let ipc = IpcServer::bind(socket.clone(), daemon.client())?;
    for &sink in SINKS {
        let ingest = IpcRequest::LogIngest {
            raw: "fixture first\nfixture second\n".into(),
        };
        let IpcResponse::LogDigest { handle, .. } = send_ipc_request(&socket, &ingest)? else {
            return Err("ingest returned no log handle".into());
        };
        assert_eq!(exercise(dir, sink, &handle)?, expected);
    }
    ipc.shutdown();
    daemon.shutdown();
    assert!(!socket.try_exists()?);
    Ok(())
}

#[test]
fn usage_and_child_status_survive_stderr_failure() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let mut usage = Process(cli(dir).arg("unknown").stderr(preclosed()?).spawn()?);
    assert_eq!(
        usage.wait("usage diagnostic to closed pipe")?.code(),
        Some(2)
    );
    let mut closed_fd = Process(
        Command::new("sh")
            .current_dir(dir)
            .env_remove("BROXY_SESSION_ID")
            .env_remove("BROXY_SESSION_TOKEN")
            .env_remove("BROXY_SESSION_TOKEN_FILE")
            .args([
                "-c",
                "exec 2>&-; exec \"$@\"",
                "close-stderr",
                BIN,
                "unknown",
            ])
            .spawn()?,
    );
    assert_eq!(
        closed_fd.wait("usage diagnostic to closed fd")?.code(),
        Some(2)
    );

    fs::write(dir.join("tracked"), "data")?;
    let args = [
        "run",
        "--socket",
        "missing.sock",
        "--snapshot",
        "tracked",
        "--tx-dir",
        "tx",
        "--",
        "exit 47",
    ];
    let mut run = Process(cli(dir).args(args).stderr(preclosed()?).spawn()?);
    assert_eq!(
        run.wait("snapshot report to closed stderr")?.code(),
        Some(47)
    );
    #[cfg(target_os = "linux")]
    {
        let full = || File::options().write(true).open("/dev/full");
        let mut child = Process(cli(dir).args(args).stderr(full()?).spawn()?);
        assert_eq!(
            child.wait("snapshot report to full stderr")?.code(),
            Some(2)
        );
        let mut both = Process(
            cli(dir)
                .arg("--version")
                .stdout(full()?)
                .stderr(preclosed()?)
                .spawn()?,
        );
        assert_eq!(both.wait("stdout and diagnostic failed")?.code(), Some(2));
    }
    Ok(())
}
