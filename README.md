# Broxy

**Show your coding agent the failure. Keep detected secrets out of the report.**

A test fails halfway through a long build. The log includes a credential, a private address and pages of progress messages. Broxy can replace the sensitive values locally, show the error first and keep a reference to the surrounding lines. Your agent can ask for those lines without running the build again.

[See an example](https://matrix6892.github.io/quiet-latch/broxy.html) · [Setup](GUIDE.md#installation--quick-start) · [Command reference](GUIDE.md#cli-reference--workflows) · [Agent instructions](SKILL.md)

## Try it with sample data

From this checkout on Linux or macOS with Rust 1.100 or later, run

```sh
cargo install --locked --path crates/broxy-cli
broxy demo
```

The demo uses synthetic traffic and temporary files. It exercises a local proxy, log summaries, a checksum mismatch and rollback. Installing the binary alone leaves your AI client's routing unchanged.

## Choose what to protect

| When you want to… | Start here | What to check |
| --- | --- | --- |
| Share output from a trusted command | `broxy run --exec -- cargo test` in a Rust project | Read the redacted output. For a digest with a retained log, use [line ranges or search](docs/log-navigation.md). |
| Catch a credential before committing | `broxy check --staged` | Inspect the finding locally. A clean check covers the selected input and enabled rules. |
| Filter an AI client's requests | `broxy install --dry-run` | Review the plan before installing a service and local certificate. [Check routing and trust](GUIDE.md#installation--quick-start) with synthetic data. |

### What comes back in the reply?

On a configured route, a private address can travel as a reference. If the model repeats it, Broxy can put the address back on your screen. Detected secrets stay masked. References depend on a live session. A log may expire or only excerpts may have been captured.

**Check the route before sharing real data.** Direct file reads, other clients and unwatched hosts can bypass filtering. Names in prose, custom headers and encoded attachments can escape detection. Command checks do not isolate a program from your files or network. Review the result before sending it.

[Privacy checks](GUIDE.md#reproducible-privacy-checks) · [Configuration](GUIDE.md#configuration-broxytoml) · [Architecture](docs/ARCHITECTURE.md) · [Quiet Latch](https://matrix6892.github.io/quiet-latch/)

## License

Broxy 0.2.7 is source-available under the [Quiet Latch Source-Available Non-Commercial License (No Code Reuse)](LICENSE). You may read the source and build and run unmodified copies for non-commercial use. Code reuse and redistribution are prohibited. Commercial use requires a paid license.
