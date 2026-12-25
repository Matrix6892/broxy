use super::{Activation, Journal, Layout, Level, Outcome, Receipt, Target};
use std::{fs, os::unix::fs::MetadataExt, path::Path, process::Command};

const SEARCH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";

pub(super) fn activate(
    target: &Target,
    plan: &Layout,
    journal: &Journal,
    receipt: &mut Receipt,
) -> Outcome {
    if let Some(trust) = plan.trust {
        let identity = fs::metadata(journal.bound_path()?)?;
        let marker = format!("Broxy installation {}-{}", identity.dev(), identity.ino());
        receipt.account_marker = Some(marker.clone());
        target.save(journal, receipt)?;
        command(
            "useradd",
            &[
                "--system",
                "--user-group",
                "--no-create-home",
                "--comment",
                &marker,
                "--shell",
                "/usr/sbin/nologin",
                "broxy",
            ],
        )?;
        receipt.account = true;
        target.save(journal, receipt)?;
        command(trust.refresh(), &[])?;
    }
    service(plan.level, &["daemon-reload"])?;
    receipt.activation = Activation::Proxy;
    target.save(journal, receipt)?;
    service(plan.level, &["enable", "--now", "broxy-proxy.service"])?;
    if plan.level == Level::Hardened {
        wait_for_daemon()?;
        command("nft", &["-c", "-f", "/etc/broxy/broxy-egress.nft"])?;
        receipt.activation = Activation::Egress;
        target.save(journal, receipt)?;
        service(plan.level, &["enable", "--now", "broxy-egress.service"])?;
    }
    Ok(())
}
fn wait_for_daemon() -> Outcome {
    for _ in 0..40 {
        if matches!(
            broxy_proxy::send_ipc_request(
                Path::new("/run/broxy/broxy.sock"),
                &broxy_proxy::IpcRequest::Stats
            ),
            Ok(broxy_proxy::IpcResponse::Stats { .. })
        ) {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    Err("system proxy did not answer; egress policy has not been activated".into())
}
pub(super) fn preflight_system() -> Outcome {
    let listener = std::net::TcpListener::bind("127.0.0.1:8787").map_err(|e| {
        format!("port 8787 unavailable: {e}; stop the previous proxy before upgrading")
    })?;
    drop(listener);
    if !output("getent", &["passwd", "broxy"])?.stdout.is_empty()
        || !output("getent", &["group", "broxy"])?.stdout.is_empty()
    {
        return Err("existing broxy identity: refusing to grant it unrestricted web egress".into());
    }
    let tables = output("nft", &["list", "tables"])?;
    if !tables.status.success()
        || String::from_utf8(tables.stdout)?
            .lines()
            .any(|l| l == "table inet broxy_egress")
    {
        return Err("cannot reserve nft table broxy_egress".into());
    }
    Ok(())
}
pub(super) fn remove_account(receipt: &Receipt) -> Outcome {
    if receipt.account || receipt.account_marker.is_some() {
        let entry = output("getent", &["passwd", "broxy"])?;
        if entry.status.code() == Some(2) {
            return Ok(());
        } // Already removed, or never created.
        if !entry.status.success() {
            return Err("cannot verify managed account".into());
        }
        let passwd = String::from_utf8(entry.stdout)?;
        if let Some(marker) = &receipt.account_marker
            && passwd.split(':').nth(4) != Some(marker.as_str())
        {
            return Err("preserving account with different ownership marker".into());
        }
        command("userdel", &["broxy"])?;
    }
    Ok(())
}

pub(super) fn output(program: &str, args: &[&str]) -> Outcome<std::process::Output> {
    // Resolve privileged helpers only from standard system binary directories.
    let path = SEARCH
        .split(':')
        .map(|d| Path::new(d).join(program))
        .find(|p| p.is_file())
        .ok_or_else(|| format!("missing {program}"))?;
    let mut cmd = Command::new(path);
    crate::shell::guarded::sanitize_child_env(&mut cmd);
    Ok(cmd.env("PATH", SEARCH).args(args).output()?)
}
pub(super) fn command(program: &str, args: &[&str]) -> Outcome {
    let result = output(program, args)?;
    if result.status.success() {
        Ok(())
    } else {
        Err(format!(
            "{program} {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&result.stderr)
        )
        .into())
    }
}
pub(super) fn service(level: Level, args: &[&str]) -> Outcome {
    let mut flags = Vec::new();
    if level == Level::User {
        flags.push("--user");
    }
    flags.extend(args);
    command("systemctl", &flags)
}
