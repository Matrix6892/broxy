use super::process::Result;
use crate::domain::arena::{AdmissionDecision, ArenaTelemetry, decide_layer_f_workers};
use serde_json::Value;
use std::{fs, path::Path, process::Command};

fn dir_size_bytes(path: &Path) -> u64 {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return 0;
    };
    let resolved = if meta.file_type().is_symlink() {
        match fs::canonicalize(path) {
            Ok(p) => p,
            Err(_) => return 0,
        }
    } else {
        path.to_path_buf()
    };
    let mut total = 0u64;
    let mut stack = vec![resolved];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                stack.push(entry.path());
            } else if ft.is_file()
                && let Ok(m) = entry.metadata()
            {
                total = total.saturating_add(m.len());
            }
        }
    }
    total
}

fn proc_mem_available_bytes() -> u64 {
    let Ok(text) = fs::read_to_string("/proc/meminfo") else {
        return 0;
    };
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("MemAvailable:")
            && let Some(kb) = rest.split_whitespace().next()
            && let Ok(val) = kb.parse::<u64>()
        {
            return val.saturating_mul(1024);
        }
    }
    0
}

fn df_avail_bytes(path: &Path) -> u64 {
    let Ok(out) = Command::new("df").args(["-B1", "--output=avail"]).arg(path).output() else {
        return 0;
    };
    if !out.status.success() {
        return 0;
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .nth(1)
        .and_then(|line| line.trim().parse::<u64>().ok())
        .unwrap_or(0)
}

fn probe_vintctl_arena(measured_target_bytes: u64) -> Option<ArenaTelemetry> {
    let out = Command::new("vintctl-rs")
        .args([
            "--manifest-dir",
            "/opt/vintops/manifests",
            "arena",
            "status",
            "--json",
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let val: Value = serde_json::from_slice(&out.stdout).ok()?;
    let admissible_bytes = val.get("elastic_headroom_bytes")?.as_u64()?;
    let mount_avail_bytes = val.get("mount_avail_bytes")?.as_u64()?;
    let host_mem_avail_bytes = val.get("host_mem_available_bytes")?.as_u64()?;
    let min_host_mem_bytes = val
        .get("min_host_available_bytes")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    Some(ArenaTelemetry {
        admissible_bytes,
        mount_avail_bytes,
        host_mem_avail_bytes,
        min_host_mem_bytes,
        measured_target_bytes,
        source: "vintctl-arena".into(),
    })
}

pub fn probe_and_admit(
    root: &Path,
    target_dir: &Path,
    requested_workers: usize,
) -> Result<(ArenaTelemetry, AdmissionDecision)> {
    let target_bytes = dir_size_bytes(target_dir);
    let telemetry = probe_vintctl_arena(target_bytes).unwrap_or_else(|| {
        let avail = df_avail_bytes(root);
        ArenaTelemetry {
            admissible_bytes: avail,
            mount_avail_bytes: avail,
            host_mem_avail_bytes: proc_mem_available_bytes(),
            min_host_mem_bytes: 4 * 1024 * 1024 * 1024,
            measured_target_bytes: target_bytes,
            source: "df+proc-meminfo".into(),
        }
    });
    let decision = decide_layer_f_workers(requested_workers, &telemetry);
    Ok((telemetry, decision))
}
