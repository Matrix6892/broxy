//! Effectful CLI execution adapters (`runner`, `bench`).

pub mod bench;
pub mod runner;

pub mod ca;
pub mod demo;
pub mod doctor;
pub mod install;
pub mod io;
pub type Outcome<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;
mod capture;
mod demo_tls;
mod endpoint;
mod guarded;
mod transactions;

#[cfg(target_os = "linux")]
fn effective_uid() -> std::io::Result<u32> {
    use std::os::unix::fs::MetadataExt;
    Ok(std::fs::metadata("/proc/self")?.uid())
}

#[cfg(not(target_os = "linux"))]
fn effective_uid() -> std::io::Result<u32> {
    use std::{io, process::Command};
    let id = Command::new("/usr/bin/id").arg("-u").env_clear().output()?;
    if !id.status.success() {
        return Err(io::Error::other("could not determine effective uid"));
    }
    let uid = std::str::from_utf8(&id.stdout).map_err(io::Error::other)?;
    uid.trim().parse().map_err(io::Error::other)
}
