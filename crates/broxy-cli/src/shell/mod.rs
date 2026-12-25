//! Effectful CLI execution adapters (`runner`, `bench`).

pub mod bench;
pub mod runner;

pub mod ca;
pub mod contour;
pub mod demo;
pub mod doctor;
pub mod doctor_ru;
pub mod install;
pub mod io;
pub type Outcome<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;
mod capture;
mod check;
mod demo_tls;
mod endpoint;
pub mod efficiency;
mod feedback;
mod session;
mod guarded;
mod transactions;

use broxy_ops::shell::effective_uid;
