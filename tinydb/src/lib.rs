//! The tinydb server: SQLite databases behind a TLS line protocol.
//!
//! The crate is a library so the integration tests under `tests/` can drive
//! the same code the `tinydb` binary runs; `main.rs` is only the startup
//! shell (flags, banner, signals).

// No `unsafe` in this crate: the one FFI use (flock) moved to `std`.
#![forbid(unsafe_code)]

#[cfg(feature = "backup")]
pub mod backup;
pub mod boot;
pub mod config;
pub mod db;
pub mod dbadmin;
pub mod file_config;
pub mod lock;
pub mod paths;
#[cfg(feature = "backup")]
pub mod schedule;
pub mod server;
pub mod stats;
pub mod throttle;
pub mod tls;
pub mod users;
