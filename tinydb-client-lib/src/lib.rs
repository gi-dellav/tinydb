//! Shared client logic for tinydb clients.
//!
//! - [`client`]: connect, log in, run queries/batches over one connection.
//! - [`pinned`]: certificate pinning for self-signed tinydb servers.
//! - `store`: saved servers (pinned cert + credentials), behind the `store`
//!   feature because the OS keyring crates do not build everywhere.
//!
//! No CLI concerns live here (no clap, no tables, no prompts), so a GUI or
//! browser client can reuse everything above.

mod client;

pub mod pinned;

#[cfg(feature = "store")]
pub mod store;

pub use client::{Client, Stream};
pub use tinydb_proto_lib as proto;
