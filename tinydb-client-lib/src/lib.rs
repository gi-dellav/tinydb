//! Shared client logic for tinydb clients.
//!
//! - [`client`]: connect, log in, run queries/batches over one connection.
//! - [`pinned`]: certificate pinning for self-signed tinydb servers.
//! - `store`: saved servers (pinned cert + credentials), behind the `store`
//!   feature because the OS keyring crates do not build everywhere.

#![forbid(unsafe_code)]

pub mod client;
pub mod error;
pub mod pinned;

#[cfg(feature = "store")]
pub mod store;

pub use client::{Client, Stream};
pub use error::ClientError;
pub use tinydb_proto_lib as proto;
