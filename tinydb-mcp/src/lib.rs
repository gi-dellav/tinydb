//! MCP server for tinydb.
//!
//! One tinydb target per process. In stdio mode (the default) the target has a
//! single identity, because a stdio server *is* one client. In `--http` mode
//! every request carries `Authorization: Bearer USER:PASSWORD`, so one process
//! can serve several users, each with its own tinydb session and role.

pub mod config;
pub mod format;
pub mod session;
pub mod tools;

#[cfg(feature = "http")]
pub mod http_transport;

use std::sync::Arc;

use anyhow::Context;
use rmcp::ServiceExt;
use rmcp::transport::stdio;

use crate::config::{Config, Transport};
use crate::session::Backend;
use crate::tools::TinyDb;

pub async fn run(config: Config, transport: Transport) -> anyhow::Result<()> {
    let backend = Arc::new(Backend::new(config.target.clone()));
    let server = TinyDb::new(Arc::new(config.clone()), backend.clone());
    let result = match transport {
        Transport::Stdio => serve_stdio(server).await,
        Transport::Http(addr) => {
            #[cfg(feature = "http")]
            {
                http_transport::serve(&addr, server).await
            }
            #[cfg(not(feature = "http"))]
            {
                anyhow::bail!(
                    "--http {addr} needs this binary built with the `http` feature \
                     (cargo build --features http)"
                )
            }
        }
    };
    backend.close().await;
    result
}

async fn serve_stdio(server: TinyDb) -> anyhow::Result<()> {
    eprintln!(
        "tinydb-mcp {}: stdio transport, read_only={}, allow_admin={}",
        env!("CARGO_PKG_VERSION"),
        server.gates().read_only,
        server.gates().allow_admin
    );
    let running = server.serve(stdio()).await.context("MCP handshake")?;
    running.waiting().await.context("MCP session")?;
    Ok(())
}
