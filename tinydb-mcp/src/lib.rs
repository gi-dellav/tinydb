//! MCP server for tinydb.
//!
//! One tinydb target per process. In stdio mode (the default) the target has a
//! single identity, because a stdio server *is* one client. In `--http` mode
//! every request carries `Authorization: Bearer USER:PASSWORD`, so one process
//! can serve several users, each with its own tinydb session and role.

#![forbid(unsafe_code)]

pub mod auth;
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
                http_transport::serve(&addr, server, &config).await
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
    eprint!("{}", startup_banner(&server));
    let running = server.serve(stdio()).await.context("MCP handshake")?;
    running.waiting().await.context("MCP session")?;
    Ok(())
}

/// What this server announces at startup: on stderr, because stdout is the MCP
/// wire in stdio mode.
fn startup_banner(server: &TinyDb) -> String {
    let gates = server.gates();
    format!(
        "tinydb-mcp {}: stdio transport, read_only={}, allow_admin={}, \
         no_backup={}, no_destructive={}\n",
        env!("CARGO_PKG_VERSION"),
        gates.read_only,
        gates.allow_admin,
        gates.no_backup,
        gates.no_destructive
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Gates, Limits, Target};
    use std::time::Duration;

    /// A config for a server that never connects: these tests stop before there
    /// is any transport or socket.
    fn config(gates: Gates) -> Config {
        Config {
            target: Target {
                host: "127.0.0.1".into(),
                port: 4777,
                tls: Arc::new(tinydb_client_lib::pinned::insecure_config()),
                credentials: None,
                max_sessions: 4,
            },
            gates,
            limits: Limits {
                max_rows: 10,
                max_batch: 10,
                read_timeout: Duration::from_secs(1),
                write_timeout: Duration::from_secs(1),
            },
            auth: crate::auth::Auth::Password,
            public_url: None,
        }
    }

    fn gates(read_only: bool, allow_admin: bool) -> Gates {
        Gates {
            read_only,
            allow_admin,
            no_backup: false,
            no_destructive: false,
        }
    }

    #[test]
    fn the_banner_reports_the_version_and_the_gates() {
        let config = config(gates(true, false));
        let backend = Arc::new(Backend::new(config.target.clone()));
        let server = TinyDb::new(Arc::new(config), backend);
        let banner = startup_banner(&server);
        assert!(banner.starts_with("tinydb-mcp "), "{banner}");
        assert!(banner.contains(env!("CARGO_PKG_VERSION")), "{banner}");
        assert!(banner.contains("stdio transport"), "{banner}");
        assert!(banner.contains("read_only=true"), "{banner}");
        assert!(banner.contains("allow_admin=false"), "{banner}");
        assert!(banner.ends_with('\n'), "one line: {banner}");
    }

    #[cfg(not(feature = "http"))]
    #[tokio::test]
    async fn http_mode_without_the_feature_is_a_clear_error() {
        let err = run(
            config(gates(false, false)),
            Transport::Http("127.0.0.1:0".into()),
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(err.contains("`http` feature"), "{err}");
        assert!(err.contains("cargo build --features http"), "{err}");
    }
}
