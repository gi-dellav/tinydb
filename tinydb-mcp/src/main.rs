#![forbid(unsafe_code)]

use clap::Parser;
use tinydb_mcp::config::{Args, Config};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let (config, transport) = Config::resolve(args).await?;
    // stdout is the MCP wire in stdio mode: every diagnostic goes to stderr.
    tinydb_mcp::run(config, transport).await
}
