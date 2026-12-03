//! Streamable HTTP transport: the only way one MCP server process can serve
//! several users, because each request carries its own `Authorization` header.

use anyhow::Context;
use axum::Router;
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
};

use crate::tools::TinyDb;

pub const PATH: &str = "/mcp";

pub async fn serve(addr: &str, template: TinyDb) -> anyhow::Result<()> {
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .with_context(|| format!("bind {addr}"))?;
    let config = StreamableHttpServerConfig::default()
        // Stateless: credentials arrive per request, so there is nothing to
        // keep between requests beyond the tinydb session cache.
        .with_legacy_session_mode(false)
        .with_json_response(true);
    let service = StreamableHttpService::new(
        move || Ok(template.clone()),
        LocalSessionManager::default().into(),
        config,
    );
    let router = Router::new().route_service(PATH, service);
    let local = listener.local_addr()?;
    eprintln!(
        "tinydb-mcp {}: streamable HTTP on http://{local}{PATH} — \
         every request must send `Authorization: Bearer USER:PASSWORD`",
        env!("CARGO_PKG_VERSION")
    );
    axum::serve(listener, router).await.context("http server")?;
    Ok(())
}
