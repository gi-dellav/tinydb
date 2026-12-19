//! Streamable HTTP transport: the only way one MCP server process can serve
//! several users, because each request carries its own `Authorization` header.

use std::sync::Arc;

use anyhow::Context;
use axum::Router;
use axum::extract::State;
use axum::http::{StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
};

use crate::auth::{Auth, Tokens};
use crate::config::{Config, PublicUrl};
use crate::tools::TinyDb;

pub const PATH: &str = "/mcp";

/// Bodies are capped so a single request cannot pin memory; 4 MiB is far above
/// any real tool call.
const MAX_BODY: usize = 4 * 1024 * 1024;

type TokenState = (Arc<Tokens>, Option<PublicUrl>);

pub async fn serve(addr: &str, template: TinyDb, config: &Config) -> anyhow::Result<()> {
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .with_context(|| format!("bind {addr}"))?;
    let base = StreamableHttpServerConfig::default()
        // Stateless: credentials arrive per request, so there is nothing to
        // keep between requests beyond the tinydb session cache.
        .with_legacy_session_mode(false)
        .with_json_response(true)
        .with_max_request_body_bytes(MAX_BODY);
    // Without --public-url, rmcp's default loopback-only Host list applies,
    // which stops DNS-rebinding attacks against a local server. Behind a proxy
    // the Host is the public name, so --public-url pins exactly that one.
    let server_config = dns_rebinding_guard(base, config.public_url.as_ref());
    let service = StreamableHttpService::new(
        move || Ok(template.clone()),
        LocalSessionManager::default().into(),
        server_config,
    );
    let mut router = Router::new().route_service(PATH, service);
    // Token auth is decided before the MCP service runs, so a bad token is a
    // 401 rather than a tool result that merely says "no credentials".
    if let Auth::Token(tokens) = &config.auth {
        router = router.layer(middleware::from_fn_with_state(
            (tokens.clone(), config.public_url.clone()),
            require_token,
        ));
    }

    let local = listener.local_addr()?;
    let scheme = if config.public_url.is_some() {
        "https (terminated by your TLS proxy)"
    } else {
        "http, loopback only"
    };
    eprintln!(
        "tinydb-mcp {}: streamable HTTP on {addr} -> http://{local}{PATH} over {scheme}; \
         auth={}",
        env!("CARGO_PKG_VERSION"),
        match &config.auth {
            Auth::Password => "bearer USER:PASSWORD".to_string(),
            Auth::Token(t) => format!("token ({} configured)", t.len()),
        }
    );
    axum::serve(listener, router).await.context("http server")?;
    Ok(())
}

/// Which `Host` (and browser `Origin`) a request may carry. Without
/// `--public-url` rmcp's loopback-only list applies. With it, the public name
/// is added — and the loopback names stay, so a local health check is not
/// mistaken for a DNS-rebinding attack. Only the public origin may be a
/// browser's.
fn dns_rebinding_guard(
    base: StreamableHttpServerConfig,
    public: Option<&PublicUrl>,
) -> StreamableHttpServerConfig {
    match public {
        Some(public) => base
            .with_allowed_hosts([
                public.host.clone(),
                "localhost".to_string(),
                "127.0.0.1".to_string(),
                "::1".to_string(),
            ])
            .with_allowed_origins([public.origin.clone()]),
        None => base,
    }
}

/// Validate the per-client token and hand the resolved [`Identity`] to the tool
/// handlers through the request extensions.
async fn require_token(
    State((tokens, public)): State<TokenState>,
    mut req: axum::extract::Request,
    next: Next,
) -> Response {
    let presented = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(bearer_value);
    let Some(identity) = presented.and_then(|token| tokens.resolve(token)) else {
        return unauthorized(public.as_ref());
    };
    req.extensions_mut().insert(identity);
    next.run(req).await
}

/// `Bearer <token>` -> `<token>`; the scheme is case-insensitive.
fn bearer_value(value: &str) -> Option<&str> {
    let (scheme, rest) = value.trim().split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = rest.trim();
    (!token.is_empty()).then_some(token)
}

/// 401 with a `WWW-Authenticate` challenge, which is what makes an MCP client
/// retry with credentials instead of treating this as a broken tool.
fn unauthorized(public: Option<&PublicUrl>) -> Response {
    let realm = public.map(|p| p.origin.as_str()).unwrap_or("tinydb-mcp");
    (
        StatusCode::UNAUTHORIZED,
        [(
            header::WWW_AUTHENTICATE,
            format!("Bearer realm=\"{realm}\""),
        )],
        axum::Json(serde_json::json!({
            "jsonrpc": "2.0",
            "id": null,
            "error": {
                "code": -32001,
                "message": "unauthorized: send `Authorization: Bearer <token>` with a \
                            token listed in this server's --token-file",
            },
        })),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_bearer_value_is_extracted() {
        assert_eq!(bearer_value("Bearer abc"), Some("abc"));
        assert_eq!(bearer_value("bearer  abc "), Some("abc"));
        assert_eq!(bearer_value("BEARER abc"), Some("abc"));
        assert_eq!(bearer_value("Basic abc"), None);
        assert_eq!(bearer_value("abc"), None);
        assert_eq!(bearer_value("Bearer "), None);
        assert_eq!(bearer_value(""), None);
    }

    #[test]
    fn the_public_host_joins_the_loopback_hosts_instead_of_replacing_them() {
        let base = StreamableHttpServerConfig::default();
        assert_eq!(base.allowed_hosts, ["localhost", "127.0.0.1", "::1"]);

        let public = PublicUrl {
            origin: "https://db.example.com".into(),
            host: "db.example.com".into(),
        };
        let config = dns_rebinding_guard(base, Some(&public));
        for want in ["db.example.com", "localhost", "127.0.0.1", "::1"] {
            assert!(
                config.allowed_hosts.iter().any(|h| h == want),
                "{want} is accepted: {:?}",
                config.allowed_hosts
            );
        }
        assert!(!config.allowed_hosts.iter().any(|h| h == "evil.example"));
        assert_eq!(config.allowed_origins, ["https://db.example.com"]);
    }

    #[test]
    fn an_unknown_token_is_a_401_with_a_challenge() {
        let response = unauthorized(None);
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let challenge = response
            .headers()
            .get(header::WWW_AUTHENTICATE)
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(challenge, "Bearer realm=\"tinydb-mcp\"");

        let public = PublicUrl {
            origin: "https://db.example.com".into(),
            host: "db.example.com".into(),
        };
        let challenge = unauthorized(Some(&public))
            .headers()
            .get(header::WWW_AUTHENTICATE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(challenge.contains("https://db.example.com"), "{challenge}");
    }
}
