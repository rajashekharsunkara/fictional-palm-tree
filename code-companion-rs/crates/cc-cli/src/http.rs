use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::get;
use axum::{Json, Router};
use cc_core::{
    is_loopback_origin, normalize_origin, url_host_entries, validate_resource_param, TokenManager,
};
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use serde_json::json;
use tokio_util::sync::CancellationToken;

use crate::oauth::{
    is_loopback_bind_host, public_base_url, www_authenticate_header, OAuthConfig, OAuthService,
};
use crate::server::{CodeCompanionServer, ServerRuntimeConfig, SharedServerState};

const CORS_ALLOW_METHODS: &str = "GET, POST, DELETE, OPTIONS";
const CORS_ALLOW_HEADERS: &str = "Authorization, Content-Type, Accept, Mcp-Session-Id, MCP-Protocol-Version, Last-Event-ID, X-Code-Companion-Token";
const CORS_EXPOSE_HEADERS: &str = "Mcp-Session-Id, WWW-Authenticate, MCP-Protocol-Version";

tokio::task_local! {
    pub static CURRENT_CLIENT_ID: String;
}

/// Returns the authenticated HTTP client identity bound to the current task, if any.
pub fn current_http_client_id() -> Option<String> {
    CURRENT_CLIENT_ID.try_with(Clone::clone).ok()
}

/// Trait abstracting Bearer token verification.
pub trait TokenVerifier: Send + Sync + 'static {
    /// Returns `Some(client_id)` when `raw_token` is valid and unrevoked.
    fn verify(&self, raw_token: &str) -> Option<String>;

    /// Verifies `raw_token` and checks any RFC 8707 `resource` binding against `base_url`.
    fn verify_for_resource(&self, raw_token: &str, _base_url: &str) -> Option<String> {
        self.verify(raw_token)
    }
}

/// Real verifier backed by `cc_core::TokenManager` (SHA-256 hashed `tokens.json`).
pub struct ManagedTokenVerifier {
    manager: TokenManager,
}

impl ManagedTokenVerifier {
    pub fn new(manager: TokenManager) -> Self {
        Self { manager }
    }
}

impl TokenVerifier for ManagedTokenVerifier {
    fn verify(&self, raw_token: &str) -> Option<String> {
        self.manager
            .verify_token(raw_token)
            .ok()
            .flatten()
            .map(|info| match info.oauth_client_id {
                Some(client_id) => format!("oauth:{client_id}:{}", info.label),
                None => format!("{}:{}", info.id, info.label),
            })
    }

    fn verify_for_resource(&self, raw_token: &str, base_url: &str) -> Option<String> {
        let info = self.manager.verify_token(raw_token).ok().flatten()?;
        if let Some(ref bound_resource) = info.resource {
            if validate_resource_param(bound_resource, base_url).is_err() {
                return None;
            }
        }
        Some(match info.oauth_client_id {
            Some(client_id) => format!("oauth:{client_id}:{}", info.label),
            None => format!("{}:{}", info.id, info.label),
        })
    }
}

#[derive(Clone)]
struct AuthState {
    verifier: Arc<dyn TokenVerifier>,
    unsafe_no_auth: bool,
    oauth_config: OAuthConfig,
}

#[derive(Clone)]
struct CorsState {
    oauth_config: OAuthConfig,
    allowed_origins: Arc<Vec<String>>,
}

/// Request extension inserted by `auth_middleware` and forwarded by `rmcp` into
/// `RequestContext.extensions` via `http::request::Parts`.
#[derive(Debug, Clone)]
pub struct AuthenticatedClient(pub String);

async fn health_handler() -> impl IntoResponse {
    (
        StatusCode::OK,
        Json(json!({
            "status": "ok",
            "service": "Code-Companion",
            "version": env!("CARGO_PKG_VERSION"),
        })),
    )
}

async fn root_redirect() -> Redirect {
    Redirect::temporary("/mcp")
}

fn is_mcp_path(path: &str) -> bool {
    path == "/mcp" || path.starts_with("/mcp/")
}

fn is_well_known_path(path: &str) -> bool {
    path.starts_with("/.well-known/")
}

fn is_oauth_path(path: &str) -> bool {
    path.starts_with("/oauth/")
}

fn resolve_allowed_origin(headers: &HeaderMap, state: &CorsState) -> Option<String> {
    let mut all = headers.get_all(header::ORIGIN).iter();
    let first = all.next()?;
    if all.next().is_some() {
        // Reject ambiguous duplicate Origin headers.
        return None;
    }
    let raw = first.to_str().ok()?;
    let norm = normalize_origin(raw).ok()?;
    if is_loopback_origin(&norm) {
        return Some(norm);
    }
    if state.allowed_origins.iter().any(|o| o == &norm) {
        return Some(norm);
    }
    if let Some(ref pub_url) = state.oauth_config.public_url {
        if normalize_origin(pub_url).ok().as_deref() == Some(norm.as_str()) {
            return Some(norm);
        }
    }
    None
}

fn apply_cors_headers(
    headers: &mut HeaderMap,
    is_well_known: bool,
    allowed_origin: Option<&str>,
    is_preflight: bool,
) {
    headers.insert(header::VARY, HeaderValue::from_static("Origin"));
    if is_well_known {
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_ORIGIN,
            HeaderValue::from_static("*"),
        );
    } else if let Some(origin) = allowed_origin {
        if let Ok(val) = HeaderValue::from_str(origin) {
            headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, val);
        }
    }
    headers.insert(
        header::ACCESS_CONTROL_EXPOSE_HEADERS,
        HeaderValue::from_static(CORS_EXPOSE_HEADERS),
    );
    if is_preflight {
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static(CORS_ALLOW_METHODS),
        );
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            HeaderValue::from_static(CORS_ALLOW_HEADERS),
        );
    }
}

fn normalize_mcp_accept_header(req: &mut Request) {
    let mut combined = String::new();
    for val in req.headers().get_all(header::ACCEPT) {
        if let Ok(s) = val.to_str() {
            if !combined.is_empty() {
                combined.push(',');
            }
            combined.push_str(s);
        }
    }
    let lower = combined.to_ascii_lowercase();
    if !lower.contains("application/json") || !lower.contains("text/event-stream") {
        req.headers_mut().insert(
            header::ACCEPT,
            HeaderValue::from_static("application/json, text/event-stream"),
        );
    }
}

async fn cors_and_origin_middleware(
    State(state): State<CorsState>,
    mut req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path();
    let is_mcp = is_mcp_path(path);
    let is_well_known = is_well_known_path(path);
    let is_oauth = is_oauth_path(path);
    let is_cors = is_mcp || is_well_known || is_oauth;

    if !is_cors {
        return next.run(req).await;
    }

    let has_origin = req.headers().contains_key(header::ORIGIN);
    let allowed_origin = resolve_allowed_origin(req.headers(), &state);

    // Intercept OPTIONS preflight before auth_middleware and routing.
    if req.method() == Method::OPTIONS {
        let mut resp = StatusCode::NO_CONTENT.into_response();
        apply_cors_headers(resp.headers_mut(), is_well_known, allowed_origin.as_deref(), true);
        return resp;
    }

    // DNS-rebinding protection: reject unrecognized Origin on /mcp (even under --unsafe-no-auth).
    if is_mcp && has_origin && allowed_origin.is_none() {
        let mut resp = (
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": "forbidden_origin",
                "message": "Origin header is not allowed."
            })),
        )
            .into_response();
        resp.headers_mut()
            .insert(header::VARY, HeaderValue::from_static("Origin"));
        return resp;
    }

    // Normalize Accept header on POST /mcp so connectors omitting either media type succeed.
    if is_mcp && req.method() == Method::POST {
        normalize_mcp_accept_header(&mut req);
    }

    let mut resp = next.run(req).await;
    apply_cors_headers(
        resp.headers_mut(),
        is_well_known,
        allowed_origin.as_deref(),
        false,
    );
    resp
}

fn extract_token(req: &Request) -> Option<&str> {
    if let Some(auth_val) = req.headers().get(header::AUTHORIZATION) {
        if let Ok(s) = auth_val.to_str() {
            if let Some(rest) = s
                .strip_prefix("Bearer ")
                .or_else(|| s.strip_prefix("bearer "))
            {
                let trimmed = rest.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed);
                }
            }
        }
    }
    if let Some(custom) = req.headers().get("x-code-companion-token") {
        if let Ok(s) = custom.to_str() {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    None
}

async fn auth_middleware(
    State(state): State<AuthState>,
    mut req: Request,
    next: Next,
) -> Response {
    if state.unsafe_no_auth {
        let client_id = "unsafe-no-auth".to_string();
        req.extensions_mut()
            .insert(AuthenticatedClient(client_id.clone()));
        return CURRENT_CLIENT_ID.scope(client_id, next.run(req)).await;
    }

    let supplied = extract_token(&req);
    let token_supplied = supplied.is_some();
    let base_url = public_base_url(req.headers(), &state.oauth_config);

    match supplied.and_then(|tok| state.verifier.verify_for_resource(tok, &base_url)) {
        Some(client_id) => {
            req.extensions_mut()
                .insert(AuthenticatedClient(client_id.clone()));
            CURRENT_CLIENT_ID.scope(client_id, next.run(req)).await
        }
        None => {
            let mut resp = (
                StatusCode::UNAUTHORIZED,
                Json(json!({
                    "error": "unauthorized",
                    "message": "Missing, invalid, or revoked token. Supply 'Authorization: Bearer <token>' or 'X-Code-Companion-Token'."
                })),
            )
                .into_response();
            resp.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                www_authenticate_header(req.headers(), &state.oauth_config, token_supplied),
            );
            resp
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub fn build_http_router(
    shared_state: Arc<SharedServerState>,
    verifier: Arc<dyn TokenVerifier>,
    unsafe_no_auth: bool,
    host: &str,
    ct: CancellationToken,
    oauth_service: Option<Arc<OAuthService>>,
    oauth_config: OAuthConfig,
    allow_origins: Vec<String>,
) -> Router {
    let mut allowed_hosts = vec![
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        "::1".to_string(),
    ];
    if !allowed_hosts.iter().any(|h| h == host) {
        allowed_hosts.push(host.to_string());
    }
    if let Some(ref pub_url) = oauth_config.public_url {
        for entry in url_host_entries(pub_url) {
            if !allowed_hosts.iter().any(|h| h.eq_ignore_ascii_case(&entry)) {
                allowed_hosts.push(entry);
            }
        }
    }

    // Keep stateful MCP sessions enabled (each session gets its own CodeCompanionServer
    // instance with isolated active_root and UndoHistory).
    let http_cfg = StreamableHttpServerConfig::default()
        .with_legacy_session_mode(true)
        .with_json_response(true)
        .with_allowed_hosts(allowed_hosts)
        .with_cancellation_token(ct);

    let service = StreamableHttpService::new(
        move || Ok(CodeCompanionServer::from_shared(shared_state.clone())),
        Arc::new(LocalSessionManager::default()),
        http_cfg,
    );

    let auth_state = AuthState {
        verifier,
        unsafe_no_auth,
        oauth_config: oauth_config.clone(),
    };
    let cors_state = CorsState {
        oauth_config,
        allowed_origins: Arc::new(allow_origins),
    };

    let protected_mcp = Router::new()
        .nest_service("/mcp", service)
        .route_layer(middleware::from_fn_with_state(auth_state, auth_middleware));

    let mut router = Router::new()
        .route("/", get(root_redirect).head(root_redirect))
        .route("/health", get(health_handler).head(health_handler))
        .merge(protected_mcp);

    if let Some(oauth) = oauth_service {
        router = router.merge(oauth.router());
    }

    router.layer(middleware::from_fn_with_state(
        cors_state,
        cors_and_origin_middleware,
    ))
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(e) => {
                tracing::warn!(error = %e, "Failed to install SIGTERM handler");
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn run_http_server(
    mut server_config: ServerRuntimeConfig,
    verifier: Arc<dyn TokenVerifier>,
    host: &str,
    port: u16,
    unsafe_no_auth: bool,
    oauth_service: Option<Arc<OAuthService>>,
    public_url: Option<String>,
    enable_dcr: bool,
    trust_forwarded_headers: bool,
    allow_origins: Vec<String>,
) -> anyhow::Result<()> {
    if trust_forwarded_headers && !is_loopback_bind_host(host) {
        anyhow::bail!(
            "Refusing --trust-forwarded-headers on non-loopback bind host '{host}': use --public-url when binding to an external interface."
        );
    }
    let addr: SocketAddr = format!("{host}:{port}").parse()?;
    let listener = tokio::net::TcpListener::bind(addr).await?;
    let bound_addr = listener.local_addr()?;
    server_config.bound_http_port = Some(bound_addr.port());

    let oauth_config = OAuthConfig {
        public_url,
        local_host: host.to_string(),
        local_port: bound_addr.port(),
        enable_dcr,
        trust_forwarded_headers,
    };
    let shared_state = Arc::new(SharedServerState::new(server_config)?);
    let ct = CancellationToken::new();
    let app = build_http_router(
        shared_state,
        verifier,
        unsafe_no_auth,
        host,
        ct.clone(),
        oauth_service,
        oauth_config,
        allow_origins,
    );

    tracing::info!(
        bind = %bound_addr,
        auth_enabled = !unsafe_no_auth,
        dcr_enabled = enable_dcr,
        trust_forwarded_headers,
        "Code Companion Streamable HTTP MCP server listening"
    );

    let shutdown_ct = ct.clone();
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            shutdown_signal().await;
            shutdown_ct.cancel();
        })
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_allowed_origin_never_trusts_forwarded_host() {
        let state = CorsState {
            oauth_config: OAuthConfig {
                public_url: None,
                local_host: "127.0.0.1".to_string(),
                local_port: 8080,
                enable_dcr: true,
                trust_forwarded_headers: true,
            },
            allowed_origins: Arc::new(vec!["https://allowed.example".to_string()]),
        };

        let mut hdrs = HeaderMap::new();
        hdrs.insert(header::ORIGIN, HeaderValue::from_static("https://evil.example"));
        hdrs.insert("x-forwarded-host", HeaderValue::from_static("evil.example"));
        hdrs.insert("x-forwarded-proto", HeaderValue::from_static("https"));
        assert!(resolve_allowed_origin(&hdrs, &state).is_none());

        hdrs.insert(
            header::ORIGIN,
            HeaderValue::from_static("http://localhost:6274"),
        );
        assert_eq!(
            resolve_allowed_origin(&hdrs, &state).as_deref(),
            Some("http://localhost:6274")
        );

        hdrs.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://allowed.example"),
        );
        assert_eq!(
            resolve_allowed_origin(&hdrs, &state).as_deref(),
            Some("https://allowed.example")
        );
    }
}
