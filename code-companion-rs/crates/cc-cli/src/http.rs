use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::{Request, State};
use axum::http::{header, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::get;
use axum::{Json, Router};
use cc_core::TokenManager;
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use serde_json::json;
use tokio_util::sync::CancellationToken;

use crate::oauth::{www_authenticate_header, OAuthConfig, OAuthService};
use crate::server::{CodeCompanionServer, ServerRuntimeConfig, SharedServerState};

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
}

#[derive(Clone)]
struct AuthState {
    verifier: Arc<dyn TokenVerifier>,
    unsafe_no_auth: bool,
    oauth_config: OAuthConfig,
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

    match extract_token(&req).and_then(|tok| state.verifier.verify(tok)) {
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
                www_authenticate_header(req.headers(), &state.oauth_config),
            );
            resp
        }
    }
}

pub fn build_http_router(
    shared_state: Arc<SharedServerState>,
    verifier: Arc<dyn TokenVerifier>,
    unsafe_no_auth: bool,
    host: &str,
    ct: CancellationToken,
    oauth_service: Option<Arc<OAuthService>>,
    oauth_config: OAuthConfig,
) -> Router {
    let mut allowed_hosts = vec![
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        "::1".to_string(),
    ];
    if !allowed_hosts.iter().any(|h| h == host) {
        allowed_hosts.push(host.to_string());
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
        oauth_config,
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

    router
}

pub async fn run_http_server(
    mut server_config: ServerRuntimeConfig,
    verifier: Arc<dyn TokenVerifier>,
    host: &str,
    port: u16,
    unsafe_no_auth: bool,
    oauth_service: Option<Arc<OAuthService>>,
    public_url: Option<String>,
) -> anyhow::Result<()> {
    let addr: SocketAddr = format!("{host}:{port}").parse()?;
    let listener = tokio::net::TcpListener::bind(addr).await?;
    let bound_addr = listener.local_addr()?;
    server_config.bound_http_port = Some(bound_addr.port());

    let oauth_config = OAuthConfig {
        public_url,
        local_host: host.to_string(),
        local_port: bound_addr.port(),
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
    );

    tracing::info!(
        bind = %bound_addr,
        auth_enabled = !unsafe_no_auth,
        "Code Companion Streamable HTTP MCP server listening"
    );

    let shutdown_ct = ct.clone();
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            let _ = tokio::signal::ctrl_c().await;
            shutdown_ct.cancel();
        })
        .await?;
    Ok(())
}
