//! Minimal, hardened OAuth 2.1 + PKCE (`S256`) + Client ID/Secret & RFC 7591 DCR authorization
//! server endpoints for MCP clients that require OAuth (e.g. Gemini, ChatGPT, Claude, Grok).
//!
//! Security properties:
//! - Static confidential clients (`cco_` ID + SHA-256 hashed `ccs_` secret) and optional
//!   RFC 7591 DCR clients (`client_secret_post`, `client_secret_basic`, or public PKCE `"none"`),
//!   capped at 64 DCR clients (evicting oldest idle DCR clients first; never static clients).
//! - Allowlisted `redirect_uri` (exact match for all `https://`; RFC 8252 §7.3 port-agnostic
//!   match for `http://` loopback on `/oauth/authorize`, exact match on `/oauth/token`).
//! - PKCE `S256` required by default (mandatory for all DCR clients; static clients may opt out
//!   via `--allow-no-pkce`).
//! - RFC 9207 `iss` returned on all `/oauth/authorize` redirects (success & error).
//! - RFC 8707 `resource` validated & bound when supplied (omission permitted for Copilot Studio).
//! - Owner consent page NEVER auto-approves; requires a valid active *static* `cc_...` token
//!   (OAuth access tokens cannot approve new OAuth clients) plus double-submit CSRF cookie.
//! - Authorization codes are single-use, SHA-256 hashed in memory, and expire in 60 seconds.
//! - Refresh tokens are SHA-256 hashed on disk (`0o600`) and rotated on every use.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use cc_core::{
    append_query_params, constant_time_eq, parse_form_urlencoded, percent_decode_strict,
    random_hex, redirect_uri_matches, sha256_bytes, sha256_hex, validate_redirect_uri,
    validate_resource_param, OAuthClientInfo, OAuthClientManager, RefreshRotation, TokenManager,
};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::Mutex;

const ACCESS_TOKEN_TTL_SECS: i64 = 3600;
const REFRESH_TOKEN_TTL_SECS: i64 = 30 * 24 * 3600;
const AUTH_CODE_TTL_SECS: u64 = 60;
const CSRF_TTL_SECS: u64 = 600;
const MAX_AUTH_CODES: usize = 128;
const MAX_CSRF_TOKENS: usize = 256;
const MAX_FORM_BODY_BYTES: usize = 16 * 1024;
const MAX_DCR_REQUEST_URIS: usize = 16;
const INVALID_OWNER_DELAY_MS: u64 = 250;
const DEFAULT_SCOPE: &str = "mcp";
const CSRF_COOKIE_NAME: &str = "cc_oauth_csrf";

/// Public URL configuration used when rendering OAuth discovery metadata and
/// `WWW-Authenticate: ... resource_metadata="..."` headers.
#[derive(Debug, Clone)]
pub struct OAuthConfig {
    /// Explicit public base URL (e.g. `https://example.ngrok-free.dev`), without trailing `/`.
    pub public_url: Option<String>,
    /// Local bind host fallback.
    pub local_host: String,
    /// Local bind port fallback.
    pub local_port: u16,
    /// Whether RFC 7591 Dynamic Client Registration (`POST /oauth/register`) is enabled.
    pub enable_dcr: bool,
}

#[derive(Debug, Clone)]
struct AuthCodeRecord {
    client_id: String,
    redirect_uri: String,
    code_challenge: Option<String>,
    scope: String,
    resource: Option<String>,
    expires_at: Instant,
}

#[derive(Debug, Clone)]
struct CsrfRecord {
    client_id: String,
    client_label: String,
    redirect_uri: String,
    state: Option<String>,
    code_challenge: Option<String>,
    scope: String,
    resource: Option<String>,
    expires_at: Instant,
}

#[derive(Default)]
struct EphemeralState {
    auth_codes: HashMap<String, AuthCodeRecord>,
    csrf_tokens: HashMap<String, CsrfRecord>,
}

impl EphemeralState {
    fn prune(&mut self, now: Instant) {
        self.auth_codes.retain(|_, v| v.expires_at > now);
        self.csrf_tokens.retain(|_, v| v.expires_at > now);
        while self.auth_codes.len() >= MAX_AUTH_CODES {
            if let Some(oldest_key) = self
                .auth_codes
                .iter()
                .min_by_key(|(_, v)| v.expires_at)
                .map(|(k, _)| k.clone())
            {
                self.auth_codes.remove(&oldest_key);
            } else {
                break;
            }
        }
        while self.csrf_tokens.len() >= MAX_CSRF_TOKENS {
            if let Some(oldest_key) = self
                .csrf_tokens
                .iter()
                .min_by_key(|(_, v)| v.expires_at)
                .map(|(k, _)| k.clone())
            {
                self.csrf_tokens.remove(&oldest_key);
            } else {
                break;
            }
        }
    }
}

/// Shared runtime state for OAuth 2.1 endpoints.
pub struct OAuthService {
    token_mgr: TokenManager,
    oauth_mgr: OAuthClientManager,
    config: OAuthConfig,
    ephemeral: Mutex<EphemeralState>,
}

impl OAuthService {
    pub fn new(token_mgr: TokenManager, oauth_mgr: OAuthClientManager, config: OAuthConfig) -> Self {
        Self {
            token_mgr,
            oauth_mgr,
            config,
            ephemeral: Mutex::new(EphemeralState::default()),
        }
    }

    pub fn router(self: Arc<Self>) -> Router {
        let enable_dcr = self.config.enable_dcr;
        let router = Router::new()
            .route(
                "/.well-known/oauth-protected-resource",
                get(protected_resource_metadata),
            )
            .route(
                "/.well-known/oauth-protected-resource/mcp",
                get(protected_resource_metadata),
            )
            .route(
                "/.well-known/oauth-authorization-server",
                get(authorization_server_metadata),
            )
            .route(
                "/.well-known/openid-configuration",
                get(authorization_server_metadata),
            )
            .route(
                "/.well-known/openid-configuration/mcp",
                get(authorization_server_metadata),
            )
            .route(
                "/oauth/authorize",
                get(authorize_get).post(authorize_post),
            )
            .route("/oauth/token", post(token_post))
            .route("/oauth/revoke", post(revoke_post));
        let router = if enable_dcr {
            router.route("/oauth/register", post(register_post))
        } else {
            router
        };
        router.with_state(self)
    }
}

fn sanitize_authority(raw: &str) -> Option<String> {
    let first = raw.split(',').next()?.trim();
    if first.is_empty() || first.len() > 253 || first.contains("..") || first.starts_with('.') {
        return None;
    }
    if first
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'))
    {
        Some(first.to_string())
    } else {
        None
    }
}

fn is_loopback_authority(authority: &str) -> bool {
    let host = if let Some(rest) = authority.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    matches!(host, "localhost" | "127.0.0.1" | "::1")
}

fn forwarded_proto(headers: &HeaderMap) -> Option<&'static str> {
    let raw = headers.get("x-forwarded-proto")?.to_str().ok()?;
    match raw.split(',').next()?.trim().to_ascii_lowercase().as_str() {
        "https" => Some("https"),
        "http" => Some("http"),
        _ => None,
    }
}

/// Resolves the public base URL (`https://...` or `http://...`, no trailing `/`).
///
/// Order: explicit `--public-url` > validated `X-Forwarded-Proto` + `X-Forwarded-Host`
/// (handles rotating `ngrok` URLs even with `--host-header=rewrite`) > sanitized `Host` >
/// configured local bind address.
pub fn public_base_url(headers: &HeaderMap, cfg: &OAuthConfig) -> String {
    if let Some(ref explicit) = cfg.public_url {
        return explicit.clone();
    }
    if let Some(fwd_host) = headers
        .get("x-forwarded-host")
        .and_then(|v| v.to_str().ok())
        .and_then(sanitize_authority)
    {
        let proto = forwarded_proto(headers)
            .unwrap_or_else(|| if is_loopback_authority(&fwd_host) { "http" } else { "https" });
        return format!("{proto}://{fwd_host}");
    }
    if let Some(host) = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .and_then(sanitize_authority)
    {
        let proto = forwarded_proto(headers).unwrap_or("http");
        return format!("{proto}://{host}");
    }
    let host = if cfg.local_host.contains(':') && !cfg.local_host.starts_with('[') {
        format!("[{}]", cfg.local_host)
    } else {
        cfg.local_host.clone()
    };
    format!("http://{host}:{}", cfg.local_port)
}

/// Builds the RFC 9728 `WWW-Authenticate` header for `401 /mcp` responses.
pub fn www_authenticate_header(
    headers: &HeaderMap,
    cfg: &OAuthConfig,
    invalid_token: bool,
) -> HeaderValue {
    let base = public_base_url(headers, cfg);
    let error_attr = if invalid_token {
        ", error=\"invalid_token\""
    } else {
        ""
    };
    let value = format!(
        "Bearer realm=\"code-companion\", resource_metadata=\"{base}/.well-known/oauth-protected-resource\", scope=\"{DEFAULT_SCOPE}\"{error_attr}"
    );
    HeaderValue::from_str(&value)
        .unwrap_or_else(|_| HeaderValue::from_static("Bearer realm=\"code-companion\""))
}

fn no_store_json(status: StatusCode, body: serde_json::Value) -> Response {
    let mut resp = (status, Json(body)).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp.headers_mut()
        .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    resp
}

fn oauth_error_json(status: StatusCode, error: &str, description: &str) -> Response {
    no_store_json(
        status,
        json!({
            "error": error,
            "error_description": description,
        }),
    )
}

fn invalid_client_response(description: &str) -> Response {
    let mut resp = oauth_error_json(StatusCode::UNAUTHORIZED, "invalid_client", description);
    resp.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        HeaderValue::from_static("Basic realm=\"code-companion\""),
    );
    resp
}

fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

fn html_response(status: StatusCode, html: String) -> Response {
    let mut resp = (status, Html(html)).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp.headers_mut().insert(
        header::X_FRAME_OPTIONS,
        HeaderValue::from_static("DENY"),
    );
    resp.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'"),
    );
    resp
}

fn error_page(status: StatusCode, title: &str, detail: &str) -> Response {
    let html = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>{}</title><style>body{{font-family:system-ui,-apple-system,sans-serif;background:#0f1115;color:#e6edf3;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:16px}}.card{{max-width:460px;width:100%;background:#161b22;border:1px solid #30363d;border-radius:12px;padding:24px}}h1{{font-size:18px;margin:0 0 12px;color:#ff7b72}}p{{font-size:14px;line-height:1.5;color:#c9d1d9;margin:0}}</style></head><body><main class=\"card\"><h1>{}</h1><p>{}</p></main></body></html>",
        html_escape(title),
        html_escape(title),
        html_escape(detail),
    );
    html_response(status, html)
}

fn consent_page(
    status: StatusCode,
    csrf_token: &str,
    client_label: &str,
    client_id: &str,
    redirect_uri: &str,
    scope: &str,
    error_message: Option<&str>,
) -> Response {
    let error_html = match error_message {
        Some(msg) => format!(
            "<div class=\"err\">{}</div>",
            html_escape(msg)
        ),
        None => String::new(),
    };
    let html = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>Authorize Code Companion</title><style>body{{font-family:system-ui,-apple-system,sans-serif;background:#0f1115;color:#e6edf3;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:16px}}.card{{max-width:480px;width:100%;background:#161b22;border:1px solid #30363d;border-radius:12px;padding:24px}}h1{{font-size:19px;margin:0 0 8px}}p{{font-size:13px;line-height:1.5;color:#9da7b3;margin:0 0 16px}}.meta{{background:#0d1117;border:1px solid #21262d;border-radius:8px;padding:12px;margin-bottom:16px;font-size:12px;word-break:break-all}}.meta div{{margin:4px 0}}.meta span{{color:#8b949e}}.err{{background:#3d1618;border:1px solid #f85149;color:#ffb4b0;border-radius:8px;padding:10px 12px;font-size:13px;margin-bottom:14px}}label{{display:block;font-size:13px;font-weight:600;margin-bottom:6px}}input[type=password]{{width:100%;box-sizing:border-box;padding:10px 12px;border-radius:8px;border:1px solid #30363d;background:#0d1117;color:#e6edf3;font-size:14px;margin-bottom:14px}}.actions{{display:flex;gap:10px}}button{{flex:1;padding:10px 14px;border-radius:8px;border:1px solid transparent;font-size:14px;font-weight:600;cursor:pointer}}.approve{{background:#238636;color:#fff}}.deny{{background:#21262d;border-color:#30363d;color:#c9d1d9}}code{{font-family:ui-monospace,SFMono-Regular,monospace;font-size:12px}}</style></head><body><main class=\"card\"><h1>Connect {label}</h1><p>An OAuth client is requesting access to your local Code Companion MCP server. Confirm with one of your active static API tokens (created via <code>code-companion token create</code>).</p>{error_html}<div class=\"meta\"><div><span>Client ID:</span> <code>{cid}</code></div><div><span>Redirect URI:</span> <code>{redir}</code></div><div><span>Scope:</span> <code>{scope}</code></div></div><form method=\"post\" action=\"/oauth/authorize\"><input type=\"hidden\" name=\"csrf\" value=\"{csrf}\"><label for=\"owner_token\">Code Companion API token (<code>cc_...</code>)</label><input id=\"owner_token\" name=\"owner_token\" type=\"password\" autocomplete=\"off\" placeholder=\"cc_...\" autofocus><div class=\"actions\"><button class=\"approve\" type=\"submit\" name=\"decision\" value=\"approve\">Approve &amp; Connect</button><button class=\"deny\" type=\"submit\" name=\"decision\" value=\"deny\">Cancel</button></div></form></main></body></html>",
        label = html_escape(client_label),
        error_html = error_html,
        cid = html_escape(client_id),
        redir = html_escape(redirect_uri),
        scope = html_escape(scope),
        csrf = html_escape(csrf_token),
    );
    html_response(status, html)
}

fn csrf_cookie_header(value: &str, max_age_secs: u64, secure: bool) -> Option<HeaderValue> {
    let secure_attr = if secure { "; Secure" } else { "" };
    HeaderValue::from_str(&format!(
        "{CSRF_COOKIE_NAME}={value}; HttpOnly; SameSite=Lax; Path=/oauth/authorize; Max-Age={max_age_secs}{secure_attr}"
    ))
    .ok()
}

fn extract_csrf_cookie(headers: &HeaderMap) -> Option<String> {
    for hdr in headers.get_all(header::COOKIE) {
        let Ok(raw) = hdr.to_str() else {
            continue;
        };
        for part in raw.split(';') {
            let trimmed = part.trim();
            if let Some(val) = trimmed.strip_prefix(&format!("{CSRF_COOKIE_NAME}=")) {
                if !val.is_empty() {
                    return Some(val.to_string());
                }
            }
        }
    }
    None
}

fn param_value(params: &[(String, String)], key: &str) -> Option<String> {
    params
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.clone())
        .filter(|v| !v.is_empty())
}

fn is_valid_pkce_challenge(challenge: &str) -> bool {
    (43..=128).contains(&challenge.len())
        && challenge
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn is_valid_pkce_verifier(verifier: &str) -> bool {
    (43..=128).contains(&verifier.len())
        && verifier
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

fn verify_pkce_s256(verifier: &str, expected_challenge: &str) -> bool {
    if !is_valid_pkce_verifier(verifier) {
        return false;
    }
    let computed = URL_SAFE_NO_PAD.encode(sha256_bytes(verifier));
    constant_time_eq(computed.as_bytes(), expected_challenge.as_bytes())
}

fn redirect_with_error(
    redirect_uri: &str,
    error: &str,
    description: &str,
    state: Option<&str>,
    issuer: &str,
) -> Response {
    let mut params = vec![
        ("error", error),
        ("error_description", description),
        ("iss", issuer),
    ];
    if let Some(s) = state {
        params.push(("state", s));
    }
    match append_query_params(redirect_uri, &params) {
        Ok(target) => Redirect::to(&target).into_response(),
        Err(_) => error_page(StatusCode::BAD_REQUEST, "Invalid redirect URI", description),
    }
}

async fn protected_resource_metadata(
    State(oauth): State<Arc<OAuthService>>,
    headers: HeaderMap,
) -> Response {
    let base = public_base_url(&headers, &oauth.config);
    no_store_json(
        StatusCode::OK,
        json!({
            "resource": format!("{base}/mcp"),
            "authorization_servers": [base],
            "bearer_methods_supported": ["header"],
            "scopes_supported": [DEFAULT_SCOPE],
        }),
    )
}

async fn authorization_server_metadata(
    State(oauth): State<Arc<OAuthService>>,
    headers: HeaderMap,
) -> Response {
    let base = public_base_url(&headers, &oauth.config);
    let mut body = json!({
        "issuer": base,
        "authorization_endpoint": format!("{base}/oauth/authorize"),
        "token_endpoint": format!("{base}/oauth/token"),
        "revocation_endpoint": format!("{base}/oauth/revoke"),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["client_secret_post", "client_secret_basic", "none"],
        "authorization_response_iss_parameter_supported": true,
        "scopes_supported": [DEFAULT_SCOPE],
    });
    if oauth.config.enable_dcr {
        body["registration_endpoint"] = Value::String(format!("{base}/oauth/register"));
    }
    no_store_json(StatusCode::OK, body)
}

#[derive(Debug, Deserialize)]
struct RegisterRequest {
    #[serde(default)]
    redirect_uris: Vec<String>,
    #[serde(default)]
    client_name: Option<String>,
    #[serde(default)]
    token_endpoint_auth_method: Option<String>,
    #[serde(default)]
    grant_types: Option<Vec<String>>,
    #[serde(default)]
    response_types: Option<Vec<String>>,
}

async fn register_post(State(oauth): State<Arc<OAuthService>>, body: Bytes) -> Response {
    if body.len() > MAX_FORM_BODY_BYTES {
        return oauth_error_json(
            StatusCode::PAYLOAD_TOO_LARGE,
            "invalid_request",
            "Request body too large.",
        );
    }
    let req: RegisterRequest = match serde_json::from_slice(&body) {
        Ok(parsed) => parsed,
        Err(_) => {
            return oauth_error_json(
                StatusCode::BAD_REQUEST,
                "invalid_client_metadata",
                "Invalid JSON client registration payload.",
            );
        }
    };

    if req.redirect_uris.is_empty() || req.redirect_uris.len() > MAX_DCR_REQUEST_URIS {
        return oauth_error_json(
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri",
            "Provide between 1 and 16 redirect_uris.",
        );
    }
    for uri in &req.redirect_uris {
        if let Err(e) = validate_redirect_uri(uri) {
            return oauth_error_json(
                StatusCode::BAD_REQUEST,
                "invalid_redirect_uri",
                &e.to_string(),
            );
        }
    }

    let auth_method = req
        .token_endpoint_auth_method
        .as_deref()
        .unwrap_or("client_secret_basic");
    if !matches!(
        auth_method,
        "none" | "client_secret_post" | "client_secret_basic"
    ) {
        return oauth_error_json(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata",
            "token_endpoint_auth_method must be 'none', 'client_secret_post', or 'client_secret_basic'.",
        );
    }

    if let Some(ref grant_types) = req.grant_types {
        if grant_types.is_empty()
            || !grant_types.iter().any(|g| g == "authorization_code")
            || grant_types
                .iter()
                .any(|g| !matches!(g.as_str(), "authorization_code" | "refresh_token"))
        {
            return oauth_error_json(
                StatusCode::BAD_REQUEST,
                "invalid_client_metadata",
                "Only authorization_code and refresh_token grant_types are supported.",
            );
        }
    }

    if let Some(ref response_types) = req.response_types {
        if response_types.is_empty() || response_types.iter().any(|r| r != "code") {
            return oauth_error_json(
                StatusCode::BAD_REQUEST,
                "invalid_client_metadata",
                "Only response_type 'code' is supported.",
            );
        }
    }

    let label = req.client_name.as_deref().unwrap_or("dcr-client");
    let _guard = oauth.ephemeral.lock().await;
    let created = match oauth
        .oauth_mgr
        .create_dcr_client(label, &req.redirect_uris, auth_method)
    {
        Ok(c) => c,
        Err(e) => {
            let msg = e.to_string();
            if msg.contains("DCR client limit") {
                return oauth_error_json(
                    StatusCode::TOO_MANY_REQUESTS,
                    "temporarily_unavailable",
                    &msg,
                );
            }
            return oauth_error_json(StatusCode::BAD_REQUEST, "invalid_client_metadata", &msg);
        }
    };

    let issued_at = chrono::Utc::now().timestamp();
    let mut payload = json!({
        "client_id": created.info.client_id,
        "client_id_issued_at": issued_at,
        "client_name": created.info.label,
        "redirect_uris": created.info.redirect_uris,
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": created.info.token_endpoint_auth_method,
        "scope": DEFAULT_SCOPE,
    });
    if let Some(secret) = created.client_secret {
        payload["client_secret"] = Value::String(secret);
        payload["client_secret_expires_at"] = json!(0);
    }
    no_store_json(StatusCode::CREATED, payload)
}

async fn authorize_get(
    State(oauth): State<Arc<OAuthService>>,
    headers: HeaderMap,
    uri: axum::http::Uri,
) -> Response {
    let params = parse_form_urlencoded(uri.query().unwrap_or("").as_bytes());

    let Some(client_id) = param_value(&params, "client_id") else {
        return error_page(
            StatusCode::BAD_REQUEST,
            "Invalid OAuth Request",
            "Missing client_id parameter.",
        );
    };
    let Some(redirect_uri) = param_value(&params, "redirect_uri") else {
        return error_page(
            StatusCode::BAD_REQUEST,
            "Invalid OAuth Request",
            "Missing redirect_uri parameter.",
        );
    };

    let client: OAuthClientInfo = match oauth.oauth_mgr.get_active_client(&client_id) {
        Ok(Some(c)) => c,
        Ok(None) => {
            tracing::warn!(client_id = %client_id, "OAuth authorize rejected: unknown or revoked client_id");
            return error_page(
                StatusCode::BAD_REQUEST,
                "Unknown OAuth Client",
                "This client_id is not registered or has been revoked.",
            );
        }
        Err(e) => {
            tracing::error!(error = %e, "Failed to load OAuth client store");
            return error_page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Server Error",
                "Unable to load OAuth client registry.",
            );
        }
    };

    if !client
        .redirect_uris
        .iter()
        .any(|u| redirect_uri_matches(u, &redirect_uri))
    {
        tracing::warn!(client_id = %client_id, redirect_uri = %redirect_uri, "OAuth authorize rejected: unregistered redirect_uri");
        return error_page(
            StatusCode::BAD_REQUEST,
            "Unregistered Redirect URI",
            "The requested redirect_uri does not match any registered URI for this client.",
        );
    }

    let base = public_base_url(&headers, &oauth.config);
    let state = param_value(&params, "state");

    if param_value(&params, "response_type").as_deref() != Some("code") {
        return redirect_with_error(
            &redirect_uri,
            "unsupported_response_type",
            "Only response_type=code is supported.",
            state.as_deref(),
            &base,
        );
    }

    let requested_resource = match param_value(&params, "resource") {
        Some(raw) => match validate_resource_param(&raw, &base) {
            Ok(norm) => Some(norm),
            Err(e) => {
                tracing::warn!(client_id = %client_id, resource = %raw, error = %e, "OAuth authorize rejected: invalid resource");
                return redirect_with_error(
                    &redirect_uri,
                    "invalid_target",
                    "The requested resource does not match this server.",
                    state.as_deref(),
                    &base,
                );
            }
        },
        None => None,
    };

    let code_challenge = param_value(&params, "code_challenge");
    let code_challenge_method = param_value(&params, "code_challenge_method");

    let validated_challenge = match code_challenge {
        Some(ch) => {
            if code_challenge_method.as_deref() != Some("S256") {
                tracing::warn!(client_id = %client_id, method = ?code_challenge_method, "OAuth authorize rejected: only S256 PKCE supported");
                return redirect_with_error(
                    &redirect_uri,
                    "invalid_request",
                    "Only code_challenge_method=S256 is supported.",
                    state.as_deref(),
                    &base,
                );
            }
            if !is_valid_pkce_challenge(&ch) {
                return redirect_with_error(
                    &redirect_uri,
                    "invalid_request",
                    "Malformed PKCE code_challenge.",
                    state.as_deref(),
                    &base,
                );
            }
            Some(ch)
        }
        None if client.require_pkce || client.is_public() => {
            tracing::warn!(client_id = %client_id, "OAuth authorize rejected: missing PKCE code_challenge");
            return redirect_with_error(
                &redirect_uri,
                "invalid_request",
                "Missing PKCE code_challenge (S256). Re-create client with --allow-no-pkce if your confidential client cannot send PKCE.",
                state.as_deref(),
                &base,
            );
        }
        None => None,
    };

    let scope = param_value(&params, "scope")
        .filter(|s| s.len() <= 128)
        .unwrap_or_else(|| DEFAULT_SCOPE.to_string());

    let Ok(csrf_token) = random_hex(16) else {
        return error_page(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Server Error",
            "Unable to generate CSRF token.",
        );
    };

    let now = Instant::now();
    {
        let mut eph = oauth.ephemeral.lock().await;
        eph.prune(now);
        eph.csrf_tokens.insert(
            csrf_token.clone(),
            CsrfRecord {
                client_id: client.client_id.clone(),
                client_label: client.label.clone(),
                redirect_uri: redirect_uri.clone(),
                state,
                code_challenge: validated_challenge,
                scope: scope.clone(),
                resource: requested_resource,
                expires_at: now + Duration::from_secs(CSRF_TTL_SECS),
            },
        );
    }

    let is_https = base.starts_with("https://");
    let mut resp = consent_page(
        StatusCode::OK,
        &csrf_token,
        &client.label,
        &client.client_id,
        &redirect_uri,
        &scope,
        None,
    );
    if let Some(cookie) = csrf_cookie_header(&csrf_token, CSRF_TTL_SECS, is_https) {
        resp.headers_mut().insert(header::SET_COOKIE, cookie);
    }
    resp
}

async fn authorize_post(
    State(oauth): State<Arc<OAuthService>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if body.len() > MAX_FORM_BODY_BYTES {
        return error_page(
            StatusCode::PAYLOAD_TOO_LARGE,
            "Request Too Large",
            "Form payload exceeded allowed limit.",
        );
    }

    let params = parse_form_urlencoded(&body);
    let Some(csrf_form) = param_value(&params, "csrf") else {
        return error_page(
            StatusCode::BAD_REQUEST,
            "Invalid Request",
            "Missing CSRF token.",
        );
    };
    let Some(csrf_cookie) = extract_csrf_cookie(&headers) else {
        return error_page(
            StatusCode::FORBIDDEN,
            "Session Expired",
            "Missing authorization session cookie. Restart the connection flow from your MCP client.",
        );
    };
    if !constant_time_eq(csrf_form.as_bytes(), csrf_cookie.as_bytes()) {
        return error_page(
            StatusCode::FORBIDDEN,
            "Invalid CSRF Token",
            "Authorization session mismatch. Restart the connection flow from your MCP client.",
        );
    }

    let record = {
        let mut eph = oauth.ephemeral.lock().await;
        eph.prune(Instant::now());
        eph.csrf_tokens.remove(&csrf_form)
    };
    let Some(record) = record else {
        return error_page(
            StatusCode::FORBIDDEN,
            "Session Expired",
            "This authorization page has expired. Restart the connection flow from your MCP client.",
        );
    };

    let base = public_base_url(&headers, &oauth.config);
    let is_https = base.starts_with("https://");
    let decision = param_value(&params, "decision").unwrap_or_default();

    if decision == "deny" {
        let mut resp = redirect_with_error(
            &record.redirect_uri,
            "access_denied",
            "The user denied access.",
            record.state.as_deref(),
            &base,
        );
        if let Some(cookie) = csrf_cookie_header("", 0, is_https) {
            resp.headers_mut().insert(header::SET_COOKIE, cookie);
        }
        return resp;
    }

    if decision != "approve" {
        return error_page(
            StatusCode::BAD_REQUEST,
            "Invalid Decision",
            "Unsupported authorization action.",
        );
    }

    let owner_token = param_value(&params, "owner_token").unwrap_or_default();
    let owner_ok = oauth
        .token_mgr
        .verify_static_token(&owner_token)
        .ok()
        .flatten()
        .is_some();

    if !owner_ok {
        tokio::time::sleep(Duration::from_millis(INVALID_OWNER_DELAY_MS)).await;
        let Ok(next_csrf) = random_hex(16) else {
            return error_page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Server Error",
                "Unable to regenerate session token.",
            );
        };
        let now = Instant::now();
        {
            let mut eph = oauth.ephemeral.lock().await;
            eph.prune(now);
            eph.csrf_tokens.insert(
                next_csrf.clone(),
                CsrfRecord {
                    expires_at: now + Duration::from_secs(CSRF_TTL_SECS),
                    ..record.clone()
                },
            );
        }
        let mut resp = consent_page(
            StatusCode::FORBIDDEN,
            &next_csrf,
            &record.client_label,
            &record.client_id,
            &record.redirect_uri,
            &record.scope,
            Some("Invalid, expired, revoked, or OAuth token. Enter an active static cc_... API token."),
        );
        if let Some(cookie) = csrf_cookie_header(&next_csrf, CSRF_TTL_SECS, is_https) {
            resp.headers_mut().insert(header::SET_COOKIE, cookie);
        }
        return resp;
    }

    // Re-check client & redirect URI are still active before issuing an authorization code.
    match oauth.oauth_mgr.get_active_client(&record.client_id) {
        Ok(Some(c))
            if c.redirect_uris
                .iter()
                .any(|u| redirect_uri_matches(u, &record.redirect_uri)) => {}
        _ => {
            return error_page(
                StatusCode::BAD_REQUEST,
                "Client Revoked",
                "This OAuth client or redirect URI is no longer active.",
            );
        }
    }

    let Ok(rand_part) = random_hex(24) else {
        return error_page(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Server Error",
            "Unable to generate authorization code.",
        );
    };
    let auth_code = format!("cccode_{rand_part}");
    let code_hash = sha256_hex(&auth_code);
    let now = Instant::now();
    {
        let mut eph = oauth.ephemeral.lock().await;
        eph.prune(now);
        eph.auth_codes.insert(
            code_hash,
            AuthCodeRecord {
                client_id: record.client_id,
                redirect_uri: record.redirect_uri.clone(),
                code_challenge: record.code_challenge,
                scope: record.scope,
                resource: record.resource,
                expires_at: now + Duration::from_secs(AUTH_CODE_TTL_SECS),
            },
        );
    }

    let mut q = vec![("code", auth_code.as_str()), ("iss", base.as_str())];
    if let Some(ref st) = record.state {
        q.push(("state", st.as_str()));
    }
    let mut resp = match append_query_params(&record.redirect_uri, &q) {
        Ok(target) => Redirect::to(&target).into_response(),
        Err(_) => error_page(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Redirect Error",
            "Unable to build redirect URL.",
        ),
    };
    if let Some(cookie) = csrf_cookie_header("", 0, is_https) {
        resp.headers_mut().insert(header::SET_COOKIE, cookie);
    }
    resp
}

enum ClientAuthError {
    MultipleMethods,
    Malformed,
    Missing,
}

fn extract_client_auth(
    headers: &HeaderMap,
    params: &[(String, String)],
) -> Result<(String, Option<String>), ClientAuthError> {
    let basic_header = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Basic ").or_else(|| s.strip_prefix("basic ")));

    let post_id = param_value(params, "client_id");
    let post_secret = param_value(params, "client_secret");
    let has_post = post_id.is_some() || post_secret.is_some();

    if basic_header.is_some() && has_post {
        return Err(ClientAuthError::MultipleMethods);
    }

    if let Some(b64) = basic_header {
        let decoded = BASE64_STANDARD
            .decode(b64.trim())
            .map_err(|_| ClientAuthError::Malformed)?;
        let decoded_str = String::from_utf8(decoded).map_err(|_| ClientAuthError::Malformed)?;
        let (raw_id, raw_secret) = decoded_str
            .split_once(':')
            .ok_or(ClientAuthError::Malformed)?;
        let client_id = percent_decode_strict(raw_id).ok_or(ClientAuthError::Malformed)?;
        let client_secret = percent_decode_strict(raw_secret).ok_or(ClientAuthError::Malformed)?;
        if client_id.is_empty() || client_secret.is_empty() {
            return Err(ClientAuthError::Malformed);
        }
        return Ok((client_id, Some(client_secret)));
    }

    match (post_id, post_secret) {
        (Some(id), Some(secret)) => Ok((id, Some(secret))),
        (Some(id), None) => Ok((id, None)),
        (None, None) => Err(ClientAuthError::Missing),
        (None, Some(_)) => Err(ClientAuthError::Malformed),
    }
}

fn authenticate_client(
    oauth: &OAuthService,
    headers: &HeaderMap,
    params: &[(String, String)],
) -> Result<OAuthClientInfo, Response> {
    let (client_id, client_secret) = match extract_client_auth(headers, params) {
        Ok(creds) => creds,
        Err(ClientAuthError::MultipleMethods) => {
            return Err(oauth_error_json(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "Use either Authorization: Basic or form body client credentials, not both.",
            ));
        }
        Err(ClientAuthError::Malformed) | Err(ClientAuthError::Missing) => {
            return Err(invalid_client_response(
                "Missing or malformed client credentials.",
            ));
        }
    };

    match client_secret {
        Some(secret) => match oauth.oauth_mgr.verify_client_secret(&client_id, &secret) {
            Ok(Some(c)) if !c.is_public() => Ok(c),
            Ok(_) => Err(invalid_client_response(
                "Invalid or revoked client credentials.",
            )),
            Err(e) => {
                tracing::error!(error = %e, "Failed to verify OAuth client secret");
                Err(oauth_error_json(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "server_error",
                    "Unable to verify client credentials.",
                ))
            }
        },
        None => match oauth.oauth_mgr.get_active_client(&client_id) {
            Ok(Some(c)) if c.is_public() => Ok(c),
            Ok(Some(_)) => Err(invalid_client_response("Client authentication required.")),
            Ok(None) => Err(invalid_client_response(
                "Invalid or revoked client credentials.",
            )),
            Err(e) => {
                tracing::error!(error = %e, "Failed to load OAuth client");
                Err(oauth_error_json(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "server_error",
                    "Unable to verify client credentials.",
                ))
            }
        },
    }
}

async fn token_post(
    State(oauth): State<Arc<OAuthService>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if body.len() > MAX_FORM_BODY_BYTES {
        return oauth_error_json(
            StatusCode::PAYLOAD_TOO_LARGE,
            "invalid_request",
            "Request body too large.",
        );
    }

    let params = parse_form_urlencoded(&body);
    let client = match authenticate_client(&oauth, &headers, &params) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let base = public_base_url(&headers, &oauth.config);

    let grant_type = param_value(&params, "grant_type").unwrap_or_default();
    match grant_type.as_str() {
        "authorization_code" => {
            let Some(code) = param_value(&params, "code") else {
                return oauth_error_json(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "Missing code parameter.",
                );
            };
            let Some(redirect_uri) = param_value(&params, "redirect_uri") else {
                return oauth_error_json(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "Missing redirect_uri parameter.",
                );
            };

            let code_hash = sha256_hex(&code);
            let now = Instant::now();
            // Consume atomically on lookup so even failed PKCE attempts burn the code.
            let record = {
                let mut eph = oauth.ephemeral.lock().await;
                eph.prune(now);
                eph.auth_codes.remove(&code_hash)
            };
            let Some(record) = record else {
                return oauth_error_json(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "Authorization code is invalid, expired, or already used.",
                );
            };

            if record.expires_at <= now
                || record.client_id != client.client_id
                || record.redirect_uri != redirect_uri
            {
                return oauth_error_json(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "Authorization code does not match client or redirect_uri.",
                );
            }

            if client.is_public() && record.code_challenge.is_none() {
                return oauth_error_json(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "PKCE is required for public clients.",
                );
            }

            if let Some(ref expected_challenge) = record.code_challenge {
                let Some(verifier) = param_value(&params, "code_verifier") else {
                    return oauth_error_json(
                        StatusCode::BAD_REQUEST,
                        "invalid_grant",
                        "Missing PKCE code_verifier.",
                    );
                };
                if !verify_pkce_s256(&verifier, expected_challenge) {
                    return oauth_error_json(
                        StatusCode::BAD_REQUEST,
                        "invalid_grant",
                        "PKCE code_verifier verification failed.",
                    );
                }
            }

            let req_resource = match param_value(&params, "resource") {
                Some(raw) => match validate_resource_param(&raw, &base) {
                    Ok(norm) => Some(norm),
                    Err(_) => {
                        return oauth_error_json(
                            StatusCode::BAD_REQUEST,
                            "invalid_target",
                            "The requested resource does not match this server.",
                        );
                    }
                },
                None => None,
            };
            let bound_resource = match (record.resource.as_deref(), req_resource.as_deref()) {
                (Some(expected), Some(actual)) if expected != actual => {
                    return oauth_error_json(
                        StatusCode::BAD_REQUEST,
                        "invalid_target",
                        "Requested resource does not match the authorized resource.",
                    );
                }
                (Some(expected), _) => Some(expected.to_string()),
                (None, Some(actual)) => Some(actual.to_string()),
                (None, None) => None,
            };

            let _guard = oauth.ephemeral.lock().await;
            let access = match oauth.token_mgr.create_oauth_access_token_with_resource(
                &client.client_id,
                &client.label,
                ACCESS_TOKEN_TTL_SECS,
                bound_resource.as_deref(),
            ) {
                Ok(tok) => tok,
                Err(e) => {
                    tracing::error!(error = %e, "Failed to mint OAuth access token");
                    return oauth_error_json(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "server_error",
                        "Unable to issue access token.",
                    );
                }
            };
            let refresh = match oauth.oauth_mgr.issue_refresh_token_with_resource(
                &client.client_id,
                &record.scope,
                REFRESH_TOKEN_TTL_SECS,
                bound_resource.as_deref(),
            ) {
                Ok(tok) => tok,
                Err(e) => {
                    let _ = oauth.token_mgr.revoke_token(&access.info.id);
                    tracing::error!(error = %e, "Failed to mint OAuth refresh token");
                    return oauth_error_json(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "server_error",
                        "Unable to issue refresh token.",
                    );
                }
            };

            no_store_json(
                StatusCode::OK,
                json!({
                    "access_token": access.raw_token,
                    "token_type": "Bearer",
                    "expires_in": ACCESS_TOKEN_TTL_SECS,
                    "refresh_token": refresh,
                    "scope": record.scope,
                }),
            )
        }
        "refresh_token" => {
            let Some(raw_refresh) = param_value(&params, "refresh_token") else {
                return oauth_error_json(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "Missing refresh_token parameter.",
                );
            };
            let req_resource = match param_value(&params, "resource") {
                Some(raw) => match validate_resource_param(&raw, &base) {
                    Ok(norm) => Some(norm),
                    Err(_) => {
                        return oauth_error_json(
                            StatusCode::BAD_REQUEST,
                            "invalid_target",
                            "The requested resource does not match this server.",
                        );
                    }
                },
                None => None,
            };

            let _guard = oauth.ephemeral.lock().await;
            let (new_refresh, scope, bound_resource) = match oauth
                .oauth_mgr
                .rotate_refresh_token_with_resource(
                    &client.client_id,
                    &raw_refresh,
                    REFRESH_TOKEN_TTL_SECS,
                    req_resource.as_deref(),
                ) {
                Ok(RefreshRotation::Rotated {
                    refresh_token,
                    scope,
                    resource,
                }) => (refresh_token, scope, resource),
                Ok(RefreshRotation::ResourceMismatch) => {
                    return oauth_error_json(
                        StatusCode::BAD_REQUEST,
                        "invalid_target",
                        "Requested resource does not match the authorized resource.",
                    );
                }
                Ok(RefreshRotation::InvalidGrant) => {
                    return oauth_error_json(
                        StatusCode::BAD_REQUEST,
                        "invalid_grant",
                        "Refresh token is invalid, expired, or already rotated.",
                    );
                }
                Err(e) => {
                    tracing::error!(error = %e, "Failed to rotate OAuth refresh token");
                    return oauth_error_json(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "server_error",
                        "Unable to rotate refresh token.",
                    );
                }
            };

            let access = match oauth.token_mgr.create_oauth_access_token_with_resource(
                &client.client_id,
                &client.label,
                ACCESS_TOKEN_TTL_SECS,
                bound_resource.as_deref(),
            ) {
                Ok(tok) => tok,
                Err(e) => {
                    let _ = oauth
                        .oauth_mgr
                        .revoke_refresh_token(&client.client_id, &new_refresh);
                    tracing::error!(error = %e, "Failed to mint refreshed OAuth access token");
                    return oauth_error_json(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "server_error",
                        "Unable to issue access token.",
                    );
                }
            };

            no_store_json(
                StatusCode::OK,
                json!({
                    "access_token": access.raw_token,
                    "token_type": "Bearer",
                    "expires_in": ACCESS_TOKEN_TTL_SECS,
                    "refresh_token": new_refresh,
                    "scope": scope,
                }),
            )
        }
        _ => oauth_error_json(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "Only authorization_code and refresh_token grant types are supported.",
        ),
    }
}

async fn revoke_post(
    State(oauth): State<Arc<OAuthService>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if body.len() > MAX_FORM_BODY_BYTES {
        return oauth_error_json(
            StatusCode::PAYLOAD_TOO_LARGE,
            "invalid_request",
            "Request body too large.",
        );
    }

    let params = parse_form_urlencoded(&body);
    let client = match authenticate_client(&oauth, &headers, &params) {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    if let Some(tok) = param_value(&params, "token") {
        let _guard = oauth.ephemeral.lock().await;
        if tok.starts_with("ccr_") {
            let _ = oauth.oauth_mgr.revoke_refresh_token(&client.client_id, &tok);
        } else if tok.starts_with("cc_") {
            if let Ok(Some(info)) = oauth.token_mgr.verify_token(&tok) {
                if info.oauth_client_id.as_deref() == Some(client.client_id.as_str()) {
                    let _ = oauth.token_mgr.revoke_token(&info.id);
                }
            }
        }
    }

    no_store_json(StatusCode::OK, json!({}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_base_url_prefers_explicit_then_forwarded_headers() {
        let explicit_cfg = OAuthConfig {
            public_url: Some("https://pinned.example.com".to_string()),
            local_host: "127.0.0.1".to_string(),
            local_port: 8080,
            enable_dcr: true,
        };
        let mut hdrs = HeaderMap::new();
        hdrs.insert(header::HOST, HeaderValue::from_static("127.0.0.1:8080"));
        hdrs.insert(
            "x-forwarded-host",
            HeaderValue::from_static("evil.ngrok.app"),
        );
        hdrs.insert("x-forwarded-proto", HeaderValue::from_static("https"));
        assert_eq!(public_base_url(&hdrs, &explicit_cfg), "https://pinned.example.com");

        let auto_cfg = OAuthConfig {
            public_url: None,
            local_host: "127.0.0.1".to_string(),
            local_port: 8080,
            enable_dcr: true,
        };
        assert_eq!(public_base_url(&hdrs, &auto_cfg), "https://evil.ngrok.app");

        // Malicious forwarded host falls back to Host header.
        hdrs.insert(
            "x-forwarded-host",
            HeaderValue::from_static("bad.example/inject"),
        );
        assert_eq!(public_base_url(&hdrs, &auto_cfg), "https://127.0.0.1:8080");
    }

    #[test]
    fn pkce_s256_verification() {
        // RFC 7636 Appendix B test vector
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        assert!(verify_pkce_s256(verifier, challenge));
        assert!(!verify_pkce_s256("wrong_verifier_with_valid_length_01234567890123", challenge));
        assert!(!verify_pkce_s256("too-short", challenge));
    }
}
