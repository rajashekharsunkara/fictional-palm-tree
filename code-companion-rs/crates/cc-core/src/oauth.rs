//! SHA-256 hashed OAuth 2.1 client (confidential & public PKCE DCR) & rotating refresh-token store
//! backed by `<config_dir>/oauth_clients.json` (`0o600` Unix permissions).

use std::fs;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use url::{Host, Url};

use crate::error::SecurityError;
use crate::tokens::{
    constant_time_eq, default_config_dir, random_hex, sha256_hex, write_secure_json,
};

const MAX_ACTIVE_REFRESH_TOKENS_PER_CLIENT: usize = 16;
const MAX_DCR_REDIRECT_URIS: usize = 16;
const MAX_CIMD_CLIENT_ID_LEN: usize = 2048;
/// Maximum number of Dynamically Registered (RFC 7591) clients retained in `oauth_clients.json`.
pub const MAX_DCR_CLIENTS: usize = 64;
const OAUTH_STORE_FILENAME: &str = "oauth_clients.json";

/// Public metadata for a registered OAuth 2.1 client (never contains secret or refresh hashes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthClientInfo {
    /// Client identifier (`cco_<hex>`).
    pub client_id: String,
    /// Human-readable label (e.g. `"gemini"`).
    pub label: String,
    /// Non-secret display prefix of the client secret (empty for public `"none"` clients).
    pub secret_prefix: String,
    /// Allowlisted redirect URIs (loopback `http://` matches port-agnostically per RFC 8252 §7.3).
    pub redirect_uris: Vec<String>,
    /// Whether PKCE (`S256`) is mandatory on `/oauth/authorize` for this client.
    pub require_pkce: bool,
    /// RFC 7591 `token_endpoint_auth_method` (`"client_secret_post"`, `"client_secret_basic"`, or `"none"`).
    #[serde(default = "default_auth_method")]
    pub token_endpoint_auth_method: String,
    /// Whether this client was registered via RFC 7591 Dynamic Client Registration.
    #[serde(default)]
    pub is_dcr: bool,
    /// RFC 3339 UTC creation timestamp.
    pub created_at: String,
    /// RFC 3339 UTC revocation timestamp, if revoked.
    pub revoked_at: Option<String>,
    /// Whether the client is currently active.
    pub active: bool,
    /// Count of unexpired refresh tokens currently stored for this client.
    pub active_refresh_tokens: usize,
}

impl OAuthClientInfo {
    /// Returns `true` for public PKCE clients (`token_endpoint_auth_method == "none"`).
    pub fn is_public(&self) -> bool {
        self.token_endpoint_auth_method == "none"
    }
}

/// Newly created confidential OAuth client including its one-time plaintext client secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreatedOAuthClient {
    /// Public client metadata.
    pub info: OAuthClientInfo,
    /// Raw client secret (`ccs_<hex>`). Shown once at creation and never stored on disk.
    pub client_secret: String,
}

/// Newly created RFC 7591 DCR client (`client_secret` is `None` for public `"none"` clients).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreatedDcrClient {
    /// Public client metadata.
    pub info: OAuthClientInfo,
    /// Raw client secret (`ccs_<hex>`) for confidential clients; `None` for public PKCE clients.
    pub client_secret: Option<String>,
}

/// Outcome of attempting to verify, rotate, and resource-check a refresh token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefreshRotation {
    /// Token rotated successfully.
    Rotated {
        refresh_token: String,
        scope: String,
        resource: Option<String>,
    },
    /// Token was valid, but the requested `resource` did not match the bound resource; token was NOT consumed.
    ResourceMismatch,
    /// Token was missing, invalid, expired, revoked, or already rotated.
    InvalidGrant,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredRefreshToken {
    token_hash: String,
    scope: String,
    #[serde(default)]
    resource: Option<String>,
    created_at: String,
    expires_at: String,
}

impl StoredRefreshToken {
    fn is_expired(&self, now: DateTime<Utc>) -> bool {
        DateTime::parse_from_rfc3339(&self.expires_at)
            .map(|dt| dt.with_timezone(&Utc) <= now)
            .unwrap_or(true)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredOAuthClient {
    client_id: String,
    label: String,
    secret_prefix: String,
    secret_hash: String,
    redirect_uris: Vec<String>,
    #[serde(default = "default_true")]
    require_pkce: bool,
    #[serde(default = "default_auth_method")]
    token_endpoint_auth_method: String,
    #[serde(default)]
    is_dcr: bool,
    created_at: String,
    revoked_at: Option<String>,
    active: bool,
    #[serde(default)]
    refresh_tokens: Vec<StoredRefreshToken>,
}

fn default_true() -> bool {
    true
}

fn default_auth_method() -> String {
    "client_secret_post".to_string()
}

impl StoredOAuthClient {
    fn active_refresh_count(&self, now: DateTime<Utc>) -> usize {
        self.refresh_tokens
            .iter()
            .filter(|rt| !rt.is_expired(now))
            .count()
    }

    fn to_info(&self, now: DateTime<Utc>) -> OAuthClientInfo {
        OAuthClientInfo {
            client_id: self.client_id.clone(),
            label: self.label.clone(),
            secret_prefix: self.secret_prefix.clone(),
            redirect_uris: self.redirect_uris.clone(),
            require_pkce: self.require_pkce,
            token_endpoint_auth_method: self.token_endpoint_auth_method.clone(),
            is_dcr: self.is_dcr,
            created_at: self.created_at.clone(),
            revoked_at: self.revoked_at.clone(),
            active: self.active,
            active_refresh_tokens: self.active_refresh_count(now),
        }
    }

    fn prune_refresh_tokens(&mut self, now: DateTime<Utc>) {
        self.refresh_tokens.retain(|rt| !rt.is_expired(now));
        if self.refresh_tokens.len() > MAX_ACTIVE_REFRESH_TOKENS_PER_CLIENT {
            let overflow = self.refresh_tokens.len() - MAX_ACTIVE_REFRESH_TOKENS_PER_CLIENT;
            self.refresh_tokens.drain(0..overflow);
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct OAuthClientStore {
    clients: Vec<StoredOAuthClient>,
}

fn is_loopback_host(host: Option<Host<&str>>) -> bool {
    match host {
        Some(Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

/// Validates an OAuth redirect URI: must be `https://` (or `http://` strictly on loopback),
/// with no whitespace, no userinfo, and no fragment (`#`).
pub fn validate_redirect_uri(raw: &str) -> Result<String, SecurityError> {
    if raw.is_empty() || raw.trim() != raw || raw.chars().any(char::is_whitespace) {
        return Err(SecurityError::TokenError(format!(
            "invalid redirect_uri '{raw}': must not be empty or contain whitespace"
        )));
    }
    let parsed = Url::parse(raw)
        .map_err(|e| SecurityError::TokenError(format!("invalid redirect_uri '{raw}': {e}")))?;
    if parsed.fragment().is_some() {
        return Err(SecurityError::TokenError(format!(
            "invalid redirect_uri '{raw}': fragments are not allowed"
        )));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(SecurityError::TokenError(format!(
            "invalid redirect_uri '{raw}': userinfo is not allowed"
        )));
    }

    match parsed.scheme() {
        "https" => {
            if parsed.host().is_none() {
                return Err(SecurityError::TokenError(format!(
                    "invalid redirect_uri '{raw}': missing host"
                )));
            }
        }
        "http" => {
            if !is_loopback_host(parsed.host()) {
                return Err(SecurityError::TokenError(format!(
                    "invalid redirect_uri '{raw}': http:// is only allowed on loopback hosts (use https://)"
                )));
            }
        }
        other => {
            return Err(SecurityError::TokenError(format!(
                "invalid redirect_uri '{raw}': unsupported scheme '{other}' (use https:// or loopback http://)"
            )));
        }
    }

    Ok(raw.to_string())
}

/// Returns `true` if `raw` is a syntactically valid OAuth Client ID Metadata Document (CIMD) URL
/// per MCP `2025-11-25` / `draft-ietf-oauth-client-id-metadata-document`.
///
/// Requires strictly `https://`, a non-empty host, a non-root path (`!= "/"`), no dot segments
/// (`.` / `..`, including percent-encoded), no userinfo, no query, no fragment, no backslashes,
/// and no whitespace or control characters. Outbound SSRF/IP checks are enforced separately when
/// fetching the document.
pub fn is_cimd_client_id(raw: &str) -> bool {
    if raw.is_empty()
        || raw.len() > MAX_CIMD_CLIENT_ID_LEN
        || !raw.starts_with("https://")
        || raw.trim() != raw
        || raw.chars().any(|c| c.is_whitespace() || c.is_control())
        || raw.contains('\\')
    {
        return false;
    }
    let after_scheme = &raw["https://".len()..];
    let Some(slash_idx) = after_scheme.find('/') else {
        return false;
    };
    if slash_idx == 0 {
        return false;
    }
    let path_part = &after_scheme[slash_idx..];
    if path_part == "/" || path_part.contains('?') || path_part.contains('#') {
        return false;
    }
    if path_part.split('/').any(|seg| {
        matches!(seg, "." | "..")
            || matches!(percent_decode_strict(seg).as_deref(), Some(".") | Some(".."))
    }) {
        return false;
    }
    let Ok(parsed) = Url::parse(raw) else {
        return false;
    };
    parsed.scheme() == "https"
        && parsed.host_str().is_some_and(|h| !h.is_empty())
        && parsed.username().is_empty()
        && parsed.password().is_none()
        && parsed.query().is_none()
        && parsed.fragment().is_none()
        && !matches!(parsed.path(), "" | "/")
}

#[derive(Debug, Deserialize)]
struct CimdMetadataDocument {
    client_id: String,
    #[serde(default)]
    client_name: Option<String>,
    #[serde(default)]
    redirect_uris: Vec<String>,
    #[serde(default)]
    token_endpoint_auth_method: Option<String>,
    #[serde(default)]
    grant_types: Option<Vec<String>>,
    #[serde(default)]
    response_types: Option<Vec<String>>,
}

/// Parses and validates a fetched Client ID Metadata Document JSON body against
/// `expected_client_id`.
///
/// Enforces verbatim `client_id` match, 1..=16 validated `redirect_uris`,
/// `token_endpoint_auth_method == "none"` (or omitted), mandatory `require_pkce = true`,
/// `is_dcr = false`, and `client_name` sanitized/capped to 64 chars (falling back to URL host).
pub fn parse_and_validate_cimd_document(
    expected_client_id: &str,
    json_body: &str,
) -> Result<OAuthClientInfo, SecurityError> {
    if !is_cimd_client_id(expected_client_id) {
        return Err(SecurityError::TokenError(format!(
            "invalid CIMD client_id URL '{expected_client_id}'"
        )));
    }
    let doc: CimdMetadataDocument = serde_json::from_str(json_body).map_err(|e| {
        SecurityError::TokenError(format!("invalid CIMD metadata JSON: {e}"))
    })?;
    if doc.client_id != expected_client_id {
        return Err(SecurityError::TokenError(
            "CIMD document client_id does not match requested client_id verbatim".to_string(),
        ));
    }
    if doc.redirect_uris.is_empty() {
        return Err(SecurityError::TokenError(
            "CIMD document must declare at least one redirect_uri".to_string(),
        ));
    }
    if doc.redirect_uris.len() > MAX_DCR_REDIRECT_URIS {
        return Err(SecurityError::TokenError(format!(
            "CIMD document declares too many redirect_uris (maximum {MAX_DCR_REDIRECT_URIS})"
        )));
    }
    let mut normalized_uris = Vec::with_capacity(doc.redirect_uris.len());
    for uri in &doc.redirect_uris {
        let valid = validate_redirect_uri(uri)?;
        if !normalized_uris.contains(&valid) {
            normalized_uris.push(valid);
        }
    }

    let auth_method = doc.token_endpoint_auth_method.as_deref().unwrap_or("none");
    if auth_method != "none" {
        return Err(SecurityError::TokenError(format!(
            "unsupported CIMD token_endpoint_auth_method '{auth_method}'; only 'none' is supported"
        )));
    }
    if let Some(ref grant_types) = doc.grant_types {
        if grant_types.is_empty() || !grant_types.iter().any(|g| g == "authorization_code") {
            return Err(SecurityError::TokenError(
                "CIMD document grant_types must include 'authorization_code'".to_string(),
            ));
        }
    }
    if let Some(ref response_types) = doc.response_types {
        if response_types.is_empty() || !response_types.iter().any(|r| r == "code") {
            return Err(SecurityError::TokenError(
                "CIMD document response_types must include 'code'".to_string(),
            ));
        }
    }

    let host_fallback: String = Url::parse(expected_client_id)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.chars().take(64).collect::<String>()))
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "cimd-client".to_string());
    let sanitized_name: String = doc
        .client_name
        .as_deref()
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .chars()
        .take(64)
        .collect();
    let label = if sanitized_name.is_empty() {
        host_fallback
    } else {
        sanitized_name
    };

    Ok(OAuthClientInfo {
        client_id: expected_client_id.to_string(),
        label,
        secret_prefix: String::new(),
        redirect_uris: normalized_uris,
        require_pkce: true,
        token_endpoint_auth_method: "none".to_string(),
        is_dcr: false,
        created_at: Utc::now().to_rfc3339(),
        revoked_at: None,
        active: true,
        active_refresh_tokens: 0,
    })
}

/// Matches a requested `redirect_uri` against a registered URI.
///
/// Per RFC 8252 §7.3, `http://` loopback URIs (`127.0.0.1`, `localhost`, `[::1]`) match
/// scheme, host, path, and query regardless of port. All `https://` URIs require an exact match.
pub fn redirect_uri_matches(registered: &str, requested: &str) -> bool {
    if registered == requested {
        return true;
    }
    if validate_redirect_uri(requested).is_err() {
        return false;
    }
    let (Ok(reg_url), Ok(req_url)) = (Url::parse(registered), Url::parse(requested)) else {
        return false;
    };
    if reg_url.scheme() != "http" || req_url.scheme() != "http" {
        return false;
    }
    if !is_loopback_host(reg_url.host()) || !is_loopback_host(req_url.host()) {
        return false;
    }
    let same_host = match (reg_url.host(), req_url.host()) {
        (Some(Host::Domain(a)), Some(Host::Domain(b))) => a.eq_ignore_ascii_case(b),
        (Some(Host::Ipv4(a)), Some(Host::Ipv4(b))) => a == b,
        (Some(Host::Ipv6(a)), Some(Host::Ipv6(b))) => a == b,
        _ => false,
    };
    same_host && reg_url.path() == req_url.path() && reg_url.query() == req_url.query()
}

/// Validates and normalizes an RFC 8707 `resource` parameter against `base_url`.
///
/// Trailing slashes are stripped; the resource must share `base_url`'s origin and match
/// either `<base>` or `<base>/mcp`.
pub fn validate_resource_param(raw: &str, base_url: &str) -> Result<String, SecurityError> {
    if raw.is_empty() || raw.trim() != raw || raw.chars().any(char::is_whitespace) {
        return Err(SecurityError::TokenError(format!(
            "invalid resource '{raw}': must not be empty or contain whitespace"
        )));
    }
    let parsed = Url::parse(raw)
        .map_err(|e| SecurityError::TokenError(format!("invalid resource '{raw}': {e}")))?;
    if !matches!(parsed.scheme(), "https" | "http") {
        return Err(SecurityError::TokenError(format!(
            "invalid resource '{raw}': scheme must be http or https"
        )));
    }
    if parsed.host().is_none() {
        return Err(SecurityError::TokenError(format!(
            "invalid resource '{raw}': missing host"
        )));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(SecurityError::TokenError(format!(
            "invalid resource '{raw}': userinfo is not allowed"
        )));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(SecurityError::TokenError(format!(
            "invalid resource '{raw}': query and fragment are not allowed"
        )));
    }

    let base_parsed = Url::parse(base_url)
        .map_err(|e| SecurityError::TokenError(format!("invalid base URL '{base_url}': {e}")))?;
    if parsed.origin() != base_parsed.origin() {
        return Err(SecurityError::TokenError(format!(
            "invalid resource '{raw}': origin does not match server '{base_url}'"
        )));
    }

    let base_path = base_parsed.path().trim_end_matches('/');
    let req_path = parsed.path().trim_end_matches('/');
    let base_norm = base_url.trim_end_matches('/');
    let mcp_path = format!("{base_path}/mcp");

    if req_path == base_path {
        Ok(base_norm.to_string())
    } else if req_path == mcp_path {
        Ok(format!("{base_norm}/mcp"))
    } else {
        Err(SecurityError::TokenError(format!(
            "invalid resource '{raw}': path must match '{base_norm}' or '{base_norm}/mcp'"
        )))
    }
}

/// Validates and normalizes an HTTP `Origin` value to `scheme://host[:port]`.
/// Rejects `"null"`, paths, queries, fragments, userinfo, whitespace, and non-http(s) schemes.
pub fn normalize_origin(raw: &str) -> Result<String, SecurityError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
        return Err(SecurityError::TokenError(format!(
            "invalid origin '{raw}': must not be empty or contain whitespace"
        )));
    }
    let parsed = Url::parse(trimmed)
        .map_err(|e| SecurityError::TokenError(format!("invalid origin '{raw}': {e}")))?;
    if !matches!(parsed.scheme(), "https" | "http") {
        return Err(SecurityError::TokenError(format!(
            "invalid origin '{raw}': scheme must be http or https"
        )));
    }
    if parsed.host().is_none() {
        return Err(SecurityError::TokenError(format!(
            "invalid origin '{raw}': missing host"
        )));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(SecurityError::TokenError(format!(
            "invalid origin '{raw}': userinfo is not allowed"
        )));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(SecurityError::TokenError(format!(
            "invalid origin '{raw}': query and fragment are not allowed"
        )));
    }
    if !matches!(parsed.path(), "" | "/") {
        return Err(SecurityError::TokenError(format!(
            "invalid origin '{raw}': path is not allowed"
        )));
    }
    Ok(parsed.origin().ascii_serialization())
}

/// Returns `true` if `raw` is a valid `http`/`https` loopback origin (`localhost`, `127.0.0.0/8`, `[::1]`).
pub fn is_loopback_origin(raw: &str) -> bool {
    let Ok(norm) = normalize_origin(raw) else {
        return false;
    };
    Url::parse(&norm)
        .map(|u| is_loopback_host(u.host()))
        .unwrap_or(false)
}

/// Extracts host (and `host:port` when a non-default port is specified) from a URL
/// for HTTP `Host` header allowlisting (DNS rebinding protection).
pub fn url_host_entries(raw_url: &str) -> Vec<String> {
    let Ok(parsed) = Url::parse(raw_url) else {
        return Vec::new();
    };
    let Some(host) = parsed.host_str() else {
        return Vec::new();
    };
    let mut entries = vec![host.to_string()];
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if bare != host {
        entries.push(bare.to_string());
    }
    if let Some(port) = parsed.port() {
        entries.push(format!("{host}:{port}"));
    }
    entries
}

/// Validates an explicit public base URL (e.g. `--public-url https://example.ngrok-free.dev`)
/// and normalizes by stripping any trailing `/`.
pub fn validate_public_url(raw: &str) -> Result<String, SecurityError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
        return Err(SecurityError::TokenError(format!(
            "invalid public URL '{raw}': must not be empty or contain whitespace"
        )));
    }
    let parsed = Url::parse(trimmed)
        .map_err(|e| SecurityError::TokenError(format!("invalid public URL '{raw}': {e}")))?;
    if !matches!(parsed.scheme(), "https" | "http") {
        return Err(SecurityError::TokenError(format!(
            "invalid public URL '{raw}': scheme must be http or https"
        )));
    }
    if parsed.host().is_none() {
        return Err(SecurityError::TokenError(format!(
            "invalid public URL '{raw}': missing host"
        )));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(SecurityError::TokenError(format!(
            "invalid public URL '{raw}': userinfo is not allowed"
        )));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(SecurityError::TokenError(format!(
            "invalid public URL '{raw}': query and fragment are not allowed"
        )));
    }
    Ok(trimmed.trim_end_matches('/').to_string())
}

/// Safely appends URL-encoded query parameters to an already-validated URL.
pub fn append_query_params(
    base_url: &str,
    params: &[(&str, &str)],
) -> Result<String, SecurityError> {
    let mut url = Url::parse(base_url)
        .map_err(|e| SecurityError::TokenError(format!("invalid URL '{base_url}': {e}")))?;
    {
        let mut pairs = url.query_pairs_mut();
        for (k, v) in params {
            pairs.append_pair(k, v);
        }
    }
    Ok(url.to_string())
}

/// Parses an `application/x-www-form-urlencoded` body into owned `(key, value)` pairs.
pub fn parse_form_urlencoded(body: &[u8]) -> Vec<(String, String)> {
    url::form_urlencoded::parse(body).into_owned().collect()
}

/// Strictly percent-decodes a string without converting `+` to space (for RFC 6749 §2.3.1
/// `client_secret_basic` HTTP Basic auth decoding).
pub fn percent_decode_strict(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = hex_nibble(bytes[i + 1])?;
            let lo = hex_nibble(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Manages SHA-256 hashed OAuth 2.1 confidential clients and rotating refresh tokens.
#[derive(Debug, Clone)]
pub struct OAuthClientManager {
    config_dir: PathBuf,
    store_path: PathBuf,
}

impl OAuthClientManager {
    /// Creates an `OAuthClientManager` using the default config directory.
    pub fn new() -> Result<Self, SecurityError> {
        let dir = default_config_dir()?;
        Self::with_config_dir(dir)
    }

    /// Creates an `OAuthClientManager` backed by `<config_dir>/oauth_clients.json`.
    pub fn with_config_dir(config_dir: impl Into<PathBuf>) -> Result<Self, SecurityError> {
        let dir = config_dir.into();
        let store_path = dir.join(OAUTH_STORE_FILENAME);
        Ok(Self {
            config_dir: dir,
            store_path,
        })
    }

    /// Returns the path to `oauth_clients.json`.
    pub fn store_path(&self) -> &Path {
        &self.store_path
    }

    /// Registers a new confidential OAuth 2.1 client and returns its secret once.
    pub fn create_client(
        &self,
        label: &str,
        redirect_uris: &[String],
        require_pkce: bool,
    ) -> Result<CreatedOAuthClient, SecurityError> {
        let trimmed_label = label.trim();
        if trimmed_label.is_empty() {
            return Err(SecurityError::TokenError(
                "OAuth client label must not be empty".to_string(),
            ));
        }
        if redirect_uris.is_empty() {
            return Err(SecurityError::TokenError(
                "at least one --redirect-uri is required".to_string(),
            ));
        }

        let mut normalized_uris = Vec::with_capacity(redirect_uris.len());
        for uri in redirect_uris {
            let valid = validate_redirect_uri(uri)?;
            if !normalized_uris.contains(&valid) {
                normalized_uris.push(valid);
            }
        }

        let client_id = format!("cco_{}", random_hex(8)?);
        let client_secret = format!("ccs_{}", random_hex(24)?);
        let secret_prefix = client_secret.chars().take(12).collect::<String>();
        let secret_hash = sha256_hex(&client_secret);
        let now = Utc::now();

        let stored = StoredOAuthClient {
            client_id,
            label: trimmed_label.to_string(),
            secret_prefix,
            secret_hash,
            redirect_uris: normalized_uris,
            require_pkce,
            token_endpoint_auth_method: default_auth_method(),
            is_dcr: false,
            created_at: now.to_rfc3339(),
            revoked_at: None,
            active: true,
            refresh_tokens: Vec::new(),
        };
        let info = stored.to_info(now);

        let mut store = self.load_store()?;
        store.clients.push(stored);
        self.save_store(&store)?;

        Ok(CreatedOAuthClient {
            info,
            client_secret,
        })
    }

    /// Registers a Dynamic Client Registration (RFC 7591) OAuth 2.1 client.
    ///
    /// Enforces:
    /// - `token_endpoint_auth_method` in `{"none", "client_secret_post", "client_secret_basic"}`
    /// - `require_pkce = true` always (mandatory for public `"none"` clients and DCR clients)
    /// - `redirect_uris` validated via `validate_redirect_uri` (1..=16 entries)
    /// - Total DCR clients capped at `MAX_DCR_CLIENTS` (64), pruning oldest revoked or
    ///   zero-active-refresh-token DCR clients first without ever evicting static CLI clients.
    pub fn create_dcr_client(
        &self,
        label: &str,
        redirect_uris: &[String],
        token_endpoint_auth_method: &str,
    ) -> Result<CreatedDcrClient, SecurityError> {
        if !matches!(
            token_endpoint_auth_method,
            "none" | "client_secret_post" | "client_secret_basic"
        ) {
            return Err(SecurityError::TokenError(format!(
                "unsupported token_endpoint_auth_method '{token_endpoint_auth_method}'"
            )));
        }
        if redirect_uris.is_empty() {
            return Err(SecurityError::TokenError(
                "at least one redirect_uri is required".to_string(),
            ));
        }
        if redirect_uris.len() > MAX_DCR_REDIRECT_URIS {
            return Err(SecurityError::TokenError(format!(
                "too many redirect_uris (maximum {MAX_DCR_REDIRECT_URIS})"
            )));
        }

        let mut normalized_uris = Vec::with_capacity(redirect_uris.len());
        for uri in redirect_uris {
            let valid = validate_redirect_uri(uri)?;
            if !normalized_uris.contains(&valid) {
                normalized_uris.push(valid);
            }
        }

        let sanitized_label: String = label
            .chars()
            .filter(|c| !c.is_control())
            .collect::<String>()
            .trim()
            .chars()
            .take(64)
            .collect();
        let final_label = if sanitized_label.is_empty() {
            "dcr-client".to_string()
        } else {
            sanitized_label
        };

        let client_id = format!("cco_{}", random_hex(8)?);
        let (client_secret, secret_prefix, secret_hash) = if token_endpoint_auth_method == "none" {
            (None, String::new(), String::new())
        } else {
            let raw = format!("ccs_{}", random_hex(24)?);
            let prefix = raw.chars().take(12).collect::<String>();
            let hash = sha256_hex(&raw);
            (Some(raw), prefix, hash)
        };

        let now = Utc::now();
        let mut store = self.load_store()?;

        while store.clients.iter().filter(|c| c.is_dcr).count() >= MAX_DCR_CLIENTS {
            // Prefer pruning oldest revoked DCR client, then oldest DCR client with 0 active refresh tokens.
            let evict_idx = store
                .clients
                .iter()
                .position(|c| c.is_dcr && !c.active)
                .or_else(|| {
                    store
                        .clients
                        .iter()
                        .position(|c| c.is_dcr && c.active_refresh_count(now) == 0)
                });
            let Some(idx) = evict_idx else {
                return Err(SecurityError::TokenError(format!(
                    "DCR client limit reached ({MAX_DCR_CLIENTS} active clients with refresh tokens)"
                )));
            };
            store.clients.remove(idx);
        }

        let stored = StoredOAuthClient {
            client_id,
            label: final_label,
            secret_prefix,
            secret_hash,
            redirect_uris: normalized_uris,
            require_pkce: true,
            token_endpoint_auth_method: token_endpoint_auth_method.to_string(),
            is_dcr: true,
            created_at: now.to_rfc3339(),
            revoked_at: None,
            active: true,
            refresh_tokens: Vec::new(),
        };
        let info = stored.to_info(now);
        store.clients.push(stored);
        self.save_store(&store)?;

        Ok(CreatedDcrClient {
            info,
            client_secret,
        })
    }

    /// Lists public metadata for all OAuth clients (active and revoked).
    pub fn list_clients(&self) -> Result<Vec<OAuthClientInfo>, SecurityError> {
        let now = Utc::now();
        let store = self.load_store()?;
        Ok(store.clients.iter().map(|c| c.to_info(now)).collect())
    }

    /// Looks up an active OAuth client by `client_id`.
    pub fn get_active_client(
        &self,
        client_id: &str,
    ) -> Result<Option<OAuthClientInfo>, SecurityError> {
        let now = Utc::now();
        let store = self.load_store()?;
        Ok(store
            .clients
            .iter()
            .find(|c| c.active && c.client_id == client_id)
            .map(|c| c.to_info(now)))
    }

    /// Verifies `client_id` and `client_secret` in constant time against stored SHA-256 hashes.
    pub fn verify_client_secret(
        &self,
        client_id: &str,
        raw_secret: &str,
    ) -> Result<Option<OAuthClientInfo>, SecurityError> {
        if !client_id.starts_with("cco_") || !raw_secret.starts_with("ccs_") {
            return Ok(None);
        }
        let candidate_hash = sha256_hex(raw_secret);
        let now = Utc::now();
        let store = self.load_store()?;

        let mut matched: Option<OAuthClientInfo> = None;
        for client in &store.clients {
            if client.token_endpoint_auth_method == "none" || client.secret_hash.is_empty() {
                continue;
            }
            let id_eq = constant_time_eq(client_id.as_bytes(), client.client_id.as_bytes());
            let secret_eq = constant_time_eq(candidate_hash.as_bytes(), client.secret_hash.as_bytes());
            if id_eq && secret_eq && client.active {
                matched = Some(client.to_info(now));
            }
        }
        Ok(matched)
    }

    /// Revokes an OAuth client and clears all of its refresh tokens.
    pub fn revoke_client(&self, client_id: &str) -> Result<bool, SecurityError> {
        let mut store = self.load_store()?;
        let mut changed = false;
        for client in &mut store.clients {
            if client.client_id == client_id && client.active {
                client.active = false;
                client.revoked_at = Some(Utc::now().to_rfc3339());
                client.refresh_tokens.clear();
                changed = true;
                break;
            }
        }
        if changed {
            self.save_store(&store)?;
        }
        Ok(changed)
    }

    /// Issues a new refresh token (`ccr_<hex>`) for an active client, storing only its SHA-256 hash.
    pub fn issue_refresh_token(
        &self,
        client_id: &str,
        scope: &str,
        ttl_secs: i64,
    ) -> Result<String, SecurityError> {
        self.issue_refresh_token_with_resource(client_id, scope, ttl_secs, None)
    }

    /// Issues a new refresh token (`ccr_<hex>`) optionally bound to an RFC 8707 `resource` URI.
    pub fn issue_refresh_token_with_resource(
        &self,
        client_id: &str,
        scope: &str,
        ttl_secs: i64,
        resource: Option<&str>,
    ) -> Result<String, SecurityError> {
        let mut store = self.load_store()?;
        let now = Utc::now();
        let raw_refresh = format!("ccr_{}", random_hex(24)?);
        let token_hash = sha256_hex(&raw_refresh);
        let expires_at = (now + Duration::seconds(ttl_secs.max(60))).to_rfc3339();

        let client = store
            .clients
            .iter_mut()
            .find(|c| c.active && c.client_id == client_id)
            .ok_or_else(|| SecurityError::TokenError("OAuth client not found or revoked".into()))?;

        client.refresh_tokens.push(StoredRefreshToken {
            token_hash,
            scope: scope.to_string(),
            resource: resource.map(str::to_string),
            created_at: now.to_rfc3339(),
            expires_at,
        });
        client.prune_refresh_tokens(now);
        self.save_store(&store)?;
        Ok(raw_refresh)
    }

    /// Atomically verifies, consumes, and rotates a refresh token for `client_id`.
    /// Returns `Ok(Some((new_refresh_token, scope)))` on success, `Ok(None)` if invalid/expired.
    pub fn rotate_refresh_token(
        &self,
        client_id: &str,
        raw_refresh: &str,
        ttl_secs: i64,
    ) -> Result<Option<(String, String)>, SecurityError> {
        match self.rotate_refresh_token_with_resource(client_id, raw_refresh, ttl_secs, None)? {
            RefreshRotation::Rotated {
                refresh_token,
                scope,
                ..
            } => Ok(Some((refresh_token, scope))),
            RefreshRotation::ResourceMismatch | RefreshRotation::InvalidGrant => Ok(None),
        }
    }

    /// Atomically verifies, checks optional RFC 8707 `resource` binding, consumes, and rotates
    /// a refresh token for `client_id`. A resource mismatch does NOT consume the token.
    pub fn rotate_refresh_token_with_resource(
        &self,
        client_id: &str,
        raw_refresh: &str,
        ttl_secs: i64,
        requested_resource: Option<&str>,
    ) -> Result<RefreshRotation, SecurityError> {
        if !raw_refresh.starts_with("ccr_") {
            return Ok(RefreshRotation::InvalidGrant);
        }
        let candidate_hash = sha256_hex(raw_refresh);
        let now = Utc::now();
        let mut store = self.load_store()?;

        let Some(client) = store
            .clients
            .iter_mut()
            .find(|c| c.active && c.client_id == client_id)
        else {
            return Ok(RefreshRotation::InvalidGrant);
        };

        let mut matched_idx: Option<usize> = None;
        for (idx, rt) in client.refresh_tokens.iter().enumerate() {
            let eq = constant_time_eq(candidate_hash.as_bytes(), rt.token_hash.as_bytes());
            if eq && !rt.is_expired(now) {
                matched_idx = Some(idx);
            }
        }

        let Some(idx) = matched_idx else {
            return Ok(RefreshRotation::InvalidGrant);
        };

        if let (Some(expected), Some(actual)) =
            (client.refresh_tokens[idx].resource.as_deref(), requested_resource)
        {
            if expected != actual {
                return Ok(RefreshRotation::ResourceMismatch);
            }
        }

        let old = client.refresh_tokens.remove(idx);
        let effective_resource = old
            .resource
            .clone()
            .or_else(|| requested_resource.map(str::to_string));
        let new_refresh = format!("ccr_{}", random_hex(24)?);
        let new_hash = sha256_hex(&new_refresh);
        client.refresh_tokens.push(StoredRefreshToken {
            token_hash: new_hash,
            scope: old.scope.clone(),
            resource: effective_resource.clone(),
            created_at: now.to_rfc3339(),
            expires_at: (now + Duration::seconds(ttl_secs.max(60))).to_rfc3339(),
        });
        client.prune_refresh_tokens(now);
        self.save_store(&store)?;

        Ok(RefreshRotation::Rotated {
            refresh_token: new_refresh,
            scope: old.scope,
            resource: effective_resource,
        })
    }

    /// Revokes a single refresh token belonging to `client_id`. Returns `true` if removed.
    pub fn revoke_refresh_token(
        &self,
        client_id: &str,
        raw_refresh: &str,
    ) -> Result<bool, SecurityError> {
        if !raw_refresh.starts_with("ccr_") {
            return Ok(false);
        }
        let candidate_hash = sha256_hex(raw_refresh);
        let mut store = self.load_store()?;
        let Some(client) = store.clients.iter_mut().find(|c| c.client_id == client_id) else {
            return Ok(false);
        };

        let mut matched_idx: Option<usize> = None;
        for (idx, rt) in client.refresh_tokens.iter().enumerate() {
            if constant_time_eq(candidate_hash.as_bytes(), rt.token_hash.as_bytes()) {
                matched_idx = Some(idx);
            }
        }
        if let Some(idx) = matched_idx {
            client.refresh_tokens.remove(idx);
            self.save_store(&store)?;
            return Ok(true);
        }
        Ok(false)
    }

    fn load_store(&self) -> Result<OAuthClientStore, SecurityError> {
        if !self.store_path.exists() {
            return Ok(OAuthClientStore::default());
        }
        let content = fs::read_to_string(&self.store_path)?;
        if content.trim().is_empty() {
            return Ok(OAuthClientStore::default());
        }
        serde_json::from_str(&content)
            .map_err(|e| SecurityError::TokenError(format!("corrupt oauth_clients.json: {e}")))
    }

    fn save_store(&self, store: &OAuthClientStore) -> Result<(), SecurityError> {
        write_secure_json(&self.config_dir, OAUTH_STORE_FILENAME, store)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn redirect_uri_validation_rules() {
        assert!(validate_redirect_uri("https://vertexaisearch.cloud.google.com/oauth-redirect").is_ok());
        assert!(validate_redirect_uri("http://127.0.0.1:4321/callback").is_ok());
        assert!(validate_redirect_uri("http://localhost:8080/cb").is_ok());
        assert!(validate_redirect_uri("http://[::1]:9000/cb").is_ok());

        assert!(validate_redirect_uri("http://evil.example.com/cb").is_err());
        assert!(validate_redirect_uri("https://example.com/cb#frag").is_err());
        assert!(validate_redirect_uri("https://user:pass@example.com/cb").is_err());
        assert!(validate_redirect_uri("javascript:alert(1)").is_err());
        assert!(validate_redirect_uri("https://example.com/cb with space").is_err());
    }

    #[test]
    fn client_lifecycle_secret_hashing_and_refresh_rotation() {
        let dir = TempDir::new().unwrap();
        let mgr = OAuthClientManager::with_config_dir(dir.path()).unwrap();

        let created = mgr
            .create_client(
                "gemini",
                &["https://vertexaisearch.cloud.google.com/oauth-redirect".to_string()],
                true,
            )
            .unwrap();
        assert!(created.info.client_id.starts_with("cco_"));
        assert!(created.client_secret.starts_with("ccs_"));

        let raw_json = fs::read_to_string(mgr.store_path()).unwrap();
        assert!(!raw_json.contains(&created.client_secret));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(mgr.store_path()).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        assert!(mgr
            .verify_client_secret(&created.info.client_id, &created.client_secret)
            .unwrap()
            .is_some());
        assert!(mgr
            .verify_client_secret(&created.info.client_id, "ccs_wrong")
            .unwrap()
            .is_none());

        let rt1 = mgr
            .issue_refresh_token(&created.info.client_id, "mcp", 3600)
            .unwrap();
        let stored_after_rt = fs::read_to_string(mgr.store_path()).unwrap();
        assert!(!stored_after_rt.contains(&rt1));

        let (rt2, scope) = mgr
            .rotate_refresh_token(&created.info.client_id, &rt1, 3600)
            .unwrap()
            .unwrap();
        assert_eq!(scope, "mcp");
        assert_ne!(rt1, rt2);
        // Replay of consumed refresh token fails.
        assert!(mgr
            .rotate_refresh_token(&created.info.client_id, &rt1, 3600)
            .unwrap()
            .is_none());

        assert!(mgr.revoke_client(&created.info.client_id).unwrap());
        assert!(mgr
            .verify_client_secret(&created.info.client_id, &created.client_secret)
            .unwrap()
            .is_none());
        assert!(mgr
            .rotate_refresh_token(&created.info.client_id, &rt2, 3600)
            .unwrap()
            .is_none());
    }

    #[test]
    fn percent_decode_preserves_plus() {
        assert_eq!(
            percent_decode_strict("cco_a+b%2Bc%20d").as_deref(),
            Some("cco_a+b+c d")
        );
        assert_eq!(percent_decode_strict("bad%2"), None);
        assert_eq!(percent_decode_strict("bad%ZZ"), None);
    }

    #[test]
    fn loopback_port_agnostic_matching_and_https_exact_match() {
        assert!(redirect_uri_matches(
            "http://127.0.0.1/callback",
            "http://127.0.0.1:54321/callback"
        ));
        assert!(redirect_uri_matches(
            "http://127.0.0.1:9999/callback",
            "http://127.0.0.1:54321/callback"
        ));
        assert!(redirect_uri_matches(
            "http://localhost:3000/cb",
            "http://LOCALHOST:4444/cb"
        ));
        assert!(redirect_uri_matches(
            "http://[::1]:3000/cb",
            "http://[::1]:4444/cb"
        ));
        assert!(!redirect_uri_matches(
            "http://127.0.0.1/callback",
            "http://127.0.0.1:54321/other"
        ));
        assert!(!redirect_uri_matches(
            "http://127.0.0.1/callback",
            "http://localhost:54321/callback"
        ));
        assert!(!redirect_uri_matches(
            "https://example.com/cb",
            "https://example.com:8443/cb"
        ));
        assert!(redirect_uri_matches(
            "https://example.com/cb",
            "https://example.com/cb"
        ));
        assert!(!redirect_uri_matches(
            "http://127.0.0.1/cb",
            "http://127.0.0.1:5000/cb#frag"
        ));
    }

    #[test]
    fn resource_origin_and_host_helpers() {
        assert_eq!(
            validate_resource_param("https://demo.example.dev/mcp/", "https://demo.example.dev")
                .unwrap(),
            "https://demo.example.dev/mcp"
        );
        assert_eq!(
            validate_resource_param("https://demo.example.dev/", "https://demo.example.dev")
                .unwrap(),
            "https://demo.example.dev"
        );
        assert_eq!(
            validate_resource_param("https://demo.example.dev:443/mcp", "https://demo.example.dev")
                .unwrap(),
            "https://demo.example.dev/mcp"
        );
        assert!(
            validate_resource_param("https://evil.example/mcp", "https://demo.example.dev")
                .is_err()
        );
        assert!(
            validate_resource_param("https://demo.example.dev/other", "https://demo.example.dev")
                .is_err()
        );
        assert!(
            validate_resource_param("https://demo.example.dev/mcp?x=1", "https://demo.example.dev")
                .is_err()
        );

        assert_eq!(
            normalize_origin("HTTPS://Example.COM:443/").unwrap(),
            "https://example.com"
        );
        assert!(normalize_origin("null").is_err());
        assert!(normalize_origin("https://example.com/path").is_err());
        assert!(is_loopback_origin("http://localhost:6274"));
        assert!(is_loopback_origin("http://127.0.0.1:3000"));
        assert!(is_loopback_origin("http://[::1]:5173"));
        assert!(!is_loopback_origin("https://evil.example"));

        assert_eq!(
            url_host_entries("https://pinned.example.dev/"),
            vec!["pinned.example.dev"]
        );
        assert_eq!(
            url_host_entries("https://pinned.example.dev:8443"),
            vec!["pinned.example.dev", "pinned.example.dev:8443"]
        );
    }

    #[test]
    fn dcr_cap_preserves_static_and_active_refresh_clients() {
        let dir = TempDir::new().unwrap();
        let mgr = OAuthClientManager::with_config_dir(dir.path()).unwrap();

        let static_cli = mgr
            .create_client("static-cli", &[String::from("https://example.com/cb")], true)
            .unwrap();

        // First DCR client gets an active refresh token -> must not be evicted by idle registrations.
        let active_dcr = mgr
            .create_dcr_client("active-dcr", &[String::from("https://example.com/cb")], "none")
            .unwrap();
        assert!(active_dcr.info.is_public());
        assert!(active_dcr.info.is_dcr);
        assert!(active_dcr.info.require_pkce);
        assert!(active_dcr.client_secret.is_none());
        assert!(mgr
            .verify_client_secret(&active_dcr.info.client_id, "ccs_fake")
            .unwrap()
            .is_none());
        let rt = mgr
            .issue_refresh_token_with_resource(
                &active_dcr.info.client_id,
                "mcp",
                3600,
                Some("https://example.com/mcp"),
            )
            .unwrap();

        // Mismatched resource does not burn refresh token.
        assert_eq!(
            mgr.rotate_refresh_token_with_resource(
                &active_dcr.info.client_id,
                &rt,
                3600,
                Some("https://example.com"),
            )
            .unwrap(),
            RefreshRotation::ResourceMismatch
        );
        let RefreshRotation::Rotated {
            resource,
            refresh_token: _,
            ..
        } = mgr
            .rotate_refresh_token_with_resource(
                &active_dcr.info.client_id,
                &rt,
                3600,
                Some("https://example.com/mcp"),
            )
            .unwrap()
        else {
            panic!("expected rotation to succeed");
        };
        assert_eq!(resource.as_deref(), Some("https://example.com/mcp"));

        let mut first_idle_id = String::new();
        for i in 1..MAX_DCR_CLIENTS {
            let c = mgr
                .create_dcr_client(
                    &format!("idle-{i}"),
                    &[String::from("https://example.com/cb")],
                    "client_secret_post",
                )
                .unwrap();
            if i == 1 {
                first_idle_id = c.info.client_id;
            }
        }

        // Register one more -> evicts `first_idle_id`, preserves `static_cli` and `active_dcr`.
        let extra = mgr
            .create_dcr_client("extra", &[String::from("https://example.com/cb")], "none")
            .unwrap();
        let all = mgr.list_clients().unwrap();
        assert_eq!(all.iter().filter(|c| c.is_dcr).count(), MAX_DCR_CLIENTS);
        assert!(mgr.get_active_client(&static_cli.info.client_id).unwrap().is_some());
        assert!(mgr.get_active_client(&active_dcr.info.client_id).unwrap().is_some());
        assert!(mgr.get_active_client(&first_idle_id).unwrap().is_none());
        assert!(mgr.get_active_client(&extra.info.client_id).unwrap().is_some());

        // When all 64 DCR clients have active refresh tokens, refuse new DCR rather than evicting them.
        let full_dir = TempDir::new().unwrap();
        let full_mgr = OAuthClientManager::with_config_dir(full_dir.path()).unwrap();
        for i in 0..MAX_DCR_CLIENTS {
            let c = full_mgr
                .create_dcr_client(
                    &format!("busy-{i}"),
                    &[String::from("https://example.com/cb")],
                    "none",
                )
                .unwrap();
            full_mgr
                .issue_refresh_token(&c.info.client_id, "mcp", 3600)
                .unwrap();
        }
        assert!(full_mgr
            .create_dcr_client("overflow", &[String::from("https://example.com/cb")], "none")
            .is_err());
    }

    #[test]
    fn cimd_client_id_validation_rules() {
        assert!(is_cimd_client_id("https://claude.ai/oauth/mcp-client.json"));
        assert!(is_cimd_client_id("https://cursor.com/oauth/client-metadata.json"));
        assert!(is_cimd_client_id("https://client.example:8443/app/metadata"));
        // IP literals pass syntax check and are blocked by outbound SSRF validation during fetch.
        assert!(is_cimd_client_id("https://127.0.0.1/client.json"));
        assert!(is_cimd_client_id("https://169.254.169.254/latest/meta-data"));

        assert!(!is_cimd_client_id(""));
        assert!(!is_cimd_client_id("cco_1234567890abcdef"));
        assert!(!is_cimd_client_id("http://example.com/client.json"));
        assert!(!is_cimd_client_id("HTTPS://example.com/client.json"));
        assert!(!is_cimd_client_id("https://example.com"));
        assert!(!is_cimd_client_id("https://example.com/"));
        assert!(!is_cimd_client_id("https:///client.json"));
        assert!(!is_cimd_client_id("https://example.com/client.json?a=1"));
        assert!(!is_cimd_client_id("https://example.com/client.json?"));
        assert!(!is_cimd_client_id("https://example.com/client.json#frag"));
        assert!(!is_cimd_client_id("https://example.com/client.json#"));
        assert!(!is_cimd_client_id("https://user:pass@example.com/client.json"));
        assert!(!is_cimd_client_id("https://user@example.com/client.json"));
        assert!(!is_cimd_client_id("https://example.com/a/../client.json"));
        assert!(!is_cimd_client_id("https://example.com/./client.json"));
        assert!(!is_cimd_client_id("https://example.com/%2e%2e/client.json"));
        assert!(!is_cimd_client_id("https://example.com/client.json "));
        assert!(!is_cimd_client_id("https://example.com/my client.json"));
        assert!(!is_cimd_client_id("https://example.com\\evil/client.json"));
        assert!(!is_cimd_client_id(&format!(
            "https://example.com/{}",
            "a".repeat(MAX_CIMD_CLIENT_ID_LEN)
        )));
    }

    #[test]
    fn cimd_document_parsing_and_hardening() {
        let cid = "https://app.example/oauth/client.json";
        let valid = r#"{
            "client_id": "https://app.example/oauth/client.json",
            "client_name": "  Example\n Client  ",
            "redirect_uris": [
                "https://app.example/callback",
                "http://127.0.0.1:4321/cb",
                "https://app.example/callback"
            ],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"]
        }"#;
        let info = parse_and_validate_cimd_document(cid, valid).unwrap();
        assert_eq!(info.client_id, cid);
        assert_eq!(info.label, "Example Client");
        assert_eq!(info.redirect_uris.len(), 2);
        assert!(info.require_pkce);
        assert!(info.is_public());
        assert!(!info.is_dcr);
        assert!(info.active);
        assert_eq!(info.token_endpoint_auth_method, "none");
        assert!(info.secret_prefix.is_empty());

        // Fallback to URL host and cap overly long client_name to 64 chars.
        let no_name = format!(
            r#"{{"client_id":"{cid}","redirect_uris":["https://app.example/cb"],"token_endpoint_auth_method":"none"}}"#
        );
        assert_eq!(
            parse_and_validate_cimd_document(cid, &no_name).unwrap().label,
            "app.example"
        );
        let long_name = format!(
            r#"{{"client_id":"{cid}","client_name":"{}","redirect_uris":["https://app.example/cb"]}}"#,
            "Z".repeat(120)
        );
        assert_eq!(
            parse_and_validate_cimd_document(cid, &long_name)
                .unwrap()
                .label
                .chars()
                .count(),
            64
        );

        // Reject client_id mismatch, confidential auth methods, invalid/empty/excess redirect_uris.
        let mismatch = r#"{"client_id":"https://other.example/c.json","redirect_uris":["https://app.example/cb"]}"#;
        assert!(parse_and_validate_cimd_document(cid, mismatch).is_err());

        for method in ["client_secret_post", "client_secret_basic", "private_key_jwt"] {
            let doc = format!(
                r#"{{"client_id":"{cid}","redirect_uris":["https://app.example/cb"],"token_endpoint_auth_method":"{method}"}}"#
            );
            let err = parse_and_validate_cimd_document(cid, &doc).unwrap_err().to_string();
            assert!(err.contains(method), "unexpected error: {err}");
        }

        let empty_redir = format!(r#"{{"client_id":"{cid}","redirect_uris":[]}}"#);
        assert!(parse_and_validate_cimd_document(cid, &empty_redir).is_err());

        let bad_redir = format!(r#"{{"client_id":"{cid}","redirect_uris":["http://evil.example/cb"]}}"#);
        assert!(parse_and_validate_cimd_document(cid, &bad_redir).is_err());

        let many_redirs: Vec<String> = (0..17)
            .map(|i| format!("\"https://app.example/cb/{i}\""))
            .collect();
        let too_many = format!(
            r#"{{"client_id":"{cid}","redirect_uris":[{}]}}"#,
            many_redirs.join(",")
        );
        assert!(parse_and_validate_cimd_document(cid, &too_many).is_err());

        let bad_grant = format!(
            r#"{{"client_id":"{cid}","redirect_uris":["https://app.example/cb"],"grant_types":["implicit"]}}"#
        );
        assert!(parse_and_validate_cimd_document(cid, &bad_grant).is_err());

        let bad_resp = format!(
            r#"{{"client_id":"{cid}","redirect_uris":["https://app.example/cb"],"response_types":["token"]}}"#
        );
        assert!(parse_and_validate_cimd_document(cid, &bad_resp).is_err());
    }
}
