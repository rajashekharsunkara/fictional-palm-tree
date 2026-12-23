//! SHA-256 hashed OAuth 2.1 confidential client & rotating refresh-token store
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
const OAUTH_STORE_FILENAME: &str = "oauth_clients.json";

/// Public metadata for a registered OAuth 2.1 client (never contains secret or refresh hashes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthClientInfo {
    /// Client identifier (`cco_<hex>`).
    pub client_id: String,
    /// Human-readable label (e.g. `"gemini"`).
    pub label: String,
    /// Non-secret display prefix of the client secret.
    pub secret_prefix: String,
    /// Exact allowlisted redirect URIs.
    pub redirect_uris: Vec<String>,
    /// Whether PKCE (`S256`) is mandatory on `/oauth/authorize` for this client.
    pub require_pkce: bool,
    /// RFC 3339 UTC creation timestamp.
    pub created_at: String,
    /// RFC 3339 UTC revocation timestamp, if revoked.
    pub revoked_at: Option<String>,
    /// Whether the client is currently active.
    pub active: bool,
    /// Count of unexpired refresh tokens currently stored for this client.
    pub active_refresh_tokens: usize,
}

/// Newly created OAuth client including its one-time plaintext client secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreatedOAuthClient {
    /// Public client metadata.
    pub info: OAuthClientInfo,
    /// Raw client secret (`ccs_<hex>`). Shown once at creation and never stored on disk.
    pub client_secret: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredRefreshToken {
    token_hash: String,
    scope: String,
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
    created_at: String,
    revoked_at: Option<String>,
    active: bool,
    #[serde(default)]
    refresh_tokens: Vec<StoredRefreshToken>,
}

fn default_true() -> bool {
    true
}

impl StoredOAuthClient {
    fn to_info(&self, now: DateTime<Utc>) -> OAuthClientInfo {
        let active_refresh_tokens = self
            .refresh_tokens
            .iter()
            .filter(|rt| !rt.is_expired(now))
            .count();
        OAuthClientInfo {
            client_id: self.client_id.clone(),
            label: self.label.clone(),
            secret_prefix: self.secret_prefix.clone(),
            redirect_uris: self.redirect_uris.clone(),
            require_pkce: self.require_pkce,
            created_at: self.created_at.clone(),
            revoked_at: self.revoked_at.clone(),
            active: self.active,
            active_refresh_tokens,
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
            let is_loopback = match parsed.host() {
                Some(Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
                Some(Host::Ipv4(ip)) => ip.is_loopback(),
                Some(Host::Ipv6(ip)) => ip.is_loopback(),
                None => false,
            };
            if !is_loopback {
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
        if !raw_refresh.starts_with("ccr_") {
            return Ok(None);
        }
        let candidate_hash = sha256_hex(raw_refresh);
        let now = Utc::now();
        let mut store = self.load_store()?;

        let Some(client) = store
            .clients
            .iter_mut()
            .find(|c| c.active && c.client_id == client_id)
        else {
            return Ok(None);
        };

        let mut matched_idx: Option<usize> = None;
        for (idx, rt) in client.refresh_tokens.iter().enumerate() {
            let eq = constant_time_eq(candidate_hash.as_bytes(), rt.token_hash.as_bytes());
            if eq && !rt.is_expired(now) {
                matched_idx = Some(idx);
            }
        }

        let Some(idx) = matched_idx else {
            return Ok(None);
        };

        let old = client.refresh_tokens.remove(idx);
        let new_refresh = format!("ccr_{}", random_hex(24)?);
        let new_hash = sha256_hex(&new_refresh);
        client.refresh_tokens.push(StoredRefreshToken {
            token_hash: new_hash,
            scope: old.scope.clone(),
            created_at: now.to_rfc3339(),
            expires_at: (now + Duration::seconds(ttl_secs.max(60))).to_rfc3339(),
        });
        client.prune_refresh_tokens(now);
        self.save_store(&store)?;

        Ok(Some((new_refresh, old.scope)))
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
}
