//! SHA-256 hashed revocable token manager stored in `<config_dir>/tokens.json`.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::binary::home_dir;
use crate::error::SecurityError;

/// Environment variable overriding the default Code Companion config directory.
pub const CONFIG_DIR_ENV: &str = "CODE_COMPANION_CONFIG_DIR";

/// Public metadata for a stored token (never contains the raw token or its hash).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenInfo {
    /// Stable token identifier used with `revoke_token`.
    pub id: String,
    /// Human-readable label (e.g., `"grok-web"`, `"laptop"`).
    pub label: String,
    /// Non-secret display prefix (first 11 chars of the raw token).
    pub prefix: String,
    /// RFC 3339 UTC creation timestamp.
    pub created_at: String,
    /// RFC 3339 UTC revocation timestamp, if revoked.
    pub revoked_at: Option<String>,
    /// RFC 3339 UTC expiration timestamp, if this token expires (e.g. OAuth access tokens).
    #[serde(default)]
    pub expires_at: Option<String>,
    /// Owning OAuth client ID when this token was minted via `/oauth/token`.
    #[serde(default)]
    pub oauth_client_id: Option<String>,
    /// Optional RFC 8707 resource URI this token is bound to.
    #[serde(default)]
    pub resource: Option<String>,
    /// Whether the token is currently active (not revoked).
    pub active: bool,
}

impl TokenInfo {
    /// Returns `true` if the token has an expiration timestamp that has passed (or is malformed).
    pub fn is_expired(&self) -> bool {
        let Some(ref raw) = self.expires_at else {
            return false;
        };
        chrono::DateTime::parse_from_rfc3339(raw)
            .map(|dt| dt.with_timezone(&Utc) <= Utc::now())
            .unwrap_or(true)
    }
}

/// Newly created token including its one-time raw secret value (`cc_<random>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreatedToken {
    /// Public token metadata.
    pub info: TokenInfo,
    /// Raw bearer token (`cc_<hex>`). Shown once at creation and never stored on disk.
    pub raw_token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredToken {
    id: String,
    label: String,
    prefix: String,
    token_hash: String,
    created_at: String,
    revoked_at: Option<String>,
    #[serde(default)]
    expires_at: Option<String>,
    #[serde(default)]
    oauth_client_id: Option<String>,
    #[serde(default)]
    resource: Option<String>,
    active: bool,
}

impl StoredToken {
    fn to_info(&self) -> TokenInfo {
        TokenInfo {
            id: self.id.clone(),
            label: self.label.clone(),
            prefix: self.prefix.clone(),
            created_at: self.created_at.clone(),
            revoked_at: self.revoked_at.clone(),
            expires_at: self.expires_at.clone(),
            oauth_client_id: self.oauth_client_id.clone(),
            resource: self.resource.clone(),
            active: self.active,
        }
    }

    fn is_expired(&self) -> bool {
        let Some(ref raw) = self.expires_at else {
            return false;
        };
        chrono::DateTime::parse_from_rfc3339(raw)
            .map(|dt| dt.with_timezone(&Utc) <= Utc::now())
            .unwrap_or(true)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct TokenStore {
    tokens: Vec<StoredToken>,
}

/// Resolves the default Code Companion config directory:
/// 1. `CODE_COMPANION_CONFIG_DIR` env override
/// 2. `$XDG_CONFIG_HOME/code-companion`
/// 3. `~/.config/code-companion`
pub fn default_config_dir() -> Result<PathBuf, SecurityError> {
    if let Some(override_dir) = std::env::var_os(CONFIG_DIR_ENV).filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(override_dir));
    }
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(xdg).join("code-companion"));
    }
    let home = home_dir().ok_or_else(|| {
        SecurityError::TokenError("unable to determine user home directory".to_string())
    })?;
    Ok(home.join(".config").join("code-companion"))
}

/// Raw SHA-256 digest bytes helper (reused by OAuth PKCE verification).
pub fn sha256_bytes(input: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// SHA-256 hex digest helper.
pub fn sha256_hex(input: &str) -> String {
    hex::encode(sha256_bytes(input))
}

/// Constant-time byte slice equality check.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Generates `n` cryptographically random bytes encoded as lowercase hex.
pub fn random_hex(num_bytes: usize) -> Result<String, SecurityError> {
    let mut buf = vec![0u8; num_bytes];
    getrandom::fill(&mut buf)
        .map_err(|e| SecurityError::TokenError(format!("random generation failed: {e}")))?;
    Ok(hex::encode(buf))
}

/// Atomically writes JSON inside `config_dir/<filename>` with `0o700` dir and `0o600` file perms.
pub(crate) fn write_secure_json<T: Serialize>(
    config_dir: &Path,
    filename: &str,
    value: &T,
) -> Result<(), SecurityError> {
    fs::create_dir_all(config_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(config_dir, fs::Permissions::from_mode(0o700));
    }

    let json = serde_json::to_string_pretty(value)
        .map_err(|e| SecurityError::TokenError(format!("failed to serialize {filename}: {e}")))?;

    let tmp_name = format!(".{filename}.tmp.{}", random_hex(6)?);
    let tmp_path = config_dir.join(tmp_name);

    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts.open(&tmp_path)?;
    file.write_all(json.as_bytes())?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    drop(file);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))?;
    }

    fs::rename(&tmp_path, config_dir.join(filename))?;
    Ok(())
}

/// Manages SHA-256 hashed revocable bearer tokens stored in `<config_dir>/tokens.json`.
#[derive(Debug, Clone)]
pub struct TokenManager {
    config_dir: PathBuf,
    store_path: PathBuf,
}

impl TokenManager {
    /// Creates a `TokenManager` using the default config directory (`CODE_COMPANION_CONFIG_DIR`
    /// override or `~/.config/code-companion`).
    pub fn new() -> Result<Self, SecurityError> {
        let dir = default_config_dir()?;
        Self::with_config_dir(dir)
    }

    /// Creates a `TokenManager` backed by `<config_dir>/tokens.json`.
    pub fn with_config_dir(config_dir: impl Into<PathBuf>) -> Result<Self, SecurityError> {
        let dir = config_dir.into();
        let store_path = dir.join("tokens.json");
        Ok(Self {
            config_dir: dir,
            store_path,
        })
    }

    /// Returns the config directory backing this manager.
    pub fn config_dir(&self) -> &Path {
        &self.config_dir
    }

    /// Returns the path to `tokens.json`.
    pub fn store_path(&self) -> &Path {
        &self.store_path
    }

    /// Creates a new revocable token (`cc_<random>`), stores only its SHA-256 hash in
    /// `tokens.json` with `0o600` Unix permissions, and returns the raw token once.
    pub fn create_token(&self, label: &str) -> Result<CreatedToken, SecurityError> {
        self.create_token_internal(label, None, None, None)
    }

    /// Creates a short-lived revocable Bearer access token linked to an OAuth client ID.
    pub fn create_oauth_access_token(
        &self,
        oauth_client_id: &str,
        client_label: &str,
        ttl_secs: i64,
    ) -> Result<CreatedToken, SecurityError> {
        self.create_oauth_access_token_with_resource(oauth_client_id, client_label, ttl_secs, None)
    }

    /// Creates a short-lived revocable Bearer access token linked to an OAuth client ID
    /// and optionally bound to a normalized RFC 8707 `resource` URI.
    pub fn create_oauth_access_token_with_resource(
        &self,
        oauth_client_id: &str,
        client_label: &str,
        ttl_secs: i64,
        resource: Option<&str>,
    ) -> Result<CreatedToken, SecurityError> {
        if oauth_client_id.trim().is_empty() {
            return Err(SecurityError::TokenError(
                "oauth_client_id must not be empty".to_string(),
            ));
        }
        let expires_at = (Utc::now() + chrono::Duration::seconds(ttl_secs.max(1))).to_rfc3339();
        let label = format!("oauth:{}", client_label.trim());
        self.create_token_internal(
            &label,
            Some(expires_at),
            Some(oauth_client_id.trim().to_string()),
            resource.map(str::to_string),
        )
    }

    fn create_token_internal(
        &self,
        label: &str,
        expires_at: Option<String>,
        oauth_client_id: Option<String>,
        resource: Option<String>,
    ) -> Result<CreatedToken, SecurityError> {
        let trimmed_label = label.trim();
        if trimmed_label.is_empty() {
            return Err(SecurityError::TokenError(
                "token label must not be empty".to_string(),
            ));
        }

        let id = random_hex(8)?;
        let secret = random_hex(24)?;
        let raw_token = format!("cc_{secret}");
        let prefix = raw_token.chars().take(11).collect::<String>();
        let token_hash = sha256_hex(&raw_token);
        let created_at = Utc::now().to_rfc3339();

        let stored = StoredToken {
            id,
            label: trimmed_label.to_string(),
            prefix,
            token_hash,
            created_at,
            revoked_at: None,
            expires_at,
            oauth_client_id,
            resource,
            active: true,
        };
        let info = stored.to_info();

        let mut store = self.load_store()?;
        store.tokens.push(stored);
        self.save_store(&store)?;

        Ok(CreatedToken { info, raw_token })
    }

    /// Lists metadata for all tokens (active and revoked).
    pub fn list_tokens(&self) -> Result<Vec<TokenInfo>, SecurityError> {
        let store = self.load_store()?;
        Ok(store.tokens.iter().map(StoredToken::to_info).collect())
    }

    /// Revokes the token matching `id`. Returns `Ok(true)` if an active token was revoked,
    /// `Ok(false)` if not found or already revoked.
    pub fn revoke_token(&self, id: &str) -> Result<bool, SecurityError> {
        let mut store = self.load_store()?;
        let mut changed = false;
        for token in &mut store.tokens {
            if token.id == id && token.active {
                token.active = false;
                token.revoked_at = Some(Utc::now().to_rfc3339());
                changed = true;
                break;
            }
        }
        if changed {
            self.save_store(&store)?;
        }
        Ok(changed)
    }

    /// Revokes all active access tokens issued for the given OAuth `client_id`.
    /// Returns the number of tokens newly revoked.
    pub fn revoke_tokens_for_oauth_client(
        &self,
        oauth_client_id: &str,
    ) -> Result<usize, SecurityError> {
        let mut store = self.load_store()?;
        let mut revoked_count = 0usize;
        let now = Utc::now().to_rfc3339();
        for token in &mut store.tokens {
            if token.active && token.oauth_client_id.as_deref() == Some(oauth_client_id) {
                token.active = false;
                token.revoked_at = Some(now.clone());
                revoked_count += 1;
            }
        }
        if revoked_count > 0 {
            self.save_store(&store)?;
        }
        Ok(revoked_count)
    }

    /// Verifies a raw bearer token against stored SHA-256 hashes in constant time.
    /// Returns `Ok(Some(info))` if valid, active, and unexpired; `Ok(None)` otherwise.
    pub fn verify_token(&self, raw: &str) -> Result<Option<TokenInfo>, SecurityError> {
        let trimmed = raw.trim();
        if !trimmed.starts_with("cc_") || trimmed.len() < 16 {
            return Ok(None);
        }
        let candidate_hash = sha256_hex(trimmed);
        let store = self.load_store()?;

        let mut matched: Option<TokenInfo> = None;
        for token in &store.tokens {
            let eq = constant_time_eq(candidate_hash.as_bytes(), token.token_hash.as_bytes());
            if eq && token.active && !token.is_expired() {
                matched = Some(token.to_info());
            }
        }
        Ok(matched)
    }

    /// Verifies a raw bearer token and requires it to be a static (non-OAuth) owner token.
    /// Used on `/oauth/authorize` so a leaked OAuth access token cannot approve new clients.
    pub fn verify_static_token(&self, raw: &str) -> Result<Option<TokenInfo>, SecurityError> {
        Ok(self
            .verify_token(raw)?
            .filter(|info| info.oauth_client_id.is_none()))
    }

    /// Returns `true` if at least one active (non-revoked, unexpired) token exists.
    pub fn has_active_tokens(&self) -> Result<bool, SecurityError> {
        let store = self.load_store()?;
        Ok(store.tokens.iter().any(|t| t.active && !t.is_expired()))
    }

    fn load_store(&self) -> Result<TokenStore, SecurityError> {
        if !self.store_path.exists() {
            return Ok(TokenStore::default());
        }
        let content = fs::read_to_string(&self.store_path)?;
        if content.trim().is_empty() {
            return Ok(TokenStore::default());
        }
        serde_json::from_str(&content)
            .map_err(|e| SecurityError::TokenError(format!("corrupt tokens.json: {e}")))
    }

    fn save_store(&self, store: &TokenStore) -> Result<(), SecurityError> {
        write_secure_json(&self.config_dir, "tokens.json", store)
    }
}
