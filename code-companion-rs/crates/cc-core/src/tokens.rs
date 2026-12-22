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
    /// Whether the token is currently active.
    pub active: bool,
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
            active: self.active,
        }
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

/// SHA-256 hex digest helper.
fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

/// Constant-time byte slice equality check.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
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
fn random_hex(num_bytes: usize) -> Result<String, SecurityError> {
    let mut buf = vec![0u8; num_bytes];
    getrandom::fill(&mut buf)
        .map_err(|e| SecurityError::TokenError(format!("random generation failed: {e}")))?;
    Ok(hex::encode(buf))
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

    /// Verifies a raw bearer token against stored SHA-256 hashes in constant time.
    /// Returns `Ok(Some(info))` if valid and active, `Ok(None)` otherwise.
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
            if eq && token.active {
                matched = Some(token.to_info());
            }
        }
        Ok(matched)
    }

    /// Returns `true` if at least one active (non-revoked) token exists.
    pub fn has_active_tokens(&self) -> Result<bool, SecurityError> {
        let store = self.load_store()?;
        Ok(store.tokens.iter().any(|t| t.active))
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
        fs::create_dir_all(&self.config_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&self.config_dir, fs::Permissions::from_mode(0o700));
        }

        let json = serde_json::to_string_pretty(store)
            .map_err(|e| SecurityError::TokenError(format!("failed to serialize tokens: {e}")))?;

        let tmp_name = format!(".tokens.json.tmp.{}", random_hex(6)?);
        let tmp_path = self.config_dir.join(tmp_name);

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

        fs::rename(&tmp_path, &self.store_path)?;
        Ok(())
    }
}
