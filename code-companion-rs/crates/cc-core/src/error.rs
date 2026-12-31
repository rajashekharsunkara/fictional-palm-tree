//! Core error types for `cc-core`.

use thiserror::Error;

use crate::policy::PermissionProfile;

/// Errors returned by `cc-core` security checks, command validation, egress filtering, and token management.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SecurityError {
    /// A path resolved outside the workspace root and explicit allowed roots.
    #[error("path '{path}' escapes allowed workspace roots: {roots:?}")]
    PathOutsideWorkspace { path: String, roots: Vec<String> },

    /// A path matched a protected secret/config/internal location.
    #[error("access to protected path '{path}' is blocked: {reason}")]
    ProtectedPath { path: String, reason: String },

    /// A path string was empty, malformed, contained NUL bytes, or hit a symlink loop.
    #[error("invalid path '{path}': {reason}")]
    InvalidPath { path: String, reason: String },

    /// A command string was empty or whitespace-only.
    #[error("command must not be empty")]
    EmptyCommand,

    /// `shlex` failed to tokenize the command string (e.g., unmatched quotes).
    #[error("failed to parse command: {0}")]
    CommandParseError(String),

    /// A shell control/redirection operator was detected outside quotes.
    #[error("shell operator '{0}' is not allowed; commands execute without a shell")]
    ShellOperatorRejected(String),

    /// A command executable or flag is not allowed by policy.
    #[error("command '{command}' is not allowed: {reason}")]
    CommandNotAllowed { command: String, reason: String },

    /// An interpreter or mutating git command requires explicit escalation or the `full` profile.
    #[error("command '{command}' requires escalation (--allow-interpreters or --profile full): {reason}")]
    CommandRequiresEscalation { command: String, reason: String },

    /// The active permission profile does not permit the requested action.
    #[error("permission denied for '{action}' under profile '{profile}'")]
    PermissionDenied {
        action: String,
        profile: PermissionProfile,
    },

    /// An outbound HTTP/HTTPS request was blocked by SSRF or domain policy.
    #[error("outbound request to '{url}' blocked: {reason}")]
    EgressBlocked { url: String, reason: String },

    /// A sensitive outbound HTTP header was rejected.
    #[error("sensitive outbound header '{header}' is blocked")]
    SensitiveHeaderBlocked { header: String },

    /// Secret-shaped content was detected in an outbound URL or header.
    #[error("secret detected in outbound request: {kinds:?}")]
    SecretDetectedInOutbound { kinds: Vec<String> },

    /// Token storage, creation, revocation, or verification failed.
    #[error("token error: {0}")]
    TokenError(String),

    /// Underlying filesystem error.
    #[error("io error: {0}")]
    Io(String),
}

impl From<std::io::Error> for SecurityError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err.to_string())
    }
}

/// Proof supplied by the filesystem backend when a change was published
/// before a later step failed. A missing after digest means a known removal.
/// Never infer publication by sampling the path after a generic I/O failure.
#[derive(Debug, Clone, Error)]
#[error("File changed but finalization failed ({reason}). Inspect the file and undo history before retrying.")]
pub struct PublishedChange {
    pub before_sha256: String,
    pub after_sha256: Option<String>,
    pub reason: String,
}

impl PublishedChange {
    pub fn from_io(error: &std::io::Error) -> Option<Self> {
        error.get_ref()?.downcast_ref::<Self>().cloned()
    }
}
