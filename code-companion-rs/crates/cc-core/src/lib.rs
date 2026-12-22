//! Core security layer for Code Companion.
//!
//! Provides:
//! - Strict workspace path containment and protected-path blocking (`WorkspacePolicy`)
//! - Portable binary lookup without hardcoded usernames (`find_binary`)
//! - Secret detection and redaction (`contains_secret`, `scrub_secrets`)
//! - Shell-free command governance, trusted binary lookup, hardened git argv, and scrubbed env (`commands`)
//! - Linux Landlock kernel filesystem containment (`sandbox`)
//! - Bubblewrap (`bwrap`) clean-room isolation with private network & decoy-secret tripwires (`cleanroom`)
//! - Outbound egress and SSRF validation (`validate_outbound_request`, `validate_outbound_request_with_blocked_ports`)
//! - SHA-256 hashed revocable bearer tokens (`TokenManager`)

pub mod binary;
pub mod cleanroom;
pub mod commands;
pub mod egress;
pub mod error;
pub mod policy;
pub mod sandbox;
pub mod secrets;
pub mod tokens;

pub use binary::{find_binary, home_dir, is_executable_file};
pub use cleanroom::{
    snapshot_text_digests, CanaryEntry, CleanRoomOptions, CleanRoomSession, TripwireHit,
};
pub use commands::{
    build_scrubbed_env, harden_git_argv, resolve_trusted_command_binary,
    validate_and_split_command, BOUNDED_COMMANDS, INTERPRETER_COMMANDS, READ_ONLY_GIT_SUBCOMMANDS,
    TEST_RUNNER_COMMANDS,
};
pub use egress::{
    resolve_and_validate_outbound_request, validate_ip_address, validate_outbound_request,
    validate_outbound_request_with_blocked_ports, ValidatedOutboundTarget, BLOCKED_EXFIL_DOMAINS,
    BLOCKED_METADATA_HOSTS, SENSITIVE_OUTBOUND_HEADERS,
};
pub use error::SecurityError;
pub use policy::{
    canonicalize_with_existing_ancestor, is_protected_path, is_protected_secret_filename,
    normalize_lexical, protected_secret_filename_reason, PermissionProfile, ToolProfile,
    WorkspacePolicy, ALLOWED_ENV_TEMPLATES, CODING_TOOLS, FULL_TOOLS, MINIMAL_TOOLS,
    PROTECTED_DIR_NAMES,
};
pub use sandbox::{apply_landlock_sandbox, landlock_abi_version, PreparedLandlockSandbox};
pub use secrets::{contains_secret, scrub_secrets};
pub use tokens::{default_config_dir, CreatedToken, TokenInfo, TokenManager, CONFIG_DIR_ENV};

#[cfg(test)]
pub(crate) static TEST_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
