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
//! - SHA-256 hashed OAuth 2.1 confidential clients and refresh tokens (`OAuthClientManager`)

pub mod binary;
pub mod cleanroom;
pub mod commands;
pub mod egress;
pub mod error;
#[cfg(any(target_os = "macos", all(test, target_os = "linux")))]
pub mod git_snapshot;
pub mod oauth;
pub mod policy;
pub mod sandbox;
pub mod secrets;
pub mod tokens;

pub use binary::{
    default_system_path, find_binary, home_dir, is_executable_file, null_device_path,
    path_list_separator,
};
pub use cleanroom::{
    snapshot_text_digests, CanaryEntry, CleanRoomOptions, CleanRoomSession, TripwireHit,
};
pub use commands::{
    build_scrubbed_env, detect_goroot, harden_git_argv, resolve_trusted_command_binary,
    validate_and_split_command, BOUNDED_COMMANDS, INTERPRETER_COMMANDS, READ_ONLY_GIT_SUBCOMMANDS,
    TEST_RUNNER_COMMANDS,
};
pub use egress::{
    resolve_and_validate_outbound_request, validate_ip_address, validate_outbound_request,
    validate_outbound_request_with_blocked_ports, ValidatedOutboundTarget, BLOCKED_EXFIL_DOMAINS,
    BLOCKED_METADATA_HOSTS, SENSITIVE_OUTBOUND_HEADERS,
};
pub use error::SecurityError;
pub use oauth::{
    append_query_params, is_loopback_origin, normalize_origin, parse_form_urlencoded,
    percent_decode_strict, redirect_uri_matches, url_host_entries, validate_public_url,
    validate_redirect_uri, validate_resource_param, CreatedDcrClient, CreatedOAuthClient,
    OAuthClientInfo, OAuthClientManager, RefreshRotation, MAX_DCR_CLIENTS,
};
pub use policy::{
    canonicalize_with_existing_ancestor, is_protected_path, is_protected_secret_filename,
    normalize_lexical, protected_secret_filename_reason, strip_windows_verbatim_prefix,
    strip_windows_verbatim_str, PermissionProfile, ToolProfile, WorkspacePolicy,
    ALLOWED_ENV_TEMPLATES, CODING_TOOLS, FULL_TOOLS, MINIMAL_TOOLS, PROTECTED_DIR_NAMES,
};
pub use sandbox::{apply_landlock_sandbox, landlock_abi_version, PreparedLandlockSandbox};
pub use secrets::{contains_secret, scrub_secrets};
pub use tokens::{
    constant_time_eq, default_config_dir, random_hex, sha256_bytes, sha256_hex, CreatedToken,
    TokenInfo, TokenManager, CONFIG_DIR_ENV,
};

#[cfg(test)]
pub(crate) static TEST_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
