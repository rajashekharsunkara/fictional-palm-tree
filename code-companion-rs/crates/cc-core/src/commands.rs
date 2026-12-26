//! Shell-free command validation, governance tiers, hardened git argv, and scrubbed subprocess env.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::binary::{
    default_system_path, find_binary, home_dir, is_executable_file, null_device_path,
};
use crate::error::SecurityError;
use crate::policy::{canonicalize_with_existing_ancestor, PermissionProfile, WorkspacePolicy};
use crate::secrets::contains_secret;

/// Maximum bytes read in-process from `.git/config` when extracting `[user]` identity only.
const MAX_GIT_CONFIG_BYTES: u64 = 64 * 1024;
/// Maximum byte length accepted for extracted `user.name` / `user.email`.
const MAX_GIT_IDENTITY_LEN: usize = 256;

/// Bounded commands allowed without interpreter escalation (subject to `PermissionProfile`).
///
/// NOTE: `pytest` is intentionally NOT in `BOUNDED_COMMANDS` because it executes arbitrary
/// Python test code; it lives in `TEST_RUNNER_COMMANDS` and requires `profile.can_run_tests()`.
pub const BOUNDED_COMMANDS: &[&str] = &["ruff", "ls", "cat", "echo"];

/// Code-executing test runners gated behind `profile.can_run_tests()` (`edit-test` / `full`).
pub const TEST_RUNNER_COMMANDS: &[&str] = &["pytest", "cargo test", "npm test", "npm t", "go test"];

/// Read-only `git` subcommands allowed in bounded mode.
pub const READ_ONLY_GIT_SUBCOMMANDS: &[&str] =
    &["status", "diff", "log", "show", "branch", "rev-parse"];

/// Interpreter / toolchain commands gated behind `allow_interpreters || profile == Full`.
pub const INTERPRETER_COMMANDS: &[&str] =
    &["python", "python3", "node", "npm", "cargo", "go", "uv"];

/// Safe baseline environment variables allowed to pass through into subprocesses.
const SAFE_BASELINE_ENV_VARS: &[&str] = &[
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TERM",
    "TZ",
    "USER",
    "LOGNAME",
    "COLORTERM",
    "NO_COLOR",
    "CI",
    "RUST_BACKTRACE",
    "VIRTUAL_ENV",
    "PYTHONDONTWRITEBYTECODE",
    "PYTHONUNBUFFERED",
];

/// Forbidden env var prefixes (belt-and-suspenders alongside allowlist).
const STRIPPED_ENV_PREFIXES: &[&str] = &[
    "AWS_",
    "OPENAI_",
    "ANTHROPIC_",
    "GEMINI_",
    "GOOGLE_",
    "GITHUB_",
    "GH_",
    "GITLAB_",
    "FIREBASE_",
    "STRIPE_",
    "SLACK_",
    "AZURE_",
    "GCP_",
    "SUPABASE_",
    "VERCEL_",
    "CLOUDFLARE_",
    "HF_",
    "HUGGINGFACE_",
];

/// Forbidden env var suffixes (belt-and-suspenders alongside allowlist).
const STRIPPED_ENV_SUFFIXES: &[&str] = &[
    "_KEY",
    "_TOKEN",
    "_SECRET",
    "_PASSWORD",
    "_PASSWD",
    "_CREDENTIAL",
    "_CREDENTIALS",
    "_PRIVATE_KEY",
    "_API_KEY",
];

/// Forbidden exact env var names.
const STRIPPED_ENV_EXACT: &[&str] = &[
    "DATABASE_URL",
    "REDIS_URL",
    "MONGO_URI",
    "MONGODB_URI",
    "NPM_TOKEN",
    "PYPI_TOKEN",
    "CARGO_REGISTRY_TOKEN",
    "SSH_AUTH_SOCK",
    "GPG_AGENT_INFO",
    "NETRC",
    "KUBECONFIG",
];

/// Returns `true` if `argv` invokes `git` (bare `"git"` or a path ending in `/git` or `\git`).
fn is_git_argv0(argv0: &str) -> bool {
    argv0 == "git" || argv0.ends_with("/git") || argv0.ends_with("\\git")
}

/// Finds the index of the git subcommand inside `args` (the slice after `argv[0]`).
fn find_git_subcommand_index(args: &[String]) -> Option<usize> {
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            return None;
        }
        if matches!(
            arg,
            "-C" | "-c" | "--git-dir" | "--work-tree" | "--namespace" | "--exec-path" | "--config-env"
        ) {
            i += 2;
            continue;
        }
        if arg.starts_with('-') {
            i += 1;
            continue;
        }
        return Some(i);
    }
    None
}

/// Prepends hardening `-c` overrides whenever `argv[0]` is `git` (bare or path ending in `/git`),
/// and injects `--no-ext-diff --no-textconv` for `diff`/`show`/`log` subcommands so a malicious
/// `.git/config` `diff.external` or `textconv` helper can never execute.
pub fn harden_git_argv(argv: &[String]) -> Vec<String> {
    let Some(first) = argv.first() else {
        return Vec::new();
    };
    if !is_git_argv0(first) {
        return argv.to_vec();
    }
    let rest = &argv[1..];
    let sub_idx = find_git_subcommand_index(rest);
    let inject_no_ext_diff = sub_idx
        .and_then(|idx| rest.get(idx))
        .map(|s| matches!(s.as_str(), "diff" | "show" | "log"))
        .unwrap_or(false);

    // NOTE: `diff.external` is intentionally NOT overridden with `-c diff.external=` because Git
    // attempts to execute an empty path and exits 128; instead, `--no-ext-diff --no-textconv` are
    // injected after `diff`/`show`/`log` subcommands.
    let hooks_path_arg = format!("core.hooksPath={}", null_device_path());
    let mut out = Vec::with_capacity(argv.len() + 10);
    out.push(first.clone());
    for flag in [
        "-c",
        "core.fsmonitor=false",
        "-c",
        hooks_path_arg.as_str(),
        "-c",
        "core.pager=cat",
        "-c",
        "protocol.file.allow=never",
    ] {
        out.push(flag.to_string());
    }
    for (idx, arg) in rest.iter().enumerate() {
        out.push(arg.clone());
        if inject_no_ext_diff && Some(idx) == sub_idx {
            out.push("--no-ext-diff".to_string());
            out.push("--no-textconv".to_string());
        }
    }
    out
}

/// Resolves a bare command executable ONLY from trusted system/toolchain `PATH` directories
/// outside `policy.all_roots()` (never executing scripts or binaries planted in a workspace).
///
/// NOTE: For multi-call symlinks such as `~/.cargo/bin/cargo -> rustup`, the canonical target is
/// verified to lie outside `policy.all_roots()`, while the original symlink path is returned so
/// `argv[0]` dispatch still works.
pub fn resolve_trusted_command_binary(
    program: &str,
    policy: &WorkspacePolicy,
) -> Result<PathBuf, SecurityError> {
    let trimmed = program.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err(SecurityError::CommandNotAllowed {
            command: program.to_string(),
            reason: "command executable must not be empty or contain NUL bytes".to_string(),
        });
    }
    if trimmed.contains('/') || trimmed.contains('\\') {
        return Err(SecurityError::CommandNotAllowed {
            command: program.to_string(),
            reason: "command executable must be a bare name without path separators".to_string(),
        });
    }

    let roots = policy.all_roots();
    let mut candidate_dirs: Vec<PathBuf> = Vec::new();

    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            if dir.is_absolute() && !candidate_dirs.contains(&dir) {
                candidate_dirs.push(dir);
            }
        }
    }
    if let Some(home) = home_dir() {
        for extra in [home.join(".local").join("bin"), home.join(".cargo").join("bin")] {
            if extra.is_absolute() && !candidate_dirs.contains(&extra) {
                candidate_dirs.push(extra);
            }
        }
    }

    for dir in candidate_dirs {
        let Ok(canon_dir) = canonicalize_with_existing_ancestor(&dir, 0) else {
            continue;
        };
        if roots.iter().any(|root| canon_dir.starts_with(root)) {
            continue;
        }
        #[cfg(not(windows))]
        let candidates = [dir.join(trimmed)];
        #[cfg(windows)]
        let candidates = [
            dir.join(trimmed),
            dir.join(format!("{trimmed}.exe")),
            dir.join(format!("{trimmed}.cmd")),
            dir.join(format!("{trimmed}.bat")),
        ];
        for candidate in candidates {
            if !is_executable_file(&candidate) {
                continue;
            }
            // Verify symlink target (if any) also resolves outside all workspace roots.
            let Ok(canon_bin) = canonicalize_with_existing_ancestor(&candidate, 0) else {
                continue;
            };
            if roots.iter().any(|root| canon_bin.starts_with(root)) {
                continue;
            }
            return Ok(candidate);
        }
    }

    Err(SecurityError::CommandNotAllowed {
        command: program.to_string(),
        reason: "executable not found in trusted system/toolchain directories outside workspace"
            .to_string(),
    })
}

/// Scans `cmd` for unquoted shell control/redirection operators (`||`, `&&`, `>>`, `2>`, `|`, `;`,
/// `>`, `<`, `&`). Quoted literals like `echo "a | b"` are permitted.
fn find_unquoted_shell_operator(cmd: &str) -> Option<&'static str> {
    let bytes = cmd.as_bytes();
    let mut i = 0;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    while i < bytes.len() {
        let b = bytes[i];
        if escaped {
            escaped = false;
            i += 1;
            continue;
        }
        if !in_single && b == b'\\' {
            escaped = true;
            i += 1;
            continue;
        }
        if !in_double && b == b'\'' {
            in_single = !in_single;
            i += 1;
            continue;
        }
        if !in_single && b == b'"' {
            in_double = !in_double;
            i += 1;
            continue;
        }

        if !in_single && !in_double {
            if i + 1 < bytes.len() {
                match (b, bytes[i + 1]) {
                    (b'|', b'|') => return Some("||"),
                    (b'&', b'&') => return Some("&&"),
                    (b'>', b'>') => return Some(">>"),
                    (b'2', b'>') => return Some("2>"),
                    _ => {}
                }
            }
            match b {
                b'|' => return Some("|"),
                b';' => return Some(";"),
                b'>' => return Some(">"),
                b'<' => return Some("<"),
                b'&' => return Some("&"),
                _ => {}
            }
        }
        i += 1;
    }

    None
}

/// Validates and splits a command string into argv using `shlex` (never invoking `sh -c`).
///
/// Enforces:
/// - Bare command executable names only (`./ls`, `bin/ls`, `/tmp/ls` are rejected).
/// - Rejection of unquoted shell operators (`|`, `||`, `&&`, `;`, `>`, `>>`, `<`, `2>`, `&`).
/// - Tiered command allowlisting:
///   - `BOUNDED_COMMANDS`: `ruff`, `ls`, `cat`, `echo`, and read-only `git` subcommands
///     (`status`, `diff`, `log`, `show`, `branch`, `rev-parse`).
///   - `TEST_RUNNER_COMMANDS`: `pytest`, `cargo test`, `npm test`/`npm t`, `go test`
///     (requires `profile.can_run_tests()`).
///   - `INTERPRETER_COMMANDS`: `python`, `python3`, `node`, non-test `npm`/`cargo`/`go`,
///     mutating `git`, `uv`, gated behind `allow_interpreters || profile == PermissionProfile::Full`.
///   - Mutating `git` is NEVER allowed when `!profile.can_write()`.
/// - Validation of path-like arguments (and `<rev>:<path>` git specs) through
///   `policy.resolve_safe_path(arg, false)`.
pub fn validate_and_split_command(
    cmd: &str,
    policy: &WorkspacePolicy,
    profile: PermissionProfile,
    allow_interpreters: bool,
) -> Result<Vec<String>, SecurityError> {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return Err(SecurityError::EmptyCommand);
    }

    if let Some(op) = find_unquoted_shell_operator(trimmed) {
        return Err(SecurityError::ShellOperatorRejected(op.to_string()));
    }

    let argv = shlex::split(trimmed)
        .ok_or_else(|| SecurityError::CommandParseError("unmatched quotes or escape".to_string()))?;

    if argv.is_empty() {
        return Err(SecurityError::EmptyCommand);
    }

    let raw_program = &argv[0];
    if raw_program.contains('/') || raw_program.contains('\\') {
        return Err(SecurityError::CommandNotAllowed {
            command: raw_program.clone(),
            reason: "command executable must be a bare name without path separators".to_string(),
        });
    }

    let program = raw_program.as_str();
    let escalated = allow_interpreters || profile == PermissionProfile::Full;

    if program == "git" {
        validate_git_command(&argv, policy, profile, escalated)?;
        return Ok(argv);
    }

    if program == "pytest" {
        if !profile.can_run_tests() {
            return Err(SecurityError::PermissionDenied {
                action: program.to_string(),
                profile,
            });
        }
        validate_pytest_args(&argv[1..], policy)?;
        return Ok(argv);
    }

    if program == "cargo" {
        validate_cargo_command(&argv[1..], policy, profile, escalated)?;
        return Ok(argv);
    }

    if program == "npm" {
        validate_npm_command(&argv[1..], policy, profile, escalated)?;
        return Ok(argv);
    }

    if program == "go" {
        validate_go_command(&argv[1..], policy, profile, escalated)?;
        return Ok(argv);
    }

    if BOUNDED_COMMANDS.contains(&program) {
        validate_bounded_command(program, &argv[1..], policy, profile)?;
        return Ok(argv);
    }

    if INTERPRETER_COMMANDS.contains(&program) {
        if !escalated {
            return Err(SecurityError::CommandRequiresEscalation {
                command: program.to_string(),
                reason: "interpreter/toolchain command is restricted by default".to_string(),
            });
        }
        validate_path_like_args(program, &argv[1..], policy)?;
        return Ok(argv);
    }

    Err(SecurityError::CommandNotAllowed {
        command: program.to_string(),
        reason: "command is not in BOUNDED_COMMANDS, TEST_RUNNER_COMMANDS, or INTERPRETER_COMMANDS"
            .to_string(),
    })
}

fn validate_cargo_command(
    args: &[String],
    policy: &WorkspacePolicy,
    profile: PermissionProfile,
    escalated: bool,
) -> Result<(), SecurityError> {
    let mut idx = 0;
    let mut subcommand: Option<&str> = None;
    let mut dangerous_leading_flag: Option<&str> = None;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--" {
            break;
        }
        if matches!(
            arg,
            "-q" | "--quiet" | "-v" | "-vv" | "--verbose" | "--offline" | "--locked" | "--frozen"
        ) {
            idx += 1;
            continue;
        }
        if arg == "--color" {
            idx += 2;
            continue;
        }
        if arg.starts_with("--color=") {
            idx += 1;
            continue;
        }
        if arg == "--manifest-path" {
            let Some(val) = args.get(idx + 1) else {
                return Err(SecurityError::CommandParseError(
                    "cargo --manifest-path requires a path argument".to_string(),
                ));
            };
            policy.resolve_safe_path(val, false)?;
            idx += 2;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--manifest-path=") {
            policy.resolve_safe_path(val, false)?;
            idx += 1;
            continue;
        }
        if arg.starts_with('+') || arg.starts_with('-') {
            dangerous_leading_flag = Some(arg);
            if matches!(arg, "--config" | "-Z" | "--target-dir" | "-C") {
                idx += 2;
            } else {
                idx += 1;
            }
            continue;
        }
        subcommand = Some(arg);
        idx += 1;
        break;
    }

    if subcommand == Some("test") && dangerous_leading_flag.is_none() {
        if !profile.can_run_tests() && !escalated {
            return Err(SecurityError::PermissionDenied {
                action: "cargo test".to_string(),
                profile,
            });
        }
        validate_cargo_test_args(&args[idx..], policy, escalated)?;
        return Ok(());
    }

    if !escalated {
        let cmd_label = match (dangerous_leading_flag, subcommand) {
            (Some(flag), _) => format!("cargo {flag}"),
            (None, Some(sub)) => format!("cargo {sub}"),
            (None, None) => "cargo".to_string(),
        };
        return Err(SecurityError::CommandRequiresEscalation {
            command: cmd_label,
            reason: "only 'cargo test' is allowed without interpreter escalation".to_string(),
        });
    }

    validate_cargo_path_args(args, policy)?;
    Ok(())
}

fn validate_cargo_path_args(args: &[String], policy: &WorkspacePolicy) -> Result<(), SecurityError> {
    let mut expect_path = false;
    for arg in args {
        if expect_path {
            expect_path = false;
            policy.resolve_safe_path(arg, false)?;
            continue;
        }
        if matches!(arg.as_str(), "--manifest-path" | "--target-dir" | "--path") {
            expect_path = true;
            continue;
        }
        if let Some(val) = flag_path_value(arg) {
            policy.resolve_safe_path(val, false)?;
            continue;
        }
        if is_explicit_path_arg(arg) {
            policy.resolve_safe_path(arg, false)?;
        }
    }
    Ok(())
}

fn validate_cargo_test_args(
    args: &[String],
    policy: &WorkspacePolicy,
    escalated: bool,
) -> Result<(), SecurityError> {
    let mut expect_path = false;
    let mut after_double_dash = false;
    for arg in args {
        if expect_path {
            expect_path = false;
            policy.resolve_safe_path(arg, false)?;
            continue;
        }
        if arg == "--" && !after_double_dash {
            after_double_dash = true;
            continue;
        }
        if !after_double_dash
            && !escalated
            && (arg == "--config"
                || arg.starts_with("--config=")
                || arg == "-Z"
                || arg.starts_with("-Z"))
        {
            return Err(SecurityError::CommandRequiresEscalation {
                command: format!("cargo test {arg}"),
                reason: "cargo override flag is restricted without interpreter escalation"
                    .to_string(),
            });
        }
        if !after_double_dash
            && matches!(arg.as_str(), "--manifest-path" | "--target-dir" | "--path")
        {
            expect_path = true;
            continue;
        }
        if let Some(val) = flag_path_value(arg) {
            policy.resolve_safe_path(val, false)?;
            continue;
        }
        if is_explicit_path_arg(arg) {
            policy.resolve_safe_path(arg, false)?;
        }
    }
    Ok(())
}

fn validate_npm_command(
    args: &[String],
    policy: &WorkspacePolicy,
    profile: PermissionProfile,
    escalated: bool,
) -> Result<(), SecurityError> {
    let mut idx = 0;
    let mut subcommand: Option<&str> = None;
    let mut dangerous_leading_flag: Option<&str> = None;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--" {
            break;
        }
        if matches!(
            arg,
            "--silent" | "-s" | "--quiet" | "-q" | "--no-audit" | "--no-fund"
        ) || arg.starts_with("--color=")
            || arg.starts_with("--loglevel=")
        {
            idx += 1;
            continue;
        }
        if matches!(arg, "--prefix" | "-C" | "--cwd") {
            let Some(val) = args.get(idx + 1) else {
                return Err(SecurityError::CommandParseError(format!(
                    "npm {arg} requires a path argument"
                )));
            };
            policy.resolve_safe_path(val, false)?;
            idx += 2;
            continue;
        }
        if let Some(val) = arg
            .strip_prefix("--prefix=")
            .or_else(|| arg.strip_prefix("--cwd="))
        {
            policy.resolve_safe_path(val, false)?;
            idx += 1;
            continue;
        }
        if arg.starts_with('-') {
            dangerous_leading_flag = Some(arg);
            if matches!(
                arg,
                "--userconfig" | "--globalconfig" | "--script-shell" | "--cache" | "--registry"
            ) {
                idx += 2;
            } else {
                idx += 1;
            }
            continue;
        }
        subcommand = Some(arg);
        idx += 1;
        break;
    }

    if let Some(sub @ ("test" | "t")) = subcommand.filter(|_| dangerous_leading_flag.is_none()) {
        if !profile.can_run_tests() && !escalated {
            return Err(SecurityError::PermissionDenied {
                action: format!("npm {sub}"),
                profile,
            });
        }
        validate_npm_test_args(&args[idx..], policy, escalated)?;
        return Ok(());
    }

    if !escalated {
        let cmd_label = match (dangerous_leading_flag, subcommand) {
            (Some(flag), _) => format!("npm {flag}"),
            (None, Some(sub)) => format!("npm {sub}"),
            (None, None) => "npm".to_string(),
        };
        return Err(SecurityError::CommandRequiresEscalation {
            command: cmd_label,
            reason: "only 'npm test' / 'npm t' is allowed without interpreter escalation"
                .to_string(),
        });
    }

    validate_path_like_args("npm", args, policy)?;
    Ok(())
}

fn validate_npm_test_args(
    args: &[String],
    policy: &WorkspacePolicy,
    escalated: bool,
) -> Result<(), SecurityError> {
    let mut expect_path = false;
    let mut after_double_dash = false;
    for arg in args {
        if expect_path {
            expect_path = false;
            policy.resolve_safe_path(arg, false)?;
            continue;
        }
        if arg == "--" && !after_double_dash {
            after_double_dash = true;
            continue;
        }
        if !after_double_dash
            && !escalated
            && (matches!(
                arg.as_str(),
                "--global"
                    | "-g"
                    | "--script-shell"
                    | "--userconfig"
                    | "--globalconfig"
                    | "--node-options"
                    | "--registry"
            ) || arg.starts_with("--script-shell=")
                || arg.starts_with("--userconfig=")
                || arg.starts_with("--globalconfig=")
                || arg.starts_with("--node-options=")
                || arg.starts_with("--registry="))
        {
            return Err(SecurityError::CommandRequiresEscalation {
                command: format!("npm test {arg}"),
                reason: "npm override flag is restricted without interpreter escalation"
                    .to_string(),
            });
        }
        if !after_double_dash
            && matches!(
                arg.as_str(),
                "--prefix" | "-C" | "--cwd" | "--workspace" | "-w" | "--cache"
            )
        {
            expect_path = true;
            continue;
        }
        if let Some(val) = flag_path_value(arg) {
            policy.resolve_safe_path(val, false)?;
            continue;
        }
        if is_explicit_path_arg(arg) {
            policy.resolve_safe_path(arg, false)?;
        }
    }
    Ok(())
}

fn validate_go_command(
    args: &[String],
    policy: &WorkspacePolicy,
    profile: PermissionProfile,
    escalated: bool,
) -> Result<(), SecurityError> {
    let mut idx = 0;
    let mut subcommand: Option<&str> = None;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "-C" {
            let Some(val) = args.get(idx + 1) else {
                return Err(SecurityError::CommandParseError(
                    "go -C requires a directory argument".to_string(),
                ));
            };
            policy.resolve_safe_path(val, false)?;
            idx += 2;
            continue;
        }
        if let Some(val) = arg.strip_prefix("-C=") {
            policy.resolve_safe_path(val, false)?;
            idx += 1;
            continue;
        }
        if arg.starts_with('-') {
            break;
        }
        subcommand = Some(arg);
        idx += 1;
        break;
    }

    if subcommand == Some("test") {
        if !profile.can_run_tests() && !escalated {
            return Err(SecurityError::PermissionDenied {
                action: "go test".to_string(),
                profile,
            });
        }
        validate_go_test_args(&args[idx..], policy, escalated)?;
        return Ok(());
    }

    if !escalated {
        let cmd_label = match subcommand {
            Some(sub) => format!("go {sub}"),
            None => "go".to_string(),
        };
        return Err(SecurityError::CommandRequiresEscalation {
            command: cmd_label,
            reason: "only 'go test' is allowed without interpreter escalation".to_string(),
        });
    }

    validate_path_like_args("go", args, policy)?;
    Ok(())
}

fn validate_go_test_args(
    args: &[String],
    policy: &WorkspacePolicy,
    escalated: bool,
) -> Result<(), SecurityError> {
    let mut expect_path = false;
    let mut skip_value = false;
    let mut after_double_dash = false;

    for arg in args {
        if expect_path {
            expect_path = false;
            policy.resolve_safe_path(arg, false)?;
            continue;
        }
        if skip_value {
            skip_value = false;
            continue;
        }
        if arg == "--" && !after_double_dash {
            after_double_dash = true;
            continue;
        }
        if !after_double_dash
            && arg.starts_with('-')
        {
            let stripped = arg.strip_prefix("--").or_else(|| arg.strip_prefix('-')).unwrap_or(arg);
            let (flag_name, inline_val) = match stripped.split_once('=') {
                Some((f, v)) => (f, Some(v)),
                None => (stripped, None),
            };

            if !escalated
                && matches!(
                    flag_name,
                    "exec" | "toolexec" | "overlay" | "ldflags" | "gcflags" | "asmflags"
                )
            {
                return Err(SecurityError::CommandRequiresEscalation {
                    command: format!("go test -{flag_name}"),
                    reason: "go compiler/execution override flag is restricted without interpreter escalation"
                        .to_string(),
                });
            }

            if matches!(
                flag_name,
                "modfile"
                    | "C"
                    | "o"
                    | "coverprofile"
                    | "cpuprofile"
                    | "memprofile"
                    | "blockprofile"
                    | "mutexprofile"
                    | "trace"
                    | "outputdir"
            ) {
                if let Some(val) = inline_val {
                    policy.resolve_safe_path(val, false)?;
                } else {
                    expect_path = true;
                }
                continue;
            }

            if matches!(
                flag_name,
                "run"
                    | "bench"
                    | "skip"
                    | "fuzz"
                    | "timeout"
                    | "count"
                    | "parallel"
                    | "tags"
                    | "cpu"
                    | "fuzztime"
                    | "benchtime"
                    | "list"
                    | "vet"
                    | "mod"
            ) {
                if inline_val.is_none() {
                    skip_value = true;
                }
                continue;
            }
        }

        if let Some(val) = flag_path_value(arg) {
            policy.resolve_safe_path(val, false)?;
            continue;
        }
        if let Some(prefix) = arg.strip_suffix("/...") {
            if !prefix.is_empty() {
                policy.resolve_safe_path(prefix, false)?;
            }
            continue;
        }
        if is_explicit_path_arg(arg) {
            policy.resolve_safe_path(arg, false)?;
        }
    }
    Ok(())
}

fn validate_pytest_args(args: &[String], policy: &WorkspacePolicy) -> Result<(), SecurityError> {
    let mut expect_path = false;
    let mut skip_value = false;
    for arg in args {
        if expect_path {
            expect_path = false;
            policy.resolve_safe_path(arg, false)?;
            continue;
        }
        if skip_value {
            skip_value = false;
            continue;
        }
        if matches!(
            arg.as_str(),
            "-c" | "--rootdir"
                | "--override-ini"
                | "--cache-dir"
                | "--basetemp"
                | "--junitxml"
                | "--junit-xml"
                | "--log-file"
        ) {
            expect_path = true;
            continue;
        }
        if matches!(
            arg.as_str(),
            "-k" | "-m" | "-o" | "-W" | "--maxfail" | "--tb" | "--color"
        ) {
            skip_value = true;
            continue;
        }
        if let Some(val) = flag_path_value(arg) {
            policy.resolve_safe_path(val, false)?;
        } else if !arg.starts_with('-') {
            // Support pytest node IDs like `tests/test_a.py::test_fn`
            let path_part = arg.split("::").next().unwrap_or(arg);
            if !path_part.is_empty() {
                policy.resolve_safe_path(path_part, false)?;
            }
        }
    }
    Ok(())
}

fn is_ruff_value_flag(flag: &str) -> bool {
    matches!(
        flag,
        "--select"
            | "--ignore"
            | "--extend-select"
            | "--extend-ignore"
            | "--output-format"
            | "--target-version"
            | "--line-length"
            | "--exclude"
            | "--extend-exclude"
            | "--per-file-ignores"
            | "--extend-per-file-ignores"
            | "--range"
            | "--stdin-filename"
            | "--extension"
    )
}

fn is_ruff_path_flag(flag: &str) -> bool {
    matches!(flag, "--config" | "--output-file" | "--cache-dir")
}

fn validate_ruff_args(
    args: &[String],
    policy: &WorkspacePolicy,
    profile: PermissionProfile,
) -> Result<(), SecurityError> {
    // First pass: locate the subcommand regardless of leading flags (e.g., `ruff -q format app.py`),
    // and collect mutating flags anywhere in argv.
    let mut subcommand: Option<&str> = None;
    let mut subcommand_idx: Option<usize> = None;
    let mut has_check_or_diff = false;
    let mut has_mutating_flag = false;

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if arg == "--check" || arg == "--diff" {
            has_check_or_diff = true;
            i += 1;
            continue;
        }
        if matches!(arg, "--fix" | "--fix-only" | "--unsafe-fixes" | "--add-noqa")
            || arg.starts_with("--fix=")
            || arg.starts_with("--fix-only=")
            || arg.starts_with("--unsafe-fixes=")
            || arg.starts_with("--add-noqa=")
        {
            has_mutating_flag = true;
            i += 1;
            continue;
        }
        if is_ruff_path_flag(arg) || is_ruff_value_flag(arg) {
            i += 2;
            continue;
        }
        if arg.starts_with('-') {
            i += 1;
            continue;
        }
        if subcommand.is_none() {
            subcommand = Some(arg);
            subcommand_idx = Some(i);
        }
        i += 1;
    }

    if subcommand == Some("clean") {
        return Err(SecurityError::CommandNotAllowed {
            command: "ruff clean".to_string(),
            reason: "ruff clean is not permitted".to_string(),
        });
    }

    let is_mutating_format = subcommand == Some("format") && !has_check_or_diff;
    if (is_mutating_format || has_mutating_flag) && !profile.can_write() {
        return Err(SecurityError::PermissionDenied {
            action: "mutating ruff command".to_string(),
            profile,
        });
    }

    // Second pass: validate every path flag value and every non-flag arg (excluding the subcommand).
    let mut expect_path = false;
    let mut skip_value = false;
    for (idx, arg) in args.iter().enumerate() {
        if expect_path {
            expect_path = false;
            policy.resolve_safe_path(arg, false)?;
            continue;
        }
        if skip_value {
            skip_value = false;
            continue;
        }
        if Some(idx) == subcommand_idx {
            continue;
        }
        if is_ruff_path_flag(arg) {
            expect_path = true;
            continue;
        }
        if is_ruff_value_flag(arg) {
            skip_value = true;
            continue;
        }
        if let Some(val) = flag_path_value(arg) {
            policy.resolve_safe_path(val, false)?;
        } else if !arg.starts_with('-') {
            policy.resolve_safe_path(arg, false)?;
        }
    }

    Ok(())
}

fn validate_bounded_command(
    program: &str,
    args: &[String],
    policy: &WorkspacePolicy,
    profile: PermissionProfile,
) -> Result<(), SecurityError> {
    match program {
        "ruff" => {
            validate_ruff_args(args, policy, profile)?;
        }
        "ls" | "cat" => {
            for arg in args {
                if let Some(val) = flag_path_value(arg) {
                    policy.resolve_safe_path(val, false)?;
                } else if !arg.starts_with('-') {
                    policy.resolve_safe_path(arg, false)?;
                }
            }
        }
        "echo" => {
            // `echo` never opens files on disk and shell redirections are already rejected.
        }
        _ => {}
    }
    Ok(())
}

/// Validates a non-flag git argument — including bare protected filenames (`.env`), relative paths
/// (`sub/.env`), and `<rev>:<path>` / `:<stage>:<path>` object-path specifications (`HEAD:.env`).
fn validate_git_arg_path(arg: &str, policy: &WorkspacePolicy) -> Result<(), SecurityError> {
    // Reject `git show HEAD:.env` or `git show :0:.env` or `git diff HEAD:a.txt HEAD:.env`.
    if let Some(rest) = arg.strip_prefix(':') {
        // Stage spec `:0:<path>` or `:<path>`
        let path_part = match rest.split_once(':') {
            Some((stage, p)) if !stage.is_empty() && stage.bytes().all(|b| b.is_ascii_digit()) => p,
            _ => rest,
        };
        if !path_part.is_empty() {
            policy.resolve_safe_path(path_part, false)?;
        }
        return Ok(());
    }
    if let Some((_rev, path_part)) = arg.split_once(':') {
        if !path_part.is_empty() && !arg.starts_with("http://") && !arg.starts_with("https://") {
            policy.resolve_safe_path(path_part, false)?;
        }
    }

    policy.resolve_safe_path(arg, false)?;
    Ok(())
}

/// Returns `true` if a `git branch` flag is strictly read-only.
fn is_allowed_readonly_git_branch_flag(arg: &str) -> bool {
    if matches!(
        arg,
        "-l" | "--list"
            | "-a"
            | "--all"
            | "-r"
            | "--remotes"
            | "--show-current"
            | "-v"
            | "-vv"
            | "--verbose"
            | "--no-color"
            | "--color"
            | "--abbrev"
            | "--no-abbrev"
            | "--column"
            | "--no-column"
            | "--contains"
            | "--no-contains"
            | "--merged"
            | "--no-merged"
            | "--format"
            | "--sort"
            | "--points-at"
    ) {
        return true;
    }
    if [
        "--format=",
        "--sort=",
        "--points-at=",
        "--color=",
        "--abbrev=",
        "--column=",
        "--contains=",
        "--no-contains=",
        "--merged=",
        "--no-merged=",
    ]
    .iter()
    .any(|p| arg.starts_with(p))
    {
        return true;
    }

    // Short flag clusters (e.g., `-av`, `-rv`, `-lv`): strictly allow only l, a, r, v.
    // Explicitly rejects clusters like `-Df`, `-d`, `-D`, `-m`, `-M`, `-c`, `-C`, `-f`, `-u`.
    if let Some(cluster) = arg.strip_prefix('-') {
        if !cluster.is_empty() && !cluster.starts_with('-') {
            return cluster
                .chars()
                .all(|ch| matches!(ch, 'l' | 'a' | 'r' | 'v'));
        }
    }

    false
}

fn validate_readonly_git_branch_args(sub_args: &[String]) -> Result<(), SecurityError> {
    let mut has_list_flag = false;
    let mut expect_query_value = false;

    for arg in sub_args {
        if expect_query_value {
            expect_query_value = false;
            continue;
        }
        if arg == "--" {
            if !has_list_flag {
                return Err(SecurityError::CommandRequiresEscalation {
                    command: "git branch".to_string(),
                    reason: "positional arguments to git branch require --list/-l or escalation"
                        .to_string(),
                });
            }
            continue;
        }
        if arg.starts_with('-') {
            if !is_allowed_readonly_git_branch_flag(arg) {
                return Err(SecurityError::CommandRequiresEscalation {
                    command: format!("git branch {arg}"),
                    reason: "only read-only listing/query flags are permitted on git branch"
                        .to_string(),
                });
            }
            if arg == "-l" || arg == "--list" {
                has_list_flag = true;
            } else if let Some(cluster) = arg.strip_prefix('-') {
                if !cluster.starts_with('-') && cluster.contains('l') {
                    has_list_flag = true;
                }
            }
            if matches!(
                arg.as_str(),
                "--format"
                    | "--sort"
                    | "--points-at"
                    | "--contains"
                    | "--no-contains"
                    | "--merged"
                    | "--no-merged"
            ) {
                expect_query_value = true;
            }
            continue;
        }

        // Reject positional args (e.g. `git branch sneaky`) unless `--list` / `-l` is present.
        if !has_list_flag {
            return Err(SecurityError::CommandRequiresEscalation {
                command: "git branch".to_string(),
                reason: "positional arguments to git branch require --list/-l or escalation"
                    .to_string(),
            });
        }
    }

    Ok(())
}

fn validate_git_command(
    argv: &[String],
    policy: &WorkspacePolicy,
    profile: PermissionProfile,
    escalated: bool,
) -> Result<(), SecurityError> {
    let args = &argv[1..];

    // Inspect global flags before the subcommand.
    let mut idx = 0;
    let mut subcommand: Option<&str> = None;
    let mut dangerous_global_flag: Option<&str> = None;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--" {
            break;
        }
        if arg == "-C" {
            let Some(dir) = args.get(idx + 1) else {
                return Err(SecurityError::CommandParseError(
                    "git -C requires a directory argument".to_string(),
                ));
            };
            policy.resolve_safe_path(dir, false)?;
            idx += 2;
            continue;
        }
        if let Some(dir) = arg.strip_prefix("-C") {
            if !dir.is_empty() {
                policy.resolve_safe_path(dir, false)?;
            }
            idx += 1;
            continue;
        }
        if arg == "-c" || arg.starts_with("-c") {
            dangerous_global_flag = Some("-c");
            idx += if arg == "-c" { 2 } else { 1 };
            continue;
        }
        if arg == "--git-dir"
            || arg.starts_with("--git-dir=")
            || arg == "--work-tree"
            || arg.starts_with("--work-tree=")
            || arg == "--exec-path"
            || arg.starts_with("--exec-path=")
            || arg == "--config-env"
            || arg.starts_with("--config-env=")
        {
            dangerous_global_flag = Some(arg);
            idx += if arg.contains('=') { 1 } else { 2 };
            continue;
        }
        if arg.starts_with('-') {
            idx += 1;
            continue;
        }
        subcommand = Some(arg);
        idx += 1;
        break;
    }

    let is_read_only_sub = subcommand
        .map(|s| READ_ONLY_GIT_SUBCOMMANDS.contains(&s))
        .unwrap_or(false);

    if let Some(flag) = dangerous_global_flag {
        if !escalated || !profile.can_write() {
            return Err(SecurityError::CommandRequiresEscalation {
                command: format!("git {flag}"),
                reason: "global git override flag is restricted in bounded/read-only mode"
                    .to_string(),
            });
        }
    }

    if !is_read_only_sub {
        if !profile.can_write() {
            return Err(SecurityError::PermissionDenied {
                action: format!("git {}", subcommand.unwrap_or("")).trim().to_string(),
                profile,
            });
        }
        if !escalated {
            return Err(SecurityError::CommandRequiresEscalation {
                command: format!("git {}", subcommand.unwrap_or("")).trim().to_string(),
                reason: format!(
                    "only read-only git subcommands ({}) are allowed without escalation",
                    READ_ONLY_GIT_SUBCOMMANDS.join(", ")
                ),
            });
        }
        validate_path_like_args("git", &args[idx..], policy)?;
        return Ok(());
    }

    let sub = subcommand.unwrap_or("");
    let sub_args = &args[idx..];
    let can_mutate_branch = escalated && profile.can_write();

    if sub == "branch" && !can_mutate_branch {
        validate_readonly_git_branch_args(sub_args)?;
    }

    let mut has_no_index = false;
    let mut sub_idx = 0;
    while let Some(arg) = sub_args.get(sub_idx).map(String::as_str) {
        if arg == "--no-index" {
            has_no_index = true;
            if !escalated {
                return Err(SecurityError::CommandRequiresEscalation {
                    command: format!("git {sub} --no-index"),
                    reason: "--no-index is restricted in bounded mode".to_string(),
                });
            }
            sub_idx += 1;
            continue;
        }
        if (arg == "--ext-diff" || arg == "--textconv") && (!escalated || !profile.can_write()) {
            return Err(SecurityError::CommandRequiresEscalation {
                command: format!("git {sub} {arg}"),
                reason: "external diff/textconv execution requires escalation".to_string(),
            });
        }
        if let Some(out_path) = arg.strip_prefix("--output=") {
            if !escalated || !profile.can_write() {
                return Err(SecurityError::CommandRequiresEscalation {
                    command: format!("git {sub} --output"),
                    reason: "writing git output to a file requires escalation and write permission"
                        .to_string(),
                });
            }
            policy.resolve_safe_path(out_path, false)?;
            sub_idx += 1;
            continue;
        }
        if arg == "--output" {
            if !escalated || !profile.can_write() {
                return Err(SecurityError::CommandRequiresEscalation {
                    command: format!("git {sub} --output"),
                    reason: "writing git output to a file requires escalation and write permission"
                        .to_string(),
                });
            }
            let Some(out_path) = sub_args.get(sub_idx + 1) else {
                return Err(SecurityError::CommandParseError(format!(
                    "git {sub} --output requires a file path argument"
                )));
            };
            policy.resolve_safe_path(out_path, false)?;
            sub_idx += 2;
            continue;
        }
        if arg == "--" || arg.starts_with('-') {
            sub_idx += 1;
            continue;
        }
        if sub == "branch"
            && !can_mutate_branch
            && arg.contains('*')
            && arg.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'*'))
        {
            // The read-only branch validator has required --list/-l for positional
            // patterns. A simple ref filter such as feat* is not a filesystem path.
            // Keep path-shaped and revision/path arguments on the normal path checks.
            sub_idx += 1;
            continue;
        }
        if !escalated || has_no_index || is_explicit_path_arg(arg) || arg.contains(':') {
            validate_git_arg_path(arg, policy)?;
        }
        sub_idx += 1;
    }

    Ok(())
}

/// Validates `--flag=path` values for path-taking flags.
fn flag_path_value(arg: &str) -> Option<&str> {
    let (flag, val) = arg.split_once('=')?;
    match flag {
        "--config" | "--rootdir" | "--file" | "--output" | "--output-file" | "--override-ini"
        | "--cache-dir" | "--basetemp" | "--manifest-path" | "--target-dir" | "--prefix"
        | "--cwd" | "--workspace" => Some(val),
        _ if is_explicit_path_arg(val) => Some(val),
        _ => None,
    }
}

/// Returns `true` for arguments that unambiguously look like filesystem paths.
fn is_explicit_path_arg(arg: &str) -> bool {
    if arg.starts_with("http://") || arg.starts_with("https://") {
        return false;
    }
    arg.starts_with('/')
        || arg.starts_with('~')
        || arg.starts_with("./")
        || arg.starts_with("../")
        || arg == ".."
        || arg.contains("/../")
}

/// Validates clearly path-like arguments for interpreter and mutating git commands.
fn validate_path_like_args(
    program: &str,
    args: &[String],
    policy: &WorkspacePolicy,
) -> Result<(), SecurityError> {
    let is_script_runner = matches!(program, "python" | "python3" | "node");
    let mut after_code_flag = false;

    for arg in args {
        if after_code_flag {
            after_code_flag = false;
            continue;
        }
        if is_script_runner && (arg == "-c" || arg == "-e" || arg == "--eval") {
            after_code_flag = true;
            continue;
        }
        if let Some(val) = flag_path_value(arg) {
            policy.resolve_safe_path(val, false)?;
            continue;
        }
        if is_explicit_path_arg(arg) {
            policy.resolve_safe_path(arg, false)?;
            continue;
        }
        if is_script_runner
            && !arg.starts_with('-')
            && matches!(
                Path::new(arg).extension().and_then(|e| e.to_str()),
                Some("py" | "js" | "mjs" | "cjs" | "ts")
            )
        {
            policy.resolve_safe_path(arg, false)?;
        }
    }

    Ok(())
}

/// Returns `true` if `key` matches any secret/credential environment variable pattern.
fn is_sensitive_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    if STRIPPED_ENV_EXACT.contains(&upper.as_str()) {
        return true;
    }
    if STRIPPED_ENV_PREFIXES.iter().any(|p| upper.starts_with(p)) {
        return true;
    }
    if STRIPPED_ENV_SUFFIXES.iter().any(|s| upper.ends_with(s)) {
        return true;
    }
    false
}

/// Ensures a symlink `dst -> src` exists (without overwriting existing entries or touching credentials).
#[cfg(unix)]
fn ensure_symlink(src: &Path, dst: &Path) {
    if fs::symlink_metadata(dst).is_ok() {
        return;
    }
    let _ = std::os::unix::fs::symlink(src, dst);
}

#[cfg(not(unix))]
fn ensure_symlink(_src: &Path, _dst: &Path) {}

/// Unquotes a single `.git/config` value (handling `"..."` and inline `#`/`;` comments outside
/// quotes) and rejects control characters, empty strings, oversized values, or secret-like text.
fn parse_safe_git_identity_value(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let val = if let Some(after_open) = trimmed.strip_prefix('"') {
        let mut out = String::with_capacity(after_open.len());
        let mut chars = after_open.chars();
        let mut closed = false;
        while let Some(ch) = chars.next() {
            match ch {
                '"' => {
                    // Only comments or whitespace may follow a closing quote.
                    let rest = chars.as_str().trim();
                    if !rest.is_empty() && !rest.starts_with('#') && !rest.starts_with(';') {
                        return None;
                    }
                    closed = true;
                    break;
                }
                '\\' => match chars.next() {
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    _ => return None,
                },
                c => out.push(c),
            }
        }
        if !closed {
            return None;
        }
        out
    } else {
        let mut end = trimmed.len();
        for (idx, ch) in trimmed.char_indices() {
            if ch == '#' || ch == ';' {
                end = idx;
                break;
            }
        }
        trimmed[..end].trim().to_string()
    };

    if val.is_empty()
        || val.len() > MAX_GIT_IDENTITY_LEN
        || val.chars().any(|c| c.is_control())
        || !contains_secret(&val).is_empty()
    {
        return None;
    }
    Some(val)
}

/// Safely reads ONLY `[user]` `name` and `email` from `<workspace_root>/.git/config` in-process
/// without exposing URLs, credentials, hooks, `fsmonitor`, includes, or any other config keys.
///
/// Refuses symlinks on `.git` and `.git/config`, caps file reads to [`MAX_GIT_CONFIG_BYTES`],
/// and rejects any value containing control characters or matching [`contains_secret`].
fn read_git_user_identity(workspace_root: &Path) -> (Option<String>, Option<String>) {
    let git_dir = workspace_root.join(".git");
    let Ok(git_dir_meta) = fs::symlink_metadata(&git_dir) else {
        return (None, None);
    };
    if !git_dir_meta.file_type().is_dir() {
        return (None, None);
    }

    let git_config = git_dir.join("config");
    let Ok(cfg_meta) = fs::symlink_metadata(&git_config) else {
        return (None, None);
    };
    if !cfg_meta.file_type().is_file() {
        return (None, None);
    }

    let Ok(file) = File::open(&git_config) else {
        return (None, None);
    };
    let mut buf = Vec::new();
    if file
        .take(MAX_GIT_CONFIG_BYTES)
        .read_to_end(&mut buf)
        .is_err()
    {
        return (None, None);
    }
    let text = String::from_utf8_lossy(&buf);

    let mut in_user_section = false;
    let mut name = None;
    let mut email = None;

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if let Some(after_open) = trimmed.strip_prefix('[') {
            if let Some(header) = after_open.split_once(']').map(|(h, _)| h.trim()) {
                in_user_section = header.eq_ignore_ascii_case("user");
            } else {
                in_user_section = false;
            }
            continue;
        }
        if !in_user_section {
            continue;
        }
        let Some((raw_key, raw_val)) = trimmed.split_once('=') else {
            continue;
        };
        let key = raw_key.trim();
        if key.eq_ignore_ascii_case("name") {
            name = parse_safe_git_identity_value(raw_val);
        } else if key.eq_ignore_ascii_case("email") {
            email = parse_safe_git_identity_value(raw_val);
        }
    }

    (name, email)
}

/// Validates and returns a Go SDK root (`GOROOT`) outside `workspace_root` when present.
///
/// Checks `GOROOT` first, then falls back to the grandparent of the resolved `go` executable
/// (e.g., `/opt/hostedtoolcache/go/<ver>/x64` when `go` is compiled with `-trimpath`).
pub fn detect_goroot(workspace_root: &Path) -> Option<PathBuf> {
    let real_home = home_dir().and_then(|h| fs::canonicalize(h).ok());
    let canon_ws = fs::canonicalize(workspace_root).ok();

    let mut candidates = Vec::new();
    if let Some(raw) = std::env::var_os("GOROOT").filter(|v| !v.is_empty()) {
        candidates.push(PathBuf::from(raw));
    }
    if let Some(go_bin) = find_binary("go") {
        let resolved = fs::canonicalize(&go_bin).unwrap_or(go_bin);
        if let Some(bin_dir) = resolved.parent() {
            if bin_dir.file_name().and_then(|n| n.to_str()) == Some("bin") {
                if let Some(prefix) = bin_dir.parent() {
                    candidates.push(prefix.to_path_buf());
                }
            }
        }
    }

    for cand in candidates {
        if !cand.is_absolute() {
            continue;
        }
        let Ok(canon) = fs::canonicalize(&cand) else {
            continue;
        };
        if !canon.is_dir() || canon.parent().is_none() {
            continue;
        }
        if real_home.as_ref().is_some_and(|h| &canon == h) {
            continue;
        }
        if canon_ws.as_ref().is_some_and(|ws| canon.starts_with(ws)) {
            continue;
        }
        let has_go_bin = canon.join("bin").join("go").is_file()
            || canon.join("bin").join("go.exe").is_file();
        if has_go_bin && canon.join("src").is_dir() && canon.join("pkg").join("tool").is_dir() {
            return Some(canon);
        }
    }
    None
}

fn strip_trailing_components(path: &Path, suffix: &[&str]) -> Option<PathBuf> {
    let mut cur = path;
    for expected in suffix.iter().rev() {
        if cur.file_name().and_then(|n| n.to_str()) != Some(*expected) {
            return None;
        }
        cur = cur.parent()?;
    }
    (cur.is_absolute() && cur.parent().is_some()).then(|| cur.to_path_buf())
}

/// Returns candidate user home directories for narrow read-only toolchain discovery and
/// forbidden-secret enforcement (e.g., when `HOME` is redirected to `sandbox_home` inside
/// an outer clean-room sandbox while `PATH` / `RUSTUP_HOME` / `PYTHONUSERBASE` / cache vars
/// still reference the real user's mounted toolchain subdirectories).
pub(crate) fn candidate_toolchain_homes() -> Vec<PathBuf> {
    let mut homes = Vec::new();
    let mut push_home = |cand: PathBuf| {
        if cand.is_absolute() && cand.parent().is_some() && !homes.contains(&cand) {
            homes.push(cand);
        }
    };

    if let Some(h) = home_dir() {
        push_home(h);
    }
    for (var, suffix) in [
        ("RUSTUP_HOME", &[".rustup"][..]),
        ("PYTHONUSERBASE", &[".local"][..]),
        ("UV_CACHE_DIR", &[".cache", "uv"][..]),
        ("PLAYWRIGHT_BROWSERS_PATH", &[".cache", "ms-playwright"][..]),
    ] {
        if let Some(val) = std::env::var_os(var).filter(|v| !v.is_empty()) {
            if let Some(parent) = strip_trailing_components(Path::new(&val), suffix) {
                push_home(parent);
            }
        }
    }
    if let Some(raw_path) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&raw_path) {
            if let Some(parent) = strip_trailing_components(&dir, &[".local", "bin"])
                .or_else(|| strip_trailing_components(&dir, &[".cargo", "bin"]))
            {
                push_home(parent);
            }
        }
    }
    homes
}

/// Builds a scrubbed environment map for subprocess execution.
///
/// - Retains only safe baseline variables (never ambient API keys, tokens, secrets, passwords,
///   cloud credentials, or `DATABASE_URL`).
/// - Builds a clean `PATH` containing existing non-empty absolute entries plus standard bin dirs.
/// - Isolates `HOME` (and XDG dirs) at `<workspace_root>/.code-companion/sandbox_home`.
/// - Isolates `TMPDIR` at `<workspace_root>/.code-companion/sandbox_tmp`.
/// - Sets `PYTHONUSERBASE=<real_home>/.local` when `<real_home>/.local/lib` exists outside the
///   workspace so user-installed Python packages (e.g. `pytest`) remain importable when `HOME` is
///   redirected.
/// - Forwards `RUSTUP_HOME` and prepares a credential-free `CARGO_HOME` symlinked to
///   `bin`/`registry`/`git` from the real Cargo directory so `cargo` works cleanly.
/// - Sets `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=<null_device_path()>`, `GIT_TERMINAL_PROMPT=0`, and
///   populates `GIT_{AUTHOR,COMMITTER}_{NAME,EMAIL}` solely from sanitized `[user]` entries in
///   `<workspace_root>/.git/config` so `git commit` works without unmasking `.git/config`.
/// - Preserves `UV_CACHE_DIR` and `PLAYWRIGHT_BROWSERS_PATH` caches when present.
/// - Detects `gcc`/`clang` (and `g++`/`clang++`) via system paths or [`find_binary`] and sets
///   `CC`/`CXX` plus Linux GNU/MUSL Cargo linker variables so C deps build cleanly.
pub fn build_scrubbed_env(workspace_root: &Path) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    let real_home = home_dir();

    for key in SAFE_BASELINE_ENV_VARS {
        if is_sensitive_env_key(key) {
            continue;
        }
        if let Ok(val) = std::env::var(key) {
            env.insert((*key).to_string(), val);
        }
    }

    // Build clean PATH (absolute entries only, no empty or `.` entries).
    let mut clean_path_entries = Vec::new();
    if let Some(raw_path) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&raw_path) {
            if dir.is_absolute() && !clean_path_entries.contains(&dir) {
                clean_path_entries.push(dir);
            }
        }
    }
    if let Some(home) = &real_home {
        for extra in [home.join(".local").join("bin"), home.join(".cargo").join("bin")] {
            if extra.is_dir() && !clean_path_entries.contains(&extra) {
                clean_path_entries.push(extra);
            }
        }
    }
    if clean_path_entries.is_empty() {
        clean_path_entries.extend(std::env::split_paths(&default_system_path()));
    }
    if let Ok(joined) = std::env::join_paths(clean_path_entries) {
        env.insert("PATH".to_string(), joined.to_string_lossy().to_string());
    }

    // Isolate HOME, XDG dirs, and TMPDIR under `<workspace>/.code-companion/`.
    let cc_dir = workspace_root.join(".code-companion");
    let sandbox_home = cc_dir.join("sandbox_home");
    let sandbox_tmp = cc_dir.join("sandbox_tmp");
    if workspace_root.is_dir() {
        let _ = fs::create_dir_all(&sandbox_home);
        let _ = fs::create_dir_all(&sandbox_tmp);
    }

    let home_str = sandbox_home.to_string_lossy().to_string();
    env.insert("HOME".to_string(), home_str);
    env.insert(
        "XDG_CONFIG_HOME".to_string(),
        sandbox_home.join(".config").to_string_lossy().to_string(),
    );
    env.insert(
        "XDG_CACHE_HOME".to_string(),
        sandbox_home.join(".cache").to_string_lossy().to_string(),
    );
    env.insert(
        "XDG_DATA_HOME".to_string(),
        sandbox_home
            .join(".local")
            .join("share")
            .to_string_lossy()
            .to_string(),
    );
    env.insert(
        "TMPDIR".to_string(),
        sandbox_tmp.to_string_lossy().to_string(),
    );

    // Git config isolation (preserve only sanitized `[user]` name/email for `git commit`
    // without ever unmasking `.git/config` inside the clean room).
    env.insert("GIT_CONFIG_NOSYSTEM".to_string(), "1".to_string());
    env.insert(
        "GIT_CONFIG_GLOBAL".to_string(),
        null_device_path().to_string(),
    );
    env.insert("GIT_TERMINAL_PROMPT".to_string(), "0".to_string());
    let (git_name, git_email) = read_git_user_identity(workspace_root);
    if let Some(name) = git_name {
        env.entry("GIT_AUTHOR_NAME".to_string())
            .or_insert_with(|| name.clone());
        env.entry("GIT_COMMITTER_NAME".to_string())
            .or_insert(name);
    }
    if let Some(email) = git_email {
        env.entry("GIT_AUTHOR_EMAIL".to_string())
            .or_insert_with(|| email.clone());
        env.entry("GIT_COMMITTER_EMAIL".to_string())
            .or_insert(email);
    }

    let toolchain_homes = candidate_toolchain_homes();

    // Preserve user-site Python packages when HOME is redirected to `sandbox_home`
    // (only `~/.local/{bin,lib,share/uv}` are mounted read-only in the clean room).
    let canon_ws = fs::canonicalize(workspace_root).ok();
    let is_safe_python_user_base = |local_base: &Path| -> bool {
        if !local_base.is_absolute() || !local_base.join("lib").is_dir() {
            return false;
        }
        let has_forbidden = local_base.components().any(|c| {
            matches!(
                c,
                std::path::Component::Normal(s)
                    if matches!(s.to_str(), Some(".ssh" | ".aws" | ".gnupg"))
            )
        });
        if has_forbidden {
            return false;
        }
        let inside_ws = fs::canonicalize(local_base)
            .ok()
            .zip(canon_ws.as_ref())
            .is_some_and(|(base, ws)| base.starts_with(ws));
        !inside_ws
    };
    let detected_py_base = real_home
        .as_ref()
        .map(|h| h.join(".local"))
        .filter(|p| is_safe_python_user_base(p))
        .or_else(|| {
            std::env::var_os("PYTHONUSERBASE")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .filter(|p| is_safe_python_user_base(p))
        })
        .or_else(|| {
            toolchain_homes
                .iter()
                .map(|h| h.join(".local"))
                .find(|p| is_safe_python_user_base(p))
        });
    if let Some(local_base) = detected_py_base {
        env.insert(
            "PYTHONUSERBASE".to_string(),
            local_base.to_string_lossy().to_string(),
        );
    }

    // Forward RUSTUP_HOME so `rustup`/`cargo` locate installed toolchains.
    if let Some(rustup_home) = std::env::var_os("RUSTUP_HOME").filter(|v| !v.is_empty()) {
        env.insert(
            "RUSTUP_HOME".to_string(),
            PathBuf::from(rustup_home).to_string_lossy().to_string(),
        );
    } else if let Some(default_rustup) = toolchain_homes
        .iter()
        .map(|h| h.join(".rustup"))
        .find(|p| p.is_dir())
    {
        env.insert(
            "RUSTUP_HOME".to_string(),
            default_rustup.to_string_lossy().to_string(),
        );
    }

    // Forward validated GOROOT so trimmed `go` toolchains (e.g. GitHub Actions hostedtoolcache)
    // can locate stdlib sources and compiler tools inside the clean room.
    if let Some(goroot) = detect_goroot(workspace_root) {
        env.insert("GOROOT".to_string(), goroot.to_string_lossy().to_string());
    }

    // Create credential-free CARGO_HOME symlinking only `bin`, `registry`, and `git`.
    let real_cargo = std::env::var_os("CARGO_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .filter(|p| p.join("bin").exists() || p.join("registry").exists())
        .or_else(|| {
            toolchain_homes
                .iter()
                .map(|h| h.join(".cargo"))
                .find(|p| p.join("bin").exists() || p.join("registry").exists())
        })
        .or_else(|| real_home.as_ref().map(|h| h.join(".cargo")));
    let sandbox_cargo = sandbox_home.join(".cargo");
    if workspace_root.is_dir() {
        let _ = fs::create_dir_all(&sandbox_cargo);
        if let Some(src_cargo) = &real_cargo {
            for entry in ["bin", "registry", "git"] {
                let src = src_cargo.join(entry);
                if src.exists() {
                    let target = fs::canonicalize(&src).unwrap_or(src);
                    ensure_symlink(&target, &sandbox_cargo.join(entry));
                }
            }
        }
    }
    env.insert(
        "CARGO_HOME".to_string(),
        sandbox_cargo.to_string_lossy().to_string(),
    );

    // Preserve uv & Playwright caches when present.
    if let Some(uv_cache) = std::env::var_os("UV_CACHE_DIR").filter(|v| !v.is_empty()) {
        env.insert(
            "UV_CACHE_DIR".to_string(),
            PathBuf::from(uv_cache).to_string_lossy().to_string(),
        );
    } else if let Some(default_uv) = toolchain_homes
        .iter()
        .map(|h| h.join(".cache").join("uv"))
        .find(|p| p.is_dir())
    {
        env.insert(
            "UV_CACHE_DIR".to_string(),
            default_uv.to_string_lossy().to_string(),
        );
    }

    if let Some(pw) = std::env::var_os("PLAYWRIGHT_BROWSERS_PATH").filter(|v| !v.is_empty()) {
        env.insert(
            "PLAYWRIGHT_BROWSERS_PATH".to_string(),
            PathBuf::from(pw).to_string_lossy().to_string(),
        );
    } else if let Some(default_pw) = toolchain_homes
        .iter()
        .map(|h| h.join(".cache").join("ms-playwright"))
        .find(|p| p.is_dir())
    {
        env.insert(
            "PLAYWRIGHT_BROWSERS_PATH".to_string(),
            default_pw.to_string_lossy().to_string(),
        );
    }

    // Prefer system GCC/Clang so Cargo builds C dependencies and links build scripts, binaries,
    // and tests cleanly across GNU, musl, NixOS, and Homebrew environments.
    let cc_bin = ["/usr/bin/gcc", "/usr/bin/clang"]
        .into_iter()
        .map(PathBuf::from)
        .find(|p| is_executable_file(p))
        .or_else(|| find_binary("gcc"))
        .or_else(|| find_binary("clang"));
    if let Some(cc) = cc_bin {
        let cc_str = cc.to_string_lossy().into_owned();
        #[cfg(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
        env.insert(
            "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER".to_string(),
            cc_str.clone(),
        );
        #[cfg(all(target_os = "linux", target_arch = "aarch64", target_env = "gnu"))]
        env.insert(
            "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER".to_string(),
            cc_str.clone(),
        );
        #[cfg(all(target_os = "linux", target_arch = "x86_64", target_env = "musl"))]
        env.insert(
            "CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER".to_string(),
            cc_str.clone(),
        );
        #[cfg(all(target_os = "linux", target_arch = "aarch64", target_env = "musl"))]
        env.insert(
            "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER".to_string(),
            cc_str.clone(),
        );
        env.insert("CC".to_string(), cc_str);
    }
    let cxx_bin = ["/usr/bin/g++", "/usr/bin/clang++"]
        .into_iter()
        .map(PathBuf::from)
        .find(|p| is_executable_file(p))
        .or_else(|| find_binary("g++"))
        .or_else(|| find_binary("clang++"));
    if let Some(cxx) = cxx_bin {
        env.insert("CXX".to_string(), cxx.to_string_lossy().into_owned());
    }
    #[cfg(target_os = "macos")]
    crate::cleanroom::add_macos_developer_env(workspace_root, &mut env);

    env
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn scrubbed_env_extracts_safe_git_user_identity_only() {
        let ws = TempDir::new().unwrap();
        let git_dir = ws.path().join(".git");
        fs::create_dir_all(&git_dir).unwrap();
        fs::write(
            git_dir.join("config"),
            concat!(
                "[core]\n",
                "\thooksPath = /evil/hooks\n",
                "[remote \"origin\"]\n",
                "\turl = https://user:ghp_123456789012345678901234@github.com/org/repo.git\n",
                "[user]\n",
                "\tname = \"Alice Dev\" # inline comment\n",
                "\temail = alice@example.com\n",
                "[user \"work\"]\n",
                "\tname = Should Not Override\n",
            ),
        )
        .unwrap();

        let env = build_scrubbed_env(ws.path());
        assert_eq!(env.get("GIT_AUTHOR_NAME").map(String::as_str), Some("Alice Dev"));
        assert_eq!(env.get("GIT_COMMITTER_NAME").map(String::as_str), Some("Alice Dev"));
        assert_eq!(env.get("GIT_AUTHOR_EMAIL").map(String::as_str), Some("alice@example.com"));
        assert_eq!(
            env.get("GIT_COMMITTER_EMAIL").map(String::as_str),
            Some("alice@example.com")
        );
        assert!(
            !env.values().any(|v| v.contains("ghp_") || v.contains("/evil/hooks")),
            "unexpected secret or hook leaked into scrubbed env: {env:?}"
        );
    }

    #[test]
    fn scrubbed_env_rejects_secret_and_control_chars_in_git_user() {
        let ws = TempDir::new().unwrap();
        let git_dir = ws.path().join(".git");
        fs::create_dir_all(&git_dir).unwrap();
        fs::write(
            git_dir.join("config"),
            concat!(
                "[user]\n",
                "\tname = ghp_123456789012345678901234\n",
                "\temail = \"bad\\nvalue@example.com\"\n",
            ),
        )
        .unwrap();

        let env = build_scrubbed_env(ws.path());
        assert!(!env.contains_key("GIT_AUTHOR_NAME"));
        assert!(!env.contains_key("GIT_AUTHOR_EMAIL"));
        assert!(!env.contains_key("GIT_COMMITTER_NAME"));
        assert!(!env.contains_key("GIT_COMMITTER_EMAIL"));
    }

    #[test]
    fn scrubbed_env_sets_pythonuserbase_when_local_lib_exists() {
        let _lock = crate::TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let ws = TempDir::new().unwrap();
        let fake_home = TempDir::new().unwrap();
        fs::create_dir_all(fake_home.path().join(".local/lib/python3.12/site-packages")).unwrap();

        let prev_home = std::env::var_os("HOME");
        std::env::set_var("HOME", fake_home.path());
        let env = build_scrubbed_env(ws.path());
        match prev_home {
            Some(v) => std::env::set_var("HOME", v),
            None => std::env::remove_var("HOME"),
        }

        let expected = fake_home.path().join(".local").to_string_lossy().into_owned();
        assert_eq!(
            env.get("PYTHONUSERBASE").map(String::as_str),
            Some(expected.as_str())
        );
    }

    #[test]
    fn test_runner_tiering_allows_safe_tests_and_rejects_non_tests_or_escapes() {
        let ws = TempDir::new().unwrap();
        fs::create_dir_all(ws.path().join("sub")).unwrap();
        fs::write(ws.path().join("Cargo.toml"), "[package]\nname=\"demo\"\n").unwrap();
        fs::write(ws.path().join(".env"), "SECRET=1\n").unwrap();
        let policy = WorkspacePolicy::new(ws.path()).unwrap();

        assert!(TEST_RUNNER_COMMANDS.contains(&"pytest"));
        assert!(TEST_RUNNER_COMMANDS.contains(&"cargo test"));
        assert!(TEST_RUNNER_COMMANDS.contains(&"npm test"));
        assert!(TEST_RUNNER_COMMANDS.contains(&"npm t"));
        assert!(TEST_RUNNER_COMMANDS.contains(&"go test"));
        assert!(INTERPRETER_COMMANDS.contains(&"go"));

        for allowed in [
            "cargo test",
            "cargo test -p cc-core --lib",
            "cargo test --manifest-path Cargo.toml",
            "cargo test -- --nocapture",
            "npm test",
            "npm t",
            "npm test -- --run",
            "go test ./...",
            "go test ./sub/...",
            "go -C sub test -run TestFoo .",
        ] {
            assert!(
                validate_and_split_command(allowed, &policy, PermissionProfile::EditTest, false)
                    .is_ok(),
                "expected '{allowed}' to be allowed under EditTest"
            );
            assert!(
                matches!(
                    validate_and_split_command(allowed, &policy, PermissionProfile::ReadOnly, false),
                    Err(SecurityError::PermissionDenied { .. })
                ),
                "expected '{allowed}' to be denied under ReadOnly"
            );
            assert!(
                matches!(
                    validate_and_split_command(allowed, &policy, PermissionProfile::Edit, false),
                    Err(SecurityError::PermissionDenied { .. })
                ),
                "expected '{allowed}' to be denied under Edit"
            );
        }

        for escalated_only in [
            "cargo build",
            "cargo run",
            "cargo install ripgrep",
            "cargo publish",
            "cargo +nightly test",
            "cargo --config evil.toml test",
            "cargo test --config build.rustc-wrapper=sh",
            "cargo test -Z unstable-options",
            "node -e 'console.log(1)'",
            "npm run test",
            "npm run build",
            "npm exec vitest",
            "npm install",
            "npm publish",
            "npm test --script-shell=/bin/sh",
            "npm test --global",
            "go run main.go",
            "go build",
            "go install ./...",
            "go generate ./...",
            "go test -exec=/bin/sh ./...",
            "go test -toolexec=evil ./...",
            "go test -overlay=/etc/overlay.json ./...",
            "go test -ldflags=-extld=/bin/sh ./...",
        ] {
            assert!(
                matches!(
                    validate_and_split_command(
                        escalated_only,
                        &policy,
                        PermissionProfile::EditTest,
                        false
                    ),
                    Err(SecurityError::CommandRequiresEscalation { .. })
                ),
                "expected escalation error for '{escalated_only}'"
            );
        }

        for path_escape in [
            "cargo test --manifest-path ../outside/Cargo.toml",
            "cargo test --manifest-path=/etc/Cargo.toml",
            "cargo test --manifest-path .env",
            "npm test --prefix ../outside",
            "npm test -- ../outside/test.js",
            "go test ../...",
            "go test -modfile ../outside.mod ./...",
            "go -C ../outside test ./...",
            "go test -coverprofile=/tmp/evil.cov ./...",
        ] {
            let res_default =
                validate_and_split_command(path_escape, &policy, PermissionProfile::EditTest, false);
            assert!(res_default.is_err(), "expected path block for '{path_escape}'");
        }

        // Manifest-path escape remains blocked even with allow_interpreters = true.
        assert!(matches!(
            validate_and_split_command(
                "cargo test --manifest-path ../outside/Cargo.toml",
                &policy,
                PermissionProfile::Full,
                true
            ),
            Err(SecurityError::PathOutsideWorkspace { .. })
        ));
    }

    #[test]
    fn detect_goroot_accepts_external_sdk_and_rejects_workspace_or_invalid() {
        let _lock = crate::TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let ws = TempDir::new().unwrap();
        let sdk = TempDir::new().unwrap();
        let prev_goroot = std::env::var_os("GOROOT");
        let prev_path = std::env::var_os("PATH");

        // Reject incomplete directory without src/ and bin/go.
        std::env::set_var("GOROOT", sdk.path());
        std::env::set_var("PATH", "");
        assert_eq!(detect_goroot(ws.path()), None);

        // Reject directory with bin/go and src/ but missing pkg/tool/ (e.g. openSUSE `/usr/bin/alts`
        // wrapper whose grandparent `/usr` contains `/usr/src` without a Go toolchain).
        fs::create_dir_all(sdk.path().join("bin")).unwrap();
        fs::create_dir_all(sdk.path().join("src")).unwrap();
        let go_name = if cfg!(windows) { "go.exe" } else { "go" };
        let external_go = sdk.path().join("bin").join(go_name);
        fs::write(&external_go, "").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&external_go, fs::Permissions::from_mode(0o755)).unwrap();
        }
        std::env::set_var("GOROOT", sdk.path());
        std::env::set_var("PATH", sdk.path().join("bin"));
        assert_eq!(detect_goroot(ws.path()), None);
        std::env::remove_var("GOROOT");
        assert_eq!(detect_goroot(ws.path()), None);

        // Accept valid external SDK layout (bin/go, src/, and pkg/tool/) and forward via build_scrubbed_env.
        fs::create_dir_all(sdk.path().join("pkg").join("tool")).unwrap();
        std::env::set_var("GOROOT", sdk.path());
        let expected = fs::canonicalize(sdk.path()).unwrap();
        assert_eq!(detect_goroot(ws.path()), Some(expected.clone()));
        let env = build_scrubbed_env(ws.path());
        assert_eq!(
            env.get("GOROOT").map(String::as_str),
            Some(expected.to_string_lossy().as_ref())
        );

        // Reject SDK located inside workspace_root even with pkg/tool/.
        let ws_sdk = ws.path().join("fake_goroot");
        fs::create_dir_all(ws_sdk.join("bin")).unwrap();
        fs::create_dir_all(ws_sdk.join("src")).unwrap();
        fs::create_dir_all(ws_sdk.join("pkg").join("tool")).unwrap();
        let workspace_go = ws_sdk.join("bin").join(go_name);
        fs::copy(&external_go, &workspace_go).unwrap();
        std::env::set_var("GOROOT", &ws_sdk);
        std::env::set_var("PATH", ws_sdk.join("bin"));
        assert_eq!(detect_goroot(ws.path()), None);
        std::env::remove_var("GOROOT");
        assert_eq!(detect_goroot(ws.path()), None);

        // Restore env vars.
        match prev_goroot {
            Some(v) => std::env::set_var("GOROOT", v),
            None => std::env::remove_var("GOROOT"),
        }
        match prev_path {
            Some(v) => std::env::set_var("PATH", v),
            None => std::env::remove_var("PATH"),
        }
    }

    #[test]
    fn nested_sandbox_home_discovers_real_toolchain_home_from_path_and_preserves_pythonuserbase() {
        let _lock = crate::TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        struct EnvGuard {
            key: &'static str,
            prev: Option<std::ffi::OsString>,
        }
        impl EnvGuard {
            fn set(key: &'static str, val: &std::ffi::OsStr) -> Self {
                let prev = std::env::var_os(key);
                std::env::set_var(key, val);
                Self { key, prev }
            }
            fn remove(key: &'static str) -> Self {
                let prev = std::env::var_os(key);
                std::env::remove_var(key);
                Self { key, prev }
            }
        }
        impl Drop for EnvGuard {
            fn drop(&mut self) {
                match &self.prev {
                    Some(v) => std::env::set_var(self.key, v),
                    None => std::env::remove_var(self.key),
                }
            }
        }

        let ws = TempDir::new().unwrap();
        let outer_ws = TempDir::new().unwrap();
        let fake_real_home = TempDir::new().unwrap();

        let sandbox_home = outer_ws.path().join(".code-companion").join("sandbox_home");
        fs::create_dir_all(&sandbox_home).unwrap();
        let local_bin = fake_real_home.path().join(".local").join("bin");
        let local_lib = fake_real_home.path().join(".local").join("lib");
        fs::create_dir_all(&local_bin).unwrap();
        fs::create_dir_all(&local_lib).unwrap();

        let _home = EnvGuard::set("HOME", sandbox_home.as_os_str());
        let _userprofile = EnvGuard::remove("USERPROFILE");
        let _py_base = EnvGuard::remove("PYTHONUSERBASE");
        let _rustup = EnvGuard::remove("RUSTUP_HOME");
        let _uv_cache = EnvGuard::remove("UV_CACHE_DIR");
        let _pw = EnvGuard::remove("PLAYWRIGHT_BROWSERS_PATH");
        let joined_path = std::env::join_paths([local_bin.as_path()]).unwrap();
        let _path = EnvGuard::set("PATH", joined_path.as_os_str());

        let homes = candidate_toolchain_homes();
        assert!(
            homes.contains(&fake_real_home.path().to_path_buf()),
            "expected PATH/.local/bin parent in candidate_toolchain_homes: {homes:?}"
        );

        let env = build_scrubbed_env(ws.path());
        let expected_base = fake_real_home.path().join(".local").to_string_lossy().into_owned();
        assert_eq!(
            env.get("PYTHONUSERBASE").map(String::as_str),
            Some(expected_base.as_str())
        );
    }

    #[test]
    fn git_config_env_and_space_separated_output_are_validated() {
        let ws = tempfile::tempdir().unwrap();
        let policy = WorkspacePolicy::new(ws.path().to_path_buf()).unwrap();

        // `--config-env` must be blocked in bounded/read-only mode (both `=` and space-separated).
        for cmd in [
            "git --config-env=core.fsmonitor=EVIL status",
            "git --config-env core.fsmonitor=EVIL status",
        ] {
            let err =
                validate_and_split_command(cmd, &policy, PermissionProfile::ReadOnly, false)
                    .unwrap_err();
            assert!(
                matches!(err, SecurityError::CommandRequiresEscalation { .. }),
                "expected escalation error for `{cmd}`, got {err:?}"
            );
        }

        // Space-separated `--output` must reject protected/escaping/missing targets even when escalated + Full.
        for cmd in [
            "git diff --output .env",
            "git diff --output ../escape.patch",
            "git diff --output",
        ] {
            assert!(
                validate_and_split_command(cmd, &policy, PermissionProfile::Full, true).is_err(),
                "expected `{cmd}` to be rejected in Full escalated mode"
            );
        }
        // Safe workspace-relative output path is allowed when escalated + Full.
        assert!(
            validate_and_split_command(
                "git diff --output out.patch",
                &policy,
                PermissionProfile::Full,
                true,
            )
            .is_ok()
        );
        // ReadOnly/non-escalated still blocks `--output`.
        assert!(
            validate_and_split_command(
                "git diff --output out.patch",
                &policy,
                PermissionProfile::ReadOnly,
                false,
            )
            .is_err()
        );
    }
}
