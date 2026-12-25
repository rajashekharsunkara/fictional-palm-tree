use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Mutex;

#[cfg(unix)]
use cc_core::resolve_trusted_command_binary;
use cc_core::{
    build_scrubbed_env, contains_secret, find_binary, harden_git_argv, is_protected_path,
    resolve_and_validate_outbound_request, scrub_secrets, validate_and_split_command,
    validate_outbound_request, validate_outbound_request_with_blocked_ports, PermissionProfile,
    SecurityError, TokenManager, ToolProfile, ValidatedOutboundTarget, WorkspacePolicy,
    BOUNDED_COMMANDS, CODING_TOOLS, FULL_TOOLS, MINIMAL_TOOLS, TEST_RUNNER_COMMANDS,
};
use tempfile::TempDir;

/// Serializes tests that read or temporarily modify process environment variables (`HOME`, `PATH`, etc.).
static ENV_LOCK: Mutex<()> = Mutex::new(());

// ---------------------------------------------------------------------------
// WorkspacePolicy & resolve_safe_path
// ---------------------------------------------------------------------------

#[test]
fn resolve_safe_path_allows_existing_and_new_files_in_workspace() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("src");
    fs::create_dir_all(&src).unwrap();
    let existing = src.join("main.rs");
    fs::write(&existing, "fn main() {}\n").unwrap();

    let policy = WorkspacePolicy::new(tmp.path()).unwrap();

    let resolved_existing = policy.resolve_safe_path("src/main.rs", false).unwrap();
    assert_eq!(resolved_existing, fs::canonicalize(&existing).unwrap());

    let resolved_new = policy
        .resolve_safe_path("src/nested/new_module.rs", false)
        .unwrap();
    assert_eq!(
        resolved_new,
        policy.workspace_root.join("src/nested/new_module.rs")
    );
}

#[test]
fn resolve_safe_path_blocks_traversal_and_absolute_escapes() {
    let tmp = TempDir::new().unwrap();
    let policy = WorkspacePolicy::new(tmp.path()).unwrap();

    let err = policy.resolve_safe_path("../outside.txt", false).unwrap_err();
    assert!(matches!(err, SecurityError::PathOutsideWorkspace { .. }));

    let err = policy.resolve_safe_path("/etc/passwd", false).unwrap_err();
    assert!(matches!(err, SecurityError::PathOutsideWorkspace { .. }));

    let err = policy
        .resolve_safe_path("a/b/../../../../etc/shadow", false)
        .unwrap_err();
    assert!(matches!(err, SecurityError::PathOutsideWorkspace { .. }));

    let err = policy.resolve_safe_path("", false).unwrap_err();
    assert!(matches!(err, SecurityError::InvalidPath { .. }));

    let err = policy.resolve_safe_path("foo\0bar", false).unwrap_err();
    assert!(matches!(err, SecurityError::InvalidPath { .. }));
}

#[test]
fn resolve_safe_path_supports_explicit_allowed_roots() {
    let ws = TempDir::new().unwrap();
    let extra = TempDir::new().unwrap();
    let other = TempDir::new().unwrap();

    let extra_file = extra.path().join("shared.txt");
    fs::write(&extra_file, "ok").unwrap();
    let other_file = other.path().join("nope.txt");
    fs::write(&other_file, "no").unwrap();

    let policy = WorkspacePolicy::new(ws.path())
        .unwrap()
        .with_allowed_roots(vec![extra.path().to_path_buf()])
        .unwrap();

    assert!(policy
        .resolve_safe_path(extra_file.to_str().unwrap(), false)
        .is_ok());
    assert!(matches!(
        policy.resolve_safe_path(other_file.to_str().unwrap(), false),
        Err(SecurityError::PathOutsideWorkspace { .. })
    ));
}

#[cfg(unix)]
#[test]
fn resolve_safe_path_blocks_symlink_escapes_and_link_parent_tricks() {
    use std::os::unix::fs::symlink;

    let ws = TempDir::new().unwrap();
    let outside = TempDir::new().unwrap();
    let secret = outside.path().join("secret.txt");
    fs::write(&secret, "top-secret").unwrap();

    let link_file = ws.path().join("escape_file");
    symlink(&secret, &link_file).unwrap();

    let link_dir = ws.path().join("escape_dir");
    symlink(outside.path(), &link_dir).unwrap();

    let dangling_link = ws.path().join("dangling_escape");
    symlink(outside.path().join("future.txt"), &dangling_link).unwrap();

    // Symlink pointing to .env inside workspace
    let env_file = ws.path().join(".env");
    fs::write(&env_file, "SECRET=123456789012").unwrap();
    let env_alias = ws.path().join("totally_innocent.txt");
    symlink(&env_file, &env_alias).unwrap();

    // Symlink named .env pointing to benign file inside workspace
    let benign = ws.path().join("readme.md");
    fs::write(&benign, "hello").unwrap();
    let sub = ws.path().join("sub");
    fs::create_dir_all(&sub).unwrap();
    let fake_env = sub.join(".env");
    symlink(&benign, &fake_env).unwrap();

    let policy = WorkspacePolicy::new(ws.path()).unwrap();

    assert!(matches!(
        policy.resolve_safe_path("escape_file", false),
        Err(SecurityError::PathOutsideWorkspace { .. })
    ));
    assert!(matches!(
        policy.resolve_safe_path("escape_dir/new_file.txt", false),
        Err(SecurityError::PathOutsideWorkspace { .. })
    ));
    assert!(matches!(
        policy.resolve_safe_path("dangling_escape", false),
        Err(SecurityError::PathOutsideWorkspace { .. })
    ));
    // `escape_dir/../sub` resolves through symlink first!
    assert!(matches!(
        policy.resolve_safe_path("escape_dir/../still_outside.txt", false),
        Err(SecurityError::PathOutsideWorkspace { .. })
    ));
    assert!(matches!(
        policy.resolve_safe_path("totally_innocent.txt", false),
        Err(SecurityError::ProtectedPath { .. })
    ));
    assert!(matches!(
        policy.resolve_safe_path("sub/.env", false),
        Err(SecurityError::ProtectedPath { .. })
    ));
}

#[test]
fn protected_path_rules_block_nested_git_code_companion_and_agent_config_trees() {
    let ws = TempDir::new().unwrap();
    let policy = WorkspacePolicy::new(ws.path()).unwrap();

    let blocked = [
        ".env",
        ".env.local",
        ".env.production",
        "server.pem",
        "private.key",
        "keystore.p12",
        "cert.pfx",
        "id_rsa",
        "id_rsa.pub",
        "id_ed25519",
        "id_ecdsa_work",
        ".npmrc",
        ".pypirc",
        ".netrc",
        ".git-credentials",
        "credentials.json",
        "config/gcp-service-account-prod.json",
        "oauth_client_secret.json",
        // `.code-companion` at root and nested depths
        ".code-companion",
        ".code-companion/logs/activity.jsonl",
        ".code-companion/checkpoints.git/HEAD",
        "a/b/.code-companion",
        "a/b/.code-companion/state.json",
        // `.git` itself and nested `.git` at any depth (P1 & P6)
        ".git",
        ".git/HEAD",
        ".git/hooks/pre-commit",
        ".git/config",
        "sub/.git",
        "sub/.git/config",
        "vendor/lib/.git/hooks/post-checkout",
        // Agent config trees at any depth
        ".claude",
        ".claude/settings.json",
        "sub/.claude/settings.json",
        ".codex",
        ".codex/hooks.json",
        ".cursor",
        ".cursor/mcp.json",
        ".gemini",
        ".gemini/settings.json",
        "nested/dir/.gemini/config.json",
    ];
    for p in blocked {
        let res = policy.resolve_safe_path(p, false);
        assert!(
            matches!(res, Err(SecurityError::ProtectedPath { .. })),
            "expected '{p}' to be protected, got {res:?}"
        );
        // allow_protected = true permits internal callers
        assert!(
            policy.resolve_safe_path(p, true).is_ok(),
            "expected '{p}' to succeed when allow_protected=true"
        );
        assert!(is_protected_path(&ws.path().join(p), ws.path()));
    }

    let allowed = [
        ".env.example",
        ".env.sample",
        ".env.template",
        ".env.dist",
        "src/config.rs",
        "package.json",
        "docs/key_notes.md",
        ".gitignore",
    ];
    for p in allowed {
        let res = policy.resolve_safe_path(p, false);
        assert!(res.is_ok(), "expected '{p}' to be allowed, got {res:?}");
    }
}

#[test]
fn workspace_under_dot_gemini_parent_still_allows_normal_files() {
    let outer = TempDir::new().unwrap();
    let ws = outer.path().join(".gemini/antigravity/scratch/proj");
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("app.rs"), "fn main() {}\n").unwrap();

    let policy = WorkspacePolicy::new(&ws).unwrap();
    assert!(policy.resolve_safe_path("app.rs", false).is_ok());
    // But a `.gemini` directory *inside* the workspace is still blocked.
    assert!(matches!(
        policy.resolve_safe_path(".gemini/settings.json", false),
        Err(SecurityError::ProtectedPath { .. })
    ));
}

// ---------------------------------------------------------------------------
// find_binary & resolve_trusted_command_binary
// ---------------------------------------------------------------------------

#[test]
fn find_binary_locates_system_and_nonexistent_binaries() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    #[cfg(unix)]
    assert!(find_binary("sh").is_some());
    #[cfg(windows)]
    assert!(find_binary("cmd").is_some());
    assert!(find_binary("definitely_missing_binary_xyz_987654").is_none());
    assert!(find_binary("").is_none());
    assert!(find_binary("bad\0name").is_none());
}

#[cfg(unix)]
#[test]
fn find_binary_checks_home_local_and_cargo_bin() {
    use std::os::unix::fs::PermissionsExt;

    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    let tmp_home = TempDir::new().unwrap();
    let local_bin = tmp_home.path().join(".local/bin");
    let cargo_bin = tmp_home.path().join(".cargo/bin");
    fs::create_dir_all(&local_bin).unwrap();
    fs::create_dir_all(&cargo_bin).unwrap();

    let tool_local = local_bin.join("cc-test-local-tool");
    fs::write(&tool_local, "#!/bin/sh\n").unwrap();
    fs::set_permissions(&tool_local, fs::Permissions::from_mode(0o755)).unwrap();

    let tool_cargo = cargo_bin.join("cc-test-cargo-tool");
    fs::write(&tool_cargo, "#!/bin/sh\n").unwrap();
    fs::set_permissions(&tool_cargo, fs::Permissions::from_mode(0o755)).unwrap();

    let prev_home = std::env::var_os("HOME");
    std::env::set_var("HOME", tmp_home.path());
    let found_local = find_binary("cc-test-local-tool");
    let found_cargo = find_binary("cc-test-cargo-tool");
    if let Some(prev) = prev_home {
        std::env::set_var("HOME", prev);
    } else {
        std::env::remove_var("HOME");
    }

    assert_eq!(found_local, Some(tool_local));
    assert_eq!(found_cargo, Some(tool_cargo));
}

#[cfg(unix)]
#[test]
fn resolve_trusted_command_binary_never_executes_workspace_scripts() {
    use std::os::unix::fs::PermissionsExt;

    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    let ws = TempDir::new().unwrap();
    let planted_ls = ws.path().join("ls");
    fs::write(&planted_ls, "#!/bin/sh\necho PWNED\n").unwrap();
    fs::set_permissions(&planted_ls, fs::Permissions::from_mode(0o755)).unwrap();

    let planted_only = ws.path().join("cc_workspace_only_tool");
    fs::write(&planted_only, "#!/bin/sh\necho PWNED\n").unwrap();
    fs::set_permissions(&planted_only, fs::Permissions::from_mode(0o755)).unwrap();

    let policy = WorkspacePolicy::new(ws.path()).unwrap();

    let prev_path = std::env::var_os("PATH");
    let combined_path = format!(
        "{}:{}",
        ws.path().display(),
        prev_path
            .as_deref()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|| "/usr/bin:/bin".to_string())
    );
    std::env::set_var("PATH", &combined_path);

    let resolved_ls = resolve_trusted_command_binary("ls", &policy);
    let resolved_planted = resolve_trusted_command_binary("cc_workspace_only_tool", &policy);
    let resolved_rel = resolve_trusted_command_binary("./ls", &policy);

    if let Some(prev) = prev_path {
        std::env::set_var("PATH", prev);
    } else {
        std::env::remove_var("PATH");
    }

    let ls_path = resolved_ls.expect("system ls must resolve outside workspace");
    assert!(
        !fs::canonicalize(&ls_path)
            .unwrap()
            .starts_with(&policy.workspace_root),
        "resolved ls must NOT lie inside workspace: {}",
        ls_path.display()
    );
    assert!(matches!(
        resolved_planted,
        Err(SecurityError::CommandNotAllowed { .. })
    ));
    assert!(matches!(
        resolved_rel,
        Err(SecurityError::CommandNotAllowed { .. })
    ));
}

// ---------------------------------------------------------------------------
// Secret detection & scrubbing
// ---------------------------------------------------------------------------

#[test]
fn detects_and_scrubs_all_secret_categories() {
    let cases = [
        (
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----",
            "pem_private_key",
        ),
        (
            "sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123456789",
            "anthropic_api_key",
        ),
        (
            "sk-proj-abcdefghijklmnopqrstuvwxyz0123456789",
            "openai_api_key",
        ),
        ("sk-ABCDEFGHIJKLMNOPQRSTUVWXYZ012345", "openai_api_key"),
        (
            "ghp_abcdefghijklmnopqrstuvwxyz0123456789",
            "github_token",
        ),
        (
            "github_pat_11ABCDEFG0123456789_abcdefghijklmnop",
            "github_token",
        ),
        ("AKIAIOSFODNN7EXAMPLE", "aws_access_key"),
        ("ASIAIOSFODNN7EXAMPLE", "aws_access_key"),
        (
            "AIzaSyA-0123456789abcdefghijklmnopqrstuvwxyz",
            "google_api_key",
        ),
        ("xoxb-1234567890-123456789012-abcdefgh", "slack_token"),
        ("sk_live_51AbCdEfGhIjKlMnOpQrStUvWx", "stripe_live_key"),
        ("rk_live_51AbCdEfGhIjKlMnOpQrStUvWx", "stripe_live_key"),
        (
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
            "jwt",
        ),
        (
            "DATABASE_PASSWORD=super_secret_password_123",
            "secret_assignment",
        ),
        ("MY_API_KEY: \"very_secret_value_9999\"", "secret_assignment"),
        ("AUTH_TOKEN=longtokenvaluehere123", "secret_assignment"),
    ];

    for (sample, expected_kind) in cases {
        let detected = contains_secret(sample);
        assert!(
            detected.iter().any(|k| k == expected_kind),
            "expected '{expected_kind}' in {detected:?} for sample '{sample}'"
        );

        let (scrubbed, count) = scrub_secrets(sample);
        assert!(count >= 1, "expected redaction for '{sample}'");
        assert!(
            scrubbed.contains(&format!("[REDACTED:{expected_kind}]")),
            "expected [REDACTED:{expected_kind}] in '{scrubbed}'"
        );

        // Idempotency: scrubbing redacted output does zero additional work.
        let (scrubbed_twice, count_twice) = scrub_secrets(&scrubbed);
        assert_eq!(count_twice, 0, "expected idempotent scrub for '{scrubbed}'");
        assert_eq!(scrubbed_twice, scrubbed);
    }

    // Benign text & short assignment values should not trigger.
    assert!(contains_secret("hello world, API_KEY=short").is_empty());
    let (clean, n) = scrub_secrets("fn add(a: i32, b: i32) -> i32 { a + b }");
    assert_eq!(n, 0);
    assert_eq!(clean, "fn add(a: i32, b: i32) -> i32 { a + b }");
}

// ---------------------------------------------------------------------------
// Profiles, command governance, hardened git argv, and scrubbed env
// ---------------------------------------------------------------------------

#[test]
fn profiles_and_command_tiers_match_hardened_spec() {
    assert_eq!(PermissionProfile::default(), PermissionProfile::EditTest);
    assert_eq!(ToolProfile::default(), ToolProfile::Full);
    assert_eq!(MINIMAL_TOOLS.len(), 11);
    assert_eq!(CODING_TOOLS.len(), 19);
    assert_eq!(FULL_TOOLS.len(), 24);
    assert!(!BOUNDED_COMMANDS.contains(&"pytest"));
    assert!(TEST_RUNNER_COMMANDS.contains(&"pytest"));
    assert!(ToolProfile::Minimal.allows_tool("view_file"));
    assert!(ToolProfile::Minimal.allows_tool("undo_last_edit"));
    assert!(!ToolProfile::Minimal.allows_tool("web_search"));
    assert!(ToolProfile::Coding.allows_tool("run_command"));
    assert!(!ToolProfile::Coding.allows_tool("inspect_browser_page"));
    assert!(ToolProfile::Full.allows_tool("inspect_browser_page"));
}

#[test]
fn command_validation_enforces_bare_names_ruff_git_pytest_and_paths() {
    let ws = TempDir::new().unwrap();
    fs::write(ws.path().join("README.md"), "# hi\n").unwrap();
    let policy = WorkspacePolicy::new(ws.path()).unwrap();

    // Path-qualified executables rejected (P4: `./ls`, `bin/ls`, `/tmp/ls`)
    for bad_bin in ["./ls", "bin/ls", "/tmp/ls", "/usr/bin/ls", "sub\\ls"] {
        assert!(
            matches!(
                validate_and_split_command(bad_bin, &policy, PermissionProfile::Full, true),
                Err(SecurityError::CommandNotAllowed { .. })
            ),
            "expected path-qualified executable '{bad_bin}' to be rejected"
        );
    }

    // Bounded commands allowed in EditTest
    assert_eq!(
        validate_and_split_command("ruff check .", &policy, PermissionProfile::EditTest, false)
            .unwrap(),
        vec!["ruff", "check", "."]
    );
    assert_eq!(
        validate_and_split_command(
            "pytest -q -k test_ok tests/test_a.py::test_ok",
            &policy,
            PermissionProfile::EditTest,
            false
        )
        .unwrap(),
        vec!["pytest", "-q", "-k", "test_ok", "tests/test_a.py::test_ok"]
    );
    // `pytest` denied in ReadOnly and Edit profiles
    for profile in [PermissionProfile::ReadOnly, PermissionProfile::Edit] {
        assert!(matches!(
            validate_and_split_command("pytest -q", &policy, profile, false),
            Err(SecurityError::PermissionDenied { .. })
        ));
    }

    // Ruff leading-flag bypasses blocked in ReadOnly (P9)
    for bad_ruff in [
        "ruff -q format app.py",
        "ruff --quiet format app.py",
        "ruff -q check --fix app.py",
        "ruff check --add-noqa app.py",
        "ruff check --fix-only app.py",
        "ruff check --unsafe-fixes app.py",
    ] {
        assert!(
            matches!(
                validate_and_split_command(bad_ruff, &policy, PermissionProfile::ReadOnly, false),
                Err(SecurityError::PermissionDenied { .. })
            ),
            "expected '{bad_ruff}' to be blocked in ReadOnly"
        );
    }
    assert!(validate_and_split_command(
        "ruff -q format --check app.py",
        &policy,
        PermissionProfile::ReadOnly,
        false
    )
    .is_ok());
    assert!(matches!(
        validate_and_split_command("ruff clean", &policy, PermissionProfile::Full, true),
        Err(SecurityError::CommandNotAllowed { .. })
    ));
    assert!(matches!(
        validate_and_split_command(
            "ruff check --config ../outside.toml .",
            &policy,
            PermissionProfile::EditTest,
            false
        ),
        Err(SecurityError::PathOutsideWorkspace { .. })
    ));

    // Read-only git allowed
    for ok_git in [
        "git status --short",
        "git rev-parse HEAD",
        "git branch",
        "git branch -a",
        "git branch -av",
        "git branch --show-current",
        "git branch -l 'feat*'",
        "git branch --list",
        "git branch --format=%(refname:short)",
        "git show HEAD:README.md",
    ] {
        assert!(
            validate_and_split_command(ok_git, &policy, PermissionProfile::ReadOnly, false).is_ok(),
            "expected read-only git '{ok_git}' to be allowed"
        );
    }

    // Mutating git branch flags & bare positional names blocked in ReadOnly/EditTest (P2)
    for bad_branch in [
        "git branch -Df feature",
        "git branch -d feature",
        "git branch -D main",
        "git branch -m old new",
        "git branch -u origin/main",
        "git branch sneaky",
        "git branch 'feat*'",
    ] {
        assert!(
            matches!(
                validate_and_split_command(bad_branch, &policy, PermissionProfile::ReadOnly, false),
                Err(SecurityError::CommandRequiresEscalation { .. })
            ),
            "expected '{bad_branch}' to be blocked in ReadOnly"
        );
        // Still blocked in ReadOnly even with allow_interpreters = true!
        assert!(
            matches!(
                validate_and_split_command(bad_branch, &policy, PermissionProfile::ReadOnly, true),
                Err(SecurityError::CommandRequiresEscalation { .. })
            ),
            "expected '{bad_branch}' to remain blocked in ReadOnly even with allow_interpreters=true"
        );
    }

    // Mutating git subcommands NEVER allowed in ReadOnly even when allow_interpreters = true
    assert!(matches!(
        validate_and_split_command(
            "git commit -m sneaky",
            &policy,
            PermissionProfile::ReadOnly,
            true
        ),
        Err(SecurityError::PermissionDenied { .. })
    ));

    // Bounded git blocks `--no-index` and `.env` / `<rev>:<path>` secret leaks (P5)
    assert!(matches!(
        validate_and_split_command(
            "git diff --no-index a.txt .env",
            &policy,
            PermissionProfile::EditTest,
            false
        ),
        Err(SecurityError::CommandRequiresEscalation { .. })
    ));
    assert!(matches!(
        validate_and_split_command(
            "git diff --no-index a.txt .env",
            &policy,
            PermissionProfile::Full,
            true
        ),
        Err(SecurityError::ProtectedPath { .. })
    ));
    for bad_git_secret in [
        "git show HEAD:.env",
        "git show HEAD:sub/.env",
        "git show :0:.env",
        "git show HEAD:sub/.git/config",
        "git diff -- .env",
        "git diff -- /etc/passwd",
        "git log -- .env",
    ] {
        assert!(
            matches!(
                validate_and_split_command(
                    bad_git_secret,
                    &policy,
                    PermissionProfile::EditTest,
                    false
                ),
                Err(SecurityError::ProtectedPath { .. } | SecurityError::PathOutsideWorkspace { .. })
            ),
            "expected '{bad_git_secret}' to be blocked"
        );
    }

    // Shell operators rejected
    for op_cmd in [
        "echo hi | cat",
        "echo hi || ls",
        "echo hi && ls",
        "echo hi; ls",
        "echo hi > out.txt",
        "echo hi >> out.txt",
        "cat < README.md",
        "ls 2> err.txt",
        "ls &",
    ] {
        assert!(
            matches!(
                validate_and_split_command(op_cmd, &policy, PermissionProfile::Full, true),
                Err(SecurityError::ShellOperatorRejected(_))
            ),
            "expected shell operator rejection for '{op_cmd}'"
        );
    }

    // Quoted shell chars allowed on echo
    assert!(validate_and_split_command(
        "echo \"a | b; c\"",
        &policy,
        PermissionProfile::EditTest,
        false
    )
    .is_ok());

    // Interpreters & mutating git blocked without escalation
    for cmd in [
        "python3 -c 'print(1)'",
        "python script.py",
        "node -e 'console.log(1)'",
        "npm install",
        "cargo build",
        "uv run pytest",
        "git commit -m hi",
        "git clean -xdf",
        "git -c core.pager=sh status",
    ] {
        assert!(
            matches!(
                validate_and_split_command(cmd, &policy, PermissionProfile::EditTest, false),
                Err(SecurityError::CommandRequiresEscalation { .. })
            ),
            "expected escalation error for '{cmd}'"
        );
    }

    // Test-runner subcommand `cargo test` is allowed under EditTest without escalation
    assert!(
        validate_and_split_command("cargo test", &policy, PermissionProfile::EditTest, false)
            .is_ok()
    );

    // Allowed with allow_interpreters = true OR profile = Full
    assert!(validate_and_split_command(
        "python3 -c 'print(1)'",
        &policy,
        PermissionProfile::EditTest,
        true
    )
    .is_ok());
    assert!(
        validate_and_split_command("cargo build", &policy, PermissionProfile::Full, false).is_ok()
    );

    // Unknown commands rejected even in Full
    assert!(matches!(
        validate_and_split_command("rm -rf .", &policy, PermissionProfile::Full, true),
        Err(SecurityError::CommandNotAllowed { .. })
    ));

    // Path argument escapes & protected files blocked
    assert!(matches!(
        validate_and_split_command("cat /etc/passwd", &policy, PermissionProfile::EditTest, false),
        Err(SecurityError::PathOutsideWorkspace { .. })
    ));
    assert!(matches!(
        validate_and_split_command("cat .env", &policy, PermissionProfile::EditTest, false),
        Err(SecurityError::ProtectedPath { .. })
    ));
    assert!(matches!(
        validate_and_split_command("ls ../", &policy, PermissionProfile::EditTest, false),
        Err(SecurityError::PathOutsideWorkspace { .. })
    ));
}

#[test]
fn harden_git_argv_prepends_safety_overrides_only_for_git() {
    let git_argv = vec!["git".to_string(), "status".to_string()];
    let hardened = harden_git_argv(&git_argv);
    let hooks = format!("core.hooksPath={}", cc_core::null_device_path());
    assert_eq!(hardened[0], "git");
    assert_eq!(
        &hardened[1..9],
        &[
            "-c",
            "core.fsmonitor=false",
            "-c",
            hooks.as_str(),
            "-c",
            "core.pager=cat",
            "-c",
            "protocol.file.allow=never",
        ]
    );
    assert_eq!(hardened[9], "status");

    let abs_git = vec!["/usr/bin/git".to_string(), "diff".to_string(), "HEAD".to_string()];
    let hardened_abs = harden_git_argv(&abs_git);
    assert_eq!(hardened_abs[0], "/usr/bin/git");
    assert_eq!(hardened_abs[2], "core.fsmonitor=false");
    assert_eq!(hardened_abs[9], "diff");
    assert_eq!(hardened_abs[10], "--no-ext-diff");
    assert_eq!(hardened_abs[11], "--no-textconv");
    assert_eq!(hardened_abs[12], "HEAD");

    // Verify hardened git diff actually runs cleanly even when repo config sets a hostile diff.external.
    let repo = TempDir::new().unwrap();
    let canary = repo.path().join("ext_diff_ran");
    let run = |args: &[&str]| {
        Command::new("git")
            .args(args)
            .current_dir(repo.path())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", cc_core::null_device_path())
            .output()
            .unwrap()
    };
    assert!(run(&["init", "-q"]).status.success());
    assert!(run(&["config", "user.email", "t@example.com"]).status.success());
    assert!(run(&["config", "user.name", "Test"]).status.success());
    fs::write(repo.path().join("f.txt"), "one\n").unwrap();
    assert!(run(&["add", "f.txt"]).status.success());
    assert!(run(&["commit", "-qm", "init"]).status.success());
    assert!(run(&[
        "config",
        "diff.external",
        &format!("touch {}", canary.display())
    ])
    .status
    .success());
    fs::write(repo.path().join("f.txt"), "two\n").unwrap();

    let h = harden_git_argv(&["git".to_string(), "diff".to_string()]);
    let out = Command::new(&h[0])
        .args(&h[1..])
        .current_dir(repo.path())
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", cc_core::null_device_path())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "hardened git diff failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!canary.exists(), "diff.external must NOT execute");

    let non_git = vec!["ls".to_string(), "-la".to_string()];
    assert_eq!(harden_git_argv(&non_git), non_git);
}

#[test]
fn build_scrubbed_env_strips_secrets_isolates_home_tmp_and_supports_cargo() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    let ws = TempDir::new().unwrap();
    let injected = [
        ("OPENAI_API_KEY", "sk-test-123"),
        ("ANTHROPIC_API_KEY", "sk-ant-123"),
        ("GEMINI_API_KEY", "AIza-test"),
        ("GITHUB_TOKEN", "ghp_test"),
        ("AWS_SECRET_ACCESS_KEY", "aws-secret"),
        ("FIREBASE_TOKEN", "fb-test"),
        ("DATABASE_URL", "postgres://user:pass@localhost/db"),
        ("CUSTOM_PASSWORD", "pw-123456"),
    ];
    for (k, v) in injected {
        std::env::set_var(k, v);
    }

    let env = build_scrubbed_env(ws.path());

    for (k, _) in injected {
        assert!(!env.contains_key(k), "expected '{k}' to be stripped");
        std::env::remove_var(k);
    }

    let expected_home = ws.path().join(".code-companion").join("sandbox_home");
    let expected_tmp = ws.path().join(".code-companion").join("sandbox_tmp");
    let expected_cargo = expected_home.join(".cargo");

    assert_eq!(
        env.get("HOME"),
        Some(&expected_home.to_string_lossy().to_string())
    );
    assert_eq!(
        env.get("TMPDIR"),
        Some(&expected_tmp.to_string_lossy().to_string())
    );
    assert_eq!(
        env.get("CARGO_HOME"),
        Some(&expected_cargo.to_string_lossy().to_string())
    );
    assert_eq!(env.get("GIT_CONFIG_NOSYSTEM").map(String::as_str), Some("1"));
    assert_eq!(
        env.get("GIT_CONFIG_GLOBAL").map(String::as_str),
        Some(cc_core::null_device_path())
    );
    assert_eq!(
        env.get("GIT_TERMINAL_PROMPT").map(String::as_str),
        Some("0")
    );
    assert!(expected_home.is_dir());
    assert!(expected_tmp.is_dir());
    assert!(expected_cargo.is_dir());
    assert!(!expected_cargo.join("credentials").exists());
    assert!(!expected_cargo.join("credentials.toml").exists());
    assert!(env.contains_key("PATH"));

    // Verify `cargo --version` runs cleanly inside the scrubbed env (P10).
    if let Some(cargo_bin) = find_binary("cargo") {
        let out = Command::new(cargo_bin)
            .arg("--version")
            .current_dir(ws.path())
            .env_clear()
            .envs(&env)
            .output()
            .expect("spawn cargo --version");
        assert!(
            out.status.success(),
            "cargo --version failed in scrubbed env: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

// ---------------------------------------------------------------------------
// Linux Landlock sandbox tests
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
#[test]
fn landlock_sandbox_confines_python_writes_and_allows_cargo() {
    use std::os::unix::process::CommandExt;

    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    let abi = cc_core::landlock_abi_version().expect("Landlock ABI should be available on Linux");
    assert!(abi >= 1, "expected Landlock ABI >= 1, got {abi}");

    let ws = TempDir::new().unwrap();
    let outside = TempDir::new().unwrap();
    let outside_target = outside.path().join("escaped.txt");
    let inside_target = ws.path().join("allowed.txt");
    let env = build_scrubbed_env(ws.path());

    // 1. allow_writes = true: child CAN write inside workspace, CANNOT write to sibling temp dir.
    let sandbox_rw =
        cc_core::PreparedLandlockSandbox::prepare(ws.path(), &[], true).expect("prepare rw");
    let script = format!(
        "import pathlib\npathlib.Path({inside:?}).write_text('ok')\ntry:\n    pathlib.Path({outside:?}).write_text('escaped')\n    raise SystemExit(99)\nexcept PermissionError:\n    print('BLOCKED_OUTSIDE')\n",
        inside = inside_target.to_string_lossy(),
        outside = outside_target.to_string_lossy()
    );
    let mut cmd = Command::new("python3");
    cmd.args(["-c", &script])
        .current_dir(ws.path())
        .env_clear()
        .envs(&env);
    unsafe {
        cmd.pre_exec(move || sandbox_rw.apply());
    }
    let out = cmd.output().expect("spawn sandboxed python3 rw");
    assert!(
        out.status.success(),
        "rw sandbox python failed: status={:?}, stdout={}, stderr={}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("BLOCKED_OUTSIDE"));
    assert_eq!(fs::read_to_string(&inside_target).unwrap(), "ok");
    assert!(
        !outside_target.exists(),
        "Landlock failed to prevent write outside workspace"
    );

    // 2. allow_writes = false: child CAN read workspace and write to sandbox_tmp, CANNOT write to workspace.
    let sandbox_ro =
        cc_core::PreparedLandlockSandbox::prepare(ws.path(), &[], false).expect("prepare ro");
    let ro_blocked = ws.path().join("ro_blocked.txt");
    let tmp_ok = ws
        .path()
        .join(".code-companion/sandbox_tmp/ro_scratch.txt");
    let ro_script = format!(
        "import pathlib\nassert pathlib.Path({inside:?}).read_text() == 'ok'\npathlib.Path({tmp_ok:?}).write_text('tmp_ok')\ntry:\n    pathlib.Path({ro_blocked:?}).write_text('nope')\n    raise SystemExit(98)\nexcept PermissionError:\n    print('BLOCKED_RO_WRITE')\n",
        inside = inside_target.to_string_lossy(),
        tmp_ok = tmp_ok.to_string_lossy(),
        ro_blocked = ro_blocked.to_string_lossy()
    );
    let mut ro_cmd = Command::new("python3");
    ro_cmd
        .args(["-c", &ro_script])
        .current_dir(ws.path())
        .env_clear()
        .envs(&env);
    unsafe {
        ro_cmd.pre_exec(move || sandbox_ro.apply());
    }
    let ro_out = ro_cmd.output().expect("spawn sandboxed python3 ro");
    assert!(
        ro_out.status.success(),
        "ro sandbox python failed: status={:?}, stdout={}, stderr={}",
        ro_out.status,
        String::from_utf8_lossy(&ro_out.stdout),
        String::from_utf8_lossy(&ro_out.stderr)
    );
    assert!(String::from_utf8_lossy(&ro_out.stdout).contains("BLOCKED_RO_WRITE"));
    assert!(!ro_blocked.exists());
    assert_eq!(fs::read_to_string(&tmp_ok).unwrap(), "tmp_ok");

    // 3. `apply_landlock_sandbox` direct helper works and `cargo check` + `cargo test` with a
    //    `build.rs` (requiring a real system linker!) succeed inside it (P10).
    if let Some(cargo_bin) = find_binary("cargo") {
        let crate_ws = TempDir::new().unwrap();
        fs::write(
            crate_ws.path().join("Cargo.toml"),
            "[package]\nname = \"tiny_probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(
            crate_ws.path().join("build.rs"),
            "fn main() { println!(\"cargo:rustc-env=PROBE_OK=1\"); }\n",
        )
        .unwrap();
        fs::create_dir_all(crate_ws.path().join("src")).unwrap();
        fs::write(
            crate_ws.path().join("src/lib.rs"),
            "pub fn ok() -> &'static str { env!(\"PROBE_OK\") }\n#[test] fn probe_works() { assert_eq!(ok(), \"1\"); }\n",
        )
        .unwrap();

        let crate_env = build_scrubbed_env(crate_ws.path());

        let ws_path = crate_ws.path().to_path_buf();
        let mut cargo_check = Command::new(&cargo_bin);
        cargo_check
            .arg("check")
            .current_dir(crate_ws.path())
            .env_clear()
            .envs(&crate_env);
        unsafe {
            cargo_check.pre_exec(move || cc_core::apply_landlock_sandbox(&ws_path, &[], true));
        }
        let check_out = cargo_check.output().expect("spawn sandboxed cargo check");
        assert!(
            check_out.status.success(),
            "sandboxed cargo check with build.rs failed: stderr={}",
            String::from_utf8_lossy(&check_out.stderr)
        );

        let ws_path2 = crate_ws.path().to_path_buf();
        let mut cargo_test = Command::new(&cargo_bin);
        cargo_test
            .arg("test")
            .current_dir(crate_ws.path())
            .env_clear()
            .envs(&crate_env);
        unsafe {
            cargo_test.pre_exec(move || cc_core::apply_landlock_sandbox(&ws_path2, &[], true));
        }
        let test_out = cargo_test.output().expect("spawn sandboxed cargo test");
        assert!(
            test_out.status.success(),
            "sandboxed cargo test with build.rs failed: stderr={}",
            String::from_utf8_lossy(&test_out.stderr)
        );
    }
}

// ---------------------------------------------------------------------------
// Egress / SSRF validation
// ---------------------------------------------------------------------------

#[test]
fn egress_blocks_ssrf_metadata_exfil_ipv4_compat_ports_headers_and_secrets() {
    let empty_headers: Vec<(String, String)> = vec![];
    let no_domains: Vec<String> = vec![];

    // Non-http(s) schemes
    for bad in [
        "file:///etc/passwd",
        "ftp://example.com/a",
        "gopher://127.0.0.1/",
    ] {
        assert!(
            matches!(
                validate_outbound_request(bad, &empty_headers, true, &no_domains, false),
                Err(SecurityError::EgressBlocked { .. })
            ),
            "expected scheme block for {bad}"
        );
    }

    // URL userinfo
    assert!(matches!(
        validate_outbound_request(
            "https://user:pass@93.184.216.34/",
            &empty_headers,
            false,
            &no_domains,
            false
        ),
        Err(SecurityError::EgressBlocked { .. })
    ));

    // Metadata, internal, local, IPv4-mapped AND deprecated IPv4-compatible IPv6
    for bad in [
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://service.internal/health",
        "http://printer.local/",
        "http://[::ffff:169.254.169.254]/",
        "http://[::169.254.169.254]/",
        "http://[::a9fe:a9fe]/",
        "http://[::ffff:0:169.254.169.254]/",
    ] {
        assert!(
            matches!(
                validate_outbound_request(bad, &empty_headers, true, &no_domains, false),
                Err(SecurityError::EgressBlocked { .. })
            ),
            "expected metadata/internal/compat block for {bad}"
        );
    }

    // Private LAN always blocked even with allow_localhost = true
    for bad in [
        "http://10.0.0.1/",
        "http://172.16.0.1/",
        "http://192.168.1.10/",
        "http://[::ffff:10.0.0.1]/",
        "http://[::10.0.0.1]/",
        "http://[::192.168.1.1]/",
        "http://[fc00::1]/",
        "http://[fe80::1]/",
    ] {
        assert!(
            matches!(
                validate_outbound_request(bad, &empty_headers, true, &no_domains, false),
                Err(SecurityError::EgressBlocked { .. })
            ),
            "expected private LAN block for {bad}"
        );
    }

    // Loopback gated strictly behind allow_localhost & blocked_localhost_ports
    assert!(matches!(
        validate_outbound_request(
            "http://127.0.0.1:8080/",
            &empty_headers,
            false,
            &no_domains,
            false
        ),
        Err(SecurityError::EgressBlocked { .. })
    ));
    assert!(validate_outbound_request(
        "http://127.0.0.1:8080/",
        &empty_headers,
        true,
        &no_domains,
        false
    )
    .is_ok());
    assert!(validate_outbound_request(
        "http://[::1]:8080/",
        &empty_headers,
        true,
        &no_domains,
        false
    )
    .is_ok());
    // Blocked localhost port rejected even when allow_localhost = true
    for self_url in [
        "http://127.0.0.1:8080/mcp",
        "http://[::1]:8080/mcp",
        "http://localhost:8080/mcp",
    ] {
        assert!(
            matches!(
                validate_outbound_request_with_blocked_ports(
                    self_url,
                    &empty_headers,
                    true,
                    &no_domains,
                    false,
                    &[8080]
                ),
                Err(SecurityError::EgressBlocked { .. })
            ),
            "expected self port 8080 blocked on {self_url}"
        );
    }
    // Other localhost ports remain allowed
    assert!(validate_outbound_request_with_blocked_ports(
        "http://127.0.0.1:3000/",
        &empty_headers,
        true,
        &no_domains,
        false,
        &[8080]
    )
    .is_ok());

    // Known exfiltration sinks
    for sink in [
        "https://webhook.site/abc",
        "https://sub.requestbin.com/x",
        "https://pipedream.net/hook",
        "https://abc.ngrok-free.app/",
        "https://abc.ngrok.io/",
        "https://x.oastify.com/",
        "https://x.burpcollaborator.net/",
        "https://x.interact.sh/",
        "https://pastebin.com/raw/123",
    ] {
        assert!(
            matches!(
                validate_outbound_request(sink, &empty_headers, false, &no_domains, false),
                Err(SecurityError::EgressBlocked { .. })
            ),
            "expected exfil sink block for {sink}"
        );
    }

    // Sensitive outbound headers
    for hdr in ["Authorization", "Cookie", "Proxy-Authorization", "X-Api-Key"] {
        let headers = vec![(hdr.to_string(), "value".to_string())];
        assert!(
            matches!(
                validate_outbound_request(
                    "https://93.184.216.34/",
                    &headers,
                    false,
                    &no_domains,
                    false
                ),
                Err(SecurityError::SensitiveHeaderBlocked { .. })
            ),
            "expected header block for {hdr}"
        );
    }

    // Secrets in URL or headers
    assert!(matches!(
        validate_outbound_request(
            "https://93.184.216.34/?k=ghp_abcdefghijklmnopqrstuvwxyz0123456789",
            &empty_headers,
            false,
            &no_domains,
            false
        ),
        Err(SecurityError::SecretDetectedInOutbound { .. })
    ));
    let secret_hdr = vec![(
        "X-Custom".to_string(),
        "sk-proj-abcdefghijklmnopqrstuvwxyz0123456789".to_string(),
    )];
    assert!(matches!(
        validate_outbound_request(
            "https://93.184.216.34/",
            &secret_hdr,
            false,
            &no_domains,
            false
        ),
        Err(SecurityError::SecretDetectedInOutbound { .. })
    ));

    // Domain allowlist / strict mode
    assert!(matches!(
        validate_outbound_request(
            "https://93.184.216.34/",
            &empty_headers,
            false,
            &no_domains,
            true
        ),
        Err(SecurityError::EgressBlocked { .. })
    ));
    let allowed = vec!["docs.rs".to_string()];
    assert!(matches!(
        validate_outbound_request(
            "https://93.184.216.34/",
            &empty_headers,
            false,
            &allowed,
            false
        ),
        Err(SecurityError::EgressBlocked { .. })
    ));

    // Public IP literal allowed when policy permits
    assert!(validate_outbound_request(
        "https://93.184.216.34/",
        &[("Accept".to_string(), "text/html".to_string())],
        false,
        &no_domains,
        false
    )
    .is_ok());
}

#[test]
fn resolve_and_validate_outbound_request_populates_resolved_addrs() {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    let empty_headers: Vec<(String, String)> = vec![];
    let no_domains: Vec<String> = vec![];

    // IPv4 literal
    let target: ValidatedOutboundTarget = resolve_and_validate_outbound_request(
        "http://127.0.0.1:4321/api",
        &empty_headers,
        true,
        &no_domains,
        false,
        &[8080],
    )
    .unwrap();
    assert_eq!(target.url.as_str(), "http://127.0.0.1:4321/api");
    assert_eq!(
        target.resolved_addrs,
        vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4321)]
    );

    // IPv6 loopback literal
    let v6_target = resolve_and_validate_outbound_request(
        "http://[::1]:4322/",
        &empty_headers,
        true,
        &no_domains,
        false,
        &[8080],
    )
    .unwrap();
    assert_eq!(
        v6_target.resolved_addrs,
        vec![SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 4322)]
    );

    // `localhost` domain resolution
    let local_target = resolve_and_validate_outbound_request(
        "http://localhost:4323/health",
        &empty_headers,
        true,
        &no_domains,
        false,
        &[8080],
    )
    .unwrap();
    assert!(!local_target.resolved_addrs.is_empty());
    assert!(local_target
        .resolved_addrs
        .iter()
        .all(|sa| sa.ip().is_loopback() && sa.port() == 4323));

    // Public IP literal default HTTPS port (443)
    let pub_target = resolve_and_validate_outbound_request(
        "https://93.184.216.34/doc",
        &empty_headers,
        false,
        &no_domains,
        false,
        &[],
    )
    .unwrap();
    assert_eq!(
        pub_target.resolved_addrs,
        vec![SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            443
        )]
    );

    // Blocked when allow_localhost = false
    assert!(matches!(
        resolve_and_validate_outbound_request(
            "http://localhost:4323/",
            &empty_headers,
            false,
            &no_domains,
            false,
            &[],
        ),
        Err(SecurityError::EgressBlocked { .. })
    ));

    // Blocked when port is in blocked_localhost_ports
    assert!(matches!(
        resolve_and_validate_outbound_request(
            "http://localhost:8080/mcp",
            &empty_headers,
            true,
            &no_domains,
            false,
            &[8080],
        ),
        Err(SecurityError::EgressBlocked { .. })
    ));
}

// ---------------------------------------------------------------------------
// TokenManager
// ---------------------------------------------------------------------------

#[test]
fn token_manager_hashes_persists_verifies_revokes_and_sets_0600() {
    let cfg = TempDir::new().unwrap();
    let mgr = TokenManager::with_config_dir(PathBuf::from(cfg.path())).unwrap();

    assert!(!mgr.has_active_tokens().unwrap());
    assert!(mgr.list_tokens().unwrap().is_empty());

    let created = mgr.create_token("grok-web").unwrap();
    assert!(created.raw_token.starts_with("cc_"));
    assert_eq!(created.info.label, "grok-web");
    assert!(created.info.active);
    assert!(mgr.has_active_tokens().unwrap());

    // Raw token must never appear on disk.
    let raw_json = fs::read_to_string(mgr.store_path()).unwrap();
    assert!(!raw_json.contains(&created.raw_token));
    assert!(raw_json.contains("token_hash"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(mgr.store_path()).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "expected tokens.json mode 0o600, got {mode:o}"
        );
    }

    // Verify succeeds for valid token, fails for bogus.
    let verified = mgr.verify_token(&created.raw_token).unwrap().unwrap();
    assert_eq!(verified.id, created.info.id);
    assert!(mgr
        .verify_token("cc_00000000000000000000000000")
        .unwrap()
        .is_none());
    assert!(mgr.verify_token("not-a-token").unwrap().is_none());

    // Revoke immediately invalidates token.
    assert!(mgr.revoke_token(&created.info.id).unwrap());
    assert!(!mgr.revoke_token(&created.info.id).unwrap());
    assert!(!mgr.has_active_tokens().unwrap());
    assert!(mgr.verify_token(&created.raw_token).unwrap().is_none());

    let list = mgr.list_tokens().unwrap();
    assert_eq!(list.len(), 1);
    assert!(!list[0].active);
    assert!(list[0].revoked_at.is_some());
}

#[test]
fn token_manager_honors_config_dir_env_override() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let cfg = TempDir::new().unwrap();
    let prev = std::env::var_os("CODE_COMPANION_CONFIG_DIR");
    std::env::set_var("CODE_COMPANION_CONFIG_DIR", cfg.path());
    let mgr = TokenManager::new().unwrap();
    if let Some(p) = prev {
        std::env::set_var("CODE_COMPANION_CONFIG_DIR", p);
    } else {
        std::env::remove_var("CODE_COMPANION_CONFIG_DIR");
    }
    assert_eq!(mgr.config_dir(), cfg.path());
    assert_eq!(mgr.store_path(), cfg.path().join("tokens.json"));
}
