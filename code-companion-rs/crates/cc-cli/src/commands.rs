use std::collections::{BTreeMap, HashMap};
use std::io::{BufRead, BufReader, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{anyhow, Context};
use cc_core::{
    build_scrubbed_env, find_binary, validate_public_url, OAuthClientManager, TokenManager,
    WorkspacePolicy,
};
use cc_storage::{ensure_state_dir, ActivityLedger, CheckpointManager, EntryStatus, LedgerEntry};
use cc_tools::browser::find_chromium_binary;
use cc_verify::{
    approve_current_test_changes, evaluate_stop_gate_with_options,
    extract_session_id_from_hook_json, format_report, install_hook, record_session_start,
    scan_agent_configs, uninstall_hook, CheckHitStats, CheckHitStore, GateOutcome, GateState,
    ReportFormat, RunTestsMode, VerifierEngine, VerifyOptions,
};
use serde::Serialize;

use crate::cli::{
    CheckpointAction, HookAction, HookAgentArg, OauthAction, OutputFormatArg, RunTestsModeArg,
    ServiceAction, ServiceOsArg, TokenAction, TunnelArg,
};

pub fn resolve_workspace_root(opt: Option<PathBuf>) -> anyhow::Result<PathBuf> {
    let raw = match opt.filter(|p| !p.as_os_str().is_empty()) {
        Some(p) => p,
        None => match std::env::var_os("ZED_WORKSPACE_ROOT").filter(|v| !v.is_empty()) {
            Some(zed_root) => PathBuf::from(zed_root),
            None => std::env::current_dir().context("Failed to determine current directory")?,
        },
    };
    Ok(std::fs::canonicalize(&raw).unwrap_or(raw))
}

fn parse_hook_stdin_payload(raw: &str) -> (Option<String>, bool) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return (None, false);
    }
    let is_json_obj = serde_json::from_str::<serde_json::Value>(trimmed)
        .map(|v| v.is_object())
        .unwrap_or(false);
    let sid = extract_session_id_from_hook_json(trimmed);
    (sid, is_json_obj)
}

/// Resolves the effective hook session ID and reports whether a JSON hook payload was piped on stdin
/// (as agent hosts such as Codex CLI and Claude Code always supply when running hooks).
fn resolve_hook_input(session_id: Option<String>) -> (Option<String>, bool) {
    let explicit = session_id.filter(|s| !s.trim().is_empty());
    let stdin = std::io::stdin();
    let (stdin_sid, has_json_hook_stdin) = if !stdin.is_terminal() {
        let mut buf = String::new();
        if stdin.lock().take(64 * 1024).read_to_string(&mut buf).is_ok() {
            parse_hook_stdin_payload(&buf)
        } else {
            (None, false)
        }
    } else {
        (None, false)
    };
    (explicit.or(stdin_sid), has_json_hook_stdin)
}

#[cfg(target_os = "linux")]
fn print_linux_bwrap_hints() {
    if find_binary("bwrap").is_none() {
        println!("         Install bubblewrap:");
        println!("           Debian/Ubuntu/Kali: sudo apt-get install -y bubblewrap");
        println!("           Fedora/RHEL:        sudo dnf install -y bubblewrap");
        println!("           Arch/Manjaro:       sudo pacman -S --needed bubblewrap");
        println!("           openSUSE:           sudo zypper install -y bubblewrap");
        println!("           Alpine:             sudo apk add bubblewrap");
    }

    let mut printed_sysctl = false;
    if let Ok(v) = std::fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
    {
        if v.trim() == "1" {
            println!("         AppArmor restricts unprivileged user namespaces (Ubuntu 24.04+):");
            println!("           sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0");
            printed_sysctl = true;
        }
    }
    if let Ok(v) = std::fs::read_to_string("/proc/sys/kernel/unprivileged_userns_clone") {
        if v.trim() == "0" {
            println!("         Unprivileged user namespace cloning is disabled:");
            println!("           sudo sysctl -w kernel.unprivileged_userns_clone=1");
            printed_sysctl = true;
        }
    }
    if let Ok(v) = std::fs::read_to_string("/proc/sys/user/max_user_namespaces") {
        if v.trim() == "0" {
            println!("         max_user_namespaces is 0:");
            println!("           sudo sysctl -w user.max_user_namespaces=15000");
            printed_sysctl = true;
        }
    }
    if !printed_sysctl {
        println!(
            "         Check userns sysctls (kernel.apparmor_restrict_unprivileged_userns, kernel.unprivileged_userns_clone, user.max_user_namespaces) or container seccomp policy."
        );
    }
}

pub fn run_doctor(root: Option<PathBuf>) -> anyhow::Result<i32> {
    let workspace = resolve_workspace_root(root)?;
    let mut has_failure = false;
    println!("Code Companion Doctor v{}", env!("CARGO_PKG_VERSION"));
    println!("Workspace: {}", workspace.display());
    println!();

    println!("Toolchain:");
    for bin in ["git", "ruff", "pytest", "cargo", "node"] {
        match find_binary(bin) {
            Some(path) => println!("  [OK]   {bin:<10} {}", path.display()),
            None => println!("  [WARN] {bin:<10} not found in PATH / ~/.local/bin / ~/.cargo/bin"),
        }
    }
    if let Some(path) = find_binary("python3") {
        println!("  [OK]   {:<10} {}", "python3", path.display());
    } else if let Some(path) = find_binary("python") {
        println!(
            "  [OK]   {:<10} {} (fallback for python3)",
            "python",
            path.display()
        );
    } else if let Some(path) = find_binary("py") {
        println!(
            "  [OK]   {:<10} {} (fallback for python3)",
            "py",
            path.display()
        );
    } else {
        println!(
            "  [WARN] {:<10} not found (checked python3, python, py in PATH / ~/.local/bin / ~/.cargo/bin)",
            "python3"
        );
    }
    match find_chromium_binary() {
        Some(path) => println!("  [OK]   {:<10} {}", "chromium", path.display()),
        None => println!(
            "  [WARN] {:<10} not found (browser inspection will fall back to diagnostics)",
            "chromium"
        ),
    }

    println!("\nSecurity & State:");
    match ensure_state_dir(&workspace) {
        Ok(dir) => println!("  [OK]   state dir  {}", dir.display()),
        Err(e) => {
            println!("  [FAIL] state dir  {e}");
            has_failure = true;
        }
    }

    #[cfg(target_os = "linux")]
    match cc_core::CleanRoomSession::prepare(cc_core::CleanRoomOptions {
        workspace_root: workspace.clone(),
        allow_writes: false,
        allow_network: false,
        ..Default::default()
    }) {
        Ok(session) => println!(
            "  [OK]   clean-room bwrap available ({}; private net + decoy masking)",
            session.bwrap_path().display()
        ),
        Err(e) => {
            println!("  [WARN] clean-room unavailable ({e})");
            print_linux_bwrap_hints();
        }
    }

    #[cfg(target_os = "linux")]
    match cc_core::landlock_abi_version() {
        Ok(abi) => println!("  [OK]   landlock   kernel ABI v{abi} available"),
        Err(e) => println!("  [WARN] landlock   unavailable ({e})"),
    }

    #[cfg(target_os = "macos")]
    match cc_core::CleanRoomSession::prepare(cc_core::CleanRoomOptions {
        workspace_root: workspace.clone(),
        allow_writes: false,
        allow_network: false,
        ..Default::default()
    }) {
        Ok(session) => println!(
            "  [OK]   clean-room sandbox-exec available ({}; Apple-deprecated Seatbelt SBPL: hard read/write/network denies only — no Linux bwrap .env canary decoys or canary tripwire)",
            session.bwrap_path().display()
        ),
        Err(e) => println!("  [WARN] clean-room unavailable ({e})"),
    }

    #[cfg(target_os = "macos")]
    println!("  [INFO] landlock   Linux-only kernel feature (unavailable on macos)");

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        println!(
            "  [WARN] clean-room unavailable on {} (fails closed by default; use Linux or WSL2 for bubblewrap isolation, or pass --unsafe-no-sandbox only if you accept reduced isolation)",
            std::env::consts::OS
        );
        println!(
            "  [INFO] landlock   Linux-only kernel feature (unavailable on {})",
            std::env::consts::OS
        );
    }

    match TokenManager::new() {
        Ok(mgr) => match mgr.list_tokens() {
            Ok(ts) => {
                let active = ts.iter().filter(|t| t.active && !t.is_expired()).count();
                println!(
                    "  [OK]   tokens     {} active (store: {})",
                    active,
                    mgr.store_path().display()
                );
            }
            Err(e) => {
                println!("  [FAIL] tokens     {e}");
                has_failure = true;
            }
        },
        Err(e) => {
            println!("  [FAIL] tokens     {e}");
            has_failure = true;
        }
    }

    match OAuthClientManager::new() {
        Ok(mgr) => match mgr.list_clients() {
            Ok(cs) => {
                let active = cs.iter().filter(|c| c.active).count();
                println!(
                    "  [OK]   oauth      {} active client(s) (store: {})",
                    active,
                    mgr.store_path().display()
                );
            }
            Err(e) => {
                println!("  [FAIL] oauth      {e}");
                has_failure = true;
            }
        },
        Err(e) => {
            println!("  [FAIL] oauth      {e}");
            has_failure = true;
        }
    }

    match ActivityLedger::new(&workspace) {
        Ok(ledger) => match ledger.verify_chain() {
            Ok(count) => println!("  [OK]   ledger     hash chain verified ({count} entries)"),
            Err(e) => {
                println!("  [FAIL] ledger     chain integrity error: {e}");
                has_failure = true;
            }
        },
        Err(e) => {
            println!("  [FAIL] ledger     {e}");
            has_failure = true;
        }
    }

    match CheckpointManager::new(&workspace) {
        Ok(cp) => match cp.list_checkpoints(1000) {
            Ok(items) => println!("  [OK]   checkpoints {} stored (shadow-git)", items.len()),
            Err(e) => {
                println!("  [FAIL] checkpoints {e}");
                has_failure = true;
            }
        },
        Err(e) => {
            println!("  [FAIL] checkpoints {e}");
            has_failure = true;
        }
    }

    println!("\nAgent Hooks:");
    match scan_agent_configs(&workspace) {
        Ok(scan) => {
            println!(
                "  [{}] hooks scan {} config file(s), {} hook(s), {} finding(s)",
                if scan.findings.is_empty() {
                    "OK"
                } else {
                    "WARN"
                },
                scan.scanned_files.len(),
                scan.hooks_found.len(),
                scan.findings.len()
            );
            for finding in &scan.findings {
                println!(
                    "         - [{:?}] {}: {}",
                    finding.severity, finding.config_path, finding.message
                );
            }
        }
        Err(e) => {
            println!("  [FAIL] hooks scan {e}");
            has_failure = true;
        }
    }

    Ok(if has_failure { 1 } else { 0 })
}

pub fn run_token(action: TokenAction) -> anyhow::Result<()> {
    let mgr = TokenManager::new()?;
    match action {
        TokenAction::Create { label } => {
            let created = mgr.create_token(&label)?;
            println!("Created token (save now; plaintext is never stored on disk):");
            println!("  ID:     {}", created.info.id);
            println!("  Label:  {}", created.info.label);
            println!("  Prefix: {}", created.info.prefix);
            println!("  Token:  {}", created.raw_token);
        }
        TokenAction::List => {
            let tokens = mgr.list_tokens()?;
            if tokens.is_empty() {
                println!("No tokens stored in {}.", mgr.store_path().display());
            } else {
                println!(
                    "{:<18} {:<16} {:<14} {:<10} CREATED",
                    "ID", "LABEL", "PREFIX", "STATUS"
                );
                for t in tokens {
                    let status = if !t.active {
                        "revoked"
                    } else if t.is_expired() {
                        "expired"
                    } else {
                        "active"
                    };
                    println!(
                        "{:<18} {:<16} {:<14} {:<10} {}",
                        t.id, t.label, t.prefix, status, t.created_at
                    );
                }
            }
        }
        TokenAction::Revoke { id } => {
            if mgr.revoke_token(&id)? {
                println!("Revoked token '{id}'.");
            } else {
                println!("Token '{id}' was not found or already revoked.");
            }
        }
    }
    Ok(())
}

pub fn run_oauth(action: OauthAction) -> anyhow::Result<()> {
    let oauth_mgr = OAuthClientManager::new()?;
    let token_mgr = TokenManager::new()?;
    match action {
        OauthAction::Create {
            label,
            redirect_uris,
            allow_no_pkce,
        } => {
            let created = oauth_mgr.create_client(&label, &redirect_uris, !allow_no_pkce)?;
            println!("Created OAuth 2.1 client (save client_secret now; plaintext is never stored on disk):");
            println!("  Label:         {}", created.info.label);
            println!("  Client ID:     {}", created.info.client_id);
            println!("  Client Secret: {}", created.client_secret);
            println!(
                "  PKCE (S256):   {}",
                if created.info.require_pkce {
                    "required"
                } else {
                    "optional (--allow-no-pkce)"
                }
            );
            println!("  Redirect URIs:");
            for uri in &created.info.redirect_uris {
                println!("    - {uri}");
            }
            if allow_no_pkce {
                println!(
                    "  Note: --allow-no-pkce is enabled. client_secret and owner consent are still required."
                );
            }
        }
        OauthAction::List => {
            let clients = oauth_mgr.list_clients()?;
            if clients.is_empty() {
                println!("No OAuth clients stored in {}.", oauth_mgr.store_path().display());
            } else {
                println!(
                    "{:<22} {:<14} {:<9} {:<6} {:<8} REDIRECT URIS",
                    "CLIENT ID", "LABEL", "STATUS", "PKCE", "REFRESH"
                );
                for c in clients {
                    let status = if c.active { "active" } else { "revoked" };
                    let pkce = if c.require_pkce { "S256" } else { "opt" };
                    println!(
                        "{:<22} {:<14} {:<9} {:<6} {:<8} {}",
                        c.client_id,
                        c.label,
                        status,
                        pkce,
                        c.active_refresh_tokens,
                        c.redirect_uris.join(", ")
                    );
                }
            }
        }
        OauthAction::Revoke { client_id } => {
            let client_revoked = oauth_mgr.revoke_client(&client_id)?;
            let tokens_revoked = token_mgr.revoke_tokens_for_oauth_client(&client_id)?;
            if client_revoked || tokens_revoked > 0 {
                println!(
                    "Revoked OAuth client '{client_id}' (client_revoked={client_revoked}, access_tokens_revoked={tokens_revoked})."
                );
            } else {
                println!("OAuth client '{client_id}' was not found or already revoked.");
            }
        }
    }
    Ok(())
}

pub fn run_checkpoint(root: Option<PathBuf>, action: CheckpointAction) -> anyhow::Result<()> {
    let workspace = resolve_workspace_root(root)?;
    let mgr = CheckpointManager::new(&workspace)?;

    match action {
        CheckpointAction::Create { label } => {
            let lbl = label.unwrap_or_else(|| "manual".to_string());
            match mgr.create_checkpoint(&lbl, Some("cli"), false)? {
                Some(info) => {
                    println!(
                        "Created checkpoint {} ({}) — label: '{}', files_changed: {}",
                        info.short_id, info.id, info.label, info.files_changed
                    );
                }
                None => {
                    println!("No changes since latest checkpoint (tree unchanged).");
                }
            }
        }
        CheckpointAction::List { limit } => {
            let items = mgr.list_checkpoints(limit)?;
            if items.is_empty() {
                println!("No checkpoints recorded for {}.", workspace.display());
            } else {
                println!("{:<12} {:<26} {:<14} LABEL", "ID", "TIMESTAMP", "TOOL");
                for cp in items {
                    println!(
                        "{:<12} {:<26} {:<14} {}",
                        cp.short_id,
                        cp.timestamp,
                        cp.tool_name.as_deref().unwrap_or("-"),
                        cp.label
                    );
                }
            }
        }
        CheckpointAction::Diff { id } => {
            let target = match id {
                Some(id) => id,
                None => mgr
                    .list_checkpoints(1)?
                    .into_iter()
                    .next()
                    .map(|c| c.id)
                    .ok_or_else(|| anyhow!("No checkpoints exist yet."))?,
            };
            let diff = mgr.diff_checkpoint(&target)?;
            if diff.trim().is_empty() {
                println!("No differences since checkpoint {target}.");
            } else {
                print!("{diff}");
                if !diff.ends_with('\n') {
                    println!();
                }
            }
        }
        CheckpointAction::Restore { id } => {
            let target = match id {
                Some(id) => id,
                None => mgr
                    .list_checkpoints(1)?
                    .into_iter()
                    .next()
                    .map(|c| c.id)
                    .ok_or_else(|| anyhow!("No checkpoints exist yet."))?,
            };
            let summary = mgr.restore_checkpoint(&target)?;
            println!(
                "Restored checkpoint {} ('{}'): {} restored, {} untracked removed.",
                summary.checkpoint_id,
                summary.label,
                summary.restored_files.len(),
                summary.removed_files.len()
            );
            if let Some(backup_id) = &summary.backup_checkpoint_id {
                println!("Pre-restore backup checkpoint: {backup_id}");
            }
            for path in &summary.restored_files {
                println!("  restored: {path}");
            }
            for path in &summary.removed_files {
                println!("  removed:  {path}");
            }
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn run_verify(
    root: Option<PathBuf>,
    base: Option<String>,
    pr_body: Option<String>,
    run_tests: bool,
    run_tests_mode: Option<RunTestsModeArg>,
    cargo_manifest_path: Option<PathBuf>,
    test_timeout_secs: Option<u64>,
    allow_network: bool,
    scope: Vec<String>,
    format: OutputFormatArg,
    unsafe_no_sandbox: bool,
) -> anyhow::Result<i32> {
    let workspace = resolve_workspace_root(root)?;
    let effective_mode = match run_tests_mode {
        Some(mode) => RunTestsMode::from(mode),
        None if run_tests => RunTestsMode::Always,
        None => RunTestsMode::Never,
    };
    let mut opts = VerifyOptions::new();
    opts.base_ref = base;
    opts.pr_body = pr_body;
    opts.run_tests = effective_mode != RunTestsMode::Never;
    opts.run_tests_mode = Some(effective_mode);
    opts.cargo_manifest_path = cargo_manifest_path;
    opts.test_timeout = test_timeout_secs.map(std::time::Duration::from_secs);
    opts.allow_network = allow_network;
    opts.scope_paths = scope;
    opts.allow_unsandboxed = unsafe_no_sandbox;
    if effective_mode != RunTestsMode::Never {
        let scrubbed: HashMap<String, String> =
            build_scrubbed_env(&workspace).into_iter().collect();
        opts.scrubbed_env = Some(scrubbed);
    }

    let engine = VerifierEngine::new();
    let report = engine.run(&workspace, &opts)?;
    let rendered = format_report(&report, ReportFormat::from(format));
    println!("{rendered}");

    Ok(if report.passed { 0 } else { 1 })
}

pub fn run_hook(root: Option<PathBuf>, max_retries: u32, action: HookAction) -> anyhow::Result<i32> {
    let workspace = resolve_workspace_root(root)?;

    match action {
        HookAction::Install { agent } => {
            let record = install_hook(&workspace, agent.into(), max_retries)?;
            println!(
                "Installed signed SessionStart and Stop hooks for {:?} at {} (stop command: '{}', sha256: {})",
                record.agent,
                record.config_path,
                record.command,
                &record.command_sha256[..12]
            );
            Ok(0)
        }
        HookAction::Uninstall { agent } => {
            let removed = uninstall_hook(&workspace, agent.into())?;
            let label = match agent {
                HookAgentArg::Claude => "claude",
                HookAgentArg::Codex => "codex",
            };
            if removed {
                println!("Uninstalled managed SessionStart and Stop hooks for {label}.");
            } else {
                println!("No managed hooks found for {label}.");
            }
            Ok(0)
        }
        HookAction::SessionStart { session_id } => {
            let (effective_session_id, _has_json_hook_stdin) = resolve_hook_input(session_id);
            match record_session_start(&workspace, effective_session_id.as_deref())? {
                Some(sha) => {
                    eprintln!("Recorded session-start baseline commit {sha}.");
                }
                None => {
                    eprintln!("No git repository detected; session-start baseline not recorded.");
                }
            }
            Ok(0)
        }
        HookAction::RunStop {
            no_run_tests,
            session_id,
            base,
            allow_network,
            unsafe_no_sandbox,
        } => {
            let (effective_session_id, has_json_hook_stdin) = resolve_hook_input(session_id);

            let mut opts = VerifyOptions::new();
            opts.base_ref = base;
            opts.run_tests = !no_run_tests;
            opts.run_tests_mode = Some(if no_run_tests {
                RunTestsMode::Never
            } else {
                RunTestsMode::Always
            });
            opts.allow_network = allow_network;
            opts.allow_unsandboxed = unsafe_no_sandbox;
            if opts.run_tests {
                let scrubbed: HashMap<String, String> =
                    build_scrubbed_env(&workspace).into_iter().collect();
                opts.scrubbed_env = Some(scrubbed);
            }

            let decision = evaluate_stop_gate_with_options(
                &workspace,
                max_retries,
                effective_session_id.as_deref(),
                &opts,
            )?;
            match decision.outcome {
                GateOutcome::AllowClean => {
                    if has_json_hook_stdin {
                        eprintln!("{}", decision.message);
                    } else {
                        println!("{}", decision.message);
                    }
                    Ok(0)
                }
                GateOutcome::AllowNotVerified => {
                    eprintln!("{}", decision.message);
                    Ok(0)
                }
                GateOutcome::SendBack => {
                    eprintln!("{}", decision.message);
                    Ok(2)
                }
                GateOutcome::AllowRetryCapReached => {
                    eprintln!("{}", decision.message);
                    Ok(0)
                }
            }
        }
        HookAction::ApproveTests { base } => {
            let stdin = std::io::stdin();
            if !stdin.is_terminal() {
                eprintln!(
                    "Refusing to approve test changes: an interactive terminal (TTY) is required so automated agents cannot self-approve test modifications."
                );
                return Ok(1);
            }
            println!(
                "You are about to approve the current test-file changes in {}.",
                workspace.display()
            );
            if let Some(ref b) = base {
                println!("Base ref: {b}");
            }
            print!("Type 'yes' to confirm approval: ");
            std::io::stdout().flush()?;

            let mut input = String::new();
            stdin.read_line(&mut input)?;
            if input.trim() != "yes" {
                eprintln!("Approval cancelled: confirmation did not match 'yes'.");
                return Ok(1);
            }

            let sha = approve_current_test_changes(&workspace, base.as_deref())?;
            println!("Approved current test-file changes (test_diff_sha256: {sha}).");
            Ok(0)
        }
        HookAction::Scan => {
            let report = scan_agent_configs(&workspace)?;
            println!(
                "Scanned {} config file(s), discovered {} hook(s), {} finding(s).",
                report.scanned_files.len(),
                report.hooks_found.len(),
                report.findings.len()
            );
            for finding in &report.findings {
                println!(
                    "  [{:?}] {:?} ({} / {}): {}",
                    finding.severity,
                    finding.kind,
                    finding.config_path,
                    finding.event,
                    finding.message
                );
            }
            Ok(if report.findings.is_empty() { 0 } else { 1 })
        }
    }
}

const CHECK_HITS_RETIRABLE_THRESHOLD: u64 = 5;
const HANDOFF_START_MARKER: &str = "<!-- code-companion:handoff:start -->";
const HANDOFF_END_MARKER: &str = "<!-- code-companion:handoff:end -->";
const TRIPWIRE_REASON_MARKER: &str = "secret_exfiltration_tripwire";

#[derive(Debug, Clone, Serialize)]
struct LedgerStats {
    total_calls: usize,
    allowed: usize,
    blocked: usize,
    error: usize,
    secrets_scrubbed: usize,
    tripwire_blocks: usize,
    undo_restore_calls: usize,
    chain_ok: bool,
    chain_status: String,
    chain_verified_entries: Option<usize>,
}

#[derive(Debug, Clone, Serialize)]
struct GateSummaryStats {
    present: bool,
    corrupt: bool,
    session_id: String,
    attempts: u32,
    max_retries: u32,
    cap_reached: bool,
    total_send_backs: u64,
    total_cap_exits: u64,
    total_clean_passes: u64,
    estimated_tokens_saved: u64,
    last_decision_at: Option<String>,
    last_failure_count: usize,
}

#[derive(Debug, Clone, Serialize)]
struct CheckHitSummaryStats {
    present: bool,
    corrupt: bool,
    total_runs: u64,
    total_hits: u64,
    retirable_threshold: u64,
    retirable_checks: Vec<String>,
    checks: BTreeMap<String, CheckHitStats>,
}

#[derive(Debug, Clone, Serialize)]
struct WorkspaceStats {
    workspace_root: String,
    ledger: LedgerStats,
    checkpoints_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    checkpoints_warning: Option<String>,
    gate: GateSummaryStats,
    check_hits: CheckHitSummaryStats,
}

fn is_undo_or_restore_entry(entry: &LedgerEntry) -> bool {
    entry.status == EntryStatus::Allowed
        && (entry.tool == "undo_last_edit"
            || entry.files_written.iter().any(|w| {
                matches!(
                    w.operation.as_str(),
                    "undo"
                        | "undo_screenshot"
                        | "checkpoint_restore"
                        | "checkpoint_remove"
                        | "checkpoint_single_restore"
                        | "checkpoint_single_remove"
                )
            }))
}

fn is_tripwire_block(entry: &LedgerEntry) -> bool {
    entry.status == EntryStatus::Blocked
        && entry
            .reason
            .as_deref()
            .is_some_and(|r| r.contains(TRIPWIRE_REASON_MARKER))
}

fn read_ledger_entries_lenient(path: &Path) -> Vec<LedgerEntry> {
    let Ok(file) = std::fs::File::open(path) else {
        return Vec::new();
    };
    let reader = BufReader::new(file);
    let mut entries = Vec::new();
    for line in reader.lines().map_while(Result::ok) {
        if line.trim().is_empty() {
            continue;
        }
        if let Ok(entry) = serde_json::from_str::<LedgerEntry>(&line) {
            entries.push(entry);
        }
    }
    entries
}

fn load_gate_summary(workspace: &Path) -> GateSummaryStats {
    let path = GateState::path(workspace);
    if !path.exists() {
        let d = GateState::default();
        return GateSummaryStats {
            present: false,
            corrupt: false,
            session_id: d.session_id,
            attempts: d.attempts,
            max_retries: d.max_retries,
            cap_reached: d.cap_reached,
            total_send_backs: d.total_send_backs,
            total_cap_exits: d.total_cap_exits,
            total_clean_passes: d.total_clean_passes,
            estimated_tokens_saved: d.estimated_tokens_saved,
            last_decision_at: d.last_decision_at,
            last_failure_count: d.last_failures.len(),
        };
    }

    match std::fs::read_to_string(&path)
        .ok()
        .and_then(|raw| serde_json::from_str::<GateState>(&raw).ok())
    {
        Some(state) => GateSummaryStats {
            present: true,
            corrupt: false,
            session_id: state.session_id,
            attempts: state.attempts,
            max_retries: state.max_retries,
            cap_reached: state.cap_reached,
            total_send_backs: state.total_send_backs,
            total_cap_exits: state.total_cap_exits,
            total_clean_passes: state.total_clean_passes,
            estimated_tokens_saved: state.estimated_tokens_saved,
            last_decision_at: state.last_decision_at,
            last_failure_count: state.last_failures.len(),
        },
        None => {
            let d = GateState::default();
            GateSummaryStats {
                present: true,
                corrupt: true,
                session_id: d.session_id,
                attempts: d.attempts,
                max_retries: d.max_retries,
                cap_reached: d.cap_reached,
                total_send_backs: d.total_send_backs,
                total_cap_exits: d.total_cap_exits,
                total_clean_passes: d.total_clean_passes,
                estimated_tokens_saved: d.estimated_tokens_saved,
                last_decision_at: d.last_decision_at,
                last_failure_count: d.last_failures.len(),
            }
        }
    }
}

fn load_check_hit_summary(workspace: &Path) -> CheckHitSummaryStats {
    let present = CheckHitStore::store_path(workspace).exists();
    if !present {
        return CheckHitSummaryStats {
            present: false,
            corrupt: false,
            total_runs: 0,
            total_hits: 0,
            retirable_threshold: CHECK_HITS_RETIRABLE_THRESHOLD,
            retirable_checks: Vec::new(),
            checks: BTreeMap::new(),
        };
    }

    match CheckHitStore::load(workspace) {
        Ok(store) => {
            let total_runs = store.checks.values().map(|s| s.runs).sum();
            let total_hits = store.checks.values().map(|s| s.hits).sum();
            let retirable_checks = store.retirable_checks(CHECK_HITS_RETIRABLE_THRESHOLD);
            CheckHitSummaryStats {
                present: true,
                corrupt: false,
                total_runs,
                total_hits,
                retirable_threshold: CHECK_HITS_RETIRABLE_THRESHOLD,
                retirable_checks,
                checks: store.checks,
            }
        }
        Err(_) => CheckHitSummaryStats {
            present: true,
            corrupt: true,
            total_runs: 0,
            total_hits: 0,
            retirable_threshold: CHECK_HITS_RETIRABLE_THRESHOLD,
            retirable_checks: Vec::new(),
            checks: BTreeMap::new(),
        },
    }
}

fn summarize_ledger_entries(
    entries: &[LedgerEntry],
    chain_ok: bool,
    chain_status: String,
    chain_verified_entries: Option<usize>,
) -> LedgerStats {
    let mut allowed = 0usize;
    let mut blocked = 0usize;
    let mut error = 0usize;
    let mut secrets_scrubbed = 0usize;
    let mut tripwire_blocks = 0usize;
    let mut undo_restore_calls = 0usize;

    for entry in entries {
        match entry.status {
            EntryStatus::Allowed => allowed += 1,
            EntryStatus::Blocked => blocked += 1,
            EntryStatus::Error => error += 1,
        }
        secrets_scrubbed += entry.secrets_scrubbed;
        if is_tripwire_block(entry) {
            tripwire_blocks += 1;
        }
        if is_undo_or_restore_entry(entry) {
            undo_restore_calls += 1;
        }
    }

    LedgerStats {
        total_calls: entries.len(),
        allowed,
        blocked,
        error,
        secrets_scrubbed,
        tripwire_blocks,
        undo_restore_calls,
        chain_ok,
        chain_status,
        chain_verified_entries,
    }
}

fn collect_workspace_stats_with_ledger(
    workspace: &Path,
    ledger: &ActivityLedger,
    chain_ok: bool,
    chain_status: String,
    chain_verified_entries: Option<usize>,
) -> WorkspaceStats {
    let entries = match ledger.read_entries() {
        Ok(entries) => entries,
        Err(_) => read_ledger_entries_lenient(ledger.log_path()),
    };
    let ledger_stats =
        summarize_ledger_entries(&entries, chain_ok, chain_status, chain_verified_entries);

    let (checkpoints_count, checkpoints_warning) = match CheckpointManager::new(workspace)
        .and_then(|cp| cp.list_checkpoints(1000).map_err(std::io::Error::other))
    {
        Ok(items) => (items.len(), None),
        Err(e) => (0, Some(e.to_string())),
    };

    WorkspaceStats {
        workspace_root: workspace.display().to_string(),
        ledger: ledger_stats,
        checkpoints_count,
        checkpoints_warning,
        gate: load_gate_summary(workspace),
        check_hits: load_check_hit_summary(workspace),
    }
}

fn collect_workspace_stats(workspace: &Path) -> anyhow::Result<WorkspaceStats> {
    if !workspace.join(".code-companion").exists() {
        return Ok(WorkspaceStats {
            workspace_root: workspace.display().to_string(),
            ledger: summarize_ledger_entries(
                &[],
                true,
                "VERIFIED (0 entries)".to_string(),
                Some(0),
            ),
            checkpoints_count: 0,
            checkpoints_warning: None,
            gate: load_gate_summary(workspace),
            check_hits: load_check_hit_summary(workspace),
        });
    }

    let ledger = ActivityLedger::new(workspace)?;
    let (chain_ok, chain_status, chain_verified_entries) = match ledger.verify_chain() {
        Ok(n) => (true, format!("VERIFIED ({n} entries)"), Some(n)),
        Err(e) => (false, format!("TAMPERED ({e})"), None),
    };
    Ok(collect_workspace_stats_with_ledger(
        workspace,
        &ledger,
        chain_ok,
        chain_status,
        chain_verified_entries,
    ))
}

fn format_retirable_list(checks: &[String]) -> String {
    if checks.is_empty() {
        "none".to_string()
    } else {
        checks.join(", ")
    }
}

fn print_saves_summary_block(stats: &WorkspaceStats) {
    println!("\nSaves Summary:");
    println!(
        "  Ledger calls:        {} (allowed {}, blocked {}, error {})",
        stats.ledger.total_calls, stats.ledger.allowed, stats.ledger.blocked, stats.ledger.error
    );
    println!("  Secrets scrubbed:    {}", stats.ledger.secrets_scrubbed);
    println!("  Tripwire blocks:     {}", stats.ledger.tripwire_blocks);
    println!("  Undo/restore calls:  {}", stats.ledger.undo_restore_calls);
    println!("  Checkpoints stored:  {}", stats.checkpoints_count);
    println!(
        "  Stop-gate catches:   {} send-back(s), {} clean pass(es), {} cap exit(s)",
        stats.gate.total_send_backs, stats.gate.total_clean_passes, stats.gate.total_cap_exits
    );
    println!(
        "  Est. tokens saved:   {} (from gate_state.json)",
        stats.gate.estimated_tokens_saved
    );
    println!(
        "  Check hits:          {} hit(s) / {} run(s); retirable (>={} zero-hit): {}",
        stats.check_hits.total_hits,
        stats.check_hits.total_runs,
        stats.check_hits.retirable_threshold,
        format_retirable_list(&stats.check_hits.retirable_checks)
    );
}

fn format_stats_text(stats: &WorkspaceStats) -> String {
    let mut out = String::new();
    out.push_str("Code Companion Stats\n");
    out.push_str(&format!("Workspace: {}\n\n", stats.workspace_root));

    out.push_str(&format!(
        "Activity Ledger ({}):\n",
        stats.ledger.chain_status
    ));
    out.push_str(&format!(
        "  Total calls:         {}\n",
        stats.ledger.total_calls
    ));
    out.push_str(&format!(
        "  Allowed / Blocked / Error: {} / {} / {}\n",
        stats.ledger.allowed, stats.ledger.blocked, stats.ledger.error
    ));
    out.push_str(&format!(
        "  Secrets scrubbed:    {}\n",
        stats.ledger.secrets_scrubbed
    ));
    out.push_str(&format!(
        "  Tripwire blocks:     {}\n",
        stats.ledger.tripwire_blocks
    ));
    out.push_str(&format!(
        "  Undo/restore calls:  {}\n\n",
        stats.ledger.undo_restore_calls
    ));

    out.push_str("Checkpoints:\n");
    out.push_str(&format!(
        "  Shadow-git stored:   {}\n",
        stats.checkpoints_count
    ));
    if let Some(ref warn) = stats.checkpoints_warning {
        out.push_str(&format!("  Note:                {warn}\n"));
    }

    out.push_str("\nStop-Gate State:\n");
    if !stats.gate.present {
        out.push_str("  Note:                gate_state.json not found (showing defaults)\n");
    } else if stats.gate.corrupt {
        out.push_str(
            "  Note:                gate_state.json unreadable/corrupt (showing defaults)\n",
        );
    }
    out.push_str(&format!(
        "  Send-backs:          {} (cap exits: {}, clean passes: {})\n",
        stats.gate.total_send_backs, stats.gate.total_cap_exits, stats.gate.total_clean_passes
    ));
    out.push_str(&format!(
        "  Est. tokens saved:   {} (from gate_state.json)\n",
        stats.gate.estimated_tokens_saved
    ));
    out.push_str(&format!(
        "  Current session:     {} (attempt {}/{}, cap_reached={})\n",
        stats.gate.session_id,
        stats.gate.attempts,
        stats.gate.max_retries,
        stats.gate.cap_reached
    ));
    out.push_str(&format!(
        "  Last decision:       {} (last failures: {})\n",
        stats.gate.last_decision_at.as_deref().unwrap_or("none"),
        stats.gate.last_failure_count
    ));

    out.push_str("\nCheck Hit Counters:\n");
    if !stats.check_hits.present {
        out.push_str("  Note:                check_hits.json not found\n");
    } else if stats.check_hits.corrupt {
        out.push_str("  Note:                check_hits.json unreadable/corrupt\n");
    }
    out.push_str(&format!(
        "  Total check runs:    {} (hits: {})\n",
        stats.check_hits.total_runs, stats.check_hits.total_hits
    ));
    for (check_id, s) in &stats.check_hits.checks {
        out.push_str(&format!(
            "  - {:<24} runs={}, hits={}, zero_hit_runs={}\n",
            check_id, s.runs, s.hits, s.zero_hit_runs
        ));
    }
    out.push_str(&format!(
        "  Retirable (>={} zero-hit runs): {}\n",
        stats.check_hits.retirable_threshold,
        format_retirable_list(&stats.check_hits.retirable_checks)
    ));

    out.trim_end().to_string()
}

fn format_stats_markdown(stats: &WorkspaceStats) -> String {
    let mut out = String::new();
    out.push_str("# Code Companion Stats\n\n");
    out.push_str(&format!("**Workspace:** `{}`  \n", stats.workspace_root));
    out.push_str(&format!(
        "**Ledger chain:** {}\n\n",
        stats.ledger.chain_status
    ));

    out.push_str("| Metric | Value |\n");
    out.push_str("| --- | ---: |\n");
    out.push_str(&format!(
        "| Total tool calls | {} |\n",
        stats.ledger.total_calls
    ));
    out.push_str(&format!(
        "| Allowed / Blocked / Error | {} / {} / {} |\n",
        stats.ledger.allowed, stats.ledger.blocked, stats.ledger.error
    ));
    out.push_str(&format!(
        "| Secrets scrubbed | {} |\n",
        stats.ledger.secrets_scrubbed
    ));
    out.push_str(&format!(
        "| Tripwire blocks | {} |\n",
        stats.ledger.tripwire_blocks
    ));
    out.push_str(&format!(
        "| Undo / restore calls | {} |\n",
        stats.ledger.undo_restore_calls
    ));
    out.push_str(&format!(
        "| Shadow-git checkpoints | {} |\n",
        stats.checkpoints_count
    ));
    out.push_str(&format!(
        "| Stop-gate send-backs | {} |\n",
        stats.gate.total_send_backs
    ));
    out.push_str(&format!(
        "| Stop-gate clean passes | {} |\n",
        stats.gate.total_clean_passes
    ));
    out.push_str(&format!(
        "| Stop-gate cap exits | {} |\n",
        stats.gate.total_cap_exits
    ));
    out.push_str(&format!(
        "| Est. tokens saved (`gate_state.json`) | {} |\n",
        stats.gate.estimated_tokens_saved
    ));
    out.push_str(&format!(
        "| Check runs / hits | {} / {} |\n",
        stats.check_hits.total_runs, stats.check_hits.total_hits
    ));

    if let Some(ref warn) = stats.checkpoints_warning {
        out.push_str(&format!("\n> Checkpoints warning: {warn}\n"));
    }
    if !stats.gate.present {
        out.push_str("\n> Note: `gate_state.json` not found; showing default stop-gate counts.\n");
    } else if stats.gate.corrupt {
        out.push_str(
            "\n> Note: `gate_state.json` was unreadable or corrupt; showing default stop-gate counts.\n",
        );
    }

    out.push_str("\n## Check Hit Counters\n\n");
    if !stats.check_hits.present {
        out.push_str("No `check_hits.json` recorded yet.\n");
    } else if stats.check_hits.corrupt {
        out.push_str("`check_hits.json` was unreadable or corrupt.\n");
    } else if stats.check_hits.checks.is_empty() {
        out.push_str("No check executions recorded yet.\n");
    } else {
        out.push_str("| Check | Runs | Hits | Zero-hit runs | Status |\n");
        out.push_str("| --- | ---: | ---: | ---: | --- |\n");
        for (check_id, s) in &stats.check_hits.checks {
            let status = if stats
                .check_hits
                .retirable_checks
                .iter()
                .any(|c| c == check_id)
            {
                "retirable"
            } else {
                "active"
            };
            out.push_str(&format!(
                "| `{check_id}` | {} | {} | {} | {status} |\n",
                s.runs, s.hits, s.zero_hit_runs
            ));
        }
        out.push_str(&format!(
            "\nRetirable (>={} zero-hit runs): {}\n",
            stats.check_hits.retirable_threshold,
            format_retirable_list(&stats.check_hits.retirable_checks)
        ));
    }

    out.trim_end().to_string()
}

fn detect_project_stacks(workspace: &Path) -> (Vec<&'static str>, Vec<&'static str>) {
    let mut stacks = Vec::new();
    let mut commands = Vec::new();

    if workspace.join("Cargo.toml").is_file() {
        stacks.push("Rust (`Cargo.toml`)");
        commands.push("`cargo test`");
        commands.push("`cargo clippy --workspace --all-targets -- -D warnings`");
    }
    if workspace.join("pyproject.toml").is_file() {
        stacks.push("Python (`pyproject.toml`)");
        commands.push("`pytest`");
        commands.push("`ruff check .`");
    }
    if workspace.join("package.json").is_file() {
        stacks.push("JavaScript/TypeScript (`package.json`)");
        commands.push("`npm test`");
    }
    if workspace.join("go.mod").is_file() {
        stacks.push("Go (`go.mod`)");
        commands.push("`go test ./...`");
    }

    (stacks, commands)
}

fn render_handoff_block(workspace: &Path, stats: &WorkspaceStats) -> String {
    let (stacks, commands) = detect_project_stacks(workspace);
    let mut out = String::new();
    out.push_str(HANDOFF_START_MARKER);
    out.push('\n');
    out.push_str("## Code Companion Handoff\n\n");
    out.push_str(
        "_Auto-generated from local metadata and verified counters only (no secrets or raw file contents)._\n\n",
    );

    out.push_str("### Detected Stack\n");
    if stacks.is_empty() {
        out.push_str("- Unknown (no `Cargo.toml`, `pyproject.toml`, `package.json`, or `go.mod` at workspace root)\n");
    } else {
        for stack in stacks {
            out.push_str(&format!("- {stack}\n"));
        }
    }

    out.push_str("\n### Recommended Test & Lint Commands\n");
    if commands.is_empty() {
        out.push_str("- Add project-specific test and lint commands outside these markers.\n");
    } else {
        for cmd in commands {
            out.push_str(&format!("- {cmd}\n"));
        }
    }

    out.push_str("\n### Active Code Companion Governance & Verification Rules\n");
    out.push_str("- Run `code-companion verify --run-tests-mode auto` before claiming work complete (clean-room verification and test/CI tamper checks).\n");
    out.push_str("- Stop-hook gate (`code-companion hook run-stop`) enforces capped retries and sends agents back on real test, lint, or tamper failures.\n");
    out.push_str("- Use `code-companion checkpoint create` / `code-companion checkpoint restore` for isolated shadow-git rollback without touching `.git`.\n");
    out.push_str("- Inspect cumulative local metrics via `code-companion stats`.\n");

    out.push_str("\n### Latest Local Verification & Saves Summary\n");
    out.push_str(&format!("- Ledger chain: {}\n", stats.ledger.chain_status));
    out.push_str(&format!(
        "- Tool calls: {} total ({} allowed, {} blocked, {} error)\n",
        stats.ledger.total_calls, stats.ledger.allowed, stats.ledger.blocked, stats.ledger.error
    ));
    out.push_str(&format!(
        "- Safety saves: {} secret(s) scrubbed, {} tripwire block(s), {} undo/restore call(s), {} shadow-git checkpoint(s)\n",
        stats.ledger.secrets_scrubbed,
        stats.ledger.tripwire_blocks,
        stats.ledger.undo_restore_calls,
        stats.checkpoints_count
    ));
    if !stats.gate.present {
        out.push_str("- Stop-gate state: not initialized (`gate_state.json` absent)\n");
    } else if stats.gate.corrupt {
        out.push_str("- Stop-gate state: unreadable/corrupt (`gate_state.json`)\n");
    } else {
        out.push_str(&format!(
            "- Stop-gate state: {} send-back(s), {} clean pass(es), {} cap exit(s), {} est. tokens saved (last decision: {})\n",
            stats.gate.total_send_backs,
            stats.gate.total_clean_passes,
            stats.gate.total_cap_exits,
            stats.gate.estimated_tokens_saved,
            stats.gate.last_decision_at.as_deref().unwrap_or("none")
        ));
    }
    if !stats.check_hits.present {
        out.push_str("- Check hits: not initialized (`check_hits.json` absent)\n");
    } else if stats.check_hits.corrupt {
        out.push_str("- Check hits: unreadable/corrupt (`check_hits.json`)\n");
    } else {
        out.push_str(&format!(
            "- Check hits: {} hit(s) / {} run(s); retirable (>={} zero-hit runs): {}\n",
            stats.check_hits.total_hits,
            stats.check_hits.total_runs,
            stats.check_hits.retirable_threshold,
            format_retirable_list(&stats.check_hits.retirable_checks)
        ));
    }

    out.push_str(HANDOFF_END_MARKER);
    out
}

fn update_managed_handoff(existing: Option<&str>, managed_block: &str) -> anyhow::Result<String> {
    let Some(content) = existing else {
        return Ok(format!("{managed_block}\n"));
    };
    if content.trim().is_empty() {
        return Ok(format!("{managed_block}\n"));
    }

    let start_pos = content.find(HANDOFF_START_MARKER);
    let end_pos = content.find(HANDOFF_END_MARKER);

    match (start_pos, end_pos) {
        (Some(start), Some(end)) if start < end => {
            let after_end = end + HANDOFF_END_MARKER.len();
            let mut updated = String::with_capacity(content.len() + managed_block.len());
            updated.push_str(&content[..start]);
            updated.push_str(managed_block);
            updated.push_str(&content[after_end..]);
            Ok(updated)
        }
        (Some(_), Some(_)) => Err(anyhow!(
            "Malformed handoff markers: end marker appears before start marker"
        )),
        (Some(_), None) | (None, Some(_)) => Err(anyhow!(
            "Malformed handoff markers: found only one of start/end markers"
        )),
        (None, None) => {
            let sep = if content.ends_with("\n\n") {
                ""
            } else if content.ends_with('\n') {
                "\n"
            } else {
                "\n\n"
            };
            Ok(format!("{content}{sep}{managed_block}\n"))
        }
    }
}

fn write_file_atomic(target: &Path, contents: &str) -> anyhow::Result<()> {
    let parent = target
        .parent()
        .ok_or_else(|| anyhow!("Target path has no parent directory: {}", target.display()))?;
    std::fs::create_dir_all(parent)?;
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("AGENTS.md");
    let tmp = parent.join(format!(".{file_name}.cc-tmp-{}", std::process::id()));
    if let Err(e) = std::fs::write(&tmp, contents) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    if let Err(e) = std::fs::rename(&tmp, target) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}

pub fn run_stats(root: Option<PathBuf>, format: OutputFormatArg) -> anyhow::Result<()> {
    let workspace = resolve_workspace_root(root)?;
    let stats = collect_workspace_stats(&workspace)?;
    let rendered = match format {
        OutputFormatArg::Text => format_stats_text(&stats),
        OutputFormatArg::Json => serde_json::to_string_pretty(&stats)?,
        OutputFormatArg::Markdown => format_stats_markdown(&stats),
    };
    println!("{rendered}");
    Ok(())
}

pub fn run_handoff(root: Option<PathBuf>, write: bool, out: Option<PathBuf>) -> anyhow::Result<()> {
    let workspace = resolve_workspace_root(root)?;
    let policy = WorkspacePolicy::new(&workspace)
        .map_err(|e| anyhow!("Failed to initialize workspace policy: {e}"))?;

    let validated_target = match out {
        Some(ref raw_path) => {
            let raw = raw_path
                .to_str()
                .ok_or_else(|| anyhow!("Output path must be valid UTF-8"))?;
            Some(
                policy
                    .resolve_safe_path(raw, false)
                    .map_err(|e| anyhow!("Refusing unsafe --out path '{raw}': {e}"))?,
            )
        }
        None if write => Some(
            policy
                .resolve_safe_path("AGENTS.md", false)
                .map_err(|e| anyhow!("Refusing unsafe handoff target 'AGENTS.md': {e}"))?,
        ),
        None => None,
    };

    let stats = collect_workspace_stats(&workspace)?;
    let managed_block = render_handoff_block(&workspace, &stats);

    if !write {
        println!("{managed_block}");
        return Ok(());
    }

    let target = validated_target.ok_or_else(|| anyhow!("Missing handoff target path"))?;
    let existing = if target.exists() {
        Some(
            std::fs::read_to_string(&target)
                .with_context(|| format!("Failed to read {}", target.display()))?,
        )
    } else {
        None
    };
    let updated = update_managed_handoff(existing.as_deref(), &managed_block)?;
    write_file_atomic(&target, &updated)?;
    println!("Updated handoff block in {}", target.display());
    Ok(())
}

pub fn run_report(root: Option<PathBuf>, strict: bool) -> anyhow::Result<i32> {
    let workspace = resolve_workspace_root(root)?;
    let ledger = ActivityLedger::new(&workspace)?;
    let verify_res = ledger.verify_chain();
    let (chain_ok, chain_status, chain_verified_entries) = match &verify_res {
        Ok(n) => (true, format!("VERIFIED ({n} entries)"), Some(*n)),
        Err(e) => (false, format!("TAMPERED ({e})"), None),
    };
    let out = ledger.render_html_report(None)?;
    let stats = collect_workspace_stats_with_ledger(
        &workspace,
        &ledger,
        chain_ok,
        chain_status.clone(),
        chain_verified_entries,
    );
    println!("Rendered HTML report: {}", out.display());
    println!("Hash chain status:    {chain_status}");
    print_saves_summary_block(&stats);
    if strict && !chain_ok {
        return Ok(1);
    }
    Ok(0)
}

fn reject_control_chars(label: &str, value: &str) -> anyhow::Result<()> {
    if value.contains('\0') || value.contains('\r') || value.contains('\n') {
        return Err(anyhow!(
            "{label} must not contain NUL, CR, or LF control characters"
        ));
    }
    Ok(())
}

fn escape_systemd_arg(value: &str) -> anyhow::Result<String> {
    reject_control_chars("systemd argument", value)?;
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '%' => out.push_str("%%"),
            '$' => out.push_str("$$"),
            c => out.push(c),
        }
    }
    out.push('"');
    Ok(out)
}

fn escape_xml(value: &str) -> anyhow::Result<String> {
    reject_control_chars("XML value", value)?;
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    Ok(out)
}

fn escape_ps_single_quoted(value: &str) -> anyhow::Result<String> {
    reject_control_chars("PowerShell string", value)?;
    let mut out = String::with_capacity(value.len() + 2);
    out.push('\'');
    for ch in value.chars() {
        if ch == '\'' {
            out.push_str("''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    Ok(out)
}

fn escape_win_cmd_arg(value: &str) -> anyhow::Result<String> {
    reject_control_chars("Windows command argument", value)?;
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in value.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    Ok(out)
}

fn render_linux_service(
    root: &str,
    port: u16,
    public_url: Option<&str>,
    tunnel: TunnelArg,
) -> anyhow::Result<String> {
    let root_arg = escape_systemd_arg(root)?;
    let mut exec_start = format!(
        "%h/.local/bin/code-companion serve --transport http --host 127.0.0.1 --port {port} --root {root_arg}"
    );
    if let Some(url) = public_url {
        let url_arg = escape_systemd_arg(url)?;
        exec_start.push_str(&format!(" --public-url {url_arg}"));
    } else if tunnel != TunnelArg::None {
        exec_start.push_str(" --trust-forwarded-headers");
    }

    let mut out = String::new();
    out.push_str("# ~/.config/systemd/user/code-companion.service\n");
    out.push_str("# Generated read-only by `code-companion service print`; no files were written.\n");
    out.push_str("[Unit]\n");
    out.push_str("Description=Code Companion MCP HTTP Server\n");
    out.push_str("After=network-online.target\n");
    out.push_str("Wants=network-online.target\n\n");
    out.push_str("[Service]\n");
    out.push_str("Type=simple\n");
    out.push_str(&format!("ExecStart={exec_start}\n"));
    out.push_str("Restart=on-failure\n");
    out.push_str("RestartSec=5\n\n");
    out.push_str("[Install]\n");
    out.push_str("WantedBy=default.target\n");

    match tunnel {
        TunnelArg::None => {}
        TunnelArg::Cloudflared => {
            out.push_str("\n# ~/.config/systemd/user/code-companion-tunnel.service\n");
            out.push_str("[Unit]\n");
            out.push_str("Description=Cloudflare Tunnel for Code Companion MCP\n");
            out.push_str("After=code-companion.service network-online.target\n");
            out.push_str("Requires=code-companion.service\n\n");
            out.push_str("[Service]\n");
            out.push_str("Type=simple\n");
            out.push_str(&format!(
                "ExecStart=/usr/bin/cloudflared tunnel --no-autoupdate --url http://127.0.0.1:{port}\n"
            ));
            out.push_str("# For a named tunnel instead of a quick tunnel, replace ExecStart with:\n");
            out.push_str("# ExecStart=/usr/bin/cloudflared tunnel --no-autoupdate run <TUNNEL_NAME>\n");
            out.push_str("Restart=on-failure\n");
            out.push_str("RestartSec=5\n\n");
            out.push_str("[Install]\n");
            out.push_str("WantedBy=default.target\n");
        }
        TunnelArg::Ngrok => {
            out.push_str("\n# Recommendation: prefer `--tunnel cloudflared` over free ngrok to avoid\n");
            out.push_str("# ERR_NGROK_6024 browser interstitials that break remote MCP clients.\n");
            out.push_str("# ~/.config/systemd/user/code-companion-tunnel.service\n");
            out.push_str("[Unit]\n");
            out.push_str("Description=ngrok Tunnel for Code Companion MCP\n");
            out.push_str("After=code-companion.service network-online.target\n");
            out.push_str("Requires=code-companion.service\n\n");
            out.push_str("[Service]\n");
            out.push_str("Type=simple\n");
            out.push_str(&format!(
                "ExecStart=/usr/bin/ngrok http --host-header=rewrite 127.0.0.1:{port}\n"
            ));
            if let Some(url) = public_url {
                let url_arg = escape_systemd_arg(url)?;
                out.push_str(&format!(
                    "# Optional static ngrok domain (ngrok v3): add --url={url_arg}\n"
                ));
            }
            out.push_str("Restart=on-failure\n");
            out.push_str("RestartSec=5\n\n");
            out.push_str("[Install]\n");
            out.push_str("WantedBy=default.target\n");
        }
    }

    out.push_str("\n# Install & enable:\n");
    out.push_str("# mkdir -p ~/.config/systemd/user\n");
    out.push_str("# systemctl --user daemon-reload\n");
    if tunnel == TunnelArg::None {
        out.push_str("# systemctl --user enable --now code-companion.service\n");
    } else {
        out.push_str("# systemctl --user enable --now code-companion.service code-companion-tunnel.service\n");
    }
    out.push_str("# loginctl enable-linger \"$USER\"\n");
    out.push_str("# Check status: systemctl --user status code-companion.service\n");
    Ok(out)
}

fn render_macos_plist_array(args: &[String]) -> anyhow::Result<String> {
    let mut out = String::new();
    for arg in args {
        let escaped = escape_xml(arg)?;
        out.push_str(&format!("    <string>{escaped}</string>\n"));
    }
    Ok(out)
}

fn render_macos_service(
    root: &str,
    port: u16,
    public_url: Option<&str>,
    tunnel: TunnelArg,
) -> anyhow::Result<String> {
    let root_xml = escape_xml(root)?;
    let mut server_args = vec![
        "/usr/local/bin/code-companion".to_string(),
        "serve".to_string(),
        "--transport".to_string(),
        "http".to_string(),
        "--host".to_string(),
        "127.0.0.1".to_string(),
        "--port".to_string(),
        port.to_string(),
        "--root".to_string(),
        root.to_string(),
    ];
    if let Some(url) = public_url {
        server_args.push("--public-url".to_string());
        server_args.push(url.to_string());
    } else if tunnel != TunnelArg::None {
        server_args.push("--trust-forwarded-headers".to_string());
    }

    let mut out = String::new();
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    out.push_str("<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n");
    out.push_str("<!-- Save to: ~/Library/LaunchAgents/dev.codecompanion.server.plist -->\n");
    out.push_str("<!-- Generated read-only by `code-companion service print`; no files were written. -->\n");
    out.push_str("<!-- Replace /usr/local/bin/code-companion with output of `command -v code-companion`. -->\n");
    out.push_str("<plist version=\"1.0\">\n");
    out.push_str("<dict>\n");
    out.push_str("  <key>Label</key>\n");
    out.push_str("  <string>dev.codecompanion.server</string>\n");
    out.push_str("  <key>ProgramArguments</key>\n");
    out.push_str("  <array>\n");
    out.push_str(&render_macos_plist_array(&server_args)?);
    out.push_str("  </array>\n");
    out.push_str("  <key>WorkingDirectory</key>\n");
    out.push_str(&format!("  <string>{root_xml}</string>\n"));
    out.push_str("  <key>RunAtLoad</key>\n");
    out.push_str("  <true/>\n");
    out.push_str("  <key>KeepAlive</key>\n");
    out.push_str("  <true/>\n");
    out.push_str("  <key>StandardOutPath</key>\n");
    out.push_str("  <string>/tmp/code-companion.out.log</string>\n");
    out.push_str("  <key>StandardErrorPath</key>\n");
    out.push_str("  <string>/tmp/code-companion.err.log</string>\n");
    out.push_str("</dict>\n");
    out.push_str("</plist>\n");

    match tunnel {
        TunnelArg::None => {}
        TunnelArg::Cloudflared => {
            let tunnel_args = vec![
                "/opt/homebrew/bin/cloudflared".to_string(),
                "tunnel".to_string(),
                "--no-autoupdate".to_string(),
                "--url".to_string(),
                format!("http://127.0.0.1:{port}"),
            ];
            out.push_str("\n<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
            out.push_str("<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n");
            out.push_str("<!-- Save to: ~/Library/LaunchAgents/dev.codecompanion.tunnel.plist -->\n");
            out.push_str("<plist version=\"1.0\">\n");
            out.push_str("<dict>\n");
            out.push_str("  <key>Label</key>\n");
            out.push_str("  <string>dev.codecompanion.tunnel</string>\n");
            out.push_str("  <key>ProgramArguments</key>\n");
            out.push_str("  <array>\n");
            out.push_str(&render_macos_plist_array(&tunnel_args)?);
            out.push_str("  </array>\n");
            out.push_str("  <key>RunAtLoad</key>\n");
            out.push_str("  <true/>\n");
            out.push_str("  <key>KeepAlive</key>\n");
            out.push_str("  <true/>\n");
            out.push_str("  <key>StandardOutPath</key>\n");
            out.push_str("  <string>/tmp/code-companion-tunnel.out.log</string>\n");
            out.push_str("  <key>StandardErrorPath</key>\n");
            out.push_str("  <string>/tmp/code-companion-tunnel.err.log</string>\n");
            out.push_str("</dict>\n");
            out.push_str("</plist>\n");
        }
        TunnelArg::Ngrok => {
            let tunnel_args = vec![
                "/opt/homebrew/bin/ngrok".to_string(),
                "http".to_string(),
                "--host-header=rewrite".to_string(),
                format!("127.0.0.1:{port}"),
            ];
            out.push_str("\n<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
            out.push_str("<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n");
            out.push_str("<!-- Save to: ~/Library/LaunchAgents/dev.codecompanion.tunnel.plist -->\n");
            out.push_str("<!-- Recommendation: prefer `--tunnel cloudflared` over free ngrok to avoid\n");
            out.push_str("     ERR_NGROK_6024 browser interstitials that break remote MCP clients. -->\n");
            out.push_str("<plist version=\"1.0\">\n");
            out.push_str("<dict>\n");
            out.push_str("  <key>Label</key>\n");
            out.push_str("  <string>dev.codecompanion.tunnel</string>\n");
            out.push_str("  <key>ProgramArguments</key>\n");
            out.push_str("  <array>\n");
            out.push_str(&render_macos_plist_array(&tunnel_args)?);
            out.push_str("  </array>\n");
            out.push_str("  <key>RunAtLoad</key>\n");
            out.push_str("  <true/>\n");
            out.push_str("  <key>KeepAlive</key>\n");
            out.push_str("  <true/>\n");
            out.push_str("  <key>StandardOutPath</key>\n");
            out.push_str("  <string>/tmp/code-companion-tunnel.out.log</string>\n");
            out.push_str("  <key>StandardErrorPath</key>\n");
            out.push_str("  <string>/tmp/code-companion-tunnel.err.log</string>\n");
            out.push_str("</dict>\n");
            out.push_str("</plist>\n");
        }
    }

    out.push_str("\n# Load & manage:\n");
    out.push_str("# mkdir -p ~/Library/LaunchAgents\n");
    out.push_str("# launchctl bootstrap \"gui/$(id -u)\" ~/Library/LaunchAgents/dev.codecompanion.server.plist\n");
    out.push_str("# (Legacy macOS: launchctl load -w ~/Library/LaunchAgents/dev.codecompanion.server.plist)\n");
    if tunnel != TunnelArg::None {
        out.push_str("# launchctl bootstrap \"gui/$(id -u)\" ~/Library/LaunchAgents/dev.codecompanion.tunnel.plist\n");
    }
    out.push_str("# Uninstall: launchctl bootout \"gui/$(id -u)\" ~/Library/LaunchAgents/dev.codecompanion.server.plist\n");
    Ok(out)
}

fn render_windows_service(
    root: &str,
    port: u16,
    public_url: Option<&str>,
    tunnel: TunnelArg,
) -> anyhow::Result<String> {
    let root_win = escape_ps_single_quoted(&escape_win_cmd_arg(root)?)?;
    let mut out = String::new();
    out.push_str("# Generated read-only by `code-companion service print`; no files or tasks were modified.\n");
    out.push_str("# Note: Windows lacks native clean-room fs/net sandboxing; use WSL2 for full bwrap isolation.\n");
    out.push_str("$ErrorActionPreference = 'Stop'\n");
    out.push_str("$Exe = Join-Path $env:LOCALAPPDATA 'Programs\\code-companion\\code-companion.exe'\n");
    out.push_str(&format!("$RootArg = {root_win}\n"));
    let mut arg_parts = format!(
        "\"serve --transport http --host 127.0.0.1 --port {port} --root $RootArg"
    );
    if let Some(url) = public_url {
        let url_win = escape_ps_single_quoted(&escape_win_cmd_arg(url)?)?;
        out.push_str(&format!("$PublicUrlArg = {url_win}\n"));
        arg_parts.push_str(" --public-url $PublicUrlArg");
    } else if tunnel != TunnelArg::None {
        arg_parts.push_str(" --trust-forwarded-headers");
    }
    arg_parts.push('"');
    out.push_str(&format!("$ServerArgs = {arg_parts}\n"));
    out.push_str("$Action = New-ScheduledTaskAction -Execute $Exe -Argument $ServerArgs\n");
    out.push_str("$Trigger = New-ScheduledTaskTrigger -AtLogOn\n");
    out.push_str("$Settings = New-ScheduledTaskSettingsSet -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit (New-TimeSpan -Seconds 0)\n");
    out.push_str("Register-ScheduledTask -TaskName 'CodeCompanionServer' -Action $Action -Trigger $Trigger -Settings $Settings -RunLevel Limited\n");

    match tunnel {
        TunnelArg::None => {}
        TunnelArg::Cloudflared => {
            out.push_str("\n# Optional Cloudflare Tunnel task (ensure cloudflared.exe is on PATH)\n");
            out.push_str(&format!(
                "$TunnelAction = New-ScheduledTaskAction -Execute 'cloudflared.exe' -Argument 'tunnel --no-autoupdate --url http://127.0.0.1:{port}'\n"
            ));
            out.push_str("Register-ScheduledTask -TaskName 'CodeCompanionTunnel' -Action $TunnelAction -Trigger $Trigger -Settings $Settings -RunLevel Limited\n");
        }
        TunnelArg::Ngrok => {
            out.push_str("\n# Recommendation: prefer `--tunnel cloudflared` over free ngrok to avoid\n");
            out.push_str("# ERR_NGROK_6024 browser interstitials that break remote MCP clients.\n");
            out.push_str(&format!(
                "$TunnelAction = New-ScheduledTaskAction -Execute 'ngrok.exe' -Argument 'http --host-header=rewrite 127.0.0.1:{port}'\n"
            ));
            if let Some(url) = public_url {
                let url_ps = escape_ps_single_quoted(url)?;
                out.push_str(&format!(
                    "# Optional static ngrok domain (ngrok v3): add --url={url_ps}\n"
                ));
            }
            out.push_str("Register-ScheduledTask -TaskName 'CodeCompanionTunnel' -Action $TunnelAction -Trigger $Trigger -Settings $Settings -RunLevel Limited\n");
        }
    }

    out.push_str("\n# Remove later:\n");
    out.push_str("# Unregister-ScheduledTask -TaskName 'CodeCompanionServer' -Confirm:$false\n");
    if tunnel != TunnelArg::None {
        out.push_str("# Unregister-ScheduledTask -TaskName 'CodeCompanionTunnel' -Confirm:$false\n");
    }
    Ok(out)
}

pub fn run_service(action: ServiceAction) -> anyhow::Result<()> {
    match action {
        ServiceAction::Print {
            os,
            tunnel,
            public_url,
            root,
            port,
        } => {
            if port == 0 {
                return Err(anyhow!("--port must be between 1 and 65535"));
            }
            let validated_url = match public_url {
                Some(ref raw) => {
                    let clean = validate_public_url(raw)?;
                    reject_control_chars("--public-url", &clean)?;
                    Some(clean)
                }
                None => None,
            };
            let workspace = resolve_workspace_root(root)?;
            let root_str = workspace
                .to_str()
                .ok_or_else(|| anyhow!("Workspace root path must be valid UTF-8"))?;
            reject_control_chars("--root", root_str)?;

            let rendered = match os {
                ServiceOsArg::Linux => {
                    render_linux_service(root_str, port, validated_url.as_deref(), tunnel)?
                }
                ServiceOsArg::Macos => {
                    render_macos_service(root_str, port, validated_url.as_deref(), tunnel)?
                }
                ServiceOsArg::Windows => {
                    render_windows_service(root_str, port, validated_url.as_deref(), tunnel)?
                }
            };
            print!("{rendered}");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_escaping_helpers_handle_special_chars_and_reject_newlines() {
        assert_eq!(
            escape_systemd_arg(r#"https://ex.com/a%u$HOME"b\c"#).unwrap(),
            r#""https://ex.com/a%%u$$HOME\"b\\c""#
        );
        assert_eq!(
            escape_xml(r#"<a&b"c'd>"#).unwrap(),
            "&lt;a&amp;b&quot;c&apos;d&gt;"
        );
        assert_eq!(
            escape_ps_single_quoted("a'b$c`d").unwrap(),
            "'a''b$c`d'"
        );
        assert_eq!(
            escape_win_cmd_arg(r#"C:\dir with space\sub\"#).unwrap(),
            r#""C:\dir with space\sub\\""#
        );
        for bad in ["a\nb", "a\rb", "a\0b"] {
            assert!(escape_systemd_arg(bad).is_err());
            assert!(escape_xml(bad).is_err());
            assert!(escape_ps_single_quoted(bad).is_err());
            assert!(escape_win_cmd_arg(bad).is_err());
        }
    }

    #[test]
    fn service_renderers_include_trust_forwarded_headers_for_rotating_tunnels_only() {
        for tunnel in [TunnelArg::Cloudflared, TunnelArg::Ngrok] {
            let lin = render_linux_service("/tmp/ws", 8080, None, tunnel).unwrap();
            let mac = render_macos_service("/tmp/ws", 8080, None, tunnel).unwrap();
            let win = render_windows_service("C:\\ws", 8080, None, tunnel).unwrap();
            assert!(lin.contains("--trust-forwarded-headers"), "{lin}");
            assert!(mac.contains("<string>--trust-forwarded-headers</string>"), "{mac}");
            assert!(win.contains("--trust-forwarded-headers"), "{win}");

            let lin_pub =
                render_linux_service("/tmp/ws", 8080, Some("https://demo.example"), tunnel)
                    .unwrap();
            let mac_pub =
                render_macos_service("/tmp/ws", 8080, Some("https://demo.example"), tunnel)
                    .unwrap();
            let win_pub =
                render_windows_service("C:\\ws", 8080, Some("https://demo.example"), tunnel)
                    .unwrap();
            assert!(!lin_pub.contains("--trust-forwarded-headers"), "{lin_pub}");
            assert!(!mac_pub.contains("--trust-forwarded-headers"), "{mac_pub}");
            assert!(!win_pub.contains("--trust-forwarded-headers"), "{win_pub}");
        }

        let lin_none = render_linux_service("/tmp/ws", 8080, None, TunnelArg::None).unwrap();
        let mac_none = render_macos_service("/tmp/ws", 8080, None, TunnelArg::None).unwrap();
        let win_none = render_windows_service("C:\\ws", 8080, None, TunnelArg::None).unwrap();
        assert!(!lin_none.contains("--trust-forwarded-headers"));
        assert!(!mac_none.contains("--trust-forwarded-headers"));
        assert!(!win_none.contains("--trust-forwarded-headers"));
    }

    #[test]
    fn parse_hook_stdin_payload_detects_agent_json_vs_empty_stdin() {
        assert_eq!(parse_hook_stdin_payload(""), (None, false));
        assert_eq!(parse_hook_stdin_payload("   \n"), (None, false));
        assert_eq!(parse_hook_stdin_payload("plain text"), (None, false));
        assert_eq!(
            parse_hook_stdin_payload(r#"{"hook_event_name":"Stop"}"#),
            (None, true)
        );
        assert_eq!(
            parse_hook_stdin_payload(r#"{"session_id":"codex-123","hook_event_name":"Stop"}"#),
            (Some("codex-123".to_string()), true)
        );
    }
}
