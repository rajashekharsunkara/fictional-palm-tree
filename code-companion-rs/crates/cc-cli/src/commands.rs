use std::collections::HashMap;
use std::io::{IsTerminal, Read, Write};
use std::path::PathBuf;

use anyhow::{anyhow, Context};
use cc_core::{build_scrubbed_env, find_binary, OAuthClientManager, TokenManager};
use cc_storage::{ensure_state_dir, ActivityLedger, CheckpointManager};
use cc_tools::browser::find_chromium_binary;
use cc_verify::{
    approve_current_test_changes, evaluate_stop_gate_with_options,
    extract_session_id_from_hook_json, format_report, install_hook, record_session_start,
    scan_agent_configs, uninstall_hook, GateOutcome, ReportFormat, RunTestsMode, VerifierEngine,
    VerifyOptions,
};

use crate::cli::{
    CheckpointAction, HookAction, HookAgentArg, OauthAction, OutputFormatArg, RunTestsModeArg,
    TokenAction,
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

fn resolve_hook_session_id(session_id: Option<String>) -> Option<String> {
    match session_id {
        Some(s) if !s.trim().is_empty() => Some(s),
        _ => {
            let stdin = std::io::stdin();
            if !stdin.is_terminal() {
                let mut buf = String::new();
                if stdin.lock().read_to_string(&mut buf).is_ok() && !buf.trim().is_empty() {
                    extract_session_id_from_hook_json(&buf)
                } else {
                    None
                }
            } else {
                None
            }
        }
    }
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

pub fn run_doctor(root: Option<PathBuf>) -> anyhow::Result<()> {
    let workspace = resolve_workspace_root(root)?;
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
        Err(e) => println!("  [FAIL] state dir  {e}"),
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

    #[cfg(not(target_os = "linux"))]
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
        Ok(mgr) => {
            let active = mgr
                .list_tokens()
                .map(|ts| ts.iter().filter(|t| t.active && !t.is_expired()).count())
                .unwrap_or(0);
            println!(
                "  [OK]   tokens     {} active (store: {})",
                active,
                mgr.store_path().display()
            );
        }
        Err(e) => println!("  [WARN] tokens     {e}"),
    }

    match OAuthClientManager::new() {
        Ok(mgr) => {
            let active = mgr
                .list_clients()
                .map(|cs| cs.iter().filter(|c| c.active).count())
                .unwrap_or(0);
            println!(
                "  [OK]   oauth      {} active client(s) (store: {})",
                active,
                mgr.store_path().display()
            );
        }
        Err(e) => println!("  [WARN] oauth      {e}"),
    }

    match ActivityLedger::new(&workspace) {
        Ok(ledger) => match ledger.verify_chain() {
            Ok(count) => println!("  [OK]   ledger     hash chain verified ({count} entries)"),
            Err(e) => println!("  [FAIL] ledger     chain integrity error: {e}"),
        },
        Err(e) => println!("  [WARN] ledger     {e}"),
    }

    match CheckpointManager::new(&workspace) {
        Ok(cp) => match cp.list_checkpoints(20) {
            Ok(items) => println!("  [OK]   checkpoints {} stored (shadow-git)", items.len()),
            Err(e) => println!("  [WARN] checkpoints {e}"),
        },
        Err(e) => println!("  [WARN] checkpoints {e}"),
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
        Err(e) => println!("  [WARN] hooks scan {e}"),
    }

    Ok(())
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
            let effective_session_id = resolve_hook_session_id(session_id);
            match record_session_start(&workspace, effective_session_id.as_deref())? {
                Some(sha) => {
                    println!("Recorded session-start baseline commit {sha}.");
                }
                None => {
                    println!("No git repository detected; session-start baseline not recorded.");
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
            let effective_session_id = resolve_hook_session_id(session_id);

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
                    println!("{}", decision.message);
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

pub fn run_report(root: Option<PathBuf>, strict: bool) -> anyhow::Result<i32> {
    let workspace = resolve_workspace_root(root)?;
    let ledger = ActivityLedger::new(&workspace)?;
    let verify_res = ledger.verify_chain();
    let (chain_ok, chain_status) = match &verify_res {
        Ok(n) => (true, format!("VERIFIED ({n} entries)")),
        Err(e) => (false, format!("TAMPERED ({e})")),
    };
    let out = ledger.render_html_report(None)?;
    println!("Rendered HTML report: {}", out.display());
    println!("Hash chain status:    {chain_status}");
    if strict && !chain_ok {
        return Ok(1);
    }
    Ok(0)
}
