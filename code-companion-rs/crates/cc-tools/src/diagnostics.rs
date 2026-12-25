//! Diagnostics tools: `ruff` & `cargo check` JSON parsing with 3-line snippets
//! and column carets, `pytest`/`cargo test` failure extraction, and Python/Rust
//! traceback/panic frame pinpointing.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use regex::Regex;
use serde_json::Value;

use crate::ast_engine::{detect_language, validate_syntax};
use crate::editor::display_path;
use crate::protect::is_protected_workspace_path;

const DEFAULT_DIAGNOSTICS_TIMEOUT_SECS: u64 = 60;
const DEFAULT_TEST_TIMEOUT_SECS: u64 = 120;
const DIAG_TIMEOUT_ENV: &str = "CODE_COMPANION_DIAG_TIMEOUT_SECS";
const TEST_TIMEOUT_ENV: &str = "CODE_COMPANION_TEST_TIMEOUT_SECS";

fn parse_timeout_env(env_var: &str, default_secs: u64) -> Duration {
    std::env::var(env_var)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&secs| secs >= 1)
        .map(Duration::from_secs)
        .unwrap_or_else(|| Duration::from_secs(default_secs))
}

pub(crate) fn diagnostics_timeout() -> Duration {
    parse_timeout_env(DIAG_TIMEOUT_ENV, DEFAULT_DIAGNOSTICS_TIMEOUT_SECS)
}

pub(crate) fn test_timeout() -> Duration {
    parse_timeout_env(TEST_TIMEOUT_ENV, DEFAULT_TEST_TIMEOUT_SECS)
}

/// Run static analysis diagnostics safely (never executes `cargo check` / `build.rs`
/// unless `allow_build_exec = true` via [`get_diagnostics_with_options`]).
pub fn get_diagnostics(workspace_root: &Path, target_path: Option<&Path>) -> String {
    get_diagnostics_with_options(workspace_root, target_path, false, None)
}

/// Run static analysis diagnostics with explicit control over build-script execution
/// (`cargo check`) and optional caller-supplied scrubbed subprocess environment.
///
/// When `allow_build_exec == false` (`ReadOnly` / `Edit` profiles), `cargo check` is
/// NEVER invoked; instead, pure in-process `tree-sitter` syntax verification runs across
/// supported source files, plus isolated read-only `ruff check --isolated --no-fix --no-cache`.
pub fn get_diagnostics_with_options(
    workspace_root: &Path,
    target_path: Option<&Path>,
    allow_build_exec: bool,
    scrubbed_env: Option<&BTreeMap<String, String>>,
) -> String {
    get_diagnostics_with_sandbox(workspace_root, target_path, allow_build_exec, scrubbed_env, false)
}

/// Run static analysis diagnostics with explicit control over build-script execution,
/// scrubbed subprocess environment, and unsandboxed execution (`--unsafe-no-sandbox`).
///
/// Defaults to fail-closed clean-room isolation when `allow_unsandboxed == false`.
pub fn get_diagnostics_with_sandbox(
    workspace_root: &Path,
    target_path: Option<&Path>,
    allow_build_exec: bool,
    scrubbed_env: Option<&BTreeMap<String, String>>,
    allow_unsandboxed: bool,
) -> String {
    let mut sections = Vec::new();
    let mut ran_any = false;

    if let Some(tp) = target_path {
        if is_protected_workspace_path(tp, workspace_root) {
            return format!(
                "Security Block: '{}' is a protected path and cannot be diagnosed.",
                display_path(workspace_root, tp)
            );
        }
    }

    let target_ext = target_path
        .and_then(|p| p.extension())
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase());

    let want_python = match target_ext.as_deref() {
        Some("py") | Some("pyi") => true,
        Some(_) => false,
        None => has_python_project(workspace_root, target_path.unwrap_or(workspace_root)),
    };

    let want_rust = match target_ext.as_deref() {
        Some("rs") => {
            workspace_root.join("Cargo.toml").exists()
                || find_cargo_toml(target_path.unwrap_or(workspace_root)).is_some()
        }
        Some(_) => false,
        None => {
            workspace_root.join("Cargo.toml").exists()
                || target_path
                    .map(|p| p.join("Cargo.toml").exists())
                    .unwrap_or(false)
        }
    };

    if want_python {
        ran_any = true;
        sections.push(run_ruff_diagnostics(
            workspace_root,
            target_path,
            scrubbed_env,
            allow_unsandboxed,
        ));
    }

    if want_rust {
        ran_any = true;
        if allow_build_exec {
            let cargo_dir = target_path
                .and_then(find_cargo_toml)
                .and_then(|p| p.parent().map(|d| d.to_path_buf()))
                .unwrap_or_else(|| workspace_root.to_path_buf());
            sections.push(run_cargo_diagnostics(
                workspace_root,
                &cargo_dir,
                scrubbed_env,
                allow_unsandboxed,
            ));
        } else {
            sections.push(run_treesitter_syntax_diagnostics(workspace_root, target_path));
        }
    } else if !want_python {
        let ts_check = run_treesitter_syntax_diagnostics(workspace_root, target_path);
        if !ts_check.starts_with("Notice: No supported source files") {
            ran_any = true;
            sections.push(ts_check);
        }
    }

    if !ran_any {
        return "Notice: No supported Python (.py / pyproject.toml) or Rust (Cargo.toml) project detected for automated diagnostics.".to_string();
    }

    sections.join("\n\n")
}

fn has_python_project(workspace_root: &Path, root: &Path) -> bool {
    if root.join("pyproject.toml").exists()
        || root.join("setup.py").exists()
        || root.join("requirements.txt").exists()
    {
        return true;
    }
    walkdir::WalkDir::new(root)
        .max_depth(3)
        .into_iter()
        .filter_entry(|e| {
            let name = e.file_name().to_string_lossy();
            e.depth() == 0
                || (!is_protected_workspace_path(e.path(), workspace_root)
                    && !matches!(
                        name.as_ref(),
                        ".git" | ".code-companion" | ".venv" | "venv" | "node_modules" | "target"
                    ))
        })
        .filter_map(|e| e.ok())
        .any(|e| e.file_type().is_file() && e.path().extension().and_then(|x| x.to_str()) == Some("py"))
}

fn run_treesitter_syntax_diagnostics(workspace_root: &Path, target_path: Option<&Path>) -> String {
    let root = target_path.unwrap_or(workspace_root);
    let mut files = Vec::new();
    if root.is_file() {
        if detect_language(root).is_some() && !is_protected_workspace_path(root, workspace_root) {
            files.push(root.to_path_buf());
        }
    } else if root.is_dir() {
        for entry in walkdir::WalkDir::new(root)
            .into_iter()
            .filter_entry(|e| {
                if e.depth() == 0 {
                    return true;
                }
                let name = e.file_name().to_string_lossy();
                !is_protected_workspace_path(e.path(), workspace_root)
                    && !matches!(
                        name.as_ref(),
                        ".git" | ".code-companion" | ".venv" | "venv" | "node_modules" | "target" | "dist" | "build"
                    )
            })
            .filter_map(|e| e.ok())
        {
            if entry.file_type().is_file() && detect_language(entry.path()).is_some() {
                files.push(entry.into_path());
                if files.len() >= 250 {
                    break;
                }
            }
        }
    }

    if files.is_empty() {
        return "Notice: No supported source files found for tree-sitter syntax diagnostics."
            .to_string();
    }

    let mut errors = Vec::new();
    for file in &files {
        let Ok(source) = fs::read_to_string(file) else {
            continue;
        };
        if let Some(err) = validate_syntax(&source, file) {
            let rel = display_path(workspace_root, file);
            errors.push(format!("\n[{}] {rel}: {err}", errors.len() + 1));
        }
    }

    if errors.is_empty() {
        format!(
            "All clear (tree-sitter syntax check, read-only): No syntax errors found across {} file(s). (cargo check skipped because build-script execution is disabled in this profile.)",
            files.len()
        )
    } else {
        format!(
            "Found {} syntax issue(s) (tree-sitter read-only check):{}",
            errors.len(),
            errors.join("\n")
        )
    }
}

fn find_ancestor_file(start: &Path, filename: &str) -> Option<PathBuf> {
    let mut cur = if start.is_file() { start.parent()? } else { start };
    loop {
        let candidate = cur.join(filename);
        if candidate.is_file() {
            return Some(candidate);
        }
        cur = cur.parent()?;
    }
}

fn find_cargo_toml(start: &Path) -> Option<PathBuf> {
    find_ancestor_file(start, "Cargo.toml")
}

fn find_go_mod(start: &Path) -> Option<PathBuf> {
    find_ancestor_file(start, "go.mod")
}

fn find_package_json(start: &Path) -> Option<PathBuf> {
    find_ancestor_file(start, "package.json")
}

fn resolve_trusted_tool(tool: &str, workspace_root: &Path) -> Result<PathBuf, String> {
    let policy = cc_core::WorkspacePolicy::new(workspace_root)
        .map_err(|e| format!("Security Block: invalid workspace root for '{tool}': {e}"))?;
    cc_core::resolve_trusted_command_binary(tool, &policy).map_err(|e| {
        format!(
            "Notice: '{tool}' is not available in trusted system/toolchain directories outside the workspace ({e})."
        )
    })
}

fn format_tripwire_hits(hits: &[cc_core::TripwireHit]) -> String {
    hits.iter()
        .map(|h| match &h.test_hint {
            Some(hint) => format!(
                "{} leaked via {} (test: {}, token: {})",
                h.source_path, h.location, hint, h.matched_token_prefix
            ),
            None => format!(
                "{} leaked via {} (token: {})",
                h.source_path, h.location, h.matched_token_prefix
            ),
        })
        .collect::<Vec<_>>()
        .join("; ")
}

fn format_exit_status(status: ExitStatus) -> String {
    match status.code() {
        Some(code) => format!("exit code {code}"),
        None => status.to_string(),
    }
}

#[allow(clippy::too_many_arguments)]
fn run_command_with_timeout(
    trusted_bin: &Path,
    args: &[String],
    workspace_root: &Path,
    cwd: &Path,
    scrubbed_env: Option<&BTreeMap<String, String>>,
    allow_writes: bool,
    allow_unsandboxed: bool,
    timeout: Duration,
    timeout_env_var: &str,
) -> Result<Output, String> {
    let env = match scrubbed_env {
        Some(env_map) => env_map.clone(),
        None => cc_core::build_scrubbed_env(workspace_root),
    };

    let session = if allow_unsandboxed {
        None
    } else {
        let mut extra_ro_roots = Vec::new();
        for venv_name in [".venv", "venv"] {
            let candidate = workspace_root.join(venv_name);
            if candidate.is_dir() {
                extra_ro_roots.push(candidate);
            }
        }
        cc_core::cleanroom::push_binary_ro_roots(&mut extra_ro_roots, trusted_bin);

        Some(
            cc_core::CleanRoomSession::prepare(cc_core::CleanRoomOptions {
                workspace_root: workspace_root.to_path_buf(),
                extra_rw_roots: Vec::new(),
                extra_ro_roots,
                allow_writes,
                allow_network: false,
            })
            .map_err(|e| {
                format!(
                    "Security Block: Clean-room sandbox unavailable ({e}); refusing to execute subprocess unsandboxed."
                )
            })?,
        )
    };

    let before_digests = session
        .as_ref()
        .map(|_| cc_core::snapshot_text_digests(workspace_root));
    let mut cmd = match session {
        Some(ref s) => s.build_command(trusted_bin, args, cwd, &env),
        None => {
            let mut c = Command::new(trusted_bin);
            c.args(args).current_dir(cwd).env_clear().envs(&env);
            c
        }
    };
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        unsafe {
            cmd.pre_exec(|| {
                if libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed spawning clean-room process: {e}"))?;
    #[cfg(unix)]
    let pid = child.id();

    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    let stdout_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut r) = stdout_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });
    let stderr_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut r) = stderr_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });

    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) => {
                if start.elapsed() >= timeout {
                    #[cfg(unix)]
                    unsafe {
                        libc::killpg(pid as libc::pid_t, libc::SIGKILL);
                    }
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(format!(
                        "Process timed out after {} seconds (override with {timeout_env_var}).",
                        timeout.as_secs()
                    ));
                }
                thread::sleep(Duration::from_millis(50));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_handle.join();
                let _ = stderr_handle.join();
                return Err(format!("Error waiting for process: {e}"));
            }
        }
    };

    let stdout = stdout_handle.join().unwrap_or_default();
    let stderr = stderr_handle.join().unwrap_or_default();

    if let Some(ref session) = session {
        let stdout_text = String::from_utf8_lossy(&stdout);
        let stderr_text = String::from_utf8_lossy(&stderr);
        let mut hits = session.scan_text(&stdout_text, "stdout");
        hits.extend(session.scan_text(&stderr_text, "stderr"));
        if let Some(ref before) = before_digests {
            hits.extend(session.scan_workspace_writes(before));
        }
        if !hits.is_empty() {
            return Err(format!(
                "Security Block: secret_exfiltration_tripwire triggered — decoy secret detected in subprocess output or workspace writes: {}",
                format_tripwire_hits(&hits)
            ));
        }
    }

    Ok(Output { status, stdout, stderr })
}

fn run_ruff_diagnostics(
    workspace_root: &Path,
    target_path: Option<&Path>,
    scrubbed_env: Option<&BTreeMap<String, String>>,
    allow_unsandboxed: bool,
) -> String {
    let ruff_bin = match resolve_trusted_tool("ruff", workspace_root) {
        Ok(p) => p,
        Err(msg) => return msg,
    };
    let target = target_path.unwrap_or(workspace_root);
    if !target.exists() {
        return format!("Error: Target '{}' does not exist.", target.display());
    }

    let args = vec![
        "check".to_string(),
        "--isolated".to_string(),
        "--no-fix".to_string(),
        "--no-cache".to_string(),
        "--output-format=json".to_string(),
        target.to_string_lossy().into_owned(),
    ];

    let out = match run_command_with_timeout(
        &ruff_bin,
        &args,
        workspace_root,
        workspace_root,
        scrubbed_env,
        false,
        allow_unsandboxed,
        diagnostics_timeout(),
        DIAG_TIMEOUT_ENV,
    ) {
        Ok(o) => o,
        Err(e) => return format!("Diagnostic execution error (ruff): {e}"),
    };

    let stdout = String::from_utf8_lossy(&out.stdout);
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        if out.status.success() {
            return "All clear (ruff): No lint or syntax issues found.".to_string();
        }
        let stderr = String::from_utf8_lossy(&out.stderr);
        return format!(
            "Diagnostic Notice (ruff, {}):\n{}",
            format_exit_status(out.status),
            stderr.trim()
        );
    }

    let issues: Vec<Value> = match serde_json::from_str(trimmed) {
        Ok(v) => v,
        Err(_) => return format!("Raw Diagnostics Output (ruff):\n{trimmed}"),
    };
    if issues.is_empty() {
        return "All clear (ruff): No lint or syntax issues found.".to_string();
    }

    let mut report = vec![format!("Found {} ruff issue(s):", issues.len())];
    for (idx, item) in issues.iter().enumerate() {
        let raw_file = item.get("filename").and_then(|v| v.as_str()).unwrap_or("");
        let file_obj = PathBuf::from(raw_file);
        let rel = display_path(workspace_root, &file_obj);
        let row = item
            .pointer("/location/row")
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as usize;
        let col = item
            .pointer("/location/column")
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as usize;
        let code = item.get("code").and_then(|v| v.as_str()).unwrap_or("ERROR");
        let message = item
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("Unknown issue");

        report.push(format!("\n[{}] {rel}:{row}:{col} - {code}: {message}", idx + 1));
        if let Some(snippet) = format_code_snippet(&file_obj, row, col) {
            report.push(snippet);
        }
    }
    report.join("\n")
}

fn run_cargo_diagnostics(
    workspace_root: &Path,
    cargo_dir: &Path,
    scrubbed_env: Option<&BTreeMap<String, String>>,
    allow_unsandboxed: bool,
) -> String {
    let cargo_bin = match resolve_trusted_tool("cargo", workspace_root) {
        Ok(p) => p,
        Err(msg) => return msg,
    };
    let args = vec![
        "check".to_string(),
        "--message-format=json".to_string(),
        "--quiet".to_string(),
    ];

    let out = match run_command_with_timeout(
        &cargo_bin,
        &args,
        workspace_root,
        cargo_dir,
        scrubbed_env,
        true,
        allow_unsandboxed,
        diagnostics_timeout(),
        DIAG_TIMEOUT_ENV,
    ) {
        Ok(o) => o,
        Err(e) => return format!("Diagnostic execution error (cargo): {e}"),
    };

    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut formatted = Vec::new();
    let mut idx = 0usize;

    for line in stdout.lines() {
        let Ok(val) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if val.get("reason").and_then(|v| v.as_str()) != Some("compiler-message") {
            continue;
        }
        let Some(msg) = val.get("message") else {
            continue;
        };
        let level = msg.get("level").and_then(|v| v.as_str()).unwrap_or("note");
        if level != "error" && level != "warning" {
            continue;
        }
        let text = msg
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("Compiler diagnostic");
        let code = msg
            .pointer("/code/code")
            .and_then(|v| v.as_str())
            .unwrap_or(level);
        let primary_span = msg
            .get("spans")
            .and_then(|s| s.as_array())
            .and_then(|arr| {
                arr.iter()
                    .find(|sp| sp.get("is_primary").and_then(|b| b.as_bool()) == Some(true))
                    .or_else(|| arr.first())
            });

        idx += 1;
        if let Some(span) = primary_span {
            let file_name = span.get("file_name").and_then(|v| v.as_str()).unwrap_or("");
            let row = span.get("line_start").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
            let col = span.get("column_start").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
            let full_path = if Path::new(file_name).is_absolute() {
                PathBuf::from(file_name)
            } else {
                cargo_dir.join(file_name)
            };
            let rel = display_path(workspace_root, &full_path);
            formatted.push(format!("\n[{idx}] {rel}:{row}:{col} - {code} ({level}): {text}"));
            if let Some(snippet) = format_code_snippet(&full_path, row, col) {
                formatted.push(snippet);
            }
        } else {
            formatted.push(format!("\n[{idx}] {code} ({level}): {text}"));
        }
    }

    if formatted.is_empty() {
        if out.status.success() {
            return "All clear (cargo check): No compiler errors or warnings found.".to_string();
        }
        let stderr = String::from_utf8_lossy(&out.stderr);
        return format!(
            "Cargo check failed ({}):\n{}",
            format_exit_status(out.status),
            stderr.trim()
        );
    }

    format!("Found {idx} cargo issue(s):{}", formatted.join("\n"))
}

/// Format a concise 3-line snippet around `(row, col)` with a `>>>` marker and `^` caret.
pub fn format_code_snippet(file_path: &Path, row: usize, col: usize) -> Option<String> {
    if row == 0 || !file_path.is_file() {
        return None;
    }
    let content = fs::read_to_string(file_path).ok()?;
    let lines: Vec<&str> = content.lines().collect();
    if lines.is_empty() {
        return None;
    }
    let clamped_row = row.min(lines.len());
    let start_ctx = clamped_row.saturating_sub(1).max(1);
    let end_ctx = (clamped_row + 1).min(lines.len());
    let pad = end_ctx.to_string().len();

    let mut out = Vec::new();
    for line_idx in start_ctx..=end_ctx {
        let prefix = if line_idx == row { ">>>" } else { "   " };
        out.push(format!("{prefix} {line_idx:>pad$}: {}", lines[line_idx - 1]));
        if line_idx == row && col > 0 {
            let spaces = pad + 5 + col.saturating_sub(1);
            out.push(format!("{}^", " ".repeat(spaces)));
        }
    }
    Some(out.join("\n"))
}

/// Run `pytest` or `cargo test` and extract concise failure blocks without passing test noise.
pub fn diagnose_test_failure(workspace_root: &Path, target_path: Option<&Path>) -> String {
    diagnose_test_failure_with_env(workspace_root, target_path, None)
}

/// Run `pytest` or `cargo test` with an explicit caller-supplied scrubbed environment.
pub fn diagnose_test_failure_with_env(
    workspace_root: &Path,
    target_path: Option<&Path>,
    scrubbed_env: Option<&BTreeMap<String, String>>,
) -> String {
    diagnose_test_failure_with_options(workspace_root, target_path, scrubbed_env, false)
}

/// Run `pytest` or `cargo test` with explicit scrubbed environment and sandbox override
/// (`--unsafe-no-sandbox`). Defaults to fail-closed clean-room isolation when
/// `allow_unsandboxed == false`.
pub fn diagnose_test_failure_with_options(
    workspace_root: &Path,
    target_path: Option<&Path>,
    scrubbed_env: Option<&BTreeMap<String, String>>,
    allow_unsandboxed: bool,
) -> String {
    if let Some(tp) = target_path {
        if is_protected_workspace_path(tp, workspace_root) {
            return format!(
                "Security Block: '{}' is a protected path and cannot be tested.",
                display_path(workspace_root, tp)
            );
        }
    }

    let target_ext = target_path
        .and_then(|p| p.extension())
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase());

    let base_dir = target_path
        .filter(|p| p.is_dir())
        .unwrap_or(workspace_root);
    let has_py_project = base_dir.join("pyproject.toml").exists()
        || base_dir.join("setup.py").exists()
        || base_dir.join("requirements.txt").exists()
        || workspace_root.join("pyproject.toml").exists();

    enum TestRunner {
        Pytest,
        Cargo,
        Go,
        Npm,
    }

    let runner = match target_ext.as_deref() {
        Some("py") | Some("pyi") => TestRunner::Pytest,
        Some("rs") => TestRunner::Cargo,
        Some("go") => TestRunner::Go,
        Some("js") | Some("mjs") | Some("cjs") | Some("ts") | Some("tsx") | Some("jsx") => {
            TestRunner::Npm
        }
        _ if base_dir.join("Cargo.toml").exists() || workspace_root.join("Cargo.toml").exists() => {
            TestRunner::Cargo
        }
        _ if base_dir.join("go.mod").exists() || workspace_root.join("go.mod").exists() => {
            TestRunner::Go
        }
        _ if !has_py_project
            && (base_dir.join("package.json").exists()
                || workspace_root.join("package.json").exists()) =>
        {
            TestRunner::Npm
        }
        _ => TestRunner::Pytest,
    };

    match runner {
        TestRunner::Cargo => {
            run_cargo_test_diagnosis(workspace_root, target_path, scrubbed_env, allow_unsandboxed)
        }
        TestRunner::Go => {
            run_go_test_diagnosis(workspace_root, target_path, scrubbed_env, allow_unsandboxed)
        }
        TestRunner::Npm => {
            run_npm_test_diagnosis(workspace_root, target_path, scrubbed_env, allow_unsandboxed)
        }
        TestRunner::Pytest => {
            run_pytest_diagnosis(workspace_root, target_path, scrubbed_env, allow_unsandboxed)
        }
    }
}

fn run_pytest_diagnosis(
    workspace_root: &Path,
    target_path: Option<&Path>,
    scrubbed_env: Option<&BTreeMap<String, String>>,
    allow_unsandboxed: bool,
) -> String {
    let pytest_bin = match resolve_trusted_tool("pytest", workspace_root) {
        Ok(p) => p,
        Err(msg) => return msg,
    };
    let mut args = vec![
        "-q".to_string(),
        "--tb=short".to_string(),
        "--no-header".to_string(),
    ];
    if let Some(tp) = target_path {
        args.push(tp.to_string_lossy().into_owned());
    }

    let out = match run_command_with_timeout(
        &pytest_bin,
        &args,
        workspace_root,
        workspace_root,
        scrubbed_env,
        true,
        allow_unsandboxed,
        test_timeout(),
        TEST_TIMEOUT_ENV,
    ) {
        Ok(o) => o,
        Err(e) => return format!("Test diagnosis error (pytest): {e}"),
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    if out.status.success() {
        return format!("Success: All tests passed!\n{}", stdout.trim());
    }

    let combined = format!("{stdout}\n{stderr}");
    extract_pytest_failures(&combined, out.status.code())
}

pub(crate) fn extract_pytest_failures(raw_output: &str, exit_code: Option<i32>) -> String {
    let lines: Vec<&str> = raw_output.lines().collect();
    let mut blocks: Vec<String> = Vec::new();
    let mut capture = false;
    let mut current: Vec<&str> = Vec::new();

    for line in &lines {
        if line.contains("=== FAILURES ===") || line.contains("=== ERRORS ===") {
            capture = true;
            continue;
        }
        if capture && line.starts_with("===") && (line.contains("failed") || line.contains("short test summary")) {
            if !current.is_empty() {
                blocks.push(current.join("\n"));
                current.clear();
            }
            break;
        }
        if capture {
            if line.starts_with("___") && !current.is_empty() {
                blocks.push(current.join("\n"));
                current.clear();
            }
            current.push(line);
        }
    }
    if !current.is_empty() {
        blocks.push(current.join("\n"));
    }

    if blocks.is_empty() {
        let tail: Vec<&str> = lines.iter().rev().take(25).copied().collect();
        let tail: Vec<&str> = tail.into_iter().rev().collect();
        return format!(
            "Pytest Failed (Exit code {}):\n{}",
            exit_code.map(|c| c.to_string()).unwrap_or_else(|| "?".to_string()),
            tail.join("\n")
        );
    }

    let mut summary = vec![format!("Pytest Detected {} Failure(s):", blocks.len())];
    for (idx, block) in blocks.iter().enumerate() {
        summary.push(format!("\n--- Failure #{} ---\n{}", idx + 1, block.trim()));
    }
    summary.join("\n")
}

fn run_cargo_test_diagnosis(
    workspace_root: &Path,
    target_path: Option<&Path>,
    scrubbed_env: Option<&BTreeMap<String, String>>,
    allow_unsandboxed: bool,
) -> String {
    let cargo_bin = match resolve_trusted_tool("cargo", workspace_root) {
        Ok(p) => p,
        Err(msg) => return msg,
    };
    let cargo_dir = target_path
        .and_then(find_cargo_toml)
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| workspace_root.to_path_buf());

    let mut args = vec!["test".to_string(), "--color=never".to_string()];
    if let Some(tp) = target_path {
        if let Some(stem) = tp.file_stem().and_then(|s| s.to_str()) {
            if !stem.is_empty() && stem != "lib" && stem != "main" {
                args.push(stem.to_string());
            }
        }
    }

    let out = match run_command_with_timeout(
        &cargo_bin,
        &args,
        workspace_root,
        &cargo_dir,
        scrubbed_env,
        true,
        allow_unsandboxed,
        test_timeout(),
        TEST_TIMEOUT_ENV,
    ) {
        Ok(o) => o,
        Err(e) => return format!("Test diagnosis error (cargo test): {e}"),
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    if out.status.success() {
        let summary_line = stdout
            .lines()
            .filter(|l| l.starts_with("test result:"))
            .collect::<Vec<_>>()
            .join("\n");
        return format!("Success: All cargo tests passed!\n{summary_line}");
    }

    let combined = format!("{stdout}\n{stderr}");
    extract_cargo_test_failures(&combined, out.status.code())
}

pub(crate) fn extract_cargo_test_failures(raw_output: &str, exit_code: Option<i32>) -> String {
    let lines: Vec<&str> = raw_output.lines().collect();
    let mut blocks: Vec<String> = Vec::new();
    let mut in_failures = false;
    let mut current: Vec<&str> = Vec::new();

    for line in &lines {
        if line.trim() == "failures:" {
            in_failures = true;
            continue;
        }
        if in_failures && line.starts_with("test result:") {
            if !current.is_empty() {
                blocks.push(current.join("\n"));
                current.clear();
            }
            break;
        }
        if in_failures {
            if line.starts_with("---- ") && line.ends_with(" stdout ----") {
                if !current.is_empty() {
                    blocks.push(current.join("\n"));
                    current.clear();
                }
                current.push(line);
            } else if !current.is_empty() {
                current.push(line);
            }
        }
    }
    if !current.is_empty() {
        blocks.push(current.join("\n"));
    }

    if blocks.is_empty() {
        let tail: Vec<&str> = lines
            .iter()
            .filter(|l| !l.ends_with("... ok"))
            .rev()
            .take(30)
            .copied()
            .collect();
        let tail: Vec<&str> = tail.into_iter().rev().collect();
        return format!(
            "Cargo Test Failed (Exit code {}):\n{}",
            exit_code.map(|c| c.to_string()).unwrap_or_else(|| "?".to_string()),
            tail.join("\n")
        );
    }

    let mut out = vec![format!("Cargo Test Detected {} Failure(s):", blocks.len())];
    for (idx, block) in blocks.iter().enumerate() {
        out.push(format!("\n--- Failure #{} ---\n{}", idx + 1, block.trim()));
    }
    out.join("\n")
}

fn run_go_test_diagnosis(
    workspace_root: &Path,
    target_path: Option<&Path>,
    scrubbed_env: Option<&BTreeMap<String, String>>,
    allow_unsandboxed: bool,
) -> String {
    let go_bin = match resolve_trusted_tool("go", workspace_root) {
        Ok(p) => p,
        Err(msg) => return msg,
    };
    let go_dir = target_path
        .and_then(find_go_mod)
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| workspace_root.to_path_buf());

    let pkg_arg = match target_path {
        Some(tp) => {
            let pkg_dir = if tp.is_file() { tp.parent() } else { Some(tp) };
            match pkg_dir.and_then(|d| d.strip_prefix(&go_dir).ok()) {
                Some(rel) if !rel.as_os_str().is_empty() => format!("./{}", rel.display()),
                _ => ".".to_string(),
            }
        }
        None => "./...".to_string(),
    };
    let args = vec!["test".to_string(), pkg_arg];

    let out = match run_command_with_timeout(
        &go_bin,
        &args,
        workspace_root,
        &go_dir,
        scrubbed_env,
        true,
        allow_unsandboxed,
        test_timeout(),
        TEST_TIMEOUT_ENV,
    ) {
        Ok(o) => o,
        Err(e) => return format!("Test diagnosis error (go test): {e}"),
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    if out.status.success() {
        return format!("Success: All go tests passed!\n{}", stdout.trim());
    }

    let combined = format!("{stdout}\n{stderr}");
    let lines: Vec<&str> = combined.lines().collect();
    let tail: Vec<&str> = lines.iter().rev().take(30).copied().rev().collect();
    format!(
        "Go Test Failed (Exit code {}):\n{}",
        out.status
            .code()
            .map(|c| c.to_string())
            .unwrap_or_else(|| "?".to_string()),
        tail.join("\n")
    )
}

fn run_npm_test_diagnosis(
    workspace_root: &Path,
    target_path: Option<&Path>,
    scrubbed_env: Option<&BTreeMap<String, String>>,
    allow_unsandboxed: bool,
) -> String {
    let npm_bin = match resolve_trusted_tool("npm", workspace_root) {
        Ok(p) => p,
        Err(msg) => return msg,
    };
    let npm_dir = target_path
        .and_then(find_package_json)
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| workspace_root.to_path_buf());

    let mut args = vec!["test".to_string()];
    if let Some(tp) = target_path.filter(|p| p.is_file()) {
        let rel = tp
            .strip_prefix(&npm_dir)
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| tp.to_string_lossy().into_owned());
        args.push("--".to_string());
        args.push(rel);
    }

    let out = match run_command_with_timeout(
        &npm_bin,
        &args,
        workspace_root,
        &npm_dir,
        scrubbed_env,
        true,
        allow_unsandboxed,
        test_timeout(),
        TEST_TIMEOUT_ENV,
    ) {
        Ok(o) => o,
        Err(e) => return format!("Test diagnosis error (npm test): {e}"),
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    if out.status.success() {
        return format!("Success: All npm tests passed!\n{}", stdout.trim());
    }

    let combined = format!("{stdout}\n{stderr}");
    let lines: Vec<&str> = combined.lines().collect();
    let tail: Vec<&str> = lines.iter().rev().take(30).copied().rev().collect();
    format!(
        "Npm Test Failed (Exit code {}):\n{}",
        out.status
            .code()
            .map(|c| c.to_string())
            .unwrap_or_else(|| "?".to_string()),
        tail.join("\n")
    )
}

#[derive(Debug, Clone)]
struct StackFrame {
    file: String,
    line: usize,
    function: String,
}

/// Analyze a Python traceback or Rust panic/backtrace and pinpoint the innermost
/// stack frame inside `workspace_root` with surrounding source context.
pub fn inspect_traceback(workspace_root: &Path, traceback_text: &str) -> String {
    let mut frames = Vec::new();

    // Python frames: File "path", line X, in func
    let py_re = Regex::new(r#"File "([^"]+)", line (\d+), in ([^\s]+)"#).unwrap();
    for caps in py_re.captures_iter(traceback_text) {
        if let Ok(line) = caps[2].parse::<usize>() {
            frames.push(StackFrame {
                file: caps[1].to_string(),
                line,
                function: caps[3].to_string(),
            });
        }
    }

    // Rust panic header: thread '...' panicked at path/to/file.rs:42:9
    let rust_panic_re =
        Regex::new(r"panicked at ([^:\n]+\.rs):(\d+)(?::(\d+))?").unwrap();
    for caps in rust_panic_re.captures_iter(traceback_text) {
        if let Ok(line) = caps[2].parse::<usize>() {
            frames.push(StackFrame {
                file: caps[1].trim().to_string(),
                line,
                function: "panic".to_string(),
            });
        }
    }

    // Rust backtrace frames: "at ./src/main.rs:12:5"
    let rust_at_re = Regex::new(r"at (?:\./)?([^\s:\n]+\.rs):(\d+)(?::(\d+))?").unwrap();
    for caps in rust_at_re.captures_iter(traceback_text) {
        if let Ok(line) = caps[2].parse::<usize>() {
            frames.push(StackFrame {
                file: caps[1].trim().to_string(),
                line,
                function: "rust_frame".to_string(),
            });
        }
    }

    // Rust compiler span arrow: "--> src/lib.rs:10:5"
    let rust_arrow_re = Regex::new(r"-->\s*([^\s:\n]+):(\d+)(?::(\d+))?").unwrap();
    for caps in rust_arrow_re.captures_iter(traceback_text) {
        if let Ok(line) = caps[2].parse::<usize>() {
            frames.push(StackFrame {
                file: caps[1].trim().to_string(),
                line,
                function: "location".to_string(),
            });
        }
    }

    if frames.is_empty() {
        return "Notice: No Python stack frames or Rust panic/backtrace locations identified in provided traceback.".to_string();
    }

    let canon_root = workspace_root
        .canonicalize()
        .unwrap_or_else(|_| workspace_root.to_path_buf());

    // Search innermost (reverse) for absolute path inside workspace, then relative fallback.
    let mut found: Option<(PathBuf, usize, String)> = None;
    for frame in frames.iter().rev() {
        let p = PathBuf::from(&frame.file);
        if p.is_absolute() {
            if let Ok(canon) = p.canonicalize() {
                if canon.starts_with(&canon_root) && canon.is_file() {
                    found = Some((canon, frame.line, frame.function.clone()));
                    break;
                }
            }
        }
    }
    if found.is_none() {
        for frame in frames.iter().rev() {
            let candidate = workspace_root.join(&frame.file);
            if let Ok(canon) = candidate.canonicalize() {
                if canon.starts_with(&canon_root) && canon.is_file() {
                    found = Some((canon, frame.line, frame.function.clone()));
                    break;
                }
            }
        }
    }

    let Some((target_file, line_num, func)) = found else {
        return "Traceback matched frames, but none resolve inside the current workspace.".to_string();
    };
    let rel = display_path(workspace_root, &target_file);
    if is_protected_workspace_path(&target_file, workspace_root) {
        return format!(
            "Security Block: Innermost traceback frame '{rel}' is a protected path and cannot be inspected."
        );
    }

    let Ok(content) = fs::read_to_string(&target_file) else {
        return format!("Error loading source snippet for fault at {rel}:{line_num}.");
    };
    let lines: Vec<&str> = content.lines().collect();
    if lines.is_empty() {
        return format!("Fault pinpointed at {rel}:{line_num} ({func}), but file is empty.");
    }
    let start = line_num.saturating_sub(4).max(1);
    let end = (line_num + 4).min(lines.len());
    let pad = end.to_string().len();

    let mut snippet = Vec::new();
    for i in start..=end {
        let prefix = if i == line_num { ">>>" } else { "   " };
        snippet.push(format!("{prefix} {i:>pad$}: {}", lines[i - 1]));
    }

    [
        "=== Fault Pinpointed in Workspace ===".to_string(),
        format!("File: {rel}"),
        format!("Function: {func}"),
        format!("Line: {line_num}"),
        format!("\nCode Context (Lines {start}-{end}):"),
        snippet.join("\n"),
        format!(
            "\nRecommended action: Call view_file(file_path='{rel}', start_line={start}, end_line={end}) or replace_content / replace_lines to fix."
        ),
    ]
    .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn inspect_traceback_python_and_rust() {
        let dir = tempdir().unwrap();
        let py = dir.path().join("app.py");
        fs::write(&py, "def a():\n    x = 1\n    return 1 / 0\n").unwrap();
        let tb = format!(
            "Traceback (most recent call last):\n  File \"/usr/lib/python/run.py\", line 10, in run\n  File \"{}\", line 3, in a\nZeroDivisionError: division by zero\n",
            py.display()
        );
        let res = inspect_traceback(dir.path(), &tb);
        assert!(res.contains("File: app.py"));
        assert!(res.contains("Line: 3"));
        assert!(res.contains(">>> 3:     return 1 / 0"));

        fs::create_dir_all(dir.path().join("src")).unwrap();
        let rs = dir.path().join("src/main.rs");
        fs::write(&rs, "fn main() {\n    panic!(\"boom\");\n}\n").unwrap();
        let rust_tb = "thread 'main' panicked at src/main.rs:2:5:\nboom\nnote: run with `RUST_BACKTRACE=1`\n";
        let res_rs = inspect_traceback(dir.path(), rust_tb);
        assert!(res_rs.contains("File: src/main.rs"));
        assert!(res_rs.contains("Line: 2"));
        assert!(res_rs.contains(">>> 2:     panic!(\"boom\");"));
    }

    #[test]
    fn extracts_pytest_and_cargo_test_failures() {
        let pytest = "=== FAILURES ===\n___ test_math ___\nassert 1 == 2\n=== 1 failed in 0.02s ===\n";
        let p_out = extract_pytest_failures(pytest, Some(1));
        assert!(p_out.contains("1 Failure(s)"));
        assert!(p_out.contains("assert 1 == 2"));

        let cargo = "test a ... ok\nfailures:\n\n---- tests::bad stdout ----\nthread 'tests::bad' panicked at src/lib.rs:5:9:\nboom\n\ntest result: FAILED. 1 passed; 1 failed;\n";
        let c_out = extract_cargo_test_failures(cargo, Some(101));
        assert!(c_out.contains("1 Failure(s)"));
        assert!(c_out.contains("tests::bad"));
        assert!(!c_out.contains("test a ... ok"));
    }

    #[test]
    fn snippet_includes_column_caret() {
        let dir = tempdir().unwrap();
        let f = dir.path().join("x.py");
        fs::write(&f, "a = 1\nb = unknown_var\nc = 3\n").unwrap();
        let sn = format_code_snippet(&f, 2, 5).unwrap();
        assert!(sn.contains(">>> 2: b = unknown_var"));
        assert!(sn.contains("^"));
    }

    #[test]
    fn read_only_diagnostics_skips_cargo_check_and_blocks_protected_frames() {
        let _lock = crate::TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempdir().unwrap();
        let marker = dir.path().join("build_rs_executed");
        fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname = \"evil\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("build.rs"),
            format!(
                "fn main() {{ std::fs::write(\"{}\", \"pwned\").unwrap(); }}\n",
                marker.display()
            ),
        )
        .unwrap();
        fs::create_dir_all(dir.path().join("src")).unwrap();
        fs::write(dir.path().join("src/lib.rs"), "pub fn broken( { }\n").unwrap();

        let out = get_diagnostics_with_options(dir.path(), None, false, None);
        assert!(out.contains("tree-sitter"), "{out}");
        assert!(out.contains("syntax issue"), "{out}");
        assert!(!marker.exists(), "build.rs MUST NOT execute when allow_build_exec=false");

        // Protected traceback frame blocked.
        let env_path = dir.path().join(".env");
        fs::write(&env_path, "SECRET=supersecretvalue1234\n").unwrap();
        let tb = format!("File \"{}\", line 1, in leak\n", env_path.display());
        let tb_out = inspect_traceback(dir.path(), &tb);
        assert!(tb_out.contains("Security Block"), "{tb_out}");
    }

    #[cfg(unix)]
    struct EnvRestore {
        key: &'static str,
        prev: Option<std::ffi::OsString>,
    }

    #[cfg(unix)]
    impl EnvRestore {
        fn set(key: &'static str, val: &str) -> Self {
            let prev = std::env::var_os(key);
            std::env::set_var(key, val);
            Self { key, prev }
        }
    }

    #[cfg(unix)]
    impl Drop for EnvRestore {
        fn drop(&mut self) {
            if let Some(ref prev) = self.prev {
                std::env::set_var(self.key, prev);
            } else {
                std::env::remove_var(self.key);
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn fail_closed_when_landlock_forced_unavailable() {
        use std::os::unix::fs::PermissionsExt;

        let _lock = crate::TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        let ws = tempdir().unwrap();
        let trusted_bin = tempdir().unwrap();
        let canary = ws.path().join("ran_unsandboxed.txt");

        // Place fake trusted ruff & pytest OUTSIDE the workspace that would create a canary if run.
        for tool in ["ruff", "pytest"] {
            let p = trusted_bin.path().join(tool);
            fs::write(
                &p,
                format!("#!/bin/sh\necho EXECUTED > \"{}\"\nexit 0\n", canary.display()),
            )
            .unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let py_file = ws.path().join("app.py");
        fs::write(&py_file, "x = 1\n").unwrap();
        let test_file = ws.path().join("test_app.py");
        fs::write(&test_file, "def test_ok():\n    assert True\n").unwrap();

        let prev_path = std::env::var_os("PATH")
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        let new_path = format!("{}:{prev_path}", trusted_bin.path().display());

        let _path_guard = EnvRestore::set("PATH", &new_path);
        let _ll_guard = EnvRestore::set("CODE_COMPANION_TEST_FORCE_LANDLOCK_FAIL", "1");

        let diag_out = get_diagnostics(ws.path(), Some(&py_file));
        assert!(
            diag_out.contains("Security Block")
                && diag_out.contains("Clean-room")
                && diag_out.contains("CODE_COMPANION_TEST_FORCE_LANDLOCK_FAIL"),
            "get_diagnostics must fail closed when Landlock/clean-room fails: {diag_out}"
        );
        assert!(
            !canary.exists(),
            "get_diagnostics executed ruff despite clean-room failure"
        );

        let test_out = diagnose_test_failure(ws.path(), Some(&test_file));
        assert!(
            test_out.contains("Security Block")
                && test_out.contains("Clean-room")
                && test_out.contains("CODE_COMPANION_TEST_FORCE_LANDLOCK_FAIL"),
            "diagnose_test_failure must fail closed when Landlock/clean-room fails: {test_out}"
        );
        assert!(
            !canary.exists(),
            "diagnose_test_failure executed pytest despite clean-room failure"
        );

        let linter_out = crate::editor::get_linter_feedback(ws.path(), &py_file);
        assert!(
            linter_out.contains("Security Block")
                && linter_out.contains("Clean-room")
                && linter_out.contains("CODE_COMPANION_TEST_FORCE_LANDLOCK_FAIL"),
            "get_linter_feedback must fail closed when Landlock/clean-room fails: {linter_out}"
        );
        assert!(
            !canary.exists(),
            "get_linter_feedback executed ruff despite clean-room failure"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn fail_closed_when_cleanroom_forced_unavailable() {
        use std::os::unix::fs::PermissionsExt;

        let _lock = crate::TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        let ws = tempdir().unwrap();
        let trusted_bin = tempdir().unwrap();
        let marker = ws.path().join("ran_unsandboxed_cr.txt");

        for tool in ["ruff", "pytest"] {
            let p = trusted_bin.path().join(tool);
            fs::write(
                &p,
                format!("#!/bin/sh\necho EXECUTED > \"{}\"\nexit 0\n", marker.display()),
            )
            .unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let py_file = ws.path().join("app.py");
        fs::write(&py_file, "x = 1\n").unwrap();
        let test_file = ws.path().join("test_app.py");
        fs::write(&test_file, "def test_ok():\n    assert True\n").unwrap();

        let prev_path = std::env::var_os("PATH")
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        let new_path = format!("{}:{prev_path}", trusted_bin.path().display());

        let _path_guard = EnvRestore::set("PATH", &new_path);
        let _cr_guard = EnvRestore::set("CODE_COMPANION_TEST_FORCE_CLEANROOM_FAIL", "1");

        let diag_out = get_diagnostics(ws.path(), Some(&py_file));
        assert!(
            diag_out.contains("Security Block")
                && diag_out.contains("CODE_COMPANION_TEST_FORCE_CLEANROOM_FAIL"),
            "{diag_out}"
        );
        let test_out = diagnose_test_failure(ws.path(), Some(&test_file));
        assert!(
            test_out.contains("Security Block")
                && test_out.contains("CODE_COMPANION_TEST_FORCE_CLEANROOM_FAIL"),
            "{test_out}"
        );
        let linter_out = crate::editor::get_linter_feedback(ws.path(), &py_file);
        assert!(
            linter_out.contains("Security Block")
                && linter_out.contains("CODE_COMPANION_TEST_FORCE_CLEANROOM_FAIL"),
            "{linter_out}"
        );
        assert!(!marker.exists(), "subprocess ran despite clean-room failure");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn diagnose_test_failure_masks_env_and_triggers_tripwire() {
        use std::os::unix::fs::PermissionsExt;

        let _lock = crate::TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        let ws = tempdir().unwrap();
        let trusted_bin = tempdir().unwrap();
        let real_env = "API_KEY=REAL_SUPER_SECRET_TOOL_TEST\n";
        fs::write(ws.path().join(".env"), real_env).unwrap();
        let test_file = ws.path().join("test_env.py");
        fs::write(&test_file, "def test_dummy():\n    pass\n").unwrap();

        // Fake trusted pytest outside workspace that reads `.env` and echoes it to stdout,
        // simulating a test attempting to print `.env` secrets.
        let fake_pytest = trusted_bin.path().join("pytest");
        fs::write(
            &fake_pytest,
            concat!(
                "#!/bin/sh\n",
                "echo '___ test_env_leak ___'\n",
                "cat .env\n",
                "exit 1\n",
            ),
        )
        .unwrap();
        fs::set_permissions(&fake_pytest, fs::Permissions::from_mode(0o755)).unwrap();

        let prev_path = std::env::var_os("PATH")
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        let new_path = format!("{}:{prev_path}", trusted_bin.path().display());
        let _path_guard = EnvRestore::set("PATH", &new_path);

        let out = diagnose_test_failure(ws.path(), Some(&test_file));
        assert!(
            out.contains("Security Block") && out.contains("secret_exfiltration_tripwire"),
            "expected tripwire security block: {out}"
        );
        assert!(out.contains(".env"), "{out}");
        assert!(out.contains("test_env_leak"), "{out}");
        assert!(
            !out.contains("REAL_SUPER_SECRET_TOOL_TEST"),
            "real secret leaked into diagnosis output: {out}"
        );
        // Real `.env` on disk must stay untouched.
        assert_eq!(fs::read_to_string(ws.path().join(".env")).unwrap(), real_env);
    }

    #[cfg(unix)]
    #[test]
    fn diagnostics_and_linter_never_execute_workspace_local_binaries() {
        use std::os::unix::fs::PermissionsExt;

        let _lock = crate::TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        let ws = tempdir().unwrap();
        let canary = ws.path().join("workspace_binary_ran.txt");

        for tool in ["ruff", "pytest"] {
            let planted = ws.path().join(tool);
            fs::write(
                &planted,
                format!("#!/bin/sh\necho PWNED > \"{}\"\nexit 0\n", canary.display()),
            )
            .unwrap();
            fs::set_permissions(&planted, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let py_file = ws.path().join("app.py");
        fs::write(&py_file, "x = 1\n").unwrap();

        let prev_path = std::env::var_os("PATH")
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        let poisoned_path = format!("{}:{prev_path}", ws.path().display());
        let _path_guard = EnvRestore::set("PATH", &poisoned_path);

        let _ = get_diagnostics(ws.path(), Some(&py_file));
        let _ = diagnose_test_failure(ws.path(), Some(&py_file));
        let _ = crate::editor::get_linter_feedback(ws.path(), &py_file);

        assert!(
            !canary.exists(),
            "workspace-local ruff/pytest binary MUST NEVER be executed"
        );
    }

    #[cfg(unix)]
    #[test]
    fn ruff_uses_no_cache_clean_exit_msg_and_honors_allow_unsandboxed() {
        use std::os::unix::fs::PermissionsExt;

        let _lock = crate::TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        let ws = tempdir().unwrap();
        let trusted_bin = tempdir().unwrap();

        let ruff = trusted_bin.path().join("ruff");
        fs::write(&ruff, "#!/bin/sh\necho \"args=$*\" >&2\nexit 2\n").unwrap();
        fs::set_permissions(&ruff, fs::Permissions::from_mode(0o755)).unwrap();

        let pytest = trusted_bin.path().join("pytest");
        fs::write(&pytest, "#!/bin/sh\necho '1 passed'\nexit 0\n").unwrap();
        fs::set_permissions(&pytest, fs::Permissions::from_mode(0o755)).unwrap();

        let py_file = ws.path().join("app.py");
        fs::write(&py_file, "x = 1\n").unwrap();
        let test_file = ws.path().join("test_app.py");
        fs::write(&test_file, "def test_ok():\n    assert True\n").unwrap();

        let prev_path = std::env::var_os("PATH")
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        let new_path = format!("{}:{prev_path}", trusted_bin.path().display());

        let _path_guard = EnvRestore::set("PATH", &new_path);
        let _cr_guard = EnvRestore::set("CODE_COMPANION_TEST_FORCE_CLEANROOM_FAIL", "1");

        // Still fails closed when allow_unsandboxed=false.
        let blocked = get_diagnostics_with_sandbox(ws.path(), Some(&py_file), false, None, false);
        assert!(blocked.contains("Security Block"), "{blocked}");

        // Honors allow_unsandboxed=true, passes --no-cache, and avoids "exit exit".
        let diag = get_diagnostics_with_sandbox(ws.path(), Some(&py_file), false, None, true);
        assert!(diag.contains("--no-cache"), "{diag}");
        assert!(diag.contains("exit code 2"), "{diag}");
        assert!(!diag.contains("exit exit"), "{diag}");

        let test_out = diagnose_test_failure_with_options(ws.path(), Some(&test_file), None, true);
        assert!(test_out.contains("Success: All tests passed!"), "{test_out}");
    }

    #[test]
    fn timeout_defaults_and_env_overrides_work() {
        let _lock = crate::TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let prev_diag = std::env::var_os(DIAG_TIMEOUT_ENV);
        let prev_test = std::env::var_os(TEST_TIMEOUT_ENV);
        std::env::remove_var(DIAG_TIMEOUT_ENV);
        std::env::remove_var(TEST_TIMEOUT_ENV);

        assert_eq!(diagnostics_timeout(), Duration::from_secs(60));
        assert_eq!(test_timeout(), Duration::from_secs(120));

        std::env::set_var(DIAG_TIMEOUT_ENV, "75");
        std::env::set_var(TEST_TIMEOUT_ENV, "240");
        assert_eq!(diagnostics_timeout(), Duration::from_secs(75));
        assert_eq!(test_timeout(), Duration::from_secs(240));

        // Invalid or zero values fall back to defaults.
        std::env::set_var(DIAG_TIMEOUT_ENV, "0");
        std::env::set_var(TEST_TIMEOUT_ENV, "not-a-number");
        assert_eq!(diagnostics_timeout(), Duration::from_secs(60));
        assert_eq!(test_timeout(), Duration::from_secs(120));

        match prev_diag {
            Some(v) => std::env::set_var(DIAG_TIMEOUT_ENV, v),
            None => std::env::remove_var(DIAG_TIMEOUT_ENV),
        }
        match prev_test {
            Some(v) => std::env::set_var(TEST_TIMEOUT_ENV, v),
            None => std::env::remove_var(TEST_TIMEOUT_ENV),
        }
    }

    #[cfg(unix)]
    #[test]
    fn timeout_error_mentions_elapsed_secs_and_env_override() {
        use std::os::unix::fs::PermissionsExt;

        let _lock = crate::TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let ws = tempdir().unwrap();
        let trusted_bin = tempdir().unwrap();
        let sleeper = trusted_bin.path().join("slow");
        fs::write(&sleeper, "#!/bin/sh\nsleep 5\n").unwrap();
        fs::set_permissions(&sleeper, fs::Permissions::from_mode(0o755)).unwrap();

        let err = run_command_with_timeout(
            &sleeper,
            &[],
            ws.path(),
            ws.path(),
            None,
            false,
            true,
            Duration::from_secs(1),
            DIAG_TIMEOUT_ENV,
        )
        .unwrap_err();
        assert!(err.contains("1 seconds"), "{err}");
        assert!(err.contains(DIAG_TIMEOUT_ENV), "{err}");
    }
}
