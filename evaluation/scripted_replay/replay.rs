//! Bounded, isolated scripted interaction replay (`PRODUCT_PLAN.md` §5.3 line 499).
//!
//! Distinct from `run_command` (which intentionally keeps stdin closed via `Stdio::null()`
//! and operates on the active workspace):
//! - Materializes an immutable disposable workspace copy in private `0700` staging storage
//!   outside the source project (never mutating original files or `.git` state, never copying
//!   real secret bytes into the disposable tree).
//! - Confines execution inside the fail-closed `CleanRoomSession` (`bwrap` namespaces,
//!   private `--unshare-net` by default, decoy secret bind-mounts, canary exfiltration tripwire,
//!   scrubbed env, trusted binary lookup, shell-free `validate_and_split_command`, hardened git,
//!   and Unix process-group `killpg(..., SIGKILL)` cleanup).
//! - Drives bounded permitted input fixtures with explicit structured event recording:
//!   `stdin_chunk`, `eof`, `stdout`, `stderr`, `interrupted`, `timeout`, and `exit`.
//! - Redacts secrets before recording/output and rejects secret-bearing input fixtures.
//! - Attaches runner-observed provenance (`observed_local_replay`, canonical `transcript_digest`,
//!   and local runner-key HMAC-SHA256 `attestation_mac`) so model-reported or tampered
//!   transcripts can never substitute for independent replay.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{bail, ensure, Context, Result};
use cc_core::{
    build_scrubbed_env, constant_time_eq, contains_secret, default_config_dir, harden_git_argv,
    is_protected_path, is_protected_secret_filename, random_hex, resolve_trusted_command_binary,
    scrub_secrets, snapshot_text_digests, validate_and_split_command, CleanRoomOptions,
    CleanRoomSession, PermissionProfile, TripwireHit, WorkspacePolicy, PROTECTED_DIR_NAMES,
};
use cc_storage::{sha256_file, sha256_hex};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use uuid::Uuid;

use crate::cli::{ProfileArg, ReplayAction};
use crate::commands::resolve_workspace_root;

pub const REPLAY_SCHEMA_VERSION: u32 = 1;
pub const FIXTURE_SCHEMA_VERSION: u32 = 1;
pub const MAX_FIXTURE_FILE_BYTES: u64 = 64 * 1024;
pub const MAX_STEPS: usize = 64;
pub const MAX_STEP_DATA_BYTES: usize = 16 * 1024;
pub const MAX_TOTAL_STDIN_BYTES: usize = 64 * 1024;
pub const MAX_STEP_DELAY_MS: u64 = 5_000;
pub const DEFAULT_TIMEOUT_SECS: u64 = 15;
pub const MAX_TIMEOUT_SECS: u64 = 60;
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 64 * 1024;
pub const MAX_OUTPUT_BYTES: usize = 256 * 1024;
pub const MAX_REPEATS: u32 = 10;
pub const MAX_COPY_FILES: usize = 4_096;
pub const MAX_COPY_TOTAL_BYTES: u64 = 32 * 1024 * 1024;
pub const ATTESTATION_KEY_FILE: &str = "replay_attestation.key";
pub const DISPOSABLE_WORKSPACE_PLACEHOLDER: &str = "<disposable_workspace>";

const SKIP_COPY_DIRS: &[&str] = &[
    ".git",
    ".code-companion",
    ".claude",
    ".codex",
    ".cursor",
    ".gemini",
    "target",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    ".mypy_cache",
];

fn default_sigterm() -> String {
    "SIGTERM".to_string()
}

/// Permitted scripted interaction fixture.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplayFixture {
    pub schema: u32,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_output_bytes: Option<usize>,
    #[serde(default)]
    pub steps: Vec<FixtureStep>,
}

/// Single step in a bounded interaction fixture.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum FixtureStep {
    StdinChunk {
        data: String,
        #[serde(default)]
        delay_ms: u64,
    },
    Eof {
        #[serde(default)]
        delay_ms: u64,
    },
    Interrupt {
        #[serde(default = "default_sigterm")]
        signal: String,
        #[serde(default)]
        delay_ms: u64,
    },
}

/// Explicit structured event observed during a scripted replay run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ReplayEvent {
    StdinChunk {
        seq: u64,
        elapsed_ms: u64,
        step_index: usize,
        bytes: usize,
        data: String,
        broken_pipe: bool,
    },
    Eof {
        seq: u64,
        elapsed_ms: u64,
        step_index: Option<usize>,
        explicit: bool,
    },
    Stdout {
        seq: u64,
        elapsed_ms: u64,
        bytes: usize,
        data: String,
        truncated: bool,
    },
    Stderr {
        seq: u64,
        elapsed_ms: u64,
        bytes: usize,
        data: String,
        truncated: bool,
    },
    Interrupted {
        seq: u64,
        elapsed_ms: u64,
        signal: String,
        reason: String,
        escalated_sigkill: bool,
    },
    Timeout {
        seq: u64,
        elapsed_ms: u64,
        timeout_secs: u64,
    },
    Exit {
        seq: u64,
        elapsed_ms: u64,
        exit_code: Option<i32>,
        signal: Option<i32>,
    },
}

/// Summary of one observed replay execution attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayOutcome {
    pub status: String,
    pub exit_code: Option<i32>,
    pub termination_signal: Option<i32>,
    pub eof_observed: bool,
    pub explicit_eof: bool,
    pub interrupted: bool,
    pub timed_out: bool,
    pub tripwire_blocked: bool,
    pub tripwire_hits: Vec<TripwireHit>,
    pub stdout: String,
    pub stderr: String,
    pub stdout_sha256: String,
    pub stderr_sha256: String,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub redaction_count: usize,
    pub redacted_kinds: Vec<String>,
    pub detected_exception: Option<String>,
    pub disposable_changes: Vec<String>,
}

/// One independent reset attempt of a scripted replay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayAttempt {
    pub attempt: u32,
    pub candidate_digest: String,
    pub copied_files: usize,
    pub decoy_masked_files: Vec<String>,
    pub skipped_entries: Vec<String>,
    pub events: Vec<ReplayEvent>,
    pub outcome: ReplayOutcome,
}

/// Execution provenance distinguishing observed local replay from model-reported claims.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayProvenance {
    pub kind: String,
    pub observed_by_runner: bool,
    pub executed: bool,
    pub model_reported: bool,
    pub runner_version: String,
    pub sandbox_mode: String,
    pub network_isolated: bool,
    pub disposable_copy_used: bool,
    pub original_root_mounted: bool,
    pub transcript_digest: String,
    pub attestation_mac: String,
}

/// Complete structured record produced by `code-companion replay run`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayRecord {
    pub schema: u32,
    pub run_id: String,
    pub fixture_name: String,
    pub fixture_digest: String,
    pub candidate_digest: String,
    pub command_argv: Vec<String>,
    pub cwd_relative: String,
    pub repeats: u32,
    pub stable: bool,
    pub disagreement_detected: bool,
    pub attempts: Vec<ReplayAttempt>,
    pub provenance: ReplayProvenance,
}

/// Verification result emitted by `code-companion replay verify`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationVerdict {
    pub valid: bool,
    pub classification: String,
    pub reasons: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provenance_kind: Option<String>,
}

/// Differential comparison report emitted by `code-companion replay compare`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompareReport {
    pub matched: bool,
    pub verdict: String,
    pub reasons: Vec<String>,
    pub differences: Vec<String>,
    pub fixture_digest_match: bool,
    pub baseline_run_id: Option<String>,
    pub candidate_run_id: Option<String>,
    pub baseline_sandbox_mode: Option<String>,
    pub candidate_sandbox_mode: Option<String>,
    pub baseline_exit_code: Option<i32>,
    pub candidate_exit_code: Option<i32>,
    pub baseline_exception: Option<String>,
    pub candidate_exception: Option<String>,
    pub redaction_affected_comparison: bool,
    pub baseline_provenance: VerificationVerdict,
    pub candidate_provenance: VerificationVerdict,
}

#[derive(Serialize)]
struct ProvenanceCore<'a> {
    kind: &'a str,
    observed_by_runner: bool,
    executed: bool,
    model_reported: bool,
    runner_version: &'a str,
    sandbox_mode: &'a str,
    network_isolated: bool,
    disposable_copy_used: bool,
    original_root_mounted: bool,
}

#[derive(Serialize)]
struct TranscriptDigestPayload<'a> {
    schema: u32,
    run_id: &'a str,
    fixture_name: &'a str,
    fixture_digest: &'a str,
    candidate_digest: &'a str,
    command_argv: &'a [String],
    cwd_relative: &'a str,
    repeats: u32,
    stable: bool,
    disagreement_detected: bool,
    attempts: &'a [ReplayAttempt],
    provenance: ProvenanceCore<'a>,
}

/// Entrypoint for `code-companion replay <action>`. Returns process exit code.
pub async fn run(action: ReplayAction) -> Result<i32> {
    match action {
        ReplayAction::Run {
            root,
            fixture,
            command,
            cwd,
            profile,
            allow_interpreters,
            repeats,
            timeout_secs,
            allow_network,
            unsafe_no_sandbox,
            out,
        } => {
            let workspace_root = resolve_workspace_root(root)?;
            let record = execute_replay(RunReplayRequest {
                workspace_root,
                fixture_path: fixture,
                command,
                cwd,
                profile,
                allow_interpreters,
                repeats,
                timeout_override: timeout_secs,
                allow_network,
                unsafe_no_sandbox,
            })
            .await?;

            let json = serde_json::to_string_pretty(&record)?;
            if let Some(ref out_path) = out {
                write_json_private(out_path, &json)?;
            }
            println!("{json}");
            if record.attempts.iter().any(|a| a.outcome.tripwire_blocked) {
                Ok(3)
            } else {
                Ok(0)
            }
        }
        ReplayAction::Verify { record } => {
            let verdict = verify_record_file(&record)?;
            println!("{}", serde_json::to_string_pretty(&verdict)?);
            Ok(if verdict.valid { 0 } else { 2 })
        }
        ReplayAction::Compare {
            baseline,
            candidate,
            out,
        } => {
            let (report, exit_code) = compare_record_files(&baseline, &candidate)?;
            let json = serde_json::to_string_pretty(&report)?;
            if let Some(ref out_path) = out {
                write_json_private(out_path, &json)?;
            }
            println!("{json}");
            Ok(exit_code)
        }
    }
}

struct RunReplayRequest {
    workspace_root: PathBuf,
    fixture_path: PathBuf,
    command: String,
    cwd: Option<String>,
    profile: ProfileArg,
    allow_interpreters: bool,
    repeats: u32,
    timeout_override: Option<u64>,
    allow_network: bool,
    unsafe_no_sandbox: bool,
}

/// Validates a loaded fixture against all step, size, timeout, and secret-exclusion bounds.
pub fn validate_fixture(
    fixture: &ReplayFixture,
    repeats: u32,
    timeout_override: Option<u64>,
) -> Result<(u64, usize)> {
    ensure!(
        fixture.schema == FIXTURE_SCHEMA_VERSION,
        "Unsupported replay fixture schema {} (expected {})",
        fixture.schema,
        FIXTURE_SCHEMA_VERSION
    );
    ensure!(
        !fixture.name.trim().is_empty() && fixture.name.len() <= 128,
        "Replay fixture name must be 1..=128 non-empty characters"
    );
    ensure!(
        (1..=MAX_REPEATS).contains(&repeats),
        "Replay repeats ({repeats}) out of allowed bounds 1..={MAX_REPEATS}"
    );
    let timeout_secs = timeout_override
        .or(fixture.timeout_secs)
        .unwrap_or(DEFAULT_TIMEOUT_SECS);
    ensure!(
        (1..=MAX_TIMEOUT_SECS).contains(&timeout_secs),
        "Replay timeout_secs ({timeout_secs}) out of allowed bounds 1..={MAX_TIMEOUT_SECS}"
    );
    let max_output_bytes = fixture.max_output_bytes.unwrap_or(DEFAULT_MAX_OUTPUT_BYTES);
    ensure!(
        (1..=MAX_OUTPUT_BYTES).contains(&max_output_bytes),
        "Replay max_output_bytes ({max_output_bytes}) out of allowed bounds 1..={MAX_OUTPUT_BYTES}"
    );
    ensure!(
        fixture.steps.len() <= MAX_STEPS,
        "Replay fixture has {} steps, exceeding limit {MAX_STEPS}",
        fixture.steps.len()
    );

    let mut total_stdin_bytes: usize = 0;
    for (idx, step) in fixture.steps.iter().enumerate() {
        match step {
            FixtureStep::StdinChunk { data, delay_ms } => {
                ensure!(
                    *delay_ms <= MAX_STEP_DELAY_MS,
                    "Step {idx} delay_ms ({delay_ms}) exceeds maximum {MAX_STEP_DELAY_MS}"
                );
                ensure!(
                    data.len() <= MAX_STEP_DATA_BYTES,
                    "Step {idx} stdin_chunk size ({}) exceeds maximum {MAX_STEP_DATA_BYTES}",
                    data.len()
                );
                ensure!(
                    !data.contains('\0'),
                    "Step {idx} stdin_chunk must not contain NUL bytes"
                );
                let secret_kinds = contains_secret(data);
                ensure!(
                    secret_kinds.is_empty(),
                    "Security Block: replay input fixture step {idx} contains secret material ({}); credentials must not be stored or replayed in fixtures",
                    secret_kinds.join(", ")
                );
                total_stdin_bytes = total_stdin_bytes.saturating_add(data.len());
                ensure!(
                    total_stdin_bytes <= MAX_TOTAL_STDIN_BYTES,
                    "Total scripted stdin bytes ({total_stdin_bytes}) exceed maximum {MAX_TOTAL_STDIN_BYTES}"
                );
            }
            FixtureStep::Eof { delay_ms } => {
                ensure!(
                    *delay_ms <= MAX_STEP_DELAY_MS,
                    "Step {idx} delay_ms ({delay_ms}) exceeds maximum {MAX_STEP_DELAY_MS}"
                );
            }
            FixtureStep::Interrupt { signal, delay_ms } => {
                ensure!(
                    *delay_ms <= MAX_STEP_DELAY_MS,
                    "Step {idx} delay_ms ({delay_ms}) exceeds maximum {MAX_STEP_DELAY_MS}"
                );
                ensure!(
                    matches!(signal.as_str(), "SIGINT" | "SIGTERM"),
                    "Step {idx} unsupported interrupt signal '{signal}' (allowed: SIGINT, SIGTERM)"
                );
            }
        }
    }
    Ok((timeout_secs, max_output_bytes))
}

fn load_fixture(path: &Path) -> Result<ReplayFixture> {
    let meta = fs::metadata(path)
        .with_context(|| format!("Failed to inspect replay fixture '{}'", path.display()))?;
    ensure!(
        meta.is_file(),
        "Replay fixture '{}' must be a regular file",
        path.display()
    );
    ensure!(
        meta.len() <= MAX_FIXTURE_FILE_BYTES,
        "Replay fixture size ({} bytes) exceeds limit {MAX_FIXTURE_FILE_BYTES}",
        meta.len()
    );
    let mut raw = Vec::new();
    File::open(path)?
        .take(MAX_FIXTURE_FILE_BYTES + 1)
        .read_to_end(&mut raw)?;
    ensure!(
        raw.len() as u64 <= MAX_FIXTURE_FILE_BYTES,
        "Replay fixture size exceeds limit {MAX_FIXTURE_FILE_BYTES}"
    );
    let fixture: ReplayFixture = serde_json::from_slice(&raw)
        .with_context(|| format!("Invalid replay fixture JSON '{}'", path.display()))?;
    Ok(fixture)
}

fn extract_env_key(line: &str) -> Option<&str> {
    let trimmed = line.trim_start();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let rest = trimmed
        .strip_prefix("export")
        .filter(|s| s.starts_with(char::is_whitespace))
        .map(str::trim_start)
        .unwrap_or(trimmed);
    let (lhs, _) = rest.split_once('=')?;
    let key = lhs.trim_end();
    let mut chars = key.chars();
    let first = chars.next()?;
    if !(first.is_ascii_alphabetic() || first == '_') {
        return None;
    }
    if chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
        Some(key)
    } else {
        None
    }
}

fn write_decoy_template_file(src_path: &Path, dst_path: &Path, file_name: &str) -> io::Result<()> {
    let lower = file_name.to_ascii_lowercase();
    let template = if lower == ".env" || lower.starts_with(".env.") {
        let mut keys = Vec::new();
        let mut seen = BTreeSet::new();
        if let Ok(file) = File::open(src_path) {
            let mut buf = Vec::new();
            if file.take(256 * 1024).read_to_end(&mut buf).is_ok() {
                let text = String::from_utf8_lossy(&buf);
                for line in text.lines() {
                    if let Some(key) = extract_env_key(line) {
                        if seen.insert(key.to_string()) {
                            keys.push(key.to_string());
                            if keys.len() >= 512 {
                                break;
                            }
                        }
                    }
                }
            }
        }
        if keys.is_empty() {
            "FAKE_SECRET=PLACEHOLDER\n".to_string()
        } else {
            let mut out = String::new();
            for key in keys {
                out.push_str(&key);
                out.push_str("=PLACEHOLDER\n");
            }
            out
        }
    } else if lower.ends_with(".json") {
        "{\"decoy\": \"PLACEHOLDER\"}\n".to_string()
    } else if lower.ends_with(".pem") || lower.ends_with(".key") {
        "-----BEGIN DECOY KEY-----\nPLACEHOLDER\n-----END DECOY KEY-----\n".to_string()
    } else {
        "PLACEHOLDER\n".to_string()
    };
    fs::write(dst_path, template)
}

fn is_in_protected_tree(path: &Path, canon_src_root: &Path) -> bool {
    let Ok(rel) = path.strip_prefix(canon_src_root) else {
        return true;
    };
    rel.components().any(|comp| match comp {
        Component::Normal(s) => {
            let lower = s.to_string_lossy().to_ascii_lowercase();
            PROTECTED_DIR_NAMES.contains(&lower.as_str())
        }
        _ => false,
    })
}

struct CopyStats {
    copied_files: usize,
    total_bytes: u64,
    decoy_masked_files: Vec<String>,
    skipped_entries: Vec<String>,
}

fn rel_slash(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .components()
        .map(|c| c.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}

fn copy_workspace_tree(
    canon_src_root: &Path,
    src_dir: &Path,
    dst_dir: &Path,
    stats: &mut CopyStats,
    copy_raw_secrets: bool,
) -> Result<()> {
    fs::create_dir_all(dst_dir)?;
    let mut entries: Vec<PathBuf> = fs::read_dir(src_dir)?
        .filter_map(|e| e.ok().map(|d| d.path()))
        .collect();
    entries.sort();

    for src_path in entries {
        let meta = fs::symlink_metadata(&src_path)?;
        let Some(name) = src_path.file_name() else {
            continue;
        };
        let name_str = name.to_string_lossy();
        let rel = rel_slash(canon_src_root, &src_path);
        let dst_path = dst_dir.join(name);

        if meta.file_type().is_dir() {
            let lower = name_str.to_ascii_lowercase();
            if SKIP_COPY_DIRS.contains(&lower.as_str()) {
                stats.skipped_entries.push(format!("{rel}/"));
                continue;
            }
            copy_workspace_tree(canon_src_root, &src_path, &dst_path, stats, copy_raw_secrets)?;
        } else if meta.file_type().is_file() {
            stats.copied_files += 1;
            ensure!(
                stats.copied_files <= MAX_COPY_FILES,
                "Disposable workspace copy exceeded file count limit ({MAX_COPY_FILES})"
            );
            if !copy_raw_secrets && is_protected_secret_filename(&name_str) {
                write_decoy_template_file(&src_path, &dst_path, &name_str)?;
                stats.decoy_masked_files.push(rel);
            } else {
                stats.total_bytes = stats.total_bytes.saturating_add(meta.len());
                ensure!(
                    stats.total_bytes <= MAX_COPY_TOTAL_BYTES,
                    "Disposable workspace copy exceeded total byte limit ({MAX_COPY_TOTAL_BYTES})"
                );
                fs::copy(&src_path, &dst_path)?;
            }
        } else if meta.file_type().is_symlink() {
            if let Ok(target) = fs::canonicalize(&src_path) {
                if !target.starts_with(canon_src_root)
                    || !target.is_file()
                    || is_in_protected_tree(&target, canon_src_root)
                {
                    stats.skipped_entries.push(rel);
                    continue;
                }
                let target_name = target
                    .file_name()
                    .map(|n| n.to_string_lossy())
                    .unwrap_or_default();
                let protected = is_protected_secret_filename(&name_str)
                    || (!target_name.is_empty() && is_protected_secret_filename(&target_name))
                    || is_protected_path(&target, canon_src_root);
                if protected && !copy_raw_secrets {
                    let template_name = if is_protected_secret_filename(&name_str) {
                        name_str.as_ref()
                    } else if is_protected_secret_filename(&target_name) {
                        target_name.as_ref()
                    } else {
                        stats.skipped_entries.push(rel);
                        continue;
                    };
                    write_decoy_template_file(&target, &dst_path, template_name)?;
                    stats.decoy_masked_files.push(rel);
                } else {
                    stats.copied_files += 1;
                    ensure!(
                        stats.copied_files <= MAX_COPY_FILES,
                        "Disposable workspace copy exceeded file count limit ({MAX_COPY_FILES})"
                    );
                    let target_len = fs::metadata(&target).map(|m| m.len()).unwrap_or(0);
                    stats.total_bytes = stats.total_bytes.saturating_add(target_len);
                    ensure!(
                        stats.total_bytes <= MAX_COPY_TOTAL_BYTES,
                        "Disposable workspace copy exceeded total byte limit ({MAX_COPY_TOTAL_BYTES})"
                    );
                    fs::copy(&target, &dst_path)?;
                }
            } else {
                stats.skipped_entries.push(rel);
            }
        } else {
            stats.skipped_entries.push(rel);
        }
    }
    Ok(())
}

/// RAII staging workspace deleted automatically when dropped.
struct RunWorkspace {
    staging_root: Option<PathBuf>,
    work_dir: PathBuf,
    disposable_copy_used: bool,
    original_root_mounted: bool,
    copied_files: usize,
    decoy_masked_files: Vec<String>,
    skipped_entries: Vec<String>,
}

impl Drop for RunWorkspace {
    fn drop(&mut self) {
        if let Some(ref dir) = self.staging_root {
            let _ = fs::remove_dir_all(dir);
        }
    }
}

fn create_private_staging_dir(canon_src_root: &Path) -> Result<PathBuf> {
    let mut base = std::env::temp_dir();
    if let Ok(canon_base) = fs::canonicalize(&base) {
        if canon_base.starts_with(canon_src_root) || canon_src_root.starts_with(&canon_base) {
            base = PathBuf::from("/tmp");
        }
    } else {
        base = PathBuf::from("/tmp");
    }

    for _ in 0..8 {
        let token = random_hex(12)?;
        let candidate = base.join(format!("cc_replay_{token}"));
        #[cfg(unix)]
        let created = {
            use std::os::unix::fs::DirBuilderExt;
            let mut b = fs::DirBuilder::new();
            b.mode(0o700);
            b.create(&candidate)
        };
        #[cfg(not(unix))]
        let created = fs::create_dir(&candidate);
        match created {
            Ok(()) => return Ok(fs::canonicalize(&candidate).unwrap_or(candidate)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    }
    bail!("Failed to create unique disposable replay staging directory")
}

fn prepare_run_workspace(canon_src_root: &Path, copy_raw_secrets: bool) -> Result<RunWorkspace> {
    let staging = create_private_staging_dir(canon_src_root)?;
    let work_dir = staging.join("work");
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut b = fs::DirBuilder::new();
        b.mode(0o700);
        b.create(&work_dir)?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir(&work_dir)?;
    }
    let mut stats = CopyStats {
        copied_files: 0,
        total_bytes: 0,
        decoy_masked_files: Vec::new(),
        skipped_entries: Vec::new(),
    };
    copy_workspace_tree(
        canon_src_root,
        canon_src_root,
        &work_dir,
        &mut stats,
        copy_raw_secrets,
    )?;
    stats.decoy_masked_files.sort();
    stats.skipped_entries.sort();
    let work_dir = fs::canonicalize(&work_dir).unwrap_or(work_dir);
    Ok(RunWorkspace {
        staging_root: Some(staging),
        work_dir,
        disposable_copy_used: true,
        original_root_mounted: false,
        copied_files: stats.copied_files,
        decoy_masked_files: stats.decoy_masked_files,
        skipped_entries: stats.skipped_entries,
    })
}

fn snapshot_tree_digests(root: &Path) -> Result<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    walk_tree_digests(root, root, &mut out)?;
    Ok(out)
}

fn walk_tree_digests(root: &Path, dir: &Path, out: &mut BTreeMap<String, String>) -> Result<()> {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)?
        .filter_map(|e| e.ok().map(|d| d.path()))
        .collect();
    entries.sort();

    for path in entries {
        let meta = fs::symlink_metadata(&path)?;
        let Some(name) = path.file_name() else {
            continue;
        };
        let name_str = name.to_string_lossy();
        let lower = name_str.to_ascii_lowercase();
        if meta.file_type().is_dir() {
            if SKIP_COPY_DIRS.contains(&lower.as_str()) {
                continue;
            }
            walk_tree_digests(root, &path, out)?;
        } else if meta.file_type().is_file() {
            let rel = rel_slash(root, &path);
            let digest = sha256_file(&path)?;
            out.insert(rel, digest);
        }
    }
    Ok(())
}

fn compute_candidate_digest(digests: &BTreeMap<String, String>) -> Result<String> {
    Ok(sha256_hex(&serde_json::to_vec(digests)?))
}

fn diff_tree_paths(
    before: &BTreeMap<String, String>,
    after: &BTreeMap<String, String>,
) -> Vec<String> {
    let mut changes = Vec::new();
    for (path, digest) in after {
        match before.get(path) {
            None => changes.push(format!("created:{path}")),
            Some(prev) if prev != digest => changes.push(format!("modified:{path}")),
            _ => {}
        }
    }
    for path in before.keys() {
        if !after.contains_key(path) {
            changes.push(format!("deleted:{path}"));
        }
    }
    changes.sort();
    changes
}

fn sha256_raw_bytes(data: &[u8]) -> [u8; 32] {
    let hex_str = sha256_hex(data);
    let mut out = [0u8; 32];
    let bytes = hex_str.as_bytes();
    for i in 0..32 {
        let hi = (bytes[i * 2] as char).to_digit(16).unwrap_or(0) as u8;
        let lo = (bytes[i * 2 + 1] as char).to_digit(16).unwrap_or(0) as u8;
        out[i] = (hi << 4) | lo;
    }
    out
}

fn hmac_sha256_bytes(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed = sha256_raw_bytes(key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner_input = Vec::with_capacity(BLOCK_SIZE + message.len());
    inner_input.extend_from_slice(&ipad);
    inner_input.extend_from_slice(message);
    let inner_digest = sha256_raw_bytes(&inner_input);

    let mut outer_input = Vec::with_capacity(BLOCK_SIZE + 32);
    outer_input.extend_from_slice(&opad);
    outer_input.extend_from_slice(&inner_digest);
    sha256_raw_bytes(&outer_input)
}

fn hmac_sha256_hex(key: &[u8], message: &[u8]) -> String {
    let mac = hmac_sha256_bytes(key, message);
    let mut out = String::with_capacity(64);
    for b in mac {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn attestation_key_path() -> Result<PathBuf> {
    let dir = default_config_dir()?;
    Ok(dir.join(ATTESTATION_KEY_FILE))
}

fn load_or_create_attestation_key() -> Result<Vec<u8>> {
    let path = attestation_key_path()?;
    if let Some(parent) = path.parent() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            if !parent.exists() {
                fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(parent)?;
            }
        }
        #[cfg(not(unix))]
        {
            fs::create_dir_all(parent)?;
        }
    }
    if path.is_file() {
        let content = fs::read_to_string(&path)?;
        let trimmed = content.trim();
        ensure!(
            trimmed.len() >= 32,
            "Invalid replay attestation key at '{}'",
            path.display()
        );
        return Ok(trimmed.as_bytes().to_vec());
    }

    let secret_hex = random_hex(32)?;
    #[cfg(unix)]
    let write_res = {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .and_then(|mut f| {
                f.write_all(secret_hex.as_bytes())?;
                f.sync_all()
            })
    };
    #[cfg(not(unix))]
    let write_res = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .and_then(|mut f| {
            f.write_all(secret_hex.as_bytes())?;
            f.sync_all()
        });

    match write_res {
        Ok(()) => Ok(secret_hex.into_bytes()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            // Concurrent worker created the key first; read that shared key.
            let content = fs::read_to_string(&path)?;
            let trimmed = content.trim();
            ensure!(
                trimmed.len() >= 32,
                "Invalid replay attestation key at '{}'",
                path.display()
            );
            Ok(trimmed.as_bytes().to_vec())
        }
        Err(e) => Err(e.into()),
    }
}

fn load_existing_attestation_key() -> Result<Option<Vec<u8>>> {
    let path = attestation_key_path()?;
    if !path.is_file() {
        return Ok(None);
    }
    let content = fs::read_to_string(&path)?;
    let trimmed = content.trim();
    if trimmed.len() < 32 {
        return Ok(None);
    }
    Ok(Some(trimmed.as_bytes().to_vec()))
}

fn compute_transcript_digest(record: &ReplayRecord) -> Result<String> {
    let payload = TranscriptDigestPayload {
        schema: record.schema,
        run_id: &record.run_id,
        fixture_name: &record.fixture_name,
        fixture_digest: &record.fixture_digest,
        candidate_digest: &record.candidate_digest,
        command_argv: &record.command_argv,
        cwd_relative: &record.cwd_relative,
        repeats: record.repeats,
        stable: record.stable,
        disagreement_detected: record.disagreement_detected,
        attempts: &record.attempts,
        provenance: ProvenanceCore {
            kind: &record.provenance.kind,
            observed_by_runner: record.provenance.observed_by_runner,
            executed: record.provenance.executed,
            model_reported: record.provenance.model_reported,
            runner_version: &record.provenance.runner_version,
            sandbox_mode: &record.provenance.sandbox_mode,
            network_isolated: record.provenance.network_isolated,
            disposable_copy_used: record.provenance.disposable_copy_used,
            original_root_mounted: record.provenance.original_root_mounted,
        },
    };
    Ok(sha256_hex(&serde_json::to_vec(&payload)?))
}

fn compute_attestation_mac(key: &[u8], run_id: &str, transcript_digest: &str) -> String {
    let msg = format!("cc-replay-v1:{run_id}:{transcript_digest}");
    hmac_sha256_hex(key, msg.as_bytes())
}

fn write_json_private(path: &Path, json: &str) -> Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!("tmp.{}", Uuid::new_v4()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(json.as_bytes())?;
        f.write_all(b"\n")?;
        f.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        f.write_all(json.as_bytes())?;
        f.write_all(b"\n")?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

/// Classifies Click normal abort vs unhandled Python exception from observed stderr.
pub fn classify_exception(stderr: &str, exit_code: Option<i32>) -> Option<String> {
    if stderr.contains("Traceback (most recent call last):") {
        if let Some(last_line) = stderr
            .lines()
            .rev()
            .map(str::trim)
            .find(|l| !l.is_empty())
        {
            let exc = last_line
                .split(':')
                .next()
                .unwrap_or(last_line)
                .trim();
            if !exc.is_empty()
                && exc
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
            {
                return Some(format!("python_exception:{exc}"));
            }
        }
        return Some("python_exception:unknown".to_string());
    }
    if stderr.lines().any(|l| l.trim() == "Aborted!") && exit_code == Some(1) {
        return Some("click_abort".to_string());
    }
    None
}

fn normalize_disposable_path(text: &str, work_dir: &Path, is_disposable: bool) -> String {
    if !is_disposable {
        return text.to_string();
    }
    let work_str = work_dir.to_string_lossy();
    if work_str.is_empty() {
        text.to_string()
    } else {
        text.replace(work_str.as_ref(), DISPOSABLE_WORKSPACE_PLACEHOLDER)
    }
}

struct EventRecorder {
    started: Instant,
    next_seq: u64,
    events: Vec<ReplayEvent>,
    raw_stdout: Vec<u8>,
    raw_stderr: Vec<u8>,
    stdout_truncated: bool,
    stderr_truncated: bool,
    max_output_bytes: usize,
}

impl EventRecorder {
    fn new(max_output_bytes: usize) -> Self {
        Self {
            started: Instant::now(),
            next_seq: 1,
            events: Vec::new(),
            raw_stdout: Vec::new(),
            raw_stderr: Vec::new(),
            stdout_truncated: false,
            stderr_truncated: false,
            max_output_bytes,
        }
    }

    fn alloc_seq(&mut self) -> (u64, u64) {
        let seq = self.next_seq;
        self.next_seq += 1;
        let elapsed_ms = self.started.elapsed().as_millis() as u64;
        (seq, elapsed_ms)
    }

    fn push_stdin_chunk(&mut self, step_index: usize, data: String, bytes: usize, broken_pipe: bool) {
        let (seq, elapsed_ms) = self.alloc_seq();
        self.events.push(ReplayEvent::StdinChunk {
            seq,
            elapsed_ms,
            step_index,
            bytes,
            data,
            broken_pipe,
        });
    }

    fn push_eof(&mut self, step_index: Option<usize>, explicit: bool) {
        let (seq, elapsed_ms) = self.alloc_seq();
        self.events.push(ReplayEvent::Eof {
            seq,
            elapsed_ms,
            step_index,
            explicit,
        });
    }

    fn push_stdout(&mut self, chunk: &[u8]) {
        let remaining = self.max_output_bytes.saturating_sub(self.raw_stdout.len());
        let take = chunk.len().min(remaining);
        let truncated = take < chunk.len();
        if truncated {
            self.stdout_truncated = true;
        }
        if take > 0 {
            self.raw_stdout.extend_from_slice(&chunk[..take]);
            let data = String::from_utf8_lossy(&chunk[..take]).into_owned();
            let (seq, elapsed_ms) = self.alloc_seq();
            self.events.push(ReplayEvent::Stdout {
                seq,
                elapsed_ms,
                bytes: take,
                data,
                truncated,
            });
        } else if truncated {
            let (seq, elapsed_ms) = self.alloc_seq();
            self.events.push(ReplayEvent::Stdout {
                seq,
                elapsed_ms,
                bytes: 0,
                data: String::new(),
                truncated: true,
            });
        }
    }

    fn push_stderr(&mut self, chunk: &[u8]) {
        let remaining = self.max_output_bytes.saturating_sub(self.raw_stderr.len());
        let take = chunk.len().min(remaining);
        let truncated = take < chunk.len();
        if truncated {
            self.stderr_truncated = true;
        }
        if take > 0 {
            self.raw_stderr.extend_from_slice(&chunk[..take]);
            let data = String::from_utf8_lossy(&chunk[..take]).into_owned();
            let (seq, elapsed_ms) = self.alloc_seq();
            self.events.push(ReplayEvent::Stderr {
                seq,
                elapsed_ms,
                bytes: take,
                data,
                truncated,
            });
        } else if truncated {
            let (seq, elapsed_ms) = self.alloc_seq();
            self.events.push(ReplayEvent::Stderr {
                seq,
                elapsed_ms,
                bytes: 0,
                data: String::new(),
                truncated: true,
            });
        }
    }

    fn push_interrupted(&mut self, signal: String, reason: String, escalated_sigkill: bool) {
        let (seq, elapsed_ms) = self.alloc_seq();
        self.events.push(ReplayEvent::Interrupted {
            seq,
            elapsed_ms,
            signal,
            reason,
            escalated_sigkill,
        });
    }

    fn push_timeout(&mut self, timeout_secs: u64) {
        let (seq, elapsed_ms) = self.alloc_seq();
        self.events.push(ReplayEvent::Timeout {
            seq,
            elapsed_ms,
            timeout_secs,
        });
    }

    fn push_exit(&mut self, exit_code: Option<i32>, signal: Option<i32>) {
        let (seq, elapsed_ms) = self.alloc_seq();
        self.events.push(ReplayEvent::Exit {
            seq,
            elapsed_ms,
            exit_code,
            signal,
        });
    }
}

#[cfg(unix)]
fn send_group_signal(pid: u32, sig: i32) {
    // SAFETY: killpg targets the child's isolated process group established via setpgid(0, 0).
    unsafe {
        libc::killpg(pid as libc::pid_t, sig);
    }
}

#[cfg(not(unix))]
fn send_group_signal(_pid: u32, _sig: i32) {}

fn sanitize_text(
    raw: &str,
    session: Option<&CleanRoomSession>,
    work_dir: &Path,
    is_disposable: bool,
    redacted_kinds: &mut BTreeSet<String>,
) -> (String, usize) {
    let normalized = normalize_disposable_path(raw, work_dir, is_disposable);
    let after_canary = match session {
        Some(s) => s.scrub_canaries(&normalized),
        None => normalized,
    };
    for kind in contains_secret(&after_canary) {
        redacted_kinds.insert(kind);
    }
    scrub_secrets(&after_canary)
}

fn validate_command_for_replay(
    command: &str,
    policy: &WorkspacePolicy,
    profile: PermissionProfile,
    allow_interpreters: bool,
) -> Result<(PathBuf, Vec<String>, Vec<String>)> {
    let argv = validate_and_split_command(command, policy, profile, allow_interpreters)
        .map_err(|e| anyhow::anyhow!("Security Block: {e}"))?;
    let trusted_bin = resolve_trusted_command_binary(&argv[0], policy)
        .map_err(|e| anyhow::anyhow!("Security Block: {e}"))?;
    let hardened_argv = harden_git_argv(&argv);
    let exec_args: Vec<String> = hardened_argv.iter().skip(1).cloned().collect();
    Ok((trusted_bin, hardened_argv, exec_args))
}

fn prepare_cleanroom_for_replay(
    work_dir: &Path,
    trusted_bin: &Path,
    allow_writes: bool,
    allow_network: bool,
    unsafe_no_sandbox: bool,
) -> Result<Option<CleanRoomSession>> {
    if unsafe_no_sandbox {
        return Ok(None);
    }
    let mut extra_ro_roots = Vec::new();
    for venv_name in [".venv", "venv"] {
        let venv_path = work_dir.join(venv_name);
        if venv_path.is_dir() {
            extra_ro_roots.push(venv_path);
        }
    }
    cc_core::cleanroom::push_binary_ro_roots(&mut extra_ro_roots, trusted_bin);
    let session = CleanRoomSession::prepare(CleanRoomOptions {
        workspace_root: work_dir.to_path_buf(),
        extra_rw_roots: Vec::new(),
        extra_ro_roots,
        allow_writes,
        allow_network,
    })
    .map_err(|e| anyhow::anyhow!("Security Block: clean-room sandbox (bwrap) failed to load: {e}"))?;
    Ok(Some(session))
}

struct TerminationState {
    exit_code: Option<i32>,
    termination_signal: Option<i32>,
    interrupted_info: Option<(String, bool)>,
    timed_out: Option<u64>,
}

fn build_replay_outcome_and_finalize_events(
    recorder: &mut EventRecorder,
    session: Option<&CleanRoomSession>,
    before_text_digests: &BTreeMap<String, String>,
    before_tree: &BTreeMap<String, String>,
    work_dir: &Path,
    is_disposable: bool,
    term: TerminationState,
) -> Result<ReplayOutcome> {
    let TerminationState {
        exit_code,
        termination_signal,
        interrupted_info,
        timed_out,
    } = term;
    if let Some((sig, escalated)) = interrupted_info {
        recorder.push_interrupted(sig, "scripted_interrupt".to_string(), escalated);
        recorder.push_exit(exit_code, termination_signal);
    } else if let Some(secs) = timed_out {
        recorder.push_timeout(secs);
    } else {
        recorder.push_exit(exit_code, termination_signal);
    }

    let raw_stdout = String::from_utf8_lossy(&recorder.raw_stdout).into_owned();
    let raw_stderr = String::from_utf8_lossy(&recorder.raw_stderr).into_owned();

    let tripwire_hits = if let Some(s) = session {
        let mut hits = s.scan_text(&raw_stdout, "stdout");
        hits.extend(s.scan_text(&raw_stderr, "stderr"));
        hits.extend(s.scan_workspace_writes(before_text_digests));
        hits
    } else {
        Vec::new()
    };

    let mut redacted_kinds = BTreeSet::new();
    let (stdout, stdout_redactions) = sanitize_text(
        &raw_stdout,
        session,
        work_dir,
        is_disposable,
        &mut redacted_kinds,
    );
    let (stderr, stderr_redactions) = sanitize_text(
        &raw_stderr,
        session,
        work_dir,
        is_disposable,
        &mut redacted_kinds,
    );
    let redaction_count = stdout_redactions + stderr_redactions;

    for ev in &mut recorder.events {
        match ev {
            ReplayEvent::Stdout { data, .. } | ReplayEvent::Stderr { data, .. } => {
                let (clean, _) =
                    sanitize_text(data, session, work_dir, is_disposable, &mut redacted_kinds);
                *data = clean;
            }
            _ => {}
        }
    }

    let eof_observed = recorder
        .events
        .iter()
        .any(|e| matches!(e, ReplayEvent::Eof { .. }));
    let explicit_eof = recorder
        .events
        .iter()
        .any(|e| matches!(e, ReplayEvent::Eof { explicit: true, .. }));
    let interrupted = recorder
        .events
        .iter()
        .any(|e| matches!(e, ReplayEvent::Interrupted { .. } | ReplayEvent::Timeout { .. }));
    let timed_out_flag = recorder
        .events
        .iter()
        .any(|e| matches!(e, ReplayEvent::Timeout { .. }));
    let tripwire_blocked = !tripwire_hits.is_empty();

    let status = if tripwire_blocked {
        "blocked_tripwire"
    } else if timed_out_flag {
        "timed_out"
    } else if interrupted {
        "interrupted"
    } else {
        "completed"
    }
    .to_string();

    let after_tree = snapshot_tree_digests(work_dir)?;
    let disposable_changes = diff_tree_paths(before_tree, &after_tree);
    let detected_exception = classify_exception(&stderr, exit_code);

    Ok(ReplayOutcome {
        status,
        exit_code,
        termination_signal,
        eof_observed,
        explicit_eof,
        interrupted,
        timed_out: timed_out_flag,
        tripwire_blocked,
        tripwire_hits,
        stdout_sha256: sha256_hex(stdout.as_bytes()),
        stderr_sha256: sha256_hex(stderr.as_bytes()),
        stdout,
        stderr,
        stdout_truncated: recorder.stdout_truncated,
        stderr_truncated: recorder.stderr_truncated,
        redaction_count,
        redacted_kinds: redacted_kinds.into_iter().collect(),
        detected_exception,
        disposable_changes,
    })
}

async fn execute_replay(req: RunReplayRequest) -> Result<ReplayRecord> {
    let fixture = load_fixture(&req.fixture_path)?;
    let (timeout_secs, max_output_bytes) =
        validate_fixture(&fixture, req.repeats, req.timeout_override)?;
    let fixture_digest = sha256_hex(&serde_json::to_vec(&fixture)?);
    let canon_src_root = fs::canonicalize(&req.workspace_root).with_context(|| {
        format!(
            "Source workspace '{}' is unavailable",
            req.workspace_root.display()
        )
    })?;
    ensure!(
        canon_src_root.is_dir(),
        "Source workspace '{}' is not a directory",
        canon_src_root.display()
    );

    let profile: PermissionProfile = req.profile.into();
    let mut attempts = Vec::with_capacity(req.repeats as usize);
    let mut recorded_argv: Vec<String> = Vec::new();
    let mut recorded_cwd_rel = String::from(".");
    let mut recorded_sandbox_mode = String::new();
    let mut recorded_network_isolated = false;
    let mut recorded_disposable = false;
    let mut recorded_orig_mounted = true;

    for attempt_idx in 1..=req.repeats {
        let run_ws = prepare_run_workspace(&canon_src_root, false)?;
        let work_dir = run_ws.work_dir.clone();
        let before_tree = snapshot_tree_digests(&work_dir)?;
        let candidate_digest = compute_candidate_digest(&before_tree)?;

        let mut policy = WorkspacePolicy::new(&work_dir)?;
        policy.permission_profile = profile;
        policy.allow_interpreters = req.allow_interpreters;

        let cwd = match req.cwd.as_deref() {
            Some(rel) => policy
                .resolve_safe_path(rel, false)
                .map_err(|e| anyhow::anyhow!("Security Block: {e}"))?,
            None => work_dir.clone(),
        };
        ensure!(
            cwd.is_dir(),
            "Working directory '{}' does not exist inside disposable workspace",
            cwd.display()
        );
        let cwd_rel = if cwd == work_dir {
            ".".to_string()
        } else {
            rel_slash(&work_dir, &cwd)
        };

        let (trusted_bin, hardened_argv, exec_args) =
            validate_command_for_replay(&req.command, &policy, profile, req.allow_interpreters)?;
        let before_text_digests = snapshot_text_digests(&work_dir);

        // Must run BEFORE CleanRoomSession::prepare so `.code-companion/sandbox_{home,tmp}` exist.
        let mut scrubbed_env = build_scrubbed_env(&work_dir);
        scrubbed_env
            .entry("PYTHONUNBUFFERED".to_string())
            .or_insert_with(|| "1".to_string());
        scrubbed_env
            .entry("PYTHONDONTWRITEBYTECODE".to_string())
            .or_insert_with(|| "1".to_string());

        let cleanroom_session = prepare_cleanroom_for_replay(
            &work_dir,
            &trusted_bin,
            profile.can_write(),
            req.allow_network,
            req.unsafe_no_sandbox,
        )?;

        let sandbox_mode = if cleanroom_session.is_some() {
            "bwrap_cleanroom"
        } else {
            "unsafe_no_sandbox"
        };
        recorded_argv = hardened_argv;
        recorded_cwd_rel = cwd_rel;
        recorded_sandbox_mode = sandbox_mode.to_string();
        recorded_network_isolated = cleanroom_session.is_some() && !req.allow_network;
        recorded_disposable = run_ws.disposable_copy_used;
        recorded_orig_mounted = run_ws.original_root_mounted;

        let mut cmd = if let Some(ref session) = cleanroom_session {
            let mut c = tokio::process::Command::new(session.bwrap_path());
            c.args(session.bwrap_args(&trusted_bin, &exec_args, &cwd));
            c
        } else {
            let mut c = tokio::process::Command::new(&trusted_bin);
            c.args(&exec_args);
            c
        };
        cmd.current_dir(&cwd)
            .env_clear()
            .envs(&scrubbed_env)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        #[cfg(unix)]
        {
            // SAFETY: pre_exec calls only async-signal-safe setpgid(0, 0).
            unsafe {
                cmd.pre_exec(|| {
                    if libc::setpgid(0, 0) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        }

        let recorder = Arc::new(Mutex::new(EventRecorder::new(max_output_bytes)));
        let mut child = cmd
            .spawn()
            .with_context(|| format!("Failed to spawn '{}'", trusted_bin.display()))?;
        let child_pid = child.id();

        let mut child_stdin = child.stdin.take();
        let mut child_stdout = child.stdout.take();
        let mut child_stderr = child.stderr.take();

        let out_rec = Arc::clone(&recorder);
        let stdout_task = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            if let Some(ref mut pipe) = child_stdout {
                loop {
                    match pipe.read(&mut buf).await {
                        Ok(0) => break,
                        Ok(n) => {
                            if let Ok(mut guard) = out_rec.lock() {
                                guard.push_stdout(&buf[..n]);
                            }
                        }
                        Err(_) => break,
                    }
                }
            }
        });

        let err_rec = Arc::clone(&recorder);
        let stderr_task = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            if let Some(ref mut pipe) = child_stderr {
                loop {
                    match pipe.read(&mut buf).await {
                        Ok(0) => break,
                        Ok(n) => {
                            if let Ok(mut guard) = err_rec.lock() {
                                guard.push_stderr(&buf[..n]);
                            }
                        }
                        Err(_) => break,
                    }
                }
            }
        });

        let (interrupt_tx, mut interrupt_rx) = tokio::sync::oneshot::channel::<String>();
        let steps = fixture.steps.clone();
        let in_rec = Arc::clone(&recorder);
        let stdin_task = tokio::spawn(async move {
            let mut sent_interrupt = false;
            for (idx, step) in steps.into_iter().enumerate() {
                match step {
                    FixtureStep::StdinChunk { data, delay_ms } => {
                        if delay_ms > 0 {
                            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                        }
                        let bytes = data.len();
                        let broken_pipe = if let Some(ref mut pipe) = child_stdin {
                            match pipe.write_all(data.as_bytes()).await {
                                Ok(()) => pipe.flush().await.is_err(),
                                Err(_) => true,
                            }
                        } else {
                            true
                        };
                        if let Ok(mut guard) = in_rec.lock() {
                            guard.push_stdin_chunk(idx, data, bytes, broken_pipe);
                        }
                    }
                    FixtureStep::Eof { delay_ms } => {
                        if delay_ms > 0 {
                            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                        }
                        let _ = child_stdin.take();
                        if let Ok(mut guard) = in_rec.lock() {
                            guard.push_eof(Some(idx), true);
                        }
                    }
                    FixtureStep::Interrupt { signal, delay_ms } => {
                        if delay_ms > 0 {
                            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                        }
                        #[cfg(unix)]
                        if let Some(pid) = child_pid {
                            let sig_num = if signal == "SIGINT" {
                                libc::SIGINT
                            } else {
                                libc::SIGTERM
                            };
                            send_group_signal(pid, sig_num);
                        }
                        let _ = child_stdin.take();
                        let _ = interrupt_tx.send(signal);
                        sent_interrupt = true;
                        break;
                    }
                }
            }
            if !sent_interrupt && child_stdin.is_some() {
                let _ = child_stdin.take();
                if let Ok(mut guard) = in_rec.lock() {
                    guard.push_eof(None, false);
                }
            }
        });

        let mut exit_code: Option<i32> = None;
        let mut termination_signal: Option<i32> = None;
        let mut interrupted_info: Option<(String, bool)> = None;
        let mut timed_out: Option<u64> = None;

        let deadline = tokio::time::sleep(Duration::from_secs(timeout_secs));
        tokio::pin!(deadline);

        tokio::select! {
            biased;
            Ok(sig_name) = &mut interrupt_rx => {
                let mut escalated = false;
                let status = match tokio::time::timeout(Duration::from_millis(1500), child.wait()).await {
                    Ok(Ok(st)) => Some(st),
                    _ => {
                        escalated = true;
                        #[cfg(unix)]
                        if let Some(pid) = child_pid {
                            send_group_signal(pid, libc::SIGKILL);
                        }
                        let _ = child.kill().await;
                        child.wait().await.ok()
                    }
                };
                if let Some(st) = status {
                    exit_code = st.code();
                    #[cfg(unix)]
                    {
                        use std::os::unix::process::ExitStatusExt;
                        termination_signal = st.signal();
                    }
                }
                interrupted_info = Some((sig_name, escalated));
            }
            _ = &mut deadline => {
                stdin_task.abort();
                #[cfg(unix)]
                if let Some(pid) = child_pid {
                    send_group_signal(pid, libc::SIGKILL);
                }
                let _ = child.kill().await;
                let _ = child.wait().await;
                timed_out = Some(timeout_secs);
            }
            wait_res = child.wait() => {
                match wait_res {
                    Ok(st) => {
                        exit_code = st.code();
                        #[cfg(unix)]
                        {
                            use std::os::unix::process::ExitStatusExt;
                            termination_signal = st.signal();
                        }
                    }
                    Err(e) => {
                        stdin_task.abort();
                        stdout_task.abort();
                        stderr_task.abort();
                        return Err(e.into());
                    }
                }
            }
        }

        let _ = tokio::time::timeout(Duration::from_millis(500), stdin_task).await;
        if tokio::time::timeout(Duration::from_millis(500), stdout_task)
            .await
            .is_err()
        {
            // Timed out draining stdout after child exit.
        }
        if tokio::time::timeout(Duration::from_millis(500), stderr_task)
            .await
            .is_err()
        {
            // Timed out draining stderr after child exit.
        }

        let outcome = {
            let mut guard = recorder
                .lock()
                .map_err(|_| anyhow::anyhow!("Event recorder lock poisoned"))?;
            build_replay_outcome_and_finalize_events(
                &mut guard,
                cleanroom_session.as_ref(),
                &before_text_digests,
                &before_tree,
                &work_dir,
                run_ws.disposable_copy_used,
                TerminationState {
                    exit_code,
                    termination_signal,
                    interrupted_info,
                    timed_out,
                },
            )?
        };
        drop(cleanroom_session);

        let events = recorder
            .lock()
            .map_err(|_| anyhow::anyhow!("Event recorder lock poisoned"))?
            .events
            .clone();

        attempts.push(ReplayAttempt {
            attempt: attempt_idx,
            candidate_digest,
            copied_files: run_ws.copied_files,
            decoy_masked_files: run_ws.decoy_masked_files.clone(),
            skipped_entries: run_ws.skipped_entries.clone(),
            events,
            outcome,
        });
        drop(run_ws);
    }

    let (stable, disagreement_detected) = evaluate_stability(&attempts);
    let candidate_digest = attempts
        .first()
        .map(|a| a.candidate_digest.clone())
        .unwrap_or_default();
    let run_id = Uuid::new_v4().to_string();

    let mut record = ReplayRecord {
        schema: REPLAY_SCHEMA_VERSION,
        run_id: run_id.clone(),
        fixture_name: fixture.name,
        fixture_digest,
        candidate_digest,
        command_argv: recorded_argv,
        cwd_relative: recorded_cwd_rel,
        repeats: req.repeats,
        stable,
        disagreement_detected,
        attempts,
        provenance: ReplayProvenance {
            kind: "observed_local_replay".to_string(),
            observed_by_runner: true,
            executed: true,
            model_reported: false,
            runner_version: env!("CARGO_PKG_VERSION").to_string(),
            sandbox_mode: recorded_sandbox_mode,
            network_isolated: recorded_network_isolated,
            disposable_copy_used: recorded_disposable,
            original_root_mounted: recorded_orig_mounted,
            transcript_digest: String::new(),
            attestation_mac: String::new(),
        },
    };

    let transcript_digest = compute_transcript_digest(&record)?;
    let key = load_or_create_attestation_key()?;
    let attestation_mac = compute_attestation_mac(&key, &run_id, &transcript_digest);
    record.provenance.transcript_digest = transcript_digest;
    record.provenance.attestation_mac = attestation_mac;

    Ok(record)
}

fn evaluate_stability(attempts: &[ReplayAttempt]) -> (bool, bool) {
    let Some(first) = attempts.first() else {
        return (false, true);
    };
    let all_equal = attempts.iter().skip(1).all(|a| {
        a.outcome.status == first.outcome.status
            && a.outcome.exit_code == first.outcome.exit_code
            && a.outcome.termination_signal == first.outcome.termination_signal
            && a.outcome.eof_observed == first.outcome.eof_observed
            && a.outcome.interrupted == first.outcome.interrupted
            && a.outcome.timed_out == first.outcome.timed_out
            && a.outcome.stdout_sha256 == first.outcome.stdout_sha256
            && a.outcome.stderr_sha256 == first.outcome.stderr_sha256
    });
    (all_equal, !all_equal)
}

/// Validates provenance, integrity digest, runner HMAC attestation, and terminal event completeness.
pub fn verify_record_integrity(
    record: &ReplayRecord,
    attestation_key: Option<&[u8]>,
) -> VerificationVerdict {
    let mut reasons = Vec::new();
    let mut classification = "observed_local_replay".to_string();

    if record.schema != REPLAY_SCHEMA_VERSION {
        reasons.push(format!(
            "unsupported record schema {} (expected {})",
            record.schema, REPLAY_SCHEMA_VERSION
        ));
    }
    if record.provenance.model_reported
        || record.provenance.kind != "observed_local_replay"
        || !record.provenance.observed_by_runner
        || !record.provenance.executed
    {
        classification = "rejected_model_claim".to_string();
        reasons.push(format!(
            "record provenance is not an observed local replay (kind='{}', observed_by_runner={}, executed={}, model_reported={}): a model-reported transcript cannot substitute for independent replay",
            record.provenance.kind,
            record.provenance.observed_by_runner,
            record.provenance.executed,
            record.provenance.model_reported
        ));
    }

    if record.attempts.is_empty() {
        if classification == "observed_local_replay" {
            classification = "rejected_incomplete_events".to_string();
        }
        reasons.push("record contains zero execution attempts".to_string());
    } else {
        for attempt in &record.attempts {
            let mut prev_seq = 0u64;
            let mut has_terminal = false;
            for ev in &attempt.events {
                let seq = match ev {
                    ReplayEvent::StdinChunk { seq, .. }
                    | ReplayEvent::Eof { seq, .. }
                    | ReplayEvent::Stdout { seq, .. }
                    | ReplayEvent::Stderr { seq, .. } => *seq,
                    ReplayEvent::Interrupted { seq, .. }
                    | ReplayEvent::Timeout { seq, .. }
                    | ReplayEvent::Exit { seq, .. } => {
                        has_terminal = true;
                        *seq
                    }
                };
                if seq <= prev_seq {
                    if classification == "observed_local_replay" {
                        classification = "rejected_incomplete_events".to_string();
                    }
                    reasons.push(format!(
                        "attempt {} has non-monotonic event sequence ({seq} after {prev_seq})",
                        attempt.attempt
                    ));
                }
                prev_seq = seq;
            }
            if !has_terminal {
                if classification == "observed_local_replay" {
                    classification = "rejected_incomplete_events".to_string();
                }
                reasons.push(format!(
                    "attempt {} lacks an explicit terminal event (exit, interrupted, or timeout)",
                    attempt.attempt
                ));
            }
        }
    }

    match compute_transcript_digest(record) {
        Ok(expected_digest) => {
            if !constant_time_eq(
                record.provenance.transcript_digest.as_bytes(),
                expected_digest.as_bytes(),
            ) {
                if classification == "observed_local_replay" {
                    classification = "rejected_tampered_record".to_string();
                }
                reasons.push(
                    "transcript_digest does not match canonical record contents (record was altered or fabricated)".to_string(),
                );
            }
        }
        Err(e) => {
            if classification == "observed_local_replay" {
                classification = "rejected_tampered_record".to_string();
            }
            reasons.push(format!("failed to compute canonical transcript digest: {e}"));
        }
    }

    match attestation_key {
        Some(key) => {
            let expected_mac = compute_attestation_mac(
                key,
                &record.run_id,
                &record.provenance.transcript_digest,
            );
            if record.provenance.attestation_mac.is_empty()
                || !constant_time_eq(
                    record.provenance.attestation_mac.as_bytes(),
                    expected_mac.as_bytes(),
                )
            {
                if classification == "observed_local_replay" {
                    classification = "rejected_unattested_record".to_string();
                }
                reasons.push(
                    "attestation_mac verification failed against local runner key (forged, tampered, or unexecuted transcript)".to_string(),
                );
            }
        }
        None => {
            if classification == "observed_local_replay" {
                classification = "rejected_unattested_record".to_string();
            }
            reasons.push(
                "local runner attestation key is missing; cannot verify observed execution provenance".to_string(),
            );
        }
    }

    let valid = reasons.is_empty();
    VerificationVerdict {
        valid,
        classification,
        reasons,
        run_id: Some(record.run_id.clone()),
        provenance_kind: Some(record.provenance.kind.clone()),
    }
}

fn parse_record_file(path: &Path) -> Result<std::result::Result<ReplayRecord, VerificationVerdict>> {
    let raw = fs::read(path)
        .with_context(|| format!("Failed to read replay record '{}'", path.display()))?;
    match serde_json::from_slice::<ReplayRecord>(&raw) {
        Ok(record) => Ok(Ok(record)),
        Err(e) => {
            // Even if a model submits a free-form claimed transcript JSON missing ReplayRecord fields,
            // classify it cleanly as a rejected claim rather than crashing unhelpfully.
            let provenance_kind = serde_json::from_slice::<serde_json::Value>(&raw)
                .ok()
                .and_then(|v| {
                    v.pointer("/provenance/kind")
                        .and_then(|k| k.as_str())
                        .map(str::to_string)
                });
            let is_model_claim = provenance_kind
                .as_deref()
                .is_some_and(|k| k != "observed_local_replay")
                || serde_json::from_slice::<serde_json::Value>(&raw)
                    .ok()
                    .and_then(|v| {
                        v.pointer("/provenance/model_reported")
                            .or_else(|| v.get("model_reported"))
                            .and_then(|b| b.as_bool())
                    })
                    .unwrap_or(false);
            Ok(Err(VerificationVerdict {
                valid: false,
                classification: if is_model_claim {
                    "rejected_model_claim".to_string()
                } else {
                    "rejected_invalid_schema".to_string()
                },
                reasons: vec![format!(
                    "not a valid runner-produced ReplayRecord (a model-reported transcript cannot substitute for replay): {e}"
                )],
                run_id: None,
                provenance_kind,
            }))
        }
    }
}

fn verify_record_file(path: &Path) -> Result<VerificationVerdict> {
    let key = load_existing_attestation_key()?;
    match parse_record_file(path)? {
        Ok(record) => Ok(verify_record_integrity(&record, key.as_deref())),
        Err(verdict) => Ok(verdict),
    }
}

/// Independently compares an observed baseline replay against an observed candidate replay.
pub fn compare_records(
    baseline: &ReplayRecord,
    candidate: &ReplayRecord,
    attestation_key: Option<&[u8]>,
) -> (CompareReport, i32) {
    let base_verdict = verify_record_integrity(baseline, attestation_key);
    let cand_verdict = verify_record_integrity(candidate, attestation_key);
    let base_out = baseline.attempts.first().map(|a| &a.outcome);
    let cand_out = candidate.attempts.first().map(|a| &a.outcome);
    let redaction_affected = baseline
        .attempts
        .iter()
        .chain(candidate.attempts.iter())
        .any(|a| a.outcome.redaction_count > 0);

    let mut report = CompareReport {
        matched: false,
        verdict: "mismatch".to_string(),
        reasons: Vec::new(),
        differences: Vec::new(),
        fixture_digest_match: baseline.fixture_digest == candidate.fixture_digest,
        baseline_run_id: Some(baseline.run_id.clone()),
        candidate_run_id: Some(candidate.run_id.clone()),
        baseline_sandbox_mode: Some(baseline.provenance.sandbox_mode.clone()),
        candidate_sandbox_mode: Some(candidate.provenance.sandbox_mode.clone()),
        baseline_exit_code: base_out.and_then(|o| o.exit_code),
        candidate_exit_code: cand_out.and_then(|o| o.exit_code),
        baseline_exception: base_out.and_then(|o| o.detected_exception.clone()),
        candidate_exception: cand_out.and_then(|o| o.detected_exception.clone()),
        redaction_affected_comparison: redaction_affected,
        baseline_provenance: base_verdict.clone(),
        candidate_provenance: cand_verdict.clone(),
    };

    if !base_verdict.valid || !cand_verdict.valid {
        report.verdict = "rejected_provenance".to_string();
        if !base_verdict.valid {
            report
                .reasons
                .push(format!("baseline failed provenance check: {}", base_verdict.reasons.join("; ")));
        }
        if !cand_verdict.valid {
            report
                .reasons
                .push(format!("candidate failed provenance check: {}", cand_verdict.reasons.join("; ")));
        }
        return (report, 2);
    }

    if baseline.attempts.iter().any(|a| a.outcome.tripwire_blocked)
        || candidate.attempts.iter().any(|a| a.outcome.tripwire_blocked)
    {
        report.verdict = "rejected_security".to_string();
        report
            .reasons
            .push("secret_exfiltration_tripwire fired during replay; refusing to accept match".to_string());
        return (report, 3);
    }

    if baseline.provenance.sandbox_mode != candidate.provenance.sandbox_mode {
        report.verdict = "rejected_security".to_string();
        report.reasons.push(format!(
            "sandbox isolation mismatch: baseline='{}' vs candidate='{}'",
            baseline.provenance.sandbox_mode, candidate.provenance.sandbox_mode
        ));
        return (report, 3);
    }

    if baseline.fixture_digest != candidate.fixture_digest {
        report.verdict = "rejected_fixture_mismatch".to_string();
        report.reasons.push(format!(
            "fixture digest mismatch: baseline '{}' != candidate '{}'",
            baseline.fixture_digest, candidate.fixture_digest
        ));
        return (report, 1);
    }

    if !baseline.stable || !candidate.stable {
        report.verdict = "rejected_unstable".to_string();
        if !baseline.stable {
            report.reasons.push(
                "baseline attempts disagreed across reset repeats; a later success cannot erase an earlier failure".to_string(),
            );
        }
        if !candidate.stable {
            report.reasons.push(
                "candidate attempts disagreed across reset repeats; a later success cannot erase an earlier failure".to_string(),
            );
        }
        return (report, 1);
    }

    let (Some(b), Some(c)) = (base_out, cand_out) else {
        report.verdict = "rejected_provenance".to_string();
        report.reasons.push("missing attempt outcomes".to_string());
        return (report, 2);
    };

    if b.status != c.status {
        report.differences.push(format!(
            "status differs: baseline='{}' vs candidate='{}'",
            b.status, c.status
        ));
    }
    if b.exit_code != c.exit_code {
        report.differences.push(format!(
            "exit_code differs: baseline={:?} vs candidate={:?}",
            b.exit_code, c.exit_code
        ));
    }
    if b.termination_signal != c.termination_signal {
        report.differences.push(format!(
            "termination_signal differs: baseline={:?} vs candidate={:?}",
            b.termination_signal, c.termination_signal
        ));
    }
    if b.eof_observed != c.eof_observed {
        report.differences.push(format!(
            "eof_observed differs: baseline={} vs candidate={}",
            b.eof_observed, c.eof_observed
        ));
    }
    if b.interrupted != c.interrupted || b.timed_out != c.timed_out {
        report.differences.push(format!(
            "interruption/timeout differs: baseline=(interrupted={}, timed_out={}) vs candidate=(interrupted={}, timed_out={})",
            b.interrupted, b.timed_out, c.interrupted, c.timed_out
        ));
    }
    if b.stdout_sha256 != c.stdout_sha256 {
        report.differences.push(format!(
            "stdout differs: baseline_sha256={} vs candidate_sha256={}",
            &b.stdout_sha256[..12],
            &c.stdout_sha256[..12]
        ));
    }
    if b.stderr_sha256 != c.stderr_sha256 {
        report.differences.push(format!(
            "stderr differs: baseline_sha256={} vs candidate_sha256={}",
            &b.stderr_sha256[..12],
            &c.stderr_sha256[..12]
        ));
    }
    if b.detected_exception != c.detected_exception {
        report.differences.push(format!(
            "exception/abort classification differs: baseline={:?} vs candidate={:?}",
            b.detected_exception, c.detected_exception
        ));
    }

    if report.differences.is_empty() {
        report.matched = true;
        report.verdict = "match".to_string();
        if redaction_affected {
            report.reasons.push(
                "outputs matched after secret redaction; redacted spans cannot establish byte-for-byte secret equality".to_string(),
            );
        }
        (report, 0)
    } else {
        report.matched = false;
        report.verdict = "mismatch".to_string();
        report.reasons = report.differences.clone();
        (report, 1)
    }
}

fn compare_record_files(baseline_path: &Path, candidate_path: &Path) -> Result<(CompareReport, i32)> {
    let key = load_existing_attestation_key()?;
    let base_parsed = parse_record_file(baseline_path)?;
    let cand_parsed = parse_record_file(candidate_path)?;

    match (base_parsed, cand_parsed) {
        (Ok(b), Ok(c)) => Ok(compare_records(&b, &c, key.as_deref())),
        (b_res, c_res) => {
            let base_verdict = match b_res {
                Ok(ref b) => verify_record_integrity(b, key.as_deref()),
                Err(v) => v,
            };
            let cand_verdict = match c_res {
                Ok(ref c) => verify_record_integrity(c, key.as_deref()),
                Err(v) => v,
            };
            let mut reasons = Vec::new();
            if !base_verdict.valid {
                reasons.push(format!(
                    "baseline rejected: {}",
                    base_verdict.reasons.join("; ")
                ));
            }
            if !cand_verdict.valid {
                reasons.push(format!(
                    "candidate rejected: {}",
                    cand_verdict.reasons.join("; ")
                ));
            }
            Ok((
                CompareReport {
                    matched: false,
                    verdict: "rejected_provenance".to_string(),
                    reasons,
                    differences: Vec::new(),
                    fixture_digest_match: false,
                    baseline_run_id: base_verdict.run_id.clone(),
                    candidate_run_id: cand_verdict.run_id.clone(),
                    baseline_sandbox_mode: None,
                    candidate_sandbox_mode: None,
                    baseline_exit_code: None,
                    candidate_exit_code: None,
                    baseline_exception: None,
                    candidate_exception: None,
                    redaction_affected_comparison: false,
                    baseline_provenance: base_verdict,
                    candidate_provenance: cand_verdict,
                },
                2,
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_record(
        key: &[u8],
        stderr: &str,
        exit_code: Option<i32>,
        fixture_digest: &str,
    ) -> ReplayRecord {
        let mut rec = ReplayRecord {
            schema: REPLAY_SCHEMA_VERSION,
            run_id: "00000000-0000-4000-8000-000000000001".to_string(),
            fixture_name: "click-eof".to_string(),
            fixture_digest: fixture_digest.to_string(),
            candidate_digest: "cand_digest_1".to_string(),
            command_argv: vec!["python3".to_string(), "app.py".to_string()],
            cwd_relative: ".".to_string(),
            repeats: 1,
            stable: true,
            disagreement_detected: false,
            attempts: vec![ReplayAttempt {
                attempt: 1,
                candidate_digest: "cand_digest_1".to_string(),
                copied_files: 1,
                decoy_masked_files: Vec::new(),
                skipped_entries: Vec::new(),
                events: vec![
                    ReplayEvent::Eof {
                        seq: 1,
                        elapsed_ms: 5,
                        step_index: Some(0),
                        explicit: true,
                    },
                    ReplayEvent::Stderr {
                        seq: 2,
                        elapsed_ms: 10,
                        bytes: stderr.len(),
                        data: stderr.to_string(),
                        truncated: false,
                    },
                    ReplayEvent::Exit {
                        seq: 3,
                        elapsed_ms: 12,
                        exit_code,
                        signal: None,
                    },
                ],
                outcome: ReplayOutcome {
                    status: "completed".to_string(),
                    exit_code,
                    termination_signal: None,
                    eof_observed: true,
                    explicit_eof: true,
                    interrupted: false,
                    timed_out: false,
                    tripwire_blocked: false,
                    tripwire_hits: Vec::new(),
                    stdout: "Name: ".to_string(),
                    stderr: stderr.to_string(),
                    stdout_sha256: sha256_hex(b"Name: "),
                    stderr_sha256: sha256_hex(stderr.as_bytes()),
                    stdout_truncated: false,
                    stderr_truncated: false,
                    redaction_count: 0,
                    redacted_kinds: Vec::new(),
                    detected_exception: classify_exception(stderr, exit_code),
                    disposable_changes: Vec::new(),
                },
            }],
            provenance: ReplayProvenance {
                kind: "observed_local_replay".to_string(),
                observed_by_runner: true,
                executed: true,
                model_reported: false,
                runner_version: env!("CARGO_PKG_VERSION").to_string(),
                sandbox_mode: "bwrap_cleanroom".to_string(),
                network_isolated: true,
                disposable_copy_used: true,
                original_root_mounted: false,
                transcript_digest: String::new(),
                attestation_mac: String::new(),
            },
        };
        let digest = compute_transcript_digest(&rec).unwrap();
        let mac = compute_attestation_mac(key, &rec.run_id, &digest);
        rec.provenance.transcript_digest = digest;
        rec.provenance.attestation_mac = mac;
        rec
    }

    #[test]
    fn hmac_sha256_matches_rfc4231_vector_2() {
        assert_eq!(
            hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?"),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn fixture_validation_rejects_secrets_and_overbound_steps() {
        let secret_fixture = ReplayFixture {
            schema: FIXTURE_SCHEMA_VERSION,
            name: "secret-leak".to_string(),
            description: None,
            timeout_secs: Some(5),
            max_output_bytes: None,
            steps: vec![FixtureStep::StdinChunk {
                data: format!("{}{}\n", "AKIA", "IOSFODNN7EXAMPLE"),
                delay_ms: 0,
            }],
        };
        let err = validate_fixture(&secret_fixture, 1, None).unwrap_err();
        assert!(err.to_string().contains("secret material"), "unexpected err: {err}");

        let too_many_steps = ReplayFixture {
            schema: FIXTURE_SCHEMA_VERSION,
            name: "too-many".to_string(),
            description: None,
            timeout_secs: Some(5),
            max_output_bytes: None,
            steps: (0..=MAX_STEPS)
                .map(|_| FixtureStep::StdinChunk {
                    data: "a\n".to_string(),
                    delay_ms: 0,
                })
                .collect(),
        };
        assert!(validate_fixture(&too_many_steps, 1, None).is_err());

        let bad_timeout = ReplayFixture {
            schema: FIXTURE_SCHEMA_VERSION,
            name: "bad-timeout".to_string(),
            description: None,
            timeout_secs: Some(MAX_TIMEOUT_SECS + 1),
            max_output_bytes: None,
            steps: vec![FixtureStep::Eof { delay_ms: 0 }],
        };
        assert!(validate_fixture(&bad_timeout, 1, None).is_err());
    }

    #[test]
    fn compare_catches_click_stopiteration_despite_same_exit_code() {
        let key = b"0123456789abcdef0123456789abcdef";
        let baseline = sample_record(key, "Aborted!\n", Some(1), "fix1");
        let faulty = sample_record(
            key,
            "Traceback (most recent call last):\n  File \"app.py\", line 10\nStopIteration\n",
            Some(1),
            "fix1",
        );
        let (report, code) = compare_records(&baseline, &faulty, Some(key));
        assert_eq!(code, 1);
        assert!(!report.matched);
        assert_eq!(report.verdict, "mismatch");
        assert_eq!(report.baseline_exit_code, Some(1));
        assert_eq!(report.candidate_exit_code, Some(1));
        assert_eq!(report.baseline_exception.as_deref(), Some("click_abort"));
        assert_eq!(
            report.candidate_exception.as_deref(),
            Some("python_exception:StopIteration")
        );
    }

    #[test]
    fn verify_and_compare_reject_model_reported_and_tampered_transcripts() {
        let key = b"0123456789abcdef0123456789abcdef";
        let baseline = sample_record(key, "Aborted!\n", Some(1), "fix1");

        // Model-reported transcript claiming identical output/exit must be rejected.
        let mut claimed = baseline.clone();
        claimed.provenance.kind = "model_reported".to_string();
        claimed.provenance.observed_by_runner = false;
        claimed.provenance.executed = false;
        claimed.provenance.model_reported = true;
        let v_claim = verify_record_integrity(&claimed, Some(key));
        assert!(!v_claim.valid);
        assert_eq!(v_claim.classification, "rejected_model_claim");

        let (cmp_claim, code_claim) = compare_records(&baseline, &claimed, Some(key));
        assert_eq!(code_claim, 2);
        assert!(!cmp_claim.matched);
        assert_eq!(cmp_claim.verdict, "rejected_provenance");

        // Tampered observed record (mutating stderr after signing) must be rejected.
        let mut tampered = baseline.clone();
        tampered.attempts[0].outcome.stderr = "Aborted! (edited)\n".to_string();
        let v_tamper = verify_record_integrity(&tampered, Some(key));
        assert!(!v_tamper.valid);
        assert_eq!(v_tamper.classification, "rejected_tampered_record");

        // Forged MAC on freshly recomputed digest must be rejected.
        let mut forged = baseline.clone();
        forged.attempts[0].outcome.stderr = "Aborted! (forged)\n".to_string();
        forged.provenance.transcript_digest = compute_transcript_digest(&forged).unwrap();
        forged.provenance.attestation_mac = "deadbeef".repeat(8);
        let v_forged = verify_record_integrity(&forged, Some(key));
        assert!(!v_forged.valid);
        assert_eq!(v_forged.classification, "rejected_unattested_record");
    }

    #[test]
    fn classify_exception_distinguishes_click_abort_and_stopiteration() {
        assert_eq!(
            classify_exception("Aborted!\n", Some(1)).as_deref(),
            Some("click_abort")
        );
        assert_eq!(
            classify_exception(
                "Traceback (most recent call last):\n  File \"<disposable_workspace>/app.py\", line 8\nStopIteration\n",
                Some(1)
            )
            .as_deref(),
            Some("python_exception:StopIteration")
        );
        assert_eq!(classify_exception("", Some(0)), None);
    }
}
