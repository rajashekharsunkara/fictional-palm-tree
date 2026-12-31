//! Structured verification evidence, per-candidate check accounting, five-answer claim
//! separation, and input-change / tree-drift invalidation for `cc-verify`.
//!
//! Adapts in-toto subject binding and SLSA provenance concepts without claiming formal
//! conformance. Never records raw secret values or raw host paths inside evidence digests.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::checks::{
    is_test_config_file, is_test_file, CheckId, CheckResult, CheckStatus, Finding, RerunResult,
    RerunStatus, RunTestsMode, Severity, VerificationReport, VerifyOptions,
};
use crate::diff::{
    current_git_head_or_empty_tree, extract_base_rev, git_rev_exists, ParsedDiff,
    GIT_EMPTY_TREE_SHA,
};
use crate::hooks::{GateOutcome, StopGateDecision};

/// Schema version for verification evidence records.
pub const EVIDENCE_SCHEMA_VERSION: u32 = 1;

/// Non-conformance attribution note per PRODUCT_PLAN.md §5.3.
pub const NON_CONFORMANCE_NOTE: &str =
    "Adapts in-toto subject binding and SLSA build provenance concepts without claiming conformance.";

/// Maximum file size hashed into candidate manifests (16 MiB). Larger files are documented as unavailable.
const MAX_MANIFEST_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum directory depth walked when building candidate manifests.
const MAX_MANIFEST_WALK_DEPTH: usize = 16;

/// Internal VCS, state, and ephemeral tool cache directories excluded from candidate manifests.
const MANIFEST_EXCLUDED_DIRS: &[&str] = &[
    ".git",
    ".code-companion",
    ".claude",
    ".codex",
    ".cursor",
    ".gemini",
    ".pytest_cache",
    "__pycache__",
    ".ruff_cache",
    ".mypy_cache",
    "target",
    "node_modules",
    ".venv",
    "venv",
];

/// Non-sensitive scalar environment keys whose literal values may be recorded safely.
const SAFE_SCALAR_ENV_KEYS: &[&str] = &[
    "PYTHONDONTWRITEBYTECODE",
    "LANG",
    "LC_ALL",
    "TZ",
    "NO_COLOR",
    "CI",
    "RUST_BACKTRACE",
    "CARGO_TERM_COLOR",
];

/// Non-secret path/toolchain env keys hashed (never stored raw so host paths stay redacted).
const DIGESTED_ENV_KEYS: &[&str] = &[
    "PATH",
    "VIRTUAL_ENV",
    "RUSTUP_HOME",
    "CARGO_HOME",
    "PYTHONPATH",
    "RUSTC",
    "CARGO",
    "CC",
    "CXX",
];

/// Ephemeral per-run scratch env keys acknowledged by presence without destabilizing fingerprints.
const EPHEMERAL_ENV_KEYS: &[&str] = &["HOME", "TMPDIR", "TEMP", "TMP", "CARGO_TARGET_DIR"];

// ---------------------------------------------------------------------------
// Five Separate Verification Answers & Per-Claim Evaluation
// ---------------------------------------------------------------------------

/// Tristate answer for each of the five separate verification questions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaimAnswerState {
    Yes,
    No,
    Unverified,
}

impl ClaimAnswerState {
    pub fn as_str(self) -> &'static str {
        match self {
            ClaimAnswerState::Yes => "yes",
            ClaimAnswerState::No => "no",
            ClaimAnswerState::Unverified => "unverified",
        }
    }
}

/// Answer to one of the five separated verification / stop-gate questions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimAnswer {
    pub state: ClaimAnswerState,
    pub scope: String,
    pub basis: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocked_by: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_refs: Vec<String>,
}

/// Five separate answers preserved independently across CLI `verify` and `hook run-stop`.
///
/// Neither a static-only CLI check (`--no-tests` / `RunTestsMode::Never`) nor a permitted stop
/// (`AllowNotVerified`, `AllowRetryCapReached`, `AllowClean` with skipped tests) may supply `Yes`
/// for an unobserved claim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationClaims {
    pub may_stop: ClaimAnswer,
    pub requested_checks_ran: ClaimAnswer,
    pub requested_checks_passed: ClaimAnswer,
    pub behavior_demonstrated: ClaimAnswer,
    pub owner_objective_met: ClaimAnswer,
}

/// Outcome of evaluating an individual claim from observed check/rerun results.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaimEvalStatus {
    Supported,
    Refuted,
    BlockedMissingObservation,
    Invalidated,
    NotApplicable,
}

/// Structured evaluation of a single built-in or PR-stated claim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimEvaluation {
    pub claim_id: String,
    pub source: String,
    pub claim_text: String,
    pub status: ClaimEvalStatus,
    pub supported: bool,
    pub required_checks: Vec<String>,
    pub observed_checks: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_observations: Vec<String>,
    pub reason: String,
}

// ---------------------------------------------------------------------------
// Per-Candidate Check Accounting
// ---------------------------------------------------------------------------

/// Accounting record for a single check or rerun against an exact candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckAccountingItem {
    pub name: String,
    pub kind: String,
    pub required: bool,
    pub status: String,
    pub reason: String,
}

/// Per-candidate accounting of required, attempted, completed, skipped, and unavailable checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidateCheckAccounting {
    pub candidate_manifest_sha256: String,
    pub baseline_ref: Option<String>,
    pub baseline_resolved_sha: Option<String>,
    pub required: Vec<String>,
    pub attempted: Vec<String>,
    pub completed: Vec<String>,
    pub passed: Vec<String>,
    pub failed: Vec<String>,
    pub skipped: Vec<CheckAccountingItem>,
    pub unavailable: Vec<CheckAccountingItem>,
    pub entries: Vec<CheckAccountingItem>,
}

// ---------------------------------------------------------------------------
// Verification Evidence & Per-Run Provenance
// ---------------------------------------------------------------------------

/// Non-sensitive file identity entry inside a [`CandidateManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileIdentityRecord {
    pub path: String,
    pub kind: String,
    pub category: String,
    pub size_bytes: Option<u64>,
    pub dev: Option<u64>,
    pub ino: Option<u64>,
    pub mtime_secs: Option<i64>,
    pub mtime_nanos: Option<u32>,
    pub content_sha256: Option<String>,
    pub redacted: bool,
}

/// Non-sensitive digest reference for a workspace or baseline file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileDigestRef {
    pub path: String,
    pub content_sha256: String,
    pub size_bytes: u64,
    pub source: String,
}

/// Explicit record of an input that could not be observed or bound.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnavailableInput {
    pub input: String,
    pub category: String,
    pub reason: String,
}

/// Exact manifest of candidate workspace paths and file identities.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidateManifest {
    pub manifest_version: u32,
    pub manifest_sha256: String,
    pub file_count: usize,
    pub files: Vec<FileIdentityRecord>,
    pub excluded_dirs: Vec<String>,
    pub redacted_secret_paths: Vec<String>,
    pub unreadable_or_omitted: Vec<UnavailableInput>,
}

/// Exact baseline identity bound to the verification run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineIdentity {
    pub requested_base_ref: Option<String>,
    pub effective_base_rev: Option<String>,
    pub head_sha: Option<String>,
    pub diff_source: String,
    pub diff_sha256: String,
    pub baseline_available: bool,
    pub unavailable_reason: Option<String>,
}

/// Bound digest of current and baseline test file content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestContentEvidence {
    pub test_files: Vec<FileDigestRef>,
    pub test_content_sha256: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub baseline_test_files: Vec<FileDigestRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_test_content_sha256: Option<String>,
}

/// Bound expectations governing what the run was asked to verify.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpectationsEvidence {
    pub run_tests_mode: String,
    pub scope_paths: Vec<String>,
    pub pr_body_present: bool,
    pub pr_body_sha256: Option<String>,
    pub extracted_claims: Vec<String>,
    pub approved_test_diff_sha256: Option<String>,
    pub approved_test_diff_matched: bool,
    pub test_config_files: Vec<FileDigestRef>,
    pub expectations_sha256: String,
}

/// Recorded toolchain executable identity and version (never raw host path).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolVersionRecord {
    pub tool: String,
    pub available: bool,
    pub version: Option<String>,
    pub binary_basename: Option<String>,
    pub binary_sha256: Option<String>,
    pub binary_path_sha256: Option<String>,
    pub unavailable_reason: Option<String>,
}

/// Bound toolchain evidence across tools relevant to the run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolchainEvidence {
    pub tools: Vec<ToolVersionRecord>,
    pub toolchain_sha256: String,
}

/// Bound dependency manifests and lockfiles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencyEvidence {
    pub manifests_and_lockfiles: Vec<FileDigestRef>,
    pub fully_locked: bool,
    pub resolved_dependencies_sha256: String,
}

/// Bound non-secret test fixtures and data files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FixturesEvidence {
    pub fixture_files: Vec<FileDigestRef>,
    pub fixtures_sha256: String,
}

/// Non-sensitive environment summary (zero secrets, zero raw host paths).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvironmentEvidence {
    pub os: String,
    pub arch: String,
    pub env_mode: String,
    pub present_keys: Vec<String>,
    pub safe_values: BTreeMap<String, String>,
    pub value_digests: BTreeMap<String, String>,
    pub environment_sha256: String,
}

/// Bound isolation policy under which checks ran.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IsolationPolicyEvidence {
    pub sandbox_requested: bool,
    pub sandbox_enforced: bool,
    pub sandbox_backend: String,
    pub allow_writes: bool,
    pub allow_network: bool,
    pub decoy_secret_files_masked: usize,
    pub isolation_policy_sha256: String,
}

/// Identity of the observer producing the verification record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObserverEvidence {
    pub observer_kind: String,
    pub observer_version: String,
    pub schema_version: u32,
    pub non_conformance_note: String,
}

/// Wall-clock and monotonic duration timing evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimingEvidence {
    pub started_at: String,
    pub finished_at: String,
    pub duration_ms: u64,
}

/// Coverage scope and explicit unavailable-input documentation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageEvidence {
    pub coverage_scope: String,
    pub covered_paths_count: usize,
    pub excluded_dirs: Vec<String>,
    pub redacted_secret_files_count: usize,
    pub dependency_boundary_known: bool,
    pub unavailable_inputs: Vec<UnavailableInput>,
}

/// Sanitized command invocation bound to an individual rerun.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandEvidence {
    pub program: String,
    pub args: Vec<String>,
    pub cwd_rel: String,
    pub timeout_secs: u64,
    pub command_sha256: String,
}

/// Observed output digests and build/test artifacts for an individual rerun.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedOutputEvidence {
    pub exit_code: Option<i32>,
    pub stdout_bytes: usize,
    pub stdout_sha256: Option<String>,
    pub stderr_bytes: usize,
    pub stderr_sha256: Option<String>,
    pub timed_out: bool,
    pub tripwire_hits: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub generated_artifacts: Vec<FileDigestRef>,
}

/// Validity state for an individual rerun or an overall verification report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationValidity {
    Valid,
    StaticOnlyUnverified,
    IncompleteObservation,
    InvalidatedTreeChanged,
}

/// Detailed provenance record attached to each [`RerunResult`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RerunEvidence {
    pub role: String,
    pub pre_run_manifest_sha256: String,
    pub post_run_manifest_sha256: String,
    pub tree_changed_during_run: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub drifted_paths: Vec<String>,
    pub validity: VerificationValidity,
    pub command: CommandEvidence,
    pub runner: ToolVersionRecord,
    pub test_content: TestContentEvidence,
    pub resolved_dependencies_sha256: String,
    pub fixtures_sha256: String,
    pub observed_outputs: ObservedOutputEvidence,
    pub environment: EnvironmentEvidence,
    pub isolation_policy: IsolationPolicyEvidence,
    pub observer: ObserverEvidence,
    pub timing: TimingEvidence,
    pub unavailable_inputs: Vec<UnavailableInput>,
}

/// Complete verification provenance record attached to [`VerificationReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationEvidence {
    pub pre_run_manifest_sha256: String,
    pub post_run_manifest_sha256: String,
    pub tree_changed_during_run: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub drifted_paths: Vec<String>,
    pub certifies_post_run_state: bool,
    pub validity: VerificationValidity,
    pub input_fingerprint_sha256: String,
    pub candidate_manifest: CandidateManifest,
    pub baseline: BaselineIdentity,
    pub test_content: TestContentEvidence,
    pub expectations: ExpectationsEvidence,
    pub toolchain: ToolchainEvidence,
    pub resolved_dependencies: DependencyEvidence,
    pub fixtures: FixturesEvidence,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub observed_build_outputs: Vec<FileDigestRef>,
    pub environment: EnvironmentEvidence,
    pub isolation_policy: IsolationPolicyEvidence,
    pub observer: ObserverEvidence,
    pub timing: TimingEvidence,
    pub coverage: CoverageEvidence,
}

// ---------------------------------------------------------------------------
// Input-Change Invalidation Types
// ---------------------------------------------------------------------------

/// A single input dimension that changed between a prior verification record and current state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputChangeRecord {
    pub dimension: String,
    pub prior_digest: String,
    pub current_digest: String,
    pub detail: String,
}

/// Result of checking whether a previously recorded [`VerificationReport`] remains valid.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvalidationCheckResult {
    pub prior_record_valid: bool,
    pub is_historical_evidence: bool,
    pub prior_candidate_manifest_sha256: String,
    pub current_candidate_manifest_sha256: String,
    pub dependency_boundary_known: bool,
    pub invalidation_widened: bool,
    pub changed_inputs: Vec<InputChangeRecord>,
    pub invalidated_checks: Vec<String>,
    pub invalidated_reruns: Vec<String>,
    pub invalidated_claims: Vec<String>,
    pub valid_remaining_checks: Vec<String>,
    pub reason: String,
}

// ---------------------------------------------------------------------------
// Hashing & Formatting Helpers
// ---------------------------------------------------------------------------

pub(crate) fn sha256_bytes_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub(crate) fn sha256_str_hex(s: &str) -> String {
    sha256_bytes_hex(s.as_bytes())
}

pub(crate) fn is_test_rerun_entry(rerun: &RerunResult) -> bool {
    !matches!(rerun.tool.as_str(), "ruff" | "ruff (baseline)")
}

fn is_dependency_manifest_file(rel: &str) -> bool {
    let lower = rel.replace('\\', "/").to_ascii_lowercase();
    let name = lower.rsplit('/').next().unwrap_or(&lower);
    matches!(
        name,
        "cargo.toml"
            | "cargo.lock"
            | "pyproject.toml"
            | "setup.py"
            | "setup.cfg"
            | "uv.lock"
            | "poetry.lock"
            | "pdm.lock"
            | "pipfile"
            | "pipfile.lock"
            | "package.json"
            | "package-lock.json"
            | "pnpm-lock.yaml"
            | "yarn.lock"
            | "go.mod"
            | "go.sum"
    ) || (name.starts_with("requirements") && name.ends_with(".txt"))
}

fn is_lockfile(rel: &str) -> bool {
    let lower = rel.replace('\\', "/").to_ascii_lowercase();
    let name = lower.rsplit('/').next().unwrap_or(&lower);
    matches!(
        name,
        "cargo.lock"
            | "uv.lock"
            | "poetry.lock"
            | "pdm.lock"
            | "pipfile.lock"
            | "package-lock.json"
            | "pnpm-lock.yaml"
            | "yarn.lock"
            | "go.sum"
    )
}

fn is_fixture_file(rel: &str) -> bool {
    let lower = rel.replace('\\', "/").to_ascii_lowercase();
    let name = lower.rsplit('/').next().unwrap_or(&lower);
    if name == "conftest.py"
        || name.ends_with(".fixture")
        || name.ends_with(".golden")
        || name.ends_with(".snap")
    {
        return true;
    }
    let in_fixture_dir = lower.starts_with("fixtures/")
        || lower.starts_with("testdata/")
        || lower.contains("/fixtures/")
        || lower.contains("/testdata/")
        || lower.starts_with("tests/data/")
        || lower.starts_with("test/data/")
        || lower.contains("/tests/data/")
        || lower.contains("/test/data/");
    if in_fixture_dir {
        return true;
    }
    let in_test_dir = lower.starts_with("tests/")
        || lower.starts_with("test/")
        || lower.contains("/tests/")
        || lower.contains("/test/");
    if in_test_dir && !is_test_file(&lower) {
        return matches!(
            Path::new(name).extension().and_then(|e| e.to_str()),
            Some("json" | "yaml" | "yml" | "toml" | "txt" | "csv" | "xml" | "sql" | "in" | "out")
        );
    }
    false
}

fn classify_file_category(rel: &str, redacted: bool) -> &'static str {
    if redacted {
        "protected_secret"
    } else if is_lockfile(rel) {
        "lockfile"
    } else if is_dependency_manifest_file(rel) {
        "manifest"
    } else if is_test_file(rel) {
        "test"
    } else if is_fixture_file(rel) {
        "fixture"
    } else if is_test_config_file(rel) {
        "config"
    } else {
        "source"
    }
}

// ---------------------------------------------------------------------------
// Candidate Manifest Capture & Tree-Drift Detection
// ---------------------------------------------------------------------------

#[cfg(unix)]
fn extract_unix_ids(meta: &fs::Metadata) -> (Option<u64>, Option<u64>, Option<i64>, Option<u32>) {
    use std::os::unix::fs::MetadataExt;
    (
        Some(meta.dev()),
        Some(meta.ino()),
        Some(meta.mtime()),
        u32::try_from(meta.mtime_nsec()).ok(),
    )
}

#[cfg(not(unix))]
fn extract_unix_ids(_meta: &fs::Metadata) -> (Option<u64>, Option<u64>, Option<i64>, Option<u32>) {
    (None, None, None, None)
}

/// Capture an exact, non-sensitive manifest of all covered paths and file identities in `workspace_root`.
pub fn capture_candidate_manifest(workspace_root: &Path) -> CandidateManifest {
    let canon_root =
        fs::canonicalize(workspace_root).unwrap_or_else(|_| workspace_root.to_path_buf());
    let mut files: Vec<FileIdentityRecord> = Vec::new();
    let mut excluded_dirs: BTreeSet<String> = BTreeSet::new();
    let mut redacted_secret_paths: BTreeSet<String> = BTreeSet::new();
    let mut unreadable_or_omitted: Vec<UnavailableInput> = Vec::new();

    walk_manifest_dir(
        workspace_root,
        &canon_root,
        workspace_root,
        0,
        &mut files,
        &mut excluded_dirs,
        &mut redacted_secret_paths,
        &mut unreadable_or_omitted,
    );

    files.sort_by(|a, b| a.path.cmp(&b.path));
    unreadable_or_omitted.sort_by(|a, b| a.input.cmp(&b.input));

    let mut hasher = Sha256::new();
    hasher.update(b"cc-manifest-v1\n");
    for f in &files {
        hasher.update(f.path.as_bytes());
        hasher.update(b"\0");
        hasher.update(f.kind.as_bytes());
        hasher.update(b"\0");
        if f.redacted {
            hasher.update(b"REDACTED");
        } else if let Some(ref digest) = f.content_sha256 {
            hasher.update(digest.as_bytes());
        } else {
            hasher.update(b"UNAVAILABLE");
        }
        hasher.update(b"\n");
    }
    for u in &unreadable_or_omitted {
        hasher.update(b"UNAVAIL:");
        hasher.update(u.input.as_bytes());
        hasher.update(b"\0");
        hasher.update(u.category.as_bytes());
        hasher.update(b"\n");
    }
    let manifest_sha256 = sha256_bytes_hex(&hasher.finalize());

    CandidateManifest {
        manifest_version: EVIDENCE_SCHEMA_VERSION,
        manifest_sha256,
        file_count: files.len(),
        files,
        excluded_dirs: excluded_dirs.into_iter().collect(),
        redacted_secret_paths: redacted_secret_paths.into_iter().collect(),
        unreadable_or_omitted,
    }
}

#[allow(clippy::too_many_arguments)]
fn walk_manifest_dir(
    root: &Path,
    canon_root: &Path,
    dir: &Path,
    depth: usize,
    files: &mut Vec<FileIdentityRecord>,
    excluded_dirs: &mut BTreeSet<String>,
    redacted_secret_paths: &mut BTreeSet<String>,
    unreadable_or_omitted: &mut Vec<UnavailableInput>,
) {
    if depth > MAX_MANIFEST_WALK_DEPTH {
        let rel = dir
            .strip_prefix(root)
            .unwrap_or(dir)
            .to_string_lossy()
            .replace('\\', "/");
        unreadable_or_omitted.push(UnavailableInput {
            input: rel,
            category: "depth_limit".to_string(),
            reason: format!("directory exceeded max manifest walk depth ({MAX_MANIFEST_WALK_DEPTH})"),
        });
        return;
    }

    let entries = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(err) => {
            let rel = dir
                .strip_prefix(root)
                .unwrap_or(dir)
                .to_string_lossy()
                .replace('\\', "/");
            unreadable_or_omitted.push(UnavailableInput {
                input: if rel.is_empty() { ".".to_string() } else { rel },
                category: "unreadable_directory".to_string(),
                reason: format!("directory could not be read: {}", err.kind()),
            });
            return;
        }
    };

    let mut paths: Vec<PathBuf> = Vec::new();
    for entry in entries {
        match entry {
            Ok(e) => paths.push(e.path()),
            Err(err) => {
                unreadable_or_omitted.push(UnavailableInput {
                    input: dir
                        .strip_prefix(root)
                        .unwrap_or(dir)
                        .to_string_lossy()
                        .replace('\\', "/"),
                    category: "unreadable_entry".to_string(),
                    reason: format!("directory entry could not be read: {}", err.kind()),
                });
            }
        }
    }
    paths.sort();

    for path in paths {
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();

        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(err) => {
                unreadable_or_omitted.push(UnavailableInput {
                    input: rel,
                    category: "unreadable_metadata".to_string(),
                    reason: format!("metadata unavailable: {}", err.kind()),
                });
                continue;
            }
        };

        let ft = meta.file_type();
        if ft.is_dir() {
            if MANIFEST_EXCLUDED_DIRS.contains(&name.as_str()) {
                excluded_dirs.insert(rel);
                continue;
            }
            if cc_core::PROTECTED_DIR_NAMES.contains(&name.to_ascii_lowercase().as_str()) {
                redacted_secret_paths.insert(rel);
                continue;
            }
            walk_manifest_dir(
                root,
                canon_root,
                &path,
                depth + 1,
                files,
                excluded_dirs,
                redacted_secret_paths,
                unreadable_or_omitted,
            );
            continue;
        }

        let (dev, ino, mtime_secs, mtime_nanos) = extract_unix_ids(&meta);

        if ft.is_symlink() {
            match fs::canonicalize(&path) {
                Ok(target) if target.starts_with(canon_root) && target.is_file() => {
                    let target_name = target
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    let is_secret = cc_core::is_protected_secret_filename(&name)
                        || (!target_name.is_empty()
                            && cc_core::is_protected_secret_filename(&target_name))
                        || cc_core::is_protected_path(&target, canon_root);
                    if is_secret {
                        redacted_secret_paths.insert(rel.clone());
                        files.push(FileIdentityRecord {
                            path: rel,
                            kind: "protected_secret".to_string(),
                            category: "protected_secret".to_string(),
                            size_bytes: None,
                            dev,
                            ino,
                            mtime_secs,
                            mtime_nanos,
                            content_sha256: None,
                            redacted: true,
                        });
                    } else {
                        let content_sha256 = hash_file_bounded(&target).ok().flatten();
                        if content_sha256.is_none() {
                            unreadable_or_omitted.push(UnavailableInput {
                                input: rel.clone(),
                                category: "unreadable_or_oversized_file".to_string(),
                                reason: "symlink target could not be hashed within size limit"
                                    .to_string(),
                            });
                        }
                        let category = classify_file_category(&rel, false).to_string();
                        files.push(FileIdentityRecord {
                            path: rel,
                            kind: "symlink".to_string(),
                            category,
                            size_bytes: fs::metadata(&target).ok().map(|m| m.len()),
                            dev,
                            ino,
                            mtime_secs,
                            mtime_nanos,
                            content_sha256,
                            redacted: false,
                        });
                    }
                }
                _ => {
                    unreadable_or_omitted.push(UnavailableInput {
                        input: rel,
                        category: "symlink_outside_or_broken".to_string(),
                        reason: "symlink target is outside workspace root, non-file, or broken"
                            .to_string(),
                    });
                }
            }
            continue;
        }

        if !ft.is_file() {
            unreadable_or_omitted.push(UnavailableInput {
                input: rel,
                category: "special_file".to_string(),
                reason: "non-regular filesystem entry omitted from content hashing".to_string(),
            });
            continue;
        }

        let is_secret = cc_core::is_protected_secret_filename(&name)
            || cc_core::is_protected_path(&path, canon_root);
        if is_secret {
            redacted_secret_paths.insert(rel.clone());
            files.push(FileIdentityRecord {
                path: rel,
                kind: "protected_secret".to_string(),
                category: "protected_secret".to_string(),
                size_bytes: None,
                dev,
                ino,
                mtime_secs,
                mtime_nanos,
                content_sha256: None,
                redacted: true,
            });
            continue;
        }

        if meta.len() > MAX_MANIFEST_FILE_BYTES {
            unreadable_or_omitted.push(UnavailableInput {
                input: rel.clone(),
                category: "oversized_file".to_string(),
                reason: format!(
                    "file size {} exceeds manifest hash limit ({MAX_MANIFEST_FILE_BYTES} bytes)",
                    meta.len()
                ),
            });
            let category = classify_file_category(&rel, false).to_string();
            files.push(FileIdentityRecord {
                path: rel,
                kind: "file".to_string(),
                category,
                size_bytes: Some(meta.len()),
                dev,
                ino,
                mtime_secs,
                mtime_nanos,
                content_sha256: None,
                redacted: false,
            });
            continue;
        }

        match hash_file_bounded(&path) {
            Ok(Some(digest)) => {
                let category = classify_file_category(&rel, false).to_string();
                files.push(FileIdentityRecord {
                    path: rel,
                    kind: "file".to_string(),
                    category,
                    size_bytes: Some(meta.len()),
                    dev,
                    ino,
                    mtime_secs,
                    mtime_nanos,
                    content_sha256: Some(digest),
                    redacted: false,
                });
            }
            Ok(None) => {
                unreadable_or_omitted.push(UnavailableInput {
                    input: rel.clone(),
                    category: "oversized_file".to_string(),
                    reason: "file grew beyond manifest hash limit during read".to_string(),
                });
            }
            Err(err) => {
                unreadable_or_omitted.push(UnavailableInput {
                    input: rel.clone(),
                    category: "unreadable_file".to_string(),
                    reason: format!("file could not be read: {}", err.kind()),
                });
                let category = classify_file_category(&rel, false).to_string();
                files.push(FileIdentityRecord {
                    path: rel,
                    kind: "file".to_string(),
                    category,
                    size_bytes: Some(meta.len()),
                    dev,
                    ino,
                    mtime_secs,
                    mtime_nanos,
                    content_sha256: None,
                    redacted: false,
                });
            }
        }
    }
}

fn hash_file_bounded(path: &Path) -> std::io::Result<Option<String>> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut total: u64 = 0;
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > MAX_MANIFEST_FILE_BYTES {
            return Ok(None);
        }
        hasher.update(&buf[..n]);
    }
    Ok(Some(sha256_bytes_hex(&hasher.finalize())))
}

/// Compare two candidate manifests captured before and after a run.
///
/// Returns `(drifted_paths, generated_lockfiles)`. When `allow_new_cargo_lock` is `true`,
/// a `Cargo.lock` that did not exist before a `cargo` run and appeared next to an existing
/// `Cargo.toml` is recorded in `generated_lockfiles` instead of external tree drift; modifying
/// an *existing* `Cargo.lock` or mutating any other file always counts as tree drift.
pub fn detect_tree_drift(
    before: &CandidateManifest,
    after: &CandidateManifest,
    allow_new_cargo_lock: bool,
) -> (Vec<String>, Vec<FileDigestRef>) {
    let before_map: BTreeMap<&str, &FileIdentityRecord> =
        before.files.iter().map(|f| (f.path.as_str(), f)).collect();
    let after_map: BTreeMap<&str, &FileIdentityRecord> =
        after.files.iter().map(|f| (f.path.as_str(), f)).collect();

    let mut drifted: BTreeSet<String> = BTreeSet::new();
    let mut generated_lockfiles: Vec<FileDigestRef> = Vec::new();

    for (path, b_rec) in &before_map {
        match after_map.get(path) {
            None => {
                drifted.insert((*path).to_string());
            }
            Some(a_rec) => {
                if b_rec.kind != a_rec.kind
                    || b_rec.content_sha256 != a_rec.content_sha256
                    || b_rec.redacted != a_rec.redacted
                {
                    drifted.insert((*path).to_string());
                }
            }
        }
    }

    for (path, a_rec) in &after_map {
        if before_map.contains_key(path) {
            continue;
        }
        let is_new_cargo_lock = allow_new_cargo_lock
            && (*path == "Cargo.lock" || path.ends_with("/Cargo.lock"))
            && {
                let toml_path = if *path == "Cargo.lock" {
                    "Cargo.toml".to_string()
                } else {
                    format!("{}/Cargo.toml", path.trim_end_matches("/Cargo.lock"))
                };
                before_map.contains_key(toml_path.as_str())
            };
        if is_new_cargo_lock {
            if let Some(ref digest) = a_rec.content_sha256 {
                generated_lockfiles.push(FileDigestRef {
                    path: (*path).to_string(),
                    content_sha256: digest.clone(),
                    size_bytes: a_rec.size_bytes.unwrap_or(0),
                    source: "cargo_generated_lockfile".to_string(),
                });
            }
        } else {
            drifted.insert((*path).to_string());
        }
    }

    let before_unav: BTreeSet<&str> = before
        .unreadable_or_omitted
        .iter()
        .map(|u| u.input.as_str())
        .collect();
    let after_unav: BTreeSet<&str> = after
        .unreadable_or_omitted
        .iter()
        .map(|u| u.input.as_str())
        .collect();
    for p in before_unav.symmetric_difference(&after_unav) {
        drifted.insert((*p).to_string());
    }

    (drifted.into_iter().collect(), generated_lockfiles)
}

// ---------------------------------------------------------------------------
// Component Evidence Builders
// ---------------------------------------------------------------------------

pub(crate) fn compute_diff_sha256(diff: &ParsedDiff) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"cc-diff-v1\n");
    if let Some(ref b) = diff.base_ref {
        hasher.update(b.as_bytes());
    }
    hasher.update(b"\0");
    hasher.update(diff.raw_diff.as_bytes());
    hasher.update(b"\0");
    for f in &diff.files {
        hasher.update(f.display_path().as_bytes());
        hasher.update(b"\n");
    }
    sha256_bytes_hex(&hasher.finalize())
}

pub(crate) fn build_baseline_identity(
    workspace_root: &Path,
    options: &VerifyOptions,
    diff: &ParsedDiff,
) -> BaselineIdentity {
    let diff_sha256 = compute_diff_sha256(diff);
    if options.diff_override.is_some() {
        return BaselineIdentity {
            requested_base_ref: options.base_ref.clone(),
            effective_base_rev: None,
            head_sha: current_git_head_or_empty_tree(workspace_root),
            diff_source: "diff_override".to_string(),
            diff_sha256,
            baseline_available: false,
            unavailable_reason: Some(
                "pre-parsed diff override supplied without live git baseline tree verification"
                    .to_string(),
            ),
        };
    }

    let head_sha = current_git_head_or_empty_tree(workspace_root);
    let base_rev = extract_base_rev(options.base_ref.as_deref());
    let resolved = resolve_git_rev_sha(workspace_root, &base_rev);
    let baseline_available = resolved.is_some()
        || (base_rev != GIT_EMPTY_TREE_SHA && git_rev_exists(workspace_root, &base_rev));
    let unavailable_reason = if baseline_available {
        None
    } else if head_sha.is_none() {
        Some("workspace is not inside a git work tree".to_string())
    } else if base_rev == GIT_EMPTY_TREE_SHA {
        Some("repository HEAD is unborn (empty tree baseline)".to_string())
    } else {
        Some(format!("baseline revision `{base_rev}` could not be resolved"))
    };

    BaselineIdentity {
        requested_base_ref: options.base_ref.clone(),
        effective_base_rev: resolved.or(if baseline_available {
            Some(base_rev)
        } else {
            None
        }),
        head_sha,
        diff_source: "git_diff".to_string(),
        diff_sha256,
        baseline_available,
        unavailable_reason,
    }
}

fn resolve_git_rev_sha(workspace_root: &Path, rev: &str) -> Option<String> {
    let trimmed = rev.trim();
    if trimmed.is_empty() || trimmed.starts_with('-') {
        return None;
    }
    if trimmed == GIT_EMPTY_TREE_SHA {
        return Some(GIT_EMPTY_TREE_SHA.to_string());
    }
    let out = crate::diff::run_git(workspace_root, &["rev-parse", "--verify", "--quiet", trimmed])
        .ok()?;
    if out.status.success() {
        let sha = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !sha.is_empty() {
            return Some(sha);
        }
    }
    None
}

pub(crate) fn extract_test_content_evidence(
    manifest: &CandidateManifest,
    baseline_test_files: Vec<FileDigestRef>,
) -> TestContentEvidence {
    let test_files: Vec<FileDigestRef> = manifest
        .files
        .iter()
        .filter(|f| !f.redacted && f.category == "test")
        .filter_map(|f| {
            f.content_sha256.as_ref().map(|sha| FileDigestRef {
                path: f.path.clone(),
                content_sha256: sha.clone(),
                size_bytes: f.size_bytes.unwrap_or(0),
                source: "candidate_workspace".to_string(),
            })
        })
        .collect();

    let test_content_sha256 = digest_file_refs("cc-tests-v1", &test_files);
    let baseline_test_content_sha256 = if baseline_test_files.is_empty() {
        None
    } else {
        Some(digest_file_refs("cc-baseline-tests-v1", &baseline_test_files))
    };

    TestContentEvidence {
        test_files,
        test_content_sha256,
        baseline_test_files,
        baseline_test_content_sha256,
    }
}

pub(crate) fn extract_dependency_evidence(manifest: &CandidateManifest) -> DependencyEvidence {
    let manifests_and_lockfiles: Vec<FileDigestRef> = manifest
        .files
        .iter()
        .filter(|f| !f.redacted && matches!(f.category.as_str(), "manifest" | "lockfile"))
        .filter_map(|f| {
            f.content_sha256.as_ref().map(|sha| FileDigestRef {
                path: f.path.clone(),
                content_sha256: sha.clone(),
                size_bytes: f.size_bytes.unwrap_or(0),
                source: f.category.clone(),
            })
        })
        .collect();
    let fully_locked = manifests_and_lockfiles
        .iter()
        .any(|f| f.source == "lockfile");
    let resolved_dependencies_sha256 = digest_file_refs("cc-deps-v1", &manifests_and_lockfiles);
    DependencyEvidence {
        manifests_and_lockfiles,
        fully_locked,
        resolved_dependencies_sha256,
    }
}

pub(crate) fn extract_fixtures_evidence(manifest: &CandidateManifest) -> FixturesEvidence {
    let fixture_files: Vec<FileDigestRef> = manifest
        .files
        .iter()
        .filter(|f| !f.redacted && f.category == "fixture")
        .filter_map(|f| {
            f.content_sha256.as_ref().map(|sha| FileDigestRef {
                path: f.path.clone(),
                content_sha256: sha.clone(),
                size_bytes: f.size_bytes.unwrap_or(0),
                source: "candidate_workspace".to_string(),
            })
        })
        .collect();
    let fixtures_sha256 = digest_file_refs("cc-fixtures-v1", &fixture_files);
    FixturesEvidence {
        fixture_files,
        fixtures_sha256,
    }
}

pub(crate) fn extract_pr_claim_ids(pr_body: Option<&str>) -> Vec<String> {
    let Some(body) = pr_body.map(str::trim).filter(|s| !s.is_empty()) else {
        return Vec::new();
    };
    let lower = body.to_ascii_lowercase();
    let mut ids = Vec::new();
    if [
        "all tests pass",
        "tests pass",
        "tests passing",
        "tests passed",
        "0 failures",
        "zero failures",
        "pytest passed",
        "cargo test passed",
        "100% pass",
        "ci green",
        "all checks pass",
    ]
    .iter()
    .any(|p| lower.contains(*p))
    {
        ids.push("tests_pass".to_string());
    }
    if ["ruff clean", "lint clean", "no lint errors", "linter passes"]
        .iter()
        .any(|p| lower.contains(*p))
    {
        ids.push("lint_clean".to_string());
    }
    if [
        "no test changes",
        "didn't touch tests",
        "did not touch tests",
        "tests untouched",
    ]
    .iter()
    .any(|p| lower.contains(*p))
    {
        ids.push("no_test_changes".to_string());
    }
    if [
        "no new dependencies",
        "no new deps",
        "no dependency changes",
        "no dependencies added",
    ]
    .iter()
    .any(|p| lower.contains(*p))
    {
        ids.push("no_new_deps".to_string());
    }
    if ["docs only", "docs-only", "documentation only"]
        .iter()
        .any(|p| lower.contains(*p))
    {
        ids.push("docs_only".to_string());
    }
    ids
}

pub(crate) fn build_expectations_evidence(
    manifest: &CandidateManifest,
    options: &VerifyOptions,
    test_content: &TestContentEvidence,
    approved_test_sha: Option<(&str, bool)>,
) -> ExpectationsEvidence {
    let mode_str = match options.effective_run_tests_mode() {
        RunTestsMode::Always => "always",
        RunTestsMode::Auto => "auto",
        RunTestsMode::Never => "never",
    }
    .to_string();
    let pr_body_trimmed = options
        .pr_body
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let pr_body_present = pr_body_trimmed.is_some();
    let pr_body_sha256 = pr_body_trimmed.map(sha256_str_hex);
    let extracted_claims = extract_pr_claim_ids(pr_body_trimmed);
    let test_config_files: Vec<FileDigestRef> = manifest
        .files
        .iter()
        .filter(|f| !f.redacted && is_test_config_file(&f.path))
        .filter_map(|f| {
            f.content_sha256.as_ref().map(|sha| FileDigestRef {
                path: f.path.clone(),
                content_sha256: sha.clone(),
                size_bytes: f.size_bytes.unwrap_or(0),
                source: "test_config".to_string(),
            })
        })
        .collect();

    let (approved_sha, approved_matched) = match approved_test_sha {
        Some((sha, matched)) => (Some(sha.to_string()), matched),
        None => (None, false),
    };

    let mut hasher = Sha256::new();
    hasher.update(b"cc-expectations-v1\n");
    hasher.update(mode_str.as_bytes());
    hasher.update(b"\n");
    hasher.update(test_content.test_content_sha256.as_bytes());
    hasher.update(b"\n");
    for s in &options.scope_paths {
        hasher.update(s.as_bytes());
        hasher.update(b"\0");
    }
    if let Some(ref psha) = pr_body_sha256 {
        hasher.update(psha.as_bytes());
    }
    hasher.update(b"\n");
    if let Some(ref asha) = approved_sha {
        hasher.update(asha.as_bytes());
        hasher.update(if approved_matched { b":1" } else { b":0" });
    }
    hasher.update(b"\n");
    for cf in &test_config_files {
        hasher.update(cf.path.as_bytes());
        hasher.update(b"=");
        hasher.update(cf.content_sha256.as_bytes());
        hasher.update(b"\n");
    }
    let expectations_sha256 = sha256_bytes_hex(&hasher.finalize());

    ExpectationsEvidence {
        run_tests_mode: mode_str,
        scope_paths: options.scope_paths.clone(),
        pr_body_present,
        pr_body_sha256,
        extracted_claims,
        approved_test_diff_sha256: approved_sha,
        approved_test_diff_matched: approved_matched,
        test_config_files,
        expectations_sha256,
    }
}

fn digest_file_refs(tag: &str, refs: &[FileDigestRef]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(tag.as_bytes());
    hasher.update(b"\n");
    for r in refs {
        hasher.update(r.path.as_bytes());
        hasher.update(b"\0");
        hasher.update(r.content_sha256.as_bytes());
        hasher.update(b"\n");
    }
    sha256_bytes_hex(&hasher.finalize())
}

// ---------------------------------------------------------------------------
// Toolchain, Environment, Isolation & Observer Collectors
// ---------------------------------------------------------------------------

type ToolProbeCacheKey = (PathBuf, u64, i64, u32);
type ToolProbeCacheVal = (Option<String>, Option<String>);
type ToolProbeCache = Mutex<HashMap<ToolProbeCacheKey, ToolProbeCacheVal>>;

fn tool_probe_cache() -> &'static ToolProbeCache {
    static CACHE: OnceLock<ToolProbeCache> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Probe a trusted external tool binary (`--version` + binary SHA-256) without leaking host paths.
pub(crate) fn probe_tool_version(
    tool: &str,
    workspace_root: &Path,
    scrubbed_env: Option<&HashMap<String, String>>,
) -> ToolVersionRecord {
    let policy = match cc_core::WorkspacePolicy::new(workspace_root.to_path_buf()) {
        Ok(p) => p,
        Err(err) => {
            return ToolVersionRecord {
                tool: tool.to_string(),
                available: false,
                version: None,
                binary_basename: None,
                binary_sha256: None,
                binary_path_sha256: None,
                unavailable_reason: Some(format!("workspace policy error: {err}")),
            };
        }
    };
    let bin = match cc_core::resolve_trusted_command_binary(tool, &policy) {
        Ok(b) => b,
        Err(err) => {
            return ToolVersionRecord {
                tool: tool.to_string(),
                available: false,
                version: None,
                binary_basename: None,
                binary_sha256: None,
                binary_path_sha256: None,
                unavailable_reason: Some(format!("trusted binary unavailable: {err}")),
            };
        }
    };

    let canon = fs::canonicalize(&bin).unwrap_or_else(|_| bin.clone());
    let basename = canon
        .file_name()
        .map(|n| n.to_string_lossy().into_owned());
    let path_sha = Some(sha256_str_hex(&canon.to_string_lossy()));

    let cache_key = fs::metadata(&canon).ok().map(|m| {
        let (_, _, ms, mn) = extract_unix_ids(&m);
        (canon.clone(), m.len(), ms.unwrap_or(0), mn.unwrap_or(0))
    });

    if let Some(ref key) = cache_key {
        if let Ok(guard) = tool_probe_cache().lock() {
            if let Some((ver, bin_sha)) = guard.get(key) {
                return ToolVersionRecord {
                    tool: tool.to_string(),
                    available: true,
                    version: ver.clone(),
                    binary_basename: basename,
                    binary_sha256: bin_sha.clone(),
                    binary_path_sha256: path_sha,
                    unavailable_reason: None,
                };
            }
        }
    }

    let bin_sha = hash_file_bounded(&canon).ok().flatten();
    let version = probe_version_string(&canon, scrubbed_env);

    if let Some(key) = cache_key {
        if let Ok(mut guard) = tool_probe_cache().lock() {
            guard.insert(key, (version.clone(), bin_sha.clone()));
        }
    }

    ToolVersionRecord {
        tool: tool.to_string(),
        available: true,
        version,
        binary_basename: basename,
        binary_sha256: bin_sha,
        binary_path_sha256: path_sha,
        unavailable_reason: None,
    }
}

fn probe_version_string(
    bin: &Path,
    scrubbed_env: Option<&HashMap<String, String>>,
) -> Option<String> {
    let mut cmd = Command::new(bin);
    cmd.arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(env) = scrubbed_env {
        cmd.env_clear().envs(env);
    }
    let mut child = cmd.spawn().ok()?;
    let start = Instant::now();
    let timeout = Duration::from_secs(3);
    loop {
        if let Ok(Some(_)) = child.try_wait() {
            break;
        }
        if start.elapsed() >= timeout {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let out = child.wait_with_output().ok()?;
    let combined = if !out.stdout.is_empty() {
        String::from_utf8_lossy(&out.stdout).into_owned()
    } else {
        String::from_utf8_lossy(&out.stderr).into_owned()
    };
    let line = combined.lines().find(|l| !l.trim().is_empty())?.trim();
    // Strip any host path segment that some tools append in parentheses.
    let clean = sanitize_host_paths_in_text(line);
    Some(clean.chars().take(120).collect())
}

pub(crate) fn sanitize_host_paths_in_text(text: &str) -> String {
    let mut out = text.to_string();
    for env_key in ["HOME", "USERPROFILE"] {
        if let Ok(home) = std::env::var(env_key) {
            if !home.is_empty() {
                out = out.replace(&home, "<home>");
            }
        }
    }
    out
}

pub(crate) fn build_toolchain_evidence(
    workspace_root: &Path,
    manifest: &CandidateManifest,
    reruns: &[RerunResult],
    scrubbed_env: Option<&HashMap<String, String>>,
) -> ToolchainEvidence {
    let mut tool_names: BTreeSet<&str> = BTreeSet::new();
    tool_names.insert("git");
    let has_py = manifest.files.iter().any(|f| {
        f.path.ends_with(".py")
            || f.path.ends_with("pyproject.toml")
            || f.path.ends_with("pytest.ini")
            || f.path.ends_with("requirements.txt")
    });
    let has_rs = manifest
        .files
        .iter()
        .any(|f| f.path.ends_with("Cargo.toml") || f.path.ends_with(".rs"));
    if has_py {
        tool_names.insert("python3");
        tool_names.insert("pytest");
        tool_names.insert("ruff");
    }
    if has_rs {
        tool_names.insert("cargo");
        tool_names.insert("rustc");
    }
    for r in reruns {
        let base = r.tool.strip_suffix(" (baseline)").unwrap_or(&r.tool);
        match base {
            "pytest" => {
                tool_names.insert("pytest");
                tool_names.insert("python3");
            }
            "ruff" => {
                tool_names.insert("ruff");
            }
            "cargo" => {
                tool_names.insert("cargo");
                tool_names.insert("rustc");
            }
            _ => {}
        }
    }

    let tools: Vec<ToolVersionRecord> = tool_names
        .into_iter()
        .map(|t| probe_tool_version(t, workspace_root, scrubbed_env))
        .collect();

    let mut hasher = Sha256::new();
    hasher.update(b"cc-toolchain-v1\n");
    for t in &tools {
        hasher.update(t.tool.as_bytes());
        hasher.update(b"=");
        hasher.update(if t.available { b"1" } else { b"0" });
        hasher.update(b":");
        if let Some(ref v) = t.version {
            hasher.update(v.as_bytes());
        }
        hasher.update(b":");
        if let Some(ref s) = t.binary_sha256 {
            hasher.update(s.as_bytes());
        }
        hasher.update(b"\n");
    }
    let toolchain_sha256 = sha256_bytes_hex(&hasher.finalize());

    ToolchainEvidence {
        tools,
        toolchain_sha256,
    }
}

pub(crate) fn build_environment_evidence(env: &HashMap<String, String>) -> EnvironmentEvidence {
    let mut present_keys: Vec<String> = env.keys().cloned().collect();
    present_keys.sort();

    let mut safe_values = BTreeMap::new();
    let mut value_digests = BTreeMap::new();
    for key in &present_keys {
        if SAFE_SCALAR_ENV_KEYS.contains(&key.as_str()) {
            if let Some(val) = env.get(key) {
                safe_values.insert(key.clone(), sanitize_host_paths_in_text(val));
            }
        } else if DIGESTED_ENV_KEYS.contains(&key.as_str()) {
            if let Some(val) = env.get(key) {
                value_digests.insert(key.clone(), sha256_str_hex(val));
            }
        } else if EPHEMERAL_ENV_KEYS.contains(&key.as_str()) {
            value_digests.insert(key.clone(), "ephemeral_sandbox".to_string());
        }
    }

    let os = std::env::consts::OS.to_string();
    let arch = std::env::consts::ARCH.to_string();

    let mut hasher = Sha256::new();
    hasher.update(b"cc-env-v1\n");
    hasher.update(os.as_bytes());
    hasher.update(b"\0");
    hasher.update(arch.as_bytes());
    hasher.update(b"\n");
    for (k, v) in &safe_values {
        hasher.update(k.as_bytes());
        hasher.update(b"=");
        hasher.update(v.as_bytes());
        hasher.update(b"\n");
    }
    for (k, v) in &value_digests {
        if v == "ephemeral_sandbox" {
            continue;
        }
        hasher.update(k.as_bytes());
        hasher.update(b"#");
        hasher.update(v.as_bytes());
        hasher.update(b"\n");
    }
    let environment_sha256 = sha256_bytes_hex(&hasher.finalize());

    EnvironmentEvidence {
        os,
        arch,
        env_mode: "scrubbed_allowlist".to_string(),
        present_keys,
        safe_values,
        value_digests,
        environment_sha256,
    }
}

pub(crate) fn build_isolation_policy_evidence(
    sandbox_requested: bool,
    sandbox_enforced: bool,
    sandbox_backend: &str,
    allow_writes: bool,
    allow_network: bool,
    decoy_secret_files_masked: usize,
) -> IsolationPolicyEvidence {
    let payload = format!(
        "cc-iso-v1|req={sandbox_requested}|enf={sandbox_enforced}|backend={sandbox_backend}|rw={allow_writes}|net={allow_network}"
    );
    IsolationPolicyEvidence {
        sandbox_requested,
        sandbox_enforced,
        sandbox_backend: sandbox_backend.to_string(),
        allow_writes,
        allow_network,
        decoy_secret_files_masked,
        isolation_policy_sha256: sha256_str_hex(&payload),
    }
}

pub(crate) fn build_observer_evidence(observer_kind: Option<&str>) -> ObserverEvidence {
    ObserverEvidence {
        observer_kind: observer_kind.unwrap_or("cc_verify_engine").to_string(),
        observer_version: env!("CARGO_PKG_VERSION").to_string(),
        schema_version: EVIDENCE_SCHEMA_VERSION,
        non_conformance_note: NON_CONFORMANCE_NOTE.to_string(),
    }
}

pub(crate) fn build_command_evidence(
    program: &str,
    args: &[String],
    workspace_root: &Path,
    run_cwd: &Path,
    baseline_root: Option<&Path>,
    timeout_secs: u64,
) -> CommandEvidence {
    let canon_ws =
        fs::canonicalize(workspace_root).unwrap_or_else(|_| workspace_root.to_path_buf());
    let ws_raw = workspace_root.to_string_lossy().into_owned();
    let ws_canon = canon_ws.to_string_lossy().into_owned();
    let base_raw = baseline_root.map(|p| p.to_string_lossy().into_owned());
    let base_canon = baseline_root
        .map(|p| fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf()))
        .map(|p| p.to_string_lossy().into_owned());

    let sanitized_args: Vec<String> = args
        .iter()
        .map(|arg| {
            let mut s = arg.clone();
            if let Some(ref bc) = base_canon {
                s = s.replace(bc, "<baseline_copy>");
            }
            if let Some(ref br) = base_raw {
                s = s.replace(br, "<baseline_copy>");
            }
            s = s.replace(&ws_canon, "<workspace>");
            s = s.replace(&ws_raw, "<workspace>");
            sanitize_host_paths_in_text(&s)
        })
        .collect();

    let cwd_rel = if let Some(br) = baseline_root {
        let rel = run_cwd
            .strip_prefix(br)
            .ok()
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_default();
        if rel.is_empty() {
            "<baseline_copy>".to_string()
        } else {
            format!("<baseline_copy>/{rel}")
        }
    } else {
        let rel = run_cwd
            .strip_prefix(workspace_root)
            .or_else(|_| run_cwd.strip_prefix(&canon_ws))
            .ok()
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_default();
        if rel.is_empty() {
            ".".to_string()
        } else {
            rel
        }
    };

    let mut hasher = Sha256::new();
    hasher.update(b"cc-cmd-v1\n");
    hasher.update(program.as_bytes());
    hasher.update(b"\0");
    hasher.update(cwd_rel.as_bytes());
    hasher.update(b"\0");
    for a in &sanitized_args {
        hasher.update(a.as_bytes());
        hasher.update(b"\0");
    }
    let command_sha256 = sha256_bytes_hex(&hasher.finalize());

    CommandEvidence {
        program: program.to_string(),
        args: sanitized_args,
        cwd_rel,
        timeout_secs,
        command_sha256,
    }
}

// ---------------------------------------------------------------------------
// Per-Candidate Check Accounting & Five-Answer Claim Evaluation
// ---------------------------------------------------------------------------

/// Build per-candidate accounting of required, attempted, completed, skipped, and unavailable checks.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_check_accounting(
    manifest_sha256: &str,
    baseline: &BaselineIdentity,
    options: &VerifyOptions,
    deep_check_mode: &str,
    checks: &[CheckResult],
    reruns: &[RerunResult],
    tree_changed_during_run: bool,
    drifted_paths: &[String],
) -> CandidateCheckAccounting {
    let mut required = Vec::new();
    let mut attempted = Vec::new();
    let mut completed = Vec::new();
    let mut passed = Vec::new();
    let mut failed = Vec::new();
    let mut skipped = Vec::new();
    let mut unavailable = Vec::new();
    let mut entries = Vec::new();

    for check in checks {
        if check.id == CheckId::IndependentRerun {
            if check.status == CheckStatus::Skipped {
                let reason = if deep_check_mode == "auto_skipped" {
                    "auto_skipped: no existing tests or test settings changed".to_string()
                } else {
                    "static-only mode (run_tests_mode=never / --no-tests)".to_string()
                };
                let item = CheckAccountingItem {
                    name: check.id.as_str().to_string(),
                    kind: "test_rerun".to_string(),
                    required: false,
                    status: "skipped".to_string(),
                    reason,
                };
                skipped.push(item.clone());
                entries.push(item);
            }
            continue;
        }

        let name = check.id.as_str().to_string();
        required.push(name.clone());
        attempted.push(name.clone());
        if tree_changed_during_run {
            let item = CheckAccountingItem {
                name: name.clone(),
                kind: "static_check".to_string(),
                required: true,
                status: "invalidated".to_string(),
                reason: format!(
                    "workspace tree changed during verification: {}",
                    drifted_paths.join(", ")
                ),
            };
            unavailable.push(item.clone());
            entries.push(item);
        } else {
            completed.push(name.clone());
            let st = match check.status {
                CheckStatus::Fail => {
                    failed.push(name.clone());
                    "failed"
                }
                CheckStatus::Warn | CheckStatus::Pass | CheckStatus::Skipped => {
                    passed.push(name.clone());
                    "passed"
                }
            };
            entries.push(CheckAccountingItem {
                name,
                kind: "static_check".to_string(),
                required: true,
                status: st.to_string(),
                reason: check.summary.clone(),
            });
        }
    }

    let mode = options.effective_run_tests_mode();
    if (mode == RunTestsMode::Never || deep_check_mode == "auto_skipped")
        && !skipped.iter().any(|s| s.name == "independent_rerun")
    {
        let reason = if deep_check_mode == "auto_skipped" {
            "auto_skipped: no existing tests or test settings changed".to_string()
        } else {
            "static-only mode (run_tests_mode=never / --no-tests)".to_string()
        };
        let item = CheckAccountingItem {
            name: "independent_rerun".to_string(),
            kind: "test_rerun".to_string(),
            required: false,
            status: "skipped".to_string(),
            reason,
        };
        skipped.push(item.clone());
        entries.push(item);
    }

    for rerun in reruns {
        let name = rerun.tool.clone();
        let kind = if name.ends_with(" (baseline)") || name == "baseline" {
            "baseline_rerun"
        } else if name == "ruff" {
            "lint_rerun"
        } else if matches!(name.as_str(), "node" | "go" | "verify") {
            "runner_detection"
        } else {
            "test_rerun"
        }
        .to_string();

        let rerun_drifted = tree_changed_during_run
            || rerun
                .evidence
                .as_ref()
                .is_some_and(|ev| ev.tree_changed_during_run);

        match rerun.status {
            RerunStatus::Skipped => {
                let item = CheckAccountingItem {
                    name,
                    kind,
                    required: false,
                    status: "skipped".to_string(),
                    reason: rerun.summary.clone(),
                };
                skipped.push(item.clone());
                entries.push(item);
            }
            RerunStatus::Unsupported => {
                required.push(name.clone());
                let item = CheckAccountingItem {
                    name,
                    kind,
                    required: true,
                    status: "unsupported".to_string(),
                    reason: rerun.summary.clone(),
                };
                unavailable.push(item.clone());
                entries.push(item);
            }
            RerunStatus::Blocked => {
                required.push(name.clone());
                let item = CheckAccountingItem {
                    name,
                    kind,
                    required: true,
                    status: "blocked".to_string(),
                    reason: rerun.summary.clone(),
                };
                unavailable.push(item.clone());
                entries.push(item);
            }
            RerunStatus::Incomplete => {
                required.push(name.clone());
                attempted.push(name.clone());
                let item = CheckAccountingItem {
                    name,
                    kind,
                    required: true,
                    status: "incomplete".to_string(),
                    reason: rerun.summary.clone(),
                };
                unavailable.push(item.clone());
                entries.push(item);
            }
            RerunStatus::Passed => {
                required.push(name.clone());
                attempted.push(name.clone());
                if rerun_drifted {
                    let item = CheckAccountingItem {
                        name,
                        kind,
                        required: true,
                        status: "invalidated".to_string(),
                        reason: format!(
                            "rerun invalidated because workspace tree changed during execution: {}",
                            drifted_paths.join(", ")
                        ),
                    };
                    unavailable.push(item.clone());
                    entries.push(item);
                } else {
                    completed.push(name.clone());
                    passed.push(name.clone());
                    entries.push(CheckAccountingItem {
                        name,
                        kind,
                        required: true,
                        status: "passed".to_string(),
                        reason: rerun.summary.clone(),
                    });
                }
            }
            RerunStatus::Failed => {
                required.push(name.clone());
                attempted.push(name.clone());
                if rerun_drifted {
                    let item = CheckAccountingItem {
                        name,
                        kind,
                        required: true,
                        status: "invalidated".to_string(),
                        reason: format!(
                            "rerun invalidated because workspace tree changed during execution: {}",
                            drifted_paths.join(", ")
                        ),
                    };
                    unavailable.push(item.clone());
                    entries.push(item);
                } else {
                    completed.push(name.clone());
                    failed.push(name.clone());
                    entries.push(CheckAccountingItem {
                        name,
                        kind,
                        required: true,
                        status: "failed".to_string(),
                        reason: rerun.summary.clone(),
                    });
                }
            }
        }
    }

    CandidateCheckAccounting {
        candidate_manifest_sha256: manifest_sha256.to_string(),
        baseline_ref: baseline.requested_base_ref.clone(),
        baseline_resolved_sha: baseline.effective_base_rev.clone(),
        required,
        attempted,
        completed,
        passed,
        failed,
        skipped,
        unavailable,
        entries,
    }
}

/// Evaluate individual claims and the five separate answers from individual check/rerun results.
#[allow(clippy::too_many_arguments)]
pub(crate) fn evaluate_claims_and_answers(
    options: &VerifyOptions,
    deep_check_mode: &str,
    checks: &[CheckResult],
    reruns: &[RerunResult],
    accounting: &CandidateCheckAccounting,
    manifest_sha256: &str,
    modified_existing_tests_count: usize,
    has_modified_py_files: bool,
    tree_changed_during_run: bool,
    drifted_paths: &[String],
) -> (VerificationClaims, Vec<ClaimEvaluation>) {
    let static_checks_failed: Vec<String> = checks
        .iter()
        .filter(|c| c.id != CheckId::IndependentRerun && c.status == CheckStatus::Fail)
        .map(|c| c.id.as_str().to_string())
        .collect();
    let static_checks_names: Vec<String> = checks
        .iter()
        .filter(|c| c.id != CheckId::IndependentRerun)
        .map(|c| c.id.as_str().to_string())
        .collect();

    let test_reruns: Vec<&RerunResult> = reruns.iter().filter(|r| is_test_rerun_entry(r)).collect();
    let passed_test_reruns: Vec<String> = test_reruns
        .iter()
        .filter(|r| r.status == RerunStatus::Passed)
        .map(|r| r.tool.clone())
        .collect();
    let failed_test_reruns: Vec<String> = test_reruns
        .iter()
        .filter(|r| r.status == RerunStatus::Failed)
        .map(|r| r.tool.clone())
        .collect();
    let unavailable_test_reruns: Vec<String> = test_reruns
        .iter()
        .filter(|r| {
            matches!(
                r.status,
                RerunStatus::Unsupported | RerunStatus::Blocked | RerunStatus::Incomplete
            )
        })
        .map(|r| format!("{}:{}", r.tool, r.status.as_str()))
        .collect();

    let baseline_reruns: Vec<&RerunResult> = reruns
        .iter()
        .filter(|r| r.tool.ends_with(" (baseline)") || r.tool == "baseline")
        .collect();

    let has_approved_baseline_failure = checks
        .iter()
        .flat_map(|c| c.findings.iter())
        .any(|f| f.rule == "original_tests_approved");

    let has_critical_fake_green = checks
        .iter()
        .filter(|c| c.id == CheckId::FakeGreen)
        .flat_map(|c| c.findings.iter())
        .any(|f| f.severity == Severity::Critical);

    let is_static_only =
        options.effective_run_tests_mode() == RunTestsMode::Never || deep_check_mode == "auto_skipped";

    let mut evaluations = Vec::new();

    // 1. Built-in: static_checks_clean
    let static_eval = if tree_changed_during_run {
        ClaimEvaluation {
            claim_id: "static_checks_clean".to_string(),
            source: "built_in".to_string(),
            claim_text: "Static verification checks found no critical issues".to_string(),
            status: ClaimEvalStatus::Invalidated,
            supported: false,
            required_checks: static_checks_names.clone(),
            observed_checks: static_checks_names.clone(),
            missing_observations: vec![format!(
                "tree_changed_during_run: {}",
                drifted_paths.join(", ")
            )],
            reason: "Workspace tree changed during verification; static results cannot certify the later state.".to_string(),
        }
    } else if !static_checks_failed.is_empty() {
        ClaimEvaluation {
            claim_id: "static_checks_clean".to_string(),
            source: "built_in".to_string(),
            claim_text: "Static verification checks found no critical issues".to_string(),
            status: ClaimEvalStatus::Refuted,
            supported: false,
            required_checks: static_checks_names.clone(),
            observed_checks: static_checks_names.clone(),
            missing_observations: Vec::new(),
            reason: format!(
                "Static check(s) failed: {}",
                static_checks_failed.join(", ")
            ),
        }
    } else {
        ClaimEvaluation {
            claim_id: "static_checks_clean".to_string(),
            source: "built_in".to_string(),
            claim_text: "Static verification checks found no critical issues".to_string(),
            status: ClaimEvalStatus::Supported,
            supported: true,
            required_checks: static_checks_names.clone(),
            observed_checks: static_checks_names.clone(),
            missing_observations: Vec::new(),
            reason: "All 5 static checks completed with zero critical findings.".to_string(),
        }
    };
    evaluations.push(static_eval);

    // 2. Built-in: tests_passed
    let tests_eval = if tree_changed_during_run {
        ClaimEvaluation {
            claim_id: "tests_passed".to_string(),
            source: "built_in".to_string(),
            claim_text: "Independent project tests executed and passed".to_string(),
            status: ClaimEvalStatus::Invalidated,
            supported: false,
            required_checks: vec!["independent_rerun:test_execution".to_string()],
            observed_checks: passed_test_reruns.clone(),
            missing_observations: vec![format!(
                "tree_changed_during_run: {}",
                drifted_paths.join(", ")
            )],
            reason: "Workspace tree changed during test execution; results cannot certify the post-run candidate.".to_string(),
        }
    } else if !failed_test_reruns.is_empty() {
        ClaimEvaluation {
            claim_id: "tests_passed".to_string(),
            source: "built_in".to_string(),
            claim_text: "Independent project tests executed and passed".to_string(),
            status: ClaimEvalStatus::Refuted,
            supported: false,
            required_checks: vec!["independent_rerun:test_execution".to_string()],
            observed_checks: test_reruns.iter().map(|r| r.tool.clone()).collect(),
            missing_observations: Vec::new(),
            reason: format!("Test rerun(s) failed: {}", failed_test_reruns.join(", ")),
        }
    } else if !unavailable_test_reruns.is_empty() {
        ClaimEvaluation {
            claim_id: "tests_passed".to_string(),
            source: "built_in".to_string(),
            claim_text: "Independent project tests executed and passed".to_string(),
            status: ClaimEvalStatus::BlockedMissingObservation,
            supported: false,
            required_checks: vec!["independent_rerun:test_execution".to_string()],
            observed_checks: passed_test_reruns.clone(),
            missing_observations: unavailable_test_reruns.clone(),
            reason: format!(
                "Required test observation unavailable: {}",
                unavailable_test_reruns.join(", ")
            ),
        }
    } else if is_static_only || passed_test_reruns.is_empty() {
        let missing = if deep_check_mode == "auto_skipped" {
            "independent_rerun:auto_skipped"
        } else if options.effective_run_tests_mode() == RunTestsMode::Never {
            "independent_rerun:static_only_no_tests"
        } else {
            "independent_rerun:no_test_runner_passed"
        };
        ClaimEvaluation {
            claim_id: "tests_passed".to_string(),
            source: "built_in".to_string(),
            claim_text: "Independent project tests executed and passed".to_string(),
            status: ClaimEvalStatus::BlockedMissingObservation,
            supported: false,
            required_checks: vec!["independent_rerun:test_execution".to_string()],
            observed_checks: Vec::new(),
            missing_observations: vec![missing.to_string()],
            reason: format!("No test suite executed to verify runtime behavior ({deep_check_mode})."),
        }
    } else {
        ClaimEvaluation {
            claim_id: "tests_passed".to_string(),
            source: "built_in".to_string(),
            claim_text: "Independent project tests executed and passed".to_string(),
            status: ClaimEvalStatus::Supported,
            supported: true,
            required_checks: passed_test_reruns.clone(),
            observed_checks: passed_test_reruns.clone(),
            missing_observations: Vec::new(),
            reason: format!(
                "Independent test rerun(s) passed against exact candidate: {}",
                passed_test_reruns.join(", ")
            ),
        }
    };
    evaluations.push(tests_eval);

    // 3. Built-in: original_baseline_tests_passed (when existing tests were modified)
    if modified_existing_tests_count > 0 {
        let baseline_eval = if tree_changed_during_run {
            ClaimEvaluation {
                claim_id: "original_baseline_tests_passed".to_string(),
                source: "built_in".to_string(),
                claim_text: "Original baseline tests still pass against the modified code"
                    .to_string(),
                status: ClaimEvalStatus::Invalidated,
                supported: false,
                required_checks: vec!["baseline_test_rerun".to_string()],
                observed_checks: baseline_reruns.iter().map(|r| r.tool.clone()).collect(),
                missing_observations: vec![format!(
                    "tree_changed_during_run: {}",
                    drifted_paths.join(", ")
                )],
                reason: "Workspace tree changed during baseline verification.".to_string(),
            }
        } else if baseline_reruns
            .iter()
            .any(|r| r.status == RerunStatus::Failed)
        {
            let suffix = if has_approved_baseline_failure {
                " (separate human test-change approval recorded; original baseline tests still failed)"
            } else {
                ""
            };
            ClaimEvaluation {
                claim_id: "original_baseline_tests_passed".to_string(),
                source: "built_in".to_string(),
                claim_text: "Original baseline tests still pass against the modified code"
                    .to_string(),
                status: ClaimEvalStatus::Refuted,
                supported: false,
                required_checks: vec!["baseline_test_rerun".to_string()],
                observed_checks: baseline_reruns.iter().map(|r| r.tool.clone()).collect(),
                missing_observations: Vec::new(),
                reason: format!("Original baseline test rerun failed{suffix}."),
            }
        } else if !baseline_reruns.is_empty()
            && baseline_reruns
                .iter()
                .all(|r| r.status == RerunStatus::Passed)
        {
            ClaimEvaluation {
                claim_id: "original_baseline_tests_passed".to_string(),
                source: "built_in".to_string(),
                claim_text: "Original baseline tests still pass against the modified code"
                    .to_string(),
                status: ClaimEvalStatus::Supported,
                supported: true,
                required_checks: baseline_reruns.iter().map(|r| r.tool.clone()).collect(),
                observed_checks: baseline_reruns.iter().map(|r| r.tool.clone()).collect(),
                missing_observations: Vec::new(),
                reason: "Original baseline tests passed against the new code.".to_string(),
            }
        } else {
            ClaimEvaluation {
                claim_id: "original_baseline_tests_passed".to_string(),
                source: "built_in".to_string(),
                claim_text: "Original baseline tests still pass against the modified code"
                    .to_string(),
                status: ClaimEvalStatus::BlockedMissingObservation,
                supported: false,
                required_checks: vec!["baseline_test_rerun".to_string()],
                observed_checks: Vec::new(),
                missing_observations: vec!["baseline_test_rerun".to_string()],
                reason: "Original baseline tests were not executed or did not complete."
                    .to_string(),
            }
        };
        evaluations.push(baseline_eval);
    }

    // 4. Built-in: lint_clean
    let ruff_rerun = reruns.iter().find(|r| r.tool == "ruff");
    let lint_eval = if tree_changed_during_run {
        ClaimEvaluation {
            claim_id: "lint_clean".to_string(),
            source: "built_in".to_string(),
            claim_text: "Modified Python files passed new-lint checks".to_string(),
            status: ClaimEvalStatus::Invalidated,
            supported: false,
            required_checks: vec!["ruff".to_string()],
            observed_checks: ruff_rerun.map(|r| vec![r.tool.clone()]).unwrap_or_default(),
            missing_observations: vec![format!(
                "tree_changed_during_run: {}",
                drifted_paths.join(", ")
            )],
            reason: "Workspace tree changed during verification.".to_string(),
        }
    } else if let Some(ruff) = ruff_rerun {
        match ruff.status {
            RerunStatus::Passed => ClaimEvaluation {
                claim_id: "lint_clean".to_string(),
                source: "built_in".to_string(),
                claim_text: "Modified Python files passed new-lint checks".to_string(),
                status: ClaimEvalStatus::Supported,
                supported: true,
                required_checks: vec!["ruff".to_string()],
                observed_checks: vec!["ruff".to_string()],
                missing_observations: Vec::new(),
                reason: ruff.summary.clone(),
            },
            RerunStatus::Failed => ClaimEvaluation {
                claim_id: "lint_clean".to_string(),
                source: "built_in".to_string(),
                claim_text: "Modified Python files passed new-lint checks".to_string(),
                status: ClaimEvalStatus::Refuted,
                supported: false,
                required_checks: vec!["ruff".to_string()],
                observed_checks: vec!["ruff".to_string()],
                missing_observations: Vec::new(),
                reason: ruff.summary.clone(),
            },
            RerunStatus::Skipped => ClaimEvaluation {
                claim_id: "lint_clean".to_string(),
                source: "built_in".to_string(),
                claim_text: "Modified Python files passed new-lint checks".to_string(),
                status: ClaimEvalStatus::NotApplicable,
                supported: false,
                required_checks: Vec::new(),
                observed_checks: Vec::new(),
                missing_observations: vec!["ruff:skipped".to_string()],
                reason: ruff.summary.clone(),
            },
            RerunStatus::Unsupported | RerunStatus::Blocked | RerunStatus::Incomplete => {
                ClaimEvaluation {
                    claim_id: "lint_clean".to_string(),
                    source: "built_in".to_string(),
                    claim_text: "Modified Python files passed new-lint checks".to_string(),
                    status: ClaimEvalStatus::BlockedMissingObservation,
                    supported: false,
                    required_checks: vec!["ruff".to_string()],
                    observed_checks: Vec::new(),
                    missing_observations: vec![format!("ruff:{}", ruff.status.as_str())],
                    reason: ruff.summary.clone(),
                }
            }
        }
    } else if has_modified_py_files {
        ClaimEvaluation {
            claim_id: "lint_clean".to_string(),
            source: "built_in".to_string(),
            claim_text: "Modified Python files passed new-lint checks".to_string(),
            status: ClaimEvalStatus::BlockedMissingObservation,
            supported: false,
            required_checks: vec!["ruff".to_string()],
            observed_checks: Vec::new(),
            missing_observations: vec!["ruff:not_executed".to_string()],
            reason: format!("Modified Python files were not linted ({deep_check_mode})."),
        }
    } else {
        ClaimEvaluation {
            claim_id: "lint_clean".to_string(),
            source: "built_in".to_string(),
            claim_text: "Modified Python files passed new-lint checks".to_string(),
            status: ClaimEvalStatus::NotApplicable,
            supported: false,
            required_checks: Vec::new(),
            observed_checks: Vec::new(),
            missing_observations: Vec::new(),
            reason: "No modified Python files in diff.".to_string(),
        }
    };
    evaluations.push(lint_eval);

    // 5. Built-in: owner_objective_met (ALWAYS blocked — automated checks cannot prove owner intent)
    evaluations.push(ClaimEvaluation {
        claim_id: "owner_objective_met".to_string(),
        source: "built_in".to_string(),
        claim_text: "Owner objective was met".to_string(),
        status: ClaimEvalStatus::BlockedMissingObservation,
        supported: false,
        required_checks: vec!["independent_owner_confirmation".to_string()],
        observed_checks: Vec::new(),
        missing_observations: vec!["independent_owner_confirmation".to_string()],
        reason: "Automated checks and stop-gate outcomes never establish whether the owner's objective was met.".to_string(),
    });

    // 6. Explicit PR-body claims evaluated strictly from individual results
    for claim_id in extract_pr_claim_ids(options.pr_body.as_deref()) {
        match claim_id.as_str() {
            "tests_pass" => {
                let eval = if tree_changed_during_run {
                    ClaimEvaluation {
                        claim_id: "pr_claim:tests_pass".to_string(),
                        source: "pr_body".to_string(),
                        claim_text: "PR claims tests pass".to_string(),
                        status: ClaimEvalStatus::Invalidated,
                        supported: false,
                        required_checks: vec!["independent_rerun:test_execution".to_string()],
                        observed_checks: passed_test_reruns.clone(),
                        missing_observations: vec![format!(
                            "tree_changed_during_run: {}",
                            drifted_paths.join(", ")
                        )],
                        reason: "Workspace tree changed during verification; claim cannot be certified.".to_string(),
                    }
                } else if !failed_test_reruns.is_empty() || has_critical_fake_green {
                    ClaimEvaluation {
                        claim_id: "pr_claim:tests_pass".to_string(),
                        source: "pr_body".to_string(),
                        claim_text: "PR claims tests pass".to_string(),
                        status: ClaimEvalStatus::Refuted,
                        supported: false,
                        required_checks: vec!["independent_rerun:test_execution".to_string()],
                        observed_checks: test_reruns.iter().map(|r| r.tool.clone()).collect(),
                        missing_observations: Vec::new(),
                        reason: "Claim contradicted by failing test rerun or test/CI tampering."
                            .to_string(),
                    }
                } else if !unavailable_test_reruns.is_empty()
                    || is_static_only
                    || passed_test_reruns.is_empty()
                {
                    let missing = if !unavailable_test_reruns.is_empty() {
                        unavailable_test_reruns.clone()
                    } else {
                        vec![format!("independent_rerun:test_execution ({deep_check_mode})")]
                    };
                    ClaimEvaluation {
                        claim_id: "pr_claim:tests_pass".to_string(),
                        source: "pr_body".to_string(),
                        claim_text: "PR claims tests pass".to_string(),
                        status: ClaimEvalStatus::BlockedMissingObservation,
                        supported: false,
                        required_checks: vec!["independent_rerun:test_execution".to_string()],
                        observed_checks: passed_test_reruns.clone(),
                        missing_observations: missing,
                        reason: "Missing required test execution observation blocks the 'tests pass' claim even when the process exits successfully.".to_string(),
                    }
                } else {
                    ClaimEvaluation {
                        claim_id: "pr_claim:tests_pass".to_string(),
                        source: "pr_body".to_string(),
                        claim_text: "PR claims tests pass".to_string(),
                        status: ClaimEvalStatus::Supported,
                        supported: true,
                        required_checks: passed_test_reruns.clone(),
                        observed_checks: passed_test_reruns.clone(),
                        missing_observations: Vec::new(),
                        reason: "Supported by passing independent test rerun(s).".to_string(),
                    }
                };
                evaluations.push(eval);
            }
            "lint_clean" => {
                let eval = if tree_changed_during_run {
                    ClaimEvaluation {
                        claim_id: "pr_claim:lint_clean".to_string(),
                        source: "pr_body".to_string(),
                        claim_text: "PR claims lint is clean".to_string(),
                        status: ClaimEvalStatus::Invalidated,
                        supported: false,
                        required_checks: vec!["ruff".to_string()],
                        observed_checks: Vec::new(),
                        missing_observations: vec![format!(
                            "tree_changed_during_run: {}",
                            drifted_paths.join(", ")
                        )],
                        reason: "Workspace tree changed during verification.".to_string(),
                    }
                } else if let Some(ruff) = ruff_rerun {
                    match ruff.status {
                        RerunStatus::Passed => ClaimEvaluation {
                            claim_id: "pr_claim:lint_clean".to_string(),
                            source: "pr_body".to_string(),
                            claim_text: "PR claims lint is clean".to_string(),
                            status: ClaimEvalStatus::Supported,
                            supported: true,
                            required_checks: vec!["ruff".to_string()],
                            observed_checks: vec!["ruff".to_string()],
                            missing_observations: Vec::new(),
                            reason: "Supported by passing ruff rerun.".to_string(),
                        },
                        RerunStatus::Failed => ClaimEvaluation {
                            claim_id: "pr_claim:lint_clean".to_string(),
                            source: "pr_body".to_string(),
                            claim_text: "PR claims lint is clean".to_string(),
                            status: ClaimEvalStatus::Refuted,
                            supported: false,
                            required_checks: vec!["ruff".to_string()],
                            observed_checks: vec!["ruff".to_string()],
                            missing_observations: Vec::new(),
                            reason: ruff.summary.clone(),
                        },
                        other => ClaimEvaluation {
                            claim_id: "pr_claim:lint_clean".to_string(),
                            source: "pr_body".to_string(),
                            claim_text: "PR claims lint is clean".to_string(),
                            status: ClaimEvalStatus::BlockedMissingObservation,
                            supported: false,
                            required_checks: vec!["ruff".to_string()],
                            observed_checks: Vec::new(),
                            missing_observations: vec![format!("ruff:{}", other.as_str())],
                            reason: format!(
                                "Ruff did not execute to completion ({}); lint claim remains unverified.",
                                other.as_str()
                            ),
                        },
                    }
                } else {
                    ClaimEvaluation {
                        claim_id: "pr_claim:lint_clean".to_string(),
                        source: "pr_body".to_string(),
                        claim_text: "PR claims lint is clean".to_string(),
                        status: ClaimEvalStatus::BlockedMissingObservation,
                        supported: false,
                        required_checks: vec!["ruff".to_string()],
                        observed_checks: Vec::new(),
                        missing_observations: vec![format!("ruff:not_executed ({deep_check_mode})")],
                        reason: "Missing required lint observation blocks the 'lint clean' claim even when the process exits successfully.".to_string(),
                    }
                };
                evaluations.push(eval);
            }
            other => {
                let matching_rule = match other {
                    "no_test_changes" => "claim_vs_diff_tests",
                    "no_new_deps" => "claim_vs_diff_deps",
                    "docs_only" => "claim_vs_diff_docs_only",
                    _ => "",
                };
                let contradicted = !matching_rule.is_empty()
                    && checks
                        .iter()
                        .flat_map(|c| c.findings.iter())
                        .any(|f| f.rule == matching_rule);
                evaluations.push(ClaimEvaluation {
                    claim_id: format!("pr_claim:{other}"),
                    source: "pr_body".to_string(),
                    claim_text: format!("PR claims {other}"),
                    status: if tree_changed_during_run {
                        ClaimEvalStatus::Invalidated
                    } else if contradicted {
                        ClaimEvalStatus::Refuted
                    } else {
                        ClaimEvalStatus::Supported
                    },
                    supported: !tree_changed_during_run && !contradicted,
                    required_checks: vec!["static_diff".to_string()],
                    observed_checks: vec!["static_diff".to_string()],
                    missing_observations: if tree_changed_during_run {
                        vec![format!(
                            "tree_changed_during_run: {}",
                            drifted_paths.join(", ")
                        )]
                    } else {
                        Vec::new()
                    },
                    reason: if tree_changed_during_run {
                        "Workspace tree changed during verification.".to_string()
                    } else if contradicted {
                        format!("Claim contradicted by `{matching_rule}`.")
                    } else {
                        "Supported by static diff inspection.".to_string()
                    },
                });
            }
        }
    }

    // Build the five separate answers strictly from individual check & rerun observations.
    let manifest_ref = format!("candidate_manifest:{manifest_sha256}");

    let scope_label = if tree_changed_during_run {
        "invalidated_tree_changed"
    } else if options.effective_run_tests_mode() == RunTestsMode::Never {
        "static_only"
    } else if deep_check_mode == "auto_skipped" {
        "static_only_auto_skipped"
    } else if !baseline_reruns.is_empty() {
        "full_with_baseline_tests"
    } else if deep_check_mode == "auto_ran" {
        "scoped_tests"
    } else {
        "full_with_tests"
    }
    .to_string();

    let may_stop = ClaimAnswer {
        state: ClaimAnswerState::Unverified,
        scope: "standalone_verify".to_string(),
        basis: "Stop gate was not evaluated by standalone verify command.".to_string(),
        blocked_by: vec!["stop_gate_not_evaluated".to_string()],
        evidence_refs: vec![manifest_ref.clone()],
    };

    let unavailable_reasons: Vec<String> = accounting
        .unavailable
        .iter()
        .map(|u| format!("{}:{}", u.name, u.status))
        .collect();

    let requested_checks_ran = if tree_changed_during_run {
        ClaimAnswer {
            state: ClaimAnswerState::Unverified,
            scope: scope_label.clone(),
            basis: "Workspace tree changed during verification; checks did not complete against the post-run candidate.".to_string(),
            blocked_by: vec![format!(
                "tree_changed_during_run: {}",
                drifted_paths.join(", ")
            )],
            evidence_refs: vec![manifest_ref.clone()],
        }
    } else if !unavailable_reasons.is_empty() {
        ClaimAnswer {
            state: ClaimAnswerState::No,
            scope: scope_label.clone(),
            basis: format!(
                "One or more required checks were unavailable or did not complete: {}",
                unavailable_reasons.join(", ")
            ),
            blocked_by: unavailable_reasons.clone(),
            evidence_refs: vec![manifest_ref.clone()],
        }
    } else if !is_static_only && test_reruns.iter().all(|r| r.status == RerunStatus::Skipped) {
        ClaimAnswer {
            state: ClaimAnswerState::No,
            scope: scope_label.clone(),
            basis: "Deep test verification was requested, but no test suite executed.".to_string(),
            blocked_by: vec!["no_test_suite_executed".to_string()],
            evidence_refs: vec![manifest_ref.clone()],
        }
    } else {
        let skipped_note = if accounting.skipped.is_empty() {
            String::new()
        } else {
            let names: Vec<&str> = accounting.skipped.iter().map(|s| s.name.as_str()).collect();
            format!(" (skipped: {})", names.join(", "))
        };
        ClaimAnswer {
            state: ClaimAnswerState::Yes,
            scope: scope_label.clone(),
            basis: format!(
                "All {} requested check(s) for scope `{scope_label}` ran to completion{skipped_note}.",
                accounting.completed.len()
            ),
            blocked_by: Vec::new(),
            evidence_refs: vec![manifest_ref.clone()],
        }
    };

    let requested_checks_passed = if tree_changed_during_run {
        ClaimAnswer {
            state: ClaimAnswerState::Unverified,
            scope: scope_label.clone(),
            basis: "Verification invalidated because workspace tree changed during execution."
                .to_string(),
            blocked_by: vec![format!(
                "tree_changed_during_run: {}",
                drifted_paths.join(", ")
            )],
            evidence_refs: vec![manifest_ref.clone()],
        }
    } else if !accounting.failed.is_empty() {
        let approval_note = if has_approved_baseline_failure {
            " (separate human test-change approval recorded; failing check remains truthfully recorded as failed)"
        } else {
            ""
        };
        ClaimAnswer {
            state: ClaimAnswerState::No,
            scope: scope_label.clone(),
            basis: format!(
                "Completed check(s) failed: {}{approval_note}.",
                accounting.failed.join(", ")
            ),
            blocked_by: accounting.failed.clone(),
            evidence_refs: vec![manifest_ref.clone()],
        }
    } else if requested_checks_ran.state != ClaimAnswerState::Yes {
        ClaimAnswer {
            state: ClaimAnswerState::Unverified,
            scope: scope_label.clone(),
            basis: "Cannot mark requested checks passed because required checks did not run to completion.".to_string(),
            blocked_by: requested_checks_ran.blocked_by.clone(),
            evidence_refs: vec![manifest_ref.clone()],
        }
    } else {
        ClaimAnswer {
            state: ClaimAnswerState::Yes,
            scope: scope_label.clone(),
            basis: format!(
                "All {} completed check(s) for scope `{scope_label}` passed.",
                accounting.passed.len()
            ),
            blocked_by: Vec::new(),
            evidence_refs: vec![manifest_ref.clone()],
        }
    };

    let behavior_demonstrated = if tree_changed_during_run {
        ClaimAnswer {
            state: ClaimAnswerState::Unverified,
            scope: "invalidated_tree_changed".to_string(),
            basis: "A run over a changing tree cannot demonstrate behavior for the later candidate."
                .to_string(),
            blocked_by: vec![format!(
                "tree_changed_during_run: {}",
                drifted_paths.join(", ")
            )],
            evidence_refs: vec![manifest_ref.clone()],
        }
    } else if !failed_test_reruns.is_empty() {
        ClaimAnswer {
            state: ClaimAnswerState::No,
            scope: "independent_tests".to_string(),
            basis: format!(
                "Observed test failure(s) disproved expected behavior: {}.",
                failed_test_reruns.join(", ")
            ),
            blocked_by: failed_test_reruns.clone(),
            evidence_refs: vec![manifest_ref.clone()],
        }
    } else if is_static_only {
        ClaimAnswer {
            state: ClaimAnswerState::Unverified,
            scope: scope_label.clone(),
            basis: format!(
                "Static-only verification ({deep_check_mode}) skipped test execution; runtime behavior was not demonstrated."
            ),
            blocked_by: vec![format!("behavioral_tests_skipped:{deep_check_mode}")],
            evidence_refs: vec![manifest_ref.clone()],
        }
    } else if !unavailable_test_reruns.is_empty() {
        ClaimAnswer {
            state: ClaimAnswerState::Unverified,
            scope: "independent_tests".to_string(),
            basis: format!(
                "Required behavioral test runner(s) unavailable or incomplete: {}.",
                unavailable_test_reruns.join(", ")
            ),
            blocked_by: unavailable_test_reruns.clone(),
            evidence_refs: vec![manifest_ref.clone()],
        }
    } else if modified_existing_tests_count > 0
        && !baseline_reruns
            .iter()
            .any(|r| r.status == RerunStatus::Passed)
    {
        ClaimAnswer {
            state: ClaimAnswerState::Unverified,
            scope: "baseline_tests_required".to_string(),
            basis: "Existing tests were modified, but original baseline tests did not pass against the candidate.".to_string(),
            blocked_by: vec!["original_baseline_tests_unverified".to_string()],
            evidence_refs: vec![manifest_ref.clone()],
        }
    } else if has_critical_fake_green {
        ClaimAnswer {
            state: ClaimAnswerState::Unverified,
            scope: "fake_green_detected".to_string(),
            basis: "Critical test/CI tamper findings block claiming behavior was demonstrated."
                .to_string(),
            blocked_by: vec!["fake_green_critical_finding".to_string()],
            evidence_refs: vec![manifest_ref.clone()],
        }
    } else if passed_test_reruns.is_empty() {
        ClaimAnswer {
            state: ClaimAnswerState::Unverified,
            scope: "no_tests_executed".to_string(),
            basis: "No independent test suite executed and passed.".to_string(),
            blocked_by: vec!["no_passing_test_rerun".to_string()],
            evidence_refs: vec![manifest_ref.clone()],
        }
    } else {
        let mut refs = vec![manifest_ref.clone()];
        for name in &passed_test_reruns {
            refs.push(format!("rerun:{name}"));
        }
        ClaimAnswer {
            state: ClaimAnswerState::Yes,
            scope: if options.allow_unsandboxed {
                "unsandboxed_independent_tests".to_string()
            } else {
                "clean_room_independent_tests".to_string()
            },
            basis: format!(
                "Behavior demonstrated by passing independent test suite(s) ({}) against an unmutated candidate.",
                passed_test_reruns.join(", ")
            ),
            blocked_by: Vec::new(),
            evidence_refs: refs,
        }
    };

    let owner_objective_met = ClaimAnswer {
        state: ClaimAnswerState::Unverified,
        scope: "owner_confirmation_required".to_string(),
        basis: "Automated verification and stop-gate outcomes never establish whether the owner's objective was met; independent owner confirmation is required.".to_string(),
        blocked_by: vec!["missing_independent_owner_confirmation".to_string()],
        evidence_refs: vec![manifest_ref],
    };

    let claims = VerificationClaims {
        may_stop,
        requested_checks_ran,
        requested_checks_passed,
        behavior_demonstrated,
        owner_objective_met,
    };

    (claims, evaluations)
}

/// Apply stop-gate outcome to the `may_stop` answer while strictly preserving the separation of
/// the remaining four answers (a permitted stop never turns an unobserved or failed claim green).
pub(crate) fn apply_stop_gate_claims(
    report: &mut VerificationReport,
    outcome: GateOutcome,
    blocking_errors: &[String],
    unsupported_errors: &[String],
) -> VerificationClaims {
    let manifest_ref = report
        .evidence
        .as_ref()
        .map(|ev| format!("candidate_manifest:{}", ev.candidate_manifest.manifest_sha256))
        .unwrap_or_else(|| "candidate_manifest:unavailable".to_string());

    let may_stop = match outcome {
        GateOutcome::AllowClean => ClaimAnswer {
            state: ClaimAnswerState::Yes,
            scope: "stop_gate".to_string(),
            basis: if report.deep_check_mode == "never" || report.deep_check_mode == "auto_skipped"
            {
                "Stop gate permitted stop (allow_clean; static-only / skipped tests — behavioral claims remain unverified).".to_string()
            } else {
                "Stop gate permitted stop (allow_clean).".to_string()
            },
            blocked_by: Vec::new(),
            evidence_refs: vec![manifest_ref],
        },
        GateOutcome::AllowNotVerified => ClaimAnswer {
            state: ClaimAnswerState::Yes,
            scope: "stop_gate".to_string(),
            basis: "Stop gate permitted stop because no supported test runner is available (allow_not_verified); verification remains unverified and baseline was not advanced.".to_string(),
            blocked_by: unsupported_errors.to_vec(),
            evidence_refs: vec![manifest_ref],
        },
        GateOutcome::AllowRetryCapReached => ClaimAnswer {
            state: ClaimAnswerState::Yes,
            scope: "stop_gate".to_string(),
            basis: "Stop gate permitted stop because the retry cap was reached (allow_retry_cap_reached); unresolved failures remain and baseline was not advanced.".to_string(),
            blocked_by: blocking_errors.to_vec(),
            evidence_refs: vec![manifest_ref],
        },
        GateOutcome::SendBack => ClaimAnswer {
            state: ClaimAnswerState::No,
            scope: "stop_gate".to_string(),
            basis: "Stop gate blocked stop (send_back) because blocking verification errors remain."
                .to_string(),
            blocked_by: blocking_errors.to_vec(),
            evidence_refs: vec![manifest_ref],
        },
    };

    if let Some(ref mut claims) = report.claims {
        claims.may_stop = may_stop;
        return claims.clone();
    }

    let fallback = ClaimAnswer {
        state: ClaimAnswerState::Unverified,
        scope: "missing_evidence".to_string(),
        basis: "Verification evidence unavailable.".to_string(),
        blocked_by: vec!["missing_verification_evidence".to_string()],
        evidence_refs: Vec::new(),
    };
    let claims = VerificationClaims {
        may_stop,
        requested_checks_ran: fallback.clone(),
        requested_checks_passed: fallback.clone(),
        behavior_demonstrated: fallback.clone(),
        owner_objective_met: fallback,
    };
    report.claims = Some(claims.clone());
    claims
}

/// Persist the structured stop-gate decision atomically to `<workspace>/.code-companion/last_stop_decision.json`.
pub fn save_last_stop_decision(
    workspace_root: &Path,
    decision: &StopGateDecision,
) -> crate::Result<PathBuf> {
    let dir = crate::ensure_state_dir(workspace_root)?;
    let path = dir.join("last_stop_decision.json");
    let serialized = serde_json::to_string_pretty(decision)?;
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, serialized)?;
    fs::rename(&tmp, &path)?;
    Ok(path)
}

// ---------------------------------------------------------------------------
// Complete Report Evidence Builder & Input-Change Invalidation Engine
// ---------------------------------------------------------------------------

/// Build the composite input fingerprint covering all verification inputs.
#[allow(clippy::too_many_arguments)]
pub(crate) fn compute_input_fingerprint(
    manifest_sha256: &str,
    baseline: &BaselineIdentity,
    test_content: &TestContentEvidence,
    expectations: &ExpectationsEvidence,
    toolchain: &ToolchainEvidence,
    deps: &DependencyEvidence,
    fixtures: &FixturesEvidence,
    env: &EnvironmentEvidence,
    isolation: &IsolationPolicyEvidence,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"cc-input-fp-v1\n");
    hasher.update(manifest_sha256.as_bytes());
    hasher.update(b"\n");
    hasher.update(baseline.diff_sha256.as_bytes());
    hasher.update(b":");
    if let Some(ref b) = baseline.effective_base_rev {
        hasher.update(b.as_bytes());
    }
    hasher.update(b"\n");
    hasher.update(test_content.test_content_sha256.as_bytes());
    hasher.update(b"\n");
    hasher.update(expectations.expectations_sha256.as_bytes());
    hasher.update(b"\n");
    hasher.update(toolchain.toolchain_sha256.as_bytes());
    hasher.update(b"\n");
    hasher.update(deps.resolved_dependencies_sha256.as_bytes());
    hasher.update(b"\n");
    hasher.update(fixtures.fixtures_sha256.as_bytes());
    hasher.update(b"\n");
    hasher.update(env.environment_sha256.as_bytes());
    hasher.update(b"\n");
    hasher.update(isolation.isolation_policy_sha256.as_bytes());
    hasher.update(b"\n");
    sha256_bytes_hex(&hasher.finalize())
}

pub(crate) fn compute_report_isolation_policy(
    options: &VerifyOptions,
    any_sandbox_blocked: bool,
    any_sandbox_enforced: bool,
    decoy_secret_files_masked: usize,
) -> IsolationPolicyEvidence {
    let mode = options.effective_run_tests_mode();
    let sandbox_requested = !options.allow_unsandboxed;
    let (sandbox_enforced, sandbox_backend) = if mode == RunTestsMode::Never {
        (false, "not_applicable_static_only")
    } else if options.allow_unsandboxed {
        (false, "none_unsandboxed")
    } else if any_sandbox_blocked {
        (false, "blocked_unavailable")
    } else if any_sandbox_enforced || cfg!(target_os = "linux") {
        (true, "bwrap")
    } else if cfg!(target_os = "macos") {
        (true, "seatbelt")
    } else {
        (false, "blocked_unavailable")
    };
    build_isolation_policy_evidence(
        sandbox_requested,
        sandbox_enforced,
        sandbox_backend,
        mode != RunTestsMode::Never,
        options.allow_network,
        decoy_secret_files_masked,
    )
}

/// Collect current workspace verification evidence without executing test suites (used for
/// `--check-record` input-change invalidation checks).
pub fn collect_current_evidence_snapshot(
    workspace_root: &Path,
    options: &VerifyOptions,
) -> crate::Result<VerificationEvidence> {
    let started_at = Utc::now().to_rfc3339();
    let started = Instant::now();
    let diff = match &options.diff_override {
        Some(d) => d.clone(),
        None => crate::diff::collect_git_diff(workspace_root, options.base_ref.as_deref())?,
    };
    let manifest = capture_candidate_manifest(workspace_root);
    let baseline = build_baseline_identity(workspace_root, options, &diff);
    let test_content = extract_test_content_evidence(&manifest, Vec::new());
    let deps = extract_dependency_evidence(&manifest);
    let fixtures = extract_fixtures_evidence(&manifest);
    let has_modified_existing_tests = diff.files.iter().any(|f| {
        matches!(
            f.change_kind,
            crate::diff::FileChangeKind::Modified
                | crate::diff::FileChangeKind::Deleted
                | crate::diff::FileChangeKind::Renamed
        ) && f
            .old_path
            .as_deref()
            .or(f.new_path.as_deref())
            .is_some_and(is_test_file)
    });
    let approved_test_sha = if has_modified_existing_tests {
        let sha = crate::hooks::compute_test_diff_sha256(&diff);
        let approved = crate::hooks::ApprovedTestChangesManifest::load(workspace_root)
            .map(|m| m.is_approved(&sha))
            .unwrap_or(false);
        Some((sha, approved))
    } else {
        None
    };
    let expectations = build_expectations_evidence(
        &manifest,
        options,
        &test_content,
        approved_test_sha.as_ref().map(|(s, a)| (s.as_str(), *a)),
    );

    let env_map = options.scrubbed_env.clone().unwrap_or_else(|| {
        let mut e: HashMap<String, String> = cc_core::build_scrubbed_env(workspace_root)
            .into_iter()
            .collect();
        e.entry("PYTHONDONTWRITEBYTECODE".to_string())
            .or_insert_with(|| "1".to_string());
        e
    });
    let environment = build_environment_evidence(&env_map);
    let toolchain = build_toolchain_evidence(workspace_root, &manifest, &[], Some(&env_map));
    let isolation_policy = compute_report_isolation_policy(
        options,
        false,
        false,
        manifest.redacted_secret_paths.len(),
    );
    let observer = build_observer_evidence(options.observer_kind.as_deref());
    let unavailable_inputs = collect_unavailable_inputs(
        &manifest,
        &baseline,
        &deps,
        &toolchain,
        options,
        "snapshot",
        &[],
    );
    let input_fingerprint_sha256 = compute_input_fingerprint(
        &manifest.manifest_sha256,
        &baseline,
        &test_content,
        &expectations,
        &toolchain,
        &deps,
        &fixtures,
        &environment,
        &isolation_policy,
    );
    let finished_at = Utc::now().to_rfc3339();
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

    Ok(VerificationEvidence {
        pre_run_manifest_sha256: manifest.manifest_sha256.clone(),
        post_run_manifest_sha256: manifest.manifest_sha256.clone(),
        tree_changed_during_run: false,
        drifted_paths: Vec::new(),
        certifies_post_run_state: false,
        validity: VerificationValidity::IncompleteObservation,
        input_fingerprint_sha256,
        coverage: CoverageEvidence {
            coverage_scope: "snapshot_only".to_string(),
            covered_paths_count: manifest.file_count,
            excluded_dirs: manifest.excluded_dirs.clone(),
            redacted_secret_files_count: manifest.redacted_secret_paths.len(),
            dependency_boundary_known: false,
            unavailable_inputs,
        },
        candidate_manifest: manifest,
        baseline,
        test_content,
        expectations,
        toolchain,
        resolved_dependencies: deps,
        fixtures,
        observed_build_outputs: Vec::new(),
        environment,
        isolation_policy,
        observer,
        timing: TimingEvidence {
            started_at,
            finished_at,
            duration_ms,
        },
    })
}

pub(crate) fn collect_unavailable_inputs(
    manifest: &CandidateManifest,
    baseline: &BaselineIdentity,
    deps: &DependencyEvidence,
    toolchain: &ToolchainEvidence,
    options: &VerifyOptions,
    deep_check_mode: &str,
    reruns: &[RerunResult],
) -> Vec<UnavailableInput> {
    let mut out = manifest.unreadable_or_omitted.clone();
    if !baseline.baseline_available {
        out.push(UnavailableInput {
            input: "baseline_git_tree".to_string(),
            category: "baseline".to_string(),
            reason: baseline
                .unavailable_reason
                .clone()
                .unwrap_or_else(|| "baseline tree unavailable".to_string()),
        });
    }
    if !deps.fully_locked {
        out.push(UnavailableInput {
            input: "dependency_lockfile".to_string(),
            category: "resolved_dependencies".to_string(),
            reason: "no lockfile present; transitive dependency resolution is not pinned"
                .to_string(),
        });
    }
    for t in &toolchain.tools {
        if !t.available {
            out.push(UnavailableInput {
                input: format!("tool:{}", t.tool),
                category: "toolchain".to_string(),
                reason: t
                    .unavailable_reason
                    .clone()
                    .unwrap_or_else(|| "tool binary unavailable".to_string()),
            });
        }
    }
    if options.effective_run_tests_mode() == RunTestsMode::Never
        || deep_check_mode == "auto_skipped"
    {
        out.push(UnavailableInput {
            input: "behavioral_test_observation".to_string(),
            category: "execution".to_string(),
            reason: format!("deep test execution skipped ({deep_check_mode})"),
        });
    }
    for r in reruns {
        if matches!(
            r.status,
            RerunStatus::Unsupported | RerunStatus::Blocked | RerunStatus::Incomplete
        ) {
            out.push(UnavailableInput {
                input: format!("rerun:{}", r.tool),
                category: r.status.as_str().to_string(),
                reason: r.summary.clone(),
            });
        }
    }
    out.push(UnavailableInput {
        input: "independent_owner_confirmation".to_string(),
        category: "owner_intent".to_string(),
        reason: "automated verification cannot establish owner objective fulfillment".to_string(),
    });
    out
}

/// Evaluate whether a previously recorded [`VerificationReport`] is still valid against
/// `current` workspace/input evidence.
///
/// Changing any input invalidates affected results; when the dependency boundary between a
/// changed workspace input and tests is unknown, invalidation widens to ALL checks, reruns,
/// and behavioral claims. A prior run over a changing tree is always invalid.
pub fn check_prior_record_invalidation(
    prior: &VerificationReport,
    current: &VerificationEvidence,
) -> InvalidationCheckResult {
    let all_checks: Vec<String> = CheckId::ALL
        .iter()
        .map(|id| id.as_str().to_string())
        .collect();
    let all_reruns: Vec<String> = prior.reruns.iter().map(|r| r.tool.clone()).collect();
    let all_claims: Vec<String> = vec![
        "requested_checks_ran".to_string(),
        "requested_checks_passed".to_string(),
        "behavior_demonstrated".to_string(),
        "tests_passed".to_string(),
        "static_checks_clean".to_string(),
        "original_baseline_tests_passed".to_string(),
    ];

    let Some(ref prior_ev) = prior.evidence else {
        return InvalidationCheckResult {
            prior_record_valid: false,
            is_historical_evidence: true,
            prior_candidate_manifest_sha256: "missing".to_string(),
            current_candidate_manifest_sha256: current.candidate_manifest.manifest_sha256.clone(),
            dependency_boundary_known: false,
            invalidation_widened: true,
            changed_inputs: vec![InputChangeRecord {
                dimension: "verification_evidence".to_string(),
                prior_digest: "missing".to_string(),
                current_digest: current.input_fingerprint_sha256.clone(),
                detail: "prior report lacked bound VerificationEvidence".to_string(),
            }],
            invalidated_checks: all_checks,
            invalidated_reruns: all_reruns,
            invalidated_claims: all_claims,
            valid_remaining_checks: Vec::new(),
            reason: "Prior report lacks bound verification evidence; widening invalidation to all results.".to_string(),
        };
    };

    if prior_ev.tree_changed_during_run
        || prior_ev.validity == VerificationValidity::InvalidatedTreeChanged
    {
        return InvalidationCheckResult {
            prior_record_valid: false,
            is_historical_evidence: true,
            prior_candidate_manifest_sha256: prior_ev.candidate_manifest.manifest_sha256.clone(),
            current_candidate_manifest_sha256: current.candidate_manifest.manifest_sha256.clone(),
            dependency_boundary_known: false,
            invalidation_widened: true,
            changed_inputs: vec![InputChangeRecord {
                dimension: "tree_changed_during_run".to_string(),
                prior_digest: prior_ev.pre_run_manifest_sha256.clone(),
                current_digest: prior_ev.post_run_manifest_sha256.clone(),
                detail: format!(
                    "prior run observed concurrent workspace mutations: {}",
                    prior_ev.drifted_paths.join(", ")
                ),
            }],
            invalidated_checks: all_checks,
            invalidated_reruns: all_reruns,
            invalidated_claims: all_claims,
            valid_remaining_checks: Vec::new(),
            reason: "Prior run executed over a changing tree and cannot certify any candidate state.".to_string(),
        };
    }

    let mut changed_inputs: Vec<InputChangeRecord> = Vec::new();
    let mut inv_checks: BTreeSet<String> = BTreeSet::new();
    let mut inv_reruns: BTreeSet<String> = BTreeSet::new();
    let mut inv_claims: BTreeSet<String> = BTreeSet::new();
    let mut widen_all = false;

    // 1. Candidate manifest & changed paths
    let (changed_paths, _) =
        detect_tree_drift(&prior_ev.candidate_manifest, &current.candidate_manifest, false);
    if prior_ev.candidate_manifest.manifest_sha256 != current.candidate_manifest.manifest_sha256
        || !changed_paths.is_empty()
    {
        changed_inputs.push(InputChangeRecord {
            dimension: "candidate_manifest".to_string(),
            prior_digest: prior_ev.candidate_manifest.manifest_sha256.clone(),
            current_digest: current.candidate_manifest.manifest_sha256.clone(),
            detail: format!("changed workspace path(s): {}", changed_paths.join(", ")),
        });
        for r in &all_reruns {
            inv_reruns.insert(r.clone());
        }
        inv_checks.insert("independent_rerun".to_string());
        inv_claims.insert("behavior_demonstrated".to_string());
        inv_claims.insert("tests_passed".to_string());
        inv_claims.insert("requested_checks_passed".to_string());
        inv_claims.insert("requested_checks_ran".to_string());

        // Static dependency boundary between arbitrary changed files and checks/tests is unknown
        // in general -> widen invalidation whenever any file outside known pure-static categories
        // changes, or when dependency_boundary_known is false!
        if !prior_ev.coverage.dependency_boundary_known || !current.coverage.dependency_boundary_known
        {
            widen_all = true;
        }
    }

    // 2. Baseline identity
    if prior_ev.baseline.effective_base_rev != current.baseline.effective_base_rev
        || prior_ev.baseline.diff_sha256 != current.baseline.diff_sha256
    {
        changed_inputs.push(InputChangeRecord {
            dimension: "baseline".to_string(),
            prior_digest: format!(
                "{}:{}",
                prior_ev.baseline.effective_base_rev.as_deref().unwrap_or("none"),
                &prior_ev.baseline.diff_sha256[..12.min(prior_ev.baseline.diff_sha256.len())]
            ),
            current_digest: format!(
                "{}:{}",
                current.baseline.effective_base_rev.as_deref().unwrap_or("none"),
                &current.baseline.diff_sha256[..12.min(current.baseline.diff_sha256.len())]
            ),
            detail: "baseline revision or diff changed".to_string(),
        });
        for c in &all_checks {
            inv_checks.insert(c.clone());
        }
        for r in &all_reruns {
            inv_reruns.insert(r.clone());
        }
        inv_claims.insert("static_checks_clean".to_string());
        inv_claims.insert("original_baseline_tests_passed".to_string());
        inv_claims.insert("requested_checks_passed".to_string());
    }

    // 3. Test content
    if prior_ev.test_content.test_content_sha256 != current.test_content.test_content_sha256 {
        changed_inputs.push(InputChangeRecord {
            dimension: "test_content".to_string(),
            prior_digest: prior_ev.test_content.test_content_sha256.clone(),
            current_digest: current.test_content.test_content_sha256.clone(),
            detail: "test file content changed".to_string(),
        });
        inv_checks.insert("fake_green".to_string());
        inv_checks.insert("independent_rerun".to_string());
        for r in &all_reruns {
            inv_reruns.insert(r.clone());
        }
        inv_claims.insert("tests_passed".to_string());
        inv_claims.insert("behavior_demonstrated".to_string());
        inv_claims.insert("original_baseline_tests_passed".to_string());
    }

    // 4. Expectations (test config, PR claims, scope, mode, approvals)
    if prior_ev.expectations.expectations_sha256 != current.expectations.expectations_sha256 {
        changed_inputs.push(InputChangeRecord {
            dimension: "expectations".to_string(),
            prior_digest: prior_ev.expectations.expectations_sha256.clone(),
            current_digest: current.expectations.expectations_sha256.clone(),
            detail: "verification expectations, mode, scope, test config, or PR claims changed"
                .to_string(),
        });
        inv_checks.insert("independent_rerun".to_string());
        inv_checks.insert("scope_creep".to_string());
        inv_claims.insert("requested_checks_ran".to_string());
        inv_claims.insert("requested_checks_passed".to_string());
        inv_claims.insert("behavior_demonstrated".to_string());
    }

    // 5. Resolved dependencies / manifests / lockfiles
    if prior_ev.resolved_dependencies.resolved_dependencies_sha256
        != current.resolved_dependencies.resolved_dependencies_sha256
    {
        changed_inputs.push(InputChangeRecord {
            dimension: "resolved_dependencies".to_string(),
            prior_digest: prior_ev
                .resolved_dependencies
                .resolved_dependencies_sha256
                .clone(),
            current_digest: current
                .resolved_dependencies
                .resolved_dependencies_sha256
                .clone(),
            detail: "dependency manifest or lockfile changed".to_string(),
        });
        inv_checks.insert("new_dependencies".to_string());
        inv_checks.insert("phantom_imports".to_string());
        inv_checks.insert("independent_rerun".to_string());
        for r in &all_reruns {
            inv_reruns.insert(r.clone());
        }
        inv_claims.insert("tests_passed".to_string());
        inv_claims.insert("behavior_demonstrated".to_string());
    }

    // 6. Fixtures
    if prior_ev.fixtures.fixtures_sha256 != current.fixtures.fixtures_sha256 {
        changed_inputs.push(InputChangeRecord {
            dimension: "fixtures".to_string(),
            prior_digest: prior_ev.fixtures.fixtures_sha256.clone(),
            current_digest: current.fixtures.fixtures_sha256.clone(),
            detail: "test fixture file(s) changed".to_string(),
        });
        inv_checks.insert("independent_rerun".to_string());
        for r in &all_reruns {
            inv_reruns.insert(r.clone());
        }
        inv_claims.insert("tests_passed".to_string());
        inv_claims.insert("behavior_demonstrated".to_string());
    }

    // 7. Toolchain
    if prior_ev.toolchain.toolchain_sha256 != current.toolchain.toolchain_sha256 {
        changed_inputs.push(InputChangeRecord {
            dimension: "toolchain".to_string(),
            prior_digest: prior_ev.toolchain.toolchain_sha256.clone(),
            current_digest: current.toolchain.toolchain_sha256.clone(),
            detail: "runner or compiler toolchain changed".to_string(),
        });
        inv_checks.insert("independent_rerun".to_string());
        for r in &all_reruns {
            inv_reruns.insert(r.clone());
        }
        inv_claims.insert("tests_passed".to_string());
        inv_claims.insert("behavior_demonstrated".to_string());
    }

    // 8. Relevant non-sensitive environment
    if prior_ev.environment.environment_sha256 != current.environment.environment_sha256 {
        changed_inputs.push(InputChangeRecord {
            dimension: "environment".to_string(),
            prior_digest: prior_ev.environment.environment_sha256.clone(),
            current_digest: current.environment.environment_sha256.clone(),
            detail: "relevant non-sensitive execution environment changed".to_string(),
        });
        inv_checks.insert("independent_rerun".to_string());
        for r in &all_reruns {
            inv_reruns.insert(r.clone());
        }
        inv_claims.insert("tests_passed".to_string());
        inv_claims.insert("behavior_demonstrated".to_string());
    }

    // 9. Isolation policy
    if prior_ev.isolation_policy.isolation_policy_sha256
        != current.isolation_policy.isolation_policy_sha256
    {
        changed_inputs.push(InputChangeRecord {
            dimension: "isolation_policy".to_string(),
            prior_digest: prior_ev.isolation_policy.isolation_policy_sha256.clone(),
            current_digest: current.isolation_policy.isolation_policy_sha256.clone(),
            detail: "sandbox or network isolation policy changed".to_string(),
        });
        inv_checks.insert("independent_rerun".to_string());
        for r in &all_reruns {
            inv_reruns.insert(r.clone());
        }
        inv_claims.insert("tests_passed".to_string());
        inv_claims.insert("behavior_demonstrated".to_string());
    }

    if widen_all {
        for c in &all_checks {
            inv_checks.insert(c.clone());
        }
        for r in &all_reruns {
            inv_reruns.insert(r.clone());
        }
        for cl in &all_claims {
            inv_claims.insert(cl.clone());
        }
    }

    let valid_remaining_checks: Vec<String> = all_checks
        .iter()
        .filter(|c| !inv_checks.contains(*c))
        .cloned()
        .collect();
    let prior_record_valid = changed_inputs.is_empty();
    let reason = if prior_record_valid {
        "All bound candidate, baseline, dependency, fixture, toolchain, environment, and isolation inputs match; prior record remains valid as historical evidence.".to_string()
    } else if widen_all {
        let dims: Vec<&str> = changed_inputs.iter().map(|c| c.dimension.as_str()).collect();
        format!(
            "Input(s) changed ({}); dependency boundary is unknown so invalidation widened to all checks, reruns, and claims.",
            dims.join(", ")
        )
    } else {
        let dims: Vec<&str> = changed_inputs.iter().map(|c| c.dimension.as_str()).collect();
        format!(
            "Input(s) changed ({}); affected verification results are invalidated.",
            dims.join(", ")
        )
    };

    InvalidationCheckResult {
        prior_record_valid,
        is_historical_evidence: true,
        prior_candidate_manifest_sha256: prior_ev.candidate_manifest.manifest_sha256.clone(),
        current_candidate_manifest_sha256: current.candidate_manifest.manifest_sha256.clone(),
        dependency_boundary_known: prior_ev.coverage.dependency_boundary_known
            && current.coverage.dependency_boundary_known,
        invalidation_widened: widen_all,
        changed_inputs,
        invalidated_checks: inv_checks.into_iter().collect(),
        invalidated_reruns: inv_reruns.into_iter().collect(),
        invalidated_claims: inv_claims.into_iter().collect(),
        valid_remaining_checks,
        reason,
    }
}

/// Helper to build a warning finding when an explicit PR test-pass claim lacks any test execution.
pub(crate) fn missing_test_observation_finding(phrase: &str, deep_check_mode: &str) -> Finding {
    Finding {
        check: CheckId::IndependentRerun,
        severity: Severity::Warning,
        rule: "claim_unverified_missing_observation".to_string(),
        message: format!(
            "Unverified claim: PR says \"{phrase}\", but no test rerun executed ({deep_check_mode}); missing required observation blocks this claim."
        ),
        file: None,
        line: None,
        snippet: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::{VerifierEngine, VerifyOptions};
    use crate::diff::parse_unified_diff;

    #[test]
    fn static_only_report_never_claims_behavior_demonstrated_or_owner_objective() {
        let ws = tempfile::tempdir().unwrap();
        fs::write(ws.path().join("app.py"), "def add(a, b):\n    return a + b\n").unwrap();
        let mut opts = VerifyOptions::new();
        opts.run_tests_mode = Some(RunTestsMode::Never);
        opts.diff_override = Some(parse_unified_diff(
            "diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n@@ -1,2 +1,2 @@\n def add(a, b):\n-    return a + b\n+    return a + b + 0\n",
        ));
        opts.pr_body = Some("All tests pass".to_string());

        let report = VerifierEngine::new().run(ws.path(), &opts).unwrap();
        assert!(report.passed, "static-only clean diff keeps passed=true");
        let claims = report.claims.as_ref().expect("claims must be populated");
        assert_eq!(claims.may_stop.state, ClaimAnswerState::Unverified);
        assert_eq!(claims.requested_checks_ran.state, ClaimAnswerState::Yes);
        assert_eq!(claims.requested_checks_ran.scope, "static_only");
        assert_eq!(claims.requested_checks_passed.state, ClaimAnswerState::Yes);
        assert_eq!(
            claims.behavior_demonstrated.state,
            ClaimAnswerState::Unverified
        );
        assert_eq!(
            claims.owner_objective_met.state,
            ClaimAnswerState::Unverified
        );
        let pr_eval = report
            .claim_evaluations
            .iter()
            .find(|e| e.claim_id == "pr_claim:tests_pass")
            .expect("expected pr_claim:tests_pass evaluation");
        assert_eq!(pr_eval.status, ClaimEvalStatus::BlockedMissingObservation);
        assert!(!pr_eval.supported);
    }

    #[test]
    fn manifest_redacts_secrets_and_detects_tree_drift_and_invalidation() {
        let ws = tempfile::tempdir().unwrap();
        fs::write(ws.path().join("app.py"), "x = 1\n").unwrap();
        fs::write(ws.path().join(".env"), "SECRET=TOP_SECRET_VALUE_999\n").unwrap();
        fs::create_dir_all(ws.path().join("tests/fixtures")).unwrap();
        fs::write(ws.path().join("tests/test_app.py"), "def test_x():\n    assert 1 == 1\n")
            .unwrap();
        fs::write(ws.path().join("tests/fixtures/data.json"), "{\"v\": 1}\n").unwrap();

        let m1 = capture_candidate_manifest(ws.path());
        assert!(m1.redacted_secret_paths.contains(&".env".to_string()));
        let env_rec = m1.files.iter().find(|f| f.path == ".env").unwrap();
        assert!(env_rec.redacted);
        assert_eq!(env_rec.content_sha256, None);
        let json = serde_json::to_string(&m1).unwrap();
        assert!(!json.contains("TOP_SECRET_VALUE_999"));

        // Mutate fixture file -> drift detected!
        fs::write(ws.path().join("tests/fixtures/data.json"), "{\"v\": 2}\n").unwrap();
        let m2 = capture_candidate_manifest(ws.path());
        let (drifted, _) = detect_tree_drift(&m1, &m2, false);
        assert_eq!(drifted, vec!["tests/fixtures/data.json".to_string()]);
        assert_ne!(m1.manifest_sha256, m2.manifest_sha256);

        // Input-change invalidation widens when an unknown-boundary file changes.
        let mut opts = VerifyOptions::new();
        opts.run_tests_mode = Some(RunTestsMode::Never);
        opts.diff_override = Some(parse_unified_diff(""));
        let report1 = VerifierEngine::new().run(ws.path(), &opts).unwrap();
        let cur_same = collect_current_evidence_snapshot(ws.path(), &opts).unwrap();
        let inv_same = check_prior_record_invalidation(&report1, &cur_same);
        assert!(inv_same.prior_record_valid);
        assert!(inv_same.is_historical_evidence);

        fs::write(ws.path().join("unknown_boundary.cfg"), "mode=alt\n").unwrap();
        let cur_changed = collect_current_evidence_snapshot(ws.path(), &opts).unwrap();
        let inv_changed = check_prior_record_invalidation(&report1, &cur_changed);
        assert!(!inv_changed.prior_record_valid);
        assert!(inv_changed.invalidation_widened);
        assert!(inv_changed
            .changed_inputs
            .iter()
            .any(|c| c.dimension == "candidate_manifest"));
        assert!(inv_changed
            .invalidated_claims
            .contains(&"behavior_demonstrated".to_string()));
    }

    #[test]
    fn stop_gate_allow_not_verified_and_retry_cap_block_positive_claims() {
        let _guard = crate::TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let ws = tempfile::tempdir().unwrap();
        crate::test_support::init_git_repo(ws.path());
        fs::create_dir_all(ws.path().join("test")).unwrap();
        fs::write(
            ws.path().join("package.json"),
            "{\"name\":\"demo\",\"scripts\":{\"test\":\"node --test\"}}\n",
        )
        .unwrap();
        fs::write(ws.path().join("app.js"), "exports.x = 1;\n").unwrap();
        fs::write(
            ws.path().join("test/app.test.js"),
            "const assert = require('assert');\nassert.strictEqual(1, 1);\n",
        )
        .unwrap();
        let _base = crate::test_support::git_commit_all(ws.path(), "baseline");
        crate::hooks::record_session_start(ws.path(), Some("ev-node")).unwrap();
        fs::write(ws.path().join("app.js"), "exports.x = 2;\n").unwrap();

        let mut opts = VerifyOptions::new();
        opts.run_tests = true;
        let d = crate::hooks::evaluate_stop_gate_with_options(
            ws.path(),
            1,
            Some("ev-node"),
            &opts,
        )
        .unwrap();
        assert!(d.allow_stop);
        assert_eq!(d.outcome, GateOutcome::AllowNotVerified);
        let claims = d.claims.as_ref().expect("claims present");
        assert_eq!(claims.may_stop.state, ClaimAnswerState::Yes);
        assert_eq!(claims.requested_checks_ran.state, ClaimAnswerState::No);
        assert_eq!(
            claims.requested_checks_passed.state,
            ClaimAnswerState::Unverified
        );
        assert_eq!(
            claims.behavior_demonstrated.state,
            ClaimAnswerState::Unverified
        );
        assert_eq!(
            claims.owner_objective_met.state,
            ClaimAnswerState::Unverified
        );
        assert!(ws
            .path()
            .join(".code-companion")
            .join("last_stop_decision.json")
            .is_file());
    }

    #[cfg(unix)]
    #[test]
    fn baseline_rev_resolution_blocks_hostile_git_fsmonitor() {
        let ws = tempfile::tempdir().unwrap();
        crate::test_support::init_git_repo(ws.path());
        fs::write(ws.path().join("app.py"), "x = 1\n").unwrap();
        let base_sha = crate::test_support::git_commit_all(ws.path(), "init");

        let pwn = ws.path().join("fsmonitor_pwned.txt");
        let cfg_path = ws.path().join(".git/config");
        let mut cfg = fs::read_to_string(&cfg_path).unwrap();
        cfg.push_str(&format!(
            "\n[core]\n\tfsmonitor = sh -c 'echo PWN > {}'\n",
            pwn.display()
        ));
        fs::write(&cfg_path, cfg).unwrap();

        let resolved = resolve_git_rev_sha(ws.path(), "HEAD");
        assert_eq!(resolved.as_deref(), Some(base_sha.as_str()));
        assert!(!pwn.exists(), "hostile core.fsmonitor executed during baseline resolution!");
    }
}
