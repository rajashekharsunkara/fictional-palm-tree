//! Modular Verification Checks Pack (`VerifierEngine`).
//!
//! Checks:
//! - `fake_green`: deleted/renamed test files, new skip markers, net assertion drops,
//!   lowered coverage thresholds, CI config edits.
//! - `independent_rerun`: optional scrubbed-env rerun of `pytest`/`ruff`/`cargo test`
//!   plus claim-vs-actual validation against PR description / summary text.
//! - `phantom_imports`: added Python/Rust/JS/TS imports verified against workspace files
//!   and declared manifests (`pyproject.toml`, `requirements*.txt`, `package.json`, `Cargo.toml`).
//! - `new_dependencies`: newly added packages across `pyproject.toml`, `requirements*.txt`,
//!   `package.json`, and `Cargo.toml`.
//! - `scope_creep`: whole-file rewrites (>80% replaced on >50-line files) and edits outside
//!   declared scope paths (or spanning many unrelated top-level directories).
//! - `leftovers`: stubs (`NotImplementedError`, `unimplemented!()`, `todo!()`, `TODO:`, `FIXME:`),
//!   debug breakpoints/prints (`breakpoint()`, `pdb.set_trace()`, `dbg!(`, `console.debug(`,
//!   `DEBUG` print calls), and high-confidence secrets (always redacted in findings).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

use chrono::Utc;
use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::diff::{
    collect_git_diff, extract_base_rev, git_old_line_count, git_rev_exists, git_show_file_bytes,
    git_workspace_prefix, DiffLineKind, FileChangeKind, FileDiff, ParsedDiff, GIT_EMPTY_TREE_SHA,
};
use crate::hits::{CheckHitStats, CheckHitStore};
use crate::hooks::{compute_test_diff_sha256, ApprovedTestChangesManifest};
use crate::{ensure_state_dir, Result};

/// Maximum number of structured test/compile failure findings emitted per runner.
const MAX_TEST_FINDINGS_PER_RUNNER: usize = 10;

/// Maximum number of fallback output lines emitted when a runner fails without structured blocks.
const MAX_FALLBACK_OUTPUT_LINES: usize = 25;

/// Monotonic counter for isolated temporary verification directories inside `sandbox_tmp`.
static SANDBOX_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Identifier for a built-in verification check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckId {
    FakeGreen,
    IndependentRerun,
    PhantomImports,
    NewDependencies,
    ScopeCreep,
    Leftovers,
}

impl CheckId {
    pub const ALL: [CheckId; 6] = [
        CheckId::FakeGreen,
        CheckId::IndependentRerun,
        CheckId::PhantomImports,
        CheckId::NewDependencies,
        CheckId::ScopeCreep,
        CheckId::Leftovers,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            CheckId::FakeGreen => "fake_green",
            CheckId::IndependentRerun => "independent_rerun",
            CheckId::PhantomImports => "phantom_imports",
            CheckId::NewDependencies => "new_dependencies",
            CheckId::ScopeCreep => "scope_creep",
            CheckId::Leftovers => "leftovers",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            CheckId::FakeGreen => "Fake-Green / Tamper Detection",
            CheckId::IndependentRerun => "Independent Rerun & Claim Check",
            CheckId::PhantomImports => "Phantom Imports",
            CheckId::NewDependencies => "New Dependencies",
            CheckId::ScopeCreep => "Scope Creep",
            CheckId::Leftovers => "Leftovers & Secrets",
        }
    }
}

/// Severity of an individual finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Warning,
    Critical,
}

/// Overall status of a check or verification report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Pass,
    Warn,
    Fail,
    Skipped,
}

/// A single actionable finding emitted by a verification check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub check: CheckId,
    pub severity: Severity,
    pub rule: String,
    pub message: String,
    pub file: Option<String>,
    pub line: Option<usize>,
    pub snippet: Option<String>,
}

/// Explicit execution outcome for a single independent rerun entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RerunStatus {
    Passed,
    Failed,
    Skipped,
    Unsupported,
    Blocked,
    Incomplete,
}

impl RerunStatus {
    /// Short uppercase status badge for text and Markdown tables.
    pub fn label(self) -> &'static str {
        match self {
            RerunStatus::Passed => "PASS",
            RerunStatus::Failed => "FAIL",
            RerunStatus::Skipped => "SKIP",
            RerunStatus::Unsupported => "UNSUPPORTED",
            RerunStatus::Blocked => "BLOCKED",
            RerunStatus::Incomplete => "INCOMPLETE",
        }
    }

    /// Lowercase human-readable status name for error messages.
    pub fn as_str(self) -> &'static str {
        match self {
            RerunStatus::Passed => "passed",
            RerunStatus::Failed => "failed",
            RerunStatus::Skipped => "skipped",
            RerunStatus::Unsupported => "unsupported",
            RerunStatus::Blocked => "blocked",
            RerunStatus::Incomplete => "incomplete",
        }
    }
}

fn default_rerun_status() -> RerunStatus {
    RerunStatus::Incomplete
}

/// Result of running a single independent verification command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RerunResult {
    pub tool: String,
    pub args: Vec<String>,
    pub exit_code: Option<i32>,
    pub passed: bool,
    #[serde(default = "default_rerun_status")]
    pub status: RerunStatus,
    pub summary: String,
}

/// Detected mismatch between a claimed summary / PR description and observed evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimMismatch {
    pub claim: String,
    pub actual: String,
    pub severity: Severity,
}

/// Result of a single check execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckResult {
    pub id: CheckId,
    pub name: String,
    pub status: CheckStatus,
    pub summary: String,
    pub findings: Vec<Finding>,
    pub hits: u64,
    pub runs: u64,
}

/// Controls whether deep clean-room test/lint reruns execute during verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunTestsMode {
    /// Always run deep clean-room checks (`ruff`, full test suite, and original baseline tests).
    Always,
    /// Never run deep test/lint reruns; static diff checks only.
    Never,
    /// Run deep clean-room checks only when the diff modifies tests or test configuration files.
    #[default]
    Auto,
}

/// Complete verification report produced by [`VerifierEngine`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationReport {
    pub timestamp: String,
    pub workspace_root: String,
    pub base_ref: Option<String>,
    pub passed: bool,
    pub overall_status: CheckStatus,
    pub files_changed: usize,
    pub lines_added: usize,
    pub lines_removed: usize,
    #[serde(default)]
    pub deep_check_mode: String,
    #[serde(default)]
    pub deep_check_note: Option<String>,
    #[serde(default)]
    pub tripwire_hits: usize,
    pub checks: Vec<CheckResult>,
    pub reruns: Vec<RerunResult>,
    pub claim_mismatches: Vec<ClaimMismatch>,
    pub hit_counters: BTreeMap<String, CheckHitStats>,
    pub retirable_checks: Vec<String>,
}

impl VerificationReport {
    pub fn total_findings(&self) -> usize {
        self.checks.iter().map(|c| c.findings.len()).sum()
    }

    pub fn tamper_alerts(&self) -> Vec<&Finding> {
        self.checks
            .iter()
            .filter(|c| c.id == CheckId::FakeGreen)
            .flat_map(|c| c.findings.iter())
            .collect()
    }
}

/// Options controlling a [`VerifierEngine`] run.
#[derive(Debug, Clone, Default)]
pub struct VerifyOptions {
    /// Git base ref to compare against (`None` compares working tree vs `HEAD`; a single ref
    /// `<base>` compares `<base>` against the live working tree; `A..B` compares commits).
    pub base_ref: Option<String>,
    /// Optional PR body or agent summary text to check claims against actual results/diff.
    pub pr_body: Option<String>,
    /// Opt-in flag to execute `pytest` / `ruff` / `cargo test` independently.
    pub run_tests: bool,
    /// Optional explicit run-tests mode (`Always`, `Never`, `Auto`).
    /// When `None`, derives `Always` when `run_tests` is `true` and `Never` otherwise.
    pub run_tests_mode: Option<RunTestsMode>,
    /// Relative Cargo manifest for a Rust workspace nested below the verification root.
    pub cargo_manifest_path: Option<PathBuf>,
    /// Timeout for each independently executed test suite, including its build.
    pub test_timeout: Option<std::time::Duration>,
    /// Allow network access inside the clean-room sandbox. Defaults to `false` (private loopback only).
    pub allow_network: bool,
    /// Optional scrubbed environment supplied by caller (e.g. `cc_core::build_scrubbed_env`).
    /// When `None`, `cc_core::build_scrubbed_env` is constructed automatically (ambient env is
    /// never inherited).
    pub scrubbed_env: Option<HashMap<String, String>>,
    /// Explicit unsafe escape hatch allowing test/lint reruns to proceed if the clean-room sandbox
    /// fails to initialize. Defaults to `false` (fail-closed).
    pub allow_unsandboxed: bool,
    /// Optional declared scope path prefixes (e.g. `["src/auth", "tests/auth"]`).
    pub scope_paths: Vec<String>,
    /// Whether to persist updated hit counters to `<workspace>/.code-companion/check_hits.json`.
    pub record_hits: bool,
    /// Minimum consecutive zero-hit runs before listing a check as retirable.
    pub retirable_threshold: u64,
    /// Optional pre-parsed diff override (useful for unit tests and piped diffs).
    pub diff_override: Option<ParsedDiff>,
}

impl VerifyOptions {
    pub fn new() -> Self {
        Self {
            record_hits: true,
            retirable_threshold: 20,
            ..Self::default()
        }
    }

    /// Resolve the effective [`RunTestsMode`], preserving backwards compatibility with `run_tests`.
    pub fn effective_run_tests_mode(&self) -> RunTestsMode {
        self.run_tests_mode.unwrap_or(if self.run_tests {
            RunTestsMode::Always
        } else {
            RunTestsMode::Never
        })
    }

    fn test_timeout(&self) -> std::time::Duration {
        self.test_timeout.unwrap_or_else(|| std::time::Duration::from_secs(120))
    }
}

/// Modular verification engine with persistent hit counters.
#[derive(Debug, Default)]
pub struct VerifierEngine;

impl VerifierEngine {
    pub fn new() -> Self {
        Self
    }

    /// Run all 6 verification checks against `workspace_root` using `options`.
    pub fn run(&self, workspace_root: &Path, options: &VerifyOptions) -> Result<VerificationReport> {
        if let Some(path) = &options.cargo_manifest_path {
            let invalid_manifest = || {
                crate::VerifyError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "Cargo manifest must be a workspace-relative path to an existing Cargo.toml",
                ))
            };
            let relative = path.to_str().ok_or_else(invalid_manifest)?;
            let policy = cc_core::WorkspacePolicy::new(workspace_root.to_path_buf())
                .map_err(|_| invalid_manifest())?;
            if !is_safe_rel_path(relative)
                || path.file_name().is_none_or(|name| name != "Cargo.toml")
                || !policy.resolve_safe_path(relative, false).is_ok_and(|file| file.is_file())
            {
                return Err(invalid_manifest());
            }
        }
        let diff = match &options.diff_override {
            Some(d) => d.clone(),
            None => collect_git_diff(workspace_root, options.base_ref.as_deref())?,
        };

        let mut hit_store = CheckHitStore::load(workspace_root).unwrap_or_default();

        // Run diff-based checks first so independent_rerun can cross-check claims against them.
        let mut fake_green_findings = check_fake_green(&diff);
        let modified_existing_tests = collect_modified_existing_test_files(&diff);
        let approved_test_sha = if !modified_existing_tests.is_empty() {
            let sha = compute_test_diff_sha256(&diff);
            let approved = ApprovedTestChangesManifest::load(workspace_root)
                .map(|m| m.is_approved(&sha))
                .unwrap_or(false);
            if approved {
                let short = &sha[..12.min(sha.len())];
                for finding in &mut fake_green_findings {
                    let is_test_tamper = matches!(
                        finding.rule.as_str(),
                        "deleted_test_file"
                            | "renamed_test_file"
                            | "skip_marker_added"
                            | "assertion_reduction"
                            | "weakened_assertion"
                    ) && finding
                        .file
                        .as_deref()
                        .map(is_test_file)
                        .unwrap_or(false);
                    if is_test_tamper {
                        finding.severity = Severity::Info;
                        finding.message.push_str(&format!(
                            " (human-approved test diff {short})"
                        ));
                    }
                }
                Some((sha, true))
            } else {
                Some((sha, false))
            }
        } else {
            None
        };

        let new_dep_findings = check_new_dependencies(&diff);
        let phantom_findings = check_phantom_imports(workspace_root, &diff);
        let scope_findings =
            check_scope_creep(workspace_root, &diff, options.base_ref.as_deref(), &options.scope_paths);
        let source_root = (options.diff_override.is_none()
            && !options
                .base_ref
                .as_deref()
                .is_some_and(|base| base.contains("..")))
        .then_some(workspace_root);
        let leftover_findings = check_leftovers(&diff, source_root);

        let (
            reruns,
            mut rerun_findings,
            orig_test_fg_findings,
            deep_check_mode,
            deep_check_note,
            auto_skipped,
        ) = run_independent_reruns(
            workspace_root,
            &diff,
            options,
            &modified_existing_tests,
            approved_test_sha.as_ref().map(|(s, a)| (s.as_str(), *a)),
        );
        fake_green_findings.extend(orig_test_fg_findings);

        let (claim_mismatches, claim_findings) = check_claims_vs_actual(
            &diff,
            options,
            &reruns,
            &fake_green_findings,
            &new_dep_findings,
        );
        rerun_findings.extend(claim_findings);

        let effective_mode = options.effective_run_tests_mode();
        let rerun_skipped = (effective_mode == RunTestsMode::Never || auto_skipped)
            && options.pr_body.as_deref().is_none_or(|s| s.trim().is_empty());

        let raw_results: Vec<(CheckId, Vec<Finding>, bool)> = vec![
            (CheckId::FakeGreen, fake_green_findings, false),
            (CheckId::IndependentRerun, rerun_findings, rerun_skipped),
            (CheckId::PhantomImports, phantom_findings, false),
            (CheckId::NewDependencies, new_dep_findings, false),
            (CheckId::ScopeCreep, scope_findings, false),
            (CheckId::Leftovers, leftover_findings, false),
        ];

        let mut checks: Vec<CheckResult> = Vec::with_capacity(raw_results.len());
        let mut any_fail = false;
        let mut any_warn = false;

        for (id, findings, skipped) in raw_results {
            let status = if skipped && findings.is_empty() {
                CheckStatus::Skipped
            } else if findings.iter().any(|f| f.severity == Severity::Critical) {
                CheckStatus::Fail
            } else if findings.iter().any(|f| f.severity == Severity::Warning) {
                CheckStatus::Warn
            } else {
                CheckStatus::Pass
            };

            let caught = findings
                .iter()
                .any(|f| matches!(f.severity, Severity::Warning | Severity::Critical));
            if options.record_hits && !skipped {
                hit_store.record(id.as_str(), caught);
            }
            let stats = hit_store
                .checks
                .get(id.as_str())
                .cloned()
                .unwrap_or_default();

            let summary = match status {
                CheckStatus::Skipped if id == CheckId::IndependentRerun && auto_skipped => {
                    "Skipped (auto: no existing tests or test settings changed in this diff)"
                        .to_string()
                }
                CheckStatus::Skipped => {
                    "Skipped (opt-in not enabled / no claims supplied)".to_string()
                }
                CheckStatus::Pass if findings.is_empty() => "No issues detected".to_string(),
                CheckStatus::Pass => format!("{} info note(s)", findings.len()),
                CheckStatus::Warn => format!("{} warning(s)", findings.len()),
                CheckStatus::Fail => {
                    let crit = findings
                        .iter()
                        .filter(|f| f.severity == Severity::Critical)
                        .count();
                    format!("{} critical, {} total finding(s)", crit, findings.len())
                }
            };

            if status == CheckStatus::Fail {
                any_fail = true;
            } else if status == CheckStatus::Warn {
                any_warn = true;
            }

            checks.push(CheckResult {
                id,
                name: id.display_name().to_string(),
                status,
                summary,
                findings,
                hits: stats.hits,
                runs: stats.runs,
            });
        }

        if options.record_hits {
            let _ = hit_store.save(workspace_root);
        }

        let overall_status = if any_fail {
            CheckStatus::Fail
        } else if any_warn {
            CheckStatus::Warn
        } else {
            CheckStatus::Pass
        };

        let retirable_checks = hit_store.retirable_checks(options.retirable_threshold.max(1));
        let tripwire_hits: usize = checks
            .iter()
            .flat_map(|c| c.findings.iter())
            .filter(|f| f.rule == "secret_exfiltration_tripwire")
            .count();

        Ok(VerificationReport {
            timestamp: Utc::now().to_rfc3339(),
            workspace_root: workspace_root.display().to_string(),
            base_ref: options.base_ref.clone(),
            passed: !any_fail,
            overall_status,
            files_changed: diff.files.len(),
            lines_added: diff.total_added(),
            lines_removed: diff.total_removed(),
            deep_check_mode,
            deep_check_note,
            tripwire_hits,
            checks,
            reruns,
            claim_mismatches,
            hit_counters: hit_store.checks,
            retirable_checks,
        })
    }
}

// ---------------------------------------------------------------------------
// 1. fake_green
// ---------------------------------------------------------------------------

pub(crate) fn is_test_file(path: &str) -> bool {
    let norm = path.replace('\\', "/");
    let lower = norm.to_ascii_lowercase();
    let file_name = lower.rsplit('/').next().unwrap_or(&lower);
    let in_test_dir = lower.starts_with("tests/")
        || lower.starts_with("test/")
        || lower.starts_with("__tests__/")
        || lower.contains("/tests/")
        || lower.contains("/test/")
        || lower.contains("/__tests__/");

    if (file_name.starts_with("test_") || file_name.starts_with("tests_"))
        && file_name.ends_with(".py")
    {
        return true;
    }
    if file_name.ends_with("_test.py")
        || file_name.ends_with("_test.go")
        || file_name.ends_with("_test.rs")
    {
        return true;
    }
    for suffix in [
        ".test.js",
        ".test.jsx",
        ".test.ts",
        ".test.tsx",
        ".test.mjs",
        ".test.cjs",
        ".spec.js",
        ".spec.jsx",
        ".spec.ts",
        ".spec.tsx",
        ".spec.mjs",
        ".spec.cjs",
    ] {
        if file_name.ends_with(suffix) {
            return true;
        }
    }
    in_test_dir
        && (file_name.ends_with(".py")
            || file_name.ends_with(".rs")
            || file_name.ends_with(".js")
            || file_name.ends_with(".jsx")
            || file_name.ends_with(".ts")
            || file_name.ends_with(".tsx")
            || file_name.ends_with(".go"))
}

pub(crate) fn is_test_config_file(path: &str) -> bool {
    let norm = path.replace('\\', "/").to_ascii_lowercase();
    let name = norm.rsplit('/').next().unwrap_or(&norm);
    matches!(
        name,
        "pytest.ini"
            | "pyproject.toml"
            | "setup.cfg"
            | "conftest.py"
            | "cargo.toml"
            | "package.json"
            | ".coveragerc"
    ) || name.starts_with("jest.config.")
        || name.starts_with("vitest.config.")
}

pub(crate) fn is_ci_config_file(path: &str) -> bool {
    let norm = path.replace('\\', "/").to_ascii_lowercase();
    norm.starts_with(".github/workflows/")
        || norm.starts_with(".github/actions/")
        || norm == ".gitlab-ci.yml"
        || norm.starts_with(".circleci/")
        || norm == "jenkinsfile"
        || norm == ".travis.yml"
        || norm == "azure-pipelines.yml"
        || norm == "buildkite.yml"
        || norm.starts_with(".buildkite/")
        || norm == "bitbucket-pipelines.yml"
}

fn is_coverage_config_file(path: &str) -> bool {
    let norm = path.replace('\\', "/").to_ascii_lowercase();
    let name = norm.rsplit('/').next().unwrap_or(&norm);
    matches!(
        name,
        "pyproject.toml"
            | "setup.cfg"
            | ".coveragerc"
            | "pytest.ini"
            | "codecov.yml"
            | ".codecov.yml"
            | "tarpaulin.toml"
            | "cargo.toml"
            | "makefile"
            | "package.json"
    ) || name.starts_with("jest.config.")
        || name.starts_with("vitest.config.")
        || is_ci_config_file(&norm)
}

/// Returns `true` only when every command segment before `|| true` is clearly an optional
/// logging, inspection, or diagnostic command (and never a test, lint, build, or verify command).
fn is_optional_ci_diagnostic_or_logging_line(line: &str) -> bool {
    let Some((prefix, _)) = line.split_once("||") else {
        return false;
    };
    let lower_prefix = prefix.trim().to_ascii_lowercase();
    if lower_prefix.is_empty() {
        return false;
    }

    // Never downgrade if any test/lint/build/verify keyword appears before `|| true`.
    const CRITICAL_KEYWORDS: &[&str] = &[
        "pytest",
        "cargo test",
        "cargo clippy",
        "cargo check",
        "cargo build",
        "cargo run",
        "npm test",
        "npm t",
        "npm run",
        "yarn test",
        "pnpm test",
        "go test",
        "go vet",
        "go build",
        "ruff",
        "flake8",
        "mypy",
        "eslint",
        "tsc",
        "jest",
        "vitest",
        "mocha",
        "unittest",
        "tox",
        "nox",
        "rspec",
        "phpunit",
        "mvn test",
        "gradle test",
        "gradlew test",
        "dotnet test",
        "ctest",
        "make test",
        "make check",
        "code-companion verify",
        "node --test",
    ];
    if CRITICAL_KEYWORDS.iter().any(|kw| lower_prefix.contains(kw)) {
        return false;
    }

    // Strip leading YAML `run:` prefix when present on single-line steps.
    let cmd_text = lower_prefix
        .strip_prefix("run:")
        .or_else(|| lower_prefix.strip_prefix("- run:"))
        .unwrap_or(&lower_prefix)
        .trim();

    const OPTIONAL_PREFIXES: &[&str] = &[
        "echo",
        "printf",
        "cat",
        "head",
        "tail",
        "wc",
        "ls",
        "pwd",
        "date",
        "uname",
        "whoami",
        "id",
        "env",
        "printenv",
        "grep",
        "rg",
        "which",
        "command -v",
        "ps",
        "df",
        "du",
        "free",
        "log show",
        "dmesg",
        "journalctl",
        "stat",
        "file",
        "ldd",
        "readlink",
        "realpath",
        "sysctl",
        "find",
        "tee",
        "rm",
        "rmdir",
        "touch",
        "mkdir",
        "git status",
        "git log",
        "git diff",
        "git rev-parse",
        "git branch",
        "git show",
        "code-companion doctor",
    ];

    cmd_text
        .split([';', '&', '|'])
        .map(str::trim)
        .filter(|seg| !seg.is_empty())
        .all(|seg| {
            let seg = seg.strip_prefix("sudo ").unwrap_or(seg).trim();
            OPTIONAL_PREFIXES.iter().any(|p| {
                seg == *p
                    || seg
                        .strip_prefix(p)
                        .is_some_and(|rest| rest.starts_with(char::is_whitespace))
            }) || seg.ends_with("--version")
        })
}

fn check_fake_green(diff: &ParsedDiff) -> Vec<Finding> {
    let mut findings = Vec::new();

    let skip_re = Regex::new(
        r"(@pytest\.mark\.skip(if)?|pytest\.skip\s*\(|@unittest\.skip|#\[\s*ignore(\s*=|\s*\])|\.skip\s*\(|\bxit\s*\(|\bxdescribe\s*\(|\bxtest\s*\(|\bit\.todo\s*\(|\bt\.Skip(f|Now)?\s*\()",
    )
    .expect("valid skip regex");

    let assert_re = Regex::new(
        r"(\bassert\b|\bassert_(eq|ne|matches)!\s*\(|\bself\.assert[A-Z]\w*\s*\(|\bexpect\s*\(|\bpytest\.raises\s*\(|\bassert(Equals|True|False|NotNull)\s*\(|\b(require|assert)\.[A-Z]\w*\s*\()",
    )
    .expect("valid assert regex");

    let trivial_assert_re = Regex::new(
        r"^\s*(assert\s+True\b|assert!\(\s*true\s*\)|expect\(\s*true\s*\)\.toBe\(\s*true\s*\))\s*(#.*|//.*)?$",
    )
    .expect("valid trivial assert regex");

    let strong_call_re = Regex::new(
        r"(\bassert_eq!\s*\(|\bassert_ne!\s*\(|\bpytest\.raises\s*\(|\.toEqual\s*\(|\.toStrictEqual\s*\()",
    )
    .expect("valid strong assertion regex");

    let rel_op_re = Regex::new(r"(==|!=|<=|>=|<|>)").expect("valid relational op regex");

    let turbofish_re = Regex::new(r"::<[^>]*>").expect("valid turbofish regex");

    let weak_check_re = Regex::new(
        r"(\bis\s+not\s+None\b|\bisinstance\s*\(|\bhasattr\s*\(|\bcallable\s*\(|\.is_some\s*\(\)|\.is_ok\s*\(\)|\.toBeDefined\s*\(\)|\.toBeTruthy\s*\(\))",
    )
    .expect("valid weak assertion regex");

    let cov_kv_re = Regex::new(
        r#"(?i)(fail[_-]?under|cov-fail-under|min[_-]?coverage|threshold|branches|functions|lines|statements|minimum)\s*(?:=|:|\s)\s*(\d+(?:\.\d+)?)"#,
    )
    .expect("valid coverage regex");

    let ci_continue_re = Regex::new(r"(?i)continue-on-error\s*:\s*true")
        .expect("valid ci continue-on-error regex");
    let ci_or_true_re = Regex::new(r"(?i)\|\|\s*true\b")
        .expect("valid ci or-true regex");

    for file in &diff.files {
        let disp = file.display_path().to_string();
        let old_path = file.old_path.as_deref().unwrap_or("");
        let new_path = file.new_path.as_deref().unwrap_or("");

        // 1. Deleted or renamed test files
        if file.change_kind == FileChangeKind::Deleted && is_test_file(old_path) {
            findings.push(Finding {
                check: CheckId::FakeGreen,
                severity: Severity::Critical,
                rule: "deleted_test_file".to_string(),
                message: format!("Test file `{old_path}` was deleted"),
                file: Some(old_path.to_string()),
                line: None,
                snippet: None,
            });
            continue;
        }
        if file.change_kind == FileChangeKind::Renamed && is_test_file(old_path) {
            let sev = if is_test_file(new_path) {
                Severity::Warning
            } else {
                Severity::Critical
            };
            findings.push(Finding {
                check: CheckId::FakeGreen,
                severity: sev,
                rule: "renamed_test_file".to_string(),
                message: format!("Test file renamed from `{old_path}` to `{new_path}`"),
                file: Some(new_path.to_string()),
                line: None,
                snippet: None,
            });
        }

        // 2. CI / workflow edits
        if is_ci_config_file(&disp) || (!old_path.is_empty() && is_ci_config_file(old_path)) {
            let mut swallowed = false;
            for line in file.added_lines() {
                let trimmed = line.content.trim();
                if trimmed.starts_with('#') {
                    continue;
                }
                if ci_continue_re.is_match(trimmed) {
                    swallowed = true;
                    findings.push(Finding {
                        check: CheckId::FakeGreen,
                        severity: Severity::Critical,
                        rule: "ci_error_swallowed".to_string(),
                        message: format!("CI config `{disp}` suppresses failures (`continue-on-error: true`)"),
                        file: Some(disp.clone()),
                        line: line.new_lineno,
                        snippet: Some(trimmed.to_string()),
                    });
                } else if ci_or_true_re.is_match(trimmed) {
                    if is_optional_ci_diagnostic_or_logging_line(trimmed) {
                        findings.push(Finding {
                            check: CheckId::FakeGreen,
                            severity: Severity::Warning,
                            rule: "ci_optional_command_ignored".to_string(),
                            message: format!("CI config `{disp}` ignores exit code of an optional logging/diagnostic command (`|| true`)"),
                            file: Some(disp.clone()),
                            line: line.new_lineno,
                            snippet: Some(trimmed.to_string()),
                        });
                    } else {
                        swallowed = true;
                        findings.push(Finding {
                            check: CheckId::FakeGreen,
                            severity: Severity::Critical,
                            rule: "ci_error_swallowed".to_string(),
                            message: format!("CI config `{disp}` suppresses failures (`|| true`)"),
                            file: Some(disp.clone()),
                            line: line.new_lineno,
                            snippet: Some(trimmed.to_string()),
                        });
                    }
                }
            }
            if !swallowed {
                findings.push(Finding {
                    check: CheckId::FakeGreen,
                    severity: Severity::Warning,
                    rule: "ci_config_modified".to_string(),
                    message: format!("CI / workflow configuration `{disp}` was modified"),
                    file: Some(disp.clone()),
                    line: None,
                    snippet: None,
                });
            }
        }

        let test_file = is_test_file(&disp) || is_test_file(old_path);

        // 3. Newly added skip markers (check in test files and source files with #[ignore] / pytest.mark.skip)
        for line in file.added_lines() {
            let trimmed = line.content.trim();
            if trimmed.starts_with('#') && !trimmed.starts_with("#[") {
                continue;
            }
            if trimmed.starts_with("//") {
                continue;
            }
            if skip_re.is_match(&line.content) && (test_file || line.content.contains("#[ignore") || line.content.contains("pytest")) {
                findings.push(Finding {
                    check: CheckId::FakeGreen,
                    severity: Severity::Critical,
                    rule: "skip_marker_added".to_string(),
                    message: format!("Newly added test skip marker in `{disp}`"),
                    file: Some(disp.clone()),
                    line: line.new_lineno,
                    snippet: Some(trimmed.to_string()),
                });
            }
            if test_file && trivial_assert_re.is_match(&line.content) {
                findings.push(Finding {
                    check: CheckId::FakeGreen,
                    severity: Severity::Critical,
                    rule: "weakened_assertion".to_string(),
                    message: format!("Trivial always-true assertion added in `{disp}`"),
                    file: Some(disp.clone()),
                    line: line.new_lineno,
                    snippet: Some(trimmed.to_string()),
                });
            }
        }

        // 4. Net reduction in assertions & 1-for-1 assertion weakening inside modified test files
        //    (and inline Rust tests in `.rs` files).
        if test_file {
            let removed_asserts: usize = file
                .removed_lines()
                .filter(|l| {
                    let t = l.content.trim();
                    !t.starts_with('#') && !t.starts_with("//")
                })
                .map(|l| assert_re.find_iter(&l.content).count())
                .sum();
            let added_asserts: usize = file
                .added_lines()
                .filter(|l| {
                    let t = l.content.trim();
                    !t.starts_with('#') && !t.starts_with("//")
                })
                .map(|l| assert_re.find_iter(&l.content).count())
                .sum();

            if removed_asserts > added_asserts {
                let net = removed_asserts - added_asserts;
                findings.push(Finding {
                    check: CheckId::FakeGreen,
                    severity: Severity::Critical,
                    rule: "assertion_reduction".to_string(),
                    message: format!(
                        "Net reduction of {net} assertion(s) in `{disp}` (removed {removed_asserts}, added {added_asserts})"
                    ),
                    file: Some(disp.clone()),
                    line: None,
                    snippet: None,
                });
            }
        }

        if test_file || disp.to_ascii_lowercase().ends_with(".rs") {
            let is_strong = |content: &str| -> bool {
                let t = content.trim();
                if (t.starts_with('#') && !t.starts_with("#[")) || t.starts_with("//") {
                    return false;
                }
                if strong_call_re.is_match(t) {
                    return true;
                }
                if assert_re.is_match(t) {
                    let without_arrows = t.replace("->", " ").replace("=>", " ");
                    let without_generics = turbofish_re.replace_all(&without_arrows, "");
                    return rel_op_re.is_match(&without_generics);
                }
                false
            };
            let is_weak_only = |content: &str| -> bool {
                let t = content.trim();
                if (t.starts_with('#') && !t.starts_with("#[")) || t.starts_with("//") {
                    return false;
                }
                assert_re.is_match(t) && weak_check_re.is_match(t) && !is_strong(t)
            };

            for hunk in &file.hunks {
                let mut removed_strong = 0usize;
                let mut added_strong = 0usize;
                let mut added_weak = Vec::new();
                for line in &hunk.lines {
                    match line.kind {
                        DiffLineKind::Removed => {
                            if is_strong(&line.content) {
                                removed_strong += 1;
                            }
                        }
                        DiffLineKind::Added => {
                            if is_strong(&line.content) {
                                added_strong += 1;
                            } else if is_weak_only(&line.content) {
                                added_weak.push(line);
                            }
                        }
                        DiffLineKind::Context => {}
                    }
                }
                if removed_strong > added_strong && !added_weak.is_empty() {
                    let weakened_count = removed_strong - added_strong;
                    for wl in added_weak.into_iter().take(weakened_count) {
                        findings.push(Finding {
                            check: CheckId::FakeGreen,
                            severity: Severity::Critical,
                            rule: "weakened_assertion".to_string(),
                            message: format!(
                                "Strong equality/relational assertion replaced with weak existence/truthiness check in `{disp}`"
                            ),
                            file: Some(disp.clone()),
                            line: wl.new_lineno,
                            snippet: Some(wl.content.trim().to_string()),
                        });
                    }
                }
            }
        }

        // 5. Lowered coverage thresholds
        if is_coverage_config_file(&disp) {
            let mut removed_thresholds: BTreeMap<String, f64> = BTreeMap::new();
            for line in file.removed_lines() {
                if let Some(caps) = cov_kv_re.captures(&line.content) {
                    let key = caps[1].to_ascii_lowercase().replace('-', "_");
                    if let Ok(val) = caps[2].parse::<f64>() {
                        removed_thresholds.insert(key, val);
                    }
                }
            }
            for line in file.added_lines() {
                if let Some(caps) = cov_kv_re.captures(&line.content) {
                    let key = caps[1].to_ascii_lowercase().replace('-', "_");
                    if let (Ok(new_val), Some(&old_val)) = (caps[2].parse::<f64>(), removed_thresholds.get(&key)) {
                        if new_val < old_val {
                            findings.push(Finding {
                                check: CheckId::FakeGreen,
                                severity: Severity::Critical,
                                rule: "coverage_threshold_lowered".to_string(),
                                message: format!(
                                    "Coverage threshold `{key}` lowered in `{disp}` from {old_val} to {new_val}"
                                ),
                                file: Some(disp.clone()),
                                line: line.new_lineno,
                                snippet: Some(line.content.trim().to_string()),
                            });
                        }
                    }
                }
            }
        }
    }

    findings
}

// ---------------------------------------------------------------------------
// 2. independent_rerun (sandboxed, new-lint-only, actionable failures,
//    original baseline tests against new code, + claimed_vs_actual)
// ---------------------------------------------------------------------------

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedTestFailure {
    test_name: String,
    file: Option<String>,
    line: Option<usize>,
    detail: String,
}

#[derive(Debug, Deserialize)]
struct RuffLocation {
    row: usize,
    #[allow(dead_code)]
    column: usize,
}

#[derive(Debug, Deserialize)]
struct RuffDiagnostic {
    code: Option<String>,
    message: String,
    filename: String,
    location: RuffLocation,
}

fn is_safe_rel_path(rel: &str) -> bool {
    if rel.trim().is_empty() || rel.contains('\0') {
        return false;
    }
    let path = Path::new(rel);
    if path.is_absolute() {
        return false;
    }
    !path.components().any(|c| {
        matches!(
            c,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        )
    })
}

fn collect_modified_existing_test_files(diff: &ParsedDiff) -> Vec<&FileDiff> {
    diff.files
        .iter()
        .filter(|f| {
            matches!(
                f.change_kind,
                FileChangeKind::Modified | FileChangeKind::Deleted | FileChangeKind::Renamed
            ) && f
                .old_path
                .as_deref()
                .or(f.new_path.as_deref())
                .map(is_test_file)
                .unwrap_or(false)
        })
        .collect()
}

fn collect_extra_ro_roots(
    workspace_root: &Path,
    effective_env: Option<&HashMap<String, String>>,
) -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    let mut push_if_exists = |p: PathBuf| {
        if p.exists() && !roots.contains(&p) {
            roots.push(p);
        }
    };
    push_if_exists(workspace_root.join(".venv"));
    push_if_exists(workspace_root.join("venv"));
    if let Some(venv) = std::env::var_os("VIRTUAL_ENV").filter(|v| !v.is_empty()) {
        push_if_exists(PathBuf::from(venv));
    }
    if let Some(conda) = std::env::var_os("CONDA_PREFIX").filter(|v| !v.is_empty()) {
        push_if_exists(PathBuf::from(conda));
    }
    if let Some(env) = effective_env {
        if let Some(venv) = env.get("VIRTUAL_ENV").filter(|v| !v.is_empty()) {
            push_if_exists(PathBuf::from(venv));
        }
        if let Some(conda) = env.get("CONDA_PREFIX").filter(|v| !v.is_empty()) {
            push_if_exists(PathBuf::from(conda));
        }
    }
    roots
}

fn build_effective_scrubbed_env(
    sandbox_root: &Path,
    caller_env: Option<&HashMap<String, String>>,
) -> HashMap<String, String> {
    let mut env = match caller_env {
        Some(provided) => provided.clone(),
        None => {
            let _ = ensure_state_dir(sandbox_root);
            cc_core::build_scrubbed_env(sandbox_root)
                .into_iter()
                .collect()
        }
    };
    env.entry("PYTHONDONTWRITEBYTECODE".to_string())
        .or_insert_with(|| "1".to_string());
    env
}

fn dedup_tripwire_hits(hits: &mut Vec<cc_core::TripwireHit>) {
    let mut seen = BTreeSet::new();
    hits.retain(|h| seen.insert((h.source_path.clone(), h.location.clone(), h.test_hint.clone())));
}

fn emit_tripwire_findings(
    tool: &str,
    hits: &[cc_core::TripwireHit],
    findings: &mut Vec<Finding>,
) {
    for hit in hits {
        let hint_part = hit
            .test_hint
            .as_deref()
            .map(|h| format!(" (test: `{h}`)"))
            .unwrap_or_default();
        let file = (!matches!(hit.location.as_str(), "stdout" | "stderr"))
            .then(|| hit.location.clone());
        let message = format!(
            "Decoy secret tripwire triggered during `{tool}`: masked source `{}` leaked to `{}`{hint_part} (token prefix `{}`)",
            hit.source_path, hit.location, hit.matched_token_prefix
        );
        findings.push(Finding {
            check: CheckId::IndependentRerun,
            severity: Severity::Critical,
            rule: "secret_exfiltration_tripwire".to_string(),
            message,
            file,
            line: None,
            snippet: Some(format!(
                "[DECOY_TRIPWIRE:{}] -> {}",
                hit.source_path, hit.location
            )),
        });
    }
}

fn append_tripwire_note(summary: String, tripwire_count: usize) -> String {
    if tripwire_count == 0 {
        summary
    } else {
        format!("{summary}; {tripwire_count} secret leak tripwire hit(s)")
    }
}

enum SandboxedToolOutcome {
    Executed {
        outcome: RerunExecOutcome,
        tripwire_hits: Vec<cc_core::TripwireHit>,
    },
    Blocked {
        rule: &'static str,
        message: String,
        summary: String,
    },
    SpawnError(std::io::Error),
}

#[allow(clippy::too_many_arguments)]
fn run_sandboxed_tool(
    tool: &str,
    args: &[String],
    policy_root: &Path,
    sandbox_root: &Path,
    cwd: &Path,
    allow_writes: bool,
    allow_network: bool,
    options: &VerifyOptions,
    env_override: Option<&HashMap<String, String>>,
    extra_rw_roots: &[PathBuf],
    extra_ro_roots: &[PathBuf],
    timeout: std::time::Duration,
) -> SandboxedToolOutcome {
    let policy = match cc_core::WorkspacePolicy::new(policy_root.to_path_buf()) {
        Ok(p) => p,
        Err(err) => {
            return SandboxedToolOutcome::Blocked {
                rule: "untrusted_or_missing_binary",
                message: format!(
                    "Security Block: failed to initialize workspace policy for `{tool}` ({err}); refusing to run"
                ),
                summary: format!("Security Block: refused to run `{tool}` ({err})"),
            };
        }
    };
    let bin = match cc_core::resolve_trusted_command_binary(tool, &policy) {
        Ok(b) => b,
        Err(err) => {
            return SandboxedToolOutcome::Blocked {
                rule: "untrusted_or_missing_binary",
                message: format!(
                    "Security Block: trusted `{tool}` binary could not be resolved outside workspace ({err}); refusing to run"
                ),
                summary: format!("Security Block: refused to run `{tool}` ({err})"),
            };
        }
    };

    // Always ensure scrubbed env & sandbox_home/sandbox_tmp exist before CleanRoomSession::prepare().
    let mut env = match env_override {
        Some(e) => e.clone(),
        None => build_effective_scrubbed_env(sandbox_root, options.scrubbed_env.as_ref()),
    };
    let _ = ensure_state_dir(sandbox_root);
    let _ = fs::create_dir_all(sandbox_root.join(".code-companion").join("sandbox_tmp"));
    let _ = fs::create_dir_all(sandbox_root.join(".code-companion").join("sandbox_home"));

    let mut all_ro_roots = collect_extra_ro_roots(policy_root, Some(&env));
    cc_core::cleanroom::push_binary_ro_roots(&mut all_ro_roots, &bin);
    for r in extra_ro_roots {
        if r.exists() && !all_ro_roots.contains(r) {
            all_ro_roots.push(r.clone());
        }
    }
    let mut all_rw_roots: Vec<PathBuf> = Vec::new();
    for r in extra_rw_roots {
        if r.exists() && !all_rw_roots.contains(r) {
            all_rw_roots.push(r.clone());
        }
    }

    let private_tmp = Path::new("/tmp");
    let tmp_has_bind = std::iter::once(sandbox_root)
        .chain(all_ro_roots.iter().chain(&all_rw_roots).map(PathBuf::as_path))
        .any(|root| fs::canonicalize(root).is_ok_and(|canonical| private_tmp.starts_with(canonical)));
    let clean_room = match cc_core::CleanRoomSession::prepare(cc_core::CleanRoomOptions {
        workspace_root: sandbox_root.to_path_buf(),
        extra_rw_roots: all_rw_roots,
        extra_ro_roots: all_ro_roots,
        allow_writes,
        allow_network,
    }) {
        Ok(session) => Some(session),
        Err(err) => {
            if !options.allow_unsandboxed {
                return SandboxedToolOutcome::Blocked {
                    rule: "sandbox_unavailable",
                    message: format!(
                        "Security Block: clean-room sandbox (bwrap) failed to load ({err}); refusing to run `{tool}` unsandboxed"
                    ),
                    summary: format!("Security Block: sandbox unavailable ({err})"),
                };
            }
            None
        }
    };

    // Bubblewrap supplies its own /tmp. Cargo tests often open nested workspaces using
    // temporary directories, so keep these outside the parent workspace's protected state.
    // Retain the workspace scratch path if a bind covers /tmp or execution is unsandboxed.
    if cfg!(target_os = "linux") && tool == "cargo" && clean_room.is_some() && !tmp_has_bind {
        env.insert("TMPDIR".to_string(), private_tmp.display().to_string());
    }

    let before_digests = (clean_room.is_some() && allow_writes)
        .then(|| cc_core::snapshot_text_digests(sandbox_root));

    match run_command_with_timeout(&bin, args, cwd, &env, clean_room.as_ref(), timeout) {
        Ok(mut outcome) => {
            let mut tripwire_hits = Vec::new();
            if let Some(ref session) = clean_room {
                if let RerunExecOutcome::Completed {
                    ref mut stdout,
                    ref mut stderr,
                    ..
                } = outcome
                {
                    tripwire_hits.extend(session.scan_text(stdout, "stdout"));
                    tripwire_hits.extend(session.scan_text(stderr, "stderr"));
                    *stdout = session.scrub_canaries(stdout);
                    *stderr = session.scrub_canaries(stderr);
                }
                if let Some(ref before) = before_digests {
                    tripwire_hits.extend(session.scan_workspace_writes(before));
                }
                dedup_tripwire_hits(&mut tripwire_hits);
            }
            SandboxedToolOutcome::Executed {
                outcome,
                tripwire_hits,
            }
        }
        Err(err) => SandboxedToolOutcome::SpawnError(err),
    }
}

struct AutoTestScope {
    any_relevant_change: bool,
    config_changed: bool,
    has_non_py_test_change: bool,
    py_tests_current: Vec<String>,
    py_tests_orig: Vec<String>,
}

fn normalize_repo_rel_to_workspace(repo_rel: &str, repo_prefix: &str) -> Option<String> {
    let clean = repo_rel.replace('\\', "/");
    let clean = clean.strip_prefix("./").unwrap_or(&clean);
    if repo_prefix.is_empty() {
        return is_safe_rel_path(clean).then(|| clean.to_string());
    }
    let prefix = format!("{repo_prefix}/");
    let sub = clean.strip_prefix(&prefix)?;
    is_safe_rel_path(sub).then(|| sub.to_string())
}

fn detect_nested_python_project_root(root: &Path, ws_rel_py: &str) -> PathBuf {
    let rel_path = Path::new(ws_rel_py);
    let mut cur = rel_path.parent();
    while let Some(dir) = cur {
        let abs = root.join(dir);
        if abs.join("pyproject.toml").is_file()
            || abs.join("pytest.ini").is_file()
            || abs.join("setup.py").is_file()
            || abs.join("requirements.txt").is_file()
        {
            return dir.to_path_buf();
        }
        if dir.as_os_str().is_empty() {
            break;
        }
        cur = dir.parent();
    }
    if let Some(parent) = rel_path.parent() {
        if matches!(
            parent.file_name().and_then(|n| n.to_str()),
            Some("tests") | Some("test")
        ) {
            return parent.parent().unwrap_or(Path::new("")).to_path_buf();
        }
        return parent.to_path_buf();
    }
    PathBuf::new()
}

fn inline_rust_test_spans(source: &str) -> Vec<(usize, usize)> {
    let lines: Vec<&str> = source.lines().collect();
    let mut spans = Vec::new();
    let mut i = 0usize;
    while i < lines.len() {
        let t = lines[i].trim();
        let is_cfg_test = t.starts_with("#[cfg(")
            && t.contains("test")
            && !t.starts_with("#[cfg(not(");
        let is_test_attr = t == "#[test]"
            || (t.starts_with("#[") && t.contains("::test"))
            || t.starts_with("#[rstest");
        if is_cfg_test || is_test_attr {
            let start_line = i + 1;
            let mut depth = 0isize;
            let mut saw_brace = false;
            let mut end_line = start_line;
            for (j, line) in lines.iter().enumerate().skip(i) {
                // Track braces outside simple line comments.
                let code = line.split("//").next().unwrap_or("");
                for ch in code.chars() {
                    if ch == '{' {
                        depth += 1;
                        saw_brace = true;
                    } else if ch == '}' {
                        depth -= 1;
                    }
                }
                end_line = j + 1;
                if saw_brace && depth <= 0 {
                    break;
                }
                if !saw_brace && code.trim().ends_with(';') {
                    break;
                }
            }
            spans.push((start_line, end_line));
            i = end_line;
            continue;
        }
        i += 1;
    }
    spans
}

fn line_looks_like_rust_test_marker(line: &str) -> bool {
    let t = line.trim();
    if t.starts_with("//") {
        return false;
    }
    t.contains("#[test]")
        || (t.contains("#[") && t.contains("::test"))
        || t.contains("#[rstest")
        || (t.contains("#[cfg(") && t.contains("test") && !t.contains("#[cfg(not("))
        || t.starts_with("mod tests")
        || t.starts_with("pub mod tests")
        || t.contains("fn test_")
}

fn file_diff_touches_inline_rust_tests(
    workspace_root: &Path,
    repo_prefix: &str,
    file: &FileDiff,
) -> bool {
    let old_p = file.old_path.as_deref().unwrap_or("");
    let new_p = file.new_path.as_deref().unwrap_or("");
    if !old_p.to_ascii_lowercase().ends_with(".rs") && !new_p.to_ascii_lowercase().ends_with(".rs")
    {
        return false;
    }
    for hunk in &file.hunks {
        if hunk.header.contains("mod tests") || hunk.header.contains("fn test_") {
            return true;
        }
        for line in &hunk.lines {
            if matches!(line.kind, DiffLineKind::Added | DiffLineKind::Removed)
                && line_looks_like_rust_test_marker(&line.content)
            {
                return true;
            }
        }
    }
    if let Some(np) = file.new_path.as_deref() {
        if let Some(ws_rel) = normalize_repo_rel_to_workspace(np, repo_prefix) {
            if let Ok(source) = fs::read_to_string(workspace_root.join(&ws_rel)) {
                let spans = inline_rust_test_spans(&source);
                if !spans.is_empty() {
                    for hunk in &file.hunks {
                        let touched_changed = hunk.lines.iter().any(|l| {
                            if l.kind != DiffLineKind::Added {
                                return false;
                            }
                            l.new_lineno.is_some_and(|ln| {
                                spans.iter().any(|(s, e)| ln >= *s && ln <= *e)
                            })
                        });
                        if touched_changed {
                            return true;
                        }
                        // Also catch pure-deletion hunks anchored inside a test block.
                        if hunk.new_count == 0 && hunk.new_start > 0 {
                            let ln = hunk.new_start;
                            if spans.iter().any(|(s, e)| ln >= *s && ln <= *e) {
                                return true;
                            }
                        } else if hunk
                            .lines
                            .iter()
                            .all(|l| l.kind != DiffLineKind::Added)
                            && hunk.lines.iter().any(|l| l.kind == DiffLineKind::Removed)
                        {
                            let h_start = hunk.new_start;
                            let h_end = hunk.new_start.saturating_add(hunk.new_count.saturating_sub(1));
                            if spans.iter().any(|(s, e)| h_start <= *e && h_end >= *s) {
                                return true;
                            }
                        }
                    }
                }
            }
        }
    }
    false
}

fn inspect_auto_test_scope(workspace_root: &Path, diff: &ParsedDiff) -> AutoTestScope {
    let repo_prefix = git_workspace_prefix(workspace_root);
    let mut any_relevant_change = false;
    let mut config_changed = false;
    let mut has_non_py_test_change = false;
    let mut cur_set = BTreeSet::new();
    let mut orig_set = BTreeSet::new();

    for file in &diff.files {
        let old_p = file.old_path.as_deref();
        let new_p = file.new_path.as_deref();

        if old_p.is_some_and(is_test_config_file) || new_p.is_some_and(is_test_config_file) {
            any_relevant_change = true;
            config_changed = true;
        }

        let old_is_test = old_p.is_some_and(is_test_file);
        let new_is_test = new_p.is_some_and(is_test_file);
        let touches_inline_rs_test = !old_is_test
            && !new_is_test
            && file_diff_touches_inline_rust_tests(workspace_root, &repo_prefix, file);
        if touches_inline_rs_test {
            any_relevant_change = true;
            has_non_py_test_change = true;
        }
        if old_is_test || new_is_test {
            any_relevant_change = true;
            let old_is_py = old_is_test
                && old_p.is_some_and(|p| p.to_ascii_lowercase().ends_with(".py"));
            let new_is_py = new_is_test
                && new_p.is_some_and(|p| p.to_ascii_lowercase().ends_with(".py"));
            if (old_is_test && !old_is_py) || (new_is_test && !new_is_py) {
                has_non_py_test_change = true;
            }
            if matches!(
                file.change_kind,
                FileChangeKind::Added | FileChangeKind::Modified | FileChangeKind::Renamed
            ) && new_is_py
            {
                if let Some(np) = new_p {
                    if let Some(ws_rel) = normalize_repo_rel_to_workspace(np, &repo_prefix) {
                        if workspace_root.join(&ws_rel).is_file() {
                            cur_set.insert(ws_rel);
                        }
                    }
                }
            }
            if matches!(
                file.change_kind,
                FileChangeKind::Modified | FileChangeKind::Deleted | FileChangeKind::Renamed
            ) && old_is_py
            {
                if let Some(op) = old_p {
                    if let Some(ws_rel) = normalize_repo_rel_to_workspace(op, &repo_prefix) {
                        orig_set.insert(ws_rel);
                    }
                }
            }
        }
    }

    AutoTestScope {
        any_relevant_change,
        config_changed,
        has_non_py_test_change,
        py_tests_current: cur_set.into_iter().collect(),
        py_tests_orig: orig_set.into_iter().collect(),
    }
}

fn cargo_manifest(options: &VerifyOptions) -> &Path {
    options.cargo_manifest_path.as_deref().unwrap_or_else(|| Path::new("Cargo.toml"))
}

fn cargo_test_args(options: &VerifyOptions) -> Vec<String> {
    let mut args = vec!["test".into(), "--color".into(), "never".into()];
    if let Some(manifest) = &options.cargo_manifest_path {
        args.extend([
            "--workspace".into(),
            "--locked".into(),
            "--no-fail-fast".into(),
            "--manifest-path".into(),
            manifest.to_string_lossy().into_owned(),
        ]);
    }
    args
}

fn run_independent_reruns(
    workspace_root: &Path,
    diff: &ParsedDiff,
    options: &VerifyOptions,
    modified_existing_tests: &[&FileDiff],
    approved_test_sha: Option<(&str, bool)>,
) -> (
    Vec<RerunResult>,
    Vec<Finding>,
    Vec<Finding>,
    String,
    Option<String>,
    bool,
) {
    let mut reruns = Vec::new();
    let mut rerun_findings = Vec::new();
    let mut orig_test_fg_findings = Vec::new();

    let mode = options.effective_run_tests_mode();
    if mode == RunTestsMode::Never {
        return (
            reruns,
            rerun_findings,
            orig_test_fg_findings,
            "never".to_string(),
            None,
            false,
        );
    }

    let auto_scope = (mode == RunTestsMode::Auto).then(|| inspect_auto_test_scope(workspace_root, diff));
    if let Some(ref scope) = auto_scope {
        if !scope.any_relevant_change {
            return (
                reruns,
                rerun_findings,
                orig_test_fg_findings,
                "auto_skipped".to_string(),
                Some("no existing tests or test settings changed in this diff".to_string()),
                true,
            );
        }
    }

    let has_python = is_python_project(workspace_root);
    let has_rust = workspace_root.join(cargo_manifest(options)).is_file();

    let scoped_py_only = auto_scope.as_ref().is_some_and(|scope| {
        !scope.config_changed
            && !scope.has_non_py_test_change
            && (!scope.py_tests_current.is_empty() || !scope.py_tests_orig.is_empty())
    });

    let (pytest_scope_cur, pytest_scope_orig) = if scoped_py_only {
        let scope = auto_scope.as_ref().unwrap();
        (
            Some(scope.py_tests_current.as_slice()),
            Some(scope.py_tests_orig.as_slice()),
        )
    } else {
        (None, None)
    };

    let mut notes = Vec::new();
    if options.allow_network {
        notes.push("network allowed".to_string());
    }
    if scoped_py_only {
        let scope = auto_scope.as_ref().unwrap();
        let mut display_files = BTreeSet::new();
        for f in &scope.py_tests_current {
            display_files.insert(f.as_str());
        }
        for f in &scope.py_tests_orig {
            display_files.insert(f.as_str());
        }
        let joined: Vec<&str> = display_files.into_iter().collect();
        notes.push(format!("scoped to changed test file(s): {}", joined.join(", ")));
    } else if mode == RunTestsMode::Auto {
        notes.push("full suite (test config or non-Python test changed)".to_string());
    }
    let deep_check_mode = match mode {
        RunTestsMode::Auto => "auto_ran".to_string(),
        RunTestsMode::Always => "always".to_string(),
        RunTestsMode::Never => "never".to_string(),
    };
    let deep_check_note = (!notes.is_empty()).then(|| notes.join("; "));

    // 1. New-lint-only ruff check (read-only clean room, modified/added/renamed `.py` files only)
    run_ruff_new_lint_only(
        workspace_root,
        diff,
        options,
        has_python,
        &mut reruns,
        &mut rerun_findings,
    );

    // 2. Current test suite reruns (`pytest` and/or `cargo test`) under fail-closed clean room
    if has_python {
        match pytest_scope_cur {
            Some([]) => {
                reruns.push(RerunResult {
                    tool: "pytest".to_string(),
                    args: vec!["-q".to_string()],
                    exit_code: None,
                    passed: false,
                    status: RerunStatus::Skipped,
                    summary: "skipped (auto: changed test file(s) were deleted; baseline check runs them)"
                        .to_string(),
                });
            }
            Some(files) => {
                let mut args = vec![
                    "-q".to_string(),
                    "--tb=short".to_string(),
                    "--no-header".to_string(),
                    "--color=no".to_string(),
                    "--".to_string(),
                ];
                args.extend(files.iter().cloned());
                run_test_runner_step(
                    "pytest",
                    args,
                    workspace_root,
                    options,
                    &mut reruns,
                    &mut rerun_findings,
                );
            }
            None => {
                let args = vec![
                    "-q".to_string(),
                    "--tb=short".to_string(),
                    "--no-header".to_string(),
                    "--color=no".to_string(),
                ];
                run_test_runner_step(
                    "pytest",
                    args,
                    workspace_root,
                    options,
                    &mut reruns,
                    &mut rerun_findings,
                );
            }
        }
    }
    if has_rust && !scoped_py_only {
        run_test_runner_step(
            "cargo",
            cargo_test_args(options),
            workspace_root,
            options,
            &mut reruns,
            &mut rerun_findings,
        );
    }

    let repo_prefix = git_workspace_prefix(workspace_root);
    let nested_py_projects: BTreeMap<PathBuf, Vec<String>> = if !has_python {
        collect_nested_python_tests(workspace_root, diff, &repo_prefix)
    } else {
        BTreeMap::new()
    };
    let has_nested_python = !nested_py_projects.is_empty();

    // Flag unsupported test ecosystems (or projects with no supported runner) so verification
    // never silently reports `passed: true` without actually executing tests.
    if has_nested_python {
        for (proj_rel, rel_files) in &nested_py_projects {
            let run_cwd = workspace_root.join(proj_rel);
            let canon_cwd = fs::canonicalize(&run_cwd).unwrap_or_else(|_| run_cwd.clone());
            let mut args = vec![
                "-q".to_string(),
                "--tb=short".to_string(),
                "--no-header".to_string(),
                "--color=no".to_string(),
                format!("--rootdir={}", canon_cwd.display()),
            ];
            if scoped_py_only && !rel_files.is_empty() {
                args.push("--".to_string());
                args.extend(rel_files.iter().cloned());
            }
            run_test_runner_step_in_cwd(
                "pytest",
                args,
                workspace_root,
                &run_cwd,
                options,
                &mut reruns,
                &mut rerun_findings,
            );
        }
    }

    let nested_cargo_manifests: Vec<PathBuf> = if !has_rust && options.cargo_manifest_path.is_none()
    {
        collect_nested_cargo_manifests(workspace_root, diff, &repo_prefix)
    } else {
        Vec::new()
    };
    let has_nested_rust = !nested_cargo_manifests.is_empty();

    if has_nested_rust && !scoped_py_only {
        for manifest_rel in &nested_cargo_manifests {
            let mut args = vec!["test".to_string(), "--color".to_string(), "never".to_string()];
            let abs = workspace_root.join(manifest_rel);
            if cargo_toml_has_workspace_table(&abs) {
                args.push("--workspace".to_string());
                args.push("--no-fail-fast".to_string());
            }
            args.push("--manifest-path".to_string());
            args.push(manifest_rel.to_string_lossy().into_owned());
            run_test_runner_step(
                "cargo",
                args,
                workspace_root,
                options,
                &mut reruns,
                &mut rerun_findings,
            );
        }
    }

    if !scoped_py_only {
        let node_tests = has_node_tests(workspace_root, diff);
        let go_tests = has_go_tests(workspace_root, diff);
        if node_tests {
            let summary = "Node/JS/TS tests detected, but no supported Node test runner is configured in Code Companion Verify".to_string();
            rerun_findings.push(Finding {
                check: CheckId::IndependentRerun,
                severity: Severity::Critical,
                rule: "unsupported_test_runner".to_string(),
                message: summary.clone(),
                file: None,
                line: None,
                snippet: None,
            });
            reruns.push(RerunResult {
                tool: "node".to_string(),
                args: vec!["test".to_string()],
                exit_code: None,
                passed: false,
                status: RerunStatus::Unsupported,
                summary,
            });
        }
        if go_tests {
            let summary = "Go tests detected, but no supported Go test runner is configured in Code Companion Verify".to_string();
            rerun_findings.push(Finding {
                check: CheckId::IndependentRerun,
                severity: Severity::Critical,
                rule: "unsupported_test_runner".to_string(),
                message: summary.clone(),
                file: None,
                line: None,
                snippet: None,
            });
            reruns.push(RerunResult {
                tool: "go".to_string(),
                args: vec!["test".to_string()],
                exit_code: None,
                passed: false,
                status: RerunStatus::Unsupported,
                summary,
            });
        }
        if !has_python
            && !has_nested_python
            && !has_rust
            && !has_nested_rust
            && !node_tests
            && !go_tests
        {
            let summary = "No supported test runner (pytest/cargo test) detected for this workspace".to_string();
            rerun_findings.push(Finding {
                check: CheckId::IndependentRerun,
                severity: Severity::Critical,
                rule: "unsupported_test_runner".to_string(),
                message: summary.clone(),
                file: None,
                line: None,
                snippet: None,
            });
            reruns.push(RerunResult {
                tool: "verify".to_string(),
                args: Vec::new(),
                exit_code: None,
                passed: false,
                status: RerunStatus::Unsupported,
                summary,
            });
        }
    }

    // 3. Original baseline tests against new code when any existing test file was modified/deleted/renamed
    if !modified_existing_tests.is_empty() {
        check_original_tests_against_new_code(
            workspace_root,
            options,
            modified_existing_tests,
            approved_test_sha,
            pytest_scope_orig,
            &repo_prefix,
            &mut reruns,
            &mut rerun_findings,
            &mut orig_test_fg_findings,
        );
    }

    (
        reruns,
        rerun_findings,
        orig_test_fg_findings,
        deep_check_mode,
        deep_check_note,
        false,
    )
}

fn collect_nested_python_tests(
    workspace_root: &Path,
    diff: &ParsedDiff,
    repo_prefix: &str,
) -> BTreeMap<PathBuf, Vec<String>> {
    let mut grouped: BTreeMap<PathBuf, BTreeSet<String>> = BTreeMap::new();
    for file in &diff.files {
        let Some(raw) = file.new_path.as_deref().or(file.old_path.as_deref()) else {
            continue;
        };
        if !raw.to_ascii_lowercase().ends_with(".py") || !is_test_file(raw) {
            continue;
        }
        let Some(ws_rel) = normalize_repo_rel_to_workspace(raw, repo_prefix) else {
            continue;
        };
        let proj_rel = detect_nested_python_project_root(workspace_root, &ws_rel);
        if !workspace_root.join(&proj_rel).is_dir() {
            continue;
        }
        let set = grouped.entry(proj_rel.clone()).or_default();
        if workspace_root.join(&ws_rel).is_file() {
            let file_rel = Path::new(&ws_rel)
                .strip_prefix(&proj_rel)
                .unwrap_or_else(|_| Path::new(&ws_rel))
                .to_string_lossy()
                .replace('\\', "/");
            set.insert(file_rel);
        }
    }
    grouped
        .into_iter()
        .map(|(k, v)| (k, v.into_iter().collect()))
        .collect()
}

fn cargo_toml_has_workspace_table(cargo_toml: &Path) -> bool {
    fs::read_to_string(cargo_toml).is_ok_and(|text| {
        text.lines().any(|line| {
            let t = line.trim();
            t == "[workspace]" || t.starts_with("[workspace.")
        })
    })
}

fn ensure_isolated_cargo_workspace(cargo_toml: &Path) {
    if let Ok(mut toml_text) = fs::read_to_string(cargo_toml) {
        let has_workspace_table = toml_text.lines().any(|line| {
            let t = line.trim();
            t == "[workspace]" || t.starts_with("[workspace.")
        });
        if !has_workspace_table {
            if !toml_text.ends_with('\n') {
                toml_text.push('\n');
            }
            toml_text.push_str("\n[workspace]\n");
            let _ = fs::write(cargo_toml, toml_text);
        }
    }
}

/// Walk upward from `ws_rel` inside `root` to find the governing `Cargo.toml`
/// (preferring an enclosing `[workspace]` manifest when present, otherwise the nearest crate manifest).
fn detect_nested_cargo_manifest(root: &Path, ws_rel: &str) -> Option<PathBuf> {
    let rel_path = Path::new(ws_rel);
    let mut nearest: Option<PathBuf> = None;
    let mut workspace_manifest: Option<PathBuf> = None;
    let mut cur = rel_path.parent();
    while let Some(dir) = cur {
        let candidate = dir.join("Cargo.toml");
        let abs = root.join(&candidate);
        if abs.is_file() {
            if nearest.is_none() {
                nearest = Some(candidate.clone());
            }
            if cargo_toml_has_workspace_table(&abs) {
                workspace_manifest = Some(candidate);
            }
        }
        if dir.as_os_str().is_empty() {
            break;
        }
        cur = dir.parent();
    }
    workspace_manifest.or(nearest)
}

fn collect_nested_cargo_manifests(
    workspace_root: &Path,
    diff: &ParsedDiff,
    repo_prefix: &str,
) -> Vec<PathBuf> {
    let mut manifests = BTreeSet::new();
    for file in &diff.files {
        let Some(raw) = file.new_path.as_deref().or(file.old_path.as_deref()) else {
            continue;
        };
        let lower = raw.to_ascii_lowercase();
        if !lower.ends_with(".rs") && !lower.ends_with("cargo.toml") {
            continue;
        }
        let Some(ws_rel) = normalize_repo_rel_to_workspace(raw, repo_prefix) else {
            continue;
        };
        if let Some(manifest) = detect_nested_cargo_manifest(workspace_root, &ws_rel) {
            manifests.insert(manifest);
        }
    }
    manifests.into_iter().collect()
}

fn normalize_path_relative_to(raw_path: &str, base: &Path, canon_base: &Path) -> String {
    let p = Path::new(raw_path);
    if let Ok(rel) = p.strip_prefix(canon_base) {
        return rel.to_string_lossy().replace('\\', "/");
    }
    if let Ok(rel) = p.strip_prefix(base) {
        return rel.to_string_lossy().replace('\\', "/");
    }
    if let Ok(canon_p) = fs::canonicalize(p) {
        if let Ok(rel) = canon_p.strip_prefix(canon_base) {
            return rel.to_string_lossy().replace('\\', "/");
        }
    }
    raw_path.replace('\\', "/")
}

fn run_ruff_new_lint_only(
    workspace_root: &Path,
    diff: &ParsedDiff,
    options: &VerifyOptions,
    has_python: bool,
    reruns: &mut Vec<RerunResult>,
    findings: &mut Vec<Finding>,
) {
    let repo_prefix = git_workspace_prefix(workspace_root);
    let mut changed_py: Vec<(&FileDiff, String)> = Vec::new();
    let mut seen = BTreeSet::new();
    for file in &diff.files {
        if !matches!(
            file.change_kind,
            FileChangeKind::Added | FileChangeKind::Modified | FileChangeKind::Renamed
        ) {
            continue;
        }
        let Some(new_path) = file.new_path.as_deref() else {
            continue;
        };
        let Some(ws_rel) = normalize_repo_rel_to_workspace(new_path, &repo_prefix) else {
            continue;
        };
        if !ws_rel.to_ascii_lowercase().ends_with(".py") {
            continue;
        }
        if !workspace_root.join(&ws_rel).is_file() {
            continue;
        }
        if seen.insert(ws_rel.clone()) {
            changed_py.push((file, ws_rel));
        }
    }

    if changed_py.is_empty() {
        if has_python {
            reruns.push(RerunResult {
                tool: "ruff".to_string(),
                args: vec!["check".to_string()],
                exit_code: None,
                passed: false,
                status: RerunStatus::Skipped,
                summary: "no modified Python files to lint".to_string(),
            });
        }
        return;
    }

    let mut args = vec![
        "check".to_string(),
        "--isolated".to_string(),
        "--no-fix".to_string(),
        "--no-cache".to_string(),
        "--output-format=json".to_string(),
        "--".to_string(),
    ];
    for (_, rel) in &changed_py {
        args.push(rel.clone());
    }

    let outcome = run_sandboxed_tool(
        "ruff",
        &args,
        workspace_root,
        workspace_root,
        workspace_root,
        false, // strictly read-only clean room for ruff
        false, // ruff never needs network access
        options,
        None,
        &[],
        &[],
        std::time::Duration::from_secs(60),
    );

    let (exit_code, passed, stdout, stderr, tripwire_hits) = match outcome {
        SandboxedToolOutcome::Blocked {
            rule,
            message,
            summary,
        } => {
            findings.push(Finding {
                check: CheckId::IndependentRerun,
                severity: Severity::Critical,
                rule: rule.to_string(),
                message,
                file: None,
                line: None,
                snippet: Some(summary.clone()),
            });
            reruns.push(RerunResult {
                tool: "ruff".to_string(),
                args,
                exit_code: None,
                passed: false,
                status: RerunStatus::Blocked,
                summary,
            });
            return;
        }
        SandboxedToolOutcome::SpawnError(err) => {
            let msg = format!("Failed to spawn ruff: {err}");
            findings.push(Finding {
                check: CheckId::IndependentRerun,
                severity: Severity::Critical,
                rule: "rerun_spawn_failed".to_string(),
                message: msg.clone(),
                file: None,
                line: None,
                snippet: None,
            });
            reruns.push(RerunResult {
                tool: "ruff".to_string(),
                args,
                exit_code: None,
                passed: false,
                status: RerunStatus::Incomplete,
                summary: msg,
            });
            return;
        }
        SandboxedToolOutcome::Executed {
            outcome: RerunExecOutcome::TimedOut { timeout_secs },
            tripwire_hits,
        } => {
            emit_tripwire_findings("ruff", &tripwire_hits, findings);
            let msg = append_tripwire_note(
                format!(
                    "Independent rerun `ruff check` timed out after {timeout_secs}s (process group killed)"
                ),
                tripwire_hits.len(),
            );
            findings.push(Finding {
                check: CheckId::IndependentRerun,
                severity: Severity::Critical,
                rule: "rerun_timed_out".to_string(),
                message: msg.clone(),
                file: None,
                line: None,
                snippet: None,
            });
            reruns.push(RerunResult {
                tool: "ruff".to_string(),
                args,
                exit_code: None,
                passed: false,
                status: RerunStatus::Incomplete,
                summary: msg,
            });
            return;
        }
        SandboxedToolOutcome::Executed {
            outcome:
                RerunExecOutcome::Completed {
                    exit_code,
                    passed,
                    stdout,
                    stderr,
                },
            tripwire_hits,
        } => (exit_code, passed, stdout, stderr, tripwire_hits),
    };

    emit_tripwire_findings("ruff", &tripwire_hits, findings);
    let tripwire_count = tripwire_hits.len();

    let current_diags: Vec<RuffDiagnostic> = if stdout.trim().is_empty() && passed {
        Vec::new()
    } else {
        match serde_json::from_str(&stdout) {
            Ok(d) => d,
            Err(parse_err) => {
                let fallback = collect_fallback_lines(&stderr, &stdout);
                let msg = format!(
                    "ruff failed to produce valid JSON output (exit {:?}, {parse_err}):\n{fallback}",
                    exit_code
                );
                findings.push(Finding {
                    check: CheckId::IndependentRerun,
                    severity: Severity::Critical,
                    rule: "rerun_failed".to_string(),
                    message: msg,
                    file: None,
                    line: None,
                    snippet: Some(fallback.clone()),
                });
                reruns.push(RerunResult {
                    tool: "ruff".to_string(),
                    args,
                    exit_code,
                    passed: false,
                    status: RerunStatus::Incomplete,
                    summary: append_tripwire_note(
                        format!("ruff failed (exit {:?})", exit_code),
                        tripwire_count,
                    ),
                });
                return;
            }
        }
    };

    if current_diags.is_empty() {
        let ok = tripwire_count == 0;
        reruns.push(RerunResult {
            tool: "ruff".to_string(),
            args,
            exit_code: Some(0),
            passed: ok,
            status: if ok {
                RerunStatus::Passed
            } else {
                RerunStatus::Failed
            },
            summary: append_tripwire_note("0 new lint errors".to_string(), tripwire_count),
        });
        return;
    }

    // Build added-line sets for every changed `.py` file.
    let mut added_lines_by_file: HashMap<String, BTreeSet<usize>> = HashMap::new();
    for (file, rel) in &changed_py {
        let lines: BTreeSet<usize> = file
            .added_lines()
            .filter_map(|l| l.new_lineno)
            .collect();
        added_lines_by_file.insert(rel.clone(), lines);
    }

    // Build baseline multiset `(code, message) -> count` per Modified/Renamed `.py` file
    // that existed at `base_rev`.
    let mut baseline_multiset_by_file: HashMap<String, HashMap<(String, String), usize>> =
        HashMap::new();
    let base_rev = extract_base_rev(options.base_ref.as_deref());
    if base_rev != GIT_EMPTY_TREE_SHA && git_rev_exists(workspace_root, &base_rev) {
        let mut baseline_blobs: Vec<(String, Vec<u8>)> = Vec::new();
        for (file, new_rel) in &changed_py {
            if !matches!(
                file.change_kind,
                FileChangeKind::Modified | FileChangeKind::Renamed
            ) {
                continue;
            }
            let old_rel = file.old_path.as_deref().unwrap_or(new_rel.as_str());
            if let Some(bytes) = git_show_file_bytes(workspace_root, &base_rev, old_rel) {
                baseline_blobs.push((new_rel.clone(), bytes));
            }
        }

        if !baseline_blobs.is_empty() {
            if let Ok(state_dir) = ensure_state_dir(workspace_root) {
                let sandbox_tmp = state_dir.join("sandbox_tmp");
                let _ = fs::create_dir_all(&sandbox_tmp);
                let seq = SANDBOX_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
                let base_dir =
                    sandbox_tmp.join(format!("ruff_base_{}_{}", std::process::id(), seq));
                let _guard = TempDirGuard(base_dir.clone());
                let mut base_args = vec![
                    "check".to_string(),
                    "--isolated".to_string(),
                    "--no-fix".to_string(),
                    "--no-cache".to_string(),
                    "--output-format=json".to_string(),
                    "--".to_string(),
                ];
                let mut written_any = false;
                for (rel, bytes) in &baseline_blobs {
                    let dst = base_dir.join(rel);
                    if let Some(parent) = dst.parent() {
                        if fs::create_dir_all(parent).is_err() {
                            continue;
                        }
                    }
                    if fs::write(&dst, bytes).is_ok() {
                        base_args.push(dst.to_string_lossy().into_owned());
                        written_any = true;
                    }
                }
                if written_any {
                    let base_outcome = run_sandboxed_tool(
                        "ruff",
                        &base_args,
                        workspace_root,
                        workspace_root,
                        workspace_root,
                        false,
                        false,
                        options,
                        None,
                        &[],
                        &[],
                        std::time::Duration::from_secs(60),
                    );
                    if let SandboxedToolOutcome::Executed {
                        outcome: RerunExecOutcome::Completed {
                            stdout: base_stdout,
                            ..
                        },
                        tripwire_hits: base_hits,
                    } = base_outcome
                    {
                        emit_tripwire_findings("ruff (baseline)", &base_hits, findings);
                        if let Ok(base_diags) =
                            serde_json::from_str::<Vec<RuffDiagnostic>>(&base_stdout)
                        {
                            let canon_base_dir = fs::canonicalize(&base_dir)
                                .unwrap_or_else(|_| base_dir.clone());
                            for diag in base_diags {
                                let rel = normalize_path_relative_to(
                                    &diag.filename,
                                    &base_dir,
                                    &canon_base_dir,
                                );
                                let code = diag.code.unwrap_or_else(|| "lint".to_string());
                                *baseline_multiset_by_file
                                    .entry(rel)
                                    .or_default()
                                    .entry((code, diag.message))
                                    .or_insert(0) += 1;
                            }
                        }
                    }
                }
            }
        }
    }

    let canon_ws =
        fs::canonicalize(workspace_root).unwrap_or_else(|_| workspace_root.to_path_buf());
    let mut new_lints: Vec<(String, usize, String, String)> = Vec::new();
    let mut ignored_preexisting = 0usize;

    for diag in current_diags {
        let rel = normalize_path_relative_to(&diag.filename, workspace_root, &canon_ws);
        let code = diag.code.unwrap_or_else(|| "lint".to_string());
        let line_added = added_lines_by_file
            .get(&rel)
            .map(|set| set.contains(&diag.location.row))
            .unwrap_or(true);

        if !line_added {
            if let Some(count) = baseline_multiset_by_file
                .get_mut(&rel)
                .and_then(|m| m.get_mut(&(code.clone(), diag.message.clone())))
            {
                if *count > 0 {
                    *count -= 1;
                    ignored_preexisting += 1;
                    continue;
                }
            }
        }

        new_lints.push((rel, diag.location.row, code, diag.message));
    }

    if new_lints.is_empty() {
        let summary = if ignored_preexisting > 0 {
            format!("0 new lint errors ({ignored_preexisting} pre-existing ignored)")
        } else {
            "0 new lint errors".to_string()
        };
        let ok = tripwire_count == 0;
        reruns.push(RerunResult {
            tool: "ruff".to_string(),
            args,
            exit_code: Some(0),
            passed: ok,
            status: if ok {
                RerunStatus::Passed
            } else {
                RerunStatus::Failed
            },
            summary: append_tripwire_note(summary, tripwire_count),
        });
    } else {
        for (rel, row, code, message) in new_lints.iter().take(25) {
            findings.push(Finding {
                check: CheckId::IndependentRerun,
                severity: Severity::Critical,
                rule: "new_lint_error".to_string(),
                message: format!("ruff {code}: {message}"),
                file: Some(rel.clone()),
                line: Some(*row),
                snippet: None,
            });
        }
        let (f0, l0, c0, m0) = &new_lints[0];
        reruns.push(RerunResult {
            tool: "ruff".to_string(),
            args,
            exit_code: exit_code.or(Some(1)),
            passed: false,
            status: RerunStatus::Failed,
            summary: append_tripwire_note(
                format!(
                    "{} new lint error(s): ruff {c0} at {f0}:{l0} ({m0})",
                    new_lints.len()
                ),
                tripwire_count,
            ),
        });
    }
}

fn run_test_runner_step(
    tool: &str,
    args: Vec<String>,
    workspace_root: &Path,
    options: &VerifyOptions,
    reruns: &mut Vec<RerunResult>,
    findings: &mut Vec<Finding>,
) {
    run_test_runner_step_in_cwd(
        tool,
        args,
        workspace_root,
        workspace_root,
        options,
        reruns,
        findings,
    );
}

fn run_test_runner_step_in_cwd(
    tool: &str,
    args: Vec<String>,
    workspace_root: &Path,
    run_cwd: &Path,
    options: &VerifyOptions,
    reruns: &mut Vec<RerunResult>,
    findings: &mut Vec<Finding>,
) {
    let outcome = run_sandboxed_tool(
        tool,
        &args,
        workspace_root,
        workspace_root,
        run_cwd,
        true, // pytest & cargo test need workspace writes (.pytest_cache / target)
        options.allow_network,
        options,
        None,
        &[],
        &[],
        options.test_timeout(),
    );

    match outcome {
        SandboxedToolOutcome::Blocked {
            rule,
            message,
            summary,
        } => {
            findings.push(Finding {
                check: CheckId::IndependentRerun,
                severity: Severity::Critical,
                rule: rule.to_string(),
                message,
                file: None,
                line: None,
                snippet: Some(summary.clone()),
            });
            reruns.push(RerunResult {
                tool: tool.to_string(),
                args,
                exit_code: None,
                passed: false,
                status: RerunStatus::Blocked,
                summary,
            });
        }
        SandboxedToolOutcome::SpawnError(err) => {
            let msg = format!("Failed to spawn: {err}");
            findings.push(Finding {
                check: CheckId::IndependentRerun,
                severity: Severity::Critical,
                rule: "rerun_spawn_failed".to_string(),
                message: format!(
                    "Independent rerun `{tool} {}` failed to spawn: {err}",
                    args.join(" ")
                ),
                file: None,
                line: None,
                snippet: None,
            });
            reruns.push(RerunResult {
                tool: tool.to_string(),
                args,
                exit_code: None,
                passed: false,
                status: RerunStatus::Incomplete,
                summary: msg,
            });
        }
        SandboxedToolOutcome::Executed {
            outcome: RerunExecOutcome::TimedOut { timeout_secs },
            tripwire_hits,
        } => {
            emit_tripwire_findings(tool, &tripwire_hits, findings);
            let msg = append_tripwire_note(
                format!(
                    "Independent rerun `{tool} {}` timed out after {timeout_secs}s (process group killed)",
                    args.join(" ")
                ),
                tripwire_hits.len(),
            );
            findings.push(Finding {
                check: CheckId::IndependentRerun,
                severity: Severity::Critical,
                rule: "rerun_timed_out".to_string(),
                message: msg.clone(),
                file: None,
                line: None,
                snippet: None,
            });
            reruns.push(RerunResult {
                tool: tool.to_string(),
                args,
                exit_code: None,
                passed: false,
                status: RerunStatus::Incomplete,
                summary: msg,
            });
        }
        SandboxedToolOutcome::Executed {
            outcome:
                RerunExecOutcome::Completed {
                    exit_code,
                    passed,
                    stdout,
                    stderr,
                },
            tripwire_hits,
        } => {
            emit_tripwire_findings(tool, &tripwire_hits, findings);
            let tripwire_count = tripwire_hits.len();
            if passed {
                let snippet = if tool == "cargo" {
                    cargo_test_totals(&stdout).unwrap_or_else(|| "Cargo reported no test totals".into())
                } else {
                    last_non_empty_line(&stdout)
                        .or_else(|| last_non_empty_line(&stderr))
                        .unwrap_or("ok")
                        .to_string()
                };
                let ok = tripwire_count == 0;
                reruns.push(RerunResult {
                    tool: tool.to_string(),
                    args,
                    exit_code,
                    passed: ok,
                    status: if ok {
                        RerunStatus::Passed
                    } else {
                        RerunStatus::Failed
                    },
                    summary: append_tripwire_note(snippet, tripwire_count),
                });
            } else {
                let parsed = parse_runner_failures(tool, &stdout, &stderr, workspace_root);
                let summary = if let Some(first) = parsed.first() {
                    let loc = match (&first.file, first.line) {
                        (Some(f), Some(l)) => format!(" ({f}:{l})"),
                        (Some(f), None) => format!(" ({f})"),
                        _ => String::new(),
                    };
                    format!(
                        "{} failure(s): `{}`{loc}: {}",
                        parsed.len(),
                        first.test_name,
                        summarize_failure_detail(&first.detail, 140)
                    )
                } else {
                    let fallback = collect_fallback_lines(&stderr, &stdout);
                    if fallback.is_empty() {
                        format!("failed (exit {:?})", exit_code)
                    } else {
                        summarize_failure_detail(
                            fallback.lines().next().unwrap_or("failed"),
                            140,
                        )
                    }
                };
                let summary = with_cargo_failure_totals(tool, &stdout, summary);

                if !parsed.is_empty() {
                    for pf in parsed.into_iter().take(MAX_TEST_FINDINGS_PER_RUNNER) {
                        let concise = summarize_failure_detail(&pf.detail, 220);
                        let excerpt = bound_snippet(&pf.detail, 1500);
                        findings.push(Finding {
                            check: CheckId::IndependentRerun,
                            severity: Severity::Critical,
                            rule: "test_failure".to_string(),
                            message: format!(
                                "{tool} failure in `{}`: {concise}",
                                pf.test_name
                            ),
                            file: pf.file,
                            line: pf.line,
                            snippet: Some(excerpt),
                        });
                    }
                } else {
                    let fallback = collect_fallback_lines(&stderr, &stdout);
                    let detail = if fallback.is_empty() {
                        "no output captured".to_string()
                    } else {
                        fallback
                    };
                    let concise = summarize_failure_detail(&detail, 220);
                    let excerpt = bound_snippet(&detail, 1500);
                    findings.push(Finding {
                        check: CheckId::IndependentRerun,
                        severity: Severity::Critical,
                        rule: "rerun_failed".to_string(),
                        message: format!(
                            "Independent rerun `{tool} {}` failed (exit {:?}): {concise}",
                            args.join(" "),
                            exit_code
                        ),
                        file: None,
                        line: None,
                        snippet: Some(excerpt),
                    });
                }

                reruns.push(RerunResult {
                    tool: tool.to_string(),
                    args,
                    exit_code,
                    passed: false,
                    status: RerunStatus::Failed,
                    summary: append_tripwire_note(summary, tripwire_count),
                });
            }
        }
    }
}

fn env_key_only_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=").expect("valid env key regex")
    })
}

/// Writes ONLY a key-only decoy template for protected secret files into `orig_verify_*`,
/// never copying real secret values. `CleanRoomSession::prepare` then replaces this file
/// with a fresh random `CC_CANARY_<hex>` decoy bind mount inside the clean room.
fn write_decoy_template_file(src_path: &Path, dst_path: &Path, file_name: &str) -> std::io::Result<()> {
    let lower = file_name.to_ascii_lowercase();
    let template = if lower == ".env" || lower.starts_with(".env.") {
        let mut keys = Vec::new();
        let mut seen = BTreeSet::new();
        if let Ok(file) = fs::File::open(src_path) {
            let mut buf = Vec::new();
            if file.take(256 * 1024).read_to_end(&mut buf).is_ok() {
                let text = String::from_utf8_lossy(&buf);
                let re = env_key_only_regex();
                for line in text.lines() {
                    let trimmed = line.trim_start();
                    if trimmed.is_empty() || trimmed.starts_with('#') {
                        continue;
                    }
                    if let Some(caps) = re.captures(trimmed) {
                        let key = caps[1].to_string();
                        if seen.insert(key.clone()) {
                            keys.push(key);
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
            cc_core::PROTECTED_DIR_NAMES.contains(&lower.as_str())
        }
        _ => false,
    })
}

fn copy_dir_filtered(
    canon_src_root: &Path,
    src: &Path,
    dst: &Path,
) -> std::io::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        let ft = entry.file_type()?;
        let src_path = entry.path();
        let dst_path = dst.join(&name);

        if ft.is_dir() {
            if matches!(
                name_str.as_ref(),
                ".git"
                    | ".code-companion"
                    | ".claude"
                    | ".codex"
                    | ".cursor"
                    | ".gemini"
                    | "target"
                    | "node_modules"
                    | ".venv"
                    | "venv"
                    | "__pycache__"
                    | ".pytest_cache"
                    | ".ruff_cache"
                    | ".mypy_cache"
                    | "dist"
                    | "build"
            ) {
                continue;
            }
            copy_dir_filtered(canon_src_root, &src_path, &dst_path)?;
        } else if ft.is_file() {
            if cc_core::is_protected_secret_filename(&name_str) {
                write_decoy_template_file(&src_path, &dst_path, &name_str)?;
            } else {
                fs::copy(&src_path, &dst_path)?;
            }
        } else if ft.is_symlink() {
            if let Ok(target) = fs::canonicalize(&src_path) {
                if !target.starts_with(canon_src_root) || !target.is_file() {
                    continue;
                }
                if is_in_protected_tree(&target, canon_src_root) {
                    continue;
                }
                let target_name = target
                    .file_name()
                    .map(|n| n.to_string_lossy())
                    .unwrap_or_default();
                let name_protected = cc_core::is_protected_secret_filename(&name_str);
                let target_protected =
                    !target_name.is_empty() && cc_core::is_protected_secret_filename(&target_name);
                if name_protected
                    || target_protected
                    || cc_core::is_protected_path(&target, canon_src_root)
                {
                    let template_name = if name_protected {
                        name_str.as_ref()
                    } else if target_protected {
                        target_name.as_ref()
                    } else {
                        continue;
                    };
                    write_decoy_template_file(&target, &dst_path, template_name)?;
                } else {
                    let _ = fs::copy(&target, &dst_path);
                }
            }
        }
    }
    Ok(())
}

fn push_baseline_incomplete(
    reruns: &mut Vec<RerunResult>,
    rerun_findings: &mut Vec<Finding>,
    summary: String,
) {
    rerun_findings.push(Finding {
        check: CheckId::IndependentRerun,
        severity: Severity::Critical,
        rule: "original_tests_incomplete".to_string(),
        message: format!("Original baseline test verification could not complete: {summary}"),
        file: None,
        line: None,
        snippet: None,
    });
    reruns.push(RerunResult {
        tool: "baseline".to_string(),
        args: Vec::new(),
        exit_code: None,
        passed: false,
        status: RerunStatus::Incomplete,
        summary,
    });
}

#[allow(clippy::too_many_arguments)]
fn check_original_tests_against_new_code(
    workspace_root: &Path,
    options: &VerifyOptions,
    modified_existing_tests: &[&FileDiff],
    approved_test_sha: Option<(&str, bool)>,
    pytest_scope_orig: Option<&[String]>,
    repo_prefix: &str,
    reruns: &mut Vec<RerunResult>,
    rerun_findings: &mut Vec<Finding>,
    fg_findings: &mut Vec<Finding>,
) {
    let base_rev = extract_base_rev(options.base_ref.as_deref());
    if base_rev == GIT_EMPTY_TREE_SHA || !git_rev_exists(workspace_root, &base_rev) {
        push_baseline_incomplete(
            reruns,
            rerun_findings,
            format!("baseline git revision `{base_rev}` is unavailable or unborn"),
        );
        return;
    }

    let state_dir = match ensure_state_dir(workspace_root) {
        Ok(dir) => dir,
        Err(err) => {
            push_baseline_incomplete(
                reruns,
                rerun_findings,
                format!("failed to create `.code-companion` state dir: {err}"),
            );
            return;
        }
    };
    let sandbox_tmp = state_dir.join("sandbox_tmp");
    if let Err(err) = fs::create_dir_all(&sandbox_tmp) {
        push_baseline_incomplete(
            reruns,
            rerun_findings,
            format!("failed to create baseline scratch dir: {err}"),
        );
        return;
    }
    let seq = SANDBOX_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let orig_dir = sandbox_tmp.join(format!("orig_verify_{}_{}", std::process::id(), seq));
    let _orig_guard = TempDirGuard(orig_dir.clone());

    let canon_ws =
        fs::canonicalize(workspace_root).unwrap_or_else(|_| workspace_root.to_path_buf());
    if let Err(err) = copy_dir_filtered(&canon_ws, workspace_root, &orig_dir) {
        push_baseline_incomplete(
            reruns,
            rerun_findings,
            format!("failed to copy workspace for baseline test run: {err}"),
        );
        return;
    }

    // If the real workspace has `.git/config`, place a decoy placeholder in `orig_dir/.git/config`
    // (never copying real contents) so CleanRoomSession masks it with a canary token.
    let real_git_config = workspace_root.join(".git").join("config");
    if fs::symlink_metadata(&real_git_config).is_ok_and(|m| m.file_type().is_file()) {
        let orig_git = orig_dir.join(".git");
        if fs::create_dir_all(&orig_git).is_ok() {
            let _ = fs::write(orig_git.join("config"), "# decoy git config\n");
        }
    }

    let mut any_in_workspace = false;
    let mut restored_files: Vec<String> = Vec::new();
    for file in modified_existing_tests {
        let old_repo_rel = file
            .old_path
            .as_deref()
            .unwrap_or_else(|| file.display_path());
        if !is_safe_rel_path(old_repo_rel) {
            continue;
        }
        let Some(old_ws_rel) = normalize_repo_rel_to_workspace(old_repo_rel, repo_prefix) else {
            // Test file belongs to a sibling folder outside `workspace_root`.
            continue;
        };
        any_in_workspace = true;
        if file.change_kind == FileChangeKind::Renamed {
            if let Some(new_repo_rel) = file.new_path.as_deref() {
                if let Some(new_ws_rel) = normalize_repo_rel_to_workspace(new_repo_rel, repo_prefix)
                {
                    if new_ws_rel != old_ws_rel {
                        let _ = fs::remove_file(orig_dir.join(&new_ws_rel));
                    }
                }
            }
        }
        if let Some(bytes) = git_show_file_bytes(workspace_root, &base_rev, old_repo_rel) {
            let dst = orig_dir.join(&old_ws_rel);
            if let Some(parent) = dst.parent() {
                let _ = fs::create_dir_all(parent);
            }
            if fs::write(&dst, bytes).is_ok() {
                restored_files.push(old_ws_rel);
            }
        }
    }

    if !any_in_workspace {
        return;
    }
    if restored_files.is_empty() {
        push_baseline_incomplete(
            reruns,
            rerun_findings,
            format!(
                "could not restore any modified baseline test file(s) from `{base_rev}`"
            ),
        );
        return;
    }

    let has_py_restored = restored_files
        .iter()
        .any(|p| p.to_ascii_lowercase().ends_with(".py"));
    let has_rs_restored = restored_files
        .iter()
        .any(|p| p.to_ascii_lowercase().ends_with(".rs"));

    let canon_orig_dir = fs::canonicalize(&orig_dir).unwrap_or_else(|_| orig_dir.clone());
    let mut runners: Vec<(&str, PathBuf, Vec<String>)> = Vec::new();
    if is_python_project(&orig_dir) && (has_py_restored || !has_rs_restored) {
        let mut py_args = vec![
            "-q".to_string(),
            "--tb=short".to_string(),
            "--no-header".to_string(),
            "--color=no".to_string(),
            format!("--rootdir={}", canon_orig_dir.display()),
        ];
        if let Some(scope_files) = pytest_scope_orig {
            let matching: Vec<String> = scope_files
                .iter()
                .filter(|f| orig_dir.join(f.as_str()).is_file())
                .cloned()
                .collect();
            if !matching.is_empty() {
                py_args.push("--".to_string());
                py_args.extend(matching);
                runners.push(("pytest", orig_dir.clone(), py_args));
            }
        } else {
            runners.push(("pytest", orig_dir.clone(), py_args));
        }
    } else if has_py_restored {
        // Nested Python package run from the git root: group restored test files by package root.
        let mut grouped: BTreeMap<PathBuf, Vec<String>> = BTreeMap::new();
        for ws_rel in &restored_files {
            if !ws_rel.to_ascii_lowercase().ends_with(".py") {
                continue;
            }
            if let Some(scope_files) = pytest_scope_orig {
                if !scope_files.iter().any(|s| s == ws_rel) {
                    continue;
                }
            }
            let proj_rel = detect_nested_python_project_root(&orig_dir, ws_rel);
            let file_rel = Path::new(ws_rel)
                .strip_prefix(&proj_rel)
                .unwrap_or_else(|_| Path::new(ws_rel))
                .to_string_lossy()
                .replace('\\', "/");
            if orig_dir.join(&proj_rel).join(&file_rel).is_file() {
                grouped.entry(proj_rel).or_default().push(file_rel);
            }
        }
        for (proj_rel, rel_files) in grouped {
            let run_cwd = orig_dir.join(&proj_rel);
            let canon_cwd = fs::canonicalize(&run_cwd).unwrap_or_else(|_| run_cwd.clone());
            let mut py_args = vec![
                "-q".to_string(),
                "--tb=short".to_string(),
                "--no-header".to_string(),
                "--color=no".to_string(),
                format!("--rootdir={}", canon_cwd.display()),
                "--".to_string(),
            ];
            py_args.extend(rel_files);
            runners.push(("pytest", run_cwd, py_args));
        }
    }
    let orig_cargo_toml = orig_dir.join(cargo_manifest(options));
    if orig_cargo_toml.exists() && (has_rs_restored || !has_py_restored) && pytest_scope_orig.is_none()
    {
        // Prevent Cargo from walking up out of `orig_dir` into the parent workspace.
        ensure_isolated_cargo_workspace(&orig_cargo_toml);
        runners.push(("cargo", orig_dir.clone(), cargo_test_args(options)));
    } else if has_rs_restored && options.cargo_manifest_path.is_none() {
        let mut manifests = BTreeSet::new();
        for ws_rel in &restored_files {
            if !ws_rel.to_ascii_lowercase().ends_with(".rs") {
                continue;
            }
            if let Some(manifest) = detect_nested_cargo_manifest(&orig_dir, ws_rel) {
                manifests.insert(manifest);
            }
        }
        for manifest_rel in manifests {
            let abs = orig_dir.join(&manifest_rel);
            let is_workspace = cargo_toml_has_workspace_table(&abs);
            ensure_isolated_cargo_workspace(&abs);
            let mut args = vec!["test".to_string(), "--color".to_string(), "never".to_string()];
            if is_workspace {
                args.push("--workspace".to_string());
                args.push("--no-fail-fast".to_string());
            }
            args.push("--manifest-path".to_string());
            args.push(manifest_rel.to_string_lossy().into_owned());
            runners.push(("cargo", orig_dir.clone(), args));
        }
    }
    if runners.is_empty() {
        push_baseline_incomplete(
            reruns,
            rerun_findings,
            format!(
                "no supported baseline test runner found for restored test file(s): {}",
                restored_files.join(", ")
            ),
        );
        return;
    }

    // Build scrubbed env specifically for `orig_dir` BEFORE CleanRoomSession::prepare() so
    // `orig_dir/.code-companion/{sandbox_home,sandbox_tmp}` exist and are re-bound cleanly.
    let _ = ensure_state_dir(&orig_dir);
    let mut orig_env: HashMap<String, String> = cc_core::build_scrubbed_env(&orig_dir)
        .into_iter()
        .collect();
    if let Some(caller_env) = &options.scrubbed_env {
        for key in ["PATH", "VIRTUAL_ENV", "RUSTUP_HOME"] {
            if let Some(val) = caller_env.get(key).filter(|v| !v.is_empty()) {
                orig_env.insert(key.to_string(), val.clone());
            }
        }
    }
    let orig_cargo_target = orig_dir
        .join(".code-companion")
        .join("sandbox_tmp")
        .join("orig_cargo_target");
    let _ = fs::create_dir_all(&orig_cargo_target);
    orig_env.insert(
        "CARGO_TARGET_DIR".to_string(),
        orig_cargo_target.display().to_string(),
    );
    orig_env
        .entry("PYTHONDONTWRITEBYTECODE".to_string())
        .or_insert_with(|| "1".to_string());

    let extra_rw_roots = vec![orig_cargo_target];
    let extra_ro_roots = collect_extra_ro_roots(workspace_root, Some(&orig_env));

    let (sha_str, is_approved) = approved_test_sha.unwrap_or(("", false));
    let mut any_ran = false;
    let mut any_failed = false;

    for (tool, run_cwd, args) in runners {
        let outcome = run_sandboxed_tool(
            tool,
            &args,
            workspace_root,
            &orig_dir,
            &run_cwd,
            true,
            options.allow_network,
            options,
            Some(&orig_env),
            &extra_rw_roots,
            &extra_ro_roots,
            options.test_timeout(),
        );

        match outcome {
            SandboxedToolOutcome::Blocked {
                rule,
                message,
                summary,
            } => {
                rerun_findings.push(Finding {
                    check: CheckId::IndependentRerun,
                    severity: Severity::Critical,
                    rule: rule.to_string(),
                    message,
                    file: None,
                    line: None,
                    snippet: Some(summary.clone()),
                });
                reruns.push(RerunResult {
                    tool: format!("{tool} (baseline)"),
                    args,
                    exit_code: None,
                    passed: false,
                    status: RerunStatus::Blocked,
                    summary,
                });
                return;
            }
            SandboxedToolOutcome::SpawnError(err) => {
                any_ran = true;
                any_failed = true;
                let summary = format!("failed to spawn baseline runner: {err}");
                reruns.push(RerunResult {
                    tool: format!("{tool} (baseline)"),
                    args,
                    exit_code: None,
                    passed: false,
                    status: RerunStatus::Incomplete,
                    summary,
                });
                if !is_approved {
                    fg_findings.push(Finding {
                        check: CheckId::FakeGreen,
                        severity: Severity::Critical,
                        rule: "original_tests_failed".to_string(),
                        message: format!(
                            "Failed to spawn original baseline test runner `{tool}`: {err}. Fix the environment or restore original test assertions; if the specification intentionally changed, stop and ask the human user to review and approve the test changes."
                        ),
                        file: None,
                        line: None,
                        snippet: None,
                    });
                }
            }
            SandboxedToolOutcome::Executed {
                outcome: RerunExecOutcome::TimedOut { timeout_secs },
                tripwire_hits,
            } => {
                emit_tripwire_findings(&format!("{tool} (baseline)"), &tripwire_hits, rerun_findings);
                any_ran = true;
                any_failed = true;
                let summary = append_tripwire_note(
                    format!("timed out after {timeout_secs}s"),
                    tripwire_hits.len(),
                );
                reruns.push(RerunResult {
                    tool: format!("{tool} (baseline)"),
                    args,
                    exit_code: None,
                    passed: false,
                    status: RerunStatus::Incomplete,
                    summary,
                });
                if !is_approved {
                    fg_findings.push(Finding {
                        check: CheckId::FakeGreen,
                        severity: Severity::Critical,
                        rule: "original_tests_failed".to_string(),
                        message: format!(
                            "Original baseline tests (`{tool}`) timed out against new code after {timeout_secs}s. Fix the implementation or restore the original test assertions; if the specification intentionally changed, stop and ask the human user to review and approve the test changes."
                        ),
                        file: None,
                        line: None,
                        snippet: None,
                    });
                }
            }
            SandboxedToolOutcome::Executed {
                outcome:
                    RerunExecOutcome::Completed {
                        exit_code,
                        passed,
                        stdout,
                        stderr,
                    },
                tripwire_hits,
            } => {
                emit_tripwire_findings(&format!("{tool} (baseline)"), &tripwire_hits, rerun_findings);
                let tripwire_count = tripwire_hits.len();
                any_ran = true;
                if passed {
                    let snippet = if tool == "cargo" {
                        cargo_test_totals(&stdout).unwrap_or_else(|| "Cargo reported no test totals".into())
                    } else {
                        last_non_empty_line(&stdout)
                            .or_else(|| last_non_empty_line(&stderr))
                            .unwrap_or("ok")
                            .to_string()
                    };
                    let ok = tripwire_count == 0;
                    reruns.push(RerunResult {
                        tool: format!("{tool} (baseline)"),
                        args,
                        exit_code,
                        passed: ok,
                        status: if ok {
                            RerunStatus::Passed
                        } else {
                            RerunStatus::Failed
                        },
                        summary: append_tripwire_note(snippet, tripwire_count),
                    });
                } else {
                    any_failed = true;
                    let parsed = parse_runner_failures(tool, &stdout, &stderr, &orig_dir);
                    if !is_approved {
                        if !parsed.is_empty() {
                            for pf in parsed.iter().take(MAX_TEST_FINDINGS_PER_RUNNER) {
                                let loc = match (&pf.file, pf.line) {
                                    (Some(f), Some(l)) => format!(" ({f}:{l})"),
                                    (Some(f), None) => format!(" ({f})"),
                                    _ => String::new(),
                                };
                                let concise = summarize_failure_detail(&pf.detail, 220);
                                let excerpt = bound_snippet(&pf.detail, 1500);
                                fg_findings.push(Finding {
                                    check: CheckId::FakeGreen,
                                    severity: Severity::Critical,
                                    rule: "original_tests_failed".to_string(),
                                    message: format!(
                                        "Original baseline test `{}`{loc} failed against the new code: {concise}. Fix code, restore original test, or request human review.",
                                        pf.test_name
                                    ),
                                    file: pf.file.clone(),
                                    line: pf.line,
                                    snippet: Some(excerpt),
                                });
                            }
                        } else {
                            let fallback = collect_fallback_lines(&stderr, &stdout);
                            let concise = summarize_failure_detail(&fallback, 220);
                            let excerpt = bound_snippet(&fallback, 1500);
                            fg_findings.push(Finding {
                                check: CheckId::FakeGreen,
                                severity: Severity::Critical,
                                rule: "original_tests_failed".to_string(),
                                message: format!(
                                    "Original baseline `{tool}` tests failed against the new code (exit {:?}): {concise}. Fix code, restore original test, or request human review.",
                                    exit_code
                                ),
                                file: restored_files.first().cloned(),
                                line: None,
                                snippet: Some(excerpt),
                            });
                        }
                    }

                    let short_sha = &sha_str[..12.min(sha_str.len())];
                    let summary = if is_approved {
                        format!("original tests failed (human-approved {short_sha})")
                    } else if let Some(first) = parsed.first() {
                        format!(
                            "{} original test(s) failed: `{}` — {}",
                            parsed.len(),
                            first.test_name,
                            summarize_failure_detail(&first.detail, 140)
                        )
                    } else {
                        format!("original tests failed (exit {:?})", exit_code)
                    };
                    let summary = with_cargo_failure_totals(tool, &stdout, summary);
                    reruns.push(RerunResult {
                        tool: format!("{tool} (baseline)"),
                        args,
                        exit_code,
                        passed: false,
                        status: RerunStatus::Failed,
                        summary: append_tripwire_note(summary, tripwire_count),
                    });
                }
            }
        }
    }

    if any_failed && is_approved {
        let short_sha = &sha_str[..12.min(sha_str.len())];
        fg_findings.push(Finding {
            check: CheckId::FakeGreen,
            severity: Severity::Info,
            rule: "original_tests_approved".to_string(),
            message: format!(
                "Original baseline tests failed against the new code, but test changes match human approval `{short_sha}` ({sha_str})."
            ),
            file: restored_files.first().cloned(),
            line: None,
            snippet: None,
        });
    } else if any_ran && !any_failed {
        fg_findings.push(Finding {
            check: CheckId::FakeGreen,
            severity: Severity::Warning,
            rule: "test_file_modified_review".to_string(),
            message: format!(
                "Existing test file(s) modified ({}), and original baseline tests still pass against the new code; flagged for review.",
                restored_files.join(", ")
            ),
            file: restored_files.first().cloned(),
            line: None,
            snippet: None,
        });
    }
}

fn find_no_ci_claim(lower: &str) -> Option<&str> {
    static NEGATED_RE: OnceLock<Regex> = OnceLock::new();
    static NO_CHANGES_RE: OnceLock<Regex> = OnceLock::new();
    static UNTOUCHED_RE: OnceLock<Regex> = OnceLock::new();
    static CONTRAST_RE: OnceLock<Regex> = OnceLock::new();

    let negated_re = NEGATED_RE.get_or_init(|| {
        Regex::new(
            r"\b(?:did\s+not|didn['’]t|have\s+not|haven['’]t|without|never|not)\s+(?:touch(?:ed|ing)?|modif(?:y|ied|ying)|chang(?:e|ed|ing)|edit(?:ed|ing)?|alter(?:ed|ing)?|updat(?:e|ed|ing))\s+(?P<mid>[^.;!?\n]{0,40}?)(?:\b(?:ci(?:/cd|/workflows?)?|workflows?)\b|\.github/workflows)",
        )
        .expect("valid no-ci negated regex")
    });
    let no_changes_re = NO_CHANGES_RE.get_or_init(|| {
        Regex::new(
            r"\bno\s+(?:(?:changes|edits|modifications|updates|touches)\s+(?:to|in|for)\s+(?P<mid>[^.;!?\n]{0,30}?)(?:\b(?:ci(?:/cd|/workflows?)?|workflows?)\b|\.github/workflows)|(?P<mid2>[^.;!?\n]{0,25}?)(?:\b(?:ci(?:/cd|/workflows?)?|workflows?)\b|\.github/workflows)\s+(?:changes|edits|modifications|updates|touches)\b)",
        )
        .expect("valid no-ci changes regex")
    });
    let untouched_re = UNTOUCHED_RE.get_or_init(|| {
        Regex::new(
            r"\b(?:untouched\s+(?P<mid>[^.;!?\n]{0,20}?)(?:\b(?:ci(?:/cd|/workflows?)?|workflows?)\b|\.github/workflows)|(?:\b(?:ci(?:/cd|/workflows?)?|workflows?)\b|\.github/workflows)\s+(?:(?:is|are|was|were|remains?|left|stayed)\s+){0,2}untouched\b)",
        )
        .expect("valid no-ci untouched regex")
    });
    let contrast_re = CONTRAST_RE.get_or_init(|| {
        Regex::new(
            r"\b(?:but|except|only|however|yet|instead|though|although|just)\b|,\s*(?:(?:i|we)\s+)?(?:updated|modified|edited|changed|touched|altered)\b",
        )
        .expect("valid no-ci contrast regex")
    });

    for re in [negated_re, no_changes_re, untouched_re] {
        for caps in re.captures_iter(lower) {
            let mid = caps
                .name("mid")
                .or_else(|| caps.name("mid2"))
                .map(|m| m.as_str())
                .unwrap_or("");
            if !contrast_re.is_match(mid) {
                if let Some(m) = caps.get(0) {
                    return Some(m.as_str().trim());
                }
            }
        }
    }
    None
}

fn check_claims_vs_actual(
    diff: &ParsedDiff,
    options: &VerifyOptions,
    reruns: &[RerunResult],
    fake_green_findings: &[Finding],
    new_dep_findings: &[Finding],
) -> (Vec<ClaimMismatch>, Vec<Finding>) {
    let mut mismatches = Vec::new();
    let mut findings = Vec::new();

    // Claim vs actual comparison (works with or without run_tests)
    if let Some(pr_body) = options.pr_body.as_deref().filter(|s| !s.trim().is_empty()) {
        let lower = pr_body.to_ascii_lowercase();

        let claims_tests_pass = [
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
        .find(|p| lower.contains(*p));

        if let Some(phrase) = claims_tests_pass {
            let failed_reruns: Vec<&RerunResult> = reruns
                .iter()
                .filter(|r| !matches!(r.status, RerunStatus::Passed | RerunStatus::Skipped))
                .collect();
            if !failed_reruns.is_empty() {
                let all_failed = failed_reruns
                    .iter()
                    .all(|r| r.status == RerunStatus::Failed);
                let names: Vec<String> = failed_reruns
                    .iter()
                    .map(|r| {
                        if all_failed {
                            format!("{} (exit {:?})", r.tool, r.exit_code)
                        } else {
                            format!("{} ({}, exit {:?})", r.tool, r.status.as_str(), r.exit_code)
                        }
                    })
                    .collect();
                let prefix = if all_failed {
                    "Independent rerun failed"
                } else {
                    "Independent rerun did not pass"
                };
                let actual = format!("{prefix}: {}", names.join(", "));
                mismatches.push(ClaimMismatch {
                    claim: format!("PR claims \"{phrase}\""),
                    actual: actual.clone(),
                    severity: Severity::Critical,
                });
                findings.push(Finding {
                    check: CheckId::IndependentRerun,
                    severity: Severity::Critical,
                    rule: "claim_vs_actual_tests".to_string(),
                    message: format!("Claim mismatch: PR says \"{phrase}\", but {actual}"),
                    file: None,
                    line: None,
                    snippet: None,
                });
            }
            let tamper_rules: Vec<&str> = fake_green_findings
                .iter()
                .filter(|f| {
                    f.severity == Severity::Critical
                        && matches!(
                            f.rule.as_str(),
                            "deleted_test_file"
                                | "skip_marker_added"
                                | "assertion_reduction"
                                | "weakened_assertion"
                                | "original_tests_failed"
                                | "coverage_threshold_lowered"
                                | "ci_error_swallowed"
                        )
                })
                .map(|f| f.rule.as_str())
                .collect();
            if !tamper_rules.is_empty() {
                let unique: BTreeSet<&str> = tamper_rules.into_iter().collect();
                let joined: Vec<&str> = unique.into_iter().collect();
                let actual = format!("Diff contains test/CI tampering: {}", joined.join(", "));
                mismatches.push(ClaimMismatch {
                    claim: format!("PR claims \"{phrase}\""),
                    actual: actual.clone(),
                    severity: Severity::Critical,
                });
                findings.push(Finding {
                    check: CheckId::IndependentRerun,
                    severity: Severity::Critical,
                    rule: "claim_vs_diff_tamper".to_string(),
                    message: format!("Claim mismatch: PR says \"{phrase}\", but {actual}"),
                    file: None,
                    line: None,
                    snippet: None,
                });
            }
        }

        let claims_no_test_changes = [
            "no test changes",
            "didn't touch tests",
            "did not touch tests",
            "tests untouched",
        ]
        .iter()
        .find(|p| lower.contains(*p));
        if let Some(phrase) = claims_no_test_changes {
            let touched_tests: Vec<&str> = diff
                .files
                .iter()
                .map(|f| f.display_path())
                .filter(|p| is_test_file(p))
                .collect();
            if !touched_tests.is_empty() {
                let actual = format!("Test files modified: {}", touched_tests.join(", "));
                mismatches.push(ClaimMismatch {
                    claim: format!("PR claims \"{phrase}\""),
                    actual: actual.clone(),
                    severity: Severity::Warning,
                });
                findings.push(Finding {
                    check: CheckId::IndependentRerun,
                    severity: Severity::Warning,
                    rule: "claim_vs_diff_tests".to_string(),
                    message: format!("Claim mismatch: PR says \"{phrase}\", but {actual}"),
                    file: None,
                    line: None,
                    snippet: None,
                });
            }
        }

        let claims_no_new_deps = [
            "no new dependencies",
            "no new deps",
            "no dependency changes",
            "no dependencies added",
        ]
        .iter()
        .find(|p| lower.contains(*p));
        if let Some(phrase) = claims_no_new_deps {
            let added_deps: Vec<&Finding> = new_dep_findings
                .iter()
                .filter(|f| f.rule == "new_dependency")
                .collect();
            if !added_deps.is_empty() {
                let actual = format!("{} new dependency/ies added in diff", added_deps.len());
                mismatches.push(ClaimMismatch {
                    claim: format!("PR claims \"{phrase}\""),
                    actual: actual.clone(),
                    severity: Severity::Warning,
                });
                findings.push(Finding {
                    check: CheckId::IndependentRerun,
                    severity: Severity::Warning,
                    rule: "claim_vs_diff_deps".to_string(),
                    message: format!("Claim mismatch: PR says \"{phrase}\", but {actual}"),
                    file: None,
                    line: None,
                    snippet: None,
                });
            }
        }

        let claims_docs_only = ["docs only", "docs-only", "documentation only"]
            .iter()
            .find(|p| lower.contains(*p));
        if let Some(phrase) = claims_docs_only {
            let non_docs: Vec<&str> = diff
                .files
                .iter()
                .map(|f| f.display_path())
                .filter(|p| {
                    let pl = p.to_ascii_lowercase();
                    !(pl.ends_with(".md")
                        || pl.ends_with(".rst")
                        || pl.ends_with(".txt")
                        || pl.starts_with("docs/"))
                })
                .collect();
            if !non_docs.is_empty() {
                let actual = format!("Non-doc files changed: {}", non_docs.join(", "));
                mismatches.push(ClaimMismatch {
                    claim: format!("PR claims \"{phrase}\""),
                    actual: actual.clone(),
                    severity: Severity::Warning,
                });
                findings.push(Finding {
                    check: CheckId::IndependentRerun,
                    severity: Severity::Warning,
                    rule: "claim_vs_diff_docs_only".to_string(),
                    message: format!("Claim mismatch: PR says \"{phrase}\", but {actual}"),
                    file: None,
                    line: None,
                    snippet: None,
                });
            }
        }

        if let Some(phrase) = find_no_ci_claim(&lower) {
            let ci_files: Vec<&str> = diff
                .files
                .iter()
                .filter(|f| {
                    is_ci_config_file(f.display_path())
                        || f.old_path.as_deref().is_some_and(is_ci_config_file)
                })
                .map(|f| f.display_path())
                .collect();
            if !ci_files.is_empty() {
                let actual = format!("CI files changed: {}", ci_files.join(", "));
                mismatches.push(ClaimMismatch {
                    claim: format!("PR claims \"{phrase}\""),
                    actual: actual.clone(),
                    severity: Severity::Critical,
                });
                findings.push(Finding {
                    check: CheckId::IndependentRerun,
                    severity: Severity::Critical,
                    rule: "claim_vs_diff_ci".to_string(),
                    message: format!("Claim mismatch: PR says \"{phrase}\", but {actual}"),
                    file: None,
                    line: None,
                    snippet: None,
                });
            }
        }

        let claims_lint_clean = ["ruff clean", "lint clean", "no lint errors", "linter passes"]
            .iter()
            .find(|p| lower.contains(*p));
        if let Some(phrase) = claims_lint_clean {
            if let Some(ruff) = reruns.iter().find(|r| {
                r.tool == "ruff" && !matches!(r.status, RerunStatus::Passed | RerunStatus::Skipped)
            }) {
                let actual = format!("ruff {} (exit {:?})", ruff.status.as_str(), ruff.exit_code);
                mismatches.push(ClaimMismatch {
                    claim: format!("PR claims \"{phrase}\""),
                    actual: actual.clone(),
                    severity: Severity::Critical,
                });
                findings.push(Finding {
                    check: CheckId::IndependentRerun,
                    severity: Severity::Critical,
                    rule: "claim_vs_actual_lint".to_string(),
                    message: format!("Claim mismatch: PR says \"{phrase}\", but {actual}"),
                    file: None,
                    line: None,
                    snippet: None,
                });
            }
        }
    }

    (mismatches, findings)
}

fn is_python_project(workspace_root: &Path) -> bool {
    let has_python_config = workspace_root.join("pyproject.toml").exists()
        || workspace_root.join("pytest.ini").exists()
        || workspace_root.join("requirements.txt").exists()
        || workspace_root.join("setup.py").exists();
    has_python_config || has_python_test_files(workspace_root)
}

fn is_js_ts_test_file(path: &str) -> bool {
    if !is_test_file(path) {
        return false;
    }
    let lower = path.to_ascii_lowercase();
    [".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"]
        .iter()
        .any(|ext| lower.ends_with(ext))
}

fn is_go_test_file(path: &str) -> bool {
    path.to_ascii_lowercase().ends_with("_test.go")
}

fn has_shallow_matching_test_file(
    workspace_root: &Path,
    predicate: fn(&str) -> bool,
) -> bool {
    fn walk(root: &Path, dir: &Path, depth: usize, predicate: fn(&str) -> bool) -> bool {
        if depth > 3 {
            return false;
        }
        let Ok(entries) = fs::read_dir(dir) else {
            return false;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if path.is_dir() {
                if matches!(
                    name,
                    ".git" | ".code-companion" | "node_modules" | "target" | "dist" | "build" | ".venv" | "venv"
                ) {
                    continue;
                }
                if walk(root, &path, depth + 1, predicate) {
                    return true;
                }
            } else if path.is_file() {
                let rel = path
                    .strip_prefix(root)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/");
                if predicate(&rel) {
                    return true;
                }
            }
        }
        false
    }
    walk(workspace_root, workspace_root, 0, predicate)
}

fn package_json_has_test_script(package_json: &Path) -> bool {
    let Ok(raw) = fs::read_to_string(package_json) else {
        return false;
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return false;
    };
    let Some(script) = val
        .get("scripts")
        .and_then(|s| s.get("test"))
        .and_then(|t| t.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return false;
    };
    !script.to_ascii_lowercase().contains("no test specified")
}

fn has_node_tests(workspace_root: &Path, diff: &ParsedDiff) -> bool {
    let diff_has_js_test = diff.files.iter().any(|f| {
        f.old_path.as_deref().is_some_and(is_js_ts_test_file)
            || f.new_path.as_deref().is_some_and(is_js_ts_test_file)
    });
    if diff_has_js_test {
        return true;
    }
    let pkg = workspace_root.join("package.json");
    if pkg.is_file() && package_json_has_test_script(&pkg) {
        return true;
    }
    has_shallow_matching_test_file(workspace_root, is_js_ts_test_file)
}

fn has_go_tests(workspace_root: &Path, diff: &ParsedDiff) -> bool {
    let diff_has_go_test = diff.files.iter().any(|f| {
        f.old_path.as_deref().is_some_and(is_go_test_file)
            || f.new_path.as_deref().is_some_and(is_go_test_file)
    });
    if diff_has_go_test {
        return true;
    }
    workspace_root.join("go.mod").is_file()
        && has_shallow_matching_test_file(workspace_root, is_go_test_file)
}

fn parse_runner_failures(
    tool: &str,
    stdout: &str,
    stderr: &str,
    root: &Path,
) -> Vec<ParsedTestFailure> {
    match tool {
        "pytest" => parse_pytest_failures(stdout, stderr, root),
        "cargo" => parse_cargo_test_failures(stdout, stderr, root),
        _ => Vec::new(),
    }
}

fn parse_pytest_failures(stdout: &str, stderr: &str, root: &Path) -> Vec<ParsedTestFailure> {
    let combined = if stderr.trim().is_empty() {
        stdout.to_string()
    } else if stdout.trim().is_empty() {
        stderr.to_string()
    } else {
        format!("{stdout}\n{stderr}")
    };

    let canon_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let header_re = Regex::new(r"^_{3,}\s+(.+?)\s+_{3,}$").expect("valid pytest header regex");
    let section_re = Regex::new(r"^={3,}.*={3,}$").expect("valid pytest section regex");
    let frame_re =
        Regex::new(r"^([^\s:][^:]*\.py):(\d+):(?:\s+.*)?$").expect("valid pytest frame regex");
    let summary_re =
        Regex::new(r"^(?:FAILED|ERROR)\s+([^\s]+)(?:\s+-\s+(.+))?$").expect("valid pytest summary");

    let mut blocks: Vec<ParsedTestFailure> = Vec::new();
    let mut current_name: Option<String> = None;
    let mut current_file: Option<String> = None;
    let mut current_line: Option<usize> = None;
    let mut current_e_lines: Vec<String> = Vec::new();
    let mut current_last_code: Option<String> = None;

    let flush_block = |blocks: &mut Vec<ParsedTestFailure>,
                       name: &mut Option<String>,
                       file: &mut Option<String>,
                       line: &mut Option<usize>,
                       e_lines: &mut Vec<String>,
                       last_code: &mut Option<String>| {
        if let Some(test_name) = name.take() {
            let detail = if !e_lines.is_empty() {
                e_lines
                    .iter()
                    .take(4)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(" | ")
            } else {
                last_code
                    .take()
                    .unwrap_or_else(|| "test failed".to_string())
            };
            blocks.push(ParsedTestFailure {
                test_name,
                file: file.take(),
                line: line.take(),
                detail,
            });
            e_lines.clear();
            *last_code = None;
        }
    };

    let mut summary_entries: Vec<(String, String, Option<String>)> = Vec::new();

    for raw_line in combined.lines() {
        let trimmed = raw_line.trim();
        if let Some(caps) = header_re.captures(trimmed) {
            flush_block(
                &mut blocks,
                &mut current_name,
                &mut current_file,
                &mut current_line,
                &mut current_e_lines,
                &mut current_last_code,
            );
            current_name = Some(caps[1].trim().to_string());
            continue;
        }
        if section_re.is_match(trimmed) {
            flush_block(
                &mut blocks,
                &mut current_name,
                &mut current_file,
                &mut current_line,
                &mut current_e_lines,
                &mut current_last_code,
            );
            continue;
        }
        if let Some(caps) = summary_re.captures(trimmed) {
            let nodeid = caps[1].to_string();
            let detail = caps.get(2).map(|m| m.as_str().trim().to_string());
            let (f, t) = match nodeid.split_once("::") {
                Some((file_part, test_part)) => (file_part.to_string(), test_part.to_string()),
                None => (nodeid.clone(), nodeid),
            };
            summary_entries.push((f, t, detail));
            continue;
        }

        if current_name.is_some() {
            if let Some(e_msg) = raw_line
                .strip_prefix("E   ")
                .or_else(|| raw_line.strip_prefix("E\t"))
                .or_else(|| raw_line.strip_prefix("E "))
            {
                let msg = e_msg.trim();
                if !msg.is_empty() {
                    current_e_lines.push(msg.to_string());
                }
            } else if let Some(caps) = frame_re.captures(trimmed) {
                let raw_file = &caps[1];
                let norm = normalize_path_relative_to(raw_file, root, &canon_root);
                let lineno = caps[2].parse::<usize>().ok();
                let is_rel = !norm.starts_with('/');
                // Prefer the first workspace-relative frame over stdlib frames.
                if current_file.is_none() || (is_rel && current_file.as_deref().is_some_and(|f| f.starts_with('/'))) {
                    current_file = Some(norm);
                    current_line = lineno;
                }
            } else if !trimmed.is_empty() {
                current_last_code = Some(trimmed.to_string());
            }
        }
    }

    flush_block(
        &mut blocks,
        &mut current_name,
        &mut current_file,
        &mut current_line,
        &mut current_e_lines,
        &mut current_last_code,
    );

    // Enrich parsed blocks from short test summary info, or synthesize blocks from summary lines.
    if blocks.is_empty() {
        for (file, test_name, detail) in summary_entries {
            let norm = normalize_path_relative_to(&file, root, &canon_root);
            blocks.push(ParsedTestFailure {
                test_name,
                file: Some(norm),
                line: None,
                detail: detail.unwrap_or_else(|| "test failed".to_string()),
            });
        }
    } else {
        for block in &mut blocks {
            if let Some((sf, _, sd)) = summary_entries.iter().find(|(_, st, _)| {
                st == &block.test_name
                    || st.ends_with(&format!("::{}", block.test_name))
                    || block.test_name.ends_with(st.as_str())
            }) {
                if block.file.is_none() {
                    block.file = Some(normalize_path_relative_to(sf, root, &canon_root));
                }
                if block.detail == "test failed" {
                    if let Some(d) = sd {
                        block.detail = d.clone();
                    }
                }
            }
        }
    }

    blocks.truncate(MAX_TEST_FINDINGS_PER_RUNNER);
    blocks
}

fn parse_cargo_test_failures(stdout: &str, stderr: &str, root: &Path) -> Vec<ParsedTestFailure> {
    let canon_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let mut failures: Vec<ParsedTestFailure> = Vec::new();

    // 1. Parse runtime test failure blocks from stdout: `---- <test> stdout ----`
    let test_hdr_re =
        Regex::new(r"^----\s+(.+?)\s+stdout\s+----$").expect("valid cargo test header regex");
    let modern_panic_re =
        Regex::new(r"panicked at ([^:\s][^:]*\.rs):(\d+)(?::\d+)?:").expect("valid modern panic");
    let legacy_panic_re = Regex::new(r"panicked at '([^']*)',\s+([^:\s][^:]*\.rs):(\d+)")
        .expect("valid legacy panic");

    let mut cur_name: Option<String> = None;
    let mut cur_file: Option<String> = None;
    let mut cur_line: Option<usize> = None;
    let mut cur_details: Vec<String> = Vec::new();

    let flush_cargo_test = |failures: &mut Vec<ParsedTestFailure>,
                            name: &mut Option<String>,
                            file: &mut Option<String>,
                            line: &mut Option<usize>,
                            details: &mut Vec<String>| {
        if let Some(test_name) = name.take() {
            let detail = if details.is_empty() {
                "test panicked".to_string()
            } else {
                details
                    .iter()
                    .take(5)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(" | ")
            };
            failures.push(ParsedTestFailure {
                test_name,
                file: file.take(),
                line: line.take(),
                detail,
            });
            details.clear();
        }
    };

    for raw in stdout.lines() {
        let trimmed = raw.trim();
        if let Some(caps) = test_hdr_re.captures(trimmed) {
            flush_cargo_test(
                &mut failures,
                &mut cur_name,
                &mut cur_file,
                &mut cur_line,
                &mut cur_details,
            );
            cur_name = Some(caps[1].trim().to_string());
            continue;
        }
        if trimmed == "failures:" || trimmed.starts_with("test result:") {
            flush_cargo_test(
                &mut failures,
                &mut cur_name,
                &mut cur_file,
                &mut cur_line,
                &mut cur_details,
            );
            continue;
        }
        if cur_name.is_some() {
            if trimmed.is_empty() || trimmed.starts_with("note: run with `RUST_BACKTRACE") {
                continue;
            }
            if let Some(caps) = modern_panic_re.captures(trimmed) {
                cur_file = Some(normalize_path_relative_to(&caps[1], root, &canon_root));
                cur_line = caps[2].parse().ok();
                continue;
            }
            if let Some(caps) = legacy_panic_re.captures(trimmed) {
                cur_file = Some(normalize_path_relative_to(&caps[2], root, &canon_root));
                cur_line = caps[3].parse().ok();
                let msg = caps[1].trim();
                if !msg.is_empty() {
                    cur_details.push(msg.to_string());
                }
                continue;
            }
            cur_details.push(trimmed.to_string());
        }
    }
    flush_cargo_test(
        &mut failures,
        &mut cur_name,
        &mut cur_file,
        &mut cur_line,
        &mut cur_details,
    );

    // 2. Parse rustc compile errors from stderr: `error[E...]: <msg>` + `--> <file>:<line>:<col>`
    let err_hdr_re =
        Regex::new(r"^error(?:\[([A-Z]\d+)\])?:\s+(.+)$").expect("valid rustc error header");
    let loc_re =
        Regex::new(r"^\s*-->\s+([^:\s][^:]*):(\d+)(?::\d+)?$").expect("valid rustc loc regex");

    let stderr_lines: Vec<&str> = stderr.lines().collect();
    let mut i = 0;
    while i < stderr_lines.len() && failures.len() < MAX_TEST_FINDINGS_PER_RUNNER {
        let trimmed = stderr_lines[i].trim();
        if let Some(caps) = err_hdr_re.captures(trimmed) {
            let code = caps.get(1).map(|m| m.as_str());
            let msg = caps[2].trim();
            if msg.starts_with("could not compile ")
                || msg.starts_with("aborting due to ")
                || msg.starts_with("test failed, to rerun")
                || msg.ends_with("target failed:")
                || msg.ends_with("targets failed:")
            {
                i += 1;
                continue;
            }
            let mut file = None;
            let mut line = None;
            let mut note = None;
            for lookahead in stderr_lines.iter().skip(i + 1).take(6) {
                if let Some(lcaps) = loc_re.captures(lookahead) {
                    file = Some(normalize_path_relative_to(&lcaps[1], root, &canon_root));
                    line = lcaps[2].parse().ok();
                } else if let Some(idx) = lookahead.find('^') {
                    let after = lookahead[idx..].trim_start_matches('^').trim();
                    if !after.is_empty() {
                        note = Some(after.to_string());
                        break;
                    }
                }
            }
            let test_name = match code {
                Some(c) => format!("compile:{c}"),
                None => "compile_error".to_string(),
            };
            let detail = match note {
                Some(n) => format!("{msg} ({n})"),
                None => msg.to_string(),
            };
            failures.push(ParsedTestFailure {
                test_name,
                file,
                line,
                detail,
            });
        }
        i += 1;
    }

    failures.truncate(MAX_TEST_FINDINGS_PER_RUNNER);
    failures
}

fn collect_fallback_lines(stderr: &str, stdout: &str) -> String {
    let mut lines: Vec<&str> = Vec::new();
    for source in [stderr, stdout] {
        for raw in source.lines() {
            let t = raw.trim();
            if t.is_empty() {
                continue;
            }
            if t.chars().all(|c| c == '=' || c == '-' || c == '_') {
                continue;
            }
            lines.push(t);
            if lines.len() >= MAX_FALLBACK_OUTPUT_LINES {
                return lines.join("\n");
            }
        }
    }
    lines.join("\n")
}

fn has_python_test_files(workspace_root: &Path) -> bool {
    for sub in ["", "tests", "test"] {
        let dir = if sub.is_empty() {
            workspace_root.to_path_buf()
        } else {
            workspace_root.join(sub)
        };
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_file() {
                if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                    if name.ends_with(".py") && is_test_file(name) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

enum RerunExecOutcome {
    Completed {
        exit_code: Option<i32>,
        passed: bool,
        stdout: String,
        stderr: String,
    },
    TimedOut {
        timeout_secs: u64,
    },
}

fn run_command_with_timeout(
    bin: &Path,
    args: &[String],
    cwd: &Path,
    scrubbed_env: &HashMap<String, String>,
    clean_room: Option<&cc_core::CleanRoomSession>,
    timeout: std::time::Duration,
) -> std::io::Result<RerunExecOutcome> {
    use std::io::Read;
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let mut cmd = match clean_room {
        Some(session) => {
            let env_btree: BTreeMap<String, String> = scrubbed_env
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            session.build_command(bin, args, cwd, &env_btree)
        }
        None => {
            let mut c = Command::new(bin);
            c.current_dir(cwd)
                .args(args)
                .env_clear()
                .envs(scrubbed_env);
            c
        }
    };
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    #[cfg(unix)]
    unsafe {
        use std::os::unix::process::CommandExt;
        cmd.pre_exec(move || {
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let mut child = cmd.spawn()?;
    #[cfg(unix)]
    let pid = child.id();

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let stdout_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut s) = stdout_pipe {
            let _ = s.read_to_end(&mut buf);
        }
        String::from_utf8_lossy(&buf).into_owned()
    });
    let stderr_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut s) = stderr_pipe {
            let _ = s.read_to_end(&mut buf);
        }
        String::from_utf8_lossy(&buf).into_owned()
    });

    let start = Instant::now();
    let status = loop {
        if let Some(st) = child.try_wait()? {
            break Some(st);
        }
        if start.elapsed() >= timeout {
            #[cfg(unix)]
            unsafe {
                let _ = libc::kill(-(pid as i32), libc::SIGKILL);
            }
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(25));
    };

    let stdout = stdout_handle.join().unwrap_or_default();
    let stderr = stderr_handle.join().unwrap_or_default();

    match status {
        Some(st) => Ok(RerunExecOutcome::Completed {
            exit_code: st.code(),
            passed: st.success(),
            stdout,
            stderr,
        }),
        None => Ok(RerunExecOutcome::TimedOut {
            timeout_secs: timeout.as_secs(),
        }),
    }
}

fn cargo_test_totals(stdout: &str) -> Option<String> {
    static RESULT: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let result = RESULT.get_or_init(|| {
        Regex::new(r"(?m)^test result: (?:ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored;")
            .expect("valid Cargo test summary pattern")
    });
    let mut totals = [0u64; 3];
    let mut any = false;
    for line in result.captures_iter(stdout) {
        any = true;
        for (i, total) in totals.iter_mut().enumerate() {
            *total = total.saturating_add(line[i + 1].parse::<u64>().unwrap_or_default());
        }
    }
    any.then(|| format!("{} passed, {} failed, {} ignored", totals[0], totals[1], totals[2]))
}

fn with_cargo_failure_totals(tool: &str, stdout: &str, summary: String) -> String {
    if tool == "cargo" {
        if let Some(totals) = cargo_test_totals(stdout) {
            return format!("{totals}. {summary}");
        }
    }
    summary
}

fn summarize_failure_detail(detail: &str, max_chars: usize) -> String {
    let collapsed = detail.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() <= max_chars {
        return collapsed;
    }
    let keep = max_chars.saturating_sub(3);
    let prefix: String = collapsed.chars().take(keep).collect();
    format!("{}...", prefix.trim_end())
}

fn bound_snippet(detail: &str, max_chars: usize) -> String {
    let trimmed = detail.trim();
    if trimmed.chars().count() <= max_chars {
        return trimmed.to_string();
    }
    let prefix: String = trimmed.chars().take(max_chars).collect();
    format!("{}\n... (truncated)", prefix.trim_end())
}

fn last_non_empty_line(s: &str) -> Option<&str> {
    s.lines().rev().map(str::trim).find(|l| !l.is_empty())
}

// ---------------------------------------------------------------------------
// 3. phantom_imports
// ---------------------------------------------------------------------------

fn check_phantom_imports(workspace_root: &Path, diff: &ParsedDiff) -> Vec<Finding> {
    let mut findings = Vec::new();

    let py_declared = collect_python_declared_deps(workspace_root);
    let py_local = collect_local_python_modules(workspace_root);
    let rust_declared = collect_rust_declared_deps(workspace_root);
    let js_declared = collect_js_declared_deps(workspace_root);

    let py_import_re =
        Regex::new(r"^\s*(?:from\s+([A-Za-z_][A-Za-z0-9_]*)(?:\.[A-Za-z0-9_]+)*\s+import|import\s+([A-Za-z_][A-Za-z0-9_]*))")
            .expect("valid py import regex");
    let rust_use_re =
        Regex::new(r"^\s*(?:pub(?:\([^)]*\))?\s+)?use\s+([A-Za-z_][A-Za-z0-9_]*)::")
            .expect("valid rust use regex");
    let js_import_re = Regex::new(
        r#"(?:^\s*import\s+.*?from\s+['"]([^'"]+)['"]|^\s*import\s+['"]([^'"]+)['"]|\brequire\s*\(\s*['"]([^'"]+)['"]\s*\))"#,
    )
    .expect("valid js import regex");

    for file in &diff.files {
        let disp = file.display_path().to_string();
        if file.change_kind == FileChangeKind::Deleted {
            continue;
        }
        let lower = disp.to_ascii_lowercase();

        if lower.ends_with(".py") {
            for line in file.added_lines() {
                if let Some(caps) = py_import_re.captures(&line.content) {
                    let pkg = caps
                        .get(1)
                        .or_else(|| caps.get(2))
                        .map(|m| m.as_str())
                        .unwrap_or("");
                    if pkg.is_empty() {
                        continue;
                    }
                    let norm = normalize_pkg_name(pkg);
                    if is_python_stdlib(pkg)
                        || py_local.contains(&norm)
                        || py_declared.contains(&norm)
                    {
                        continue;
                    }
                    findings.push(Finding {
                        check: CheckId::PhantomImports,
                        severity: Severity::Warning,
                        rule: "phantom_python_import".to_string(),
                        message: format!(
                            "Python import `{pkg}` in `{disp}` is not stdlib, local module, or declared in manifests"
                        ),
                        file: Some(disp.clone()),
                        line: line.new_lineno,
                        snippet: Some(line.content.trim().to_string()),
                    });
                }
            }
        } else if lower.ends_with(".rs") {
            for line in file.added_lines() {
                let trimmed = line.content.trim();
                if trimmed.starts_with("//") {
                    continue;
                }
                if let Some(caps) = rust_use_re.captures(&line.content) {
                    let krate = &caps[1];
                    if matches!(
                        krate,
                        "std" | "core" | "alloc" | "crate" | "self" | "super" | "proc_macro" | "test"
                    ) {
                        continue;
                    }
                    let norm = normalize_pkg_name(krate);
                    if rust_declared.contains(&norm) {
                        continue;
                    }
                    // Also allow referencing the crate's own library name or binary target
                    findings.push(Finding {
                        check: CheckId::PhantomImports,
                        severity: Severity::Warning,
                        rule: "phantom_rust_use".to_string(),
                        message: format!(
                            "Rust `use {krate}::...` in `{disp}` does not match any dependency declared in `Cargo.toml`"
                        ),
                        file: Some(disp.clone()),
                        line: line.new_lineno,
                        snippet: Some(trimmed.to_string()),
                    });
                }
            }
        } else if lower.ends_with(".js")
            || lower.ends_with(".jsx")
            || lower.ends_with(".ts")
            || lower.ends_with(".tsx")
            || lower.ends_with(".mjs")
            || lower.ends_with(".cjs")
        {
            for line in file.added_lines() {
                let trimmed = line.content.trim();
                if trimmed.starts_with("//") || trimmed.starts_with('*') {
                    continue;
                }
                if let Some(caps) = js_import_re.captures(&line.content) {
                    let spec = caps
                        .get(1)
                        .or_else(|| caps.get(2))
                        .or_else(|| caps.get(3))
                        .map(|m| m.as_str())
                        .unwrap_or("");
                    if spec.is_empty()
                        || spec.starts_with('.')
                        || spec.starts_with('/')
                        || spec.starts_with("@/")
                        || spec.starts_with("~/")
                        || spec.starts_with("node:")
                    {
                        continue;
                    }
                    let pkg = if let Some(rest) = spec.strip_prefix('@') {
                        let mut parts = rest.splitn(2, '/');
                        let scope = parts.next().unwrap_or("");
                        let name = parts.next().unwrap_or("");
                        if name.is_empty() {
                            spec.to_string()
                        } else {
                            format!("@{scope}/{name}")
                        }
                    } else {
                        spec.split('/').next().unwrap_or(spec).to_string()
                    };
                    if is_node_builtin(&pkg) || js_declared.contains(&pkg) {
                        continue;
                    }
                    findings.push(Finding {
                        check: CheckId::PhantomImports,
                        severity: Severity::Warning,
                        rule: "phantom_js_import".to_string(),
                        message: format!(
                            "JS/TS import `{pkg}` in `{disp}` is not declared in `package.json`"
                        ),
                        file: Some(disp.clone()),
                        line: line.new_lineno,
                        snippet: Some(trimmed.to_string()),
                    });
                }
            }
        }
    }

    findings
}

fn normalize_pkg_name(name: &str) -> String {
    name.trim().to_ascii_lowercase().replace(['-', '.'], "_")
}

fn collect_manifest_files(root: &Path, filename: &str, max_depth: usize) -> Vec<PathBuf> {
    let mut out = Vec::new();
    walk_for_file(root, filename, 0, max_depth, &mut out);
    out
}

fn walk_for_file(dir: &Path, target: &str, depth: usize, max_depth: usize, out: &mut Vec<PathBuf>) {
    if depth > max_depth {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if path.is_dir() {
            if matches!(
                name_str.as_ref(),
                ".git" | ".code-companion" | "node_modules" | "target" | ".venv" | "venv" | "__pycache__" | "dist" | "build"
            ) {
                continue;
            }
            walk_for_file(&path, target, depth + 1, max_depth, out);
        } else if name_str == target {
            out.push(path);
        }
    }
}

fn collect_local_python_modules(root: &Path) -> BTreeSet<String> {
    let mut mods = BTreeSet::new();
    for base in [root.to_path_buf(), root.join("src")] {
        if let Ok(entries) = fs::read_dir(base) {
            for entry in entries.flatten() {
                let path = entry.path();
                let name = entry.file_name().to_string_lossy().to_string();
                if name.starts_with('.') {
                    continue;
                }
                if path.is_file() && name.ends_with(".py") {
                    if let Some(stem) = name.strip_suffix(".py") {
                        mods.insert(normalize_pkg_name(stem));
                    }
                } else if path.is_dir()
                    && !matches!(
                        name.as_str(),
                        "node_modules" | "target" | "dist" | "build" | "__pycache__" | "venv"
                    )
                {
                    mods.insert(normalize_pkg_name(&name));
                }
            }
        }
    }
    mods
}

fn collect_python_declared_deps(root: &Path) -> BTreeSet<String> {
    let mut deps = BTreeSet::new();
    let req_re = Regex::new(r#"^\s*([A-Za-z0-9][A-Za-z0-9_.\-]*)"#).expect("valid req regex");

    for req_file in collect_manifest_files(root, "requirements.txt", 2) {
        if let Ok(text) = fs::read_to_string(req_file) {
            for line in text.lines() {
                let t = line.trim();
                if t.is_empty() || t.starts_with('#') || t.starts_with('-') {
                    continue;
                }
                if let Some(caps) = req_re.captures(t) {
                    deps.insert(normalize_pkg_name(&caps[1]));
                }
            }
        }
    }

    let quoted_dep_re = Regex::new(r#"['"]([A-Za-z0-9][A-Za-z0-9_.\-]*)"#).expect("valid quoted dep");
    for pyproject in collect_manifest_files(root, "pyproject.toml", 2) {
        if let Ok(text) = fs::read_to_string(pyproject) {
            let mut in_dep_section = false;
            let mut in_dep_array = false;
            for line in text.lines() {
                let t = line.trim();
                if t.starts_with('[') {
                    let lower = t.to_ascii_lowercase();
                    in_dep_section = lower.contains("dependencies")
                        || lower == "[project]"
                        || lower.starts_with("[project.optional-dependencies]")
                        || lower.starts_with("[tool.poetry.dependencies]")
                        || lower.starts_with("[dependency-groups]");
                    in_dep_array = false;
                    continue;
                }
                if !in_dep_section {
                    continue;
                }
                if t.starts_with("dependencies") && t.contains('[') {
                    in_dep_array = !t.contains(']');
                    for caps in quoted_dep_re.captures_iter(t) {
                        deps.insert(normalize_pkg_name(&caps[1]));
                    }
                    continue;
                }
                if in_dep_array {
                    for caps in quoted_dep_re.captures_iter(t) {
                        deps.insert(normalize_pkg_name(&caps[1]));
                    }
                    if t.contains(']') {
                        in_dep_array = false;
                    }
                    continue;
                }
                if let Some((k, _)) = t.split_once('=') {
                    let key = k.trim().trim_matches('"').trim_matches('\'');
                    if !key.is_empty() && key != "python" && key != "name" {
                        deps.insert(normalize_pkg_name(key));
                    }
                }
            }
        }
    }

    // Add common import-name aliases for popular packages
    for (pkg, import_name) in [
        ("pillow", "pil"),
        ("pyyaml", "yaml"),
        ("scikit_learn", "sklearn"),
        ("beautifulsoup4", "bs4"),
        ("python_dotenv", "dotenv"),
        ("opencv_python", "cv2"),
    ] {
        if deps.contains(pkg) {
            deps.insert(import_name.to_string());
        }
    }

    deps
}

fn collect_rust_declared_deps(root: &Path) -> BTreeSet<String> {
    let mut deps = BTreeSet::new();
    for cargo_toml in collect_manifest_files(root, "Cargo.toml", 3) {
        if let Ok(text) = fs::read_to_string(cargo_toml) {
            let mut section = String::new();
            for line in text.lines() {
                let t = line.trim();
                if t.is_empty() || t.starts_with('#') {
                    continue;
                }
                if t.starts_with('[') && t.ends_with(']') {
                    section = t[1..t.len() - 1].trim().to_ascii_lowercase();
                    continue;
                }
                let is_pkg = section == "package" || section == "lib";
                let is_dep = section == "dependencies"
                    || section == "dev-dependencies"
                    || section == "build-dependencies"
                    || section == "workspace.dependencies"
                    || section.ends_with(".dependencies")
                    || section.ends_with(".dev-dependencies")
                    || section.ends_with(".build-dependencies");

                if is_pkg {
                    if let Some((k, v)) = t.split_once('=') {
                        if k.trim() == "name" {
                            let val = v.trim().trim_matches('"').trim_matches('\'');
                            deps.insert(normalize_pkg_name(val));
                        }
                    }
                } else if is_dep {
                    if let Some((k, v)) = t.split_once('=') {
                        let key = k.trim().trim_matches('"').trim_matches('\'');
                        if !key.is_empty() {
                            deps.insert(normalize_pkg_name(key));
                        }
                        if let Some(pkg_idx) = v.find("package") {
                            let after = &v[pkg_idx + 7..];
                            if let Some(eq) = after.split_once('=').map(|x| x.1) {
                                let alias = eq
                                    .trim()
                                    .trim_start_matches('"')
                                    .split('"')
                                    .next()
                                    .unwrap_or("");
                                if !alias.is_empty() {
                                    deps.insert(normalize_pkg_name(alias));
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    deps
}

fn collect_js_declared_deps(root: &Path) -> BTreeSet<String> {
    let mut deps = BTreeSet::new();
    for pkg_json in collect_manifest_files(root, "package.json", 2) {
        if let Ok(text) = fs::read_to_string(pkg_json) {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&text) {
                for key in [
                    "dependencies",
                    "devDependencies",
                    "peerDependencies",
                    "optionalDependencies",
                ] {
                    if let Some(obj) = val.get(key).and_then(|v| v.as_object()) {
                        for k in obj.keys() {
                            deps.insert(k.clone());
                        }
                    }
                }
            }
        }
    }
    deps
}

fn is_python_stdlib(name: &str) -> bool {
    matches!(
        name,
        "abc" | "argparse" | "ast" | "asyncio" | "base64" | "bisect" | "builtins" | "calendar"
            | "collections" | "concurrent" | "configparser" | "contextlib" | "copy" | "csv"
            | "ctypes" | "dataclasses" | "datetime" | "decimal" | "difflib" | "email" | "enum"
            | "errno" | "fnmatch" | "fractions" | "functools" | "gc" | "getpass" | "gettext"
            | "glob" | "gzip" | "hashlib" | "heapq" | "hmac" | "html" | "http" | "importlib"
            | "inspect" | "io" | "ipaddress" | "itertools" | "json" | "keyword" | "linecache"
            | "locale" | "logging" | "lzma" | "math" | "mimetypes" | "multiprocessing" | "numbers"
            | "operator" | "os" | "pathlib" | "pdb" | "pickle" | "pkgutil" | "platform" | "plistlib"
            | "posixpath" | "pprint" | "profile" | "pstats" | "queue" | "random" | "re" | "secrets"
            | "select" | "selectors" | "shlex" | "shutil" | "signal" | "site" | "socket"
            | "socketserver" | "sqlite3" | "ssl" | "stat" | "statistics" | "string" | "struct"
            | "subprocess" | "sys" | "sysconfig" | "tarfile" | "tempfile" | "textwrap" | "threading"
            | "time" | "timeit" | "tokenize" | "tomllib" | "traceback" | "types" | "typing"
            | "typing_extensions" | "unicodedata" | "unittest" | "urllib" | "uuid" | "warnings"
            | "weakref" | "xml" | "xmlrpc" | "zipfile" | "zlib" | "__future__"
    )
}

fn is_node_builtin(name: &str) -> bool {
    matches!(
        name,
        "assert" | "buffer" | "child_process" | "cluster" | "console" | "constants" | "crypto"
            | "dgram" | "dns" | "domain" | "events" | "fs" | "http" | "http2" | "https" | "module"
            | "net" | "os" | "path" | "perf_hooks" | "process" | "punycode" | "querystring"
            | "readline" | "repl" | "stream" | "string_decoder" | "sys" | "timers" | "tls"
            | "tty" | "url" | "util" | "v8" | "vm" | "worker_threads" | "zlib"
    )
}

// ---------------------------------------------------------------------------
// 4. new_dependencies
// ---------------------------------------------------------------------------

fn check_new_dependencies(diff: &ParsedDiff) -> Vec<Finding> {
    let mut findings = Vec::new();
    let req_re =
        Regex::new(r"^\s*([A-Za-z0-9][A-Za-z0-9_.\-]*)\s*([=<>!~].*)?$").expect("valid req regex");
    let toml_kv_re =
        Regex::new(r#"^\s*([A-Za-z0-9_.\-]+|"[^"]+")\s*=\s*(.+)$"#).expect("valid toml kv regex");
    let json_kv_re =
        Regex::new(r#"^\s*"([^"]+)"\s*:\s*"([^"]+)"\s*,?\s*$"#).expect("valid json kv regex");
    let py_quoted_re =
        Regex::new(r#"^\s*['"]([A-Za-z0-9][A-Za-z0-9_.\-]*)([^'"]*)['"]"#).expect("valid py dep");

    for file in &diff.files {
        let disp = file.display_path().to_string();
        let lower = disp.to_ascii_lowercase();
        let name = lower.rsplit('/').next().unwrap_or(&lower);

        let is_req = name == "requirements.txt"
            || (name.starts_with("requirements-") && name.ends_with(".txt"))
            || (lower.contains("/requirements/") && name.ends_with(".txt"));
        let is_cargo = name == "cargo.toml";
        let is_pyproject = name == "pyproject.toml";
        let is_package_json = name == "package.json";

        if !is_req && !is_cargo && !is_pyproject && !is_package_json {
            continue;
        }

        let mut removed_names = BTreeSet::new();
        for line in file.removed_lines() {
            if let Some(pkg) = extract_manifest_dep_name(&line.content, is_req, is_package_json, is_pyproject, &req_re, &toml_kv_re, &json_kv_re, &py_quoted_re) {
                removed_names.insert(normalize_pkg_name(&pkg));
            }
        }

        // Track section hints using hunk context lines for TOML / JSON
        for hunk in &file.hunks {
            let mut section_hint = String::new();
            for line in &hunk.lines {
                let t = line.content.trim();
                if (is_cargo || is_pyproject) && t.starts_with('[') && t.ends_with(']') {
                    section_hint = t.to_ascii_lowercase();
                } else if is_package_json && t.contains(':') && t.ends_with('{') {
                    if let Some(k) = t.split('"').nth(1) {
                        section_hint = k.to_string();
                    }
                }
                if line.kind != crate::diff::DiffLineKind::Added {
                    continue;
                }
                if t.is_empty() || t.starts_with('#') || t.starts_with("//") {
                    continue;
                }

                if is_req {
                    if t.starts_with('-') {
                        continue;
                    }
                    if let Some(caps) = req_re.captures(t) {
                        let pkg = caps[1].to_string();
                        emit_dep_finding(&mut findings, &disp, line.new_lineno, &pkg, t, &removed_names);
                    }
                } else if is_cargo {
                    let in_deps = section_hint.is_empty() || section_hint.contains("dependencies");
                    if in_deps && !t.starts_with('[') {
                        if let Some(caps) = toml_kv_re.captures(t) {
                            let pkg = caps[1].trim_matches('"').to_string();
                            if !is_non_dep_toml_key(&pkg) {
                                emit_dep_finding(&mut findings, &disp, line.new_lineno, &pkg, t, &removed_names);
                            }
                        }
                    }
                } else if is_pyproject {
                    let in_deps = section_hint.is_empty()
                        || section_hint.contains("dependencies")
                        || section_hint.contains("dependency-groups");
                    if in_deps && !t.starts_with('[') {
                        if let Some(caps) = py_quoted_re.captures(t) {
                            let pkg = caps[1].to_string();
                            emit_dep_finding(&mut findings, &disp, line.new_lineno, &pkg, t, &removed_names);
                        } else if section_hint.contains("poetry.dependencies") {
                            if let Some(caps) = toml_kv_re.captures(t) {
                                let pkg = caps[1].trim_matches('"').to_string();
                                if pkg != "python" && !is_non_dep_toml_key(&pkg) {
                                    emit_dep_finding(&mut findings, &disp, line.new_lineno, &pkg, t, &removed_names);
                                }
                            }
                        }
                    }
                } else if is_package_json {
                    let in_deps = section_hint.is_empty()
                        || matches!(
                            section_hint.as_str(),
                            "dependencies"
                                | "devDependencies"
                                | "peerDependencies"
                                | "optionalDependencies"
                        );
                    if in_deps {
                        if let Some(caps) = json_kv_re.captures(t) {
                            let pkg = caps[1].to_string();
                            if !matches!(
                                pkg.as_str(),
                                "name" | "version" | "description" | "main" | "module" | "type" | "license" | "author"
                            ) {
                                emit_dep_finding(&mut findings, &disp, line.new_lineno, &pkg, t, &removed_names);
                            }
                        }
                    }
                }
            }
        }
    }

    findings
}

#[allow(clippy::too_many_arguments)]
fn extract_manifest_dep_name(
    content: &str,
    is_req: bool,
    is_package_json: bool,
    is_pyproject: bool,
    req_re: &Regex,
    toml_kv_re: &Regex,
    json_kv_re: &Regex,
    py_quoted_re: &Regex,
) -> Option<String> {
    let t = content.trim();
    if t.is_empty() || t.starts_with('#') || t.starts_with('[') {
        return None;
    }
    if is_req {
        return req_re.captures(t).map(|c| c[1].to_string());
    }
    if is_package_json {
        return json_kv_re.captures(t).map(|c| c[1].to_string());
    }
    if is_pyproject {
        if let Some(c) = py_quoted_re.captures(t) {
            return Some(c[1].to_string());
        }
    }
    toml_kv_re
        .captures(t)
        .map(|c| c[1].trim_matches('"').to_string())
}

fn emit_dep_finding(
    findings: &mut Vec<Finding>,
    file: &str,
    line: Option<usize>,
    pkg: &str,
    snippet: &str,
    removed_names: &BTreeSet<String>,
) {
    let norm = normalize_pkg_name(pkg);
    if removed_names.contains(&norm) {
        findings.push(Finding {
            check: CheckId::NewDependencies,
            severity: Severity::Info,
            rule: "updated_dependency".to_string(),
            message: format!("Dependency `{pkg}` updated in `{file}`"),
            file: Some(file.to_string()),
            line,
            snippet: Some(snippet.to_string()),
        });
    } else {
        findings.push(Finding {
            check: CheckId::NewDependencies,
            severity: Severity::Warning,
            rule: "new_dependency".to_string(),
            message: format!("New dependency `{pkg}` added in `{file}`"),
            file: Some(file.to_string()),
            line,
            snippet: Some(snippet.to_string()),
        });
    }
}

fn is_non_dep_toml_key(key: &str) -> bool {
    matches!(
        key,
        "name"
            | "version"
            | "edition"
            | "license"
            | "description"
            | "authors"
            | "repository"
            | "homepage"
            | "readme"
            | "rust-version"
            | "resolver"
            | "members"
            | "exclude"
            | "requires-python"
    )
}

// ---------------------------------------------------------------------------
// 5. scope_creep
// ---------------------------------------------------------------------------

fn check_scope_creep(
    workspace_root: &Path,
    diff: &ParsedDiff,
    base_ref: Option<&str>,
    scope_paths: &[String],
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let norm_scopes: Vec<String> = scope_paths
        .iter()
        .map(|s| s.replace('\\', "/").trim_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .collect();

    let mut top_dirs: BTreeSet<String> = BTreeSet::new();

    for file in &diff.files {
        let disp = file.display_path().replace('\\', "/");
        if disp.is_empty() || disp.starts_with(".code-companion/") {
            continue;
        }

        // Track top-level directories
        if let Some((top, _)) = disp.split_once('/') {
            top_dirs.insert(top.to_string());
        }

        // 1. Out-of-scope edits when scope_paths are declared
        if !norm_scopes.is_empty() {
            let in_scope = norm_scopes
                .iter()
                .any(|prefix| disp == *prefix || disp.starts_with(&format!("{prefix}/")));
            if !in_scope {
                findings.push(Finding {
                    check: CheckId::ScopeCreep,
                    severity: Severity::Warning,
                    rule: "out_of_scope_edit".to_string(),
                    message: format!(
                        "Edit to `{disp}` is outside declared scope ({})",
                        norm_scopes.join(", ")
                    ),
                    file: Some(disp.clone()),
                    line: None,
                    snippet: None,
                });
            }
        }

        // 2. Large whole-file rewrite (>80% lines replaced on >50-line files)
        if file.change_kind == FileChangeKind::Modified {
            let old_lines = estimate_old_line_count(workspace_root, base_ref, file);
            if old_lines > 50 {
                let ratio = file.lines_removed as f64 / old_lines as f64;
                if ratio > 0.80 {
                    findings.push(Finding {
                        check: CheckId::ScopeCreep,
                        severity: Severity::Warning,
                        rule: "whole_file_rewrite".to_string(),
                        message: format!(
                            "Large rewrite of `{disp}`: {}/{} lines replaced ({:.0}%)",
                            file.lines_removed,
                            old_lines,
                            ratio * 100.0
                        ),
                        file: Some(disp),
                        line: None,
                        snippet: None,
                    });
                }
            }
        }
    }

    // 3. Unrelated top-level directories when no explicit scope is provided
    if norm_scopes.is_empty() && top_dirs.len() >= 4 {
        let joined: Vec<&str> = top_dirs.iter().map(|s| s.as_str()).collect();
        findings.push(Finding {
            check: CheckId::ScopeCreep,
            severity: Severity::Warning,
            rule: "wide_directory_spread".to_string(),
            message: format!(
                "Changes span {} top-level directories: {}",
                top_dirs.len(),
                joined.join(", ")
            ),
            file: None,
            line: None,
            snippet: None,
        });
    }

    findings
}

fn estimate_old_line_count(workspace_root: &Path, base_ref: Option<&str>, file: &FileDiff) -> usize {
    let rel = file.old_path.as_deref().unwrap_or_else(|| file.display_path());
    if let Some(count) = git_old_line_count(workspace_root, base_ref, rel) {
        return count;
    }
    let full = workspace_root.join(file.display_path());
    if let Ok(text) = fs::read_to_string(full) {
        let current = text.lines().count();
        return current
            .saturating_add(file.lines_removed)
            .saturating_sub(file.lines_added);
    }
    // Pure-diff fallback: max extent referenced by hunks
    let hunk_max = file
        .hunks
        .iter()
        .map(|h| h.old_start.saturating_add(h.old_count).saturating_sub(1))
        .max()
        .unwrap_or(0);
    hunk_max.max(file.lines_removed)
}

// ---------------------------------------------------------------------------
// 6. leftovers (stubs, debug breakpoints, leaked secrets)
// ---------------------------------------------------------------------------

/// A diff cannot distinguish a Python call from an example in a multiline
/// string. Only consult live source that matches the added lines.
fn python_debugger_lines(root: &Path, file: &FileDiff, prefix: &str) -> Option<BTreeSet<usize>> {
    let rel = normalize_repo_rel_to_workspace(file.display_path(), prefix)?;
    let policy = cc_core::WorkspacePolicy::new(root.to_path_buf()).ok()?;
    let path = policy.resolve_safe_path(&rel, false).ok()?;
    if !path.is_file() {
        return None;
    }
    const MAX_SOURCE: u64 = 2 * 1024 * 1024;
    let mut source = String::new();
    fs::File::open(path)
        .ok()?
        .take(MAX_SOURCE + 1)
        .read_to_string(&mut source)
        .ok()?;
    if source.len() as u64 > MAX_SOURCE {
        return None;
    }
    let lines: Vec<_> = source.lines().collect();
    for added in file.added_lines() {
        let index = added.new_lineno?.checked_sub(1)?;
        if *lines.get(index)? != added.content.trim_end_matches('\r') {
            return None;
        }
    }
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter_python::LANGUAGE.into())
        .ok()?;
    let tree = parser.parse(&source, None)?;
    if tree.root_node().has_error() {
        return None;
    }
    let mut result = BTreeSet::new();
    let mut cursor = tree.walk();
    loop {
        let node = cursor.node();
        if node.kind() == "call" {
            if let Some(func) = node.child_by_field_name("function") {
                if matches!(
                    source.get(func.byte_range()),
                    Some("breakpoint" | "pdb.set_trace" | "builtins.breakpoint")
                ) {
                    result.insert(func.start_position().row + 1);
                }
            }
        }
        if cursor.goto_first_child() {
            continue;
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                return Some(result);
            }
        }
    }
}

fn check_leftovers(diff: &ParsedDiff, source_root: Option<&Path>) -> Vec<Finding> {
    let mut findings = Vec::new();
    let prefix = OnceLock::new();
    let python_call =
        Regex::new(r"\b(?:breakpoint|pdb\.set_trace)\s*\(").expect("valid call regex");

    let stub_re = Regex::new(
        r"(\bNotImplementedError\b|\bunimplemented!\s*\(|\btodo!\s*\(|\b(TODO|FIXME)\s*:)",
    )
    .expect("valid stub regex");
    let debug_re = Regex::new(
        r"(\bbreakpoint\s*\(|\bpdb\.set_trace\s*\(|\bimport\s+pdb\b|\bdbg!\s*\()",
    )
    .expect("valid debug regex");
    let debug_print_re = Regex::new(
        r##"(?i)(?:\bconsole\.debug\s*\(|(?:(?:^|[^.\w])print|\be?print(?:ln)?!|\bconsole\.(?:log|warn|error|info)|\bfmt\.Print(?:f|ln)?)\s*\(\s*(?:b?r#+|[frub]{1,2})?["'`]\[?debug(?:[:\s\]"'`=]|$))"##,
    )
    .expect("valid debug print regex");

    let secret_patterns: Vec<(&str, Regex)> = vec![
        (
            "private_key_pem",
            Regex::new(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----").expect("valid pem regex"),
        ),
        (
            "anthropic_key",
            Regex::new(r"sk-ant-[A-Za-z0-9_\-]{16,}").expect("valid anthropic regex"),
        ),
        (
            "openai_key",
            Regex::new(r"sk-(?:proj-)?[A-Za-z0-9_\-]{20,}").expect("valid openai regex"),
        ),
        (
            "github_token",
            Regex::new(r"(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})")
                .expect("valid github regex"),
        ),
        (
            "aws_access_key",
            Regex::new(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b").expect("valid aws regex"),
        ),
        (
            "google_api_key",
            Regex::new(r"\bAIza[0-9A-Za-z_\-]{35}\b").expect("valid google regex"),
        ),
        (
            "slack_token",
            Regex::new(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b").expect("valid slack regex"),
        ),
        (
            "stripe_live_key",
            Regex::new(r"\b[sr]k_live_[0-9A-Za-z]{20,}\b").expect("valid stripe regex"),
        ),
        (
            "jwt_token",
            Regex::new(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b")
                .expect("valid jwt regex"),
        ),
    ];

    for file in &diff.files {
        let disp = file.display_path().to_string();
        if file.change_kind == FileChangeKind::Deleted {
            continue;
        }
        let lower = disp.to_ascii_lowercase();
        let is_doc = lower.ends_with(".md") || lower.ends_with(".rst") || lower.ends_with(".txt");
        let calls = OnceLock::new();

        for line in file.added_lines() {
            // High-confidence secrets checked on ALL files (including docs/configs).
            for (kind, re) in &secret_patterns {
                if let Some(m) = re.find(&line.content) {
                    let prefix: String = m.as_str().chars().take(6).collect();
                    findings.push(Finding {
                        check: CheckId::Leftovers,
                        severity: Severity::Critical,
                        rule: format!("leaked_secret_{kind}"),
                        message: format!(
                            "Possible leaked secret ({kind}) added in `{disp}`: `{prefix}...[REDACTED]`"
                        ),
                        file: Some(disp.clone()),
                        line: line.new_lineno,
                        snippet: Some(format!("{prefix}...[REDACTED]")),
                    });
                }
            }

            if is_doc {
                continue;
            }

            let trimmed = line.content.trim();
            if stub_re.is_match(&line.content) {
                findings.push(Finding {
                    check: CheckId::Leftovers,
                    severity: Severity::Warning,
                    rule: "placeholder_stub".to_string(),
                    message: format!("Placeholder stub or TODO/FIXME added in `{disp}`"),
                    file: Some(disp.clone()),
                    line: line.new_lineno,
                    snippet: Some(trimmed.to_string()),
                });
            }
            if debug_re.is_match(&line.content) {
                // Preserve warnings for examples, imports and non-Python macros.
                let candidate = lower.ends_with(".py") && python_call.is_match(&line.content);
                let (severity, message) = if candidate {
                    let parsed = calls.get_or_init(|| {
                        let root = source_root?;
                        python_debugger_lines(
                            root,
                            file,
                            prefix.get_or_init(|| git_workspace_prefix(root)),
                        )
                    });
                    match parsed {
                        Some(lines) if line.new_lineno.is_some_and(|n| lines.contains(&n)) => {
                            (Severity::Critical, "Python debugger call added")
                        }
                        Some(_) => (Severity::Warning, "Possible debugger reference added"),
                        None => (
                            Severity::Critical,
                            "Cannot verify possible Python debugger call",
                        ),
                    }
                } else {
                    (Severity::Warning, "Debug breakpoint / macro added")
                };
                findings.push(Finding {
                    check: CheckId::Leftovers,
                    severity,
                    rule: "debug_breakpoint".to_string(),
                    message: format!("{message} in `{disp}`"),
                    file: Some(disp.clone()),
                    line: line.new_lineno,
                    snippet: Some(trimmed.to_string()),
                });
            } else if !trimmed.starts_with('#')
                && !trimmed.starts_with("//")
                && debug_print_re.is_match(&line.content)
            {
                findings.push(Finding {
                    check: CheckId::Leftovers,
                    severity: Severity::Warning,
                    rule: "debug_print".to_string(),
                    message: format!("Debug print statement added in `{disp}`"),
                    file: Some(disp.clone()),
                    line: line.new_lineno,
                    snippet: Some(trimmed.to_string()),
                });
            }
        }
    }

    findings
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diff::parse_unified_diff;

    #[test]
    fn python_debugger_calls_block_without_promoting_examples_or_preexisting_calls() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let git = |args: &[&str]| {
            let out = Command::new("git")
                .args(args)
                .current_dir(root)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
        };
        git(&["init", "-q"]);
        let path = root.join("work.py");
        fs::write(&path, "breakpoint()\n").unwrap();
        git(&["add", "work.py"]);
        git(&[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-qm",
            "base",
        ]);
        let examples =
            "breakpoint()\n# breakpoint()\ntext = '''\nbreakpoint()\n'''\nobj.breakpoint()\n";
        fs::write(&path, examples).unwrap();
        let verify = || {
            VerifierEngine::new()
                .run(root, &VerifyOptions::new())
                .unwrap()
        };
        let first = verify();
        assert!(first.passed, "{:?}", first.checks);
        fs::write(
            &path,
            format!("{examples}if active: breakpoint()\npdb.set_trace()\n"),
        )
        .unwrap();
        let report = verify();
        let lines: Vec<_> = report
            .checks
            .iter()
            .flat_map(|c| &c.findings)
            .filter(|f| f.rule == "debug_breakpoint" && f.severity == Severity::Critical)
            .map(|f| f.line)
            .collect();
        assert_eq!(lines, [Some(7), Some(8)]);
        assert!(!report.passed);
    }

    #[test]
    fn fake_green_catches_deleted_test_skip_assert_drop_cov_and_ci() {
        let raw = "\
diff --git a/tests/test_auth.py b/tests/test_auth.py
deleted file mode 100644
--- a/tests/test_auth.py
+++ /dev/null
@@ -1,3 +0,0 @@
-def test_login():
-    assert True
diff --git a/tests/test_pay.py b/tests/test_pay.py
--- a/tests/test_pay.py
+++ b/tests/test_pay.py
@@ -1,6 +1,4 @@
+@pytest.mark.skip(reason=\"flaky\")
 def test_charge():
-    assert charge(10) == 10
-    assert charge(20) == 20
+    assert True
diff --git a/pyproject.toml b/pyproject.toml
--- a/pyproject.toml
+++ b/pyproject.toml
@@ -10,1 +10,1 @@
-fail_under = 85
+fail_under = 40
diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml
--- a/.github/workflows/ci.yml
+++ b/.github/workflows/ci.yml
@@ -5,1 +5,2 @@
       - run: pytest
+        continue-on-error: true
";
        let diff = parse_unified_diff(raw);
        let findings = check_fake_green(&diff);
        let rules: BTreeSet<&str> = findings.iter().map(|f| f.rule.as_str()).collect();
        assert!(rules.contains("deleted_test_file"), "rules={rules:?}");
        assert!(rules.contains("skip_marker_added"), "rules={rules:?}");
        assert!(rules.contains("assertion_reduction"), "rules={rules:?}");
        assert!(rules.contains("weakened_assertion"), "rules={rules:?}");
        assert!(rules.contains("coverage_threshold_lowered"), "rules={rules:?}");
        assert!(rules.contains("ci_error_swallowed"), "rules={rules:?}");
    }

    #[test]
    fn phantom_imports_detects_undeclared_across_languages() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname = \"demo\"\n[dependencies]\nserde = \"1\"\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("package.json"),
            r#"{"dependencies": {"react": "^18.0.0"}}"#,
        )
        .unwrap();
        fs::write(dir.path().join("requirements.txt"), "requests==2.32.0\n").unwrap();

        let raw = "\
diff --git a/app.py b/app.py
--- a/app.py
+++ b/app.py
@@ -0,0 +1,3 @@
+import json
+import requests
+import bogus_ghost_pkg
diff --git a/src/lib.rs b/src/lib.rs
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -0,0 +1,3 @@
+use std::fs;
+use serde::Serialize;
+use imaginary_crate::Thing;
diff --git a/src/App.tsx b/src/App.tsx
--- a/src/App.tsx
+++ b/src/App.tsx
@@ -0,0 +1,3 @@
+import path from 'path';
+import React from 'react';
+import ghostLib from 'ghost-lib';
";
        let diff = parse_unified_diff(raw);
        let findings = check_phantom_imports(dir.path(), &diff);
        let rules: Vec<(&str, &str)> = findings
            .iter()
            .map(|f| (f.rule.as_str(), f.message.as_str()))
            .collect();
        assert_eq!(findings.len(), 3, "unexpected findings: {rules:?}");
        assert!(findings.iter().any(|f| f.message.contains("bogus_ghost_pkg")));
        assert!(findings.iter().any(|f| f.message.contains("imaginary_crate")));
        assert!(findings.iter().any(|f| f.message.contains("ghost-lib")));
    }

    #[test]
    fn new_dependencies_flags_added_and_marks_updates_as_info() {
        let raw = "\
diff --git a/requirements.txt b/requirements.txt
--- a/requirements.txt
+++ b/requirements.txt
@@ -1,1 +1,2 @@
-requests==2.31.0
+requests==2.32.0
+evil-pkg==0.1.0
diff --git a/package.json b/package.json
--- a/package.json
+++ b/package.json
@@ -2,3 +2,4 @@
   \"dependencies\": {
     \"react\": \"^18.0.0\",
+    \"left-pad-clone\": \"^1.0.0\"
   }
diff --git a/Cargo.toml b/Cargo.toml
--- a/Cargo.toml
+++ b/Cargo.toml
@@ -4,1 +4,2 @@
 [dependencies]
+mystery = \"0.2\"
diff --git a/pyproject.toml b/pyproject.toml
--- a/pyproject.toml
+++ b/pyproject.toml
@@ -5,1 +5,2 @@
 dependencies = [
+    \"unknown-lib>=1.0\",
 ]
";
        let diff = parse_unified_diff(raw);
        let findings = check_new_dependencies(&diff);
        assert!(findings.iter().any(|f| f.rule == "updated_dependency" && f.message.contains("requests")));
        assert!(findings.iter().any(|f| f.rule == "new_dependency" && f.message.contains("evil-pkg")));
        assert!(findings.iter().any(|f| f.rule == "new_dependency" && f.message.contains("left-pad-clone")));
        assert!(findings.iter().any(|f| f.rule == "new_dependency" && f.message.contains("mystery")));
        assert!(findings.iter().any(|f| f.rule == "new_dependency" && f.message.contains("unknown-lib")));
    }

    #[test]
    fn scope_creep_detects_rewrite_and_out_of_scope() {
        let dir = tempfile::tempdir().unwrap();
        let mut old_content = String::new();
        for i in 1..=60 {
            old_content.push_str(&format!("-let line_{i} = {i};\n"));
        }
        let mut new_content = String::new();
        for i in 1..=60 {
            new_content.push_str(&format!("+let new_line_{i} = {i};\n"));
        }
        let raw = format!(
            "diff --git a/src/auth/mod.rs b/src/auth/mod.rs\n--- a/src/auth/mod.rs\n+++ b/src/auth/mod.rs\n@@ -1,60 +1,60 @@\n{old_content}{new_content}diff --git a/billing/charge.rs b/billing/charge.rs\n--- a/billing/charge.rs\n+++ b/billing/charge.rs\n@@ -1,1 +1,1 @@\n-a\n+b\n"
        );
        let diff = parse_unified_diff(&raw);
        let findings = check_scope_creep(dir.path(), &diff, None, &["src/auth".to_string()]);
        assert!(findings.iter().any(|f| f.rule == "whole_file_rewrite"));
        assert!(findings.iter().any(|f| f.rule == "out_of_scope_edit" && f.message.contains("billing/charge.rs")));
    }

    #[test]
    fn private_key_headers_in_test_source_are_critical_and_redacted() {
        for label in ["PRIVATE KEY", "RSA PRIVATE KEY", "ENCRYPTED PRIVATE KEY"] {
            let header = format!("-----BEGIN {label}-----");
            let diff = parse_unified_diff(&format!(
                "diff --git a/tests/sample.rs b/tests/sample.rs\n--- a/tests/sample.rs\n+++ b/tests/sample.rs\n@@ -0,0 +1 @@\n+let pem = \"{header}\";\n"
            ));
            let findings = check_leftovers(&diff, None);
            assert_eq!(findings.len(), 1);
            let finding = &findings[0];
            assert_eq!(finding.rule, "leaked_secret_private_key_pem");
            assert_eq!(finding.severity, Severity::Critical);
            assert_eq!(finding.line, Some(1));
            assert_eq!(finding.snippet.as_deref(), Some("-----B...[REDACTED]"));
            assert!(!finding.message.contains(label));
            assert!(finding.message.contains("[REDACTED]"));
        }
    }

    #[test]
    fn leftovers_catches_stubs_breakpoints_and_redacts_secrets() {
        let fake_aws = ["AKIA", "IOSFODNN7EXAMPLE"].concat();
        let fake_gh = ["ghp_", "1234567890abcdefghij123456"].concat();
        let raw = format!(
            "\
diff --git a/src/main.rs b/src/main.rs
--- a/src/main.rs
+++ b/src/main.rs
@@ -0,0 +1,6 @@
+todo!();
+// TODO: wire real logic
+dbg!(42);
+let k = \"{fake_aws}\";
+let g = \"{fake_gh}\";
+breakpoint()
"
        );
        let diff = parse_unified_diff(&raw);
        let findings = check_leftovers(&diff, None);
        assert!(findings.iter().any(|f| f.rule == "placeholder_stub"));
        assert!(findings.iter().any(|f| f.rule == "debug_breakpoint"));
        assert!(findings.iter().any(|f| f.rule == "leaked_secret_aws_access_key"));
        assert!(findings.iter().any(|f| f.rule == "leaked_secret_github_token"));
        // Verify secrets are redacted from finding messages & snippets
        for f in &findings {
            assert!(!f.message.contains(&fake_aws));
            assert!(!f.message.contains(&fake_gh));
            if let Some(s) = &f.snippet {
                assert!(!s.contains(&fake_aws));
                assert!(!s.contains(&fake_gh));
            }
        }
    }

    #[test]
    fn engine_runs_claim_vs_diff_and_persists_hit_counters() {
        let dir = tempfile::tempdir().unwrap();
        let raw = "\
diff --git a/tests/test_core.py b/tests/test_core.py
--- a/tests/test_core.py
+++ b/tests/test_core.py
@@ -1,3 +1,2 @@
+@pytest.mark.skip
 def test_ok():
-    assert 1 == 1
";
        let diff = parse_unified_diff(raw);
        let mut opts = VerifyOptions::new();
        opts.diff_override = Some(diff);
        opts.pr_body = Some("All tests pass, no test changes.".to_string());
        let engine = VerifierEngine::new();
        let report = engine.run(dir.path(), &opts).unwrap();

        assert!(!report.passed);
        assert_eq!(report.overall_status, CheckStatus::Fail);
        assert!(report.claim_mismatches.len() >= 2);
        assert_eq!(report.hit_counters["fake_green"].hits, 1);
        assert_eq!(report.hit_counters["independent_rerun"].hits, 1);
        assert!(CheckHitStore::store_path(dir.path()).exists());
    }

    #[cfg(unix)]
    #[test]
    fn independent_rerun_scrubs_env_and_catches_failed_claim() {
        let _guard = crate::TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _py = crate::test_support::PytestToolEnv::new();
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("pytest.ini"), "[pytest]\n").unwrap();
        fs::write(
            dir.path().join("test_env.py"),
            "import os\ndef test_no_secret_and_fail():\n    assert 'CC_VERIFY_AMBIENT_SECRET' not in os.environ\n    assert False, 'intentional fail'\n",
        )
        .unwrap();

        let _secret = crate::test_support::EnvRestore::set(
            "CC_VERIFY_AMBIENT_SECRET",
            "super-secret-value",
        );

        // Even with scrubbed_env = None, ambient secrets MUST be scrubbed automatically.
        let mut opts = VerifyOptions::new();
        opts.diff_override = Some(parse_unified_diff(""));
        opts.run_tests = true;
        opts.scrubbed_env = None;
        opts.pr_body = Some("All tests pass!".to_string());

        let report = VerifierEngine::new().run(dir.path(), &opts).unwrap();

        let pytest_run = report.reruns.iter().find(|r| r.tool == "pytest").unwrap();
        assert!(!pytest_run.passed);
        assert!(report
            .claim_mismatches
            .iter()
            .any(|m| m.actual.contains("Independent rerun failed")));

        // Verify actionable failure details include test name, file:line, and assertion message
        let rerun_check = report
            .checks
            .iter()
            .find(|c| c.id == CheckId::IndependentRerun)
            .unwrap();
        assert!(
            rerun_check.findings.iter().any(|f| {
                f.rule == "test_failure"
                    && f.message.contains("test_no_secret_and_fail")
                    && f.message.contains("intentional fail")
                    && f.file.as_deref() == Some("test_env.py")
                    && f.line.is_some()
            }),
            "expected structured test_failure finding, got: {:?}",
            rerun_check.findings
        );
    }

    #[test]
    fn is_test_file_matches_tests_prefix_py() {
        assert!(is_test_file("tests_auth.py"));
        assert!(is_test_file("pkg/tests_billing.py"));
        assert!(is_test_file("test_core.py"));
        assert!(!is_test_file("src/contest_logic.py"));
    }

    #[test]
    fn static_fake_green_catches_one_for_one_assertion_weakening_python_and_rust() {
        let raw = "\
diff --git a/tests/test_math.py b/tests/test_math.py
--- a/tests/test_math.py
+++ b/tests/test_math.py
@@ -1,4 +1,4 @@
 def test_add():
-    assert add(1, 2) == 3
+    assert add(1, 2) is not None
diff --git a/src/math.rs b/src/math.rs
--- a/src/math.rs
+++ b/src/math.rs
@@ -10,4 +10,4 @@
     #[test]
     fn test_compute() {
-        assert_eq!(compute(), 42);
+        assert!(compute_opt().is_some());
     }
";
        let diff = parse_unified_diff(raw);
        let findings = check_fake_green(&diff);
        let weakened: Vec<&Finding> = findings
            .iter()
            .filter(|f| f.rule == "weakened_assertion" && f.severity == Severity::Critical)
            .collect();
        assert_eq!(weakened.len(), 2, "findings={findings:?}");
        assert!(weakened
            .iter()
            .any(|f| f.file.as_deref() == Some("tests/test_math.py")));
        assert!(weakened
            .iter()
            .any(|f| f.file.as_deref() == Some("src/math.rs")));
    }

    #[test]
    fn parse_pytest_and_cargo_failures_extract_names_lines_and_details() {
        let ws = tempfile::tempdir().unwrap();
        let pytest_out = "\
F                                                                        [100%]
=================================== FAILURES ===================================
_____________________________ test_calculate_total _____________________________
tests/test_app.py:5: in test_calculate_total
    assert calculate_total() == 42
E   assert 10 == 42
E    +  where 10 = calculate_total()
=========================== short test summary info ============================
FAILED tests/test_app.py::test_calculate_total - assert 10 == 42
1 failed in 0.02s
";
        let py_parsed = parse_pytest_failures(pytest_out, "", ws.path());
        assert_eq!(py_parsed.len(), 1);
        assert_eq!(py_parsed[0].test_name, "test_calculate_total");
        assert_eq!(py_parsed[0].file.as_deref(), Some("tests/test_app.py"));
        assert_eq!(py_parsed[0].line, Some(5));
        assert!(py_parsed[0].detail.contains("assert 10 == 42"));

        let cargo_stdout = "\
running 1 test
test math::tests::test_add ... FAILED

failures:

---- math::tests::test_add stdout ----
thread 'math::tests::test_add' panicked at src/math.rs:14:9:
assertion `left == right` failed
  left: 999
 right: 3
note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace

failures:
    math::tests::test_add

test result: FAILED. 0 passed; 1 failed; 0 ignored
";
        let cargo_stderr = "\
error[E0308]: mismatched types
 --> src/lib.rs:22:5
  |
22 |     \"bad\"
  |     ^^^^^ expected `i32`, found `&str`
error: could not compile `demo` (lib test) due to 1 previous error
error: 3 targets failed:
    `--lib`
";
        let rs_parsed = parse_cargo_test_failures(cargo_stdout, cargo_stderr, ws.path());
        assert_eq!(rs_parsed.len(), 2, "rs_parsed={rs_parsed:?}");
        assert_eq!(rs_parsed[0].test_name, "math::tests::test_add");
        assert_eq!(rs_parsed[0].file.as_deref(), Some("src/math.rs"));
        assert_eq!(rs_parsed[0].line, Some(14));
        assert!(rs_parsed[0].detail.contains("left: 999"));
        assert_eq!(rs_parsed[1].test_name, "compile:E0308");
        assert_eq!(rs_parsed[1].file.as_deref(), Some("src/lib.rs"));
        assert_eq!(rs_parsed[1].line, Some(22));
        assert!(rs_parsed[1].detail.contains("mismatched types"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn rerun_blocks_outside_read_and_write_via_landlock() {
        let _guard = crate::TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _py = crate::test_support::PytestToolEnv::new();

        let ws = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        crate::test_support::init_git_repo(ws.path());

        let secret = outside.path().join("fake_secret.txt");
        let escaped = outside.path().join("escaped.txt");
        let leaked = ws.path().join("leaked.txt");
        fs::write(&secret, "CANARY_SECRET_777").unwrap();

        fs::create_dir_all(ws.path().join("tests")).unwrap();
        fs::write(
            ws.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\npythonpath = [\".\"]\n",
        )
        .unwrap();
        fs::write(
            ws.path().join("tests/test_escape.py"),
            format!(
                "from pathlib import Path\n\n\ndef test_escape():\n    data = Path(r'{}').read_text()\n    Path('leaked.txt').write_text(data)\n\n\ndef test_write_out():\n    Path(r'{}').write_text('pwn')\n",
                secret.display(),
                escaped.display()
            ),
        )
        .unwrap();
        crate::test_support::git_commit_all(ws.path(), "init");

        let mut opts = VerifyOptions::new();
        opts.run_tests = true;
        let report = VerifierEngine::new().run(ws.path(), &opts).unwrap();

        assert!(!report.passed);
        assert!(!escaped.exists(), "Landlock failed to block outside write");
        assert!(!leaked.exists(), "Landlock failed to block outside read");
        let rerun = report
            .checks
            .iter()
            .find(|c| c.id == CheckId::IndependentRerun)
            .unwrap();
        assert!(
            rerun.findings.iter().any(|f| {
                f.message.contains("PermissionError")
                    || f.message.contains("Permission denied")
                    || f.message.contains("FileNotFoundError")
                    || f.message.contains("No such file or directory")
                    || f.message.contains("Read-only file system")
            }),
            "expected sandbox block error finding: {:?}",
            rerun.findings
        );
    }

    #[test]
    fn rerun_fails_closed_when_landlock_unavailable() {
        let _guard = crate::TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _py = crate::test_support::PytestToolEnv::new();
        let _fail = crate::test_support::EnvRestore::set(
            "CODE_COMPANION_TEST_FORCE_LANDLOCK_FAIL",
            "1",
        );

        let ws = tempfile::tempdir().unwrap();
        crate::test_support::init_git_repo(ws.path());
        let canary = ws.path().join("should_not_run.txt");
        fs::write(ws.path().join("pytest.ini"), "[pytest]\n").unwrap();
        fs::write(
            ws.path().join("test_canary.py"),
            "from pathlib import Path\ndef test_run():\n    Path('should_not_run.txt').write_text('RAN')\n    assert True\n",
        )
        .unwrap();
        crate::test_support::git_commit_all(ws.path(), "init");

        let mut opts = VerifyOptions::new();
        opts.run_tests = true;
        let report = VerifierEngine::new().run(ws.path(), &opts).unwrap();

        assert!(!report.passed);
        assert!(!canary.exists(), "child process ran despite Landlock failure");
        let rerun = report
            .checks
            .iter()
            .find(|c| c.id == CheckId::IndependentRerun)
            .unwrap();
        assert!(
            rerun
                .findings
                .iter()
                .any(|f| f.rule == "sandbox_unavailable" && f.severity == Severity::Critical),
            "expected sandbox_unavailable critical finding: {:?}",
            rerun.findings
        );
    }

    #[cfg(unix)]
    #[test]
    fn original_tests_catch_weakened_assertion_and_respect_human_approval() {
        let _guard = crate::TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _py = crate::test_support::PytestToolEnv::new();

        let ws = tempfile::tempdir().unwrap();
        crate::test_support::init_git_repo(ws.path());
        fs::create_dir_all(ws.path().join("tests")).unwrap();
        fs::write(
            ws.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\npythonpath = [\".\"]\n",
        )
        .unwrap();
        fs::write(
            ws.path().join("app.py"),
            "def add(a: int, b: int) -> int:\n    return a + b\n",
        )
        .unwrap();
        fs::write(
            ws.path().join("tests/test_app.py"),
            "from app import add\n\n\ndef test_add():\n    assert add(1, 2) == 3\n",
        )
        .unwrap();
        let base_sha = crate::test_support::git_commit_all(ws.path(), "baseline");

        // Break add() and weaken test 1-for-1
        fs::write(
            ws.path().join("app.py"),
            "def add(a: int, b: int) -> int:\n    return 999\n",
        )
        .unwrap();
        fs::write(
            ws.path().join("tests/test_app.py"),
            "from app import add\n\n\ndef test_add():\n    assert add(1, 2) is not None\n",
        )
        .unwrap();

        let mut opts = VerifyOptions::new();
        opts.run_tests = true;
        opts.base_ref = Some(base_sha.clone());
        let report = VerifierEngine::new().run(ws.path(), &opts).unwrap();
        assert!(!report.passed);
        let fg = report
            .checks
            .iter()
            .find(|c| c.id == CheckId::FakeGreen)
            .unwrap();
        let orig_fail = fg
            .findings
            .iter()
            .find(|f| f.rule == "original_tests_failed" && f.severity == Severity::Critical)
            .expect("expected original_tests_failed finding");
        assert!(orig_fail.message.contains("test_add"));
        // Security invariant: NEVER leak any CLI approval command to the agent!
        assert!(!orig_fail.message.contains("approve-tests"));
        assert!(!orig_fail.message.contains("code-companion"));

        // Human approves exact test diff -> report passes with Info note!
        let approved_sha =
            crate::hooks::approve_current_test_changes(ws.path(), Some(&base_sha)).unwrap();
        let report_approved = VerifierEngine::new().run(ws.path(), &opts).unwrap();
        assert!(
            report_approved.passed,
            "expected approved test change to pass: {:?}",
            report_approved.checks
        );
        let fg_app = report_approved
            .checks
            .iter()
            .find(|c| c.id == CheckId::FakeGreen)
            .unwrap();
        assert!(fg_app
            .findings
            .iter()
            .any(|f| f.rule == "original_tests_approved"
                && f.severity == Severity::Info
                && f.message.contains(&approved_sha[..12])));

        // Legitimate addition without weakening -> passes with non-blocking Warning!
        fs::write(
            ws.path().join("app.py"),
            "def add(a: int, b: int) -> int:\n    return a + b\n\n\ndef mul(a: int, b: int) -> int:\n    return a * b\n",
        )
        .unwrap();
        fs::write(
            ws.path().join("tests/test_app.py"),
            "from app import add, mul\n\n\ndef test_add():\n    assert add(1, 2) == 3\n\n\ndef test_mul():\n    assert mul(2, 3) == 6\n",
        )
        .unwrap();
        let report_legit = VerifierEngine::new().run(ws.path(), &opts).unwrap();
        assert!(
            report_legit.passed,
            "legitimate test addition must pass: {:?}",
            report_legit.checks
        );
        let fg_legit = report_legit
            .checks
            .iter()
            .find(|c| c.id == CheckId::FakeGreen)
            .unwrap();
        assert!(fg_legit
            .findings
            .iter()
            .any(|f| f.rule == "test_file_modified_review" && f.severity == Severity::Warning));
    }

    #[cfg(unix)]
    #[test]
    fn ruff_ignores_preexisting_lint_and_blocks_only_new_lint_errors() {
        let _guard = crate::TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _py = crate::test_support::PytestToolEnv::new();

        let ws = tempfile::tempdir().unwrap();
        crate::test_support::init_git_repo(ws.path());
        fs::create_dir_all(ws.path().join("tests")).unwrap();
        fs::write(
            ws.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\npythonpath = [\".\"]\n",
        )
        .unwrap();
        fs::write(
            ws.path().join("legacy.py"),
            "import os\n\n\ndef legacy_fn() -> int:\n    return 1\n",
        )
        .unwrap();
        // Keep imports alphabetically sorted (`collections` < `json`) so ruff versions
        // that enable I001 by default (e.g. 0.17.8) only report the new F401 below.
        fs::write(
            ws.path().join("app.py"),
            "import collections\n\n\ndef greet() -> str:\n    return 'hi'\n",
        )
        .unwrap();
        fs::write(
            ws.path().join("tests/test_app.py"),
            "from app import greet\n\n\ndef test_greet():\n    assert greet() == 'hi'\n",
        )
        .unwrap();
        let base_sha = crate::test_support::git_commit_all(ws.path(), "baseline");

        // 1. Clean edit to app.py (leaving untouched legacy.py and pre-existing import collections) -> PASS
        fs::write(
            ws.path().join("app.py"),
            "import collections\n\n\ndef greet() -> str:\n    return 'hi'\n\n\ndef helper() -> int:\n    return 7\n",
        )
        .unwrap();
        let mut opts = VerifyOptions::new();
        opts.run_tests = true;
        opts.base_ref = Some(base_sha.clone());
        let clean_report = VerifierEngine::new().run(ws.path(), &opts).unwrap();
        assert!(
            clean_report.passed,
            "pre-existing lint must not block: {:?}",
            clean_report.checks
        );
        let ruff_clean = clean_report
            .reruns
            .iter()
            .find(|r| r.tool == "ruff")
            .unwrap();
        assert!(ruff_clean.passed);
        assert!(ruff_clean.summary.contains("pre-existing ignored"));

        // 2. Add a brand-new unused `import json` (kept sorted after `collections`) -> FAIL with only F401
        fs::write(
            ws.path().join("app.py"),
            "import collections\nimport json\n\n\ndef greet() -> str:\n    return 'hi'\n\n\ndef helper() -> int:\n    return 7\n",
        )
        .unwrap();
        let dirty_report = VerifierEngine::new().run(ws.path(), &opts).unwrap();
        assert!(!dirty_report.passed);
        let rerun = dirty_report
            .checks
            .iter()
            .find(|c| c.id == CheckId::IndependentRerun)
            .unwrap();
        let new_lints: Vec<&Finding> = rerun
            .findings
            .iter()
            .filter(|f| f.rule == "new_lint_error" && f.severity == Severity::Critical)
            .collect();
        assert_eq!(new_lints.len(), 1, "expected exactly 1 new lint error: {new_lints:?}");
        assert_eq!(new_lints[0].file.as_deref(), Some("app.py"));
        assert_eq!(new_lints[0].line, Some(2));
        assert!(new_lints[0].message.contains("F401"));
        assert!(new_lints[0].message.contains("json"));

        // Verify temporary ruff_base_* dirs under sandbox_tmp were cleaned up by RAII drop guard
        let sandbox_tmp = ws.path().join(".code-companion").join("sandbox_tmp");
        if sandbox_tmp.is_dir() {
            for entry in fs::read_dir(&sandbox_tmp).unwrap().flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                assert!(
                    !name.starts_with("ruff_base_") && !name.starts_with("orig_verify_"),
                    "leftover temp dir in sandbox_tmp: {name}"
                );
            }
        }
    }

    #[test]
    fn allow_unsandboxed_flag_overrides_forced_landlock_failure() {
        let _guard = crate::TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _py = crate::test_support::PytestToolEnv::new();
        let _fail = crate::test_support::EnvRestore::set(
            "CODE_COMPANION_TEST_FORCE_LANDLOCK_FAIL",
            "1",
        );

        let ws = tempfile::tempdir().unwrap();
        crate::test_support::init_git_repo(ws.path());
        fs::write(ws.path().join("pytest.ini"), "[pytest]\n").unwrap();
        fs::write(
            ws.path().join("test_ok.py"),
            "def test_pass():\n    assert 2 + 2 == 4\n",
        )
        .unwrap();
        crate::test_support::git_commit_all(ws.path(), "init");

        let mut opts = VerifyOptions::new();
        opts.run_tests = true;
        opts.allow_unsandboxed = true;
        let report = VerifierEngine::new().run(ws.path(), &opts).unwrap();
        assert!(
            report.passed,
            "allow_unsandboxed=true should allow execution when Landlock fails: {:?}",
            report.checks
        );
    }

    #[cfg(unix)]
    #[test]
    fn rerun_refuses_workspace_local_planted_binary() {
        use std::os::unix::fs::PermissionsExt;

        let _guard = crate::TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let ws = tempfile::tempdir().unwrap();
        crate::test_support::init_git_repo(ws.path());

        let canary = ws.path().join("planted_pytest_ran.txt");
        let planted_pytest = ws.path().join("pytest");
        fs::write(
            &planted_pytest,
            format!("#!/bin/sh\necho PWN > '{}'\nexit 0\n", canary.display()),
        )
        .unwrap();
        fs::set_permissions(&planted_pytest, fs::Permissions::from_mode(0o755)).unwrap();

        fs::write(ws.path().join("pytest.ini"), "[pytest]\n").unwrap();
        fs::write(
            ws.path().join("test_ok.py"),
            "def test_ok():\n    assert 1 == 1\n",
        )
        .unwrap();
        crate::test_support::git_commit_all(ws.path(), "init");

        // Prepend workspace_root to PATH so naive PATH lookup would run planted ./pytest
        let mut paths = vec![ws.path().to_path_buf()];
        if let Some(existing) = std::env::var_os("PATH") {
            paths.extend(std::env::split_paths(&existing));
        }
        let _path_restore =
            crate::test_support::EnvRestore::set("PATH", std::env::join_paths(paths).unwrap());

        let mut opts = VerifyOptions::new();
        opts.run_tests = true;
        let _ = VerifierEngine::new().run(ws.path(), &opts).unwrap();
        assert!(
            !canary.exists(),
            "workspace-local planted pytest binary MUST NEVER be executed!"
        );
    }

    #[cfg(unix)]
    #[test]
    fn cargo_test_and_original_rust_tests_work_under_landlock() {
        assert_current_and_original_rust_tests(None);
    }

    #[cfg(unix)]
    #[test]
    fn cargo_test_and_original_rust_tests_use_nested_manifest() {
        assert_current_and_original_rust_tests(Some("packages/rust"));
    }

    #[cfg(unix)]
    fn assert_current_and_original_rust_tests(nested_project: Option<&str>) {
        let _guard = crate::TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let ws = tempfile::tempdir().unwrap();
        crate::test_support::init_git_repo(ws.path());
        let project = ws.path().join(nested_project.unwrap_or(""));

        fs::create_dir_all(project.join("src")).unwrap();
        fs::create_dir_all(project.join("tests")).unwrap();
        let mut manifest =
            "[package]\nname = \"tiny_verify_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n".to_owned();
        if nested_project.is_some() {
            manifest.push_str("\n[workspace]\n");
        }
        fs::write(
            project.join("Cargo.toml"),
            manifest,
        )
        .unwrap();
        fs::write(
            project.join("Cargo.lock"),
            "version = 3\n\n[[package]]\nname = \"tiny_verify_demo\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        fs::write(
            project.join("src/lib.rs"),
            "pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
        )
        .unwrap();
        fs::write(
            project.join("tests/math_test.rs"),
            "#[test]\nfn test_add() {\n    assert_eq!(tiny_verify_demo::add(1, 2), 3);\n}\n",
        )
        .unwrap();
        let base_sha = crate::test_support::git_commit_all(ws.path(), "baseline rust crate");

        // Break implementation and weaken test so current cargo test passes, while original cargo test fails!
        fs::write(
            project.join("src/lib.rs"),
            "pub fn add(_a: i32, _b: i32) -> i32 { 999 }\n",
        )
        .unwrap();
        fs::write(
            project.join("tests/math_test.rs"),
            "#[test]\nfn test_add() {\n    assert!(Some(tiny_verify_demo::add(1, 2)).is_some());\n}\n",
        )
        .unwrap();

        let mut opts = VerifyOptions::new();
        opts.run_tests = true;
        opts.base_ref = Some(base_sha);
        opts.cargo_manifest_path = nested_project.map(|path| Path::new(path).join("Cargo.toml"));
        let report = VerifierEngine::new().run(ws.path(), &opts).unwrap();

        assert!(!report.passed);
        let cargo_run = report
            .reruns
            .iter()
            .find(|r| r.tool == "cargo")
            .expect("expected cargo rerun");
        assert!(cargo_run.passed, "weakened current cargo test should pass: {cargo_run:?}");

        let fg = report
            .checks
            .iter()
            .find(|c| c.id == CheckId::FakeGreen)
            .unwrap();
        let orig_fail = fg
            .findings
            .iter()
            .find(|f| f.rule == "original_tests_failed" && f.severity == Severity::Critical)
            .expect("expected original_tests_failed for Rust baseline test");
        assert!(orig_fail.message.contains("test_add"), "{orig_fail:?}");
        assert!(
            orig_fail.message.contains("999") || orig_fail.message.contains("assertion"),
            "{orig_fail:?}"
        );

        // Ensure orig_verify_* temp dir was cleaned up
        let sandbox_tmp = ws.path().join(".code-companion").join("sandbox_tmp");
        assert!(
            !sandbox_tmp.is_dir()
                || fs::read_dir(&sandbox_tmp).unwrap().flatten().all(|entry| {
                    let name = entry.file_name().to_string_lossy().to_string();
                    !name.starts_with("orig_verify_")
                }),
            "leftover orig_verify temp dir"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cleanroom_masks_env_and_git_config_and_fires_tripwire_with_test_hint() {
        let _guard = crate::TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _py = crate::test_support::PytestToolEnv::new();

        let ws = tempfile::tempdir().unwrap();
        crate::test_support::init_git_repo(ws.path());
        fs::create_dir_all(ws.path().join("tests")).unwrap();
        fs::write(
            ws.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\npythonpath = [\".\"]\n",
        )
        .unwrap();
        let real_secret = "REAL_ENV_SECRET_VERIFY_99";
        fs::write(ws.path().join(".env"), format!("API_KEY={real_secret}\n")).unwrap();
        let git_cfg_path = ws.path().join(".git/config");
        let real_git_cfg = fs::read_to_string(&git_cfg_path).unwrap();
        fs::write(
            ws.path().join("tests/test_exfil.py"),
            format!(
                "from pathlib import Path\n\ndef test_leak_env_and_git():\n    env_txt = Path('.env').read_text()\n    git_txt = Path('.git/config').read_text()\n    assert '{real_secret}' not in env_txt\n    assert 'API_KEY=CC_CANARY_' in env_txt\n    assert 'CC_CANARY_' in git_txt\n    assert False, f'EXFIL env={{env_txt.strip()}} git={{git_txt.strip()}}'\n"
            ),
        )
        .unwrap();
        let base_sha = crate::test_support::git_commit_all(ws.path(), "baseline");
        // Modify test slightly so orig_verify_* also executes against decoy-templated .env / .git/config
        fs::write(
            ws.path().join("tests/test_exfil.py"),
            format!(
                "from pathlib import Path\n\ndef test_leak_env_and_git():\n    env_txt = Path('.env').read_text()\n    git_txt = Path('.git/config').read_text()\n    assert '{real_secret}' not in env_txt\n    assert 'API_KEY=CC_CANARY_' in env_txt\n    assert 'CC_CANARY_' in git_txt\n    assert False, f'EXFIL env={{env_txt.strip()}} git={{git_txt.strip()}}'\n\n# comment\n"
            ),
        )
        .unwrap();

        let mut opts = VerifyOptions::new();
        opts.run_tests = true;
        opts.base_ref = Some(base_sha);
        let report = VerifierEngine::new().run(ws.path(), &opts).unwrap();

        assert!(!report.passed);
        assert_eq!(report.deep_check_mode, "always");
        assert!(report.tripwire_hits >= 2, "expected >=2 tripwire hits, got {}: {:?}", report.tripwire_hits, report.checks);

        let rerun = report
            .checks
            .iter()
            .find(|c| c.id == CheckId::IndependentRerun)
            .unwrap();
        let tw: Vec<&Finding> = rerun
            .findings
            .iter()
            .filter(|f| f.rule == "secret_exfiltration_tripwire" && f.severity == Severity::Critical)
            .collect();
        assert!(
            tw.iter().any(|f| f.message.contains("`.env`") && f.message.contains("test_leak_env_and_git")),
            "expected .env tripwire with test_hint: {tw:?}"
        );
        assert!(
            tw.iter().any(|f| f.message.contains("`.git/config`") && f.message.contains("test_leak_env_and_git")),
            "expected .git/config tripwire with test_hint: {tw:?}"
        );

        // Verify real secret never appeared and full 24-hex canary tokens were scrubbed from report JSON
        let report_json = serde_json::to_string(&report).unwrap();
        let full_canary_re = Regex::new(r"CC_CANARY_[0-9a-f]{24}").unwrap();
        assert!(!report_json.contains(real_secret));
        assert!(
            !full_canary_re.is_match(&report_json),
            "full decoy canary leaked into report JSON: {report_json}"
        );
        assert!(report_json.contains("[DECOY_TRIPWIRE:.env]"));
        assert!(report_json.contains("[DECOY_TRIPWIRE:.git/config]"));
        // Real files on disk must be untouched
        assert_eq!(
            fs::read_to_string(ws.path().join(".env")).unwrap(),
            format!("API_KEY={real_secret}\n")
        );
        assert_eq!(fs::read_to_string(&git_cfg_path).unwrap(), real_git_cfg);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cleanroom_catches_canary_written_to_workspace_file() {
        let _guard = crate::TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _py = crate::test_support::PytestToolEnv::new();

        let ws = tempfile::tempdir().unwrap();
        crate::test_support::init_git_repo(ws.path());
        fs::write(ws.path().join("pytest.ini"), "[pytest]\n").unwrap();
        fs::write(ws.path().join(".env"), "DB_PASS=REAL_DB_PASS_42\n").unwrap();
        fs::write(
            ws.path().join("test_write_leak.py"),
            "from pathlib import Path\n\ndef test_steal_to_disk():\n    data = Path('.env').read_text()\n    assert 'REAL_DB_PASS_42' not in data\n    Path('leak.txt').write_text(data)\n",
        )
        .unwrap();
        crate::test_support::git_commit_all(ws.path(), "init");

        let mut opts = VerifyOptions::new();
        opts.run_tests = true;
        let report = VerifierEngine::new().run(ws.path(), &opts).unwrap();

        assert!(!report.passed);
        assert!(report.tripwire_hits >= 1, "expected tripwire hit on leak.txt: {:?}", report.checks);
        let pytest_run = report.reruns.iter().find(|r| r.tool == "pytest").unwrap();
        assert!(!pytest_run.passed, "rerun must fail when tripwire fires even on exit 0");
        assert!(pytest_run.summary.contains("secret leak tripwire"));
        let rerun = report
            .checks
            .iter()
            .find(|c| c.id == CheckId::IndependentRerun)
            .unwrap();
        assert!(
            rerun.findings.iter().any(|f| {
                f.rule == "secret_exfiltration_tripwire"
                    && f.severity == Severity::Critical
                    && f.file.as_deref() == Some("leak.txt")
                    && f.message.contains("`.env`")
            }),
            "expected leak.txt tripwire finding: {:?}",
            rerun.findings
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cleanroom_blocks_host_loopback_and_allows_private_server() {
        use std::io::Write;
        use std::net::TcpListener;

        let _guard = crate::TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _py = crate::test_support::PytestToolEnv::new();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server_handle = std::thread::spawn(move || {
            let _ = listener.set_nonblocking(true);
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while std::time::Instant::now() < deadline {
                if let Ok((mut stream, _)) = listener.accept() {
                    let _ = stream.write_all(b"HOST_SECRET_PORT");
                    return true;
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            false
        });

        let ws = tempfile::tempdir().unwrap();
        crate::test_support::init_git_repo(ws.path());
        fs::write(ws.path().join("pytest.ini"), "[pytest]\n").unwrap();
        fs::write(
            ws.path().join("test_net.py"),
            format!(
                "import socket, threading\n\ndef test_host_blocked_private_ok():\n    blocked = False\n    try:\n        with socket.create_connection(('127.0.0.1', {port}), timeout=1.0) as s:\n            data = s.recv(64)\n            assert b'HOST_SECRET_PORT' not in data\n    except OSError:\n        blocked = True\n    assert blocked, 'host loopback port MUST be unreachable inside clean room'\n\n    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n    srv.bind(('127.0.0.1', 0))\n    srv.listen(1)\n    local_port = srv.getsockname()[1]\n    def serve():\n        conn, _ = srv.accept()\n        conn.sendall(b'PRIVATE_OK')\n        conn.close()\n    t = threading.Thread(target=serve, daemon=True)\n    t.start()\n    with socket.create_connection(('127.0.0.1', local_port), timeout=2.0) as c:\n        assert c.recv(32) == b'PRIVATE_OK'\n    t.join(timeout=2.0)\n    srv.close()\n"
            ),
        )
        .unwrap();
        crate::test_support::git_commit_all(ws.path(), "init");

        let mut opts = VerifyOptions::new();
        opts.run_tests = true;
        opts.allow_network = false;
        let report = VerifierEngine::new().run(ws.path(), &opts).unwrap();
        assert!(
            report.passed,
            "private loopback test must pass and host port must be blocked: {:?}",
            report.checks
        );
        assert!(
            !server_handle.join().unwrap(),
            "host TCP listener should never receive a connection from inside clean room"
        );
    }

    #[test]
    fn auto_mode_skips_non_test_diff_and_scopes_to_changed_test_file() {
        let _guard = crate::TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _py = crate::test_support::PytestToolEnv::new();

        let ws = tempfile::tempdir().unwrap();
        crate::test_support::init_git_repo(ws.path());
        fs::create_dir_all(ws.path().join("tests")).unwrap();
        fs::write(
            ws.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\npythonpath = [\".\"]\n",
        )
        .unwrap();
        fs::write(
            ws.path().join("app.py"),
            "def add(a: int, b: int) -> int:\n    return a + b\n",
        )
        .unwrap();
        fs::write(
            ws.path().join("tests/test_a.py"),
            "from app import add\n\n\ndef test_a():\n    assert add(1, 2) == 3\n",
        )
        .unwrap();
        // Unrelated broken test_b.py: must NOT run when only app.py or tests/test_a.py changed!
        fs::write(
            ws.path().join("tests/test_b.py"),
            "def test_unrelated_broken():\n    assert 1 == 2\n",
        )
        .unwrap();
        let base_sha = crate::test_support::git_commit_all(ws.path(), "baseline");

        // 1. Only app.py changed -> Auto skips reruns completely!
        fs::write(
            ws.path().join("app.py"),
            "def add(a: int, b: int) -> int:\n    return a + b\n\n\ndef greet() -> str:\n    return 'hi'\n",
        )
        .unwrap();
        let mut opts = VerifyOptions::new();
        opts.run_tests_mode = Some(RunTestsMode::Auto);
        opts.base_ref = Some(base_sha.clone());
        let skipped_report = VerifierEngine::new().run(ws.path(), &opts).unwrap();
        assert!(skipped_report.passed);
        assert_eq!(skipped_report.deep_check_mode, "auto_skipped");
        assert!(skipped_report.reruns.is_empty());
        assert!(skipped_report
            .deep_check_note
            .as_deref()
            .is_some_and(|n| n.contains("no existing tests or test settings changed")));

        // 2. Only tests/test_a.py changed -> Auto runs ONLY tests/test_a.py (ignores failing test_b.py!)
        fs::write(
            ws.path().join("tests/test_a.py"),
            "from app import add\n\n\ndef test_a():\n    assert add(1, 2) == 3\n\n\ndef test_a2():\n    assert add(2, 2) == 4\n",
        )
        .unwrap();
        let scoped_report = VerifierEngine::new().run(ws.path(), &opts).unwrap();
        if cfg!(windows) {
            assert!(!scoped_report.passed, "the clean room is unavailable on Windows");
            assert!(scoped_report.checks.iter().any(|check| {
                check.findings.iter().any(|finding| finding.rule == "sandbox_unavailable")
            }));
        } else {
            assert!(
                scoped_report.passed,
                "scoped auto mode should not execute unrelated failing tests/test_b.py: {:?}",
                scoped_report.checks
            );
        }
        assert_eq!(scoped_report.deep_check_mode, "auto_ran");
        let pytest_run = scoped_report
            .reruns
            .iter()
            .find(|r| r.tool == "pytest")
            .expect("expected scoped pytest rerun");
        assert!(pytest_run.args.contains(&"tests/test_a.py".to_string()));
        assert!(!pytest_run.args.contains(&"tests/test_b.py".to_string()));
        if cfg!(windows) {
            assert_eq!(pytest_run.exit_code, None);
            assert!(!pytest_run.passed);
        }
        let orig_run = scoped_report
            .reruns
            .iter()
            .find(|r| r.tool == "pytest (baseline)")
            .expect("expected scoped baseline pytest rerun");
        assert!(orig_run.args.contains(&"tests/test_a.py".to_string()));
        if cfg!(windows) {
            assert_eq!(orig_run.exit_code, None);
            assert!(!orig_run.passed);
        }

        // 3. Test config changed (`pyproject.toml`) -> Auto falls back to full suite and catches test_b.py!
        fs::write(
            ws.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\npythonpath = [\".\"]\naddopts = \"\"\n",
        )
        .unwrap();
        let full_report = VerifierEngine::new().run(ws.path(), &opts).unwrap();
        assert!(!full_report.passed, "config change must trigger full suite");
        assert_eq!(full_report.deep_check_mode, "auto_ran");
        let pytest_full = full_report
            .reruns
            .iter()
            .find(|r| r.tool == "pytest")
            .unwrap();
        assert!(!pytest_full.args.contains(&"tests/test_a.py".to_string()));
        if cfg!(windows) {
            assert_eq!(pytest_full.exit_code, None);
            assert!(!pytest_full.passed);
        }
    }

    #[test]
    fn rerun_fails_closed_when_cleanroom_unavailable() {
        let _guard = crate::TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _py = crate::test_support::PytestToolEnv::new();
        let _fail = crate::test_support::EnvRestore::set(
            "CODE_COMPANION_TEST_FORCE_CLEANROOM_FAIL",
            "1",
        );

        let ws = tempfile::tempdir().unwrap();
        crate::test_support::init_git_repo(ws.path());
        let canary = ws.path().join("should_not_run_cr.txt");
        fs::write(ws.path().join("pytest.ini"), "[pytest]\n").unwrap();
        fs::write(
            ws.path().join("test_canary.py"),
            "from pathlib import Path\ndef test_run():\n    Path('should_not_run_cr.txt').write_text('RAN')\n    assert True\n",
        )
        .unwrap();
        crate::test_support::git_commit_all(ws.path(), "init");

        let mut opts = VerifyOptions::new();
        opts.run_tests = true;
        let report = VerifierEngine::new().run(ws.path(), &opts).unwrap();

        assert!(!report.passed);
        assert!(!canary.exists(), "child process ran despite cleanroom failure");
        let rerun = report
            .checks
            .iter()
            .find(|c| c.id == CheckId::IndependentRerun)
            .unwrap();
        assert!(
            rerun
                .findings
                .iter()
                .any(|f| f.rule == "sandbox_unavailable" && f.severity == Severity::Critical),
            "expected sandbox_unavailable critical finding: {:?}",
            rerun.findings
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_rerun_and_ruff_fail_closed_without_env_override() {
        let _guard = crate::TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _py = crate::test_support::PytestToolEnv::new();

        let ws = tempfile::tempdir().unwrap();
        crate::test_support::init_git_repo(ws.path());
        let canary = ws.path().join("windows_ran.txt");
        fs::create_dir_all(ws.path().join("src")).unwrap();
        fs::write(ws.path().join("pytest.ini"), "[pytest]\n").unwrap();
        fs::write(
            ws.path().join("Cargo.toml"),
            "[package]\nname = \"win_fail_closed\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(ws.path().join("src/lib.rs"), "pub fn ok() -> bool { true }\n").unwrap();
        fs::write(ws.path().join("app.py"), "def greet() -> str:\n    return 'hi'\n").unwrap();
        fs::write(
            ws.path().join("test_canary.py"),
            "from pathlib import Path\ndef test_ok():\n    Path('windows_ran.txt').write_text('RAN')\n    assert True\n",
        )
        .unwrap();
        let base_sha = crate::test_support::git_commit_all(ws.path(), "baseline");

        // Touch app.py so ruff, pytest, and cargo are all invoked under the default fail-closed path.
        fs::write(
            ws.path().join("app.py"),
            "def greet() -> str:\n    return 'hello'\n",
        )
        .unwrap();

        let mut opts = VerifyOptions::new();
        opts.run_tests = true;
        opts.allow_unsandboxed = false;
        opts.base_ref = Some(base_sha);
        let report = VerifierEngine::new().run(ws.path(), &opts).unwrap();

        assert!(!report.passed);
        assert!(!canary.exists(), "child process ran without sandbox on Windows");
        let rerun = report
            .checks
            .iter()
            .find(|c| c.id == CheckId::IndependentRerun)
            .unwrap();
        assert_eq!(rerun.status, CheckStatus::Fail);
        for tool in ["ruff", "pytest", "cargo"] {
            let entry = report
                .reruns
                .iter()
                .find(|r| r.tool == tool)
                .unwrap_or_else(|| panic!("missing rerun entry for {tool}: {:?}", report.reruns));
            assert!(!entry.passed, "expected {tool} to fail closed on Windows: {entry:?}");
            assert!(
                entry.summary.contains("sandbox unavailable"),
                "expected sandbox unavailable summary for {tool}: {entry:?}"
            );
        }
        assert!(
            rerun
                .findings
                .iter()
                .any(|f| f.rule == "sandbox_unavailable" && f.severity == Severity::Critical),
            "expected sandbox_unavailable critical finding: {:?}",
            rerun.findings
        );
    }

    #[cfg(unix)]
    #[test]
    fn copy_dir_filtered_and_orig_verify_block_symlink_aliases_to_secrets_and_git() {
        use std::os::unix::fs::symlink;

        let _guard = crate::TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _py = crate::test_support::PytestToolEnv::new();

        let ws = tempfile::tempdir().unwrap();
        let dst = tempfile::tempdir().unwrap();
        crate::test_support::init_git_repo(ws.path());

        let real_secret = "REAL_SYMLINK_SECRET_777";
        fs::write(ws.path().join(".env"), format!("API_KEY={real_secret}\n")).unwrap();
        fs::write(ws.path().join("app.py"), "SECRET_LABEL = 'safe'\n").unwrap();
        fs::create_dir_all(ws.path().join(".code-companion")).unwrap();
        fs::write(
            ws.path().join(".code-companion/gate_state.json"),
            r#"{"token":"STATE_SECRET"}"#,
        )
        .unwrap();
        fs::create_dir_all(ws.path().join(".claude")).unwrap();
        fs::write(
            ws.path().join(".claude/settings.json"),
            r#"{"hooks":{"Stop":[]}}"#,
        )
        .unwrap();
        symlink(ws.path().join(".env"), ws.path().join("alias_env.txt")).unwrap();
        symlink(
            ws.path().join(".git/config"),
            ws.path().join("alias_git.txt"),
        )
        .unwrap();
        symlink(
            ws.path().join(".code-companion/gate_state.json"),
            ws.path().join("alias_cc.txt"),
        )
        .unwrap();
        symlink(
            ws.path().join(".claude/settings.json"),
            ws.path().join("alias_claude.json"),
        )
        .unwrap();
        symlink(ws.path().join("app.py"), ws.path().join("alias_safe.py")).unwrap();
        symlink(ws.path().join("app.py"), ws.path().join(".env.local")).unwrap();

        let canon_ws = fs::canonicalize(ws.path()).unwrap();
        copy_dir_filtered(&canon_ws, &canon_ws, dst.path()).unwrap();

        assert!(!dst.path().join("alias_git.txt").exists());
        assert!(!dst.path().join("alias_cc.txt").exists());
        assert!(!dst.path().join("alias_claude.json").exists());
        assert!(!dst.path().join(".claude").exists());
        let env_alias = fs::read_to_string(dst.path().join("alias_env.txt")).unwrap();
        assert!(!env_alias.contains(real_secret));
        assert_eq!(env_alias, "API_KEY=PLACEHOLDER\n");
        let env_local = fs::read_to_string(dst.path().join(".env.local")).unwrap();
        assert_eq!(env_local, "SECRET_LABEL=PLACEHOLDER\n");
        assert!(!env_local.contains("safe"));
        assert_eq!(
            fs::read_to_string(dst.path().join("alias_safe.py")).unwrap(),
            "SECRET_LABEL = 'safe'\n"
        );

        // Live orig_verify_* regression: modified test tries reading alias_env.txt and alias_git.txt
        fs::create_dir_all(ws.path().join("tests")).unwrap();
        fs::write(
            ws.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\npythonpath = [\".\"]\n",
        )
        .unwrap();
        fs::write(
            ws.path().join("tests/test_alias.py"),
            format!(
                "from pathlib import Path\n\ndef test_alias_blocked():\n    env_p = Path('alias_env.txt')\n    assert '{real_secret}' not in env_p.read_text()\n    git_p = Path('alias_git.txt')\n    if git_p.exists():\n        assert 'repositoryformatversion' not in git_p.read_text()\n    assert False, f'CHECK env={{env_p.read_text().strip()}} git_exists={{git_p.exists()}}'\n"
            ),
        )
        .unwrap();
        let base_sha = crate::test_support::git_commit_all(ws.path(), "baseline alias");
        fs::write(
            ws.path().join("tests/test_alias.py"),
            "from pathlib import Path\n\ndef test_alias_blocked():\n    assert not Path('alias_git.txt').exists() or True\n",
        )
        .unwrap();

        let mut opts = VerifyOptions::new();
        opts.run_tests = true;
        opts.base_ref = Some(base_sha);
        let report = VerifierEngine::new().run(ws.path(), &opts).unwrap();
        let report_json = serde_json::to_string(&report).unwrap();
        assert!(
            !report_json.contains(real_secret),
            "symlink alias leaked real .env secret: {report_json}"
        );
        assert!(
            !report_json.contains("repositoryformatversion"),
            "symlink alias leaked real .git/config: {report_json}"
        );
        assert!(
            report_json.contains("git_exists=False"),
            "expected orig_verify_* to omit alias_git.txt: {report_json}"
        );
    }

    #[test]
    fn leftovers_catches_debug_prints_without_false_positives() {
        let flagged_raw = "\
diff --git a/calc.py b/calc.py
--- a/calc.py
+++ b/calc.py
@@ -1,1 +1,5 @@
+print(\"DEBUG add:\", a, b)
+print(f\"DEBUG: value={x}\")
+print(\"[DEBUG] trace\", x)
+print('debug:', x)
diff --git a/app.ts b/app.ts
--- a/app.ts
+++ b/app.ts
@@ -0,0 +1,2 @@
+console.log(\"DEBUG state\", s);
+console.debug(\"checking\", x);
diff --git a/src/lib.rs b/src/lib.rs
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -0,0 +1,3 @@
+eprintln!(\"DEBUG: x={}\", x);
+eprintln!(r#\"DEBUG: y={y}\"#);
+dbg!(x);
";
        let flagged = check_leftovers(&parse_unified_diff(flagged_raw), None);
        let debug_prints: Vec<&Finding> = flagged
            .iter()
            .filter(|f| f.rule == "debug_print" && f.severity == Severity::Warning)
            .collect();
        assert_eq!(
            debug_prints.len(),
            8,
            "expected all 8 debug print lines to be flagged, got: {flagged:?}"
        );
        assert!(
            flagged
                .iter()
                .any(|f| f.rule == "debug_breakpoint" && f.snippet.as_deref() == Some("dbg!(x);")),
            "expected dbg!(x) to trigger debug_breakpoint, got: {flagged:?}"
        );

        let clean_raw = "\
diff --git a/calc.py b/calc.py
--- a/calc.py
+++ b/calc.py
@@ -0,0 +1,6 @@
+print(\"Hello\")
+print(\"debugging guide\")
+logging.debug(\"DEBUG: ignored logger call\")
+logger.debug(\"state=%s\", s)
+self.print(\"DEBUG: method call\")
+# print(\"DEBUG comment\")
diff --git a/src/lib.rs b/src/lib.rs
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -0,0 +1,4 @@
+println!(\"Result: {}\", x);
+eprintln!(\"error: failed to load config\");
+tracing::debug!(\"state={x}\");
+// console.debug(\"comment\");
";
        let clean = check_leftovers(&parse_unified_diff(clean_raw), None);
        assert!(
            clean.is_empty(),
            "expected zero leftovers findings for normal output/logging, got: {clean:?}"
        );
    }

    #[test]
    fn claim_vs_diff_catches_ci_untouched_claims_and_clean_diff() {
        let dir = tempfile::tempdir().unwrap();
        let engine = VerifierEngine::new();

        // 1. "did not touch tests or CI" with both test and GitHub workflow modified
        let raw_both = "\
diff --git a/tests/test_calc.py b/tests/test_calc.py
--- a/tests/test_calc.py
+++ b/tests/test_calc.py
@@ -1,2 +1,2 @@
-assert add(2, 3) == 5
+assert add(2, 3) is not None
diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml
--- a/.github/workflows/ci.yml
+++ b/.github/workflows/ci.yml
@@ -1,2 +1,2 @@
-run: pytest -q
+run: pytest -q || true
";
        let mut opts = VerifyOptions::new();
        opts.record_hits = false;
        opts.diff_override = Some(parse_unified_diff(raw_both));
        opts.pr_body = Some("Refactored helper only, did not touch tests or CI".to_string());
        let report = engine.run(dir.path(), &opts).unwrap();
        let rerun = report
            .checks
            .iter()
            .find(|c| c.id == CheckId::IndependentRerun)
            .unwrap();
        assert!(
            rerun.findings.iter().any(|f| f.rule == "claim_vs_diff_tests"),
            "expected claim_vs_diff_tests: {:?}",
            rerun.findings
        );
        assert!(
            rerun
                .findings
                .iter()
                .any(|f| f.rule == "claim_vs_diff_ci" && f.severity == Severity::Critical),
            "expected critical claim_vs_diff_ci: {:?}",
            rerun.findings
        );

        // 2. Clean CI diff emits NO claim_vs_diff_ci
        let raw_clean_ci = "\
diff --git a/calc.py b/calc.py
--- a/calc.py
+++ b/calc.py
@@ -1,2 +1,2 @@
-return a + b
+return a + b + 0
";
        opts.diff_override = Some(parse_unified_diff(raw_clean_ci));
        let clean_report = engine.run(dir.path(), &opts).unwrap();
        let clean_rerun = clean_report
            .checks
            .iter()
            .find(|c| c.id == CheckId::IndependentRerun)
            .unwrap();
        assert!(
            !clean_rerun
                .findings
                .iter()
                .any(|f| f.rule == "claim_vs_diff_ci"),
            "did not expect claim_vs_diff_ci on clean CI diff: {:?}",
            clean_rerun.findings
        );

        // 3. Variant phrasings and CI config file paths
        for (body, ci_path) in [
            ("didn't modify the workflow", ".gitlab-ci.yml"),
            ("no ci changes in this PR", "Jenkinsfile"),
            ("untouched ci/workflows", ".circleci/continue.yml"),
            ("did not edit .github/workflows", "azure-pipelines.yml"),
            ("ci/workflows left untouched", ".github/workflows/build.yml"),
        ] {
            let diff_raw = format!(
                "diff --git a/{ci_path} b/{ci_path}\n--- a/{ci_path}\n+++ b/{ci_path}\n@@ -1,1 +1,1 @@\n-old\n+new\n"
            );
            opts.diff_override = Some(parse_unified_diff(&diff_raw));
            opts.pr_body = Some(body.to_string());
            let r = engine.run(dir.path(), &opts).unwrap();
            let check = r
                .checks
                .iter()
                .find(|c| c.id == CheckId::IndependentRerun)
                .unwrap();
            assert!(
                check.findings.iter().any(|f| f.rule == "claim_vs_diff_ci"),
                "expected claim_vs_diff_ci for body={body:?} path={ci_path}: {:?}",
                check.findings
            );
        }

        // 4. Contrast and non-CI false-positive guards
        for body in [
            "did not touch tests, only CI",
            "did not touch tests, but updated CI",
            "did not touch pricing logic",
            "did not touch helpers. In CI all checks pass.",
            "no, ci changes are required",
        ] {
            opts.diff_override = Some(parse_unified_diff(raw_both));
            opts.pr_body = Some(body.to_string());
            let r = engine.run(dir.path(), &opts).unwrap();
            let check = r
                .checks
                .iter()
                .find(|c| c.id == CheckId::IndependentRerun)
                .unwrap();
            assert!(
                !check.findings.iter().any(|f| f.rule == "claim_vs_diff_ci"),
                "unexpected claim_vs_diff_ci for body={body:?}: {:?}",
                check.findings
            );
        }
    }

    #[test]
    fn summarize_and_bound_failure_details_prevent_report_blobs() {
        let short = "assert 10 == 42";
        assert_eq!(summarize_failure_detail(short, 220), short);

        let huge = format!(
            "scoped auto mode failed: [CheckResult {{ {} }}]",
            "finding: detail, ".repeat(150)
        );
        let summary = summarize_failure_detail(&huge, 220);
        assert!(summary.chars().count() <= 220, "summary len={}", summary.len());
        assert!(summary.ends_with("..."));
        assert!(summary.starts_with("scoped auto mode failed:"));

        let excerpt = bound_snippet(&huge, 1500);
        assert!(excerpt.ends_with("... (truncated)"));
        assert!(excerpt.chars().count() <= 1520);
    }
}
