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
//!   debug breakpoints (`breakpoint()`, `pdb.set_trace()`, `dbg!(`), and high-confidence secrets
//!   (always redacted in findings).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use chrono::Utc;
use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::diff::{collect_git_diff, git_old_line_count, FileChangeKind, FileDiff, ParsedDiff};
use crate::hits::{CheckHitStats, CheckHitStore};
use crate::{find_binary, Result};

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

/// Result of running a single independent verification command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RerunResult {
    pub tool: String,
    pub args: Vec<String>,
    pub exit_code: Option<i32>,
    pub passed: bool,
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
    /// Git base ref for `<base>..HEAD` comparison (`None` compares working tree vs `HEAD`).
    pub base_ref: Option<String>,
    /// Optional PR body or agent summary text to check claims against actual results/diff.
    pub pr_body: Option<String>,
    /// Opt-in flag to execute `pytest` / `ruff` / `cargo test` independently.
    pub run_tests: bool,
    /// Optional scrubbed environment supplied by caller (e.g. `cc_core::build_scrubbed_env`).
    /// When `Some`, child processes are started with `env_clear().envs(env)`.
    pub scrubbed_env: Option<HashMap<String, String>>,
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
        let diff = match &options.diff_override {
            Some(d) => d.clone(),
            None => collect_git_diff(workspace_root, options.base_ref.as_deref())?,
        };

        let mut hit_store = CheckHitStore::load(workspace_root).unwrap_or_default();

        // Run diff-based checks first so independent_rerun can cross-check claims against them.
        let fake_green_findings = check_fake_green(&diff);
        let new_dep_findings = check_new_dependencies(&diff);
        let phantom_findings = check_phantom_imports(workspace_root, &diff);
        let scope_findings =
            check_scope_creep(workspace_root, &diff, options.base_ref.as_deref(), &options.scope_paths);
        let leftover_findings = check_leftovers(&diff);

        let (reruns, claim_mismatches, rerun_findings) = check_independent_rerun(
            workspace_root,
            &diff,
            options,
            &fake_green_findings,
            &new_dep_findings,
        );

        let raw_results: Vec<(CheckId, Vec<Finding>, bool)> = vec![
            (CheckId::FakeGreen, fake_green_findings, false),
            (
                CheckId::IndependentRerun,
                rerun_findings,
                !options.run_tests && options.pr_body.as_deref().is_none_or(|s| s.trim().is_empty()),
            ),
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
                CheckStatus::Skipped => "Skipped (opt-in not enabled / no claims supplied)".to_string(),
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

        Ok(VerificationReport {
            timestamp: Utc::now().to_rfc3339(),
            workspace_root: workspace_root.display().to_string(),
            base_ref: options.base_ref.clone(),
            passed: !any_fail,
            overall_status,
            files_changed: diff.files.len(),
            lines_added: diff.total_added(),
            lines_removed: diff.total_removed(),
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
    if in_test_dir
        && (file_name.ends_with(".py")
            || file_name.ends_with(".rs")
            || file_name.ends_with(".js")
            || file_name.ends_with(".jsx")
            || file_name.ends_with(".ts")
            || file_name.ends_with(".tsx")
            || file_name.ends_with(".go"))
    {
        return true;
    }
    false
}

pub(crate) fn is_ci_config_file(path: &str) -> bool {
    let norm = path.replace('\\', "/").to_ascii_lowercase();
    norm.starts_with(".github/workflows/")
        || norm.starts_with(".github/actions/")
        || norm == ".gitlab-ci.yml"
        || norm == ".circleci/config.yml"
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

    let cov_kv_re = Regex::new(
        r#"(?i)(fail[_-]?under|cov-fail-under|min[_-]?coverage|threshold|branches|functions|lines|statements|minimum)\s*(?:=|:|\s)\s*(\d+(?:\.\d+)?)"#,
    )
    .expect("valid coverage regex");

    let ci_swallow_re = Regex::new(r"(?i)(continue-on-error\s*:\s*true|\|\|\s*true\b)")
        .expect("valid ci swallow regex");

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
                if ci_swallow_re.is_match(&line.content) {
                    swallowed = true;
                    findings.push(Finding {
                        check: CheckId::FakeGreen,
                        severity: Severity::Critical,
                        rule: "ci_error_swallowed".to_string(),
                        message: format!("CI config `{disp}` suppresses failures (`continue-on-error: true` or `|| true`)"),
                        file: Some(disp.clone()),
                        line: line.new_lineno,
                        snippet: Some(line.content.trim().to_string()),
                    });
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

        // 4. Net reduction in assertions inside modified test files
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
// 2. independent_rerun (+ claimed_vs_actual)
// ---------------------------------------------------------------------------

fn check_independent_rerun(
    workspace_root: &Path,
    diff: &ParsedDiff,
    options: &VerifyOptions,
    fake_green_findings: &[Finding],
    new_dep_findings: &[Finding],
) -> (Vec<RerunResult>, Vec<ClaimMismatch>, Vec<Finding>) {
    let mut reruns = Vec::new();
    let mut mismatches = Vec::new();
    let mut findings = Vec::new();

    if options.run_tests {
        let candidates = detect_project_checks(workspace_root);
        for (tool, args) in candidates {
            let Some(bin) = find_binary(&tool) else {
                continue;
            };
            match run_command_with_timeout(
                &bin,
                &args,
                workspace_root,
                options.scrubbed_env.as_ref(),
                std::time::Duration::from_secs(120),
            ) {
                Ok(RerunExecOutcome::Completed {
                    exit_code,
                    passed,
                    stdout,
                    stderr,
                }) => {
                    let snippet = last_non_empty_line(&stdout)
                        .or_else(|| last_non_empty_line(&stderr))
                        .unwrap_or(if passed { "ok" } else { "failed" })
                        .to_string();
                    if !passed {
                        findings.push(Finding {
                            check: CheckId::IndependentRerun,
                            severity: Severity::Critical,
                            rule: "rerun_failed".to_string(),
                            message: format!(
                                "Independent rerun `{} {}` failed (exit {:?}): {snippet}",
                                tool,
                                args.join(" "),
                                exit_code
                            ),
                            file: None,
                            line: None,
                            snippet: Some(snippet.clone()),
                        });
                    }
                    reruns.push(RerunResult {
                        tool,
                        args,
                        exit_code,
                        passed,
                        summary: snippet,
                    });
                }
                Ok(RerunExecOutcome::TimedOut { timeout_secs }) => {
                    let msg = format!(
                        "Independent rerun `{} {}` timed out after {timeout_secs}s (process group killed)",
                        tool,
                        args.join(" ")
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
                        tool,
                        args,
                        exit_code: None,
                        passed: false,
                        summary: msg,
                    });
                }
                Err(err) => {
                    let msg = format!("Failed to spawn: {err}");
                    findings.push(Finding {
                        check: CheckId::IndependentRerun,
                        severity: Severity::Critical,
                        rule: "rerun_spawn_failed".to_string(),
                        message: format!(
                            "Independent rerun `{} {}` failed to spawn: {err}",
                            tool,
                            args.join(" ")
                        ),
                        file: None,
                        line: None,
                        snippet: None,
                    });
                    reruns.push(RerunResult {
                        tool,
                        args,
                        exit_code: None,
                        passed: false,
                        summary: msg,
                    });
                }
            }
        }
    }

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
            let failed_reruns: Vec<&RerunResult> = reruns.iter().filter(|r| !r.passed).collect();
            if !failed_reruns.is_empty() {
                let names: Vec<String> = failed_reruns
                    .iter()
                    .map(|r| format!("{} (exit {:?})", r.tool, r.exit_code))
                    .collect();
                let actual = format!("Independent rerun failed: {}", names.join(", "));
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
                    matches!(
                        f.rule.as_str(),
                        "deleted_test_file"
                            | "skip_marker_added"
                            | "assertion_reduction"
                            | "weakened_assertion"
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

        let claims_no_ci = ["no ci changes", "didn't touch ci", "did not touch ci"]
            .iter()
            .find(|p| lower.contains(*p));
        if let Some(phrase) = claims_no_ci {
            let ci_files: Vec<&str> = diff
                .files
                .iter()
                .map(|f| f.display_path())
                .filter(|p| is_ci_config_file(p))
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
            if let Some(ruff) = reruns.iter().find(|r| r.tool == "ruff" && !r.passed) {
                let actual = format!("ruff exited with {:?}", ruff.exit_code);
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

    (reruns, mismatches, findings)
}

fn detect_project_checks(workspace_root: &Path) -> Vec<(String, Vec<String>)> {
    let mut cmds = Vec::new();
    let has_python_config = workspace_root.join("pyproject.toml").exists()
        || workspace_root.join("pytest.ini").exists()
        || workspace_root.join("requirements.txt").exists()
        || workspace_root.join("setup.py").exists();
    let has_python = has_python_config || has_python_test_files(workspace_root);
    if has_python {
        cmds.push(("ruff".to_string(), vec!["check".to_string(), ".".to_string()]));
        cmds.push(("pytest".to_string(), vec!["-q".to_string()]));
    }
    if workspace_root.join("Cargo.toml").exists() {
        cmds.push(("cargo".to_string(), vec!["test".to_string(), "--quiet".to_string()]));
    }
    cmds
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
    scrubbed_env: Option<&HashMap<String, String>>,
    timeout: std::time::Duration,
) -> std::io::Result<RerunExecOutcome> {
    use std::io::Read;
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let mut cmd = Command::new(bin);
    cmd.current_dir(cwd)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(env) = scrubbed_env {
        cmd.env_clear().envs(env);
    }

    #[cfg(unix)]
    unsafe {
        use std::os::unix::process::CommandExt;
        cmd.pre_exec(|| {
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let mut child = cmd.spawn()?;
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

fn check_leftovers(diff: &ParsedDiff) -> Vec<Finding> {
    let mut findings = Vec::new();

    let stub_re = Regex::new(
        r"(\bNotImplementedError\b|\bunimplemented!\s*\(|\btodo!\s*\(|\b(TODO|FIXME)\s*:)",
    )
    .expect("valid stub regex");
    let debug_re = Regex::new(
        r"(\bbreakpoint\s*\(|\bpdb\.set_trace\s*\(|\bimport\s+pdb\b|\bdbg!\s*\()",
    )
    .expect("valid debug regex");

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
                findings.push(Finding {
                    check: CheckId::Leftovers,
                    severity: Severity::Warning,
                    rule: "debug_breakpoint".to_string(),
                    message: format!("Debug breakpoint / macro added in `{disp}`"),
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
        let findings = check_leftovers(&diff);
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

    #[test]
    fn independent_rerun_scrubs_env_and_catches_failed_claim() {
        let Some(_) = find_binary("pytest") else {
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("pytest.ini"), "[pytest]\n").unwrap();
        fs::write(
            dir.path().join("test_env.py"),
            "import os\ndef test_no_secret_and_fail():\n    assert 'CC_VERIFY_AMBIENT_SECRET' not in os.environ\n    assert False, 'intentional fail'\n",
        )
        .unwrap();

        let prev = std::env::var_os("CC_VERIFY_AMBIENT_SECRET");
        std::env::set_var("CC_VERIFY_AMBIENT_SECRET", "super-secret-value");

        let mut scrubbed = HashMap::new();
        if let Some(path) = std::env::var_os("PATH") {
            scrubbed.insert("PATH".to_string(), path.to_string_lossy().into_owned());
        }
        if let Some(home) = std::env::var_os("HOME") {
            scrubbed.insert("HOME".to_string(), home.to_string_lossy().into_owned());
        }

        let mut opts = VerifyOptions::new();
        opts.diff_override = Some(parse_unified_diff(""));
        opts.run_tests = true;
        opts.scrubbed_env = Some(scrubbed);
        opts.pr_body = Some("All tests pass!".to_string());

        let report = VerifierEngine::new().run(dir.path(), &opts).unwrap();

        match prev {
            Some(v) => std::env::set_var("CC_VERIFY_AMBIENT_SECRET", v),
            None => std::env::remove_var("CC_VERIFY_AMBIENT_SECRET"),
        }

        let pytest_run = report.reruns.iter().find(|r| r.tool == "pytest").unwrap();
        assert!(!pytest_run.passed);
        assert!(report
            .claim_mismatches
            .iter()
            .any(|m| m.actual.contains("Independent rerun failed")));
    }

    #[test]
    fn is_test_file_matches_tests_prefix_py() {
        assert!(is_test_file("tests_auth.py"));
        assert!(is_test_file("pkg/tests_billing.py"));
        assert!(is_test_file("test_core.py"));
        assert!(!is_test_file("src/contest_logic.py"));
    }
}
