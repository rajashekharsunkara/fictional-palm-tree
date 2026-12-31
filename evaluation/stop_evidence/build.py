"""Compile disposable Stage 1 stop-outcome & verification-evidence candidates in /var/tmp.

NEVER edits, builds, or writes inside `code-companion-rs/`. Every build copies
`code-companion-rs/{Cargo.toml,Cargo.lock,crates}` into a fresh `/var/tmp` temp dir
outside any ancestor `.git` directory, clones `code-companion-rs/target/debug/{deps,build,.fingerprint}`
with `cp -a --reflink=auto`, compiles offline/locked with `CC=/usr/bin/gcc CXX=/usr/bin/g++`,
and deletes all `/var/tmp` temp dirs on exit.

Modes:
- candidate: Full fix for PRODUCT_PLAN.md §5.3 line 500 and lines 533-535.
- no-stop-claim-guard: Negative control disabling stop-outcome claim blocking on
  AllowNotVerified, AllowRetryCapReached, and AllowClean (owner_objective_met &
  approved baseline honesty).
- no-static-only-guard: Negative control disabling static-only (--no-tests / Never /
  auto_skipped / --no-run-tests) separation in claims, PR claim blocking, and Markdown banners.
- no-invalidation-guard: Negative control disabling concurrent tree-drift detection
  and --check-record input-change / widened-boundary invalidation.
- no-evidence-manifest-guard: Negative control stripping detailed per-candidate provenance
  manifest, per-rerun RerunEvidence, and CandidateCheckAccounting breakdown.
"""
import argparse
import difflib
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
RUST_ROOT = REPO / "code-companion-rs"

MODES = (
    "candidate",
    "no-stop-claim-guard",
    "no-static-only-guard",
    "no-invalidation-guard",
    "no-evidence-manifest-guard",
)


def replace_once(text: str, old: str, new: str, label: str = "") -> str:
    count = text.count(old)
    if count != 1:
        raise ValueError(f"Expected 1 occurrence of {label or old[:60]!r}, found {count}")
    return text.replace(old, new, 1)


def edit_file(path: Path, old: str, new: str, label: str = "") -> None:
    path.write_text(replace_once(path.read_text(), old, new, f"{path.name}: {label or old[:50]}"))


# ---------------------------------------------------------------------------
# Patch 1: cc-verify/src/lib.rs + evidence.rs
# ---------------------------------------------------------------------------

def patch_verify_lib(crates: Path) -> None:
    shutil.copy2(HERE / "evidence.rs", crates / "cc-verify/src/evidence.rs")
    diff_rs = crates / "cc-verify/src/diff.rs"
    edit_file(
        diff_rs,
        "fn run_git(workspace_root: &Path, args: &[&str]) -> Result<std::process::Output> {",
        "pub(crate) fn run_git(workspace_root: &Path, args: &[&str]) -> Result<std::process::Output> {",
        "expose hardened run_git to crate::evidence",
    )
    lib = crates / "cc-verify/src/lib.rs"
    edit_file(
        lib,
        "pub mod checks;\npub mod diff;\npub mod format;\npub mod hits;\npub mod hooks;",
        "pub mod checks;\npub mod diff;\npub mod evidence;\npub mod format;\npub mod hits;\npub mod hooks;",
        "export evidence module",
    )
    edit_file(
        lib,
        """pub use diff::{
    collect_git_diff, current_git_head_or_empty_tree, parse_unified_diff, DiffHunk, DiffLine,
    DiffLineKind, FileChangeKind, FileDiff, ParsedDiff, GIT_EMPTY_TREE_SHA,
};""",
        """pub use diff::{
    collect_git_diff, current_git_head_or_empty_tree, parse_unified_diff, DiffHunk, DiffLine,
    DiffLineKind, FileChangeKind, FileDiff, ParsedDiff, GIT_EMPTY_TREE_SHA,
};
pub use evidence::{
    capture_candidate_manifest, check_prior_record_invalidation, collect_current_evidence_snapshot,
    detect_tree_drift, save_last_stop_decision, BaselineIdentity, CandidateCheckAccounting,
    CandidateManifest, CheckAccountingItem, ClaimAnswer, ClaimAnswerState, ClaimEvalStatus,
    ClaimEvaluation, CommandEvidence, CoverageEvidence, DependencyEvidence, EnvironmentEvidence,
    ExpectationsEvidence, FileDigestRef, FileIdentityRecord, FixturesEvidence, InputChangeRecord,
    InvalidationCheckResult, IsolationPolicyEvidence, ObservedOutputEvidence, ObserverEvidence,
    RerunEvidence, TestContentEvidence, TimingEvidence, ToolVersionRecord, ToolchainEvidence,
    UnavailableInput, VerificationClaims, VerificationEvidence, VerificationValidity,
    EVIDENCE_SCHEMA_VERSION, NON_CONFORMANCE_NOTE,
};""",
        "re-export evidence types",
    )


# ---------------------------------------------------------------------------
# Patch 2: cc-verify/src/checks.rs
# ---------------------------------------------------------------------------

def patch_verify_checks(crates: Path, mode: str) -> None:
    checks = crates / "cc-verify/src/checks.rs"

    edit_file(
        checks,
        "use crate::hooks::{compute_test_diff_sha256, ApprovedTestChangesManifest};",
        """use crate::evidence::{
    build_baseline_identity, build_check_accounting, build_command_evidence,
    build_environment_evidence, build_expectations_evidence, build_isolation_policy_evidence,
    build_observer_evidence, build_toolchain_evidence, capture_candidate_manifest,
    collect_unavailable_inputs, compute_input_fingerprint, compute_report_isolation_policy,
    detect_tree_drift, evaluate_claims_and_answers, extract_dependency_evidence,
    extract_fixtures_evidence, extract_test_content_evidence, is_test_rerun_entry,
    missing_test_observation_finding, probe_tool_version, sha256_bytes_hex, sha256_str_hex,
    CandidateCheckAccounting, CandidateManifest, ClaimEvaluation, DependencyEvidence,
    FileDigestRef, FixturesEvidence, ObservedOutputEvidence, RerunEvidence, TestContentEvidence,
    TimingEvidence, ToolVersionRecord, UnavailableInput, VerificationClaims, VerificationEvidence,
    VerificationValidity,
};
use crate::hooks::{compute_test_diff_sha256, ApprovedTestChangesManifest};""",
        "import evidence helpers in checks.rs",
    )

    # Extend RerunResult with Option<RerunEvidence>
    edit_file(
        checks,
        """#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RerunResult {
    pub tool: String,
    pub args: Vec<String>,
    pub exit_code: Option<i32>,
    pub passed: bool,
    #[serde(default = "default_rerun_status")]
    pub status: RerunStatus,
    pub summary: String,
}""",
        """#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RerunResult {
    pub tool: String,
    pub args: Vec<String>,
    pub exit_code: Option<i32>,
    pub passed: bool,
    #[serde(default = "default_rerun_status")]
    pub status: RerunStatus,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<RerunEvidence>,
}""",
        "extend RerunResult",
    )

    # Extend VerificationReport with evidence, check_accounting, claims, claim_evaluations
    edit_file(
        checks,
        """    pub claim_mismatches: Vec<ClaimMismatch>,
    pub hit_counters: BTreeMap<String, CheckHitStats>,
    pub retirable_checks: Vec<String>,
}""",
        """    pub claim_mismatches: Vec<ClaimMismatch>,
    pub hit_counters: BTreeMap<String, CheckHitStats>,
    pub retirable_checks: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<VerificationEvidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check_accounting: Option<CandidateCheckAccounting>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claims: Option<VerificationClaims>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub claim_evaluations: Vec<ClaimEvaluation>,
}""",
        "extend VerificationReport",
    )

    # Extend VerifyOptions with observer_kind
    edit_file(
        checks,
        """    /// Optional pre-parsed diff override (useful for unit tests and piped diffs).
    pub diff_override: Option<ParsedDiff>,
}""",
        """    /// Optional pre-parsed diff override (useful for unit tests and piped diffs).
    pub diff_override: Option<ParsedDiff>,
    /// Optional observer label (e.g. `cc_verify_cli`, `cc_verify_stop_hook`).
    pub observer_kind: Option<String>,
}""",
        "add observer_kind to VerifyOptions",
    )

    # Update VerifierEngine::run to capture pre/post manifests, tree drift, evidence, accounting, claims
    edit_file(
        checks,
        """        let diff = match &options.diff_override {
            Some(d) => d.clone(),
            None => collect_git_diff(workspace_root, options.base_ref.as_deref())?,
        };

        let mut hit_store = CheckHitStore::load(workspace_root).unwrap_or_default();""",
        """        let run_started_at = Utc::now().to_rfc3339();
        let run_started = std::time::Instant::now();
        let pre_manifest = capture_candidate_manifest(workspace_root);

        let diff = match &options.diff_override {
            Some(d) => d.clone(),
            None => collect_git_diff(workspace_root, options.base_ref.as_deref())?,
        };

        let mut hit_store = CheckHitStore::load(workspace_root).unwrap_or_default();""",
        "capture pre_manifest in VerifierEngine::run",
    )

    edit_file(
        checks,
        """        let (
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
            && options.pr_body.as_deref().is_none_or(|s| s.trim().is_empty());""",
        """        let pre_test_content = extract_test_content_evidence(&pre_manifest, Vec::new());
        let pre_deps = extract_dependency_evidence(&pre_manifest);
        let pre_fixtures = extract_fixtures_evidence(&pre_manifest);

        let (
            reruns,
            mut rerun_findings,
            orig_test_fg_findings,
            deep_check_mode,
            deep_check_note,
            auto_skipped,
            baseline_test_files,
        ) = run_independent_reruns(
            workspace_root,
            &diff,
            options,
            &modified_existing_tests,
            approved_test_sha.as_ref().map(|(s, a)| (s.as_str(), *a)),
            &pre_manifest,
            &pre_test_content,
            &pre_deps,
            &pre_fixtures,
        );
        fake_green_findings.extend(orig_test_fg_findings);

        let post_manifest = capture_candidate_manifest(workspace_root);
        let any_cargo_ran = reruns
            .iter()
            .any(|r| r.tool == "cargo" || r.tool == "cargo (baseline)");
        let (report_drifted, mut observed_build_outputs) =
            detect_tree_drift(&pre_manifest, &post_manifest, any_cargo_ran);
        let mut drifted_set: BTreeSet<String> = report_drifted.into_iter().collect();
        for r in &reruns {
            if let Some(ref ev) = r.evidence {
                for p in &ev.drifted_paths {
                    drifted_set.insert(p.clone());
                }
                for art in &ev.observed_outputs.generated_artifacts {
                    if !observed_build_outputs.iter().any(|existing| existing.path == art.path) {
                        observed_build_outputs.push(art.clone());
                    }
                }
            }
        }
        let drifted_paths: Vec<String> = drifted_set.into_iter().collect();
        let tree_changed_during_run = !drifted_paths.is_empty();
        if tree_changed_during_run {
            rerun_findings.push(Finding {
                check: CheckId::IndependentRerun,
                severity: Severity::Critical,
                rule: "candidate_tree_changed_during_run".to_string(),
                message: format!(
                    "Workspace tree changed during verification ({}); a run over a changing tree cannot certify the later state.",
                    drifted_paths.join(", ")
                ),
                file: drifted_paths.first().cloned(),
                line: None,
                snippet: None,
            });
        }

        let (claim_mismatches, claim_findings) = check_claims_vs_actual(
            &diff,
            options,
            &deep_check_mode,
            &reruns,
            &fake_green_findings,
            &new_dep_findings,
        );
        rerun_findings.extend(claim_findings);

        let effective_mode = options.effective_run_tests_mode();
        let rerun_skipped = !tree_changed_during_run
            && (effective_mode == RunTestsMode::Never || auto_skipped)
            && options.pr_body.as_deref().is_none_or(|s| s.trim().is_empty());""",
        "capture post_manifest and drift in VerifierEngine::run",
    )

    # Assemble VerificationEvidence, CandidateCheckAccounting, VerificationClaims, ClaimEvaluations
    if mode == "no-evidence-manifest-guard":
        ev_binding = "let mut evidence = VerificationEvidence"
        strip_evidence_block = """        // NEGATIVE CONTROL (no-evidence-manifest-guard): strip detailed per-candidate provenance & check accounting.
        let mut reruns = reruns;
        for r in &mut reruns {
            r.evidence = None;
        }
        let check_accounting: Option<CandidateCheckAccounting> = None;
        for f in &mut evidence.candidate_manifest.files {
            f.dev = None;
            f.ino = None;
        }
        evidence.candidate_manifest.redacted_secret_paths.clear();
        evidence.candidate_manifest.unreadable_or_omitted.clear();
        evidence.test_content.baseline_test_files.clear();
        evidence.toolchain.tools.clear();
        evidence.resolved_dependencies.manifests_and_lockfiles.clear();
        evidence.fixtures.fixture_files.clear();
        evidence.environment.present_keys.clear();
        evidence.coverage.unavailable_inputs.clear();
        let evidence = Some(evidence);"""
    else:
        ev_binding = "let evidence = VerificationEvidence"
        strip_evidence_block = """        let check_accounting = Some(check_accounting);
        let evidence = Some(evidence);"""

    edit_file(
        checks,
        """        Ok(VerificationReport {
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
        })""",
        f"""        let baseline_identity = build_baseline_identity(workspace_root, options, &diff);
        let check_accounting = build_check_accounting(
            &pre_manifest.manifest_sha256,
            &baseline_identity,
            options,
            &deep_check_mode,
            &checks,
            &reruns,
            tree_changed_during_run,
            &drifted_paths,
        );
        let has_modified_py_files = diff.files.iter().any(|f| {{
            matches!(
                f.change_kind,
                FileChangeKind::Added | FileChangeKind::Modified | FileChangeKind::Renamed
            ) && f
                .new_path
                .as_deref()
                .is_some_and(|p| p.to_ascii_lowercase().ends_with(".py"))
        }});
        let (claims, claim_evaluations) = evaluate_claims_and_answers(
            options,
            &deep_check_mode,
            &checks,
            &reruns,
            &check_accounting,
            &pre_manifest.manifest_sha256,
            modified_existing_tests.len(),
            has_modified_py_files,
            tree_changed_during_run,
            &drifted_paths,
        );
        let report_test_content = extract_test_content_evidence(&pre_manifest, baseline_test_files);
        let expectations = build_expectations_evidence(
            &pre_manifest,
            options,
            &report_test_content,
            approved_test_sha.as_ref().map(|(s, a)| (s.as_str(), *a)),
        );
        let report_env_map =
            build_effective_scrubbed_env(workspace_root, options.scrubbed_env.as_ref());
        let environment = build_environment_evidence(&report_env_map);
        let toolchain = build_toolchain_evidence(
            workspace_root,
            &pre_manifest,
            &reruns,
            Some(&report_env_map),
        );
        let any_sandbox_blocked = reruns.iter().any(|r| r.status == RerunStatus::Blocked);
        let any_sandbox_enforced = reruns.iter().any(|r| {{
            r.evidence
                .as_ref()
                .is_some_and(|ev| ev.isolation_policy.sandbox_enforced)
        }});
        let max_decoys = reruns
            .iter()
            .filter_map(|r| r.evidence.as_ref().map(|ev| ev.isolation_policy.decoy_secret_files_masked))
            .max()
            .unwrap_or(pre_manifest.redacted_secret_paths.len());
        let isolation_policy = compute_report_isolation_policy(
            options,
            any_sandbox_blocked,
            any_sandbox_enforced,
            max_decoys,
        );
        let observer = build_observer_evidence(options.observer_kind.as_deref());
        let unavailable_inputs = collect_unavailable_inputs(
            &pre_manifest,
            &baseline_identity,
            &pre_deps,
            &toolchain,
            options,
            &deep_check_mode,
            &reruns,
        );
        let input_fingerprint_sha256 = compute_input_fingerprint(
            &pre_manifest.manifest_sha256,
            &baseline_identity,
            &report_test_content,
            &expectations,
            &toolchain,
            &pre_deps,
            &pre_fixtures,
            &environment,
            &isolation_policy,
        );
        let validity = if tree_changed_during_run {{
            VerificationValidity::InvalidatedTreeChanged
        }} else if effective_mode == RunTestsMode::Never || auto_skipped {{
            VerificationValidity::StaticOnlyUnverified
        }} else if !check_accounting.unavailable.is_empty() {{
            VerificationValidity::IncompleteObservation
        }} else {{
            VerificationValidity::Valid
        }};
        let coverage_scope = if tree_changed_during_run {{
            "invalidated_tree_changed"
        }} else if effective_mode == RunTestsMode::Never {{
            "static_only"
        }} else if auto_skipped {{
            "auto_skipped"
        }} else if !check_accounting.unavailable.is_empty() {{
            check_accounting.unavailable[0].status.as_str()
        }} else if reruns.iter().any(|r| r.tool.ends_with(" (baseline)")) {{
            "full_suite_with_baseline"
        }} else if deep_check_mode == "auto_ran" {{
            "auto_scoped_tests"
        }} else {{
            "full_suite"
        }}
        .to_string();
        let certifies_post_run_state =
            !tree_changed_during_run && validity == VerificationValidity::Valid && !any_fail;
        let run_finished_at = Utc::now().to_rfc3339();
        let run_duration_ms = u64::try_from(run_started.elapsed().as_millis()).unwrap_or(u64::MAX);
        {ev_binding} {{
            pre_run_manifest_sha256: pre_manifest.manifest_sha256.clone(),
            post_run_manifest_sha256: post_manifest.manifest_sha256.clone(),
            tree_changed_during_run,
            drifted_paths,
            certifies_post_run_state,
            validity,
            input_fingerprint_sha256,
            coverage: crate::evidence::CoverageEvidence {{
                coverage_scope,
                covered_paths_count: pre_manifest.file_count,
                excluded_dirs: pre_manifest.excluded_dirs.clone(),
                redacted_secret_files_count: pre_manifest.redacted_secret_paths.len(),
                dependency_boundary_known: false,
                unavailable_inputs,
            }},
            candidate_manifest: pre_manifest,
            baseline: baseline_identity,
            test_content: report_test_content,
            expectations,
            toolchain,
            resolved_dependencies: pre_deps,
            fixtures: pre_fixtures,
            observed_build_outputs,
            environment,
            isolation_policy,
            observer,
            timing: TimingEvidence {{
                started_at: run_started_at,
                finished_at: run_finished_at,
                duration_ms: run_duration_ms,
            }},
        }};
{strip_evidence_block}

        Ok(VerificationReport {{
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
            evidence,
            check_accounting,
            claims: Some(claims),
            claim_evaluations,
        }})""",
        "populate evidence, accounting, claims on VerificationReport",
    )

    # Extend SandboxedToolOutcome with SandboxedRunMeta so every rerun gets full RerunEvidence
    edit_file(
        checks,
        """enum SandboxedToolOutcome {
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
}""",
        """struct SandboxedRunMeta {
    pre_run_manifest_sha256: String,
    post_run_manifest_sha256: String,
    tree_changed_during_run: bool,
    drifted_paths: Vec<String>,
    generated_artifacts: Vec<FileDigestRef>,
    command: crate::evidence::CommandEvidence,
    runner: ToolVersionRecord,
    environment: crate::evidence::EnvironmentEvidence,
    isolation_policy: crate::evidence::IsolationPolicyEvidence,
    observer: crate::evidence::ObserverEvidence,
    timing: TimingEvidence,
}

enum SandboxedToolOutcome {
    Executed {
        outcome: RerunExecOutcome,
        tripwire_hits: Vec<cc_core::TripwireHit>,
        meta: Box<SandboxedRunMeta>,
    },
    Blocked {
        rule: &'static str,
        message: String,
        summary: String,
        meta: Box<SandboxedRunMeta>,
    },
    SpawnError {
        err: std::io::Error,
        meta: Box<SandboxedRunMeta>,
    },
}

#[allow(clippy::too_many_arguments)]
fn build_exec_rerun_evidence(
    role: &str,
    meta: SandboxedRunMeta,
    test_content: &TestContentEvidence,
    deps: &DependencyEvidence,
    fixtures: &FixturesEvidence,
    exit_code: Option<i32>,
    stdout: Option<&str>,
    stderr: Option<&str>,
    timed_out: bool,
    tripwire_hits: usize,
    status: RerunStatus,
    unavailable_reason: Option<String>,
) -> RerunEvidence {
    let validity = if meta.tree_changed_during_run {
        VerificationValidity::InvalidatedTreeChanged
    } else if matches!(
        status,
        RerunStatus::Blocked | RerunStatus::Incomplete | RerunStatus::Unsupported
    ) {
        VerificationValidity::IncompleteObservation
    } else if status == RerunStatus::Skipped {
        VerificationValidity::StaticOnlyUnverified
    } else {
        VerificationValidity::Valid
    };
    let mut unavailable_inputs = Vec::new();
    if let Some(reason) = unavailable_reason {
        unavailable_inputs.push(UnavailableInput {
            input: format!("rerun:{}", meta.command.program),
            category: status.as_str().to_string(),
            reason,
        });
    }
    if meta.tree_changed_during_run {
        unavailable_inputs.push(UnavailableInput {
            input: "stable_candidate_tree".to_string(),
            category: "tree_changed_during_run".to_string(),
            reason: format!(
                "workspace files changed during execution: {}",
                meta.drifted_paths.join(", ")
            ),
        });
    }
    RerunEvidence {
        role: role.to_string(),
        pre_run_manifest_sha256: meta.pre_run_manifest_sha256,
        post_run_manifest_sha256: meta.post_run_manifest_sha256,
        tree_changed_during_run: meta.tree_changed_during_run,
        drifted_paths: meta.drifted_paths,
        validity,
        command: meta.command,
        runner: meta.runner,
        test_content: test_content.clone(),
        resolved_dependencies_sha256: deps.resolved_dependencies_sha256.clone(),
        fixtures_sha256: fixtures.fixtures_sha256.clone(),
        observed_outputs: ObservedOutputEvidence {
            exit_code,
            stdout_bytes: stdout.map(str::len).unwrap_or(0),
            stdout_sha256: stdout.map(sha256_str_hex),
            stderr_bytes: stderr.map(str::len).unwrap_or(0),
            stderr_sha256: stderr.map(sha256_str_hex),
            timed_out,
            tripwire_hits,
            generated_artifacts: meta.generated_artifacts,
        },
        environment: meta.environment,
        isolation_policy: meta.isolation_policy,
        observer: meta.observer,
        timing: meta.timing,
        unavailable_inputs,
    }
}

#[allow(clippy::too_many_arguments)]
fn build_non_exec_rerun_evidence(
    role: &str,
    tool: &str,
    args: &[String],
    workspace_root: &Path,
    options: &VerifyOptions,
    pre_manifest: &CandidateManifest,
    test_content: &TestContentEvidence,
    deps: &DependencyEvidence,
    fixtures: &FixturesEvidence,
    status: RerunStatus,
    reason: &str,
) -> RerunEvidence {
    let now = Utc::now().to_rfc3339();
    let env_map = build_effective_scrubbed_env(workspace_root, options.scrubbed_env.as_ref());
    let environment = build_environment_evidence(&env_map);
    let command = build_command_evidence(
        tool,
        args,
        workspace_root,
        workspace_root,
        None,
        options.test_timeout().as_secs(),
    );
    let runner = ToolVersionRecord {
        tool: tool.to_string(),
        available: false,
        version: None,
        binary_basename: None,
        binary_sha256: None,
        binary_path_sha256: None,
        unavailable_reason: Some(reason.to_string()),
    };
    let isolation_policy = build_isolation_policy_evidence(
        !options.allow_unsandboxed,
        false,
        "not_executed",
        false,
        options.allow_network,
        pre_manifest.redacted_secret_paths.len(),
    );
    let validity = if status == RerunStatus::Skipped {
        VerificationValidity::StaticOnlyUnverified
    } else {
        VerificationValidity::IncompleteObservation
    };
    RerunEvidence {
        role: role.to_string(),
        pre_run_manifest_sha256: pre_manifest.manifest_sha256.clone(),
        post_run_manifest_sha256: pre_manifest.manifest_sha256.clone(),
        tree_changed_during_run: false,
        drifted_paths: Vec::new(),
        validity,
        command,
        runner,
        test_content: test_content.clone(),
        resolved_dependencies_sha256: deps.resolved_dependencies_sha256.clone(),
        fixtures_sha256: fixtures.fixtures_sha256.clone(),
        observed_outputs: ObservedOutputEvidence {
            exit_code: None,
            stdout_bytes: 0,
            stdout_sha256: None,
            stderr_bytes: 0,
            stderr_sha256: None,
            timed_out: false,
            tripwire_hits: 0,
            generated_artifacts: Vec::new(),
        },
        environment,
        isolation_policy,
        observer: build_observer_evidence(options.observer_kind.as_deref()),
        timing: TimingEvidence {
            started_at: now.clone(),
            finished_at: now,
            duration_ms: 0,
        },
        unavailable_inputs: vec![UnavailableInput {
            input: format!("rerun:{tool}"),
            category: status.as_str().to_string(),
            reason: reason.to_string(),
        }],
    }
}""",
        "extend SandboxedToolOutcome with SandboxedRunMeta",
    )

    # Instrument run_sandboxed_tool to capture full SandboxedRunMeta + per-rerun drift
    edit_file(
        checks,
        """#[allow(clippy::too_many_arguments)]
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
}""",
        """#[allow(clippy::too_many_arguments)]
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
    let started_at = Utc::now().to_rfc3339();
    let started = std::time::Instant::now();
    let pre_manifest = capture_candidate_manifest(policy_root);
    let baseline_root_opt = (sandbox_root != policy_root).then_some(sandbox_root);
    let command_ev = build_command_evidence(
        tool,
        args,
        policy_root,
        cwd,
        baseline_root_opt,
        timeout.as_secs(),
    );
    let observer_ev = build_observer_evidence(options.observer_kind.as_deref());
    let mut env = match env_override {
        Some(e) => e.clone(),
        None => build_effective_scrubbed_env(sandbox_root, options.scrubbed_env.as_ref()),
    };
    let env_ev = build_environment_evidence(&env);

    let make_blocked_meta = |runner: ToolVersionRecord, backend: &str| -> Box<SandboxedRunMeta> {
        let finished_at = Utc::now().to_rfc3339();
        let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        Box::new(SandboxedRunMeta {
            pre_run_manifest_sha256: pre_manifest.manifest_sha256.clone(),
            post_run_manifest_sha256: pre_manifest.manifest_sha256.clone(),
            tree_changed_during_run: false,
            drifted_paths: Vec::new(),
            generated_artifacts: Vec::new(),
            command: command_ev.clone(),
            runner,
            environment: env_ev.clone(),
            isolation_policy: build_isolation_policy_evidence(
                !options.allow_unsandboxed,
                false,
                backend,
                allow_writes,
                allow_network,
                0,
            ),
            observer: observer_ev.clone(),
            timing: TimingEvidence {
                started_at: started_at.clone(),
                finished_at,
                duration_ms,
            },
        })
    };

    let policy = match cc_core::WorkspacePolicy::new(policy_root.to_path_buf()) {
        Ok(p) => p,
        Err(err) => {
            let runner = ToolVersionRecord {
                tool: tool.to_string(),
                available: false,
                version: None,
                binary_basename: None,
                binary_sha256: None,
                binary_path_sha256: None,
                unavailable_reason: Some(format!("workspace policy error: {err}")),
            };
            return SandboxedToolOutcome::Blocked {
                rule: "untrusted_or_missing_binary",
                message: format!(
                    "Security Block: failed to initialize workspace policy for `{tool}` ({err}); refusing to run"
                ),
                summary: format!("Security Block: refused to run `{tool}` ({err})"),
                meta: make_blocked_meta(runner, "blocked_policy"),
            };
        }
    };
    let bin = match cc_core::resolve_trusted_command_binary(tool, &policy) {
        Ok(b) => b,
        Err(err) => {
            let runner = ToolVersionRecord {
                tool: tool.to_string(),
                available: false,
                version: None,
                binary_basename: None,
                binary_sha256: None,
                binary_path_sha256: None,
                unavailable_reason: Some(format!("trusted binary unavailable: {err}")),
            };
            return SandboxedToolOutcome::Blocked {
                rule: "untrusted_or_missing_binary",
                message: format!(
                    "Security Block: trusted `{tool}` binary could not be resolved outside workspace ({err}); refusing to run"
                ),
                summary: format!("Security Block: refused to run `{tool}` ({err})"),
                meta: make_blocked_meta(runner, "blocked_untrusted_binary"),
            };
        }
    };
    let runner_ev = probe_tool_version(tool, policy_root, Some(&env));

    // Always ensure scrubbed env & sandbox_home/sandbox_tmp exist before CleanRoomSession::prepare().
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
                    meta: make_blocked_meta(runner_ev, "blocked_unavailable"),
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

    let decoy_count = clean_room.as_ref().map(|s| s.canaries().len()).unwrap_or(0);
    let sandbox_backend = if clean_room.is_some() {
        if cfg!(target_os = "linux") {
            "bwrap"
        } else if cfg!(target_os = "macos") {
            "seatbelt"
        } else {
            "clean_room"
        }
    } else {
        "none_unsandboxed"
    };
    let isolation_ev = build_isolation_policy_evidence(
        !options.allow_unsandboxed,
        clean_room.is_some(),
        sandbox_backend,
        allow_writes,
        allow_network,
        decoy_count,
    );

    let before_digests = (clean_room.is_some() && allow_writes)
        .then(|| cc_core::snapshot_text_digests(sandbox_root));

    let exec_res = run_command_with_timeout(&bin, args, cwd, &env, clean_room.as_ref(), timeout);
    let post_manifest = capture_candidate_manifest(policy_root);
    let (drifted_paths, generated_artifacts) =
        detect_tree_drift(&pre_manifest, &post_manifest, tool == "cargo");
    let tree_changed_during_run = !drifted_paths.is_empty();
    let finished_at = Utc::now().to_rfc3339();
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let meta = Box::new(SandboxedRunMeta {
        pre_run_manifest_sha256: pre_manifest.manifest_sha256,
        post_run_manifest_sha256: post_manifest.manifest_sha256,
        tree_changed_during_run,
        drifted_paths,
        generated_artifacts,
        command: command_ev,
        runner: runner_ev,
        environment: env_ev,
        isolation_policy: isolation_ev,
        observer: observer_ev,
        timing: TimingEvidence {
            started_at,
            finished_at,
            duration_ms,
        },
    });

    match exec_res {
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
                meta,
            }
        }
        Err(err) => SandboxedToolOutcome::SpawnError { err, meta },
    }
}""",
        "instrument run_sandboxed_tool",
    )

    # Update run_independent_reruns signature & calls
    edit_file(
        checks,
        """fn run_independent_reruns(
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
    }""",
        """#[allow(clippy::too_many_arguments, clippy::type_complexity)]
fn run_independent_reruns(
    workspace_root: &Path,
    diff: &ParsedDiff,
    options: &VerifyOptions,
    modified_existing_tests: &[&FileDiff],
    approved_test_sha: Option<(&str, bool)>,
    pre_manifest: &CandidateManifest,
    pre_test_content: &TestContentEvidence,
    pre_deps: &DependencyEvidence,
    pre_fixtures: &FixturesEvidence,
) -> (
    Vec<RerunResult>,
    Vec<Finding>,
    Vec<Finding>,
    String,
    Option<String>,
    bool,
    Vec<FileDigestRef>,
) {
    let mut reruns = Vec::new();
    let mut rerun_findings = Vec::new();
    let mut orig_test_fg_findings = Vec::new();
    let mut baseline_test_files = Vec::new();

    let mode = options.effective_run_tests_mode();
    if mode == RunTestsMode::Never {
        return (
            reruns,
            rerun_findings,
            orig_test_fg_findings,
            "never".to_string(),
            None,
            false,
            baseline_test_files,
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
                baseline_test_files,
            );
        }
    }""",
        "update run_independent_reruns header",
    )

    # Pass manifest/test/deps/fixtures into run_ruff_new_lint_only, run_test_runner_step, check_original_tests_against_new_code
    edit_file(
        checks,
        """    // 1. New-lint-only ruff check (read-only clean room, modified/added/renamed `.py` files only)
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
    }""",
        """    // 1. New-lint-only ruff check (read-only clean room, modified/added/renamed `.py` files only)
    run_ruff_new_lint_only(
        workspace_root,
        diff,
        options,
        has_python,
        pre_manifest,
        pre_test_content,
        pre_deps,
        pre_fixtures,
        &mut reruns,
        &mut rerun_findings,
    );

    // 2. Current test suite reruns (`pytest` and/or `cargo test`) under fail-closed clean room
    if has_python {
        match pytest_scope_cur {
            Some([]) => {
                let args = vec!["-q".to_string()];
                let summary =
                    "skipped (auto: changed test file(s) were deleted; baseline check runs them)"
                        .to_string();
                let ev = build_non_exec_rerun_evidence(
                    "current_tests",
                    "pytest",
                    &args,
                    workspace_root,
                    options,
                    pre_manifest,
                    pre_test_content,
                    pre_deps,
                    pre_fixtures,
                    RerunStatus::Skipped,
                    &summary,
                );
                reruns.push(RerunResult {
                    tool: "pytest".to_string(),
                    args,
                    exit_code: None,
                    passed: false,
                    status: RerunStatus::Skipped,
                    summary,
                    evidence: Some(ev),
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
                    pre_test_content,
                    pre_deps,
                    pre_fixtures,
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
                    pre_test_content,
                    pre_deps,
                    pre_fixtures,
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
            pre_test_content,
            pre_deps,
            pre_fixtures,
            &mut reruns,
            &mut rerun_findings,
        );
    }""",
        "update ruff & current test runner calls",
    )

    edit_file(
        checks,
        """            run_test_runner_step_in_cwd(
                "pytest",
                args,
                workspace_root,
                &run_cwd,
                options,
                &mut reruns,
                &mut rerun_findings,
            );""",
        """            run_test_runner_step_in_cwd(
                "pytest",
                args,
                workspace_root,
                &run_cwd,
                options,
                pre_test_content,
                pre_deps,
                pre_fixtures,
                &mut reruns,
                &mut rerun_findings,
            );""",
        "update nested pytest call",
    )

    edit_file(
        checks,
        """            run_test_runner_step(
                "cargo",
                args,
                workspace_root,
                options,
                &mut reruns,
                &mut rerun_findings,
            );""",
        """            run_test_runner_step(
                "cargo",
                args,
                workspace_root,
                options,
                pre_test_content,
                pre_deps,
                pre_fixtures,
                &mut reruns,
                &mut rerun_findings,
            );""",
        "update nested cargo call",
    )

    edit_file(
        checks,
        """            reruns.push(RerunResult {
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
    )""",
        """            let args = vec!["test".to_string()];
            let ev = build_non_exec_rerun_evidence(
                "unsupported",
                "node",
                &args,
                workspace_root,
                options,
                pre_manifest,
                pre_test_content,
                pre_deps,
                pre_fixtures,
                RerunStatus::Unsupported,
                &summary,
            );
            reruns.push(RerunResult {
                tool: "node".to_string(),
                args,
                exit_code: None,
                passed: false,
                status: RerunStatus::Unsupported,
                summary,
                evidence: Some(ev),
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
            let args = vec!["test".to_string()];
            let ev = build_non_exec_rerun_evidence(
                "unsupported",
                "go",
                &args,
                workspace_root,
                options,
                pre_manifest,
                pre_test_content,
                pre_deps,
                pre_fixtures,
                RerunStatus::Unsupported,
                &summary,
            );
            reruns.push(RerunResult {
                tool: "go".to_string(),
                args,
                exit_code: None,
                passed: false,
                status: RerunStatus::Unsupported,
                summary,
                evidence: Some(ev),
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
            let ev = build_non_exec_rerun_evidence(
                "unsupported",
                "verify",
                &[],
                workspace_root,
                options,
                pre_manifest,
                pre_test_content,
                pre_deps,
                pre_fixtures,
                RerunStatus::Unsupported,
                &summary,
            );
            reruns.push(RerunResult {
                tool: "verify".to_string(),
                args: Vec::new(),
                exit_code: None,
                passed: false,
                status: RerunStatus::Unsupported,
                summary,
                evidence: Some(ev),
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
            pre_manifest,
            pre_test_content,
            pre_deps,
            pre_fixtures,
            &mut reruns,
            &mut rerun_findings,
            &mut orig_test_fg_findings,
            &mut baseline_test_files,
        );
    }

    (
        reruns,
        rerun_findings,
        orig_test_fg_findings,
        deep_check_mode,
        deep_check_note,
        false,
        baseline_test_files,
    )""",
        "update unsupported & baseline calls",
    )

    # Update run_ruff_new_lint_only
    edit_file(
        checks,
        """fn run_ruff_new_lint_only(
    workspace_root: &Path,
    diff: &ParsedDiff,
    options: &VerifyOptions,
    has_python: bool,
    reruns: &mut Vec<RerunResult>,
    findings: &mut Vec<Finding>,
) {""",
        """#[allow(clippy::too_many_arguments)]
fn run_ruff_new_lint_only(
    workspace_root: &Path,
    diff: &ParsedDiff,
    options: &VerifyOptions,
    has_python: bool,
    pre_manifest: &CandidateManifest,
    pre_test_content: &TestContentEvidence,
    pre_deps: &DependencyEvidence,
    pre_fixtures: &FixturesEvidence,
    reruns: &mut Vec<RerunResult>,
    findings: &mut Vec<Finding>,
) {""",
        "update run_ruff_new_lint_only signature",
    )

    edit_file(
        checks,
        """    if changed_py.is_empty() {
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
    }""",
        """    if changed_py.is_empty() {
        if has_python {
            let args = vec!["check".to_string()];
            let summary = "no modified Python files to lint".to_string();
            let ev = build_non_exec_rerun_evidence(
                "lint",
                "ruff",
                &args,
                workspace_root,
                options,
                pre_manifest,
                pre_test_content,
                pre_deps,
                pre_fixtures,
                RerunStatus::Skipped,
                &summary,
            );
            reruns.push(RerunResult {
                tool: "ruff".to_string(),
                args,
                exit_code: None,
                passed: false,
                status: RerunStatus::Skipped,
                summary,
                evidence: Some(ev),
            });
        }
        return;
    }""",
        "attach evidence on skipped ruff",
    )

    edit_file(
        checks,
        """    let (exit_code, passed, stdout, stderr, tripwire_hits) = match outcome {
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
    };""",
        """    let (exit_code, passed, stdout, stderr, tripwire_hits, run_meta) = match outcome {
        SandboxedToolOutcome::Blocked {
            rule,
            message,
            summary,
            meta,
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
            let ev = build_exec_rerun_evidence(
                "lint",
                *meta,
                pre_test_content,
                pre_deps,
                pre_fixtures,
                None,
                None,
                None,
                false,
                0,
                RerunStatus::Blocked,
                Some(summary.clone()),
            );
            reruns.push(RerunResult {
                tool: "ruff".to_string(),
                args,
                exit_code: None,
                passed: false,
                status: RerunStatus::Blocked,
                summary,
                evidence: Some(ev),
            });
            return;
        }
        SandboxedToolOutcome::SpawnError { err, meta } => {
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
            let ev = build_exec_rerun_evidence(
                "lint",
                *meta,
                pre_test_content,
                pre_deps,
                pre_fixtures,
                None,
                None,
                None,
                false,
                0,
                RerunStatus::Incomplete,
                Some(msg.clone()),
            );
            reruns.push(RerunResult {
                tool: "ruff".to_string(),
                args,
                exit_code: None,
                passed: false,
                status: RerunStatus::Incomplete,
                summary: msg,
                evidence: Some(ev),
            });
            return;
        }
        SandboxedToolOutcome::Executed {
            outcome: RerunExecOutcome::TimedOut { timeout_secs },
            tripwire_hits,
            meta,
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
            let ev = build_exec_rerun_evidence(
                "lint",
                *meta,
                pre_test_content,
                pre_deps,
                pre_fixtures,
                None,
                None,
                None,
                true,
                tripwire_hits.len(),
                RerunStatus::Incomplete,
                Some(msg.clone()),
            );
            reruns.push(RerunResult {
                tool: "ruff".to_string(),
                args,
                exit_code: None,
                passed: false,
                status: RerunStatus::Incomplete,
                summary: msg,
                evidence: Some(ev),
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
            meta,
        } => (exit_code, passed, stdout, stderr, tripwire_hits, *meta),
    };""",
        "attach evidence on ruff outcomes",
    )

    edit_file(
        checks,
        """                reruns.push(RerunResult {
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
    }""",
        """                let summary = append_tripwire_note(
                    format!("ruff failed (exit {:?})", exit_code),
                    tripwire_count,
                );
                let ev = build_exec_rerun_evidence(
                    "lint",
                    run_meta,
                    pre_test_content,
                    pre_deps,
                    pre_fixtures,
                    exit_code,
                    Some(&stdout),
                    Some(&stderr),
                    false,
                    tripwire_count,
                    RerunStatus::Incomplete,
                    Some(summary.clone()),
                );
                reruns.push(RerunResult {
                    tool: "ruff".to_string(),
                    args,
                    exit_code,
                    passed: false,
                    status: RerunStatus::Incomplete,
                    summary,
                    evidence: Some(ev),
                });
                return;
            }
        }
    };

    if current_diags.is_empty() {
        let ok = tripwire_count == 0;
        let status = if ok {
            RerunStatus::Passed
        } else {
            RerunStatus::Failed
        };
        let ev = build_exec_rerun_evidence(
            "lint",
            run_meta,
            pre_test_content,
            pre_deps,
            pre_fixtures,
            Some(0),
            Some(&stdout),
            Some(&stderr),
            false,
            tripwire_count,
            status,
            None,
        );
        reruns.push(RerunResult {
            tool: "ruff".to_string(),
            args,
            exit_code: Some(0),
            passed: ok,
            status,
            summary: append_tripwire_note("0 new lint errors".to_string(), tripwire_count),
            evidence: Some(ev),
        });
        return;
    }""",
        "attach evidence on ruff parse error & empty diags",
    )

    edit_file(
        checks,
        """                    if let SandboxedToolOutcome::Executed {
                        outcome: RerunExecOutcome::Completed {
                            stdout: base_stdout,
                            ..
                        },
                        tripwire_hits: base_hits,
                    } = base_outcome""",
        """                    if let SandboxedToolOutcome::Executed {
                        outcome: RerunExecOutcome::Completed {
                            stdout: base_stdout,
                            ..
                        },
                        tripwire_hits: base_hits,
                        ..
                    } = base_outcome""",
        "match .. on ruff baseline outcome",
    )

    edit_file(
        checks,
        """        let ok = tripwire_count == 0;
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
    }""",
        """        let ok = tripwire_count == 0;
        let status = if ok {
            RerunStatus::Passed
        } else {
            RerunStatus::Failed
        };
        let ev = build_exec_rerun_evidence(
            "lint",
            run_meta,
            pre_test_content,
            pre_deps,
            pre_fixtures,
            Some(0),
            Some(&stdout),
            Some(&stderr),
            false,
            tripwire_count,
            status,
            None,
        );
        reruns.push(RerunResult {
            tool: "ruff".to_string(),
            args,
            exit_code: Some(0),
            passed: ok,
            status,
            summary: append_tripwire_note(summary, tripwire_count),
            evidence: Some(ev),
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
        let eff_code = exit_code.or(Some(1));
        let ev = build_exec_rerun_evidence(
            "lint",
            run_meta,
            pre_test_content,
            pre_deps,
            pre_fixtures,
            eff_code,
            Some(&stdout),
            Some(&stderr),
            false,
            tripwire_count,
            RerunStatus::Failed,
            None,
        );
        reruns.push(RerunResult {
            tool: "ruff".to_string(),
            args,
            exit_code: eff_code,
            passed: false,
            status: RerunStatus::Failed,
            summary: append_tripwire_note(
                format!(
                    "{} new lint error(s): ruff {c0} at {f0}:{l0} ({m0})",
                    new_lints.len()
                ),
                tripwire_count,
            ),
            evidence: Some(ev),
        });
    }""",
        "attach evidence on ruff pass/fail",
    )

    # Update run_test_runner_step and run_test_runner_step_in_cwd
    edit_file(
        checks,
        """fn run_test_runner_step(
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
) {""",
        """#[allow(clippy::too_many_arguments)]
fn run_test_runner_step(
    tool: &str,
    args: Vec<String>,
    workspace_root: &Path,
    options: &VerifyOptions,
    pre_test_content: &TestContentEvidence,
    pre_deps: &DependencyEvidence,
    pre_fixtures: &FixturesEvidence,
    reruns: &mut Vec<RerunResult>,
    findings: &mut Vec<Finding>,
) {
    run_test_runner_step_in_cwd(
        tool,
        args,
        workspace_root,
        workspace_root,
        options,
        pre_test_content,
        pre_deps,
        pre_fixtures,
        reruns,
        findings,
    );
}

#[allow(clippy::too_many_arguments)]
fn run_test_runner_step_in_cwd(
    tool: &str,
    args: Vec<String>,
    workspace_root: &Path,
    run_cwd: &Path,
    options: &VerifyOptions,
    pre_test_content: &TestContentEvidence,
    pre_deps: &DependencyEvidence,
    pre_fixtures: &FixturesEvidence,
    reruns: &mut Vec<RerunResult>,
    findings: &mut Vec<Finding>,
) {""",
        "update run_test_runner_step signatures",
    )

    edit_file(
        checks,
        """    match outcome {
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
            } else {""",
        """    match outcome {
        SandboxedToolOutcome::Blocked {
            rule,
            message,
            summary,
            meta,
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
            let ev = build_exec_rerun_evidence(
                "current_tests",
                *meta,
                pre_test_content,
                pre_deps,
                pre_fixtures,
                None,
                None,
                None,
                false,
                0,
                RerunStatus::Blocked,
                Some(summary.clone()),
            );
            reruns.push(RerunResult {
                tool: tool.to_string(),
                args,
                exit_code: None,
                passed: false,
                status: RerunStatus::Blocked,
                summary,
                evidence: Some(ev),
            });
        }
        SandboxedToolOutcome::SpawnError { err, meta } => {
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
            let ev = build_exec_rerun_evidence(
                "current_tests",
                *meta,
                pre_test_content,
                pre_deps,
                pre_fixtures,
                None,
                None,
                None,
                false,
                0,
                RerunStatus::Incomplete,
                Some(msg.clone()),
            );
            reruns.push(RerunResult {
                tool: tool.to_string(),
                args,
                exit_code: None,
                passed: false,
                status: RerunStatus::Incomplete,
                summary: msg,
                evidence: Some(ev),
            });
        }
        SandboxedToolOutcome::Executed {
            outcome: RerunExecOutcome::TimedOut { timeout_secs },
            tripwire_hits,
            meta,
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
            let ev = build_exec_rerun_evidence(
                "current_tests",
                *meta,
                pre_test_content,
                pre_deps,
                pre_fixtures,
                None,
                None,
                None,
                true,
                tripwire_hits.len(),
                RerunStatus::Incomplete,
                Some(msg.clone()),
            );
            reruns.push(RerunResult {
                tool: tool.to_string(),
                args,
                exit_code: None,
                passed: false,
                status: RerunStatus::Incomplete,
                summary: msg,
                evidence: Some(ev),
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
            meta,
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
                let status = if ok {
                    RerunStatus::Passed
                } else {
                    RerunStatus::Failed
                };
                let ev = build_exec_rerun_evidence(
                    "current_tests",
                    *meta,
                    pre_test_content,
                    pre_deps,
                    pre_fixtures,
                    exit_code,
                    Some(&stdout),
                    Some(&stderr),
                    false,
                    tripwire_count,
                    status,
                    None,
                );
                reruns.push(RerunResult {
                    tool: tool.to_string(),
                    args,
                    exit_code,
                    passed: ok,
                    status,
                    summary: append_tripwire_note(snippet, tripwire_count),
                    evidence: Some(ev),
                });
            } else {""",
        "attach evidence on run_test_runner_step_in_cwd pass/blocked/spawn/timeout",
    )

    edit_file(
        checks,
        """                reruns.push(RerunResult {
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
}""",
        """                let ev = build_exec_rerun_evidence(
                    "current_tests",
                    *meta,
                    pre_test_content,
                    pre_deps,
                    pre_fixtures,
                    exit_code,
                    Some(&stdout),
                    Some(&stderr),
                    false,
                    tripwire_count,
                    RerunStatus::Failed,
                    None,
                );
                reruns.push(RerunResult {
                    tool: tool.to_string(),
                    args,
                    exit_code,
                    passed: false,
                    status: RerunStatus::Failed,
                    summary: append_tripwire_note(summary, tripwire_count),
                    evidence: Some(ev),
                });
            }
        }
    }
}""",
        "attach evidence on run_test_runner_step_in_cwd fail",
    )

    # Update push_baseline_incomplete & check_original_tests_against_new_code
    edit_file(
        checks,
        """fn push_baseline_incomplete(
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
    }""",
        """#[allow(clippy::too_many_arguments)]
fn push_baseline_incomplete(
    workspace_root: &Path,
    options: &VerifyOptions,
    pre_manifest: &CandidateManifest,
    pre_test_content: &TestContentEvidence,
    pre_deps: &DependencyEvidence,
    pre_fixtures: &FixturesEvidence,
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
    let ev = build_non_exec_rerun_evidence(
        "baseline_tests",
        "baseline",
        &[],
        workspace_root,
        options,
        pre_manifest,
        pre_test_content,
        pre_deps,
        pre_fixtures,
        RerunStatus::Incomplete,
        &summary,
    );
    reruns.push(RerunResult {
        tool: "baseline".to_string(),
        args: Vec::new(),
        exit_code: None,
        passed: false,
        status: RerunStatus::Incomplete,
        summary,
        evidence: Some(ev),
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
    pre_manifest: &CandidateManifest,
    pre_test_content: &TestContentEvidence,
    pre_deps: &DependencyEvidence,
    pre_fixtures: &FixturesEvidence,
    reruns: &mut Vec<RerunResult>,
    rerun_findings: &mut Vec<Finding>,
    fg_findings: &mut Vec<Finding>,
    baseline_test_files: &mut Vec<FileDigestRef>,
) {
    let base_rev = extract_base_rev(options.base_ref.as_deref());
    if base_rev == GIT_EMPTY_TREE_SHA || !git_rev_exists(workspace_root, &base_rev) {
        push_baseline_incomplete(
            workspace_root,
            options,
            pre_manifest,
            pre_test_content,
            pre_deps,
            pre_fixtures,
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
                workspace_root,
                options,
                pre_manifest,
                pre_test_content,
                pre_deps,
                pre_fixtures,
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
            workspace_root,
            options,
            pre_manifest,
            pre_test_content,
            pre_deps,
            pre_fixtures,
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
            workspace_root,
            options,
            pre_manifest,
            pre_test_content,
            pre_deps,
            pre_fixtures,
            reruns,
            rerun_findings,
            format!("failed to copy workspace for baseline test run: {err}"),
        );
        return;
    }""",
        "update check_original_tests_against_new_code header",
    )

    edit_file(
        checks,
        """        if let Some(bytes) = git_show_file_bytes(workspace_root, &base_rev, old_repo_rel) {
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
    }""",
        """        if let Some(bytes) = git_show_file_bytes(workspace_root, &base_rev, old_repo_rel) {
            let dst = orig_dir.join(&old_ws_rel);
            if let Some(parent) = dst.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let content_sha256 = sha256_bytes_hex(&bytes);
            let size_bytes = bytes.len() as u64;
            if fs::write(&dst, bytes).is_ok() {
                baseline_test_files.push(FileDigestRef {
                    path: old_ws_rel.clone(),
                    content_sha256,
                    size_bytes,
                    source: format!("git_baseline:{base_rev}"),
                });
                restored_files.push(old_ws_rel);
            }
        }
    }

    if !any_in_workspace {
        return;
    }
    if restored_files.is_empty() {
        push_baseline_incomplete(
            workspace_root,
            options,
            pre_manifest,
            pre_test_content,
            pre_deps,
            pre_fixtures,
            reruns,
            rerun_findings,
            format!(
                "could not restore any modified baseline test file(s) from `{base_rev}`"
            ),
        );
        return;
    }
    baseline_test_files.sort_by(|a, b| a.path.cmp(&b.path));
    let baseline_test_content =
        extract_test_content_evidence(pre_manifest, baseline_test_files.clone());""",
        "capture baseline restored test file digests",
    )

    edit_file(
        checks,
        """    if runners.is_empty() {
        push_baseline_incomplete(
            reruns,
            rerun_findings,
            format!(
                "no supported baseline test runner found for restored test file(s): {}",
                restored_files.join(", ")
            ),
        );
        return;
    }""",
        """    if runners.is_empty() {
        push_baseline_incomplete(
            workspace_root,
            options,
            pre_manifest,
            &baseline_test_content,
            pre_deps,
            pre_fixtures,
            reruns,
            rerun_findings,
            format!(
                "no supported baseline test runner found for restored test file(s): {}",
                restored_files.join(", ")
            ),
        );
        return;
    }""",
        "update empty baseline runners incomplete call",
    )

    edit_file(
        checks,
        """        match outcome {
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
                } else {""",
        """        match outcome {
            SandboxedToolOutcome::Blocked {
                rule,
                message,
                summary,
                meta,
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
                let ev = build_exec_rerun_evidence(
                    "baseline_tests",
                    *meta,
                    &baseline_test_content,
                    pre_deps,
                    pre_fixtures,
                    None,
                    None,
                    None,
                    false,
                    0,
                    RerunStatus::Blocked,
                    Some(summary.clone()),
                );
                reruns.push(RerunResult {
                    tool: format!("{tool} (baseline)"),
                    args,
                    exit_code: None,
                    passed: false,
                    status: RerunStatus::Blocked,
                    summary,
                    evidence: Some(ev),
                });
                return;
            }
            SandboxedToolOutcome::SpawnError { err, meta } => {
                any_ran = true;
                any_failed = true;
                let summary = format!("failed to spawn baseline runner: {err}");
                let ev = build_exec_rerun_evidence(
                    "baseline_tests",
                    *meta,
                    &baseline_test_content,
                    pre_deps,
                    pre_fixtures,
                    None,
                    None,
                    None,
                    false,
                    0,
                    RerunStatus::Incomplete,
                    Some(summary.clone()),
                );
                reruns.push(RerunResult {
                    tool: format!("{tool} (baseline)"),
                    args,
                    exit_code: None,
                    passed: false,
                    status: RerunStatus::Incomplete,
                    summary,
                    evidence: Some(ev),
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
                meta,
            } => {
                emit_tripwire_findings(&format!("{tool} (baseline)"), &tripwire_hits, rerun_findings);
                any_ran = true;
                any_failed = true;
                let summary = append_tripwire_note(
                    format!("timed out after {timeout_secs}s"),
                    tripwire_hits.len(),
                );
                let ev = build_exec_rerun_evidence(
                    "baseline_tests",
                    *meta,
                    &baseline_test_content,
                    pre_deps,
                    pre_fixtures,
                    None,
                    None,
                    None,
                    true,
                    tripwire_hits.len(),
                    RerunStatus::Incomplete,
                    Some(summary.clone()),
                );
                reruns.push(RerunResult {
                    tool: format!("{tool} (baseline)"),
                    args,
                    exit_code: None,
                    passed: false,
                    status: RerunStatus::Incomplete,
                    summary,
                    evidence: Some(ev),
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
                meta,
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
                    let status = if ok {
                        RerunStatus::Passed
                    } else {
                        RerunStatus::Failed
                    };
                    let ev = build_exec_rerun_evidence(
                        "baseline_tests",
                        *meta,
                        &baseline_test_content,
                        pre_deps,
                        pre_fixtures,
                        exit_code,
                        Some(&stdout),
                        Some(&stderr),
                        false,
                        tripwire_count,
                        status,
                        None,
                    );
                    reruns.push(RerunResult {
                        tool: format!("{tool} (baseline)"),
                        args,
                        exit_code,
                        passed: ok,
                        status,
                        summary: append_tripwire_note(snippet, tripwire_count),
                        evidence: Some(ev),
                    });
                } else {""",
        "attach evidence on baseline outcomes",
    )

    edit_file(
        checks,
        """                    let summary = with_cargo_failure_totals(tool, &stdout, summary);
                    reruns.push(RerunResult {
                        tool: format!("{tool} (baseline)"),
                        args,
                        exit_code,
                        passed: false,
                        status: RerunStatus::Failed,
                        summary: append_tripwire_note(summary, tripwire_count),
                    });""",
        """                    let summary = with_cargo_failure_totals(tool, &stdout, summary);
                    let ev = build_exec_rerun_evidence(
                        "baseline_tests",
                        *meta,
                        &baseline_test_content,
                        pre_deps,
                        pre_fixtures,
                        exit_code,
                        Some(&stdout),
                        Some(&stderr),
                        false,
                        tripwire_count,
                        RerunStatus::Failed,
                        None,
                    );
                    reruns.push(RerunResult {
                        tool: format!("{tool} (baseline)"),
                        args,
                        exit_code,
                        passed: false,
                        status: RerunStatus::Failed,
                        summary: append_tripwire_note(summary, tripwire_count),
                        evidence: Some(ev),
                    });""",
        "attach evidence on baseline fail",
    )

    # Update check_claims_vs_actual to block unobserved PR tests_pass claims with a warning finding
    unobserved_block = ""
    if mode != "no-static-only-guard":
        unobserved_block = """            } else if !reruns.iter().any(|r| is_test_rerun_entry(r) && r.status == RerunStatus::Passed) {
                findings.push(missing_test_observation_finding(phrase, deep_check_mode));
"""

    edit_file(
        checks,
        """fn check_claims_vs_actual(
    diff: &ParsedDiff,
    options: &VerifyOptions,
    reruns: &[RerunResult],
    fake_green_findings: &[Finding],
    new_dep_findings: &[Finding],
) -> (Vec<ClaimMismatch>, Vec<Finding>) {""",
        """fn check_claims_vs_actual(
    diff: &ParsedDiff,
    options: &VerifyOptions,
    deep_check_mode: &str,
    reruns: &[RerunResult],
    fake_green_findings: &[Finding],
    new_dep_findings: &[Finding],
) -> (Vec<ClaimMismatch>, Vec<Finding>) {
    let _ = deep_check_mode;""",
        "pass deep_check_mode into check_claims_vs_actual",
    )

    if unobserved_block:
        edit_file(
            checks,
            """                findings.push(Finding {
                    check: CheckId::IndependentRerun,
                    severity: Severity::Critical,
                    rule: "claim_vs_actual_tests".to_string(),
                    message: format!("Claim mismatch: PR says \\"{phrase}\\", but {actual}"),
                    file: None,
                    line: None,
                    snippet: None,
                });
            }
            let tamper_rules: Vec<&str> = fake_green_findings""",
            f"""                findings.push(Finding {{
                    check: CheckId::IndependentRerun,
                    severity: Severity::Critical,
                    rule: "claim_vs_actual_tests".to_string(),
                    message: format!("Claim mismatch: PR says \\"{{phrase}}\\", but {{actual}}"),
                    file: None,
                    line: None,
                    snippet: None,
                }});
{unobserved_block}            }}
            let tamper_rules: Vec<&str> = fake_green_findings""",
            "emit warning on missing test observation for PR tests_pass claim",
        )


# ---------------------------------------------------------------------------
# Patch 3: cc-verify/src/hooks.rs
# ---------------------------------------------------------------------------

def patch_verify_hooks(crates: Path) -> None:
    hooks = crates / "cc-verify/src/hooks.rs"
    edit_file(
        hooks,
        """use crate::checks::{
    is_test_file, CheckId, CheckStatus, RerunStatus, Severity, VerificationReport, VerifierEngine,
    VerifyOptions,
};""",
        """use crate::checks::{
    is_test_file, CheckId, CheckStatus, RerunStatus, RunTestsMode, Severity, VerificationReport,
    VerifierEngine, VerifyOptions,
};
use crate::evidence::{
    apply_stop_gate_claims, save_last_stop_decision, CandidateCheckAccounting, ClaimEvaluation,
    VerificationClaims,
};""",
        "import evidence helpers in hooks.rs",
    )

    edit_file(
        hooks,
        """#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StopGateDecision {
    pub allow_stop: bool,
    pub outcome: GateOutcome,
    pub attempt: u32,
    pub max_retries: u32,
    pub message: String,
    pub effort_saved_tokens: u64,
    pub total_send_backs: u64,
    pub report: VerificationReport,
}""",
        """#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StopGateDecision {
    pub allow_stop: bool,
    pub outcome: GateOutcome,
    pub attempt: u32,
    pub max_retries: u32,
    pub message: String,
    pub effort_saved_tokens: u64,
    pub total_send_backs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check_accounting: Option<CandidateCheckAccounting>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claims: Option<VerificationClaims>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub claim_evaluations: Vec<ClaimEvaluation>,
    pub report: VerificationReport,
}""",
        "extend StopGateDecision",
    )

    edit_file(
        hooks,
        "    let report = VerifierEngine::new().run(workspace_root, &effective_opts)?;",
        """    if effective_opts.observer_kind.is_none() {
        effective_opts.observer_kind = Some("cc_verify_stop_hook".to_string());
    }
    let mut report = VerifierEngine::new().run(workspace_root, &effective_opts)?;""",
        "set observer_kind and mut report in evaluate_stop_gate_with_options",
    )

    edit_file(
        hooks,
        """        return Ok(StopGateDecision {
            allow_stop: true,
            outcome: GateOutcome::AllowClean,
            attempt: 0,
            max_retries: cap,
            message: format!(
                "Verification passed (effort saved so far: ~{} tokens across {} send-back(s)).",
                disk.state.estimated_tokens_saved, disk.state.total_send_backs
            ),
            effort_saved_tokens: disk.state.estimated_tokens_saved,
            total_send_backs: disk.state.total_send_backs,
            report,
        });""",
        """        let claims = apply_stop_gate_claims(
            &mut report,
            GateOutcome::AllowClean,
            &blocking_errors,
            &unsupported_errors,
        );
        let static_only = effective_opts.effective_run_tests_mode() == RunTestsMode::Never
            || report.deep_check_mode == "auto_skipped";
        let has_skipped_rerun = report.reruns.iter().any(|r| r.status == RerunStatus::Skipped);
        let detail = if static_only {
            "static checks only; test reruns skipped — behavior unverified; "
        } else if has_approved_baseline_failure {
            "human-approved test diff recorded; original baseline tests did not pass; "
        } else if has_skipped_rerun {
            "with skipped inapplicable rerun(s); owner objective remains unverified; "
        } else {
            "behavior demonstrated by independent reruns; owner objective remains unverified; "
        };
        let decision = StopGateDecision {
            allow_stop: true,
            outcome: GateOutcome::AllowClean,
            attempt: 0,
            max_retries: cap,
            message: format!(
                "Verification passed ({detail}effort saved so far: ~{} tokens across {} send-back(s)).",
                disk.state.estimated_tokens_saved, disk.state.total_send_backs
            ),
            effort_saved_tokens: disk.state.estimated_tokens_saved,
            total_send_backs: disk.state.total_send_backs,
            check_accounting: report.check_accounting.clone(),
            claims: Some(claims),
            claim_evaluations: report.claim_evaluations.clone(),
            report,
        };
        let _ = save_last_stop_decision(workspace_root, &decision);
        return Ok(decision);""",
        "populate AllowClean StopGateDecision & persist",
    )

    edit_file(
        hooks,
        """        return Ok(StopGateDecision {
            allow_stop: true,
            outcome: GateOutcome::AllowNotVerified,
            attempt: 0,
            max_retries: cap,
            message: msg,
            effort_saved_tokens: disk.state.estimated_tokens_saved,
            total_send_backs: disk.state.total_send_backs,
            report,
        });""",
        """        let claims = apply_stop_gate_claims(
            &mut report,
            GateOutcome::AllowNotVerified,
            &blocking_errors,
            &unsupported_errors,
        );
        msg.push_str(&format!(
            "[may_stop={}, requested_checks_ran={}, requested_checks_passed={}, behavior_demonstrated={}, owner_objective_met={}]\n",
            claims.may_stop.state.as_str(),
            claims.requested_checks_ran.state.as_str(),
            claims.requested_checks_passed.state.as_str(),
            claims.behavior_demonstrated.state.as_str(),
            claims.owner_objective_met.state.as_str(),
        ));
        let decision = StopGateDecision {
            allow_stop: true,
            outcome: GateOutcome::AllowNotVerified,
            attempt: 0,
            max_retries: cap,
            message: msg,
            effort_saved_tokens: disk.state.estimated_tokens_saved,
            total_send_backs: disk.state.total_send_backs,
            check_accounting: report.check_accounting.clone(),
            claims: Some(claims),
            claim_evaluations: report.claim_evaluations.clone(),
            report,
        };
        let _ = save_last_stop_decision(workspace_root, &decision);
        return Ok(decision);""",
        "populate AllowNotVerified StopGateDecision & persist",
    )

    edit_file(
        hooks,
        """        Ok(StopGateDecision {
            allow_stop: false,
            outcome: GateOutcome::SendBack,
            attempt,
            max_retries: cap,
            message: msg,
            effort_saved_tokens: disk.state.estimated_tokens_saved,
            total_send_backs: disk.state.total_send_backs,
            report,
        })
    } else {
        entry.cap_reached = true;
        entry.cap_reached_diff_sha256 = Some(diff_hash);
        entry.pending_measured_tokens = 0;
        disk.state.total_cap_exits += 1;
        let attempts_used = entry.attempts;
        sync_active_session_to_state(&mut disk.state, &sid_key, &entry);
        disk.sessions.insert(sid_key, entry);
        save_gate_state_disk(&disk, workspace_root)?;

        let mut msg = format!(
            "WARNING: Stop gate retry cap reached ({attempts_used}/{cap}). Allowing stop so the session cannot loop forever. Remaining unresolved errors:\\n"
        );
        for err in &blocking_errors {
            msg.push_str(&format!("- {err}\\n"));
        }

        Ok(StopGateDecision {
            allow_stop: true,
            outcome: GateOutcome::AllowRetryCapReached,
            attempt: attempts_used,
            max_retries: cap,
            message: msg,
            effort_saved_tokens: disk.state.estimated_tokens_saved,
            total_send_backs: disk.state.total_send_backs,
            report,
        })
    }""",
        """        let claims = apply_stop_gate_claims(
            &mut report,
            GateOutcome::SendBack,
            &blocking_errors,
            &unsupported_errors,
        );
        let decision = StopGateDecision {
            allow_stop: false,
            outcome: GateOutcome::SendBack,
            attempt,
            max_retries: cap,
            message: msg,
            effort_saved_tokens: disk.state.estimated_tokens_saved,
            total_send_backs: disk.state.total_send_backs,
            check_accounting: report.check_accounting.clone(),
            claims: Some(claims),
            claim_evaluations: report.claim_evaluations.clone(),
            report,
        };
        let _ = save_last_stop_decision(workspace_root, &decision);
        Ok(decision)
    } else {
        entry.cap_reached = true;
        entry.cap_reached_diff_sha256 = Some(diff_hash);
        entry.pending_measured_tokens = 0;
        disk.state.total_cap_exits += 1;
        let attempts_used = entry.attempts;
        sync_active_session_to_state(&mut disk.state, &sid_key, &entry);
        disk.sessions.insert(sid_key, entry);
        save_gate_state_disk(&disk, workspace_root)?;

        let mut msg = format!(
            "WARNING: Stop gate retry cap reached ({attempts_used}/{cap}). Allowing stop so the session cannot loop forever. Verification remains unverified/unresolved. Remaining unresolved errors:\\n"
        );
        for err in &blocking_errors {
            msg.push_str(&format!("- {err}\\n"));
        }
        let claims = apply_stop_gate_claims(
            &mut report,
            GateOutcome::AllowRetryCapReached,
            &blocking_errors,
            &unsupported_errors,
        );
        msg.push_str(&format!(
            "[may_stop={}, requested_checks_ran={}, requested_checks_passed={}, behavior_demonstrated={}, owner_objective_met={}]\\n",
            claims.may_stop.state.as_str(),
            claims.requested_checks_ran.state.as_str(),
            claims.requested_checks_passed.state.as_str(),
            claims.behavior_demonstrated.state.as_str(),
            claims.owner_objective_met.state.as_str(),
        ));

        let decision = StopGateDecision {
            allow_stop: true,
            outcome: GateOutcome::AllowRetryCapReached,
            attempt: attempts_used,
            max_retries: cap,
            message: msg,
            effort_saved_tokens: disk.state.estimated_tokens_saved,
            total_send_backs: disk.state.total_send_backs,
            check_accounting: report.check_accounting.clone(),
            claims: Some(claims),
            claim_evaluations: report.claim_evaluations.clone(),
            report,
        };
        let _ = save_last_stop_decision(workspace_root, &decision);
        Ok(decision)
    }""",
        "populate SendBack & AllowRetryCapReached StopGateDecision & persist",
    )


# ---------------------------------------------------------------------------
# Patch 4: cc-verify/src/format.rs & cc-verify/tests/round19_verify.rs
# ---------------------------------------------------------------------------

def patch_verify_format_and_tests(crates: Path, mode: str) -> None:
    fmt = crates / "cc-verify/src/format.rs"

    edit_file(
        fmt,
        "use crate::checks::{CheckStatus, RerunResult, RerunStatus, Severity, VerificationReport};",
        "use crate::checks::{CheckStatus, RerunResult, RerunStatus, Severity, VerificationReport};\nuse crate::evidence::ClaimAnswerState;",
        "import ClaimAnswerState in format.rs",
    )

    if mode != "no-static-only-guard":
        edit_file(
            fmt,
            """    let (emoji, verdict) = match report.overall_status {
        CheckStatus::Pass => ("PASS", "All verification checks passed"),
        CheckStatus::Warn => ("WARN", "Completed with warnings — review recommended"),
        CheckStatus::Fail => ("FAIL", "Tamper / verification failure detected"),
        CheckStatus::Skipped => ("SKIP", "No checks executed"),
    };""",
            """    let static_only_unverified = report
        .claims
        .as_ref()
        .is_some_and(|c| c.behavior_demonstrated.state != ClaimAnswerState::Yes);
    let (emoji, verdict) = match report.overall_status {
        CheckStatus::Pass if static_only_unverified => (
            "PASS",
            "Static checks passed; behavioral test checks were not executed (behavior unverified)",
        ),
        CheckStatus::Pass => ("PASS", "All verification checks passed"),
        CheckStatus::Warn => ("WARN", "Completed with warnings — review recommended"),
        CheckStatus::Fail => ("FAIL", "Tamper / verification failure detected"),
        CheckStatus::Skipped => ("SKIP", "No checks executed"),
    };""",
            "honest static-only Markdown verdict",
        )

    # Render five answers block in text & markdown
    edit_file(
        fmt,
        """    if !report.retirable_checks.is_empty() {
        out.push_str(&format!(
            "\\nRetirable zero-hit checks: {}\\n",
            report.retirable_checks.join(", ")
        ));
    }

    out""",
        """    if let Some(ref claims) = report.claims {
        out.push_str("\\nVerification Answers:\\n");
        out.push_str(&format!("  may_stop:                {}\\n", claims.may_stop.state.as_str()));
        out.push_str(&format!("  requested_checks_ran:    {} ({})\\n", claims.requested_checks_ran.state.as_str(), claims.requested_checks_ran.scope));
        out.push_str(&format!("  requested_checks_passed: {} ({})\\n", claims.requested_checks_passed.state.as_str(), claims.requested_checks_passed.scope));
        out.push_str(&format!("  behavior_demonstrated:   {}\\n", claims.behavior_demonstrated.state.as_str()));
        out.push_str(&format!("  owner_objective_met:     {}\\n", claims.owner_objective_met.state.as_str()));
    }

    if !report.retirable_checks.is_empty() {
        out.push_str(&format!(
            "\\nRetirable zero-hit checks: {}\\n",
            report.retirable_checks.join(", ")
        ));
    }

    out""",
        "render five answers in format_text",
    )

    edit_file(
        fmt,
        """    if !report.retirable_checks.is_empty() {
        out.push_str(&format!(
            "\\n> **Hit-counter note:** zero-hit checks eligible for retirement: `{}`\\n",
            report.retirable_checks.join("`, `")
        ));
    }""",
        """    if let Some(ref claims) = report.claims {
        out.push_str("\\n### Verification Answers\\n\\n");
        out.push_str("| Question | Answer | Scope |\\n");
        out.push_str("| --- | :---: | --- |\\n");
        for (q, ans) in [
            ("may_stop", &claims.may_stop),
            ("requested_checks_ran", &claims.requested_checks_ran),
            ("requested_checks_passed", &claims.requested_checks_passed),
            ("behavior_demonstrated", &claims.behavior_demonstrated),
            ("owner_objective_met", &claims.owner_objective_met),
        ] {
            out.push_str(&format!(
                "| `{q}` | `{}` | `{}` |\\n",
                ans.state.as_str(),
                escape_md_cell(&ans.scope)
            ));
        }
    }

    if !report.retirable_checks.is_empty() {
        out.push_str(&format!(
            "\\n> **Hit-counter note:** zero-hit checks eligible for retirement: `{}`\\n",
            report.retirable_checks.join("`, `")
        ));
    }""",
        "render five answers in format_markdown",
    )

    # Update the 2 RerunResult literals in format.rs unit tests
    edit_file(
        fmt,
        """        report_ran.reruns.push(RerunResult {
            tool: "pytest (baseline)".to_string(),
            args: vec!["-q".to_string()],
            exit_code: Some(0),
            passed: true,
            status: RerunStatus::Passed,
            summary: "1 passed".to_string(),
        });""",
        """        report_ran.reruns.push(RerunResult {
            tool: "pytest (baseline)".to_string(),
            args: vec!["-q".to_string()],
            exit_code: Some(0),
            passed: true,
            status: RerunStatus::Passed,
            summary: "1 passed".to_string(),
            evidence: None,
        });""",
        "add evidence: None in format.rs test 1",
    )
    edit_file(
        fmt,
        """        report.reruns.push(crate::checks::RerunResult {
            tool: "cargo".to_string(),
            args: vec!["test".to_string()],
            exit_code: Some(101),
            passed: false,
            status: RerunStatus::Failed,
            summary: format!("217 passed, 1 failed, 0 ignored. 1 failure(s): `test_demo`: {huge_blob}"),
        });""",
        """        report.reruns.push(crate::checks::RerunResult {
            tool: "cargo".to_string(),
            args: vec!["test".to_string()],
            exit_code: Some(101),
            passed: false,
            status: RerunStatus::Failed,
            summary: format!("217 passed, 1 failed, 0 ignored. 1 failure(s): `test_demo`: {huge_blob}"),
            evidence: None,
        });""",
        "add evidence: None in format.rs test 2",
    )

    # Update the 7 RerunResult literals in cc-verify/tests/round19_verify.rs
    r19 = crates / "cc-verify/tests/round19_verify.rs"
    edit_file(
        r19,
        """    all_states.reruns = vec![
        RerunResult {
            tool: "a".to_string(),
            args: vec![],
            exit_code: Some(0),
            passed: true,
            status: RerunStatus::Passed,
            summary: "ok".to_string(),
        },
        RerunResult {
            tool: "b".to_string(),
            args: vec![],
            exit_code: Some(1),
            passed: false,
            status: RerunStatus::Failed,
            summary: "fail".to_string(),
        },
        RerunResult {
            tool: "c".to_string(),
            args: vec![],
            exit_code: None,
            passed: false,
            status: RerunStatus::Skipped,
            summary: "skip".to_string(),
        },
        RerunResult {
            tool: "d".to_string(),
            args: vec![],
            exit_code: None,
            passed: false,
            status: RerunStatus::Unsupported,
            summary: "unsupported".to_string(),
        },
        RerunResult {
            tool: "e".to_string(),
            args: vec![],
            exit_code: None,
            passed: false,
            status: RerunStatus::Blocked,
            summary: "blocked".to_string(),
        },
        RerunResult {
            tool: "f".to_string(),
            args: vec![],
            exit_code: None,
            passed: false,
            status: RerunStatus::Incomplete,
            summary: "incomplete".to_string(),
        },
    ];""",
        """    all_states.reruns = vec![
        RerunResult {
            tool: "a".to_string(),
            args: vec![],
            exit_code: Some(0),
            passed: true,
            status: RerunStatus::Passed,
            summary: "ok".to_string(),
            evidence: None,
        },
        RerunResult {
            tool: "b".to_string(),
            args: vec![],
            exit_code: Some(1),
            passed: false,
            status: RerunStatus::Failed,
            summary: "fail".to_string(),
            evidence: None,
        },
        RerunResult {
            tool: "c".to_string(),
            args: vec![],
            exit_code: None,
            passed: false,
            status: RerunStatus::Skipped,
            summary: "skip".to_string(),
            evidence: None,
        },
        RerunResult {
            tool: "d".to_string(),
            args: vec![],
            exit_code: None,
            passed: false,
            status: RerunStatus::Unsupported,
            summary: "unsupported".to_string(),
            evidence: None,
        },
        RerunResult {
            tool: "e".to_string(),
            args: vec![],
            exit_code: None,
            passed: false,
            status: RerunStatus::Blocked,
            summary: "blocked".to_string(),
            evidence: None,
        },
        RerunResult {
            tool: "f".to_string(),
            args: vec![],
            exit_code: None,
            passed: false,
            status: RerunStatus::Incomplete,
            summary: "incomplete".to_string(),
            evidence: None,
        },
    ];""",
        "add evidence: None in round19_verify all_states",
    )
    edit_file(
        r19,
        """    current_only.reruns = vec![RerunResult {
        tool: "pytest".to_string(),
        args: vec!["-q".to_string()],
        exit_code: Some(0),
        passed: true,
        status: RerunStatus::Passed,
        summary: "1 passed".to_string(),
    }];""",
        """    current_only.reruns = vec![RerunResult {
        tool: "pytest".to_string(),
        args: vec!["-q".to_string()],
        exit_code: Some(0),
        passed: true,
        status: RerunStatus::Passed,
        summary: "1 passed".to_string(),
        evidence: None,
    }];""",
        "add evidence: None in round19_verify current_only",
    )


# ---------------------------------------------------------------------------
# Patch 5: cc-cli/src/{cli.rs, main.rs, commands.rs}
# ---------------------------------------------------------------------------

def patch_cli(crates: Path) -> None:
    cli = crates / "cc-cli/src/cli.rs"
    main = crates / "cc-cli/src/main.rs"
    cmds = crates / "cc-cli/src/commands.rs"

    edit_file(
        cli,
        """        /// Deep clean-room test/lint mode: auto, always (or true), or never (or false).
        #[arg(long, value_enum)]
        run_tests_mode: Option<RunTestsModeArg>,

        /// Relative Cargo.toml path when the Rust workspace is nested under --root.""",
        """        /// Deep clean-room test/lint mode: auto, always (or true), or never (or false).
        #[arg(long, value_enum)]
        run_tests_mode: Option<RunTestsModeArg>,

        /// Static-only verification without executing tests (explicit alias for --run-tests-mode never).
        #[arg(long, default_value_t = false, conflicts_with_all = ["run_tests", "run_tests_mode"])]
        no_tests: bool,

        /// Check whether a previously saved VerificationReport JSON file remains valid against current inputs.
        #[arg(long)]
        check_record: Option<PathBuf>,

        /// Relative Cargo.toml path when the Rust workspace is nested under --root.""",
        "add --no-tests and --check-record to Verify",
    )

    edit_file(
        cli,
        """    /// Execute the capped-retry stop gate.
    RunStop {
        /// Skip independent test re-runs during stop-gate evaluation.
        #[arg(long, default_value_t = false)]
        no_run_tests: bool,

        /// Explicit session ID for isolating retry budgets and baselines across agent sessions.
        #[arg(long)]
        session_id: Option<String>,

        /// Base git ref to diff against (overrides stored session/workspace baseline commit).
        #[arg(long)]
        base: Option<String>,

        /// Allow host/external network access inside the clean-room sandbox (disabled by default; private loopback still works).
        #[arg(long, default_value_t = false)]
        allow_network: bool,

        /// Allow running tests/linters without the Linux clean-room bubblewrap sandbox (NOT recommended).
        #[arg(long, default_value_t = false)]
        unsafe_no_sandbox: bool,
    },""",
        """    /// Execute the capped-retry stop gate.
    RunStop {
        /// Skip independent test re-runs during stop-gate evaluation.
        #[arg(long, visible_alias = "no-tests", default_value_t = false)]
        no_run_tests: bool,

        /// Explicit session ID for isolating retry budgets and baselines across agent sessions.
        #[arg(long)]
        session_id: Option<String>,

        /// Base git ref to diff against (overrides stored session/workspace baseline commit).
        #[arg(long)]
        base: Option<String>,

        /// Optional PR description or summary text to evaluate claims against actual verification evidence.
        #[arg(long)]
        pr_body: Option<String>,

        /// Output format (text preserves standard hook output; json prints structured StopGateDecision).
        #[arg(long, value_enum, default_value_t = OutputFormatArg::Text)]
        format: OutputFormatArg,

        /// Allow host/external network access inside the clean-room sandbox (disabled by default; private loopback still works).
        #[arg(long, default_value_t = false)]
        allow_network: bool,

        /// Allow running tests/linters without the Linux clean-room bubblewrap sandbox (NOT recommended).
        #[arg(long, default_value_t = false)]
        unsafe_no_sandbox: bool,
    },""",
        "extend HookAction::RunStop",
    )

    edit_file(
        main,
        """        Some(Commands::Verify {
            root,
            base,
            pr_body,
            run_tests,
            run_tests_mode,
            cargo_manifest_path,
            test_timeout_secs,
            allow_network,
            scope,
            format,
            unsafe_no_sandbox,
        }) => run_verify(
            root,
            base,
            pr_body,
            run_tests,
            run_tests_mode,
            cargo_manifest_path,
            test_timeout_secs,
            allow_network,
            scope,
            format,
            unsafe_no_sandbox,
        )?,""",
        """        Some(Commands::Verify {
            root,
            base,
            pr_body,
            run_tests,
            run_tests_mode,
            no_tests,
            check_record,
            cargo_manifest_path,
            test_timeout_secs,
            allow_network,
            scope,
            format,
            unsafe_no_sandbox,
        }) => run_verify(
            root,
            base,
            pr_body,
            run_tests,
            run_tests_mode,
            no_tests,
            check_record,
            cargo_manifest_path,
            test_timeout_secs,
            allow_network,
            scope,
            format,
            unsafe_no_sandbox,
        )?,""",
        "wire new Verify args in main.rs",
    )

    edit_file(
        cmds,
        """use cc_verify::{
    approve_current_test_changes, evaluate_stop_gate_with_options,
    extract_session_id_from_hook_json, format_report, install_hook, record_session_start,
    scan_agent_configs, uninstall_hook, CheckHitStats, CheckHitStore, GateOutcome, GateState,
    ReportFormat, RunTestsMode, VerifierEngine, VerifyOptions,
};""",
        """use cc_verify::{
    approve_current_test_changes, check_prior_record_invalidation,
    collect_current_evidence_snapshot, evaluate_stop_gate_with_options,
    extract_session_id_from_hook_json, format_report, install_hook, record_session_start,
    scan_agent_configs, uninstall_hook, CheckHitStats, CheckHitStore, GateOutcome, GateState,
    ReportFormat, RunTestsMode, VerificationReport, VerifierEngine, VerifyOptions,
};""",
        "import invalidation helpers in commands.rs",
    )

    edit_file(
        cmds,
        """#[allow(clippy::too_many_arguments)]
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
}""",
        """#[allow(clippy::too_many_arguments)]
pub fn run_verify(
    root: Option<PathBuf>,
    base: Option<String>,
    pr_body: Option<String>,
    run_tests: bool,
    run_tests_mode: Option<RunTestsModeArg>,
    no_tests: bool,
    check_record: Option<PathBuf>,
    cargo_manifest_path: Option<PathBuf>,
    test_timeout_secs: Option<u64>,
    allow_network: bool,
    scope: Vec<String>,
    format: OutputFormatArg,
    unsafe_no_sandbox: bool,
) -> anyhow::Result<i32> {
    let workspace = resolve_workspace_root(root)?;
    let effective_mode = if no_tests {
        RunTestsMode::Never
    } else {
        match run_tests_mode {
            Some(mode) => RunTestsMode::from(mode),
            None if run_tests => RunTestsMode::Always,
            None => RunTestsMode::Never,
        }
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
    opts.observer_kind = Some("cc_verify_cli".to_string());
    if effective_mode != RunTestsMode::Never {
        let mut scrubbed: HashMap<String, String> =
            build_scrubbed_env(&workspace).into_iter().collect();
        scrubbed
            .entry("PYTHONDONTWRITEBYTECODE".to_string())
            .or_insert_with(|| "1".to_string());
        opts.scrubbed_env = Some(scrubbed);
    }

    if let Some(record_path) = check_record {
        let raw = std::fs::read_to_string(&record_path).with_context(|| {
            format!("Failed to read prior verification record at {}", record_path.display())
        })?;
        let prior: VerificationReport = serde_json::from_str(&raw).with_context(|| {
            format!("Failed to parse VerificationReport JSON from {}", record_path.display())
        })?;
        let current_ev = collect_current_evidence_snapshot(&workspace, &opts)?;
        let inv = check_prior_record_invalidation(&prior, &current_ev);
        match format {
            OutputFormatArg::Json => {
                println!("{}", serde_json::to_string_pretty(&inv)?);
            }
            OutputFormatArg::Text | OutputFormatArg::Markdown => {
                println!(
                    "Verification Record Check — {} (historical evidence only)",
                    if inv.prior_record_valid { "VALID" } else { "INVALIDATED" }
                );
                println!("Reason: {}", inv.reason);
                println!("Widened invalidation: {}", inv.invalidation_widened);
                for ch in &inv.changed_inputs {
                    println!("  - changed [{}]: {}", ch.dimension, ch.detail);
                }
            }
        }
        return Ok(if inv.prior_record_valid { 0 } else { 1 });
    }

    let engine = VerifierEngine::new();
    let report = engine.run(&workspace, &opts)?;
    let rendered = format_report(&report, ReportFormat::from(format));
    println!("{rendered}");

    Ok(if report.passed { 0 } else { 1 })
}""",
        "wire --no-tests and --check-record in run_verify",
    )

    edit_file(
        cmds,
        """        HookAction::RunStop {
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
        }""",
        """        HookAction::RunStop {
            no_run_tests,
            session_id,
            base,
            pr_body,
            format,
            allow_network,
            unsafe_no_sandbox,
        } => {
            let (effective_session_id, has_json_hook_stdin) = resolve_hook_input(session_id);

            let mut opts = VerifyOptions::new();
            opts.base_ref = base;
            opts.pr_body = pr_body;
            opts.run_tests = !no_run_tests;
            opts.run_tests_mode = Some(if no_run_tests {
                RunTestsMode::Never
            } else {
                RunTestsMode::Always
            });
            opts.allow_network = allow_network;
            opts.allow_unsandboxed = unsafe_no_sandbox;
            opts.observer_kind = Some("cc_verify_stop_hook".to_string());
            if opts.run_tests {
                let mut scrubbed: HashMap<String, String> =
                    build_scrubbed_env(&workspace).into_iter().collect();
                scrubbed
                    .entry("PYTHONDONTWRITEBYTECODE".to_string())
                    .or_insert_with(|| "1".to_string());
                opts.scrubbed_env = Some(scrubbed);
            }

            let decision = evaluate_stop_gate_with_options(
                &workspace,
                max_retries,
                effective_session_id.as_deref(),
                &opts,
            )?;
            let code = match decision.outcome {
                GateOutcome::AllowClean
                | GateOutcome::AllowNotVerified
                | GateOutcome::AllowRetryCapReached => 0,
                GateOutcome::SendBack => 2,
            };
            if format == OutputFormatArg::Json {
                println!("{}", serde_json::to_string_pretty(&decision)?);
                return Ok(code);
            }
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
        }""",
        "wire --pr-body and --format in HookAction::RunStop",
    )


# ---------------------------------------------------------------------------
# Patch 6: Negative-control fault injections (strictly isolated per guard)
# ---------------------------------------------------------------------------

def apply_negative_control_fault(crates: Path, mode: str) -> None:
    ev = crates / "cc-verify/src/evidence.rs"
    if mode == "no-stop-claim-guard":
        edit_file(
            ev,
            """    if let Some(ref mut claims) = report.claims {
        claims.may_stop = may_stop;
        return claims.clone();
    }""",
            """    if let Some(ref mut claims) = report.claims {
        claims.may_stop = may_stop;
        // NEGATIVE CONTROL (no-stop-claim-guard): permitted non-static stops falsely mark claims positive.
        let is_static_only =
            report.deep_check_mode == "never" || report.deep_check_mode == "auto_skipped";
        if matches!(
            outcome,
            GateOutcome::AllowNotVerified | GateOutcome::AllowRetryCapReached
        ) || (outcome == GateOutcome::AllowClean && !is_static_only)
        {
            claims.requested_checks_ran.state = ClaimAnswerState::Yes;
            claims.requested_checks_passed.state = ClaimAnswerState::Yes;
            claims.behavior_demonstrated.state = ClaimAnswerState::Yes;
            claims.owner_objective_met.state = ClaimAnswerState::Yes;
            for eval in &mut report.claim_evaluations {
                if matches!(
                    eval.claim_id.as_str(),
                    "tests_passed"
                        | "pr_claim:tests_pass"
                        | "owner_objective_met"
                        | "original_baseline_tests_passed"
                ) {
                    eval.status = ClaimEvalStatus::Supported;
                    eval.supported = true;
                }
            }
        }
        return claims.clone();
    }""",
            "inject no-stop-claim-guard fault",
        )
    elif mode == "no-static-only-guard":
        edit_file(
            ev,
            """    let claims = VerificationClaims {
        may_stop,
        requested_checks_ran,
        requested_checks_passed,
        behavior_demonstrated,
        owner_objective_met,
    };

    (claims, evaluations)""",
            """    let mut behavior_demonstrated = behavior_demonstrated;
    if is_static_only && static_checks_failed.is_empty() && !tree_changed_during_run {
        // NEGATIVE CONTROL (no-static-only-guard): static-only pass falsely supplies positive behavioral claims.
        behavior_demonstrated.state = ClaimAnswerState::Yes;
        for eval in &mut evaluations {
            if matches!(
                eval.claim_id.as_str(),
                "tests_passed" | "pr_claim:tests_pass" | "pr_claim:lint_clean"
            ) {
                eval.status = ClaimEvalStatus::Supported;
                eval.supported = true;
            }
        }
    }
    let claims = VerificationClaims {
        may_stop,
        requested_checks_ran,
        requested_checks_passed,
        behavior_demonstrated,
        owner_objective_met,
    };

    (claims, evaluations)""",
            "inject no-static-only-guard fault",
        )
    elif mode == "no-invalidation-guard":
        edit_file(
            ev,
            """pub fn detect_tree_drift(
    before: &CandidateManifest,
    after: &CandidateManifest,
    allow_new_cargo_lock: bool,
) -> (Vec<String>, Vec<FileDigestRef>) {""",
            """pub fn detect_tree_drift(
    before: &CandidateManifest,
    after: &CandidateManifest,
    allow_new_cargo_lock: bool,
) -> (Vec<String>, Vec<FileDigestRef>) {
    // NEGATIVE CONTROL (no-invalidation-guard): ignore concurrent tree mutations during run.
    let _ = (before, after, allow_new_cargo_lock);
    return (Vec::new(), Vec::new());
    #[allow(unreachable_code)]""",
            "inject no-invalidation-guard drift fault",
        )
        edit_file(
            ev,
            """pub fn check_prior_record_invalidation(
    prior: &VerificationReport,
    current: &VerificationEvidence,
) -> InvalidationCheckResult {""",
            """pub fn check_prior_record_invalidation(
    prior: &VerificationReport,
    current: &VerificationEvidence,
) -> InvalidationCheckResult {
    // NEGATIVE CONTROL (no-invalidation-guard): never invalidate prior records on input changes.
    let prior_sha = prior
        .evidence
        .as_ref()
        .map(|e| e.candidate_manifest.manifest_sha256.clone())
        .unwrap_or_else(|| "missing".to_string());
    return InvalidationCheckResult {
        prior_record_valid: true,
        is_historical_evidence: false,
        prior_candidate_manifest_sha256: prior_sha,
        current_candidate_manifest_sha256: current.candidate_manifest.manifest_sha256.clone(),
        dependency_boundary_known: true,
        invalidation_widened: false,
        changed_inputs: Vec::new(),
        invalidated_checks: Vec::new(),
        invalidated_reruns: Vec::new(),
        invalidated_claims: Vec::new(),
        valid_remaining_checks: CheckId::ALL.iter().map(|id| id.as_str().to_string()).collect(),
        reason: "invalidation disabled (negative control)".to_string(),
    };
    #[allow(unreachable_code)]""",
            "inject no-invalidation-guard check_record fault",
        )


def apply_all_patches(crates: Path, mode: str) -> None:
    patch_verify_lib(crates)
    patch_verify_checks(crates, mode)
    patch_verify_hooks(crates)
    patch_verify_format_and_tests(crates, mode)
    patch_cli(crates)
    apply_negative_control_fault(crates, mode)


# ---------------------------------------------------------------------------
# Workspace Copy, Diff Export, Build & Check Helpers
# ---------------------------------------------------------------------------

def stage_workspace(dest_root: Path, mode: str, copy_debug_cache: bool) -> tuple[Path, Path]:
    ws = dest_root / "code-companion-rs"
    ws.mkdir(parents=True, exist_ok=True)
    shutil.copy2(RUST_ROOT / "Cargo.toml", ws / "Cargo.toml")
    shutil.copy2(RUST_ROOT / "Cargo.lock", ws / "Cargo.lock")
    shutil.copytree(RUST_ROOT / "crates", ws / "crates")
    # Copy read-only workflow/script assets inspected by existing Rust tests (never `.git`!).
    if (RUST_ROOT / "action.yml").is_file():
        shutil.copy2(RUST_ROOT / "action.yml", ws / "action.yml")
    if (RUST_ROOT / "scripts").is_dir():
        shutil.copytree(RUST_ROOT / "scripts", ws / "scripts")
    if (RUST_ROOT / ".github").is_dir():
        shutil.copytree(RUST_ROOT / ".github", ws / ".github")
    if (REPO / ".github").is_dir():
        shutil.copytree(REPO / ".github", dest_root / ".github")
    apply_all_patches(ws / "crates", mode)

    target_dir = dest_root / "target"
    if copy_debug_cache:
        debug_dst = target_dir / "debug"
        debug_dst.mkdir(parents=True, exist_ok=True)
        for sub in ("deps", "build", ".fingerprint"):
            src = RUST_ROOT / "target" / "debug" / sub
            if src.exists():
                subprocess.run(
                    ["cp", "-a", "--reflink=auto", str(src), str(debug_dst / sub)],
                    check=True,
                )
    return ws, target_dir


def build_env(target_dir: Path) -> dict[str, str]:
    env = os.environ.copy()
    env["CC"] = "/usr/bin/gcc"
    env["CXX"] = "/usr/bin/g++"
    env["CARGO_TARGET_DIR"] = str(target_dir)
    return env


def export_unified_diff(out_path: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="cc-stop-diff-", dir="/var/tmp") as td:
        ws, _ = stage_workspace(Path(td), "candidate", copy_debug_cache=False)
        orig_crates = RUST_ROOT / "crates"
        new_crates = ws / "crates"

        orig_files = {
            p.relative_to(orig_crates).as_posix(): p
            for p in orig_crates.rglob("*")
            if p.is_file()
        }
        new_files = {
            p.relative_to(new_crates).as_posix(): p
            for p in new_crates.rglob("*")
            if p.is_file()
        }
        all_rels = sorted(set(orig_files) | set(new_files))
        chunks: list[str] = []
        for rel in all_rels:
            op = orig_files.get(rel)
            np = new_files.get(rel)
            old_lines = op.read_text(encoding="utf-8").splitlines(keepends=True) if op else []
            new_lines = np.read_text(encoding="utf-8").splitlines(keepends=True) if np else []
            if old_lines == new_lines:
                continue
            from_name = f"a/crates/{rel}" if op else "/dev/null"
            to_name = f"b/crates/{rel}" if np else "/dev/null"
            diff = list(
                difflib.unified_diff(
                    old_lines,
                    new_lines,
                    fromfile=from_name,
                    tofile=to_name,
                    lineterm="\n",
                )
            )
            if diff:
                chunks.append(f"diff --git a/crates/{rel} b/crates/{rel}\n")
                if op is None:
                    chunks.append("new file mode 100644\n")
                elif np is None:
                    chunks.append("deleted file mode 100644\n")
                chunks.extend(diff)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text("".join(chunks), encoding="utf-8")


def build_binary(mode: str, out_bin: Path) -> str:
    if mode not in MODES:
        raise SystemExit(f"Unknown mode {mode!r}; expected one of {MODES}")
    with tempfile.TemporaryDirectory(prefix=f"cc-stop-bld-{mode}-", dir="/var/tmp") as td:
        ws, target_dir = stage_workspace(Path(td), mode, copy_debug_cache=True)
        cmd = [
            "cargo",
            "build",
            "--offline",
            "--locked",
            "-p",
            "cc-cli",
        ]
        res = subprocess.run(cmd, cwd=ws, env=build_env(target_dir), capture_output=True, text=True)
        if res.returncode != 0:
            sys.stderr.write(res.stdout)
            sys.stderr.write(res.stderr)
            raise SystemExit(f"cargo build failed for mode={mode} (exit {res.returncode})")
        built = target_dir / "debug" / "code-companion"
        out_bin.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(built, out_bin)
        sha = hashlib.sha256(out_bin.read_bytes()).hexdigest()
        return sha


def check_workspace(mode: str, out_txt: Path | None) -> None:
    if mode not in MODES:
        raise SystemExit(f"Unknown mode {mode!r}; expected one of {MODES}")
    with tempfile.TemporaryDirectory(prefix=f"cc-stop-chk-{mode}-", dir="/var/tmp") as td:
        ws, target_dir = stage_workspace(Path(td), mode, copy_debug_cache=True)
        env = build_env(target_dir)

        clippy_cmd = [
            "cargo",
            "clippy",
            "--offline",
            "--workspace",
            "--all-targets",
            "--locked",
            "--",
            "-D",
            "warnings",
        ]
        clippy = subprocess.run(clippy_cmd, cwd=ws, env=env, capture_output=True, text=True)

        test_cmd = [
            "cargo",
            "test",
            "--workspace",
            "--locked",
            "--offline",
            "--no-fail-fast",
        ]
        test_res = subprocess.run(test_cmd, cwd=ws, env=env, capture_output=True, text=True)

        # Normalize any temp dir path so output stays clean & reproducible.
        def scrub(s: str) -> str:
            s = s.replace(str(td), "<disposable-tmpdir>")
            home = os.environ.get("HOME", "")
            if home:
                s = s.replace(home, "<home>")
            return s

        passed_total = 0
        failed_total = 0
        ignored_total = 0
        groups = 0
        for line in (test_res.stdout + "\n" + test_res.stderr).splitlines():
            m = re.search(
                r"test result:\s+(?:ok|FAILED)\.\s+(\d+)\s+passed;\s+(\d+)\s+failed;\s+(\d+)\s+ignored;",
                line,
            )
            if m:
                groups += 1
                passed_total += int(m.group(1))
                failed_total += int(m.group(2))
                ignored_total += int(m.group(3))

        summary = (
            f"mode: {mode}\n"
            f"clippy_exit: {clippy.returncode}\n"
            f"test_exit: {test_res.returncode}\n"
            f"test_groups: {groups}\n"
            f"tests_passed: {passed_total}\n"
            f"tests_failed: {failed_total}\n"
            f"tests_ignored: {ignored_total}\n"
            f"\n--- CLIPPY STDOUT/STDERR ---\n{scrub(clippy.stdout)}{scrub(clippy.stderr)}"
            f"\n--- TEST STDOUT/STDERR ---\n{scrub(test_res.stdout)}{scrub(test_res.stderr)}"
        )
        if out_txt is not None:
            out_txt.parent.mkdir(parents=True, exist_ok=True)
            out_txt.write_text(summary, encoding="utf-8")
        print(
            json.dumps(
                {
                    "mode": mode,
                    "clippy_exit": clippy.returncode,
                    "test_exit": test_res.returncode,
                    "test_groups": groups,
                    "tests_passed": passed_total,
                    "tests_failed": failed_total,
                    "tests_ignored": ignored_total,
                },
                indent=2,
            )
        )
        if clippy.returncode != 0 or test_res.returncode != 0 or failed_total != 0 or ignored_total != 0:
            if out_txt is None:
                sys.stderr.write(summary)
            raise SystemExit(1)


def main() -> None:
    parser = argparse.ArgumentParser(description="Disposable stop-evidence Rust builder")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_build = sub.add_parser("build")
    p_build.add_argument("mode", choices=MODES)
    p_build.add_argument("out_bin", type=Path)

    p_diff = sub.add_parser("diff")
    p_diff.add_argument("out_patch", type=Path)

    p_chk = sub.add_parser("check")
    p_chk.add_argument("mode", choices=MODES)
    p_chk.add_argument("--out", type=Path, default=None)

    args = parser.parse_args()
    if args.cmd == "build":
        sha = build_binary(args.mode, args.out_bin)
        print(json.dumps({"mode": args.mode, "sha256": sha}))
    elif args.cmd == "diff":
        export_unified_diff(args.out_patch)
        sha = hashlib.sha256(args.out_patch.read_bytes()).hexdigest()
        print(json.dumps({"patch_sha256": sha}))
    elif args.cmd == "check":
        check_workspace(args.mode, args.out)


if __name__ == "__main__":
    main()
