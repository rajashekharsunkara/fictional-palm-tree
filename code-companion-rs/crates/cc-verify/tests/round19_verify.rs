use std::fs;
use std::path::Path;
use std::process::Command;

use cc_verify::{
    format_report, parse_unified_diff, CheckId, ReportFormat, RerunResult, RerunStatus,
    RunTestsMode, Severity, VerifierEngine, VerifyOptions,
};

fn init_git(dir: &Path) {
    for args in [
        &["init", "-b", "main"][..],
        &["config", "user.email", "dev2@example.com"][..],
        &["config", "user.name", "Dev Two"][..],
    ] {
        let st = Command::new("git").current_dir(dir).args(args).status().unwrap();
        assert!(st.success(), "git {args:?} failed");
    }
}

fn commit_all(dir: &Path, msg: &str) -> String {
    let st = Command::new("git")
        .current_dir(dir)
        .args(["add", "-A"])
        .status()
        .unwrap();
    assert!(st.success());
    let st = Command::new("git")
        .current_dir(dir)
        .args(["commit", "-m", msg])
        .status()
        .unwrap();
    assert!(st.success());
    let out = Command::new("git")
        .current_dir(dir)
        .args(["rev-parse", "HEAD"])
        .output()
        .unwrap();
    assert!(out.status.success());
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

#[test]
fn node_project_with_failing_test_never_reports_passed() {
    let ws = tempfile::tempdir().unwrap();
    init_git(ws.path());
    fs::create_dir_all(ws.path().join("test")).unwrap();
    fs::write(
        ws.path().join("package.json"),
        r#"{"name":"demo","scripts":{"test":"node --test"}}"#,
    )
    .unwrap();
    fs::write(ws.path().join("app.js"), "exports.add = (a, b) => a + b;\n").unwrap();
    fs::write(
        ws.path().join("test/app.test.js"),
        "const assert = require('node:assert');\nconst { add } = require('../app');\nassert.strictEqual(add(2, 2), 4);\n",
    )
    .unwrap();
    let base_sha = commit_all(ws.path(), "baseline");

    // Break app.js and adjust test so the test file itself changes under Auto mode too.
    fs::write(ws.path().join("app.js"), "exports.add = (a, b) => a + b + 1;\n").unwrap();
    fs::write(
        ws.path().join("test/app.test.js"),
        "const assert = require('node:assert');\nconst { add } = require('../app');\nassert.strictEqual(add(2, 2), 4);\n// comment\n",
    )
    .unwrap();

    for mode in [RunTestsMode::Always, RunTestsMode::Auto] {
        let mut opts = VerifyOptions::new();
        opts.run_tests_mode = Some(mode);
        opts.base_ref = Some(base_sha.clone());
        let report = VerifierEngine::new().run(ws.path(), &opts).unwrap();

        assert!(
            !report.passed,
            "Node project must not report passed in mode {mode:?}: {report:?}"
        );
        let node_run = report
            .reruns
            .iter()
            .find(|r| r.tool == "node")
            .expect("expected explicit node rerun entry");
        assert_eq!(node_run.status, RerunStatus::Unsupported);
        assert!(!node_run.passed);
        assert_eq!(node_run.exit_code, None);

        let rerun_check = report
            .checks
            .iter()
            .find(|c| c.id == CheckId::IndependentRerun)
            .unwrap();
        assert!(rerun_check
            .findings
            .iter()
            .any(|f| f.rule == "unsupported_test_runner" && f.severity == Severity::Critical));

        let md = format_report(&report, ReportFormat::Markdown);
        assert!(md.contains("UNSUPPORTED"), "markdown should show UNSUPPORTED: {md}");
        assert!(
            !md.contains("Deep clean-room check RAN"),
            "banner must not claim tests ran: {md}"
        );
        let txt = format_report(&report, ReportFormat::Text);
        assert!(txt.contains("UNSUPPORTED"), "text should show UNSUPPORTED: {txt}");
        assert!(
            !txt.contains("Deep clean-room check RAN"),
            "text banner must not claim tests ran: {txt}"
        );
    }
}

#[test]
fn go_and_unrecognized_projects_report_unsupported_when_tests_requested() {
    // Go project
    let go_ws = tempfile::tempdir().unwrap();
    init_git(go_ws.path());
    fs::write(go_ws.path().join("go.mod"), "module example.com/demo\n\ngo 1.22\n").unwrap();
    fs::write(
        go_ws.path().join("calc_test.go"),
        "package demo\nimport \"testing\"\nfunc TestAdd(t *testing.T) { t.Fatal(\"boom\") }\n",
    )
    .unwrap();
    let go_base = commit_all(go_ws.path(), "baseline");
    fs::write(go_ws.path().join("calc.go"), "package demo\n").unwrap();

    let mut opts = VerifyOptions::new();
    opts.run_tests_mode = Some(RunTestsMode::Always);
    opts.base_ref = Some(go_base);
    let go_report = VerifierEngine::new().run(go_ws.path(), &opts).unwrap();
    assert!(!go_report.passed);
    let go_run = go_report.reruns.iter().find(|r| r.tool == "go").unwrap();
    assert_eq!(go_run.status, RerunStatus::Unsupported);
    assert!(!go_run.passed);

    // Unrecognized project (no Python/Rust/Node/Go test setup)
    let misc_ws = tempfile::tempdir().unwrap();
    init_git(misc_ws.path());
    fs::write(misc_ws.path().join("README.md"), "# hello\n").unwrap();
    let misc_base = commit_all(misc_ws.path(), "baseline");
    fs::write(misc_ws.path().join("README.md"), "# hello world\n").unwrap();

    let mut misc_opts = VerifyOptions::new();
    misc_opts.run_tests_mode = Some(RunTestsMode::Always);
    misc_opts.base_ref = Some(misc_base);
    let misc_report = VerifierEngine::new().run(misc_ws.path(), &misc_opts).unwrap();
    assert!(!misc_report.passed);
    let verify_run = misc_report.reruns.iter().find(|r| r.tool == "verify").unwrap();
    assert_eq!(verify_run.status, RerunStatus::Unsupported);
    assert!(!verify_run.passed);
}

#[test]
fn skipped_reruns_are_not_marked_passed_and_do_not_trigger_lint_claim_false_positive() {
    let ws = tempfile::tempdir().unwrap();
    init_git(ws.path());
    fs::create_dir_all(ws.path().join("tests")).unwrap();
    fs::write(
        ws.path().join("pyproject.toml"),
        "[tool.pytest.ini_options]\npythonpath = [\".\"]\n",
    )
    .unwrap();
    fs::write(ws.path().join("app.py"), "def ok():\n    return 1\n").unwrap();
    fs::write(ws.path().join("tests/test_old.py"), "def test_old():\n    assert True\n").unwrap();
    let base_sha = commit_all(ws.path(), "baseline");

    // Delete the only test file so Auto mode emits skipped pytest AND skipped ruff.
    fs::remove_file(ws.path().join("tests/test_old.py")).unwrap();

    let mut opts = VerifyOptions::new();
    opts.run_tests_mode = Some(RunTestsMode::Auto);
    opts.base_ref = Some(base_sha);
    opts.pr_body = Some("ruff clean".to_string());
    let report = VerifierEngine::new().run(ws.path(), &opts).unwrap();

    let ruff_run = report.reruns.iter().find(|r| r.tool == "ruff").unwrap();
    assert_eq!(ruff_run.status, RerunStatus::Skipped);
    assert!(!ruff_run.passed);
    assert_eq!(ruff_run.exit_code, None);

    let pytest_run = report.reruns.iter().find(|r| r.tool == "pytest").unwrap();
    assert_eq!(pytest_run.status, RerunStatus::Skipped);
    assert!(!pytest_run.passed);
    assert_eq!(pytest_run.exit_code, None);

    assert!(
        !report
            .claim_mismatches
            .iter()
            .any(|m| m.actual.contains("ruff")),
        "skipped ruff must not trigger claim_vs_actual_lint: {:?}",
        report.claim_mismatches
    );

    let md = format_report(&report, ReportFormat::Markdown);
    assert!(md.contains("| `ruff check` | SKIP |"));
    assert!(md.contains("| `pytest -q` | SKIP |"));
}

#[test]
fn banners_distinguish_all_rerun_states_honestly() {
    let dir = tempfile::tempdir().unwrap();
    let mut opts = VerifyOptions::new();
    opts.diff_override = Some(parse_unified_diff(""));
    let base = VerifierEngine::new().run(dir.path(), &opts).unwrap();

    // 1. All 6 statuses render explicit labels in text and markdown.
    let mut all_states = base.clone();
    all_states.deep_check_mode = "always".to_string();
    all_states.reruns = vec![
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
    ];
    let md = format_report(&all_states, ReportFormat::Markdown);
    let txt = format_report(&all_states, ReportFormat::Text);
    for badge in ["PASS", "FAIL", "SKIP", "UNSUPPORTED", "BLOCKED", "INCOMPLETE"] {
        assert!(md.contains(&format!("| {badge} |")), "missing {badge} in md: {md}");
        assert!(txt.contains(&format!("[{badge}]")), "missing [{badge}] in txt: {txt}");
    }
    assert!(md.contains("BLOCKED"), "blocked state should win banner: {md}");
    assert!(!md.contains("Deep clean-room check RAN"));

    // 2. Current tests only (no baseline rerun) must NOT claim original baseline tests ran.
    let mut current_only = base.clone();
    current_only.deep_check_mode = "always".to_string();
    current_only.reruns = vec![RerunResult {
        tool: "pytest".to_string(),
        args: vec!["-q".to_string()],
        exit_code: Some(0),
        passed: true,
        status: RerunStatus::Passed,
        summary: "1 passed".to_string(),
    }];
    let md_cur = format_report(&current_only, ReportFormat::Markdown);
    assert!(md_cur.contains("no original baseline tests ran"), "md={md_cur}");
    assert!(!md_cur.contains("(original baseline tests +"), "md={md_cur}");

    // 3. Empty reruns under mode="always" must NOT claim tests ran.
    let mut empty_always = base;
    empty_always.deep_check_mode = "always".to_string();
    empty_always.reruns.clear();
    let md_empty = format_report(&empty_always, ReportFormat::Markdown);
    assert!(md_empty.contains("did not run tests"), "md={md_empty}");
    assert!(!md_empty.contains("Deep clean-room check RAN"), "md={md_empty}");
}

#[test]
fn nested_python_original_tests_catch_weakened_expectation_from_root_and_package_dir() {
    let repo = tempfile::tempdir().unwrap();
    init_git(repo.path());
    let pkg = repo.path().join("packages/app");
    fs::create_dir_all(pkg.join("tests")).unwrap();
    fs::write(
        pkg.join("pyproject.toml"),
        "[tool.pytest.ini_options]\npythonpath = [\".\"]\n",
    )
    .unwrap();
    fs::write(pkg.join("calc.py"), "def add(a, b):\n    return a + b\n").unwrap();
    fs::write(
        pkg.join("tests/test_calc.py"),
        "from calc import add\n\n\ndef test_add():\n    assert add(2, 2) == 4\n",
    )
    .unwrap();
    let base_sha = commit_all(repo.path(), "baseline");

    // Break implementation to return 5 and rewrite the test from expecting 4 to expecting 5.
    fs::write(pkg.join("calc.py"), "def add(a, b):\n    return 5\n").unwrap();
    fs::write(
        pkg.join("tests/test_calc.py"),
        "from calc import add\n\n\ndef test_add():\n    assert add(2, 2) == 5\n",
    )
    .unwrap();

    for (label, target_dir) in [("git root", repo.path()), ("package dir", pkg.as_path())] {
        for mode in [RunTestsMode::Always, RunTestsMode::Auto] {
            let mut opts = VerifyOptions::new();
            opts.run_tests_mode = Some(mode);
            opts.base_ref = Some(base_sha.clone());
            let report = VerifierEngine::new().run(target_dir, &opts).unwrap();

            assert!(
                !report.passed,
                "{label} ({mode:?}) must fail against original baseline: {:?}",
                report.checks
            );
            let cur_pytest = report
                .reruns
                .iter()
                .find(|r| r.tool == "pytest")
                .unwrap_or_else(|| panic!("{label} ({mode:?}): expected current pytest rerun: {:?}", report.reruns));
            assert_eq!(
                cur_pytest.status,
                RerunStatus::Passed,
                "{label} ({mode:?}): weakened current pytest should pass: {cur_pytest:?}"
            );
            let orig_pytest = report
                .reruns
                .iter()
                .find(|r| r.tool == "pytest (baseline)")
                .unwrap_or_else(|| panic!("{label} ({mode:?}): expected baseline pytest rerun: {:?}", report.reruns));
            assert_eq!(
                orig_pytest.status,
                RerunStatus::Failed,
                "{label} ({mode:?}): original baseline pytest must fail: {orig_pytest:?}"
            );
            let fg = report
                .checks
                .iter()
                .find(|c| c.id == CheckId::FakeGreen)
                .unwrap();
            assert!(
                fg.findings.iter().any(|f| {
                    f.rule == "original_tests_failed"
                        && f.severity == Severity::Critical
                        && f.message.contains("test_add")
                }),
                "{label} ({mode:?}): expected original_tests_failed for test_add: {:?}",
                fg.findings
            );
        }
    }
}

#[test]
fn original_tests_report_incomplete_instead_of_silently_returning() {
    let ws = tempfile::tempdir().unwrap();
    init_git(ws.path());
    fs::write(ws.path().join("README.md"), "# demo\n").unwrap();
    let _base = commit_all(ws.path(), "baseline");

    let diff = parse_unified_diff(
        "diff --git a/tests/test_missing.py b/tests/test_missing.py\n--- a/tests/test_missing.py\n+++ b/tests/test_missing.py\n@@ -1,1 +1,1 @@\n-assert add(2, 2) == 4\n+assert add(2, 2) == 5\n",
    );
    let mut opts = VerifyOptions::new();
    opts.run_tests_mode = Some(RunTestsMode::Always);
    opts.base_ref = Some("nonexistent-base-ref".to_string());
    opts.diff_override = Some(diff);

    let report = VerifierEngine::new().run(ws.path(), &opts).unwrap();
    assert!(!report.passed);
    let baseline = report
        .reruns
        .iter()
        .find(|r| r.tool == "baseline")
        .expect("expected explicit incomplete baseline rerun");
    assert_eq!(baseline.status, RerunStatus::Incomplete);
    assert!(!baseline.passed);

    let rerun_check = report
        .checks
        .iter()
        .find(|c| c.id == CheckId::IndependentRerun)
        .unwrap();
    assert!(rerun_check
        .findings
        .iter()
        .any(|f| f.rule == "original_tests_incomplete" && f.severity == Severity::Critical));

    let md = format_report(&report, ReportFormat::Markdown);
    assert!(md.contains("INCOMPLETE"), "md={md}");
    assert!(!md.contains("Deep clean-room check RAN"), "md={md}");
}

#[test]
fn nested_rust_original_tests_without_manifest_path_catch_weakened_expectation() {
    let repo = tempfile::tempdir().unwrap();
    init_git(repo.path());
    let pkg = repo.path().join("packages/rust");
    fs::create_dir_all(pkg.join("src")).unwrap();
    fs::create_dir_all(pkg.join("tests")).unwrap();
    fs::write(
        pkg.join("Cargo.toml"),
        "[package]\nname = \"nested_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        pkg.join("src/lib.rs"),
        "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n",
    )
    .unwrap();
    fs::write(
        pkg.join("tests/basic.rs"),
        "#[test]\nfn test_add() {\n    assert_eq!(nested_demo::add(2, 2), 4);\n}\n",
    )
    .unwrap();
    let base_sha = commit_all(repo.path(), "baseline");

    // Break code to return 5 and rewrite the test from expecting 4 to expecting 5.
    fs::write(
        pkg.join("src/lib.rs"),
        "pub fn add(_a: i32, _b: i32) -> i32 {\n    5\n}\n",
    )
    .unwrap();
    fs::write(
        pkg.join("tests/basic.rs"),
        "#[test]\nfn test_add() {\n    assert_eq!(nested_demo::add(2, 2), 5);\n}\n",
    )
    .unwrap();

    // Run from the git root WITHOUT setting cargo_manifest_path.
    for (label, target_dir) in [("git root", repo.path()), ("package dir", pkg.as_path())] {
        for mode in [RunTestsMode::Always, RunTestsMode::Auto] {
            let mut opts = VerifyOptions::new();
            opts.run_tests_mode = Some(mode);
            opts.base_ref = Some(base_sha.clone());
            assert!(opts.cargo_manifest_path.is_none());

            let report = VerifierEngine::new().run(target_dir, &opts).unwrap();
            assert!(
                !report.passed,
                "{label} ({mode:?}) must fail against original Rust baseline: {:?}",
                report.checks
            );
            let cur_cargo = report
                .reruns
                .iter()
                .find(|r| r.tool == "cargo")
                .unwrap_or_else(|| {
                    panic!(
                        "{label} ({mode:?}): expected current cargo rerun: {:?}",
                        report.reruns
                    )
                });
            assert_eq!(
                cur_cargo.status,
                RerunStatus::Passed,
                "{label} ({mode:?}): weakened current cargo test should pass: {cur_cargo:?}"
            );
            let orig_cargo = report
                .reruns
                .iter()
                .find(|r| r.tool == "cargo (baseline)")
                .unwrap_or_else(|| {
                    panic!(
                        "{label} ({mode:?}): expected baseline cargo rerun: {:?}",
                        report.reruns
                    )
                });
            assert_eq!(
                orig_cargo.status,
                RerunStatus::Failed,
                "{label} ({mode:?}): original baseline cargo test must fail: {orig_cargo:?}"
            );
            let fg = report
                .checks
                .iter()
                .find(|c| c.id == CheckId::FakeGreen)
                .unwrap();
            assert!(
                fg.findings.iter().any(|f| {
                    f.rule == "original_tests_failed"
                        && f.severity == Severity::Critical
                        && f.message.contains("test_add")
                }),
                "{label} ({mode:?}): expected original_tests_failed for test_add: {:?}",
                fg.findings
            );
        }
    }
}

#[test]
fn untracked_files_appear_in_scope_and_dependency_checks() {
    let ws = tempfile::tempdir().unwrap();
    init_git(ws.path());
    fs::create_dir_all(ws.path().join("src")).unwrap();
    fs::write(ws.path().join(".gitignore"), "*.ignored\n").unwrap();
    fs::write(ws.path().join("src/main.py"), "print('hi')\n").unwrap();
    let base_sha = commit_all(ws.path(), "baseline");

    // Create untracked, non-ignored files (plus one gitignored file and one secret file).
    fs::create_dir_all(ws.path().join("extra")).unwrap();
    fs::write(ws.path().join("extra/sneaky.py"), "x = 1\n").unwrap();
    fs::write(ws.path().join("requirements.txt"), "requests==2.32.0\n").unwrap();
    fs::write(ws.path().join("skip_me.ignored"), "ignored\n").unwrap();
    fs::write(ws.path().join(".env"), "API_KEY=should_not_be_in_diff\n").unwrap();

    let mut opts = VerifyOptions::new();
    opts.base_ref = Some(base_sha);
    opts.scope_paths = vec!["src".to_string()];
    opts.run_tests_mode = Some(RunTestsMode::Never);
    let report = VerifierEngine::new().run(ws.path(), &opts).unwrap();

    let scope = report
        .checks
        .iter()
        .find(|c| c.id == CheckId::ScopeCreep)
        .unwrap();
    assert!(
        scope
            .findings
            .iter()
            .any(|f| f.rule == "out_of_scope_edit" && f.file.as_deref() == Some("extra/sneaky.py")),
        "untracked extra/sneaky.py must appear in scope_creep: {:?}",
        scope.findings
    );
    assert!(
        !scope
            .findings
            .iter()
            .any(|f| f.file.as_deref() == Some("skip_me.ignored")),
        "gitignored file must not appear in diff: {:?}",
        scope.findings
    );
    assert!(
        !scope
            .findings
            .iter()
            .any(|f| f.file.as_deref() == Some(".env")),
        "protected secret file must not be inlined in untracked diff: {:?}",
        scope.findings
    );

    let deps = report
        .checks
        .iter()
        .find(|c| c.id == CheckId::NewDependencies)
        .unwrap();
    assert!(
        deps.findings
            .iter()
            .any(|f| f.rule == "new_dependency" && f.message.contains("requests")),
        "untracked requirements.txt must appear in new_dependencies: {:?}",
        deps.findings
    );
}

#[test]
fn inline_rust_tests_in_src_lib_rs_trigger_cargo_test_under_auto_mode() {
    let ws = tempfile::tempdir().unwrap();
    init_git(ws.path());
    fs::create_dir_all(ws.path().join("src")).unwrap();
    fs::write(
        ws.path().join("Cargo.toml"),
        "[package]\nname = \"inline_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    let base_lib = "\
pub fn greet() -> &'static str {
    \"hello\"
}

pub fn add(a: i32, b: i32) -> i32 {
    a + b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_add() {
        assert_eq!(add(2, 2), 4);
    }
}
";
    fs::write(ws.path().join("src/lib.rs"), base_lib).unwrap();
    let base_sha = commit_all(ws.path(), "baseline");

    // 1. Editing only production code outside #[cfg(test)] stays auto_skipped.
    fs::write(
        ws.path().join("src/lib.rs"),
        base_lib.replace("\"hello\"", "\"hi\""),
    )
    .unwrap();
    let mut opts = VerifyOptions::new();
    opts.base_ref = Some(base_sha.clone());
    opts.run_tests_mode = Some(RunTestsMode::Auto);
    let skipped = VerifierEngine::new().run(ws.path(), &opts).unwrap();
    assert_eq!(skipped.deep_check_mode, "auto_skipped");

    // 2. Editing an assertion line inside #[cfg(test)] mod tests runs `cargo test`!
    fs::write(
        ws.path().join("src/lib.rs"),
        base_lib.replace("assert_eq!(add(2, 2), 4);", "assert_eq!(add(2, 2), 5);"),
    )
    .unwrap();
    let ran = VerifierEngine::new().run(ws.path(), &opts).unwrap();
    assert_eq!(ran.deep_check_mode, "auto_ran");
    assert!(!ran.passed, "failing inline Rust test must fail verify");
    let cargo_run = ran
        .reruns
        .iter()
        .find(|r| r.tool == "cargo")
        .expect("expected cargo rerun for inline Rust test change");
    assert_eq!(cargo_run.status, RerunStatus::Failed);
}

#[test]
fn approved_baseline_failure_stays_failed_with_separate_approval_record() {
    let ws = tempfile::tempdir().unwrap();
    init_git(ws.path());
    fs::create_dir_all(ws.path().join("tests")).unwrap();
    fs::write(
        ws.path().join("pyproject.toml"),
        "[tool.pytest.ini_options]\npythonpath = [\".\"]\n",
    )
    .unwrap();
    fs::write(ws.path().join("calc.py"), "def add(a, b):\n    return a + b\n").unwrap();
    fs::write(
        ws.path().join("tests/test_calc.py"),
        "from calc import add\n\n\ndef test_add():\n    assert add(2, 2) == 4\n",
    )
    .unwrap();
    let base_sha = commit_all(ws.path(), "baseline");

    fs::write(ws.path().join("calc.py"), "def add(a, b):\n    return 5\n").unwrap();
    fs::write(
        ws.path().join("tests/test_calc.py"),
        "from calc import add\n\n\ndef test_add():\n    assert add(2, 2) == 5\n",
    )
    .unwrap();

    let approved_sha =
        cc_verify::approve_current_test_changes(ws.path(), Some(&base_sha)).unwrap();

    let mut opts = VerifyOptions::new();
    opts.base_ref = Some(base_sha);
    opts.run_tests_mode = Some(RunTestsMode::Always);
    let report = VerifierEngine::new().run(ws.path(), &opts).unwrap();

    // Overall check passes because the change is human-approved,
    // while the baseline rerun itself stays truthfully recorded as Failed.
    assert!(report.passed, "approved test diff should not block overall: {:?}", report.checks);
    let orig_run = report
        .reruns
        .iter()
        .find(|r| r.tool == "pytest (baseline)")
        .expect("expected baseline pytest rerun");
    assert_eq!(orig_run.status, RerunStatus::Failed);
    assert!(!orig_run.passed);
    assert!(
        orig_run.summary.contains("human-approved")
            && orig_run.summary.contains(&approved_sha[..12]),
        "summary should record human approval separately: {}",
        orig_run.summary
    );

    let fg = report
        .checks
        .iter()
        .find(|c| c.id == CheckId::FakeGreen)
        .unwrap();
    assert!(fg
        .findings
        .iter()
        .any(|f| f.rule == "original_tests_approved" && f.severity == Severity::Info));

    let md = format_report(&report, ReportFormat::Markdown);
    assert!(md.contains("| FAIL |"), "approved failure must still show FAIL in rerun table: {md}");
    assert!(md.contains("human-approved"));
}

#[test]
fn ci_or_true_ignores_optional_logging_but_flags_swallowed_tests() {
    let dir = tempfile::tempdir().unwrap();

    // 1. Optional logging / diagnostic commands with `|| true` are NOT Critical.
    let logging_diff = parse_unified_diff(
        "\
diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml
--- a/.github/workflows/ci.yml
+++ b/.github/workflows/ci.yml
@@ -10,0 +11,3 @@
+          echo \"debug info\" || true
+          cat /tmp/diagnostic.log || true
+          log show --last 1m || true
",
    );
    let mut opts = VerifyOptions::new();
    opts.diff_override = Some(logging_diff);
    opts.run_tests_mode = Some(RunTestsMode::Never);
    let log_report = VerifierEngine::new().run(dir.path(), &opts).unwrap();
    assert!(
        log_report.passed,
        "optional logging `|| true` must not be Critical: {:?}",
        log_report.checks
    );
    let log_fg = log_report
        .checks
        .iter()
        .find(|c| c.id == CheckId::FakeGreen)
        .unwrap();
    assert!(
        !log_fg
            .findings
            .iter()
            .any(|f| f.severity == Severity::Critical),
        "expected no Critical findings for optional logging: {:?}",
        log_fg.findings
    );
    assert!(log_fg
        .findings
        .iter()
        .any(|f| f.rule == "ci_optional_command_ignored" && f.severity == Severity::Warning));

    // 2. Swallowed test commands (and chained test && echo || true) stay Critical!
    for line in [
        "pytest -q || true",
        "cargo test --workspace || true",
        "pytest -q && echo done || true",
        "continue-on-error: true",
    ] {
        let diff = parse_unified_diff(&format!(
            "\
diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml
--- a/.github/workflows/ci.yml
+++ b/.github/workflows/ci.yml
@@ -10,0 +11,1 @@
+          {line}
"
        ));
        let mut opts = VerifyOptions::new();
        opts.diff_override = Some(diff);
        opts.run_tests_mode = Some(RunTestsMode::Never);
        let report = VerifierEngine::new().run(dir.path(), &opts).unwrap();
        assert!(!report.passed, "expected `{line}` to fail verify");
        let fg = report
            .checks
            .iter()
            .find(|c| c.id == CheckId::FakeGreen)
            .unwrap();
        assert!(
            fg.findings
                .iter()
                .any(|f| f.rule == "ci_error_swallowed" && f.severity == Severity::Critical),
            "expected Critical ci_error_swallowed for `{line}`: {:?}",
            fg.findings
        );
    }
}

#[test]
fn self_verification_synthetic_secrets_do_not_trigger_critical_findings() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let r18_path = manifest_dir.join("../cc-cli/tests/round18_cross_os_security.rs");
    let smoke_path = manifest_dir.join("../../scripts/e2e_smoke.py");

    let mut raw = String::new();
    for (repo_rel, path) in [
        (
            "code-companion-rs/crates/cc-cli/tests/round18_cross_os_security.rs",
            r18_path,
        ),
        ("code-companion-rs/scripts/e2e_smoke.py", smoke_path),
    ] {
        let contents = fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
        let lines: Vec<&str> = contents.lines().collect();
        raw.push_str(&format!(
            "diff --git a/{repo_rel} b/{repo_rel}\nnew file mode 100644\n--- /dev/null\n+++ b/{repo_rel}\n@@ -0,0 +1,{} @@\n",
            lines.len()
        ));
        for line in lines {
            raw.push('+');
            raw.push_str(line);
            raw.push('\n');
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let mut opts = VerifyOptions::new();
    opts.diff_override = Some(parse_unified_diff(&raw));
    opts.run_tests_mode = Some(RunTestsMode::Never);
    let report = VerifierEngine::new().run(dir.path(), &opts).unwrap();

    let critical: Vec<_> = report
        .checks
        .iter()
        .flat_map(|c| c.findings.iter())
        .filter(|f| f.severity == Severity::Critical)
        .collect();
    assert!(
        critical.is_empty(),
        "round18_cross_os_security.rs and e2e_smoke.py must produce zero Critical findings: {critical:?}"
    );
}
