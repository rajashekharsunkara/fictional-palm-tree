//! Report-Card formatters: plain terminal text, structured JSON, and GitHub PR Markdown comment.

use serde::{Deserialize, Serialize};

use crate::checks::{CheckStatus, RerunResult, RerunStatus, Severity, VerificationReport};

/// Hidden HTML comment marker allowing GitHub Actions to update the same PR comment idempotently.
pub const PR_COMMENT_MARKER: &str = "<!-- code-companion-verify-report -->";

/// Supported output formats for [`format_report`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportFormat {
    Text,
    Json,
    Markdown,
}

/// Format a [`VerificationReport`] using the requested [`ReportFormat`].
pub fn format_report(report: &VerificationReport, format: ReportFormat) -> String {
    match format {
        ReportFormat::Text => format_text(report),
        ReportFormat::Json => format_json(report),
        ReportFormat::Markdown => format_markdown(report),
    }
}

/// Render a human-readable plain terminal report.
pub fn format_text(report: &VerificationReport) -> String {
    let mut out = String::new();
    let badge = match report.overall_status {
        CheckStatus::Pass => "PASS",
        CheckStatus::Warn => "WARN",
        CheckStatus::Fail => "FAIL",
        CheckStatus::Skipped => "SKIPPED",
    };
    out.push_str(&format!(
        "Code Companion Verify — {badge}\n{}\nWorkspace: {}\n",
        deep_check_text_banner(
            &report.deep_check_mode,
            report.deep_check_note.as_deref(),
            &report.reruns,
        ),
        report.workspace_root
    ));
    if let Some(base) = &report.base_ref {
        out.push_str(&format!("Base ref: {base}\n"));
    }
    out.push_str(&format!(
        "Diff: {} file(s), +{} / -{} lines\n\n",
        report.files_changed, report.lines_added, report.lines_removed
    ));

    out.push_str("Checks:\n");
    for check in &report.checks {
        let status = match check.status {
            CheckStatus::Pass => "PASS",
            CheckStatus::Warn => "WARN",
            CheckStatus::Fail => "FAIL",
            CheckStatus::Skipped => "SKIP",
        };
        out.push_str(&format!(
            "  [{status:>4}] {:<32} {} (hits: {}/{})\n",
            check.id.as_str(),
            check.summary,
            check.hits,
            check.runs
        ));
    }

    if !report.reruns.is_empty() {
        out.push_str("\nIndependent Reruns:\n");
        for r in &report.reruns {
            let st = r.status.label();
            out.push_str(&format!(
                "  [{st}] {} {} (exit {:?}) — {}\n",
                r.tool,
                r.args.join(" "),
                r.exit_code,
                r.summary
            ));
        }
    }

    if !report.claim_mismatches.is_empty() {
        out.push_str("\nClaim vs. Actual Mismatches:\n");
        for m in &report.claim_mismatches {
            out.push_str(&format!("  - [{}] {} -> {}\n", sev_label(m.severity), m.claim, m.actual));
        }
    }

    let tripwire_alerts: Vec<_> = report
        .checks
        .iter()
        .flat_map(|c| c.findings.iter())
        .filter(|f| f.rule == "secret_exfiltration_tripwire")
        .collect();
    if !tripwire_alerts.is_empty() {
        out.push_str("\nSecret Leak Tripwire Alerts:\n");
        for f in tripwire_alerts {
            out.push_str(&format!("  - [{}] {}\n", sev_label(f.severity), f.message));
        }
    }

    let all_findings: Vec<_> = report
        .checks
        .iter()
        .flat_map(|c| c.findings.iter())
        .collect();
    if !all_findings.is_empty() {
        out.push_str("\nFindings:\n");
        for f in all_findings {
            let loc = match (&f.file, f.line) {
                (Some(file), Some(line)) => format!(" ({file}:{line})"),
                (Some(file), None) => format!(" ({file})"),
                _ => String::new(),
            };
            out.push_str(&format!(
                "  - [{} | {}]{loc} {}\n",
                sev_label(f.severity),
                f.rule,
                f.message
            ));
        }
    }

    if !report.retirable_checks.is_empty() {
        out.push_str(&format!(
            "\nRetirable zero-hit checks: {}\n",
            report.retirable_checks.join(", ")
        ));
    }

    out
}

/// Render pretty-printed structured JSON.
pub fn format_json(report: &VerificationReport) -> String {
    serde_json::to_string_pretty(report).unwrap_or_else(|e| format!("{{\"error\": \"{e}\"}}"))
}

/// Render a polished GitHub PR Report-Card Markdown comment.
pub fn format_markdown(report: &VerificationReport) -> String {
    let mut out = String::new();
    out.push_str(PR_COMMENT_MARKER);
    out.push('\n');

    let (emoji, verdict) = match report.overall_status {
        CheckStatus::Pass => ("PASS", "All verification checks passed"),
        CheckStatus::Warn => ("WARN", "Completed with warnings — review recommended"),
        CheckStatus::Fail => ("FAIL", "Tamper / verification failure detected"),
        CheckStatus::Skipped => ("SKIP", "No checks executed"),
    };

    out.push_str(&format!(
        "## Code Companion Verify Report Card — **{emoji}**\n\n"
    ));
    out.push_str(&format!(
        "{}\n\n",
        deep_check_markdown_banner(
            &report.deep_check_mode,
            report.deep_check_note.as_deref(),
            &report.reruns,
        )
    ));
    out.push_str(&format!("> {verdict}\n>\n"));
    let base = report.base_ref.as_deref().unwrap_or("working tree vs HEAD");
    out.push_str(&format!(
        "> **Base:** `{base}` | **Diff:** {} file(s), `+{}` / `-{}` | **Findings:** {}\n\n",
        report.files_changed,
        report.lines_added,
        report.lines_removed,
        report.total_findings()
    ));

    out.push_str("### Check Summary\n\n");
    out.push_str("| Check | Status | Summary | Hit Counter |\n");
    out.push_str("| --- | :---: | --- | :---: |\n");
    for check in &report.checks {
        let status = match check.status {
            CheckStatus::Pass => "PASS",
            CheckStatus::Warn => "WARN",
            CheckStatus::Fail => "FAIL",
            CheckStatus::Skipped => "SKIP",
        };
        out.push_str(&format!(
            "| **{}** (`{}`) | {} | {} | `{}/{}` |\n",
            check.name,
            check.id.as_str(),
            status,
            escape_md_cell(&check.summary),
            check.hits,
            check.runs
        ));
    }

    let tripwire_alerts: Vec<_> = report
        .checks
        .iter()
        .flat_map(|c| c.findings.iter())
        .filter(|f| f.rule == "secret_exfiltration_tripwire")
        .collect();
    if !tripwire_alerts.is_empty() {
        out.push_str("\n### Secret Leak Tripwire Alerts\n\n");
        for f in tripwire_alerts {
            let loc = match (&f.file, f.line) {
                (Some(file), Some(line)) => format!("`{file}:{line}`"),
                (Some(file), None) => format!("`{file}`"),
                _ => "output".to_string(),
            };
            out.push_str(&format!(
                "- **{}** `{}` ({loc}): {}\n",
                sev_label(f.severity),
                f.rule,
                f.message
            ));
        }
    }

    let tamper = report.tamper_alerts();
    if !tamper.is_empty() {
        out.push_str("\n### Tamper Alerts (`fake_green`)\n\n");
        for f in tamper {
            render_markdown_finding(&mut out, f, false);
        }
    }

    if !report.claim_mismatches.is_empty() {
        out.push_str("\n### Claim vs. Diff / Actual\n\n");
        out.push_str("| Severity | Claim | Actual |\n");
        out.push_str("| :---: | --- | --- |\n");
        for m in &report.claim_mismatches {
            out.push_str(&format!(
                "| **{}** | {} | {} |\n",
                sev_label(m.severity),
                escape_md_cell(&m.claim),
                escape_md_cell(&m.actual)
            ));
        }
    }

    if !report.reruns.is_empty() {
        out.push_str("\n### Independent Reruns\n\n");
        out.push_str("| Command | Result | Exit | Summary |\n");
        out.push_str("| --- | :---: | :---: | --- |\n");
        for r in &report.reruns {
            let res = r.status.label();
            let code = r
                .exit_code
                .map(|c| c.to_string())
                .unwrap_or_else(|| "n/a".to_string());
            let summary_cell = if r.status == RerunStatus::Passed {
                escape_md_cell(&r.summary)
            } else {
                escape_md_cell(&truncate_single_line(&r.summary, 220))
            };
            out.push_str(&format!(
                "| `{} {}` | {res} | `{code}` | {summary_cell} |\n",
                r.tool,
                r.args.join(" "),
            ));
        }
    }

    let other_findings: Vec<_> = report
        .checks
        .iter()
        .filter(|c| c.id != crate::checks::CheckId::FakeGreen)
        .flat_map(|c| c.findings.iter())
        .collect();
    if !other_findings.is_empty() {
        out.push_str("\n### Detailed Findings\n\n");
        out.push_str("<details>\n<summary>Show ");
        out.push_str(&format!("{} finding(s)</summary>\n\n", other_findings.len()));
        for f in other_findings {
            render_markdown_finding(&mut out, f, true);
        }
        out.push_str("\n</details>\n");
    }

    if !report.retirable_checks.is_empty() {
        out.push_str(&format!(
            "\n> **Hit-counter note:** zero-hit checks eligible for retirement: `{}`\n",
            report.retirable_checks.join("`, `")
        ));
    }

    out.push_str(&format!(
        "\n<sub>Generated by Code Companion Verify at `{}`</sub>\n",
        report.timestamp
    ));
    out
}

fn summarize_banner_state(
    mode: &str,
    note: Option<&str>,
    reruns: &[RerunResult],
) -> (bool, &'static str) {
    let network_allowed = note.is_some_and(|n| n.contains("network allowed"));
    if mode == "auto_skipped" {
        return (network_allowed, "auto_skipped");
    }
    if !matches!(mode, "always" | "auto_ran" | "ran") {
        return (network_allowed, "skipped");
    }
    if reruns.iter().any(|r| r.status == RerunStatus::Blocked) {
        return (network_allowed, "blocked");
    }
    if reruns.iter().any(|r| r.status == RerunStatus::Incomplete) {
        return (network_allowed, "incomplete");
    }
    if reruns.iter().any(|r| r.status == RerunStatus::Unsupported) {
        return (network_allowed, "unsupported");
    }
    let baseline_ran = reruns.iter().any(|r| {
        r.tool.ends_with(" (baseline)")
            && matches!(r.status, RerunStatus::Passed | RerunStatus::Failed)
    });
    if baseline_ran {
        return (network_allowed, "ran_with_baseline");
    }
    let current_test_ran = reruns.iter().any(|r| {
        !r.tool.ends_with(" (baseline)")
            && !matches!(r.tool.as_str(), "ruff" | "ruff (baseline)")
            && matches!(r.status, RerunStatus::Passed | RerunStatus::Failed)
    });
    if current_test_ran {
        return (network_allowed, "ran_current_only");
    }
    (network_allowed, "no_tests_ran")
}

fn deep_check_markdown_banner(mode: &str, note: Option<&str>, reruns: &[RerunResult]) -> String {
    let (network_allowed, state) = summarize_banner_state(mode, note, reruns);
    match state {
        "auto_skipped" => {
            "> ℹ️ **Deep original-test check skipped (`auto`).** No existing tests or test settings changed in this diff; rely on your repository CI for the full suite.".to_string()
        }
        "blocked" => {
            "> 🛑 **Deep clean-room check BLOCKED.** One or more verification runners were blocked (e.g., sandbox unavailable or untrusted binary); tests did not complete.".to_string()
        }
        "incomplete" => {
            "> ⚠️ **Deep clean-room check INCOMPLETE.** One or more verification runners failed to start, timed out, or could not complete; review rerun details below.".to_string()
        }
        "unsupported" => {
            "> ⚠️ **Deep test check UNSUPPORTED.** No supported automated test runner executed for this project's test suite; verification cannot report a clean pass.".to_string()
        }
        "ran_with_baseline" => {
            if network_allowed {
                "> 🔒 **Deep clean-room check RAN** (original baseline tests + decoy secrets + leak tripwire; network enabled via `--allow-network`).".to_string()
            } else {
                "> 🔒 **Deep clean-room check RAN** (original baseline tests + private network + decoy secrets + leak tripwire).".to_string()
            }
        }
        "ran_current_only" => {
            if network_allowed {
                "> 🔒 **Deep clean-room check RAN** (current tests + decoy secrets + leak tripwire; no original baseline tests ran; network enabled via `--allow-network`).".to_string()
            } else {
                "> 🔒 **Deep clean-room check RAN** (current tests + private network + decoy secrets + leak tripwire; no original baseline tests ran).".to_string()
            }
        }
        "no_tests_ran" => {
            "> ⚠️ **Deep original-test check did not run tests.** No test suite or original baseline tests executed during this run.".to_string()
        }
        _ => {
            "> ⚠️ **Deep original-test check SKIPPED (`run-tests=false`).** Only static regex checks ran — tolerance-widening or semantic assertion weakening may not be caught.".to_string()
        }
    }
}

fn deep_check_text_banner(mode: &str, note: Option<&str>, reruns: &[RerunResult]) -> String {
    let (network_allowed, state) = summarize_banner_state(mode, note, reruns);
    match state {
        "auto_skipped" => {
            "ℹ️ Deep original-test check skipped (auto). No existing tests or test settings changed in this diff; rely on your repository CI for the full suite.".to_string()
        }
        "blocked" => {
            "🛑 Deep clean-room check BLOCKED. One or more verification runners were blocked (e.g., sandbox unavailable or untrusted binary); tests did not complete.".to_string()
        }
        "incomplete" => {
            "⚠️ Deep clean-room check INCOMPLETE. One or more verification runners failed to start, timed out, or could not complete; review rerun details below.".to_string()
        }
        "unsupported" => {
            "⚠️ Deep test check UNSUPPORTED. No supported automated test runner executed for this project's test suite; verification cannot report a clean pass.".to_string()
        }
        "ran_with_baseline" => {
            if network_allowed {
                "🔒 Deep clean-room check RAN (original baseline tests + decoy secrets + leak tripwire; network enabled via --allow-network).".to_string()
            } else {
                "🔒 Deep clean-room check RAN (original baseline tests + private network + decoy secrets + leak tripwire).".to_string()
            }
        }
        "ran_current_only" => {
            if network_allowed {
                "🔒 Deep clean-room check RAN (current tests + decoy secrets + leak tripwire; no original baseline tests ran; network enabled via --allow-network).".to_string()
            } else {
                "🔒 Deep clean-room check RAN (current tests + private network + decoy secrets + leak tripwire; no original baseline tests ran).".to_string()
            }
        }
        "no_tests_ran" => {
            "⚠️ Deep original-test check did not run tests. No test suite or original baseline tests executed during this run.".to_string()
        }
        _ => {
            "⚠️ Deep original-test check SKIPPED (run-tests=false). Only static regex checks ran — tolerance-widening or semantic assertion weakening may not be caught.".to_string()
        }
    }
}

fn sev_label(sev: Severity) -> &'static str {
    match sev {
        Severity::Info => "INFO",
        Severity::Warning => "WARN",
        Severity::Critical => "CRITICAL",
    }
}

fn render_markdown_finding(out: &mut String, f: &crate::checks::Finding, bracket_sev: bool) {
    let loc = match (&f.file, f.line) {
        (Some(file), Some(line)) => format!("`{file}:{line}`"),
        (Some(file), None) => format!("`{file}`"),
        _ => "repo".to_string(),
    };
    let msg = truncate_single_line(&f.message, 340);
    if bracket_sev {
        out.push_str(&format!(
            "- **[{}]** `{}` ({loc}): {msg}\n",
            sev_label(f.severity),
            f.rule,
        ));
    } else {
        out.push_str(&format!(
            "- **{}** `{}` ({loc}): {msg}\n",
            sev_label(f.severity),
            f.rule,
        ));
    }

    if let Some(raw_snippet) = f.snippet.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let should_expand = raw_snippet.chars().count() > 220
            || raw_snippet.contains('\n')
            || (matches!(
                f.rule.as_str(),
                "test_failure" | "original_tests_failed" | "rerun_failed"
            ) && msg.contains("..."));
        if should_expand {
            let excerpt = truncate_multiline(raw_snippet, 800).replace("```", "`` `");
            out.push_str("  <details><summary>Output excerpt</summary>\n\n  ```text\n");
            for line in excerpt.lines() {
                out.push_str("  ");
                out.push_str(line);
                out.push('\n');
            }
            out.push_str("  ```\n\n  </details>\n");
        }
    }
}

fn truncate_single_line(s: &str, max_chars: usize) -> String {
    let collapsed = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() <= max_chars {
        return collapsed;
    }
    let keep = max_chars.saturating_sub(3);
    let prefix: String = collapsed.chars().take(keep).collect();
    format!("{}...", prefix.trim_end())
}

fn truncate_multiline(s: &str, max_chars: usize) -> String {
    let trimmed = s.trim();
    if trimmed.chars().count() <= max_chars {
        return trimmed.to_string();
    }
    let prefix: String = trimmed.chars().take(max_chars).collect();
    format!("{}\n... (truncated)", prefix.trim_end())
}

fn escape_md_cell(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::{VerifierEngine, VerifyOptions};
    use crate::diff::parse_unified_diff;

    #[test]
    fn formats_text_json_and_markdown_report_card() {
        let dir = tempfile::tempdir().unwrap();
        let raw = "\
diff --git a/tests/test_a.py b/tests/test_a.py
--- a/tests/test_a.py
+++ b/tests/test_a.py
@@ -1,2 +1,1 @@
+@pytest.mark.skip
 def test_x():
-    assert True
";
        let mut opts = VerifyOptions::new();
        opts.diff_override = Some(parse_unified_diff(raw));
        opts.pr_body = Some("All tests pass".to_string());
        opts.base_ref = Some("origin/main".to_string());
        let report = VerifierEngine::new().run(dir.path(), &opts).unwrap();

        let text = format_report(&report, ReportFormat::Text);
        assert!(text.contains("Code Companion Verify — FAIL"));
        assert!(text.contains("fake_green"));

        let json_str = format_report(&report, ReportFormat::Json);
        let parsed: serde_json::Value = serde_json::from_str(&json_str).unwrap();
        assert_eq!(parsed["passed"], false);

        let md = format_report(&report, ReportFormat::Markdown);
        assert!(md.starts_with(PR_COMMENT_MARKER));
        assert!(md.contains("### Check Summary"));
        assert!(md.contains("### Tamper Alerts (`fake_green`)"));
        assert!(md.contains("### Claim vs. Diff / Actual"));
        assert!(md.contains("`1/1`"));
    }

    #[test]
    fn formats_prominent_deep_check_banners_and_tripwire_section() {
        let dir = tempfile::tempdir().unwrap();
        let mut opts_never = VerifyOptions::new();
        opts_never.diff_override = Some(parse_unified_diff(""));
        let report_never = VerifierEngine::new().run(dir.path(), &opts_never).unwrap();
        assert_eq!(report_never.deep_check_mode, "never");
        let md_never = format_report(&report_never, ReportFormat::Markdown);
        assert!(md_never.contains("Deep original-test check SKIPPED (`run-tests=false`)"));
        let txt_never = format_report(&report_never, ReportFormat::Text);
        assert!(txt_never.contains("Deep original-test check SKIPPED (run-tests=false)"));

        let mut opts_auto = VerifyOptions::new();
        opts_auto.run_tests_mode = Some(crate::checks::RunTestsMode::Auto);
        opts_auto.diff_override = Some(parse_unified_diff(
            "diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n@@ -1,1 +1,1 @@\n-a = 1\n+a = 2\n",
        ));
        let report_auto = VerifierEngine::new().run(dir.path(), &opts_auto).unwrap();
        assert_eq!(report_auto.deep_check_mode, "auto_skipped");
        let md_auto = format_report(&report_auto, ReportFormat::Markdown);
        assert!(md_auto.contains("Deep original-test check skipped (`auto`)"));
        let txt_auto = format_report(&report_auto, ReportFormat::Text);
        assert!(txt_auto.contains("Deep original-test check skipped (auto)"));

        let mut report_ran = report_never.clone();
        report_ran.deep_check_mode = "auto_ran".to_string();
        report_ran.reruns.push(RerunResult {
            tool: "pytest (baseline)".to_string(),
            args: vec!["-q".to_string()],
            exit_code: Some(0),
            passed: true,
            status: RerunStatus::Passed,
            summary: "1 passed".to_string(),
        });
        report_ran.tripwire_hits = 1;
        report_ran.checks[1].findings.push(crate::checks::Finding {
            check: crate::checks::CheckId::IndependentRerun,
            severity: Severity::Critical,
            rule: "secret_exfiltration_tripwire".to_string(),
            message: "Decoy secret tripwire triggered during `pytest`: masked source `.env` leaked to `stdout` (test: `test_leak`)".to_string(),
            file: None,
            line: None,
            snippet: Some("[DECOY_TRIPWIRE:.env] -> stdout".to_string()),
        });
        let md_ran = format_report(&report_ran, ReportFormat::Markdown);
        assert!(md_ran.contains("Deep clean-room check RAN"));
        assert!(md_ran.contains("private network + decoy secrets + leak tripwire"));
        assert!(md_ran.contains("### Secret Leak Tripwire Alerts"));
        assert!(md_ran.contains("test_leak"));
        let txt_ran = format_report(&report_ran, ReportFormat::Text);
        assert!(txt_ran.contains("Deep clean-room check RAN"));
        assert!(txt_ran.contains("Secret Leak Tripwire Alerts:"));
    }

    #[test]
    fn formats_large_test_failure_blobs_into_concise_bullets_and_collapsible_excerpts() {
        let dir = tempfile::tempdir().unwrap();
        let mut opts = VerifyOptions::new();
        opts.diff_override = Some(parse_unified_diff(""));
        let mut report = VerifierEngine::new().run(dir.path(), &opts).unwrap();

        let huge_blob = format!(
            "scoped auto mode failed: [CheckResult {{ {} }}]",
            "CheckResult { id: FakeGreen, status: Fail }, ".repeat(40)
        );
        report.checks[0].findings.push(crate::checks::Finding {
            check: crate::checks::CheckId::FakeGreen,
            severity: Severity::Critical,
            rule: "original_tests_failed".to_string(),
            message: format!(
                "Original baseline test `test_demo` (tests/demo.rs:42) failed against the new code: {huge_blob}"
            ),
            file: Some("tests/demo.rs".to_string()),
            line: Some(42),
            snippet: Some(huge_blob.clone()),
        });
        report.reruns.push(crate::checks::RerunResult {
            tool: "cargo".to_string(),
            args: vec!["test".to_string()],
            exit_code: Some(101),
            passed: false,
            status: RerunStatus::Failed,
            summary: format!("217 passed, 1 failed, 0 ignored. 1 failure(s): `test_demo`: {huge_blob}"),
        });

        let md = format_report(&report, ReportFormat::Markdown);
        let bullet = md
            .lines()
            .find(|l| l.starts_with("- **CRITICAL** `original_tests_failed`"))
            .expect("expected original_tests_failed bullet");
        assert!(
            bullet.chars().count() <= 420,
            "bullet should stay concise, got {} chars: {bullet}",
            bullet.chars().count()
        );
        assert!(md.contains("<details><summary>Output excerpt</summary>"));
        assert!(md.contains("```text"));
        let rerun_row = md
            .lines()
            .find(|l| l.starts_with("| `cargo test` | FAIL |"))
            .expect("expected cargo rerun row");
        assert!(
            rerun_row.chars().count() <= 300,
            "rerun table row should stay concise, got {} chars: {rerun_row}",
            rerun_row.chars().count()
        );
    }
}
