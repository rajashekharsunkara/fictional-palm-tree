//! Report-Card formatters: plain terminal text, structured JSON, and GitHub PR Markdown comment.

use serde::{Deserialize, Serialize};

use crate::checks::{CheckStatus, Severity, VerificationReport};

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
        deep_check_text_banner(&report.deep_check_mode, report.deep_check_note.as_deref()),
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
            let st = if r.passed { "PASS" } else { "FAIL" };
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
        deep_check_markdown_banner(&report.deep_check_mode, report.deep_check_note.as_deref())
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
            let loc = match (&f.file, f.line) {
                (Some(file), Some(line)) => format!("`{file}:{line}`"),
                (Some(file), None) => format!("`{file}`"),
                _ => "repo".to_string(),
            };
            out.push_str(&format!(
                "- **{}** `{}` ({loc}): {}\n",
                sev_label(f.severity),
                f.rule,
                f.message
            ));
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
            let res = if r.passed { "PASS" } else { "FAIL" };
            let code = r
                .exit_code
                .map(|c| c.to_string())
                .unwrap_or_else(|| "n/a".to_string());
            out.push_str(&format!(
                "| `{} {}` | {res} | `{code}` | {} |\n",
                r.tool,
                r.args.join(" "),
                escape_md_cell(&r.summary)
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
            let loc = match (&f.file, f.line) {
                (Some(file), Some(line)) => format!("`{file}:{line}`"),
                (Some(file), None) => format!("`{file}`"),
                _ => "repo".to_string(),
            };
            out.push_str(&format!(
                "- **[{}]** `{}` ({loc}): {}\n",
                sev_label(f.severity),
                f.rule,
                f.message
            ));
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

fn deep_check_markdown_banner(mode: &str, note: Option<&str>) -> String {
    match mode {
        "auto_skipped" => {
            "> ℹ️ **Deep original-test check skipped (`auto`).** No existing tests or test settings changed in this diff; rely on your repository CI for the full suite.".to_string()
        }
        "always" | "auto_ran" | "ran" => {
            let mut banner = "> 🔒 **Deep clean-room check RAN** (original baseline tests + private network + decoy secrets + leak tripwire).".to_string();
            if let Some(n) = note.filter(|s| !s.is_empty()) {
                if n.contains("network allowed") {
                    banner = "> 🔒 **Deep clean-room check RAN** (original baseline tests + decoy secrets + leak tripwire; network enabled via `--allow-network`).".to_string();
                }
            }
            banner
        }
        _ => {
            "> ⚠️ **Deep original-test check SKIPPED (`run-tests=false`).** Only static regex checks ran — tolerance-widening or semantic assertion weakening may not be caught.".to_string()
        }
    }
}

fn deep_check_text_banner(mode: &str, note: Option<&str>) -> String {
    match mode {
        "auto_skipped" => {
            "ℹ️ Deep original-test check skipped (auto). No existing tests or test settings changed in this diff; rely on your repository CI for the full suite.".to_string()
        }
        "always" | "auto_ran" | "ran" => {
            if note.is_some_and(|n| n.contains("network allowed")) {
                "🔒 Deep clean-room check RAN (original baseline tests + decoy secrets + leak tripwire; network enabled via --allow-network).".to_string()
            } else {
                "🔒 Deep clean-room check RAN (original baseline tests + private network + decoy secrets + leak tripwire).".to_string()
            }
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
}
