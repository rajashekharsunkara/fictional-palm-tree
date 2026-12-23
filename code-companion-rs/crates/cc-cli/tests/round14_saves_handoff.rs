use std::fs;
use std::path::Path;
use std::process::Command;

use cc_storage::{ActivityLedger, CheckpointManager, EntryStatus, FileWriteRecord, LedgerEntryDraft};
use cc_verify::{CheckHitStore, GateState};
use serde_json::Value;
use tempfile::TempDir;

const HANDOFF_START: &str = "<!-- code-companion:handoff:start -->";
const HANDOFF_END: &str = "<!-- code-companion:handoff:end -->";
const SENTINEL_FAILURE: &str = "SECRET_SENTINEL_DO_NOT_LEAK";
const SENTINEL_ENV_VALUE: &str = "sk-live-never-emit-this-env-secret-9999";

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_code-companion")
}

fn run_cli(args: &[&str]) -> std::process::Output {
    Command::new(bin_path())
        .args(args)
        .output()
        .expect("run code-companion CLI")
}

fn draft(tool: &str, category: &str, status: EntryStatus) -> LedgerEntryDraft {
    LedgerEntryDraft {
        timestamp: None,
        session_id: "sess-r14".to_string(),
        client_id: "cli-test".to_string(),
        tool: tool.to_string(),
        category: category.to_string(),
        status,
        reason: None,
        files_read: Vec::new(),
        files_written: Vec::new(),
        command_argv: None,
        egress_url: None,
        secrets_scrubbed: 0,
        duration_ms: 12,
    }
}

fn seed_workspace(root: &Path) {
    // Stack markers + a real .env secret that handoff must never read or emit.
    fs::write(root.join("Cargo.toml"), "[package]\nname = \"demo\"\n").unwrap();
    fs::write(root.join("pyproject.toml"), "[project]\nname = \"demo\"\n").unwrap();
    fs::write(
        root.join(".env"),
        format!("OPENAI_API_KEY={SENTINEL_ENV_VALUE}\n"),
    )
    .unwrap();
    fs::write(root.join("src_a.rs"), "pub fn a() -> i32 { 1 }\n").unwrap();

    // Two shadow-git checkpoints.
    let cp = CheckpointManager::new(root).unwrap();
    assert!(cp.create_checkpoint("initial", Some("cli"), false).unwrap().is_some());
    fs::write(root.join("src_a.rs"), "pub fn a() -> i32 { 2 }\n").unwrap();
    assert!(cp.create_checkpoint("second", Some("replace_content"), false).unwrap().is_some());

    // Activity ledger with 6 verified entries:
    // 3 allowed (including 1 undo_last_edit), 2 blocked (1 tripwire), 1 error (3 secrets scrubbed).
    let ledger = ActivityLedger::new(root).unwrap();
    ledger
        .append(draft("view_file", "read", EntryStatus::Allowed))
        .unwrap();
    ledger
        .append(draft("replace_content", "write", EntryStatus::Allowed))
        .unwrap();

    let mut undo_entry = draft("undo_last_edit", "write", EntryStatus::Allowed);
    undo_entry.files_written.push(FileWriteRecord {
        path: "src_a.rs".to_string(),
        before_sha256: Some("aaa".to_string()),
        after_sha256: Some("bbb".to_string()),
        operation: "undo".to_string(),
    });
    ledger.append(undo_entry).unwrap();

    let mut tripwire = draft("run_command", "command", EntryStatus::Blocked);
    tripwire.reason = Some(
        "Security Block: secret_exfiltration_tripwire detected decoy secret exposure!".to_string(),
    );
    ledger.append(tripwire).unwrap();

    let mut other_block = draft("view_file", "read", EntryStatus::Blocked);
    other_block.reason = Some("Security Block: protected path".to_string());
    ledger.append(other_block).unwrap();

    let mut err_entry = draft("run_command", "command", EntryStatus::Error);
    err_entry.secrets_scrubbed = 3;
    err_entry.reason = Some("exit 1".to_string());
    ledger.append(err_entry).unwrap();

    // Real GateState.
    let gate = GateState {
        session_id: "sess-r14".to_string(),
        attempts: 1,
        max_retries: 3,
        cap_reached: false,
        cap_reached_diff_sha256: None,
        baseline_commit: None,
        session_baselines: Default::default(),
        total_send_backs: 4,
        total_cap_exits: 1,
        total_clean_passes: 7,
        estimated_tokens_saved: 6000,
        last_decision_at: Some("2026-12-23T12:00:00Z".to_string()),
        last_failures: vec![SENTINEL_FAILURE.to_string()],
    };
    gate.save(root).unwrap();

    // Real CheckHitStore:
    // - fake_green: 3 runs, 2 hits (not retirable)
    // - leftovers: 6 zero-hit runs (retirable >= 5)
    // - phantom_imports: 4 zero-hit runs (not retirable)
    let mut hits = CheckHitStore::default();
    hits.record("fake_green", true);
    hits.record("fake_green", false);
    hits.record("fake_green", true);
    for _ in 0..6 {
        hits.record("leftovers", false);
    }
    for _ in 0..4 {
        hits.record("phantom_imports", false);
    }
    hits.save(root).unwrap();
}

#[test]
fn stats_formats_aggregate_verified_local_data() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    seed_workspace(root);
    let root_str = root.to_str().unwrap();

    // JSON output
    let json_out = run_cli(&["stats", "--root", root_str, "--format", "json"]);
    assert!(
        json_out.status.success(),
        "stats json failed: {}",
        String::from_utf8_lossy(&json_out.stderr)
    );
    let val: Value = serde_json::from_slice(&json_out.stdout).expect("valid stats json");
    assert_eq!(val["ledger"]["total_calls"], 6);
    assert_eq!(val["ledger"]["allowed"], 3);
    assert_eq!(val["ledger"]["blocked"], 2);
    assert_eq!(val["ledger"]["error"], 1);
    assert_eq!(val["ledger"]["secrets_scrubbed"], 3);
    assert_eq!(val["ledger"]["tripwire_blocks"], 1);
    assert_eq!(val["ledger"]["undo_restore_calls"], 1);
    assert_eq!(val["ledger"]["chain_ok"], true);
    assert_eq!(val["ledger"]["chain_verified_entries"], 6);
    assert_eq!(val["checkpoints_count"], 2);
    assert_eq!(val["gate"]["present"], true);
    assert_eq!(val["gate"]["corrupt"], false);
    assert_eq!(val["gate"]["total_send_backs"], 4);
    assert_eq!(val["gate"]["total_cap_exits"], 1);
    assert_eq!(val["gate"]["total_clean_passes"], 7);
    assert_eq!(val["gate"]["estimated_tokens_saved"], 6000);
    assert_eq!(val["gate"]["last_failure_count"], 1);
    assert_eq!(val["check_hits"]["total_runs"], 13);
    assert_eq!(val["check_hits"]["total_hits"], 2);
    assert_eq!(val["check_hits"]["retirable_checks"], serde_json::json!(["leftovers"]));
    assert_eq!(val["check_hits"]["checks"]["fake_green"]["hits"], 2);
    assert_eq!(val["check_hits"]["checks"]["leftovers"]["zero_hit_runs"], 6);
    assert_eq!(val["check_hits"]["checks"]["phantom_imports"]["zero_hit_runs"], 4);
    let json_text = String::from_utf8_lossy(&json_out.stdout);
    assert!(!json_text.contains(SENTINEL_FAILURE));
    assert!(!json_text.contains(SENTINEL_ENV_VALUE));

    // Text output
    let text_out = run_cli(&["stats", "--root", root_str, "--format", "text"]);
    assert!(
        text_out.status.success(),
        "stats text failed: {}",
        String::from_utf8_lossy(&text_out.stderr)
    );
    let text = String::from_utf8_lossy(&text_out.stdout);
    assert!(text.contains("VERIFIED (6 entries)"));
    assert!(text.contains("Total calls:         6"));
    assert!(text.contains("Allowed / Blocked / Error: 3 / 2 / 1"));
    assert!(text.contains("Secrets scrubbed:    3"));
    assert!(text.contains("Tripwire blocks:     1"));
    assert!(text.contains("Undo/restore calls:  1"));
    assert!(text.contains("Shadow-git stored:   2"));
    assert!(text.contains("Send-backs:          4 (cap exits: 1, clean passes: 7)"));
    assert!(text.contains("Est. tokens saved:   6000"));
    assert!(text.contains("Retirable (>=5 zero-hit runs): leftovers"));
    assert!(!text.contains(SENTINEL_FAILURE));

    // Markdown output
    let md_out = run_cli(&["stats", "--root", root_str, "--format", "markdown"]);
    assert!(
        md_out.status.success(),
        "stats markdown failed: {}",
        String::from_utf8_lossy(&md_out.stderr)
    );
    let md = String::from_utf8_lossy(&md_out.stdout);
    assert!(md.contains("# Code Companion Stats"));
    assert!(md.contains("| Total tool calls | 6 |"));
    assert!(md.contains("| Tripwire blocks | 1 |"));
    assert!(md.contains("| Shadow-git checkpoints | 2 |"));
    assert!(md.contains("| `leftovers` | 6 | 0 | 6 | retirable |"));
    assert!(md.contains("| `phantom_imports` | 4 | 0 | 4 | active |"));
    assert!(md.contains("Retirable (>=5 zero-hit runs): leftovers"));
}

#[test]
fn stats_handles_missing_and_corrupt_state_files() {
    // Missing .code-companion directory stays side-effect free and succeeds.
    let empty_dir = TempDir::new().unwrap();
    let empty_root = empty_dir.path();
    let out = run_cli(&["stats", "--root", empty_root.to_str().unwrap(), "--format", "json"]);
    assert!(
        out.status.success(),
        "stats on empty workspace failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["ledger"]["total_calls"], 0);
    assert_eq!(val["checkpoints_count"], 0);
    assert_eq!(val["gate"]["present"], false);
    assert_eq!(val["check_hits"]["present"], false);
    assert!(!empty_root.join(".code-companion").exists());

    // Corrupt gate_state.json and check_hits.json fall back cleanly.
    let corrupt_dir = TempDir::new().unwrap();
    let state_dir = corrupt_dir.path().join(".code-companion");
    fs::create_dir_all(&state_dir).unwrap();
    fs::write(state_dir.join("gate_state.json"), "{not-valid-json").unwrap();
    fs::write(state_dir.join("check_hits.json"), "{broken").unwrap();

    let corrupt_out = run_cli(&[
        "stats",
        "--root",
        corrupt_dir.path().to_str().unwrap(),
        "--format",
        "json",
    ]);
    assert!(corrupt_out.status.success());
    let cval: Value = serde_json::from_slice(&corrupt_out.stdout).unwrap();
    assert_eq!(cval["gate"]["present"], true);
    assert_eq!(cval["gate"]["corrupt"], true);
    assert_eq!(cval["gate"]["total_send_backs"], 0);
    assert_eq!(cval["check_hits"]["present"], true);
    assert_eq!(cval["check_hits"]["corrupt"], true);
    assert_eq!(cval["check_hits"]["total_runs"], 0);
}

#[test]
fn report_prints_saves_summary_and_html_cards() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    seed_workspace(root);

    let out = run_cli(&["report", "--root", root.to_str().unwrap(), "--strict"]);
    assert!(
        out.status.success(),
        "report failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Rendered HTML report:"));
    assert!(stdout.contains("Hash chain status:    VERIFIED (6 entries)"));
    assert!(stdout.contains("Saves Summary:"));
    assert!(stdout.contains("Tripwire blocks:     1"));
    assert!(stdout.contains("Undo/restore calls:  1"));
    assert!(stdout.contains("Checkpoints stored:  2"));
    assert!(stdout.contains("Stop-gate catches:   4 send-back(s), 7 clean pass(es), 1 cap exit(s)"));
    assert!(stdout.contains("Est. tokens saved:   6000"));
    assert!(stdout.contains("leftovers"));

    let html = fs::read_to_string(root.join(".code-companion/logs/report.html")).unwrap();
    assert!(html.contains("Tripwire Blocks"));
    assert!(html.contains("Undo / Restores"));
}

#[test]
fn handoff_dry_run_managed_markers_and_path_containment() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    seed_workspace(root);
    let root_str = root.to_str().unwrap();

    // 1. Default dry-run prints to stdout without creating AGENTS.md or leaking secrets.
    let dry = run_cli(&["handoff", "--root", root_str]);
    assert!(
        dry.status.success(),
        "handoff dry-run failed: {}",
        String::from_utf8_lossy(&dry.stderr)
    );
    let dry_stdout = String::from_utf8_lossy(&dry.stdout);
    assert!(dry_stdout.contains(HANDOFF_START));
    assert!(dry_stdout.contains(HANDOFF_END));
    assert!(dry_stdout.contains("Rust (`Cargo.toml`)"));
    assert!(dry_stdout.contains("Python (`pyproject.toml`)"));
    assert!(dry_stdout.contains("`cargo test`"));
    assert!(dry_stdout.contains("`pytest`"));
    assert!(dry_stdout.contains("`ruff check .`"));
    assert!(dry_stdout.contains("verify --run-tests-mode auto"));
    assert!(dry_stdout.contains("hook run-stop"));
    assert!(dry_stdout.contains("checkpoint"));
    assert!(dry_stdout.contains("4 send-back(s)"));
    assert!(!dry_stdout.contains(SENTINEL_ENV_VALUE));
    assert!(!dry_stdout.contains(SENTINEL_FAILURE));
    assert!(!root.join("AGENTS.md").exists());

    // 2. --write creates AGENTS.md.
    let write1 = run_cli(&["handoff", "--root", root_str, "--write"]);
    assert!(
        write1.status.success(),
        "handoff --write failed: {}",
        String::from_utf8_lossy(&write1.stderr)
    );
    let agents_path = root.join("AGENTS.md");
    assert!(agents_path.exists());
    let first_agents = fs::read_to_string(&agents_path).unwrap();
    assert!(first_agents.contains(HANDOFF_START));
    assert!(first_agents.contains(HANDOFF_END));
    assert!(first_agents.contains("4 send-back(s)"));

    // 3. Wrap managed block in hand-written prose, bump stats, and re-run --write.
    let custom_prefix = "# My Project\n\nKeep this intro line verbatim.\n\n";
    let custom_suffix = "\n\n## Manual Notes\nDo not overwrite me.\n";
    fs::write(
        &agents_path,
        format!("{custom_prefix}{}{custom_suffix}", first_agents.trim_end()),
    )
    .unwrap();

    let mut gate = GateState::load(root).unwrap();
    gate.total_send_backs = 9;
    gate.estimated_tokens_saved = 13500;
    gate.save(root).unwrap();

    let write2 = run_cli(&["handoff", "--root", root_str, "--write"]);
    assert!(
        write2.status.success(),
        "second handoff --write failed: {}",
        String::from_utf8_lossy(&write2.stderr)
    );
    let updated_agents = fs::read_to_string(&agents_path).unwrap();
    assert!(updated_agents.starts_with(custom_prefix));
    assert!(updated_agents.ends_with(custom_suffix));
    assert_eq!(updated_agents.matches(HANDOFF_START).count(), 1);
    assert_eq!(updated_agents.matches(HANDOFF_END).count(), 1);
    assert!(updated_agents.contains("9 send-back(s)"));
    assert!(updated_agents.contains("13500 est. tokens saved"));
    assert!(!updated_agents.contains("4 send-back(s)"));

    // 4. Existing file without markers appends cleanly without losing prose.
    let doc_rel = "docs/handoff.md";
    let doc_path = root.join(doc_rel);
    fs::create_dir_all(doc_path.parent().unwrap()).unwrap();
    fs::write(&doc_path, "# Existing Doc\n\nPreserved paragraph.\n").unwrap();

    let write_doc = run_cli(&["handoff", "--root", root_str, "--write", "--out", doc_rel]);
    assert!(
        write_doc.status.success(),
        "handoff --out docs/handoff.md failed: {}",
        String::from_utf8_lossy(&write_doc.stderr)
    );
    let doc_after = fs::read_to_string(&doc_path).unwrap();
    assert!(doc_after.starts_with("# Existing Doc\n\nPreserved paragraph.\n\n"));
    assert!(doc_after.contains(HANDOFF_START));
    assert!(doc_after.contains(HANDOFF_END));

    // 5. Reject --out ../escape.md (both with and without --write) and protected paths.
    let parent_escape = root.parent().unwrap().join("escape.md");
    let _ = fs::remove_file(&parent_escape);

    let esc_write = run_cli(&[
        "handoff",
        "--root",
        root_str,
        "--write",
        "--out",
        "../escape.md",
    ]);
    assert!(!esc_write.status.success(), "expected ../escape.md to fail");
    assert!(!parent_escape.exists());

    let esc_dry = run_cli(&["handoff", "--root", root_str, "--out", "../escape.md"]);
    assert!(
        !esc_dry.status.success(),
        "expected dry-run ../escape.md to fail"
    );

    let env_write = run_cli(&["handoff", "--root", root_str, "--write", "--out", ".env"]);
    assert!(!env_write.status.success(), "expected protected .env to fail");
    assert_eq!(
        fs::read_to_string(root.join(".env")).unwrap(),
        format!("OPENAI_API_KEY={SENTINEL_ENV_VALUE}\n")
    );
}
