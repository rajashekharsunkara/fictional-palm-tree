"""Build and verify disposable per-file undo-operation binding candidates in /var/tmp.

NEVER modifies shipped crates or creates temporary files inside code-companion-rs/.
All compilation, clippy checks, and cargo tests execute in a /var/tmp copy outside any
ancestor .git repository, using copy-on-write reflinks of target/debug caches.

Modes:
- patched: adds optional `undo_operation_id: Option<String>` on `PersistedFileMutation`
  plus strict per-file matching and structural validation in `task/linux.rs` (keeping
  legacy records without `undo_operation_id` readable yet conservative).
- negative_control: writes `PersistedFileMutation.undo_operation_id` in `checkpoint.rs`
  and `server.rs`, but disables per-file matching and validation in `task/linux.rs`
  (falling back to Round 42 record-level `undo_operations` matching) to prove the test
  harness detects a disabled guard.
- diff: exports the exact unified patch between unmodified `code-companion-rs/crates`
  and the `patched` candidate.
- test: runs `cargo clippy --offline --workspace --all-targets --locked -- -D warnings`
  and `cargo test --workspace --locked --offline --no-fail-fast` in the `/var/tmp`
  patched copy and writes a JSON summary report.
"""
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


def replace_once(text: str, old: str, new: str, label: str = "") -> str:
    count = text.count(old)
    if count != 1:
        raise ValueError(f"Expected 1 occurrence of {label or old[:60]!r}, found {count}")
    return text.replace(old, new)


def patch_file(path: Path, old: str, new: str, label: str = "") -> None:
    path.write_text(replace_once(path.read_text(), old, new, f"{path.name}:{label or old[:40]}"))


NEW_CHECKPOINT_UNIT_TEST = '''
    #[test]
    fn undo_journal_binds_distinct_per_file_undo_operation_ids_for_identical_bytes() {
        let dir = tempdir().unwrap();
        let journal = UndoJournal::new(dir.path()).unwrap();

        // Legacy JSON without `undo_operation_id` stays readable with `None`.
        let legacy_json = r#"{
            "version": 1,
            "next_id": 2,
            "records": [{
                "id": 1,
                "operation_id": "11111111-1111-4111-8111-111111111111",
                "undo_operations": ["22222222-2222-4222-8222-222222222222"],
                "timestamp": "2026-12-30T00:00:00Z",
                "client_id": "default",
                "tool": "write_file",
                "checkpoint_id": "cp0",
                "files": [{
                    "path": "legacy.txt",
                    "before_sha256": "aaa",
                    "after_sha256": "bbb",
                    "undone": true
                }],
                "undone": true
            }]
        }"#;
        fs::write(journal.path(), legacy_json).unwrap();
        let loaded_legacy = journal.read_records().unwrap();
        assert_eq!(loaded_legacy.len(), 1);
        assert_eq!(loaded_legacy[0].files[0].undo_operation_id, None);

        // Two files mutated with identical before/after hashes in one record,
        // reverted by two distinct targeted undo operations.
        let rec = journal
            .append_for_operation(
                Some("33333333-3333-4333-8333-333333333333"),
                "default",
                "run_command",
                "cp1",
                vec![
                    PersistedFileMutation {
                        path: "a.txt".into(),
                        before_sha256: Some("same-before".into()),
                        after_sha256: Some("same-after".into()),
                        undone: false,
                        undo_operation_id: None,
                    },
                    PersistedFileMutation {
                        path: "b.txt".into(),
                        before_sha256: Some("same-before".into()),
                        after_sha256: Some("same-after".into()),
                        undone: false,
                        undo_operation_id: None,
                    },
                ],
            )
            .unwrap();
        let raw_pending = fs::read_to_string(journal.path()).unwrap();
        assert!(!raw_pending.contains("undo_operation_id"));

        assert!(
            journal
                .mark_file_undone_for_operation(
                    rec.id,
                    "a.txt",
                    Some("44444444-4444-4444-8444-444444444444"),
                )
                .unwrap()
        );
        // Re-marking an already undone file must be a no-op and never overwrite its undo_operation_id.
        assert!(
            !journal
                .mark_file_undone_for_operation(
                    rec.id,
                    "a.txt",
                    Some("55555555-5555-4555-8555-555555555555"),
                )
                .unwrap()
        );
        assert!(
            journal
                .mark_file_undone_for_operation(
                    rec.id,
                    "b.txt",
                    Some("55555555-5555-4555-8555-555555555555"),
                )
                .unwrap()
        );

        let records = journal.read_records().unwrap();
        let updated = &records[1];
        assert!(updated.undone);
        assert_eq!(
            updated.undo_operations,
            vec![
                "44444444-4444-4444-8444-444444444444",
                "55555555-5555-4555-8555-555555555555",
            ]
        );
        assert_eq!(
            updated.files[0].undo_operation_id.as_deref(),
            Some("44444444-4444-4444-8444-444444444444")
        );
        assert_eq!(
            updated.files[1].undo_operation_id.as_deref(),
            Some("55555555-5555-4555-8555-555555555555")
        );
    }
'''

NEW_INTEGRATION_TEST = '''
#[cfg(target_os = "linux")]
#[test]
fn per_file_undo_operation_binding_disambiguates_identical_multifile_undos() {
    use cc_storage::{CheckpointManager, PersistedFileMutation, UndoJournal};
    let ws = TempDir::new().unwrap();
    let cfg = TempDir::new().unwrap();
    let first = ws.path().join("a.txt");
    let second = ws.path().join("b.txt");
    for path in [&first, &second] {
        std::fs::write(path, "identical-before\\n").unwrap();
    }

    let checkpoint = CheckpointManager::new(ws.path())
        .unwrap()
        .ensure_pre_edit_checkpoint("before", Some("run_command"))
        .unwrap();
    for path in [&first, &second] {
        std::fs::write(path, "identical-after\\n").unwrap();
    }
    let journal = UndoJournal::new(ws.path()).unwrap();
    journal
        .append(
            "default",
            "run_command",
            &checkpoint.id,
            ["a.txt", "b.txt"]
                .into_iter()
                .map(|path| PersistedFileMutation {
                    path: path.into(),
                    before_sha256: Some(cc_core::sha256_hex("identical-before\\n")),
                    after_sha256: Some(cc_core::sha256_hex("identical-after\\n")),
                    undone: false,
                    undo_operation_id: None,
                })
                .collect(),
        )
        .unwrap();

    let start = Command::new(bin_path())
        .args([
            "task",
            "start",
            "--root",
            ws.path().to_str().unwrap(),
            "--file",
            "a.txt",
        ])
        .env("CODE_COMPANION_CONFIG_DIR", cfg.path())
        .output()
        .unwrap();
    assert!(start.status.success(), "{}", String::from_utf8_lossy(&start.stderr));
    let task_id = serde_json::from_slice::<Value>(&start.stdout).unwrap()["task"]
        .as_str()
        .unwrap()
        .to_string();

    {
        let mut client =
            StdioMcpClient::spawn(ws.path(), cfg.path(), &["--observe-task", &task_id], &[]);
        let (msg1, err1) = client.call_tool("undo_last_edit", json!({"file_path": "a.txt"}));
        assert!(!err1, "{msg1}");
        let (msg2, err2) = client.call_tool("undo_last_edit", json!({"file_path": "b.txt"}));
        assert!(!err2, "{msg2}");
    }

    let read_status = || -> Value {
        let out = Command::new(bin_path())
            .args(["task", "status", &task_id, "--root", ws.path().to_str().unwrap()])
            .env("CODE_COMPANION_CONFIG_DIR", cfg.path())
            .output()
            .unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        serde_json::from_slice(&out.stdout).unwrap()
    };

    let clean = read_status();
    let calls = clean["calls"].as_array().unwrap();
    assert_eq!(calls.len(), 2);
    let op_u1 = calls[0]["operation"]["id"].as_str().unwrap().to_string();
    let op_u2 = calls[1]["operation"]["id"].as_str().unwrap().to_string();
    assert_ne!(op_u1, op_u2);
    assert_eq!(calls[0]["completion"], "completed", "{clean}");
    assert_eq!(calls[1]["completion"], "completed", "{clean}");
    assert!(calls[0].get("journal_conflict").is_none());
    assert!(calls[1].get("journal_conflict").is_none());

    let records = journal.read_records().unwrap();
    assert_eq!(records[0].files[0].undo_operation_id.as_deref(), Some(op_u1.as_str()));
    assert_eq!(records[0].files[1].undo_operation_id.as_deref(), Some(op_u2.as_str()));

    let journal_path = ws.path().join(".code-companion/undo_journal.json");
    let baseline_bytes = std::fs::read(&journal_path).unwrap();

    // 1. Swapping per-file undo_operation_id must downgrade both undo calls.
    let mut swapped: Value = serde_json::from_slice(&baseline_bytes).unwrap();
    swapped["records"][0]["files"][0]["undo_operation_id"] = json!(op_u2);
    swapped["records"][0]["files"][1]["undo_operation_id"] = json!(op_u1);
    std::fs::write(&journal_path, serde_json::to_vec(&swapped).unwrap()).unwrap();
    let swapped_status = read_status();
    assert_eq!(swapped_status["calls"][0]["completion"], "unknown");
    assert_eq!(swapped_status["calls"][0]["journal_conflict"], true);
    assert_eq!(swapped_status["calls"][1]["completion"], "unknown");
    assert_eq!(swapped_status["calls"][1]["journal_conflict"], true);

    // 2. Legacy record with per-file undo_operation_id omitted remains readable yet conservative.
    let mut legacy: Value = serde_json::from_slice(&baseline_bytes).unwrap();
    for f in legacy["records"][0]["files"].as_array_mut().unwrap() {
        f.as_object_mut().unwrap().remove("undo_operation_id");
    }
    std::fs::write(&journal_path, serde_json::to_vec(&legacy).unwrap()).unwrap();
    let legacy_status = read_status();
    assert_eq!(legacy_status["calls"][0]["completion"], "unknown");
    assert_eq!(legacy_status["calls"][0]["journal_conflict"], true);
    assert_eq!(legacy_status["calls"][1]["completion"], "unknown");
    assert_eq!(legacy_status["calls"][1]["journal_conflict"], true);

    // 3. Assigning both files to op_u1 while keeping op_u2 in undo_operations fails pigeonhole check.
    let mut collapsed: Value = serde_json::from_slice(&baseline_bytes).unwrap();
    collapsed["records"][0]["files"][1]["undo_operation_id"] = json!(op_u1);
    std::fs::write(&journal_path, serde_json::to_vec(&collapsed).unwrap()).unwrap();
    let collapsed_status = read_status();
    assert_eq!(collapsed_status["calls"][0]["completion"], "unknown");
    assert_eq!(collapsed_status["calls"][0]["journal_conflict"], true);
    assert_eq!(collapsed_status["calls"][1]["completion"], "unknown");
    assert_eq!(collapsed_status["calls"][1]["journal_conflict"], true);

    // Restore clean journal and verify read-only status returns completed again.
    std::fs::write(&journal_path, &baseline_bytes).unwrap();
    let restored = read_status();
    assert_eq!(restored["calls"][0]["completion"], "completed");
    assert_eq!(restored["calls"][1]["completion"], "completed");
}
'''


def apply_patch(crates_dir: Path, mode: str) -> None:
    if mode not in ("patched", "negative_control"):
        raise ValueError(f"Unsupported mode: {mode}")

    # 1. crates/cc-storage/src/checkpoint.rs
    cp = crates_dir / "cc-storage/src/checkpoint.rs"
    patch_file(
        cp,
        """pub struct PersistedFileMutation {
    pub path: String,
    pub before_sha256: Option<String>,
    pub after_sha256: Option<String>,
    #[serde(default)]
    pub undone: bool,
}""",
        """pub struct PersistedFileMutation {
    pub path: String,
    pub before_sha256: Option<String>,
    pub after_sha256: Option<String>,
    #[serde(default)]
    pub undone: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub undo_operation_id: Option<String>,
}""",
        "PersistedFileMutation struct",
    )

    patch_file(
        cp,
        """            for f in &mut record.files {
                if !f.undone && normalize_journal_rel_path(&f.path) == target {
                    f.undone = true;
                    changed = true;
                }
            }""",
        """            for f in &mut record.files {
                if !f.undone && normalize_journal_rel_path(&f.path) == target {
                    f.undone = true;
                    f.undo_operation_id = operation_id.map(ToOwned::to_owned);
                    changed = true;
                }
            }""",
        "mark_file_undone_for_operation",
    )

    patch_file(
        cp,
        """            if let Some(file) = record
                .files
                .iter_mut()
                .rev()
                .find(|f| !f.undone && normalize_journal_rel_path(&f.path) == target)
            {
                file.undone = true;
                record.undone = record.files.iter().all(|f| f.undone);""",
        """            if let Some(file) = record
                .files
                .iter_mut()
                .rev()
                .find(|f| !f.undone && normalize_journal_rel_path(&f.path) == target)
            {
                file.undone = true;
                file.undo_operation_id = operation_id.map(ToOwned::to_owned);
                record.undone = record.files.iter().all(|f| f.undone);""",
        "mark_latest_file_undone_for_operation",
    )

    # Update all test literals of PersistedFileMutation in checkpoint.rs
    cp_text = cp.read_text()
    lit_replacements = [
        (
            """            let mutation = PersistedFileMutation {
                path: name.into(),
                before_sha256: before.map(|s| crate::sha256_hex(s.as_bytes())),
                after_sha256: Some(crate::sha256_hex(b"current")),
                undone: false,
            };""",
            """            let mutation = PersistedFileMutation {
                path: name.into(),
                before_sha256: before.map(|s| crate::sha256_hex(s.as_bytes())),
                after_sha256: Some(crate::sha256_hex(b"current")),
                undone: false,
                undo_operation_id: None,
            };""",
        ),
        (
            """                vec![PersistedFileMutation {
                    path: "./src\\\\a.py".into(),
                    before_sha256: Some("aaa1".into()),
                    after_sha256: Some("aaa2".into()),
                    undone: false,
                }],""",
            """                vec![PersistedFileMutation {
                    path: "./src\\\\a.py".into(),
                    before_sha256: Some("aaa1".into()),
                    after_sha256: Some("aaa2".into()),
                    undone: false,
                    undo_operation_id: None,
                }],""",
        ),
        (
            """                    PersistedFileMutation {
                        path: "src/b.py".into(),
                        before_sha256: Some("bbb1".into()),
                        after_sha256: Some("bbb2".into()),
                        undone: false,
                    },
                    PersistedFileMutation {
                        path: "src/c.py".into(),
                        before_sha256: None,
                        after_sha256: Some("ccc1".into()),
                        undone: false,
                    },""",
            """                    PersistedFileMutation {
                        path: "src/b.py".into(),
                        before_sha256: Some("bbb1".into()),
                        after_sha256: Some("bbb2".into()),
                        undone: false,
                        undo_operation_id: None,
                    },
                    PersistedFileMutation {
                        path: "src/c.py".into(),
                        before_sha256: None,
                        after_sha256: Some("ccc1".into()),
                        undone: false,
                        undo_operation_id: None,
                    },""",
        ),
        (
            """                vec![PersistedFileMutation {
                    path: "a.txt".into(),
                    before_sha256: Some("b1".into()),
                    after_sha256: Some("a1".into()),
                    undone: false,
                }],""",
            """                vec![PersistedFileMutation {
                    path: "a.txt".into(),
                    before_sha256: Some("b1".into()),
                    after_sha256: Some("a1".into()),
                    undone: false,
                    undo_operation_id: None,
                }],""",
        ),
        (
            """                vec![PersistedFileMutation {
                    path: "a.txt".into(),
                    before_sha256: Some("a1".into()),
                    after_sha256: Some("a2".into()),
                    undone: false,
                }],""",
            """                vec![PersistedFileMutation {
                    path: "a.txt".into(),
                    before_sha256: Some("a1".into()),
                    after_sha256: Some("a2".into()),
                    undone: false,
                    undo_operation_id: None,
                }],""",
        ),
    ]
    for old, new in lit_replacements:
        cp_text = replace_once(cp_text, old, new, "checkpoint test literal")

    cp_text = replace_once(
        cp_text,
        """        assert_eq!(records[1].undo_operations, vec!["op-undo-1"]);
    }
}""",
        """        assert_eq!(records[1].undo_operations, vec!["op-undo-1"]);
        assert_eq!(
            records[1].files[0].undo_operation_id.as_deref(),
            Some("op-undo-1")
        );
    }
""" + NEW_CHECKPOINT_UNIT_TEST + "\n}",
        "checkpoint new unit test",
    )
    cp.write_text(cp_text)

    # 2. crates/cc-cli/src/server.rs
    server = crates_dir / "cc-cli/src/server.rs"
    patch_file(
        server,
        """            .map(|fw| PersistedFileMutation {
                path: fw.path.replace('\\\\', "/"),
                before_sha256: fw.before_sha256.clone(),
                after_sha256: fw.after_sha256.clone(),
                undone: false,
            })""",
        """            .map(|fw| PersistedFileMutation {
                path: fw.path.replace('\\\\', "/"),
                before_sha256: fw.before_sha256.clone(),
                after_sha256: fw.after_sha256.clone(),
                undone: false,
                undo_operation_id: None,
            })""",
        "record_undo_journal_for",
    )

    # 3. crates/cc-cli/tests/integration_tests.rs
    it = crates_dir / "cc-cli/tests/integration_tests.rs"
    patch_file(
        it,
        """                .map(|path| PersistedFileMutation {
                    path: path.into(),
                    before_sha256: Some(cc_core::sha256_hex("original")),
                    after_sha256: Some(cc_core::sha256_hex("changed")),
                    undone: false,
                })""",
        """                .map(|path| PersistedFileMutation {
                    path: path.into(),
                    before_sha256: Some(cc_core::sha256_hex("original")),
                    after_sha256: Some(cc_core::sha256_hex("changed")),
                    undone: false,
                    undo_operation_id: None,
                })""",
        "integration_tests literal",
    )
    if mode == "patched":
        patch_file(
            it,
            """    assert_eq!(
        records[1].undo_operations,
        vec![op_ids[3].clone()],
        "missing second undo operation binding"
    );""",
            """    assert_eq!(
        records[0].files[0].undo_operation_id.as_deref(),
        Some(op_ids[1].as_str()),
        "missing per-file first undo operation binding"
    );
    assert_eq!(
        records[1].undo_operations,
        vec![op_ids[3].clone()],
        "missing second undo operation binding"
    );
    assert_eq!(
        records[1].files[0].undo_operation_id.as_deref(),
        Some(op_ids[3].as_str()),
        "missing per-file second undo operation binding"
    );""",
            "integration_tests per-file check",
        )
        it.write_text(it.read_text() + NEW_INTEGRATION_TEST)

    # 4. crates/cc-cli/src/task/linux.rs (strict per-file matching; skipped in negative_control)
    if mode == "patched":
        linux = crates_dir / "cc-cli/src/task/linux.rs"
        patch_file(
            linux,
            """        // One operation can mark several files in one record, never two
        // records. Legacy records can coexist with individually bound calls.
        for id in rec.operation_id.iter().chain(&rec.undo_operations) {
            if !seen_ops.insert(id)
                || !Uuid::parse_str(id).is_ok_and(|uuid| uuid.to_string() == *id)
            {
                return JournalObservation::Damaged;
            }
        }
    }""",
            """        // One operation can mark several files in one record, never two
        // records. Legacy records can coexist with individually bound calls.
        for id in rec.operation_id.iter().chain(&rec.undo_operations) {
            if !seen_ops.insert(id)
                || !Uuid::parse_str(id).is_ok_and(|uuid| uuid.to_string() == *id)
            {
                return JournalObservation::Damaged;
            }
        }
        let mut bound_undo_ops = HashSet::new();
        let mut unbound_undone_files = 0usize;
        for file in &rec.files {
            if let Some(undo_id) = file.undo_operation_id.as_deref() {
                if !file.undone
                    || !Uuid::parse_str(undo_id).is_ok_and(|uuid| uuid.to_string() == undo_id)
                    || !rec.undo_operations.iter().any(|op| op == undo_id)
                {
                    return JournalObservation::Damaged;
                }
                bound_undo_ops.insert(undo_id);
            } else if file.undone {
                unbound_undone_files += 1;
            }
        }
        let unbound_undo_ops = rec.undo_operations.len().saturating_sub(bound_undo_ops.len());
        if unbound_undo_ops > unbound_undone_files {
            return JournalObservation::Damaged;
        }
    }""",
            "journal() per-file validation",
        )
        patch_file(
            linux,
            """    if let Some(rec) = records.iter().find(|r| r.undo_operations.contains(op_id)) {
        if row.tool != "undo_last_edit" || row.files_written.is_empty() {
            return true;
        }
        // A single matching path cannot corroborate a multi-file restore.
        let reversed: HashSet<_> = rec
            .files
            .iter()
            .filter(|f| f.undone)
            .map(|f| {
                (
                    norm_rel(&f.path),
                    f.after_sha256.as_deref(),
                    f.before_sha256.as_deref(),
                )
            })
            .collect();
        return row.files_written.iter().any(|w| {
            !reversed.contains(&(
                norm_rel(&w.path),
                w.before_sha256.as_deref(),
                w.after_sha256.as_deref(),
            ))
        });
    }""",
            """    if let Some(rec) = records.iter().find(|r| r.undo_operations.contains(op_id)) {
        if row.tool != "undo_last_edit" || row.files_written.is_empty() {
            return true;
        }
        // Require strict per-file undo_operation_id binding. Legacy records
        // without per-file bindings stay readable, but cannot establish which
        // undo operation reverted which file.
        let mut ledger_files: Vec<_> = row
            .files_written
            .iter()
            .map(|w| {
                (
                    norm_rel(&w.path),
                    w.before_sha256.as_deref(),
                    w.after_sha256.as_deref(),
                )
            })
            .collect();
        let mut bound_files: Vec<_> = rec
            .files
            .iter()
            .filter(|f| f.undone && f.undo_operation_id.as_deref() == Some(op_id.as_str()))
            .map(|f| {
                (
                    norm_rel(&f.path),
                    f.after_sha256.as_deref(),
                    f.before_sha256.as_deref(),
                )
            })
            .collect();
        ledger_files.sort();
        bound_files.sort();
        return bound_files.is_empty() || ledger_files != bound_files;
    }""",
            "journal_conflicts() per-file matching",
        )


def stage_workspace(temp_root: Path, mode: str, test_tmpdir: Path | None = None) -> tuple[Path, dict]:
    # Mirror `<repo>/code-companion-rs/` layout (without `.git`) so tests like
    # `round19_runtime::task6_and_task7_action_yml_and_release_yml_gates` resolve `repo_root()`.
    work = temp_root / "code-companion-rs"
    work.mkdir(parents=True)
    for fname in ("Cargo.toml", "Cargo.lock", "action.yml"):
        src_file = RUST_ROOT / fname
        if src_file.is_file():
            shutil.copy2(src_file, work / fname)
    for rel_wf in (
        Path(".github/workflows/release.yml"),
        Path("code-companion-rs/.github/workflows/release.yml"),
    ):
        src_wf = REPO / rel_wf
        if src_wf.is_file():
            dst_wf = temp_root / rel_wf
            dst_wf.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src_wf, dst_wf)
    shutil.copytree(RUST_ROOT / "crates", work / "crates")
    apply_patch(work / "crates", mode)
    target = work / "target/debug"
    target.mkdir(parents=True)
    for folder in ("deps", "build", ".fingerprint"):
        subprocess.run(
            ["cp", "-a", "--reflink=auto", str(RUST_ROOT / "target/debug" / folder), str(target / folder)],
            check=True,
        )
    # Touch only the modified source files so cargo rebuilds them incrementally.
    for rel in (
        "cc-storage/src/checkpoint.rs",
        "cc-cli/src/server.rs",
        "cc-cli/src/task/linux.rs",
        "cc-cli/tests/integration_tests.rs",
    ):
        (work / "crates" / rel).touch()
    env = dict(os.environ)
    env["CARGO_TARGET_DIR"] = str(work / "target")
    env["CC"] = "/usr/bin/gcc"
    env["CXX"] = "/usr/bin/g++"
    env["TMPDIR"] = str(test_tmpdir) if test_tmpdir is not None else "/var/tmp"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return work, env


def compile_candidate(mode: str, output: Path) -> str:
    with tempfile.TemporaryDirectory(prefix=f"undo-bind-{mode}-", dir="/var/tmp") as temp:
        work, env = stage_workspace(Path(temp), mode)
        subprocess.run(
            ["cargo", "build", "--locked", "--offline", "-p", "cc-cli"],
            cwd=work,
            env=env,
            check=True,
        )
        output.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(work / "target/debug/code-companion", output)
        return hashlib.sha256(output.read_bytes()).hexdigest()


def export_diff(output: Path) -> str:
    with tempfile.TemporaryDirectory(prefix="undo-bind-diff-", dir="/var/tmp") as temp:
        work = Path(temp)
        shutil.copytree(RUST_ROOT / "crates", work / "crates")
        apply_patch(work / "crates", "patched")
        chunks = []
        for rel in (
            "cc-storage/src/checkpoint.rs",
            "cc-cli/src/server.rs",
            "cc-cli/src/task/linux.rs",
            "cc-cli/tests/integration_tests.rs",
        ):
            orig = (RUST_ROOT / "crates" / rel).read_text().splitlines(keepends=True)
            patched = (work / "crates" / rel).read_text().splitlines(keepends=True)
            diff = list(
                difflib.unified_diff(
                    orig,
                    patched,
                    fromfile=f"a/code-companion-rs/crates/{rel}",
                    tofile=f"b/code-companion-rs/crates/{rel}",
                )
            )
            chunks.extend(diff)
        text = "".join(chunks)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(text)
        return hashlib.sha256(text.encode()).hexdigest()


def run_rust_suite(output: Path) -> dict:
    with (
        tempfile.TemporaryDirectory(prefix="undo-bind-test-", dir="/var/tmp") as temp,
        tempfile.TemporaryDirectory(prefix="undo-bind-tmp-", dir="/tmp") as test_tmp,
    ):
        Path(test_tmp).chmod(0o700)
        work, env = stage_workspace(Path(temp), "patched", test_tmpdir=Path(test_tmp))
        clippy = subprocess.run(
            [
                "cargo",
                "clippy",
                "--offline",
                "--workspace",
                "--all-targets",
                "--locked",
                "--",
                "-D",
                "warnings",
            ],
            cwd=work,
            env=env,
            capture_output=True,
            text=True,
        )
        tests = subprocess.run(
            ["cargo", "test", "--workspace", "--locked", "--offline", "--no-fail-fast"],
            cwd=work,
            env=env,
            capture_output=True,
            text=True,
        )
        summary_re = re.compile(
            r"test result: (\w+)\. (\d+) passed; (\d+) failed; (\d+) ignored; (\d+) measured; (\d+) filtered out"
        )
        failed_lines = [line for line in tests.stdout.splitlines() if line.endswith("... FAILED")]
        groups = []
        total_passed = total_failed = total_ignored = 0
        for line in tests.stdout.splitlines():
            m = summary_re.search(line)
            if m:
                status, p, f, i, meas, filt = m.groups()
                p, f, i = int(p), int(f), int(i)
                total_passed += p
                total_failed += f
                total_ignored += i
                groups.append(
                    {
                        "status": status,
                        "passed": p,
                        "failed": f,
                        "ignored": i,
                        "measured": int(meas),
                        "filtered_out": int(filt),
                    }
                )
        new_tests_seen = [
            name
            for name in (
                "undo_journal_binds_distinct_per_file_undo_operation_ids_for_identical_bytes",
                "per_file_undo_operation_binding_disambiguates_identical_multifile_undos",
            )
            if f"test {name} ... ok" in tests.stdout or f"::{name} ... ok" in tests.stdout
        ]
        report = {
            "clippy_exit": clippy.returncode,
            "clippy_warnings_denied": clippy.returncode == 0,
            "test_exit": tests.returncode,
            "total_passed": total_passed,
            "total_failed": total_failed,
            "total_ignored": total_ignored,
            "test_groups": len(groups),
            "new_tests_passed": new_tests_seen,
            "failed_tests": failed_lines,
            "groups": groups,
            "clippy_stderr_tail": clippy.stderr.splitlines()[-15:],
            "test_stderr_tail": tests.stderr.splitlines()[-15:],
        }
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(report, indent=2) + "\n")
        if clippy.returncode != 0:
            raise AssertionError(f"clippy failed (exit {clippy.returncode}):\n{clippy.stderr[-2000:]}")
        if tests.returncode != 0 or total_failed != 0:
            raise AssertionError(
                f"cargo test failed (exit {tests.returncode}, failed={total_failed}, names={failed_lines}):\n"
                f"{tests.stdout[-2000:]}\n{tests.stderr[-1000:]}"
            )
        return report


def main() -> None:
    cmd = sys.argv[1]
    out = Path(sys.argv[2]).resolve()
    if cmd in ("patched", "negative_control"):
        digest = compile_candidate(cmd, out)
        print(json.dumps({"mode": cmd, "output": str(out), "sha256": digest}, indent=2))
    elif cmd == "diff":
        digest = export_diff(out)
        print(json.dumps({"mode": "diff", "output": str(out), "sha256": digest}, indent=2))
    elif cmd == "test":
        report = run_rust_suite(out)
        print(json.dumps(report, indent=2))
    else:
        raise SystemExit(f"Usage: {sys.argv[0]} <patched|negative_control|diff|test> <output_path>")


if __name__ == "__main__":
    main()
