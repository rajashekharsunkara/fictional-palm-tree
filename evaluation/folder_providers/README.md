# Stage 1 State-Provider & Plain-Folder Coverage Evaluation

**Use these experiments only on disposable Linux fixtures outside Git (`/var/tmp`).** This suite exercises the Stage 1 state-provider and plain-folder coverage exit criteria from [`PRODUCT_PLAN.md`](../../PRODUCT_PLAN.md) §5.3 (lines 496, 521–535) and §7 (line 618) against the unmodified Round 42 release binary (`code-companion-rs/target/release/code-companion`, SHA-256 `0938089008290510f9462f4ece4bb5f2acdbbb815bf7ca9501bc2bc8ec4611b4`). Stage 1 remains open; no stage promotion, authority, automatic replay, or learning follows from these runs.

## Environment & Inputs Under Test

- **Executable:** `code-companion 0.1.0` at `code-companion-rs/target/release/code-companion` (`0938089008290510f9462f4ece4bb5f2acdbbb815bf7ca9501bc2bc8ec4611b4`)
- **Sources & binary inventory:** [evidence/sources.sha256](evidence/sources.sha256) (75 entries: workspace `Cargo.toml`/`Cargo.lock`, all recursive `code-companion-rs/crates/**/*.{rs,Cargo.toml,Cargo.lock}` including `task/linux/link.rs` and `trial/linux/{goal,source,versions}.rs`, plus `target/release/code-companion`)
- **Host:** local Linux (`Fedora Linux 45`, kernel `7.3.10-300.fc45.x86_64`), Python `3.15.3`, Git `2.56.1`, `rustc`/`cargo` `1.94.1`, `bubblewrap` `0.13.1`, `pytest` `9.2.0`
- **Isolation:** every case uses a fresh `/var/tmp/cc-fp-*` directory verified to have zero ancestor `.git` markers, isolated `HOME` and `CODE_COMPANION_CONFIG_DIR`, scrubbed Git config env, and automatic cleanup on exit. All cases execute individually (never fail-fast). Both Python `ThreadPoolExecutor` and Rust `TOKIO_WORKER_THREADS` are driven by `TRIAL_TEST_WORKERS` (`1` and `4`).

## Summary of Results

| Suite | Scope | `w=1` | `w=4` | `w=1 == w=4` | Evidence |
|---|---|---:|---:|:---:|---|
| [plain_folder.py](plain_folder.py) | Non-Git ZIP-like folder with pre-existing dirty edits, no `.git` init, `task`/`trial`/`link`/MCP undo/shadow-git checkpoints/`verify`/hooks, unborn-Git baseline refusal | **10/10** | **10/10** | Yes | [plain_folder-1.json](evidence/plain_folder-1.json), [plain_folder-4.json](evidence/plain_folder-4.json) |
| [dirty_git.py](dirty_git.py) | Full 5 × 5 matrix: `staged`, `unstaged`, `untracked`, `nested_git` (`sub/.git`), `excluded_paths` (`dist/`, `build/`, `*.pyc`) × `task start`, `trial create`, `task link`, `undo_last_edit`, `verify` | **25/25** | **25/25** | Yes | [dirty_git-1.json](evidence/dirty_git-1.json), [dirty_git-4.json](evidence/dirty_git-4.json) |
| [rollover_snapshots.py](rollover_snapshots.py) | Journal rollover (> `MAX_UNDO_JOURNAL_RECORDS = 500` in ordinary workspace & trial) + missing/corrupted `checkpoints.git` dir, loose blobs, commits, and `checkpoints.index` | **10/10** | **10/10** | Yes | [rollover_snapshots-1.json](evidence/rollover_snapshots-1.json), [rollover_snapshots-4.json](evidence/rollover_snapshots-4.json) |
| [controls.py](controls.py) | 5 isolated disabled-guard builds compiled in `/var/tmp` (15 targeted checks fail on faulty builds, pass 15/15 on restored release binary) | — | **5/5** (`15/15`) | — | [controls.json](evidence/controls.json) |

Total release checks executed: **45/45** distinct cases passing identically at `TRIAL_TEST_WORKERS=1` and `TRIAL_TEST_WORKERS=4` (90 case executions), backed by **5/5** isolated negative controls (15 disabled-guard failures vs. 15 restored passes).

## Verified Safety & Honesty Properties

1. **Plain copied folders (`pf_01`–`pf_10`):**
   - `task start`, `trial create`, `task link`, MCP edits/undo, and shadow-git CLI checkpoints (`checkpoint create/list/diff/restore`) all operate without creating `<project>/.git`.
   - `trial create` records `source.git = "no_root_git"` with `staged = null`, `unstaged = null`, `index_object = null`, `head_object = null`, leaving the original folder completely untouched.
   - Pre-existing dirty edits present before first observation are preserved by both in-session and post-restart MCP undo; unedited pre-existing files (`notes.txt`) are refused (`no AI edit is recorded`); untargeted undo refuses once AI edits are undone; `get_git_diff` honestly reports `Notice: Not a git repository.`
   - `verify` (static and `--run-tests`) and `hook run-stop` fail closed (`exit 1`) on non-Git folders rather than falsely returning `passed: true` or `AllowClean`; `hook session-start` reports no Git repository without writing a fake baseline; unborn-Git repos with modified tests fail with `original_tests_incomplete` rather than falsely passing (`pf_10`).
2. **Dirty Git workspaces (`dg_*`, 5 × 5 matrix):**
   - **Staged vs. unstaged vs. untracked:** `trial create` distinguishes `indexed` + `staged=true, unstaged=false` (staged), `staged=false, unstaged=true` (unstaged), `staged=true, unstaged=true` (both), and `not_indexed` + `staged=false, unstaged=null` (untracked). `task link` invalidates to `unresolved` on index-only transitions (`git reset HEAD` or `git add`) even when working-tree bytes are identical. Post-restart `undo_last_edit` restores exact pre-edit staged/unstaged/untracked bytes without reverting to `HEAD` or altering `.git/index`, deletes confirmed AI-created untracked files, and refuses unedited human untracked files. `verify --run-tests` catches staged and unstaged test tampering against `HEAD`, flags untracked leftovers (`breakpoint()`), and omits `.env` secrets.
   - **Nested Git repositories (`sub/.git`, `dist/sub/.git`):** `task start` and `trial create` refuse paths crossing nested `.git` boundaries; planting `dist/nest/.git` invalidates an existing `task link` to `unresolved`; MCP blocks writes to `sub/.git/config`; post-restart `undo_last_edit` refuses paths inside `sub/`; CLI `checkpoint restore` leaves `sub/` and `sub/.git` untouched; outer `verify` blocks hostile `sub/.git/config` `core.fsmonitor`.
   - **Checkpoint-excluded paths (`dist/`, `build/`, `*.pyc`):** `task start` and `trial create` explicitly capture `dist/` and `build/` deliverables in isolated trial workspaces (with working restart undo) while refusing `*.pyc` trial targets and binary NUL-containing `.pyc` task baselines. Ordinary post-restart `undo_last_edit` refuses pre-existing and newly created `dist/`, `build/`, and `*.pyc` paths rather than deleting live files; batch command undo restores tracked code while preserving generated `.pyc` caches.
3. **Rollover & unavailable/corrupted checkpoints (`rs_01`–`rs_10`):**
   - After 505 ordinary edits (> `MAX_UNDO_JOURNAL_RECORDS = 500`), `undo_journal.json` retains 500 records (`id 6..505`), `task status` conservatively marks the aged-out edit #1 `completion: "unknown"` with `journal_conflict: true` while keeping edit #505 `completion: "completed"`, and both same-session and post-restart `undo_last_edit` refuse the aged-out file without overwriting live work.
   - In a plain-folder trial (`rs_03`), 501 write/undo cycles roll over `work/.code-companion/undo_journal.json` while `task.json` retains all 1002 operations (`history: "observed"`, `ledger: "matched"`).
   - Deleting `checkpoints.git`, deleting/corrupting loose blob objects, corrupting commit objects, or corrupting `checkpoints.index` causes targeted and untargeted `undo_last_edit` and CLI `checkpoint restore` to fail safely without modifying live files or marking journal records undone.
   - Attempting MCP `write_file` when pre-edit checkpointing is broken returns an error (`undo history could not be confirmed`) and records `completion: "partial"` (never `"completed"`) in `task status` (`rs_09`). In a trial, broken checkpoints block `write_file` before any file mutation (`rs_10`).
4. **Isolated negative controls (`controls.py`, 5/5):**
   - `ctrl_01_plain_folder_false_verify`: disabling non-Git refusal in `cc-verify/src/diff.rs` caused `pf_07`, `pf_08`, and `pf_09` to fail (faulty build falsely reported `passed: true` / `Verification passed`).
   - `ctrl_02_staged_unstaged_blind_source`: conflating `staged`/`unstaged` in `trial/linux/source.rs` caused `dg_staged_trial_create`, `dg_staged_task_link`, `dg_unstaged_trial_create`, and `dg_unstaged_task_link` to fail.
   - `ctrl_03_nested_git_boundary_disabled`: disabling `reject_repo` and `is_protected_nested_git_path` caused `dg_nested_git_{task_start,trial_create,task_link,undo_last_edit}` to fail.
   - `ctrl_04_excluded_preimage_guard_disabled`: disabling pre-edit checkpoint agreement and `EXCLUDED_DIR_NAMES` guard caused `dg_excluded_undo_last_edit` to fail by silently deleting pre-existing `dist/bundle.js`.
   - `ctrl_05_rollover_and_snapshot_guards_disabled`: disabling `journal_conflicts` fallback, `finish_edit_for` journal-failure escalation, and trial pre-write capture guard caused `rs_01`, `rs_09`, and `rs_10` to fail.

## Reproduced Gaps & Remaining Limitations

These gaps were directly reproduced on the Round 42 release binary (live bytes remained safe in all cases, but reporting or coverage falls short of full §5.3 expectations):

1. **Mixed rollover same-file undo message (`rs_02`):** When a file (`mixed.txt`) has an earlier edit (#1) rolled off `undo_journal.json` and a later edit (#502) still present and already undone, calling `undo_last_edit("mixed.txt")` a second time preserves live bytes (`mixed v1`) safely **but returns `isError: false` with `"Nothing to undo for 'mixed.txt': all recorded AI edits have already been undone."`** (`cc-cli/src/server.rs` checks `has_any_record_for_file` without distinguishing rollover truncation in `activity.jsonl`).
2. **Checkpoint readability not audited by `task status` or deleted-dir `doctor` (`rs_04`):** Deleting `.code-companion/checkpoints.git` safely causes `undo_last_edit` to fail (`completion: "unknown"`), **but `task status` does not check whether `checkpoints.git` objects referenced by prior completed edits remain readable** (`PRODUCT_PLAN.md` §5.3 lines 495, 527), and `code-companion doctor` exits `0` (`0 stored`) when `checkpoints.git` is removed outright even though `undo_journal.json` still holds pending records pointing to deleted checkpoints (by contrast, a corrupted commit object in `rs_07` does fail `doctor` with exit `1`).
3. **No non-Git `verify` comparison provider yet (`pf_07`, `pf_08`, `pf_09`):** Plain folders fail closed cleanly (no false pass, no `.git` initialization), but `cc-verify` still requires Git for diff collection and original-test retrieval (`PRODUCT_PLAN.md` §5.3 lines 528, 531); plain-folder verification remains unavailable/unverified rather than supported against a non-Git snapshot.
4. **No nested-repo/submodule boundary metadata in `verify` (`dg_nested_git_verify`):** Outer `verify` blocks hostile nested `sub/.git/config` hooks/fsmonitor and scopes diffs to the outer repository, but `VerificationReport` emits no submodule/nested-repo boundary or omitted-subtree coverage record (`PRODUCT_PLAN.md` §5.3 line 525).
5. **Baseline test staging omits tracked `dist/` and `build/` (`dg_excluded_verify`):** `copy_dir_filtered` (`cc-verify/src/checks.rs`) unconditionally skips `dist/` and `build/` when staging `orig_verify_*`, so tests that read Git-tracked `dist/bundle.js` fail during original-baseline reruns (`copy_dir_filtered_omits_dist_in_baseline_rerun: true`). Separately, `run_command` digest diffing (`DEFAULT_EXCLUDED_DIRS`) excludes `dist/` and `build/`.
6. **Platform & scope boundaries:** Results cover local Linux only (x86-64, Bubblewrap, Btrfs `/var/tmp`). macOS Seatbelt, Windows native refusal, remote CI, concurrent independent-writer saves (still 9/29 open separately), and independent human confirmation are out of scope here.

## Reproduce

Run from the repository root with Linux, working Bubblewrap, Git, `pytest`, `gcc`/`g++`, and Cargo's offline cache (do not build inside `code-companion-rs/`; `controls.py` builds exclusively inside disposable `/var/tmp` copies):

```bash
set -e
d=evaluation/folder_providers
sha256sum --quiet -c "$d/evidence/sources.sha256"

# 1. Isolated negative controls in /var/tmp (disabled-guard builds vs. restored release binary)
TRIAL_TEST_WORKERS=4 python3 -B "$d/controls.py"

# 2. Full release suites at 1 and 4 workers (all 45 cases executed individually)
for w in 1 4; do
  for suite in plain_folder dirty_git rollover_snapshots; do
    TRIAL_TEST_WORKERS=$w python3 -B "$d/${suite}.py"
  done
done

# 3. Verify evaluation manifest
(cd "$d" && sha256sum --quiet -c SHA256SUMS)
```
