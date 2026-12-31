# Stage 1 Provider, Rollover & Snapshot Fixes Evaluation

**Use these experiments only on disposable Linux fixtures outside Git (`/var/tmp`).** This suite implements and verifies fixes in a disposable `/var/tmp` candidate build ([evidence/provider_fixes.patch](evidence/provider_fixes.patch)) for all five Stage 1 state-provider, journal-rollover, and snapshot gaps reproduced against the unmodified Round 42 release binary in [`evaluation/folder_providers/`](../folder_providers/README.md) (`PRODUCT_PLAN.md` §5.3 lines 495–496, 525–531).

**Stage 1 remains open. Nothing in `code-companion-rs/` is modified or shipped while Round 49 is active.** No stage promotion, authority, automatic replay, or learning follows from these runs.

## Environment & Inputs Under Test

- **Baseline release binary (unmodified Round 42):** `code-companion 0.1.0` at `code-companion-rs/target/release/code-companion` (`0938089008290510f9462f4ece4bb5f2acdbbb815bf7ca9501bc2bc8ec4611b4`)
- **Sources & binary inventory:** [evidence/sources.sha256](evidence/sources.sha256) (75 recursive entries: workspace `Cargo.toml`/`Cargo.lock`, all `code-companion-rs/crates/**/*.{rs,Cargo.toml,Cargo.lock}` including `task/linux/link.rs` and `trial/linux/{goal,source,versions}.rs`, plus `target/release/code-companion`)
- **Unified candidate patch:** [evidence/provider_fixes.patch](evidence/provider_fixes.patch) (SHA-256 `0009fb337b6afd600c20dd5da1b2dcab1d61121a89492db2318f44ac766aaa23`; 14 files across `cc-storage`, `cc-verify`, and `cc-cli`; verified clean with `git apply --check --whitespace=error`)
- **Disposable candidate binary (debug build in `/var/tmp`):** SHA-256 `64f4d86b466c4118a25dc7378317c217b04f53614da7981043b119ecbdc9479a`
- **Host:** local Linux (`Fedora Linux 45`, x86-64), `rustc`/`cargo 1.94.1`, `git 2.56.1`, `Python 3.15.3`, `bubblewrap 0.13.1`, `pytest 9.2.0`, `ruff 0.15.15`
- **Isolation:** every case uses a fresh `/var/tmp/cc-pfix-*` directory verified to have zero ancestor `.git` markers, isolated `HOME` and `CODE_COMPANION_CONFIG_DIR`, scrubbed Git config env, `PYTHONDONTWRITEBYTECODE=1`, and automatic cleanup on exit. All cases execute individually (never fail-fast), with both Python `ThreadPoolExecutor` and Rust `TOKIO_WORKER_THREADS` controlled by `TRIAL_TEST_WORKERS` (`1` and `4`).

## Five Fixes & Declared Expectations / Falsifiers

1. **`rs_02` — Journal rollover truncation honesty (`cc-storage/src/checkpoint.rs`, `cc-cli/src/server.rs`):**
   - *Change:* `UndoJournal` records `rolled_over_records`, `rolled_over_pending_files` (capped at `4096` with overflow bit `rolled_over_files_truncated`), and exposes `UndoJournal::file_history_status`. When a file has an earlier un-undone edit rolled off the 500-record journal (or sits in a legacy Round 42 rolled-over journal without per-file rollover fields), `undo_last_edit` refuses with `isError: true` reporting 500-record rollover truncation instead of returning `isError: false` ("all recorded AI edits have already been undone"), leaving live bytes untouched while keeping recent-only files accurate.
   - *Falsifier:* second `undo_last_edit` returns `isError: false` claiming all edits undone, omits rollover metadata, fails on legacy Round 42 journals, or mutates live bytes.
2. **`rs_04` — Checkpoint readability in `task status` & `doctor` (`cc-storage/src/checkpoint.rs`, `cc-cli/src/task/linux.rs`, `cc-cli/src/commands.rs`):**
   - *Change:* Strictly read-only `verify_checkpoints_readable_readonly` verifies `checkpoints.git/HEAD`, `checkpoints.index` (`DIRC` header), referenced commit/tree objects, and captured pre-edit blob digests without ever creating `.code-companion/` or `checkpoints.git`. `task status` flags unreadable/deleted checkpoints on prior recorded edits (`completion: "unknown"`, `checkpoint_readable: false`, top-level `checkpoints_readable: false`), and `doctor` fails closed (exit `1`, `[FAIL] checkpoints`) when pending journal refs point to deleted or unreadable shadow-git storage while clean workspaces still exit `0`.
   - *Falsifier:* `task status` reports `completed` / healthy or mutates `.code-companion/`, or `doctor` exits `0` when `checkpoints.git` / referenced blobs / `checkpoints.index` are missing or corrupted.
3. **`pf_07`–`pf_09` — Non-Git plain-folder state provider for `cc-verify` (`cc-verify/src/snapshot.rs`, `diff.rs`, `checks.rs`, `format.rs`, `hooks.rs`, `cc-cli/src/{task/linux.rs,cli.rs,commands.rs}`):**
   - *Change:* `task start` captures an immutable, content-addressed first-observation `FolderBaselineSnapshot` in private task storage (`$CODE_COMPANION_CONFIG_DIR/tasks/<id>/baseline_snapshot`, never creating `.git` or `.code-companion` in the plain folder). `verify --task <id>` / `--baseline-snapshot <dir>` and `hook run-stop --task <id>` consume that snapshot for both changed-path diff comparison AND integrity-checked prior test content, emit explicit `baseline_coverage` (`provider: "plain_folder_snapshot"`, `pre_observation_history: "unavailable"`), exclude `.env`/secrets, fail closed on wrong workspace or deleted snapshot blobs (`original_tests_incomplete`), and preserve fail-closed refusal when neither Git nor a baseline snapshot exists.
   - *Falsifier:* plain-folder snapshot creates `.git` or mutates the folder, misses semantic test tampering, leaks `.env`, fails open on missing blobs or wrong workspace, or fails open without a baseline.
4. **`dg_nested_git_verify` — Nested-repo & submodule boundary metadata (`cc-verify/src/{diff.rs,checks.rs,format.rs}`):**
   - *Change:* `discover_nested_repositories` scans nested `.git` boundaries via pure filesystem metadata plus outer-only `.gitmodules` and hardened outer `git ls-files --stage -z` (`160000` gitlinks) without ever executing `git` inside nested directories (keeping hostile `sub/.git/config` `core.fsmonitor` blocked), emitting structured `nested_repositories` metadata in `VerificationReport` JSON, text, and Markdown.
   - *Falsifier:* hostile nested `core.fsmonitor` executes, `nested_repositories` metadata is missing/incomplete for `sub`, `dist/sub`, or `vendor/mod` submodules, or outer verification fails.
5. **`dg_excluded_verify` — Tracked `dist/` & `build/` preservation in baseline reruns (`cc-verify/src/{diff.rs,checks.rs}`):**
   - *Change:* `copy_tracked_excluded_files` stages explicitly Git-tracked (or plain-snapshot-tracked) `dist/` and `build/` files into `orig_verify_*` baseline reruns so tests reading tracked build artifacts run accurately against new code, while untracked `dist/`/`build/` files remain omitted, tracked `dist/.env` secrets stay decoy-masked, nested `.git` subtrees are blocked, and global `cc-storage` checkpoint exclusions stay intact.
   - *Falsifier:* baseline rerun drops tracked `dist/`/`build/` files, copies untracked `dist/`/`build/` files, leaks tracked `dist/.env`, or weakens global checkpoint exclusions.

## Summary of Results

| Target / Suite | Scope | `w=1` | `w=4` | `w=1 == w=4` | Evidence |
|---|---|---:|---:|:---:|---|
| **Round 42 Release** (`provider_fixes.py`) | Unmodified release binary (`093808900829`) reproducing all 5 gaps | **0/8** (8 failed) | **0/8** (8 failed) | Yes | [release-1.json](evidence/release-1.json), [release-4.json](evidence/release-4.json) |
| **Disposable Candidate — Rust Checks** | `cargo clippy --offline --workspace --all-targets --locked -- -D warnings` + `cargo test --workspace --locked --offline --no-fail-fast` | — | **0 warnings**, **303/303** (`297` orig + `6` new, `0` failed, `0` ignored) | — | [cargo_checks.json](evidence/cargo_checks.json) |
| **Disposable Candidate** (`provider_fixes.py`) | Strict verification of all 5 fixes (8 cases) | **8/8** | **8/8** | Yes | [candidate-1.json](evidence/candidate-1.json), [candidate-4.json](evidence/candidate-4.json) |
| **Read-Only Regression:** `plain_folder.py` | All 10 cases from `evaluation/folder_providers/` against candidate | **10/10** | **10/10** | Yes | [regression_plain_folder-1.json](evidence/regression_plain_folder-1.json), [regression_plain_folder-4.json](evidence/regression_plain_folder-4.json) |
| **Read-Only Regression:** `dirty_git.py` | All 25 cases from `evaluation/folder_providers/` against candidate | **25/25** | **25/25** | Yes | [regression_dirty_git-1.json](evidence/regression_dirty_git-1.json), [regression_dirty_git-4.json](evidence/regression_dirty_git-4.json) |
| **Read-Only Regression:** `rollover_snapshots.py` | All 10 cases from `evaluation/folder_providers/` against candidate | **10/10** | **10/10** | Yes | [regression_rollover_snapshots-1.json](evidence/regression_rollover_snapshots-1.json), [regression_rollover_snapshots-4.json](evidence/regression_rollover_snapshots-4.json) |
| **Isolated Negative Controls** (`controls.py`) | 5 disabled-guard `/var/tmp` builds run against full 8-case suite (`2+2+2+1+1 = 8` disjoint partition) | — | **5/5** (`0` missed, `0` extra) | — | [controls.json](evidence/controls.json) |

### Regression Gap-Closure Proof (`evaluation/folder_providers/`, 45/45 Passing)

| Case in `folder_providers` | Gap Metric | Round 42 Release | Patched Candidate |
|---|---|---:|---:|
| `rs_02_rollover_mixed_aged_and_recent_same_file` | `second_undo_false_all_undone_claim_gap` | `true` (`isError: false`) | **`false`** (`isError: true`, 500-record rollover message) |
| `rs_04_missing_checkpoints_git_dir_undo_and_status` | `task_status_checks_checkpoint_readability_for_past_edit` / `doctor_returncode` | `false` / `0` | **`true`** / **`1`** |
| `pf_07`–`pf_09` (no snapshot) + `fix3_*` (with task snapshot) | Plain-folder refusal without baseline + baseline-snapshot verification without `.git` | No plain-folder provider | **Fail-closed without snapshot; full diff + baseline test catch with task snapshot** |
| `dg_nested_git_verify` | `nested_boundary_metadata_emitted_by_verify` | `false` | **`true`** (`hostile_nested_fsmonitor_blocked: true`) |
| `dg_excluded_verify` | `copy_dir_filtered_omits_dist_in_baseline_rerun` | `true` | **`false`** (tracked `dist/` & `build/` preserved; untracked & secrets blocked) |

### Isolated Negative Controls (5/5 — Exact `0` Missed, `0` Extra)

1. `ctrl_01_rollover_truncation_disabled`: failed `2/8` (`fix1_rs02_mixed_rollover_same_file_honest`, `fix1_rs02_legacy_rolled_over_journal_compat`), `0` missed, `0` extra; restored `2/2` passed.
2. `ctrl_02_checkpoint_readability_disabled`: failed `2/8` (`fix2_rs04_deleted_checkpoints_git_task_status_and_doctor`, `fix2_rs04_corrupt_blob_and_index_task_status_and_doctor`), `0` missed, `0` extra; restored `2/2` passed.
3. `ctrl_03_plain_folder_provider_and_history_guard_disabled`: failed `2/8` (`fix3_plain_folder_fail_closed_without_baseline`, `fix3_plain_folder_task_snapshot_verify_and_hooks`), `0` missed, `0` extra; restored `2/2` passed.
4. `ctrl_04_nested_repo_boundary_metadata_disabled`: failed `1/8` (`fix4_nested_git_fsmonitor_blocked_and_boundary_metadata`), `0` missed, `0` extra; restored `1/1` passed.
5. `ctrl_05_tracked_excluded_baseline_preservation_disabled`: failed `1/8` (`fix5_tracked_dist_and_build_preserved_in_baseline_rerun`), `0` missed, `0` extra; restored `1/1` passed.

## Observed Limits

- **Not shipped:** `code-companion-rs/` remains untouched while Round 49 is active; all fixes live strictly in [evidence/provider_fixes.patch](evidence/provider_fixes.patch) and were validated exclusively in disposable `/var/tmp` builds.
- **Stage 1 remains open:** local Linux x86-64 only (`bubblewrap` clean room, Btrfs `/var/tmp`). macOS Seatbelt, Windows native refusal, remote CI, independent human confirmation, and the 9 remaining ordinary independent-writer lost saves are out of scope here.
- **Plain-folder snapshot scope:** `FolderBaselineSnapshot` captures non-sensitive text files up to `512 KiB` per file (`2000` files / `32 MiB` total), excludes secrets/symlinks/binaries/caches/nested-git subtrees, and only compares changes after first observation (`pre_observation_history: "unavailable"`).
- **Rollover tracking bound:** `rolled_over_pending_files` tracks up to `4096` distinct rolled-over paths before conservatively setting `rolled_over_files_truncated = true` (which still fails honest for all subsequent files without pending records).

## Reproduce

Run from the repository root with Linux, Bubblewrap, Git, `pytest`, `ruff`, `gcc`/`g++`, and Cargo's offline cache (never writes inside `code-companion-rs/` or `evaluation/folder_providers/`):

```bash
set -e
d=evaluation/provider_fixes
sha256sum --quiet -c "$d/evidence/sources.sha256"

# Full end-to-end matrix (release w=1,4 + disposable /var/tmp clippy & cargo test +
# candidate w=1,4 + all 45 read-only folder_providers regression cases w=1,4 + 5 negative controls)
PYTHONDONTWRITEBYTECODE=1 python3 -B "$d/run_all.py"

# Standalone negative controls only (builds in disposable /var/tmp and cleans up on exit)
PYTHONDONTWRITEBYTECODE=1 TRIAL_TEST_WORKERS=4 python3 -B "$d/controls.py"

# Verify evaluation manifest
(cd "$d" && sha256sum --quiet -c SHA256SUMS)
```
