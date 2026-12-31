# Agent 3 — Per-File Attribution & Recovery Integration

Status: **Assignment complete; Stage 1 remains OPEN.**
Scope: Linux x86-64 offline prototype on disposable workspaces only. No shipping code under `code-companion-rs/`, root docs, prior labs, or sibling `evaluation/stage1_parallel/{writers,confirmation,acceptance}/` folders were modified.

## Patch & Exact Prerequisite Order

`candidate.patch` is rooted at `code-companion-rs/` (`a/crates/...`), matching `evaluation/unfinished_recovery/recovery.patch`.

- Size: **77,071 bytes**
- SHA-256: `0f0e2f4b645a3d2bc581bfdb17ec0c029b78fae5197eaa2e6b3c52407bd470e9`
- Files touched (7 files, 1,199 insertions, 80 deletions):
  - `crates/cc-storage/src/lib.rs` (7 lines changed)
  - `crates/cc-storage/src/checkpoint.rs` (239 lines)
  - `crates/cc-storage/src/operations.rs` (332 lines)
  - `crates/cc-cli/src/task.rs` (3 lines)
  - `crates/cc-cli/src/task/linux.rs` (217 lines)
  - `crates/cc-cli/src/server.rs` (331 lines)
  - `crates/cc-cli/tests/integration_tests.rs` (150 lines)

Apply from a disposable copy of `code-companion-rs/` at the frozen working checkout (`HEAD e6fb6db48a58977004b854281ff48a10f32f38be` plus Round 20–51 local changes verified by `evidence/inputs.sha256`, 83/83 OK):

1. Prerequisite 1 — `evaluation/capture_gaps/build.py` (`0115fed37bb6eaf3caebe479d32073b02ef8bee38e69d6b1916f57312f35d677`): `apply_patches("candidate", work)`
2. Prerequisite 2 — `evaluation/unfinished_recovery/recovery.patch` (`fa87e10365b9f2286af4ce52126c579f3fdbaa14c43086700f1f0c1e918985d1`): `git apply --whitespace=error` inside `code-companion-rs/`
3. This patch — `evaluation/stage1_parallel/attribution/candidate.patch` (`0f0e2f4b645a3d2bc581bfdb17ec0c029b78fae5197eaa2e6b3c52407bd470e9`): `git apply --whitespace=error` inside `code-companion-rs/`

Reference hashes (read-only inputs):
- `evaluation/unfinished_recovery/evidence/first.patch`: `a016148d5264cc06d139148689d7bc669cf9f51aa5af5c1bf7cdfe501d886aa6`
- `evaluation/undo_binding/build_undo_candidate.py`: `225f7f5b36b17378dc206c48321f6ab52fc8762597b12b0050034b3ab4c637fa`
- `evaluation/stage1_parallel/writers/evidence/candidate.patch`: `9ef34af3cea6a009ebc514a77035133701a9f672b76a47fd91f6c2dfcf4b3e26`

## Overlap with Agent 1 (`writers/`)

- `writers/evidence/candidate.patch` passes `git apply -p1 --check --whitespace=error` on `r51` (prerequisites 1 + 2 only).
- On `integ` (after applying `attribution/candidate.patch`), `writers/evidence/candidate.patch` **conflicts at `crates/cc-cli/src/server.rs:673`** because both patches add fields adjacent to `pub(crate) operation_id: Option<String>` in `CodeCompanionServer` (`writers/` adds `observed_task_id`; `attribution/` adds `reservation_op_id` and `task_revision`).
- `crates/cc-storage/src/checkpoint.rs` hunks are disjoint.
- No changes were made to `writers/`, the publication primitive, independent evidence store, or provider format.

## Reproducible Commands

Set `CARGO_BUILD_JOBS=2`, `CC=/usr/bin/gcc`, `CXX=/usr/bin/g++`, `CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=/usr/bin/gcc`, `TMPDIR=/var/tmp`, `CARGO_HOME=$HOME/.cargo`, `RUSTUP_HOME=$HOME/.rustup`, and `PATH="/usr/bin:$PATH"`. Use a disposable scratch directory outside the repo (`$SCRATCH`).

```bash
ATTR=/home/rajashekharsunkara/Documents/code-companion/evaluation/stage1_parallel/attribution

# Build integrated candidate and baselines
python3 -B "$ATTR/build.py" build perfile     "$SCRATCH/bin/perfile"     --work-dir "$SCRATCH/v/perfile"     --target-dir "$SCRATCH/target"
python3 -B "$ATTR/build.py" build perfile-neg "$SCRATCH/bin/perfile-neg" --work-dir "$SCRATCH/v/perfile-neg" --target-dir "$SCRATCH/target"
python3 -B "$ATTR/build.py" build capture     "$SCRATCH/bin/capture"     --work-dir "$SCRATCH/v/capture"     --target-dir "$SCRATCH/target"
python3 -B "$ATTR/build.py" build r51-first   "$SCRATCH/bin/r51-first"   --work-dir "$SCRATCH/v/r51-first"   --target-dir "$SCRATCH/target"
python3 -B "$ATTR/build.py" build r51         "$SCRATCH/bin/r51"         --work-dir "$SCRATCH/v/r51"         --target-dir "$SCRATCH/target"
python3 -B "$ATTR/build.py" build integ       "$SCRATCH/bin/integ"       --work-dir "$SCRATCH/v/integ-clean" --target-dir "$SCRATCH/target"

# Build all 5 single-protection disabled-guard controls
for ctrl in ctrl-no-perfile ctrl-no-binding-meta ctrl-no-ops-readonly-check ctrl-no-recovery-guard ctrl-no-scope-guard; do
  python3 -B "$ATTR/controls.py" build "$ctrl" --work-dir "$SCRATCH/v/$ctrl" --target-dir "$SCRATCH/target" --out "$SCRATCH/bin/$ctrl"
done

# Second clean disposable copy: git apply --check --whitespace=error + clippy + workspace tests
python3 -B "$ATTR/build.py" check "$SCRATCH/second-copy" "$SCRATCH/target" "$ATTR/evidence/rust-workspace-check.txt"

# Full matrix at TRIAL_TEST_WORKERS=1 and 4 (preserves nonzero exits)
python3 -B "$ATTR/run_suites.py" \
  --bin-dir "$SCRATCH/bin" --out-dir "$ATTR/evidence" --tmp-dir /var/tmp/cc-a3-runs \
  --group attr --group controls --group r51 --group undo-orig --group undo-integ --group capture \
  --workers 1 --workers 4
```

Worker propagation: `run_suites.py` and `verify_attribution.py` set both `TRIAL_TEST_WORKERS` and `TOKIO_WORKER_THREADS` on child stdio/CLI processes (recorded in `evidence/attr-*.json` as `"TRIAL_TEST_WORKERS -> env TOKIO_WORKER_THREADS on child stdio/CLI processes"`). Child OS thread counts were not separately sampled in this harness.

## Key Design Points

1. **Per-file attribution binding (`checkpoint.rs`, `task.rs`, `task/linux.rs`, `server.rs`)**: extends `PersistedFileMutation` with optional `undo_operation_id`, `undo_client_id`, and `undo_task_revision`, and `PersistedEditRecord` / `OperationRecord` with optional `root_id` and `task_revision`. Legacy constructors delegate to `*_with_context` helpers so older records remain readable while refusing unproven attribution.
2. **Legacy compatibility & strict structural checks (`task/linux.rs`)**: validates `checkpoint_id` (40 or 64 lowercase hex), `root_id` (64 lowercase hex), `task_revision != 0`, per-file `undo_operation_id` UUID formatting, pigeonhole consistency with `undo_operations`, and exact multiset equality of ledger files vs bound files. Leaves `undo_operation_id: None` alongside `undo_client_id: Some(_)` readable without marking the entire journal `Damaged` so stripping `undo_operation_id` isolates conflict to affected undo calls.
3. **Read-only cross-check & recovery guard (`operations.rs`, `task/linux.rs`, `server.rs`)**: adds `inspect_operations_readonly` for `task status` without mutating state. `validate_recovery_record` checks checkpoint format, `root_id`, `operations.json` state (`Completed`, or `Partial` for `run_command`/`run_safe_command` with confirmed checkpoint and `Complete|Excluded` capture status), client/tool/root/revision/checkpoint agreement, and missing receipt refusal when `operations.json` exists with `total < MAX_OPERATION_RECORDS` (500) so valid evicted `Completed` records survive rollover churn.
4. **Scoped unresolved blocking (`operations.rs`, `server.rs`)**: tracks `reservation_op_id` on `CodeCompanionServer` so an active `undo_last_edit` does not block itself. Single-file incomplete edits allow unrelated single-file writes/undos; same-path, traversal, ancestor/descendant, hardlink-alias, shared multi-file record, and workspace-wide incomplete commands remain blocked.

## Differential Results (identical at `TRIAL_TEST_WORKERS=1` and `4`)

| Suite / Artifact | Passed | Failed | Ignored | Filtered | Unverified | Exit | Notes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `evidence/r51-first-failures.txt` (`r51-first`) | 0 | 2 | 0 | 11 | 0 | 101 | Reproduces both Round 51 first-attempt failures |
| `evidence/integ-r51-tests.txt` (`integ`) | 4 | 0 | 0 | 10 | 0 | 0 | Both Round 51 tests + 2 binding tests pass |
| `evidence/rust-workspace-check.txt` (2nd clean copy) | 305 | 0 | 0 | 0 | 0 | 0 | 25 groups; `clippy -- -D warnings` exit 0 |
| `evidence/storage-examples.txt` (`r51-first` `rollover.rs`) | — | — | — | — | — | 0 | `later=499` & `later=500` both true |
| `evidence/integ-storage-examples.txt` (`integ` `transitions.rs`, `rollover.rs`) | — | — | — | — | — | 0 | All transition & rollover checks true (first line notes initial path lookup miss before running `evaluation/reviewer_preview/rollover.rs`) |
| `undo-orig-{1,4}w.json` (`release` / `perfile` / `perfile-neg`) | 0 / 13 / 2 | 13 / 0 / 11 | 0 | 0 | 0 | 0 | Legacy interop `True`; Round 42 regressions 4/4 |
| `undo-integ-{1,4}w.json` (`release` / `integ` / `ctrl-no-perfile`) | 0 / 13 / 2 | 13 / 0 / 11 | 0 | 0 | 0 | 1 | Legacy interop `True`; Round 42 regressions **3/4** (`preimage` exit 1 due to `capture_gaps` pre-edit exclusion of `draft.txt`) |
| `capture-release-{1,4}w.json` | 0 | 30 | 0 | 0 | 0 | 1 | digest 0/7, preedit 0/9, snapshot 0/5, journal 0/4, restart 0/5 |
| `capture-integ-{1,4}w.json` | 30 | 0 | 0 | 0 | 0 | 0 | digest 7/7, preedit 9/9, snapshot 5/5, journal 4/4, restart 5/5 |
| `r51-crashes-release-{1,4}w.json` | 18 rows | 0 | 0 | 0 | 0 | 0 | `unknown`: 18, `unchanged`: all true |
| `r51-crashes-integ-{1,4}w.json` | 18 rows | 0 | 0 | 0 | 0 | 0 | `incomplete`: 18, `unchanged`: all true |
| `r51-faults-integ-{1,4}w.jsonl` | 14 | 0 | 0 | 0 | 0 | 0 | All 14 fault cases `passed: true` |
| `r51-late-integ-{1,4}w.json` | 3 rows | 0 | 0 | 0 | 0 | 0 | All `undo_refused`/`explained`/`unchanged`/`still_pending` true |
| `r51-rollback-integ-{1,4}w.json` | — | — | — | — | — | **1** | **Known failing comparison preserved**: `refused: false, new_write: true, unfinished_found: false, later_save_preserved: true` |
| `attr-r51-baseline-{1,4}w.json` (`r51`) | 4 | 19 | 0 | 0 | 0 | 1 | Baseline before `candidate.patch` |
| `attr-integ-{1,4}w.json` (`integ`) | 23 | 0 | 0 | 0 | 0 | 0 | All attribution, recovery, rollover & scope cases pass |

## Single-Protection Disabled-Guard Controls (identical at `w=1` and `w=4`)

Every control disables exactly one guard on top of `integ` and exits `1`:

| Control Binary | Result | Targeted Failures Caught |
| --- | --- | --- |
| `ctrl-no-perfile` | `undo-integ`: **2/13** (11 failed) | All 11 per-file verification cases |
| `ctrl-no-binding-meta` | `attr`: **20/23** (3 failed) | `attr_tampered_root_id_status`, `attr_tampered_undo_client_id_status`, `attr_tampered_undo_task_revision_status` (note: `attr_tampered_task_revision_status` still passed via defense-in-depth from `operations.json` cross-check) |
| `ctrl-no-ops-readonly-check` | `attr`: **20/23** (3 failed) | `attr_tampered_ops_checkpoint_mismatch_status`, `attr_damaged_ops_journal_status`, `attr_missing_ops_receipt_no_rollover_status` |
| `ctrl-no-recovery-guard` | `attr`: **17/23** (6 failed) | `attr_recover_refuses_transplanted_root_id`, `attr_recover_refuses_mismatched_ops_checkpoint`, `attr_recover_refuses_stripped_ops_checkpoint`, `attr_recover_refuses_missing_ops_receipt_no_rollover`, `attr_recover_refuses_incomplete_orig_op`, `attr_unrelated_undo_blocked_on_shared_multifile_record` |
| `ctrl-no-scope-guard` | `attr`: **20/23** (3 failed) | `attr_unrelated_write_and_undo_allowed_single_file_incomplete`, `attr_unrelated_undo_blocked_on_workspace_wide_incomplete_cmd`, `attr_unrelated_undo_blocked_on_shared_multifile_record` |

## Limitations & Open Risks

- **Joint journal+checksum rollback remains unresolved (`exit 1`)**: restoring both `operations.json` and its checksum together hides unfinished work and permits another write at `w=1` and `w=4`. Independent evidence outside the restored workspace is required (next falsifiable test).
- **`preimage` Round 42 regression (`undo-integ`: 3/4, exit 1)**: `evaluation/round42_review/preimage.py` attempts to write `draft.txt` on an excluded path, which prerequisite `capture_gaps` intentionally refuses (`"Error: Pre-edit capture excluded 'draft.txt' from shadow-git checkpoints; recovery cannot be verified or promised. No change attempted."`). Prior labs were left unmodified.
- **No shipping integration**: `writers/` (`server.rs:673`) overlap must be resolved before combining parallel Stage 1 patches.
- **Local Linux x86-64 only**: macOS, Windows, Android, CI runners, HTTP MCP, live agents, and Stage 1 concurrent-save losses (9/29) remain open/unverified here.
