# Agent 3 (`attribution`) Handoff

- **Status:** Complete for Agent 3 assigned scope. **Stage 1 remains OPEN.**
- **Environment:** Local Linux x86-64 offline disposable copies (`rustc 1.94.1`, `cargo 1.94.1`, `Python 3.15.3`, `git 2.56.1`, `bubblewrap 0.13.1`, `/var/tmp` writable, `bwrap` working). Not CI, macOS, Windows, or Android.
- **Checkout verified (read-only):** `/home/rajashekharsunkara/Documents/code-companion`, branch `integrate`, `HEAD e6fb6db48a58977004b854281ff48a10f32f38be`, uncommitted Round 20–51 changes preserved verbatim. `evidence/inputs.sha256` 83/83 OK. Zero edits outside `evaluation/stage1_parallel/attribution/`.
- **Scratch cleanup:** Private scratch directory under conversation `scratch/agent3`, `/var/tmp/cc-a3-runs`, and `__pycache__/` removed before final `SHA256SUMS` verification.

## Prototype vs Product

- **Prototype artifact:** `candidate.patch` (77,071 bytes, SHA-256 `0f0e2f4b645a3d2bc581bfdb17ec0c029b78fae5197eaa2e6b3c52407bd470e9`, rooted at `code-companion-rs/`), touching 7 files (`cc-storage/src/{lib,checkpoint,operations}.rs`, `cc-cli/src/{task,task/linux,server}.rs`, `cc-cli/tests/integration_tests.rs`; 1,199 insertions, 80 deletions).
- **Product status:** Nothing was applied to `code-companion-rs/`. Do not ship or merge on this evidence alone.

## Exact Prerequisite Order

1. `evaluation/capture_gaps/build.py` (`0115fed37bb6eaf3caebe479d32073b02ef8bee38e69d6b1916f57312f35d677`) -> `apply_patches("candidate", work)`
2. `evaluation/unfinished_recovery/recovery.patch` (`fa87e10365b9f2286af4ce52126c579f3fdbaa14c43086700f1f0c1e918985d1`) -> `git apply --whitespace=error` inside `code-companion-rs/`
3. `evaluation/stage1_parallel/attribution/candidate.patch` (`0f0e2f4b645a3d2bc581bfdb17ec0c029b78fae5197eaa2e6b3c52407bd470e9`) -> `git apply --whitespace=error` inside `code-companion-rs/`

## Required Interfaces & Overlap with `writers/`

- **Conflict with Agent 1 (`writers/evidence/candidate.patch`, `9ef34af3cea6a009ebc514a77035133701a9f672b76a47fd91f6c2dfcf4b3e26`):** passes `git apply -p1 --check --whitespace=error` on `r51`, **conflicts on `integ` at `crates/cc-cli/src/server.rs:673`** (both add fields next to `pub(crate) operation_id: Option<String>` in `CodeCompanionServer`: `writers/` adds `observed_task_id`; `attribution/` adds `reservation_op_id` and `task_revision`). `crates/cc-storage/src/checkpoint.rs` hunks are disjoint.
- **No changes** to `writers/`, publication primitive, independent evidence store, or provider format.
- **New/extended interfaces:** `cc_storage::{workspace_root_identity, inspect_operations_readonly, OperationsSnapshot, MAX_OPERATION_RECORDS}`, optional `root_id`/`task_revision` on `PersistedEditRecord` and `OperationRecord`, optional `undo_operation_id`/`undo_client_id`/`undo_task_revision` on `PersistedFileMutation`, `*_with_context` methods delegating from legacy signatures, `begin_operation_with_context`, `unresolved_targets_for_undo(session_id, exclude_op_id)`, `find_operation`, default `revision_for(&self, _id: &str) -> Option<u64>` on task store trait, and `checkpoint_id` on `ToolExecutionOutput`.

## Verified Results (all matching saved evidence verbatim)

Binary hashes recorded in `evidence/binaries.sha256` (final `integ` = `2d0dedf59a67f5477c6fc51ce891612d6e71f1298ee5815a44ae35c9671d851c`, `release` = `0938089008290510f9462f4ece4bb5f2acdbbb815bf7ca9501bc2bc8ec4611b4`).

- **Second clean disposable copy (`evidence/rust-workspace-check.txt`):** `git apply --check --whitespace=error` exit 0; `cargo clippy --workspace --all-targets --offline --locked -- -D warnings` exit 0; `cargo test --workspace --offline --locked --no-fail-fast` exit 0 (**25 groups, 305 passed, 0 failed, 0 ignored, 0 measured, 0 filtered out**).
- **Round 51 first-attempt Rust failures reproduced (`evidence/r51-first-failures.txt`):** `0 passed; 2 failed; 0 ignored; 11 filtered out; exit 101`.
- **Focused Round 51 + binding Rust tests on `integ` (`evidence/integ-r51-tests.txt`):** `4 passed; 0 failed; 0 ignored; 10 filtered out; exit 0`.
- **Storage examples:** `r51-first` `rollover.rs` exit 0 (`evidence/storage-examples.txt`); `integ` `transitions.rs` and `rollover.rs` both exit 0 (`evidence/integ-storage-examples.txt`, using `evaluation/reviewer_preview/rollover.rs` after initial path lookup miss inside `unfinished_recovery/`).
- **Per-file 13-case comparison (`undo-orig-{1,4}w.json`):** release `0/13`, `perfile` `13/13`, `perfile-neg` `2/13`, legacy interop `True`, Round 42 regressions `4/4`, exit `0`.
- **Integrated 13-case comparison (`undo-integ-{1,4}w.json`):** release `0/13`, `integ` `13/13`, `ctrl-no-perfile` `2/13`, legacy interop `True`, Round 42 regressions **`3/4`**, exit **`1`** (`preimage` failed because prerequisite `capture_gaps` refuses pre-edit writes on excluded `draft.txt`).
- **Capture 30-case (`capture-{release,integ}-{1,4}w.json`):** release `0/30` (exit `1`), `integ` `30/30` (exit `0`).
- **Round 51 suites (`w=1` and `w=4` identical):** `crashes-release` 18 rows (`unknown`: 18, `unchanged`: all true, exit `0`); `crashes-integ` 18 rows (`incomplete`: 18, `unchanged`: all true, exit `0`); `faults-integ` 14/14 passed (exit `0`); `late-integ` 3/3 ok (exit `0`); **`rollback-integ` exit `1`** (`refused: false, new_write: true, unfinished_found: false, later_save_preserved: true` — known failing comparison intentionally preserved).
- **Attribution/recovery/scope suite (`attr-*-{1,4}w.json`, 23 cases, `w=1` and `w=4` identical):** `r51` baseline `4 passed / 19 failed` (exit `1`); `integ` `23 passed / 0 failed / 0 ignored / 0 filtered / 0 unverified` (exit `0`).
- **Disabled-guard controls (all 5 built cleanly, all exit `1` at `w=1` and `w=4`):**
  - `ctrl-no-perfile` (`1cbff6c4...`): `undo-integ` `2/13` (11 failed).
  - `ctrl-no-binding-meta` (`c370affe...`): `attr` `20/23` (`attr_tampered_root_id_status`, `attr_tampered_undo_client_id_status`, `attr_tampered_undo_task_revision_status` failed; `attr_tampered_task_revision_status` stayed green via defense-in-depth from `operations.json` cross-check).
  - `ctrl-no-ops-readonly-check` (`575009a5...`): `attr` `20/23` (`attr_tampered_ops_checkpoint_mismatch_status`, `attr_damaged_ops_journal_status`, `attr_missing_ops_receipt_no_rollover_status` failed).
  - `ctrl-no-recovery-guard` (`7495c266...`): `attr` `17/23` (`attr_recover_refuses_transplanted_root_id`, `attr_recover_refuses_mismatched_ops_checkpoint`, `attr_recover_refuses_stripped_ops_checkpoint`, `attr_recover_refuses_missing_ops_receipt_no_rollover`, `attr_recover_refuses_incomplete_orig_op`, `attr_unrelated_undo_blocked_on_shared_multifile_record` failed).
  - `ctrl-no-scope-guard` (`3060ede9...`): `attr` `20/23` (`attr_unrelated_write_and_undo_allowed_single_file_incomplete`, `attr_unrelated_undo_blocked_on_workspace_wide_incomplete_cmd`, `attr_unrelated_undo_blocked_on_shared_multifile_record` failed).
- **Worker propagation:** `TRIAL_TEST_WORKERS` forwarded as `TOKIO_WORKER_THREADS` on child stdio/CLI processes. Child OS thread counts were not separately probed.

## Observed Resource Costs

- `CARGO_BUILD_JOBS=2` clean dev builds on shared host: ~35–43s per `cc-cli` rebuild once deps are cached.
- Full `w=1` + `w=4` suite matrix plus second-copy `clippy` + `cargo test --workspace`: 21m 12s wall time total.
- Debug `code-companion` binaries: ~232 MB each (11 binaries built during verification, deleted with scratch).

## Safe vs Unsafe / Next Falsifiable Test

- **Safe (local disposable prototype only):** single-file unrelated writes/undos while a different single-file edit is incomplete; legacy journal reads with unknown attribution kept explicit; refusal on mismatched/missing-without-rollover receipts, damaged `operations.json`, transplanted `root_id`, invalid checkpoint hex, shared multi-file records, and workspace-wide incomplete commands.
- **Unsafe / unverified:** joint journal+checksum rollback (`r51-rollback-integ-{1,4}w.json`, exit `1`); combined patch with `writers/` (untested due to `server.rs:673` conflict); `confirmation/` and `acceptance/` combined integration; non-Linux platforms; CI; HTTP MCP; live agents; 9 lost concurrent ordinary saves.
- **Next falsifiable test:** store an independent receipt/generation anchor outside the restored workspace (e.g., outside `.code-companion/`) and rerun `evaluation/unfinished_recovery/rollback.py` at `w=1` and `w=4` (plus a disabled-anchor control) to verify joint journal+checksum rollback fails closed (`exit 0`, `refused: true`, `new_write: false`). Also reconcile `CodeCompanionServer` fields at `server.rs:673` when combining `writers/` + `attribution/` and rerun `preimage.py` policy expectations alongside `capture_gaps`.
