# Agent 3 (`attribution-54`) · Round 54 Follow-up

Status: **Complete for Agent 3 follow-up scope. Stage 1 remains OPEN.**
Scope: Local Linux x86-64 offline disposable copies only. Not CI, macOS, Windows, or Android. Zero edits were made outside `evaluation/stage1_parallel/attribution/followup_54/` (original `evaluation/stage1_parallel/attribution/` submission, manifests, failures, checkout sources, root docs, workflows, prior labs, and sibling agent directories remained read-only).

## Round 52 Findings Addressed

1. **Overlapping undo mislabeling a live operation as interrupted (`evaluation/parallel_review/evidence/combined.json`).**
   - Reproduced verbatim on `integ` / `integ-probe` at `w=1` and `w=4` (`evidence/repro-overlap-integ-{1,4}w.stderr.txt`, exit `1`): `AssertionError: 'in progress' not found in 'An interrupted operation is incomplete. Undo refused.'`
   - Root cause: `operations.rs` and `server.rs` lumped `OperationState::InProgress` together with `OperationState::Incomplete` without probing advisory session liveness locks.
   - Fix (`followup.patch`, 29,369 bytes, SHA-256 `c6c31213b61027a821cc97e9b0f0b7806284eee9b25e5539b2c4844899bc92eb`):
     - Adds `SessionLiveness::{Live, Dead, Unknown}` and `UndoBlockReason::{InProgress, Interrupted, LivenessUnknown, InterruptedAndInProgress, PartialUnreliable}` (re-exported from `cc-storage`).
     - Probes `op_sessions/<session_id>.lock` read-only, non-blocking, with `O_NOFOLLOW | O_NONBLOCK`, regular-file check, and `meta.nlink() == 1`.
     - Requires positive evidence of death (acquiring non-blocking `LOCK_EX` on a unique regular lock file) before declaring an `InProgress` record interrupted/incomplete (`reconcile_on_restart` caches per-session probes and never transitions `Unknown` records to `Incomplete`).
     - Classifies only the records actually blocking the requested undo target/record paths (`check_undo_scope` + `blocking_records_for_undo` + `classify_undo_blockers`).
     - Reports unavailable/ambiguous liveness (missing, unreadable, symlink, hardlink, non-regular lock file) as `"Operation liveness is unknown and unavailable; state cannot be confirmed. Mutation refused."` (or `"Undo refused."`), satisfying both the no-false-interrupted/no-false-live requirement and Round 51 `faults51.py` reporting checks.
     - Distinguishes live originating operations in `validate_recovery_record` (`"Refusing undo: originating operation is still in progress."`).
2. **`preimage` test setup assuming an ignored-file write would succeed.**
   - Reproduced verbatim on `integ` at `w=1` and `w=4` (`evidence/repro-preimage-integ-{1,4}w.stderr.txt`, exit `1`): `AssertionError: True is not false : ("Error: Pre-edit capture excluded 'draft.txt' from shadow-git checkpoints; recovery cannot be verified or promised. No change attempted.", True)`.
   - Unmodified `evaluation/round42_review/preimage.py` remains untouched (`undo-cand-{1,4}w`: Round 42 regressions `3/4`, exit `1`).
   - `test_live_and_preimage.py` keeps ignored-path refusal as a separate test (`ignored_path_refused_before_mutation`) and adds a permitted non-ignored fixture (`permitted_preimage_cases`) reaching `wrong-before`, `independent`, and `bytecode` refusal/preservation checks without weakening exclusion, capture, or privacy requirements.
3. **`assemble.py` combined comparison and `server.rs:673` conflict.**
   - Captured raw conflict in `evidence/assemble-conflict.txt`: `raw writer patch exit 1 error: patch failed: crates/cc-cli/src/server.rs:673`. Both `attribution/candidate.patch` (`reservation_op_id`, `task_revision`) and `writers/evidence/candidate.patch` (`observed_task_id`) add fields next to `pub(crate) operation_id: Option<String>` in `CodeCompanionServer`. `assemble.py` resolves this by carrying the two adjacent attribution fields as context lines in the writer patch hunks (`-673,8 +673,9`, `-694,8 +695,9`).
   - Verified `followup.patch` passes `git apply --check --whitespace=error` cleanly on both `integ` and the `assemble.py` combined copy (zero new conflict with `writers/`).

## Exact Patch Application Order

Apply on a disposable copy of `code-companion-rs/` at the frozen checkout (`HEAD e6fb6db48a58977004b854281ff48a10f32f38be` + Rounds 20–54 local edits; 83/83 inputs verified against `../evidence/inputs.sha256`):

1. `evaluation/capture_gaps/build.py` (`0115fed37bb6eaf3caebe479d32073b02ef8bee38e69d6b1916f57312f35d677`) → `apply_patches("candidate", work)`
2. `evaluation/unfinished_recovery/recovery.patch` (`fa87e10365b9f2286af4ce52126c579f3fdbaa14c43086700f1f0c1e918985d1`) → `git apply --whitespace=error`
3. `evaluation/stage1_parallel/attribution/candidate.patch` (`0f0e2f4b645a3d2bc581bfdb17ec0c029b78fae5197eaa2e6b3c52407bd470e9`) → `git apply --whitespace=error`
4. `evaluation/stage1_parallel/attribution/followup_54/followup.patch` (`c6c31213b61027a821cc97e9b0f0b7806284eee9b25e5539b2c4844899bc92eb`) → `git apply --whitespace=error`

`followup.patch` **requires** steps 1–3 and **replaces no prior patch**. Files touched (3 files): `crates/cc-storage/src/lib.rs`, `crates/cc-storage/src/operations.rs`, `crates/cc-cli/src/server.rs`.

## Reproduction Commands

```bash
SCRATCH=$(mktemp -d /var/tmp/cc-a54-XXXXXXXX)
F54=/home/rajashekharsunkara/Documents/code-companion/evaluation/stage1_parallel/attribution/followup_54
export CARGO_BUILD_JOBS=2 TMPDIR=/var/tmp CC=/usr/bin/gcc CXX=/usr/bin/g++
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=/usr/bin/gcc

# Build baselines, candidate, probes, and isolated controls
python3 -B "$F54/build.py" build integ "$SCRATCH/bin/integ" --work-dir "$SCRATCH/v/integ" --target-dir "$SCRATCH/target"
python3 -B "$F54/build.py" build integ "$SCRATCH/bin/integ-probe" --work-dir "$SCRATCH/v/integ-probe" --target-dir "$SCRATCH/target" --probe
python3 -B "$F54/build.py" build perfile "$SCRATCH/bin/perfile" --work-dir "$SCRATCH/v/perfile" --target-dir "$SCRATCH/target"
python3 -B "$F54/build.py" build perfile-neg "$SCRATCH/bin/perfile-neg" --work-dir "$SCRATCH/v/perfile-neg" --target-dir "$SCRATCH/target"
python3 -B "$F54/build.py" build r51 "$SCRATCH/bin/r51" --work-dir "$SCRATCH/v/r51" --target-dir "$SCRATCH/target"
python3 -B "$F54/build.py" build candidate "$SCRATCH/bin/candidate" --work-dir "$SCRATCH/v/candidate" --target-dir "$SCRATCH/target"
python3 -B "$F54/build.py" build candidate "$SCRATCH/bin/candidate-probe" --work-dir "$SCRATCH/v/candidate-probe" --target-dir "$SCRATCH/target" --probe
for ctrl in ctrl-no-liveness-distinction ctrl-no-unknown-liveness-guard ctrl-no-nlink-lock-check ctrl-no-scope-classify ctrl-no-originating-liveness ctrl-no-perfile; do
  python3 -B "$F54/build.py" build "$ctrl" "$SCRATCH/bin/$ctrl" --work-dir "$SCRATCH/v/$ctrl" --target-dir "$SCRATCH/target"
done
python3 -B "$F54/build.py" build ctrl-no-liveness-distinction "$SCRATCH/bin/ctrl-no-liveness-distinction-probe" --work-dir "$SCRATCH/v/ctrl-no-liveness-distinction-probe" --target-dir "$SCRATCH/target" --probe
python3 -B "$F54/build.py" build ctrl-no-scope-classify "$SCRATCH/bin/ctrl-no-scope-classify-probe" --work-dir "$SCRATCH/v/ctrl-no-scope-classify-probe" --target-dir "$SCRATCH/target" --probe

# Second clean disposable copy: patch check + clippy + workspace tests
python3 -B "$F54/build.py" check candidate "$SCRATCH/second-copy" "$SCRATCH/target" "$F54/evidence/rust-workspace-check.txt"

# Full suite matrix at TRIAL_TEST_WORKERS=1 and 4 (both TRIAL_TEST_WORKERS and TOKIO_WORKER_THREADS set on children)
python3 -B "$F54/run_all.py" --bin-dir "$SCRATCH/bin" --out-dir "$F54/evidence" --tmp-dir "$SCRATCH/runs" --workers 1 --workers 4
```

Worker propagation: `run_all.py` and `test_live_and_preimage.py` set both `TRIAL_TEST_WORKERS` and `TOKIO_WORKER_THREADS` on every child stdio/CLI process and record `"TRIAL_TEST_WORKERS and TOKIO_WORKER_THREADS set on child stdio/CLI processes"` in each report (child OS thread counts were not separately probed).

## Verified Results (local Linux x86-64; identical at `TRIAL_TEST_WORKERS=1` and `4`)

All counts below are `passed / failed / ignored / filtered / unverified`.

| Suite / Artifact | Binary (SHA-256 prefix) | Counts (`p / f / ig / fi / uv`) | Exit | Notes |
| --- | --- | --- | ---: | --- |
| `evidence/rust-workspace-check.txt` | second clean copy (`followup.patch` `c6c31213…`) | `306 / 0 / 0 / 0 / 0` (25 groups) | `0` | `clippy -- -D warnings` exit `0`; includes new `operations.rs` liveness unit test |
| `evidence/repro-overlap-integ-{1,4}w.*` | `integ-probe` (`84d32254…`) | repro failure preserved | `1` | `'in progress' not found in 'An interrupted operation is incomplete. Undo refused.'` |
| `evidence/repro-preimage-integ-{1,4}w.*` | `integ` (`6a430ea9…`) | repro failure preserved | `1` | Excluded `draft.txt` write refused by `capture_gaps` |
| `evidence/overlap-probe-cand-{1,4}w.json` | `candidate-probe` (`6196b1f0…`) | `3 / 0 / 0 / 0 / 0` | `0` | Original overlapping-undo tests including `undo_undo_last_edit` |
| `evidence/overlap-release-cand-{1,4}w.json` | `candidate` (`dfa25a6a…`) | `8 / 0 / 0 / 0 / 0` | `0` | Original cooperating-client lock/stale-history cases |
| `evidence/live-baseline-integ-{1,4}w.json` | `integ` (`6a430ea9…`) / `integ-probe` (`84d32254…`) | `6 / 9 / 0 / 0 / 0` | `1` | All 9 new liveness checks fail on unpatched `integ` |
| `evidence/live-candidate-{1,4}w.json` | `candidate` (`dfa25a6a…`) / `candidate-probe` (`6196b1f0…`) | `15 / 0 / 0 / 0 / 0` | `0` | Live barrier, cancel, kill, 4 unavailable-liveness modes, mixed scope, originating op, ignored/permitted preimage, checkpoints, identical bytes, partial batch retry, unrelated file |
| `evidence/undo-orig-{1,4}w.json` | `release` / `perfile` (`2e7526cc…`) / `perfile-neg` (`4a326a1b…`) | `0/13`, `13/13`, `2/13`, R42 `4/4` | `0` | Legacy interop `True` |
| `evidence/undo-cand-{1,4}w.json` | `release` / `candidate` (`dfa25a6a…`) / `ctrl-no-perfile` (`6b350d58…`) | `0/13`, `13/13`, `2/13`, R42 `3/4` | `1` | Legacy interop `True`; unmodified `preimage.py` exits `1` on excluded `draft.txt` |
| `evidence/capture-release-{1,4}w.json` | `release` (`09380890…`) | `0 / 30 / 0 / 0 / 0` | `1` | Unpatched release baseline |
| `evidence/capture-cand-{1,4}w.json` | `candidate` (`dfa25a6a…`) | `30 / 0 / 0 / 0 / 0` | `0` | digest 7/7, preedit 9/9, snapshot 5/5, journal 4/4, restart 5/5 |
| `evidence/attr-r51-baseline-{1,4}w.json` | `r51` (`5b7c961d…`) | `4 / 19 / 0 / 0 / 0` | `1` | Baseline before `attribution/candidate.patch` |
| `evidence/attr-cand-{1,4}w.json` | `candidate` (`dfa25a6a…`) | `23 / 0 / 0 / 0 / 0` | `0` | Includes same-session recovery and 499/500/501 rollover |
| `evidence/r51-crashes-cand-{1,4}w.json` | `candidate` (`dfa25a6a…`) | `18 rows` (`incomplete`, all `unchanged: true`) | `0` | 6 killed writers × 3 save conditions through 501 edits |
| `evidence/r51-faults-cand-{1,4}w.jsonl` | `candidate` (`dfa25a6a…`) | `14 / 0 / 0 / 0 / 0` | `0` | Includes `lost_liveness` and `unavailable` |
| `evidence/r51-late-cand-{1,4}w.json` | `candidate` (`dfa25a6a…`) | `3 rows` (all `undo_refused`/`explained`/`unchanged`/`still_pending` true) | `0` | Late kill preservation |
| `evidence/r51-rollback-cand-{1,4}w.json` | `candidate` (`dfa25a6a…`) | **known failure retained** | **`1`** | `refused: false, new_write: true, unfinished_found: false, later_save_preserved: true` |

## Isolated Disabled-Guard Controls (all identical at `w=1` and `w=4`, all exit `1`)

| Control Binary | SHA-256 prefix | Result (`p / f / ig / fi / uv`) | Exact Targeted Failures Caught |
| --- | --- | --- | --- |
| `ctrl-no-liveness-distinction` (+probe) | `1ece93c7…` (`4d86011d…`) | `11 / 4 / 0 / 0 / 0` | `live_barrier_undo_refused_and_finishes`, `live_barrier_cancel_and_reopen`, `live_barrier_kill_and_reopen`, `mixed_live_and_incomplete_scoped_messages` |
| `ctrl-no-unknown-liveness-guard` | `8daa8392…` | `11 / 4 / 0 / 0 / 0` | `unavailable_liveness_missing`, `unavailable_liveness_unreadable`, `unavailable_liveness_symlink`, `unavailable_liveness_hardlink` |
| `ctrl-no-nlink-lock-check` | `fce5dea3…` | `14 / 1 / 0 / 0 / 0` | `unavailable_liveness_hardlink` |
| `ctrl-no-scope-classify` (+probe) | `66611539…` (`b3e51253…`) | `14 / 1 / 0 / 0 / 0` | `mixed_live_and_incomplete_scoped_messages` |
| `ctrl-no-originating-liveness` | `f677d52f…` | `14 / 1 / 0 / 0 / 0` | `originating_op_live_message` |
| `ctrl-no-perfile` (via `undo-cand`) | `6b350d58…` | `2 / 11 / 0 / 0 / 0` | All 11 per-file attribution cases |

## Remaining Risks & Next Falsifiable Test

- **Joint journal+checksum rollback (`r51-rollback-cand-{1,4}w.json`, exit `1`) remains unresolved** and is intentionally retained: restoring both `operations.json` and `operations.json.lock` together hides unfinished work and admits a new write. Independent witness/generation state outside the restore set (owned by coordinator) is required.
- **`server.rs:673` merge context with `writers/`**: `attribution/candidate.patch` and `writers/evidence/candidate.patch` require carrying adjacent `CodeCompanionServer` fields when combined. `followup.patch` adds zero new conflict on the `assemble.py` combined copy.
- **Unverified environments**: CI runners, macOS, Windows, Android, HTTP MCP, live agents, and the 9 original lost concurrent saves / Round 52 held-editor regression remain open/unverified here.
- **Next falsifiable test**: combine the updated `writers-54` + `attribution/candidate.patch` + `followup.patch` in one clean disposable build with coordinator's supervised recovery witness, then rerun `clients.py probe`, `test_live_and_preimage.py`, `held.py`, and full-store rollback at `w=1` and `w=4`.
