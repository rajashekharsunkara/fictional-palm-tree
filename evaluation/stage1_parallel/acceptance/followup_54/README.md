# Stage 1 Acceptance Follow-Up (`followup_54/`)

Independent, evidence-derived Stage 1 acceptance runner, scorer, Round 52 reproduction audit, and provider/excluded-output diagnostics. **Stage 1 remains OPEN.** Local Linux x86-64 host results only (not CI, not guest unless explicitly labeled).

No Rust sources were modified in `followup_54/` — no new Rust candidate patch is introduced here. The prior privacy fix (`../candidate.patch`, `092dc107...`) remains unchanged and is already included in the fresh Round 52 combined build assembled via `evaluation/parallel_review/assemble.py`.

## One-Command Rerun (Next Combined Build)

```bash
python3 -B evaluation/stage1_parallel/acceptance/followup_54/run_all.py \
  --binary <COMBINED_BIN> \
  --name combined_next \
  --target-role combined \
  --execution-env host \
  --run-mode local \
  --out <OUT_DIR>
```

Optional flags: `--build-inputs-sha256 <SHA256>`, `--external <EXT_SUITE_JSON>` (repeatable, must match exact `binary_sha256`, `workers`, `platform`, `execution_env`, `run_mode`, `run_complete=true`), `--platform-evidence <PLAT_JSON>`.

## Verify Frozen Spec & Scorer Controls

```bash
(cd evaluation/stage1_parallel/acceptance/followup_54 && sha256sum -c frozen_spec.sha256 && sha256sum -c SHA256SUMS)
python3 -B evaluation/stage1_parallel/acceptance/followup_54/test_scorer.py --out /var/tmp/scorer_controls.json
python3 -B evaluation/stage1_parallel/acceptance/followup_54/reproduce_r52.py --out /var/tmp/r52_repro.json
```

## Round 52 Problems Reproduced (Original Files Preserved Unchanged)

See [evidence/r52_reproduction.json](evidence/r52_reproduction.json):

1. **Hardcoded 25-row classifications (`build_gaps.py:148-206`):** 14 hardcoded AST assignments (`fail` / `unverified`). Running a private copy of `build_gaps.py` with **zero evidence files** still exited `0` and emitted hardcoded `fail` for `S1-CONC-01`, `S1-ATTR-01`, `S1-RECOV-01`, and `S1-CONF-01`.
2. **Historical 40-entry `SHA256SUMS` mismatch:** 39/40 entries match. Only `evidence/prior_claims_audit.json` mismatches: `SHA256SUMS` recorded `d106be8bcb6e871b22135b757a072e717c952cba8f1329f946267c678d6f57d8`, whereas the file on disk has SHA-256 `1846b39599d0fc2c267f5a7428ca9de76fef6d87f50f94428d478d60385cbd88` and mtime **+69.722s after `SHA256SUMS`**. Re-running `audit_prior_claims.py` into private storage reproduces the current file byte-for-byte (`recomputed_matches_current_file: true`). Historical `d106be8b...` bytes are unavailable on disk. Original submission and manifest remain untouched.
3. **`excluded.py` assertion stop (`line 839`):** Reproduced on the fresh Round 52 combined binary (`37530442...`) at both `w=1` and `w=4` (`rc=1`, `AssertionError: assert not c.call_tool("write_file", {"file_path": "dist/bundle.js", "content": DIST_V1})[1]`), stopping before `post_restart_undo_excluded_dist`, `hostile_fsmonitor_blocked`, `nested_repositories_meta`, and `dist_omitted_in_baseline`.

## Frozen Spec & Evidence-Derived Scorer

- Spec: [frozen_spec_v2.json](frozen_spec_v2.json) (`194ae0b1f02c36149874d1a8141d6b5f4775e01e3bd6f42ec3e4493335b8acfa`), [FROZEN_SPEC.md](FROZEN_SPEC.md) (`a5331802fdef32858d8c068a964735e2d8e2d1dd8290bab14cd6d86960c1f2e4`), hashed **before** testing release or combined binaries.
- Scorer: [score_acceptance.py](score_acceptance.py) — zero hardcoded verdicts. Enforces 9 guards (`spec_hash`, `binary_hash`, `build_inputs_hash`, `worker_match`, `platform_env_match`, `interrupted`, `duplicate_conflict`, `missing_unverified`, `subchecks_reached`). Missing observations stay `unverified`.
- Controls: [test_scorer.py](test_scorer.py) → [evidence/scorer_controls.json](evidence/scorer_controls.json): **9/9** isolated disabled-guard adverse controls sensitive, **4/4** single-observation perturbations change only the directly bound row, identical duplicates deduplicated, zero-evidence yields **25/25 `unverified`**, `S1-INT-01` stays `unverified` when external suites are missing — identical at `w=1` and `w=4`.

## Verified Results (Local Linux x86-64, Not CI; `passed / failed / ignored / filtered / unverified`)

### Binaries & Worker Propagation

- **Local release:** `code-companion-rs/target/release/code-companion` (`0938089008290510f9462f4ece4bb5f2acdbbb815bf7ca9501bc2bc8ec4611b4`)
- **Fresh Round 52 combined build:** `evaluation/parallel_review/assemble.py` (`37530442b8bfa03e6e4b76362c4586e3a2be1a8f99a09491b42d44347a05a75e`; 84-file `build_inputs_sha256=296f276b990b00098f58b779a970dc02a9260ca52f3dfd23da36fa0331973b73`)
- **Worker propagation verified via `/proc/<pid>/task/*/comm`:** `TOKIO_WORKER_THREADS=1` → 2 `tokio-rt-worker` threads (`all_threads=3`); `TOKIO_WORKER_THREADS=4` → 5 `tokio-rt-worker` threads (`all_threads=6`, exact delta `±3`). See [evidence/versions_and_hashes.json](evidence/versions_and_hashes.json).

### Per-Suite Counts

| Binary | Workers | Suite | Passed | Failed | Ignored | Filtered | Unverified | Exit |
|---|---:|---|---:|---:|---:|---:|---:|---:|
| `release` | 1 | `original_21` | 18 | 3 | 0 | 0 | 0 | 1 |
| `release` | 1 | `diagnostic_6` | 2 | 4 | 0 | 0 | 0 | 1 |
| `release` | 1 | `folder_providers` (`10+25+10`) | 44 | 1 | 0 | 0 | 0 | `pf=0, dg=0, rs=1` |
| `release` | 4 | `original_21` | 18 | 3 | 0 | 0 | 0 | 1 |
| `release` | 4 | `diagnostic_6` | 2 | 4 | 0 | 0 | 0 | 1 |
| `release` | 4 | `folder_providers` (`10+25+10`) | 45 | 0 | 0 | 0 | 0 | `pf=0, dg=0, rs=0` |
| `combined_r52` | 1 | `original_21` | 19 | 2 | 0 | 0 | 0 | 1 |
| `combined_r52` | 1 | `diagnostic_6` | 1 | 5 | 0 | 0 | 0 | 1 |
| `combined_r52` | 1 | `fp/plain_folder` (10) | 10 | 0 | 0 | 0 | 0 | 0 |
| `combined_r52` | 1 | `fp/dirty_git` (25) | 23 | 2 | 0 | 0 | 0 | 1 |
| `combined_r52` | 1 | `fp/rollover_snapshots` (10) | 0 | 0 | 0 | 0 | 10 (timed out 600s) | 124 |
| `combined_r52` | 4 | `original_21` | 19 | 2 | 0 | 0 | 0 | 1 |
| `combined_r52` | 4 | `diagnostic_6` | 1 | 5 | 0 | 0 | 0 | 1 |
| `combined_r52` | 4 | `fp/plain_folder` (10) | 10 | 0 | 0 | 0 | 0 | 0 |
| `combined_r52` | 4 | `fp/dirty_git` (25) | 23 | 2 | 0 | 0 | 0 | 1 |
| `combined_r52` | 4 | `fp/rollover_snapshots` (10) | 8 | 2 | 0 | 0 | 0 | 1 |

### Notable Preserved Failures

- **`release` `1w` `fp/rollover_snapshots` (`rs_03_trial_rollover_501_cycles_plain_folder`):** `Activity ledger write failed: activity ledger chain verification failed: failed to read activity log: Input/output error (os error 5)` (preserved untouched; caused `S1-PROV-01` to score `fail` at `w=1` vs `pass` at `w=4`).
- **`combined_r52` `1w` & `4w` `diag_excluded_ordinary_write`:** Refused ordinary write to pre-existing excluded `dist/bundle.js` (bytes intact), while `diag_excluded_permitted_selected_output` **passed** (isolated trial edit + restart undo works, unselected `build/app.out` refused, source project unchanged).
- **`combined_r52` `1w` & `4w` `fp/dirty_git` (23/25):** `dg_nested_git_undo_last_edit` (`sub/inner.py`) and `dg_excluded_undo_last_edit` (`dist/bundle.js`) refused by pre-edit capture exclusion.
- **`combined_r52` `1w` `fp/rollover_snapshots`:** Hit 600s timeout (`rc=124`, unoptimized debug build; preserved as `run_complete=false, interrupted=true, timed_out=true`). `run_all.py` was hardened to catch `TimeoutExpired` and emit that record without aborting later suites.
- **`combined_r52` `4w` `fp/rollover_snapshots` (8/10):** `rs_01_ordinary_rollover_505_edits_task_status_and_undo` (`preservation unavailable, inspect private copies` at edit 8) and `rs_09_write_while_checkpoints_corrupted_marks_partial` (refused mutation when `checkpoints.git` corrupted).
- **Both binaries (`1w` & `4w`):** `diag_nested_git_boundaries` (missing `nested_repositories` metadata; `hostile_fsmonitor_blocked=true`), `diag_tracked_dist_baseline_verify` (tracked `dist/bundle.js` omitted in baseline rerun), `diag_missing_snapshot_rs04` (`doctor` rc 0, `task status` unchecked; live bytes safe), `diag_rollover_incomplete_undo_rs02` (second undo returns `isError=false`; live bytes safe).

### Evidence-Derived 25-Row Table Summary ([GAPS_V2.md](GAPS_V2.md) / [gaps_v2.json](gaps_v2.json))

| Column | Passed | Failed | Ignored | Filtered | Unverified |
|---|---:|---:|---:|---:|---:|
| `release_1w` | 14 | 5 | 0 | 0 | 6 |
| `release_4w` | 15 | 4 | 0 | 0 | 6 |
| `combined_r52_1w` | 15 | 5 | 0 | 0 | 5 |
| `combined_r52_4w` | 15 | 5 | 0 | 0 | 5 |

## Remaining Risks & Next Falsifiable Test

- External suites (`S1-CONC-01`, `S1-ATTR-01`, `S1-RECOV-01`, `S1-CONF-01`) remain `unverified` here until run with provenance-bound JSON outputs passed via `--external`.
- Non-Linux targets, HTTP MCP, live Claude/Codex sessions, guest runs, and remote CI remain `unverified` (`S1-PLAT-01`).
- Deferred discarded-permission sites in `cc-storage/src/{checkpoint,ledger,lib}.rs` and `evaluation/provider_fixes/evidence/provider_fixes.patch` remain open.
- **Next falsifiable test:** Assemble the next combined build incorporating the Round 54 follow-ups and coordinator recovery-identity work, run `run_all.py --binary <NEXT_COMBINED_BIN> --name combined_next --target-role combined` in a release build (so `rollover_snapshots` finishes well under 600s) and supply provenance-bound `--external` outputs for `writers`, `attribution`, `recovery`, and `confirmation`. Check whether `rs_01`, `rs_03`, `rs_09`, `dg_nested_git_undo_last_edit`, and `dg_excluded_undo_last_edit` clear without weakening exclusions or timeouts.
