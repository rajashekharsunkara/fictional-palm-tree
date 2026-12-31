# Stage 1 · Acceptance Follow-Up (`evaluation/stage1_parallel/acceptance/followup_54/`)

Status: **COMPLETE (assignment scope verified; Stage 1 remains OPEN)** — 2026-12-31.
All writes stayed strictly inside `evaluation/stage1_parallel/acceptance/followup_54/` and private temporary `/var/tmp` directories (cleaned up before closing). Original `evaluation/stage1_parallel/acceptance/` submission, manifests, failures, checkout sources, root docs, workflows, prior labs, and sibling `evaluation/stage1_parallel/*` remain strictly untouched. No Git staging, commits, pushes, merges, branch switches, remote access, credentials, devices, or real user data.

## Baseline & Frozen Spec

- Branch `integrate`, HEAD `e6fb6db48a58977004b854281ff48a10f32f38be` (27 `git status --short` entries unchanged).
- Local release binary: `code-companion-rs/target/release/code-companion` (`0938089008290510f9462f4ece4bb5f2acdbbb815bf7ca9501bc2bc8ec4611b4`).
- Fresh Round 52 combined binary (`evaluation/parallel_review/assemble.py`): `37530442b8bfa03e6e4b76362c4586e3a2be1a8f99a09491b42d44347a05a75e` (`build_inputs_sha256=296f276b990b00098f58b779a970dc02a9260ca52f3dfd23da36fa0331973b73`, 84 files).
- Frozen spec (hashed **before** running acceptance tests): `frozen_spec_v2.json` (`194ae0b1f02c36149874d1a8141d6b5f4775e01e3bd6f42ec3e4493335b8acfa`), `FROZEN_SPEC.md` (`a5331802fdef32858d8c068a964735e2d8e2d1dd8290bab14cd6d86960c1f2e4`).
- Environment: local Linux x86-64 host (not CI, not guest), Python `3.15.3`, `rustc 1.94.1`, `bubblewrap 0.13.1` (`BWRAP_OK`), `gcc`/`g++`, `git`.
- No new Rust candidate patch was created in `followup_54/`; `../candidate.patch` (`092dc107...`) remains unchanged and already passes `e2e_privacy_permission_error_injection` inside the Round 52 combined build.

## All 3 Round 52 Problems Reproduced (`evidence/r52_reproduction.json`)

1. **(a) Hardcoded table:** 14 hardcoded AST assignments in `../build_gaps.py:148-206`; private empty-evidence run exited `0` emitting hardcoded `fail` for `S1-CONC-01`, `S1-ATTR-01`, `S1-RECOV-01`, `S1-CONF-01`.
2. **(b) 40-entry manifest mismatch:** 39/40 match; `evidence/prior_claims_audit.json` recorded `d106be8b...` at `SHA256SUMS` seal, while file on disk is `1846b395...` with mtime **+69.722s later**. Private recomputation reproduces `1846b395...` byte-for-byte; historical bytes unavailable on disk; original preserved untouched.
3. **(c) `excluded.py` line-839 stop:** Reproduced at both `w=1` and `w=4` (`rc=1`, `e2e_provider_selected_excluded_and_nested_git` line 839) on fresh combined binary `37530442...`.

## Evidence-Derived Scorer & Controls (`evidence/scorer_controls.json`)

- `score_acceptance.py`: zero hardcoded verdicts; 9 provenance/consistency guards (`spec_hash`, `binary_hash`, `build_inputs_hash`, `worker_match`, `platform_env_match`, `interrupted`, `duplicate_conflict`, `missing_unverified`, `subchecks_reached`).
- `test_scorer.py`: `w=1` and `w=4` both passed **9/9** isolated disabled-guard adverse controls, **4/4** single-observation perturbation proofs, identical duplicate dedup, zero-evidence **25/25 `unverified`**, and `S1-INT-01` staying `unverified` when external suites are missing.

## Verified Results (see `README.md`, `GAPS_V2.md`, `gaps_v2.json`)

- **Local release (`09380890...`):**
  - `1w`: `original_21=18/3/0/0/0`, `diagnostic_6=2/4/0/0/0`, `fp=44/1/0/0/0` (`rs_03` hit `os error 5` reading `activity.jsonl`, preserved) → **25-row table: `14 pass / 5 fail / 0 ignored / 0 filtered / 6 unverified`**.
  - `4w`: `original_21=18/3/0/0/0`, `diagnostic_6=2/4/0/0/0`, `fp=45/0/0/0/0` → **25-row table: `15 pass / 4 fail / 0 ignored / 0 filtered / 6 unverified`**.
- **Fresh Round 52 combined (`37530442...`):**
  - `1w`: `original_21=19/2/0/0/0` (`e2e_privacy_permission_error_injection` PASS; line-839 stop reports `unreached_assertions`), `diagnostic_6=1/5/0/0/0` (all 6 reached independently; permitted selected trial output PASS, ordinary excluded write refused with bytes intact), `fp/plain_folder=10/0`, `fp/dirty_git=23/2` (`dg_nested_git_undo_last_edit`, `dg_excluded_undo_last_edit` refused), `fp/rollover_snapshots` timed out at 600s (`rc=124`, `interrupted=true`, rejected honestly by scorer) → **25-row table: `15 pass / 5 fail / 0 ignored / 0 filtered / 5 unverified`**.
  - `4w`: `original_21=19/2/0/0/0`, `diagnostic_6=1/5/0/0/0`, `fp/plain_folder=10/0`, `fp/dirty_git=23/2`, `fp/rollover_snapshots=8/2` (`rs_01` `preservation unavailable`, `rs_09` refused mutation on corrupt `checkpoints.git`) → **25-row table: `15 pass / 5 fail / 0 ignored / 0 filtered / 5 unverified`**.
- **Worker propagation verified empirically via `/proc/<pid>/task/*/comm`:** `1` → `tokio_rt_threads=2 (all=3)`, `4` → `tokio_rt_threads=5 (all=6)` (exact delta `±3`).
- **Secret/goal leak scan:** zero synthetic secret or goal note leaks across all `acceptance_v2.json` outputs.

## Coordinator Rerun Command

```bash
python3 -B evaluation/stage1_parallel/acceptance/followup_54/run_all.py \
  --binary <COMBINED_BIN> --name combined_next --target-role combined \
  --execution-env host --run-mode local --out <OUT_DIR>
```

## Remaining Limits & Next Falsifiable Test

- `S1-CONC-01`, `S1-ATTR-01`, `S1-RECOV-01`, `S1-CONF-01`, and `S1-PLAT-01` remain `unverified` until provenance-bound external/platform evidence JSONs are supplied.
- Local Linux x86-64 host only (not CI, not guest, not HTTP MCP, not live Claude/Codex, not macOS/Windows).
- Deferred `cc-storage/src/{checkpoint,ledger,lib}.rs` and `provider_fixes.patch` permission-discard sites remain open.
- Next falsifiable test: run `run_all.py` on the next release-profile combined build with `--external` suites attached and verify `rs_01`, `rs_03`, `rs_09`, `dg_nested_git_undo_last_edit`, and `dg_excluded_undo_last_edit`.
