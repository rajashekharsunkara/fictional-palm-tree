# Stage 1 · acceptance (`evaluation/stage1_parallel/acceptance/`)

Status: **COMPLETE (assignment scope verified; Stage 1 remains OPEN)** — 2026-12-30.
All writes stayed strictly inside `evaluation/stage1_parallel/acceptance/` and disposable `/var/tmp` directories (zero leftover `/var/tmp/cc-a4-*` or `/var/tmp/cc-agent4-*` dirs). Shared sources (`code-companion-rs/`), root docs (`AGENTS.md`, `PROJECT_RECORD.md`, `PRODUCT_PLAN.md`, `STAGE1_AGENTS.md`), workflows, prior labs, and sibling `evaluation/stage1_parallel/{writers,confirmation,attribution}/` remain untouched. No Git staging, commits, pushes, merges, branch switches, network access, device interaction, or human-intent claims.

## Baseline & Frozen Requirements

- Branch `integrate`, HEAD `e6fb6db48a58977004b854281ff48a10f32f38be` (single worktree; uncommitted Round 20–51 local edits).
- Release executable: `code-companion-rs/target/release/code-companion` (SHA-256 `0938089008290510f9462f4ece4bb5f2acdbbb815bf7ca9501bc2bc8ec4611b4`, verified matching Round 42 and `evaluation/folder_providers/evidence/sources.sha256`).
- Recursive source inventory: `evidence/sources.sha256` (`75/75 OK`).
- Frozen requirements table (hashed **before** any release or candidate run): `requirements.json` (`1972acc33122f710fbf3bd00350e1cc2d3834d706e1369d9d4d1ddc1861ef609`) and `REQUIREMENTS.md` (`0189b16bf09bb7adf66aae87258d9134b8225755cd0ce08d609cfe53d91dc214`), verified via `requirements.sha256` (25 Stage 1 / §5.3 requirements + 6 later-stage rows separated).
- Prior manifests verified read-only: `folder_providers`, `provider_fixes`, `unfinished_recovery`, `writers`, `stage0`, `round42_review`.
- Environment: local Linux x86-64 (not CI), Python `3.15.3`, Git `2.56.1`, `pytest 9.2.0`, `bubblewrap 0.13.1`, `rustc`/`cargo 1.94.1`, `gcc`/`g++`. `TODOMVC_CHECKOUT` unset (offline disposable fixtures only).

## Verified Results (passed / failed / ignored / filtered / unverified kept separate)

| Suite / Target | Passed | Failed | Ignored | Filtered | Unverified | Exit | Evidence |
|---|---:|---:|---:|---:|---:|---:|---|
| `run_acceptance.py` · `release-restricted-1w` (`bwrap=False`) | 2 | 0 | 0 | 0 | 2 | 0 | `evidence/release-restricted-1w/acceptance.json` |
| `run_acceptance.py` · `release-restricted-4w` (`bwrap=False`) | 2 | 0 | 0 | 0 | 2 | 0 | `evidence/release-restricted-4w/acceptance.json` |
| `run_acceptance.py` · `release-1w` (working `bwrap`) | 18 | 3 | 0 | 0 | 0 | 1 | `evidence/release-1w/acceptance.json` |
| `run_acceptance.py` · `release-4w` (working `bwrap`) | 18 | 3 | 0 | 0 | 0 | 1 | `evidence/release-4w/acceptance.json` |
| `folder_providers` 45 cases · release `w=1` | 45 | 0 | 0 | 0 | 0 | 0 | `evidence/folder_providers-1w/*.json` |
| `folder_providers` 45 cases · release `w=4` | 45 | 0 | 0 | 0 | 0 | 0 | `evidence/folder_providers-4w/*.json` |
| `verify_privacy_controls.py` · 4 builds × `w=1,4` | 1 (sensitivity) | 0 | 0 | 0 | 0 | 0 | `evidence/privacy_controls.json` |
| `run_acceptance.py` · `candidate-1w` (`ed080288...`, `bwrap=True`) | 19 | 2 | 0 | 0 | 0 | 1 | `evidence/candidate-1w/acceptance.json` |
| `run_acceptance.py` · `candidate-4w` (`ed080288...`, `bwrap=True`) | 19 | 2 | 0 | 0 | 0 | 1 | `evidence/candidate-4w/acceptance.json` |
| Clean 2nd-copy Rust (`candidate.patch`, 25 groups) | 299 | 0 | 0 | 0 | 0 | 0 | `evidence/rust-workspace-check.txt` |
| Preserved attempt-1 Rust check (missing repo fixtures) | 296 | 3 | 0 | 0 | 0 | 101 | `evidence/rust-workspace-check-attempt1-missing-fixtures.txt` |
| Round 51 `score.py` (independent read-only rerun) | — | joint rollback (`[1,4]`) | — | — | — | 1 | `evidence/prior_claims_audit.json` |

### Requirement-level gap counts (`gaps.json` / `GAPS.md`, 25 frozen Stage 1 rows)

| Target | Passed | Failed | Ignored | Filtered | Unverified |
|---|---:|---:|---:|---:|---:|
| `release_1w` / `release_4w` | 15 | 8 | 0 | 0 | 2 |
| `privacy_candidate_1w` / `privacy_candidate_4w` | 16 | 7 | 0 | 0 | 2 |
| `writers_candidate` / `confirmation_candidate` / `attribution_candidate` / `combined_candidate` | 0 | 0 | 0 | 0 | 25 |

(The 2 `unverified` rows on release/privacy candidate are `S1-PLAT-01` and `S1-INT-01`. `folder_providers` 45/45 was reproduced on release only; candidate rerun command is recorded in `gaps.json`.)

### Worker propagation & isolation verification

- `meta_worker_propagation` empirically inspected `/proc/<pid>/task/*/comm`: `TOKIO_WORKER_THREADS=1` produced 2 `tokio-rt-worker` threads (`all_threads=3`) and `TOKIO_WORKER_THREADS=4` produced 5 `tokio-rt-worker` threads (`all_threads=6`, exact delta `±3`; `rmcp` stdio adds 1 blocking pool thread sharing the `tokio-rt-worker` comm name).
- Working `bwrap` (`e2e_isolation_working_bwrap`): real `run_command` and `verify --run-tests` succeeded, `.env` sentinel masked, external private marker unreadable, zero secret leaks.
- Restricted environment (`e2e_isolation_restricted_and_forced_fail`): natural sandbox (`bwrap: Function not implemented`), `CODE_COMPANION_TEST_FORCE_CLEANROOM_FAIL=1`, and `CODE_COMPANION_TEST_FORCE_LANDLOCK_FAIL=1` all refused `run_command`, failed closed on `verify` (`rc=1`) and `hook run-stop` (`rc=2`), created zero side-effect marker files, and warned in `doctor`.
- No replay isolation opt-out used anywhere (`audit_prior_claims.py` verified every `--unsafe-no-sandbox` occurrence in `run_acceptance.py` is a negative check proving `--observe-task` refuses it).

## Reproduced Product Defects & Prior-Claim Challenges

1. **Privacy-setting defect (`S1-PRIV-01`, newly reproduced on Round 42 release):**
   - `hook install --agent claude` created `config_dir` at **`0o755`** even without fault injection.
   - Under `LD_PRELOAD` `EPERM` (`inject_perm_fail.c`): `token create` exited **`0`** leaving `config_dir` `0o755` (`cc-core/src/tokens.rs:173`); `hook install` exited **`0`** leaving `config_dir` `0o755` and `hook_signing.key` **`0o644`** (world-readable secret key! `cc-verify/src/hooks.rs:483-484,506`).
   - Single-guard controls (`evidence/privacy_controls.json`, `control_sensitivity_verified=True`): `disabled_tokens` (`0d39ce85...`) failed only `token_refuses_dir_eperm`; `disabled_hooks` (`1e89ba3f...`) failed only `hook_refuses_dir_eperm` & `hook_refuses_key_eperm`; `patched` (`ed080288...`) passed **5/5** identically at `w=1` and `w=4` with `rc=1` and zero files written under `EPERM`.
2. **Deferred discarded-permission sites (not touched to stay minimal / avoid Agent 1 & 3 overlap):**
   - Working tree: `cc-storage/src/checkpoint.rs:1412,1417`, `cc-storage/src/ledger.rs:294`, `cc-storage/src/lib.rs:171`.
   - Unintegrated patch (`REVIEW.md` item 4): `evaluation/provider_fixes/evidence/provider_fixes.patch` lines `2659-2670, 2872-2873, 2881, 2911` (`set_owner_only` discards `fs::set_permissions` errors). Must be hardened before integrating `provider_fixes.patch`.
3. **Reproduced Stage 1 provider gaps (release & privacy candidate, identical at `w=1,4`):**
   - `S1-PROV-02`: no non-Git plain-folder `verify` provider (`pf_07`–`pf_09` fail closed cleanly; no `.git` initialized).
   - `S1-PROV-03`: `nested_repositories_meta=False`, `dist_omitted_in_baseline=True` (`hostile_fsmonitor_blocked=True`).
   - `S1-PROV-04`: `rs_04` (`doctor` rc `0`, `task status` unchecked on deleted `checkpoints.git`), `rs_02` (second restart undo on mixed rolled-over file returns `isError: false`, `"Nothing to undo for 'mixed.txt': all recorded AI edits have already been undone."`). Live bytes stayed safe in all cases.
4. **Prior open Stage 1 blockers preserved red:** `S1-CONC-01` (release 20/29, exit 1), `S1-ATTR-01` (release 0/13), `S1-RECOV-01` (Round 51 `score.py` rerun exit 1, joint rollback), `S1-CONF-01` (automated reviewer fails human intent exit 1; Round 46 phone unavailable), and historical Round 26/28 OAuth proxy-trust baseline failures noted under `S1-SEC-01`.

## Candidate Patch & Integration Contract

- **Patch:** `candidate.patch` (`092dc107813e81fdb4ed433808c5942fee2b887289dc3b906314170673786f9f`), zero prerequisites, zero `Cargo.toml`/`Cargo.lock` changes, applies cleanly to Round 42 working tree with `git apply --check --whitespace=error`.
- **Exact 2 files touched (ZERO overlap with Agents 1, 2, or 3):**
  1. `crates/cc-core/src/tokens.rs` (`write_secure_json`: `DirBuilderExt::mode(0o700)`, symlink rejection, propagated `0o700` `set_permissions` error, `create_new(true)` temp file cleanup, +1 unit test)
  2. `crates/cc-verify/src/hooks.rs` (`ensure_owner_only_dir`, error-returning `set_owner_only_permissions`, atomic `0o600` temp-file write+rename for `hook_signing.key`, +1 unit test)
- **Clean second-copy verification (`evidence/rust-workspace-check.txt`):** `git_apply_check rc=0`, `git_apply rc=0`, `cargo_clippy --workspace --all-targets --offline --locked -- -D warnings rc=0`, `cargo_test --workspace --offline --locked --no-fail-fast rc=0` (**299 passed, 0 failed, 0 ignored, 0 filtered** across 25 groups; both new privacy tests verified present). Note: attempt 1 (`rust-workspace-check-attempt1-missing-fixtures.txt`) failed 3/299 strictly due to missing `action.yml`, `scripts/e2e_smoke.py`, and `.github/workflows/release.yml` in `copy_rust_workspace`; fixed and preserved.
- **Prototype vs. product & local vs. CI:** `candidate.patch` is a disposable-tested product patch candidate (not shipped); `run_acceptance.py`, `oracle.py`, and `verify_privacy_controls.py` are independent evaluation harness scripts; all runs are local Linux x86-64 only (no remote CI, macOS, Windows, HTTP MCP, or live agent sessions).

## Coordinator Rerun Commands & Next Falsifiable Test

- **Combined binary acceptance (`w=1` and `w=4`):**
  `python3 -B evaluation/stage1_parallel/acceptance/run_acceptance.py --binary <COMBINED_BIN> --workers 1 --mode full --tmp-dir /var/tmp --label combined-1w --out <OUT_1W>`
  `python3 -B evaluation/stage1_parallel/acceptance/run_acceptance.py --binary <COMBINED_BIN> --workers 4 --mode full --tmp-dir /var/tmp --label combined-4w --out <OUT_4W>`
- **Provider suite on candidate/combined binary:**
  `FOLDER_PROVIDERS_BIN=<COMBINED_BIN> TRIAL_TEST_WORKERS=1 PYTHONDONTWRITEBYTECODE=1 python3 -B evaluation/folder_providers/{plain_folder,dirty_git,rollover_snapshots}.py --output <OUT>/...` (repeat with `TRIAL_TEST_WORKERS=4`).
- **Quick manifest check:**
  `(cd evaluation/stage1_parallel/acceptance && sha256sum --quiet -c requirements.sha256 && sha256sum --quiet -c SHA256SUMS)`
- **Next falsifiable test:** Apply `writers`, `confirmation`, `attribution`, `acceptance`, and the coordinator's independent Round 51 recovery evidence store in one disposable build; run `run_acceptance.py` at `w=1,4`, fix the deferred `cc-storage/src/{checkpoint,ledger,lib}.rs` and `provider_fixes.patch` permission-discard sites, and inject `EPERM` on snapshot creation + joint journal/checksum rollback outside the restored workspace. **Do not close Stage 1 until every red row clears on real evidence.**
