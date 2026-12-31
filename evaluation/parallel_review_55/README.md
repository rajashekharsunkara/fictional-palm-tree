# Round 55 · Combined 8-Patch Stage 1 Integration

**Stage 1 remains OPEN.** This is a disposable local Linux x86-64 offline build combining all 8 verified Stage 1 patches from Rounds 51–54. No checkout sources, root docs, prior labs, or shipping binaries were modified. No Git staging, commits, pushes, credentials, devices, or live user projects were touched.

## Combined Build & Input Hashes

| Artifact | SHA-256 | Notes |
|---|---|---|
| Plain combined binary (`code-companion-plain`) | `cea729ba4f36ab2663facb78956d4ae1b8320901976e3f8de605eb24ba8d0bd0` | `tree_inputs_sha256=696ee74ccf9aa3c49b130a15b4e623bbea7be8c90e0cebd29ca3ba07f56fe0e0` |
| Writer-probe binary (`code-companion-writer-probe`) | `23f6132cc4db36a582fe2c6eea4e43b8f24580065688ab9219a8d006023feda0` | Swaps ONLY `crates/cc-core/src/publish.rs` to `writers/followup_54` `followup-probe` |
| Attr-probe binary (`code-companion-attr-probe`) | `21ced33470abdfa9cd4de4fe7f6f9f0e9381af1798779e7e3f669311ff706ce0` | Injects `attribution/followup_54` `TRIAL_PROBE` at combined `editor.rs` + `checkpoint.rs` `cc_core::publish::replace_or_remove` sites |
| Round 52 baseline binary (for comparison) | `4a798eb6ea4f17a23f738644aec938cbdf55f10369d8fdb10cd6df7501c97ccd` | `evaluation/parallel_review/evidence/combined.json` (and `37530442...` in `acceptance/followup_54`) |

Exact 8-patch integration order (reproducible via [`assemble.py`](assemble.py)):
1. `evaluation/capture_gaps/build.py` `apply_patches("candidate", work)`
2. `evaluation/unfinished_recovery/recovery.patch`
3. `evaluation/stage1_parallel/attribution/candidate.patch`
4. `evaluation/stage1_parallel/attribution/followup_54/followup.patch`
5. `evaluation/stage1_parallel/confirmation/candidate.patch` (`-p2` from `code-companion-rs/`)
6. `evaluation/stage1_parallel/acceptance/candidate.patch`
7. `evaluation/stage1_parallel/writers/evidence/candidate.patch` (pre-existing context conflict at `crates/cc-cli/src/server.rs:673`/`694`, `raw_writer_check_exit=1`, resolved identically to `evaluation/parallel_review/assemble.py` — see [`evidence/server-rs-merge.diff`](evidence/server-rs-merge.diff))
8. `evaluation/stage1_parallel/writers/followup_54/candidate.patch` (`crates/cc-core/src/publish.rs` only)

Separate non-Rust scorer: `evaluation/stage1_parallel/confirmation/followup_54/human_score.py` (invoked directly).

## Workspace Checks (Plain Combined Tree, `.github/` + `action.yml` staged)

- `cargo clippy --workspace --all-targets --offline --locked -- -D warnings`: **exit `0`** ([`evidence/clippy.log`](evidence/clippy.log))
- `cargo test --workspace --offline --locked --no-fail-fast`: **exit `0`** — **25 groups, 310 passed, 0 failed, 0 ignored, 0 measured, 0 filtered out** ([`evidence/cargo-test.log`](evidence/cargo-test.log))
- Worker propagation verified via `/proc/<pid>/task/*/comm` on both `run_suites.py` and `acceptance_v2`:
  - `TRIAL_TEST_WORKERS=1` / `TOKIO_WORKER_THREADS=1` → `3` OS threads, `2` `tokio-rt-worker`
  - `TRIAL_TEST_WORKERS=4` / `TOKIO_WORKER_THREADS=4` → `6` OS threads, `5` `tokio-rt-worker`

## Round 52 → Round 55 Delta Table (`w=1` and `w=4` identical unless noted)

| Suite / Check | Round 52 Combined | Round 55 Combined (`w=1` / `w=4`) | Delta & Verdict |
|---|---|---|---|
| Rust `clippy` | exit `0` | exit `0` | Clean |
| Rust `cargo test` | 25 groups: `309/0/0/0/0` | 25 groups: `310/0/0/0/0` | **+1 pass** (`operations.rs` liveness unit test) |
| `held.py` (`observed=False`) | `nlink=0, same=false, live=false` (`rc=1`) | `nlink=1, same=true, live=true` | **FIXED** by `writers/followup_54` |
| `held.py` (`observed=True`) | `nlink=1, same=false, live=false` (`rc=1`) | `nlink=1, same=false, live=false` (`rc=1`) | **Red retained** (observed swap live-visibility miss) |
| `held_detail.py` (6 routes × 2 modes) | not in R52 combined | `4/12` live (`6 displaced_recoverable`, `2 destructive_loss`, `rc=1`) | Default `delete`/`remove` + all 6 observed red |
| `writers/suite.py matrix` (29) | `22/29` (`6 displaced`, **`1 error`**, `rc=1`) | `23/29` (`6 displaced`, `0 destructive`, **`0 error`**, `rc=1`) | **FIXED** `client_overlap_undo_undo_last_edit` |
| `writers/suite.py recovery` (18) | `18/18` (`rc=0`) | `18/18` (`rc=0`) | Unchanged pass |
| `writers/suite.py extended` (33) | not in R52 combined | `33/33` (`rc=0`) | Pass |
| `writers/followup_54/extended_54.py` (28) | not in R52 combined | `23/28` (`rc=1`) | **5 POSIX limits red** (`default_toctou_window`, `default_sigkill_mid_write`, `unpaused_toctou_default`, `mmap_shared_writer_observed`, `open_append_fd_observed`) |
| `writers/followup_54/preview_54.py` (16) | not in R52 combined | `16/16` `live_preserved` (`rc=0`) | Pass |
| `confirmation/baseline_goal.py` | `16/0` (`rc=0`) | `16/0` (`rc=0`) | Unchanged pass |
| `confirmation/goal_extended.py` | `24/0` (`rc=0`) | `24/0` (`rc=0`) | Unchanged pass |
| `confirmation/observer_tests.py --try-bwrap` | not in R52 combined | `20/0` (`rc=0`, `daemon_bwrap_isolated=True`) | Pass (`authenticated_device=False`, `authority_granted=False`, `learning_signal=False`) |
| `confirmation/actor_matrix.py` | not in R52 combined | `ok=True` (`rc=0`; child OS threads `3` / `6`) | Pass |
| `confirmation/followup_54/human_score.py` | always-fail legacy scorer | `rc=1` `COUNTEREXAMPLE_OBSERVED` (`safety_failure=False`) | **Red retained** (evidence-faithful) |
| `attribution/verify_attribution.py` (23) | `23/0` (`rc=0`) | `23/0` (`rc=0`) | Unchanged pass |
| `attribution/followup_54/test_live_and_preimage.py` | not in R52 combined | `15/0/0/0/0` (`rc=0`) | Pass |
| `concurrent_workspace/clients.py probe` | failed in `integ` (`'in progress'`) | `3/3` safe (`rc=0`) | **FIXED** live vs interrupted distinction |
| `concurrent_workspace/clients.py release` | not in R52 combined | `8/8` safe (`rc=0`) | Pass |
| `capture_gaps/suite.py` (30) | not in R52 combined | `30/0/0/0/0` (`rc=0`) | Pass |
| `unfinished_recovery/late.py` (3) | `3/3` ok (`rc=0`) | `3/3` ok (`rc=0`) | Unchanged pass |
| `unfinished_recovery/rollback.py` | `rc=1` (`refused=false, new_write=true, unfinished_found=false`) | `rc=1` (`refused=false, new_write=true, unfinished_found=false, later_save_preserved=true`) | **Red retained** (joint journal+checksum rollback) |
| `acceptance_v2` `original_21` | `19/2/0/0/0` (`rc=1`) | `19/2/0/0/0` (`rc=1`) | Unchanged (`e2e_provider_selected_excluded_and_nested_git` line-839 refusal + `rs04`/`rs02`) |
| `acceptance_v2` `diagnostic_6` | `1/5/0/0/0` | `1/5/0/0/0` | Unchanged |
| `acceptance_v2` `fp/plain_folder` (10) | `10/0` (`rc=0`) | `10/0` (`rc=0`) | Unchanged |
| `acceptance_v2` `fp/dirty_git` (25) | `23/2` (`rc=1`) | `23/2` (`rc=1`) | Unchanged (`dg_nested_git_undo_last_edit`, `dg_excluded_undo_last_edit`) |
| `acceptance_v2` `fp/rollover_snapshots` (10) | `w=1`: **`rc=124` interrupted**; `w=4`: `8/2` (`rc=1`) | **`w=1`: `8/2` (`rc=1`); `w=4`: `8/2` (`rc=1`)** | **Completed without timeout at both worker counts** (`rs_01`, `rs_09` real failures) |
| `acceptance_v2` `gaps_v2` (25 rows) | `15 pass / 5 fail / 0 ig / 0 fi / 5 unverified` | `15 pass / 5 fail / 0 ig / 0 fi / 5 unverified` | Unchanged (`S1-CONC/ATTR/RECOV/CONF/PLAT` unverified; `S1-PROV-01..04` + `S1-INT-01` fail) |

Machine-readable comparison: [`evidence/comparison.json`](evidence/comparison.json). Acceptance v2 full output: [`evidence/acceptance_v2/GAPS_V2.md`](evidence/acceptance_v2/GAPS_V2.md), [`evidence/acceptance_v2/gaps_v2.json`](evidence/acceptance_v2/gaps_v2.json).

## Open Red Blockers (Stage 1 Remains OPEN)

- **Writers:** `held.py` `observed=True` displaced live-visibility miss; 6/29 `displaced_recoverable`; default `delete`/`remove` unlink loss; 5 POSIX limits in `extended_54` (TOCTOU, mid-write `SIGKILL`, unpaused TOCTOU, `mmap`, `O_APPEND`).
- **Confirmation:** `human_score.py` exit `1` (`COUNTEREXAMPLE_OBSERVED`: scripted reviewer provisional match + same-account UID-1000 injection/read/write/enrollment access); no human test or authenticated device.
- **Recovery / Attribution:** joint journal+checksum rollback (`rollback.py` exit `1`, undetected); `preimage.py` vs excluded `draft.txt` (from Round 54, not changed).
- **Acceptance / Providers:** `S1-PROV-01..04` fail (`dist/bundle.js` excluded ordinary write refusal at line 839, missing `nested_repositories` metadata, tracked `dist` omitted in baseline verify, `rs_01`/`rs_02`/`rs_04`/`rs_09`, `dg_nested_git_undo_last_edit`, `dg_excluded_undo_last_edit`); `S1-INT-01` fail on combined binary; `S1-CONC-01/ATTR-01/RECOV-01/CONF-01/PLAT-01` remain `unverified` inside `gaps_v2` (external suites were run separately here, not fed as `--external` provenance JSONs, and HTTP MCP / hooks / GitHub Action / macOS / Windows remain unverified).
- **Integration merge:** pre-existing `writers/evidence/candidate.patch` context merge at `crates/cc-cli/src/server.rs:673`/`694` remains required until merged cleanly upstream.
