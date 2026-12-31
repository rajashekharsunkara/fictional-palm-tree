# Stage 1 · Agent 1 follow-up after Round 54 (`followup_54/`)

**Prototype / disposable local Linux x86-64 evaluation only — nothing shipped, Stage 1 remains OPEN.**
Written strictly inside `evaluation/stage1_parallel/writers/followup_54/` and private `/var/tmp` storage. Original `evaluation/stage1_parallel/writers/` submission (`SHA256SUMS` OK), checkout sources, root docs, workflows, prior labs, and sibling `evaluation/stage1_parallel/*` folders were kept read-only.

## Executive Summary

1. **Round 52 regression reproduced (`evaluation/parallel_review/held.py`):**
   - Local release (`09380890...`): `observed=False` and `observed=True` both preserved the later save on the live path (`links_before_close=1, same_inode=true, live_after_close=true`, exit `0`). Across all 6 routes in `held_detail.py`, release preserved `write`/`replace`/`undo` (`6/12`) and lost `restart`/`delete`/`remove` (`6/12` `destructive_loss`, `nlink=0`).
   - Original writer candidate (`8e1315ec...`, `writers/evidence/candidate.patch`) and Round 52 combined build (`08eab7ec...`, `parallel_review/assemble.py`): BOTH failed `held.py` identically at `1w` and `4w` (`observed=False`: `nlink=0, same_inode=false, live_after_close=false` — **new true-loss regression**; `observed=True`: `nlink=1, same_inode=false, live_after_close=false` — displaced recoverable). Across all 6 routes in `held_detail.py`: `0/12` live (`6 destructive_loss, 6 displaced_recoverable`).
2. **Smallest incremental fix (`candidate.patch`, `ff5a19a2...`, 116 lines, `crates/cc-core/src/publish.rs` only):**
   - **Default mode (`publish_unobserved`, no `--observe-task`):** Preserves the existing inode for regular single-link files via `openat2(O_RDWR, BENEATH|NO_SYMLINKS|NO_XDEV)` + pre-write identity/bytes check (`DEFAULT_PRE_CHECK`) + in-place write (`DEFAULT_KEEP_INODE`), instead of `RENAME_EXCHANGE` + `unlink`. Keeps `O_CREAT|O_EXCL` for new files.
   - **Observed mode (`replace_or_remove`, `--observe-task`):** Unchanged atomic `RENAME_EXCHANGE` + `0400` sealed private retention + Round 41/42 checks.
   - **Result:** Fixes the Round 52 default-mode regression (`held.py` `observed=False`: `nlink=1, same_inode=true, live_after_close=true`; `held_detail.py` `4/12` live — also preserving default-mode `restart` where release's `checkout-index` unlinked it!). Keeps `observed=True` `held.py` (`nlink=1, same_inode=false, live_after_close=false`) and the 29-case direct matrix (`23/29`, `6 displaced_recoverable`) **visibly red**.
   - **Zero `server.rs` overlap:** Touches ONLY `crates/cc-core/src/publish.rs`. Requires `writers/evidence/candidate.patch` (`9ef34af3...`). Applies cleanly (`git apply --check --whitespace=error`) on top of BOTH standalone `writers/` and Round 52's `assemble.py` combined tree (zero new conflicts; leaves `server.rs` attribution wholly to Agent 3).
   - **No Round 40 lease guard:** `F_SETLEASE` refusal is NOT used anywhere for blocking handles.
3. **Why direct POSIX editing cannot satisfy all five properties simultaneously (empirical comparisons):**
   - **`exp-retain-both`** (`RENAME_EXCHANGE` + bounded `0400` retention in both modes): eliminates `nlink=0` on writes, **still fails** `held.py` live visibility in both modes (`0/12` live, `10 displaced_recoverable, 2 destructive_loss`), **and breaks ordinary editing at edit #9** (`ten_sequential_default_edits`: `8/10`, `early_refusal`, slot cap 8).
   - **`exp-inplace-both`** (guarded in-place write in both modes + backup copy in `slot/old`): passes `held.py` in both modes (`nlink=1, same_inode=true, live_after_close=true`), **but fails** `delete`/`remove` (`8/12` live), fails `matrix` (`14/29`: `12` errors, `1 destructive_loss`, `2 displaced_recoverable`), and fails `extended_54` (`21/28`: `default_toctou_window`, `default_sigkill_mid_write`, `unpaused_toctou_default`, `observed_sigkill_{detached,post_seal}`, `targeted_multi_file_undo_observed`, `positive_same_fs_observed`).
   - **Isolated preview (`preview_54.py`, `trial create` + `trial serve`):** **`16/16` `live_preserved`** on both `release` and `followup` at `1w` and `4w` (all 9 original failing inputs + all 6 held-handle routes after ack + `mmap(MAP_SHARED)` writer), keeping original bytes, inode identity, `nlink=1`, and sibling untouched.

## Exact Versions, Checksums & Patch Order

See [evidence/versions.txt](evidence/versions.txt) and [evidence/binaries.json](evidence/binaries.json):
- Platform: `Linux 7.3.10-300.fc45.x86_64 x86_64 GNU/Linux` (local host, NOT CI, NOT macOS/Windows/Android).
- Toolchain: `rustc 1.94.1`, `cargo 1.94.1`, `clippy 0.1.94`, `Python 3.15.3`.
- Base: `integrate` @ `e6fb6db48a58977004b854281ff48a10f32f38be` (local working tree through Round 54; `writers/evidence/sources.sha256` `70/70 OK`).
- Release binary: `0938089008290510f9462f4ece4bb5f2acdbbb815bf7ca9501bc2bc8ec4611b4` (`baseline-probe`: `cf9d1fc2...`).
- Patch application order (standalone):
  1. `evaluation/stage1_parallel/writers/evidence/candidate.patch` (`9ef34af3cea6a009ebc514a77035133701a9f672b76a47fd91f6c2dfcf4b3e26`)
  2. `evaluation/stage1_parallel/writers/followup_54/candidate.patch` (`ff5a19a2ad4c761449ef29516f56b31c1f9362bdc9fd0f6443c4b251d084a791`, `crates/cc-core/src/publish.rs` only)
- Patch application order (Round 52 combined via `evaluation/parallel_review/assemble.py`):
  1. `evaluation/unfinished_recovery/recovery.patch`
  2. `evaluation/stage1_parallel/attribution/candidate.patch` (and Agent 3's `followup_54/followup.patch` if integrating follow-ups — zero overlap with `publish.rs`)
  3. `evaluation/stage1_parallel/confirmation/candidate.patch` (`-p2`)
  4. `evaluation/stage1_parallel/acceptance/candidate.patch`
  5. `evaluation/stage1_parallel/writers/evidence/candidate.patch` (with the existing Round 52 `server.rs:673`/`694` context fix for adjacent attribution fields)
  6. `evaluation/stage1_parallel/writers/followup_54/candidate.patch` (applies cleanly with `--whitespace=error`, **zero** new conflict)

## Worker Setting Propagation

Verified directly via `/proc/<pid>/task/*/comm` ([evidence/worker-propagation.json](evidence/worker-propagation.json)):
- `evaluation/cancellation/windows.py:46` maps `TRIAL_TEST_WORKERS` → `TOKIO_WORKER_THREADS` in child env (`preview_54.py` exports both explicitly).
- `TRIAL_TEST_WORKERS=1` (`TOKIO_WORKER_THREADS=1`): `3` OS threads (`followup-plain` + `2` `tokio-rt-worker`).
- `TRIAL_TEST_WORKERS=4` (`TOKIO_WORKER_THREADS=4`): `6` OS threads (`followup-plain` + `5` `tokio-rt-worker`).
- Every suite below produced **identical results at `w=1` and `w=4`** ([evidence/summary.json](evidence/summary.json)).

## Measured Results (`TRIAL_TEST_WORKERS=1` and `4` identical; `0` ignored, `0` filtered, `0` unverified unless noted)

| Suite / Binary | Passed | Failed | Displaced recov. | True loss | Early refusal / err | Unreached barrier | Exit |
|---|---:|---:|---:|---:|---:|---:|---:|
| `held.py` — `release` (`09380890`) | 2/2 | 0 | 0 | 0 | 0 | 0 | 0 |
| `held.py` — `orig-writer` (`8e1315ec`) | 0/2 | 2 | 1 (obs) | 1 (def, `nlink=0`) | 0 | 0 | 1 |
| `held.py` — `combined` (`08eab7ec`) | 0/2 | 2 | 1 (obs) | 1 (def, `nlink=0`) | 0 | 0 | 1 |
| `held.py` — **`followup`** (`f85dbbfc`) | **1/2** (def live!) | 1 (obs) | 1 (obs) | **0** | 0 | 0 | 1 |
| `held.py` — `exp-retain-both` (`c1e8afb2`) | 0/2 | 2 | 2 | 0 | 0 | 0 | 1 |
| `held.py` — `exp-inplace-both` (`647ab975`) | 2/2 | 0 | 0 | 0 | 0 | 0 | 0 |
| `held_detail.py` (6 routes × 2 modes) — `release` | 6/12 | 6 | 0 | 6 (`restart/del/rem`) | 0 | 0 | 1 |
| `held_detail.py` — `orig-writer` | 0/12 | 12 | 6 (obs) | 6 (def) | 0 | 0 | 1 |
| `held_detail.py` — `combined` | 0/12 | 12 | 6 (obs) | 6 (def) | 0 | 0 | 1 |
| `held_detail.py` — **`followup`** | **4/12** | 8 | 6 (obs) | 2 (def `del/rem`) | 0 | 0 | 1 |
| `held_detail.py` — `exp-retain-both` | 0/12 | 12 | 10 | 2 (def `del/rem`) | 0 | 0 | 1 |
| `held_detail.py` — `exp-inplace-both` | 8/12 | 4 | 2 (obs `del/rem`) | 2 (def `del/rem`) | 2 | 0 | 1 |
| `matrix` (29 ordinary schedules) — `release` | 20/29 | 9 | 0 | 9 | 0 | 0 | 1 |
| `matrix` — `orig-writer` | 23/29 | 6 | 6 | 0 | 0 | 0 | 1 |
| `matrix` — `combined` | 22/29 | 7 | 6 | 0 | 1 (`overlap_undo` attr.) | 0 | 1 |
| `matrix` — **`followup`** | **23/29** | 6 | 6 | **0** | 0 | 0 | 1 |
| `matrix` — `exp-inplace-both` | 14/29 | 15 | 2 | 1 | 12 (slot audit err) | 0 | 1 |
| `recovery` (18 offline recovery) — **`followup`** | **18/18** | 0 | — | 0 | 0 | 0 | 0 |
| `extended` (33 original writers checks) — **`followup`** | **33/33** | 0 | — | 0 | 0 | 0 | 0 |
| `extended_54` (28 checks) — **`followup`** | **23/28** | 5 | 8 (6 sigkill+2 obs) | 3 (TOCTOU/mid/unp) | 1 (paused before) | 0 | 1 |
| `extended_54` (28 checks) — `exp-inplace-both` | 21/28 | 7 | 4 | 5 | 1 | 2 (`det/post_seal`) | 1 |
| `extended_54` (26 checks, no TOCTOU) — `exp-retain-both` | 19/26 | 7 | 9 | 2 | 2 (incl. edit #9) | 0 | 1 |
| `preview_54` (16 isolated preview) — `release` | **16/16** | 0 | 0 | 0 | 0 | 0 | 0 |
| `preview_54` (16 isolated preview) — **`followup`** | **16/16** | 0 | 0 | 0 | 0 | 0 | 0 |
| `controls_54` (9 disabled-guard controls) — **`followup`** | **9/9 verified** | 0 | — | — | — | — | 0 |

### Breakdown of the 5 `extended_54` failures on `followup` (deliberately kept red)
1. `default_toctou_window` (`destructive_loss`): editor wrote `OTHER` after `DEFAULT_PRE_CHECK` and before `write_all` — pure POSIX TOCTOU window in default in-place mode.
2. `default_sigkill_mid_write` (`destructive_loss`): `SIGKILL` at `default_mid_write` left `live_len=4097` (`before=11`, `after=8194`, `atomic=False`) — in-place writes are not crash-atomic.
3. `unpaused_toctou_default` (`destructive_loss`, 40/40): concurrent save landed before `editor.rs` read `before_bytes`, so `write_file` treated it as the baseline and overwrote it in-place (vs `unpaused_toctou_observed`: `0/40` `destructive_loss`, `40/40` `displaced_recoverable`).
4. `mmap_shared_writer_observed` (`displaced_recoverable`): closed/active `MAP_SHARED` mapping stayed attached to `slot/old` (`nlink=1, same_inode=false, live_matches_mmap=false, retained_match=true`).
5. `open_append_fd_observed` (`displaced_recoverable`): pre-opened `O_APPEND` fd wrote to `slot/old` (`nlink=1, same_inode=false, live_has_suffix=false`).

### 9 isolated disabled-guard adverse controls (`controls-54-{1,4}w.json`, `0` missed, `0` extra)
- **NEW** `ctrl-default-exchange-unlink` (`ff98dae86c90`): reverts `DEFAULT_KEEP_INODE` → reproduces Round 52 regression on `held_detail(write)` (`observed=False`: `nlink=0, same_inode=false, live_after_close=false, destructive_loss`).
- **NEW** `ctrl-default-no-precheck` (`4e3ec2a7937f`): disables `DEFAULT_PRE_CHECK` → `default_before_paused` becomes `destructive_loss`.
- **Restored original 7 controls:** `ctrl-no-post-check` (`6/6`), `ctrl-destructive-unlink` (`2/2`), `ctrl-unsealed` (`9/9`), `ctrl-unguarded-mode` (`1/1`), `ctrl-no-live-recheck` (`1/1`), `ctrl-unbounded` (`4/4`), `ctrl-leaky` (`10/10`).

### Second clean disposable copy Rust verification
- **Final clean-copy run ([evidence/rust-workspace-check.txt](evidence/rust-workspace-check.txt)):** `writers/evidence/candidate.patch` + `followup_54/candidate.patch` on a fresh copy with `.github/` and `action.yml` staged (btrfs-reflink `target/` seed for untouched crates.io deps, all workspace crates checked/tested):
  - `git apply --check --whitespace=error followup_54/candidate.patch`: exit `0`.
  - `cargo clippy --workspace --all-targets --offline --locked -- -D warnings`: exit `0`.
  - `cargo test --workspace --offline --locked --no-fail-fast`: exit `0` (**25 groups, `299` passed, `0` failed, `0` ignored, `0` measured, `0` filtered out**).
- **Earlier cold run preserved ([evidence/rust-workspace-check-cold-missing-workflow.txt](evidence/rust-workspace-check-cold-missing-workflow.txt)):** Zero cache seed; `clippy` exit `0`; `cargo test` exit `101` (`298` passed, `1` failed: `task6_and_task7_action_yml_and_release_yml_gates` — `FileNotFoundError` for `.github/workflows/release.yml` omitted by initial temp staging script; fixed in `build.py`).

## Route-by-Route Recommendation

| Route | Default mode (`followup`) | Observed mode (`followup`) | Isolated preview (`trial`) | Recommendation |
|---|---|---|---|---|
| `write_file` / `replace_lines` / `undo` / `restart` (existing file) | `live_preserved` on held handles (`same_inode=true`), **but** TOCTOU & mid-write crash loss remain | Zero true loss, atomic crash safety, `before` refused, **but** `after-handle` / `mmap` / `O_APPEND` displaced recoverable (`23/29`) | **`live_preserved` (`16/16`)** | Use **isolated preview** whenever concurrent open writers must stay live. In direct mode, disclose both the default in-place TOCTOU/crash risk and the observed inode-swap visibility limit. |
| `write_file` (new file) | `O_CREAT \| O_EXCL` | `O_CREAT \| O_EXCL` | `live_preserved` | Ready for integration review. |
| `delete` / `remove` / `batch_remove` | `destructive_loss` on open handle (`unlink`) | `displaced_recoverable` (`0400` slot, `0` loss, live path absent) | **`live_preserved`** | Never claim live-path survival on direct delete; retain offline extraction in observed mode. |
| `overlayfs` / `fuse-overlayfs` / shared non-quota FS | Same POSIX limits | Underlying `upperdir` writer blind spot (prior Round 40/41 evidence) | Safe for original | Disclose explicitly; never promise zero loss on overlay/FUSE or non-quota shared volumes. |

## Remaining Risks & Next Falsifiable Test

- **Open POSIX/product limits (Stage 1 stays OPEN):**
  - Default-mode in-place write loses crash atomicity and has both a `read()`-to-`write()` TOCTOU window and no client-supplied expected digest in `editor.rs`.
  - Observed-mode `RENAME_EXCHANGE` misses `after-handle`, `mmap(MAP_SHARED)`, and `O_APPEND` saves on the live path (`6/29` displaced recoverable, `held.py` `observed=True` red).
  - Default-mode `delete`/`remove` unlinks held inodes (`2/12` `destructive_loss`).
  - POSIX lacks atomic `cmpxchg_fchmod`; same-account hostile processes bypass mode bits; non-Linux targets (`macOS`, `Windows`), remote CI, `ext4`/`XFS`/`NFS`/`SMB`, power loss, and combined multi-agent + witness build remain unverified here.
- **Next falsifiable test:** Assemble one disposable build combining `recovery.patch` + `attribution/candidate.patch` + `attribution/followup_54/followup.patch` + `confirmation/candidate.patch` + `acceptance/candidate.patch` + `writers/evidence/candidate.patch` (with `server.rs:673`/`694` context merge) + `writers/followup_54/candidate.patch` + Round 54 witness, then rerun `held.py`, `held_detail.py`, `matrix` (`23/29` — verifying `client_overlap_undo_undo_last_edit` is now fixed!), `recovery` (`18/18`), `extended` (`33/33`), `extended_54`, `preview_54` (`16/16`), and `acceptance-54`'s runner on that single binary.

## Reproduce

```bash
set -euo pipefail
export CC=/usr/bin/gcc CXX=/usr/bin/g++ CARGO_BUILD_JOBS=1
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=/usr/bin/gcc
export TMPDIR=$(mktemp -d /var/tmp/cc-w54-repro-XXXXXXXX)
sha256sum --quiet -c evaluation/stage1_parallel/writers/evidence/sources.sha256
python3 -B evaluation/stage1_parallel/writers/followup_54/build.py patch evaluation/stage1_parallel/writers/followup_54/candidate.patch
python3 -B evaluation/stage1_parallel/writers/followup_54/build.py check "$TMPDIR/rust-check.txt"
(cd evaluation/stage1_parallel/writers/followup_54 && sha256sum --quiet -c SHA256SUMS)
```
