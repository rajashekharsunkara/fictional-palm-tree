# Stage 1 · writers (`evaluation/stage1_parallel/writers/`)

Status: **COMPLETE (assignment scope verified; Stage 1 remains open)** — 2026-12-30.
All writes stayed strictly inside `evaluation/stage1_parallel/writers/` and disposable `/var/tmp` directories (cleaned up, zero leftovers). Shared source (`code-companion-rs/`), root docs (`AGENTS.md`, `PROJECT_RECORD.md`, `PRODUCT_PLAN.md`, `STAGE1_AGENTS.md`), workflows, prior labs, and sibling `evaluation/stage1_parallel/*` folders remain untouched.

## Baseline & Deliverables

- Branch: `integrate` at `e6fb6db48a58977004b854281ff48a10f32f38be` (with uncommitted Round 20–51 local changes; no Git staging/commits/pushes/merges).
- Release binary: `code-companion-rs/target/release/code-companion` (Round 42, SHA-256 `0938089008290510f9462f4ece4bb5f2acdbbb815bf7ca9501bc2bc8ec4611b4`); recursive `evidence/sources.sha256` (`70/70 OK`).
- Candidate patch: `evidence/candidate.patch` (`9ef34af3cea6a009ebc514a77035133701a9f672b76a47fd91f6c2dfcf4b3e26`, pure `libc`, zero `Cargo.toml`/`Cargo.lock` churn); disposable binaries `candidate-plain` (`20d399f8fec4`), `candidate-probe` (`912ac5fcb0fb`), `baseline-probe` (`c4e262f5c34e`).
- Full details and reproduction steps: [README.md](README.md). Manifest verified via `SHA256SUMS`.

## Verified Results (`TRIAL_TEST_WORKERS=1` and `4` identical)

- **Clean second-copy Rust check** (`evidence/rust-workspace-check.txt`): `git apply --check --whitespace=error` OK; `cargo clippy --workspace --all-targets --offline --locked -- -D warnings` exit `0`; `cargo test --workspace --offline --locked --no-fail-fast` **`299/299` passed, `0` failed, `0` ignored** across 25 groups (`297` original + `2` new `cc-core::publish::tests`).
- **Unchanged 29-case ordinary matrix** (`evidence/baseline-matrix-{1,4}w.json`, `evidence/candidate-matrix-{1,4}w.json`):
  - Release baseline: **`20/29`** (exit `1`; `live_preserved: 20, destructive_loss: 9, displaced_recoverable: 0`).
  - Direct candidate: **`23/29`** (exit `1`, kept visibly red; `live_preserved: 23, displaced_recoverable: 6, destructive_loss: 0`). All `6/6` `before` saves preserved live & refused; all `6/6` `after-path` preserved live; all `6/6` `after-handle` displaced recoverable (never reclassified as live pass).
- **18-case offline recovery** (`evidence/candidate-recovery-{1,4}w.json`): **`18/18`** (`6/6` `after-handle` extracted byte-for-byte from `0400`-sealed slots with live path & journal untouched).
- **33-case extended publication suite** (`evidence/candidate-extended-{1,4}w.json`): **`33/33`** (sealing `8/8`, Round 42 rollback mode `2/2`, live-recheck rollback `1/1`, quotas incl. 4 MiB `tmpfs` `ENOSPC` `6/6`, privacy `13/13`, atomic rename race `1/1`, multi-file targeted undo `1/1`, faulty extractor control `1/1`).
- **Isolated preview on the 9 failing direct-edit inputs** (`evidence/preview-9-{1,4}w.json`): **`9/9`** `live_preserved` at the original path (`0` displaced, `0` lost).
- **`RENAME_EXCHANGE` vs two-move `RENAME_NOREPLACE` probe** (`evidence/window_exchange.json`): **`0` `ENOENT`** under `RENAME_EXCHANGE` (vs `10,409`–`13,030` `tmpfs`, `70`–`82` `btrfs`), `0` unlinked losses when retained (`p50=2,417 ns` `tmpfs`, `14,852 ns` `btrfs`).
- **Filesystem & ownership limits** (`evidence/fs_limits.json`): `RENAME_EXCHANGE` works on `btrfs`, `tmpfs`, `fuse-overlayfs`, and kernel `overlayfs`; underlying `upperdir` writer blind spot reproduced on both `fuse-overlayfs` and kernel `overlayfs` (`F_SETLEASE` returns `0`); hard link, symlink, and distinct-`st_dev` cross-device store all refused.
- **7 disabled-guard negative controls** (`evidence/controls-{1,4}w.json`): **`7/7` verified**, `0` missed, `0` extra (`ctrl-no-post-check` `6/6`, `ctrl-destructive-unlink` `2/2`, `ctrl-unsealed` `9/9`, `ctrl-unguarded-mode` `1/1`, `ctrl-no-live-recheck` `1/1`, `ctrl-unbounded` `4/4`, `ctrl-leaky` `10/10`). Note: `rollback_replacement_0600_preserved` is structurally immune to `ctrl-unguarded-mode` because `publish.rs` calls `fchmod` on the pinned `original` fd, not `moved`.

## Open Limits & Coordinator Integration Notes

### Integration contract (self-contained handoff — no direct messaging assumed)
- **Prerequisite patches:** None. `evidence/candidate.patch` (`9ef34af3cea6a009ebc514a77035133701a9f672b76a47fd91f6c2dfcf4b3e26`) applies directly onto the current Round 42 working tree (`sources.sha256`, `70/70 OK`) with `git apply --check --whitespace=error`. Zero `Cargo.toml` or `Cargo.lock` changes (pure `libc` on Linux).
- **Exact 6 files touched by `candidate.patch`:**
  1. `crates/cc-core/src/lib.rs` (exports `pub mod publish;`)
  2. `crates/cc-core/src/publish.rs` (new Linux publication boundary module + 2 unit tests)
  3. `crates/cc-tools/src/editor.rs` (`write_file`, `save_and_validate`, `undo_last_edit_checked` overwrite/delete routed via `cc_core::publish::replace_or_remove`)
  4. `crates/cc-storage/src/checkpoint.rs` (`restore_file_inner` restart/remove and batch `restore_checkpoint` routed via `cc_core::publish::replace_or_remove`; symlink-only fallback in unobserved mode)
  5. `crates/cc-cli/src/main.rs` (threads `observed_task_id`)
  6. `crates/cc-cli/src/server.rs` (wraps `block_in_place` `dispatch_tool` with `cc_core::publish::enter_op(...)`)
- **Public API exposed:** `cc_core::publish::{OpGuard, enter_op, current_op, replace_or_remove, supports_atomic_exchange}`. Retained slot schema `3` at `<store>/<op_id>/{info,old,done}` (`info` adds `"method": "rename_exchange" | "rename_noreplace"` alongside schema-2 fields; `discover.py` accepts schemas `2` and `3`).
- **Observed cross-agent overlap (checked read-only against sibling `HANDOFF.md`s on 2026-12-30):**
  - Agent 2 (`confirmation/`): zero file overlap (`trial/linux/goal.rs` untouched). Note: all Agent 1 writes used explicit paths and isolated `/var/tmp` directories (never `CodeCompanionWorkspace`).
  - Agent 3 (`attribution/`): potential line-level reconciliation in `server.rs` (`enter_op` wrapper) and `checkpoint.rs` (`restore_*`). `writers/` leaves journal attribution schema, partial-retry semantics, and Round 51 joint rollback completely to Agent 3 and the coordinator.
  - Agent 4 (`acceptance/`): `suite.py matrix` keeps the unchanged 29-case contract intact; `preview_compare.py` runs unmodified Round 42 `trial create`/`trial serve` on the 9 failing direct-edit inputs.

### Count breakdown (passed / failed / ignored / filtered / unverified)
| Check | Passed | Failed | Ignored | Filtered | Unverified | Exit |
|---|---:|---:|---:|---:|---:|---:|
| Rust workspace (`candidate.patch`, 25 groups) | 299 | 0 | 0 | 0 | 0 | 0 |
| Release 29-case ordinary matrix (`w=1` & `w=4`) | 20 | 9 (`destructive_loss`) | 0 | 0 | 0 | 1 |
| Candidate 29-case direct matrix (`w=1` & `w=4`) | 23 | 6 (`displaced_recoverable`, `0` loss) | 0 | 0 | 0 | 1 |
| Candidate 18-case offline recovery (`w=1` & `w=4`) | 18 | 0 | 0 | 0 | 0 | 0 |
| Candidate 33-case extended suite (`w=1` & `w=4`) | 33 | 0 | 0 | 0 | 0 | 0 |
| Isolated preview on 9 failing inputs (`w=1` & `w=4`) | 9 | 0 | 0 | 0 | 0 | 0 |
| Negative controls (`7` builds, `w=1` & `w=4`) | 7 | 0 | 0 | 0 | 0 | 0 |

- **Unverified (explicitly out of scope / unavailable here):** `macOS` (Seatbelt), `Windows`, remote CI, `ext4`/`XFS`/`NFS`/`SMB`, machine power loss, separate-UID `other_owner` `EACCES` on this run, MCP-exposed batch `restore_checkpoint` race harness (Rust unit tests only), and the combined multi-agent binary (not yet assembled).

### Observed resource costs (`evidence/window_exchange.json`)
- `tmpfs` (20,000 rounds): `rename_exchange_retained` `p50=2,417 ns`, `p95=5,409 ns` (`0` `ENOENT`, `0` `lost_unlinked`) vs. `two_move_noreplace_retained` `p50=2,718 ns`, `p95=5,662 ns` (`13,030` `ENOENT`, `0` `lost_unlinked`).
- `btrfs` (10,000 rounds): `rename_exchange_retained` `p50=14,852 ns`, `p95=21,955 ns` (`0` `ENOENT`, `0` `lost_unlinked`) vs. `two_move_noreplace_retained` `p50=12,120 ns`, `p95=20,824 ns` (`82` `ENOENT`, `0` `lost_unlinked`).
- Retained archive caps: `MAX_FILE_BYTES = 1 MiB`, `MAX_ARCHIVE_BYTES = 4 MiB` (`max(st_size, st_blocks * 512)`), `SLOTS = 8`.

### Coordinator caveats & next falsifiable test
- **Do not promote Stage 1 and do not reclassify displaced bytes as live-path passes.** Direct editing still fails `6/6` `after-handle` live-visibility cases (`23/29`, exit `1`). Displaced bytes require offline extraction; isolated preview (`trial create`) is the safe path when concurrent open writers must stay live.
- **Unresolved OS/environment limits:** POSIX lacks atomic `cmpxchg_fchmod` (~5 µs `fstat` → `fchmod` TOCTOU window remains); same-account hostile processes bypass mode bits; already-open `O_RDWR` growth on shared non-quota volumes requires mount/OS quota; `overlayfs`/`fuse-overlayfs` hide underlying `upperdir` writers; local Linux x86-64 only.
- **Next falsifiable test:** Combine `candidate.patch` with Agent 3's per-file attribution patch and coordinator's Round 51 independent evidence store in one disposable build, then run simultaneous publishers + kills at `detached`/`post_seal`/`installed`/`marker` + 501 subsequent edits (plus independent rollback of joint journal/checksum).
- **Quick coordinator verify:**
  `sha256sum --quiet -c evaluation/stage1_parallel/writers/evidence/sources.sha256 && (cd evaluation/stage1_parallel/writers && sha256sum --quiet -c SHA256SUMS)`
  Full rerun: `python3 -B evaluation/stage1_parallel/writers/build.py check evaluation/stage1_parallel/writers/evidence/rust-workspace-check.txt && python3 -B evaluation/stage1_parallel/writers/run_all.py`.
