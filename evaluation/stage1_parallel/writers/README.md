# Stage 1 · Agent 1 · Preserve ordinary independent saves

**Prototype / disposable Linux evaluation only — nothing shipped, Stage 1 remains open.**
Owned directory: `evaluation/stage1_parallel/writers/`. Shared sources (`code-companion-rs/`), root docs (`AGENTS.md`, `PROJECT_RECORD.md`, `PRODUCT_PLAN.md`, `STAGE1_AGENTS.md`), prior labs, and sibling `evaluation/stage1_parallel/*` folders were kept read-only.

- **Baseline tested:** `code-companion-rs/target/release/code-companion` (Round 42, SHA-256 `0938089008290510f9462f4ece4bb5f2acdbbb815bf7ca9501bc2bc8ec4611b4`), recursive [sources.sha256](evidence/sources.sha256) (`70/70 OK`).
- **Candidate patch:** [candidate.patch](evidence/candidate.patch) (SHA-256 `9ef34af3cea6a009ebc514a77035133701a9f672b76a47fd91f6c2dfcf4b3e26`, pure `libc` — zero `Cargo.toml` / `Cargo.lock` changes). Disposable binaries: `candidate-plain` (`20d399f8fec4`), `candidate-probe` (`912ac5fcb0fb`), `baseline-probe` (`c4e262f5c34e`).
- **Platform:** Local Fedora Linux x86-64 (`btrfs` `/var/tmp`, `tmpfs` `/tmp`, `fuse-overlayfs`, unprivileged kernel `overlayfs`). Not macOS, Windows, or remote CI.

## Design summary (`cc-core::publish`)

A single reusable publication module ([publish.rs](publish.rs)) wired into `cc-tools/src/editor.rs` (`write_file`, `save_and_validate` covering `replace_content`/`replace_lines`/`replace_symbol`, cached `undo_last_edit_checked` overwrite and delete), `cc-storage/src/checkpoint.rs` (`restore_file_inner` restart and remove, plus batch `restore_checkpoint`), and `cc-cli/src/{main,server}.rs` (request-scoped `enter_op` binding). The previously rejected Round 40 active-writer `F_SETLEASE` refusal guard is **not** used.

1. **New files (`before == None`):** `openat2(O_CREAT | O_EXCL | O_WRONLY | O_NONBLOCK | O_CLOEXEC, BENEATH | NO_SYMLINKS | NO_XDEV)` — never truncates or overwrites a competing creator.
2. **Existing-file replacements (`write`, `replace`, `undo`, `restart`, `batch_restore`):** Single atomic `renameat2(RENAME_EXCHANGE)` between `parent/leaf` and `slot/stage` (eliminating the two-move `RENAME_NOREPLACE` transient `ENOENT` window), immediately moving the displaced inode to `slot/old` inside the private `0700` slot.
3. **Removals (`delete`, `remove`, `batch_remove`):** `renameat2(RENAME_NOREPLACE)` into `slot/old` — never unlinks a potentially shared inode.
4. **Post-swap verification, `0400` sealing, and guarded rollback:** Checks pinned `[dev, ino, uid, gid]`, mode, bytes, and privacy on `slot/old`; seals displaced inodes `0400` (`sealed_by_us = true`). On rollback, rechecks **both** live `parent/leaf` (`stage_stamp` + `after_bytes`, never clobbering a competing `after-path` write) **and** Round 42's `sealed_by_us` + pinned `original` fd identity + current `0400` mode before `fchmod`. Because `fchmod` acts on the pinned `original` fd (not `moved`), atomic replacement inodes are structurally immune to mode clobber.
5. **Quotas, active-writer probing, and privacy:** `1 MiB` per-file and `4 MiB` aggregate byte/block (`max(st_size, st_blocks * 512)`) limits, non-destructive `F_SETLEASE` post-displacement writer probing, sibling extraction isolation, and `CHECKPOINT_EXCLUDES` / nested `.git` / protected filename / `contains_secret` enforcement.

## Measured results (all cases run individually, `TRIAL_TEST_WORKERS=1` and `4` identical)

| Suite | Release baseline | Candidate (`candidate.patch`) | Passed / Failed / Ignored / Unverified | Notes |
|---|---:|---:|---|---|
| Clean-copy patch + Rust workspace ([rust-workspace-check.txt](evidence/rust-workspace-check.txt)) | 297/297 | **299/299** | 299 / 0 / 0 / 0 (25 groups) | `git apply --check --whitespace=error` OK; `clippy -D warnings` exit `0`; 297 original + 2 new `cc-core::publish::tests`. |
| Unchanged 29-case ordinary matrix ([baseline](evidence/baseline-matrix-1w.json), [candidate](evidence/candidate-matrix-1w.json)) | **20/29** (exit 1; `9` `destructive_loss`) | **23/29** (exit 1; `0` `destructive_loss`, `6` `displaced_recoverable`) | cand: 23 / 6 / 0 / 0 | Direct live-path failure stays **visibly red**. `6/6` `before` cases preserved live & refused; `6/6` `after-path` preserved live; `6/6` `after-handle` displaced recoverable (never reclassified as live pass). `1w == 4w`. |
| 18-case offline recovery ([candidate-recovery](evidence/candidate-recovery-1w.json)) | — | **18/18** | 18 / 0 / 0 / 0 | All `6/6` `after-handle` saves extracted byte-for-byte from `0400`-sealed slots after writer close; live path & journal untouched. `1w == 4w`. |
| 33-case extended publication suite ([candidate-extended](evidence/candidate-extended-1w.json)) | — | **33/33** | 33 / 0 / 0 / 0 | Sealing (`8/8`), Round 42 rollback mode (`2/2`), live-recheck rollback (`1/1`), quotas incl. 4 MiB `tmpfs` `ENOSPC` (`6/6`), privacy (`13/13`), atomic rename race (`1/1`), multi-file targeted undo (`1/1`), faulty extractor control (`1/1`). `1w == 4w`. |
| Isolated preview on the 9 failing inputs ([preview-9](evidence/preview-9-1w.json)) | — | **9/9** (run on release binary) | 9 / 0 / 0 / 0 | `trial create` + `trial serve` preserves all `9/9` original saves `live_preserved` at original path with `0` displaced and `0` lost. `1w == 4w`. |
| `RENAME_EXCHANGE` vs two-move `RENAME_NOREPLACE` ([window_exchange.json](evidence/window_exchange.json)) | — | **`0` `ENOENT`** (vs `10,409`–`13,030` `tmpfs`, `70`–`82` `btrfs`) | 4 modes × 2 FS | `rename_exchange_retained`: `0` `ENOENT`, `0` unlinked losses (`p50=2,417 ns` `tmpfs`, `14,852 ns` `btrfs`). Without retention, `RENAME_EXCHANGE` alone still loses `672` (`tmpfs`) / `9,942` (`btrfs`) unlinked writes. |
| Filesystem, mount & ownership limits ([fs_limits.json](evidence/fs_limits.json)) | — | Verified | tested on all 4 FS | `RENAME_EXCHANGE` works on `btrfs`, `tmpfs`, `fuse-overlayfs`, and kernel `overlayfs`; **underlying `upperdir` writer blind spot reproduced on both `fuse-overlayfs` and kernel `overlayfs`** (`F_SETLEASE` returns `0`). Hard link (`nlink=2`), symlink, and distinct-`st_dev` cross-device store all refused. |
| 7 disabled-guard negative controls ([controls-1w](evidence/controls-1w.json), [controls-4w](evidence/controls-4w.json)) | — | **7/7 verified** | 0 missed / 0 extra | `1w == 4w` exact (see breakdown below). |

### Negative-control breakdown (`1w == 4w` identical, `0` missed, `0` extra)
- `ctrl-no-post-check` (`4d4c99918857`): `6/6` `recover_before_*` failed.
- `ctrl-destructive-unlink` (`9d6fd6992cd7`): `2/2` `recover_after-handle_{delete,remove}` failed.
- `ctrl-unsealed` (`877bea3ac2f4`): `9/9` failed (`seal_procfs_{write,replace,undo,delete}`, `multi_file_targeted_undo_and_slots`, `privacy_allowed_*`, `quota_sibling_isolation`, `faulty_extractor_open_writer_control`).
- `ctrl-unguarded-mode` (`2271aa7050f5`): `1/1` (`rollback_mode_only_0600_preserved`) failed (`rollback_replacement_0600_preserved` is structurally immune because `fchmod` acts on the pinned `original` fd, not `moved`).
- `ctrl-no-live-recheck` (`a715e083aa04`): `1/1` (`rollback_live_recheck_preserves_after_path`) failed.
- `ctrl-unbounded` (`5c61b88dc709`): `4/4` (`quota_aggregate_4mib`, `quota_open_writer_probe`, `quota_mmap_writer_probe`, `quota_sparse_64mib_bomb`) failed.
- `ctrl-leaky` (`4407dff74c69`): `10/10` (`8` excluded paths with valid per-extension syntax + `2` secret-content cases) failed.

## Route-by-route recommendation

| Route | Baseline (R42) | Direct candidate (`publish.rs`) | Isolated preview | Recommendation |
|---|---|---|---|---|
| `write_file` / `replace_*` / cached `undo` (existing file) | `before`: destructive overwrite; `after-handle`: live | `before`: live + refused; `after-handle`: displaced recoverable (`0` `ENOENT`, `0` loss) | `live_preserved` (`9/9`) | Direct editing still cannot keep `after-handle` live without Round 40's rejected lease guard. Keep direct-path matrix red; use **isolated preview** when concurrent open writers must stay live. |
| `write_file` (new file) | Non-exclusive `fs::write` | `O_CREAT \| O_EXCL` | `live_preserved` | Ready for integration review. |
| `delete` / `remove` / `restart` (`checkout-index`) | `before` & `after-handle`: destructive unlink (`st_nlink == 0`) | `before`: live + refused; `after-handle`: displaced `0400`-sealed recoverable (`0` loss) | `live_preserved` (`9/9`) | Do not unlink potentially shared inodes; retain offline extraction path and keep direct-visibility limit explicit. |
| `restore_checkpoint` (batch) | Direct `fs::remove_file` / `checkout-index` | Routed via `publish::replace_or_remove` (symlinks fall back only in unobserved mode) | — | Covered by workspace tests; add multi-file concurrent-edit MCP harness once coordinator integrates. |
| `overlayfs` / `fuse-overlayfs` / shared non-quota FS | Silent loss | Underlying `upperdir` writer blind spot & open-fd growth remain | Safe for original | Disclose limits explicitly; never claim zero loss on overlay/FUSE or non-quota shared volumes. |

## Observed limits & overlap with other assignments

- **POSIX impossibility:** Without kernel compare-and-swap content writes or blocking idle open handles (rejected in Round 40), no userspace direct-edit route can guarantee both `before` atomicity and `after-handle` live visibility for non-cooperating writers. Displaced saves are **never** reclassified as `live_preserved`.
- **Remaining Round 42 / 51 boundaries:** POSIX lacks atomic `cmpxchg_fchmod` (the ~5 µs `fstat` → `fchmod` TOCTOU window remains); same-account hostile processes bypass mode bits; already-open `O_RDWR` growth on shared non-quota filesystems is only hard-stopped in-kernel by mount/OS quota (demonstrated on 4 MiB `tmpfs`). Unfinished-operation retention across 500-edit rollover and joint journal/checksum rollback belong to Agent 3 and the coordinator.
- **Overlap for integration:** `candidate.patch` touches `cc-core/src/{lib.rs,publish.rs}`, `cc-tools/src/editor.rs`, `cc-storage/src/checkpoint.rs`, and `cc-cli/src/{main.rs,server.rs}` (zero `Cargo.toml`/`Cargo.lock` changes). Reconcile `server.rs` `enter_op` and `checkpoint.rs` `restore_*` lines with Agent 3's attribution patch and coordinator's Round 51 independent-evidence patch before building a combined candidate.
- **Next falsifiable test:** Integrate `candidate.patch` with Agent 3's per-file attribution patch and coordinator's Round 51 independent evidence store in one disposable copy, then run a simultaneous-publisher + crash-at-`detached`/`post_seal`/`installed`/`marker` matrix verifying zero destructive loss, exact incomplete reporting, and safe recovery after 501 subsequent edits.

## Reproduce

```bash
set -euo pipefail
sha256sum --quiet -c evaluation/stage1_parallel/writers/evidence/sources.sha256
python3 -B evaluation/stage1_parallel/writers/build.py patch evaluation/stage1_parallel/writers/evidence/candidate.patch
python3 -B evaluation/stage1_parallel/writers/build.py check evaluation/stage1_parallel/writers/evidence/rust-workspace-check.txt
python3 -B evaluation/stage1_parallel/writers/window_exchange.py --rounds-tmpfs 20000 --rounds-btrfs 10000 --out evaluation/stage1_parallel/writers/evidence/window_exchange.json
python3 -B evaluation/stage1_parallel/writers/run_all.py
(cd evaluation/stage1_parallel/writers && sha256sum --quiet -c SHA256SUMS)
```

Note: `suite.py matrix` intentionally exits `1` on both baseline (`20/29`) and candidate (`23/29`) to keep direct-path failures visibly red; `run_all.py` asserts `expect_rc=1` for those two runs and `expect_rc=0` for `recovery`, `extended`, `preview`, `fs_limits`, and `controls`.
