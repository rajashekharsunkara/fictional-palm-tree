# Active-writer product decision · Round 40

**Decision: Hold — do not offer active-writer refusal in the shipped product.** Linux, disposable workspaces only. Nothing in `code-companion-rs/crates/` changed. The [candidate lease guard](guard.rs) exists only in temporary server copies built by [build.py](build.py). The unmodified release (`24447b1195587ecc3821db4e79018261e7c52477bfb92b98072445e5857933a4`) still passes [20 of 29](evidence/product.json) ordinary concurrency cases and loses independent saves in 9 of 29.

## What was built to test product feasibility

Unlike the Round 38–39 two-file retention lab, [guard.rs](guard.rs) tests a general-path, non-retaining product candidate over all six ordinary write and single-file undo routes (`write`, `replace`, `undo`, `restart`, `delete`, `remove`), with or without `--observe-task`, across nested workspace paths:

1. Never opens the leased inode for writing (avoiding self-conflict with `F_RDLCK`, verified by the `self-break` negative control).
2. Stages replacements inside `<workspace>/.code-companion/staging/` (`0700`, same device), uses two-move `RenameFlags::NOREPLACE`, rechecks displaced identity and bytes before Move 2 (catching pre-move atomic-rename editors), checks `F_GETLEASE` before Move 1 and after Move 2, and unpublishes and restores the original path before `F_UNLCK` on a lease break.
3. Emits distinct refusal messages for active writers (`EAGAIN`), mid-operation breaks, owner/permission mismatches (`EACCES`/`EPERM`), and unsupported filesystems or metadata (`EINVAL`/`EOPNOTSUPP`, `nlink != 1`, `NO_XDEV`, extra xattrs).

## Evidence supporting the Hold decision

| Check | Result | Product implication |
|---|---|---|
| [Schedules (1w)](evidence/schedules-1.json) & [(4w)](evidence/schedules-4.json) | Identical 30/30 across 6 routes × 5 timings (`handle`, `mmap-write`, `open-at-pause`, `atomic-rename`, `after-path`) on nested `src/module.py` and `src/created.py` | The candidate guard works cleanly on supported local filesystems when no blind spot or kernel race intervenes. |
| [Negative controls](evidence/controls.json) | `self-break`: 22 failures (`Self-break conflict`); `no-lease`: 18 failures (`handle`, `mmap-write`, `open-at-pause`, while `atomic-rename` still passes via identity check); `no-break-check`: 6 failures (`open-at-pause`) | Proves in-place writes conflict with a read lease, `F_SETLEASE` is required for `handle`/`mmap-write`, `F_GETLEASE` is required for `open-at-pause`, and `atomic-rename` is covered by inode identity rather than the lease. |
| [Unmodified 29-case compatibility](evidence/compat.json) | 11/29: `clients` 11/11 passed; `races` 0/18 blocked at setup | `races.py` opens an idle `r+b` descriptor before issuing edits. Refusal blocks every editor or tool that keeps a writable handle open, changing ordinary workflow semantics. |
| [Filesystems, mounts & owners](evidence/environments.json) | `btrfs` & `tmpfs` ok; **kernel `overlayfs` & FUSE `fuse-overlayfs` blind spots reproduced**; other-owner same-mount file `EACCES` (13); same-owner `procfs` `EINVAL` (22); hard link (`nlink=2`) and bind mount (`NO_XDEV`) refused | On both `overlayfs` and `fuse-overlayfs`, `F_SETLEASE` succeeds on the wrapper inode while an active host `upperdir` writer is open `O_RDWR`, so edits proceed and the underlying writer's save is silently lost. Shared-owner, non-lease, hard-linked and cross-mount files are refused outright. |
| [Unprotected `open()` window & `ENOENT` gap](evidence/window.json) | `tmpfs` (25k/case) + `btrfs` (10k/case): `O_RDWR` hits 1,147–7,289 transient `ENOENT`s; non-retaining `retain=false` loses **13** saves unsealed and **11** saves even with pre-unlock `fchmod(0400)` (`st_nlink == 0`); `retain=true` has **0** unlinked losses (15 displaced recoverable hits) | Between VFS path lookup / `may_open` and `do_dentry_open -> break_lease`, a writer can resolve the original inode before displacement and finish `open()` after `F_UNLCK`. Without private retention, unlinking the displaced file permanently destroys that save. Two-move replacement also creates a brief `ENOENT` window for non-`O_CREAT` opens. |
| [Shipped product baseline](evidence/product.json) | 20/29 (exit 1; 6 pre-mutation + 3 old-handle losses) | Unchanged and preserved separately. |

## Limits

- Local Fedora Linux x86-64 only (`btrfs`, `tmpfs`, unprivileged `overlayfs`, `fuse-overlayfs`, `procfs`, mapped subuid `tmpfs`). Network filesystems (NFS, SMB/CIFS), ext4/XFS, macOS, Windows, `run_command`, full `restore_checkpoint` and power loss were not exercised here.
- `window_probe.c` measures single-writer barrier-synchronized contention in C to expose the VFS lookup-to-`break_lease` window and two-move `ENOENT` gap; real-world hit rates depend on editor open flags and scheduling, but the nonzero silent loss under `retain=false` shows a non-retaining lease guard cannot claim zero data loss.
- Bounded open-writer storage growth, `/proc/self/fd` sealing on retained files, excluded-data privacy across general workspace paths and independently protected owner confirmation remain open Stage 1 blockers.

## Reproduce

Finish Cargo work first. Do not run `cargo clean`.

```bash
set -euo pipefail
export CC=/usr/bin/gcc CXX=/usr/bin/g++ TMPDIR=/var/tmp
sha256sum --quiet -c evaluation/writer_decision/evidence/sources.sha256
lab=$(mktemp -d)
trap 'rm -rf "$lab"' EXIT
d=evaluation/writer_decision
for mode in candidate self-break no-lease no-break-check; do
    python3 -B "$d/build.py" "$mode" "$lab/$mode"
done
for w in 1 4; do
    STAGE1_BIN="$lab/candidate" TRIAL_TEST_WORKERS=$w python3 -B "$d/schedules.py" > /dev/null
done
STAGE1_BIN="$lab/candidate" python3 -B "$d/compat.py" > /dev/null
STAGE1_BIN="$lab/candidate" python3 -B "$d/environments.py" > /dev/null
python3 -B "$d/window.py" "$lab" > /dev/null
python3 -B "$d/controls.py" "$lab" > /dev/null
(cd "$d" && sha256sum --quiet -c SHA256SUMS)
```
