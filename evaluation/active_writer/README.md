# Active independent writers · Round 39

**Linux, disposable workspaces only. Nothing here is shipped.** The lease guard exists only in temporary crate copies built by [build.py](build.py), one layer over the [Round 38 backend](../restart_discovery/retain.rs) and its two synthetic file names. The release still loses independent saves in 9 of 29 [ordinary concurrency cases](../concurrent_workspace/). This round does not re-run those 29 cases against the guard, so its results are not comparable to 20/29 or 23/29.

## Idea

A Linux read lease (`F_SETLEASE`, `F_RDLCK`) on the file about to be displaced fails with `EAGAIN` while any process has it open for writing, including a writable mapping whose descriptor was already closed. It is broken, and the next writer's `open` blocks, when another process opens it for writing afterward. The lab server therefore:

1. Opens the target read-only and takes the lease. `EAGAIN` refuses before anything is created or moved.
2. Checks the lease before the first move and again after publication. If a writer broke it, the server puts the path back (unpublishing the new file first), discards the prepared record and only then releases the lease, so the blocked writer's save lands at the original path on the original inode.
3. Releases the lease before the marker and directory sync steps. The server never opens the leased inode for writing, because its own write would break its own lease. The existing two-move publication already avoids that.

## What the laboratory established

[Eighteen schedules](matrix.py), six routes by three timings, passed on the [lease build](evidence/lease.json). The same result held in [five repeat runs](evidence/lease-repeat.txt), at [one worker](evidence/lease-workers-1.json) and [four workers](evidence/lease-workers-4.json), on btrfs (`/var/tmp`) and on [tmpfs](evidence/lease-tmp.json) (`/tmp`).

| Timing | What the writer does | Required result |
|---|---|---|
| `handle` | Holds the file open for writing before the request, saves after the reply | Refused with no write receipt, undo journal unchanged, original inode and bytes kept, no archive left, later save visible at the path |
| `open-at-pause` | Opens the file between the final check and the move, saves after the reply | Same. The open blocks until the server has rolled back, and the save lands on the original inode |
| `after-path` | Saves through the path after publication | Save visible at the path and not overwritten by recovery |

[Negative controls](evidence/controls.json) removed one protection at a time. With no lease, all six `handle` schedules changed the file and all six `open-at-pause` saves were lost. With the lease taken but never checked for a break, the refusal at acquisition still passed `handle` and all six `open-at-pause` saves were lost. Each protection is therefore necessary in its own timing.

## Limits

- **Refusal is a behavior change.** Any process holding the file open for writing, or mapped writable, blocks the edit. A blocked writer's `open` stalls until the server finishes. A file owned by another user (no `CAP_LEASE`) or on a filesystem without lease support is refused. Only btrfs and tmpfs were exercised.
- **Atomic-rename saves are not detected.** An editor that writes a temporary file and renames it over the path never opens the leased inode for writing. The existing identity and byte checks cover that case, not the lease.
- **One window remains.** A writer that resolved the path before the move and has not yet reached the lease check inside its own `open` call can still reach the displaced file after the lease is released. This was not measured.
- **Same-account tampering.** A probe showed that a process holding a read-only descriptor can reopen the displaced file for writing through `/proc/self/fd` even inside a `0700` directory, and that mode `0400` on the retained file refused it. The lab does not seal retained files. No claim is made against a hostile account.
- Release locking, the 29-case matrix, bounded growth through a held handle, excluded-data privacy, power loss, other platforms and protected owner confirmation are unchanged.

## Reproduce

Use the Round 38 environment. Finish Cargo work first.

```bash
set -euo pipefail
export CC=/usr/bin/gcc CXX=/usr/bin/g++ TMPDIR=/var/tmp
sha256sum --quiet -c evaluation/active_writer/evidence/sources.sha256
lab=$(mktemp -d)
d=evaluation/active_writer
for mode in lease unleased lease-nodetect; do python3 -B "$d/build.py" "$mode" "$lab/$mode"; done
STAGE1_BIN="$lab/lease" python3 -B "$d/matrix.py"
for w in 1 4; do STAGE1_BIN="$lab/lease" TRIAL_TEST_WORKERS=$w python3 -B "$d/matrix.py" > /dev/null; done
python3 -B "$d/controls.py" "$lab"
(cd "$d" && sha256sum --quiet -c SHA256SUMS)
```
