# Bounded open-writer storage, `/proc/self/fd` sealing & excluded-data privacy · Round 41

**Linux, disposable workspaces only. Nothing here is shipped.** The general-path bounded-retention backend ([retain.rs](retain.rs)) and offline discoverer ([discover.py](discover.py)) exist only in temporary server copies built by [build.py](build.py). No shipped crate changed. The unmodified release (`24447b1195587ecc3821db4e79018261e7c52477bfb92b98072445e5857933a4`) still passes [20 of 29](evidence/product.json) ordinary concurrency cases (exit 1), and the experimental backend stays at [23 of 29](evidence/comparison.json) on direct visibility (exit 1, six old-handle saves require offline extraction).

## Protections tested in the laboratory

1. **`0400` inode sealing against `/proc/self/fd` upgrades:** Immediately after Move 1 and identity/byte verification, `retain.rs` seals `retained/<operation_id>/old` with `fchmod(0400)` while recording `original_mode` in `info` (schema `2`). Pre-displacement `O_RDONLY` and `O_PATH` descriptors cannot reopen `/proc/self/fd/<n>` with `O_WRONLY` or `O_RDWR` (`EACCES`). Live files keep their original modes (`0600`, `0640`, `0644`, `0755`); pre-publish rollback restores `original_mode` on the live path, whereas a competing creation keeps the retained displaced file sealed at `0400`. Pre-displacement `O_RDWR` writers (`after-handle`) remain recoverable offline after closing.
2. **Bounded archive storage, open-writer probing, and sibling isolation:** `retain.rs` and `discover.py` enforce `MAX_FILE_BYTES = 1 MiB`, `MAX_SLOTS = 8`, and `MAX_ARCHIVE_BYTES = 4 MiB` using `max(st_size, st_blocks * 512)` (catching both dense writes and sparse `ftruncate` bombs without reading oversized files into memory). Non-destructive `F_SETLEASE` (`F_RDLCK` -> `F_UNLCK`) probing detects active `O_RDWR` descriptors and closed-fd writable `MAP_SHARED` mappings (`writer_open: true`), freezing new mutations and refusing torn extraction until all writers close. Late growth past `1 MiB` or `4 MiB` freezes mutations and blocks oversized extraction while still allowing explicit extraction of clean, bounded, writer-closed sibling operations.
3. **General paths & excluded-data privacy:** Lifts the two-filename (`target.txt`/`new.txt`) restriction to general nested workspace paths traversed via `openat2` (`BENEATH | NO_SYMLINKS | NO_XDEV`), while refusing private retention (creating zero archive entries) for protected config/VCS trees, `CHECKPOINT_EXCLUDES` (`dist`, `build`, `node_modules`, `target`, `.venv`, `venv`, `__pycache__`, `*.pyc`, etc.), nested Git repositories (`<subdir>/.git`), protected secret filenames (still allowing `.env.{example,sample,template,dist}`), binary/NUL data, and secret-bearing file contents in `before` or `after`. Post-displacement secret writes through a held `O_RDWR` handle are flagged `privacy_blocked: true` and refused by `discover.py extract` without leaking secret substrings.

## Evidence

| Check | Result |
|---|---|
| [Sealing & `/proc/self/fd` (1w)](evidence/sealing-1.json) & [(4w)](evidence/sealing-4.json) | Identical 18/18: 12 route × descriptor checks (`O_RDONLY` & `O_PATH` `/proc/self/fd` `O_WRONLY`/`O_RDWR` and direct `O_WRONLY` all refused `EACCES`), 4 live modes preserved (`0600`/`0640`/`0644`/`0755`), 2 rollback-mode checks (live restore regains `0755`; competing-arrival retained copy stays `0400`). |
| [Quotas & open-writer growth](evidence/quotas.json) | 7/7: 4 × 900 KiB admitted and 5th refused at 4 MiB total cap; held `O_RDWR` fd and closed-fd writable `mmap` detected as `writer_open: true` and blocked until closed/unmapped; dense `> 1 MiB` growth and 64 MiB sparse `ftruncate` bomb caught without reading oversized data while clean sibling still extracts; 5-slot aggregate growth `> 4 MiB` detected (`4,198,400` bytes); real 4 MiB `tmpfs` mount (`unshare -Ur -m`) hard-stopped held `O_RDWR` writer at `ENOSPC` (`4,042,752` bytes written) with live workspace intact. |
| [General paths & privacy](evidence/privacy.json) | 20/20: 4 allowed nested/template paths (`src/core/engine.py`, `docs/api/index.md`, `.env.example`, `config/.env.sample`) sealed & extracted; 8 `CHECKPOINT_EXCLUDES`/nested-Git paths and 4 protected secret paths refused with 0 archive entries; 3 `before`/`after` secret-content edits refused with 0 archive entries and 0 secret substrings echoed; post-displacement secret write blocked at `inspect`/`extract`. |
| [Slot-free offline recovery (plain)](evidence/recover-plain.json) & [(probe)](evidence/recover-probe.json) | 18/18 independent-writer schedules passed; all 6 `after-handle` saves extracted cleanly from `0400`-sealed displaced inodes after writers closed. |
| [Negative controls](evidence/controls.json) | `unsealed`: 17/18 failed (`/proc/self/fd` `O_RDONLY` & `O_PATH` upgrades succeeded); `unbounded`: 2/7 failed (5th 900 KiB edit past 4 MiB & mutation while writer open accepted); `leaky`: 11/20 failed (all 8 excluded/nested-Git paths & 3 secret-content cases accepted into `retained/`); `faulty_discover`: all 4 faulty exports (open writer, oversized, secret-tainted, unsealed) caught. |
| [Direct visibility (prototype)](evidence/comparison.json) & [(product)](evidence/product.json) | Prototype 23/29 (exit 1; 6 old-handle direct-visibility losses). Product 20/29 (exit 1; 6 pre-mutation + 3 old-handle losses). Kept visibly red. |

## Limits

- **Shared-filesystem open-writer growth limit:** On a shared non-quota filesystem (where `retained/` must share `st_dev` with `project/` for atomic `renameat2`), `fchmod(0400)` stops all `/proc/self/fd` read-to-write upgrades and new opens, and `retain.rs`/`discover.py` detect open writers, cap admission, freeze further edits, and block oversized extraction — **but** POSIX `write(2)` on an *already-open* `O_RDWR` descriptor from before displacement is only hard-stopped in-kernel when the mount or OS disk quota enforces `ENOSPC`/`EDQUOT` (demonstrated on the 4 MiB `tmpfs` mount).
- Secret scanning uses `cc_core::contains_secret` regex rules (best-effort pattern detection; unstructured proprietary secrets without recognizable markers are not detected).
- Local Fedora Linux x86-64 only (`btrfs` and `tmpfs`). Power loss, other platforms, remote CI, main-baseline Verify (both historical OAuth failures preserved), and an independently protected owner confirmation channel remain open.

## Reproduce

Finish Cargo work first. Do not run `cargo clean`.

```bash
set -euo pipefail
export CC=/usr/bin/gcc CXX=/usr/bin/g++ TMPDIR=/var/tmp
sha256sum --quiet -c evaluation/bounded_retention/evidence/sources.sha256
lab=$(mktemp -d)
trap 'rm -rf "$lab"' EXIT
d=evaluation/bounded_retention
for mode in plain probe unsealed unbounded leaky; do
    python3 -B "$d/build.py" "$mode" "$lab/$mode"
done
for w in 1 4; do
    STAGE1_BIN="$lab/probe" TRIAL_TEST_WORKERS=$w python3 -B "$d/sealing.py" > /dev/null
done
STAGE1_BIN="$lab/probe" python3 -B "$d/quotas.py" > /dev/null
STAGE1_BIN="$lab/probe" python3 -B "$d/privacy.py" > /dev/null
STAGE1_BIN="$lab/plain" python3 -B "$d/recover.py" plain > /dev/null
STAGE1_BIN="$lab/probe" python3 -B "$d/recover.py" probe > /dev/null
python3 -B "$d/controls.py" "$lab" > /dev/null
(cd "$d" && sha256sum --quiet -c SHA256SUMS)
```

Direct-visibility comparison exits 1 on the six old-handle direct-visibility losses:

```bash
python3 -B evaluation/bounded_retention/compare.py "$lab"
```
