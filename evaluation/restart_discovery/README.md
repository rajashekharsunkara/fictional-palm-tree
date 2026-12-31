# Durable operation IDs and restart discovery · Round 38

**Linux, disposable workspaces only.** Do not deploy the [private retention backend](retain.rs). It is compiled only into temporary crate copies by [build.py](build.py). Shipped crates contain no lab hooks, pauses or retention paths and still fail 9 of 29 ordinary concurrency cases.

## What changed in the release

- `PersistedEditRecord` in `undo_journal.json` now records optional `operation_id` and `undo_operations` (omitted when absent so existing records and serialization remain compatible) and syncs the parent directory on Unix after atomic journal replacement.
- `CodeCompanionServer` assigns a request-local `operation_id` before dispatch (reusing the trial attempt ID or the observed task operation ID; when `--observe-task` fails `begin`, it stays `None` rather than inventing an unrecorded ID).
- Linux `task status` cross-checks `undo_journal.json` read-only against `activity.jsonl` and `task.json`. When an `allowed` mutation or a record bound by `operation_id` conflicts with damaged, missing, stale or mismatched journal data, `task status` sets `journal_conflict: true`, downgrades `completion` to `unknown` and prevents a clean task link. Partial-error entries (`status: "error"` with recorded writes) retain `partial`.
- [Both new Rust integration tests](evidence/harness.txt) failed on the saved Round 37 executable (`11 passed; 2 failed`) and passed on the revised release (`13 passed; 0 failed`).

## What the laboratory established

- [Rebuilding the Round 37 lab probe](evidence/round37-gaps.json) reproduced sequential unbound slots (`0`, `1`, `2`) with identical metadata on repeated writes and showed Round 36's `rescue.py` reporting `complete: true` from a visible `done` marker even after deleting `undo_journal.json`.
- [retain.rs](retain.rs) verifies a durable pre-mutation `(task_id, operation_id)` directly in `task.json` before moving the live inode, names each private archive directory `retained/<operation_id>/`, and audits both directions (`retained -> task/ledger/journal` and `task/journal -> retained`) before allowing subsequent mutations (including `new.txt` creation).
- [Finalization checks](finalization.py) passed **36/36** with identical outcomes at [one worker](evidence/finalization-1.json) and [four workers](evidence/finalization-4.json) across all six routes (`write`, `replace`, `undo`, `restart`, `delete`, `remove`) and six fault points (`marker-enospc`, `marker-kill`, `dirsync-enospc`, `dirsync-kill`, `rollback`, `compete`). On `dirsync-enospc` and `dirsync-kill`, `retained/<op_id>/done` is visible on disk, yet [discover.py](discover.py) reports `marker_visible: true`, `settled: false` (`partial` / `unknown`), keeps the workspace frozen on restart, and allows explicit private export by `operation_id`.
- [Slot-free discovery](evidence/discovery.json) passed **23/23** covering two identical write/undo/write attempts (clean and with open-handle late saves), three lost-reply scenarios (`write-retry`, `write-late`, `undo`), six ledger/journal conflicts (`missing-ledger`, `missing-journal`, `stale-journal`, `digest-mismatch`, `phantom-journal`, `broken-ledger-chain`), nine missing/damaged record or symlink export cases alongside a healthy sibling operation (healthy sibling stays discoverable and extractable while damaged records are refused), mid-session missing pre-mutation task binding, and clean `dirsync-kill` without late-writer modification. Inspection leaves project, `.code-companion/`, `private/` and `retained/` bytes unchanged.
- [Slot-free offline recovery](recover.py) re-ran all 18 independent-writer schedules ([plain](evidence/recover-plain.json) and [probe](evidence/recover-probe.json)) and exported all six `after-handle` saves by discovered `operation_id` with zero slot hints.
- [Negative controls](evidence/controls.json) caught every injected failure signature: `marker-trust` (`6/6` `dirsync-enospc` freeze bypasses in finalization; `6` conflicting ledger/journal, `1` `missing-dir` and `1` clean `dirsync-kill` bypass in discovery), `disabled` (`12` missing receipts, `24` incomplete-archive creation bypasses), `rollback-fault` (`6` competing-path overwrites), `unbound` (`23/23` discovery failures including missing pre-mutation binding), and faulty `discover.py` (`visible_marker` and `symlink_damage`).

**Keep direct-path failures visible.** [Product concurrency matrix](evidence/product.json) passed `20/29` (exit 1). [Prototype direct-path comparison](evidence/comparison.json) passed `23/29` (exit 1, losing direct visibility on six old-handle saves). Private export cannot substitute for direct visibility. Power loss, unbounded open-writer disk growth, arbitrary paths/metadata, excluded-data privacy, non-Linux targets and protected owner confirmation remain unproved.

## Reproduce

Use a Linux host with `CC=/usr/bin/gcc CXX=/usr/bin/g++`, Git, pytest, Bubblewrap, Chromium, cached Cargo dependencies, a reflink-capable Cargo target tree, and `/var/tmp` on a different filesystem from `/tmp`. Preserve `code-companion-rs/target/round37` and earlier `target/round3*` backups. Finish all Cargo builds/tests before launching probe builds.

```bash
set -euo pipefail
export CC=/usr/bin/gcc CXX=/usr/bin/g++ TMPDIR=/var/tmp
sha256sum --quiet -c evaluation/restart_discovery/evidence/sources.sha256
(cd code-companion-rs && cargo clippy --offline --workspace --all-targets --locked -- -D warnings && cargo build --release --locked --offline && cargo test --workspace --locked --offline --no-fail-fast)
lab=$(mktemp -d)
trap 'rm -rf "$lab"' EXIT
mkdir -p "$lab/product"
d=evaluation/restart_discovery
python3 -B "$d/harness.py" "$lab"
python3 -B "$d/previous.py" "$lab/round37-probe"
python3 -B evaluation/concurrent_workspace/build.py current "$lab/product/current"
for mode in plain probe marker-trust unbound disabled rollback-fault; do
    python3 -B "$d/build.py" "$mode" "$lab/$mode"
done
python3 -B "$d/controls.py" "$lab"
for workers in 1 4; do
    STAGE1_BIN="$lab/probe" TRIAL_TEST_WORKERS=$workers python3 -B "$d/finalization.py"
done
STAGE1_BIN="$lab/probe" python3 -B "$d/discovery.py"
for mode in plain probe; do
    STAGE1_BIN="$lab/$mode" python3 -B "$d/recover.py" "$mode"
done
python3 -B evaluation/partial_operations/release.py
for suite in windows undo association legacy commands; do
    python3 -B "evaluation/cancellation/$suite.py"
done
python3 -B evaluation/workspace_task/exercise.py
python3 -B code-companion-rs/scripts/e2e_smoke.py --bin "$PWD/code-companion-rs/target/release/code-companion"
(cd "$d" && sha256sum --quiet -c SHA256SUMS)
```

Run the next two checks separately; both are expected to exit nonzero:

```bash
python3 -B evaluation/concurrent_workspace/matrix.py "$lab/product" current
python3 -B evaluation/restart_discovery/compare.py "$lab"
```
