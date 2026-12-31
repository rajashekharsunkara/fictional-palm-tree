# Partial operations and recovery · Round 37

**Linux, disposable workspaces only.** [User guidance](../../code-companion-rs/README.md#if-an-operation-stops-partway-through) describes what is available in the product. [The private backend](../workspace_recovery/retain.rs) runs only inside temporary server copies. No lab code, pause or environment control is linked into the release.

## What the release can report

| Failure | Observable behavior |
|---|---|
| Text saved but the journal cannot be appended | Partial error with an activity receipt. With the storage problem repaired and no conflicting history, the original session can still undo. A new session lacks that in-memory copy. |
| Command writes then fails | Partial error with command output and exit code. A valid journal allows a guarded targeted undo after restart. File differences alone cannot identify the writer. |
| Activity log unavailable after writing | The live reply says partial. Task status lacks a matching receipt and reports unknown. The undo journal can still be usable. |
| Batch undo encounters a nested Git repository on the second file | The first restore stays recorded. A retry after restart and removal of the synthetic boundary restores only the second file. The test saves independent text to the first file before retrying. |

[All eleven integration tests](evidence/harness.txt) ran against both releases. The saved binary missed the first and last cases above. [Four real storage and command tests](evidence/confirmed.json) also ran on the [prior release](evidence/round36.json). [This intermediate build](evidence/pre-command.json) still treated the failed command as a success. [Rust checks](evidence/workspace.txt) include the two new integration tests. These comparisons overlap.

## What the laboratory established

[The old test](evidence/before.json) reproduced the missing write after publication. [The same test](evidence/partial.json) now distinguishes an installed file from a rollback. Only a backend that knows it published the file can supply the typed receipt. A generic write error, short write or abrupt termination may still leave an unknown effect in ordinary workspaces.

[Operations](operations.py) exercises whole-file write, line replacement, memory undo, memory removal, checkpoint restore and checkpoint removal. Each case revises the task twice while the operation is paused. [One worker](evidence/operations-1.json) and [four workers](evidence/operations-4.json) use the same assertions. A second call after restart tries to create a genuinely missing file. If a file already exists at that name, the fixture first moves it to a separate owner copy. This avoids an exclusive-create failure masking a missing recovery check.

| Six cases per row | Required result |
|---|---|
| Injected disk-full error after publication | One partial write or removal receipt with both known states, no invented undo entry |
| Another save after publication, before the error | The same receipt describes the proposal. The new live bytes survive. |
| Error after moving the original, before publication | Rollback returns the same inode. Zero attributed writes. |
| New arrival during rollback | The new arrival wins. The original remains privately extractable. Zero attributed writes. |
| Process killed before or after publication | Two groups of six. Unresolved observation and no claimed completion. A later save through the old handle is extractable. |

The new process checks task status and the harness compares the retained metadata, project bytes, activity records and journal. For each known publication it also removes the log from the fixture and requires the next status to fall back to unknown. A separate extractor checks file identity, exports outside the project and refuses a second export to the same name. The fixture knows the archive slot. There is no automatic mapping of a real user's operation to a slot.

[Undo journal checks](evidence/history.json) interrupt acknowledgement after an actual restore or removal, with and without reopening the server. [The old server](evidence/history-before.json) returned success on all four failures. The new server reports partial. After putting the original journal back, the retry refuses mismatching bytes. A stale record can remain pending. Identical file contents alone cannot settle which edit should be undone.

[Negative controls](evidence/controls.json) remove proof and the archive check before creation in one temporary build. Another replaces a competing arrival during rollback. Each control runs every schedule and requires the expected assertion. [Original safety checks](evidence/probe-checks.json) and separate [before](evidence/extract-probe.json) and [after](evidence/extract-plain.json) writer cases retain their own criteria.

**Keep the direct-path failures visible.** [Production](evidence/product.json) and [experimental](evidence/comparison.json) runs use the unchanged groups. A successful private export cannot satisfy direct visibility. A process kill does not establish power-loss safety. Injected ENOSPC does not fill the host filesystem. The experiment does not cover a failure during every sync, arbitrary file types, cross-user attacks, unlimited writer growth or a trusted owner review interface.

## Reproduce

Use a Linux host with Git, pytest, Bubblewrap, Chromium, cached Cargo dependencies, executable temporary storage and a reflink-capable build tree. The cross-device test needs separate devices for /var/tmp and /tmp. The saved source and binary in target/round36 and the mixed-history binary in target/round32 are local backups. Finish the Cargo suite before copying debug artifacts for probes. Concurrent compilation can remove a temporary object while it is being copied.

```bash
set -e
sha256sum --quiet -c evaluation/partial_operations/evidence/sources.sha256
(cd code-companion-rs && cargo clippy --offline --workspace --all-targets --locked -- -D warnings && cargo build --release --locked --offline && cargo test --workspace --locked --offline --no-fail-fast)
export TMPDIR=/var/tmp
lab=$(mktemp -d)
mkdir "$lab/product"
p=evaluation/partial_operations
r=evaluation/workspace_recovery
python3 -B "$p/harness.py" "$lab"
python3 -B "$p/release.py"
python3 -B "$p/previous.py" "$lab/before"
python3 -B evaluation/concurrent_workspace/build.py current "$lab/product/current"
for mode in probe plain disabled rollback-fault; do
    python3 -B "$p/build.py" "$mode" "$lab/$mode"
done
python3 -B "$p/controls.py" "$lab"
for workers in 1 4; do
    STAGE1_BIN="$lab/probe" TRIAL_TEST_WORKERS=$workers python3 -B "$p/operations.py"
done
STAGE1_BIN="$lab/probe" python3 -B "$p/history.py"
STAGE1_BIN="$lab/probe" python3 -B "$r/partial.py"
STAGE1_BIN="$lab/probe" python3 -B "$r/checks.py"
for mode in plain probe; do
    STAGE1_BIN="$lab/$mode" python3 -B "$r/recover.py" "$mode"
done
for suite in windows undo association legacy commands; do
    python3 -B "evaluation/cancellation/$suite.py"
done
python3 -B evaluation/workspace_task/exercise.py
python3 -B code-companion-rs/scripts/e2e_smoke.py --bin "$PWD/code-companion-rs/target/release/code-companion"
(cd "$p" && sha256sum --quiet -c SHA256SUMS)
```

Run each of the next five commands separately. All are expected to exit nonzero. Inspect the individual assertions and counts.

```bash
STAGE1_BIN="$PWD/code-companion-rs/target/round36/code-companion" python3 -B "$p/release.py"
STAGE1_BIN="$lab/before" python3 -B "$r/partial.py"
STAGE1_BIN="$lab/before" python3 -B "$p/history.py"
python3 -B evaluation/concurrent_workspace/matrix.py "$lab/product" current
python3 -B "$r/compare.py" "$lab"
```
