# Cancellation and late operations on Linux stdio

These tests use synthetic files, real MCP messages, real advisory locks and local processes. The file named `windows.py` tests timing windows on Linux. It does not test Windows. No worker pause or fault switch is compiled into the release.

## What the evidence covers

| Case | Before | Revised |
|---|---|---|
| 17 write schedules | [Round 32](evidence/round32-windows.json) changed ordinary and trial files after cancellation and executed a queued undo. | [Release](evidence/release-windows.json) preserves pending work, distinguishes process death from input closure, checks new sessions with the same request number and leaves lost outcomes unknown. |
| 7 undo schedules | [Round 32](evidence/round32-undo.json) restored files even when cancellation preceded validation. | [Release](evidence/release-undo.json) checks same-session and reopened trials, reopened ordinary undo and cancellation after in-memory undo. In-memory undo has no pre-effect journal lookup. |
| 4 isolated commands | [Round 32](evidence/round32-commands.json) let both cancelled commands finish. | [Release](evidence/release-commands.json) checks the selected file, its receipts and actual undo after restart. A finished command can precede a late cancellation. |
| 5 associations | [Round 32](evidence/round32-association.json) accepted three ambiguous associations. | [Release](evidence/release-association.json) refuses both cancelled histories and a read that finished under a new revision. Two clean associations work. |
| 2 mixed histories | [First fix](evidence/initial-legacy.json) still linked the old trial. | [Release](evidence/release-legacy.json) preserves fields and checksums on read and append. Missing evidence on either side prevents linking. |
| 2 lost replies | A [paused build](evidence/reply.json) is killed after saving the outcome and before returning it. | The stored result survives. Delivery remains unknown. The trial rejects identical and changed writes while the previous edit is pending. Ordinary recovery is inspected without repeating the mutation. |

For lock-based cases the kernel must show the server waiting for the held inode. A ping following the cancellation notification must be answered before the lock is released. The command fixture waits for an independent release signal and checks for completion within three seconds while still blocked. The fixture is released even on a failed comparison to expose any late write. EOF closes the client's sending side only. A process kill, suppressed reply and half-close are separate experiments.

The old format has no cancellation or completion revision fields. Its missing observations fail the new checks even in some schedules where the file was correct. Compare actual effects separately. [Fault injection](evidence/controls.json) disconnects the cancellation signal and removes the shared completion check in a temporary build. The control runner requires the specific expected assertion counts and rejects unexpected process errors. [Single-worker failure](evidence/worker-before.txt) records the intermediate scheduling defect. [Repeated summaries](evidence/repeated.txt) matched after correction. [Rust comparison](evidence/harness.txt) runs the same entire integration file against old and current releases. Those six tests are already included in the [workspace total](evidence/workspace.txt).

## Reproduction

Run from the repository root with the Linux toolchain, Git, Bubblewrap, pytest and cached dependencies available. Use disposable storage outside any repository. The mixed-history comparison requires the saved [Round 32](../concurrent_trial/evidence/workspace.txt) binary under ignored build output. The probe helper uses a reflink-capable filesystem and the cached debug dependencies. The standalone Rust comparison uses Cargo's default test profile with debug information. Retain the evidence if the earlier build is unavailable.

```bash
set -e
sha256sum --quiet -c evaluation/cancellation/evidence/sources.sha256
(cd code-companion-rs && cargo build --offline --release --locked && cargo test --workspace --locked --offline --no-fail-fast)
export TMPDIR=/var/tmp
lab=$(mktemp -d)
for workers in 1 4; do
    for suite in windows commands association undo legacy; do
        TRIAL_TEST_WORKERS=$workers python3 -B "evaluation/cancellation/$suite.py"
    done
done
python3 -B evaluation/cancellation/harness.py "$lab"
python3 -B evaluation/cancellation/probes.py reply "$lab"
STAGE1_BIN="$lab/reply" python3 -B evaluation/cancellation/reply.py
python3 -B evaluation/cancellation/probes.py faulty "$lab"
python3 -B evaluation/cancellation/probes.py check "$lab"
(cd evaluation/cancellation && sha256sum --quiet -c SHA256SUMS)
```

The tests exercise cancellation under the initialized stdio protocol used by the repository client. They cannot establish when another client received a reply. They give no exactly-once guarantee for arbitrary commands, remote clients or unobserved edits. The instrumented programs are disposable test artifacts and must never be installed.
