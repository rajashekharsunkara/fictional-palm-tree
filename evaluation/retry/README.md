# Operation retries on Linux stdio

Use only synthetic projects and the [pinned TodoMVC case](../stage0/development.json). The [client contract](../../code-companion-rs/README.md#protect-a-trial-against-repeated-writes-and-undo) is opt-in. These experiments measure actual repeated effects. Identical arguments or a repeated transport number cannot tell us what a person intended.

| Experiment | Evidence |
|---|---|
| Kill after saving the outcome, before returning it. For a write, undo the first proposal before replay. For an undo, submit a newer proposal before replay. | [Round 33 and disabled copies](evidence/controls.json) both repeated all five operations and changed file and journal. [Guarded copy](evidence/reply-lost.json) refused all five, preserved both and referenced the first attempt. Three writes cover identical arguments, changed arguments and changed revision. Two undos cover the same and a later revision. |
| Real release, separate clients and processes | [Four workers](evidence/checks.txt) and [one worker](evidence/one.txt) each passed 12 new tests plus the same 12 existing link tests. The worker setting applies to the guarded fixtures and the ordinary servers started by the timing helper. All 12 new tests failed by assertion with the injected faults. The 12 link cases still passed. |
| Expire a real entry | [501 pairs](evidence/aged.txt) produced 1,002 successful calls. A restart and two requests brought the measured total to 1,004. The old key was refused and the fresh one worked. After one more legitimate undo the disabled server wrongly replayed the expired key against that same temporary trial. |
| Rust integration | [The same test](evidence/harness.txt) failed on a successful stale write in the disabled build and passed on the release. It is included in the [workspace count](evidence/workspace.txt). |
| Ordinary work | Two clients used the same request number across task revisions. A repeated write replaced independent text. Two undos recovered it in this schedule. The observer reported a gap and left intent unknown. No general recovery guarantee follows. |

`build_copies.py` puts a pause in temporary server copies. The fault also discards refusal and reference information, bypasses the key issuance check on successful calls, disables the unsupported-mode refusal and mislabels a match as a retry. Other policies remain active. In particular, the existing pending-proposal rule can also stop an overlapping write. The test checks the explicit reference to the first reservation. No production flag activates these faults.

## Reproduce

Run at the repository root on Linux with cached Rust dependencies, default test debug info, a reflink-capable build filesystem and an executable temporary directory outside any repository. Set `TODOMVC_CHECKOUT` to a Git checkout containing the pinned revision. The prior build needs the local `code-companion-rs/target/round33` backup. The builder checks its files against the [Round 33 source hashes](../cancellation/evidence/sources.sha256). If absent, the historical comparison cannot be rebuilt from the branch tip alone.

```bash
set -e
sha256sum --quiet -c evaluation/retry/evidence/sources.sha256
(cd code-companion-rs && cargo clippy --offline --workspace --all-targets --locked -- -D warnings && cargo build --offline --release --locked && cargo test --workspace --locked --offline --no-fail-fast)
export TMPDIR=/var/tmp
export TODOMVC_CHECKOUT=/path/to/todomvc
lab=$(mktemp -d)
python3 -B evaluation/retry/build_copies.py prior "$lab/before"
python3 -B evaluation/retry/build_copies.py reply "$lab/reply"
python3 -B evaluation/retry/build_copies.py faulty "$lab/faulty"
python3 -B evaluation/retry/controls.py "$lab"
python3 -B evaluation/retry/harness.py "$lab"
STAGE1_BIN="$lab/reply" python3 -B evaluation/retry/lost.py guarded
STAGE1_BIN="$lab/reply" python3 -B evaluation/cancellation/reply.py
for workers in 1 4; do
    TRIAL_TEST_WORKERS=$workers python3 -B evaluation/retry/checks.py
done
python3 -B evaluation/retry/expiry.py "$lab/faulty"
(cd evaluation/retry && sha256sum --quiet -c SHA256SUMS)
```

The control runner requires the expected assertion failures and rejects a missing binary, fixture or crash. The Rust harness uses the complete new integration file on Linux. Its alternate non-Linux refusal assertion has no execution evidence here. The earlier [cancellation](../cancellation/) and [concurrency](../concurrent_trial/) exercises in this archive are regressions, separate from the retry counts. All paths refer to local observations. A user or program with control of the private evidence can roll it back. A client that obtains a fresh key can deliberately submit another edit.
