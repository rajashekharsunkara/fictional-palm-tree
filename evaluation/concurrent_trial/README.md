# Concurrent changes to one Linux trial file

Run from the repository root on a Linux system with the workspace dependencies cached. These scripts create disposable synthetic projects and use the real stdio protocol. Only the temporary builds contain pauses or deliberately missing protections. The build helper uses reflink copies of the Cargo cache on a compatible filesystem. Set TMPDIR to a private temporary location outside any repository with executable files allowed. For the older selected-output fault test use a filesystem where file and kernel lock device IDs agree.

The saved Round 31 source used here lives in ignored build output at `code-companion-rs/target/round31`. Check it against [the baseline manifest](evidence/baseline.sha256) before use. Do not substitute the current branch tip for that local source. The baseline report remains available if the cache is lost. The other modes use [the revised workspace sources](evidence/sources.sha256).

```bash
set -e
sha256sum --quiet -c evaluation/concurrent_trial/evidence/sources.sha256
(cd code-companion-rs/target/round31 && sha256sum --quiet -c ../../../evaluation/concurrent_trial/evidence/baseline.sha256)
(cd code-companion-rs && cargo build --release --offline --locked && cargo test --workspace --offline --locked --no-fail-fast)
lab=$(mktemp -d)
for mode in before fixed unverified overwrite unobserved; do
    python3 -B evaluation/concurrent_trial/build.py "$mode" "$lab/$mode"
done
python3 -B evaluation/concurrent_trial/controls.py "$lab"
python3 -B evaluation/concurrent_trial/harness.py "$lab"
STAGE1_BIN="$lab/fixed" python3 -B evaluation/concurrent_trial/races.py detach
STAGE1_BIN="$lab/fixed" python3 -B evaluation/concurrent_trial/races.py publish
python3 -B evaluation/concurrent_trial/late.py
python3 -B evaluation/stage1/rollover.py
(cd evaluation/concurrent_trial && sha256sum --quiet -c SHA256SUMS)
```

The controls require the expected assertion failures, including the right counts and observations. A timeout, failure to compile or launch error fails the experiment. The Rust harness reruns the entire trial test file against a disposable faulty build and the unmodified release. Those eight tests are already counted once in the workspace total.

| Evidence | What it measures |
|---|---|
| [Before](evidence/before.json) | Six lost edits immediately before the old direct write, undo and checkout. |
| [First move](evidence/fixed-detach.json) | Nine races. An independent writer changes the file, replaces it, or replaces it with exactly the requested bytes. A held descriptor lets the test check the winning file identity. |
| [Second move](evidence/fixed-publish.json) | Fifteen cases. Repeat those saves in the empty slot, write via an old descriptor or kill the server. Check the error, journal, ledger and actual surviving files. A killed call has no finish. |
| [Release](evidence/late.json) | Six cases. A writer changes an older file after the reply, or a retained version disappears. A second edit, reopening and reliance on the task link must fail. Reset must preserve the old trial. |
| [Negative controls](evidence/controls.json) | The baseline fails six cases. Removing the displaced-file checks yields nine false successes before the first move and three during installation. Permitting replacement yields nine false successes. Ignoring archive damage yields six unsafe recoveries. |
| [Rust harness](evidence/harness.txt) | The late-writer regression fails on a false history claim with the archive check disabled and passes against the release. |
| [Rollover](evidence/rollover.json) | 501 proposals and 501 undos with restart. The first observation remains after the first undo entry expires. |

The pauses make specific schedules reproducible. They give no frequency estimate. The kill cases cover process death. Power loss remains untested. The trial directory, index and records share the owner's account. Coordinated tampering or removal of both archive and index can evade detection. Ordinary workspace writes do not use this mechanism.
