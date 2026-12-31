# Round 50 · Preview lifetime

## Before execution

Use the unchanged Round 49 preview and Linux release on disposable projects. Keep the reviewer, worker, broker and original under different guest accounts. Never apply changes to the original. An independent test writer may change its own synthetic original.

- Interrupt each protocol step with an actual endpoint shutdown and a separate SIGKILL. A complete packet queued before loss must not advance a request when loss is already observable. Compare the same queued packet with liveness checking disabled and restored. Also lose a reply entirely.
- Start new processes. Refuse old-session deliveries, reused results, expired or cancelled requests, replaced pairing and restored stale records. Require a new reviewer request to recover. No automatic replay.
- Change the file or revision after the last source observation. A preview must never imply that the snapshot is current. Expect a naive current-state claim to fail. Retain the independent scripted reviewer counterexample. No approval, learning or new authority.
- Reproduce with one and four service workers. A missing participant, unaffected control, absent signal, failed write, missing expected response or incomplete run cannot count as a pass.

## Result

The [one-worker](evidence/final1.json) and [four-worker](evidence/final4.json) reports matched. [Fresh boots](evidence/repeat.txt) produced byte-identical reports at each worker setting. [Lifetime checks](evidence/lifetime.txt) are separate from three claims that failed.

| Claim | Evidence |
|---|---|
| A matching preview proves a human chose it | [Failed](evidence/human.txt). A script supplies both the request and the answer. |
| The last read proves current contents | [Failed](evidence/current.txt). Six schedules invalidate this inference. A pre-sample change is rejected. All later observations remain historical. |
| A missing write record proves no effect | [Failed](evidence/no-effect.txt). The post-mutation kill left new bytes with neither an undo entry nor a recorded write. |

Per guest there are 27 interruption schedules, 12 delivery cases, one missing acknowledgement, two controller restart schedules, four interrupted MCP writes and seven source-change schedules. The 39 role restarts include fresh source fixtures. The 45 completed write/undo pairs counted by the main supervisor exclude work done by controller children and the interrupted writes. Counts overlap. The two initial development boots tested subsets before adding the controller cases. They are excluded from the final comparison.

| Release intervention | Disposable target changed | Undo entry | Recorded write | Review |
|---|---|---|---|---|
| Kill before mutation | No | No | No | Blocked |
| Kill after mutation | Yes | No | No | Blocked |
| Input EOF before mutation | Yes | Yes | Yes | Blocked |
| Input EOF after mutation | Yes | Yes | Yes | Blocked |

[Local Rust suite](evidence/workspace.txt) passed 297. No production or CI changes.

## What ran

The [guest driver](guest.py) starts [private processes](actors.py) inside an offline QEMU guest using [Round 45's runtime](../enrollment/) and the unchanged [Round 49 participants and verifier](../reviewer_preview/). Four separate Linux accounts own the source task, scripted reviewer, disposable worker and broker. The guest launcher controls timing, role factories, private Unix sockets and failure injection. It is trusted. No host directories, network, physical screen, phone or real user participate.

Each review starts with a fresh request identifier. The [channel checks](channel.py) compare the current step, original socket, request ID, cancellation, pairing, deadline and prior use. They check observable connection loss when processing a packet and again before publishing. The controller serializes transitions. It consumes the result before attempting delivery, even when the attempt fails. A rejected request cannot restart automatically. The only successful output is a historical observation with current state unknown, human participation unverified and no authority.

### Interrupted exchanges

1. The nine exchanges are the reviewer's request, broker binding, worker edit, broker comparison, reviewer text, broker display check, reviewer selection, source sample and broker response.
2. For each exchange, the role sends a complete packet then shuts down its sending half while still alive. Separately it is killed with SIGKILL after a packet becomes readable. The controller waits for kernel hangup before draining the intact packet. A disposable comparison removes the liveness check and advances the step. The intact request rejects the same packet. A freshly started role then transmits the old packet on a new socket. Even with the old step restored the fresh request ID rejects it. The comparison without the ID check accepts it.
3. In the third schedule, a separate readiness barrier proves that the role received the request. SIGKILL interrupts it before execution and no reply arrives. This is a missing-message observation, with no purported valid packet to compare. All 27 schedules start a new role. A new complete review is required at the end of each group.
4. Twelve further cases cover cancellation, expiry, changed pairing records, live replacement, restoration of the old disk record, duplicate delivery, loss of each process before publication, a duplicate stage and a crossed channel. Each has an adverse comparison with the corresponding check removed. Deadlines are moved to the clock boundary for the expiry test.
5. For the lost acknowledgement the reviewer records receipt, sends a test-only synchronization marker, then dies before acknowledging. The consumed request already refuses a duplicate while the channel is still live. The comparison without consumption duplicates it.
6. In two additional schedules a controller child saves the final response and dies immediately before or after consuming it. The privileged launcher retains the sockets, restores the saved packet and forks a replacement controller. It starts a fresh review over the same connections. Presenting the old response at the same step fails. Disabling request binding admits it. The replacement must explicitly start another review to get an observation. This is process restart with a surviving supervisor. Whole-machine rollback and power loss were not exercised.

### Real server and independent saves

The worker invokes the unchanged [MCP interruption exercise](../cancellation/windows.py) on a second disposable fixture matching the review text. It waits for kernel lock contention, changes the task revision, kills the release or closes its standard input before or after file mutation, starts a new server and reads the result. EOF closes input only. It permits replies, and the task report still records delivery as unknown. The laboratory reports this uncertainty to the review channel. A comparison that ignores it forwards the requested proposal. No interrupted proposal may advance, even if the resulting bytes happen to match. This exercises a cooperative worker and cannot authenticate a hostile worker's report.

A separate writer process changes the source before the last sample, after the sample, after broker checks and inside publication after validation. Cases include in-place overwrite, atomic replacement, changing and restoring the original bytes, and a real task revision change. The driver verifies independent saves and uses a new observation after delivery as an oracle. A changed source before sampling must stop the request. For later changes, compare an unsafe current-state label with the historical-only label. This design does not prevent or detect every later save. It avoids claiming the old observation is still current. There is always an interval after the last check. Do not use this as a license to modify a workspace.

The script can supply every review choice. There is no proof of a human. No product behavior, existing tests, isolation settings or previous artifacts changed.

## Reproduce

From the repository root, use the recorded [versions](evidence/versions.txt) and [inputs](evidence/inputs.sha256), including the original Round 44 Python environment. Follow the [Round 45 setup](../enrollment/README.md#reproduce) through RPM signature verification, checksum verification and extraction into a fresh directory named by `out`. This run independently checked and extracted the previously downloaded RPMs. The host needs the matching readable kernel, Git and library paths.

```bash
set -euo pipefail
d=evaluation/preview_lifetime
sha256sum --quiet -c "$d/evidence/inputs.sha256"
(cd "$d" && sha256sum --quiet -c SHA256SUMS)
for n in 1 4; do
    bash "$d/run.sh" "$out" "$n" > "$out/final$n.json"
done
python3 -B "$d/score.py" lifetime "$out/final1.json" "$out/final4.json"
for n in 4 1; do
    bash "$d/run.sh" "$out" "$n" > "$out/repeat$n.json"
    cmp "$out/final$n.json" "$out/repeat$n.json"
done
python3 -B "$d/score.py" lifetime "$out/repeat1.json" "$out/repeat4.json"
```

Run each adverse comparison separately. Each should exit 1 with its specific explanation after both full reports have been validated. Missing or incomplete reports cannot establish a counterexample.

```bash
python3 -B "$d/score.py" human "$out/final1.json" "$out/final4.json"
python3 -B "$d/score.py" current "$out/final1.json" "$out/final4.json"
python3 -B "$d/score.py" no-effect "$out/final1.json" "$out/final4.json"
```

For the independent workspace run, make Chromium available on PATH, then run

```bash
export CC=/usr/bin/gcc CXX=/usr/bin/g++
export TMPDIR=$(mktemp -d /var/tmp/cc-life50-test-XXXXXXXX)
cd code-companion-rs
cargo clippy --offline --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked --offline --no-fail-fast
```
