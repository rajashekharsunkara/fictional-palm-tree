# Round 54 · Recovery under separate Linux accounts

Stage 1 experiment only. Never install these binaries. The [guest](guest.py) uses a single pre-enrolled disposable directory, one Linux kernel and simulated actors. The [host suite](evidence/workspace.txt) failed with the required guest service absent. Two broader safety claims also fail inside the guest. Keep the narrower results separate.

## What was exercised

The [build](build.sh) overlays only the Round 53 storage anchor in a fresh staged copy. The [Rust client](anchor.rs) is on the application's real operation journal path. It runs under UID 2. A [separate service](witness.py) runs under UID 1. An independent worker runs under UID 3. Guest PID 1 enrolls the device, inode and absolute path once per fixture, owns the parent directory and starts and kills processes. No host account or permission changes. No owner decisions, credentials, phone, network, disks shared with the host or real projects.

The service serializes one exchange at a time and locks its directory for the process lifetime. Both ends check the kernel's Unix socket peer UID. The socket intentionally permits connections from the worker to exercise that check. The worker supplies no path, namespace or enrollment. The service checks the enrolled identity independently and returns the last generation and journal digest. The client requires agreement with the locked local journal and checksum, including a specific provisioned zero state for first use. A new connection must echo the current head before advancing it. One 104-byte record includes the binding, generation, digest and a checksum. Publication syncs a temporary record, rechecks the binding and predecessor, replaces the head, syncs the directory and rereads the head before replying. The client checks the exact successor. A missing response never authorizes dispatch. Changing the server config directory did not select a different witness.

## Evidence to require

- Run a real stdio MCP edit, undo, restart and another edit. Check actual file contents and generation transitions. Verify parent, enrollment, socket path and private storage protections with real dropped credentials. Repeat privileged filesystem controls under the store owner and supervisor.
- Hold the first publication and prove a second client is queued. Suspend the second process until the first releases the editor lock. Require two writes, both journal entries completed and four witness transitions. Separately hold the checkpoint lock until Linux reports a waiting writer. Demand an explicit busy response for its competitor, one completed and one failed entry, four transitions and only the winner's bytes.
- Refuse mutation while keeping inspection available after loss of the service, missing or corrupt head, removed enrollment or root replacement. Return the exact withheld evidence. No reconstruction or use of temporary records as authority.
- Exercise 501 successive **protocol updates** with a scripted publisher, then restart and reject an old request. Check the one remaining record. These are distinct from [Round 51's real edit rotation](../unfinished_recovery/).
- Kill the witness at the synced temporary record and after the replacement and directory sync, before acknowledgement. Do both for reservation and completion. Reservation loss must leave the target absent. Completion loss must leave the real write visible and return uncertainty. On restart a disagreement must block mutation. A durable reservation becomes incomplete. Durable completion can survive a lost response. Neither replays work.
- Kill the Rust server with an acknowledged-by-storage but unanswered reservation. Have UID 3 save independently. Restore both older local records. Require refusal even with a changed config path. Return first one exact local record then both. A blocked attachment remains blocked. A fresh session must flag the interrupted row, refuse undo and permit an unrelated edit without losing the independent save. A script returns withheld bytes. Human resolution and reconstruction from a digest remain unproved.

## Adverse evidence

[Seven controls](score.py) must reproduce a movable root with a writable parent, acceptance of the wrong publisher, wrong binding and stale predecessor with each witness check disabled, success against a substituted listener with server authentication disabled, dispatch after a lost reservation reply with receipt checking disabled and admission of a rolled-back pair with digest comparison disabled. Separate Rust controls are compiled before restoring the guarded source and running Clippy. The service checks are disabled only in isolated child processes. Existing tests are unchanged.

Two limits are tested with all checks enabled. A separate process with the publisher UID can publish a synthetic successor without a matching local journal. The service trusts that principal. Restoring the older head together with both workspace records admits another real edit and loses the interrupted record. The test restores those three files under supervision. This is neither a worker capability nor a whole-machine snapshot. A surviving independent reference would be needed for a stronger freshness claim.

The design assumes trusted enrollment, stable directories and a dedicated publisher account. It cannot establish human intent. It does not test arbitrary code running as the publisher, a compromised witness, power loss, active shifts of the root after the final check, inode reuse, resource exhaustion, stalled connections, multi-workspace migration, suspension across restarts, other platforms or hosted CI. A service interruption between local and external publication can leave work unavailable indefinitely. Never auto-reset a disputed head.

## Initial attempts

[Chronological summaries](evidence/runs.json) retain source and console hashes, milestones, failures and any complete reports. Trials 1 and 7 covered smaller matrices. Trials 2–6 and 8 ended without full results. Do not count partial groups. A reused rename destination confounded the first probe. Separate destinations exposed a real UID 2 rename under the guest's initial 1777 parent. The final experiment requires that control before tightening the guest parent to 0755. The substituted listener initially ran all storage operations as root, confusing endpoint and file ownership. The revised control binds and listens under the wrong UID, then drops to the normal storage UID. The first unrestricted race hit an unclassified refusal. Two controlled schedules now distinguish witness contention from the editor's explicit busy response. The original refusal's cause is unconfirmed. The first contention fixture never observed a kernel waiter. The revised fixture assigns the checkpoint lock to UID 2 with mode 0600 and exercises an existing file.

## Reproduce

From the checkout root, follow the [guest prerequisites](../enrollment/README.md#reproduce) through RPM verification and extraction into a fresh private directory named by `out`. Reuse the recorded offline caches and Python environment. [Inputs](evidence/inputs.sha256), [versions](evidence/versions.txt) and [builds](evidence/builds.txt) identify this run. Debug build hashes can change with paths. Run on an isolated Linux test host without a service at the guest endpoint. Avoid overwriting saved results.

```bash
set -euo pipefail
d=$PWD/evaluation/recovery_witness
sha256sum --quiet -c "$d/evidence/inputs.sha256"
(cd "$d" && sha256sum --quiet -c SHA256SUMS)
export TMPDIR=/var/tmp CC=/usr/bin/gcc CXX=/usr/bin/g++ CARGO_BUILD_JOBS=2
export PATH="$HOME/.cache/ms-playwright/chromium-1248/chrome-linux64:$PATH"
python3 -B evaluation/external_recovery/stage.py candidate > "$out/lab"
lab=$(cat "$out/lab")
bash "$d/build.sh" "$lab"
for n in 1 4; do bash "$d/run.sh" "$out" "$n" "$lab" > "$out/final$n.json"; done
for n in 4 1; do bash "$d/run.sh" "$out" "$n" "$lab" > "$out/repeat$n.json"; done
python3 -B "$d/score.py" isolation "$out"
```

Run the following independently and keep each exit. The host suite exercises the same guarded source without any fallback. It is expected to stay red until test workspaces can be enrolled independently. The two adverse scores must return 1 with specific observations. Readiness checks the preserved host summary. Missing or changed guest evidence is unverified.

```bash
(cd "$lab/code-companion-rs" && XDG_CONFIG_HOME="$out/xdg" cargo test --locked --offline --workspace --no-fail-fast)
python3 -B "$d/score.py" controls "$out"
python3 -B "$d/score.py" readiness "$out"
```
