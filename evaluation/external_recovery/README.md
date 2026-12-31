# Round 53 · Detecting rolled-back operation history

**Lab only.** The [score](evidence/score.txt) exits 1. On the tested Linux host a separate configuration record detects restoration of both workspace records. A process with the same account can change that record. Restoring the journal, lock checksum and external record together admitted a new write with the interrupted row missing.

## Protocol and evidence

[Stage a copy](stage.py) of the Round 51 candidate, independently of Round 52 and the four parallel proposals. [The added record](anchor.rs) is one 32-byte digest per canonical path under the server's config directory. Its contents bind the root device, inode, canonical path and journal digest. The private directory and file use owner-only modes. The outside lock precedes the existing workspace lock. Check the record again at each reservation or settlement. Missing evidence in an established pair, stale bytes, changed identity or invalid storage make the history unavailable. Bootstrap requires empty outside and local evidence. There is no automatic upgrade of existing journals.

Publication writes and syncs a temporary file, replaces the local journal, syncs its directory, updates and syncs the local lock checksum and then syncs the external digest before allowing dispatch or acknowledging completion. A partial publication can strand a valid local record. Refusal leaves read access for inspection. No missing content is reconstructed. This experiment adds no permission or automatic remediation.

- [Storage cases](scenarios.py) use the Round 51 binary as the disabled comparison. A dummy file supplies a target for external fault injection only on that older binary. All 14 refused on the revision at each worker count. Checks include a client opened before rollback, an exchanged root, altered config selection and missing, stale, redirected or overly accessible records. A second test restores all three operation records together. It failed both times. This is a rollback of the evidence, not a simulated whole-machine restore.
- [Publication](publication.py) runs an instrumented writer with SIGSTOP directly after the four sync boundaries during both reservation and settlement. A separate, uninstrumented peer waits on the actual external inode as verified via the Linux kernel lock table. The harness kills the first process and checks bytes, undo and ledger effects, the missing acknowledgement, peer behavior and two fresh sessions. Before the local rename, the peer can use the prior consistent state. Between the rename and external sync it refuses. After external sync it can proceed. An abandoned reservation remains incomplete. An already durably completed write can lack an acknowledgement. No inferred delivery or replay.
- [Returning evidence](reconcile.py) uses the exact withheld pending journal and checksum in both orders. Half restoration fails. An already blocked attachment stays blocked. Fresh attachment marks the dead writer incomplete and permits a new unrelated edit. Undo remains refused. An initial older-build fixture assumed the external file existed. Those four setup errors are preserved in the restore-oldlab files and excluded from behavioral counts. The corrected returned-oldlab controls actually reach the stale mutation and fail. The fixture operator is a script. There is no user-facing resolution or authorization to unpin history.
- [Isolation](isolation.py) reuses the Round 28 synthetic visibility probe against a real temporary record. MCP file tools denied access. Pytest ran through MCP and Verify and could neither read, alter nor create sibling evidence. A host process running under the same user performed all three operations. That failure remains visible.
- [Prior controls](../unfinished_recovery/) used the unchanged crash, late, rollback, storage, capacity and transition tests. Six killed writers per worker setting were observed at 499, 500 and 501 later real edits. The [full Rust run](evidence/workspace.txt) used the candidate, without probe stops. [Build hashes](evidence/builds.json), [inputs](evidence/inputs.sha256) and [versions](evidence/versions.txt) identify the comparison.

## Limits

This design assumes separate surviving evidence, a stable config path outside the tested root, cooperative locking, and isolation of the service configuration. Neither ordinary permissions nor a digest supplies a trusted identity. All evidence missing can resemble first use. Other allowed roots, simultaneous hostile directory substitutions, storage limits across many different workspaces, inode reuse, disk power loss, migration and non-Linux behavior are unverified. No owner choice, automatic reconciliation of conflicting versions or release of pinned records was implemented. Existing ordinary-save and integrated-build failures remain independent.

## Reproduction

Use a private Linux lab with offline dependencies, the original debug cache, working sandbox and Chromium. Run from the repository root. Use fresh temporary locations. Record each exit separately, including expected adverse results. Do not overwrite the saved observations.

```bash
d=$PWD/evaluation/external_recovery
r=$PWD/evaluation/unfinished_recovery
capture=$PWD/evaluation/capture_gaps
sha256sum --quiet -c "$d/evidence/inputs.sha256"
export CC=/usr/bin/gcc CXX=/usr/bin/g++ CARGO_BUILD_JOBS=2
export TMPDIR=$(mktemp -d /var/tmp/cc53-XXXXXXXX)
export XDG_CONFIG_HOME="$TMPDIR/xdg"
export PATH="$HOME/.cache/ms-playwright/chromium-1248/chrome-linux64:$PATH"
old=$(python3 -B "$r/stage.py")
(cd "$old/code-companion-rs" && git apply --whitespace=error "$r/recovery.patch" && cargo build --offline --locked -p cc-cli)
export PRIOR="$old/code-companion-rs/target/debug/code-companion"
lab=$(python3 -B "$d/stage.py" candidate)
probe=$(python3 -B "$d/stage.py" probe)
(cd "$probe/code-companion-rs" && cargo build --offline --locked -p cc-cli)
cd "$lab/code-companion-rs"
cargo build --offline --locked -p cc-cli
export STAGE1_BIN="$PWD/target/debug/code-companion"
export PROBE="$probe/code-companion-rs/target/debug/code-companion"
cargo clippy --workspace --all-targets --locked --offline -- -D warnings
cargo test --workspace --locked --offline --no-fail-fast
cargo run --offline --locked -p cc-storage --example transitions
cargo run --offline --locked -p cc-storage --example rollover
```

Run each group at one and four workers. The older binary in the preserved runs is the original Round 51 executable. A rebuilt binary may have a different digest.

```bash
export TRIAL_TEST_WORKERS=1
STAGE1_BIN="$PRIOR" python3 -B "$r/rollback.py"
STAGE1_BIN="$PRIOR" python3 -B "$d/scenarios.py" prior
STAGE1_BIN="$PRIOR" python3 -B "$d/reconcile.py"
python3 -B "$d/scenarios.py" candidate
python3 -B "$d/scenarios.py" all
python3 -B "$d/publication.py"
python3 -B "$d/reconcile.py"
python3 -B "$d/isolation.py"
python3 -B "$r/rollback.py"
python3 -B "$r/late.py"
python3 -B "$r/crashes.py" new
python3 -B "$r/faults51.py"
python3 -B "$capture/suite.py" --bin "$STAGE1_BIN" --workers "$TRIAL_TEST_WORKERS"
cd "$d"
sha256sum --quiet -c SHA256SUMS
python3 -Bu score.py
```

The last command scores the preserved files. Earlier-build controls, all-record rollback, isolation and the aggregate score each return failure. The candidate's single-store faults, publication, restoration, existing capture and Round 51 regression groups returned success.
