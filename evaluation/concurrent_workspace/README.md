# Concurrent edits and undo in ordinary workspaces

**Open failures.** The [old matrix](evidence/before.json) passed 9 of 29 schedules. The [revised matrix](evidence/after.json) passed 20 and failed 9. Both runs exited 1. These Linux stdio experiments use disposable projects with real MCP clients, real writes and actual undo after reopening. They exercise ordinary tools with passive task observation. The two new Rust integration tests also run without observation.

| Timing | Before | Revised | What to inspect |
|---|---:|---:|---|
| Stale cached undo or a change while waiting for a checkpoint | 0/8 | [8/8](evidence/current-clients-release.json) | Existing and newly created files, targeted and untargeted undo. After three edits the final bytes match the first edit. A stale server must preserve the latest record. Restart must restore the intervening version. In the wait cases an independent writer changes the file after the first hash check. Repeated undo must refuse it. |
| Two simultaneous servers | 0/3 | [3/3](evidence/current-clients-probe.json) | Pause the first server immediately before a write or in-memory undo. Race a second write or undo. Verify the conflict, final journal, restart, overlapping operation IDs and revisions 1 to 3. The second server has no pause. |
| Independent save after publication | 9/12 | [9/12](evidence/current-races-release.json) | Lock the activity log until a kernel-visible waiter confirms the effect. Save through the current path or through the already-open file. Reopen and attempt actual undo. Three old handles lose their only link. |
| Independent save immediately before mutation | 0/6 | [0/6](evidence/current-races-probe.json) | Pause after the final check before whole-file write, line replacement, cached restore, checkpoint restore, cached removal or checkpoint removal. The independent writer flushes and reads back its bytes. All six changes disappear. |

The pause exists only in temporary copies. The original and revised releases use no instrumentation. [The one-worker run](evidence/one.json) and the four-worker run are repetitions of the same schedules. Failed preservation includes a successful save to an unlinked file that becomes inaccessible on close. `preserved` means visible at the original path. `survives_recovery` checks that path after another real undo. Future recovery outside that path needs separate positive evidence.

A matched ledger entry identifies the operation. It cannot recover a different writer's text. In nine successful independent saves the operation receipt actually described earlier bytes. In the failed cases the receipt could match the final path exactly while missing an intervening change. A task covering one selected file cannot make claims about other files. The create/remove tests inspect the second file directly. The cases use one trusted local account, no power failure and no malicious state changes.

## Reproduction

Use Linux with Git, Python, a cached Rust toolchain and dependencies, working local isolation and a browser for the full suite. The instrumented build helper requires reflink-capable Cargo storage. The prior comparison requires the saved `code-companion-rs/target/round34` source tree and executable. The builder validates the saved files against [Round 34](../retry/evidence/sources.sha256). The prior workspace and its binary were saved locally before any product edits. Do not substitute the branch tip if that backup is absent.

From the repository root, first build the current release and the instrumented copy.

```bash
set -e
sha256sum --quiet -c evaluation/concurrent_workspace/evidence/sources.sha256
(cd code-companion-rs && cargo clippy --offline --workspace --all-targets --locked -- -D warnings && cargo build --offline --release --locked && cargo test --workspace --locked --offline --no-fail-fast)
export TMPDIR=/var/tmp
lab=$(mktemp -d)
python3 -B evaluation/concurrent_workspace/build.py current "$lab/current"
python3 -B evaluation/concurrent_workspace/build.py prior "$lab/prior"
python3 -B evaluation/concurrent_workspace/harness.py "$lab"
(cd evaluation/concurrent_workspace && sha256sum --quiet -c SHA256SUMS)
```

Run each comparison separately. The matrix runs all four groups, writes the case results and stderr into the given lab directory and returns failure for any unsafe outcome or runner error. Copy the results before repeating with a different worker count. The prior comparison and Rust comparison harness require the saved old build. The current matrix is independent of it.

```bash
TRIAL_TEST_WORKERS=4 python3 -B evaluation/concurrent_workspace/matrix.py "$lab" current
```

```bash
TRIAL_TEST_WORKERS=4 python3 -B evaluation/concurrent_workspace/matrix.py "$lab" prior
```

[Both new Rust regressions](evidence/harness.txt) failed against the pre-change release while the other six passed. The revised release passed all eight. These cases are included in the workspace count. The existing second-undo contract requires a successful “Nothing to undo” response. The overlap test checks that response, an unchanged journal, no new write receipt and unchanged bytes.
