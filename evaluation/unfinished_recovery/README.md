# Round 51 · Interrupted ordinary edits on Linux

**Experimental only. Stage 1 remains open.** The [score](evidence/score.txt) exits 1. Restoring the operation journal and its lock file together hid the interrupted operation in both runs. The matching checksum accepts a consistent old snapshot. The prototype has no independent proof of freshness.

## What the experiment measures

- The release comparison uses the existing local executable. The prior build is the unchanged [capture candidate](../capture_gaps/). [First attempt](evidence/first.patch) and [revision](recovery.patch) are alternative patches against that candidate in private disposable trees. Neither changes the checkout's Rust code. [Binary identities](evidence/binaries.txt) and [versions](evidence/versions.txt) identify the runs. Debug builds can vary with the build directory.
- A passing crash case requires a real process death at the selected lock, the expected bytes at that instant, a distinct restart, no invented outcome or authority, unchanged later bytes, inode, modification and change times, and no duplicate write in the ledger. Task status must expose an incomplete call in the candidate. The release comparison measures its existing unknown status. The extra journal does not exist in the release.
- [Crash schedules](crashes.py) attach six observed MCP servers to distinct tasks in one disposable workspace, plus one already running peer. Kill before and after replacing bytes. At each boundary either leave the file alone, edit it in place or atomically replace it. The peer makes **501 real edits** on another file. Restart each task at 499, 500 and 501, then try targeted undo. These are correlated observations. The six pending rows start rotation earlier than a single pending row. [The unchanged Rust regression](../reviewer_preview/rollover.rs) separately tests exactly one live pending row followed by 499 and 500 completed operations before restart.
- [Storage faults](faults51.py) require a refused mutation on lost, empty, incomplete, malformed, rolled back, redirected or inaccessible state, including liveness and lock loss. At capacity there are 499 failed undo attempts and one real interrupted edit. A failed finish after mutation must report uncertainty and partial effects. The harness restores the exact withheld journal for that case. It also tries two forms of undo when an independent save matches a previous receipt. [Prior control](evidence/prior-fault1.jsonl) failed all 14 checks. [One](evidence/new-fault1.jsonl) and [four](evidence/new-fault4.jsonl) workers passed all 14 with the revision.
- [Late death](late.py) waits for both an undo record and an allowed ledger entry before killing the writer as it attempts to settle its operation. The [old behavior](evidence/prior-late1.json) applied an undo over an independent replacement whose bytes matched. [Revised behavior](evidence/new-late1.json) refused with an explanation in all three schedules. An allowed ledger row describes a recorded effect. It cannot prove completion or delivery.
- [Transition checks](transitions.rs) require refusal of a second finish, a duplicate active ID and a finish after restart recovery. [Joint rollback](rollback.py) tests whether both files can be rolled back without losing an unfinished operation or admitting another write. [One](evidence/joint1.json) and [four](evidence/joint4.json) workers failed. A separate save survived, but the prototype accepted a new mutation on another path.

## Decisions and limits

Before dispatch, hold a session lock and reserve a journal slot under the cross-process lock. Only a completed record with no adverse capture status can be evicted. Flush the replacement, publish by rename, sync its directory and store a digest on the locked inode. An inconsistent pair causes refusal. The digest detects accidental mismatches. It provides no authentication. Missing both files looks like first use. Power loss, hostile directory replacement, compromise of the writer and restoration of an entire workspace remain outside this result.

Keep incomplete operations visible. Do not replay or undo them automatically. The first patch blocked useful recovery for partial operations. Two [existing Rust checks](evidence/first-workspace.txt) and one [capture check](evidence/first-cap1.json) caught this. The revision preserves same-session recovery and retries for pending files in a partially completed undo. It refuses undo workspace-wide while any operation is live or interrupted. It also refuses undo after another session's partial edit. This can strand unrelated work. Failed rows can fill all slots. No user-facing resolution or migration exists. The prototype reports uncertainty when finishing fails, and cannot reconstruct missing undo data. Its ordinary write results say nothing about all tools, full rollback, human consent, cross-platform support or the separate concurrent-save failures.

## Reproduce

Use a Linux host with working Bubblewrap, Chromium, the pinned Rust dependencies, an existing debug cache and a private temporary directory outside any repository. Run each negative experiment as a separate command and keep its nonzero result. The scripts only use disposable projects. Do not apply the patches to the product tree.

```bash
repo=$PWD
base="$repo/evaluation/unfinished_recovery"
sha256sum --quiet -c "$base/evidence/inputs.sha256"
sha256sum --quiet -c evaluation/capture_gaps/evidence/sources.sha256
export CC=/usr/bin/gcc CXX=/usr/bin/g++ CARGO_BUILD_JOBS=2
export TMPDIR=$(mktemp -d /var/tmp/cc-51-tests-XXXXXXXX)
export PATH="$HOME/.cache/ms-playwright/chromium-1248/chrome-linux64:$PATH"
release="$repo/code-companion-rs/target/release/code-companion"
python3 -B evaluation/reviewer_preview/rollover.py
```

The prior rollover command exits 101. For the prior build, omit the patch command below. For the first attempt use `evidence/first.patch`. For every variant start from a fresh copy.

```bash
lab=$(python3 -B "$base/stage.py")
cd "$lab/code-companion-rs"
cp "$base/transitions.rs" crates/cc-storage/examples/
git apply --whitespace=error < "$base/recovery.patch"
cargo build --locked --offline -p cc-cli
export STAGE1_BIN="$lab/code-companion-rs/target/debug/code-companion"
cargo run --locked --offline -p cc-storage --example transitions
cargo run --locked --offline -p cc-storage --example rollover
cargo clippy --workspace --all-targets --locked --offline -- -D warnings
cargo test --workspace --offline --locked --no-fail-fast
```

Run at `TRIAL_TEST_WORKERS=1` and `4`. For the release comparison point `STAGE1_BIN` at `$release` and run `crashes.py release`. First and revised use `crashes.py new`. The prior fault control ran at one worker. Prior late controls ran at both. The first build ran crash schedules, capture, rollover and the full Rust checks. Revised ran every group.

```bash
export TRIAL_TEST_WORKERS=1
python3 -B "$base/crashes.py" new
python3 -B "$base/../capture_gaps/suite.py" --bin "$STAGE1_BIN" --workers "$TRIAL_TEST_WORKERS"
python3 -B "$base/faults51.py"
python3 -B "$base/late.py"
python3 -B "$base/rollback.py"
cd "$base"
sha256sum --quiet -c SHA256SUMS
python3 -B score.py
```

The final command scores the preserved observations and independently returns failure for joint rollback. Store any new output separately. Preserve the unsuccessful comparisons.
