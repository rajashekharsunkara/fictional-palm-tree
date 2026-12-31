# Round 52 · Independent review of the four Stage 1 submissions

**Hold all four for review.** This is a disposable integration on local Linux. The [observations](evidence/combined.json) include case-level results at 1 and 4 workers, executable hashes and the separately instrumented publication build. Local Rust suites cannot establish the Stage 1 guarantees.

## What to retain and return for correction

1. **Writers.** The agent correctly counted six displaced saves as failures. Their observed recovery path is useful. However, [the default path](../stage1_parallel/writers/publish.rs#L1039) exchanges and then unlinks the old file without retaining it. An editor already holding the original inode can successfully save to an unlinked file. [New test](held.py) opens a normal file, waits for an actual successful MCP response, then writes, truncates, flushes, fsyncs and reads the independent bytes through the same handle before closing it. In both runs, the local release preserved those bytes on the live path. The writer-only and combined builds lost them with zero links on the original inode in default mode. Observed mode retained one link but still failed live visibility. This is separate from the nine original release failures. Keep the patch out of normal editing. Test default and observed modes independently before proposing any new publication scheme.
2. **Confirmation.** Keep the terminal safeguards. Both input suites passed in the combined build. The submitted actor data shows a script can produce a provisional match and a same-account process can inject input. [The scorer](../stage1_parallel/confirmation/human_score.py#L30) always reports the counterexample after basic setup checks. In a synthetic reporting control we set the relevant capabilities to false. The stderr still claimed successful injection. Keep the original human claim failed. A missing counterexample should yield an inconclusive result unless affirmative independent evidence exists. The agent's TodoMVC run also lacked its checkout. No human test took place.
3. **Attribution.** Keep the per-file tests. All 23 passed on the combined copy. A simultaneous undo now reports an already interrupted operation when the first operation is still running. The original overlapping-undo test caught the distinction. Also keep the agent's failed preimage test, whose setup assumed editing an ignored file would succeed. Reconcile these contracts without weakening capture. Joint restoration of journal and checksum still hid pending work at both counts.
4. **Acceptance.** Keep the 21 executable checks. The separate 25-row gap table includes hardcoded classifications in [build_gaps.py](../stage1_parallel/acceptance/build_gaps.py#L148). It cannot score the combination automatically. The agent's 40-entry manifest has one mismatch. Recomputing the audit into temporary storage reproduced the current file byte for byte. Its historical checksum remains unmatched. Preserve the original manifest and generate versioned outputs in future. The combined failures cover a refused ordinary write to an excluded output and missing snapshot diagnostics or incomplete undo history. [Additional diagnostic](excluded.py) located the empty assertion at line 839. Subsequent assertions in that case remain unverified.

## Reproduction

Start at the project root with the recorded local sources and working offline Rust cache. Use fresh temporary projects. Keep nonzero results individually. The [records check](check_records.py) exits 1 for the manifest and reporting discrepancies. The [assembler](assemble.py) composes the existing capture builder, revised Round 51 patch, attribution, confirmation, acceptance and writer patch. It reproduces the raw conflict and includes the two adjacent attribution fields as patch context. All four agents' original source changes remain intact.

```bash
d=$PWD/evaluation/parallel_review
p=$PWD/evaluation/stage1_parallel
r=$PWD/evaluation/unfinished_recovery
export CC=/usr/bin/gcc CXX=/usr/bin/g++ CARGO_BUILD_JOBS=2
export TMPDIR=$(mktemp -d /var/tmp/cc52-XXXXXXXX)
export PATH="$HOME/.cache/ms-playwright/chromium-1248/chrome-linux64:$PATH"
python3 -B "$d/check_records.py"
lab=$(python3 -B "$d/assemble.py")
cd "$lab/code-companion-rs"
cargo build --offline --locked -p cc-cli
cargo clippy --workspace --all-targets --offline --locked -- -D warnings
cargo test --workspace --locked --offline --no-fail-fast
export STAGE1_BIN=$PWD/target/debug/code-companion
```

Run separately at worker counts 1 and 4. Set the same worker count on every command. For the held-file comparison also point STAGE1_BIN at the original release and a writer-only binary built via `python3 -B "$p/writers/build.py" build candidate-plain "$TMPDIR/writer"`.

```bash
export TRIAL_TEST_WORKERS=1
n=$TRIAL_TEST_WORKERS
python3 -B "$d/held.py"
python3 -B "$p/confirmation/baseline_goal.py" --binary "$STAGE1_BIN" --workers "$n" --out "$TMPDIR/goals$n.json"
python3 -B "$p/confirmation/goal_extended.py" --binary "$STAGE1_BIN" --workers "$n" --out "$TMPDIR/ext$n.json"
python3 -B "$p/attribution/verify_attribution.py" --bin "$STAGE1_BIN" --workers "$n" --out "$TMPDIR/attr$n.json"
python3 -B "$p/acceptance/run_acceptance.py" --binary "$STAGE1_BIN" --workers "$n" --mode full --tmp-dir "$TMPDIR" --label "combined-${n}w" --out "$TMPDIR/ac$n"
python3 -B "$d/excluded.py"
python3 -B "$r/late.py"
python3 -B "$r/rollback.py"
```

Build a second identical tree for deterministic publication pauses. Never use a probe build for production.

```bash
probe=$(python3 -B "$d/assemble.py")
cd "$probe/code-companion-rs"
python3 -B - "$p/writers" <<'PY'
from pathlib import Path
import sys
sys.path.insert(0,sys.argv[1])
import build
src=Path("crates/cc-core/src/publish.rs")
assert src.read_text()==build.build_publish_source("candidate-plain")
src.write_text(build.build_publish_source("candidate-probe"))
PY
CARGO_BUILD_JOBS=1 cargo build --locked --offline -p cc-cli
python3 -B "$p/writers/suite.py" matrix --plain "$STAGE1_BIN" --probe "$PWD/target/debug/code-companion" --workers "$n" --label combined --out "$TMPDIR/matrix$n.json"
python3 -B "$p/writers/suite.py" recovery --plain "$STAGE1_BIN" --probe "$PWD/target/debug/code-companion" --workers "$n" --label combined --out "$TMPDIR/recovery$n.json"
```

The supplied individual Rust counts were recounted from the logs. Only the combined Rust suite was rerun. No new owner, live project, HTTP, remote CI, non-Linux or full-store rollback evidence. Neither the four-agent build nor any individual patch was installed.
