# Round 55 · Independent review of the four follow-ups

**Stage 1 stays open.** Reuse the experiments. Hold the patches. All 243 entries in the four new manifests match. The earlier acceptance audit still differs from its original checksum. The earlier bytes remain unavailable. No historical evidence was rewritten.

## Review decisions

**1 · Writers.** The held handle again sees a later save at the original path for default write, replace, undo and restart. Default delete and remove still lose the later save. Six observed routes displace it. The 29-case matrix has 23 live saves and six displaced. The expanded 28-case suite has five failures including a killed in-place write leaving 4,097 of 8,194 proposed bytes. The stress test's barrier releases both parties together. Its loss count alone cannot establish the order of the two writes. Keep the deterministic cases.

The [preview comparison](evidence/contract.json) separates preservation from useful execution. All 16 submitted preview cases protect original files. Two report a tool error. On the new build the trial advertises only view, write and undo. At both worker counts and both save timings a first full-file proposal worked, a second proposal was refused pending undo or reset and line replacement was unavailable. The additional seeded and unseeded runs are separate trials. [First diagnostic](evidence/preview.json) checked the existing file, [second](evidence/tools.json) added the actual advertised tools and write comparison, and the final one checked the refusal reason. All three attempts to demonstrate line replacement exit 1. Keep the limited preview and test the declared contract before claiming any other route.

**2 · Confirmation.** The [submitted tests](evidence/controls.json) distinguish the original counterexample from incomplete evidence. Real combined goal suites passed and the scripted observer still defeats a human claim. The [additional checks](evidence/scoring.json) identified a narrower completeness issue. A reversed expiration interval is rejected. An interval ending in 2000, a dropped control with an adjusted count and an observer reduced to its restart result still receive the complete counterexample label. The actor evidence still exists, and no human was credited. Require a frozen list of expected cases and separate historical evidence from current freshness. Retain safety violations even if other evidence is incomplete.

**3 · Attribution.** The three original overlapping operations, eight ordinary client cases and 23 per-file checks passed at both worker counts. The initial combined probe named the default boundary differently from the undo test. Three waits failed in each 15-case run. The separate route probe adds the missing pause immediately before default publication. Both full reruns passed. [Independent test](liveness.py) pauses a real undo, confirms its lock, replaces the named file with another ordinary single-link file, then starts a peer. The peer marked the live writer interrupted. The undo changed bytes and returned an error. The [unchanged lock controls](evidence/liveness.json) completed normally. Only the new inode was proven unlocked. Bind the original identity or leave liveness unknown on disagreement.

**4 · Acceptance.** The new table is evidence-driven and its submitted controls passed. [Independent mutations](evidence_checks.py) still earned false credit. Each pair in the acceptance output represents S1-PROV-01 and S1-PROV-02 respectively. Repeated IDs filled a missing provider slot. Missing completion or environment fields were tolerated. An unverified parent with a positive detail passed the dependent row. An unreached field could pass both. Require the exact provider ID set, complete metadata and reached parent and child checks. These are synthetic scorer counterexamples. They do not show that real submitted cases were duplicated.

## Scope and reproduction

[Combined results](evidence/combined.json), [Rust groups](evidence/workspace.txt), [versions](evidence/versions.txt) and [inputs](evidence/inputs.sha256) identify the Linux comparison. Round 52's assembler expects and checks the original writer context conflict before applying its context-only adjustment. Both new Rust changes then apply cleanly. Cargo relinked the ordinary CLI during workspace tests. The later digest is the tested CLI. The two instrumented binaries expose barriers only. No guest-only Round 54 witness in this comparison. No CI, other platforms, private projects, phone, real consent or full repeat of the separate 45-case provider suite. The submitted one-worker provider timeout remains unverified. Keep release and combined evidence distinct.

From the current checkout with a working offline Rust cache, Bubblewrap, Chromium and tmux, start a private run. Run each group independently and retain every exit. A failed group must remain visible. Use the same output directory throughout.

```bash
d=$PWD/evaluation/followup_review
p=$PWD/evaluation/stage1_parallel
out=$(mktemp -d)
export TMPDIR=/var/tmp CC=/usr/bin/gcc CXX=/usr/bin/g++ CARGO_BUILD_JOBS=2
export XDG_CONFIG_HOME="$out/xdg" PATH="$HOME/.cache/ms-playwright/chromium-1248/chrome-linux64:$PATH"
sha256sum --quiet -c "$d/evidence/inputs.sha256"
for sub in "$p"/*/followup_54; do (cd "$sub" && sha256sum --quiet -c SHA256SUMS); done
bash "$d/build.sh" "$out" ordinary
bash "$d/build.sh" "$out" probe
bash "$d/build.sh" "$out" route
bin=$(cat "$out/lab")/code-companion-rs/target/debug/code-companion
route=$(cat "$out/route")/code-companion-rs/target/debug/code-companion
bash "$d/run.sh" "$out" integration
bash "$d/run.sh" "$out" writers
bash "$d/run.sh" "$out" review
for n in 1 4; do
  python3 -B "$p/attribution/followup_54/test_live_and_preimage.py" --bin "$bin" --probe-bin "$route" --workers "$n" --out "$out/route$n.json"
  python3 -B "$p/attribution/verify_attribution.py" --bin "$bin" --workers "$n" --out "$out/attr$n.json"
done
python3 -B "$d/liveness.py" "$bin" "$route"
python3 -B "$d/preview.py" "$bin"
python3 -B "$p/acceptance/followup_54/test_scorer.py" --out "$out/score-controls.json"
python3 -B - "$p/confirmation/followup_54" "$out" <<'PY'
import sys
from pathlib import Path
sys.path.insert(0,sys.argv[1])
import test_human_score as suite
suite.OUT=Path(sys.argv[2])/"confirmation-controls.json"
sys.exit(suite.run_all_tests())
PY
python3 -B "$d/evidence_checks.py" "$out"
python3 -B "$d/summarize.py" "$out" > "$out/combined.json"
(cd "$d" && sha256sum --quiet -c SHA256SUMS)
```

The three group runners and the additional liveness, preview and scoring tests return 1 in this comparison. The summary command collects results and checks provenance. Its exit does not certify readiness.
