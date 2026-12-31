# Independent review of six parallel experiments

These six directories appeared in this checkout while Round 49 was in progress. Their manifests and baseline inventories verified. The Rust sources and release still match Round 42. These are separate experiments. A clean checkout of the current commit does not include them. File provenance alone cannot establish who authored them.

**Recommendation.** Keep using this contributor for scoped experiments and regression tests. The individual case reporting and recursive source inventories address two problems from [Round 42](../../PROJECT_RECORD.md#round-42-2026-12-29--independent-review-and-owner-identity). Require an independent integration review before merging any security or storage changes. Start with per-file undo attribution.

## Findings

1. **Unfinished operations disappear at rollover in the capture candidate.** [begin_operation](../capture_gaps/operations.rs#L188-L192) discards the oldest entries regardless of state. I built the supplied candidate and used its actual journal with an unfinished operation in one session while another finished unrelated edits. With 499 later operations, reopening after dropping the session locks found the interrupted file. With 500 later operations it found nothing. The [additional test](rollover.rs) [exits 101](evidence/rollover.txt). This is loss of evidence in a storage-level experiment. It does not demonstrate loss of file bytes or a complete server schedule. Retain unresolved entries until reconciliation, or refuse new work when capacity cannot preserve them. Test capacity under concurrent sessions, interrupted recovery and exhausted storage before adopting it.
2. **Reject the replay opt-out.** The [proposed CLI](../scripted_replay/evidence/scripted_replay.patch#L49-L54) offers a switch that [omits isolation](../scripted_replay/replay.rs#L1270-L1272) and [runs the tool directly](../scripted_replay/replay.rs#L1505-L1514). It defaults off. I did not execute that path. Require isolation on every supported replay and refusal elsewhere. The [stability check](../scripted_replay/replay.rs#L1802-L1817) also compares exits and streams without requiring equal file effects. Test equal output and different edits before describing whole-run stability.
3. **The comparison patches overlap.** Each of four exported patches applied separately in a disposable source tree. In [both orders](evidence/patch-compatibility.json), the provider fixes conflict with undo binding in storage and with stop evidence in four CLI and verification files. Clean application of the other pairs is not a build or behavioral test. The capture candidate uses a builder and was excluded from this specific patch check. Its journal was tested separately.
4. **The stop and snapshot prototypes need hardening.** [Stop evidence](../stop_evidence/evidence.rs#L2871-L2882) writes through one shared temporary filename. Test simultaneous stops and interrupted saves before trusting a decision file. Its [version probes](../stop_evidence/evidence.rs#L1459-L1488) start commands directly with inherited working directory and optional environment scrubbing. Keep tool discovery isolated even on static checks. The [snapshot permission helper](../provider_fixes/evidence/provider_fixes.patch#L2659-L2669) discards permission-setting errors. Require private creation and explicit failure if privacy cannot be established. These are code-review concerns. I did not reproduce an unauthorized access.
5. **Baseline counts need narrower labels.** Nineteen of the 24 [replay baseline](../scripted_replay/evidence/release-baseline-1w.json) failures explicitly say the command was unrecognized. Ten of 30 [stop baseline](../stop_evidence/evidence/release-baseline-1w.json) cases explicitly report unexpected arguments. Those counts demonstrate missing support. They cannot show the underlying behavior was exercised. Avoid the optional failure-suppression flags documented in some reproduction commands. Keep the nonzero status and distinguish missing interfaces from failed behavioral checks.

## Results worth retaining

- **Per-file undo binding.** I regenerated the [patch](../undo_binding/evidence/per_file_undo_binding.patch) byte for byte, independently built the [candidate and disabled comparison](evidence/undo-builds.sha256), and ran the complete supplied differential verifier with [one](evidence/undo-1.txt) and [four](evidence/undo-4.txt) workers. Current release 0/13, candidate 13/13, and disabled validation 2/13. Legacy interoperability and all four prior regression groups passed. These cases measure attribution and handling of inconsistent history. They do not resolve the nine concurrent-save losses. The permission timing experiment was reviewed separately from this rerun and was not repeated.
- **Provider coverage.** The [folder experiments](../folder_providers/) distinguish honest refusal on missing Git history from supported verification and test pre-existing work. All 45 cases passed with one and four workers. See [independent release results](evidence/folders.json). This checks the existing release. It does not validate the [separate provider patch](../provider_fixes/).
- **Limits.** I did not rerun the entire candidate matrix or candidate full Rust suites for all six labs. The 297-test suite applies to the unchanged working sources. No integration, CI result, human approval or release follows.

## Reproduce

Use the same Linux host and developer tools as the [main lab](README.md#reproduce). From the repository root run the patch check and the independent release and undo cases.

```bash
set -euo pipefail
export TMPDIR=/var/tmp CC=/usr/bin/gcc CXX=/usr/bin/g++ CARGO_BUILD_JOBS=2
out=$(mktemp -d /var/tmp/cc-recheck-XXXXXXXX)
python3 -B evaluation/reviewer_preview/patch_review.py
d=evaluation/undo_binding
python3 -B "$d/build_undo_candidate.py" diff "$out/test.patch"
cmp "$out/test.patch" "$d/evidence/per_file_undo_binding.patch"
for build in patched negative_control; do
    python3 -B "$d/build_undo_candidate.py" "$build" "$out/$build"
done
for w in 1 4; do
    export TRIAL_TEST_WORKERS=$w
    python3 -B "$d/verify_undo_binding.py" "$PWD/code-companion-rs/target/release/code-companion" "$out/patched" "$out/negative_control" "$out/check-$w.json"
    for mode in plain_folder dirty_git rollover_snapshots; do
        python3 -B "evaluation/folder_providers/$mode.py" --output "$out/$mode-$w.json"
    done
done
python3 -B evaluation/reviewer_preview/folders.py "$out"
```

Separately run `TMPDIR=/var/tmp CARGO_BUILD_JOBS=2 python3 -B evaluation/reviewer_preview/rollover.py`. Expect the two measured states and the assertion failure. A build failure does not reproduce the defect.
