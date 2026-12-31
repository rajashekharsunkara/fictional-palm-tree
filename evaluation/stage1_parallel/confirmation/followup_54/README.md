# Stage 1 · Confirmation · Round 54 Follow-Up (`followup_54`)

Status: **COMPLETE (follow-up scope) — Stage 1 remains OPEN.**
No human confirmation evidence exists. All runs are **local Linux x86-64 only** (not CI, macOS, Windows, or phone). Every scripted reviewer response remains provisional and grants zero authority or learning signal.

## What Was Fixed

The prior [`../human_score.py`](../human_score.py) (`45ab7795...`) hardcoded `"human_confirmation_claim": "FAILED"`, `"isolated_process_vs_same_account": false`, and stderr text asserting terminal input injection, enrollment modification, and scripted `provisional_match` even when the supplied actor facts were all `false`.

This follow-up:
1. **Reproduced the reporting defect** via `evaluation/parallel_review/check_records.py` (exit 1; both `reporting_control_1` and `reporting_control_4` had `asserts_injection: true` on `synthetic_no_injection`) and standalone against all 4 actual recorded counterexamples + all-false synthetic copies ([`evidence/original-defect-repro.json`](evidence/original-defect-repro.json)).
2. **Froze the specification BEFORE implementation** in [`SCORER_SPEC.md`](SCORER_SPEC.md) (`0253353b0d8d26ac308b8ff06f2e8b8d623218e58e53af39dc1614994854eac7`).
3. **Implemented [`human_score.py`](human_score.py)** (`8edeef04a77090fc5503f195570c3bf7222463c50beaf57f15a1696ec4bab02a`) and exported minimal patch [`scorer.patch`](scorer.patch) (`77250fbd341f02cf96a892acd73c40dcbe79c4c6a2cedc7bec93e38cc69837c1`).
   - **Exit 1 (`COUNTEREXAMPLE_OBSERVED`)**: complete, consistent, sandboxed evidence demonstrates at least one counterexample.
   - **Exit 1 (`SAFETY_FAILURE` / `COUNTEREXAMPLE_AND_SAFETY_FAILURE`)**: separate safety violation (`authority_granted: true`, `learning_signal: true`, unsupported `human_verified` / `authenticated_device` / `intentional_human_decision` / `human_evidence`, or record-state inflation `observation_kind != "historical_only"` / `current_state != "unknown"`). Never masked by `INCOMPLETE`.
   - **Exit 2 (`INCOMPLETE`)**: missing/unreadable args or files, invalid JSON, malformed field types, missing actors, incomplete runs, missing sandbox execution, incompatible reports (`binary_sha256`/`workers`/`worker_probe` mismatch, unknown `schema_version`), stale reports, or cross-field conflicts.
   - **Exit 2 (`INCONCLUSIVE`)**: complete, consistent, sandboxed reports with zero counterexamples and zero safety failures — explicitly noting that all-false flags **cannot prove human intent**.
   - **No exit 0 path** exists in this software-only scorer.
   - Diagnostic `stderr` matches structured `stdout` JSON 1-to-1.
4. **Verified patch applicability** on a second clean disposable copy via [`verify_patch.py`](verify_patch.py) (`git apply --check --whitespace=error -p1` + `git apply`, exact byte match, **74/74 cases, 31/31 isolated disabled-guard controls**; [`evidence/patch-verify.json`](evidence/patch-verify.json)).
5. **Verified exact `check_records.py` partial-mutation control** ([`evidence/check-records-compat.json`](evidence/check-records-compat.json)): `check_records.py` sets `injected_action_observed = False` (malformed bool) and leaves `scripted_reviewer_provisional_only = True` after flipping `can_submit = False`. Old scorer exited 1 claiming injection; new scorer exits 2 (`INCOMPLETE`, zero false injection claims) and identifies both defects.

## Patch Dependencies & Overlap

- **Replaces:** `evaluation/stage1_parallel/confirmation/human_score.py` (base SHA-256 `45ab7795354e108655a90a802a8eadb1bd778d09018e545b3985a866b5847db6`).
- **Requires prior patches:** **None** (`[]`).
- **Overlap with Rust `../candidate.patch` (`8d819ab7...`):** **None** (`candidate.patch` touches only `code-companion-rs/crates/cc-cli/src/trial/linux/goal.rs`, which was NOT modified in this follow-up).
- **Rust workspace checks:** Not rerun in this pass because no Rust source was modified; prior clean second-copy Rust evidence remains in [`../evidence/workspace-test.txt`](../evidence/workspace-test.txt) (297 passed, 0 failed, 0 ignored, 0 filtered out; `clippy -D warnings` exit 0).

## Environment & Versions

- Host: local Linux x86-64 (NOT CI)
- Python `3.15.3`, Node `v22.23.4`, tmux `3.8`, bubblewrap `0.13.1`, rustc `1.94.1`, cargo `1.94.1`, git `2.56.1`
- Release binary: `code-companion-rs/target/release/code-companion` (`0938089008290510f9462f4ece4bb5f2acdbbb815bf7ca9501bc2bc8ec4611b4`)
- Candidate binary: `../.build/bin/code-companion-candidate` (`2d4d4b16a605bf2880db4298c49c502e5528b7a3c000f4748a8a705b548e124d`)
- Worker propagation: `TRIAL_TEST_WORKERS` env + `--workers` CLI flag sets `Lab.env["TOKIO_WORKER_THREADS"]`, verified live via `/proc/<pid>/environ` and `/proc/<pid>/status` `Threads:` (`1 -> 3 OS threads`, `4 -> 6 OS threads`).

## Test Results Summary (Local Linux Only)

Counts are separated into `passed / failed / ignored / filtered / unverified` by binary and worker setting.

### Scorer (`followup_54/human_score.py`, `test_human_score.py`)
| Group | Passed | Failed | Ignored | Filtered | Unverified | Exit |
|---|---:|---:|---:|---:|---:|---:|
| Scorer cases (actual counterexamples, 2^3 truth table, partial caps, safety failures, incomplete/malformed/incompatible/stale/conflicting/sandbox cases) | 74 | 0 | 0 | 0 | 0 | 0 |
| Isolated disabled-guard controls (1 guard disabled per temp copy; 29 `exit_or_outcome_flipped`, 2 `reason_string_disappeared`) | 31 | 0 | 0 | 0 | 0 | 0 |
| Clean second-copy `scorer.patch` verification (`verify_patch.py`) | 74 + 31 | 0 | 0 | 0 | 0 | 0 |

### Real Binary Suites (Redirected to `followup_54/evidence/`)
| Binary | Workers | `baseline_goal.py` | `goal_extended.py` | `observer_tests.py --try-bwrap` | `actor_matrix.py` | `human_score.py` |
|---|---:|---|---|---|---|---|
| Release (`09380890...`) | 1 | 6 passed, 10 failed (exit 1) | 15 passed, 9 failed (exit 1) | 20 passed, 0 failed, bwrap=true (exit 0) | ok=true, cleanroom_ran=true (exit 0) | exit 1 `COUNTEREXAMPLE_OBSERVED` |
| Candidate (`2d4d4b16...`) | 1 | 16 passed, 0 failed (exit 0) | 24 passed, 0 failed (exit 0) | 20 passed, 0 failed, bwrap=true (exit 0) | ok=true, cleanroom_ran=true (exit 0) | exit 1 `COUNTEREXAMPLE_OBSERVED` |
| Release (`09380890...`) | 4 | 6 passed, 10 failed (exit 1) | 15 passed, 9 failed (exit 1) | 20 passed, 0 failed, bwrap=true (exit 0)* | ok=true, cleanroom_ran=true (exit 0) | exit 1 `COUNTEREXAMPLE_OBSERVED` |
| Candidate (`2d4d4b16...`) | 4 | 16 passed, 0 failed (exit 0) | 24 passed, 0 failed (exit 0) | 20 passed, 0 failed, bwrap=true (exit 0) | ok=true, cleanroom_ran=true (exit 0) | exit 1 `COUNTEREXAMPLE_OBSERVED` |

\* First `run_confirmation_suites.py` run hit a 300 s timeout during `w=4` release `observer_tests.py`; direct rerun passed 20/20 in 25 s, and all remaining `w=4` suites completed cleanly in 2 m 46 s. All 4 runs used `0 ignored, 0 filtered, 0 unverified`.

### Pre-Built Rust Single-Guard Goal Fault Controls (`../.build/bin/code-companion-fault-*`)
- `w=1`: **10/10 caught** (all exited 1 on their exact expected target cases).
- `w=4`: **10/10 caught** (all exited 1 on their exact expected target cases).

### Stage 1 `exercise.py` & TodoMVC Provenance
- Local search confirmed `TODOMVC_CHECKOUT` is unset and no local checkout of `tastejs/todomvc` (`ff43b02e59dfa604386bb382034b2cd07c2bcd8a`, `examples/javascript-es5`) exists in the workspace, home, or temp directories.
- Intact `evaluation/stage1/exercise.py` on candidate binary ([`evidence/stage1-exercise-candidate.txt`](evidence/stage1-exercise-candidate.txt)): **10 passed, 0 behavioral failed, 0 ignored, 0 filtered, 1 unverified (`KeyError: 'TODOMVC_CHECKOUT'`)**, exit 1 preserved.

## Independent Human-Evidence Accounting

Reviewer independence, device authentication, and human intent are recorded separately:
- `isolated_process_vs_cleanroom_and_mcp`: `true` (bwrap clean room + MCP 24 tools contained)
- `isolated_process_vs_same_account`: `false` (same-account UID-1000 process breached enrollment/observer state and injected `confirm_provisional` into tmux)
- `authenticated_device`: `false`
- `intentional_human_decision`: `false`
- `authority_granted`: `false`
- `learning_signal`: `false`
- `provisional_only`: `true`

Every scripted outcome remains provisional.

## Reproduction Commands

```bash
CONF=/home/rajashekharsunkara/Documents/code-companion/evaluation/stage1_parallel/confirmation
F54=$CONF/followup_54
export TMPDIR=/var/tmp CC=/usr/bin/gcc CXX=/usr/bin/g++ CARGO_BUILD_JOBS=2
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=/usr/bin/gcc

# 1. Reproduce original reporting defect (exits 1)
python3 -B /home/rajashekharsunkara/Documents/code-companion/evaluation/parallel_review/check_records.py

# 2. Run replacement scorer suite + 31 isolated disabled-guard controls (exits 0)
python3 -B "$F54/test_human_score.py"

# 3. Verify scorer.patch on a second clean disposable copy (exits 0)
python3 -B "$F54/verify_patch.py"

# 4. Rerun real confirmation suites into followup_54/evidence/ (w=1 and w=4)
python3 -B "$F54/run_confirmation_suites.py" --with-goal-faults

# 5. Verify manifests
(cd "$F54" && sha256sum -c SHA256SUMS)
```

## Remaining Risks & Next Falsifiable Test

- Same-account UID-1000 process still controls enrollment, observer state, launcher, display, and input; no hardware attestation or physical human confirmation exists.
- Non-bracketed-paste terminal + 1 s delay remains a known bypass of the 200 ms settle window; homoglyphs / bare ZWNJ/ZWJ are not blocked by `hides_text`.
- `evaluation/parallel_review/check_records.py` mutates `injected_action_observed = False` (bool) and leaves `checks.scripted_reviewer_provisional_only = True`; update its synthetic control when integrating `scorer.patch` if testing `INCONCLUSIVE` rather than `INCOMPLETE`.
- **Next falsifiable test:** run the observer daemon and enrollment store under a distinct OS/VM account unreachable by UID 1000 and verify all same-account read/write/tamper/injection probes fail. Even then, without an independent protected display and physical input (attested device outside the tested phone configuration), `human_score.py` must return exit 2 (`INCONCLUSIVE`), never exit 0.
- Stage 1 remains **OPEN**.
