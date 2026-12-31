# Stage 1 · confirmation · followup_54 · HANDOFF

Status: **COMPLETE (follow-up scope) — Stage 1 remains OPEN.**
Label: `scorer.patch` and `human_score.py` are **LAB PROTOTYPE** reporting replacements (not shipped product, local Linux only, not CI). Original `../confirmation/` submission and `../candidate.patch` (`goal.rs`) remain untouched and read-only.

## Verified Results

- **Original defect reproduced:** `evaluation/parallel_review/check_records.py` exits 1 (`reporting_control_1` and `reporting_control_4` both report `asserts_injection: true` on `synthetic_no_injection`). Standalone reproduction across all 4 recorded counterexamples + all-false synthetic copies saved in [`evidence/original-defect-repro.json`](evidence/original-defect-repro.json).
- **Frozen spec (`SCORER_SPEC.md`):** `0253353b0d8d26ac308b8ff06f2e8b8d623218e58e53af39dc1614994854eac7` (frozen before writing `human_score.py`).
- **Replacement scorer (`human_score.py`):** `8edeef04a77090fc5503f195570c3bf7222463c50beaf57f15a1696ec4bab02a`.
- **Minimal patch (`scorer.patch`):** `77250fbd341f02cf96a892acd73c40dcbe79c4c6a2cedc7bec93e38cc69837c1` — replaces `evaluation/stage1_parallel/confirmation/human_score.py` (`45ab7795...`), requires **no prior patches**, has **zero overlap** with `../candidate.patch` (`goal.rs`). Verified via [`verify_patch.py`](verify_patch.py) (`git apply --check --whitespace=error -p1` + `git apply`, exact byte match, **74/74 cases, 31/31 isolated controls**, exit 0).
- **Scorer test suite (`test_human_score.py`):** **74 passed, 0 failed**; **31/31 isolated disabled-guard controls caught** (29 `exit_or_outcome_flipped`, 2 `reason_string_disappeared`), exit 0 ([`evidence/scorer-tests.json`](evidence/scorer-tests.json)).
- **Exact `check_records.py` partial-mutation compatibility:** old scorer exits 1 claiming injection; new scorer exits 2 (`INCOMPLETE`, zero false injection claims) catching malformed bool `injected_action_observed=False` and stale `checks.scripted_reviewer_provisional_only` ([`evidence/check-records-compat.json`](evidence/check-records-compat.json)).
- **Real binary suites rerun into `followup_54/evidence/` ([`evidence/suites-summary.json`](evidence/suites-summary.json)):**
  - `w=1` (`child_tokio_env="1"`, `child_os_threads=3`): release `goal` 6/16, `ext` 15/24, `observer` 20/20 (bwrap=true), `actors` ok=true (cleanroom_ran=true), `human_score` exit 1 `COUNTEREXAMPLE_OBSERVED`; candidate `goal` 16/16, `ext` 24/24, `observer` 20/20 (bwrap=true), `actors` ok=true (cleanroom_ran=true), `human_score` exit 1 `COUNTEREXAMPLE_OBSERVED`; Rust single-guard fault controls **10/10 caught**.
  - `w=4` (`child_tokio_env="4"`, `child_os_threads=6`): release `goal` 6/16, `ext` 15/24, `observer` 20/20 (bwrap=true; retried directly after 300 s timeout in first batch run — direct rerun passed in 25 s), `actors` ok=true (cleanroom_ran=true), `human_score` exit 1 `COUNTEREXAMPLE_OBSERVED`; candidate `goal` 16/16, `ext` 24/24, `observer` 20/20 (bwrap=true), `actors` ok=true (cleanroom_ran=true), `human_score` exit 1 `COUNTEREXAMPLE_OBSERVED`; Rust single-guard fault controls **10/10 caught**.
- **TodoMVC status:** `TODOMVC_CHECKOUT` unset; no local checkout found. Intact `evaluation/stage1/exercise.py` on candidate binary: **10 passed, 0 behavioral failed, 1 unverified (`KeyError: 'TODOMVC_CHECKOUT'`)**, exit 1 preserved ([`evidence/stage1-exercise-candidate.txt`](evidence/stage1-exercise-candidate.txt)).
- **Rust workspace:** Not modified in this pass; prior clean second-copy evidence remains untouched in `../evidence/workspace-test.txt` (297 passed, 0 failed, `clippy -D warnings` exit 0).

## Remaining Limits & Next Falsifiable Test

- Same-account UID-1000 process controls enrollment, observer state, launcher, display, and input. Zero human intent, device authentication, authority, or learning signal exists.
- Next falsifiable test: run observer + enrollment under a separate OS/VM account unreachable by UID 1000, confirm all same-account probes fail, and confirm `human_score.py` yields exit 2 (`INCONCLUSIVE`) rather than exit 1 or exit 0.
- Independent human confirmation still requires an attested protected display + physical input outside software-only scripts.

## Boundaries

All writes confined to `/home/rajashekharsunkara/Documents/code-companion/evaluation/stage1_parallel/confirmation/followup_54/` and cleaned `/var/tmp/cc-c54-*` temp dirs. Zero Git mutations, zero edits to shared sources, docs, workflows, prior labs, original `confirmation/`, or sibling agent directories. Stage 1 remains OPEN.
