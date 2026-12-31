# Stage 1 Stop-Outcome & Verification-Evidence Audit (`PRODUCT_PLAN.md` §5.3 line 500, lines 533–535)

**Disposable Linux lab only — nothing is shipped.** Stage 1 remains open while Round 49 is in progress. Nothing in `code-companion-rs/`, `AGENTS.md`, `PROJECT_RECORD.md`, `PRODUCT_PLAN.md`, `evaluation/reviewer_preview/`, or any prior `evaluation/*` folder was modified. All patched Rust builds (`candidate` and four isolated disabled-guard negative controls) compile inside temporary `/var/tmp` directories cloned via `cp -a --reflink=auto` (outside any ancestor `.git` marker) and delete all `/var/tmp` directories on exit. Nine ordinary lost saves remain; no authority, automatic replay, learning, or human confirmation is established here.

## Scope (`PRODUCT_PLAN.md` §5.3 line 500 & lines 533–535)

Audits, reproduces against the unmodified Round 42 release binary (`code-companion-rs/target/release/code-companion`, SHA-256 `0938089008290510f9462f4ece4bb5f2acdbbb815bf7ca9501bc2bc8ec4611b4`), fixes in a disposable `/var/tmp` candidate (exported as [`evidence/stop_evidence.patch`](evidence/stop_evidence.patch), SHA-256 `6eeb8035b2d3`), and verifies with four isolated disabled-guard negative controls every clause of §5.3 line 500 and lines 533–535:

1. **Stop-outcome & claim separation (`hooks.rs:1298`, `evidence.rs`)**: preserves existing `GateOutcome` values (`AllowClean`, `AllowNotVerified`, `SendBack`, `AllowRetryCapReached`), exit codes (`0` / `2`), retry caps, token accounting, and baseline advancement semantics (advance only on `AllowClean`) while persisting `.code-companion/last_stop_decision.json` (plus optional `hook run-stop --format json` and `--pr-body`) and separating five independent answers: `may_stop`, `requested_checks_ran`, `requested_checks_passed`, `behavior_demonstrated`, and `owner_objective_met`. Permitted stops (`AllowNotVerified`, `AllowRetryCapReached`, or `AllowClean` with skipped reruns or human-approved baseline failures) never supply a positive label (`yes` / `supported`) for unobserved or failed claims; `owner_objective_met` remains `unverified`.
2. **Static-only CLI separation (`commands.rs:531`, `cli.rs`, `format.rs`)**: adds explicit `--no-tests` on `verify` (alias on `hook run-stop --no-run-tests`), keeps `behavior_demonstrated: unverified` and `tests_passed: blocked_missing_observation` for `--no-tests`, default `RunTestsMode::Never`, `auto_skipped`, and `--no-run-tests`, blocks unobserved PR `"All tests pass"` / `"ruff clean"` claims even when the process exits `0`, and replaces the misleading `"All verification checks passed"` Markdown verdict with an explicit static-only unverified verdict.
3. **Concurrent tree-drift & input-change invalidation (`checks.rs`, `evidence.rs`, `commands.rs`)**: captures pre-run and post-run candidate manifests around verification and each rerun so concurrent workspace mutations during an otherwise passing `pytest` run invalidate the run (`tree_changed_during_run: true`, `validity: "invalidated_tree_changed"`, `certifies_post_run_state: false`, `candidate_tree_changed_during_run` critical finding, `SendBack` in stop hook, zero positive behavioral claims). Exposes `verify --check-record <record.json>` to validate a prior report as historical evidence and invalidate affected results on any source, test, expectation, fixture, dependency, baseline, toolchain, environment, or isolation-policy change — widening invalidation to all checks, reruns, and behavioral claims when the dependency boundary is unknown.
4. **Extended per-report & per-run verification evidence (`checks.rs:167`, `checks.rs:212`, `evidence.rs`)**: binds `VerificationEvidence` on `VerificationReport`, `RerunEvidence` on every `RerunResult`, and `CandidateCheckAccounting` (`required`, `attempted`, `completed`, `passed`, `failed`, `skipped`, `unavailable`) per exact `candidate_manifest_sha256` and resolved baseline. Covers path & file identities (`dev`, `ino`, `size_bytes`, `content_sha256`), current and baseline test content digests, expectations, sanitized commands, runner binary SHA-256 & version, toolchain versions, resolved dependency manifests & lockfiles, fixtures, observed outputs & stdout/stderr SHA-256 digests, scrubbed non-sensitive environment keys/digests, isolation policy (`bwrap`, `allow_network`, decoy mask counts), observer & non-conformance note (adapting in-toto and SLSA concepts without claiming conformance), timing, coverage, secret redaction (`.env` / ambient keys never leaked), and explicit `unavailable_inputs`.

## Host & Toolchain

- Linux `7.3.10-300.fc45.x86_64`, `rustc 1.94.1`, `cargo 1.94.1`, `Python 3.15.3`, `git 2.56.1`, `bubblewrap 0.13.1`, `pytest 9.2.0`.
- Recursive baseline inventory: [`evidence/sources.sha256`](evidence/sources.sha256) pins all **75** entries (`code-companion-rs/{Cargo.toml,Cargo.lock}`, recursive `crates/**/*.rs` and `crates/**/Cargo.{toml,lock}` including `task/linux/link.rs` and `trial/linux/*.rs`, plus `code-companion-rs/target/release/code-companion`).

## Observed Results

Every test case executes individually (never fail-fast), with `0` unverified and `0` ignored cases.

| Target | Binary SHA-256 (prefix) | 1 Worker | 4 Workers | Parity | Summary |
|---|---|---|---|---|---|
| Unmodified Round 42 release | `093808900829` | **0/30** passed ([release-baseline-1w.json](evidence/release-baseline-1w.json)) | **0/30** passed ([release-baseline-4w.json](evidence/release-baseline-4w.json)) | Identical | Reproduces all 30 gaps (`stop_claims` 0/8, `static_only` 0/6, `invalidation_drift` 0/10, `evidence_manifest` 0/6). |
| Disposable `candidate` | `cae0547967cc` | **30/30** passed ([candidate-1w.json](evidence/candidate-1w.json)) | **30/30** passed ([candidate-4w.json](evidence/candidate-4w.json)) | Identical | Passes all 4 groups (`stop_claims` 8/8, `static_only` 6/6, `invalidation_drift` 10/10, `evidence_manifest` 6/6). |
| `candidate` Rust workspace checks | disposable `/var/tmp` | — | **301/301** passed, 0 failed, 0 ignored ([rust-workspace-check.txt](evidence/rust-workspace-check.txt)) | — | `cargo clippy --offline --workspace --all-targets --locked -- -D warnings` exit 0 (0 warnings); 297 original + 4 new `cc-verify::evidence` unit tests pass across all 25 test groups. |

### Key Gaps Reproduced on Unmodified Round 42 Release

- **Concurrent tree drift certified green (`drift_*`)**: mutating `app.py` to broken `return 999` mid-run while `pytest` executes (after `pytest` already asserted `add(2, 2) == 4` and exited `0`) causes Round 42 `verify --run-tests` to exit `0` with `passed: true` — certifying a broken post-run workspace as passing.
- **No five-answer separation or per-candidate check accounting (`stop_claims`, `evidence_manifest`)**: Round 42 `hook run-stop` has no `--format json`, no `--pr-body`, and persists no structured `.code-companion/last_stop_decision.json`; `VerificationReport` and `RerunResult` omit candidate manifest, file identities, toolchain, dependencies, fixtures, environment, isolation policy, observer, timing, unavailable inputs, and required/attempted/completed/skipped/unavailable accounting.
- **Static-only false positive wording & unblocked PR claims (`static_only`)**: Round 42 `verify` lacks `--no-tests`, renders `"All verification checks passed"` in Markdown even when deep tests are skipped (`never` / `auto_skipped`), and emits no blocked-claim record when `--pr-body "All tests pass"` is evaluated without running tests.
- **No input-change or widened-boundary invalidation (`invalidation_drift`)**: Round 42 has no `--check-record` invalidation check to detect changed source, test, expectation, fixture, dependency, baseline, environment, isolation, or unknown-boundary inputs.

### Isolated Disabled-Guard Negative Controls ([controls-1w.json](evidence/controls-1w.json), [controls-4w.json](evidence/controls-4w.json))

All four disabled-guard controls compile from [`build.py`](build.py) and fail **exclusively** on their exact targeted group (complete `8 + 6 + 10 + 6 = 30` orthogonal partition, identical at `TRIAL_TEST_WORKERS=1` and `4`, **0 missed, 0 extra**):

| Negative control | Binary SHA-256 (prefix) | Disabled guard | Expected failures | Actual failures (1w / 4w) | Missed | Extra |
|---|---|---|---|---|---|---|
| `no-stop-claim-guard` | `5d654626a96c` | Stop-outcome claim blocking on `AllowNotVerified`, `AllowRetryCapReached`, and `AllowClean` | 8 (`stop_claims`) | 8 / 8 | 0 | 0 |
| `no-static-only-guard` | `1a3fb22a16ee` | Static-only (`--no-tests` / `Never` / `auto_skipped` / `--no-run-tests`) separation & Markdown verdict | 6 (`static_only`) | 6 / 6 | 0 | 0 |
| `no-invalidation-guard` | `333d82ab3b4a` | Concurrent tree-drift detection & `--check-record` input-change / widened-boundary invalidation | 10 (`invalidation_drift`) | 10 / 10 | 0 | 0 |
| `no-evidence-manifest-guard` | `b4a751d7a3ff` | Detailed per-candidate manifest identities, `RerunEvidence`, and `CandidateCheckAccounting` | 6 (`evidence_manifest`) | 6 / 6 | 0 | 0 |

## Files in `evaluation/stop_evidence/`

- [`evidence.rs`](evidence.rs): standalone `cc-verify::evidence` module injected into disposable `/var/tmp` builds.
- [`build.py`](build.py): disposable `/var/tmp` patcher, compiler (`build <mode> <out>`), unified diff exporter (`diff <out.patch>`), and full Rust clippy/test checker (`check candidate`).
- [`suite.py`](suite.py): 30-case individual (non-fail-fast) CLI verification suite across all 4 groups.
- [`controls.py`](controls.py): builds and verifies all 4 isolated disabled-guard negative controls at 1 and 4 workers.
- [`evidence/sources.sha256`](evidence/sources.sha256): recursive SHA-256 inventory of unmodified Rust sources and Round 42 release binary (75 entries).
- [`evidence/stop_evidence.patch`](evidence/stop_evidence.patch): clean unified diff applying to `code-companion-rs/crates` via `git apply --check`.
- [`evidence/rust-workspace-check.txt`](evidence/rust-workspace-check.txt): recorded clippy (`0` warnings) and workspace test (`301/301`) output.
- [`evidence/release-baseline-1w.json`](evidence/release-baseline-1w.json), [`evidence/release-baseline-4w.json`](evidence/release-baseline-4w.json), [`evidence/candidate-1w.json`](evidence/candidate-1w.json), [`evidence/candidate-4w.json`](evidence/candidate-4w.json), [`evidence/controls-1w.json`](evidence/controls-1w.json), [`evidence/controls-4w.json`](evidence/controls-4w.json): recorded 1-worker and 4-worker verification matrices.
- [`SHA256SUMS`](SHA256SUMS): SHA-256 manifest covering every script, doc, patch, and evidence file in this directory.

## Reproduce

Requires Linux x86-64 with `gcc`, `g++`, `cargo` (offline cache populated), `git`, `pytest`, `bwrap`, `python3`, and the existing debug build cache in `code-companion-rs/target/debug/`. Never runs `cargo` inside `code-companion-rs/`.

```bash
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1 CC=/usr/bin/gcc CXX=/usr/bin/g++
d=evaluation/stop_evidence

# 1. Verify unmodified Rust sources + Round 42 release binary checksums
sha256sum --quiet -c "$d/evidence/sources.sha256"

# 2. Verify exported unified patch matches builder output and applies cleanly in /var/tmp
lab=$(mktemp -d -p /var/tmp cc-stop-repro-XXXXXX)
trap 'rm -rf "$lab"' EXIT
python3 -B "$d/build.py" diff "$lab/stop_evidence.patch"
diff -u "$d/evidence/stop_evidence.patch" "$lab/stop_evidence.patch"
cp -a code-companion-rs/crates "$lab/crates"
(cd "$lab" && git apply --check --whitespace=error "$lab/stop_evidence.patch")

# 3. Verify Rust clippy (-D warnings) and all 301 workspace tests in /var/tmp
python3 -B "$d/build.py" check candidate

# 4. Build candidate and verify 30/30 at 1 and 4 workers + all 4 negative controls
python3 -B "$d/build.py" build candidate "$lab/candidate"
for w in 1 4; do
    TRIAL_TEST_WORKERS=$w python3 -B "$d/suite.py" --bin "$lab/candidate" --workers "$w" > /dev/null
    TRIAL_TEST_WORKERS=$w python3 -B "$d/controls.py" --bin-dir "$lab" --workers "$w" > /dev/null
done

# 5. Verify directory manifest
(cd "$d" && sha256sum --quiet -c SHA256SUMS)
```

To reproduce the unmodified Round 42 release failures separately (expected exit `1` without `--allow-failures`, `0/30` passed):

```bash
for w in 1 4; do
    TRIAL_TEST_WORKERS=$w python3 -B evaluation/stop_evidence/suite.py --workers "$w" --allow-failures > /dev/null
done
```

## Observed Limits

- **Disposable lab only; Stage 1 remains open.** Nothing in `code-companion-rs/` is shipped while Round 49 is active. This suite does not resolve the 9 remaining ordinary concurrent-writer save losses, non-Git folder providers, or independently protected human confirmation.
- **Linux x86-64 local runs only.** Verified on local Linux (`bwrap`, `btrfs` `/var/tmp`). macOS Seatbelt, Windows native refusal / WSL2, and actual remote CI were not exercised here.
- **Conservative invalidation widening.** Because a static file-to-test dependency graph is generally unknown across arbitrary workspace files, changing any tracked/untracked workspace file widens invalidation across checks, reruns, and behavioral claims (`dependency_boundary_known: false`, `invalidation_widened: true`).
- **Owner objective & human approval limits.** `owner_objective_met` is always `unverified` from automated verification alone. The PTY-driven `hook approve-tests` case (`stop_approved_baseline_failure_honest_claims`) exercises the CLI approval mechanism with a scripted PTY driver and does not constitute real human confirmation.
- **Non-conformance notice.** `VerificationEvidence` and `RerunEvidence` adapt in-toto subject binding and SLSA build provenance concepts without claiming formal specification conformance.
- **Manifest hashing bounds.** Files larger than 16 MiB, directories deeper than 16 levels, unreadable files, and symlinks resolving outside the workspace root are not hashed and are explicitly recorded under `unreadable_or_omitted` and `unavailable_inputs`; protected secret files (e.g. `.env`) record redacted metadata only.
