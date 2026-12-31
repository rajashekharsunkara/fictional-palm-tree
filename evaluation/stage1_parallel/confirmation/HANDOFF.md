# Stage 1 · confirmation (Agent 2) · HANDOFF

Status: **COMPLETE (assignment scope) — Stage 1 remains OPEN.** No human or owner confirmation evidence exists.  
Label: `candidate.patch` is a minimal product candidate (local Linux only, NOT CI, NOT merged); `observer*.py`/`actor_matrix.py`/`human_score.py` are **LAB PROTOTYPES** (not shipped product).

## Verified Deliverables

- **Release baseline:** `code-companion-rs/target/release/code-companion` = `0938089008290510f9462f4ece4bb5f2acdbbb815bf7ca9501bc2bc8ec4611b4` (matches Round 42).
- **Base `goal.rs`:** `7f19b9b4c2ce5549e261448ecf4492d1a833b97c885769ea9efc138e7f5c7e33`.
- **Hardened candidate patch:** [`candidate.patch`](candidate.patch) (8,170 bytes; touches only `code-companion-rs/crates/cc-cli/src/trial/linux/goal.rs` — **zero overlap** with Agents 1/3/4). Verified with `git apply --check --whitespace=error` in a clean second disposable copy.
- **Candidate binary (`.build/bin/code-companion-candidate`, gitignored):** `2d4d4b16a605bf2880db4298c49c502e5528b7a3c000f4748a8a705b548e124d`.
- **Prior counterexample reproduced:** `evaluation/goal_channel/access.py` on current release ([`evidence/prior-goal-channel-access.json`](evidence/prior-goal-channel-access.json)): MCP/Verify blocked; same-account process read/wrote/created private sibling marker.
- **Goal matrix (`baseline_goal.py` 16 + `goal_extended.py` 24, identical at w=1 and w=4):**
  - Release: `6/16` (10 failed, exit 1) and `15/24` (9 failed, exit 1).
  - Candidate: `16/16` (0 failed, exit 0) and `24/24` (0 failed, exit 0).
  - All 10 single-guard fault controls caught their exact target assertions at both w=1 and w=4 (`ALL_OK=True`, exit 0 in [`evidence/goal-controls.txt`](evidence/goal-controls.txt)).
- **Lab-only independent observer (`observer_tests.py --try-bwrap`):** `20/20` (exit 0) at w=1 and w=4 on both release and candidate, `daemon_bwrap_isolated: true`, `record_isolated_process: true` (7 lifecycle/display/Unicode/restart/hangup cases + 13 paired single-guard disabled controls). All records set `authority_granted: false`, `learning_signal: false`, `human_verified: false`, `authenticated_device: false`, `intentional_human_decision: false`, `observation_kind: "historical_only"`, `current_state: "unknown"`.
- **Four-actor matrix (`actor_matrix.py`):** `ok: true`, `cleanroom_ran: true` at w=1 and w=4 on both release and candidate. Clean room (`default_profile_blocked_interpreter: true`, probe ran with `--allow-interpreters`, `NoNewPrivs=1`, PIDs `["1", "2"]`) and MCP (24 tools, 0 goal/approval tools) blocked all observer/enrollment/tmux/`task.json` access. Same-account UID-1000 process breached state/enrollment and injected `confirm_provisional` into tmux. Scripted reviewer submitted `provisional_match` with zero authority/learning/human flags; substitution rejected.
- **Worker propagation verified:** `TOKIO_WORKER_THREADS=1` -> 3 OS threads; `TOKIO_WORKER_THREADS=4` -> 6 OS threads on child MCP servers.
- **Human confirmation score (`human_score.py`):** **exit 1** at w=1 and w=4 on both release and candidate.
- **Original Stage 1 suite (`evaluation/stage1/exercise.py` intact on candidate):** 10 passed, 0 behavioral failed, 1 unverified (`KeyError: 'TODOMVC_CHECKOUT'`), exit 1 preserved.
- **Clean second-copy Rust checks:** `cargo clippy --workspace --all-targets --offline --locked -- -D warnings` **exit 0**; `cargo test --workspace --offline --locked --no-fail-fast` **297 passed, 0 failed, 0 ignored, 0 filtered out, exit 0** ([`evidence/workspace-test.txt`](evidence/workspace-test.txt)). Earlier incomplete-fixture attempts preserved separately as `workspace-test-no-workflows.txt` (296/297, exit 101) and `workspace-test-stale-manifest.txt` (294/297, exit 101).
- **Manifests:** [`evidence/inputs.sha256`](evidence/inputs.sha256) (90 files), [`evidence/workflows.sha256`](evidence/workflows.sha256), [`evidence/binaries.sha256`](evidence/binaries.sha256), and [`SHA256SUMS`](SHA256SUMS) (excludes gitignored `.build/` and `__pycache__/`).

## Known Limits & Open Blockers

- Same-account UID-1000 process controls enrollment, observer state, launcher, display, and input; no hardware attestation or human intent proof exists.
- Non-bracketed-paste terminal + 1 s delay (`limit_no_bp_delayed_1s`) bypasses the 200 ms settle window.
- `hides_text` blocks RLM/LRM and tag-based flags; does not block homoglyphs or bare ZWNJ/ZWJ.
- Local Linux only (no CI, macOS, Windows, phone, or `TODOMVC_CHECKOUT`).
- Note: `.build/` (gitignored) retains built binaries and Cargo target cache for coordinator reuse; no `/var/tmp/cc-a2-*` or `/tmp/cc-a2-*` scratch directories remain.

## Next Falsifiable Test & Minimal Future Human Test

- **Next falsifiable test:** run the observer daemon and enrollment store under a distinct OS/VM account unreachable by UID 1000 and verify all same-account read/write/tamper/injection probes fail (keeping `human_score.py` exit 1 until protected physical display/input exists).
- **Minimal future human test (not authorized here):** separate trusted hardware/OS domain with attested protected display & physical input (not the Round 46 phone configuration), independent enrollment/revocation/recovery, exact visible goal+consequence binding, and single-use fresh-request consumption across restarts.

## Boundaries

All writes confined to `/home/rajashekharsunkara/Documents/code-companion/evaluation/stage1_parallel/confirmation/` and cleaned private temp directories outside any repository. Zero shared source, root doc, workflow, old lab, sibling directory, or Git mutations. Stage 1 remains open.
