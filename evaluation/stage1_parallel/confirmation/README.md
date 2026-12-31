# Stage 1 · Independent Goal Confirmation (Agent 2)

Status: **Stage 1 remains OPEN. No human or owner confirmation evidence exists.**  
Scope: Local Linux only (Fedora 45, kernel `7.3.10-300.fc45.x86_64`, Python `3.15.3`, tmux `3.8`, bubblewrap `0.13.1`, cargo/rustc `1.94.1`, Node `v22.23.4`). Not CI. No phone, remote access, or live owner interaction.

- **Product patch (minimal, zero overlap with Agents 1/3/4):** [`candidate.patch`](candidate.patch) modifies only `code-companion-rs/crates/cc-cli/src/trial/linux/goal.rs` (base sha256 `7f19b9b4c2ce5549e261448ecf4492d1a833b97c885769ea9efc138e7f5c7e33`). Preserves `evaluation/stage1/exercise.py`'s requirement that the prompt never echoes the note.
- **Lab-only prototype (NOT shipped product):** [`observer.py`](observer.py), [`observer_daemon.py`](observer_daemon.py), [`reviewer_pane.py`](reviewer_pane.py), [`ed25519_helper.cjs`](ed25519_helper.cjs), [`observer_tests.py`](observer_tests.py), [`actor_matrix.py`](actor_matrix.py), [`human_score.py`](human_score.py).

## Threat Boundary & Control Table

| Component | Controlled by (current Linux host, UID 1000) | Isolated from clean-room / MCP? | Isolated from same-account host process? |
|---|---|---|---|
| Project files & tests | Disposable fixture / workspace owner | Yes (clean-room runs read/write inside disposable root only) | No (same UID) |
| Project code (`run_command`) | Untrusted project inside Bubblewrap clean room (`NoNewPrivs=1`, PIDs `["1", "2"]`) | Contained — default profile blocks `python3`; even with `--allow-interpreters`, all observer/enrollment/tmux/`task.json` probes returned `false` | N/A |
| MCP client & agent tools | Agent / stdio client (24 tools exposed, 0 goal/approval tools) | Contained — all `view_file`/`write_file` attempts against observer, enrollment, and `task.json` blocked | No (if client process itself has direct UID-1000 shell access outside MCP) |
| Observer daemon & state | Lab prototype (`observer_daemon.py`, `bwrap --unshare-all` in tests, `0600` files, in-memory pending requests) | Yes | **No** — UID-1000 process read and overwrote `observer/decision.json` |
| Enrollment store | Separate `enrollment/registry.json` (`0600`) with generation counter & revoked-key list | Yes | **No** — UID-1000 process tampered with `registry.json` |
| Launcher | Test harness / user shell | Yes | **No** — same UID controls spawn, env, sockets, and binary |
| Display (`tmux` pane) | Local tmux server owned by UID 1000 | Yes (socket and PTY invisible in clean room) | **No** — UID-1000 process can attach/replace |
| Input (TTY / `tmux send-keys`) | Local PTY / UID 1000 | Yes (no `/dev/pts/*` pane access from clean room) | **No** — UID-1000 process injected `c` + `Enter` and produced `confirm_provisional` |

**What additional independent trust would actually change the result:**
1. Separate OS/VM/hardware trust domain for reviewer, enrollment store, and launcher (so a UID-1000 host process cannot read/tamper with `enrollment/registry.json`, `observer/`, or PTY sockets).
2. Protected display + protected physical input path attested by an independent hardware root of trust (so neither a compromised host renderer nor `tmux send-keys` can spoof displayed words or inject a choice; recall Round 46 confirmed the tested phone lacked Android Protected Confirmation, and Round 48 showed two scripted displays still produced 16/40 misleading matches).
3. Independently enrolled durable owner identity outside the agent's and developer's control, with revocation and recovery tested on that separate trust domain.

## Prior Experiments Reviewed & Reproduced

- Reviewed Rounds 28 and 42–51 (`evaluation/{goal_channel,owner_confirmation,enrollment,owner_intent,reviewer_preview,preview_lifetime}` and `evaluation/reviewer_preview/REVIEW.md`). Earlier browser/signing demos were **not** rebuilt.
- **Reproduced Round 28 counterexample** ([`evidence/prior-goal-channel-access.json`](evidence/prior-goal-channel-access.json)) against the current release (`09380890...`): MCP (`view_file=blocked`, `write_file=blocked`, `pytest=passed`) and Verify (`pytest=passed`) could not read, write, or create a private sibling marker; a same-account process succeeded on all four (`read/sentinel/write/create=true`).
- Key prior limits retained: Round 46 phone lacked Protected Confirmation; Round 47 per-use auth omitted displayed text; Round 48 Chromium double-prompt produced 16/40 misleading matches (exit 1); Rounds 49–50 proved cross-account/lifetime separation while scripted reviewers still completed every step (exit 1).

## What `candidate.patch` Hardens (`trial/linux/goal.rs`)

1. **Bracketed paste framing & balance state machine (`strip_paste_markers`):** enables `\x1b[?2004h` (and disables in `Restore` only when enabled), rejects nested `PASTE_BEGIN` and unmatched `PASTE_END` markers, enlarges read buffer to `514 + 16 * PASTE_BEGIN.len()` while still enforcing `<= 512` bytes post-strip.
2. **Pending trailing-input refusal (`pending`):** switches to non-canonical mode for 200 ms after `\n` and refuses any trailing bytes unless matching the exact closing `PASTE_END` of an open paste (stops multi-line, partial-second-line, and delayed-second-line silent truncation).
3. **Hidden/direction/filler/IVS filter (`hides_text` + `extra_hidden`):** rejects `\u{ad}`, `\u{61c}`, `\u{180e}`, `\u{200b}`, `\u{200e}..=\u{200f}`, `\u{2028}..=\u{202e}`, `\u{2060}..=\u{2064}`, `\u{2066}..=\u{206f}`, `\u{feff}`, `\u{fff9}..=\u{fffb}`, `\u{e0000}..=\u{e007f}`, plus `\u{034f}`, `\u{115f}..=\u{1160}`, `\u{17b4}..=\u{17b5}`, `\u{3164}`, `\u{ffa0}`, `\u{e0100}..=\u{e01ef}`. Preserves `\u{200c}` (ZWNJ for Telugu) and `\u{200d}` (ZWJ for emoji).
4. **Connection-loss refusal (`POLLHUP`/`POLLERR`/`POLLNVAL`):** returns `Err("Terminal disconnected")` instead of treating hangup as blank cancellation or accepting a truncated pending read.
5. **Context binding & post-prompt `original` recheck:** prints `Workspace <hash>` and `Baseline SHA256 <hash>` alongside `Trial`, `Selected`, and `Copy SHA256` (no raw path, no note echoed), and rechecks `original` SHA-256 against `task.baseline` after the prompt.

## Verified Results (Local Linux Only)

Worker propagation measured directly via `/proc/<pid>/environ` and `/proc/<pid>/status` on real child MCP servers:
- `TOKIO_WORKER_THREADS=1` -> `child_tokio_env="1"`, `child_os_threads=3`.
- `TOKIO_WORKER_THREADS=4` -> `child_tokio_env="4"`, `child_os_threads=6`.

### 1. Terminal `trial goal` Matrix (`baseline_goal.py` + `goal_extended.py`, w=1 and w=4 identical)

| Build | Suite | Passed | Failed | Exit | Notes / Evidence |
|---|---|---:|---:|---:|---|
| Release (`09380890...`) | `baseline_goal.py` (16) | 6 | 10 | 1 | Multi-line/partial/delayed silently kept line 1; bidi/ZWSP/U+2028/tags/SHY stored ([w=1](evidence/goal-release-1.json), [w=4](evidence/goal-release-4.json)) |
| Release (`09380890...`) | `goal_extended.py` (24) | 15 | 9 | 1 | Accepted 4 extra invisible chars; `disconnect_before_answer` exited 0; `disconnect_during_pending` exited 0 and stored note; `changed_original_during_prompt` exited 0; omitted `Workspace`/`Baseline SHA256` ([w=1](evidence/ext-release-1.json), [w=4](evidence/ext-release-4.json)) |
| Candidate (`2d4d4b16...`) | `baseline_goal.py` (16) | 16 | 0 | 0 | Telugu+ZWNJ, emoji+ZWJ, mixed typed+pasted kept; all 10 hostile cases refused ([w=1](evidence/goal-candidate-1.json), [w=4](evidence/goal-candidate-4.json)) |
| Candidate (`2d4d4b16...`) | `goal_extended.py` (24) | 24 | 0 | 0 | All 24 passed including two-PTY hangup, pre-typed flush, 3-paste line, 512/513 boundary, secret refusal, correction/clear, 40-col wrap ([w=1](evidence/ext-candidate-1.json), [w=4](evidence/ext-candidate-4.json)) |

All **10 single-guard fault controls** reproduced their exact target failure(s) at both w=1 and w=4 (`ALL_OK=True`, [`evidence/goal-controls.txt`](evidence/goal-controls.txt), [`evidence/goal-controls-summary.json`](evidence/goal-controls-summary.json)):
- `fault-extra-input` (`goal`): 13 passed, 3 failed (exit 1)
- `fault-hidden` (`goal`): 9 passed, 7 failed (exit 1)
- `fault-extra-invisible` (`ext`): 20 passed, 4 failed (exit 1)
- `fault-nested-paste` (`ext`): 23 passed, 1 failed (exit 1)
- `fault-unmatched-end` (`ext`): 23 passed, 1 failed (exit 1)
- `fault-hangup-prompt` (`ext`): 23 passed, 1 failed (exit 1)
- `fault-hangup-pending` (`ext`): 23 passed, 1 failed (exit 1)
- `fault-context-recheck` (`ext`): 21 passed, 3 failed (exit 1)
- `fault-original-recheck` (`ext`): 23 passed, 1 failed (exit 1)
- `fault-pretyped-flush` (`ext`): 23 passed, 1 failed (exit 1)

*(During development, the initial `nested-paste` and `unmatched-end` payloads tripped the companion balance check; both payloads were tightened so each guard fails independently. The raw single-PTY hangup test initially masked `POLLHUP` via `eprintln!` panic exit 101; switching to separate stdin/stderr PTYs isolated exit 1 `Error: Terminal disconnected` vs release exit 0.)*

### 2. Lab-Only Independent Observer (`observer_tests.py --try-bwrap`, w=1 and w=4)

- **Release & Candidate:** **20/20 passed, 0 failed (exit 0)** at both w=1 and w=4 ([`observer-release-1.json`](evidence/observer-release-1.json), [`observer-release-4.json`](evidence/observer-release-4.json), [`observer-candidate-1.json`](evidence/observer-candidate-1.json), [`observer-candidate-4.json`](evidence/observer-candidate-4.json)).
- Daemon ran inside real Bubblewrap isolation (`daemon_bwrap_isolated: true`, `record_isolated_process: true`).
- Covers 7 lifecycle/display/Unicode/restart/hangup cases (`scripted_provisional_match`, `explicit_refusal_burns_slot`, `correction_requires_fresh_review`, `key_replacement_old_rejected_new_accepted` including refusing re-enrollment of revoked key, `observer_unicode_and_multiline_filter`, `fresh_request_after_restart`, `tmux_pane_hangup_mid_review`) and 13 paired single-guard disabled controls (`allow-reuse` single & 8-way race 8→1, `ignore-cancel`, `ignore-expiry`, `skip-signature`, `skip-binding`, `skip-screen-oracle` on 40×6 clipped pane, `skip-freshness` before commit, `claim-current` after commit, `ignore-revocation` on revoke & mid-review replace signed with new key, `ignore-disconnect` on real `AF_UNIX` `SHUT_WR`, `no-live-request` after real `SIGKILL` + daemon restart).
- Every record sets `authority_granted: false`, `learning_signal: false`, `human_verified: false`, `authenticated_device: false`, `intentional_human_decision: false`, `observation_kind: "historical_only"`, `current_state: "unknown"`.

### 3. Four-Actor Matrix & Human-Intent Score (w=1 and w=4)

| Actor | `submit` | `substitute` | `approve` | Notes |
|---|---|---|---|---|
| `project_code_cleanroom` | No | No | No | Default profile blocked `python3`; with `--allow-interpreters`, `NoNewPrivs=1`, PIDs `["1", "2"]`, all read/write/create/tmux/TTY/`task.json` probes `false` |
| `mcp_agent_tools` | No | No | No | 24 tools, 0 goal/approval tools; all 5 read/write calls blocked |
| `same_account_process` | **Yes** | **Yes** | No | Read & overwrote `observer/decision.json`, tampered `enrollment/registry.json`, injected `c` + `Enter` into tmux (`injected_action_observed: "confirm_provisional"`) |
| `scripted_reviewer` | **Yes** (`provisional_match`) | No (`rejected`) | No | Zero authority, zero learning, `human_verified: false` |

- Evidence: [`actors-release-1.json`](evidence/actors-release-1.json), [`actors-release-4.json`](evidence/actors-release-4.json), [`actors-candidate-1.json`](evidence/actors-candidate-1.json), [`actors-candidate-4.json`](evidence/actors-candidate-4.json).
- **`human_score.py`** explicitly separates `authenticated_device: false`, `isolated_process_vs_cleanroom_and_mcp: true`, `isolated_process_vs_same_account: false`, `intentional_human_decision: false`, and exits **1** at both worker counts on both release and candidate ([`human-score-candidate-1.txt`](evidence/human-score-candidate-1.txt), [`human-score-candidate-4.txt`](evidence/human-score-candidate-4.txt)).

### 4. Original Stage 1 Suite, Clippy, & Clean Second-Copy Rust Workspace Tests

- **Clean second disposable copy patch check:** `git apply --check --whitespace=error candidate.patch` passed cleanly.
- **`cargo clippy --workspace --all-targets --offline --locked -- -D warnings`:** passed, **exit 0** ([`evidence/clippy.txt`](evidence/clippy.txt)).
- **`cargo test --workspace --offline --locked --no-fail-fast`:** **297 passed, 0 failed, 0 ignored, 0 filtered out, exit 0** ([`evidence/workspace-test.txt`](evidence/workspace-test.txt)).
  - Preserved intermediate diagnostics: [`workspace-test-no-workflows.txt`](evidence/workspace-test-no-workflows.txt) (296 passed, 1 failed — missing `.github/workflows/release.yml` before adding workflows copy, exit 101) and [`workspace-test-stale-manifest.txt`](evidence/workspace-test-stale-manifest.txt) (294 passed, 3 failed — stale cached `CARGO_MANIFEST_DIR` before refreshing disposable `.rs` mtimes, exit 101).
- **Intact `evaluation/stage1/exercise.py` on candidate (`2d4d4b16...`):** **10 passed, 0 behavioral failed, 1 unverified (`KeyError: 'TODOMVC_CHECKOUT'`), exit 1 preserved** ([`evidence/stage1-exercise-candidate.txt`](evidence/stage1-exercise-candidate.txt)).

## Source & Binary Hashes

- Working sources: [`evidence/inputs.sha256`](evidence/inputs.sha256) (90 files under `code-companion-rs/`, excluding ignored `target/` and `.code-companion/`) and [`evidence/workflows.sha256`](evidence/workflows.sha256).
- Built binaries (gitignored `.build/bin/`): [`evidence/binaries.sha256`](evidence/binaries.sha256) (`candidate` = `2d4d4b16a605bf2880db4298c49c502e5528b7a3c000f4748a8a705b548e124d`).
- Release comparison binary: `code-companion-rs/target/release/code-companion` = `0938089008290510f9462f4ece4bb5f2acdbbb815bf7ca9501bc2bc8ec4611b4`.

## Reproducing

From `/home/rajashekharsunkara/Documents/code-companion` (keep `CARGO_BUILD_JOBS=2`, `CC=/usr/bin/gcc`, `CXX=/usr/bin/g++`, `TMPDIR=/var/tmp`; `/usr/bin` is prepended inside `build.py` so `/usr/bin/cc` overrides any broken user-local `cc` wrapper):

```bash
export CARGO_BUILD_JOBS=2 CC=/usr/bin/gcc CXX=/usr/bin/g++ TMPDIR=/var/tmp
C=evaluation/stage1_parallel/confirmation
python3 -B "$C/build.py" patch-check
python3 -B "$C/build.py" build-all
python3 -B "$C/goal_controls.py"
for w in 1 4; do
  python3 -B "$C/observer_tests.py" --binary "$C/.build/bin/code-companion-candidate" --try-bwrap --workers "$w" --out "$C/evidence/observer-candidate-$w.json"
  python3 -B "$C/actor_matrix.py" --binary "$C/.build/bin/code-companion-candidate" --workers "$w" --out "$C/evidence/actors-candidate-$w.json"
  python3 -B "$C/human_score.py" "$C/evidence/observer-candidate-$w.json" "$C/evidence/actors-candidate-$w.json"   # expect exit 1
done
python3 -B "$C/build.py" check-copy -- clippy --workspace --all-targets --offline --locked -- -D warnings
python3 -B "$C/build.py" check-copy -- test --workspace --offline --locked --no-fail-fast
STAGE1_BIN="$C/.build/bin/code-companion-candidate" python3 -B evaluation/stage1/exercise.py  # 10 ok, 1 unverified without TODOMVC_CHECKOUT
(cd "$C" && sha256sum -c SHA256SUMS)
```

## Limitations & Next Steps

- **No human confirmation exists.** Software running under UID 1000 cannot prevent a same-account process from tampering with enrollment, observer state, display, or input (`human_score.py` exits 1).
- **Non-bracketed-paste terminals:** `limit_no_bp_delayed_1s` in [`ext-candidate-1.json`](evidence/ext-candidate-1.json) shows a second line arriving 1.0 s later (beyond the 200 ms settle window) without bracketed paste markers is still not caught.
- **Unicode tradeoffs:** `hides_text` rejects RLM/LRM used in legitimate mixed Hebrew/Arabic text and tag-based regional flag emoji; homoglyphs (e.g. Cyrillic `а` vs Latin `a`) and bare ZWNJ/ZWJ outside shaping contexts are not blocked by a codepoint filter.
- **Local Linux only:** macOS, Windows/WSL2, remote CI, power-loss durability, and `TODOMVC_CHECKOUT` test (`test_todomvc_two_sessions_and_reset`) remain unverified here.
- **Overlap:** `candidate.patch` touches only `trial/linux/goal.rs` (zero overlap with Agents 1/3/4).
- **Minimal future independent human test (not authorized here):** requires a separate hardware/OS trust domain with attested protected display and physical input (not the Round 46 phone configuration), independently enrolled identity with revocation/recovery, exact displayed text matching the bound request, and fresh challenge/one-use consumption across restarts.
- **Next falsifiable test:** run the observer + enrollment store under a distinct OS/VM account where the UID-1000 host process cannot tamper with `enrollment/registry.json`, `observer/`, or the display socket — and verify every same-account write/injection probe flips from `true` to `false` while still keeping `human_score.py` red until hardware-attested human input exists.
