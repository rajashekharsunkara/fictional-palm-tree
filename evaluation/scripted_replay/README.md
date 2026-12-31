# Stage 1 Scripted Replay & Interaction-Transcript Audit (`PRODUCT_PLAN.md` §5.3 line 499)

**Disposable Linux lab only — Stage 1 remains open.** Nothing in `code-companion-rs/` was modified while Round 49 is in progress, and nothing here is shipped or promotes Stage 1. All patched Rust builds (`candidate` and four disabled-guard negative controls) compile inside temporary `/var/tmp` directories cloned via `cp -a --reflink=auto` and delete their temp directories on exit. All test fixtures run under fresh `/var/tmp` directories outside any ancestor `.git` marker.

## Scope (`PRODUCT_PLAN.md` §5.2 lines 451–457 & §5.3 line 499)

Audits, reproduces against the unmodified Round 42 release binary (`code-companion-rs/target/release/code-companion`, SHA-256 `0938089008290510f9462f4ece4bb5f2acdbbb815bf7ca9501bc2bc8ec4611b4`), implements in a disposable candidate (`evidence/scripted_replay.patch`), and proves with four isolated disabled-guard negative controls every clause of §5.3 line 499:

1. **Intact `run_command` + distinct `code-companion replay {run,verify,compare}` mechanism (`cc-cli/src/{cli.rs,main.rs,replay.rs}`)**: keeps MCP `run_command` (`tools.rs:200`, `server.rs:2369`, 24 MCP tools) completely unchanged and stdin-closed (`Stdio::null()`), while providing a distinct, bounded local scripted-replay runner.
2. **Immutable disposable copy & original-tree preservation**: materializes a fresh private `0700` disposable copy outside the source project for every repeat (never mounting the original root inside `bwrap`, never copying real secret bytes from protected files, and preserving original files and `.git` index/HEAD byte-for-byte).
3. **Bounded fixtures, secret exclusion/redaction, & clean-room isolation**: enforces explicit step (`<= 64`), per-chunk (`<= 16 KiB`), total stdin (`<= 64 KiB`), delay (`<= 5s`), timeout (`1..=60s`), output (`<= 256 KiB`), repeat (`1..=10`), and copy bounds; refuses secret-bearing input fixtures before execution; redacts secrets across stdout/stderr events and flags `redaction_affected_comparison`; preserves fail-closed `bwrap` clean-room isolation (`--unshare-net` by default, decoy `.env` canary tripwire, `validate_and_split_command`, trusted binary resolution, Unix `setpgid`/`killpg` timeout kills).
4. **Explicit structured interaction events & Click differential replay**: records monotonic `stdin_chunk`, `eof` (`explicit`), `stdout`, `stderr`, `interrupted`, `timeout`, and `exit` events plus `fixture_digest`, `candidate_digest`, repeat stability (`stable` / `disagreement_detected` across fresh reset copies), and `detected_exception`. Reproduces the Click failure (`PROJECT_RECORD.md` lines 713 & 725) independently through the integrated runner: a faulty proposal that passes piped input (`alice\n` -> exit `0`) and matches exit code `1` on premature EOF while replacing Click's normal `Aborted!` with unhandled `StopIteration` is rejected (`verdict: "mismatch"`), while an upstream-style fix matches across 3 fresh reset repeats (`verdict: "match"`).
5. **Runner-observed provenance & refusal of model-reported transcripts**: attaches `provenance.kind = "observed_local_replay"`, `observed_by_runner: true`, `executed: true`, `model_reported: false`, canonical `transcript_digest`, and local `0o600` runner-key HMAC-SHA256 `attestation_mac`. `replay verify` and `replay compare` fail closed (exit `2`) on model-reported transcripts, forged MACs, tampered stderr/stdout records, and incomplete records missing a terminal event.

## Observed Results

Every case executes individually (never fail-fast). Zero unverified or ignored cases.

| Target | Binary SHA-256 (prefix) | 1 Worker | 4 Workers | Parity | Summary |
|---|---|---|---|---|---|
| Unmodified Round 42 release | `093808900829` | **0/24** passed ([release-baseline-1w.json](evidence/release-baseline-1w.json)) | **0/24** passed ([release-baseline-4w.json](evidence/release-baseline-4w.json)) | Identical | Reproduces all 24 gaps across all 4 groups (`provenance` 0/5, `click_events` 0/8, `isolation` 0/3, `security_bounds` 0/8) plus live MCP probe confirming 24 tools, `run_command` properties `["command", "cwd"]` (no transcript param), closed stdin aborting Click prompt (`Exit Code: 1`, `Aborted!`), live-root mutation, and missing `replay` subcommand. |
| Disposable `candidate` | `003de5969734` | **24/24** passed ([candidate-1w.json](evidence/candidate-1w.json)) | **24/24** passed ([candidate-4w.json](evidence/candidate-4w.json)) | Identical | Passes all 4 groups (`provenance` 5/5, `click_events` 8/8, `isolation` 3/3, `security_bounds` 8/8) while keeping MCP `run_command` stdin-closed and 24-tool schema intact. |
| `candidate` Rust workspace checks | disposable `/var/tmp` | — | **302/302** passed, 0 failed, 0 ignored ([rust-workspace-check.txt](evidence/rust-workspace-check.txt)) | — | `cargo clippy --offline --workspace --all-targets --locked -- -D warnings` exit 0 (0 warnings); 297 original + 5 new `cc-cli::replay::tests` unit tests pass. |

### Disabled-Guard Negative Controls ([controls-1w.json](evidence/controls-1w.json), [controls-4w.json](evidence/controls-4w.json))

All four disabled-guard builds compile from `build.py` in `/var/tmp` and fail **exclusively** on their exact targeted cases (a complete `5 + 8 + 3 + 8 = 24` partition, identical at `TRIAL_TEST_WORKERS=1` and `4`, `0` missed, `0` unexpected extra failures):

| Negative control | Disabled guard | Expected failures | Actual failures (1w / 4w) | Missed | Extra |
|---|---|---|---|---|---|
| `no-provenance-guard` (`3ad63640d99e`) | Provenance, canonical `transcript_digest`, HMAC `attestation_mac`, and terminal-event verification | 5 (`provenance`) | 5 / 5 | 0 | 0 |
| `no-event-recording` (`c7e084ce2235`) | Explicit `eof`/`interrupted`/`timeout` event recording, repeat disagreement detection, and full output/exception comparison (exit-code-only compare) | 8 (`click_events`) | 8 / 8 | 0 | 0 |
| `no-disposable-isolation` (`77ab1758fb63`) | Immutable disposable copy (runs directly against live `--root`) | 3 (`isolation`) | 3 / 3 | 0 | 0 |
| `no-security-bounds` (`f42f152cdce4`) | Fixture bounds & input secret rejection, output secret redaction, decoy `.env` templates, `bwrap`/network isolation, and shell-free command validation | 8 (`security_bounds`) | 8 / 8 | 0 | 0 |

## Files in `evaluation/scripted_replay/`

- `replay.rs`: standalone candidate `cc-cli::replay` module (`run`, `verify`, `compare`, unit tests).
- `build.py`: disposable `/var/tmp` patcher, compiler (`build <mode> <out>`), workspace clippy/test runner (`check candidate`), and unified diff exporter (`patch <out>`).
- `suite.py`: 24-case individual (non-fail-fast) verification suite + live MCP `run_command` probe.
- `controls.py`: compiles and verifies all four disabled-guard negative controls.
- `evidence/scripted_replay.patch`: clean unified diff against untouched `code-companion-rs/` (`git apply --check` verified).
- `evidence/sources.sha256`: recursive SHA-256 inventory of `code-companion-rs/{Cargo.toml,Cargo.lock,crates/**/*.rs,crates/**/Cargo.{toml,lock}}` plus `code-companion-rs/target/release/code-companion` (75 entries).
- `evidence/{release-baseline,candidate,controls}-{1w,4w}.json`, `evidence/rust-workspace-check.txt`: recorded verification artifacts.
- `SHA256SUMS`: SHA-256 manifest covering all files in this directory.

## Reproduce

Requires Linux x86-64 with `gcc`, `g++`, `cargo` (offline cache populated), `git`, `bwrap`, `python3` with `click` (tested on Python 3.15.3 + Click 8.4.2), and a completed debug build cache under `code-companion-rs/target/debug/`. Never runs `cargo` inside `code-companion-rs/`.

```bash
set -euo pipefail
export CC=/usr/bin/gcc CXX=/usr/bin/g++
d=evaluation/scripted_replay

# 1. Verify unmodified source + Round 42 release binary checksums
sha256sum --quiet -c "$d/evidence/sources.sha256"

# 2. Verify unified patch applies cleanly in a disposable /var/tmp copy
patch_lab=$(mktemp -d -p /var/tmp cc-sr-patch-XXXXXX)
cp -a code-companion-rs/Cargo.toml code-companion-rs/Cargo.lock code-companion-rs/crates "$patch_lab/"
git -C "$patch_lab" apply --check "$(pwd)/$d/evidence/scripted_replay.patch"
rm -rf "$patch_lab"

# 3. Verify full Rust clippy (-D warnings) and workspace tests (302/302) on disposable /var/tmp candidate
python3 -B "$d/build.py" check candidate

# 4. Build candidate and run 24-case suite + all 4 negative controls at 1 and 4 workers
lab=$(mktemp -d -p /var/tmp cc-sr-repro-XXXXXX)
trap 'rm -rf "$lab"' EXIT
python3 -B "$d/build.py" build candidate "$lab/candidate"
for w in 1 4; do
    TRIAL_TEST_WORKERS=$w python3 -B "$d/suite.py" --bin "$lab/candidate" --label "<disposable:candidate>" --workers "$w" > /dev/null
    TRIAL_TEST_WORKERS=$w python3 -B "$d/controls.py" --bin-dir "$lab" --workers "$w" > /dev/null
done

# 5. Verify directory manifest
(cd "$d" && sha256sum --quiet -c SHA256SUMS)
```

To reproduce the unmodified Round 42 release failures separately (expected nonzero exit `1` with `0/24` passed):

```bash
for w in 1 4; do
    TRIAL_TEST_WORKERS=$w python3 -B evaluation/scripted_replay/suite.py --workers "$w" --include-mcp-probe --allow-failures > /dev/null
done
```

## Observed Limits

- **Disposable lab only; Stage 1 remains open.** No shipped file in `code-companion-rs/` was modified while Round 49 is in progress. These checks do not resolve unrelated Stage 1 blockers (ordinary concurrent-writer save losses, independent human confirmation, or non-Git diff providers).
- **Local Linux x86-64 only** (`bwrap` clean room, Unix `setpgid`/`killpg`, Python 3.15.3 + Click 8.4.2). macOS Seatbelt, Windows/WSL2, and remote CI were not exercised here.
- **Pipe-based scripted replay, not PTY/TTY emulation.** Scripted replay feeds bounded pipe chunks and explicit EOF/signals (`SIGINT`/`SIGTERM`), matching piped-stdin and prompt EOF behavior (such as the Click `StopIteration` vs `Abort` regression). Applications that insist on a controlling TTY (`/dev/tty` or raw `termios` keystroke reading) are outside pipe-based scripted replay.
- **Same-account attestation boundary (`PRODUCT_PLAN.md` §5.3 line 479).** The `0o600` local HMAC attestation key (`replay_attestation.key` under `CODE_COMPANION_CONFIG_DIR` / `~/.config/code-companion`) is hidden from `bwrap`-sandboxed subprocesses and cannot be forged by a model submitting a JSON transcript, but an unrestricted same-account host process outside the sandbox could read that key. Local runner attestation proves execution through the local runner rather than independent hardware/owner confirmation.
- **Workspace copy exclusions.** Disposable replay copies intentionally omit `.git`, `.code-companion`, `.claude`/`.codex`/`.cursor`/`.gemini`, and build/dependency caches (`target`, `node_modules`, `.venv`, `__pycache__`) and replace protected secret files with key-only decoy templates; commands requiring full Git history inside the replay copy are not covered by this first scripted-replay slice.
