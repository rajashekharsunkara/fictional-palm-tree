# Stage 1 Capture-Failure and Digest-Collection Audit (`PRODUCT_PLAN.md` §5.3 line 495)

**Disposable Linux lab only.** Nothing in `code-companion-rs/` was modified while Round 49 is in progress. All patched Rust builds (`candidate` and four disabled-guard negative controls) compile inside temporary `/var/tmp` directories cloned via `cp -a --reflink=auto` and delete their temp directories on exit. All MCP stdio tests run on fresh `/var/tmp` workspaces outside any ancestor `.git` marker.

## Scope (`PRODUCT_PLAN.md` §5.3 line 495)

Audits, reproduces against the unmodified Round 42 release binary (`code-companion-rs/target/release/code-companion`, SHA-256 `0938089008290510f9462f4ece4bb5f2acdbbb815bf7ca9501bc2bc8ec4611b4`), fixes in a disposable candidate, and proves with disabled-guard negative controls every clause of §5.3 line 495:

1. **Digest collection & capture classification (`cc-storage/src/ledger.rs`, `cc-cli/src/server.rs`)**: never substitute an empty map or `Allowed`/`completed` status on read/traversal errors; distinguish `complete`, `partial`, `failed`, and `excluded` capture; never turn an observation gap into deleted, empty, unchanged, or safely recoverable.
2. **Pre-edit capture (`cc-cli/src/server.rs`, `cc-storage/src/checkpoint.rs`)**: never mutate live files when pre-edit checkpoint creation fails (`pre_cp == None`); distinguish `excluded` targets (`.gitignore`, `dist/`, `*.pyc`) from `failed` captures and never write misleading recovery-promising journal entries for uncaptured targets.
3. **Snapshot readability & identity verification (`cc-storage/src/checkpoint.rs`, `cc-cli/src/server.rs`)**: verify commit/tree/blob readability (`git cat-file`) and SHA-256 pre-image identity before mutating on reused `HEAD` checkpoints and before restoring the first file of an untargeted multi-file batch undo.
4. **Missing & truncated journal hardening (`cc-storage/src/checkpoint.rs`, `cc-storage/src/ledger.rs`, `cc-cli/src/server.rs`)**: reject 0-byte truncated `undo_journal.json` instead of treating it as empty history, and report unconfirmed AI writes honestly on post-restart `undo_last_edit` instead of claiming `"no AI edit is recorded for this file"`.
5. **Mark interrupted operations `incomplete` on restart (`operations.rs` -> `cc-storage/src/operations.rs`, `cc-cli/src/server.rs`, `cc-cli/src/task/linux.rs`)**: persist `in_progress` mutating operations in `.code-companion/operations.json` with per-session advisory flocks (`.code-companion/op_sessions/<session>.lock`); reconcile dead sessions to `state: "incomplete"` (`interrupted_on_restart: true`) on restart without disturbing live concurrent peers; mark dead `--observe-task` calls `completion: "incomplete"` (`status.incomplete = 1`) on `attach` without falsely flagging post-restart calls as `overlaps: true`.

## Observed Results

Every case executes individually (never fail-fast). Zero unverified or ignored cases.

| Target | Binary SHA-256 (prefix) | 1 Worker | 4 Workers | Parity | Summary |
|---|---|---|---|---|---|
| Unmodified Round 42 release | `093808900829` | **0/30** passed ([release-baseline-1w.json](evidence/release-baseline-1w.json)) | **0/30** passed ([release-baseline-4w.json](evidence/release-baseline-4w.json)) | Identical | Reproduces all 30 capture, pre-edit, snapshot, journal, and restart gaps across all 5 groups (`digest` 0/7, `preedit` 0/9, `snapshot` 0/5, `journal` 0/4, `restart` 0/5). |
| Disposable `candidate` | `d5e77863235f` | **30/30** passed ([candidate-1w.json](evidence/candidate-1w.json)) | **30/30** passed ([candidate-4w.json](evidence/candidate-4w.json)) | Identical | Passes all 5 groups (`digest` 7/7, `preedit` 9/9, `snapshot` 5/5, `journal` 4/4, `restart` 5/5). |
| `candidate` Rust workspace checks | disposable `/var/tmp` | — | **302/302** passed, 0 failed, 0 ignored ([rust-workspace-check.txt](evidence/rust-workspace-check.txt)) | — | `cargo clippy --offline --workspace --all-targets --locked -- -D warnings` exit 0 (0 warnings); 297 original + 5 new `cc-storage` unit tests pass. |

### Key Gaps Reproduced on Unmodified Round 42 Release

- **Digest gaps reported green (`digest_partial_*`, `digest_failed_*`)**: when a command creates or leaves a `chmod 0000` file or directory (or only unreadable files exist), Round 42 `run_command` returns `isError: false` (`Exit Code: 0`), logs `status: "allowed"` with `files_written: []`, buries the warning in `content[1]`, and `task status` reports `completion: "completed"`. `snapshot_workspace_digests` also returns `Ok({})` for a missing root (`NotFound`).
- **Pre-edit failure still mutates disk (`preedit_failed_*`)**: when `.code-companion/checkpoints.git` is broken, `record_checkpoint_for` returns `None`, yet `write_file`, `replace_content`, `replace_lines`, `replace_symbol`, and writable `run_command` all proceed to mutate live files on disk without a pre-edit checkpoint.
- **Excluded targets falsely promised recoverable (`preedit_excluded_*`)**: `write_file` overwrites pre-existing `.gitignore`d (`ignored.txt`), `dist/app.js`, and `cache.pyc` files with `isError: false` and appends `undo_journal.json` records pointing to a checkpoint that does not contain those files.
- **Unverified reused-HEAD blobs & partial batch undo (`snapshot_*`)**: deleting or corrupting a cached `HEAD` blob in `checkpoints.git/objects/` is not caught before `write_file` overwrites `target.txt` (`isError: false`); untargeted post-restart batch undo mutates `a.txt` on disk (`files_written: 1`) before detecting a pre-image identity mismatch on `b.txt`.
- **Silent 0-byte journal & misleading post-restart refusal (`journal_*`)**: a 0-byte truncated `undo_journal.json` is accepted as an empty journal by `UndoJournal::load_unlocked` instead of failing closed; after a blocked `undo_journal.json` append and restart, `undo_last_edit` claims `"Refusing to revert 'target.txt': no AI edit is recorded for this file."` despite the recorded error-entry write in `activity.jsonl`.
- **No restart `incomplete` marking (`restart_*`)**: ordinary workspaces persist no in-flight operation record across `SIGKILL` + restart; `--observe-task` leaves killed calls at `completion: "unknown"` with no `incomplete` count and falsely marks subsequent post-restart `view_file` calls `overlaps: true`.

### Disabled-Guard Negative Controls ([controls-1w.json](evidence/controls-1w.json), [controls-4w.json](evidence/controls-4w.json))

All four disabled-guard builds compile from the same `build.py` and fail **exclusively** on their exact targeted cases (a complete `7 + 11 + 7 + 5 = 30` partition, identical at `TRIAL_TEST_WORKERS=1` and `4`, 0 missed, 0 unexpected extra failures):

| Negative control | Disabled guard | Expected failures | Actual failures (1w / 4w) | Missed | Extra |
|---|---|---|---|---|---|
| `no-digest-guard` (`84d5ca64afed`) | Structured `CaptureStatus` digest classification & non-allowed gap handling | 7 (`digest`) | 7 / 7 | 0 | 0 |
| `no-preedit-guard` (`5fb6d1a2d511`) | Pre-edit capture refusal, excluded-target refusal, reused-HEAD verification | 11 (`preedit` 9 + reused-HEAD `snapshot` 2) | 11 / 11 | 0 | 0 |
| `no-snapshot-verify` (`664d73431ab1`) | Upfront undo snapshot verification, 0-byte journal rejection, honest missing-journal refusal | 7 (undo `snapshot` 3 + `journal` 4) | 7 / 7 | 0 | 0 |
| `no-restart-incomplete` (`ab04498bd65e`) | Durable `operations.json` restart reconciliation & `task/linux.rs` restart `incomplete` marking | 5 (`restart`) | 5 / 5 | 0 | 0 |

## Files in `evaluation/capture_gaps/`

- `build.py`: disposable `/var/tmp` patcher, compiler (`build <mode> <out>`), and workspace clippy/test runner (`check candidate`).
- `operations.rs`: standalone `cc-storage::operations` module (`OperationJournal`, `OperationRecord`, `OperationState`, `SessionLockGuard`) injected into disposable builds.
- `mcp_fixture.py`: self-contained stdlib MCP stdio client, `/var/tmp` fixture manager (restores `chmod 0000` permissions on cleanup), and Linux `/proc/locks` FLOCK barrier helper.
- `suite.py`: 30-case individual (non-fail-fast) verification suite.
- `controls.py`: builds and verifies all four disabled-guard negative controls.
- `evidence/sources.sha256`: recursive SHA-256 inventory of `code-companion-rs/{Cargo.toml,Cargo.lock,crates/**/*.rs,crates/**/Cargo.{toml,lock}}` plus `code-companion-rs/target/release/code-companion` (75 entries).
- `evidence/{release-baseline,candidate,controls}-{1w,4w}.json`, `evidence/rust-workspace-check.txt`: recorded verification artifacts.
- `SHA256SUMS`: SHA-256 manifest covering all scripts, docs, and evidence files in this directory.

## Reproduce

Requires Linux x86-64 with `gcc`, `g++`, `cargo` (offline cache populated), `git`, `pytest`, `bwrap`, `python3`, and a completed debug build cache under `code-companion-rs/target/debug/`. Never runs `cargo` inside `code-companion-rs/`.

```bash
set -euo pipefail
export CC=/usr/bin/gcc CXX=/usr/bin/g++
d=evaluation/capture_gaps

# 1. Verify unmodified source + Round 42 release binary checksums
sha256sum --quiet -c "$d/evidence/sources.sha256"

# 2. Verify full Rust clippy (-D warnings) and workspace tests (302/302) on disposable /var/tmp candidate
python3 -B "$d/build.py" check candidate

# 3. Build candidate and run 30-case suite at 1 and 4 workers (all temp dirs deleted on exit)
lab=$(mktemp -d -p /var/tmp cc-cap-repro-XXXXXX)
trap 'rm -rf "$lab"' EXIT
python3 -B "$d/build.py" build candidate "$lab/candidate"
for w in 1 4; do
    TRIAL_TEST_WORKERS=$w python3 -B "$d/suite.py" --bin "$lab/candidate" --workers "$w" > /dev/null
done

# 4. Run all 4 disabled-guard negative controls at 1 and 4 workers
for w in 1 4; do
    python3 -B "$d/controls.py" --bin-dir "$lab" --workers "$w" > /dev/null
done

# 5. Verify directory manifest
(cd "$d" && sha256sum --quiet -c SHA256SUMS)
```

To reproduce the unmodified Round 42 baseline failures separately (expected nonzero exit `1` with `0/30` passed):

```bash
for w in 1 4; do
    python3 -B evaluation/capture_gaps/suite.py --workers "$w" --allow-failures > /dev/null
done
```

## Observed Limits

- **Disposable lab only; Stage 1 remains open.** No shipped file in `code-companion-rs/` was modified, and these checks do not address the 9 remaining ordinary concurrent-writer save losses, non-Git diff providers, or independent human confirmation.
- **Local Linux x86-64 only** (`btrfs` `/var/tmp`, `bwrap`, Linux `/proc/locks` and advisory `flock`). macOS Seatbelt, Windows/WSL2, NFS/SMB locking semantics, and actual remote CI were not exercised here.
- **`SIGKILL` is not power-loss testing.** Atomic write + `sync_data` + `rename` + parent-directory `sync_all` is exercised against real process kills (`SIGKILL`) at kernel-verified lock barriers, not sudden host power loss or filesystem journal replay.
- **Excluded-target edit policy.** In this candidate, direct `write_file`/`replace_*` calls targeting checkpoint-excluded paths (`.gitignore`, `dist/`, `*.pyc`) fail closed with `capture: "excluded"` and `recoverable: false` rather than mutating without verified pre-edit capture; workflows intentionally editing selected generated deliverables should use the explicit `trial` path (`PRODUCT_PLAN.md` §5.3 line 497).
- **Clean-room canary helper (`snapshot_text_digests`) untouched.** `cc-core/src/cleanroom.rs` still skips unreadable/oversized files silently inside `snapshot_text_digests`; this audit focused on `server.rs`, `cc-storage`, and `task/linux.rs` per §5.3 line 495.
