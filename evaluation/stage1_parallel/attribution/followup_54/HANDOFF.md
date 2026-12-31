# Agent 3 (`attribution-54`) Follow-up Handoff — Round 54

- **Status:** Complete for Agent 3 follow-up scope. **Stage 1 remains OPEN.**
- **Prototype vs Product:** Prototype patch only (`followup.patch`, 29,369 bytes, SHA-256 `c6c31213b61027a821cc97e9b0f0b7806284eee9b25e5539b2c4844899bc92eb`). Nothing was applied to `code-companion-rs/` or shipping code.
- **Environment:** Local Linux x86-64 offline disposable copies (`rustc 1.94.1`, `cargo 1.94.1`, `clippy 0.1.94`, `Python 3.15.3`, `git 2.56.1`, `bubblewrap 0.13.1`, kernel `Linux 7.3.10-300.fc45.x86_64`). Local run only — not CI, macOS, Windows, or Android.
- **Checkout verified (read-only):** `/home/rajashekharsunkara/Documents/code-companion`, branch `integrate`, `HEAD e6fb6db48a58977004b854281ff48a10f32f38be`, 83/83 inputs OK against `../evidence/inputs.sha256`. Zero edits outside `evaluation/stage1_parallel/attribution/followup_54/`.
- **Scratch cleanup:** `/var/tmp/cc-a54-sajs5XVs`, `/var/tmp/cc-recovery51-3bye5bcx`, and `__pycache__/` removed before final `SHA256SUMS` verification.

## Exact Patch Order & Overlap

1. `evaluation/capture_gaps/build.py` (`0115fed37bb6eaf3caebe479d32073b02ef8bee38e69d6b1916f57312f35d677`) → `apply_patches("candidate", work)`
2. `evaluation/unfinished_recovery/recovery.patch` (`fa87e10365b9f2286af4ce52126c579f3fdbaa14c43086700f1f0c1e918985d1`) → `git apply --whitespace=error`
3. `evaluation/stage1_parallel/attribution/candidate.patch` (`0f0e2f4b645a3d2bc581bfdb17ec0c029b78fae5197eaa2e6b3c52407bd470e9`) → `git apply --whitespace=error`
4. `evaluation/stage1_parallel/attribution/followup_54/followup.patch` (`c6c31213b61027a821cc97e9b0f0b7806284eee9b25e5539b2c4844899bc92eb`) → `git apply --whitespace=error`

`followup.patch` requires steps 1–3 and replaces no prior patch. It touches 3 files (`cc-storage/src/{lib,operations}.rs`, `cc-cli/src/server.rs`) and applies cleanly (`--whitespace=error`) on both `integ` and the `assemble.py` combined copy. The pre-existing `writers/` conflict at `crates/cc-cli/src/server.rs:673` (`evidence/assemble-conflict.txt`) is unchanged.

## Verified Results Summary (`w=1` and `w=4` identical)

- **Second clean disposable copy (`evidence/rust-workspace-check.txt`):** `clippy --workspace --all-targets --offline --locked -- -D warnings` exit `0`; `cargo test --workspace --offline --locked --no-fail-fast` exit `0` (**25 groups, 306 passed, 0 failed, 0 ignored, 0 measured, 0 filtered out**).
- **Round 52 reproductions preserved (exit `1`):**
  - `evidence/repro-overlap-integ-{1,4}w.stderr.txt`: `'in progress' not found in 'An interrupted operation is incomplete. Undo refused.'`
  - `evidence/repro-preimage-integ-{1,4}w.stderr.txt`: excluded `draft.txt` write refused by `capture_gaps`.
- **Restored candidate (`dfa25a6a…`, probe `6196b1f0…`):**
  - `overlap-probe-cand-{1,4}w`: **3/3** exit `0` (including `client_overlap_undo_undo_last_edit`).
  - `overlap-release-cand-{1,4}w`: **8/8** exit `0`.
  - `live-candidate-{1,4}w`: **15/15** exit `0` (vs `live-baseline-integ-{1,4}w`: **6/9 failed**, exit `1`).
  - `undo-orig-{1,4}w`: release `0/13`, `perfile` `13/13`, `perfile-neg` `2/13`, interop `True`, R42 `4/4` (exit `0`).
  - `undo-cand-{1,4}w`: release `0/13`, `candidate` `13/13`, `ctrl-no-perfile` `2/13`, interop `True`, R42 **`3/4`** (exit `1`, unmodified `preimage.py` on excluded `draft.txt`).
  - `capture-release-{1,4}w`: `0/30` (exit `1`); `capture-cand-{1,4}w`: **`30/30`** (exit `0`).
  - `attr-r51-baseline-{1,4}w`: `4/23` (exit `1`); `attr-cand-{1,4}w`: **`23/23`** (exit `0`, includes same-session recovery and 499/500/501 rollover).
  - `r51-crashes-cand-{1,4}w`: **18 rows** (`incomplete`, all `unchanged: true`, exit `0`).
  - `r51-faults-cand-{1,4}w`: **`14/14`** (exit `0`, including `lost_liveness` and `unavailable` after adding `"unknown and unavailable"` wording).
  - `r51-late-cand-{1,4}w`: **3 rows** all ok (exit `0`).
  - **`r51-rollback-cand-{1,4}w`:** exit **`1`** (known failing comparison retained: `refused: false, new_write: true, unfinished_found: false, later_save_preserved: true`).
- **6 isolated disabled-guard controls (all exit `1` at `w=1` and `w=4`):** `ctrl-no-liveness-distinction` `11/15`, `ctrl-no-unknown-liveness-guard` `11/15`, `ctrl-no-nlink-lock-check` `14/15`, `ctrl-no-scope-classify` `14/15`, `ctrl-no-originating-liveness` `14/15`, `ctrl-no-perfile` `2/13`.

## Safe vs Unsafe / Next Falsifiable Test

- **Safe (local disposable prototype only):** distinguishing live (`in progress`), confirmed-dead (`interrupted`/`incomplete`), and unverifiable (`unknown and unavailable`, including missing/unreadable/symlink/hardlink lock files) session states during overlapping undo and restart reconciliation; refusing excluded writes before mutation; permitted preimage checks; scoped unrelated undo after a single-file incomplete operation; per-file attribution and rollover pinning at 499/500/501.
- **Unsafe / unverified:** joint journal+checksum rollback (exit `1`); combined integration with `writers-54`, `confirmation-54`, and `acceptance-54`; CI; non-Linux; HTTP MCP; live agents; 9 ordinary lost saves; Round 52 held-editor regression.
- **Next falsifiable test:** combine `writers-54` + `attribution/candidate.patch` + `followup.patch` + coordinator's supervised witness in one clean disposable build and rerun `clients.py probe`, `test_live_and_preimage.py`, `held.py`, and full-store rollback at `w=1` and `w=4`.
