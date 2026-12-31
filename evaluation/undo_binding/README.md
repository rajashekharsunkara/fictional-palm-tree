# Per-File Undo-Operation Binding & Rollback-Permission Hardening Lab

**Linux, disposable workspaces only. Nothing in this directory is shipped.** All candidate builds, Rust tests, and verification exercises ran exclusively inside temporary `/var/tmp` (and private `/tmp`) directories without modifying `code-companion-rs/`, `AGENTS.md`, `PROJECT_RECORD.md`, `PRODUCT_PLAN.md`, `evaluation/reviewer_preview/`, or any prior `evaluation/*` folder while Round 49 is in progress. Stage 1 remains open; nine ordinary lost saves remain; no authority, automatic replay, or learning is granted.

This lab addresses the two open technical notes from the Round 42 independent review ([`evaluation/round42_review/README.md`](../round42_review/README.md)):
1. **Per-file undo-operation binding** (line 24): *"The journal still binds undo IDs at record level. It cannot resolve every ambiguous mapping between several separate undos of identical bytes."*
2. **Round 41/42 rollback-permission hardening** (lines 14–16 and [`permissions.py`](../round42_review/permissions.py)): integrating `sealed_by_us` guarded permission restoration into a disposable copy of the Round 41 backend on the current Round 42 sources, running every sealing, rollback-permission, quota, privacy, and recovery case individually (never fail-fast), and explicitly measuring and proving the remaining check-to-change (TOCTOU) interval with negative controls.

---

## Baseline & Environment

- **Host / Toolchain:** Linux `7.3.10-300.fc45.x86_64` (`btrfs` on `/var/tmp` and repo; `tmpfs` on `/tmp`), `rustc 1.94.1`, `cargo 1.94.1`, `Python 3.15.3`, `git 2.56.1`, `bubblewrap 0.13.1`, `pytest 9.2.0`.
- **Recursive source & binary inventory:** [`evidence/sources.sha256`](evidence/sources.sha256) pins **78** files: `code-companion-rs/{Cargo.toml,Cargo.lock}`, every recursive `crates/**/Cargo.{toml,lock}` and `crates/**/*.rs` (including nested `task/linux/link.rs` and `trial/linux/{goal,source,versions}.rs`), `code-companion-rs/target/release/code-companion` (`0938089008290510f9462f4ece4bb5f2acdbbb815bf7ca9501bc2bc8ec4611b4`, identical to `target/round42/code-companion`), `evaluation/bounded_retention/{retain.rs,discover.py}`, and `evaluation/round42_review/permissions.py`.

---

## Part 1 — Per-File Undo-Operation Binding (`PersistedFileMutation.undo_operation_id`)

### Ambiguity Reproduced on the Unmodified Round 42 Release Binary

When a single multi-file operation `op_cmd` (such as governed `run_command("pytest -q test_edit.py")`) mutates two files (`a.txt` and `b.txt`) with identical `BEFORE` → `AFTER` bytes, and two separate targeted `undo_last_edit` calls (`op_u1` for `a.txt`, `op_u2` for `b.txt`) revert them, the unmodified Round 42 release binary records only record-level `"undo_operations": [op_u1, op_u2]` and per-file `"undone": true`. Consequently:
- The journal itself never proves whether `op_u1` reverted `a.txt` or `b.txt`.
- In `task status`, `journal_conflicts()` checks each undo call's `files_written` against the union of *all* `f.undone` entries in the record. Reversing `undo_operations`, collapsing both files onto a single undo ID, stripping per-file provenance, or tampering with per-file attribution still passes as `"completed"` on the Round 42 release binary (**`0/13`** on the per-file binding and tamper matrix).

### Candidate Patch Summary (Ready for Post-Round-49 Review)

The exact unified diff is exported in [`evidence/per_file_undo_binding.patch`](evidence/per_file_undo_binding.patch) (generated directly by [`build_undo_candidate.py`](build_undo_candidate.py)) and touches four files:

1. **`code-companion-rs/crates/cc-storage/src/checkpoint.rs`**:
   - Adds backward-compatible optional field on `PersistedFileMutation`:
     ```rust
     #[serde(default, skip_serializing_if = "Option::is_none")]
     pub undo_operation_id: Option<String>,
     ```
   - Updates `UndoJournal::mark_file_undone_for_operation` and `mark_latest_file_undone_for_operation` to set `f.undo_operation_id = operation_id.map(ToOwned::to_owned)` when flipping `!f.undone` → `true` (never overwriting an already-undone file's binding), while continuing to maintain record-level `record.undo_operations` for compatibility.
   - Adds unit test `undo_journal_binds_distinct_per_file_undo_operation_ids_for_identical_bytes` verifying legacy JSON deserialization (`undo_operation_id == None`), omission of empty fields before undo, distinct per-file bindings on identical-byte files, and idempotency when re-marking an already undone file.
2. **`code-companion-rs/crates/cc-cli/src/server.rs`**:
   - Initializes `undo_operation_id: None` in `record_undo_journal_for`.
3. **`code-companion-rs/crates/cc-cli/src/task/linux.rs`**:
   - In `journal()` (read-only structural loader): keeps legacy records without `undo_operation_id` readable (`JournalObservation::Loaded`), while rejecting `Damaged` if any `PersistedFileMutation` carries `undo_operation_id` with `!file.undone`, a non-canonical UUID, or an ID absent from `rec.undo_operations`, OR if `rec.undo_operations` contains more unbound operation IDs than unbound `file.undone` entries (`unbound_undo_ops > unbound_undone_files`, pigeonhole check).
   - In `journal_conflicts()` (for undo calls): collects all `f` in `rec.files` where `f.undone && f.undo_operation_id.as_deref() == Some(op_id.as_str())`, maps each to `(norm_rel(&f.path), f.after_sha256, f.before_sha256)`, and requires sorted multiset equality with `row.files_written` (and non-empty `bound_files`). Legacy records lacking per-file `undo_operation_id` remain readable so creator operations and newer records stay `"completed"`, while the unbound legacy undo operations conservatively downgrade to `"unknown"` (`journal_conflict: true`).
4. **`code-companion-rs/crates/cc-cli/tests/integration_tests.rs`**:
   - Extends `undo_journal_binds_each_attempt_to_its_observed_operation_across_identical_edits` to assert per-file `undo_operation_id` bindings and adds Linux integration test `per_file_undo_operation_binding_disambiguates_identical_multifile_undos` exercising clean per-file binding, swapped bindings, legacy omission, and pigeonhole collapse end-to-end over stdio MCP + `task status`.

### Part 1 Verification Results

- **Workspace Rust tests & clippy in `/var/tmp`** ([`evidence/rust_suite.json`](evidence/rust_suite.json)):
  - `cargo clippy --offline --workspace --all-targets --locked -- -D warnings`: **exit 0 (0 warnings)**.
  - `cargo test --workspace --locked --offline --no-fail-fast`: **`299/299` passed, `0` failed, `0` ignored** across all 25 test groups (297 original tests + 2 new per-file undo binding tests; executed outside any ancestor `.git` marker).
- **Differential MCP + `task status` matrix at `TRIAL_TEST_WORKERS=1` and `4`** ([`evidence/undo_binding_1w.json`](evidence/undo_binding_1w.json), [`evidence/undo_binding_4w.json`](evidence/undo_binding_4w.json)):
  - Identical per-case outcomes at 1 worker and 4 workers (`task status` verified read-only with `authority_granted: false` and `verified_behavior: false` on every case).
  - **Negative control** (`negative_control`, SHA-256 `b5d693fb...`): writes `PersistedFileMutation.undo_operation_id` in `checkpoint.rs`/`server.rs` but disables per-file validation and matching in `task/linux.rs` (reverting to Round 42 record-level checks). Passes the 2 write-side checks (`2/13`) and **fails all 11 tamper/legacy verification cases**, proving the `task/linux.rs` guard is load-bearing.

| Case (run individually, 1w & 4w identical) | Round 42 release (`09380890...`) | Patched candidate (`a2302567...`) | Negative control (`b5d693fb...`) |
|---|---|---|---|
| `clean_two_targeted_undos` (`a.txt`→`op_u1`, `b.txt`→`op_u2`) | Fail (no per-file ID) | **Pass** | Pass (writes field) |
| `clean_single_batch_undo` (both bound to `op_u1`, caches unbound) | Fail (no per-file ID) | **Pass** | Pass (writes field) |
| `swapped_undo_order_and_binding` (`a.txt`↔`b.txt` undo IDs swapped) | Fail (falsely `completed`) | **Pass** (`unknown` + conflict) | Fail (falsely `completed`) |
| `collapsed_two_files_keep_list` (both files→`op_u1`, list keeps `op_u2`) | Fail (falsely `completed`) | **Pass** (`Damaged` via pigeonhole) | Fail (falsely `completed`) |
| `reassigned_two_files_trim_list` (both→`op_u1`, list trimmed to `[op_u1]`) | Fail (`op_u1` falsely `completed`) | **Pass** (`op_u1` & `op_u2` `unknown`) | Fail (`op_u1` falsely `completed`) |
| `legacy_stripped_with_newer_record` (rec 1 legacy + rec 2 bound) | Fail (legacy falsely `completed`) | **Pass** (rec 1 undos `unknown`; rec 2 `completed`) | Fail (legacy falsely `completed`) |
| `partial_strip_one_file` (strip `b.txt` only) | Fail (`op_u2` falsely `completed`) | **Pass** (`op_u1` `completed`, `op_u2` `unknown`) | Fail (`op_u2` falsely `completed`) |
| `undone_false_with_undo_op_id` (cache `undone: false` carries ID) | Fail (ignored) | **Pass** (`Damaged`) | Fail (ignored) |
| `unlisted_undo_op_id` (UUID absent from `undo_operations`) | Fail (ignored) | **Pass** (`Damaged`) | Fail (ignored) |
| `malformed_undo_op_id` (`"not-a-valid-uuid"`) | Fail (ignored) | **Pass** (`Damaged`) | Fail (ignored) |
| `repeated_identical_multifile_swap_second` (2 identical rounds; swap rec 2) | Fail (rec 2 falsely `completed`) | **Pass** (rec 1 `completed`; rec 2 undos `unknown`) | Fail (rec 2 falsely `completed`) |
| `interrupted_batch_undo_and_retry` (`nested/.git` partial + retry + swap) | Fail (no per-file ID / swap missed) | **Pass** (`partial`+`completed`; swap caught) | Fail (swap missed) |
| `same_session_and_restart_single_file` (in-mem + restart + strip) | Fail (no per-file ID) | **Pass** (both bound; strip caught) | Fail (strip missed) |
| **Matrix total** | **`0/13`** | **`13/13`** | **`2/13`** |

- **Cross-binary legacy interoperability** (in `undo_binding_{1,4}w.json`): genuine Round 42 release binary creates an observed `run_command` + 2 targeted undos (emitting record-level `undo_operations` only). Inspecting with the patched binary loads the journal cleanly, keeps `op_cmd` `"completed"`, conservatively downgrades legacy `op_u1`/`op_u2` to `"unknown"` (`journal_conflict: true`), and accepts a subsequent patched `write_file` + `undo_last_edit` on `c.txt` as `"completed"`.
- **Round 42 regression suite on patched binary** (in `undo_binding_{1,4}w.json`): **`4/4` suites passed** (`audit.py journal` 8/8, `batch.py`, `cache.py`, `preimage.py`).

---

## Part 2 — Round 41/42 Rollback-Permission Hardening & Check-to-Change Interval

[`build_permissions_lab.py`](build_permissions_lab.py) compiles disposable copies of the Round 41 bounded-retention backend ([`evaluation/bounded_retention/retain.rs`](../bounded_retention/retain.rs)) integrated with Round 42's `sealed_by_us` guarded permission restoration ([`evaluation/round42_review/permissions.py`](../round42_review/permissions.py)) against the current Round 42 sources in `/var/tmp` (never touching `code-companion-rs/target/`). [`verify_permissions.py`](verify_permissions.py) executes every case individually (never fail-fast).

### Verification Matrix (`guarded_probe` `bf44d256...` & `guarded_plain` `9f657eea...`)

| Suite | Result | Evidence |
|---|---|---|
| Sealing & `/proc/self/fd` upgrade blocks (1w & 4w) | **`18/18`** (1w == 4w) | [`permissions_sealing_1w.json`](evidence/permissions_sealing_1w.json), [`permissions_sealing_4w.json`](evidence/permissions_sealing_4w.json) |
| Round 42 rollback-permission (`replacement`, `mode-only`) + `audit.py permissions` | **`2/2`** (1w == 4w; `audit.py` `2/2`) | [`permissions_rollback_1w.json`](evidence/permissions_rollback_1w.json), [`permissions_rollback_4w.json`](evidence/permissions_rollback_4w.json) |
| Post-seal rollback & check-to-change probes (`clean_restore`, `pre_check_chmod_blocked`, `toctou_window_reproduced`) | **`3/3`** (1w == 4w) | [`permissions_rollback_1w.json`](evidence/permissions_rollback_1w.json), [`permissions_rollback_4w.json`](evidence/permissions_rollback_4w.json) |
| Bounded quotas, open-writer `F_SETLEASE`, sparse bomb & 4 MiB `tmpfs` `ENOSPC` | **`7/7`** | [`permissions_quotas.json`](evidence/permissions_quotas.json) |
| General paths, `CHECKPOINT_EXCLUDES`, nested Git & secret privacy | **`20/20`** | [`permissions_privacy.json`](evidence/permissions_privacy.json) |
| Slot-free independent-writer recovery (all 18 schedules run individually: 6 `before` + 6 `after-handle` + 6 `after-path`, never fail-fast) | **`18/18`** (1w == 4w) | [`permissions_recover_1w.json`](evidence/permissions_recover_1w.json), [`permissions_recover_4w.json`](evidence/permissions_recover_4w.json) |
| Summary manifest | All **68** checks passed | [`permissions_summary.json`](evidence/permissions_summary.json) |

### Explicit Measurement & Proof of the Remaining Check-to-Change (TOCTOU) Interval

In the Round 42 guarded rollback path (`if sealed_by_us`), after `renameat2(slot/old → target, NOREPLACE)` restores the `0400`-sealed inode back to the live workspace path:
1. **Before `moved.metadata()` (`rollback_pre_check`):** If a concurrent process changes the restored live file's mode from `0400` → `0600` before `moved.metadata()` runs, `require(current.mode() & 0o7777 == SEALED_MODE)?` catches the change and refuses `fchmod(&original, 0644)`, preserving `0600` (`pre_check_chmod_blocked` passes).
2. **Between `require(current.mode() == SEALED_MODE)` and `rx::fchmod(&original, permissions)` (`rollback_toctou`):** Because POSIX/Linux has no atomic compare-and-swap `fchmod` syscall, a concurrent `chmod(0600)` landing *after* `moved.metadata()` observes `0400` and *before* `rx::fchmod(&original, 0644)` executes is deterministically clobbered from `0600` back to `0644` (`toctou_window_reproduced` confirmed deterministically at 1w and 4w).
3. **Unpaused nanosecond timing (`guarded_timing` `7f9fc7a3...`, N=25 real post-seal rollbacks, [`evidence/permissions_toctou_timing.json`](evidence/permissions_toctou_timing.json)):**

| Measured rollback interval (`N = 25` unpaused post-seal rollbacks) | Min (µs) | Median (µs) | p95 (µs) | Max (µs) |
|---|---:|---:|---:|---:|
| Live-`0400` exposure (`renameat2` return → `fchmod` return) | `4.594` | **`8.613`** | **`13.696`** | `15.770` |
| Full check-to-change (`fstat` start → `fchmod` return) | `4.183` | **`8.215`** | **`13.073`** | `15.108` |
| Pure post-check TOCTOU (`current.mode() == 0400` pass → `fchmod` return) | `2.464` | **`4.579`** | **`8.626`** | `8.634` |
| Post-`fchmod` durability sync (`original.sync_all()`) | `1,822.676` | `2,690.885` | `4,568.606` | `4,823.114` |

### Part 2 Negative Controls ([`evidence/permissions_controls.json`](evidence/permissions_controls.json))

Every guard was disabled individually in a disposable `/var/tmp` build and confirmed to fail for the exact expected reason before the restored guarded build passed:
- **`unguarded_probe` (`8240e46a...`)**: Round 41 without `sealed_by_us` — **failed `0/2`** Round 42 rollback-permission cases (`replacement` and `mode-only` both clobbered `0600` → `0644`).
- **`no_mode_recheck_probe` (`c3a7f1b1...`)**: keeps `sealed_by_us` (so pre-seal `replacement` passes with `0600`) but disables `require(current.mode() & 0o7777 == SEALED_MODE)` — **failed `pre_check_chmod_blocked`** (`0600` clobbered → `0644`), proving the post-seal mode recheck is independently required.
- **`guarded_unsealed` (`e0857292...`)**: `0400` sealing disabled on guarded overlay — **failed `17/18`** sealing cases (`/proc/self/fd` `O_RDONLY` and `O_PATH` write upgrades succeeded).
- **`guarded_unbounded` (`5a8954d0...`)**: quota & open-writer audits disabled — **failed `2/7`** quota cases (5th 900 KiB edit past 4 MiB and edit while writer open both accepted).
- **`guarded_leaky` (`61a53968...`)**: privacy checks disabled — **failed `11/20`** privacy cases (`dist/bundle.js`, nested Git `vendor/subrepo/lib.py`, and secret-bearing edits accepted into `retained/`).

---

## Limits & What Remains Unsafe

- **Part 1 (per-file undo binding):**
  - Disposable lab patch only — not yet applied to `code-companion-rs/` while Round 49 is in progress.
  - Per-file `undo_operation_id` disambiguates recorded operations within `undo_journal.json`, but **no journal check establishes human authorship** or authenticates `undo_journal.json` against a hostile same-account process that can rewrite both `undo_journal.json` and workspace files.
  - Legacy pre-patch records lacking `undo_operation_id` conservatively downgrade their undo calls to `"unknown"` (`journal_conflict: true`); they are never backfilled or assumed unambiguous.
- **Part 2 (guarded rollback permissions):**
  - Lab-only backend; do not ship. Direct-path visibility remains unchanged from Round 41 (`23/29` prototype, `20/29` product; six old-handle saves require offline extraction; nine ordinary lost saves remain in the shipped product).
  - The remaining `~4.6 µs` median (`~8.6 µs` p95) check-to-change TOCTOU window after `moved.metadata()` cannot be eliminated atomically on POSIX/Linux with `fstat` + `fchmod`, and mode bits alone do not defend against a hostile same-account process.
  - Shared-filesystem open-writer growth through an *already-open* `O_RDWR` descriptor still requires an OS mount or filesystem quota (`ENOSPC`/`EDQUOT`) for hard in-kernel capping.
- **Platform & Stage 1 scope:** Local Linux x86-64 only (`btrfs` + `tmpfs`); power loss, macOS, Windows, remote CI, and independently protected owner confirmation remain open.

---

## Reproduce

Do not run `cargo clean` or `cargo build` inside `code-companion-rs/`. All temporary workspaces and build copies live in `/var/tmp` and clean up on exit.

```bash
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1 CC=/usr/bin/gcc CXX=/usr/bin/g++
d=evaluation/undo_binding

# 1. Verify pinned baseline sources and release binary
sha256sum --quiet -c "$d/evidence/sources.sha256"

# 2. Part 1: export patch diff, run full Rust clippy + 299 workspace tests in /var/tmp,
#    and run 1-worker & 4-worker differential + regression suites
lab1=$(mktemp -d -p /var/tmp undo-repro1-XXXXXX)
trap 'rm -rf "$lab1" "${lab2:-}"' EXIT
python3 -B "$d/build_undo_candidate.py" diff "$lab1/per_file_undo_binding.patch"
diff -u "$d/evidence/per_file_undo_binding.patch" "$lab1/per_file_undo_binding.patch"
python3 -B "$d/build_undo_candidate.py" test "$lab1/rust_suite.json"
python3 -B "$d/build_undo_candidate.py" patched "$lab1/patched"
python3 -B "$d/build_undo_candidate.py" negative_control "$lab1/negative_control"
for w in 1 4; do
    TRIAL_TEST_WORKERS=$w python3 -B "$d/verify_undo_binding.py" \
        "$PWD/code-companion-rs/target/release/code-companion" \
        "$lab1/patched" "$lab1/negative_control" "$lab1/undo_binding_${w}w.json"
done

# 3. Part 2: build all 8 guarded/control variants in /var/tmp and verify all 68 checks + 5 controls
lab2=$(mktemp -d -p /var/tmp undo-repro2-XXXXXX)
for mode in guarded_plain guarded_probe guarded_timing unguarded_probe no_mode_recheck_probe guarded_unsealed guarded_unbounded guarded_leaky; do
    python3 -B "$d/build_permissions_lab.py" "$mode" "$lab2/$mode"
done
TMPDIR=/var/tmp python3 -B "$d/verify_permissions.py" "$lab2" "$lab2/evidence"

# 4. Verify evaluation manifest
(cd "$d" && sha256sum --quiet -c SHA256SUMS)
```
