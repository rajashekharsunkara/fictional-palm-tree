# Stage 1 · writers follow-up after Round 54 (`evaluation/stage1_parallel/writers/followup_54/`)

Status: **COMPLETE (assignment scope verified; Stage 1 remains OPEN)** — 2026-12-30.
Local Linux x86-64 offline disposable runs only (NOT CI, macOS, Windows, or Android). All writes stayed strictly inside `evaluation/stage1_parallel/writers/followup_54/` and private `/var/tmp` directories (cleaned up, zero leftovers). Original `evaluation/stage1_parallel/writers/` submission (`SHA256SUMS` OK), checkout sources, root docs, workflows, prior labs, and sibling `evaluation/stage1_parallel/*` folders remain untouched.

## Summary & Key Findings

- **Base & patch:** `integrate` @ `e6fb6db48a58977004b854281ff48a10f32f38be`; `writers/evidence/sources.sha256` `70/70 OK`; release `09380890...`; original writer patch `9ef34af3...`.
- **Minimal incremental patch:** [candidate.patch](candidate.patch) (`ff5a19a2ad4c761449ef29516f56b31c1f9362bdc9fd0f6443c4b251d084a791`, 116 lines, `crates/cc-core/src/publish.rs` only, zero `server.rs` overlap, zero `Cargo.toml`/`Cargo.lock` churn, NO Round 40 lease guard). Requires `writers/evidence/candidate.patch`. Applies cleanly (`git apply --check --whitespace=error`) on top of both standalone `writers/` and Round 52's `assemble.py` combined tree.
- **What `followup` fixes:** Eliminates the Round 52 default-mode regression (`held.py` `observed=False`: `nlink=0, same=false, live=false` → `nlink=1, same=true, live=true`; `held_detail.py` `0/12` → `4/12`, preserving default `write`/`replace`/`undo`/`restart`) while keeping `observed` mode atomic with `0400` sealed private retention (`18/18` offline recovery, `33/33` original writers extended suite, `23/29` direct matrix with `6` `displaced_recoverable` visibly red, `0` true loss on `before`).
- **What stays visibly red (POSIX direct-edit limits):**
  - `held.py` `observed=True`: `nlink=1, same=false, live=false` (exit `1`).
  - `extended_54` on `followup`: `23/28` (exit `1`) — `default_toctou_window` (`destructive_loss`), `default_sigkill_mid_write` (`destructive_loss`, `live_len=4097` vs `before=11`/`after=8194`), `unpaused_toctou_default` (`40/40` `destructive_loss` vs `unpaused_toctou_observed` `0/40` loss / `40/40` displaced), `mmap_shared_writer_observed` (`displaced_recoverable`), `open_append_fd_observed` (`displaced_recoverable`).
  - `held_detail` default `delete`/`remove`: `2/12` `destructive_loss`.
- **Why alternatives don't solve direct editing:**
  - `exp-retain-both`: `held.py` `0/2`, `held_detail` `0/12`, and breaks ordinary editing at edit #9 (`8/10`, `early_refusal`).
  - `exp-inplace-both`: passes `held.py` `2/2`, **but** fails `delete`/`remove` (`8/12`), `matrix` (`14/29`, 12 errors + 1 loss + 2 displaced), and `extended_54` (`21/28`, 2 unreached barriers + 5 losses).
- **Safe route:** Isolated preview (`preview_54.py`, `trial create` + `trial serve`) passed **`16/16` `live_preserved`** on both `release` and `followup` at `1w` and `4w` (all 9 original failing inputs + 6 held-handle routes after ack + `mmap(MAP_SHARED)`).

## Verified Counts (`1w == 4w` exact; worker propagation verified via `/proc/<pid>/task/*/comm`)

- `TRIAL_TEST_WORKERS=1` → `TOKIO_WORKER_THREADS=1` (`3` OS threads / `2` `tokio-rt-worker`); `4` → `4` (`6` OS threads / `5` `tokio-rt-worker`).
- `controls_54`: **`9/9` verified** (`0` missed, `0` extra), incl. new `ctrl-default-exchange-unlink` and `ctrl-default-no-precheck` + all 7 original controls.
- Second clean disposable copy (`evidence/rust-workspace-check.txt`, `.github/` + `action.yml` staged, reflink-seeded `target/`): `git apply --check --whitespace=error` exit `0`; `cargo clippy --workspace --all-targets --offline --locked -- -D warnings` exit `0`; `cargo test --workspace --offline --locked --no-fail-fast` exit `0` (**25 groups, `299` passed, `0` failed, `0` ignored, `0` measured, `0` filtered out**). Earlier cold run preserved at `evidence/rust-workspace-check-cold-missing-workflow.txt` (`clippy` exit `0`, `298/1/0/0/0`, missing `.github/workflows/release.yml` fixture omission).
- See [README.md](README.md) for the full route-by-route table, patch order, reproduction commands, and remaining limits.
- **Next falsifiable test:** Combine `recovery.patch` + `attribution/candidate.patch` + `attribution/followup_54/followup.patch` + `confirmation/candidate.patch` + `acceptance/candidate.patch` + `writers/evidence/candidate.patch` (Round 52 `server.rs:673`/`694` context fix) + `writers/followup_54/candidate.patch` + Round 54 witness in one disposable build and rerun the full suite against that single binary.
