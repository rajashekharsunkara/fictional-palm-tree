# Stage 1 Independent Acceptance & Project Isolation (`evaluation/stage1_parallel/acceptance/`)

**Stage 1 remains OPEN.** Nothing in `code-companion-rs/`, root documentation, workflows, prior labs, or sibling `evaluation/stage1_parallel/*` folders was modified. No stage promotion, automatic replay, learning, or human-intent claim follows from these runs.

## Contents

- [requirements.json](requirements.json), [REQUIREMENTS.md](REQUIREMENTS.md), [requirements.sha256](requirements.sha256) — frozen Stage 1 / §5.3 requirement-by-requirement acceptance table (hashed **before** running any binary or candidate), with Stages 2–7 listed separately.
- [run_acceptance.py](run_acceptance.py) — reusable end-to-end acceptance runner taking an explicit `--binary` path (never uses `--unsafe-no-sandbox` or any replay isolation opt-out except asserting `--observe-task` refuses it).
- [oracle.py](oracle.py) — independent stdlib + scrubbed-`git` oracle checking raw bytes, modes, dev/ino, symlinks, `.git/index`, `activity.jsonl` SHA-256 chain, `undo_journal.json`, unobserved changes vs. recorded writes, and secret/goal leaks.
- [mcp_client.py](mcp_client.py) — stdio JSON-RPC MCP client with `/proc/<pid>/task/*/comm` Tokio worker-thread probing (`TOKIO_WORKER_THREADS=1` vs `4`).
- [inject_perm_fail.c](inject_perm_fail.c) & [verify_privacy_controls.py](verify_privacy_controls.py) — deterministic `LD_PRELOAD` `EPERM` fault injection on `chmod`/`fchmod`/`fchmodat` across release, disabled-guard controls, and restored candidate at `w=1` and `w=4`.
- [build_candidate.py](build_candidate.py) & [candidate.patch](candidate.patch) — minimal 2-file privacy-refusal patch (`crates/cc-core/src/tokens.rs`, `crates/cc-verify/src/hooks.rs`; zero `Cargo.toml`/`Cargo.lock` churn; zero overlap with Agents 1–3).
- [audit_prior_claims.py](audit_prior_claims.py) — read-only independent check of Round 42 release hash, `folder_providers`/`provider_fixes` manifests, discarded permission-error sites, `REVIEW.md` items 2 & 4, and Round 51 `score.py` exit `1`.
- [build_gaps.py](build_gaps.py), [gaps.json](gaps.json), [GAPS.md](GAPS.md) — machine-readable and Markdown gap tables keeping passed, failed, ignored, filtered, and unverified counts strictly separate.
- [HANDOFF.md](HANDOFF.md) — baseline, findings, verification summary, integration notes, prototype vs. product, local vs. CI, and next falsifiable test.
- `evidence/` — sanitized JSON/text results, `sources.sha256` (75 entries), `binaries.sha256`, and `rust-workspace-check.txt`.
- `SHA256SUMS` — integrity manifest for every deliverable file in this directory.

## Acceptance Runner CLI

```bash
python3 -B evaluation/stage1_parallel/acceptance/run_acceptance.py \
  --binary <PATH_TO_CODE_COMPANION> \
  --workers <1|4> \
  --out <OUTPUT_DIR> \
  [--mode full|restricted] \
  [--tmp-dir /var/tmp] \
  [--label <NAME>]
```

- Always runs every check in the selected mode individually (no filtering, no fail-fast).
- Uses only disposable fixtures outside any ancestor `.git` directory, with isolated `HOME`, `CODE_COMPANION_CONFIG_DIR`, scrubbed Git env, and `PYTHONDONTWRITEBYTECODE=1`.
- Requires working Bubblewrap (`bwrap`) for `--mode full`; when `bwrap` cannot create namespaces, `bwrap`-dependent checks are marked `unverified` (never `pass`).
- Exits `1` whenever any check fails; keeps `passed`, `failed`, `ignored`, `filtered`, and `unverified` counts separate in `<OUTPUT_DIR>/acceptance.json` and `<OUTPUT_DIR>/summary.txt`.
- `--mode restricted` runs the restricted-sandbox refusal checks plus worker propagation and stop-tamper probe.

## Reproducible Setup & Commands

Prerequisites: Linux x86-64, `python3`, `git`, `gcc`, `g++`, `pytest`, `ruff`, `bubblewrap`, `rustc`/`cargo` (with offline Cargo cache). Set `CARGO_BUILD_JOBS=2 TMPDIR=/var/tmp CC=/usr/bin/gcc CXX=/usr/bin/g++`.

```bash
d=evaluation/stage1_parallel/acceptance

# 1. Verify frozen requirements & recursive source inventory
(cd "$d" && sha256sum --quiet -c requirements.sha256)
sha256sum --quiet -c "$d/evidence/sources.sha256"

# 2. Read-only audit of prior claims & patch defects
python3 -B "$d/audit_prior_claims.py"

# 3. Release acceptance (working bwrap; expect 18 passed, 3 failed, exit 1)
for w in 1 4; do
  python3 -B "$d/run_acceptance.py" \
    --binary "$PWD/code-companion-rs/target/release/code-companion" \
    --workers "$w" --mode full --tmp-dir /var/tmp \
    --label "release-${w}w" --out "$d/evidence/release-${w}w"
done

# 4. Reproduce all 45 folder_providers cases at w=1 and w=4 (read-only)
for w in 1 4; do
  for suite in plain_folder dirty_git rollover_snapshots; do
    PYTHONDONTWRITEBYTECODE=1 TRIAL_TEST_WORKERS="$w" \
      python3 -B "evaluation/folder_providers/${suite}.py" \
      --output "$d/evidence/folder_providers-${w}w/${suite}.json"
  done
done

# 5. Build privacy candidate + disabled-guard controls in /var/tmp and verify
bins=$(mktemp -d /var/tmp/cc-a4-bins-XXXXXXXX)
python3 -B "$d/build_candidate.py" build-controls "$bins" --tmp-dir /var/tmp
python3 -B "$d/verify_privacy_controls.py" \
  --release "$PWD/code-companion-rs/target/release/code-companion" \
  --patched "$bins/code-companion-patched" \
  --disabled-tokens "$bins/code-companion-disabled_tokens" \
  --disabled-hooks "$bins/code-companion-disabled_hooks" \
  --out "$d/evidence/privacy_controls.json" --tmp-dir /var/tmp

# 6. Run full acceptance on candidate (expect 19 passed, 2 failed, exit 1)
for w in 1 4; do
  python3 -B "$d/run_acceptance.py" \
    --binary "$bins/code-companion-patched" \
    --workers "$w" --mode full --tmp-dir /var/tmp \
    --label "candidate-${w}w" --out "$d/evidence/candidate-${w}w"
done
rm -rf "$bins"

# 7. Clean second disposable copy: apply --check, clippy -D warnings, cargo test --workspace
python3 -B "$d/build_candidate.py" check "$d/evidence/rust-workspace-check.txt" --tmp-dir /var/tmp

# 8. Regenerate gap table and verify manifests
python3 -B "$d/build_gaps.py"
ruff check "$d"/*.py
(cd "$d" && sha256sum --quiet -c SHA256SUMS)
```

## Limitations

- **Local Linux x86-64 only:** HTTP MCP, live Claude/Codex sessions, IDE bridges, remote CI, macOS Seatbelt, Windows native/WSL2, and Android devices were not exercised here and stay `unverified`.
- **No `TODOMVC_CHECKOUT`:** environment variable was unset and remote fetch is prohibited; fixtures are offline and disposable synthetic projects.
- **Unbuilt sibling/combined binaries:** `writers/`, `confirmation/`, `attribution/`, and combined multi-agent binaries are marked `unverified` in `gaps.json` with exact rerun commands.
- **Deferred discarded-permission sites:** `cc-storage/src/{checkpoint,ledger,lib}.rs` also discard `set_owner_only_permissions` errors (left outside `candidate.patch` to avoid overlapping Agents 1 and 3). `evaluation/provider_fixes/evidence/provider_fixes.patch` lines `2659-2670, 2872-2873, 2881, 2911` still discard `fs::set_permissions` errors and must be fixed before integration.
- **Stage 1 remains open:** ordinary concurrent saves (`20/29`, exit `1`), per-file undo binding (`0/13` on release), Round 51 joint journal+checksum rollback (exit `1`), and independent human owner confirmation (exit `1`; Round 46 phone unavailable) remain unresolved.
