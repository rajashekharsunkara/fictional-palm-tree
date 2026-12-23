# Changelog

All notable changes to `code-companion-rs` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

> **Versioning note:** All five workspace crates are currently at `0.1.0` in `Cargo.toml`, and no git release tag has been published yet. Entries below are grounded strictly in `PROJECT_RECORD.md` (Rounds 0–13) and current OSS release-preparation work.

## [Unreleased]

*(Preparation toward `0.2.0` / first tagged public open-source release — not yet tagged.)*

### Added
- `Cross.toml` configuring `[target.x86_64-unknown-linux-musl]` and `[target.aarch64-unknown-linux-musl]` `pre-build` hooks (`cmake`, `clang`, `libclang-dev`, `make`, `pkg-config`, `musl-tools`) for `aws-lc-sys` and `tree-sitter` C builds *(pending verification on the first CI run)*.
- Optional prebuilt GitHub Release binary download in `action.yml` via `version` and `release-repo` inputs with strict `SHA256SUMS.txt` verification and archive path-traversal checks (resolution order: `bin-path` -> `release-repo`+`version` verified download -> `PATH` -> `cargo build --release`).
- `.github/workflows/ci.yml` running `bubblewrap` + Ubuntu 24.04 userns setup, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, and YAML/`bash -n` + no-`${{ ... }}`-in-`run:` validation with least-privilege `contents: read`.
- `LICENSE` (MIT), `CONTRIBUTING.md`, and this `CHANGELOG.md`.
- **OAuth 2.1 & universal chatbot MCP interoperability (Rounds 10–11, `2026-12-23`):**
  - Authorization Code + PKCE (`S256`), confidential clients (`oauth {create,list,revoke}`), single-use auth codes, rotating refresh tokens, owner-token CSRF consent page, RFC 8414/9728/OIDC discovery, RFC 9207 `iss`, RFC 7591 Dynamic Client Registration (`--no-dcr`), RFC 8252 loopback matching, RFC 8707 optional `resource`, `--public-url`, `OPTIONS`/CORS + `Origin` `403` DNS-rebinding guard (`--allow-origin`), `Accept` normalization, and Unix `SIGTERM` shutdown.
- **Multi-OS & multi-distro portability (Round 11, `2026-12-23`):**
  - Cross-platform `.github/workflows/release.yml` (static Linux `musl`, macOS `aarch64`/`x86_64`, Windows `x86_64-pc-windows-msvc` + `SHA256SUMS.txt`; pending first CI run).
  - Multi-distro `bubblewrap` install and userns sysctl diagnostics across `apt-get`, `dnf`, `pacman`, `zypper`, and `apk` in `action.yml` and `doctor`.
  - NixOS `/nix/store` read-only bind and multi-call symlink handling in `CleanRoomSession`; cross-OS Chromium/Chrome/Brave/Edge discovery.
- **Multi-language test runners & UX hardening (Round 12, `2026-12-24`):**
  - Added `cargo test`, `npm test` / `npm t`, and `go test` to code-executing `TEST_RUNNER_COMMANDS` (clean-room confined; `go` added to `INTERPRETER_COMMANDS`).
  - Added `--allow-browser-external` opt-in (default-closed cross-origin exfiltration guard in `inspect_browser_page`), screenshot undo history, `.json` syntax validation before save, subfolder git repo detection, `FileNotFound` vs `AccessDenied` path distinction, and concise extractive `deep_research`.

### Fixed
- **Round 9 (`2026-12-23`):** Persisted `active_root` and `UndoHistory` per authenticated HTTP token `client_id` across stateless reconnects; validated `cwd.is_dir()` before spawning `bwrap`; extended decoy/tmpfs masking to mounted `--allow-root` extra directories (`140/140` workspace tests).
- **Round 11 (`2026-12-23`):** Fixed `ruff --no-cache` RO failures, `PYTHONUSERBASE` preservation, safe `[user]` git identity inside sandbox, `fetch_web_page` `--allow-localhost`, `inspect_browser_page` `console_filter`, `isError: true` consistency, double-bracket redaction typo, normalized portable MCP tool schemas, and added `undo_last_edit` to `minimal` profile (`10` -> `11` tools) (`168/168` workspace tests; `61/61` live agent QA).
- **Round 12 (`2026-12-24`):** Fixed `replace_content` fuzzy symbol mismatch guard, Python `IndentationError` rollback (`ruff --select E9` + indentation check), `replace_symbol` ambiguity and class-method indentation alignment, `60s`/`120s` diagnostic/test timeouts, inline markdown bold spacing, and DuckDuckGo news date parsing (`189/189` workspace tests).
- **Round 13 (`2026-12-24`):** Fixed JSON/quoted/camelCase/escaped-JSON secret scrubbing and added `scrub_elided_secret_fragments` for pytest-elided secret fragments; verified and documented pre-existing-only `bwrap` decoy masking (`192/192` workspace tests).

## [0.1.0] - 2026-12-22 (untagged workspace baseline)

Initial 5-crate Rust rewrite (`code-companion-rs`) on `rmcp` v3.16.0 replacing the frozen Python `FastMCP` `v0.1.0` baseline (`./zed-companion/`, `36/36` tests, 7 audited security vulnerabilities documented in `PROJECT_RECORD.md` Round 0).

### Added
- **Round 3 (`2026-12-22`) — 5-crate Rust workspace (`68/68` tests):**
  - `cc-core`, `cc-storage`, `cc-tools`, `cc-verify`, and `cc-cli` (`code-companion` binary).
  - 24 MCP tools (`stdio` + Bearer-authenticated Streamable HTTP), SHA-256 revocable tokens, hash-chained `ActivityLedger` + HTML report, persistent shadow-git `CheckpointManager`, polyglot `tree-sitter` AST editing (`python`, `javascript`, `typescript`, `tsx`, `rust`, `go`), modular verification checks with hit counters, signed Claude Code / Codex hooks with capped retries, `hook scan`, `doctor`, and reusable `action.yml`.
- **Round 4 (`2026-12-22`) — Red-team remediation (`90/90` tests):**
  - Resolved all 16 external red-team & static findings (`P1`–`P13` + Static `#11`–`#16`): deep protected-path blocking at any depth, hardened `git` argv/env, bare-name `resolve_trusted_command_binary`, `TEST_RUNNER_COMMANDS` tier separation, `PreparedLandlockSandbox` primitive, single-file undo / `pre_restore_backup` / nested git preservation, read-only diagnostics safety, process-group timeout kills (`setpgid`/`killpg`), stateful per-session HTTP isolation, `report --strict`, and injection-safe `env:` bindings in `action.yml`.
- **Round 5 (`2026-12-22`) — Polish & static hygiene (`94/94` tests, `0` clippy warnings):**
  - Per-hop DNS-rebinding IP pinning (`resolve_and_validate_outbound_request` -> `reqwest::ClientBuilder::resolve_to_addrs` and Chromium `--host-resolver-rules`).
  - Headless Chromium `custom_fetch_page(render_js=true)` with CDP `Fetch.enable` rejecting `file://` and disallowed subresources.
  - Clean `cargo clippy --workspace --all-targets -- -D warnings`.
- **Round 7 (`2026-12-22`) — Verification hardening & fail-closed sandbox (`119/119` tests):**
  - Root git repository initialized (`05f0be3`); closed 6 adversarial review findings: signed `SessionStart` + `Stop` pre-agent commit baselines, fail-closed Landlock across subprocess runners (`--unsafe-no-sandbox` explicit opt-out), isolated original-baseline-test verification against modified code with 1-for-1 assertion-weakening checks and TTY-only `hook approve-tests`, structured `pytest`/`cargo test` failure details, diff-aware new-lint-only `ruff`, and `ZED_WORKSPACE_ROOT` fallback.
- **Round 8 (`2026-12-22`) — `bwrap` clean room, decoy tripwire & `auto` PR mode (`139/139` tests):**
  - Replaced bare Landlock in subprocess runners with fail-closed Linux `bubblewrap` `CleanRoomSession` (`--unshare-net` by default, `--allow-network` opt-in), `CC_CANARY_<24-hex>` decoy masking for protected secret files and `*/.git/config`, and active `stdout`/`stderr`/workspace-write tripwire scanning.
  - Defaulted `action.yml` `run-tests` to `'auto'` (`--run-tests-mode auto|always|never`) with affected-test scoping, prominent `SKIPPED`/`auto`/`RAN` banners, and Ubuntu 24.04 AppArmor userns setup.
  - Closed 5 Round 8 adversarial audit follow-ups (`creds.json` masking, write tripwire on newly created secret-extension files, ancestor host mount check, symlink target check in `orig_verify_*`, and MCP `isError: true` on `diagnose_test_failure` tripwire blocks).
