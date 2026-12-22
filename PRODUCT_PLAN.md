# Code Companion — Product Plan (Single Plan of Record)

> **Status:** Single Authoritative Plan of Record  
> **Updated:** 2026-12-22  
> **Companion Log:** [`PROJECT_RECORD.md`](./PROJECT_RECORD.md) — mandatory round-by-round engineering, decision, and audit record (Rounds 0–8).  
> **Living-Doc Protocol:** Every future round appends a dated entry to [`PROJECT_RECORD.md`](./PROJECT_RECORD.md) and updates this `PRODUCT_PLAN.md` whenever scope, architecture, security invariants, packaging, or roadmap shifts. No parallel revision or duplicate spec files should be created.

### Repository Layout

| Directory | Role | Current Status |
|---|---|---|
| [`./code-companion-rs/`](./code-companion-rs/) | **Active primary codebase** — 5-crate Rust workspace built on the official Rust MCP SDK (`rmcp` v3.16.0) + GitHub Action (`action.yml`), tracked in git at repo root | **139/139 workspace tests passing**, **0 `clippy -D warnings`**, debug + release binaries built, all Round 4–8 red-team, verification-bypass, and clean-room secret-leak/network findings closed *(note: `~/.local/bin/code-companion` is installed separately from the dev folder)* |
| `./zed-companion/` | Frozen read-only Python `FastMCP` 4.1 (`v0.1.0`) baseline copy (original outside this folder untouched) | `36/36` baseline tests; retained strictly as historical reference |

---

## 1. Core Thesis & Honest Positioning

> **"Your AI says it's done. Code Companion checks."**

**Core thesis:** *A model shouldn't grade its own homework — and no AI lab will build a neutral referee that checks its competitors.* Built on the architectural principle **"One local core, several doors"**, a single local Rust engine owns security containment, hash-chained activity/"what the AI saw" logging, persistent shadow-git checkpoints, modular verification checks, and signed agent hooks, while local CLI/hooks, GitHub PR CI (`action.yml`), and the 24-tool MCP server all plug into it.

### Positioning Discipline (Adopted from Round 2 External Critiques)

1. **No "nobody does this" claims:** Individual mechanisms (fake-green linters, stop-hook gates, shadow-git undo, MCP bridges) already exist or can be cloned quickly. Sell the **integrated, hardened workflow** — not artificial claims of exclusivity.
2. **Accurate completion-gate framing:** Stop hooks **send the agent back with real test, lint, and tamper errors (with capped retries)** — they are *not* an inescapable lock. Hooks must eventually allow stopping (default cap: `3` retries per session/diff) so agents never loop forever or burn unbounded tokens.
3. **GitHub Action PR tamper-verifier is a v1 pillar:** CI already re-runs tests, so re-running `pytest`/`cargo test` alone adds little on a PR. The PR-level value is catching **tampering with tests and CI themselves** — deleted/skipped tests, weakened assertions, edited CI workflows, lowered coverage gates, PR claims that contradict the diff, and out-of-scope edits. The PR Report-Card comment (`action.yml`) serves as the **v1 visible Report Card** without building a desktop UI first, covering cloud agents (Codex cloud, Copilot coding agent, Claude Code PRs), web-chat output, and GitHub-synced builders.
4. **MCP server is a hardened on-ramp, not half of a two-pillar pitch:** Free/built-in coding agent tiers reduce standalone demand for web-chat-to-local bridges. The 24-tool MCP server is already built and hardened, so we ship it as a clean on-ramp rather than over-pitching "both worlds."
5. **Adaptive symbolic rules are a differentiator, not a moat:** Deterministic, plain git-trackable rules where **tightening** may auto-apply (regression/walk-away aware with probation expiry) while **loosening** always requires explicit human approval (via anti-unification). Scheduled for v1.1/v2 once v1 installs validate demand.
6. **Agent-config integrity scanning (`hook scan`) is a supporting trust feature:** Minimal, visible, HMAC-SHA256-signed hooks with a no-hook fallback (`code-companion verify`) plus `hook scan` to flag unsigned or worm-style hooks across `.claude/**`, `.codex/**`, `.cursor/**`, and `.gemini/**` — kept as a small trust signal rather than drifting into a standalone security-scanner lane.

### Why It Stays Durable Through 2027–Mid-2028

- **Cross-vendor neutrality:** Single AI labs absorb single-vendor UX (e.g., native mobile approvals, per-agent rewind), but will not verify competing models or cloud PRs neutrally.
- **Local ownership:** Plain, diffable, git-trackable rules, local JSONL/HTML logs, and shadow-git checkpoints with zero telemetry and zero vendor lock-in.
- **Verification endures while pattern detectors age:** Independent re-execution and test/CI tamper detection stay relevant even as models improve; individual heuristic checks carry persistent **local hit counters** (`check_hits.json`) so zero-hit checks can be retired cleanly instead of guessing.

---

## 2. Target Audience & Sequencing

**Target geography:** **US / UK / EU** developers and small engineering teams (founder decision; no regional-pricing focus).

| Segment | Priority / Timing | Role in Strategy & Primary Needs |
|---|---|---|
| **Developers & small teams using Claude Code and Codex** (local CLI + cloud PRs) | **Primary — v1** | Confirmed stop-hook support (`Stop` hooks with capped retries), independent test/lint reruns, PR tamper-detection Action + Report Card comment, persistent shadow-git checkpoints, `doctor` self-test, and `hook scan` |
| **MCP clients & web-chat developers** (Claude Web, Grok, Cursor/Zed/VS Code, ChatGPT Developer Mode) | **On-ramp — v1** | Hardened 24-tool MCP bridge (`stdio` + Bearer-authenticated Streamable HTTP), tool-profile context slimming (`10` / `19` / `24`), Landlock command containment, and "what the AI saw" reports *(platform custom-MCP limits below must be verified live before public claims)* |
| **Cursor & Gemini CLI developers** | **v1.1** | Hook adapters added after Claude Code + Codex prove pull |
| **Non-technical small-business vibe-coders & Desktop/Tauri UI** | **Deferred (post-traction / Pro pre-sales)** | That audience mostly uses hosted builders (Lovable, Bolt, Replit) rather than local repos; GitHub-synced builders are already covered by `action.yml`. Build Desktop/Tauri UI only after organic OSS traction + Pro pre-sales |
| **Freelancers / agencies ("Prove" / Studio tier)** | **Deferred (v2 — pre-sell ≥10 seats first)** | Per-client isolated workspaces, branded "what left my machine" PDF/HTML reports, shareable links, and Agent Trace export *(demand signal from Round 1: surveys report ~41% of clients expect AI-use disclosure vs ~9% of freelancers disclosing; NDA clauses increasingly forbid leaking client code)* |
| **Passive Browser Extension** (click-driven apply-to-file + secret paste guard) | **Deferred (v2 — only on user pull)** | Must remain passive and click-driven (never autonomously driving volatile chat DOMs); differentiated solely by routing through the shared local core |

### Platform Custom-MCP Caveats (Verify Live Before Marketing Claims)

| Platform | Known State (Verify on Live Accounts) |
|---|---|
| **Claude (Web)** | Conflicting docs on whether Free plans allow 1 custom connector or none. |
| **ChatGPT (Web)** | Custom MCP requires Developer Mode, HTTPS, and paid/business tiers; OAuth metadata discovery issues reported on forums. |
| **Gemini (Web)** | Eligibility-gated (Gemini Spark); documented path uses text JSON without `structuredContent`. |
| **Grok (Web)** | `grok.com/connectors` custom flow has optional Client ID / Secret — lowest initial friction for live end-to-end validation. |

---

## 3. Why Rust (`rmcp` v3.16.0) & 5-Crate Architecture (`code-companion-rs/`)

### Why We Migrated From Python `FastMCP` to Rust `rmcp` v3.16.0

1. **Single zero-dependency native binary:** Eliminates Python `>=3.14` / `uv` / virtualenv friction for end users and GitHub Action runners alike.
2. **Sub-10 ms hook cold start:** Stop hooks (`code-companion hook run-stop`) start in ~2–5 ms vs ~150–350 ms for Python, keeping local agent loops responsive.
3. **Real polyglot `tree-sitter` AST:** `get_code_outline`, `replace_symbol`, syntax rollback, and read-only `get_diagnostics` run natively across Python, JavaScript, TypeScript, TSX, Rust, and Go without invoking external interpreters or compilers.
4. **Direct OS kernel security primitives:** `cc-core` invokes Linux Landlock syscalls directly inside `CommandExt::pre_exec` (async-signal-safe) alongside Unix `setpgid(0, 0)` + `killpg(..., SIGKILL)` process-group termination — impossible to enforce as cleanly or reliably from Python `subprocess`.
5. **Future embeddability:** If a Desktop/Tauri UI is justified post-validation, the same Rust crates embed directly without a sidecar Python runtime.

### Tradeoffs Absorbed Cleanly

- **Browser inspection & JS rendering:** Replaced Python `playwright` with direct Chrome DevTools Protocol (CDP) over `tokio-tungstenite` against auto-discovered Chromium/Playwright binaries, enabling strict `Fetch.enable` interception on every request/navigation (`file://`, metadata IPs, private LANs).
- **Web extraction:** Replaced `trafilatura` with `reqwest 0.13` (rustls, per-hop DNS-pinned via `resolve_to_addrs`) + `scraper` HTML/CSS extraction + optional headless Chromium `render_js=true` for SPAs.

### 5-Crate Workspace Map (`code-companion-rs/`)

| Crate / Artifact | Responsibility | Verified Tests |
|---|---|---|
| `crates/cc-core` | `WorkspacePolicy` (canonical symlink containment, deep protected dirs/files, `is_protected_secret_filename`), 3 command tiers (`BOUNDED_COMMANDS`, `TEST_RUNNER_COMMANDS`, `INTERPRETER_COMMANDS`), bare-name `resolve_trusted_command_binary`, `harden_git_argv`, `build_scrubbed_env`, fail-closed Linux `bwrap` `CleanRoomSession` (private network by default, decoy secret masking with `CC_CANARY_<24-hex>` tokens, `stdout`/`stderr`/workspace-write tripwire scanning, non-Linux fail-closed) + `PreparedLandlockSandbox`, secret detection/scrubbing (`contains_secret` / `scrub_secrets`), DNS-pinning egress/SSRF validator (`resolve_and_validate_outbound_request` -> `ValidatedOutboundTarget`), SHA-256 revocable `TokenManager` (`0o600`) | **28/28** (9 unit + 19 security) |
| `crates/cc-storage` | `.code-companion/` bootstrap (`*` `.gitignore`), append-only SHA-256 hash-chained `ActivityLedger` (`0o600`), `was_file_written_by_ai`, workspace digest snapshotting/diffing, HTML report renderer, persistent shadow-git `CheckpointManager` (`pre_restore_backup`, nested git repo preservation, `restore_single_file`) | **17/17** |
| `crates/cc-tools` | Shared protected-path filter & `safe_git_command`, polyglot `tree-sitter` AST engine & 3-stage micro-editor + `UndoHistory` (tracking modified & newly created files, clean-room-confined linter feedback), context tools, read-only-safe & fail-closed clean-room-confined `get_diagnostics_with_options` & `diagnose_test_failure_with_env` (trusted binaries + scrubbed env + decoy tripwire + process-group timeout kills), DNS-pinned DuckDuckGo search / `custom_fetch_page` (with real headless Chromium `render_js=true`) / deep research, CDP `inspect_browser_page` with ephemeral loopback static server (`403` on protected paths) & `Fetch.enable` confinement | **29/29** |
| `crates/cc-verify` | Hardened `git diff` collector (live working-tree diff vs `<base>`), `VerifierEngine` with 6 modular checks (`fake_green` with 1-for-1 assertion-weakening detection & isolated clean-room original-baseline-test execution using decoy templates instead of real secrets, fail-closed `bwrap` clean-room `independent_rerun` with `RunTestsMode::{Auto, Always, Never}`, structured `pytest`/`cargo test` failure details, decoy tripwire alerts & diff-aware new-lint-only `ruff`, `phantom_imports`, `new_dependencies`, `scope_creep`, `leftovers`) & persistent `check_hits.json` hit counters, Text/JSON/Markdown PR Report-Card formatter (with prominent deep-check banners & tripwire alert section), HMAC-SHA256-signed Claude Code & Codex `SessionStart` + `Stop` hook installer (`0o600` signing key), pre-agent commit baseline tracking, human approval manifest (`approved_test_changes.json`), capped-retry stop gate, `scan_agent_configs` rogue-hook scanner | **38/38** |
| `crates/cc-cli` | `code-companion` binary: `clap` CLI (`serve`, `doctor`, `token`, `checkpoint`, `verify [--run-tests-mode auto\|always\|never] [--allow-network]`, `hook {install,uninstall,session-start,run-stop [--allow-network],approve-tests,scan}`, `report`, `--allow-network`, `--unsafe-no-sandbox`, `ZED_WORKSPACE_ROOT` fallback), `rmcp` v3.16.0 MCP server (24 semantically annotated tools, `ToolProfile` 10/19/24 filtering, fail-closed `bwrap` clean room + decoy tripwire in `run_command`, baseline recording on attach, `stdio` + stateful Streamable HTTP with per-session workspace/undo isolation & Bearer/`X-Code-Companion-Token` auth middleware) | **27/27** (2 unit + 25 integration/remediation/Round-7/Round-8) |
| `action.yml` & `.github/workflows/code-companion-verify.yml` | Reusable GitHub Action defaulting `run-tests: 'auto'`, setting up `bubblewrap` + Ubuntu 24.04 AppArmor unprivileged userns on Linux, running `code-companion verify --format markdown --run-tests-mode ...` with injection-safe `env:` bindings, `set +e` exit capture, and idempotent `always()` PR Report-Card comment posting via `gh` / GitHub REST API | Validated YAML + automated E2E test |

### System Architecture Flow

```mermaid
flowchart LR
  subgraph Local["Local Developer Loop"]
    A["Claude Code / Codex<br/>(Signed Stop Hook)"] --> CLI["cc-cli (code-companion)"]
    M["MCP Clients / Web Chats<br/>(stdio or Auth HTTP :127.0.0.1)"] --> CLI
  end

  subgraph CI["PR / Cloud Agent Loop"]
    PR["GitHub Pull Request<br/>(action.yml)"] --> CLI
  end

  subgraph Core["Shared Rust Local Core"]
    CLI --> SEC["cc-core<br/>Policy, Landlock, Scrubbed Env,<br/>DNS-Pinned Egress, Tokens"]
    CLI --> STO["cc-storage<br/>Hash-Chained Activity Ledger,<br/>Shadow-Git Checkpoints"]
    CLI --> TLS["cc-tools<br/>tree-sitter Editor, Context,<br/>Diagnostics, Web & CDP Browser"]
    CLI --> VER["cc-verify<br/>6 Tamper/Verify Checks,<br/>Hit Counters, Capped Stop Gate"]
  end

  VER -->|"fails (retries left)"| A
  VER -->|"PR Report-Card Comment"| PR
  STO -->|"HTML Report & Undo"| CLI
```

---

## 4. Hardened Security Model & Invariants

Every invariant below is implemented in `code-companion-rs` and verified by automated tests + live adversarial penetration checks:

1. **Zero `shell=true` & 3 structural command tiers:** Commands are parsed via `shlex`, reject unquoted shell operators (`|`, `||`, `&&`, `;`, `>`, `>>`, `<`, `2>`, `&`), and split structurally:
   - **`BOUNDED_COMMANDS`** (`read-only`+): `ruff` (read-only checks only when `!can_write()`; subcommand scanned across leading flags like `ruff -q format`, blocking `clean`, `format` without `--check`/`--diff`, and `--fix*`), `ls`, `cat`, `echo`, and read-only `git` (`status`, `diff`, `log`, `show`, `rev-parse`, read-only `branch` rejecting `-Df`/positional creation, rejecting `--no-index`, and validating `<rev>:<path>` specs such as `HEAD:.env`).
   - **`TEST_RUNNER_COMMANDS`** (`edit-test` / `full` only — **explicitly classified as code-executing, never as safe non-executing bounded commands**): `pytest` (and `cargo test` via `diagnose_test_failure` / `verify --run-tests`), because test suites execute arbitrary project code, fixtures, `conftest.py`, and `build.rs`.
   - **`INTERPRETER_COMMANDS`** (`--allow-interpreters` or `--profile full`): `python`, `python3`, `node`, `npm`, `cargo`, mutating `git` (never allowed when `!can_write()`), `uv`.
2. **Trusted binary resolution outside workspace:** `argv[0]` must be a bare program name (no `/` or `\`, rejecting `./ls`, `bin/ls`, `/tmp/ls`), resolved via `resolve_trusted_command_binary` exclusively from absolute system/toolchain `PATH` / `~/.local/bin` / `~/.cargo/bin` directories whose canonical path and target lie strictly **outside** all workspace roots.
3. **Deep workspace & protected-path containment:** Component-by-component symlink canonicalization (including dangling symlinks) strictly inside `workspace_root` / explicit `--allow-root`. Unless `allow_protected = true`, blocks `.git`, `.code-companion`, `.claude`, `.codex`, `.cursor`, and `.gemini` themselves and at **any path depth** (e.g., `sub/.git/config`, `switch_workspace(".git")`), plus `.env`, `.env.*` (allowing `.env.{example,sample,template,dist}`), `*.pem`, `*.key`, `*.p12`, `*.pfx`, `id_rsa*`, `id_ed25519*`, `id_ecdsa*`, `.npmrc`, `.pypirc`, `.netrc`, `.git-credentials`, `credentials.json`, `*service-account*.json`, and `*client_secret*.json`. Enforced consistently across `cc-core` and `cc-tools` (`search_code`, `find_definition`, `list_project_files`, `view_file`, `get_code_outline`, `inspect_traceback`, and ephemeral browser static serving returning `403`).
4. **Hardened `git` execution everywhere:** All `git` invocations across `cc-core` (`harden_git_argv`), `cc-storage`, `cc-tools` (`safe_git_command`), and `cc-verify` prepend `-c core.fsmonitor=false -c core.hooksPath=/dev/null -c core.pager=cat -c protocol.file.allow=never` (plus `--no-ext-diff --no-textconv` on `diff`/`show`/`log`), with `.env_clear()`, `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`, and `GIT_TERMINAL_PROMPT=0` — neutralizing planted `core.fsmonitor` / `diff.external` hooks.
5. **Fail-closed Linux bubblewrap (`bwrap`) clean-room sandbox, decoy secret masking, exfiltration tripwire & private network (Round 8):**
   - `CleanRoomSession` (`crates/cc-core/src/cleanroom.rs`) confines **every** subprocess runner — MCP `run_command`, `cc-tools` diagnostics/editor linters, `verify`, and `hook run-stop` — inside isolated Linux user/mount/PID/IPC/UTS namespaces (`--die-with-parent --new-session`) plus `--unshare-net` by default (private loopback still works; host loopback ports and external internet are blocked unless `--allow-network` is explicitly passed).
   - Mounts only system runtime dirs, `--tmpfs /tmp`, read-only toolchain dirs (`~/.rustup`, `~/.cargo/{bin,registry,git}`, `~/.local/{bin,lib,share/uv}`, `~/.cache/{uv,ms-playwright}` — never `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.cargo/credentials*`, or `~/.config/code-companion`), workspace/extra roots, and keeps nested `.venv`/`venv` read-only. Masks `*/.git/hooks`, `*/.claude`, `*/.codex`, `*/.cursor`, `*/.gemini`, and `*/.code-companion` with `--tmpfs` (re-binding only the primary workspace's `sandbox_tmp`, `sandbox_home`, and optional `sandbox_cargo`).
   - **Decoy secrets & exfiltration tripwire:** Protected secret files at any depth (`.env*` key-only templates, JSON/PEM/plain decoys) and `*/.git/config` are read-only bind-mounted with random `CC_CANARY_<24-hex>` tokens staged outside the workspace (`0700` dir); `orig_verify_*` copies never receive real secret bytes. After subprocess exit (or timeout), `stdout`, `stderr`, and newly created/modified workspace files (via SHA-256 diff) are scanned for canary tokens; any hit emits a scrubbed `secret_exfiltration_tripwire` `Security Block` / `Critical` alert naming the masked source file, leak location, and nearest pytest/cargo test hint.
   - **Fail-closed by default:** When `bwrap` is unavailable/blocked (including non-Linux hosts or forced sandbox failure via `CODE_COMPANION_TEST_FORCE_CLEANROOM_FAIL=1` / `CODE_COMPANION_TEST_FORCE_LANDLOCK_FAIL=1`), execution refuses to run unsandboxed (`Security Block` / `sandbox_unavailable`) unless `--unsafe-no-sandbox` is explicitly passed. `PreparedLandlockSandbox` remains available in `cc-core` as defense-in-depth primitive.
   - **Honest trade-offs:** Tests requiring live external DBs/APIs fail under decoy masking/private network unless opted out (`--allow-network` / `--unsafe-no-sandbox`) or proxied; secrets hardcoded directly inside ordinary source files stay visible (only protected secret files, `*/.git/config`, and scrubbed env vars are masked); Ubuntu 24.04 restricts unprivileged user namespaces via AppArmor (`kernel.apparmor_restrict_unprivileged_userns=1`) and needs `sysctl -w kernel.apparmor_restrict_unprivileged_userns=0` or a local AppArmor profile (`action.yml` handles this conditionally on Linux); macOS/Windows clean-room backends are still pending (fail-closed today on non-Linux hosts).
   - `build_scrubbed_env` strips all secret/cloud/AI/DB env vars, isolates `HOME` & `TMPDIR`, preserves `RUSTUP_HOME`, symlinks only `bin`/`registry`/`git` into credential-free `CARGO_HOME`, and sets `CC=/usr/bin/gcc`, `CXX=/usr/bin/g++`, and `CARGO_TARGET_*_LINKER=/usr/bin/gcc`. Subprocesses spawn in their own Unix process group (`setpgid(0, 0)`) with `kill_on_drop(true)` and `libc::killpg(pid, SIGKILL)` on timeout (`CODE_COMPANION_COMMAND_TIMEOUT_SECS`, default `60s`).
6. **Read-only diagnostics never execute build scripts:** `get_diagnostics` passes `allow_build_exec = profile.can_run_tests()` to `get_diagnostics_with_options`, so `read-only` and `edit` profiles never run `cargo check` (`build.rs` / proc-macros) and instead use in-process `tree-sitter` syntax verification + isolated `ruff check --isolated --no-fix`.
7. **DNS-rebinding IP pinning & CDP `Fetch` browser confinement:**
   - `resolve_and_validate_outbound_request` validates scheme (`http`/`https`), rejects userinfo, blocks metadata hosts (`169.254.169.254`, `metadata.google.internal`, `*.internal`, `*.local`), private/LAN/link-local IPs, IPv4-mapped & deprecated IPv4-compatible IPv6, known exfil sinks (`webhook.site`, `requestbin.com`, `ngrok*`, `interact.sh`, `pastebin.com`, etc.), sensitive outbound headers (`Authorization`, `Cookie`, `Proxy-Authorization`, `X-Api-Key`), and secrets in raw/percent-decoded URLs or headers, returning `ValidatedOutboundTarget { url, resolved_addrs }`.
   - `web::fetch_url_checked` pins every redirect hop (`0..=5`, `Policy::none()`) via `reqwest::ClientBuilder::resolve_to_addrs`, preventing DNS rebinding.
   - `inspect_browser_page` allows localhost dev servers by default (`--no-browser-localhost` disables; web fetch tools block localhost by default unless `--allow-localhost`), blocks the MCP server's own bound HTTP port, passes `--host-resolver-rules` to Chromium, and enables CDP `Fetch.enable` before `Page.navigate` to confine `file://` to canonical non-protected workspace files and enforce the egress validator on every subresource. `custom_fetch_page(render_js=true)` rejects all `file://` requests (`AccessDenied`) and enforces CDP `Fetch` on every subresource.
8. **Safe undo & non-destructive shadow-git checkpoints:** `UndoHistory` tracks newly created files (`Option<String>`) so undoing `write_file` deletes only that new file. `undo_last_edit(Some(file))` checks `ActivityLedger::was_file_written_by_ai` and refuses to revert unedited human files; when falling back after restart, uses `restore_single_file` instead of a full-workspace restore. Full `restore_checkpoint` automatically records a `pre_restore_backup` checkpoint first and never deletes or overwrites nested git repositories (`vendor/lib/.git`).
9. **Per-session HTTP isolation, revocable tokens, secret scrubbing & hash-chained ledger:** Streamable HTTP defaults to `127.0.0.1`, serves unauthenticated `GET/HEAD /health` (`200`) and `/` -> `/mcp`, and requires SHA-256 hashed revocable Bearer / `X-Code-Companion-Token` auth (`0o600` store; `401` on missing/revoked unless `--unsafe-no-auth`). Stateful sessions isolate `active_root` and `UndoHistory` per `Mcp-Session-Id` while recording `<token_id>:<label>` as `client_id` in the append-only SHA-256 hash-chained `ActivityLedger` (`0o600`). Every MCP tool text output passes through `scrub_secrets`, and `code-companion report --strict` exits non-zero if tampering is detected.
10. **Tamper-resistant stop gate, original-baseline-test verification, `auto` PR test mode & diff-aware linting (Rounds 7–8):**
    - `hook install` signs both `SessionStart` (`hook session-start`) and `Stop` (`hook run-stop`) hooks and records the pre-agent git baseline commit (also recorded automatically when `CodeCompanionServer` attaches to a workspace). `collect_git_diff` diffs `<base>` directly against the live working tree so committed cheats cannot erase the diff; baselines advance strictly on `AllowClean` (never on `SendBack` or `AllowRetryCapReached`).
    - When existing test files are modified/deleted/renamed and tests are run, `cc-verify` restores the baseline test files into an isolated copy under `.code-companion/sandbox_tmp/` (never copying real secret bytes) and runs `pytest`/`cargo test` against the agent's new code inside the fail-closed `bwrap` clean room (with read-only venv mounts, private network, decoy secrets, and tripwire), catching weakened assertions and tolerance widening (`original_tests_failed`) while allowing legitimate new passing tests (`test_file_modified_review` warning). *(Honest limit: brand-new weak tests have no baseline to re-run against.)* Static `fake_green` also flags 1-for-1 replacement of equality/relational/exception assertions with weak existence/truthiness checks. Intentional test-spec edits require interactive human confirmation via `code-companion hook approve-tests` (rejects non-TTY stdin so agents cannot self-approve).
    - **`run-tests: auto` Action default & prominent banners:** `action.yml` defaults `run-tests` to `'auto'` (passing `--run-tests-mode auto|always|never`, also accepting `true`/`false` aliases). `auto` skips reruns when no tests/test-config files changed (showing an `auto` info banner), and scopes `pytest` solely to affected test files when only Python test files changed (catching tolerance-widening cheats fast without double-running unrelated suites). `verify --format markdown` / `text` with `run-tests=false` / `never` emits a prominent `SKIPPED` warning banner so weak-check-only PR reports are never mistaken for clean-room test runs.
    - `pytest` (`-q --tb=short --no-header --color=no`) and `cargo test --color never` emit structured failing test names, `file:line`, and assertion/panic details; `ruff` (`--isolated --no-fix --no-cache --output-format=json`) checks only modified/added Python files and filters against baseline diagnostic multisets + diff hunk lines so pre-existing lint debt never blocks clean work while newly introduced lint errors block immediately (`new_lint_error`).

---

## 5. Built & Verified Today vs. Remaining Roadmap

### Already Built & Verified in `code-companion-rs/` (`139/139` Tests, `0` `clippy -D warnings`)

> **Install separation note:** The compiled dev binary lives at `code-companion-rs/target/release/code-companion`. `~/.local/bin/code-companion` is installed separately and must be explicitly promoted with `install -m 755 code-companion-rs/target/release/code-companion ~/.local/bin/code-companion` when you want global CLI/Zed installs to pick up a new build.

| Subsystem | Implemented Capabilities |
|---|---|
| **MCP Server (`serve` / default)** | All **24** semantically annotated MCP tools (`switch_workspace`, `get_current_workspace`, `list_project_files`, `view_file`, `get_code_outline`, `search_code`, `replace_content`, `replace_lines`, `replace_symbol`, `write_file`, `get_diagnostics`, `diagnose_test_failure`, `inspect_traceback`, `run_command`, `run_safe_command`, `undo_last_edit`, `find_definition`, `get_git_diff`, `get_workspace_summary`, `web_search`, `fetch_web_page`, `deep_research`, `custom_fetch_page`, `inspect_browser_page`); `ToolProfile` filtering (`minimal` = 10, `coding` = 19, `full` = 24); `PermissionProfile` (`read-only`, `edit`, `edit-test`, `full`); fail-closed `bwrap` clean room + decoy secret tripwire (`--allow-network`, `--unsafe-no-sandbox` opt-outs); `ZED_WORKSPACE_ROOT` fallback; baseline commit recording on attach; `stdio` (stderr-only logs) and Streamable HTTP (`127.0.0.1` default, Bearer auth, per-session isolation) |
| **CLI Utilities** | `doctor [--root]` (includes `clean-room` `bwrap` + `landlock` probes), `token {create, list, revoke}`, `checkpoint {create, list, diff, restore}`, `verify [--base] [--pr-body] [--run-tests] [--run-tests-mode auto\|always\|never] [--allow-network] [--scope] [--format text\|json\|markdown] [--unsafe-no-sandbox]`, `hook {install, uninstall, session-start [--session-id], run-stop [--base] [--no-run-tests] [--allow-network] [--session-id] [--unsafe-no-sandbox], approve-tests [--base], scan}`, `report [--strict]` |
| **Verification Engine (`cc-verify`)** | 6 modular checks (`fake_green` incl. 1-for-1 weakening & isolated clean-room original-baseline-test verification, fail-closed `bwrap` `independent_rerun` with `RunTestsMode::{Auto, Always, Never}`, decoy tripwire alerts, structured `pytest`/`cargo test` failures & new-lint-only `ruff`, `phantom_imports`, `new_dependencies`, `scope_creep`, `leftovers`) with persistent `check_hits.json` hit counters & retirable-check detection; Text/JSON/Markdown PR Report-Card formatter with prominent `SKIPPED`/`auto`/`RAN` banners & tripwire alert section; HMAC-SHA256-signed Claude Code & Codex `SessionStart` + `Stop` hooks; pre-agent baseline commit tracking; TTY-only human `approve-tests` manifest; capped-retry stop gate with session-ID / diff-change / 30s reset & effort-saved tracking; `hook scan` agent-config integrity scanner |
| **GitHub Action (`action.yml`)** | Reusable composite Action defaulting `run-tests: 'auto'`, conditional Linux `bubblewrap` + Ubuntu 24.04 AppArmor userns setup step, sample workflow (`.github/workflows/code-companion-verify.yml`), injection-safe `env:` bindings, `set +e` exit handling, and idempotent `always()` PR Report-Card comment posting |
| **Storage (`cc-storage`)** | `.code-companion/` auto-gitignored state dir, SHA-256 hash-chained `ActivityLedger` ("what the AI saw" + before/after write hashes + shell digest diffing + HTML report), persistent shadow-git `CheckpointManager` (with `pre_restore_backup`, single-file restore, and nested git preservation) |
| **Polyglot AST, Web & Browser (`cc-tools`)** | `tree-sitter` outlines/symbols/syntax-rollback for Python, JS, TS, TSX, Rust, Go + Markdown; 3-stage fuzzy micro-editor with clean-room-confined linter feedback; clean-room-confined trusted-binary diagnostics with decoy tripwire; DNS-pinned DuckDuckGo search, extraction, deep research, and headless Chromium `custom_fetch_page(render_js=true)`; CDP `inspect_browser_page` with ephemeral loopback server and `Fetch.enable` confinement |
| **Security Core (`cc-core`)** | Fail-closed Linux `bwrap` `CleanRoomSession` (private network, decoy masking with `CC_CANARY_<24-hex>` tokens, `stdout`/`stderr`/workspace-write tripwire, non-Linux fail-closed) + `PreparedLandlockSandbox`, scrubbed subprocess env (with Rust/Cargo support), trusted binary resolution, hardened `git`, DNS-pinning egress validator, secret detection/redaction, revocable tokens |

### Remaining Before Public Open-Source v0.2 / v1 Release

1. **Cross-platform release binaries & packaging:** CI release workflow building prebuilt binaries for Linux (`x86_64`/`aarch64`), macOS (`arm64`/`x86_64`), and Windows (`x86_64`), with clear docs on non-Linux OS sandbox fallbacks (Landlock is Linux-specific; document macOS/Windows containment scope honestly) so `action.yml` downloads prebuilt release binaries cleanly instead of compiling from source.
2. **Live dogfooding on real external platforms:** End-to-end tests on real Claude Code CLI, Codex CLI, a real GitHub PR running `action.yml`, and live free/paid web accounts (Grok first, then Claude Web / ChatGPT Developer Mode) before making public compatibility claims.
3. **"Saves" / effort-saved summary & optional `AGENTS.md` handoff writer:** Surface cumulative effort-saved metrics across ledger + stop-gate state (`code-companion report` / CLI summary) and add a minimal, opt-in `AGENTS.md` handoff writer if dogfooding confirms demand.
4. **Pre-launch verification & self-audit post:** Verify live status of competitor tools and primary hook-worm sources before publishing the honest founder self-audit write-up + sample PR Report-Card comment.

### Deferred Until Validated (v1.1 / v2)

- **Adaptive symbolic rules engine (v1.1/v2 differentiator):** Must ship with all 4 mandatory safety design fixes from Round 0: (1) sane non-empty day-one defaults (avoid empty-start rubber-stamp fatigue), (2) TDD regression / walk-away-aware auto-tightening trigger (don't misfire during normal red-green TDD loops), (3) probation rule expiry / lift mechanism so flaky tests don't permanently lock down repos, and (4) dual `UNTRUSTED_IN` + `EGRESS` inspection (already foundationally enforced in `cc-core`).
- **Cursor & Gemini CLI hook adapters (v1.1):** Add once Claude Code + Codex prove organic pull.
- **Paid tier surface (GitHub Action/App team tier vs. local Pro cockpit):** Test willingness to pay via pre-sales before writing closed-source UI.
- **Desktop / Tauri UI, non-technical plain-English mode & zero-test smoke checks:** Build only after open-source traction + Pro pre-sales prove demand.
- **Studio / "Prove" tier (branded client PDF, shareable verification links, Agent Trace export):** Build only after ≥10 founding pre-sales.
- **Passive Browser Extension:** Only on explicit user pull.

---

## 6. Competitive Landscape, Provisional Packaging & Payments (No Stripe)

### Competitive Landscape

> **Verification notice:** Rows marked *(verify live)* came from secondhand web summaries or external critiques in Rounds 0–2 and **must be verified on live sites/repos before naming publicly**.

| Category | Tools / Pricing Observed | Strategic Implication |
|---|---|---|
| **Cross-agent hooks & policy/audit** | **Gryph** (SafeDep, Apache-2.0 — Claude Code, Cursor, Codex, Gemini CLI, Windsurf, OpenCode hooks + YAML policies + SQLite log), **Control Zero** (enterprise) | Guard + Record alone is crowded; don't compete head-on in enterprise multi-agent governance |
| **Fake-green / reward-hacking & stop-gate CLIs** | `fakegreen` (MIT), `proof-of-work`, `goodhart`, `tamperguard`, `slopgate`, `honest-tests`; Review 1 also cited `doneguard`, `done-gate`, `evidence-gate`, `verify-gate`, `agent-guard`, `proof-of-done` *(verify live)* | Free OSS exists; bundle checks + stop-gate into the unified engine + PR verifier rather than claiming exclusivity |
| **Cross-tool undo / rewind** | Native Claude Code checkpoints (miss shell changes), GitButler hooks; Review 1 also cited `shimlabs/undo`, `stepback`, `restory`, `RunLedger` *(verify live)* | Table-stakes integrated convenience, not a standalone moat |
| **MCP bridges & tunnels** | **Desktop Commander** (local OSS; remote relay free 10K calls/mo, Pro `$20/mo`), **TunnelGPT** (`$9.97` one-time), **OpenAI Secure MCP Tunnel** (`openai/tunnel-client`), **ngrok free** (1 permanent dev domain) | Relay/bridge is commoditizing — keep as free on-ramp, never the paid hook |
| **PR / code review & vibe-code scanners** | **CodeRabbit** (`$30/mo`), **VibeEval** (`$19/mo`), **CheckVibe** (`€24/mo`), **Vibe App Scanner** (`$9–$19` one-time), **ChatShield Pro** (`$19` one-time), **Socket** (npm supply chain) | Teams already pay `$20–$30/mo` for PR tools; local-only tools anchor at `$0` or `$9–$19` one-time. Integrate Socket later rather than rebuilding npm malware detection |
| **AI attribution & AST tools** | **Git AI + Agent Trace spec** (Cursor, Cognition, Cloudflare, Vercel, Google Jules), `Serena`, `jCodeMunch`, `tree-sitter-mcp`, `Code Pathfinder` | Export Agent Trace rather than rebuilding an editor AI-blame extension |
| **Remote / hosted agent boxes** | Claude Code Remote Control (native mobile approvals), Codex mobile, **CloudCLI** (`€7/mo` 1 env, `€20/mo` 5 envs) | Mobile approvals absorbed by labs; hosted cloud boxes carry abuse/compute cost (excluded from Free tier and v1) |

### Provisional Packaging & Monetization Thesis

**Key pricing insight from Round 2:** All local CLI/gate/undo comparables anchor at **`$0`**, whereas teams already pay **`$20–$30/mo`** for PR-level tools (e.g., CodeRabbit at `$30/mo`). Therefore the **GitHub Action / team PR surface** (org-wide tamper detection, shared repo rule packs, PR trend digests, compliance exports) is the strongest primary candidate for paid Pro budget — validated via pre-sales before building closed-source desktop UI.

**Structure:** *Open-source local engine (`code-companion-rs`), paid team/hosted or cockpit layer.* Cloud sandboxes are **explicitly excluded from the Free tier**, and rewarded ads are **ruled out** as a funding foundation.

| | **Free (Open Source)** | **Pro — `$10/mo · $96/yr`** *(provisional)* | **Studio — `$20/mo · $192/yr`** *(pre-sell ≥10 seats first)* |
|---|---|---|---|
| **Promise** | Hardened local engine + basic verification & PR checks | Full tamper-detection & multi-tool team/workflow cockpit | Client-ready proof & isolated workspaces for freelancers/agencies |
| **Included** | `code-companion` binary (24 MCP tools, Landlock, shadow-git checkpoints, hash-chained ledger/HTML report, signed Claude/Codex hooks, basic `verify` & OSS `action.yml`) | Full team PR Action / org policy packs, weekly "saves" digest, unlimited workspaces/history, adaptive rules UI / local cockpit *(once validated)* | Per-client NDA rule packs, branded "what left my machine" PDF/HTML reports, shareable verification links, Agent Trace export, priority support |

**Provisional conversion mechanics:** 14-day reverse trial (no card required); first 50 annual subscribers get 40% off for life; annual plans pushed to minimize fixed payment fees; target ~100 paying subscribers (~`$1.3K–$2.0K` MRR gross).

### Payments & Business Setup (**No Stripe**)

| Provider | Stripe-based? | Terms & Operational Notes |
|---|---|---|
| **Paddle** *(primary)* | **No** | Merchant of Record (handles global VAT/sales tax); reported to accept Indian sole proprietors *(verify live)*; ~5% + `$0.50`/txn (`$0.50` is 10% of `$10/mo` but `<1%` of `$96/yr`, so emphasize annual plans); monthly payouts via bank/Payoneer (`$100` min); requires live site with pricing, ToS, privacy, refund policy |
| **Dodo Payments** *(backup)* | **No** | Merchant of Record; ~4% + `$0.40` base + 1.5% intl + 0.5% subscription (~6% + `$0.40` effective); twice-monthly payouts (`$50` min) |
| Polar, Lemon Squeezy | **Yes** | **Excluded** (Stripe dependency) |

- Consult an Indian CA on GST for software exports, LUT filing, and FIRC documentation before taking paid revenue.
- Maintain **zero telemetry** in the local engine; measure conversion strictly from server-side account/billing events.

### Zero-Budget Distribution (US / UK / EU Focus)

- **Flagship launch content:** Honest founder **self-audit write-up** on `dev.to`, Hacker News (Show HN), and Reddit (`r/ClaudeAI`, `r/ChatGPTCoding`, `r/webdev`, `r/LocalLLaMA`) — zero jargon (`MCP`, `taint lattice`, `Rule-of-Two`) in the headline — showing the real security holes found in `zed-companion`, how the Rust rewrite + red-team audit fixed them, and a live sample PR Report-Card comment.
- **Timing from India for US/EU:** Product Hunt launches at 12:01 AM PT (**1:31 PM IST**; stay active until ~2 AM IST); Show HN / Reddit posts at **7–9 PM IST**.
- **Directories & steady growth:** Official MCP Registry, Smithery, Glama, PulseMCP, `mcp.so`, `awesome-mcp-servers`, GitHub Marketplace (for `action.yml`), build-in-public updates with shareable "saves" cards. Realistic expectation: mid-rank PH yields ~0–5 paid (top-5 ~5–20); reaching ~100 paid takes ~4–9 months of sustained technical content and staged surface launches.

---

## 7. Validation-First Sequence, Re-Plan Tripwires & Open Decisions

### Validation-First Sequence (No Speculative Week Schedule)

Advance to each stage only after the previous stage proves out:

1. **Harden & Polish Engine *(Complete — Rounds 3–8)*:** Git-tracked Rust 5-crate engine (`139/139` tests, `0` `clippy -D warnings`, debug + release binaries), fail-closed Linux `bwrap` clean room (private network, decoy secrets + tripwire across `stdout`/`stderr`/workspace writes) + Landlock primitive, DNS pinning, shadow-git checkpoints, signed Claude/Codex `SessionStart` + `Stop` hooks with baseline tracking, original-baseline-test verification + TTY-only `approve-tests`, diff-aware new-lint-only `ruff`, `ZED_WORKSPACE_ROOT` fallback, and `action.yml` defaulting `run-tests: 'auto'` with Ubuntu 24.04 AppArmor setup and prominent PR banners.
2. **Release Engineering & Live Dogfooding *(Next)*:** Build cross-platform release binaries + macOS/Windows sandbox backends (today non-Linux fails closed unless `--unsafe-no-sandbox`), wire binary download in `action.yml`, and dogfood live on real Claude Code, Codex, GitHub PRs, and Grok/Claude Web.
3. **Open-Source Launch & Self-Audit Post:** Publish `code-companion-rs` + GitHub Marketplace Action + honest founder self-audit write-up with a sample PR Report-Card comment.
4. **Measure Real Pull:** Track organic GitHub stars, binary installs, active GitHub Action PR runs, and inbound user pain points.
5. **Pre-Sell Pro:** Validate real willingness to pay (paid PR Action/team features vs. local Pro cockpit) before writing closed-source UI.
6. **Expand Surfaces Only on Pull:** Build Desktop/Tauri UI, Cursor/Gemini CLI hook adapters, Studio/"Prove", or passive Browser Extension only where validated demand exists.

### Re-Plan Tripwires (All 12 Observable Signals)

| # | Observable Tripwire | Planned Response |
|---|---|---|
| 1 | A major lab ships a native completion gate with browser verification | Double down on cross-vendor neutrality + GitHub PR tamper verification across mixed-agent teams |
| 2 | GitHub or a major lab offers multi-vendor PR tamper verification | Evaluate narrowing to local-first NDA/audit workflows or pivoting positioning |
| 3 | Managed-hooks-only becomes a common default enterprise policy | Rely on no-hook fallback (`code-companion verify` CLI + GitHub Action PR verifier) |
| 4 | Two agent hook format/API changes in a single quarter break adapters | Pause adding new hook adapters; invest in post-session CLI/Action verification |
| 5 | The open-source free tier gets no organic installs after launch | Re-examine core positioning and distribution before investing further engineering time |
| 6 | Non-technical zero-test verification proves unreliable (if pursued later) | Keep focus strictly on developers & engineering teams |
| 7 | Gryph or a lab ships automatic session verification + completion gate | Lean harder on PR tamper detection + integrated Rust zero-dep ergonomics |
| 8 | Agent hook APIs permanently block stop-gating | Fall back to post-session report card + persistent undo + PR Action |
| 9 | Paddle rejects Indian sole-proprietor application | Switch immediately to Dodo Payments |
| 10 | `< 10` Studio pre-sales within 60 days of pre-sale launch | Fold client report into Pro instead of maintaining a separate Studio tier |
| 11 | Beta users ignore the stop gate / PR report card | Re-evaluate the core "Verify" thesis before adding any new surfaces |
| 12 | Solo maintenance overload across surfaces | Hard cap: max 3 active surfaces through 2027 (Rust engine/CLI/MCP/hooks, GitHub Action, and at most one UI/hosted layer if revenue-backed) |

### Open Founder Decisions

1. **Primary paid surface for Pro:** Paid GitHub Action / Team PR workflow (strongest observed `$20–$30/mo` market anchor) vs. local Pro cockpit/desktop app?
2. **Gate & checks free-vs-paid boundary:** Keep the full local CLI/hook gate 100% open-source/free for adoption and monetize team PR features, or gate advanced checks?
3. **Default stop-gate retry cap:** Keep `--max-retries 3` default or tune after live Claude Code / Codex dogfooding?
4. **Cursor & Gemini CLI timing:** Keep deferred to v1.1 until Claude Code + Codex prove pull, or add immediately after release?
5. **Live verification before public launch:** Verify live status of Paddle for Indian sole proprietors, Claude Free / ChatGPT / Grok MCP limits, named competitor tools (`Gryph`, `Desktop Commander`, `doneguard`, `shimlabs/undo`, etc.), and primary hook-worm sources before citing any of them publicly.
