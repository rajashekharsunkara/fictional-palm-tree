# Code Companion — Living Project Record (Rounds 0–15)

> **Purpose:** Complete chronological engineering, product-decision, red-team audit, and verification record for Code Companion.  
> **Companion Plan:** [`PRODUCT_PLAN.md`](./PRODUCT_PLAN.md) is the single authoritative Plan of Record.  
> **Mandatory Recording Protocol:** At the end of every future working round (Round 7+), append a dated entry using the [Appendix template](#appendix--standard-template-for-round-7) and update [`PRODUCT_PLAN.md`](./PRODUCT_PLAN.md) whenever scope, architecture, security invariants, or roadmap change. Never overwrite or delete prior rounds.

---

## Test & Quality Progression Summary

| Round | Date | Codebase | Tests | Lint / Static Hygiene | Headline Milestone |
|---|---|---|---|---|---|
| **Round 0** | 2026-12-21 | Python `./zed-companion/` (`FastMCP` 4.1) | `36/36` Python tests | 7 verified security holes (`shell=True`, `0.0.0.0` unauth HTTP, `ALLOW_ALL_COMMANDS=True`, etc.) | Origin chat consolidated; baseline codebase audited |
| **Round 1** | 2026-12-21 | Docs only (`PRODUCT_PLAN.md` v1) | — | — | Pivoted thesis to Verify + Recover ("Done means done"); locked No-Stripe (Paddle/Dodo) & US/UK/EU focus |
| **Round 2** | 2026-12-22 | Docs only (`PRODUCT_PLAN_REVISION.md`) | — | — | Absorbed 2 external critiques: elevated GitHub Action PR tamper-verifier to v1, deferred Desktop UI, accurate capped-retry framing |
| **Round 3** | 2026-12-22 | Rust `./code-companion-rs/` (`rmcp` v3.16.0) | **`68/68`** Rust tests | 0 compiler warnings; `clippy` not yet installed; 6 verifier polish notes surfaced | Full 5-crate Rust rewrite built & verified end-to-end by 6-worker + monitor swarm |
| **Round 4** | 2026-12-22 | Rust `./code-companion-rs/` + docs | **`90/90`** Rust tests | 0 compiler warnings; `/tmp` cleaned (`2.7 GB` → `364K`); disk-backed `target/` | Closed all **16** external red-team bugs (`P1`–`P13` + Static `#11`–`#16`), added Linux Landlock & `TEST_RUNNER_COMMANDS` |
| **Round 5** | 2026-12-22 | Rust `./code-companion-rs/` | **`94/94`** Rust tests | **`0` warnings under `cargo clippy --workspace --all-targets -- -D warnings`** (`clippy 0.1.94`) | Closed all remaining Round 3 polish items: DNS-rebinding IP pinning (`resolve_to_addrs`), headless Chromium `custom_fetch_page(render_js=true)`, workspace-wide clippy |
| **Round 6** | 2026-12-22 | Docs (`PRODUCT_PLAN.md`, `PROJECT_RECORD.md`, `code-companion-rs/README.md`) | `94/94` unchanged | Zero stale doc links; superseded `PROJECT_DETAILS.md` & `PRODUCT_PLAN_REVISION.md` removed | Consolidated 3 drifting planning docs into 1 Plan of Record + 1 Living Record; closed migration swarm |
| **Round 7** | 2026-12-22 | Rust `./code-companion-rs/` + root `.git` + docs | **`119/119`** Rust tests | **`0` warnings under `cargo clippy --workspace --all-targets -- -D warnings`**; debug + release binaries built | Initialized root git repo; closed all 6 adversarial review findings (5 reproduced stop-gate bypasses + fail-open Landlock) via failing-tests-first workflow |
| **Round 8** | 2026-12-22 | Rust `./code-companion-rs/` + `action.yml` + docs | **`139/139`** Rust tests | **`0` warnings under `cargo clippy --workspace --all-targets -- -D warnings`**; debug + release binaries built | Closed Round 2 security review's 2 new gaps: fail-closed `bwrap` clean room (private network + decoy secret masking + exfiltration tripwire) and `run-tests: auto` Action default with prominent PR banners |
| **Round 9** | 2026-12-23 | Rust `./code-companion-rs/` | **`140/140`** Rust tests | **`0` warnings under `cargo clippy --workspace --all-targets -- -D warnings`**; release promoted | Persisted `switch_workspace`/undo per HTTP token `client_id` for stateless `claude.ai` reconnects, validated `cwd.is_dir()`, masked protected files inside `--allow-root` |
| **Round 10** | 2026-12-23 | Rust `./code-companion-rs/` + docs | **`148/148`** Rust tests | **`0` warnings under `cargo clippy --workspace --all-targets -- -D warnings`**; release promoted | Added OAuth 2.1 + PKCE (`S256`) + Client ID/Secret auth server & RFC 8414/9728 discovery for Gemini MCP connector (static Bearer auth preserved) |
| **Round 11** | 2026-12-23 | Rust `./code-companion-rs/` + `action.yml` + `release.yml` + docs | **`168/168`** Rust tests + **`61/61`** live agent QA | **`0` warnings under `cargo clippy --workspace --all-targets -- -D warnings`**; release promoted (`d6061bb8...`) | Universal chatbot MCP/OAuth parity (RFC 9207/OIDC/7591/8252/8707/CORS/`Origin`/`Accept`), multi-OS & multi-distro Linux portability + `PRODUCT_PLAN.md` §4.1, and all live agent-user QA fixes |
| **Round 12** | 2026-12-24 | Rust `./code-companion-rs/` + host `pytest` + docs | **`189/189`** Rust tests | **`0` warnings under `cargo clippy --workspace --all-targets -- -D warnings`**; release promoted (`e712cdb4...`) | Fixed live connector review bugs: fuzzy symbol guard, Python indent & JSON rollback, `replace_symbol` disambiguation/indent, `cargo`/`npm`/`go test` runners, timeouts, subfolder git, browser exfil guard (`--allow-browser-external`), screenshot undo, MD/news/research polish, and host `pytest 9.2.0` via `uv tool` |
| **Round 13** | 2026-12-24 | Rust `cc-core` + docs | **`192/192`** Rust tests | **`0` warnings under `cargo clippy --workspace --all-targets -- -D warnings`**; release promoted (`825b175e...`) | Fixed JSON/quoted/camelCase/escaped-JSON secret scrubbing + pytest-elided secret fragments (`AKI...FGHIJKLMNOP`, `AKIAABCDEFGH...`); verified & documented pre-existing-only `bwrap` decoy masking (`credentials.json` RO decoy test) |
| **Round 14** | 2026-12-24 | Rust + CI/OSS + Launch docs | **`198/198`** Rust tests | **`0` warnings under `cargo clippy --workspace --all-targets -- -D warnings`**; release promoted (`6e23ede1...`) | Progressed v0.2 roadmap: `stats` Saves summary + `handoff` managed-marker `AGENTS.md` writer, cross-OS `null_device_path`/trusted `git`/Windows hook quoting, `Cross.toml`/`ci.yml`/`action.yml` SHA-256 binary download/`LICENSE`/`CONTRIBUTING`/`CHANGELOG`, real `sample-pr-report-card.md` & `self-audit-launch.md` |
| **Round 15** | 2026-12-24 | Rust + installers + fact-checked docs | **`212/212`** Rust tests | **`0` warnings under `cargo clippy --workspace --all-targets -- -D warnings`**; release promoted (`52d93454...`) | Live fact-checked competitors/Paddle/Dodo/tiers/2026 hook worms, implemented public CIMD (`client_id_metadata_document_supported: true`), added `debug_print` & `claim_vs_diff_ci`, macOS Seatbelt SBPL builder, `service print`, `install.{sh,ps1}`, and `doctor` checkpoint cap parity (`29`) |

---

## Round 0 (`2026-12-21`) — Origin Chat Consolidation & Python `zed-companion` Baseline Audit

### Context, Founder Constraints & Original Four Dots
- **Founder constraints:** Solo CS engineer, `$0` budget, laptop + internet connection; origin backstory was building `zed-companion` to avoid a `$20/mo` AI subscription (recognized as strong credibility/distribution, **not** the paying buyer profile, since `$20/mo` subscriptions buy inference tokens rather than tooling).
- **Target traction discussed:** ~100 paying subscribers (`~$2K MRR` at `$20/mo`, or `~$1.3K MRR` at 70/30 Pro/Studio), growing toward ~1,000 users over several months. *(Noted market reality from discussion: median revenue-reporting startups earn `~$145 MRR` and ~1 in 4 reach `$1K MRR`.)*
- **Four original dots connected into "One local core, several doors":** cross-vendor neutrality across competing models/web chats, local ownership of plain/git-trackable logs & rules, per-client workspace isolation, and cross-surface consistency (MCP, CLI, hooks, optional extensions).
- **Archived gap note:** The original `idea_chat.txt` transcript contained **5 collapsed `Pasted text` blocks** from an earlier assistant (deeper audit notes on `browser.py`/`extractor.py`/`context.py`/`search.py` + Z3/Cedar/Landlock/Firecracker 30-day sketch; ~150-line Rule-of-Two state machine + hosted relay self-correction; anti-unification / auto-tighten / click-to-loosen rule-engine design; a runnable Python prototype script tested on `src/db/migrations/**` with 3 caveats; and a pivot pitch referencing `nono`, Claude Code Remote Control, CodeRabbit, and PH conversion rates). Those collapsed blocks were not expanded in the source transcript.

### Verified Baseline Codebase Inventory (`./zed-companion/` Copy)
Clean standalone copy of `/home/rajashekharsunkara/mcp-servers/zed-companion` (excluding `.venv`, `.git`, `__pycache__`, `.pytest_cache`, `.ruff_cache`; original untouched).
- **Metadata:** `code-companion` `v0.1.0`, Python `>=3.14` (`.python-version: 3.14`), `uv_build>=0.13.1,<0.14.0`, CLI scripts `code-companion` & `zed-companion` → `code_companion:main`.
- **Runtime deps:** `fastmcp>=4.1.0`, `playwright>=1.64.1`, `trafilatura>=2.3.1`, `beautifulsoup4>=4.15.0`, `ddgs>=9.16.1`, `duckduckgo-search>=8.1.1`; dev dep: `pytest>=9.1.1`.
- **Automated baseline tests:** **36 tests** passing across 3 files (`README.md:96` still stated an outdated "20-test" count).

| File (18 total in `./zed-companion/`) | Lines | Responsibility |
|---|---|---|
| `server.py` | 8 | Thin entrypoint delegating to `code_companion:main` |
| `pyproject.toml` | 30 | Package metadata, dependencies, CLI scripts, `uv_build` |
| `.python-version` | 1 | Pins Python `3.14` |
| `README.md` | 100 | Feature overview, ngrok HTTP setup guide, stdio JSON snippet, CLI options |
| `uv.lock` | — | Locked dependency graph |
| `src/code_companion/__init__.py` | 67 | CLI parsing (`--transport`, `--root`, `--host`, `--port`) & FastMCP startup |
| `src/code_companion/config.py` | 110 | Workspace root resolution, `ALLOWED_COMMANDS`, `FORBIDDEN_ARG_PATTERNS`, `ALLOW_ALL_COMMANDS`, `resolve_safe_path()` |
| `src/code_companion/server.py` | 495 | FastMCP server, SVG icon, HTTP routes, `ToolAnnotations`, all 24 MCP tool registrations |
| `src/code_companion/editor.py` | 343 | 3-stage micro-edits, `write_file`, in-memory undo (max 20/file), `ast.parse` guardrail, Ruff feedback |
| `src/code_companion/context.py` | 432 | `view_file` (150-line cap), outlines, regex `search_code`, `list_project_files`, `find_definition`, `get_git_diff`, `get_workspace_summary` |
| `src/code_companion/diagnostics.py` | 232 | Ruff JSON diagnostics (`get_diagnostics`), `pytest` extractor (`diagnose_test_failure`), traceback locator (`inspect_traceback`) |
| `src/code_companion/browser.py` | 490 | Headless Chromium inspection (`inspect_browser_page`), ephemeral loopback HTTP server, screenshots |
| `src/code_companion/extractor.py` | 260 | `trafilatura` extraction (`extract_page_content`) & `custom_fetch_page` |
| `src/code_companion/search.py` | 92 | DuckDuckGo text & news search (`ddgs` / `duckduckgo_search`) |
| `src/code_companion/research.py` | 133 | Multi-subquery concurrent deep research with domain diversity cap & citations |
| `tests/test_companion.py` | 340 | 21 tests for sandbox, context, editing, syntax rollback, diagnostics, undo, workspace switching, `run_command` |
| `tests/test_research.py` | 167 | 9 tests for search, extraction, subqueries, deep research, `custom_fetch_page`, tool registration |
| `tests/test_browser.py` | 216 | 6 tests for browser target resolution, viewport, Chromium console/click/eval, ephemeral HTTP + screenshot, annotations |

### Baseline 24 MCP Tools, HTTP Routes & 5 Verified Disk Write Sites
- **HTTP routes (`server.py:84-95`):** `GET/HEAD /` → redirect to `/mcp`; `GET/HEAD /mcp` → `{"status": "ok", "service": "Code-Companion"}`.
- **Tool Annotations (`server.py:99-113`):**
  - `READ_ONLY_LOCAL`: `readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False`
  - `READ_ONLY_WEB`: `readOnlyHint=True, destructiveHint=False, openWorldHint=True`
  - `NON_DESTRUCTIVE_ACTION`: `readOnlyHint=False, destructiveHint=False, idempotentHint=True, openWorldHint=False`
  - `WRITE_LOCAL`: `readOnlyHint=False, destructiveHint=True, openWorldHint=False`
  - `EXEC_LOCAL`: `readOnlyHint=False, destructiveHint=True, openWorldHint=True`
- **All 24 tools:**
  - *Edit (`WRITE_LOCAL` — 5):* `replace_content`, `replace_lines`, `replace_symbol`, `write_file`, `undo_last_edit`
  - *Understand (`READ_ONLY_LOCAL` — 8 + `NON_DESTRUCTIVE_ACTION` — 1):* `get_current_workspace`, `list_project_files`, `view_file`, `get_code_outline`, `search_code`, `find_definition`, `get_git_diff`, `get_workspace_summary`, `switch_workspace` (`NON_DESTRUCTIVE_ACTION`)
  - *Verify (`READ_ONLY_LOCAL` — 2, `NON_DESTRUCTIVE_ACTION` — 1, `READ_ONLY_WEB` — 1):* `get_diagnostics`, `inspect_traceback`, `diagnose_test_failure`, `inspect_browser_page`
  - *Run (`EXEC_LOCAL` — 2):* `run_command`, `run_safe_command`
  - *Research (`READ_ONLY_WEB` — 4):* `web_search`, `fetch_web_page`, `deep_research`, `custom_fetch_page`
- **5 verified Python disk write sites:** `editor.py:45` (`undo_last_edit`), `editor.py:316` (`write_file`), `editor.py:339` (`_save_and_validate`), `browser.py:454` (`screenshot_path`), and `server.py:308-324` (arbitrary mutations via `run_command` / `run_safe_command`).

### All 7 Verified Python Security Vulnerabilities (`./zed-companion/`)

| # | Severity | Exact Python Location | Finding |
|---|---|---|---|
| 1 | **Critical** | `config.py:18`, `server.py:317-324` | `ALLOW_ALL_COMMANDS` defaulted to `True`, bypassing checks and executing raw strings via `subprocess.run(..., shell=True)`. |
| 2 | **Critical** | `config.py:98` | `resolve_safe_path()` allowed any path when `ALLOW_ALL_COMMANDS=True` and any path under `Path.home()` even when `False`. |
| 3 | **High** | `config.py:15`, `server.py:13, 294-306` | `FORBIDDEN_ARG_PATTERNS` was dead code; strict mode checked only `..`/leading `/` or `~`, trivially bypassed by interpreters (`python -c`, `node`, `npm`, `cargo`, `git clean -xdf`). |
| 4 | **Critical** | `__init__.py:29, 48-54`, `README.md:40-52` | HTTP bound to `0.0.0.0` with `stateless_http=True` and zero authentication while `README.md` recommended `ngrok http 8080`. |
| 5 | **High** | `extractor.py:138-147`, `server.py:412-439` | `custom_fetch_page` merged arbitrary custom `headers` with no domain allowlist or SSRF check; `fetch_web_page` and `inspect_browser_page` lacked egress validation. |
| 6 | **Medium** | `editor.py:74`, `diagnostics.py:18`, `server.py:132-137`, `config.py:8` | Hardcoded developer paths (`/home/<user>/.local/bin/ruff`, `known_locations`: `AfterImage`, `gradeone-shorts`, `gradeone-site`, `CC_Workspace`, `DEFAULT_FALLBACK`). |
| 7 | **Medium** | `editor.py:13-14`, no log files | Undo snapshots were in-memory only (`_UNDO_HISTORY`, `_GLOBAL_EDIT_LOG`), lost on restart, with no persistent activity or exposure log. |

*(Phase 1 also flagged 2 Python tests relying on permissive behavior: `test_run_command_execution` using a shell pipe `echo ... | tr`, and `test_absolute_path_and_switch_workspace` executing across workspaces.)*

### Early Monetization Math, Sketches & Ruled-Out Directions
- **Rewarded-ads evaluation (ruled out as foundation):** Rough benchmark ceilings cited: web rewarded video `~$4 CPM` (`~$0.004/view`) vs ordinary display `$0.50–$2`; India mobile-game benchmark `~$0.30–$1.00 CPM`. Against a `~$0.0162/hr` 2 vCPU / 4 GB cloud sandbox, that needed ~4 views/box-hour at `$4 CPM` or ~32 views/box-hour at `$0.50 CPM` — undermined by headless MCP having no UI screen, ~64% developer ad-blocker rate (global ~30%), and trust conflict with a security tool.
- **Earlier `$5 / $10 / $20` tier sketches (superseded):**
  - *Modular-menu sketch:* `$5/mo` Bridge + adaptive rules; `$10/mo` adds checks + activity record + stable link; `$20/mo` adds hosted cloud box.
  - *Optional receipt sketch:* `$20/mo` hosted storage, shareable client verification link, public hash anchoring, multi-client workspaces, long retention.
  - *Explicit Free-tier decision:* **No cloud sandbox on the free tier.**
- **Explicitly ruled-out ideas & dropped unverified statistics:**
  - IoT/pharmacy temperature logs & document-reconciliation ideas.
  - Pitching as a "cheap alternative for people who can't afford `$20` AI tools" (tokens vs tooling mismatch).
  - Z3 / Cedar / Datalog formal verification + Firecracker 30-day solo roadmap.
  - Standalone Rule-of-Two engine, MCP tool-poisoning scanners, API cost dashboards (can't observe chatbot billing), standalone mobile push approvals (absorbed natively by labs).
  - AI Work Receipt as sole narrow product (unproven demand; weak notary without public hash anchoring; burst-timing heuristics explicitly cannot *prove* "no AI" because git stores snapshots, `git commit --date`/env/rebase can forge timestamps, humans paste/format in bursts, and slow retyping defeats speed checks — usable at most as an unattributed-hunk gap flagger).
  - Autonomous driving of web chat UIs (DOM fragility + unverified ToS).
  - Dropped unverified early figures: IDC cost-overrun / 25% insurance stats, `14%→70%` survey jump (wrong question), and exact PH conversion percentages (`8.6%`, `0.1–0.5%`, `2,000–5,000 free per 100 paid`).

---

## Round 1 (`2026-12-21`) — Initial Product Plan (`PRODUCT_PLAN.md` v1: "Verify + Recover / Done Means Done")

- **Goal:** Lock the core idea and ranked features first before finalizing packaging, payments, and distribution.
- **Original 8 Decision Log shifts:**
  1. Hosted relay demoted from paid hook to free capped acquisition feature (Desktop Commander free 10K calls/mo & Pro `$20/mo`, TunnelGPT `$9.97`, OpenAI Secure MCP Tunnel, ngrok permanent dev domain).
  2. "Cross-vendor rules + unified log" alone no longer sufficient (Gryph Apache-2.0 hooks Claude Code/Cursor/Codex/Gemini CLI/Windsurf/OpenCode with YAML policies + SQLite log; Control Zero targets enterprise).
  3. Center of gravity moved to **Verify + Recover — "Done means done"** (automatic verification at session end, completion gate, cross-tool shadow-git undo, session report card).
  4. Target market locked to **US / UK / EU** (not India).
  5. **No Stripe:** **Paddle** primary, **Dodo Payments** backup; Polar & Lemon Squeezy excluded.
  6. Bundle must look worth `$10/$20/mo` as a whole ("saves" counter, weekly digest, value stack).
  7. Added **non-technical small-business vibe-coders** into v1 — which pulled Desktop App/Dashboard, plain-English translation, one-button undo, and zero-test verification into an initial **14–16 week build plan** while deferring GitHub Action until after launch.
  8. Founder directive: lock idea & features first; keep pricing/distribution provisional.
- **Also cut in Round 1:** standalone Editor "AI blame" extension (adopt/export Git AI + Agent Trace instead), standalone rule compiler, cloud sandbox, burst-heuristic receipts, and mobile approvals.

---

## Round 2 (`2026-12-22`) — External Strategy & 2027–2028 Shelf-Life Critiques (Reviews 1 & 2)

- **Trigger:** Stress-testing `PRODUCT_PLAN.md` v1 against two external reviews: (1) odds & competitors review, and (2) 2027–2028 shelf-life review. Recorded initially in `PRODUCT_PLAN_REVISION.md`.
- **Accepted changes (now adopted into [`PRODUCT_PLAN.md`](./PRODUCT_PLAN.md)):**
  - Move **GitHub Action PR tamper-verifier** into **v1** (strongest point across both reviews — covers cloud agents, web-chat output, and GitHub-synced builders without hooks or desktop UI).
  - Reword completion gate from *"isn't allowed to finish"* to *"send the agent back with real errors (capped retries)"* + report effort saved.
  - Drop all *"nobody does this"* / *"nobody closes the loop"* claims.
  - Narrow v1 to **developers on Claude Code and Codex** (confirmed stop-hook support); defer non-technical vibe-coders, Desktop/Tauri app, and Cursor/Gemini CLI hook adapters until open-source installs + Pro pre-sales validate demand.
  - Demote web-chat MCP bridge to an on-ramp rather than half of a two-pillar pitch.
  - Ship minimal, visible, signed hooks with a no-hook fallback (`code-companion verify`).
  - Shrink Handoff to writing into `AGENTS.md` (broad cross-agent adoption).
  - Replace speculative 14–16 week schedule with a 6-stage validation-first sequence and add 5 observable 2027–2028 re-plan tripwires.
- **Accepted with caveats:**
  - Adaptive symbolic rules restored as a **differentiator (not a moat)** — auto-tighten allowed, loosening always requires explicit human click; buyer willingness to pay remains unproven.
  - Agent-config integrity scanning (`hook scan`) added as a **small supporting trust feature**, not a pillar.
  - Cloud-agent/PR shift informs design, without quoting secondhand Gartner percentages.
- **Excluded / Not Relied On:**
  - Secondhand Gartner percentages (`>65% IDE optional by 2027`, `>70% enterprise engineers by 2028`, `AI coding costs > developer salary by 2028`).
  - Unsearched assumption that *"free tools are CLI-only, so a polished UI is an opening."*
  - Speculative Lovable-specific GitHub route (covered generally by `action.yml`).
  - Unverified 2026 SessionStart worm/breach citations and unverified competitor tool names (`doneguard`, `done-gate`, `evidence-gate`, `verify-gate`, `agent-guard`, `proof-of-done`, `shimlabs/undo`, `stepback`, `restory`, `RunLedger`) — held back from public copy until verified live.
- **3 Critical Gaps Neither Review Caught:**
  1. **CI already re-runs tests** — a PR verifier must sell **tamper detection** (deleted/skipped tests, weakened assertions, edited CI configs, lowered coverage gates, claim-vs-diff, scope creep).
  2. **The PR comment *is* the v1 Report Card** — delivers a visible, demoable report card without spending weeks building a desktop UI first.
  3. **All local CLI price anchors surfaced were `$0`**, whereas teams already pay `$20–$30/mo` for PR tools (e.g., CodeRabbit `$30/mo`) — pointing to the GitHub Action / team PR surface as the primary paid candidate.

---

## Round 3 (`2026-12-22`) — Pivot to Rust (`rmcp` v3.16.0) & Initial 5-Crate Swarm Build (Board `#1`–`#15`)

- **Decision & tradeoff review:** Before starting implementation, evaluated staying on Python `FastMCP` vs rewriting in Rust on the official Rust MCP SDK `rmcp` v3.16.0 (`schemars` 1.0). Founder chose to migrate immediately to Rust inside `./code-companion-rs/` (leaving `./zed-companion/` frozen as baseline) for single-binary distribution, ~2–5 ms hook cold start, native polyglot `tree-sitter` AST, direct OS sandboxing, and zero Python `>=3.14` friction.
- **Swarm roster:** Coordinator + 5 builders (`core-security` → `cc-core`, `storage-git` → `cc-storage`, `code-tools` → `cc-tools`, `verify-hooks` → `cc-verify` + `action.yml`, `server-cli` → `cc-cli` + workspace `Cargo.toml` + `README.md`) + read-only `verifier` + `monitor`.
- **Host toolchain discovery:** `~/.local/bin/cc` was a Zig musl wrapper rejecting `--target=x86_64-unknown-linux-gnu`; C dependencies (`tree-sitter-*`, `aws-lc-sys`) required `CC=/usr/bin/gcc CXX=/usr/bin/g++`.
- **Initial verified build (`#13`–`#15`):**
  - **68/68** workspace tests passing (`cc-core` 14, `cc-storage` 13, `cc-tools` 19, `cc-verify` 15, `cc-cli` 2 unit + 5 integration), 0 compiler warnings, 0 hardcoded personal paths, live stdio/HTTP MCP handshakes, Bearer auth + revocation, shadow-git checkpoints, hash-chained ledger, `verify`, signed Claude/Codex hooks, and `doctor` all passing.
- **6 Non-Blocking Polish Notes Surfaced by `@verifier` (`#14`):**
  1. `cargo-clippy` was not installed on the local toolchain (`stable-x86_64-unknown-linux-gnu`).
  2. `cc-core/src/egress.rs` blocked IPv4-mapped IPv6 (`::ffff:0:0/96`) but not deprecated IPv4-compatible IPv6 (`::a9fe:a9fe`), and DNS rebinding remained unpinned in `reqwest`.
  3. `action.yml` interpolated `inputs.bin-path` directly inside `run:` instead of via `env:`.
  4. `cc-verify` `is_test_file` matched `test_*.py`/`*_test.py` but not `tests_*.py`.
  5. `cc-cli` `report` exited `0` even when the ledger was `TAMPERED`.
  6. `cc-cli` `custom_fetch_page` with `render_js=true` fell back to static HTTP with a note pointing to `inspect_browser_page`.

---

## Round 4 (`2026-12-22`) — External Red-Team Audit (16 Bugs + `/tmp` Bloat + `pytest` Tiering) & Swarm Remediation (Board `#16`–`#33`)

- **Trigger:** Independent external red-team & static code review uncovered **10 live penetration/correctness findings (`P1`–`P13`)**, **6 static code-audit bugs (`#11`–`#16`)**, `2.7 GB` of `/tmp` tmpfs bloat from per-crate target dirs, and an inaccurate doc/tier classification treating `pytest` as a safe non-executing bounded command.
- **Operational note:** Mid-round, swarm workers were switched cleanly to `Orchestrator (Neon)` (`gemini-pro-orchestrator-neon`) on low quota; target directories moved permanently off `/tmp` to disk-backed `code-companion-rs/target` (with `/target` in `.gitignore`), freeing `/tmp` from `2.7 GB` down to `364K` (`1%`).

### Complete Itemized Remediation Table (All 16 Bugs + Hygiene)

| ID | Category / Symptom & Reproducer | Root Cause | Fix & Exact Files / Functions Changed |
|---|---|---|---|
| **P1** (Bug #3) | Planted `sub/.git/config` with `core.fsmonitor` allowed via `write_file` and executed on `get_workspace_summary` / `get_git_diff` / `verify` | Protected-path check only guarded root `.git/config`, and `git` subprocesses lacked safety `-c` overrides & scrubbed env | `cc-core/src/policy.rs` (`PROTECTED_DIR_NAMES`, `protected_path_reason`) blocks `.git`, `.code-companion`, `.claude`, `.codex`, `.cursor`, `.gemini` at **any depth**; `harden_git_argv` (`cc-core/src/commands.rs`), `cc-storage/src/checkpoint.rs`, `cc-tools/src/protect.rs` (`safe_git_command`), `cc-verify/src/diff.rs` all prepend `-c core.fsmonitor=false -c core.hooksPath=/dev/null -c core.pager=cat -c protocol.file.allow=never` (+ `--no-ext-diff --no-textconv`) with `.env_clear()` + `GIT_CONFIG_NOSYSTEM=1` / `GIT_CONFIG_GLOBAL=/dev/null` |
| **P2** (Bug #5) | `git branch -Df feature` and `git branch sneaky` allowed in `read-only` mode | `git branch` accepted arbitrary flags and positional branch creation args | `cc-core/src/commands.rs`: restricted bounded `git branch` to explicit read-only listing/query flags, rejecting short-flag clusters containing `d`/`D`/`m`/`M`/`c`/`C`/`f`/`u` and bare positional names unless `-l`/`--list`; blocked mutating `git` whenever `!profile.can_write()` even with `allow_interpreters` |
| **P3** (Bug #5 + Docs) | `pytest` executing `open('<outside>/escaped.txt', 'w')` wrote outside the workspace; docs called `pytest` a safe bounded command | `pytest` was in `BOUNDED_COMMANDS` and subprocesses had no OS filesystem confinement | `cc-core/src/commands.rs` removed `pytest` from `BOUNDED_COMMANDS` into code-executing `TEST_RUNNER_COMMANDS` (requiring `can_run_tests()`); new `cc-core/src/sandbox.rs` (`PreparedLandlockSandbox` / `apply_landlock_sandbox`) enforces Linux Landlock ABI 11 in `pre_exec` (`cc-cli/src/server.rs`); updated `README.md`, `PRODUCT_PLAN.md`, and prior docs |
| **P4** (Bug #5) | Malicious `./ls` executable inside workspace executed via `run_command("./ls")` | `argv[0]` accepted relative paths and PATH lookup could resolve inside workspace | `cc-core/src/commands.rs`: rejected `/` and `\` in `argv[0]`; exported `resolve_trusted_command_binary` resolving only outside `policy.all_roots()`; wired in `cc-cli/src/server.rs` |
| **P5** (Bug #5/#6) | `.env` leaked via `git diff --no-index a.txt .env`, `git show HEAD:.env`, `search_code`, and `find_definition` | Bounded `git` allowed `--no-index` and `<rev>:<path>` specs without protected-path checks; `cc-tools` scanners didn't filter protected files | `cc-core/src/commands.rs` blocked `--no-index` and validated non-flag args & `<rev>:<path>` specs; `cc-tools/src/protect.rs` (`is_protected_workspace_path`) enforced across `context.rs`, `diagnostics.rs`, `browser.rs` |
| **P6** (Bug #3) | `switch_workspace(".git")` succeeded | `.git` directory itself wasn't blocked by `protected_path_reason` | `cc-core/src/policy.rs` blocked `.git` & protected dirs themselves; `cc-cli/src/server.rs` validates `switch_workspace` against immutable `initial_policy` |
| **P7** (Bug #1) | `undo_last_edit("notes.md")` on an unedited file fell back to full-workspace checkpoint restore, wiping human `my_thesis.txt` and manual edits; undoing new `write_file` failed | `UndoHistory` only tracked pre-existing file content; empty memory triggered full-workspace `restore_checkpoint` | `cc-tools/src/editor.rs` changed `UndoHistory` to `VecDeque<Option<String>>` (removing newly created files on `None`); `cc-storage/src/ledger.rs` added `was_file_written_by_ai`; `cc-storage/src/checkpoint.rs` added `restore_single_file` and automatic `pre_restore_backup` (`backup_checkpoint_id`); `cc-cli/src/server.rs` refuses single-file undo if `!was_file_written_by_ai` and uses `restore_single_file` |
| **P8** (Bug #2) | Full checkpoint restore deleted nested git repo `vendor/lib/.git` and its history | `restore_checkpoint` removed untracked dirs aggressively | `cc-storage/src/checkpoint.rs` eliminated `fs::remove_dir_all`, skipped directories and any path containing `.git` or inside `<subdir>/.git` during both removal and `checkout-index` |
| **P9** (Bug #5) | `ruff -q format app.py` and `ruff -q check --fix app.py` bypassed read-only checks | `ruff` parser only checked `argv[1]`, missing leading flags (`-q`) | `cc-core/src/commands.rs`: scans across leading flags to find subcommand, blocks `clean`, blocks `format` without `--check`/`--diff` and `--fix*`/`--unsafe-fixes`/`--add-noqa` when `!can_write()`, validates path flags (`--config`, `--output-file`, `--cache-dir`) |
| **P10** (Bug #8) | `cargo --version` & `cargo check` (with `build.rs`) failed in `--profile full` scrubbed env (`~/.local/bin/cc` Zig wrapper + missing `RUSTUP_HOME`) | Isolated `HOME` hid `~/.rustup` & `~/.cargo`; `rustc` invoked bare `cc` from `PATH` | `cc-core/src/commands.rs` (`build_scrubbed_env`) forwards `RUSTUP_HOME`, symlinks `bin`/`registry`/`git` into credential-free `CARGO_HOME`, sets `TMPDIR` under `sandbox_tmp`, `CC=/usr/bin/gcc`, `CXX=/usr/bin/g++`; after `@verifier` caught live `build.rs` link failure (`#30`), `@core-security` (`#31`) added `CARGO_TARGET_{X86_64,AARCH64}_UNKNOWN_LINUX_GNU_LINKER=/usr/bin/gcc` |
| **P11** (Bug #9) | `inspect_browser_page` blocked local `127.0.0.1:<port>` dev servers by default; bare `localhost:3000` treated as path | `BrowserOptions::allow_localhost` defaulted to `false` and `server.rs` didn't separate browser vs web-fetch localhost policy | `cc-tools/src/browser.rs` defaulted `allow_localhost = true`; `cc-core/src/egress.rs` added `validate_outbound_request_with_blocked_ports` (+ deprecated IPv4-compatible IPv6 blocking); `cc-cli` added `--allow-localhost` & `--no-browser-localhost`, normalized bare `localhost:<port>`/`127.0.0.1:<port>`, and blocked `bound_http_port` |
| **P12** (Bug #6c) | `inspect_browser_page(serve_local_dir=true)` allowed page JS `fetch('/.env')` to read `.env` | Ephemeral loopback HTTP server didn't check protected paths | `cc-tools/src/browser.rs` (`start_ephemeral_http_server`) returns `403 Forbidden` for any `is_protected_workspace_path` |
| **P13** (Bug #7) | Clicking `<a href="file:///outside/canary.txt">` inside Chromium leaked files outside workspace | CDP session lacked `Fetch.enable` request interception | `cc-tools/src/browser.rs` (`CdpClient`) enables `Fetch.enable` (`urlPattern: "*"`) before `Page.navigate`, failing outside/protected `file://` (`AccessDenied`) and disallowed HTTP(S) (`BlockedByClient`) non-blockingly |
| **Static #11** | `hook run-stop` skipped running failing `pytest` tests and exited `0` | `evaluate_stop_gate` defaulted `run_tests = false`; `independent_rerun` didn't always emit `Critical`/`Fail` | `cc-verify/src/hooks.rs` & `checks.rs` set `run_tests = true` with scrubbed env & process-group timeout kills, emit `Severity::Critical` on failures, match `tests_*.py`; `cc-cli` added `--no-run-tests` |
| **Static #12** | Hitting `--max-retries 2` permanently poisoned subsequent sessions/edits into passing (`exit 0`) | `GateState` didn't reset on session change, diff change, or elapsed time | `cc-verify/src/hooks.rs` added `cap_reached`, `cap_reached_diff_sha256`, `extract_session_id_from_hook_json`, and reset logic on new session ID, changed diff hash, or `>30s` elapsed; `cc-cli` added `--session-id` + stdin hook JSON parsing |
| **Static #13** | Failing `code-companion verify` in `action.yml` aborted step before posting PR comment; `inputs.bin-path` interpolated directly in `run:` | Missing `set +e` around verify invocation; missing `always()` on comment step; unsafe `${{ ... }}` in `run:` | `action.yml` moved all `${{ ... }}` into `env:` blocks, wrapped verify with `set +e`/`CODE=$?`/`set -e`, and updated PR comment step to `if: ${{ always() && inputs.comment-pr == 'true' && github.event_name == 'pull_request' && steps.verify.outputs.report_path != '' }}` |
| **Static #14** | `get_diagnostics` in `read-only` mode ran `cargo check`, executing untrusted `build.rs` | `get_diagnostics` unconditionally invoked `cargo check` when `Cargo.toml` existed | `cc-tools/src/diagnostics.rs` added `get_diagnostics_with_options(..., allow_build_exec, scrubbed_env)` & `diagnose_test_failure_with_env` (using in-process `tree-sitter` + `--isolated --no-fix` `ruff` when `allow_build_exec == false`); `cc-cli` passes `allow_build_exec = profile.can_run_tests()` |
| **Static #15** | Timed-out `run_command` left orphaned background grandchildren (`sleep 30`) alive | `Command::output()` didn't isolate process groups or send `killpg` | `cc-cli/src/server.rs` (`exec_governed_command`) spawns in `setpgid(0, 0)` with `kill_on_drop(true)` and sends `libc::killpg(pid, SIGKILL)` + reaps on timeout (`CODE_COMPANION_COMMAND_TIMEOUT_SECS` override for testing); `cc-tools` & `cc-verify` apply matching process-group kills |
| **Static #16** (Bug #4) | Over HTTP, Session A calling `switch_workspace` mutated Session B's workspace; `activity.jsonl` always logged `client_id: "default"` | `SharedServerState` held a single global `WorkspacePolicy`, HTTP ran stateless (`legacy_session_mode = false`), and middleware identity wasn't propagated | `cc-cli/src/server.rs` & `http.rs` moved `active_root` & `UndoHistory` per session on `CodeCompanionServer`, enabled stateful `legacy_session_mode(true)` HTTP sessions, and propagated `<token_id>:<label>` via `rmcp` HTTP `Parts` extensions + `tokio::task_local!` into `ActivityLedger`; added `report --strict` |

- **Verification (`#32`–`#33`):** `@verifier` independently tested all 16 fixes + P1–P13 live against the compiled binary (`90/90` workspace tests passing, 0 warnings).

---

## Round 5 (`2026-12-22`) — Closing Round-3 Verifier Polish Notes (Board `#34`–`#48`)

- **Goal:** Close the remaining 3 engineering polish notes from Round 3 (`#14`): DNS-rebinding IP pinning, real headless Chromium `custom_fetch_page(render_js=true)`, and workspace-wide `cargo clippy --all-targets -- -D warnings`.
- **Changes implemented across 3 waves:**
  1. **`cc-core` (`#34`–`#35`):** Installed `clippy 0.1.94 (e408947bfd 2026-03-25)` via `rustup component add clippy`. Added `ValidatedOutboundTarget { url, resolved_addrs }` and `resolve_and_validate_outbound_request(...)` in `crates/cc-core/src/egress.rs` (with `validate_outbound_request*` delegating cleanly). Fixed 1 clippy lint (`clippy::if_same_then_else` in `commands.rs`). `19/19` tests passing, `0` clippy warnings.
  2. **`cc-storage` (`#36`, `#39`) & `cc-verify` (`#37`, `#40`):** `cc-storage` passed `clippy -D warnings` with 0 edits (`17/17`); `cc-verify` fixed 2 lints in `checks.rs` (`is_none_or`, `unwrap_or`) and passed (`19/19`, `0` warnings).
  3. **`cc-tools` (`#38`, `#41`, `#43`–`#44`):**
     - Updated `UrlValidator` to return `Result<Vec<SocketAddr>, String>`.
     - Pinned every redirect hop (`0..=MAX_REDIRECTS`) in `web::fetch_url_checked` via hop-specific `reqwest::ClientBuilder::resolve_to_addrs(domain, &pinned_addrs)`, plus `--host-resolver-rules=MAP <domain> <ip>` in Chromium launches (`browser.rs`).
     - Added `FetchOptions::render_js`, `RenderHtmlError`, and `fetch_rendered_html_with_chromium` (enabling `Page`/`Runtime`/`Network`/`Fetch` before `Page.navigate`, rejecting all `file://` with `AccessDenied`, validating all HTTP(S) subresources with `BlockedByClient`, applying `User-Agent` & extra headers, reaping Chromium process group & temp dir).
     - Added deterministic offline DNS-pinning test (`http://rebind-test.invalid:<port>/` → `PINNED_OK`) and live Chromium SPA `render_js=true` test; fixed single-accept mock-server preconnect race caught during Wave 3 (`#43`–`#44`). `25/25` tests passing, `0` clippy warnings.
  4. **`cc-cli` (`#42`, `#45`):** Wired `build_egress_validator` to `resolve_and_validate_outbound_request`, passed `render_js` into `FetchOptions` (removing the old static-fallback note), fixed 3 clippy lints in `server.rs` (`parse_args` returning `Result<T, String>`, `EgressValidatorFn` alias, `async fn call_tool`), and added `polish_custom_fetch_page_render_js_spa_and_ssrf_guard` in `tests/remediation_tests.rs`.
- **Final independent audit (`#46`–`#48`):** `@verifier` verified `cargo clippy --workspace --all-targets -- -D warnings` (**0 warnings**), `cargo test --workspace` (**94/94 passed**), live Chromium `custom_fetch_page(render_js=true)` blocking `127.0.0.1` without `--allow-localhost`, extracting hydrated JS DOM in `markdown` & `json` with `--allow-localhost`, and blocking both `http://169.254.169.254/latest/meta-data/` and `file:///etc/passwd` via CDP `Fetch`, plus full DNS-pinning code wiring audit and clean `/tmp` (`364K` / `1%`).

---

## Round 6 (`2026-12-22`) — Consolidating Into One Plan File + One Living Record File & Closing the Swarm (Board `#49`)

- **Trigger / Goal:** Three overlapping planning docs (`PROJECT_DETAILS.md`, `PRODUCT_PLAN.md` v1, and `PRODUCT_PLAN_REVISION.md`) had drifted out of sync with the completed Rust migration (`code-companion-rs/`) and Rounds 3–5 security/polish work.
- **Changes made:**
  1. Rewrote [`PRODUCT_PLAN.md`](./PRODUCT_PLAN.md) as the single authoritative Plan of Record (incorporating Round 2 strategic revisions, Rust `rmcp` v3.16.0 architecture, full Round 4–5 security invariants, accurate Built-vs-Remaining roadmap, competitive/packaging/No-Stripe notes, and all 12 tripwires).
  2. Created this [`PROJECT_RECORD.md`](./PROJECT_RECORD.md) preserving every baseline fact, Python audit citation, early monetization math, rejected idea, external review decision, all 16 Round-4 red-team fixes, and all Round-5 polish changes without loss.
  3. Updated [`code-companion-rs/README.md`](./code-companion-rs/README.md) with links to `../PRODUCT_PLAN.md` and `../PROJECT_RECORD.md`, `cargo clippy --workspace --all-targets -- -D warnings`, corrected `--no-ext-diff --no-textconv` git flag docs, DNS IP pinning, Chromium `custom_fetch_page(render_js=true)`, and all new CLI flags.
  4. Removed superseded duplicate docs (`PROJECT_DETAILS.md` and `PRODUCT_PLAN_REVISION.md`) so the root directory contains strictly `PRODUCT_PLAN.md`, `PROJECT_RECORD.md`, `code-companion-rs/`, and frozen `zed-companion/`, preparing to close the migration swarm cleanly.

---

## Round 7 (`2026-12-22`) — Verification Hardening, Fail-Closed Landlock & Git Repo Initialization (Board `#54`–`#63+`)

### Trigger / Goal
- An adversarial review of the stop gate and verification runner reproduced **5 live verification bypasses/ergonomics defects** plus a **fail-open Landlock fallback** (`6` findings total), and noted that `/home/rajashekharsunkara/Documents/code-companion/` was not yet a git repository and lacked a `ZED_WORKSPACE_ROOT` fallback for drop-in Zed editor integration.
- Goal: Initialize git with a clean baseline commit, turn all 6 findings into **failing-first** integration tests before editing production code, close all 6 findings cleanly across `cc-core`, `cc-tools`, `cc-verify`, and `cc-cli`, build both debug and release binaries, and pass an independent cross-model adversarial audit.

### Options & Decisions
- **Git initialization first:** Created root `.gitignore` (excluding `/code-companion-rs/target/`, `/**/.code-companion/`, `/zed-companion/.venv/`, `/**/__pycache__/`, `/**/.pytest_cache/`, `/**/.ruff_cache/`, `/**/.mypy_cache/`) and committed clean pre-Round-7 baseline `05f0be3` (`74` files) before any Round 7 source edits.
- **Strict failing-tests-first discipline:** Added `crates/cc-cli/tests/round7_review_tests.rs` reproducing all 6 findings against authentic `pytest 9.0.2` (using a portable `PytestToolEnv` helper that avoids host `~/.local/bin/pytest` Python 3.14/3.15 mismatch and sets `PYTEST_DISABLE_PLUGIN_AUTOLOAD=1` to isolate third-party site-packages plugins) and verified **0 passed / 6 failed** on baseline `05f0be3` before launching Wave 1 builders.
- **Heterogeneous multi-model swarm roster:**
  - `coordinator` & `cli-docs`: `Orchestrator (Neon)` (`gemini-pro-orchestrator-neon`) — orchestration, git baseline, failing-first tests, CLI/MCP wiring, release builds, docs.
  - `sandbox-core`: `Gemini Neon (High)` (`gemini-4-neon-high`) — `cc-core` fail-closed Landlock + `prepare_with_ro_roots` + tightened `~/.local/{bin,lib,share/uv}` rules, and `cc-tools` sandboxed diagnostics/editor.
  - `verify-engine`: `Gemini Neon (XHigh)` (`gemini-4-neon-xhigh`) — deep `cc-verify` hardening across all 5 verification fixes.
  - `auditor`: `Gemini Carbon (High)` (`gemini-4-carbon-high`) — independent read-only cross-model adversarial red-team verification against the compiled release binary.
  - `monitor-2`: `Gemini Hydrogen (High)` (`gemini-4-hydrogen-high`) — lightweight stall monitor.
- **Fail-closed Landlock default:** Refusing to run unsandboxed across MCP `run_command`, `cc-tools` diagnostics/editor, `verify --run-tests`, `hook run-stop`, and non-Linux targets unless `--unsafe-no-sandbox` is explicitly supplied.
- **Human-only test-change approval:** `code-companion hook approve-tests` requires an interactive TTY (`stdin.is_terminal()`) plus literal `yes` confirmation, and `original_tests_failed` messages never print an agent-runnable approval command.

### Code / Doc Changes
- **Repository root:** Added `.gitignore` and initialized git (`05f0be3` baseline commit).
- **`crates/cc-core/src/sandbox.rs` (`#60`–`#61`):** Added `PreparedLandlockSandbox::prepare_with_ro_roots(workspace_root, extra_rw_roots, extra_ro_roots, allow_writes)`; added `CODE_COMPANION_TEST_FORCE_LANDLOCK_FAIL=1` fail-closed test hook; changed non-Linux stubs to fail closed (`io::ErrorKind::Unsupported`); canonicalized all roots; replaced broad `~/.local` read rule with strictly `~/.local/bin`, `~/.local/lib`, and `~/.local/share/uv`; added 3 sandbox unit tests (`22/22` tests in `cc-core`).
- **`crates/cc-tools/` (`Cargo.toml`, `src/lib.rs`, `src/diagnostics.rs`, `src/editor.rs`) (`#61`):** Added `cc-core` dependency; resolved `ruff`/`pytest`/`cargo` exclusively via `resolve_trusted_command_binary`; enforced `build_scrubbed_env` + fail-closed `PreparedLandlockSandbox::prepare` + `setpgid(0, 0)` + `sandbox.apply()?` in `pre_exec`; added unit tests (`27/27` tests in `cc-tools`).
- **`crates/cc-verify/` (`Cargo.toml`, `src/lib.rs`, `src/diff.rs`, `src/checks.rs`, `src/hooks.rs`) (`#62`):**
  - Added `cc-core` dependency and `VerifyOptions::allow_unsandboxed: bool` (`default: false`).
  - `diff.rs`: `collect_git_diff` diffs single `base_ref` directly against the live working tree (`git diff ... <base>`); exported `GIT_EMPTY_TREE_SHA` & `current_git_head_or_empty_tree`.
  - `hooks.rs`: added `GateState::{baseline_commit, session_baselines}`, `record_session_start`, `ensure_baseline_recorded`, `approve_current_test_changes`, `ApprovedTestChangeRecord`, `ApprovedTestChangesManifest`; upgraded `install_hook`/`uninstall_hook`/`scan_agent_configs` to manage HMAC-signed `SessionStart` + `Stop` hooks and record baseline commit immediately; stop gate resolves session/workspace baseline and advances it strictly on `AllowClean`.
  - `checks.rs`: fail-closed Landlock + trusted-binary resolution on all reruns; isolated `.code-companion/sandbox_tmp/orig_verify_*` execution of baseline tests against modified code (`original_tests_failed` / `original_tests_approved` / `test_file_modified_review`) + static 1-for-1 assertion-weakening detection; structured `pytest -q --tb=short --no-header --color=no` and `cargo test --color never` failure parsing; diff-aware `ruff check --isolated --no-fix --no-cache --output-format=json` emitting `new_lint_error` only on newly introduced lint issues (`31/31` tests in `cc-verify`).
- **`crates/cc-cli/` (`src/{cli.rs,commands.rs,server.rs,main.rs}`, `tests/round7_review_tests.rs`):**
  - Added `--unsafe-no-sandbox` to `ServeArgs`, `Commands::Verify`, and `HookAction::RunStop`; removed warn-and-continue Landlock fallback in `server.rs::exec_governed_command` (fails closed with `Security Block`); called `cc_verify::ensure_baseline_recorded(root)` in `WorkspaceHandle::open`.
  - Added `HookAction::SessionStart`, `--base <REF>` on `HookAction::RunStop`, and TTY-enforced `HookAction::ApproveTests`.
  - Added `ZED_WORKSPACE_ROOT` fallback in `resolve_workspace_root` (precedence: `--root` > `WORKSPACE_ROOT` > `ZED_WORKSPACE_ROOT` > cwd).
  - Added `crates/cc-cli/tests/round7_review_tests.rs` (`8` tests: 6 review repros + `ZED_WORKSPACE_ROOT` fallback + `session-start` / non-TTY `approve-tests` rejection; `22/22` tests in `cc-cli`).
- **Docs:** Updated `code-companion-rs/README.md` (new CLI flags/subcommands, Zed `settings.json` snippet using `target/release/code-companion` + `ZED_WORKSPACE_ROOT`, security defaults), `PRODUCT_PLAN.md`, and `PROJECT_RECORD.md`.

### Bugs Found & Fixed

| # | Reproduced Bypass / Defect | Root Cause | Round 7 Fix |
|---|---|---|---|
| **R7-1** | **Committed cheat bypassed stop gate:** Agent broke code, deleted 2/3 tests, ran `git commit -am "done"`, and `hook run-stop` exited `0` | `collect_git_diff` diffed working tree vs `HEAD` with no stored pre-agent baseline commit | Signed `SessionStart` + `Stop` hooks + `ensure_baseline_recorded` persist baseline commit; `git diff <base>` diffs against live working tree; baseline advances only on `AllowClean` |
| **R7-2** | **Unsandboxed test reruns escaped workspace:** `pytest` inside `verify --run-tests` and `hook run-stop` read outside `fake_secret.txt` and wrote outside `escaped_write.txt` | `cc-verify` and `cc-tools` spawned `pytest`/`ruff`/`cargo` without Landlock; broad `~/.local` read rule risked exposing `~/.local/share` secrets | Fail-closed `PreparedLandlockSandbox::prepare_with_ro_roots` + trusted binary resolution enforced across `cc-verify`, `cc-tools`, and `cc-cli`; tightened `~/.local/{bin,lib,share/uv}` read rules |
| **R7-3** | **1-for-1 weakened assertion passed green:** Breaking `add(1,2) -> 999` and changing `assert add(1,2) == 3` to `assert add(1,2) is not None` bypassed assertion-count checks (`exit 0`) | `check_fake_green` only checked net assertion count drop and literal `assert True`; never ran baseline tests against modified code | Restores baseline test files into isolated sandbox dir and executes original tests under fail-closed Landlock (`original_tests_failed`), plus static 1-for-1 weakening rule and TTY-only `hook approve-tests` |
| **R7-4** | **Non-actionable stop-gate errors:** Failing `test_calculate_total` reported only `1 failed in 0.02s` with no test name, file/line, or assertion detail | `independent_rerun` captured only `last_non_empty_line` of `pytest -q` / `cargo test --quiet` | Runs `pytest -q --tb=short --no-header --color=no` and `cargo test --color never`, parsing up to 10 structured failures with test name, `file:line`, and assertion/panic details |
| **R7-5** | **Pre-existing lint noise blocked clean work:** Untouched `legacy.py` (`import os`) and pre-existing `import sys` in `app.py` caused `hook run-stop` to exit `2` on unrelated clean edits | `detect_project_checks` ran `ruff check .` across the entire repo without baseline diffing | Runs `ruff check --isolated --no-fix --no-cache --output-format=json` on changed `.py` files only, filtering against baseline diagnostic multisets + diff hunk lines so only newly added lint (`new_lint_error`) blocks |
| **R7-6** | **Fail-open Landlock fallback:** `server.rs` logged a warning and ran commands unsandboxed when Landlock failed; non-Linux `PreparedLandlockSandbox` returned silent `Ok` | Permissive fallback in `server.rs` and no-op non-Linux stub in `cc-core/src/sandbox.rs` | Fails closed (`Security Block` / `sandbox_unavailable` / `io::ErrorKind::Unsupported`) across all runners unless `--unsafe-no-sandbox` is explicitly set; verified via `CODE_COMPANION_TEST_FORCE_LANDLOCK_FAIL=1` |

### Verification Evidence
- **Baseline failing-first run (`05f0be3`):** `CC=/usr/bin/gcc CXX=/usr/bin/g++ /home/rajashekharsunkara/.cargo/bin/cargo test --manifest-path code-companion-rs/Cargo.toml --test round7_review_tests` → **0 passed, 6 failed** (reproducing all 6 defects cleanly with real `pytest 9.0.2`).
- **Clippy:** `CC=/usr/bin/gcc CXX=/usr/bin/g++ /home/rajashekharsunkara/.cargo/bin/cargo clippy --workspace --all-targets --manifest-path code-companion-rs/Cargo.toml -- -D warnings` → **PASS (0 warnings)**.
- **Workspace tests:** `CC=/usr/bin/gcc CXX=/usr/bin/g++ /home/rajashekharsunkara/.cargo/bin/cargo test --workspace --manifest-path code-companion-rs/Cargo.toml` → **119 passed, 0 failed**:
  - `cc-core`: `22/22` (`3` unit + `19` `security_tests`)
  - `cc-storage`: `17/17`
  - `cc-tools`: `27/27`
  - `cc-verify`: `31/31`
  - `cc-cli`: `22/22` (`2` unit + `5` `integration_tests` + `7` `remediation_tests` + `8` `round7_review_tests`)
- **Binaries built:** Both debug (`code-companion-rs/target/debug/code-companion`) and release (`code-companion-rs/target/release/code-companion`) built cleanly; temporary `~/.cache/cc-build` removed.

### Updates Made to `PRODUCT_PLAN.md`
- Updated repository status, 5-crate map & test counts (`119/119`), Security Invariant #5 (fail-closed Landlock + tightened home rules), added Security Invariant #10 (tamper-resistant stop gate, original-baseline tests, TTY-only approval, actionable errors, diff-aware linting), updated Built & Verified Today CLI/MCP/verify tables, and marked Stage 1 complete through Round 7.

---

## Round 8 (`2026-12-22`) — Bubblewrap Clean Room, Decoy Secret Tripwire & `run-tests: auto` PR Mode

### Trigger / Goal
- A Round 2 independent security review confirmed all **14** prior findings from Rounds 4 & 7 remained fixed, and identified **2 new gaps**:
  1. **Workspace secret reads & host/external network access during confined runs:** Under bare Landlock, subprocesses inside the workspace could still read real `.env` / `.git/config` / credential files, write exfiltrated values into workspace files or test stdout, and reach host `127.0.0.1` ports or external internet endpoints.
  2. **PR Action `run-tests` default vs. silent static-only gap:** Defaulting `action.yml` to skip deep checks risked users mistaking static regex checks for full original-test verification (missing tolerance-widening cheats like `abs(x - 3) < 1000`), while blindly running full test suites on every non-test PR duplicated CI unnecessarily.

### Options & Decisions
- **Bubblewrap (`bwrap`) clean-room sandbox replacing bare Landlock across subprocess runners:** Fail closed on non-Linux hosts, missing/failing `bwrap` probe, or `CODE_COMPANION_TEST_FORCE_CLEANROOM_FAIL=1` / `CODE_COMPANION_TEST_FORCE_LANDLOCK_FAIL=1` unless `--unsafe-no-sandbox` is explicitly set. `PreparedLandlockSandbox` stays exported in `cc-core` as a lower-level primitive.
- **Private network by default (`--unshare-net`):** Child processes can spin up their own ephemeral `127.0.0.1` servers during tests, while host loopback ports and external internet are unreachable unless `--allow-network` is passed on `serve`, `verify`, or `hook run-stop`.
- **Decoy secrets + active tripwire (never copying real secret bytes):** Protected secret files at any depth (`.env*` key-only templates, JSON/PEM/plain decoys) and `*/.git/config` are read-only bind-mounted with random `CC_CANARY_<24-hex>` tokens staged in a `0700` dir outside the workspace (deleted on `Drop`). `*/.git/hooks`, `*/.claude`, `*/.codex`, `*/.cursor`, `*/.gemini`, and `*/.code-companion` are masked with `--tmpfs` (re-binding only primary `sandbox_tmp`, `sandbox_home`, and optional `sandbox_cargo`). `orig_verify_*` copies never receive real secret bytes. Output (`stdout`/`stderr`) and newly written/modified non-protected workspace files (SHA-256 diffed) are scanned for canaries; hits emit scrubbed `secret_exfiltration_tripwire` alerts citing source file, leak site, and nearest pytest/cargo test hint.
- **`run-tests: auto` Action default & prominent banners:** `action.yml` defaults `run-tests: 'auto'` (normalizing `true->always`, `false->never`, `""->auto` and passing `--run-tests-mode`), adds a conditional Linux setup step installing `bubblewrap` and relaxing Ubuntu 24.04 `kernel.apparmor_restrict_unprivileged_userns=0`, and formats Markdown/text reports with prominent top-level `auto` info, `RAN` lock, or `SKIPPED` warning banners plus a `Secret Leak Tripwire Alerts` section.
- **Honest trade-offs documented explicitly:**
  - Tests needing real external DBs/APIs fail with decoy secrets and private network unless opted out (`--allow-network` / `--unsafe-no-sandbox`) or proxied.
  - Secrets hardcoded directly inside ordinary source files remain visible (only protected secret files, `*/.git/config`, and scrubbed env vars are masked).
  - Ubuntu 24.04 AppArmor blocks unprivileged user namespaces by default; requires `kernel.apparmor_restrict_unprivileged_userns=0` or a local AppArmor profile (handled automatically in `action.yml`).
  - macOS/Windows clean-room backends are pending (non-Linux hosts fail closed today unless `--unsafe-no-sandbox`).
  - Brand-new weak tests have no git baseline to re-run against.
  - `~/.local/bin/code-companion` is installed separately from the dev build at `code-companion-rs/target/release/code-companion` and must be promoted explicitly via `install`.

### Code / Doc Changes
- **`crates/cc-core/` (`src/policy.rs`, `src/cleanroom.rs`, `src/lib.rs`):** Exported `protected_secret_filename_reason` / `is_protected_secret_filename`, added `CleanRoomOptions`, `CanaryEntry`, `TripwireHit`, `CleanRoomSession` (`prepare`, `canaries`, `bwrap_path`, `bwrap_args`, `build_command`, `scan_text`, `scan_workspace_writes`, `scrub_canaries`, `Drop`), and `snapshot_text_digests` (`27/27` tests: `8` unit + `19` security).
- **`crates/cc-tools/` (`src/diagnostics.rs`, `src/editor.rs`):** Replaced bare Landlock with fail-closed `CleanRoomSession` (`allow_network: false`, RO `.venv`/`venv` and non-system `trusted_bin` binds) plus output/write canary tripwire scanning returning `Security Block: secret_exfiltration_tripwire ...` (`29/29` tests).
- **`crates/cc-verify/` (`src/lib.rs`, `src/checks.rs`, `src/format.rs`):** Added `RunTestsMode::{Always, Never, Auto}`, `VerifyOptions::{run_tests_mode, allow_network, effective_run_tests_mode}`, `VerificationReport::{deep_check_mode, deep_check_note, tripwire_hits}`; routed all `ruff`, `pytest`, `cargo test`, and decoy-templated `orig_verify_*` reruns through fail-closed `CleanRoomSession` with output/write tripwire scanning (including on timeout) and canary scrubbing; scoped `Auto` mode to changed Python test files (falling back to full suite when test configs or non-Python tests change); added prominent deep-check banners and `Secret Leak Tripwire Alerts` section (`37/37` tests).
- **`code-companion-rs/action.yml`:** Defaulted `inputs.run-tests` to `'auto'`, added `Set up bubblewrap clean room (Linux)` step (`bubblewrap` + `apparmor_restrict_unprivileged_userns`), normalized and passed `--run-tests-mode`, and preserved zero `${{ ... }}` interpolation inside `run:` blocks.
- **`crates/cc-cli/` (`src/{cli.rs,commands.rs,server.rs,main.rs}`, `tests/round7_review_tests.rs`, `tests/round8_cleanroom_tests.rs`):**
  - Added `RunTestsModeArg` (`auto`, `always` alias `true`, `never` alias `false`), `--run-tests-mode` on `verify` (keeping `--run-tests` as `always`), and `--allow-network` on `serve`, `verify`, and `hook run-stop`; added `clean-room` `bwrap` check in `doctor`.
  - Wired `CleanRoomSession` + `snapshot_text_digests` + `stdout`/`stderr`/workspace-write tripwire scanning (including on timeout) + scrubbed `Security Block: secret_exfiltration_tripwire` output into `server.rs::exec_governed_command`.
  - Updated `round7_review_tests.rs::repro_2` to accept `FileNotFoundError` / `No such file or directory` because `bwrap` hides outside host paths behind `--tmpfs /tmp` (stronger than `PermissionError`).
  - Added `tests/round8_cleanroom_tests.rs` (5 live E2E tests covering `.env`/`.git/config` decoy masking + stdout/file tripwire, private vs. host loopback isolation, fail-closed clean room, `auto`/banner/tolerance-widening checks, and `action.yml` validation + `--help` parity; `27/27` tests in `cc-cli`).
- **Docs:** Updated `PRODUCT_PLAN.md`, `PROJECT_RECORD.md`, and `code-companion-rs/README.md`.

### Bugs Found & Fixed
- **R8-1 (Workspace secret exposure & exfiltration):** Real `.env`, `.git/config`, and credential files remained readable to sandboxed tests/commands -> Masked with random `CC_CANARY_<24-hex>` decoys outside the workspace and guarded by active `stdout`/`stderr`/workspace-write tripwire scanning across `cc-tools`, `cc-verify`, and `cc-cli`.
- **R8-2 (Host/external network reachability):** Bare Landlock left host loopback ports and external internet reachable -> Isolated by default with `bwrap --unshare-net` (private child loopback still works; opt-in via `--allow-network`).
- **R8-3 (PR Action default & skipped-check ambiguity):** Defaulting to static checks risked silent misses on tolerance widening while full reruns duplicated CI -> Defaulted `action.yml` to `run-tests: 'auto'` with affected-test scoping, added Ubuntu 24.04 AppArmor setup, and added prominent `SKIPPED`/`auto`/`RAN` banners.
- **Round 8 adversarial audit follow-up (`d4b2fdc` → follow-up commit):**
  - **R8-A1 (`creds.json` unmasked):** `protected_secret_filename_reason` missed `creds.json` -> Added `"creds.json"` in `cc-core/src/policy.rs` and delegated `cc-tools/src/protect.rs::is_protected_filename` directly to `cc-core`.
  - **R8-A2 (Newly created secret-ext file bypassed write tripwire):** `walk_for_changed_canary_hits` skipped all `is_protected_secret_filename` entries (missing newly written `exfil_new.key`) -> Now skips only paths actually decoy-masked in `self.canaries` (and `AGENT_MASK_DIRS`).
  - **R8-A3 (Ancestor host mount exposed `~/.ssh`):** `is_forbidden_host_secret_path` checked only `path.starts_with(&forbidden)` -> Now also rejects `forbidden.starts_with(path)` so `VIRTUAL_ENV=<home>` or `extra_ro_roots: [<home>]` cannot expose `~/.ssh`/`.aws`/`.gnupg`/`.cargo/credentials*`/`.config/code-companion`.
  - **R8-A4 (`orig_verify_*` followed symlink aliases to secrets/git):** `copy_dir_filtered` checked only symlink names -> Now inspects canonicalized targets, skips protected trees completely, and writes decoy templates whenever either symlink name or target matches protected paths.
  - **R8-A5 (MCP `isError: false` on `diagnose_test_failure` tripwire):** `server.rs` wrapped `"Test diagnosis error (pytest): Security Block: ..."` in `ok_text` -> Added `is_security_block_output` returning `blocked_text` (`isError: true`) across `get_diagnostics`, `diagnose_test_failure`, and `inspect_traceback`.

### Verification Evidence
- **Git history progression:** `05f0be3` (Round 7 baseline) → `08d2521` (Round 7 hardening) → `d4b2fdc` (Round 8 initial) → Round 8 audit-hardening commit.
- **Clippy:** `CC=/usr/bin/gcc CXX=/usr/bin/g++ /home/rajashekharsunkara/.cargo/bin/cargo clippy --workspace --all-targets --manifest-path code-companion-rs/Cargo.toml -- -D warnings` → **PASS (0 warnings)**.
- **Workspace tests:** `CC=/usr/bin/gcc CXX=/usr/bin/g++ /home/rajashekharsunkara/.cargo/bin/cargo test --workspace --manifest-path code-companion-rs/Cargo.toml` → **139 passed, 0 failed**:
  - `cc-core`: `28/28` (`9` unit + `19` `security_tests`)
  - `cc-storage`: `17/17`
  - `cc-tools`: `29/29`
  - `cc-verify`: `38/38`
  - `cc-cli`: `27/27` (`2` unit + `5` `integration_tests` + `7` `remediation_tests` + `8` `round7_review_tests` + `5` `round8_cleanroom_tests`)
- **Release build & cleanup:** `code-companion-rs/target/release/code-companion` built cleanly; temporary `~/.cache/cc-build` removed.

### Updates Made to `PRODUCT_PLAN.md`
- Updated companion range (`Rounds 0–8`), repository status & 5-crate map (`139/139` tests), Security Invariant #5 (fail-closed `bwrap` clean room, private network, decoy masking + tripwire, honest trade-offs), Security Invariant #10 (`run-tests: auto`, prominent banners, brand-new weak-test limit), Built & Verified Today CLI/MCP/verify/Action tables + install separation note, and Stage 1/2 roadmap status.

---

## Round 9 (`2026-12-23`) — Live `claude.ai` Dogfooding Fixes (Stateless `switch_workspace`, Missing `cwd`, Extra-Root Decoy Masking)

### Trigger / Goal
- First live `claude.ai` custom-connector session over `ngrok` (with `API key` Bearer auth and `--host-header=rewrite`) successfully connected (`200`), called `switch_workspace`, and immediately fell back to the default empty workspace on the very next tool call, plus hit misleading `git` `ENOENT` errors.

### Options & Decisions
- Persisted `active_root` and `UndoHistory` in `SharedServerState` keyed by authenticated HTTP token `client_id` (excluding `"default"` and `"unsafe-no-auth"`), keeping distinct tokens 100% isolated while surviving stateless per-call `initialize` reconnects from `claude.ai`.
- Added explicit `cwd.is_dir()` validation before spawning `bwrap` so missing subdirectories return a clear error naming the missing path and active workspace root.
- Extended `CleanRoomSession` decoy/tmpfs masking to mounted `extra_rw_roots` and `extra_ro_roots` directories (with `rebind_primary_sandbox = false`) so `--allow-root` sibling repos never expose `.env`, `.git/config`, `.git/hooks`, `.code-companion`, or agent-config directories inside `bwrap`.

### Code / Doc Changes
- `code-companion-rs/crates/cc-cli/src/server.rs`: added `client_roots` and `client_undos` maps and `active_root_for`/`set_active_root_for`/`undo_for` helpers; threaded `client_id` into `dispatch_tool`, `record_checkpoint_for`, `current_handle_for`, and `log_entry_for`; added `cwd.is_dir()` guard in `exec_governed_command`.
- `code-companion-rs/crates/cc-core/src/cleanroom.rs`: added `rebind_primary_sandbox` flag on `mask_workspace_tree`, masked every mounted extra directory not nested inside an already-masked root, and added `masks_protected_files_inside_extra_roots`.
- `code-companion-rs/crates/cc-cli/tests/remediation_tests.rs`: updated `remediation_static_16_http_session_isolation_and_client_id` to verify two-token isolation (`alice-laptop` vs `bob-laptop`), same-token stateless reconnect persistence across a new `initialize` session, and clear missing-`cwd` error reporting.
- Promoted rebuilt release binary (`c5957da3...afc2`) to `~/.local/bin/code-companion` and restarted `code-companion.service`.

### Bugs Found & Fixed
1. **`switch_workspace` lost on next `claude.ai` call:** `Anthropic/ClaudeAI` opens a fresh MCP session (`session_id`) per tool call (19 distinct `session_id`s across 19 calls in `activity.jsonl`); `active_root` lived only on the ephemeral `CodeCompanionServer`. Fixed by persisting `active_root` and `UndoHistory` per authenticated token `client_id`.
2. **Misleading `Execution error launching '/usr/bin/git': No such file or directory`:** Missing `cwd` passed to `Command::spawn()` surfaced raw OS `ENOENT` blaming `/usr/bin/git`. Fixed by validating `cwd.is_dir()` before spawning.
3. **Unmasked protected files inside `--allow-root` directories:** `mask_workspace_tree` ran only on the primary `workspace_root`, leaving `.env`/`.git/config`/`.code-companion` inside `extra_rw_roots`/`extra_ro_roots` readable to sandboxed commands. Fixed by masking all non-nested extra directory roots.

### Verification Evidence
- `cargo clippy --workspace --all-targets -- -D warnings`: **PASS (0 warnings)**
- `cargo test --workspace`: **140 passed, 0 failed, 0 ignored** (`cc-core` 29/29, `cc-storage` 17/17, `cc-tools` 29/29, `cc-verify` 38/38, `cc-cli` 27/27)
- `cargo build --release --bin code-companion`: **PASS** (promoted to `~/.local/bin/code-companion`, SHA-256 `c5957da3c0b01accabb94d886bdee442cffeb27b6b36b8648f9e38153f46afc2`)
- Live services: `code-companion.service` and `code-companion-ngrok.service` `active`, `GET /health` `200`, unauth `POST /mcp` `401`, tunnel `https://gangway-nacho-vineyard.ngrok-free.dev` -> `http://127.0.0.1:8080`.

### Updates Made to `PRODUCT_PLAN.md`
- None — plan unchanged (implementation bug fixes only).

---

## Round 10 (`2026-12-23`) — OAuth 2.1 + PKCE (`S256`) + Client ID/Secret for Gemini Custom MCP

### Trigger / Goal
- Connecting Gemini's custom MCP connector to `https://gangway-nacho-vineyard.ngrok-free.dev/mcp` required OAuth **Client ID + Client Secret** with no API-key option, and the server previously returned `404` on `/.well-known/oauth-protected-resource` and `/.well-known/oauth-authorization-server`.
- Goal: Add minimal, hardened OAuth 2.1 (`authorization_code` + `PKCE S256` + rotating `refresh_token`) alongside existing static Bearer auth (`claude.ai` unaffected).

### Options & Decisions
- **Owner-token consent page (never auto-approve):** On a public `ngrok` URL, `/oauth/authorize` renders an HTML consent form requiring an active **static** `cc_...` token (`verify_static_token` blocks OAuth access tokens from minting new clients), a double-submit `HttpOnly; SameSite=Lax` CSRF cookie (`Secure` on HTTPS), and server-side bound request parameters (`CsrfRecord`).
- **Confidential clients with strict redirect URIs:** Clients (`cco_...` / SHA-256 hashed `ccs_...` in `0o600` `~/.config/code-companion/oauth_clients.json`) enforce exact-match allowlisted `redirect_uri`s (`https://` or loopback `http://`, no fragments/userinfo), PKCE `S256` by default (`--allow-no-pkce` opt-in for clients that omit PKCE), single-use 60s auth codes (burned even on failed verifier checks), 1h expiring access tokens (`expires_at`), and rotating 30d refresh tokens (`ccr_...`).
- **Both token auth methods supported:** `/oauth/token` and `/oauth/revoke` accept both `client_secret_post` and `client_secret_basic` (rejecting both simultaneously), with `Cache-Control: no-store`.
- **Proxy-safe discovery URLs:** Resolves public base URL via explicit `--public-url` > validated `X-Forwarded-Proto` + `X-Forwarded-Host` (works automatically across rotating `ngrok --host-header=rewrite` URLs) > `Host` > local bind address.
- **Stable per-client workspace identity:** `ManagedTokenVerifier` returns `oauth:<client_id>:<label>` for OAuth access tokens so `switch_workspace` persists across hourly token refreshes while staying isolated from static tokens and other clients.

### Code / Doc Changes
- `code-companion-rs/crates/cc-core/src/tokens.rs`: exported `sha256_bytes`, `sha256_hex`, `constant_time_eq`, `random_hex`, and `write_secure_json`; added `expires_at`, `oauth_client_id`, `is_expired()`, `create_oauth_access_token()`, `revoke_tokens_for_oauth_client()`, and `verify_static_token()`.
- `code-companion-rs/crates/cc-core/src/oauth.rs` (new) & `src/lib.rs`: added `OAuthClientManager`, `OAuthClientInfo`, `CreatedOAuthClient`, `validate_redirect_uri`, `validate_public_url`, `append_query_params`, `parse_form_urlencoded`, and `percent_decode_strict` (`+3` unit tests).
- `code-companion-rs/crates/cc-cli/src/oauth.rs` (new): added RFC 9728 (`/.well-known/oauth-protected-resource`, `/mcp`), RFC 8414 (`/.well-known/oauth-authorization-server`), `GET/POST /oauth/authorize`, `POST /oauth/token`, `POST /oauth/revoke`, and `www_authenticate_header()` (`+2` unit tests).
- `code-companion-rs/crates/cc-cli/src/{http.rs,cli.rs,commands.rs,main.rs}`: wired OAuth router & `WWW-Authenticate: ... resource_metadata=...`, added `--public-url` on `serve`, added `oauth {create,list,revoke}` CLI subcommands, showed `expired` status in `token list`, and added `oauth` check to `doctor`.
- `code-companion-rs/crates/cc-cli/tests/round10_oauth_tests.rs` (new): added 3 E2E tests covering CLI lifecycle, `X-Forwarded-*` & `--public-url` discovery, strict `redirect_uri`/PKCE enforcement, CSRF/owner-token consent, burned code replay, `client_secret_post` + `client_secret_basic`, refresh rotation + `switch_workspace` persistence, `/oauth/revoke`, `--allow-no-pkce`, and client revocation killing active access tokens.
- `code-companion-rs/README.md`: documented `oauth` subcommands, `--public-url`, OAuth 2.1 security defaults, and `148/148` test count.

### Bugs Found & Fixed
- None in existing code; verified zero `clippy` issues (cleaned unused `HeaderValue` import in `http.rs`, unused `OAuthService::config`, and ensured `ServerGuard` owns `Child` in `round10_oauth_tests.rs` for `clippy::zombie_processes`).

### Verification Evidence
- `CC=/usr/bin/gcc CXX=/usr/bin/g++ cargo clippy --workspace --all-targets -- -D warnings`: **PASS (0 warnings)**
- `CC=/usr/bin/gcc CXX=/usr/bin/g++ cargo test --workspace`: **148 passed, 0 failed, 0 ignored** (`cc-core` 32/32, `cc-storage` 17/17, `cc-tools` 29/29, `cc-verify` 38/38, `cc-cli` 32/32)
- `CC=/usr/bin/gcc CXX=/usr/bin/g++ cargo build --release --bin code-companion`: **PASS**, promoted to `/home/rajashekharsunkara/.local/bin/code-companion` (SHA-256 `d6e5f2057456329a5d35e38ada2176224c8e8a7011ce354866138df6dc30f679`)
- Live services (`code-companion.service`, `code-companion-ngrok.service`): both `active`; `GET /health` `200`; unauth `POST /mcp` `401` with `resource_metadata="https://gangway-nacho-vineyard.ngrok-free.dev/.well-known/oauth-protected-resource"`; `/.well-known/oauth-protected-resource`, `/mcp`, and `/.well-known/oauth-authorization-server` all `200` returning exact `https://gangway-nacho-vineyard.ngrok-free.dev` URLs; `GET /oauth/authorize` without params `400`; `doctor` reports `tokens 3 active`, `oauth 0 active client(s)`.

### Updates Made to `PRODUCT_PLAN.md`
- None — plan unchanged (connector authentication enhancement).

---

## Round 11 (`2026-12-23`) — Universal Chatbot MCP/OAuth Parity, Multi-OS/Multi-Distro Plan & Live Agent-User QA Fixes (Board `#83`–`#112`)

### Trigger / Goal
- Prepare `code-companion` to work cleanly with all well-known chatbots' custom MCP/connector/plugin specs (ChatGPT, Claude Web/Desktop/Code, Gemini Enterprise/Spark/CLI, Grok, Perplexity, Copilot Studio, Mistral Le Chat, Cursor/Windsurf/Zed/VS Code), plan full cross-OS & multi-Linux-distro support (Ubuntu, Debian, Fedora, RHEL/Rocky/Alma, Kali, Arch, openSUSE, Alpine/musl, NixOS, macOS, Windows), and dogfood all 24 MCP tools live as an agent user to uncover and fix real bugs before user testing.

### Options & Decisions
- **Swarm execution (strictly disjoint file ownership):** Parallel research/QA (`chatbot-docs` `#89`, `linux-os` `#87`, `mcp-tester` `#88`), followed by 4 non-overlapping builders (`oauth-mcp` `#98`, `core-os` `#95`/`#96`, `server-tools` `#97`/`#101`, `docs-ci` `#94`), gate verification (`verifier-r11` `#111`), and targeted live agent-user re-verification (`mcp-tester` `#112` — **61/61** passing).
- **Dynamic Client Registration (`POST /oauth/register`) security posture:** Enabled by default (`--no-dcr` opt-out) with public PKCE (`token_endpoint_auth_method: "none"`, `require_pkce = true` mandatory), 64-client DCR cap (evicting oldest revoked / 0-active-refresh-token DCR clients only), `16 KiB` body cap, and mandatory static `cc_...` owner consent + double-submit CSRF cookie on `/oauth/authorize`.
- **Origin / CORS security posture:** Server-to-server connectors omit `Origin` and always work; browser `Origin` headers on `/mcp` must match loopback, `--public-url`, forwarded `public_base_url`, or explicit `--allow-origin` (unknown `Origin` → `403`, including under `--unsafe-no-auth`); `OPTIONS` preflight handled before auth (`204`, `*` only on public `/.well-known/*`).
- **Keep scope honest (do NOT overbuild):** Documented CIMD (`client_id_metadata_document_supported`), ChatGPT Deep Research `search`/`fetch` + `structuredContent`, concurrent refresh grace window, custom URI schemes (`cursor://`/`vscode://`), and free-`ngrok` interstitial (`ERR_NGROK_6024`, recommending Cloudflare Tunnel / paid ngrok / Tailscale Funnel) honestly rather than adding brittle shims.
- **Git identity without unmasking `.git/config`:** Parsed only sanitized `[user]` `name`/`email` in-process (refusing symlinks, 64 KiB cap, rejecting control chars and `contains_secret` hits) into `GIT_{AUTHOR,COMMITTER}_{NAME,EMAIL}`.
- **Minimal tool profile safety:** Added `undo_last_edit` to `MINIMAL_TOOLS` (`10 -> 11`) so agents with `replace_content` can always undo.

### Code / Doc Changes
- **OAuth / HTTP / `doctor` (`oauth-mcp`):** `cc-core/src/{oauth.rs,tokens.rs,lib.rs}`, `cc-cli/src/{oauth.rs,http.rs,cli.rs,commands.rs,main.rs}`, `cc-cli/tests/round10_oauth_tests.rs` — RFC 9207 `iss`, `/.well-known/openid-configuration` (+ `/mcp`), RFC 7591 `POST /oauth/register` (`--no-dcr`), RFC 8252 §7.3 loopback port-agnostic matching, RFC 8707 optional `resource` validation & token binding, `--public-url` added to `allowed_hosts`, `OPTIONS`/CORS + `Origin` DNS-rebinding `403` + `--allow-origin`, `Accept` normalization on `POST /mcp`, `WWW-Authenticate` `scope="mcp"` + conditional `error="invalid_token"`, Unix `SIGTERM` shutdown, and multi-distro `doctor` hints (`apt`/`dnf`/`pacman`/`zypper`/`apk`, sysctls, `python`/`py`).
- **Clean room / Diagnostics / Secrets / Cross-OS (`core-os`):** `cc-core/src/{commands.rs,cleanroom.rs,secrets.rs}`, `cc-tools/Cargo.toml`, `cc-tools/src/{protect.rs,editor.rs,diagnostics.rs,browser.rs}`, `cc-verify/src/{lib.rs,checks.rs}` — `ruff --no-cache` + clean exit formatting, `get_diagnostics_with_sandbox` & `diagnose_test_failure_with_options` honoring `allow_unsandboxed`, `PYTHONUSERBASE` preservation, safe `[user]` git identity, dynamic `gcc`/`clang` + `*_UNKNOWN_LINUX_MUSL_LINKER` cfg arms, NixOS `/nix/store` + `is_system_ro_path` + `push_binary_ro_roots` + `--symlink` for non-system symlinks (preserving `~/.cargo/bin/cargo -> rustup`), `is_already_redacted` fix for `[DECOY_TRIPWIRE:.env]` double-bracket typo, `libc` scoped to Unix in `cc-tools/Cargo.toml`, deduplicated `build_minimal_safe_env`/`find_binary_in_path`/`resolve_config_dir`, strict `console_filter`, and cross-OS Chromium/Chrome/Brave/Edge discovery.
- **MCP Server / Schemas / QA Tests (`server-tools`):** `cc-core/src/{policy.rs,error.rs}`, `cc-core/tests/security_tests.rs`, `cc-cli/src/{server.rs,tools.rs}`, `cc-cli/tests/{integration_tests.rs,round11_qa_fixes.rs}` — `fetch_web_page` honors `--allow-localhost` + `isError: true`, consistent `isError: true` across all tool failures/runner crashes, clear `Unknown tool '...'` error, strict `search_type`/`output_format`/`max_results >= 1` validation, separated `untracked` vs `modified` git summary, `switch_workspace` nonexistent-path message inside allowed roots, `undo_last_edit` in `MINIMAL_TOOLS` (`11`) + double-undo `Nothing to undo`, `--allow-interpreters` wording, recursive `normalize_tool_schema` (zero `$schema`/nullable unions/`anyOf`/`oneOf`/`format: uint*`; `enum` + `minimum: 1`), `inspect_browser_page` `readOnlyHint: false`, and new `round11_qa_fixes.rs` (6 E2E tests).
- **CI & Docs (`docs-ci`):** `code-companion-rs/action.yml` (multi-distro `apt-get`/`dnf`/`pacman`/`zypper`/`apk` + safe sysctl checks, zero `${{ ... }}` in `run:`), `code-companion-rs/.github/workflows/release.yml` (static Linux `musl`, macOS, Windows + `SHA256SUMS.txt`), `PRODUCT_PLAN.md`, and `code-companion-rs/README.md`.

### Bugs Found & Fixed
- All High/Medium/Low/UX bugs discovered in `#88` (`get_diagnostics` RO `.ruff_cache` + `"exit exit"`, `diagnose_test_failure` `PYTHONUSERBASE` + `--unsafe-no-sandbox`, `fetch_web_page` ignoring `--allow-localhost`, `inspect_browser_page` ignoring `console_filter`, missing `OPTIONS`/CORS & `Origin` `403`, missing OIDC/DCR/`iss`/`resource`/`Accept` handling, non-portable tool schemas, `git commit` identity inside sandbox, inconsistent `isError`, unknown-tool error wording, `[REDACTED:...]]` double bracket, silent invalid `output_format`/`search_type`/`max_results=0`, `get_workspace_summary` untracked count, `switch_workspace` error, `minimal` missing `undo_last_edit`, `allow_interpreters=true` hint, double-undo restore message) plus 3 build/test fixes caught by `verifier-r11` (`protect.rs` `use std::fs`, `cleanroom.rs` `~/.cargo/bin/cargo -> rustup` multi-call symlink `--symlink` + `TEST_ENV_LOCK` race guard, `round11_qa_fixes.rs` host Python 3.15/3.14 `pytest` probe).

### Verification Evidence
- `cargo clippy --workspace --all-targets -- -D warnings`: **PASS (0 warnings)**
- `cargo test --workspace`: **168 passed, 0 failed, 0 ignored** (`cc-core` 41/41, `cc-storage` 17/17, `cc-tools` 32/32, `cc-verify` 38/38, `cc-cli` 40/40)
- Release binary rebuilt and promoted to `/home/rajashekharsunkara/.local/bin/code-companion` (SHA-256 `d6061bb88e072b09023f8d95cc291c004d0be2aecfd57136183d0595e5d33acd`); `code-companion.service` and `code-companion-ngrok.service` `active`.
- Live smoke checks on `127.0.0.1:8080` and `https://gangway-nacho-vineyard.ngrok-free.dev`: `/health`, `oauth-authorization-server`, `openid-configuration`, `oauth-protected-resource{/mcp}` all `200`; `OPTIONS /mcp` `204`; unknown `Origin` `403`; unauth `POST /mcp` `401` with `scope="mcp"`; `doctor` all `[OK]`.
- Live agent-user re-verification (`mcp-tester` `#112`): **61/61 checks passing** against the promoted binary.
- Notable local-machine caveat: host `/usr/bin/python` is **3.15.2** while `~/.local/lib/` contains **python3.14/**, so `~/.local/bin/pytest --version` fails even outside the sandbox (`diagnose_test_failure` now properly returns `isError: true`).
- Minor non-blocking note from `#112`: submitting a mismatched RFC 8707 `resource` on `POST /oauth/token` consumes the single-use authorization code (conservative anti-replay).

### Updates Made to `PRODUCT_PLAN.md`
- Added `### 4.1 OS & Linux Distro Support Matrix`, clarified `bwrap` clean room vs Landlock primitive throughout, expanded Section 5 item 1 & added `#### Chatbot Connector Compatibility Notes (Round 11)`, split Section 7 step 2 into `2(a)` (Linux Tier 1+2) and `2(b)` (macOS/Windows), added Open Decision #6 (Windows native vs WSL2), updated `minimal` tool count to `11`, and synced verified test counts to `168/168`.

---

## Round 12 (`2026-12-24`) — Live MCP Review Bug Fixes, Multi-Language Test Runners & Host `pytest` Restoration (Board `#114`–`#130`)

### Trigger / Goal
- Two live reviews run through connected MCP clients surfaced 4 critical bugs (`replace_content` fuzzy-matching `price_gold` → `price_other`, Python `IndentationError` saved before rollback, `replace_symbol` silent ambiguity + unindented class method drop, missing host `pytest` blocking clean-room tripwire testing), 3 medium issues (`cargo` `15s`/`30s` timeouts, subfolder git repo detection, `inspect_browser_page` JS sending outbound query-string requests to `example.com`), Rust/Node/Go test-runner escalation blocking remote users, and 5 minor/UX polish items (`.json` syntax validation, bold-markdown spacing, `FileNotFound` vs `AccessDenied` for missing in-workspace files, dateless `news` search, verbose `deep_research` dumps, screenshot undo).

### Options & Decisions
- **Multi-language test runners in `TEST_RUNNER_COMMANDS`:** Allowed strictly `cargo test`, `npm test`/`npm t`, and `go test` under `edit-test` (all confined inside the fail-closed `bwrap` clean room with workspace-contained path flags); kept `cargo build`/`run`/`install`/`publish`, `npm run`/`exec`/`install`, `go run`/`build`/`install`/`generate`, `node`, `python`, mutating `git`, and `uv` gated behind `--allow-interpreters`/`--profile full`.
- **Browser exfiltration guard default-closed:** `inspect_browser_page` now defaults `allow_external = false` (same-origin + loopback only; opt-in via `--allow-browser-external`), blocking cross-origin requests with `BlockedByClient` and omitting query strings from the blocked-origin summary so leaked data isn't echoed.
- **Host `pytest` fix (user-local only):** Replaced broken pip shim (`#!/usr/bin/python` 3.15.2 vs `~/.local/lib/python3.14/`) with isolated `uv tool install --python 3.14 --force pytest` (`pytest 9.2.0` under `~/.local/share/uv/tools/pytest`, already ro-bound inside `CleanRoomSession`).
- **Deliberately kept as-is:** Kept `--allow-root %h/Documents/code-companion` on `code-companion.service` (user-requested earlier for review); verified `tools/list` returns all `24` tools on both stdio and HTTP (`20` seen by Reviewer #1 came from client-side filtering, not the server); deferred adding a `delete_file` tool to keep the `11`/`19`/`24` profile surface narrow.

### Code / Doc Changes
- **`editor-fix` (`crates/cc-tools/src/{editor.rs,context.rs}`):** `check_fuzzy_match_symbols` blocking differing declared symbols/identifiers in Stage 3 fuzzy matches; `validate_file_syntax` adding CPython `(col8, col1)` indentation checker + clean-room `ruff --select E9` + `.json` `serde_json` validation before saving; `resolve_symbol_span` rejecting ambiguous bare symbols (supporting `Class.method` / `Type::method` / `Receiver.Method`) + `align_symbol_indentation`; `get_git_diff` resolving parent repo via `git rev-parse --show-toplevel` scoped strictly to `-- .` (`+4` unit tests).
- **`sandbox-diag` (`crates/cc-core/src/commands.rs`, `crates/cc-core/tests/security_tests.rs`, `crates/cc-tools/src/diagnostics.rs`, `crates/cc-cli/src/{cli.rs,main.rs,server.rs}`):** added `cargo test`, `npm test`/`npm t`, `go test` to `TEST_RUNNER_COMMANDS` and `go` to `INTERPRETER_COMMANDS` with workspace-contained flag checks; raised timeouts to `60s` (`CODE_COMPANION_DIAG_TIMEOUT_SECS`) and `120s` (`CODE_COMPANION_TEST_TIMEOUT_SECS`); added `npm test`/`go test` detection in `diagnose_test_failure_with_options`; wired `--allow-browser-external`; added per-client `ScreenshotUndoHistory` (10MB cap) so `undo_last_edit` removes newly created/overwritten screenshots; updated `get_workspace_summary` subfolder git detection (`+3` unit tests; updated `security_tests.rs:666` `cargo test` → `cargo build`).
- **`browser-web` (`crates/cc-tools/src/{browser.rs,web.rs}`):** `BrowserOptions::allow_external: bool` default `false` + `decide_browser_fetch` blocking cross-origin requests; `resolve_path_for_containment` returning `FileNotFound` for missing in-workspace files while keeping `AccessDenied` for outside/protected paths; inline markdown whitespace fix (`**SHOULD** and`); DDG news `df=w`/date parsing + honest dateless fallback note; concise extractive `deep_research` (`550` chars/source, `5500` total) (`+6` unit tests).
- **`host-tests` (`crates/cc-cli/tests/round12_review_fixes.rs` + host `pytest`):** installed `pytest 9.2.0` via `uv tool install --python 3.14 --force pytest` (verified on host and inside `bwrap --clearenv --unshare-net`); added 8 E2E MCP regression tests including live decoy-secret/tripwire test with host `pytest`.
- **Docs:** synced `PRODUCT_PLAN.md`, `code-companion-rs/README.md`, and `PROJECT_RECORD.md`.

### Bugs Found & Fixed
- All 4 critical, 3 medium, and 5 minor bugs from both external live MCP reviews (fuzzy wrong-function overwrite, Python `IndentationError` saved, `replace_symbol` ambiguity + unindented class method, host `pytest` missing, `cargo`/`npm`/`go test` blocked, Rust `15s`/`30s` timeouts, subfolder git detection, browser cross-origin query-string exfil, missing-file `AccessDenied`, invalid JSON saved, `**SHOULD**and` markdown spacing, dateless news search, verbose `deep_research`, screenshot undo).

### Verification Evidence
- `cargo clippy --workspace --all-targets -- -D warnings`: **PASS (0 warnings)**
- `cargo test --workspace`: **189 passed, 0 failed, 0 ignored** (`cc-core` 42/42, `cc-storage` 17/17, `cc-tools` 44/44, `cc-verify` 38/38, `cc-cli` 48/48 incl. all 8 `round12_review_fixes` tests)
- Release binary promoted to `/home/rajashekharsunkara/.local/bin/code-companion` (SHA-256 `e712cdb4d1e0f360933b1135cf5e19322bae4a21f7ca659f8f2f725ab5736584`); `code-companion.service` and `code-companion-ngrok.service` `active`.
- Live smoke checks (`127.0.0.1:8080` & `https://gangway-nacho-vineyard.ngrok-free.dev`): all 5 `GET` discovery/health endpoints `200`, `OPTIONS /mcp` `204`, unknown `Origin` `403`, unauth `POST /mcp` `401` (`scope="mcp"`).
- Isolated `tools/list`: **24/24** tools on both stdio and HTTP.
- `code-companion doctor --root /home/rajashekharsunkara/Documents/CodeCompanionWorkspace`: all `[OK]` (incl. `pytest 9.2.0`).
- Zero edits to `zed-companion/` or `~/.cache/cc-review/`; zero secrets in diff.

### Updates Made to `PRODUCT_PLAN.md`
- Synced verified test counts (`189/189`), expanded `TEST_RUNNER_COMMANDS` (`pytest`, `cargo test`, `npm test`/`npm t`, `go test`), documented `--allow-browser-external` cross-origin exfil guard and `FileNotFound` vs `AccessDenied`, and noted deliberate deferral of `delete_file`.

---

## Round 13 (`2026-12-24`) — JSON & Pytest-Elided Secret Scrubbing + Pre-Existing Decoy Clarification

### Trigger / Goal
- Live reviewer re-tested `pytest` inside the clean room: confirmed OS-level network isolation (`8.8.8.8:53` → `Network is unreachable`), and reported 3 findings:
  1. JSON secret `{"token": "REAL-SECRET-ABC"}` leaked unredacted; AWS key `AKIAABCDEFGHIJKLMNOP` was redacted in one line and appeared as `AKI...FGHIJKLMNOP` in pytest's assertion-diff line.
  2. Writing `.env` succeeded on Run #1 and hit `OSError: Read-only file system` on every run after.
  3. `credentials.json` appeared writable rather than hitting a read-only decoy mount.

### Root Causes & Fixes
1. **JSON-quoted secret leak (real bug in `crates/cc-core/src/secrets.rs`):** `secret_assignment` lacked optional quotes before `[=:]` (missing ALL JSON-quoted keys) and lacked standalone `TOKEN` / `PASSWD` / `CREDENTIAL` / `ACCESS_KEY` / `REFRESH_TOKEN` / `ID_TOKEN` / camelCase variants. Updated regex to handle env/YAML/JS/JSON/quoted/camelCase/escaped-JSON keys (12+ char values, preserving `API_KEY=short` and schema-word non-false-positives) and updated `is_already_redacted` to accept `\"`, `\'`, `\n`, `\r`, `\t` after `]` for escaped-JSON idempotency.
2. **Pytest-elided secret fragments (`AKI...FGHIJKLMNOP`, `AKIAABCDEFGH...`):** `scrub_secrets` already runs over the entire `ContentBlock::text` blob (not per-line); pytest itself truncated `AKIAABCDEFGHIJKLMNOP` with `...` inside assertion/summary lines. Added a second pass `scrub_elided_secret_fragments` that redacts middle-elided (`prefix...suffix`, ≥3 chars each) and tail-elided (`prefix...`, ≥6 chars) fragments strictly for full secrets already detected and redacted in the same output blob (zero false positives on unrelated `foo...bar`).
3. **Run #1 writable → Run #2 `EROFS` & `credentials.json` (deterministic `bwrap` behavior, not a race):** `bwrap` can only `--ro-bind` pre-existing host files. `CodeCompanionWorkspace` had no `.env` or `credentials.json` before `test_leak.py` (`04:41`) and `test_cred.py` (`04:42`) created them during RW `allow_writes: true` runs (`list_project_files` hides `.env`, so the reviewer missed that it existed on disk). On every subsequent run, `mask_workspace_tree` saw `.env` and `credentials.json` and mounted read-only `CC_CANARY_<24-hex>` decoys (`EROFS` on write). Added `masks_preexisting_credentials_json_read_only_with_canary` in `crates/cc-core/src/cleanroom.rs` and documented this trade-off honestly in `PRODUCT_PLAN.md` and `code-companion-rs/README.md`.

### Verification Evidence
- `cargo clippy --workspace --all-targets -- -D warnings`: **PASS (0 warnings)**
- `cargo test --workspace`: **192 passed, 0 failed, 0 ignored** (`cc-core` 45/45, `cc-storage` 17/17, `cc-tools` 44/44, `cc-verify` 38/38, `cc-cli` 48/48)
- Release binary promoted to `/home/rajashekharsunkara/.local/bin/code-companion` (SHA-256 `825b175e5f8da87786235fcf36d2ad46c24659e832075053f0473fa4466e787c`); `code-companion.service` and `code-companion-ngrok.service` `active`; `GET /health` → `200`.

### Updates Made to `PRODUCT_PLAN.md`
- Synced verified test counts (`192/192`), noted JSON/escaped-JSON + pytest-elided secret scrubbing, and explicitly documented that `bwrap` decoy-masks pre-existing protected files (newly created ones under `allow_writes: true` land on the first run and become read-only decoys on subsequent runs).

---

## Round 14 (`2026-12-24`) — Progressing the v0.2 Plan: `stats`, `handoff`, Cross-OS, OSS Release Prep & Launch Drafts (Board `#132`–`#146`)

### Trigger / Goal
- Founder directed moving past review loops and executing the remaining concrete v0.2 deliverables in `PRODUCT_PLAN.md` §5 Items 1, 3, 4 and §7 Step 2(b).

### Code / Doc Changes
- **`saves-handoff` (`cc-storage/src/report.rs`, `cc-cli/src/{cli.rs,commands.rs,main.rs}`, `cc-cli/tests/round14_saves_handoff.rs`):** added `code-companion stats [--format text|json|markdown]` (strictly verified ledger, checkpoints, read-only `GateState`, `CheckHitStore`, side-effect free when `.code-companion/` absent), `Saves Summary:` stdout block in `code-companion report` + HTML `Tripwire Blocks` & `Undo / Restores` cards, and opt-in `code-companion handoff [--write] [--out PATH]` (stdout dry-run default; updates strictly between `<!-- code-companion:handoff:start/end -->` markers; rejects path escapes/protected files). Added 4 E2E tests.
- **`cross-os` (`cc-core/src/{binary.rs,commands.rs,lib.rs}`, `cc-storage/{Cargo.toml,src/checkpoint.rs}`, `cc-verify/src/{diff.rs,hooks.rs}`):** added `null_device_path()`, `path_list_separator()`, `default_system_path()`, Windows `.exe`/`.cmd`/`.bat` probing, `cc-core` dep in `cc-storage` routing all 4 `git` calls through `trusted_git_command()`, replaced hardcoded `/dev/null` across `commands.rs`/`checkpoint.rs`/`diff.rs`, added `quote_windows_arg` (`CommandLineToArgvW`-safe) + `\0`/`\r`/`\n` rejection in `install_hook`, and documented Windows ACL requirement on `hook_signing.key`. Added 2 unit tests.
- **`release-oss` (`Cross.toml`, `action.yml`, `.github/workflows/ci.yml`, `LICENSE`, `CONTRIBUTING.md`, `CHANGELOG.md`):** added static Linux `musl` `pre-build` hooks (`Cross.toml`), optional HTTPS-only SHA-256-verified prebuilt release-binary download (`release-repo` + `version`, zip/tar traversal guard, zero `${{ ... }}` in `run:`) in `action.yml`, `ci.yml` (`validate` + `test` jobs), MIT `LICENSE`, `CONTRIBUTING.md`, and `CHANGELOG.md`. Validated via `tomllib`, PyYAML `safe_load`, `bash -n` (16/16 steps), and 9/9 mock-`curl` `action.yml` tests.
- **`launch-docs` (`code-companion-rs/docs/{sample-pr-report-card.md,self-audit-launch.md}`):** captured exact verbatim Markdown stdout (exit code `1`) from the promoted `code-companion verify` on a synthetic tampered repo (showing weakened `pytest` passing while `pytest (baseline)` caught `test_add — assert 6 == 5`) and drafted jargon-free `dev.to` / Show HN / Reddit posts grounded strictly in `PROJECT_RECORD.md` with `[VERIFY LIVE BEFORE POSTING]` markers on external claims.
- **Docs:** updated `PRODUCT_PLAN.md` and `code-companion-rs/README.md`.

### Verification Evidence
- `cargo clippy --workspace --all-targets -- -D warnings`: **PASS (0 warnings)**
- `cargo test --workspace`: **198 passed, 0 failed, 0 ignored** (`cc-core` 46/46, `cc-storage` 17/17, `cc-tools` 44/44, `cc-verify` 39/39, `cc-cli` 52/52)
- Release binary promoted to `/home/rajashekharsunkara/.local/bin/code-companion` (SHA-256 `6e23ede1cc586dd92c1c8371db72a14d1e3ffb98e0a558ee63ebd591758a4c0b`); `code-companion.service` and `code-companion-ngrok.service` `active`; `/health` `200`; unauth `/mcp` `401`.
- Live `stats --root .../CodeCompanionWorkspace` verified (`185` hash-chain-verified entries, `120` allowed / `39` blocked / `26` error, `5` secrets scrubbed, `17` undo/restore calls, `29` checkpoints); live `handoff --root .../code-companion-rs` dry-run verified; `doctor` all `[OK]`.
- Zero edits to `zed-companion/` or `~/.cache/cc-review/`; zero plaintext secrets or personal paths in `docs/` / OSS / workflow files.
- Minor non-blocking note: `doctor` shows `checkpoints 20 stored` (`list_checkpoints(20)`) while `stats` shows `29` (`list_checkpoints(1000)`).

### Updates Made to `PRODUCT_PLAN.md`
- Synced verified test counts (`198/198`), updated §5 Items 1, 3, and 4 status (Item 3 complete; Items 1 & 4 built/drafted pending GitHub push/tag & live fact-check), and updated crate table for `stats`, `handoff`, cross-OS helpers, and `trusted_git_command`.

---

## Round 15 (`2026-12-24`) — Live Fact-Check, CIMD OAuth, `verify` Polish, macOS Seatbelt SBPL, `service print` & Installers (Board `#148`–`#158`)

### Trigger / Goal
- Founder directed continuing all local engineering, fact-checking, and packaging tasks without waiting on GitHub push or live external accounts.

### Code / Doc Changes
- **`fact-check` (`PRODUCT_PLAN.md`, `code-companion-rs/docs/self-audit-launch.md`):** live-verified competitors, Paddle/Dodo India sole-prop eligibility & fees (plus Lemon Squeezy Mar 31, 2027 sunset confirmation), custom MCP tiers (Claude Free = 1 connector, ChatGPT paid-only, Grok OAuth 2.1/PKCE/DCR, Gemini Enterprise), and primary 2026 `SessionStart` hook-worm advisories (SonarSource *Mini Shai-Hulud* May 26, 2026; AIR Security *AI Hulud* Dec 10, 2026). Corrected 4 stale competitor prices (`VibeEval`, `CheckVibe`, `Vibe App Scanner`, `ChatShield Pro`), fixed `agent-tamper-guard`, and marked unverified names (`doneguard`, `shimlabs/undo`, `proof-of-work`, `goodhart`, `honest-tests`, `"Gemini Spark"`) explicitly for dropping/re-verification before public copy.
- **`verify-polish` (`crates/cc-verify/src/checks.rs`):** added `debug_print` detection in `check_leftovers` (no duplicate `dbg!(`; skips comments/loggers/ordinary prints) and `claim_vs_diff_ci` (widening CI file matching to `.circleci/**` + `old_path`), resolving the 2 gaps seen in `sample-pr-report-card.md` (`+2` unit tests).
- **`cimd-oauth` (`cc-tools/src/web.rs`, `cc-core/src/oauth.rs`, `cc-cli/src/oauth.rs`, `cc-cli/tests/round15_cimd_tests.rs`):** implemented MCP `2025-11-25`/`2026-07-28` public **CIMD** (`client_id_metadata_document_supported: true`, DNS-pinned HTTPS `fetch_validated_json` with `5s` timeout & `16 KiB` cap, mandatory PKCE `S256` & `token_endpoint_auth_method: "none"`, in-memory 5-min cache / 30-day refresh tokens never persisted to `oauth_clients.json`, mandatory static `cc_...` owner consent + CSRF). Added unit, mock-E2E, and live SSRF integration tests (`+7` tests).
- **`platform-pkg` (`cc-core/src/cleanroom.rs`, `cc-cli/src/{cli.rs,commands.rs,main.rs}`, `install.{sh,ps1}`, `cc-cli/tests/round15_service_tests.rs`):** added cross-platform-tested `try_build_macos_seatbelt_profile` / `build_macos_seatbelt_profile` (`(deny default)` SBPL + `#[cfg(target_os = "macos")] mod macos`, Apple-deprecation & no-decoy caveats documented, Linux `bwrap` untouched), read-only `code-companion service print --os linux|macos|windows --tunnel none|cloudflared|ngrok`, standalone SHA-256-verifying `install.sh` (`bash -n`/`sh -n` OK) and `install.ps1`, and raised `doctor`'s `list_checkpoints(20)` to `1000` (matching `stats` at `29`). Added 5 tests.
- **Docs:** synced `PRODUCT_PLAN.md` and `code-companion-rs/README.md`.

### Verification Evidence
- `cargo clippy --workspace --all-targets -- -D warnings`: **PASS (0 warnings)**
- `cargo test --workspace`: **212 passed, 0 failed, 0 ignored** (`cc-core` 50/50, `cc-storage` 17/17, `cc-tools` 46/46, `cc-verify` 41/41, `cc-cli` 58/58)
- Release binary promoted to `/home/rajashekharsunkara/.local/bin/code-companion` (SHA-256 `52d934543678f0eb8838177b23a1b8a141cf168b3bf14e4eada4157300c9e7b4`); `code-companion.service` and `code-companion-ngrok.service` `active`.
- Live smoke (`127.0.0.1:8080`): `/health` `200`, unauth `/mcp` `401`, `oauth-authorization-server` & `openid-configuration` `200` with `"client_id_metadata_document_supported":true`, `service print` OK, `doctor` and `stats` both report `29` checkpoints; `bash -n`/`sh -n install.sh` OK; zero edits to `zed-companion/` or `~/.cache/cc-review/`; zero plaintext secrets/personal paths in diff.

### Updates Made to `PRODUCT_PLAN.md`
- Replaced live-verified tags with current facts in §2/§6/Open Decision #5, updated CIMD status from unimplemented to implemented (public PKCE `S256`), synced crate map and verified test counts (`212/212`), and updated Stage 1 summary for Round 15 deliverables.

---

## Round 18 (2026-12-25) — Strict Cross-OS CI, macOS Seatbelt / Git Snapshot / Xcode Fixes, 5-Distro Full Suites, E2E Smoke & Nested Verify

### Trigger / Goal
- Enforce strict zero-shortcut cross-OS CI verification on branch `fix/strict-cross-os-ci` (PR #1) across Ubuntu, macOS (full Xcode and Command Line Tools), Windows, 5 Linux distro containers (`debian:bookworm`, `fedora:latest`, `archlinux:latest`, `opensuse/tumbleweed:latest`, `alpine:latest`), restricted containers, and both hosted and local nested `Code Companion Verify` (`--run-tests-mode always`), with zero silent skips, honest platform capability/test labels, disable-to-fail-to-restore proofs for new security tests, and an end-to-end binary smoke suite on every OS.

### Code / Doc Changes & Bugs Fixed
- **macOS Seatbelt, Xcode/CLT Toolchains & Checked Git Config Snapshots (`cc-core/src/{cleanroom,git_snapshot}.rs`, `cc-cli/src/commands.rs`, `.github/workflows/ci.yml`):**
  - Root-caused `sandbox-exec` `SIGABRT` (signal 6) under `(deny default)` on macOS 14–26 (`dyld`/`libSystem` initialization): added scoped `(allow file-map-executable ...)` for system/toolchain/workspace/`sandbox_tmp` paths (explicitly denied on `.code-companion`), added narrow `(allow file-read* (literal "/"))` for the root directory inode only (never `(subpath "/")`), formatted SBPL `.code-companion/sandbox_*` paths with POSIX `/` separators on all hosts, and included sanitized `stderr`/`stdout` in probe errors.
  - Added validated Xcode / Command Line Tools SDK selection via `/usr/bin/xcode-select` with explicit read-only rules and write denies on the active toolchain, plus split CI into separate `macOS xcode` and `macOS command-line-tools` jobs.
  - Added `cc-core/src/git_snapshot.rs` to validate and stage immutable read-only Git config snapshots (supporting linked worktrees, submodules, and safe global `[user]` identity) so sandboxed `git` reads and commits work on macOS Seatbelt without unmasking live `.git/config`.
  - Updated `doctor` output on macOS plus `code-companion-rs/README.md` and `PRODUCT_PLAN.md` to state honestly that Apple-deprecated Seatbelt SBPL uses hard read/write/network denies without Linux `bwrap` `.env` canary decoys or canary tripwire.
- **Windows, Linux Chromium & openSUSE portability bugs caught by CI (`cc-core/src/{policy,commands}.rs`, `cc-storage/src/checkpoint.rs`, `cc-tools/src/{context,browser}.rs`, `cc-verify/src/diff.rs`):**
  - **Windows Git verbatim paths:** Added `strip_windows_verbatim_prefix` / `strip_windows_verbatim_str` to normalize `\\?\C:\...` and `\\?\UNC\...` paths before invoking Git for Windows across `cc-storage`, `cc-tools`, and `cc-verify` while preserving canonical `WorkspacePolicy` checks.
  - **Headless Chromium & local test HTTP servers:** Added `--no-first-run` and `--no-default-browser-check` in `cc-tools/src/browser.rs`, added a private `0700` short profile directory fallback on Linux when long temporary paths exceed Chromium's Unix socket length limit, and hardened local test HTTP servers to drain request headers before graceful write shutdown (no raised timeouts).
  - **openSUSE `libalternatives` Go:** Hardened `detect_goroot` in `cc-core/src/commands.rs` to require `pkg/tool` alongside `bin/go` and `src/` so `/usr/bin/go -> /usr/bin/alts` (where `/usr/src` exists) never poisons `GOROOT=/usr` (`go: no such tool "vet"`).
- **Hosted & Local Nested `Code Companion Verify` (`cc-core/src/{commands,cleanroom}.rs`, `cc-verify/src/{lib,checks}.rs`, `cc-cli/tests/round{7_review,8_cleanroom}_tests.rs`, `.github/workflows/code-companion-verify.yml`, `code-companion-rs/action.yml`):**
  - Switched `code-companion-verify.yml` to `ubuntu-22.04` (nested Bubblewrap supported), `run-tests: 'true'`, `test-timeout-secs: '600'`, and `cargo-manifest-path: code-companion-rs/Cargo.toml` (with `code-companion-rs/.github/workflows/code-companion-verify.yml` kept in sync).
  - Replaced the `/usr/local/bin/pytest` `#!/bin/sh\nexec ...` launcher in `code-companion-verify.yml` with a `#!/usr/bin/python3` (`pytest.console_main()`) entrypoint so both `origin/main` baseline tests and `HEAD` tests resolve real `pytest` instead of falling back.
  - Tagged generated Unix `PytestToolEnv` shims with `# cc-pytest-tool-env-shim`, expanded ambient `pytest`/`pytest-3` discovery, fixed `fallback_py` to respect `--rootdir`, positional test targets, and relative `.code-companion`/`.git` filtering, and filtered Cargo's `--no-fail-fast` `error: N targets failed:` summary line out of `parse_cargo_test_failures`.
  - Added `candidate_toolchain_homes()` in `cc-core/src/commands.rs` so nested clean rooms (`HOME` redirected to `sandbox_home`) still discover narrow read-only host toolchain subdirectories (`PYTHONUSERBASE`, `RUSTUP_HOME`, canonicalized `CARGO_HOME` targets, `UV_CACHE_DIR`, `PLAYWRIGHT_BROWSERS_PATH`, `.local/{bin,lib,share/uv}`) while enforcing `is_forbidden_host_secret_path` (`.ssh`, `.aws`, `.gnupg`, `.cargo/credentials*`, `.config/code-companion`) across all discovered homes (verified with a disable-to-fail-to-restore proof).
- **5-distro full test suite & restricted-container fail-closed CI (`.github/workflows/ci.yml`, `code-companion-rs/.github/workflows/ci.yml`):**
  - `build-musl` builds both the static `x86_64-unknown-linux-musl` release binary and static workspace test binaries (plus SHA-256-verified static `ruff`).
  - `test-linux-distros` runs the full compiled Rust test suite with `bwrap` enabled (`--cap-add=SYS_ADMIN --security-opt seccomp=unconfined --security-opt apparmor=unconfined --security-opt systempaths=unconfined`, no `--privileged`) plus `scripts/e2e_smoke.py` across Debian, Fedora, Arch, openSUSE, and Alpine `musl`.
  - Added `test-linux-restricted-container` (`debian:bookworm`, `alpine:latest` under default Docker confinement) asserting `doctor` reports `clean-room unavailable` and both `verify --run-tests-mode always` and MCP `run_command` fail closed.
- **Removed silent skips & added cross-OS companion assertions (`cc-cli/tests/*`, `cc-verify/src/{checks,hooks}.rs`):**
  - Replaced silent missing-binary early returns in `round11_qa_fixes.rs` and `round12_review_fixes.rs` with loud assertions for `bwrap` (Linux), Chromium/Chrome, `ruff`, `pytest`, `cargo`, `npm`, and `go` (when `CI` is set).
  - Kept Unix-compatible verification/hook tests enabled on both Linux and macOS and added Windows fail-closed companion tests (`checks.rs`, `hooks.rs`, `integration_tests.rs`, `remediation_tests.rs`, `round7_review_tests.rs`, `round11_qa_fixes.rs`, `round12_review_fixes.rs`).
- **New cross-OS security tests & disable-to-fail-to-restore proofs (`cc-cli/tests/round18_cross_os_security.rs`):**
  - Added 5 tests covering cross-OS `scrub_secrets` + MCP `view_file` redaction (OpenAI/Anthropic `sk-...`, AWS `AKIA...`, GitHub `ghp_...`, JSON and escaped-JSON `token` fields), forced and native Windows fail-closed refusal (`run_command`, `verify --run-tests`, and `hook run-stop` never reporting unverified changes as passed), macOS Seatbelt hard denies (`.env`, `.git/config`, outside-workspace paths, outbound network), and Linux `bwrap` decoy masking/tripwire/network isolation.
  - Executed non-committed fault-injection proofs verifying each test fails when its corresponding guard in `secrets.rs`, `server.rs`, `checks.rs`, or `cleanroom.rs` is disabled, then restored all production files byte-for-byte (also split test fixture AWS key literals so `code-companion verify` `leftovers` passes with 0 findings).
- **Portable E2E smoke test & honest platform matrix (`code-companion-rs/scripts/e2e_smoke.py`, `code-companion-rs/README.md`, `PRODUCT_PLAN.md`):**
  - Added stdlib-only Python 3 `scripts/e2e_smoke.py` (16 end-to-end checks: `--version`, `doctor`, stdio MCP `tools/list` + `write_file` + `replace_content` + `undo_last_edit` + `view_file` secret scrubbing + `run_command`, `hook session-start`, `verify --run-tests` + `fake_green`, `hook run-stop`, and `hook install` + `hook scan`) wired into Ubuntu, macOS (Xcode & CLT), Windows, and all 5 Linux distro jobs.
  - Documented the `release.yml` vs `ci.yml` verification table in `README.md` and `PRODUCT_PLAN.md`, marking `x86_64-unknown-linux-musl` (+ 5 distros), `aarch64-apple-darwin`, and `x86_64-pc-windows-msvc` as **Tested (CI)**; `aarch64-unknown-linux-musl` and `x86_64-apple-darwin` as **Build-only / Untested**; RHEL/Rocky/Alma/Kali/NixOS as **Untested in CI**; and `zed-companion/` as **Frozen baseline / Untested in CI**.
- **Ubuntu 22.04 `pytest 6.2.5` `sys.path[0]` fix & structured PR Report-Card failure formatting (`275d7e1`, `44c147b`, merged to `main` at `49c5ce5`):**
  - Updated `/usr/local/bin/pytest` in both `.github/workflows/code-companion-verify.yml` and `code-companion-rs/.github/workflows/code-companion-verify.yml` (`275d7e1`) to replace `/usr/local/bin` in `sys.path[0]` with `os.getcwd()` before calling `pytest.console_main()`, fixing Ubuntu 22.04 `pytest 6.2.5` `ModuleNotFoundError: No module named 'app'` on 8 tests.
  - Updated `cc-verify/src/checks.rs` and `cc-verify/src/format.rs` (`44c147b`) so huge Rust panic/debug dumps are summarized cleanly in bullets (`<=220` chars) and rerun table cells (`<=140`/`220` chars), shortened repeated `original_tests_failed` boilerplate (keeping the no-CLI-command security invariant), moved long/multiline snippets into collapsible `<details><summary>Output excerpt</summary>` fenced `text` blocks, and added 2 unit tests (`summarize_and_bound_failure_details_prevent_report_blobs`, `formats_large_test_failure_blobs_into_concise_bullets_and_collapsible_excerpts`).
  - Replaced PR #1's stale report comment (`#issuecomment-8056645680`) with the clean passing `ubuntu:22.04` Podman report card and merged PR #1 into `main` (`49c5ce5b200ce278f07ca73f5100388574d587a1`).

### Verification Evidence
- **Local Fedora 45 (`44c147b` / `49c5ce5`):**
  - `CC=/usr/bin/gcc CXX=/usr/bin/g++ cargo clippy --workspace --all-targets -- -D warnings`: **PASS (0 warnings)**
  - `CC=/usr/bin/gcc CXX=/usr/bin/g++ cargo test --workspace`: **227 passed, 0 failed, 0 ignored** (`cc-core` 57/57, `cc-storage` 17/17, `cc-tools` 47/47, `cc-verify` 45/45, `cc-cli` 61/61)
  - Workflow hygiene: 7 YAML files + 63 `bash -n` run blocks validated, 0 inline `${{ }}` expressions in `run:` blocks.
- **Exact `ubuntu:22.04` Podman `Code Companion Verify` (`44c147b`, exact `python3-pytest 6.2.5` + nested `bwrap` + `275d7e1` `/usr/local/bin/pytest`):**
  - Exit `0`, `0` critical findings; `ruff` PASS (`0` new lint errors); `cargo test` PASS (**227 passed, 0 failed, 0 ignored**); `cargo (baseline) test` PASS (**227 passed, 0 failed, 0 ignored**).
- **GitHub Actions `CI` (`RUN 51810637649` on `9abfc51`) — 13/13 GREEN:**
  - Ubuntu + Debian, Fedora, Arch, openSUSE, Alpine (`musl`): **225 passed, 0 failed, 0 ignored, 0 filtered** + **16/16** `e2e_smoke.py` checks each.
  - macOS full Xcode & macOS Command Line Tools: **205 passed, 0 failed, 0 ignored, 0 filtered** + **16/16** `e2e_smoke.py` checks each.
  - Windows: **179 passed, 0 failed, 0 ignored, 0 filtered** + **16/16** `e2e_smoke.py` checks.
  - Validate Action & Workflow YAML / `bash -n`, Build Static Linux `musl` Binary & Test Suite, Restricted Container Fail-Closed (Debian & Alpine): all **success**.
- **GitHub Actions Quota Caveat (Honest Accounting):**
  - The private repo `rajashekharsunkara/fictional-palm-tree` hit its 2,000-minute monthly Free Actions cap (`2,037` billed min: 807 Linux + 84×10 macOS + 195×2 Windows; `$0.00` charged) right after `9abfc51`; GitHub resets the quota on **2027-01-01 00:00 UTC**. Consequently, GitHub-hosted runs on `275d7e1`/`44c147b`/`49c5ce5` have not executed on GitHub's runners yet (the `275d7e1`/`44c147b` changes were verified locally on Fedora 45 + in `ubuntu:22.04` Podman above).

### Next-Session Handoff
- **Git state:** `main` is synced with `origin/main` (clean working tree; PR #1 merged at `49c5ce5` + this docs sync commit).
- **Build & auth notes:** Always prefix local Cargo commands on this Fedora host with `CC=/usr/bin/gcc CXX=/usr/bin/g++`. GitHub token for `rajashekharsunkara/fictional-palm-tree` (private) is stored at `~/.config/code-companion/github.env` (`0600` — never print, log, or commit). Do not touch `zed-companion/` or `~/.cache/cc-review/`.
- **Local binary note:** `~/.local/bin/code-companion` is still the Round 15 binary until explicitly re-promoted via `install -m 755 code-companion-rs/target/release/code-companion ~/.local/bin/code-companion`.
- **Next stage (`PRODUCT_PLAN.md` §5 & §7 Stage 2b → Stage 3):** (1) live dogfooding on real Claude Code CLI, Codex CLI, and external web connectors (Claude Web, ChatGPT Dev Mode, Gemini, Grok via Cloudflare Tunnel); (2) add `paths` filtering to `ci.yml` so workflow/doc tweaks don't burn 10× macOS minutes, then re-verify on GitHub Actions after `2027-01-01 00:00 UTC` (or via self-hosted/alt CI) and tag `v0.2.0` to test `release.yml` + `install.{sh,ps1}` + `action.yml` prebuilt downloads; (3) clean up unverified competitor names in `docs/self-audit-launch.md` and prepare the public OSS launch.

### Updates Made to `PRODUCT_PLAN.md`
- Updated header date (`2026-12-25`), Companion Log range (`Rounds 0–18`), Repository Layout, 5-Crate Workspace Map (`227/227` Linux tests with exact per-crate counts), Platform CI Matrix (macOS Xcode + CLT split), §5 Remaining Before Public Release, and §7 Validation-First Sequence (marking Stage 2a cross-OS CI / PR #1 merge complete and laying out the exact next-session queue). Also synced `code-companion-rs/README.md` verified test counts and macOS CI job descriptions.

---

## Appendix — Standard Template for Round 7+

Copy and append this template at the bottom of `PROJECT_RECORD.md` at the end of every future working round:

```markdown
## Round N (`YYYY-MM-DD`) — <Short Descriptive Title>

### Trigger / Goal
- Why this round happened and what success looks like.

### Options & Decisions
- Key tradeoffs evaluated and explicit decisions locked (with rationale).

### Code / Doc Changes
- Bullet list of files/crates modified and public API or CLI changes.

### Bugs Found & Fixed
- Symptom/reproducer, root cause, and exact fix for any bugs discovered.

### Verification Evidence
- Exact commands run (e.g., `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, live checks) and pass/fail counts.

### Updates Made to `PRODUCT_PLAN.md`
- Summarize sections updated in `PRODUCT_PLAN.md` (or state `None — plan unchanged`).
```
