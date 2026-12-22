# Code Companion (`code-companion-rs`)

Hardened, local-first AI governance, verification, and MCP server workspace written in Rust (`rmcp` v3.16.0).

- **Plan of Record:** [`../PRODUCT_PLAN.md`](../PRODUCT_PLAN.md)
- **Living Project & Audit Record:** [`../PROJECT_RECORD.md`](../PROJECT_RECORD.md)

## Workspace Crates

| Crate | Purpose |
|---|---|
| `crates/cc-core` | Workspace containment & symlink canonicalization, deep protected paths, secret detection/scrubbing, 3-tier command governance (`shlex`, no `shell=true`, trusted binary resolution, hardened `git`), scrubbed subprocess env, Linux Landlock kernel sandbox, DNS-pinning SSRF/egress validator (`resolve_and_validate_outbound_request`), SHA-256 revocable Bearer token manager |
| `crates/cc-storage` | `.code-companion/` bootstrap (with `*` `.gitignore`), append-only SHA-256 hash-chained `ActivityLedger` + `was_file_written_by_ai` + HTML report, persistent shadow-git `CheckpointManager` (`pre_restore_backup`, single-file restore, nested git repo preservation) |
| `crates/cc-tools` | Polyglot `tree-sitter` AST engine & micro-editor (Python, JS/TS/TSX, Rust, Go) with new-file undo tracking, context exploration, read-only-safe diagnostics (`ruff`, `cargo check`, `pytest`, `cargo test`), DNS-pinned DuckDuckGo web search / extraction / `custom_fetch_page(render_js=true)` / deep research, headless Chromium CDP browser inspector with ephemeral loopback server & `Fetch.enable` confinement |
| `crates/cc-verify` | Modular verification checks (`fake_green`, `independent_rerun`, `phantom_imports`, `new_dependencies`, `scope_creep`, `leftovers`) with local hit counters, Text/JSON/Markdown PR report card, HMAC-SHA256-signed Claude/Codex stop hooks with capped retries & session/diff reset, agent-config integrity scanner |
| `crates/cc-cli` | `code-companion` binary exposing the `rmcp 3.16.0` MCP server (stdio & stateful Streamable HTTP with Bearer auth and per-session isolation) and CLI subcommands |

## Build, Lint & Test

On Linux environments where `cc` points to a non-GNU wrapper, pass `CC=/usr/bin/gcc CXX=/usr/bin/g++`:

```bash
CC=/usr/bin/gcc CXX=/usr/bin/g++ cargo clippy --workspace --all-targets -- -D warnings
CC=/usr/bin/gcc CXX=/usr/bin/g++ cargo test --workspace
CC=/usr/bin/gcc CXX=/usr/bin/g++ cargo build --bin code-companion
```

Verified baseline: **0 clippy warnings** (`-D warnings`) and **94/94 workspace tests passing**.

## CLI Commands

```bash
# Default MCP server (stdio, hardened EditTest profile)
code-companion --root /path/to/repo

# Streamable HTTP MCP server (bound to 127.0.0.1 by default, Bearer token auth required)
code-companion token create my-client
code-companion serve --transport http --host 127.0.0.1 --port 8080 --root /path/to/repo

# Slim tool profiles, permission profiles, and localhost controls
code-companion --tool-profile minimal --profile read-only --root /path/to/repo
code-companion --allow-localhost --root /path/to/repo           # opt-in localhost on web fetch tools
code-companion --no-browser-localhost --root /path/to/repo      # disable localhost on inspect_browser_page

# Self-diagnostics
code-companion doctor --root /path/to/repo

# Persistent shadow-git checkpoints
code-companion checkpoint create "before refactor" --root /path/to/repo
code-companion checkpoint list --root /path/to/repo
code-companion checkpoint diff --root /path/to/repo
code-companion checkpoint restore --root /path/to/repo

# Modular verification & PR report card
code-companion verify --root /path/to/repo --base origin/main --run-tests --format markdown

# Signed Claude Code / Codex stop hooks & integrity scan
code-companion hook install --agent claude --root /path/to/repo --max-retries 3
code-companion hook install --agent codex --root /path/to/repo --max-retries 3
code-companion hook scan --root /path/to/repo
code-companion hook run-stop --root /path/to/repo --max-retries 3 --session-id my-session
code-companion hook run-stop --root /path/to/repo --no-run-tests

# Render standalone HTML activity & "what the AI saw" report (--strict exits non-zero if tampered)
code-companion report --root /path/to/repo --strict
```

## MCP Security Defaults

- **No `shell=true`**: commands are split with `shlex`, reject shell operators, reject path-containing binaries (`./ls`), resolve executables only from trusted `PATH` directories outside the workspace, and run with hardened `git` flags (`-c core.fsmonitor=false -c core.hooksPath=/dev/null -c core.pager=cat -c protocol.file.allow=never` plus `--no-ext-diff --no-textconv` on `diff`/`show`/`log`).
  - **`BOUNDED_COMMANDS`** (allowed in `read-only`+): `ruff` (read-only checks only when writes are disallowed), `ls`, `cat`, `echo`, and read-only `git` (`status`, `diff`, `log`, `show`, `rev-parse`, read-only `branch`).
  - **`TEST_RUNNER_COMMANDS`** (code-executing; gated behind `edit-test`/`full`, NEVER treated as safe non-executing bounded commands): `pytest` (and `cargo test` via `diagnose_test_failure` / `verify --run-tests`), because test suites execute arbitrary project code, fixtures, `conftest.py`, and `build.rs`.
  - **`INTERPRETER_COMMANDS`** (gated behind `--allow-interpreters` or `--profile full`): `python`, `python3`, `node`, `npm`, `cargo`, mutating `git`, `uv`.
- **Kernel filesystem containment (Linux Landlock) & scrubbed subprocess env**: subprocesses run inside a Landlock sandbox confining writes to the workspace (and `.code-companion/sandbox_tmp` / `sandbox_home`), strip `*_KEY`, `*_TOKEN`, `*_SECRET`, `*_PASSWORD`, `AWS_*`, `OPENAI_*`, `ANTHROPIC_*`, `GEMINI_*`, `GITHUB_*`, keep `RUSTUP_HOME`, credential-free `CARGO_HOME`, and `CARGO_TARGET_*_LINKER=/usr/bin/gcc` working, isolate `HOME`/`TMPDIR`, and kill the entire process group (`setpgid` / `killpg`) on timeout.
- **Read-only diagnostics safety**: in `read-only` and `edit` profiles, `get_diagnostics` skips `cargo check` (`build.rs` / proc-macros) and uses in-process `tree-sitter` syntax verification + isolated read-only `ruff`.
- **Workspace containment**: symlink-canonicalized containment blocking `.git`, `.code-companion`, `.claude`, `.codex`, `.cursor`, and `.gemini` at any depth, plus `.env`, keys, and credentials.
- **DNS-rebinding IP pinning, egress/SSRF protection & headless JS rendering**: every outbound HTTP hop validates and pins resolved IPs via `reqwest::ClientBuilder::resolve_to_addrs` (and `--host-resolver-rules` in Chromium), blocking private/LAN/link-local IPs, IPv4-mapped/compatible IPv6, metadata hosts, exfil sinks, sensitive outbound headers, and secrets in URLs/headers. Web fetch tools (`fetch_web_page`, `custom_fetch_page` — including real headless Chromium `render_js=true` with CDP `Fetch.enable` blocking all `file://` and disallowed subresources) block `localhost` by default (`--allow-localhost` to opt in); `inspect_browser_page` allows local dev servers by default (`--no-browser-localhost` to disable) while blocking the MCP server's own bound HTTP port and enforcing CDP `Fetch.enable` confinement.
- **Safe undo & persistent checkpoints**: `undo_last_edit` tracks newly created files, refuses to revert unedited human files, uses single-file restore when falling back to shadow-git checkpoints, automatically takes a `pre_restore_backup` before full restores, and preserves nested git repositories.
- **Universal secret scrubbing & hash-chained ledger**: every tool response is scrubbed before leaving the server and logged to `<workspace>/.code-companion/logs/activity.jsonl` with per-session workspace isolation and `<token_id>:<label>` `client_id` attribution.
- **HTTP auth by default**: binds to `127.0.0.1`, serves `/health` unauthenticated, redirects `/` to `/mcp`, and requires `Authorization: Bearer <token>` or `X-Code-Companion-Token` on `/mcp` unless `--unsafe-no-auth` is explicitly passed.
