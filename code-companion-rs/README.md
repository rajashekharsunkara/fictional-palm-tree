# Code Companion (`code-companion-rs`)

Hardened, local-first AI governance, verification, and MCP server workspace written in Rust (`rmcp` v3.16.0).

- **Plan of Record:** [`../PRODUCT_PLAN.md`](../PRODUCT_PLAN.md)
- **Living Project & Audit Record:** [`../PROJECT_RECORD.md`](../PROJECT_RECORD.md)

## Workspace Crates

| Crate | Purpose |
|---|---|
| `crates/cc-core` | Workspace containment & symlink canonicalization, deep protected paths (`is_protected_secret_filename`), secret detection/scrubbing, 3-tier command governance (`shlex`, no `shell=true`, trusted binary resolution, hardened `git`), scrubbed subprocess env, fail-closed Linux `bwrap` `CleanRoomSession` (private network by default, decoy secret masking with `CC_CANARY_<24-hex>` tokens, `stdout`/`stderr`/workspace-write tripwire scanning) + Landlock primitive, DNS-pinning SSRF/egress validator (`resolve_and_validate_outbound_request`), SHA-256 revocable bearer token manager (with optional expiry & OAuth client linkage), SHA-256 OAuth 2.1 confidential client & rotating refresh-token manager |
| `crates/cc-storage` | `.code-companion/` bootstrap (with `*` `.gitignore`), append-only SHA-256 hash-chained `ActivityLedger` + `was_file_written_by_ai` + HTML report, persistent shadow-git `CheckpointManager` (`pre_restore_backup`, single-file restore, nested git repo preservation) |
| `crates/cc-tools` | Polyglot `tree-sitter` AST engine & micro-editor (Python, JS/TS/TSX, Rust, Go) with new-file undo tracking and clean-room-confined linter feedback, context exploration, read-only-safe & fail-closed clean-room-confined diagnostics (`ruff`, `cargo check`, `pytest`, `cargo test`) with decoy tripwire, DNS-pinned DuckDuckGo web search / extraction / `custom_fetch_page(render_js=true)` / deep research, headless Chromium CDP browser inspector with ephemeral loopback server & `Fetch.enable` confinement |
| `crates/cc-verify` | Modular verification checks (`fake_green` with 1-for-1 weakening & isolated clean-room original-baseline-test execution using decoy templates, fail-closed `bwrap` clean-room `independent_rerun` with `RunTestsMode::{Auto, Always, Never}`, decoy tripwire alerts, structured `pytest`/`cargo test` failure details & diff-aware new-lint-only `ruff`, `phantom_imports`, `new_dependencies`, `scope_creep`, `leftovers`), local hit counters, Text/JSON/Markdown PR report card with prominent deep-check banners, HMAC-SHA256-signed Claude/Codex `SessionStart` + `Stop` hooks with pre-agent commit baselines, capped retries, human approval manifest (`approved_test_changes.json`), agent-config integrity scanner |
| `crates/cc-cli` | `code-companion` binary exposing the `rmcp 3.16.0` MCP server (stdio & stateful Streamable HTTP with Bearer auth, OAuth 2.1 + PKCE `S256` + DCR/`--no-dcr` + RFC 8414/9728/OIDC discovery + RFC 9207 `iss` + RFC 8707 `resource` + RFC 8252 loopback matching, CORS/`OPTIONS` & `Origin` validation via `--allow-origin`, per-token/per-OAuth-client isolation, fail-closed `bwrap` clean room + decoy tripwire, `--allow-network`, `--public-url`, `SIGTERM` shutdown, `ZED_WORKSPACE_ROOT` fallback) and CLI subcommands (`serve`, `doctor`, `token`, `oauth`, `checkpoint`, `verify`, `hook`, `report`) |

## Build, Lint & Test

On Linux environments where `cc` points to a non-GNU wrapper, pass `CC=/usr/bin/gcc CXX=/usr/bin/g++`:

```bash
CC=/usr/bin/gcc CXX=/usr/bin/g++ cargo clippy --workspace --all-targets -- -D warnings
CC=/usr/bin/gcc CXX=/usr/bin/g++ cargo test --workspace
CC=/usr/bin/gcc CXX=/usr/bin/g++ cargo build --bin code-companion
CC=/usr/bin/gcc CXX=/usr/bin/g++ cargo build --release --bin code-companion
```

Verified baseline: **0 clippy warnings** (`-D warnings`) and **227/227 Linux workspace tests passing** (Round 18; `205/205` macOS Xcode & CLT and `179/179` Windows on `9abfc51`, plus 2 cross-platform `cc-verify` formatting tests added in `44c147b`).

### Promoting the Release Binary (`~/.local/bin/code-companion`)

`~/.local/bin/code-companion` is installed **separately** from the dev build at `code-companion-rs/target/release/code-companion`. After building a new release, promote it explicitly:

```bash
install -m 755 target/release/code-companion ~/.local/bin/code-companion
```

### Linux Distro & OS Setup (`bwrap` Clean Room)

The clean-room sandbox uses unprivileged Linux user namespaces via `bubblewrap` (`bwrap`). Install `bubblewrap` for your distro:

```bash
# Ubuntu 22.04/24.04, Debian 12/13, Kali
sudo apt-get install -y bubblewrap

# Fedora 40–42, RHEL / Rocky / AlmaLinux 8/9/10
sudo dnf install -y bubblewrap

# Arch Linux
sudo pacman -S bubblewrap

# openSUSE Leap / Tumbleweed
sudo zypper install -y bubblewrap

# Alpine Linux (musl — prefer static *-linux-musl release binary)
apk add bubblewrap
```

Check/relax unprivileged user-namespace sysctls when restricted by host policy:

```bash
# Ubuntu 24.04+ (AppArmor; or install a local AppArmor profile for /usr/bin/bwrap)
sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0

# Debian / Kali (hardened configs where clone=0)
sudo sysctl -w kernel.unprivileged_userns_clone=1

# Fedora / RHEL / Rocky / Alma / Arch / openSUSE (if max_user_namespaces is 0)
sudo sysctl -w user.max_user_namespaces=15000
```

- **RHEL / Rocky / AlmaLinux 8:** Kernel `4.18` predates Landlock (`<5.13`), so only `bwrap` clean room applies; prefer the static `*-linux-musl` binary because of glibc `2.28`.
- **NixOS:** Install `pkgs.bubblewrap`. Round 11 adds `/nix/store` read-only binds and a `PATH`-based `true` probe; full Nix flake / `nix-ld` packaging is planned for v0.3.
- **macOS & Windows:**
  - **macOS:** Uses Apple-deprecated Seatbelt (`sandbox-exec` SBPL) with **hard read/write/network denies**. Because SBPL lacks Linux bind mounts, macOS has **no `.env` decoy masking and no canary tripwire** — protected files (`.env*`, `.git/config`, `.git/hooks`, agent config dirs, credentials) and outside-workspace paths are denied outright instead of replaced with `CC_CANARY_` decoys.
    Governed Git commands such as `status`, `diff`, `log`, `add`, and `commit` use a fresh, read-only config snapshot. Code Companion validates repository settings against an allowlist before each command and can copy a safe name and email from the global config for commits. It refuses unknown settings, includes, credential settings, and credential-bearing or unsupported remote URL formats. The live config and hooks stay denied. Linked worktrees and submodules must keep their Git metadata inside an allowed workspace root. Use the tool's working-directory argument to select a repository.
    Sandboxed Rust builds support the system selection from `xcode-select`. Code Companion permits reads and executable mappings for the validated developer directory of a full Xcode bundle under `/Applications` or the Command Line Tools under `/Library/Developer/CommandLineTools`. The sandbox denies writes to the selected directory. It disregards `DEVELOPER_DIR` from the caller and rejects selections inside the workspace or home directory. CI exercises both selections in separate jobs.
  - **Windows:** Native clean-room execution **fails closed** (`sandbox_unavailable`) unless `--unsafe-no-sandbox` is explicitly passed. **WSL2** is recommended for full `bwrap` clean-room isolation (native Job Objects planned for v0.2/v0.3).
- **CI & Daemons:** `action.yml` runs multi-distro `bubblewrap` setup and sysctl diagnostics conditionally on Linux whenever `run-tests` is not `false`/`never`, emitting warnings if host policy blocks. On Unix, `code-companion serve --transport http` handles `SIGTERM` alongside `SIGINT` for clean `systemd --user` / `launchd` / container shutdown.

### Platform & CI Verification Matrix (`release.yml` vs `ci.yml`)

| Target / Distro | Release Artifact | CI Coverage (`ci.yml`) | Status |
|---|---|---|---|
| `x86_64-unknown-linux-musl` | Built (`cross`, `ubuntu-latest`) | Full workspace test suite + `bwrap` enabled + `scripts/e2e_smoke.py` on `debian:bookworm`, `fedora:latest`, `archlinux:latest`, `opensuse/tumbleweed:latest`, `alpine:latest`; separate restricted-container fail-closed job (`debian:bookworm`, `alpine:latest`). Native glibc `x86_64-unknown-linux-gnu` also tested on `ubuntu-latest`. | **Tested (CI)** |
| `aarch64-unknown-linux-musl` | Built (`cross`, `ubuntu-latest`) | Not run in `ci.yml` | **Build-only / Untested** |
| `aarch64-apple-darwin` | Built (`macos-latest`) | `clippy -D warnings` + `cargo test --workspace` + Seatbelt hard-deny & checked Git-snapshot tests + `16/16` `scripts/e2e_smoke.py` in separate `macOS xcode` and `macOS command-line-tools` jobs | **Tested (CI)** |
| `x86_64-apple-darwin` | Cross-compiled from ARM64 `macos-latest` | Not run natively in `ci.yml` | **Build-only / Untested** |
| `x86_64-pc-windows-msvc` | Built (`windows-latest`) | `clippy -D warnings` + `cargo test --workspace` + fail-closed refusal & secret-scrubbing tests + `scripts/e2e_smoke.py` on `windows-latest` | **Tested (CI)** |
| RHEL/Rocky/Alma, Kali, NixOS | Uses `*-linux-musl` (or source) | Not directly run in `ci.yml` distro matrix | **Untested in CI** |
| `zed-companion/` (legacy Python) | Not released | No CI job (requires Python `>= 3.14` + Playwright; frozen baseline) | **Frozen baseline / Untested in CI** |

## CLI Commands

```bash
# Default MCP server (stdio, hardened EditTest profile)
code-companion --root /path/to/repo

# Streamable HTTP MCP server (bound to 127.0.0.1 by default, Bearer token auth required)
code-companion token create my-client
code-companion serve --transport http --host 127.0.0.1 --port 8080 --root /path/to/repo

# OAuth 2.1 confidential clients (Client ID / Client Secret + PKCE S256) for MCP clients like Gemini
code-companion oauth create gemini --redirect-uri https://vertexaisearch.cloud.google.com/oauth-redirect
code-companion oauth list
code-companion oauth revoke <client_id>
# Optional: pin explicit public URL (adds host to allowed_hosts; root-origin URLs only)
code-companion serve --transport http --public-url https://your-domain.example --root /path/to/repo
# Optional: disable Dynamic Client Registration (POST /oauth/register) or allow browser CORS Origins
code-companion serve --transport http --no-dcr --root /path/to/repo
code-companion serve --transport http --allow-origin https://inspector.example --root /path/to/repo

# Slim tool profiles (minimal=11 incl. undo_last_edit, coding=19, full=24), permission profiles, localhost & sandbox controls
code-companion --tool-profile minimal --profile read-only --root /path/to/repo
code-companion --allow-localhost --root /path/to/repo           # opt-in localhost on web fetch tools
code-companion --no-browser-localhost --root /path/to/repo      # disable localhost on inspect_browser_page
code-companion --allow-browser-external --root /path/to/repo    # allow third-party requests in inspect_browser_page
code-companion --allow-network --root /path/to/repo             # opt-in host/external network in clean room
code-companion --unsafe-no-sandbox --root /path/to/repo         # NOT recommended: disable fail-closed clean room

# Self-diagnostics (checks clean-room bwrap + Landlock + toolchain + hooks)
code-companion doctor --root /path/to/repo

# Persistent shadow-git checkpoints
code-companion checkpoint create "before refactor" --root /path/to/repo
code-companion checkpoint list --root /path/to/repo
code-companion checkpoint diff --root /path/to/repo
code-companion checkpoint restore --root /path/to/repo

# Modular verification & PR report card (tests & linters run inside fail-closed bwrap clean room)
code-companion verify --root /path/to/repo --base origin/main --run-tests-mode auto --format markdown
code-companion verify --root /path/to/repo --base origin/main --run-tests-mode always --format markdown
code-companion verify --root /path/to/repo --run-tests --cargo-manifest-path crates/project/Cargo.toml --test-timeout-secs 600
code-companion verify --root /path/to/repo --run-tests --format markdown              # alias for always
code-companion verify --root /path/to/repo --run-tests-mode never --format markdown   # alias: false
code-companion verify --root /path/to/repo --run-tests --allow-network                # opt-in host/external net
code-companion verify --root /path/to/repo --run-tests --unsafe-no-sandbox            # NOT recommended

# Signed Claude Code / Codex hooks (installs BOTH SessionStart + Stop hooks & records baseline commit)
code-companion hook install --agent claude --root /path/to/repo --max-retries 3
code-companion hook install --agent codex --root /path/to/repo --max-retries 3
code-companion hook uninstall --agent claude --root /path/to/repo
code-companion hook scan --root /path/to/repo
code-companion hook session-start --root /path/to/repo --session-id my-session
code-companion hook run-stop --root /path/to/repo --max-retries 3 --session-id my-session
code-companion hook run-stop --root /path/to/repo --base <git-ref> --no-run-tests
code-companion hook run-stop --root /path/to/repo --allow-network           # opt-in host/external net
code-companion hook run-stop --root /path/to/repo --unsafe-no-sandbox       # NOT recommended

# Human-only interactive approval for intentional test-file changes (requires TTY + typing 'yes')
code-companion hook approve-tests --root /path/to/repo

# Render standalone HTML activity & "what the AI saw" report + Saves Summary (--strict exits non-zero if tampered)
code-companion report --root /path/to/repo --strict

# Cumulative Saves / effort-saved summary (text, json, or markdown; side-effect free if no state yet)
code-companion stats --root /path/to/repo --format text
code-companion stats --root /path/to/repo --format markdown

# Opt-in AGENTS.md handoff writer (stdout dry-run by default; --write updates only managed markers)
code-companion handoff --root /path/to/repo
code-companion handoff --root /path/to/repo --write

# Print autostart service templates (read-only; never modifies your system units)
code-companion service print --os linux --tunnel cloudflared --root /path/to/repo
code-companion service print --os macos --tunnel cloudflared --root /path/to/repo
code-companion service print --os windows --tunnel none --root C:\path\to\repo
```

### Observe ordinary workspace activity on Linux (experimental)

Use this when you want a local record of what happened during ordinary work. **Edits here affect your actual project.** For a disposable copy use [a trial](#preview-one-generated-file-on-linux-experimental).

```bash
code-companion task start --root /path/to/project --file src/template.js
# Set TASK_ID to the task field from the returned JSON.
code-companion serve --root /path/to/project --observe-task "$TASK_ID"
# Inspect from another terminal or after closing the client.
code-companion task status "$TASK_ID" --root /path/to/project
```

Use the second command as the local MCP client's stdio launch command. Each client must opt in separately. Repeat the same `--allow-root` arguments in the same order on all three commands if extra workspaces are needed. Task IDs confer no access. The server still applies its own permissions. HTTP and unsandboxed sessions cannot attach. Linux with `openat2` is required.

Choose an existing non-sensitive UTF-8 file of at most 1 MiB under the primary root. Use a plain relative path without hidden components, links or nested repositories. Keep the private config folder outside repositories and all allowed workspaces. The folder `tasks/<id>` keeps the relative file name, digests, timing, session and operation IDs, tool names and recorded results. The normal activity ledger remains separate. Close attached sessions before removing the private record.

The observer samples the same primary file even when a call runs in another workspace. Each call's `origin` identifies its starting root. `roots` lists the primary and extra root identities in order. A change between samples has unknown authorship. `overlaps` includes unfinished earlier calls. `ledger_matched` checks the referenced activity entry for a declared root. It can be false for a switched subdirectory, a damaged log or a log over 16 MiB.

Coverage is always partial. At 512 calls or 4 MiB, start another task. After attachment, an observation failure warns on stderr while ordinary tools keep their normal behavior. A missed start leaves a gap marker if storage is available. A missing finish stays unresolved. Check current files before retrying. The report never confirms a goal, proves delivery or verifies application behavior.

### Concurrent edits and undo

**Avoid saving the same file from another editor during an ordinary edit or undo.** An external save can still be lost between the final check and the write. An editor with the old file open can also save to a file that undo has already removed or replaced. Finish or save outstanding work in a separate copy before testing concurrent work. Check the file on disk before closing a buffer that contains an independent change.

Cooperating Code Companion servers using one workspace state directory now refuse overlapping text writes, replacements and undo. The lock covers the workspace, including edits to different files. Wait for the other operation, inspect the result and decide whether the requested change still applies. Reads remain available. If a server reports stale undo history, inspect the latest edit before reopening. Undo after restart can act on another session's most recent edit.

The lock is independent of task observation. External editors, commands, older servers and other workspace roots can bypass it. An activity receipt describes the recorded operation. It cannot establish that every intervening save survived.

### If an operation stops partway through

If a tool reports **Partial operation**, stop automatic retries. Save any unsaved buffers separately and compare the files, activity log and undo history. A command can leave changes even when its tests failed. Check its exit code and output. Command receipts compare workspace snapshots and may include changes made by another program.

- If recording undo failed, keep the original session open. An in-memory undo may still be available for a text edit after storage is repaired. A restarted session needs a valid matching record. Never edit the journal by hand to force a retry.
- If a batch undo stopped, inspect which files were already restored. A retry uses the remaining pending entries, subject to fresh file checks. If marking a restore failed, the journal itself can be stale. Preserve the current files separately before deciding how to proceed.
- If the activity log was unavailable, the tool can report a partial change even though task status cannot confirm it later. Missing records give no assurance that the workspace is unchanged.

For dispatched errors, MCP clients can read `_meta["code-companion/completion"]`. Linux `task status` also shows `completion` and, when a matching activity record is available, `recorded_writes`. Persisted records in `undo_journal.json` record their originating `operation_id` and any `undo_operations` that reverted them; if `undo_journal.json` is damaged, missing after an allowed write, or contradicts the activity record, `task status` sets `journal_conflict: true` and downgrades `completion` to `unknown` (also preventing a clean task link). A failed call with observed changes is `partial`. A blocked call without recorded writes is `refused`. Other failures without writes or missing evidence are `unknown`. A matched allowed call without journal conflicts is `completed`. These labels describe tool execution only. Always check verification and cancellation separately.

### Undo after restart

Restart undo compares the file on disk with the recorded result and checks the recorded original against the checkpoint. If Git omitted an existing file, its original bytes may never have been captured. Undo refuses when the checkpoint is missing those bytes or has a different digest. Keep your own backup of ignored files. An in-memory undo can have information the checkpoint lacks.

Command changes inside `.pytest_cache`, `.ruff_cache`, `.mypy_cache` and files ending in `.pyc` stay visible in the activity log and journal. Batch undo still checks for conflicting changes, leaves those caches untouched and reports the count. The cache entries stay marked as unchanged by undo. When only cache entries remain in that batch, specify the file for any earlier edit you intend to undo.

Linux task status requires an individual operation match for each confirmed mutation. Legacy or rotated journals can leave old calls marked `unknown` even when the change actually succeeded. A successful in-memory recovery without a matching journal entry also remains unconfirmed in later observations. A journal conflict does not authorize repair.

### Inspect cancelled or delayed work

A task revision applies to subsequent observations. Changing it does not stop an earlier call. Each operation keeps its starting `revision`. Its outcome records `finish_revision` when the server saves the result and `cancellation_observed` when it samples the request signal. Earlier histories can lack these fields. Missing fields leave those facts unknown.

When cancelling, inspect the file, the activity log and undo history before retrying. A queued edit can be stopped before it runs. An edit already underway can finish, and stopping a command can leave partial changes. An activity entry can show `allowed` for a completed action while the outcome records a later cancellation. An error can also follow a completed change. A closed input stream allows outstanding responses to finish. It is unsafe to assume that a missing reply means nothing changed.

Use `task status` for ordinary work. For a disposable trial, close the server and use `trial status`. An unfinished operation remains unresolved. A cancelled observation, an operation that spans revisions or missing completion evidence prevents a reliable task link. Preserve the old records and start fresh observations if needed. A reused client request number does not identify an operation across sessions.

### Preview one generated file on Linux (experimental)

Ordinary checkpoints exclude `dist/` and `build/`. Direct edits there can lose undo coverage after a restart. To try a change without editing the project, select one non-sensitive file yourself.

```bash
code-companion trial create --root /path/to/project --output dist/template.js
# Use capture.id from the JSON response as TRIAL_ID.
code-companion trial serve "$TRIAL_ID"
# To start a new copy from the original bytes, keeping the previous one intact
code-companion trial reset "$TRIAL_ID"
```

Configure the local MCP client to launch the `trial serve` command over stdio. Use the same ID to resume. Supply `file_path` with the returned basename (here `template.js`) to `view_file`, `write_file` and `undo_last_edit`. One server can open a trial at a time. Undo the pending change before proposing another. If the file changed elsewhere or history is incomplete, preserve that copy and use `trial reset` for a new ID. No command execution tool, workspace switching, project verification or automatic application is available in a trial.

Linux must provide `openat2` and Git. Select a regular UTF-8 file of at most 1 MiB ending in `.js`, `.mjs`, `.css`, `.html` or `.txt`. Use plain relative paths under `dist/` or `build/`. Protected paths, links, nested repositories, mount crossings and recognized secret patterns are refused. Detection is incomplete. Only select content you would share with the client.

Use a trusted private config folder outside repositories. The reported directory under `trials/<id>` retains the original bytes, working copy and history on disk until you remove it after closing the server. Keep it outside other agents' access. The lock coordinates trial servers. A process with your filesystem privileges can still change private state. Avoid editing it concurrently. A successful undo establishes file recovery only.

**If another editor saves during a trial**, check both `work/` and `versions/` in that trial's private directory. Close any editors that still have those files open. A trial write or undo moves the previous file into `versions/`, checks it, then installs the new file only if the name is still free. The working file can be briefly absent. A crash can leave it absent, with both versions saved. A late save through an open file can change a retained copy. The server can report an error after installing a change. Review the files before deciding which edits to keep. Run `trial reset` for a separate clean copy. Reset leaves the previous trial alone.

Keep `versions.log` and `versions/` together. Status, linking, opening a trial and further edits recheck this local evidence. A mismatch requires investigation. Each trial allows up to 64 MiB of displaced files and 2,048 versions. The limit excludes temporary files and changes by other programs. This requires a Linux filesystem supporting no-replacement renames and directory sync. Ordinary workspace edits still use their existing write and undo paths.


#### Protect a trial against repeated writes and undo

Use this option with a client that can preserve MCP request metadata across retries.

```bash
code-companion trial create --root /path/to/project --output dist/template.js --require-operation-key
```

Start the trial server as above. Call `view_file` and save `result._meta["code-companion/operation"]`. With the server closed you can also obtain `next_operation_key` from `trial status`. For each new write or undo, put the current key in the **parameters** of `tools/call` alongside `arguments`. Replace the placeholder with the actual key.

```json
{
  "jsonrpc": "2.0",
  "id": 2,
  "method": "tools/call",
  "params": {
    "name": "write_file",
    "arguments": {"file_path": "template.js", "content": "proposed text"},
    "_meta": {"code-companion/operation": "<current key>"}
  }
}
```

Save the successful result's next key for a **new** action. After a missing reply, keep the original key with the original request. Never automatically fetch a fresh key to retry. A request that never arrived may still execute. A reserved key is spent even if the action later fails. A repeat is refused and can point back to the original attempt in status. Inspect the copy and history before deciding to start another action. If there is no next key, check for missing evidence, independent edits or a full trial.

Keys apply to one trial and task revision. Reset keeps the requirement and starts a new trial. A key carries no permission and provides no proof of who sent the request. Existing trials and ordinary workspaces have no automatic retry prevention. They refuse requests carrying this operation marker. Ordinary task status can show `previous_matching_arguments` and `repeat_intent: "unknown"` when a tool and its arguments recur. A repeat can still replace another person's edit.

#### Inspect a trial and record a local goal

Close the trial server before using these commands. Newly created trials record each attempted MCP tool call. Older copies have no observation history. Create a new trial to use this feature.

```bash
code-companion trial status "$TRIAL_ID" --root /path/to/project
code-companion trial goal "$TRIAL_ID" --root /path/to/project
code-companion trial goal "$TRIAL_ID" --clear
```

The goal prompt accepts one line in a local terminal within two minutes. Leave it blank to cancel. Keep secrets out. A note of up to 512 bytes is stored in plaintext in the private task file. Replacing or clearing it increments the revision. Clearing removes the current note from that file. It cannot erase backups or files left by an interrupted save. The status report omits note text. A terminal can be automated, so the note stays provisional and grants no access. Reset starts a new history with no goal.

Status compares only the selected file. Without `--root` it leaves the original unchecked. Git observations compare raw bytes and the executable bit against the index and HEAD for that path. They can differ from Git's filtered or ignored-file view. The reader uses a separate read-only view with Bubblewrap, Git and GNU timeout under `/usr/bin`. Linked worktrees, missing indexes and unsupported Git layouts can give `unavailable`. In that case goal entry stays disabled. A plain folder needs no Git initialization.

An observed history means the recorded attempts, file samples and ledger agree. Other activity between samples can go undetected. A reported error can follow a successful file write. Check the actual copy before retrying. The observer records argument digests and file digests, which can expose guesses about their contents. Records are local and limited to 2,048 calls or 4 MiB per task. At the limit, keep the previous copy and reset. These measurements establish neither authorship nor application correctness.

#### Link a task and a trial

Use this to compare the starting state of one generated file. Create both records from the same unchanged file. Only a task whose creation response includes `"linkable": true` has the required starting evidence. Close the trial server before linking or checking the link.

```bash
code-companion task start --root /path/to/project --file dist/template.js
code-companion trial create --root /path/to/project --output dist/template.js
# Set TASK_ID from task and TRIAL_ID from capture.id.
# Both records start at revision 1. Use current revisions if either has changed.
code-companion task link "$TASK_ID" --trial "$TRIAL_ID" --revision 1 --trial-revision 1 --root /path/to/project
code-companion task status "$TASK_ID" --root /path/to/project
```

`matched_start` means the original selection agreed at inspection. The disposable copy can contain a recorded proposal. The link grants no access, copies no note and makes no claim about whether the proposal works. A busy trial, an intervening edit, missing evidence or a changed revision can make the link `unresolved`. Check the reason in `task status`. Close a busy trial and recheck. If the original changed, start new records and preserve both old copies.

To mark a change in the work you are asking for, use `code-companion task revise "$TASK_ID" --revision 1 --root /path/to/project` with the current task revision. This increments the revision while keeping the original baseline. An in-flight call stays on its starting revision. Each revision can have one explicitly chosen trial. Changing or clearing a trial goal also changes that trial's revision. Inspect both revisions before linking again. Older records remain readable and require a fresh capture to link.

## Release, Contributing & Launch Docs
- Standalone installers: [`install.sh`](./install.sh) (Linux `musl` / macOS, SHA-256 verified) and [`install.ps1`](./install.ps1) (Windows MSVC `.zip`, SHA-256 verified)
- [`LICENSE`](./LICENSE) (MIT), [`CONTRIBUTING.md`](./CONTRIBUTING.md), [`CHANGELOG.md`](./CHANGELOG.md), [`Cross.toml`](./Cross.toml)
- CI & Release workflows: [`.github/workflows/ci.yml`](./.github/workflows/ci.yml), [`.github/workflows/release.yml`](./.github/workflows/release.yml), [`action.yml`](./action.yml) (supports optional `release-repo` + `version` SHA-256-verified binary download)
- Launch assets: [`docs/sample-pr-report-card.md`](./docs/sample-pr-report-card.md) (live-generated PR comment) and [`docs/self-audit-launch.md`](./docs/self-audit-launch.md) (drafts for dev.to / Show HN / Reddit)

## Chatbot Connector Compatibility

Remote OAuth 2.1 / Streamable HTTP interoperability added in Round 11 *(verify on live external accounts before production claims)*:

| Platform | Transport | DCR / Static / Auth | Exact `redirect_uri`(s) | `iss` / `resource` / Notes |
|---|---|---|---|---|
| **ChatGPT** (Web / Dev Mode / Apps SDK) | Public HTTPS Streamable HTTP | DCR or static + PKCE `S256` | Stable `https://chatgpt.com/connector_platform_oauth_redirect` (with RFC 9207 `iss`); else `.../connector/oauth/{callback_id}` | Needs `iss` (RFC 9207); sends `resource` (RFC 8707). Free `ngrok` interstitial breaks web connector |
| **Claude Web / Desktop / Mobile** | Public HTTPS Streamable HTTP | DCR or static + PKCE `S256` | `https://claude.ai/api/mcp/auth_callback` | Triggers OAuth only on HTTP `401`. Free `ngrok` breaks web connector |
| **Claude Code (CLI)** | Streamable HTTP / stdio | DCR, static, or Bearer/headers | `http://localhost:<port>/callback`, `http://127.0.0.1:<port>/callback` | RFC 8252 port-agnostic loopback matching on `/oauth/authorize` |
| **Gemini Enterprise** | Streamable HTTP only | Static client ID/secret (IdP) | `https://vertexaisearch.cloud.google.com/oauth-redirect` | No legacy SSE; checks `oauth-authorization-server` then `openid-configuration` |
| **Gemini Connected Apps / Spark** | Streamable HTTP only | DCR + PKCE `S256` | Google relay (`vertexaisearch.cloud.google.com/oauth-redirect` / `oauth-redirect.googleusercontent.com/r/...`) | Requires RFC 9207 `iss` and OIDC discovery fallback |
| **Gemini CLI** | Streamable HTTP / stdio | DCR or static headers | `http://localhost:<random-port>/oauth/callback` | RFC 8252 port-agnostic loopback matching |
| **Grok** (`grok.com/connectors` & xAI API) | Public HTTPS Streamable HTTP | Web: DCR or static + PKCE `S256` + refresh; API: Bearer/headers | `https://grok.com/connectors-oauth-exchange-code/` *(community-verified; prefer DCR)* | Free `ngrok` interstitial breaks web connector; API supports custom headers |
| **Perplexity** | Remote HTTPS MCP | DCR, static, or Bearer/API key | `https://www.perplexity.ai/rest/connections/oauth_callback` (`enterprise.perplexity.ai` for Enterprise) | PKCE supported |
| **Microsoft Copilot Studio / M365 Copilot** | Public HTTPS Streamable HTTP | DCR (Dynamic Discovery) or static | Power Platform generated callback URI per connector | PKCE `S256`; may omit RFC 8707 `resource` (accepted when omitted) |
| **Mistral Le Chat / Vibe** | Remote HTTP/HTTPS MCP | DCR, static, or Bearer/Basic | Debugger: `https://console.mistral.ai/build/connectors/debugger/oauth-callback`; prod dynamic | PKCE `S256` |
| **Cursor / Windsurf / Zed / VS Code** | Streamable HTTP / stdio | DCR or static headers | Cursor: `http://localhost:8787/callback` & `https://www.cursor.com/agents/mcp/oauth/callback`; VS Code: `http://127.0.0.1:<port>/` & `https://vscode.dev/redirect`; Windsurf/Zed: `127.0.0.1:<port>` | RFC 8252 loopback matching; custom schemes (`cursor://`, `vscode://`) intentionally rejected |

**Honest connector limits & tunnel guidance:**
- **Free `ngrok` warning (`ERR_NGROK_6024`):** Web connectors (ChatGPT, Claude Web, Grok, Gemini) cannot send `ngrok-skip-browser-warning`, so the free ngrok interstitial page breaks them. Use **Cloudflare Tunnel (`cloudflared`)**, **paid ngrok**, **Tailscale Funnel**, or a real HTTPS reverse proxy with `--public-url` instead.
- **CIMD supported (public PKCE `S256`):** `client_id_metadata_document_supported: true` is advertised; URL `client_id` metadata documents are fetched over HTTPS strictly via the DNS-pinning SSRF guard (`5s` timeout, `16 KiB` cap, in-memory cache/refresh tokens only). Confidential CIMD (`private_key_jwt`) is not yet supported.
- **ChatGPT Deep Research `search` / `fetch` not implemented:** Code Companion is an interactive coding and verification MCP server, not a Deep Research document corpus connector (no `search`/`fetch` alias tools or `structuredContent`/`outputSchema`).
- **Concurrent refresh race:** Strict single-use rotating refresh tokens have no grace window, so simultaneous refreshes from multi-worker cloud connectors can invalidate a token.
- **Root-origin `--public-url` required:** Always pass `--public-url https://your-domain.example` (no path prefix) behind real reverse proxies so forwarded headers cannot spoof issuer/redirect URLs. Path-prefixed AS metadata is not yet supported.
- **Loopback only for local clients:** Custom URI schemes (`cursor://`, `vscode://`) are rejected by `validate_redirect_uri`.

## Zed Editor Integration (`settings.json`)

`code-companion` automatically resolves its workspace root in priority order: `--root`, `WORKSPACE_ROOT`, `ZED_WORKSPACE_ROOT`, then current working directory. Point Zed's `context_servers` directly at the compiled release binary:

```json
{
  "context_servers": {
    "code-companion": {
      "command": "/path/to/code-companion/code-companion-rs/target/release/code-companion",
      "args": ["--transport", "stdio", "--profile", "edit-test"],
      "env": {
        "ZED_WORKSPACE_ROOT": "/path/to/your/project"
      }
    }
  }
}
```

## MCP Security Defaults

- **No `shell=true`**: commands are split with `shlex`, reject shell operators, reject path-containing binaries (`./ls`), resolve executables only from trusted `PATH` directories outside the workspace, and run with hardened `git` flags (`-c core.fsmonitor=false -c core.hooksPath=/dev/null -c core.pager=cat -c protocol.file.allow=never` plus `--no-ext-diff --no-textconv` on `diff`/`show`/`log`).
  - **`BOUNDED_COMMANDS`** (allowed in `read-only`+): `ruff` (read-only checks only when writes are disallowed), `ls`, `cat`, `echo`, and read-only `git` (`status`, `diff`, `log`, `show`, `rev-parse`, read-only `branch`).
  - **`TEST_RUNNER_COMMANDS`** (code-executing; gated behind `edit-test`/`full`, NEVER treated as safe non-executing bounded commands): `pytest`, `cargo test`, `npm test`/`npm t`, and `go test` (workspace-contained flags, confined inside the fail-closed `bwrap` clean room), because test suites execute arbitrary project code, fixtures, `conftest.py`, scripts, and `build.rs`. Non-test subcommands (`cargo build`/`run`/`install`, `npm run`/`exec`/`install`, `go run`/`build`/`install`, `node`, `python`, mutating `git`, `uv`) stay gated behind `--allow-interpreters` / `--profile full`.
  - **`INTERPRETER_COMMANDS`** (gated behind `--allow-interpreters` or `--profile full`): `python`, `python3`, `node`, `npm`, `cargo`, mutating `git`, `uv`.
- **Fail-closed bubblewrap (`bwrap`) clean room, decoy secrets & exfiltration tripwire**: every subprocess — MCP `run_command`, `cc-tools` diagnostics/editor linters, `verify`, and `hook run-stop` — runs inside isolated Linux user/mount/PID/IPC/UTS namespaces (`CleanRoomSession`) with `--unshare-net` by default (child private `127.0.0.1` loopback works; host loopback ports and external internet are blocked unless `--allow-network` is passed). Only system runtime dirs, `--tmpfs /tmp`, read-only toolchain dirs (`~/.rustup`, `~/.cargo/{bin,registry,git}`, `~/.local/{bin,lib,share/uv}`, `~/.cache/{uv,ms-playwright}` — never `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.cargo/credentials*`, or `~/.config/code-companion`), workspace/extra roots, and read-only `.venv`/`venv` are mounted. `*/.git/hooks`, `*/.claude`, `*/.codex`, `*/.cursor`, `*/.gemini`, and `*/.code-companion` are masked with `--tmpfs` (re-binding only primary `sandbox_tmp`, `sandbox_home`, and optional `sandbox_cargo`). Protected secret files at any depth (`.env*` key-only templates, JSON/PEM/plain decoys) and `*/.git/config` are read-only bind-mounted with random `CC_CANARY_<24-hex>` tokens staged outside the workspace (`0700` dir, deleted on drop). After exit (or timeout), `stdout`, `stderr`, and newly written/modified workspace files are scanned for canaries; any leak emits a scrubbed `secret_exfiltration_tripwire` `Security Block` / `Critical` alert naming the source file, leak location, and nearest pytest/cargo test hint. If `bwrap` is unavailable (or on non-Linux hosts), execution **fails closed** (`Security Block` / `sandbox_unavailable`) unless `--unsafe-no-sandbox` is explicitly passed. Env scrubbing strips `*_KEY`, `*_TOKEN`, `*_SECRET`, `*_PASSWORD`, `AWS_*`, `OPENAI_*`, `ANTHROPIC_*`, `GEMINI_*`, `GITHUB_*`, preserves `RUSTUP_HOME`, credential-free `CARGO_HOME`, and `CARGO_TARGET_*_LINKER=/usr/bin/gcc`, isolates `HOME`/`TMPDIR`, and kills the entire process group (`setpgid` / `killpg`) on timeout.
- **Known clean-room trade-offs**: tests requiring real external DBs/APIs fail with decoy secrets and private network unless opted out (`--allow-network` / `--unsafe-no-sandbox`) or proxied; `bwrap` can only decoy-mask **pre-existing** protected files (`.env*`, `credentials.json`, `creds.json`, `*.key`, `*.pem`, etc.) — under `allow_writes: true`, a test creating a brand-new protected file writes it to the real workspace on the first run and it becomes decoy-masked read-only on subsequent runs; secrets hardcoded inside ordinary source files stay visible (only protected secret files, `*/.git/config`, and scrubbed env vars are masked); Ubuntu 24.04 requires relaxing AppArmor unprivileged userns (`kernel.apparmor_restrict_unprivileged_userns=0` or a local profile; handled automatically in `action.yml`); macOS Seatbelt (`sandbox-exec` SBPL) is Apple-deprecated and lacks bind mounts, so it uses **hard read/write/network denies without `.env` canary decoys or a canary tripwire**; Windows native lacks a clean-room sandbox and fails closed (`sandbox_unavailable`, use WSL2 for full `bwrap` isolation); brand-new weak tests have no baseline commit to re-run against.
- **Tamper-resistant stop gate, `run-tests-mode`, original-baseline tests & diff-aware linting**:
  - **Session-start commit baseline**: `hook install` signs both `SessionStart` (`hook session-start`) and `Stop` (`hook run-stop`) hooks and records the pre-agent git baseline commit (`ensure_baseline_recorded` also runs on MCP server attach). `hook run-stop` diffs `<baseline>` directly against the live working tree, catching both uncommitted and committed cheats, and advances the baseline **only** on `AllowClean`.
  - **Original-tests check against modified code**: whenever existing test files are modified, deleted, or renamed and tests run (`--run-tests` / `--run-tests-mode always`, or `--run-tests-mode auto` when tests/test settings changed), `cc-verify` materializes an isolated copy under `.code-companion/sandbox_tmp/` (using key-only decoy templates — never real secret bytes), restores the baseline test files from git, and executes `pytest` / `cargo test` against the agent's new implementation inside the fail-closed `bwrap` clean room (with read-only venv mounts). Weakened assertions and tolerance widening fail with `original_tests_failed` (static 1-for-1 assertion-weakening rules also run without `--run-tests`); adding new passing tests while keeping existing behavior working passes with a non-blocking `test_file_modified_review` warning. `action.yml` defaults `run-tests: 'auto'` (accepting `auto`, `true`/`always`, `false`/`never`) and emits prominent `SKIPPED`, `auto`, or `RAN` banners at the top of Markdown/text reports. Intentional spec changes can be approved only by a human at an interactive terminal via `code-companion hook approve-tests` (non-TTY subprocesses are rejected).
  - **Actionable failure details**: `pytest` runs with `-q --tb=short --no-header --color=no` and `cargo` runs with `test --color never`, surfacing structured failing test names, `file:line`, and assertion/panic details directly in stop-gate and verify output.
  - **New-lint-only check**: `ruff check --isolated --no-fix --no-cache --output-format=json` runs only on modified/added Python files inside the read-only clean room, compares against the file's baseline diagnostic multiset + diff hunk lines, and blocks (`new_lint_error`) strictly on newly introduced lint issues while ignoring untouched files and pre-existing lint debt.
- **Read-only diagnostics safety**: in `read-only` and `edit` profiles, `get_diagnostics` skips `cargo check` (`build.rs` / proc-macros) and uses in-process `tree-sitter` syntax verification + isolated read-only `ruff`.
- **Workspace containment**: symlink-canonicalized containment blocking `.git`, `.code-companion`, `.claude`, `.codex`, `.cursor`, and `.gemini` at any depth, plus `.env`, keys, and credentials.
- **DNS-rebinding IP pinning, egress/SSRF protection & headless JS rendering**: every outbound HTTP hop validates and pins resolved IPs via `reqwest::ClientBuilder::resolve_to_addrs` (and `--host-resolver-rules` in Chromium), blocking private/LAN/link-local IPs, IPv4-mapped/compatible IPv6, metadata hosts, exfil sinks, sensitive outbound headers, and secrets in URLs/headers. Web fetch tools (`fetch_web_page`, `custom_fetch_page` — including real headless Chromium `render_js=true` with CDP `Fetch.enable` blocking all `file://` and disallowed subresources) block `localhost` by default (`--allow-localhost` to opt in); `inspect_browser_page` allows local dev servers by default (`--no-browser-localhost` to disable), blocks third-party cross-origin outbound requests by default to prevent JS query-string exfiltration (`--allow-browser-external` opts in), blocks the MCP server's own bound HTTP port, and confines `file://` to canonical non-protected workspace files (returning `FileNotFound` for missing in-workspace files vs `AccessDenied` for outside/protected paths).
- **Safe undo & persistent checkpoints**: `undo_last_edit` tracks newly created files, refuses to revert unedited human files, uses single-file restore when falling back to shadow-git checkpoints, automatically takes a `pre_restore_backup` before full restores, and preserves nested git repositories.
- **Universal secret scrubbing & hash-chained ledger**: every tool response is scrubbed before leaving the server and logged to `<workspace>/.code-companion/logs/activity.jsonl` with per-session workspace isolation and `<token_id>:<label>` `client_id` attribution.
- **HTTP auth by default (+ OAuth 2.1, PKCE, DCR & CORS/Origin validation)**: binds to `127.0.0.1`, serves `/health` unauthenticated, redirects `/` to `/mcp`, and requires `Authorization: Bearer <token>` or `X-Code-Companion-Token` on `/mcp` unless `--unsafe-no-auth` is explicitly passed. Unauthenticated `401` responses advertise RFC 9728 `resource_metadata` (plus `scope="mcp"`, and `error="invalid_token"` when a supplied token fails validation), backed by `/.well-known/oauth-protected-resource`, `/.well-known/oauth-authorization-server`, and OIDC fallback `/.well-known/openid-configuration` (plus `/mcp` suffix variant).
  - **Dynamic Client Registration (`POST /oauth/register`, RFC 7591):** enabled by default (`--no-dcr` disables the endpoint and omits `registration_endpoint`), supporting `token_endpoint_auth_method` of `"none"` (mandatory PKCE `S256`), `"client_secret_post"`, and `"client_secret_basic"` with a `16 KiB` body cap and a 64-client DCR cap (pruning oldest unused DCR clients so static CLI clients are never evicted). Owner static `cc_...` token consent + double-submit CSRF cookie on `/oauth/authorize` remain mandatory for every client.
  - **OAuth 2.1 endpoints & RFCs:** `/oauth/authorize` advertises and returns RFC 9207 `iss=<public_base_url>` on all redirects (success & error), applies RFC 8252 §7.3 port-agnostic loopback matching for `http://127.0.0.1`/`localhost`/`[::1]` (exact match preserved on `/oauth/token` and all `https://` URIs), and validates/binds RFC 8707 `resource` (`<base>` or `<base>/mcp`) when present (still permitting omission for Copilot Studio). `/oauth/token` supports `client_secret_post`, `client_secret_basic`, and public PKCE `none`, single-use 60s auth codes, 1h access tokens, and rotating 30d refresh tokens; `/oauth/revoke` revokes issued tokens.
  - **Proxy host, CORS & DNS-rebinding `Origin` checks:** `--public-url` is added to `rmcp` `allowed_hosts` (supporting Cloudflare Tunnel, Tailscale Funnel, and reverse proxies without `--host-header=rewrite`). Unauthenticated `OPTIONS` preflights return `204` with CORS headers exposing `Mcp-Session-Id`, `WWW-Authenticate`, and `MCP-Protocol-Version`. On `/mcp`, any present `Origin` header must match loopback, `--public-url`, forwarded `public_base_url`, or repeatable `--allow-origin <ORIGIN>` entries — unrecognized `Origin` values return `403 Forbidden` even under `--unsafe-no-auth` (server-to-server connectors omitting `Origin` continue working). `POST /mcp` normalizes missing/`*/*` or partial `Accept` headers to `application/json, text/event-stream`. OAuth identities persist `switch_workspace` cleanly across token refreshes under `oauth:<client_id>:<label>`, isolated from static tokens and other clients.
