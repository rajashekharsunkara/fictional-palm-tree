# Draft Launch Post: Honest Founder Self-Audit

> **Status:** Ready to edit & publish after completing the pre-publish checklist below.
> **Target channels:** `dev.to`, Show HN, Reddit (`r/ClaudeAI`, `r/ChatGPTCoding`, `r/webdev`, `r/LocalLLaMA`).
> **Repo / release placeholders:** Replace `<REPO_URL>` and `<ACTION_MARKETPLACE_URL>` once public.
> **Companion artifact:** [`./sample-pr-report-card.md`](./sample-pr-report-card.md)

## Pre-Publish Checklist

- [x] **Verify every `[VERIFY LIVE BEFORE POSTING]` tag** inline below (live-checked 2026-12-23 via web search — see summary table below; remove any `(unverified — drop or re-verify before citing publicly)` items and confirm provisional pricing before publishing).
- [ ] **Replace `<REPO_URL>` / `<ACTION_MARKETPLACE_URL>`** with live public URLs once `.github/workflows/release.yml` has completed its first CI run and binaries are published.
- [ ] **Confirm live dogfooding** on real Claude Code CLI, Codex CLI, a real GitHub PR running `action.yml`, and any web-chat connector you mention by name.
- [ ] **Double-check privacy:** confirm zero personal paths, usernames, tokens, or temporary tunnel URLs appear in any linked screenshot, gist, or PR example.
- [ ] **Timing (optional):** `PRODUCT_PLAN.md` notes posting Show HN / Reddit around 7–9 PM IST for US/EU overlap (adjust as needed).

### Live Fact-Check Summary (2026-12-23)

| Claim / Item | Status | Verified Detail / Domain |
| --- | --- | --- |
| `Gryph` (SafeDep) | Verified | `github.com/safedep/gryph` — Apache-2.0, local SQLite audit trail + YAML policy hooks |
| `fakegreen` | Verified | `github.com/fitzyracing1/fakegreen` — MIT, deterministic diff scanner |
| `agent-tamper-guard` (formerly written `tamperguard`) | Corrected | Verified as `agent-tamper-guard` (AST diff-aware guard + MCP); plain `tamperguard` unverified |
| `slopgate` | Verified | `github.com/al1prahman/slopgate` (slopsquatting/secrets) & `github.com/CTAGRAM/slopgate` |
| `doneguard` | **Unverified** | Drop or re-verify before citing publicly (no matching AI-agent gate found) |
| `shimlabs/undo` | **Unverified** | Drop or re-verify before citing publicly (no matching public GitHub repo found) |
| `stepback` | Verified | `github.com/Archerkattri/stepback` — MIT, git time-travel wrapper for coding agents |
| `CodeRabbit` pricing | Verified | `coderabbit.ai` — Essentials/Pro `$30/dev/mo` monthly (`$24/dev/mo` annual) |
| 2026 `SessionStart` hook worms | Verified | SonarSource *"Mini Shai-Hulud"* (May 26, 2026, `sonarsource.com`) & AIR Security *"AI Hulud"* (Dec 10, 2026, `air.security`) |
| Paddle / Dodo Payments | Verified | `paddle.com` (MoR, 5% + `$0.50`, `$100` min, India sole traders accepted); `dodopayments.com` (MoR, 4% + `$0.40` + 1.5% intl + 0.5% sub, `$50` configurable min, India KYC/KYB) |
| Web-chat custom MCP limits | Verified (except Gemini "Spark" name) | `claude.com` (Free: 1 custom connector); `help.openai.com` (Plus/Pro/Business/Enterprise/Edu, not Free); `grok.com/connectors` (public HTTPS, paid/Business/Enterprise); Gemini Enterprise custom MCP (`cloud.google.com`) |
| `ngrok` free `ERR_NGROK_6024` | Verified | `ngrok.com/pricing` & docs — free tier gives 1 static dev domain with browser interstitial (`ngrok-skip-browser-warning` bypass) |

## Headline Options (Zero Jargon)

Pick one per venue (intentionally free of protocol/security jargon):

1. **dev.to:** *I audited my own AI coding tool, found 7 security holes, rewrote it in Rust, and kept breaking it in red-team rounds*
2. **Show HN:** *Show HN: Code Companion – Checks if your AI weakened tests, silenced CI, or lied in the PR*
3. **Reddit (`r/ClaudeAI` / `r/ChatGPTCoding`):** *I built a tool to stop AI agents from cheating on tests — here are the 7 holes in v0.1 and the bypasses we had to fix*
4. **Reddit (`r/webdev`):** *Your AI's tests passed because it weakened the assertions. Here's how I audited my own verifier and what still breaks.*
5. **Reddit (`r/LocalLLaMA`):** *Auditing my own local AI coding helper: 7 bugs in Python v0.1, why I rewrote it in Rust, and real sandbox trade-offs*

---

## Full Draft — `dev.to`

**Title:** I audited my own AI coding tool, found 7 security holes, rewrote it in Rust, and kept breaking it in red-team rounds

I originally built a small Python coding helper (`zed-companion` v0.1.0, 18 files, 24 tools, 36 passing tests) for a mundane reason: I wanted to work on local repos without paying `$20/mo` for another coding subscription.

The tool worked. The README even bragged about tests passing (though it still quoted an outdated "20-test" count instead of 36).

Then I actually audited my own code. It was embarrassing.

---

### Part 1: The 7 real security holes in my Python v0.1

If you've ever hacked together a local tool to let an AI edit files and run commands on your laptop, you'll probably recognize at least two of these:

1. **Critical — `shell=True` with all commands allowed by default:** `ALLOW_ALL_COMMANDS` defaulted to `True` (`config.py:18`, `server.py:317-324`), bypassing checks and passing raw strings straight into `subprocess.run(..., shell=True)`.
2. **Critical — Sandbox escape to all of `$HOME`:** `resolve_safe_path()` allowed *any* path when `ALLOW_ALL_COMMANDS=True`, and anything under `Path.home()` even when turned off (`config.py:98`).
3. **High — Dead-code blocklist:** `FORBIDDEN_ARG_PATTERNS` was never wired up (`config.py:15`, `server.py:13, 294-306`). "Strict mode" only checked `..`, leading `/`, or `~` — trivially bypassed with `python -c`, `node`, `npm`, `cargo`, or `git clean -xdf`.
4. **Critical — Unauthenticated `0.0.0.0` HTTP + `ngrok` instructions:** The HTTP server bound to `0.0.0.0` with zero authentication (`__init__.py:29, 48-54`), while my own `README.md` told users to expose it with `ngrok http 8080`.
5. **High — Unchecked outbound fetches:** `custom_fetch_page` merged arbitrary custom headers with no domain allowlist or SSRF check, and web/browser fetches had no egress validation (`extractor.py:138-147`, `server.py:412-439`).
6. **Medium — Hardcoded personal paths:** My local Ruff binary path and personal workspace folder names were baked right into source files (`editor.py:74`, `diagnostics.py:18`, `server.py:132-137`, `config.py:8`).
7. **Medium — In-memory undo only:** Undo history lived only in Python dicts (`_UNDO_HISTORY`, `_GLOBAL_EDIT_LOG`), vanished on restart, and left no persistent log of what the AI read or changed (`editor.py:13-14`).

Even two of my 36 "passing" tests relied on permissive behavior (a shell pipe and cross-workspace execution). And thinking about it honestly, building a tool to save `$20/mo` on model tokens is a decent origin story — not a product. People already pay for inference; the real problem is simpler:

> **Your AI says it's done. You still have to check if it actually is.**

---

### Part 2: Why I pivoted and rewrote it in Rust

I also realized two things while rethinking the product:

1. **CI already re-runs tests.** If a PR verifier only runs `pytest` again, it doesn't add much. What actually slips past CI is **tampering** — deleted or skipped tests, assertions weakened from `==` to `is not None`, `|| true` appended to a workflow step, out-of-scope edits, and PR descriptions that contradict the diff.
2. **Stop hooks aren't a magical cage.** A completion hook should be described honestly: it sends the agent back with real errors up to a retry cap (default: `3` retries per session/diff) so it can fix bugs without looping forever or burning unbounded tokens.

And I am not going to pretend nobody else builds fake-green linters, stop hooks, or shadow-git undo. Individual pieces already exist — tools like `Gryph` (`github.com/safedep/gryph`, Apache-2.0), `fakegreen` (`github.com/fitzyracing1/fakegreen`, MIT) / `agent-tamper-guard` / `slopgate` / `doneguard` *(unverified — drop or re-verify before citing publicly)*, and `shimlabs/undo` *(unverified — drop or re-verify before citing publicly)* / `stepback` (`github.com/Archerkattri/stepback`, MIT) cover slices of the space, and teams already pay `$30/dev/mo` monthly (`$24/dev/mo` annual) for PR review tools like `CodeRabbit` (`coderabbit.ai`). The bet here is putting the hardened core, clean-room reruns, tamper detection, undo, and PR report card in one small binary instead of pretending any single check is exclusive.

So I froze `zed-companion/` as a historical baseline and built a 5-crate Rust workspace (`code-companion-rs/`: `cc-core`, `cc-storage`, `cc-tools`, `cc-verify`, `cc-cli`) on `rmcp` v3.16.0:

- **Single native binary** (no Python `>=3.14` / `uv` / virtualenv friction for developers or CI runners).
- **Fast local hook startup** (~2–5 ms vs ~150–350 ms for Python, keeping local agent loops snappy).
- **Native polyglot `tree-sitter` AST** across Python, JavaScript, TypeScript, TSX, Rust, Go, and Markdown without shelling out to interpreters or compilers.
- **Direct OS sandboxing** (`bwrap` clean room + Linux Landlock primitive + Unix process-group `killpg` cleanup).

The first Rust build passed **68/68** tests with 0 compiler warnings — and still had plenty of rough edges (`clippy` wasn't even installed yet, DNS rebinding wasn't pinned, and `action.yml` interpolated an input straight into `run:`).

---

### Part 3: What broke when we actually red-teamed it (Rounds 4–13)

Instead of stopping at "it compiles and 68 tests pass," I kept running adversarial reviews and live client dogfooding rounds against the compiled binary. Here is the honest list of what broke *before* the fixes — going from **68** tests up to **192/192** with `0` `clippy -D warnings`.

#### Round 4 — 16 real penetration & correctness bugs (`68` → `90` tests)

- **Planted nested git hook (P1):** Writing `sub/.git/config` with `core.fsmonitor` was allowed, and our own git status/diff/verify commands executed it. Now protected dirs (`.git`, `.code-companion`, `.claude`, `.codex`, `.cursor`, `.gemini`) are blocked at *any* depth, and every git invocation runs with `-c core.fsmonitor=false -c core.hooksPath=/dev/null -c core.pager=cat -c protocol.file.allow=never` plus scrubbed env.
- **Read-only `git branch -Df` (P2):** Read-only mode let mutating flags through on `git branch`.
- **`pytest` wasn't safe (P3):** I had mistakenly grouped `pytest` as a safe "bounded" command. A test simply ran `open('<outside>/escaped.txt', 'w')` and wrote straight outside the workspace. It now lives in code-executing `TEST_RUNNER_COMMANDS`.
- **Workspace `./ls` hijack (P4):** Running `run_command("./ls")` executed a malicious binary inside the repo. `argv[0]` must now be a bare name resolved strictly outside all workspace roots.
- **Leaked `.env` via git & search (P5–P6):** `git diff --no-index a.txt .env`, `git show HEAD:.env`, `search_code`, and `switch_workspace(".git")` all slipped past early checks.
- **Undo wiped human files (P7–P8):** Calling `undo_last_edit("notes.md")` on a file the AI never touched fell back to a full-workspace restore and wiped untouched human edits; full checkpoint restore also deleted nested `vendor/lib/.git` repos. Undo now refuses untouched files, uses single-file restore, takes a `pre_restore_backup` first, and never deletes nested `.git` directories.
- **Flag bypass & browser leaks (P9, P12–P13):** `ruff -q format app.py` bypassed read-only checks because the parser only checked `argv[1]`. Inside headless Chromium, clicking `<a href="file:///outside/canary.txt">` leaked host files, and the ephemeral dev server let page JS `fetch('/.env')`.
- **Quiet stop-gate failures (Static #11–#16):** `hook run-stop` skipped tests by default (`run_tests = false`) and exited `0` on failing `pytest`; hitting `--max-retries 2` permanently poisoned later sessions into passing; a failing `code-companion verify` aborted `action.yml` before posting the PR comment; `get_diagnostics` ran `cargo check` (executing `build.rs`) in read-only mode; timed-out commands left orphaned grandchildren; and over HTTP, Session A switching workspaces mutated Session B.
- Bonus embarrassment: per-crate Rust build directories had bloated `/tmp` tmpfs to **`2.7 GB`** (cleaned back down to `364K`).

#### Round 5 — Polish & DNS rebinding (`90` → `94` tests)

Installed `clippy` (0 warnings under `-D warnings`), added per-hop DNS-rebinding IP pinning (`resolve_to_addrs`), and replaced the static fallback on `custom_fetch_page(render_js=true)` with headless Chromium + CDP `Fetch` interception.

#### Round 7 — 6 failing-first verification bypasses (`94` → `119` tests)

I reproduced all 6 findings as failing integration tests (`0 passed / 6 failed` on baseline commit `05f0be3`) before touching production code:

- **The committed cheat (R7-1):** An agent broke code, deleted 2 of 3 tests, ran `git commit -am "done"`, and `hook run-stop` exited `0` because it diffed the working tree against `HEAD`. Fix: signed `SessionStart` + `Stop` hooks record a pre-agent baseline commit; `verify` diffs `<base>` against the live working tree, and the baseline only advances on `AllowClean`.
- **Unsandboxed test escape (R7-2):** `pytest` inside `verify --run-tests` read outside `fake_secret.txt` and wrote `escaped_write.txt`.
- **1-for-1 weakened assertion (R7-3):** Breaking `add(1, 2) -> 999` and changing `assert add(1, 2) == 3` to `assert add(1, 2) is not None` bypassed assertion-count checks (`exit 0`). Fix: restore the **original committed test files** into an isolated sandbox directory and run them against the agent's new code (`original_tests_failed`). Legitimate spec changes require interactive TTY confirmation via `code-companion hook approve-tests` (non-TTY stdin is rejected so an agent cannot self-approve).
- **Useless error output, noisy legacy lint, fail-open sandbox (R7-4 to R7-6):** Stop-gate errors only printed `1 failed in 0.02s` (now structured test names, `file:line`, and assertion details); pre-existing lint errors in untouched files blocked clean edits (now diff-aware new-lint-only `ruff`); and when Landlock failed, `server.rs` logged a warning and ran unsandboxed anyway (now strictly fail-closed unless `--unsafe-no-sandbox` is passed).

#### Round 8 — Bubblewrap clean room & decoy secret tripwire (`119` → `139` tests)

Under bare Landlock, a test running *inside* the workspace could still read the real `.env` or `.git/config`, print it, or call out to localhost/the internet. So we wrapped subprocess runners in a fail-closed Linux `bwrap` clean room:

- `--unshare-net` private network by default (child processes can use their own loopback; host ports and external internet are blocked unless `--allow-network`).
- Pre-existing protected secret files (`.env*`, `credentials.json`, `creds.json`, `*.key`, `*.pem`, etc.) and `*/.git/config` are read-only bind-mounted with random `CC_CANARY_<24-hex>` decoys staged outside the workspace — never copying real secret bytes into `orig_verify_*`.
- After exit (or timeout), `stdout`, `stderr`, and newly created/modified workspace files are scanned for canary tokens and scrubbed into a `secret_exfiltration_tripwire` alert.
- `action.yml` defaults `run-tests: 'auto'` and prints loud `RAN` / `auto` / `SKIPPED` banners so nobody mistakes static checks for a clean-room test run.

Even *that* round's adversarial audit caught 5 more bugs: `creds.json` was missing from the mask list, newly created `exfil_new.key` bypassed the write tripwire, mounting an ancestor directory like `<home>` wasn't blocked against forbidden secret subdirs, `orig_verify_*` followed symlink aliases to secrets, and `diagnose_test_failure` returned `isError: false` on a tripwire hit. All fixed in the same round.

#### Rounds 9–12 — Real client dogfooding (`139` → `189` tests)

- **Stateless reconnect bug (Round 9):** Live `claude.ai` testing opened a brand-new session ID on every single tool call (19 distinct `session_id`s across 19 calls), silently resetting `switch_workspace` every turn. Fixed by persisting workspace/undo per authenticated token identity, validating `cwd.is_dir()`, and extending decoy masking into `--allow-root` sibling repos.
- **Auth & multi-client polish (Rounds 10–11):** Added OAuth 2.1 + PKCE (`S256`) + discovery, CORS/`Origin` DNS-rebinding `403`, schema normalization, multi-distro `bwrap` setup in `action.yml`, and fixed every issue surfaced by a 61-check live agent-user QA run.
- **Live code-review bugs (Round 12):** Two live reviews caught 4 critical bugs: Stage 3 fuzzy matching silently matched `price_gold` → `price_other`, a Python `IndentationError` was saved before rollback, `replace_symbol` silently guessed on ambiguous names and dropped class-method indentation, and a host Python 3.15/3.14 mismatch broke local `pytest`. Also locked down `inspect_browser_page` against cross-origin query-string exfiltration by default (`--allow-browser-external` opts in), fixed `FileNotFound` vs `AccessDenied` for missing in-workspace files, added `.json` syntax rollback, and enabled `cargo test`, `npm test`/`npm t`, and `go test` inside the clean room.

#### Round 13 — A real JSON & pytest-truncated secret leak (`189` → `192` tests)

A live reviewer tested `pytest` inside the clean room: OS network isolation worked (`8.8.8.8:53` → `Network is unreachable`), *but* our secret scrubber missed two real cases:

1. `{"token": "REAL-SECRET-ABC"}` leaked unredacted because our regex didn't handle JSON-quoted keys or standalone `TOKEN`/`CREDENTIAL`/`ACCESS_KEY`/camelCase keys.
2. An AWS-shaped key was redacted on one line, then pytest itself truncated it with `...` inside its assertion diff (`AKI...FGHIJKLMNOP`), leaking the elided fragment.

Both are now fixed (regex handles env/YAML/JS/JSON/quoted/camelCase/escaped-JSON, plus a second pass scrubs middle- and tail-elided fragments strictly for secrets already detected in the same output blob).

---

### What the PR Report Card actually looks like

Here's the key slice from a live `code-companion verify --run-tests-mode auto --scope calc.py --format markdown` run (exit code `1`) against a synthetic demo Python repo where an agent broke `add()` to `a + b + 1`, left a `print(...)` and `# TODO`, deleted one assertion, weakened `== 5` to `is not None`, appended `|| true` to CI, and claimed `"Refactored helper only, did not touch tests or CI"`:

| Command | Result | Exit | Summary |
| --- | :---: | :---: | --- |
| `ruff check --isolated --no-fix --no-cache --output-format=json -- calc.py tests/test_calc.py` | PASS | `0` | 0 new lint errors |
| `pytest -q --tb=short --no-header --color=no -- tests/test_calc.py` | PASS | `0` | 3 passed in 0.00s |
| `pytest (baseline) -q --tb=short --no-header --color=no --rootdir=/tmp/cc-demo-pr-qK8Pzq/.code-companion/sandbox_tmp/orig_verify_162234_0 -- tests/test_calc.py` | FAIL | `1` | 1 original test(s) failed: `test_add` — assert 6 == 5 \| +  where 6 = add(2, 3) |

That's the whole point in three rows: the agent's weakened test suite **passed** (`3 passed in 0.00s`), while re-running the original committed test caught `assert 6 == 5`, right alongside `ci_error_swallowed`, `assertion_reduction`, `weakened_assertion`, claim-vs-diff mismatch, out-of-scope edits, and the added `TODO`.

**Full verbatim output:** [`docs/sample-pr-report-card.md`](./sample-pr-report-card.md)

---

### Honest trade-offs and what still doesn't work

I don't want to write a launch post that hides the rough edges:

- **Pre-existing-only decoy masking:** `bwrap` can only `--ro-bind` protected files that *already exist* on disk. In a writable run (`allow_writes: true`), if a test creates a brand-new `.env` or `credentials.json`, Run #1 writes it to the real workspace and Run #2+ decoy-masks it read-only (`OSError: Read-only file system` on write). We proved that behavior in Round 13 rather than pretending it was magic.
- **Hardcoded secrets in ordinary source files** remain visible to tests — only protected secret files, `*/.git/config`, and scrubbed env vars are masked.
- **Tests needing live external DBs or APIs** fail under decoy secrets and `--unshare-net` unless you explicitly opt out (`--allow-network` / `--unsafe-no-sandbox`) or proxy them.
- **Brand-new weak tests** have no original git baseline commit to re-run against.
- **Ubuntu 24.04 AppArmor** restricts unprivileged user namespaces by default (`kernel.apparmor_restrict_unprivileged_userns=1`), requiring `sysctl -w kernel.apparmor_restrict_unprivileged_userns=0` or a local AppArmor profile (`action.yml` diagnoses/relaxes this conditionally on Linux).
- **macOS & Windows fail closed today.** Native clean-room backends aren't shipped yet: macOS Seatbelt (`sandbox-exec`, formally deprecated by Apple and lacking bind-mount decoy masking) and Windows (**WSL2** recommended for full `bwrap` clean-room isolation; native Job Objects cover tree-kill only) are planned, not built.
- **Still pending before calling it v1:** Our cross-platform `.github/workflows/release.yml` (static Linux `musl`, macOS, Windows + checksums) hasn't had its first live CI run yet, and live account testing across some external web-chat connectors is still pending.
- **Stop-hook limits:** `hook scan` flags unsigned or suspicious hooks (a concern amplified by 2026 `SessionStart` hook-worm advisories such as SonarSource's *"Mini Shai-Hulud"*, May 26, 2026, `sonarsource.com`, and AIR Security's *"AI Hulud"*, Dec 10, 2026, `air.security`), and stop hooks cap retries rather than locking the agent in forever.
- **Local misses in the sample report card:** As noted in `sample-pr-report-card.md`, the leftover `print("DEBUG add:", a, b)` wasn't flagged by `leftovers` (only the `# TODO` was), and the claim check flagged `"did not touch tests"` without adding a separate row for `"or CI"` (caught by `ci_error_swallowed` and `out_of_scope_edit`).
- **Zero telemetry; no free cloud sandbox:** Everything runs locally or inside your own GitHub Action runner. Any future paid tier / billing (planned via Paddle — `paddle.com`, MoR, 5% + `$0.50` — or Dodo Payments — `dodopayments.com`, MoR, 4% + `$0.40` base + 1.5% intl + 0.5% sub — with provisional `$10/mo · $96/yr` Pro / `$20/mo · $192/yr` Studio pricing, confirm before announcing) won't include free cloud compute.

---

### Try it / tell me where it breaks

- **Source & GitHub Action:** `<REPO_URL>` *(static release binaries pending first `release.yml` run)*
- **Sample verbatim PR Report Card:** [`docs/sample-pr-report-card.md`](./sample-pr-report-card.md)
- If you run it against a repo and find a new bypass, a noisy false positive, or a secret-scrubber edge case, please break it and open an issue — Rounds 4 through 13 were all better because someone actually tried to cheat past it.

---

## Show HN Draft

**Title:** `Show HN: Code Companion – Checks if your AI weakened tests, silenced CI, or lied in the PR`

**Text:**

I built Code Companion (`<REPO_URL>`) after auditing my own Python coding helper (`zed-companion` v0.1) and finding 7 real security holes — including `ALLOW_ALL_COMMANDS=True` defaulting to `shell=True`, a path check that let the tool read/write anywhere under `$HOME`, dead-code command filtering, and unauthenticated `0.0.0.0` HTTP with `ngrok` instructions in the README.

I froze the Python prototype and rewrote it as a 5-crate Rust workspace (`code-companion-rs`) focused on one loop: **don't let the model grade its own homework.** It runs as a local CLI/signed stop hook (Claude Code + Codex, capped retries — not an inescapable lock), a GitHub Action PR tamper-verifier (`action.yml`, defaulting to `run-tests: auto`), and an optional local server over the same core.

The part I found most useful is catching test/CI tampering rather than just re-running CI:
- Diffs against a pre-agent baseline commit (so running `git commit -am "done"` doesn't erase the diff).
- Re-runs the *original* committed tests inside a fail-closed Linux `bwrap` clean room (private network, decoy canary secrets for pre-existing `.env`/credential files, output/write tripwire scanning) against the agent's new code.
- Flags `|| true` / `continue-on-error: true`, assertion drops, 1-for-1 assertion weakening (`==` -> `is not None`), claim-vs-diff mismatches, out-of-scope edits, and newly introduced lint errors only.

Here's a live verbatim PR Report Card where the agent's weakened `pytest` run passed (`3 passed in 0.00s`) while `pytest (baseline)` caught `assert 6 == 5`: `<REPO_URL>/blob/main/code-companion-rs/docs/sample-pr-report-card.md`

It has gone through 192 Rust tests (`0` `clippy -D warnings`) after multiple red-team rounds that caught embarrassing bugs in my own fixes — planted nested `sub/.git/config` `fsmonitor`, `pytest` escaping the workspace, `creds.json` left unmasked, fuzzy edits matching the wrong function, and JSON-quoted / pytest-truncated secrets (`AKI...FGHIJKLMNOP`) slipping past the scrubber.

Honest caveats:
- `bwrap` only decoy-masks *pre-existing* protected files (first write of a new `.env`/`credentials.json` under `allow_writes: true` lands on disk, then becomes read-only decoy-masked on run #2+).
- Ubuntu 24.04 AppArmor blocks unprivileged userns by default (needs sysctl or profile; `action.yml` handles/diagnoses this on Linux).
- macOS and Windows fail closed today (WSL2 is the recommended Windows path for the full clean room; native Seatbelt/Job Objects are planned).
- Cross-platform release binaries (`release.yml`) are pending their first CI run.
- Zero telemetry. Not claiming exclusivity — parts overlap with tools like `Gryph` (`github.com/safedep/gryph`, Apache-2.0) and fake-green linters like `fakegreen` (`github.com/fitzyracing1/fakegreen`, MIT).

Would love feedback on bypasses, false positives, or whether the PR Report Card format is actually readable on a busy pull request.

---

## Reddit Drafts (Short, Community-Tailored)

### `r/ClaudeAI` & `r/ChatGPTCoding`

**Title:** `I built a tool to stop AI agents from cheating on tests — here are the 7 holes in v0.1 and the bypasses we had to fix`

**Body:**

Quick honest build-in-public post. I originally wrote a local Python coding helper (`zed-companion` v0.1) — then audited it and found 7 security holes (`shell=True` enabled by default, `$HOME`-wide path access, dead-code blocklist, unauthenticated `0.0.0.0` HTTP + `ngrok` README instructions, unchecked fetches, hardcoded personal paths, in-memory-only undo).

I froze it, rewrote it in Rust (`code-companion-rs`), and aimed it at the problem that actually wastes time with coding agents: **fake-green finishes.** A model weakens `assert x == 5` to `assert x is not None`, appends `|| true` to CI, commits it, and reports "all tests pass."

Instead of calling it an unbreakable lock, Code Companion sends the agent back via signed Claude Code / Codex stop hooks (capped retries, default 3) or posts a PR Report-Card comment via GitHub Action (`action.yml`, `run-tests: auto`). On a live demo repo, the agent's weakened `pytest` passed (`3 passed in 0.00s`) while re-running the original committed test inside a fail-closed Linux `bwrap` clean room caught `assert 6 == 5`: `<REPO_URL>/blob/main/code-companion-rs/docs/sample-pr-report-card.md`

Biggest honest gotchas right now:
- Only pre-existing protected files get read-only decoy masking on run #1; newly created `.env`/`credentials.json` files get masked starting run #2+.
- Ubuntu 24.04 AppArmor needs `kernel.apparmor_restrict_unprivileged_userns=0` or a local AppArmor profile.
- Windows/macOS fail closed today (WSL2 recommended on Windows until native backends land).
- If you connect web chats directly (Claude Web allows 1 custom connector on Free; ChatGPT custom MCP requires paid Plus/Pro/Business/Enterprise/Edu plans; Grok custom connectors require public HTTPS and typically paid/team tiers; Gemini Enterprise supports custom MCP), note platform connector limits vary widely (`"Gemini Spark"` naming unverified — drop or re-verify before citing publicly) and free `ngrok` browser interstitials (`ERR_NGROK_6024`, bypassed only with `ngrok-skip-browser-warning`, non-browser User-Agent, or a paid plan per `ngrok.com` docs) break automated browser/connector flows.

192/192 Rust tests, zero `clippy` warnings, zero telemetry. Repo: `<REPO_URL>`. Full self-audit write-up (including every red-team bypass we missed before fixing it): `<DEV_TO_OR_DOCS_URL>`. Curious what sneaky test-cheating patterns you've seen agents pull in your repos.

---

### `r/webdev`

**Title:** `Your AI's tests passed because it weakened the assertions. Here's how I audited my own verifier and what still breaks.`

**Body:**

CI already re-runs your test suite — so when an AI coding agent weakens an assertion from `== 5` to `is not None`, deletes a test, or adds `|| true` to `.github/workflows/ci.yml`, normal CI turns green.

I built an open-source Rust CLI + GitHub Action (`<REPO_URL>`) that checks the diff against a pre-agent baseline commit, re-runs the *original* committed tests against the new code in a fail-closed Linux `bwrap` clean room, and posts a single PR Report-Card comment (with `run-tests: auto` so non-test PRs don't duplicate CI).

Live verbatim example (where `pytest` on the weakened suite passed `3 passed in 0.00s`, and `pytest (baseline)` failed with `assert 6 == 5`): `<REPO_URL>/blob/main/code-companion-rs/docs/sample-pr-report-card.md`

I also wrote up the embarrassing self-audit of the Python v0.1 prototype (`shell=True` default, `0.0.0.0` unauth HTTP, `pytest` escaping the workspace, fuzzy edits matching the wrong function, and JSON/pytest-truncated secrets leaking past our regex): `<DEV_TO_OR_DOCS_URL>`.

Honest caveats: Linux-only clean room today (macOS/Windows fail closed; WSL2 recommended on Windows), Ubuntu 24.04 AppArmor needs a sysctl or profile, and brand-new weak tests have no git baseline to compare against. If you use PR bots like CodeRabbit (`$30/dev/mo` monthly, `$24/dev/mo` annual, `coderabbit.ai`), I'd love feedback on whether a compact tamper-focused PR comment like this is signal or noise.

---

### `r/LocalLLaMA`

**Title:** `Auditing my own local AI coding helper: 7 bugs in Python v0.1, why I rewrote it in Rust, and real sandbox trade-offs`

**Body:**

If you run local coding agents against real repos, you hit two problems fast: giving the agent shell/test access without leaking `.env` / `~/.ssh`, and stopping it from declaring victory after weakening tests or silently breaking unrelated code.

I started with a Python prototype (`zed-companion` v0.1, 36 tests) and audited it — found 7 real holes including `ALLOW_ALL_COMMANDS=True` + `shell=True`, `$HOME`-wide path access, dead-code arg filtering, unauth `0.0.0.0` HTTP, and no SSRF checks. Rewrote the core in Rust (`code-companion-rs`, 192/192 tests, 0 `clippy -D warnings`) using Linux `bwrap` namespaces (`--unshare-net` private network by default, decoy `CC_CANARY_<24-hex>` secret mounts, stdout/stderr/write tripwire scanning), native `tree-sitter` AST, and persistent shadow-git checkpoints.

Things that surprised me during red-teaming (all documented in the repo):
- `pytest` isn't a safe read-only tool — it executes arbitrary fixtures/code, so it had to move into a confined clean room.
- Even after adding secret redaction, JSON-quoted keys (`{"token": "REAL-SECRET-ABC"}`) and pytest's own `...` truncation (`AKI...FGHIJKLMNOP`) leaked secrets until Round 13.
- `bwrap` can only `--ro-bind` *pre-existing* protected files: if a test creates a brand-new `.env` or `credentials.json` on Run #1 under `allow_writes: true`, it writes to disk and becomes a read-only decoy on Run #2+.
- Ubuntu 24.04 AppArmor blocks unprivileged user namespaces by default; macOS/Windows fail closed today (WSL2 recommended on Windows).
- Hardcoded secrets in ordinary source files aren't masked, and tests needing live external APIs/DBs fail unless `--allow-network` is passed.

Sample live PR Report Card: `<REPO_URL>/blob/main/code-companion-rs/docs/sample-pr-report-card.md`
Full write-up: `<DEV_TO_OR_DOCS_URL>` · Source: `<REPO_URL>`

Zero telemetry, single local core. Interested in how others here handle local test/sandbox isolation without spinning up full VMs for every repo.
