# Contributing to Code Companion (`code-companion-rs`)

Thank you for contributing. Code Companion is a hardened, local-first Rust workspace (`rmcp` v3.16.0) organized into five crates:

- `crates/cc-core` — workspace policy, command governance, secret scrubbing, `bwrap` clean-room sandbox (+ Landlock primitive), DNS-pinned egress validation, revocable tokens & OAuth 2.1 primitives
- `crates/cc-storage` — `.code-companion/` state, hash-chained `ActivityLedger`, shadow-git `CheckpointManager`
- `crates/cc-tools` — polyglot `tree-sitter` editing, context exploration, clean-room-confined diagnostics, DNS-pinned web extraction, headless Chromium CDP browser inspector
- `crates/cc-verify` — verification checks, PR Report-Card formatting, signed Claude Code / Codex hooks, capped-retry stop gate, agent-config scanner
- `crates/cc-cli` — `code-companion` binary (CLI subcommands + `stdio` / Streamable HTTP MCP server)

## Prerequisites & Toolchain

1. **Rust stable** with `clippy`:
   ```bash
   rustup toolchain install stable --component clippy
   ```
2. **GNU C/C++ compilers on Linux:**
   `reqwest 0.13` (`aws-lc-sys`) and `tree-sitter` grammars compile C/assembly sources. On Linux systems where `cc` points to a non-GNU wrapper (for example, a Zig musl wrapper), explicitly pass GNU `gcc`/`g++`:
   ```bash
   export CC=/usr/bin/gcc
   export CXX=/usr/bin/g++
   ```
3. **`bubblewrap` (`bwrap`) on Linux:**
   Required for the fail-closed clean-room sandbox and clean-room test suites:
   - Ubuntu / Debian / Kali: `sudo apt-get install -y bubblewrap`
   - Fedora / RHEL / Rocky / AlmaLinux: `sudo dnf install -y bubblewrap`
   - Arch Linux: `sudo pacman -S bubblewrap`
   - openSUSE: `sudo zypper install -y bubblewrap`
   - Alpine Linux: `apk add bubblewrap`
   - On Ubuntu 24.04+, if AppArmor blocks unprivileged user namespaces, run `sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0` or add a local AppArmor profile for `/usr/bin/bwrap`.
   - Non-Linux hosts currently fail closed (`sandbox_unavailable`) unless `--unsafe-no-sandbox` is explicitly passed.

## Build, Lint & Test

Run all checks from `code-companion-rs/` before opening a PR:

```bash
CC=/usr/bin/gcc CXX=/usr/bin/g++ cargo clippy --workspace --all-targets -- -D warnings
CC=/usr/bin/gcc CXX=/usr/bin/g++ cargo test --workspace
CC=/usr/bin/gcc CXX=/usr/bin/g++ cargo build --release --bin code-companion
```

If you modify `action.yml` or any file under `.github/workflows/`, also verify YAML syntax (`yaml.safe_load`), `bash -n` on every bash step, and confirm there is zero `${{ ... }}` interpolation inside any `run:` block.

## Clean-Room Security Invariants

Please preserve these invariants in every change:

1. **Zero `shell=true` and 3 structural command tiers:** Parse commands with `shlex`, reject unquoted shell operators, keep code-executing test runners (`pytest`, `cargo test`, `npm test`/`npm t`, `go test`) inside `TEST_RUNNER_COMMANDS` (never `BOUNDED_COMMANDS`), and gate interpreters/mutating tools behind `--allow-interpreters` / `--profile full`.
2. **Trusted binary resolution outside the workspace:** Reject `/` and `\` in `argv[0]` and resolve executables strictly outside workspace/allowed roots via `resolve_trusted_command_binary`.
3. **Deep workspace & protected-path containment:** Canonicalize paths component-by-component (including dangling symlinks) and block `.git`, `.code-companion`, `.claude`, `.codex`, `.cursor`, `.gemini`, and protected secret files at any depth.
4. **Hardened `git` everywhere:** Always use hardened `-c` overrides (`core.fsmonitor=false`, `core.hooksPath=/dev/null`, `core.pager=cat`, `protocol.file.allow=never`, plus `--no-ext-diff --no-textconv` on diff/show/log) with cleared env and `GIT_CONFIG_NOSYSTEM=1` / `GIT_CONFIG_GLOBAL=/dev/null`.
5. **Fail-closed `bwrap` clean room:** Route all subprocess execution through `CleanRoomSession` with `--unshare-net` by default, decoy `CC_CANARY_<24-hex>` masking for pre-existing protected secret files and `*/.git/config`, and post-run `stdout`/`stderr`/workspace-write tripwire scanning. Never fall back silently to unsandboxed execution when `bwrap` fails.
6. **Read-only diagnostics safety:** Never execute build scripts (`cargo check` / `build.rs` / proc-macros) under `read-only` or `edit` profiles.
7. **DNS-pinned egress & CDP `Fetch` confinement:** Validate and pin resolved IPs on every redirect hop; keep `inspect_browser_page` default-closed on cross-origin third-party requests (`allow_external = false`) and block protected/outside `file://` targets.
8. **Secret scrubbing & honest redaction:** Route MCP tool outputs through `scrub_secrets` and never log or commit real tokens, credentials, or personal paths.
9. **Human-only test-change approval:** Keep `code-companion hook approve-tests` strictly interactive (TTY + explicit confirmation). Never print agent-runnable commands that self-approve tampered tests.
10. **Injection-safe GitHub Actions:** Pass all untrusted inputs and context values through `env:` bindings — never interpolate `${{ ... }}` directly inside any `run:` block.

## Pull Request Expectations

- Keep PRs focused and scoped to a single fix or feature.
- Add failing-first or targeted regression tests for security bypasses and bug fixes.
- Ensure `cargo clippy --workspace --all-targets -- -D warnings` reports zero warnings and `cargo test --workspace` passes.
- Document known limits honestly (for example, pre-existing-only `bwrap` decoy masking and pending macOS/Windows clean-room backends).
- Never commit secrets, tokens, `.code-companion/` state, `target/` artifacts, or hardcoded personal paths/usernames.
- Update `README.md` or workflow comments when CLI flags, defaults, or security behavior change.

## License

By contributing to this repository, you agree that your contributions will be licensed under the [MIT License](./LICENSE).
