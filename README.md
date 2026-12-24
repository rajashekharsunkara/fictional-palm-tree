# Code Companion

> **Your AI says it's done. Code Companion checks.**

Code Companion is a local-first AI governance, verification, and MCP server toolkit written in Rust. A single local engine enforces workspace containment, fail-closed `bubblewrap` clean-room execution with decoy secret masking, hash-chained activity logging, persistent shadow-git checkpoints, PR tamper/report-card verification, and signed Claude Code / Codex hooks.

## Repository Layout

| Path | Role |
|---|---|
| [`code-companion-rs/`](./code-companion-rs/) | **Active primary codebase** — 5-crate Rust workspace (`cc-core`, `cc-storage`, `cc-tools`, `cc-verify`, `cc-cli`), GitHub Action (`action.yml`), installers (`install.sh`, `install.ps1`), and docs |
| [`PRODUCT_PLAN.md`](./PRODUCT_PLAN.md) | Single authoritative Plan of Record |
| [`PROJECT_RECORD.md`](./PROJECT_RECORD.md) | Chronological round-by-round engineering, decision, and audit record |
| [`.github/workflows/`](./.github/workflows/) | Root GitHub Actions workflows for CI (`ci.yml`), cross-platform releases (`release.yml`), and PR verification (`code-companion-verify.yml`) |
| `zed-companion/` | Frozen Python `FastMCP` (`v0.1.0`) historical baseline kept read-only for reference |

## Quick Start

See [`code-companion-rs/README.md`](./code-companion-rs/README.md) for full CLI usage, Linux `bubblewrap` setup, security defaults, and MCP/OAuth connector documentation.

```bash
cd code-companion-rs
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release --bin code-companion
```

On Linux hosts where `cc` points to a non-GNU wrapper, prefix the Cargo commands with `CC=/usr/bin/gcc CXX=/usr/bin/g++`.

## License

MIT — see [`code-companion-rs/LICENSE`](./code-companion-rs/LICENSE).
