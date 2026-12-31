# Agent 1 · Preserve saves and make the preview genuinely usable

Continue Stage 1 independently. Implement and test this assignment in disposable copies. The coordinator owns supervised recovery, combined integration and promotion. No need to wait for the other agents.

## Start here

Use the supplied Code Companion checkout. The shared snapshot is codex/stage1-round56 at 13c0700baf1f60752386a2720d285e86bece80fd or its prompt update. The original local integrate checkout can still show e6fb6db plus uncommitted files. Check git rev-parse --show-toplevel, git status --short --branch, git rev-parse HEAD and git worktree list. Do not switch branches. Compare actual file digests before building. A bare e6fb6db lacks the inputs. Check for newer work first.

Read AGENTS.md, PROJECT_RECORD.md handoff and Rounds 55–56, PRODUCT_PLAN.md §5.3, Stage 1 exit criteria and promotion decisions, and evaluation/followup_review/README.md. Read evaluation/stage1_parallel/writers/followup_54/HANDOFF.md and README.md. Paths to your earlier files below are relative to that assignment or the repository root. Verify manifests. Preserve every prior result.

Your only writable repository directory is evaluation/stage1_parallel/writers/followup_56/. Create or resume HANDOFF.md there before testing. Record the exact baseline, claim, expected outcome, disproof and first experiment. Refresh it after changes of direction, blockers and before stopping. Never alter earlier submissions, other assignments, shared source, root documents or workflows.

## Work and required evidence

Reproduce the Round 55 held-editor failures using evaluation/parallel_review/held.py, your held_detail.py and evaluation/followup_review/preview.py. Compare the unmodified release, your followup_54 build and the combined Round 55 build. Identify each executable by digest. If old compiled artifacts are absent, reconstruct from documented inputs and distinguish new builds.

1. Re-run the 12 held-handle routes, all 29 ordinary schedules and the 28 expanded cases. Keep the two default delete/remove losses, six observed displacements and killed 4,097/8,194-byte publication as regression cases. Check successful saves after MCP replies, including flush, close and reopen. Record response, ordering, link count, inode, bytes at the original path and separately retained copies. A saved inode outside the live path is displacement. A simultaneous release alone cannot establish which writer won.
2. Implement the smallest safe alternative where preserving independent work is demonstrable. If direct mutation cannot preserve an editor's future save, demonstrate why with an ordered case, keep that capability blocked and focus on the isolated proposal. Do not quietly change ordinary behavior. Prove a useful operation actually executed in the trial. Check tools/list, actual response and proposed bytes, original unchanged, undo and a fresh proposal. Test both timings and all 16 prior preview cases. Keep unsupported line replacement and second-proposal refusal explicit. Never advertise unsupported tools or count refusal as task completion.
3. Kill the disposable candidate at each new publication boundary. Verify no partial success, hidden save or replay. Distinguish loss, displacement, refusal, unavailable evidence and correct live bytes in the report. Coordinate interfaces in your notes only. Agent 3 owns journal classification.

## Standards and delivery

Use private temporary builds, target directories, configs, ports, test HOME and disposable projects. Copy only required inputs. Inspect scripts for fixed output paths before running privately. No Git writes, network, secrets, user projects, phones, installation, new permissions, autonomous action, learning or held-out examples. Never treat scripted behavior as human confirmation.

Run the original baseline, a disposable control with each new protection removed independently, then the restored candidate against the same assertions. Exercise real CLI and stdio MCP where applicable with TOKIO_WORKER_THREADS set to 1 and 4. Prove settings reach child processes. Keep every test enabled. No filtering, masking failures, shortcut returns, deadline increases, weakened assertions or sandbox changes. Run both full commands independently in each modified Rust copy.

```bash
cargo clippy --workspace --all-targets --offline --locked -- -D warnings
cargo test --workspace --offline --locked --no-fail-fast
```

Deliver README.md with reproduction commands, tests, sanitized per-case evidence, versions, input and executable digests, verified SHA256SUMS and a final HANDOFF.md. Supply a minimal patch or deterministic builder with exact prerequisites, then verify on a second clean disposable copy. Record passed, failed, ignored, filtered and unverified groups by build and workers, local versus CI, resource costs, limitations and the next falsifiable test. Keep failures and complete independent checks if a prerequisite is missing. Do not declare Stage 1 complete.
