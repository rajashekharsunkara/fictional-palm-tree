# Agent 3 · Keep live undo distinct from interrupted work

Continue Stage 1 independently. Implement and test this assignment in disposable copies. The coordinator owns supervised recovery, combined integration and promotion. No need to wait for the other agents.

## Start here

Use the supplied Code Companion checkout. The shared snapshot is codex/stage1-round56 at 13c0700baf1f60752386a2720d285e86bece80fd or its prompt update. The original local integrate checkout can still show e6fb6db plus uncommitted files. Check git rev-parse --show-toplevel, git status --short --branch, git rev-parse HEAD and git worktree list. Do not switch branches. Compare actual file digests before building. A bare e6fb6db lacks the inputs. Check for newer work first.

Read AGENTS.md, PROJECT_RECORD.md handoff and Rounds 55–56, PRODUCT_PLAN.md §5.3, Stage 1 exit criteria and promotion decisions, and evaluation/followup_review/README.md. Read evaluation/stage1_parallel/attribution/followup_54/HANDOFF.md and README.md. Paths to your earlier files below are relative to that assignment or the repository root. Verify manifests. Preserve every prior result.

Your only writable repository directory is evaluation/stage1_parallel/attribution/followup_56/. Create or resume HANDOFF.md there before testing. Record the exact baseline, claim, expected outcome, disproof and first experiment. Refresh it after changes of direction, blockers and before stopping. Never alter earlier submissions, other assignments, shared source, root documents or workflows.

## Work and required evidence

Use evaluation/followup_review/liveness.py and the combined Round 55 route probe. Read evaluation/publisher_identity/README.md. The guest experiment blocked replacement before peer startup. It has no guarantee after a final observation. Work on the disposable Rust journal and reporting path independently of the coordinator's guest service.

1. Reproduce the unchanged-lock comparison and regular-file replacement while an actual undo is paused. Prove the original descriptor remains locked, the owner is alive, the new inode is free and the peer inspects the same operation. Test replacement before observation, after classification begins, immediately before journal publication and after restart. Include genuinely dead owners, missing evidence and exact return of the original lock. Use deterministic barriers and keep instrumented binaries separate.
2. Implement the smallest defensible correction. Do not declare an owner dead from an unlocked replacement or a PID alone. Preserve uncertainty and block dependent mutations on disagreement. Verify response, durable status, interrupted flag, target bytes, independent saves and restart. Avoid automatic repair or replay. Preserve useful unrelated operations where proven safe. If the last observation cannot close the race, retain a deterministic failing schedule and specify exactly what the supervisor would have to supply.
3. Repeat all three overlapping cases, eight ordinary, 15 live/preimage and 23 per-file cases including rotation, capture errors and partial outcomes. Keep the original misnamed pause failures visible and prove each intended barrier actually fired. Compare normal and probe builds. Leave supervisor code and writer publication changes to their respective owners. Document integration points.

## Standards and delivery

Use private temporary builds, target directories, configs, ports, test HOME and disposable projects. Copy only required inputs. Inspect scripts for fixed output paths before running privately. No Git writes, network, secrets, user projects, phones, installation, new permissions, autonomous action, learning or held-out examples. Never treat scripted behavior as human confirmation.

Run the original baseline, a disposable control with each new protection removed independently, then the restored candidate against the same assertions. Exercise real CLI and stdio MCP where applicable with TOKIO_WORKER_THREADS set to 1 and 4. Prove settings reach child processes. Keep every test enabled. No filtering, masking failures, shortcut returns, deadline increases, weakened assertions or sandbox changes. Run both full commands independently in each modified Rust copy.

```bash
cargo clippy --workspace --all-targets --offline --locked -- -D warnings
cargo test --workspace --offline --locked --no-fail-fast
```

Deliver README.md with reproduction commands, tests, sanitized per-case evidence, versions, input and executable digests, verified SHA256SUMS and a final HANDOFF.md. Supply a minimal patch or deterministic builder with exact prerequisites, then verify on a second clean disposable copy. Record passed, failed, ignored, filtered and unverified groups by build and workers, local versus CI, resource costs, limitations and the next falsifiable test. Keep failures and complete independent checks if a prerequisite is missing. Do not declare Stage 1 complete.
