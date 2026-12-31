# Agent 3 · Distinguish a live undo from an interrupted operation

Resume your Stage 1 assignment in /home/rajashekharsunkara/Documents/code-companion on integrate. Implement and test the correction in disposable copies. Work independently of the other three agents. The coordinator owns recovery witness experiments, combined integration and the Stage 1 decision.

## Before editing

Check git status including untracked files, the worktree path, branch and HEAD. The expected starting point is e6fb6db plus substantial local work through Round 54. A fresh clone lacks essential inputs. Read AGENTS.md, the PROJECT_RECORD.md handoff and Rounds 52–54, PRODUCT_PLAN.md §5.3, Stage 1 exit and promotion criteria, STAGE1_AGENTS.md shared brief and your original assignment, evaluation/parallel_review/README.md and evaluation/stage1_parallel/attribution/HANDOFF.md. Verify the exact local inputs before building.

Write only in evaluation/stage1_parallel/attribution/followup_54/ and private temporary storage. This new folder is your assignment directory for this pass. Keep the original submission, manifests, failures, all other labs and checkout sources read-only. Create or resume your new HANDOFF.md there. Before testing, record the baseline, expected outcome, disproof condition and first experiment. Update it after any change of direction, new blocker and before stopping.

## What to fix and prove

Start with evaluation/parallel_review/README.md and its combined results. All 23 attribution checks passed there, yet an overlapping undo described a still-running operation as interrupted. A separate preimage test assumed an ignored-file write would succeed. Preserve both failures.

1. Reproduce the original overlapping-undo failure and preimage setup failure. Stage the exact Round 51 capture and revised recovery prerequisites, then your prior attribution patch. Use the Round 52 assembler for a separate combined comparison. Document the server.rs conflict and its resolution.
2. Hold one real operation at a deterministic barrier. A second undo must refuse without consuming a receipt, changing bytes or labeling the live operation interrupted. Separately finish, cancel or kill the first process and reopen. Require evidence of death before declaring interruption. Unavailable liveness stays unknown. Inspect user-visible replies, journal state, retry markers and file effects.
3. Keep the ignored-path refusal as a separate test. Add a permitted fixture that reaches the intended preimage assertion. Exercise missing or mismatched checkpoints, identical bytes from different operations, independent replacement, partial batch undo, pending-only retry and unrelated files. Never use another operation’s receipt or weaken exclusion, capture or privacy requirements.
4. Rerun the 13 original per-file comparisons, the 23 attribution checks, original overlapping-undo tests, capture and recovery groups, and rotation at 499, 500 and 501 later records. Retain the joint rollback counterexample. Deliver an incremental patch, exact application order and evidence that safe same-session recovery still works.

Own attribution, operation state and retry reporting. Leave publication to Agent 1 and independent recovery evidence to the coordinator. Do not automatically retry any operation.

## How to deliver

Use private build targets, configs, ports and disposable projects. Use modest build parallelism. Copy only required inputs. Inspect old scripts for hardcoded output locations before running. Redirect writes to private copies. Do not change branches, stage, commit, push, use credentials, contact remote services, touch devices or collect real user data. No production edits, automatic application, new authority, learning or stage advancement.

Run the baseline, an adverse control with each new protection disabled in isolation, then the restored candidate against identical assertions. Exercise real CLI and stdio MCP where applicable at 1 and 4 Tokio workers. Record how each process got its worker setting. Keep all tests enabled. Never relax sandbox behavior, assertions, errors or timeouts. Preserve failed and interrupted cases. For each modified Rust candidate run both full commands independently.

```bash
cargo clippy --workspace --all-targets --offline --locked -- -D warnings
cargo test --workspace --offline --locked --no-fail-fast
```

Return README.md with reproduction commands, tests, sanitized case-level results, exact versions and hashes, HANDOFF.md and a verified SHA256SUMS. Include a minimal incremental patch or deterministic builder and verify it on a second clean disposable copy. State exactly which prior patches it requires or replaces. Separate passed, failed, ignored, filtered and unverified counts by binary and worker setting. Distinguish local results from CI. If blocked, preserve the smallest failing example and finish independent checks. End with the remaining risks and next falsifiable test.
