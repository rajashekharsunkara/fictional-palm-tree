# Agent 1 · Preserve saves from an already-open editor

Resume your Stage 1 assignment in /home/rajashekharsunkara/Documents/code-companion on integrate. Implement and test the correction in disposable copies. Work independently of the other three agents. The coordinator owns recovery witness experiments, combined integration and the Stage 1 decision.

## Before editing

Check git status including untracked files, the worktree path, branch and HEAD. The expected starting point is e6fb6db plus substantial local work through Round 54. A fresh clone lacks essential inputs. Read AGENTS.md, the PROJECT_RECORD.md handoff and Rounds 52–54, PRODUCT_PLAN.md §5.3, Stage 1 exit and promotion criteria, STAGE1_AGENTS.md shared brief and your original assignment, evaluation/parallel_review/README.md and evaluation/stage1_parallel/writers/HANDOFF.md. Verify the exact local inputs before building.

Write only in evaluation/stage1_parallel/writers/followup_54/ and private temporary storage. This new folder is your assignment directory for this pass. Keep the original submission, manifests, failures, all other labs and checkout sources read-only. Create or resume your new HANDOFF.md there. Before testing, record the baseline, expected outcome, disproof condition and first experiment. Update it after any change of direction, new blocker and before stopping.

## What to fix and prove

Start with evaluation/parallel_review/held.py. The local release kept a later save visible at the original path. Your prior writer-only and combined builds let an editor successfully save through an open handle after MCP returned success, but the old inode had zero links in default mode. Observed mode retained a link while the live path still missed the save. This is in addition to the nine original losses.

1. Reproduce the held-handle test on the release, original writer candidate and Round 52 combined build. Test default and observed modes separately. Preserve the comparison of all 29 original schedules. Record the actual response, file identity, link count and which bytes remained visible after the independent save and close. Use fixture digests.
2. Build the smallest publication change that preserves useful edits and undo. Require the successful independent save at the intended path. Report displaced recoverable bytes, true loss, early refusal and an unreached barrier separately. An archive alone cannot pass this test. Do not ship the rejected lease guard.
3. Exercise saves before and after acknowledgement, in-place and replacement editors, open descriptors and mappings, targeted and batch undo, competing publishers and process death at publication boundaries. Recheck retention, excluded data, storage pressure and permission tightening. Include working positive cases on the same filesystem.
4. If useful direct editing cannot meet the contract, demonstrate an isolated preview on the same inputs and prove the original and independent save survive. Keep direct-edit failures visible. Hand back a recommendation per route with the smallest reproducible counterexample for every unresolved guarantee.

Own file publication only. Leave operation attribution to Agent 3. Identify overlap in server.rs and provide exact patch order without changing their work.

## How to deliver

Use private build targets, configs, ports and disposable projects. Use modest build parallelism. Copy only required inputs. Inspect old scripts for hardcoded output locations before running. Redirect writes to private copies. Do not change branches, stage, commit, push, use credentials, contact remote services, touch devices or collect real user data. No production edits, automatic application, new authority, learning or stage advancement.

Run the baseline, an adverse control with each new protection disabled in isolation, then the restored candidate against identical assertions. Exercise real CLI and stdio MCP where applicable at 1 and 4 Tokio workers. Record how each process got its worker setting. Keep all tests enabled. Never relax sandbox behavior, assertions, errors or timeouts. Preserve failed and interrupted cases. For each modified Rust candidate run both full commands independently.

```bash
cargo clippy --workspace --all-targets --offline --locked -- -D warnings
cargo test --workspace --offline --locked --no-fail-fast
```

Return README.md with reproduction commands, tests, sanitized case-level results, exact versions and hashes, HANDOFF.md and a verified SHA256SUMS. Include a minimal incremental patch or deterministic builder and verify it on a second clean disposable copy. State exactly which prior patches it requires or replaces. Separate passed, failed, ignored, filtered and unverified counts by binary and worker setting. Distinguish local results from CI. If blocked, preserve the smallest failing example and finish independent checks. End with the remaining risks and next falsifiable test.
