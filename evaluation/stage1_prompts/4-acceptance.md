# Agent 4 · Make Stage 1 acceptance reproducible on any supplied build

Resume your Stage 1 assignment in /home/rajashekharsunkara/Documents/code-companion on integrate. Implement and test the correction in disposable copies. Work independently of the other three agents. The coordinator owns recovery witness experiments, combined integration and the Stage 1 decision.

## Before editing

Check git status including untracked files, the worktree path, branch and HEAD. The expected starting point is e6fb6db plus substantial local work through Round 54. A fresh clone lacks essential inputs. Read AGENTS.md, the PROJECT_RECORD.md handoff and Rounds 52–54, PRODUCT_PLAN.md §5.3, Stage 1 exit and promotion criteria, STAGE1_AGENTS.md shared brief and your original assignment, evaluation/parallel_review/README.md and evaluation/stage1_parallel/acceptance/HANDOFF.md. Verify the exact local inputs before building.

Write only in evaluation/stage1_parallel/acceptance/followup_54/ and private temporary storage. This new folder is your assignment directory for this pass. Keep the original submission, manifests, failures, all other labs and checkout sources read-only. Create or resume your new HANDOFF.md there. Before testing, record the baseline, expected outcome, disproof condition and first experiment. Update it after any change of direction, new blocker and before stopping.

## What to fix and prove

Start with evaluation/parallel_review/check_records.py, excluded.py and the combined results. The original 25-row table included hardcoded outcomes, the historical 40-entry manifest had one mismatch, and 19 of 21 combined checks passed per worker count. An assertion stopped the excluded-output case before later checks ran.

1. Reproduce all three problems. Preserve the historical manifest, audit and failed reports unchanged. Recompute the audit in private storage and explain the mismatch. Produce new versioned outputs and verify a fresh manifest after every final file is written.
2. Freeze the requirement IDs, denominators, oracles and decision rules before testing. Replace fixed verdicts with a scorer derived from per-case evidence tied to the executable, build inputs, worker count and platform. Check missing, stale, duplicated, contradictory and interrupted reports. Alter one observation in a synthetic copy and prove only the appropriate verdicts change. Missing observations must remain unverified.
3. Keep all 21 original checks and the 45 provider cases. Reproduce the excluded-output refusal and the missing snapshot or incomplete undo diagnostics separately. Add independent fixtures so every later assertion is actually reached or explicitly unverified. Distinguish an excluded ordinary write from a permitted selected output. Preserve exclusions. Test permission-setting failures, a working sandbox and a restricted environment.
4. Run the independent acceptance runner against the local release and a fresh Round 52 combined build. Accept an explicit binary path for later coordinator reruns. Check dirty Git, clean Git, plain folders, task and workspace changes, cancellation, reset, restart, undo, source bytes, index, logs, caches and extra roots. A missing prerequisite cannot earn a pass. Keep host and guest results separate.

Own the independent runner, scorer, audit and provider diagnostics. Do not import other agents’ verdicts as truth or wait for their new patches. Deliver the evidence-derived 25-row table and one exact command to rerun it on the next combined build.

## How to deliver

Use private build targets, configs, ports and disposable projects. Use modest build parallelism. Copy only required inputs. Inspect old scripts for hardcoded output locations before running. Redirect writes to private copies. Do not change branches, stage, commit, push, use credentials, contact remote services, touch devices or collect real user data. No production edits, automatic application, new authority, learning or stage advancement.

Run the baseline, an adverse control with each new protection disabled in isolation, then the restored candidate against identical assertions. Exercise real CLI and stdio MCP where applicable at 1 and 4 Tokio workers. Record how each process got its worker setting. Keep all tests enabled. Never relax sandbox behavior, assertions, errors or timeouts. Preserve failed and interrupted cases. For each modified Rust candidate run both full commands independently.

```bash
cargo clippy --workspace --all-targets --offline --locked -- -D warnings
cargo test --workspace --offline --locked --no-fail-fast
```

Return README.md with reproduction commands, tests, sanitized case-level results, exact versions and hashes, HANDOFF.md and a verified SHA256SUMS. Include a minimal incremental patch or deterministic builder and verify it on a second clean disposable copy. State exactly which prior patches it requires or replaces. Separate passed, failed, ignored, filtered and unverified counts by binary and worker setting. Distinguish local results from CI. If blocked, preserve the smallest failing example and finish independent checks. End with the remaining risks and next falsifiable test.
