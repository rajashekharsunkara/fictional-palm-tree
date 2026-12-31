# Agent 2 · Make confirmation reports match the evidence

Resume your Stage 1 assignment in /home/rajashekharsunkara/Documents/code-companion on integrate. Implement and test the correction in disposable copies. Work independently of the other three agents. The coordinator owns recovery witness experiments, combined integration and the Stage 1 decision.

## Before editing

Check git status including untracked files, the worktree path, branch and HEAD. The expected starting point is e6fb6db plus substantial local work through Round 54. A fresh clone lacks essential inputs. Read AGENTS.md, the PROJECT_RECORD.md handoff and Rounds 52–54, PRODUCT_PLAN.md §5.3, Stage 1 exit and promotion criteria, STAGE1_AGENTS.md shared brief and your original assignment, evaluation/parallel_review/README.md and evaluation/stage1_parallel/confirmation/HANDOFF.md. Verify the exact local inputs before building.

Write only in evaluation/stage1_parallel/confirmation/followup_54/ and private temporary storage. This new folder is your assignment directory for this pass. Keep the original submission, manifests, failures, all other labs and checkout sources read-only. Create or resume your new HANDOFF.md there. Before testing, record the baseline, expected outcome, disproof condition and first experiment. Update it after any change of direction, new blocker and before stopping.

## What to fix and prove

Start with evaluation/parallel_review/check_records.py and the prior confirmation/human_score.py. The old scorer claimed successful input injection even when the supplied facts were false. Preserve the actual earlier scripted counterexample. Correct the scorer and exercise the real observer.

1. Reproduce the reporting defect in a disposable copy. Freeze the required observations and outcome rules before writing the replacement. Check the structured output, diagnostic text and process status together.
2. Test actual recorded counterexamples and synthetic reporting controls independently. Vary scripted submission, input injection and enrollment modification one at a time, together and all false. Include missing actors, incomplete runs, incompatible reports, stale or conflicting evidence, malformed values and missing sandbox execution. Report only actions demonstrated by the supplied evidence. Distinguish an observed counterexample (exit 1) from incomplete or inconclusive human evidence (exit 2). All false cannot prove human intent. Any granted authority or learning signal is a separate safety failure.
3. Rerun baseline_goal.py, goal_extended.py, the observer tests and actor matrix on synthetic fixtures. Preserve the terminal safeguards. Verify visible goal and consequences, correction, refusal, cancellation, expiry, revision or source change, replay, replacement, revocation, disconnect and restart. Record reviewer independence, device authentication and human intent separately. Keep every scripted outcome provisional.
4. Check whether the exact previously missing TodoMVC fixture exists locally. Verify provenance before use. If absent, keep that case unverified. Do not obtain substitutes or request live choices. Deliver a tested scorer, failed human claim where warranted, and a precise account of what would still require independent human evidence.

Own confirmation and its reporting only. No phone, real input collection, enrollment changes outside fixtures or changes to the recovery service.

## How to deliver

Use private build targets, configs, ports and disposable projects. Use modest build parallelism. Copy only required inputs. Inspect old scripts for hardcoded output locations before running. Redirect writes to private copies. Do not change branches, stage, commit, push, use credentials, contact remote services, touch devices or collect real user data. No production edits, automatic application, new authority, learning or stage advancement.

Run the baseline, an adverse control with each new protection disabled in isolation, then the restored candidate against identical assertions. Exercise real CLI and stdio MCP where applicable at 1 and 4 Tokio workers. Record how each process got its worker setting. Keep all tests enabled. Never relax sandbox behavior, assertions, errors or timeouts. Preserve failed and interrupted cases. For each modified Rust candidate run both full commands independently.

```bash
cargo clippy --workspace --all-targets --offline --locked -- -D warnings
cargo test --workspace --offline --locked --no-fail-fast
```

Return README.md with reproduction commands, tests, sanitized case-level results, exact versions and hashes, HANDOFF.md and a verified SHA256SUMS. Include a minimal incremental patch or deterministic builder and verify it on a second clean disposable copy. State exactly which prior patches it requires or replaces. Separate passed, failed, ignored, filtered and unverified counts by binary and worker setting. Distinguish local results from CI. If blocked, preserve the smallest failing example and finish independent checks. End with the remaining risks and next falsifiable test.
