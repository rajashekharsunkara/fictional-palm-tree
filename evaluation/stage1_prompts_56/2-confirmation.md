# Agent 2 · Make confirmation reports complete and time-aware

Continue Stage 1 independently. Implement and test this assignment in disposable copies. The coordinator owns supervised recovery, combined integration and promotion. No need to wait for the other agents.

## Start here

Use the supplied Code Companion checkout. The shared snapshot is codex/stage1-round56 at 13c0700baf1f60752386a2720d285e86bece80fd or its prompt update. The original local integrate checkout can still show e6fb6db plus uncommitted files. Check git rev-parse --show-toplevel, git status --short --branch, git rev-parse HEAD and git worktree list. Do not switch branches. Compare actual file digests before building. A bare e6fb6db lacks the inputs. Check for newer work first.

Read AGENTS.md, PROJECT_RECORD.md handoff and Rounds 55–56, PRODUCT_PLAN.md §5.3, Stage 1 exit criteria and promotion decisions, and evaluation/followup_review/README.md. Read evaluation/stage1_parallel/confirmation/followup_54/HANDOFF.md and README.md. Paths to your earlier files below are relative to that assignment or the repository root. Verify manifests. Preserve every prior result.

Your only writable repository directory is evaluation/stage1_parallel/confirmation/followup_56/. Create or resume HANDOFF.md there before testing. Record the exact baseline, claim, expected outcome, disproof and first experiment. Refresh it after changes of direction, blockers and before stopping. Never alter earlier submissions, other assignments, shared source, root documents or workflows.

## Work and required evidence

Start with confirmation/followup_54/human_score.py and its SCORER_SPEC.md. Reproduce the Round 55 confirmation mutations in evaluation/followup_review/evidence_checks.py and compare evidence/scoring.json. The old scripted counterexample remains real even if its current report is incomplete.

1. Define a frozen, versioned inventory of expected case identifiers and required fields independent of report totals. Distinguish historical observation, data completeness, present validity, observed actor capability and actual owner confirmation. Specify clock source, UTC parsing, boundary equality, expiry and evidence capture time before testing. Use an injected deterministic clock for fixtures and exercise the normal time path separately.
2. Demonstrate the interval ending in 2000, a missing control with an adjusted count and a restart-only observer. Add duplicate, swapped, malformed, omitted, contradictory and wrong-build cases. Test incomplete evidence with a real adverse observation. It must retain the adverse finding and withhold any completeness or freshness claim. Never credit a script, process identity, phone unlock or lack of observed injection as human intent.
3. Repair the evaluator in a disposable copy. Re-run both prior test groups, the full actor and observer matrices, 16 and 24 goal cases and actual paired reports at both worker counts. Show the controls fail if each added validation is removed. Preserve the negative human outcome and separate it from software checks. No phone or device steps, prompt responses, real private goals, biometric information or protocol changes.

## Standards and delivery

Use private temporary builds, target directories, configs, ports, test HOME and disposable projects. Copy only required inputs. Inspect scripts for fixed output paths before running privately. No Git writes, network, secrets, user projects, phones, installation, new permissions, autonomous action, learning or held-out examples. Never treat scripted behavior as human confirmation.

Run the original baseline, a disposable control with each new protection removed independently, then the restored candidate against the same assertions. Exercise real CLI and stdio MCP where applicable with TOKIO_WORKER_THREADS set to 1 and 4. Prove settings reach child processes. Keep every test enabled. No filtering, masking failures, shortcut returns, deadline increases, weakened assertions or sandbox changes. Run both full commands independently in each modified Rust copy.

```bash
cargo clippy --workspace --all-targets --offline --locked -- -D warnings
cargo test --workspace --offline --locked --no-fail-fast
```

Deliver README.md with reproduction commands, tests, sanitized per-case evidence, versions, input and executable digests, verified SHA256SUMS and a final HANDOFF.md. Supply a minimal patch or deterministic builder with exact prerequisites, then verify on a second clean disposable copy. Record passed, failed, ignored, filtered and unverified groups by build and workers, local versus CI, resource costs, limitations and the next falsifiable test. Keep failures and complete independent checks if a prerequisite is missing. Do not declare Stage 1 complete.
