# Agent 4 · Require real provider evidence before awarding credit

Continue Stage 1 independently. Implement and test this assignment in disposable copies. The coordinator owns supervised recovery, combined integration and promotion. No need to wait for the other agents.

## Start here

Use the supplied Code Companion checkout. The shared snapshot is codex/stage1-round56 at 13c0700baf1f60752386a2720d285e86bece80fd or its prompt update. The original local integrate checkout can still show e6fb6db plus uncommitted files. Check git rev-parse --show-toplevel, git status --short --branch, git rev-parse HEAD and git worktree list. Do not switch branches. Compare actual file digests before building. A bare e6fb6db lacks the inputs. Check for newer work first.

Read AGENTS.md, PROJECT_RECORD.md handoff and Rounds 55–56, PRODUCT_PLAN.md §5.3, Stage 1 exit criteria and promotion decisions, and evaluation/followup_review/README.md. Read evaluation/stage1_parallel/acceptance/followup_54/HANDOFF.md and README.md. Paths to your earlier files below are relative to that assignment or the repository root. Verify manifests. Preserve every prior result.

Your only writable repository directory is evaluation/stage1_parallel/acceptance/followup_56/. Create or resume HANDOFF.md there before testing. Record the exact baseline, claim, expected outcome, disproof and first experiment. Refresh it after changes of direction, blockers and before stopping. Never alter earlier submissions, other assignments, shared source, root documents or workflows.

## Work and required evidence

Begin with acceptance/followup_54/FROZEN_SPEC.md, frozen_spec_v2.json and score_acceptance.py. Preserve the original prior_claims_audit.json checksum discrepancy. Reproduce every acceptance mutation from evaluation/followup_review/evidence_checks.py against the actual submitted reports. Separate synthetic scorer tests from actual product failures.

1. Freeze the exact expected provider and diagnostic case sets independently of the submitted table. Require unique named cases, build and environment identity, worker setting, valid timing, completion and actual reached parent and child assertions. Expose skipped, blocked, unsupported, interrupted, contradictory and missing evidence. A positive detail cannot turn an unverified parent into a pass. Retain observed violations even in an incomplete run.
2. Show that replacing a missing ID with a duplicate, omitting completion or environment, or marking parent or detail unreached can no longer earn S1-PROV-01 or S1-PROV-02 incorrectly. Add mixed-run, wrong-binary and stale report tests. Keep the nine original controls and four perturbations. Prove each new check matters using disabled copies.
3. Run the original 21 acceptance cases, six diagnostics and complete 45-provider suite against the comparison builds at both worker counts. Investigate the submitted one-worker combined rollover timeout with progress evidence and resource measurements. Do not raise deadlines or discard it. Preserve the 19/21 and 1/6 baselines, excluded writes, nested metadata, tracked output, missing snapshot and incomplete history cases. Report actual product defects separately from scorer fixes. Keep all historical rubrics unchanged.

## Standards and delivery

Use private temporary builds, target directories, configs, ports, test HOME and disposable projects. Copy only required inputs. Inspect scripts for fixed output paths before running privately. No Git writes, network, secrets, user projects, phones, installation, new permissions, autonomous action, learning or held-out examples. Never treat scripted behavior as human confirmation.

Run the original baseline, a disposable control with each new protection removed independently, then the restored candidate against the same assertions. Exercise real CLI and stdio MCP where applicable with TOKIO_WORKER_THREADS set to 1 and 4. Prove settings reach child processes. Keep every test enabled. No filtering, masking failures, shortcut returns, deadline increases, weakened assertions or sandbox changes. Run both full commands independently in each modified Rust copy.

```bash
cargo clippy --workspace --all-targets --offline --locked -- -D warnings
cargo test --workspace --offline --locked --no-fail-fast
```

Deliver README.md with reproduction commands, tests, sanitized per-case evidence, versions, input and executable digests, verified SHA256SUMS and a final HANDOFF.md. Supply a minimal patch or deterministic builder with exact prerequisites, then verify on a second clean disposable copy. Record passed, failed, ignored, filtered and unverified groups by build and workers, local versus CI, resource costs, limitations and the next falsifiable test. Keep failures and complete independent checks if a prerequisite is missing. Do not declare Stage 1 complete.
