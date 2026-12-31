# Four parallel assignments for Stage 1

## Follow-up prompts after Round 56

Send one file to each agent. These standalone prompts supersede earlier assignment locations and startup instructions. Use the shared branch `codex/stage1-round56` or the matching local files. Results belong in each role’s new `followup_56/` folder. Preparation is not completion.

- [Agent 1 · Preserve saves and make the preview genuinely usable](evaluation/stage1_prompts_56/1-writers.md)
- [Agent 2 · Make confirmation reports complete and time-aware](evaluation/stage1_prompts_56/2-confirmation.md)
- [Agent 3 · Keep live undo distinct from interrupted work](evaluation/stage1_prompts_56/3-attribution.md)
- [Agent 4 · Require real provider evidence before awarding credit](evaluation/stage1_prompts_56/4-acceptance.md)

The coordinator retains independent freshness, service restart and integration. The earlier prompts below document prior rounds.

## Follow-up prompts after Round 54

Send each returning agent just their linked prompt. Each file includes its own startup and delivery instructions. All four can start independently from the local `integrate` checkout. No follow-up results have been claimed.

- [Agent 1 · Preserve saves from an already-open editor](evaluation/stage1_prompts/1-writers.md)
- [Agent 2 · Make confirmation reports match the evidence](evaluation/stage1_prompts/2-confirmation.md)
- [Agent 3 · Distinguish a live undo from an interrupted operation](evaluation/stage1_prompts/3-attribution.md)
- [Agent 4 · Make Stage 1 acceptance reproducible on any supplied build](evaluation/stage1_prompts/4-acceptance.md)

Each agent writes a new `followup_54/HANDOFF.md` inside their original assignment directory. Keep the original handoffs and evidence intact. The [Round 52 review](evaluation/parallel_review/README.md) identifies the corrections. The coordinator retains [recovery identity work](PRODUCT_PLAN.md#separate-recovery-identities), final integration and the Stage 1 decision.

## Original assignments after Round 51

Use the shared brief and exactly one assignment below. For the follow-up, the new subdirectory replaces the original output location. Check the latest handoff before working.

## Shared brief

Your goal is to close your part of Stage 1 with working code and reproducible evidence. Investigate, implement in a disposable copy, run the checks, fix failures and repeat. A design alone is insufficient. If the required guarantee is impossible within the stated boundary, demonstrate the smallest counterexample, keep the failing test and identify the narrowest safe supported behavior. Complete the remaining independent work.

1. Work from the existing local checkout at `/home/rajashekharsunkara/Documents/code-companion` on `integrate`. Confirm with `git rev-parse --show-toplevel`, `git status --short --branch`, `git rev-parse HEAD` and `git worktree list`. Read [AGENTS.md](AGENTS.md), the [handoff](PROJECT_RECORD.md#agent-handoff), latest dated round, [build order](PRODUCT_PLAN.md#build-order-and-exit-criteria), [§5.3](PRODUCT_PLAN.md#53-integration-with-the-existing-rust-workspace), [promotion criteria](PRODUCT_PLAN.md#scorecard-and-promotion-decisions) and [prior integration review](evaluation/reviewer_preview/REVIEW.md). Check for other agents' completed work before duplicating anything. A fresh checkout of e6fb6db lacks critical local files. If the current sources are missing, report that before building.
2. Write only in your assigned directory under `evaluation/stage1_parallel/` and a private temporary directory outside any repository. Keep prior evidence read-only. Use the actual on-disk Cargo manifests, lockfile, crates, scripts and required test fixtures. Inventory and hash the source inputs you use. Do not copy the whole repository, secrets, device files or private data. Use your own build target, test HOME, config, ports and temporary projects. Never point tools under test at the user's workspace. Keep public fixtures offline. Use modest build parallelism on this shared machine. No shared caches with write access to source data.
3. Create your directory's `HANDOFF.md` immediately with the baseline, claim, expected outcome, what would disprove it and first experiment. Update it when direction changes, a blocker appears and before stopping. The coordinator consolidates these into the root files. Never overwrite another agent's handoff. Do not edit shared source, root documentation, workflows or old labs. No Git staging, commits, pushes, merges, branch switches, remote access, device interaction or credential use.
4. Run a real baseline, a disposable failure control for each new protection, then the restored candidate against identical assertions. Preserve all results. Never weaken checks, isolation, privacy, timeouts or error handling. No test filtering, silent passes, failure suppression, unsupported interfaces counted as tested or scripts credited with human consent. Keep all protections enabled in the exported patch. Use disposable projects exclusively. No new authority, automated replay or application, learning, inferred permissions, Stage 2 work or held-out evaluation data.
5. Test real Linux CLI and stdio MCP paths wherever relevant at one and four Tokio workers. Record how worker settings reach child processes. Use deterministic barriers and observable outcomes. Cover ordinary success as well as refusal. Run the original relevant suites intact. In any modified Rust copy run `cargo clippy --workspace --all-targets --offline --locked -- -D warnings` and `cargo test --workspace --offline --locked --no-fail-fast`. Verify required prerequisites actually ran. Preserve nonzero exits. Identify unavailable prerequisites and interrupted groups separately. Report the exact platform, executable and limitations.
6. Deliver reproducible setup and commands in `README.md`, tests and fixtures, sanitized per-case evidence, source and executable hashes, verified `SHA256SUMS`, and a final `HANDOFF.md`. For source changes include a small `candidate.patch` relative to the recorded working sources, or a deterministic builder with exact prerequisite patches and application order. Check application and build in a second clean disposable copy. Record overlap with other assignments, required interfaces, observed resource costs and the next falsifiable test. Report passed, failed, ignored, filtered and unverified counts separately. Label prototype versus product and local versus CI. Do not declare Stage 1 closed.

## Agent 1 · Preserve ordinary independent saves

**Output** `evaluation/stage1_parallel/writers/`

Read Rounds 35–42, especially the active-writer hold. Inspect `evaluation/concurrent_workspace`, `workspace_recovery`, `active_writer`, `writer_decision`, `bounded_retention` and `round42_review` under evaluation.

- Reproduce all 29 original ordinary schedules and identify precisely where each of the nine lost saves occurs. Distinguish a correct file at the live path, displaced recoverable bytes, destructive loss and a refusal before the race was reached.
- Build the smallest viable candidate for the editor and undo publication boundary. Keep cooperating clients useful. Test independent in-place saves, atomic replacement, open writable descriptors, mappings, idle handles, path swaps, permission tightening, overlapping clients and the last check before publication. Include existing files, new files, targeted and batch undo. Preserve excluded-data privacy, bounded retention and recovery under storage pressure.
- Show what works on a supported local filesystem and where the guarantee fails, including the known overlay and pre-opened writer limits. Never reclassify displaced bytes as a successful live save. Do not ship the previously rejected lease guard. If direct editing cannot meet the contract, exercise an isolated preview on the same inputs and keep the direct-edit failure visible.
- Deliver the unchanged 29-case comparison, adverse controls, useful successful edits and undo, and a route-by-route recommendation. Own file publication only. Leave journal attribution to Agent 3 and independent rollback evidence to the coordinator.

## Agent 2 · Independent goal confirmation

**Output** `evaluation/stage1_parallel/confirmation/`

Read Rounds 28 and 42–50, especially the scripted reviewer and misleading-display failures. Inspect `evaluation/goal_channel`, `owner_confirmation`, `enrollment`, `owner_intent`, `reviewer_preview` and `preview_lifetime`. The tested phone lacks Protected Confirmation. No phone or live owner steps are authorized here.

- Define who controls the project, MCP client, reviewer, launcher, display and input. Reproduce the strongest prior counterexample. Explain what additional independent trust would actually change the result. Avoid rebuilding earlier signing or browser demos.
- Build and exercise the smallest feasible independent review path for one selected task in an isolated Linux fixture. Bind the exact requested goal and visible consequences to root, task, revision, snapshot, request and reviewer identity. Separate trusted enrollment from request handling. Exercise correction, refusal, expiry, cancellation, reuse, revocation, replacement, changed bytes after review, connection loss and process restart.
- Keep the automated reviewer as a failing comparison for a human claim. Test whether the project, agent or another same-account process can submit, substitute or approve a decision. Demonstrate what the reviewer actually saw. Separate an authenticated device, isolated process and intentional human decision. Keep every synthetic response provisional and expose no authority or learning signal.
- Deliver a working observer or explicit unavailable result with executable counterexamples, a threat boundary and a minimal future independent test if human evidence is still required. Do not collect real choices, request phone actions or claim a human guarantee from software alone.

## Agent 3 · Per-file undo and partial operations

**Output** `evaluation/stage1_parallel/attribution/`

Read Rounds 37–42, 49 and 51. Inspect `evaluation/undo_binding`, `partial_operations`, `restart_discovery`, `capture_gaps` and `unfinished_recovery`. Reproduce the 13-case per-file comparison. Check the recorded compatibility conflicts before applying any patch.

- Build a minimal integration of per-file attribution with the Round 51 candidate in a disposable Rust copy. Use the documented capture builder followed by the revised recovery patch as an explicit dependency. Export your own incremental patch separately. Preserve old records and unknown attribution where proof is absent.
- Bind each affected file to the correct operation, checkpoint, client, root and task revision. Test identical edits, multiple partial undos, independent replacements with identical bytes, targeted and batch undo, restarts, cancellation, damaged or missing history and 499/500/501 later records. Never borrow evidence from a different operation. Check that a mismatched checkpoint or missing receipt cannot authorize recovery.
- Reproduce the two first-attempt Rust failures in Round 51 and keep both original tests passing on your candidate. Verify same-session local recovery, pending-only retry and safe refusal when the journal is incomplete. Explore whether unrelated work can safely proceed while a different file is unresolved. Keep ambiguous or workspace-wide effects blocked.
- Deliver differential results for the original per-file, capture and recovery suites and the integration. Preserve joint rollback as a separate known failure unless independently resolved. Own attribution and retry semantics only. Avoid changes to the publication primitive, independent evidence store or provider format.

## Agent 4 · Independent Stage 1 acceptance and project isolation

**Output** `evaluation/stage1_parallel/acceptance/`

Read the entire Stage 1 row and §5.3, Rounds 25–34, 42, 49 and 51. Inspect `evaluation/stage1`, `workspace_task`, `task_link`, `concurrent_trial`, `cancellation`, `retry`, `folder_providers`, `provider_fixes` and `selected_output`.

- Freeze a requirement-by-requirement acceptance table before trying candidates. Map each current requirement to an executable check, supported client, pass condition, adverse control, result and evidence. Identify later-stage requirements separately with the plan reference. Missing proof stays open. Keep original observed failures visible.
- Build a repeatable end-to-end runner taking an explicit executable path. Exercise one real task from a pre-edited source through ordinary observation, isolated trial, revision, client and workspace changes, failure, cancellation, restart, reset, undo and inspection. Compare clean and dirty Git, a copied plain folder without initializing Git, selected permitted output under an excluded directory, unavailable snapshots and unexpected extra roots. Verify original bytes, index, unrelated edits, protected resources, independent caches and logs. Distinguish unobserved activity from absence of changes.
- Reproduce the existing 45 provider cases. Address missing Stage 1 snapshot or isolation behavior in a minimal separate candidate if needed. Inject privacy-setting errors and prove safe refusal. Never use the earlier replay isolation opt-out. Test a working sandbox and a restricted environment. Keep original verification and stop semantics intact.
- Deliver the independent runner and a machine-readable gap table covering the actual local release and any available candidates. Maintain an independent oracle. Do not modify another agent's tests to make their patch pass. If combined binaries are unavailable, leave those rows unverified and provide the exact rerun command. The coordinator will run it on the integrated build.

## Coordinator · Recovery and final integration

Continue the Round 51 independent-evidence experiment outside the restored workspace. Test joint rollback, loss of that evidence, concurrent publishers, publication crashes, identity changes, capacity, explicit resolution and full-store rollback. Verify each agent's manifests and reproduce the controls. Reconcile overlapping patches in one private build, rerun all relevant original and new checks on the same binary, and review Agent 4's table against the plan. Record failures and limitations in the shared handoff. Only a separate evidence-based decision can close Stage 1.
