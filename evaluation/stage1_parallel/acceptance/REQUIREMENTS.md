# Frozen Stage 1 / §5.3 Acceptance Requirements (`stage1-acceptance-freeze-v1`)

Frozen on **2026-12-30** **before** executing `run_acceptance.py` or testing any candidate binary.
Canonical machine-readable table: [requirements.json](requirements.json) (integrity pinned in [requirements.sha256](requirements.sha256)).
Do not edit this table after runs begin; record run outcomes separately in `gaps.json` and per-run reports.

## Stage 1 & §5.3 Requirements

| ID | Group | Plan Ref | Client | Executable Check ID | Prior Observed Status |
|---|---|---|---|---|---|
| `S1-OBS-01` | ordinary_observation | `PRODUCT_PLAN.md:473,493,618,694-698` | `linux-stdio-mcp` | `e2e_lifecycle_ordinary_observation` | pass_local_round30 (human task desc unverified) |
| `S1-OBS-02` | ordinary_observation | `PRODUCT_PLAN.md:494,506,618,694-698` | `linux-stdio-mcp` | `e2e_unobserved_vs_unchanged` | partial_round30_round42 |
| `S1-OBS-03` | client_and_workspace_switch | `PRODUCT_PLAN.md:473,517,694-698` | `linux-stdio-mcp` | `e2e_lifecycle_client_and_workspace_switch` | pass_local_round30 |
| `S1-TRIAL-01` | isolated_trial | `PRODUCT_PLAN.md:497,498,618,686-692` | `linux-trial-stdio-mcp` | `e2e_lifecycle_trial_selected_output` | pass_local_round25_round29 |
| `S1-TRIAL-02` | isolated_trial | `PRODUCT_PLAN.md:686-692,706-712,722-728` | `linux-trial-stdio-mcp` | `e2e_lifecycle_trial_reset_and_retry_key` | pass_local_round32_round34 |
| `S1-TRIAL-03` | isolated_trial | `PRODUCT_PLAN.md:642,690,799-871` | `linux-cli` | `e2e_lifecycle_provisional_goal_no_echo` | provisional only; human confirmation open |
| `S1-LINK-01` | task_trial_link | `PRODUCT_PLAN.md:473,700-704` | `linux-cli` | `e2e_lifecycle_revision_and_link` | pass_local_round31 |
| `S1-CANCEL-01` | cancellation_and_restart | `PRODUCT_PLAN.md:517,714-720` | `linux-stdio-mcp` | `e2e_lifecycle_cancellation_and_late_completion` | pass_local_round33 |
| `S1-UNDO-01` | undo_and_restart | `PRODUCT_PLAN.md:474,475,696,748-757` | `linux-stdio-mcp` | `e2e_lifecycle_undo_restart_and_caches` | pass_local_round42 |
| `S1-PROV-01` | state_providers | `PRODUCT_PLAN.md:496,525,526,528,531,618` | `linux-cli,linux-stdio-mcp` | `e2e_provider_matrix_plus_fp45` | 45/45 round49 (non-Git verify missing) |
| `S1-PROV-02` | state_providers | `PRODUCT_PLAN.md:496,528,531` | `linux-cli` | `fp_pf07_pf09_and_plain_verify` | open_missing_in_release (`pf_07-09` refuse) |
| `S1-PROV-03` | state_providers | `PRODUCT_PLAN.md:497,525,527` | `linux-cli,linux-stdio-mcp` | `e2e_provider_selected_excluded_and_nested_git` | partial_open (`dg_nested_git_verify`, `dg_excluded_verify`) |
| `S1-PROV-04` | state_providers | `PRODUCT_PLAN.md:495,496,527` | `linux-cli,linux-stdio-mcp` | `e2e_provider_unavailable_snapshots_and_rollover` | partial_open (`rs_02`, `rs_04`) |
| `S1-EXTRA-01` | roots_and_boundaries | `PRODUCT_PLAN.md:472,498,539` | `linux-stdio-mcp` | `e2e_provider_unexpected_extra_roots` | pass_core_policy_round9_round30 |
| `S1-ISOL-01` | sandbox_and_isolation | `PRODUCT_PLAN.md:472,498,500,539,642` | `linux-cli,linux-stdio-mcp` | `e2e_isolation_working_bwrap` | pass_local_round8_round28 |
| `S1-ISOL-02` | sandbox_and_isolation | `PRODUCT_PLAN.md:472,498,500,539` | `linux-cli,linux-stdio-mcp` | `e2e_isolation_restricted_and_forced_fail` | pass_unit_round7_round8 |
| `S1-PRIV-01` | privacy_permissions | `PRODUCT_PLAN.md:479,540,541` | `linux-cli` | `e2e_privacy_permission_error_injection` | open defect (`tokens.rs:173`, `hooks.rs:483,506`, `provider_fixes.patch:2664`) |
| `S1-CONC-01` | concurrent_writers | `PRODUCT_PLAN.md:618,730-797` | `linux-stdio-mcp` | `external_writers_29_matrix` | FAIL open (release 20/29, exit 1) |
| `S1-ATTR-01` | attribution_and_partial_ops | `PRODUCT_PLAN.md:494,495,508-515,748-766` | `linux-stdio-mcp` | `external_attribution_13_cases` | FAIL on release (0/13) |
| `S1-RECOV-01` | unfinished_operation_recovery | `PRODUCT_PLAN.md:495,496,514,515,869-879` | `linux-stdio-mcp` | `external_round51_recovery_and_joint_rollback` | FAIL open (release crash gap + Round 51 joint rollback exit 1) |
| `S1-CONF-01` | independent_owner_confirmation | `PRODUCT_PLAN.md:479,540,618,642,799-871` | `separate-trusted-reviewer` | `external_confirmation_human_score` | FAIL open (human score exit 1; Round 46 phone unavailable) |
| `S1-STOP-01` | verification_and_stop_semantics | `PRODUCT_PLAN.md:476,477,500,533,535` | `linux-cli,claude-codex-hook` | `e2e_stop_semantics_and_tamper` | pass_local (`stop_evidence` prototype unintegrated) |
| `S1-SEC-01` | security_and_isolation_regressions | `PRODUCT_PLAN.md:472,477,949,961` | `linux-cli,linux-stdio-mcp,github-action` | `e2e_security_invariants_and_no_optout` | open (`scripted_replay` opt-out rejected; 2 OAuth baseline tests red) |
| `S1-PLAT-01` | clients_and_platforms | `PRODUCT_PLAN.md:485,648-654,945-955` | `http-mcp,claude-codex-hook,github-action,macos-seatbelt,windows-wsl2` | `platform_client_coverage_audit` | unverified locally |
| `S1-INT-01` | combined_integration | `PRODUCT_PLAN.md:468,477,618,961` | `linux-cli,linux-stdio-mcp,linux-trial-stdio-mcp` | `combined_binary_acceptance_rerun` | unverified (no combined binary yet) |

See [requirements.json](requirements.json) for full pass conditions, adverse controls, and evidence path patterns.

## Later Stages (Excluded from Stage 1 Closure)

| Stage | Deliverable | Plan Ref |
|---|---|---|
| 2 | Explain a decision (fixed vocabulary, bounded inference, clarification, withdrawal vs recomputation) | `PRODUCT_PLAN.md:619,468,896-898,920` |
| 3 | Demonstrate learning (relational rules, temporary exceptions, transfer) | `PRODUCT_PLAN.md:620,899,910,921,925` |
| 4 | Prove one terminal recovery (Click & Humanize, isolated replay without opt-out) | `PRODUCT_PLAN.md:621,499,914` |
| 5 | Add browser evidence (TodoMVC live source & selected excluded output) | `PRODUCT_PLAN.md:622,475,549` |
| 6 | Test bounded initiative & full OS/distro matrix | `PRODUCT_PLAN.md:623,485,539` |
| 7 | Blind evaluation (100 intent, 100 transfer, 30 recovery incidents) & scorecard promotion | `PRODUCT_PLAN.md:624,668-684,904-957` |
