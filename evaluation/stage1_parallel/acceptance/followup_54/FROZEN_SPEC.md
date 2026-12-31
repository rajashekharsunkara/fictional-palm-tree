# Stage 1 Acceptance Frozen Specification (v2)

- **Spec ID:** `stage1-acceptance-frozen-spec-v2`
- **Derived from `requirements.json` SHA-256:** `1972acc33122f710fbf3bd00350e1cc2d3834d706e1369d9d4d1ddc1861ef609`
- **`frozen_spec_v2.json` SHA-256:** `194ae0b1f02c36149874d1a8141d6b5f4775e01e3bd6f42ec3e4493335b8acfa`
- **Frozen before testing:** YES (before running `run_acceptance_v2.py` or `score_acceptance.py` on any release or combined build).
- **Stage 1 status:** **OPEN** (never auto-closed by the scorer).

## Decision Rules (zero hardcoded verdicts)

| Rule | Behavior |
|---|---|
| `require_frozen_spec_hash_match` | Evidence referencing a different spec hash is rejected as `unverified` (`stale_spec`). |
| `require_binary_sha256_match` | Evidence whose `binary_sha256` differs from the target binary is rejected as `unverified` (`stale_binary`). |
| `require_build_inputs_sha256_when_declared` | When the target declares `build_inputs_sha256`, evidence with a mismatching build-inputs hash is rejected as `unverified` (`stale_build_inputs`). |
| `require_workers_match` | Evidence recorded at a different Tokio worker count is rejected as `unverified` (`worker_mismatch`). |
| `require_platform_and_env_match` | Host vs guest, local vs CI, and OS/arch mismatches are rejected as `unverified` (`platform_env_mismatch`). |
| `reject_interrupted_or_incomplete_runs` | Reports with `run_complete != true` or `interrupted == true` cannot yield `pass` (yield `unverified`). |
| `reject_duplicate_contradictory_records` | Identical duplicate check records are deduplicated with a warning; contradictory duplicates yield `unverified` (`contradictory_evidence`). |
| `missing_observation_is_unverified` | Any missing check, missing external suite, missing subcheck field, or missing platform target yields `unverified`. |
| `require_all_required_subchecks_reached` | A check that stopped early with unreached downstream assertions is recorded explicitly with `unreached_assertions` and cannot credit downstream items. |

## Frozen 25 Stage 1 Requirements

| ID | Group | Binding Kind | Denom | Bound Evidence |
|---|---|---|---:|---|
| `S1-OBS-01` | ordinary_observation | `checks` | 1 | `e2e_lifecycle_ordinary_observation` |
| `S1-OBS-02` | ordinary_observation | `checks` | 1 | `e2e_unobserved_vs_unchanged` |
| `S1-OBS-03` | client_and_workspace_switch | `checks` | 1 | `e2e_lifecycle_client_and_workspace_switch` |
| `S1-TRIAL-01` | isolated_trial | `checks` | 1 | `e2e_lifecycle_trial_selected_output` |
| `S1-TRIAL-02` | isolated_trial | `checks` | 1 | `e2e_lifecycle_trial_reset_and_retry_key` |
| `S1-TRIAL-03` | isolated_trial | `checks` | 1 | `e2e_lifecycle_provisional_goal_no_echo` |
| `S1-LINK-01` | task_trial_link | `checks` | 1 | `e2e_lifecycle_revision_and_link` |
| `S1-CANCEL-01` | cancellation_and_restart | `checks` | 1 | `e2e_lifecycle_cancellation_and_late_completion` |
| `S1-UNDO-01` | undo_and_restart | `checks` | 1 | `e2e_lifecycle_undo_restart_and_caches` |
| `S1-PROV-01` | state_providers | `checks_and_fp` | 48 | `e2e_provider_clean_git`, `e2e_provider_dirty_git`, `e2e_provider_plain_folder` + `folder_providers` (10+25+10=45) |
| `S1-PROV-02` | state_providers | `subcheck_field` | 1 | `e2e_provider_plain_folder.plain_folder_verify_provider_present == True` |
| `S1-PROV-03` | state_providers | `checks` | 5 | `e2e_provider_selected_excluded_and_nested_git`, `diag_excluded_ordinary_write`, `diag_excluded_permitted_selected_output`, `diag_nested_git_boundaries`, `diag_tracked_dist_baseline_verify` |
| `S1-PROV-04` | state_providers | `checks` | 3 | `e2e_provider_unavailable_snapshots_and_rollover`, `diag_missing_snapshot_rs04`, `diag_rollover_incomplete_undo_rs02` |
| `S1-EXTRA-01` | roots_and_boundaries | `checks` | 1 | `e2e_provider_unexpected_extra_roots` |
| `S1-ISOL-01` | sandbox_and_isolation | `checks` | 1 | `e2e_isolation_working_bwrap` |
| `S1-ISOL-02` | sandbox_and_isolation | `checks` | 1 | `e2e_isolation_restricted_and_forced_fail` |
| `S1-PRIV-01` | privacy_permissions | `checks` | 1 | `e2e_privacy_permission_error_injection` |
| `S1-CONC-01` | concurrent_writers | `external_suite` | 29 | external `writers_29_matrix` (29) |
| `S1-ATTR-01` | attribution_and_partial_ops | `external_suite` | 13 | external `attribution_per_file` (13) |
| `S1-RECOV-01` | unfinished_operation_recovery | `external_suite` | 1 | external `unfinished_recovery_score` (1) |
| `S1-CONF-01` | independent_owner_confirmation | `external_suite` | 1 | external `owner_confirmation_human_score` (1) |
| `S1-STOP-01` | verification_and_stop_semantics | `checks` | 1 | `e2e_stop_semantics_and_tamper` |
| `S1-SEC-01` | security_and_isolation_regressions | `checks` | 1 | `e2e_security_invariants_and_no_optout` |
| `S1-PLAT-01` | clients_and_platforms | `platform_matrix` | 5 | `http-mcp`, `claude-codex-hook`, `github-action`, `macos-seatbelt`, `windows-wsl2` |
| `S1-INT-01` | combined_integration | `combined_integration` | 48 | all 24 other reqs pass at w=1 and w=4 on combined role |

## Later-Stage Requirements (separate, not scored in Stage 1)

| Stage | Name | Plan Ref |
|---:|---|---|
| 2 | Explain a decision | `PRODUCT_PLAN.md:619,468,896-898,920` |
| 3 | Demonstrate learning | `PRODUCT_PLAN.md:620,899,910,921,925` |
| 4 | Prove one terminal recovery | `PRODUCT_PLAN.md:621,499,914` |
| 5 | Add browser evidence | `PRODUCT_PLAN.md:622,475,549` |
| 6 | Test bounded initiative | `PRODUCT_PLAN.md:623,485,539` |
| 7 | Blind evaluation | `PRODUCT_PLAN.md:624,668-684,904-957` |
