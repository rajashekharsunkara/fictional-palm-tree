# Stage 1 Acceptance Gap Table (v2 — Evidence-Derived)

Stage 1 status: **OPEN**. Zero hardcoded verdicts. Every cell is derived from
frozen spec `stage1-acceptance-frozen-spec-v2` (`194ae0b1f02c3614...`) and per-case evidence tied
to exact executable SHA-256, worker count, platform, and execution environment.

| ID | Group | release_1w | release_4w | combined_r52_1w | combined_r52_4w | Notes |
|---|---|---|---|---|---|---|
| `S1-OBS-01` | ordinary_observation | pass | pass | pass | pass |  |
| `S1-OBS-02` | ordinary_observation | pass | pass | pass | pass |  |
| `S1-OBS-03` | client_and_workspace_switch | pass | pass | pass | pass |  |
| `S1-TRIAL-01` | isolated_trial | pass | pass | pass | pass |  |
| `S1-TRIAL-02` | isolated_trial | pass | pass | pass | pass |  |
| `S1-TRIAL-03` | isolated_trial | pass | pass | pass | pass |  |
| `S1-LINK-01` | task_trial_link | pass | pass | pass | pass |  |
| `S1-CANCEL-01` | cancellation_and_restart | pass | pass | pass | pass |  |
| `S1-UNDO-01` | undo_and_restart | pass | pass | pass | pass |  |
| `S1-PROV-01` | state_providers | fail | pass | fail | fail | release_1w: fp_case_failed; combined_r52_1w: fp_case_failed; combined_r52_4w: fp_case_failed |
| `S1-PROV-02` | state_providers | fail | fail | fail | fail | release_1w: e2e_provider_plain_folder.plain_folder_verify_provider_present=False (expected True); release_4w: e2e_provider_plain_folder.plain_folder_verify_provider_present=False ( |
| `S1-PROV-03` | state_providers | fail | fail | fail | fail | release_1w: e2e_provider_selected_excluded_and_nested_git: S1-PROV-03 gap present: nested_repositories_meta=False, dist_omitted_in_baseline=True, hostile_fsmonitor_blocked=True, ve |
| `S1-PROV-04` | state_providers | fail | fail | fail | fail | release_1w: e2e_provider_unavailable_snapshots_and_rollover: S1-PROV-04 gap present (live bytes safe): rs04_doctor_rc=0, rs04_status_checks_cp=False, rs02_second_undo_is_error=Fals |
| `S1-EXTRA-01` | roots_and_boundaries | pass | pass | pass | pass |  |
| `S1-ISOL-01` | sandbox_and_isolation | pass | pass | pass | pass |  |
| `S1-ISOL-02` | sandbox_and_isolation | pass | pass | pass | pass |  |
| `S1-PRIV-01` | privacy_permissions | fail | fail | pass | pass | release_1w: e2e_privacy_permission_error_injection: default hook config_dir not owner-only: 0o755; token create returned 0 despite EPERM setting 0700 (dir mode=0o755); hook install |
| `S1-CONC-01` | concurrent_writers | unverified | unverified | unverified | unverified | release_1w: missing_external_suite(writers_29_matrix); release_4w: missing_external_suite(writers_29_matrix); combined_r52_1w: missing_external_suite(writers_29_matrix); combined_r |
| `S1-ATTR-01` | attribution_and_partial_ops | unverified | unverified | unverified | unverified | release_1w: missing_external_suite(attribution_per_file); release_4w: missing_external_suite(attribution_per_file); combined_r52_1w: missing_external_suite(attribution_per_file); c |
| `S1-RECOV-01` | unfinished_operation_recovery | unverified | unverified | unverified | unverified | release_1w: missing_external_suite(unfinished_recovery_score); release_4w: missing_external_suite(unfinished_recovery_score); combined_r52_1w: missing_external_suite(unfinished_rec |
| `S1-CONF-01` | independent_owner_confirmation | unverified | unverified | unverified | unverified | release_1w: missing_external_suite(owner_confirmation_human_score); release_4w: missing_external_suite(owner_confirmation_human_score); combined_r52_1w: missing_external_suite(owne |
| `S1-STOP-01` | verification_and_stop_semantics | pass | pass | pass | pass |  |
| `S1-SEC-01` | security_and_isolation_regressions | pass | pass | pass | pass |  |
| `S1-PLAT-01` | clients_and_platforms | unverified | unverified | unverified | unverified | release_1w: platform_missing_or_unverified(http-mcp,claude-codex-hook,github-action,macos-seatbelt,windows-wsl2); release_4w: platform_missing_or_unverified(http-mcp,claude-codex-h |
| `S1-INT-01` | combined_integration | unverified | unverified | fail | fail | release_1w: target_role='release' (not combined); release_4w: target_role='release' (not combined); combined_r52_1w: one_or_more_requirements_failed_on_combined_binary; combined_r5 |

## Requirement Counts (25 Stage 1 rows — separated strictly)

| Target | Workers | Env | Mode | Passed | Failed | Ignored | Filtered | Unverified | Binary SHA-256 |
|---|---:|---|---|---:|---:|---:|---:|---:|---|
| `release_1w` | 1 | host | local | 14 | 5 | 0 | 0 | 6 | `093808900829...` |
| `release_4w` | 4 | host | local | 15 | 4 | 0 | 0 | 6 | `093808900829...` |
| `combined_r52_1w` | 1 | host | local | 15 | 5 | 0 | 0 | 5 | `37530442b8bf...` |
| `combined_r52_4w` | 4 | host | local | 15 | 5 | 0 | 0 | 5 | `37530442b8bf...` |

## Later-Stage Requirements (separate, outside Stage 1 denominator)

| Stage | Name | Plan Ref |
|---:|---|---|
| 2 | Explain a decision | `PRODUCT_PLAN.md:619,468,896-898,920` |
| 3 | Demonstrate learning | `PRODUCT_PLAN.md:620,899,910,921,925` |
| 4 | Prove one terminal recovery | `PRODUCT_PLAN.md:621,499,914` |
| 5 | Add browser evidence | `PRODUCT_PLAN.md:622,475,549` |
| 6 | Test bounded initiative | `PRODUCT_PLAN.md:623,485,539` |
| 7 | Blind evaluation | `PRODUCT_PLAN.md:624,668-684,904-957` |
