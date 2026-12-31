# Stage 1 Acceptance Gap Table

Stage 1 status: **OPEN**. Generated from frozen [requirements.json](requirements.json) and actual run outputs.
Passed, failed, ignored, filtered, and unverified counts remain strictly separate.

| ID | Group | Rel 1w | Rel 4w | Cand 1w | Cand 4w | Writers | Confirm | Attr | Combined | Note |
|---|---|---|---|---|---|---|---|---|---|---|
| `S1-OBS-01` | ordinary_observation | pass | pass | pass | pass | unverified | unverified | unverified | unverified |  |
| `S1-OBS-02` | ordinary_observation | pass | pass | pass | pass | unverified | unverified | unverified | unverified |  |
| `S1-OBS-03` | client_and_workspace_switch | pass | pass | pass | pass | unverified | unverified | unverified | unverified |  |
| `S1-TRIAL-01` | isolated_trial | pass | pass | pass | pass | unverified | unverified | unverified | unverified |  |
| `S1-TRIAL-02` | isolated_trial | pass | pass | pass | pass | unverified | unverified | unverified | unverified |  |
| `S1-TRIAL-03` | isolated_trial | pass | pass | pass | pass | unverified | unverified | unverified | unverified |  |
| `S1-LINK-01` | task_trial_link | pass | pass | pass | pass | unverified | unverified | unverified | unverified |  |
| `S1-CANCEL-01` | cancellation_and_restart | pass | pass | pass | pass | unverified | unverified | unverified | unverified |  |
| `S1-UNDO-01` | undo_and_restart | pass | pass | pass | pass | unverified | unverified | unverified | unverified |  |
| `S1-PROV-01` | state_providers | pass | pass | pass | pass | unverified | unverified | unverified | unverified | release folder_providers 1w=45/45, 4w=45/45; candidate verified via run_acceptance.py clean/dirty/plain checks (folder_providers 45-case rer |
| `S1-PROV-02` | state_providers | fail | fail | fail | fail | unverified | unverified | unverified | unverified | Non-Git plain-folder verify provider absent on release and privacy candidate (pf_07-09 honestly refuse); provider_fixes.patch prototype has  |
| `S1-PROV-03` | state_providers | fail | fail | fail | fail | unverified | unverified | unverified | unverified | S1-PROV-03 gap present: nested_repositories_meta=False, dist_omitted_in_baseline=True, hostile_fsmonitor_blocked=True, verify_rc=1 |
| `S1-PROV-04` | state_providers | fail | fail | fail | fail | unverified | unverified | unverified | unverified | S1-PROV-04 gap present (live bytes safe): rs04_doctor_rc=0, rs04_status_checks_cp=False, rs02_second_undo_is_error=False, rs02_msg="Nothing  |
| `S1-EXTRA-01` | roots_and_boundaries | pass | pass | pass | pass | unverified | unverified | unverified | unverified |  |
| `S1-ISOL-01` | sandbox_and_isolation | pass | pass | pass | pass | unverified | unverified | unverified | unverified |  |
| `S1-ISOL-02` | sandbox_and_isolation | pass | pass | pass | pass | unverified | unverified | unverified | unverified |  |
| `S1-PRIV-01` | privacy_permissions | fail | fail | pass | pass | unverified | unverified | unverified | unverified | release: default hook config_dir not owner-only: 0o755; token create returned 0 despite EPERM setting 0700 (dir mode=0o755); hook install re |
| `S1-CONC-01` | concurrent_writers | fail | fail | fail | fail | unverified | unverified | unverified | unverified | Release 20/29 (9 destructive losses, exit 1). Writers candidate unbuilt/unverified by Agent 4 (reported 23/29 direct, 6 displaced recoverabl |
| `S1-ATTR-01` | attribution_and_partial_ops | fail | fail | fail | fail | unverified | unverified | unverified | unverified | Release 0/13 per-file undo binding (Round 49). Agent 3 attribution candidate unbuilt/unverified by Agent 4. |
| `S1-RECOV-01` | unfinished_operation_recovery | fail | fail | fail | fail | unverified | unverified | unverified | unverified | Release crash gap; Round 51 score.py independently rerun and exits 1 (joint journal+checksum rollback at workers [1, 4]). |
| `S1-CONF-01` | independent_owner_confirmation | fail | fail | fail | fail | unverified | unverified | unverified | unverified | Automated/scripted reviewer fails human intent claim (Round 49/50 exit 1); tested phone lacked Protected Confirmation (Round 46); Agent 2 co |
| `S1-STOP-01` | verification_and_stop_semantics | pass | pass | pass | pass | unverified | unverified | unverified | unverified |  |
| `S1-SEC-01` | security_and_isolation_regressions | pass | pass | pass | pass | unverified | unverified | unverified | unverified | No replay opt-out used; --observe-task rejects --unsafe-no-sandbox; 2 historical OAuth proxy-trust baseline tests stay red (Round 26/28). |
| `S1-PLAT-01` | clients_and_platforms | unverified | unverified | unverified | unverified | unverified | unverified | unverified | unverified | Local Linux x86-64 only. HTTP MCP, live Claude/Codex sessions, IDE bridges, remote CI, macOS Seatbelt, and Windows native/WSL2 remain unveri |
| `S1-INT-01` | combined_integration | unverified | unverified | unverified | unverified | unverified | unverified | unverified | unverified | Combined multi-agent binary (writers + confirmation + attribution + acceptance + independent recovery) not yet assembled. |

## Requirement Counts

| Target | Passed | Failed | Ignored | Filtered | Unverified |
|---|---:|---:|---:|---:|---:|
| `release_1w` | 15 | 8 | 0 | 0 | 2 |
| `release_4w` | 15 | 8 | 0 | 0 | 2 |
| `privacy_candidate_1w` | 16 | 7 | 0 | 0 | 2 |
| `privacy_candidate_4w` | 16 | 7 | 0 | 0 | 2 |
| `writers_candidate` | 0 | 0 | 0 | 0 | 25 |
| `confirmation_candidate` | 0 | 0 | 0 | 0 | 25 |
| `attribution_candidate` | 0 | 0 | 0 | 0 | 25 |
| `combined_candidate` | 0 | 0 | 0 | 0 | 25 |
