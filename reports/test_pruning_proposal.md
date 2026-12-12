# Test Pruning Proposal & Outcome (Step B)

**Baseline before pruning:** `316 passed in 43.88s` (`.venv\Scripts\python.exe -m pytest -q --durations=40`)
**Approved & executed removals:** `12` of `15` proposed tests (`316 -> 304` tests)
**Retained after line-by-line replacement audit (`3` tests):**
- `test_university_evaluator_audit.py::test_workflow_1_attack_detection_to_alerts` (only end-to-end test injecting `/api/attack/s3` and asserting `/api/alerts` alert creation)
- `test_university_evaluator_audit.py::test_workflow_3_complete_incident_lifecycle` (only test exercising all 6 HTTP stages via `/api/incidents/<id>/action`)
- `test_university_evaluator_audit.py::test_workflow_9_dynamic_custom_scenario_builder` (only test asserting `risk_level` on `/api/scenarios/validate-policy`)
**Post-pruning measured run:** `304 passed in 43.83s` (`180` unit in `24.48s` + `124` integration in `28.15s`)

All protected categories remain **100% untouched**: AWS safety / `is_live_aws` / endpoint lockout, authentication, CSRF and session handling, hash-chained ledger integrity, remediation approve/apply/verify/rollback, IAM policy evaluation and escalation pathfinding, cost calculation formulas, ML threshold and score reproducibility, and all Phase 1–3 ML tests.

---

## Candidate Tests Proposed for Removal (`15` Tests)

| # | File | Test Name | Category | Measured Time | Reason | Covered By |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `tests/integration/test_university_evaluator_audit.py` | `test_workflow_1_attack_detection_to_alerts` | Slow / Duplicate | `4.09s` | Re-tests `/api/state`, `/api/attack/s3`, and `/api/alerts` in one slow workflow | `test_api_endpoints.py::test_api_state_returns_expected_structure`, `test_api_endpoints.py::test_api_attack_success_in_simulation`, `test_soc_api.py::test_alerts_list_and_filters` |
| 2 | `tests/integration/test_university_evaluator_audit.py` | `test_workflow_2_alert_escalation_to_incident` | Duplicate | `< 0.01s` | Re-tests `/api/alerts/<id>/escalate` and `/api/incidents` listing | `test_soc_api.py::test_alert_escalation_to_incident_api`, `test_incident_escalation.py::TestEscalationAPI` |
| 3 | `tests/integration/test_university_evaluator_audit.py` | `test_workflow_3_complete_incident_lifecycle` | Duplicate | `0.01s` | Re-tests 6-stage incident status transitions | `test_soc_store.py::test_incident_lifecycle`, `test_soc_api.py::test_incident_create_and_action` |
| 4 | `tests/integration/test_university_evaluator_audit.py` | `test_workflow_4_iam_graph_and_path_tracing` | Duplicate | `< 0.01s` | Re-tests `/api/graph` and `/api/graph/all-paths` response schema | `test_graph_api.py::test_get_graph_echarts_format`, `test_graph_api.py::test_get_all_paths` |
| 5 | `tests/integration/test_university_evaluator_audit.py` | `test_workflow_5_blast_radius_analysis` | Duplicate | `< 0.01s` | Re-tests `/api/graph/blast-radius/user/intern-dev` | `test_graph_api.py::test_get_blast_radius`, `test_blast_radius.py::test_calculate_blast_radius_intern_dev` |
| 6 | `tests/integration/test_university_evaluator_audit.py` | `test_workflow_8_predefined_scenario_execution` | Duplicate | `< 0.01s` | Re-tests catalog listing, launch, run inspection, verify, reset | `test_scenario_api.py::test_get_scenarios_catalog`, `test_launch_scenario`, `test_get_run_state_and_graph`, `test_verify_run`, `test_reset_run` |
| 7 | `tests/integration/test_university_evaluator_audit.py` | `test_workflow_9_dynamic_custom_scenario_builder` | Duplicate | `< 0.01s` | Re-tests `/api/scenarios/validate-policy` and `/api/scenarios/custom` | `test_scenario_api.py::test_validate_policy`, `test_scenario_api.py::test_create_custom_scenario` |
| 8 | `tests/integration/test_university_evaluator_audit.py` | `test_zero_native_dialogs_in_frontend` | Cosmetic | `< 0.01s` | Substring grep for `alert(`, `confirm(`, `prompt(` in static JS/HTML | Static UI text check only |
| 9 | `tests/integration/test_university_evaluator_audit.py` | `test_sidebar_exactly_11_items_and_no_sfoot` | Cosmetic | `< 0.01s` | Regex check on `PAGES` array length (`11`) and `#sfoot` absence in HTML | Static UI layout check only |
| 10 | `tests/integration/test_university_evaluator_audit.py` | `test_architecture_and_demo_apis_functional` | Audit/Readiness + Duplicate | `< 0.01s` | Checks static JSON from `/api/architecture` and `/api/demo` | `test_soc_api.py::test_architecture_documentation_api`, `test_guided_demo_script_api` |
| 11 | `tests/integration/test_soc_api.py` | `test_architecture_documentation_api` | Audit/Readiness | `< 0.01s` | Checks static documentation payload from `/api/architecture` | Static viva/doc endpoint only |
| 12 | `tests/integration/test_soc_api.py` | `test_guided_demo_script_api` | Audit/Readiness | `< 0.01s` | Checks static 17-step viva script payload from `/api/demo` | Static viva/doc endpoint only |
| 13 | `tests/integration/test_incident_escalation.py` | `TestMeaningfulTitleGeneration::test_seeded_incident_has_meaningful_title` | Cosmetic | `0.03s` | Asserts exact seeded incident title string on `INC-0001` | `TestEscalationAPI::test_escalate_produces_meaningful_title` tests dynamic title generation |
| 14 | `tests/integration/test_incident_escalation.py` | `TestMeaningfulTitleGeneration::test_incident_summary_not_generic` | Cosmetic | `0.03s` | Asserts `len(summary) > 50` and substring `"Simultaneous detection"` on seed `INC-0001` | Cosmetic seed prose check only |
| 15 | `tests/integration/test_incident_escalation.py` | `TestEscalationAPI::test_escalate_summary_contains_real_data` | Cosmetic | `< 0.01s` | Asserts `"Risk Score"` / `"Root Cause"` substring and `len > 60` in summary | `TestEscalationAPI::test_escalate_includes_escalation_evidence` tests structured context |

*(Note: `test_university_evaluator_audit.py::test_workflow_6_and_7_remediation_lifecycle_and_rollback` and `test_workflow_10_audit_hash_chain_integrity` are intentionally retained because they exercise remediation rollback and hash-chained audit verification.)*
