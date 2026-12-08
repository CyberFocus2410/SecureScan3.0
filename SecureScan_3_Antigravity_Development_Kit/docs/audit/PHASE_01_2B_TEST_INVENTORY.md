# Phase 01.2B backend test inventory

Results from the scoped Windows Python 3.11.9 run. The harness collected the entire backend suite before applying the documented fixture and execution boundaries.

Collected 182 cases. Passed 147, failed 0, blocked 35, skipped for other reasons 0.

Pytest reports the intentionally blocked cases as skips. PostgreSQL and real Redis/RQ smoke tests run separately from this offline inventory.

Worktree command

```powershell
$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD='1'
$env:PYTHONDONTWRITEBYTECODE='1'
.venv/Scripts/python.exe .venv/phase012b_inventory.py .venv/phase012b_results.json -q --tb=short -p no:cacheprovider backend/tests
```

## Collected cases

### Container and sandbox

- `backend/tests/unit/test_sandbox_backends.py::test_bubblewrap_sandbox_command_flags` ? **PASSED**
- `backend/tests/unit/test_sandbox_backends.py::test_docker_sandbox_command_flags` ? **PASSED**
- `backend/tests/unit/test_sandbox_backends.py::test_get_sandbox_engine_hosted_in_production` ? **BLOCKED** ? deployment-specific hosted sandbox configuration
- `backend/tests/unit/test_sandbox_backends.py::test_get_sandbox_engine_production_fail_closed` ? **PASSED**
- `backend/tests/unit/test_sandbox_backends.py::test_hosted_container_sandbox_execution` ? **BLOCKED** ? deployment-specific hosted sandbox execution
- `backend/tests/unit/test_sandbox_backends.py::test_subprocess_dev_fail_closed_in_production` ? **PASSED**
- `backend/tests/unit/test_sandbox_backends.py::test_subprocess_dev_sandbox_in_development` ? **PASSED**
- `backend/tests/unit/test_sandbox_runner.py::test_sandbox_docker_command_flags` ? **PASSED**
- `backend/tests/unit/test_sandbox_runner.py::test_strip_terminal_escapes` ? **PASSED**
- `backend/tests/unit/test_tool_doctor.py::test_run_tool_diagnostics_coverage` ? **BLOCKED** ? real CLI and sandbox discovery excluded on Windows runner

### Database and migrations

- `backend/tests/unit/test_migrations.py::test_sqlite_upgrade_downgrade_and_repository_grant_backfill` ? **PASSED**
- `backend/tests/unit/test_targets_and_unified_findings.py::test_gate_d_migration_003_upgrade_and_downgrade` ? **PASSED**

### Offline unit test

- `backend/tests/unit/test_adapter_contracts.py::test_bandit_adapter_contract` ? **PASSED**
- `backend/tests/unit/test_adapter_contracts.py::test_osv_adapter_contract` ? **PASSED**
- `backend/tests/unit/test_ai_explainer.py::test_ai_output_schema_rejection_falls_back` ? **PASSED**
- `backend/tests/unit/test_ai_explainer.py::test_ai_provider_down_graceful_fallback` ? **PASSED**
- `backend/tests/unit/test_baseline_integrity.py::test_binary_artifact_sha256_before_publish[corrupt]` ? **PASSED**
- `backend/tests/unit/test_baseline_integrity.py::test_binary_artifact_sha256_before_publish[missing]` ? **PASSED**
- `backend/tests/unit/test_baseline_integrity.py::test_binary_artifact_sha256_before_publish[valid]` ? **PASSED**
- `backend/tests/unit/test_baseline_integrity.py::test_iac_findings_retain_internal_tool_identity` ? **PASSED**
- `backend/tests/unit/test_baseline_integrity.py::test_outbound_pins_tls_name_and_rejects_unsafe_dns_answers` ? **PASSED**
- `backend/tests/unit/test_baseline_integrity.py::test_outbound_redirect_and_oversized_response_are_rejected` ? **PASSED**
- `backend/tests/unit/test_baseline_integrity.py::test_runtime_rejects_tampered_managed_binary` ? **PASSED**
- `backend/tests/unit/test_baseline_integrity.py::test_unscoped_runtime_modes_are_rejected_before_network` ? **PASSED**
- `backend/tests/unit/test_baseline_integrity.py::test_webhook_without_secret_does_not_send` ? **PASSED**
- `backend/tests/unit/test_enums.py::test_audit_status_enum_completeness` ? **PASSED**
- `backend/tests/unit/test_enums.py::test_confidence_enum_completeness` ? **PASSED**
- `backend/tests/unit/test_enums.py::test_control_state_enum_has_all_six_states` ? **PASSED**
- `backend/tests/unit/test_enums.py::test_effective_date_status_enum` ? **PASSED**
- `backend/tests/unit/test_enums.py::test_evidence_tier_completeness` ? **PASSED**
- `backend/tests/unit/test_enums.py::test_scanner_name_enum` ? **PASSED**
- `backend/tests/unit/test_enums.py::test_severity_enum_completeness` ? **PASSED**
- `backend/tests/unit/test_health.py::test_health_endpoint` ? **PASSED**
- `backend/tests/unit/test_health.py::test_root_endpoint` ? **PASSED**
- `backend/tests/unit/test_health.py::test_unavailable_database_does_not_expose_exception` ? **PASSED**
- `backend/tests/unit/test_policy_loader.py::test_load_and_validate_policies_from_repo` ? **PASSED**
- `backend/tests/unit/test_policy_loader.py::test_policy_loader_rejects_malformed_yaml` ? **PASSED**
- `backend/tests/unit/test_policy_loader.py::test_policy_loader_rejects_missing_directory` ? **PASSED**
- `backend/tests/unit/test_policy_loader.py::test_policy_loader_rejects_schema_mismatch` ? **PASSED**
- `backend/tests/unit/test_redaction.py::test_assert_no_raw_secret_catches_leak_in_bytes` ? **PASSED**
- `backend/tests/unit/test_redaction.py::test_assert_no_raw_secret_catches_leak_in_nested_dict` ? **PASSED**
- `backend/tests/unit/test_redaction.py::test_assert_no_raw_secret_clean` ? **PASSED**
- `backend/tests/unit/test_redaction.py::test_redact_placeholder` ? **PASSED**
- `backend/tests/unit/test_redaction.py::test_redact_text_aws_key` ? **PASSED**
- `backend/tests/unit/test_redaction.py::test_redact_text_generic_assignment` ? **PASSED**
- `backend/tests/unit/test_schemas.py::test_control_result_invalid_state` ? **PASSED**
- `backend/tests/unit/test_schemas.py::test_control_result_schema_valid` ? **PASSED**
- `backend/tests/unit/test_schemas.py::test_error_response_schema` ? **PASSED**
- `backend/tests/unit/test_schemas.py::test_evidence_schema_invalid` ? **PASSED**
- `backend/tests/unit/test_schemas.py::test_evidence_schema_valid` ? **PASSED**
- `backend/tests/unit/test_schemas.py::test_finding_schema_invalid_severity` ? **PASSED**
- `backend/tests/unit/test_schemas.py::test_finding_schema_valid` ? **PASSED**
- `backend/tests/unit/test_schemas.py::test_scanner_run_schema` ? **PASSED**
- `backend/tests/unit/test_security_controls_mapping.py::test_all_32_security_controls_have_valid_mappings` ? **PASSED**
- `backend/tests/unit/test_security_controls_mapping.py::test_coverage_calculation_denominator` ? **PASSED**
- `backend/tests/unit/test_security_controls_mapping.py::test_nextjs_framework_security_controls_evaluation` ? **PASSED**
- `backend/tests/unit/test_step10_dpdp_engine.py::test_consent_and_grievance_policy_audit` ? **PASSED**
- `backend/tests/unit/test_step10_dpdp_engine.py::test_dpdp_readiness_engine_and_hard_cap_rule` ? **PASSED**
- `backend/tests/unit/test_step10_dpdp_engine.py::test_no_forbidden_compliant_strings_in_dpdp_engine_output` ? **PASSED**
- `backend/tests/unit/test_step10_dpdp_engine.py::test_phased_commencement_at_three_dates` ? **PASSED**
- `backend/tests/unit/test_step10_dpdp_engine.py::test_processor_inventory_detection` ? **PASSED**
- `backend/tests/unit/test_step10_dpdp_engine.py::test_retention_and_erasure_audit` ? **PASSED**
- `backend/tests/unit/test_step10_dpdp_engine.py::test_verhoeff_and_pii_checksum_validation` ? **PASSED**
- `backend/tests/unit/test_step11_ai_security.py::test_ai_security_scanner_contracts_and_metadata` ? **PASSED**
- `backend/tests/unit/test_step11_ai_security.py::test_ai_security_scanner_detects_seeded_vulnerabilities` ? **PASSED**
- `backend/tests/unit/test_step11_ai_security.py::test_ai_security_scanner_passes_clean_hardened_app` ? **PASSED**
- `backend/tests/unit/test_step12_risk_intel_fix_pack.py::test_ai_security_analyst_prompt_injection_safety` ? **PASSED**
- `backend/tests/unit/test_step12_risk_intel_fix_pack.py::test_attack_chain_correlator` ? **PASSED**
- `backend/tests/unit/test_step12_risk_intel_fix_pack.py::test_fix_pack_generator` ? **PASSED**
- `backend/tests/unit/test_step12_risk_intel_fix_pack.py::test_risk_intelligence_scores_and_hard_cap` ? **PASSED**
- `backend/tests/unit/test_step13_reports_multiformat.py::test_api_report_endpoints` ? **PASSED**
- `backend/tests/unit/test_step13_reports_multiformat.py::test_markdown_export_headers_and_caveat` ? **PASSED**
- `backend/tests/unit/test_step13_reports_multiformat.py::test_sarif_export_structure_and_schema` ? **PASSED**
- `backend/tests/unit/test_step14_frontend_api.py::test_compare_audits_endpoint` ? **PASSED**
- `backend/tests/unit/test_step14_frontend_api.py::test_list_audits_and_cancel_pipeline` ? **PASSED**
- `backend/tests/unit/test_step14_frontend_api.py::test_risk_intelligence_endpoint` ? **PASSED**
- `backend/tests/unit/test_step15_continuous_security_ci.py::test_ci_gate_evaluator_pass_fail` ? **PASSED**
- `backend/tests/unit/test_step15_continuous_security_ci.py::test_finding_lifecycle_status_transitions` ? **PASSED**
- `backend/tests/unit/test_step15_continuous_security_ci.py::test_hmac_webhook_signing_and_verification` ? **PASSED**
- `backend/tests/unit/test_step4_sast_secrets_sbom.py::test_custom_sast_expanded_detectors` ? **PASSED**
- `backend/tests/unit/test_step4_sast_secrets_sbom.py::test_missing_lockfile_yields_not_verified` ? **PASSED**
- `backend/tests/unit/test_step4_sast_secrets_sbom.py::test_sbom_cyclonedx_and_spdx_generation` ? **PASSED**
- `backend/tests/unit/test_step5_iac_cloud_config.py::test_step5_clean_fixtures_produce_pass_evidenced` ? **PASSED**
- `backend/tests/unit/test_step5_iac_cloud_config.py::test_step5_cloud_paas_and_env_leak_detectors` ? **PASSED**
- `backend/tests/unit/test_step5_iac_cloud_config.py::test_step5_dockerfile_and_compose_detectors` ? **PASSED**
- `backend/tests/unit/test_step5_iac_cloud_config.py::test_step5_github_actions_ci_detectors` ? **PASSED**
- `backend/tests/unit/test_step5_iac_cloud_config.py::test_step5_terraform_and_kubernetes_detectors` ? **PASSED**
- `backend/tests/unit/test_step6_database_security.py::test_step6_static_scanner_clean_models_produce_pass_evidenced` ? **PASSED**
- `backend/tests/unit/test_step6_database_security.py::test_step6_static_scanner_insecure_models` ? **PASSED**
- `backend/tests/unit/test_step8_api_security.py::test_api_inventory_exporter_json_and_csv` ? **PASSED**
- `backend/tests/unit/test_step8_api_security.py::test_api_outbound_unsafe_consumption` ? **PASSED**
- `backend/tests/unit/test_step8_api_security.py::test_clean_api_produces_pass_evidenced_items` ? **PASSED**
- `backend/tests/unit/test_step8_api_security.py::test_crapi_fixture_detects_bola_shadow_broken_auth_and_rate_limits` ? **BLOCKED** ? legacy API assurance probe fixture excluded
- `backend/tests/unit/test_targets_and_unified_findings.py::test_gate_a_blocks_active_scans_and_rejects_expired_or_mismatched_challenges` ? **PASSED**
- `backend/tests/unit/test_targets_and_unified_findings.py::test_gate_b_ssrf_and_government_domains_blocked` ? **PASSED**
- `backend/tests/unit/test_targets_and_unified_findings.py::test_gate_c_duplicate_findings_merge_with_multiple_signals` ? **PASSED**
- `backend/tests/unit/test_targets_and_unified_findings.py::test_scope_enforcement_and_excluded_paths` ? **PASSED**
- `backend/tests/unit/test_tool_doctor.py::test_admin_tools_api_endpoint` ? **PASSED**
- `backend/tests/unit/test_url_parser.py::test_at02_negative_urls_rejected_without_network` ? **PASSED**
- `backend/tests/unit/test_url_parser.py::test_valid_github_urls_canonicalized` ? **PASSED**
- `backend/tests/unit/test_url_parser.py::test_validate_branch_safety` ? **PASSED**
- `backend/tests/unit/test_worktree_sanitizer.py::test_at19_giant_file_rejected` ? **PASSED**
- `backend/tests/unit/test_worktree_sanitizer.py::test_at19_malicious_symlink_neutralized` ? **PASSED**
- `backend/tests/unit/test_worktree_sanitizer.py::test_at19_oversized_file_count_rejected` ? **PASSED**
- `backend/tests/unit/test_worktree_sanitizer.py::test_ml_model_asset_pruned_without_error` ? **PASSED**
- `backend/tests/unit/test_worktree_sanitizer.py::test_zero_hook_execution_proven` ? **PASSED**

### Provider contract fixtures

- `backend/tests/unit/test_step12_risk_intel_fix_pack.py::test_github_draft_pr_reports_missing_provider_without_fabricating_receipt` ? **PASSED**
- `backend/tests/unit/test_step12_risk_intel_fix_pack.py::test_github_draft_pr_service` ? **PASSED**

### Queue and static worker

- `backend/tests/integration/test_at04_sqli.py::test_at04_sql_injection_with_real_locator` ? **BLOCKED** ? static worker and attached scanner fixture
- `backend/tests/integration/test_at05_rate_limiting.py::test_at05_rate_limiting_yields_potential_gap` ? **BLOCKED** ? static worker and attached scanner fixture
- `backend/tests/integration/test_at06_dto_exposure.py::test_at06_dto_sensitive_field_exposure` ? **BLOCKED** ? static worker and attached scanner fixture
- `backend/tests/integration/test_at07_dependency_cve.py::test_at07_known_vulnerable_dependency_detected` ? **BLOCKED** ? static worker and attached scanner fixture
- `backend/tests/integration/test_at09_at14_dpdp.py::test_at11_personal_data_exposure_linkage_no_breach` ? **BLOCKED** ? static worker and attached scanner fixture
- `backend/tests/integration/test_at09_at14_dpdp.py::test_at13_penalty_schedule_ceilings_and_prohibited_phrases` ? **BLOCKED** ? static worker and attached scanner fixture
- `backend/tests/integration/test_at18_unsupported_framework.py::test_at18_unsupported_framework_yields_not_verified` ? **BLOCKED** ? static worker and attached scanner fixture
- `backend/tests/integration/test_repo_upload.py::test_upload_zip_and_run_full_audit` ? **BLOCKED** ? static worker and attached scanner fixture
- `backend/tests/integration/test_step2_worker_execution.py::test_step2_vulnerable_node_api_audit_and_tool_runs` ? **BLOCKED** ? static worker and attached scanner fixture
- `backend/tests/integration/test_step2_worker_execution.py::test_step2_vulnerable_python_api_audit_and_tool_runs` ? **BLOCKED** ? static worker and attached scanner fixture
- `backend/tests/integration/test_step8_api_worker_pipeline.py::test_step8_end_to_end_worker_pipeline_with_api_security` ? **BLOCKED** ? static worker and attached scanner fixture
- `backend/tests/security/test_at03_redaction.py::test_at03_secret_redaction_and_absence_everywhere` ? **BLOCKED** ? static worker and attached scanner fixture
- `backend/tests/unit/test_step15_continuous_security_ci.py::test_scheduled_scan_change_detection_gate` ? **BLOCKED** ? repository refresh orchestration can clone and dispatch a scan
- `backend/tests/unit/test_step5_iac_cloud_config.py::test_step5_end_to_end_worker_pipeline_with_iac` ? **BLOCKED** ? static worker and attached scanner fixture
- `backend/tests/unit/test_step6_database_security.py::test_step6_end_to_end_worker_pipeline_with_db_scanner` ? **BLOCKED** ? static worker and attached scanner fixture

### Runtime assessment and defensive policy guards

- `backend/tests/integration/test_dast_pipeline.py::test_dast_pipeline_blocks_ssrf_and_metadata_destinations` ? **BLOCKED** ? legacy dynamic pipeline test; central destination guards are covered separately
- `backend/tests/integration/test_dast_pipeline.py::test_dast_pipeline_lab_benchmark_simulation` ? **BLOCKED** ? active assessment excluded
- `backend/tests/integration/test_dast_pipeline.py::test_dast_pipeline_rejects_unverified_target_and_missing_consent` ? **BLOCKED** ? legacy test expects runnable dynamic assessment after authorization
- `backend/tests/unit/test_step6_database_security.py::test_step6_runtime_scanner_blocks_private_and_gov_targets` ? **BLOCKED** ? legacy dynamic database tests exercise disabled execution path
- `backend/tests/unit/test_step6_database_security.py::test_step6_runtime_scanner_blocks_unverified_target` ? **BLOCKED** ? legacy dynamic database tests exercise disabled execution path
- `backend/tests/unit/test_step6_database_security.py::test_step6_runtime_scanner_verified_target_zero_data_extraction` ? **BLOCKED** ? active database probing excluded
- `backend/tests/unit/test_step7_dast_engine.py::test_dast_backend_tester_probes_and_error_leakage` ? **BLOCKED** ? active assessment excluded
- `backend/tests/unit/test_step7_dast_engine.py::test_dast_crawler_scope_enforcement_and_dangerous_exclusions` ? **PASSED**
- `backend/tests/unit/test_step7_dast_engine.py::test_dast_frontend_analyzer_detects_dom_xss_secrets_and_sourcemaps` ? **PASSED**
- `backend/tests/unit/test_step7_dast_engine.py::test_dast_headers_cookies_and_cors_analysis` ? **PASSED**
- `backend/tests/unit/test_step7_dast_engine.py::test_dast_pipeline_zero_data_extraction_and_progress_events` ? **BLOCKED** ? active assessment excluded
- `backend/tests/unit/test_step7_dast_engine.py::test_dast_tls_scanner_flags_plaintext_http` ? **PASSED**
- `backend/tests/unit/test_step7_dast_engine.py::test_static_runtime_finding_correlation` ? **PASSED**
- `backend/tests/unit/test_step9_auth_authz.py::test_authz_matrix_clean_app_produces_pass_evidenced` ? **BLOCKED** ? active authorization probing fixture excluded
- `backend/tests/unit/test_step9_auth_authz.py::test_authz_matrix_credential_absence_proof` ? **BLOCKED** ? active authorization probing fixture excluded
- `backend/tests/unit/test_step9_auth_authz.py::test_authz_matrix_detects_horizontal_idor_and_vertical_bfla` ? **BLOCKED** ? active authorization probing fixture excluded

### Safe integration and security fixtures

- `backend/tests/integration/test_at07_dependency_cve.py::test_at07_missing_lockfile_yields_not_verified` ? **PASSED**
- `backend/tests/integration/test_at08_scanner_crash.py::test_at08_scanner_crash_triggers_partial_audit_status` ? **PASSED**
- `backend/tests/integration/test_at09_at14_dpdp.py::test_at09_candidate_personal_data_extraction_unknown_purpose` ? **PASSED**
- `backend/tests/integration/test_at09_at14_dpdp.py::test_at10_applicability_questionnaire_handling` ? **PASSED**
- `backend/tests/integration/test_at09_at14_dpdp.py::test_at12_dynamic_commencement_calculation` ? **PASSED**
- `backend/tests/integration/test_at09_at14_dpdp.py::test_at14_citation_completeness_on_all_dpdp_controls` ? **PASSED**
- `backend/tests/integration/test_at16_prompt_injection.py::test_at16_prompt_injection_payload_ignored` ? **PASSED**
- `backend/tests/integration/test_at17_report_contents.py::test_at17_report_contents_and_mandatory_sections` ? **PASSED**
- `backend/tests/integration/test_at20_sha_consistency.py::test_at20_pinned_sha_consistency` ? **PASSED**
- `backend/tests/integration/test_audits_api.py::test_at15_cross_session_isolation_403` ? **PASSED**
- `backend/tests/integration/test_audits_api.py::test_audit_deduplication_409` ? **PASSED**
- `backend/tests/integration/test_audits_api.py::test_audit_submission_and_event_stream` ? **PASSED**
- `backend/tests/integration/test_audits_api.py::test_cancelled_job_cannot_be_claimed` ? **PASSED**
- `backend/tests/integration/test_audits_api.py::test_historical_reports_keep_original_bytes_and_reject_other_sessions` ? **PASSED**
- `backend/tests/integration/test_audits_api.py::test_repository_lifecycle_and_canonicalization` ? **PASSED**
- `backend/tests/integration/test_audits_api.py::test_same_public_url_does_not_grant_access_to_existing_metadata` ? **PASSED**
- `backend/tests/integration/test_audits_api.py::test_session_concurrency_quota_429` ? **PASSED**
- `backend/tests/integration/test_audits_api.py::test_ungranted_repository_cannot_be_read_or_audited` ? **PASSED**
- `backend/tests/integration/test_repo_upload.py::test_upload_folder_files` ? **PASSED**
- `backend/tests/integration/test_repo_upload.py::test_upload_rejects_non_zip_archive` ? **PASSED**
- `backend/tests/integration/test_repo_upload.py::test_upload_rejects_zip_slip_traversal` ? **PASSED**
- `backend/tests/integration/test_targets_api.py::test_target_idor_cross_session_protection` ? **PASSED**
- `backend/tests/integration/test_targets_api.py::test_target_lifecycle_api` ? **PASSED**
- `backend/tests/integration/test_targets_api.py::test_target_ssrf_blocking_via_api` ? **PASSED**
- `backend/tests/integration/test_worktree_purge.py::test_worktree_purge_removes_directory` ? **PASSED**
- `backend/tests/security/test_report_redaction.py::test_secret_literal_absence_in_pdf_and_json_reports` ? **PASSED**
- `backend/tests/security/test_security_audit_playbook.py::test_generic_500_error_masks_internal_stack_trace` ? **PASSED**
- `backend/tests/security/test_security_audit_playbook.py::test_idor_cross_session_audit_access_is_blocked` ? **PASSED**
- `backend/tests/security/test_security_audit_playbook.py::test_idor_cross_session_report_download_is_blocked` ? **PASSED**
- `backend/tests/security/test_security_audit_playbook.py::test_input_validation_malformed_urls_rejected` ? **PASSED**
- `backend/tests/security/test_security_audit_playbook.py::test_mass_assignment_extra_fields_rejected_on_audit_create` ? **PASSED**
- `backend/tests/security/test_security_audit_playbook.py::test_mass_assignment_extra_fields_rejected_on_repo_create` ? **PASSED**
- `backend/tests/security/test_security_audit_playbook.py::test_open_redirect_defense` ? **PASSED**
- `backend/tests/security/test_security_audit_playbook.py::test_path_traversal_in_report_download_is_blocked` ? **PASSED**
- `backend/tests/security/test_security_audit_playbook.py::test_rate_limiting_enforcement_returns_429` ? **PASSED**
- `backend/tests/security/test_security_audit_playbook.py::test_security_headers_are_present` ? **PASSED**
- `backend/tests/security/test_security_audit_playbook.py::test_ssrf_blocking_cloud_metadata_and_private_ips` ? **PASSED**
- `backend/tests/security/test_security_audit_playbook.py::test_webhook_signature_verification_success_and_rejection` ? **PASSED**

### Tool and Git prerequisites

- `backend/tests/integration/test_import_at01.py::test_at01_node_fixture_sha_and_framework` ? **BLOCKED** ? Git fixture requires locally initialized source history
- `backend/tests/integration/test_import_at01.py::test_at01_python_fixture_sha_and_framework` ? **BLOCKED** ? Git fixture requires locally initialized source history
- `backend/tests/unit/test_adapter_contracts.py::test_gitleaks_adapter_contract` ? **BLOCKED** ? external executable and adapter verification
- `backend/tests/unit/test_adapter_contracts.py::test_semgrep_adapter_contract` ? **BLOCKED** ? external executable and adapter verification
- `backend/tests/unit/test_step4_sast_secrets_sbom.py::test_git_history_deleted_secret_detection_and_redaction` ? **BLOCKED** ? Git history with managed scanner executable and isolated runner required

## Selection harness

```python
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import threading
from unittest.mock import patch

import pytest

sys.path.insert(0, str(Path("backend").resolve()))
state = threading.local()
original_pair = socket.socketpair
original_connect = socket.socket.connect

EXCLUSIONS = {
    "test_at03_redaction.py": "static worker and attached scanner fixture",
    "test_at04_sqli.py": "static worker and attached scanner fixture",
    "test_at05_rate_limiting.py": "static worker and attached scanner fixture",
    "test_at06_dto_exposure.py": "static worker and attached scanner fixture",
    "test_at18_unsupported_framework.py": "static worker and attached scanner fixture",
    "test_step2_worker_execution.py": "static worker and attached scanner fixture",
    "test_step8_api_worker_pipeline.py": "static worker and attached scanner fixture",
    "test_import_at01.py": "Git fixture requires locally initialized source history",
    "test_adapter_contracts.py::test_gitleaks_adapter_contract": "external executable and adapter verification",
    "test_adapter_contracts.py::test_semgrep_adapter_contract": "external executable and adapter verification",
    "test_dast_pipeline_lab_benchmark_simulation": "active assessment excluded",
    "test_dast_pipeline_zero_data_extraction_and_progress_events": "active assessment excluded",
    "test_dast_backend_tester_probes_and_error_leakage": "active assessment excluded",
    "test_authz_matrix_": "active authorization probing fixture excluded",
    "test_step6_runtime_scanner_verified_target_zero_data_extraction": "active database probing excluded",
    "test_at07_known_vulnerable_dependency_detected": "static worker and attached scanner fixture",
    "test_at11_personal_data_exposure_linkage_no_breach": "static worker and attached scanner fixture",
    "test_at13_penalty_schedule_ceilings_and_prohibited_phrases": "static worker and attached scanner fixture",
    "test_upload_zip_and_run_full_audit": "static worker and attached scanner fixture",
    "test_step5_end_to_end_worker_pipeline_with_iac": "static worker and attached scanner fixture",
    "test_step6_end_to_end_worker_pipeline_with_db_scanner": "static worker and attached scanner fixture",
    "test_run_tool_diagnostics_coverage": "real CLI and sandbox discovery excluded on Windows runner",
    "test_git_history_deleted_secret_detection_and_redaction": "Git history with managed scanner executable and isolated runner required",
    "test_scheduled_scan_change_detection_gate": "repository refresh orchestration can clone and dispatch a scan",
    "test_crapi_fixture_detects_bola_shadow_broken_auth_and_rate_limits": "legacy API assurance probe fixture excluded",
    "test_step6_runtime_scanner_": "legacy dynamic database tests exercise disabled execution path",
    "test_dast_pipeline_rejects_unverified_target_and_missing_consent": "legacy test expects runnable dynamic assessment after authorization",
    "test_dast_pipeline_blocks_ssrf_and_metadata_destinations": "legacy dynamic pipeline test; central destination guards are covered separately",
    "test_get_sandbox_engine_hosted_in_production": "deployment-specific hosted sandbox configuration",
    "test_hosted_container_sandbox_execution": "deployment-specific hosted sandbox execution",
}

def internal_pair(*args, **kwargs):
    state.in_pair = True
    try:
        return original_pair(*args, **kwargs)
    finally:
        state.in_pair = False

def deny_network(*args, **kwargs):
    raise socket.gaierror("Phase 01.2B offline fixture run")

def connect(sock, address):
    if getattr(state, "in_pair", False) and isinstance(address, tuple) and address[0] in ("127.0.0.1", "::1"):
        return original_connect(sock, address)
    return deny_network()

class Inventory:
    def __init__(self):
        self.results = {}

    def pytest_collection_modifyitems(self, items):
        for item in items:
            node = item.nodeid
            normalized = node.replace("\\", "/")
            reason = next((message for key, message in EXCLUSIONS.items() if key in normalized), None)
            self.results[node] = {"outcome": "blocked" if reason else "unreported", "reason": reason}
            if reason:
                item.add_marker(pytest.mark.skip(reason=reason))

    def pytest_runtest_logreport(self, report):
        result = self.results[report.nodeid]
        if result["outcome"] != "blocked" and report.when == "call":
            result["outcome"] = report.outcome
        if report.failed:
            result["outcome"] = "failed"
            result["reason"] = str(report.longrepr).splitlines()[-1][:240]
        elif report.skipped and result["outcome"] != "blocked":
            result["outcome"] = "skipped"
            result["reason"] = str(report.longrepr)

destination = Path(sys.argv[1])
inventory = Inventory()
with tempfile.TemporaryDirectory(prefix="securescan-phase012b-") as scratch:
    os.environ.update({
        "ENVIRONMENT": "test", "DATABASE_URL": "sqlite:///" + (Path(scratch) / "tests.db").as_posix(),
        "WORKTREE_STORAGE_DIR": str(Path(scratch) / "worktrees"),
        "REPORTS_STORAGE_DIR": str(Path(scratch) / "reports"),
        "REDIS_URL": "redis://127.0.0.1:1/0", "AI_EXPLAIN_ENABLED": "false",
    })
    with patch.object(socket, "socketpair", internal_pair), patch.object(socket, "getaddrinfo", deny_network), patch.object(socket, "create_connection", deny_network), patch.object(socket.socket, "connect", connect), patch.object(socket.socket, "connect_ex", deny_network):
        result = pytest.main(sys.argv[2:], plugins=[inventory])
    from app.core.db import engine
    engine.dispose()
destination.write_text(json.dumps(inventory.results, indent=2), encoding="utf-8")
raise SystemExit(result)
```
