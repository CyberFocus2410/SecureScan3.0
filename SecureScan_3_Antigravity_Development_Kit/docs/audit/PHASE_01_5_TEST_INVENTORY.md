# Phase 01.5 regression inventory

Both final runs collected **208** tests. Each passed **184** and failed **0**. Each reported **24 pytest skips**, all classified as blocked, with no other skips. The original 26 blocked cases were reduced by two hosted execution expectations rewritten as controlled refusal tests. Fifteen remaining blocked cases require Phase 03 isolation. Nine require later engines or integrations. The runs took 57.42 and 54.42 seconds, respectively, with 5 dependency deprecation warnings each.

## Commands and independent checks

Run from the remediation worktree root unless otherwise stated. All commands below returned exit code 0 on their final invocation.

```powershell
$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD='1'
$env:PYTHONDONTWRITEBYTECODE='1'
.venv/Scripts/python.exe backend/tests/run_baseline_review.py .venv/phase015_verified1.json -q --tb=short -p no:cacheprovider backend/tests
.venv/Scripts/python.exe backend/tests/run_baseline_review.py .venv/phase015_verified2.json -q --tb=short -p no:cacheprovider backend/tests
```

The tracked runner provisions a scratch database and storage and blocks outbound Python socket connections. Its JSON records are under the worktree's ignored virtual environment. FR-01 refusals, FR-02 orchestration, FR-03 provenance and FR-05 readiness are in `backend/tests/integration/test_phase015_blockers.py`. Earlier session, target, artifact, outbound HTTP, scanner integrity and DPDP tests remain in the inventory.

```powershell
docker run --rm -d --name securescan-phase015-postgres -e POSTGRES_HOST_AUTH_METHOD=trust -e POSTGRES_DB=phase015 -p 127.0.0.1:49875:5432 postgres:16-alpine
docker exec securescan-phase015-postgres createdb -U postgres phase015_final
$env:SECURESCAN_PHASE015_DISPOSABLE_POSTGRES='postgresql://postgres@127.0.0.1:49875/phase015_final'
.venv/Scripts/python.exe -m pytest -q --tb=short -p no:cacheprovider backend/tests/unit/test_migrations.py
docker run --rm -d --name securescan-phase015-redis -p 127.0.0.1:49886:6379 redis:7.4.1-alpine
.venv/Scripts/python.exe backend/tests/phase015_rq_smoke.py
docker stop --timeout 5 securescan-phase015-postgres securescan-phase015-redis
docker compose -f compose.yaml config --quiet
docker compose -f infrastructure/compose.yaml config --quiet
```

The migration check passed all three tests, including SQLite and PostgreSQL rollback/index parity and refusal of offline migration SQL generation. An earlier migration test attempt stopped at fixture creation because a mandatory expiry timestamp was absent. The corrected fixture exercised the downgrade on both engines. The actual Redis/RQ test processed the stale application queue entry point, preserved queued cancellation and observed an expected failed synthetic job. The first RQ attempt failed using its Unix alarm timer on Windows. The repeated test uses the Windows-compatible timer. The Redis endpoint and temporary database were local only.

```powershell
@'
import ast
from pathlib import Path
files = sorted(Path('backend/app').rglob('*.py')) + sorted(Path('backend/migrations').rglob('*.py')) + sorted(Path('backend/tests').rglob('*.py'))
for path in files:
    ast.parse(path.read_bytes(), filename=str(path))
print(f'Parsed {len(files)} Python files')
'@ | .venv/Scripts/python.exe -
.venv/Scripts/python.exe -m pip check
git diff --check
```

Python parsed 181 files. The isolated environment had no broken requirements, and the whitespace check passed.

The following commands ran from the worktree's `frontend` directory. The Vite build transformed 1,640 modules. The rendering regression verified both the disabled action and the historical warning. Browser end-to-end behavior remains unverified.

```powershell
& ./node_modules/.bin/tsc.cmd --noEmit
& ./node_modules/.bin/vite.cmd build --outDir ../.venv/phase015-frontend-verified
& ./node_modules/.bin/esbuild.cmd ./tests/phase015-render.tsx --bundle --platform=node --packages=external '--define:import.meta.env={}' --outfile=../.venv/phase015-render.cjs
$env:NODE_PATH=Join-Path (Get-Location) 'node_modules'
node ../.venv/phase015-render.cjs
```

## Per-test outcomes

- **B / blocked** `backend/tests/integration/test_at04_sqli.py::test_at04_sql_injection_with_real_locator`. Requires the verified Phase 03 static execution sandbox and verified tools for end-to-end assessment.
- **B / blocked** `backend/tests/integration/test_at05_rate_limiting.py::test_at05_rate_limiting_yields_potential_gap`. Requires the verified Phase 03 static execution sandbox and verified tools for end-to-end assessment.
- **B / blocked** `backend/tests/integration/test_at06_dto_exposure.py::test_at06_dto_sensitive_field_exposure`. Requires the verified Phase 03 static execution sandbox and verified tools for end-to-end assessment.
- **B / blocked** `backend/tests/integration/test_at07_dependency_cve.py::test_at07_known_vulnerable_dependency_detected`. Requires the verified Phase 03 static execution sandbox and verified tools for end-to-end assessment.
- **passed** `backend/tests/integration/test_at07_dependency_cve.py::test_at07_missing_lockfile_yields_not_verified`.
- **passed** `backend/tests/integration/test_at08_scanner_crash.py::test_at08_scanner_crash_triggers_partial_audit_status`.
- **passed** `backend/tests/integration/test_at09_at14_dpdp.py::test_at09_candidate_personal_data_extraction_unknown_purpose`.
- **passed** `backend/tests/integration/test_at09_at14_dpdp.py::test_at10_applicability_questionnaire_handling`.
- **B / blocked** `backend/tests/integration/test_at09_at14_dpdp.py::test_at11_personal_data_exposure_linkage_no_breach`. Requires the verified Phase 03 static execution sandbox and verified tools for end-to-end assessment.
- **passed** `backend/tests/integration/test_at09_at14_dpdp.py::test_at12_dynamic_commencement_calculation`.
- **B / blocked** `backend/tests/integration/test_at09_at14_dpdp.py::test_at13_penalty_schedule_ceilings_and_prohibited_phrases`. Requires the verified Phase 03 static execution sandbox and verified tools for end-to-end assessment.
- **passed** `backend/tests/integration/test_at09_at14_dpdp.py::test_at14_citation_completeness_on_all_dpdp_controls`.
- **passed** `backend/tests/integration/test_at16_prompt_injection.py::test_at16_prompt_injection_payload_ignored`.
- **passed** `backend/tests/integration/test_at17_report_contents.py::test_at17_report_contents_and_mandatory_sections`.
- **B / blocked** `backend/tests/integration/test_at18_unsupported_framework.py::test_at18_unsupported_framework_yields_not_verified`. Requires the verified Phase 03 static execution sandbox and verified tools for end-to-end assessment.
- **passed** `backend/tests/integration/test_at20_sha_consistency.py::test_at20_pinned_sha_consistency`.
- **passed** `backend/tests/integration/test_audits_api.py::test_repository_lifecycle_and_canonicalization`.
- **passed** `backend/tests/integration/test_audits_api.py::test_audit_submission_and_event_stream`.
- **passed** `backend/tests/integration/test_audits_api.py::test_audit_deduplication_409`.
- **passed** `backend/tests/integration/test_audits_api.py::test_session_concurrency_quota_429`.
- **passed** `backend/tests/integration/test_audits_api.py::test_at15_cross_session_isolation_403`.
- **passed** `backend/tests/integration/test_audits_api.py::test_ungranted_repository_cannot_be_read_or_audited`.
- **passed** `backend/tests/integration/test_audits_api.py::test_same_public_url_does_not_grant_access_to_existing_metadata`.
- **passed** `backend/tests/integration/test_audits_api.py::test_cancelled_job_cannot_be_claimed`.
- **passed** `backend/tests/integration/test_audits_api.py::test_historical_reports_keep_original_bytes_and_reject_other_sessions`.
- **passed** `backend/tests/integration/test_audits_api.py::test_uploaded_repository_metadata_requires_owner`.
- **D / passed** `backend/tests/integration/test_dast_pipeline.py::test_dast_pipeline_rejects_unverified_target_and_missing_consent`. Reopened as a refusal-before-network contract for the intentionally disabled runtime.
- **D / passed** `backend/tests/integration/test_dast_pipeline.py::test_dast_pipeline_blocks_ssrf_and_metadata_destinations`. Reopened as a refusal-before-network contract for the intentionally disabled runtime.
- **C / blocked** `backend/tests/integration/test_dast_pipeline.py::test_dast_pipeline_lab_benchmark_simulation`. Requires a future runtime, API assurance or continuous-assessment engine and its safe fixture runner.
- **A / passed** `backend/tests/integration/test_import_at01.py::test_at01_python_fixture_sha_and_framework`. Runnable with a local Git fixture or with explicit CLI/sandbox substitution.
- **A / passed** `backend/tests/integration/test_import_at01.py::test_at01_node_fixture_sha_and_framework`. Runnable with a local Git fixture or with explicit CLI/sandbox substitution.
- **passed** `backend/tests/integration/test_phase015_blockers.py::test_execution_denied_before_upload_queue_import_or_scanner[development]`.
- **passed** `backend/tests/integration/test_phase015_blockers.py::test_execution_denied_before_upload_queue_import_or_scanner[production]`.
- **passed** `backend/tests/integration/test_phase015_blockers.py::test_worker_requires_current_repository_grant`.
- **passed** `backend/tests/integration/test_phase015_blockers.py::test_readiness_keeps_worker_registration_separate[none-200]`.
- **passed** `backend/tests/integration/test_phase015_blockers.py::test_readiness_keeps_worker_registration_separate[redis-503]`.
- **passed** `backend/tests/integration/test_phase015_blockers.py::test_readiness_keeps_worker_registration_separate[worker-503]`.
- **passed** `backend/tests/integration/test_phase015_blockers.py::test_worker_reconciles_mandatory_coverage[EXCEPTION-FAILED]`.
- **passed** `backend/tests/integration/test_phase015_blockers.py::test_worker_reconciles_mandatory_coverage[UNAVAILABLE-UNAVAILABLE]`.
- **passed** `backend/tests/integration/test_phase015_blockers.py::test_worker_reconciles_mandatory_coverage[TIMEOUT-TIMEOUT]`.
- **passed** `backend/tests/integration/test_phase015_blockers.py::test_worker_reconciles_mandatory_coverage[MALFORMED-FAILED]`.
- **passed** `backend/tests/integration/test_phase015_blockers.py::test_worker_reconciles_mandatory_coverage[MISSING-NOT_VERIFIED]`.
- **passed** `backend/tests/integration/test_phase015_blockers.py::test_worker_reconciles_mandatory_coverage[SKIPPED-SKIPPED]`.
- **passed** `backend/tests/integration/test_phase015_blockers.py::test_worker_reconciles_mandatory_coverage[COMPLETED-COMPLETED]`.
- **passed** `backend/tests/integration/test_phase015_blockers.py::test_osv_fallback_provenance[missing-UNAVAILABLE]`.
- **passed** `backend/tests/integration/test_phase015_blockers.py::test_osv_fallback_provenance[tampered-UNAVAILABLE]`.
- **passed** `backend/tests/integration/test_phase015_blockers.py::test_osv_fallback_provenance[exit-FAILED]`.
- **passed** `backend/tests/integration/test_phase015_blockers.py::test_osv_fallback_provenance[invalid-NOT_VERIFIED]`.
- **passed** `backend/tests/integration/test_phase015_blockers.py::test_osv_fallback_provenance[timeout-TIMEOUT]`.
- **passed** `backend/tests/integration/test_phase015_blockers.py::test_osv_fallback_provenance[valid-COMPLETED]`.
- **passed** `backend/tests/integration/test_phase015_blockers.py::test_historical_api_and_report_keep_unknown_metadata`.
- **passed** `backend/tests/integration/test_phase015_blockers.py::test_scanner_parser_rejects_false_clean_results[gitleaks-gitleaks]`.
- **passed** `backend/tests/integration/test_phase015_blockers.py::test_scanner_parser_rejects_false_clean_results[semgrep-semgrep]`.
- **passed** `backend/tests/integration/test_phase015_blockers.py::test_scanner_parser_rejects_false_clean_results[bandit-bandit]`.
- **B / blocked** `backend/tests/integration/test_repo_upload.py::test_upload_zip_and_run_full_audit`. Requires the verified Phase 03 static execution sandbox and verified tools for end-to-end assessment.
- **passed** `backend/tests/integration/test_repo_upload.py::test_upload_folder_files`.
- **passed** `backend/tests/integration/test_repo_upload.py::test_upload_rejects_zip_slip_traversal`.
- **passed** `backend/tests/integration/test_repo_upload.py::test_upload_rejects_non_zip_archive`.
- **B / blocked** `backend/tests/integration/test_step2_worker_execution.py::test_step2_vulnerable_python_api_audit_and_tool_runs`. Requires the verified Phase 03 static execution sandbox and verified tools for end-to-end assessment.
- **B / blocked** `backend/tests/integration/test_step2_worker_execution.py::test_step2_vulnerable_node_api_audit_and_tool_runs`. Requires the verified Phase 03 static execution sandbox and verified tools for end-to-end assessment.
- **B / blocked** `backend/tests/integration/test_step8_api_worker_pipeline.py::test_step8_end_to_end_worker_pipeline_with_api_security`. Requires the verified Phase 03 static execution sandbox and verified tools for end-to-end assessment.
- **passed** `backend/tests/integration/test_targets_api.py::test_target_lifecycle_api`.
- **passed** `backend/tests/integration/test_targets_api.py::test_target_ssrf_blocking_via_api`.
- **passed** `backend/tests/integration/test_targets_api.py::test_target_idor_cross_session_protection`.
- **passed** `backend/tests/integration/test_worktree_purge.py::test_worktree_purge_removes_directory`.
- **B / blocked** `backend/tests/security/test_at03_redaction.py::test_at03_secret_redaction_and_absence_everywhere`. Requires the verified Phase 03 static execution sandbox and verified tools for end-to-end assessment.
- **passed** `backend/tests/security/test_report_redaction.py::test_secret_literal_absence_in_pdf_and_json_reports`.
- **passed** `backend/tests/security/test_security_audit_playbook.py::test_idor_cross_session_audit_access_is_blocked`.
- **passed** `backend/tests/security/test_security_audit_playbook.py::test_idor_cross_session_report_download_is_blocked`.
- **passed** `backend/tests/security/test_security_audit_playbook.py::test_mass_assignment_extra_fields_rejected_on_audit_create`.
- **passed** `backend/tests/security/test_security_audit_playbook.py::test_mass_assignment_extra_fields_rejected_on_repo_create`.
- **passed** `backend/tests/security/test_security_audit_playbook.py::test_input_validation_malformed_urls_rejected`.
- **passed** `backend/tests/security/test_security_audit_playbook.py::test_rate_limiting_enforcement_returns_429`.
- **passed** `backend/tests/security/test_security_audit_playbook.py::test_webhook_signature_verification_success_and_rejection`.
- **passed** `backend/tests/security/test_security_audit_playbook.py::test_ssrf_blocking_cloud_metadata_and_private_ips`.
- **passed** `backend/tests/security/test_security_audit_playbook.py::test_open_redirect_defense`.
- **passed** `backend/tests/security/test_security_audit_playbook.py::test_path_traversal_in_report_download_is_blocked`.
- **passed** `backend/tests/security/test_security_audit_playbook.py::test_security_headers_are_present`.
- **passed** `backend/tests/security/test_security_audit_playbook.py::test_generic_500_error_masks_internal_stack_trace`.
- **A / passed** `backend/tests/unit/test_adapter_contracts.py::test_gitleaks_adapter_contract`. Runnable with a local Git fixture or with explicit CLI/sandbox substitution.
- **A / passed** `backend/tests/unit/test_adapter_contracts.py::test_semgrep_adapter_contract`. Runnable with a local Git fixture or with explicit CLI/sandbox substitution.
- **passed** `backend/tests/unit/test_adapter_contracts.py::test_osv_adapter_contract`.
- **passed** `backend/tests/unit/test_adapter_contracts.py::test_bandit_adapter_contract`.
- **passed** `backend/tests/unit/test_ai_explainer.py::test_ai_output_schema_rejection_falls_back`.
- **passed** `backend/tests/unit/test_ai_explainer.py::test_ai_provider_down_graceful_fallback`.
- **passed** `backend/tests/unit/test_baseline_integrity.py::test_binary_artifact_sha256_before_publish[valid]`.
- **passed** `backend/tests/unit/test_baseline_integrity.py::test_binary_artifact_sha256_before_publish[corrupt]`.
- **passed** `backend/tests/unit/test_baseline_integrity.py::test_binary_artifact_sha256_before_publish[missing]`.
- **passed** `backend/tests/unit/test_baseline_integrity.py::test_outbound_redirect_and_oversized_response_are_rejected`.
- **passed** `backend/tests/unit/test_baseline_integrity.py::test_iac_findings_retain_internal_tool_identity`.
- **passed** `backend/tests/unit/test_baseline_integrity.py::test_runtime_rejects_tampered_managed_binary`.
- **passed** `backend/tests/unit/test_baseline_integrity.py::test_outbound_pins_tls_name_and_rejects_unsafe_dns_answers`.
- **passed** `backend/tests/unit/test_baseline_integrity.py::test_webhook_without_secret_does_not_send`.
- **passed** `backend/tests/unit/test_baseline_integrity.py::test_unscoped_runtime_modes_are_rejected_before_network`.
- **passed** `backend/tests/unit/test_enums.py::test_control_state_enum_has_all_six_states`.
- **passed** `backend/tests/unit/test_enums.py::test_severity_enum_completeness`.
- **passed** `backend/tests/unit/test_enums.py::test_confidence_enum_completeness`.
- **passed** `backend/tests/unit/test_enums.py::test_evidence_tier_completeness`.
- **passed** `backend/tests/unit/test_enums.py::test_audit_status_enum_completeness`.
- **passed** `backend/tests/unit/test_enums.py::test_effective_date_status_enum`.
- **passed** `backend/tests/unit/test_enums.py::test_scanner_name_enum`.
- **passed** `backend/tests/unit/test_health.py::test_health_endpoint`.
- **passed** `backend/tests/unit/test_health.py::test_root_endpoint`.
- **passed** `backend/tests/unit/test_health.py::test_unavailable_database_does_not_expose_exception`.
- **passed** `backend/tests/unit/test_migrations.py::test_sqlite_upgrade_downgrade_and_repository_grant_backfill`.
- **passed** `backend/tests/unit/test_migrations.py::test_incompatible_downgrade_is_atomic`.
- **passed** `backend/tests/unit/test_migrations.py::test_offline_migrations_cannot_bypass_data_checks`.
- **passed** `backend/tests/unit/test_policy_loader.py::test_load_and_validate_policies_from_repo`.
- **passed** `backend/tests/unit/test_policy_loader.py::test_policy_loader_rejects_missing_directory`.
- **passed** `backend/tests/unit/test_policy_loader.py::test_policy_loader_rejects_malformed_yaml`.
- **passed** `backend/tests/unit/test_policy_loader.py::test_policy_loader_rejects_schema_mismatch`.
- **passed** `backend/tests/unit/test_redaction.py::test_redact_placeholder`.
- **passed** `backend/tests/unit/test_redaction.py::test_redact_text_aws_key`.
- **passed** `backend/tests/unit/test_redaction.py::test_redact_text_generic_assignment`.
- **passed** `backend/tests/unit/test_redaction.py::test_assert_no_raw_secret_clean`.
- **passed** `backend/tests/unit/test_redaction.py::test_assert_no_raw_secret_catches_leak_in_nested_dict`.
- **passed** `backend/tests/unit/test_redaction.py::test_assert_no_raw_secret_catches_leak_in_bytes`.
- **passed** `backend/tests/unit/test_sandbox_backends.py::test_docker_sandbox_command_flags`.
- **passed** `backend/tests/unit/test_sandbox_backends.py::test_bubblewrap_sandbox_command_flags`.
- **passed** `backend/tests/unit/test_sandbox_backends.py::test_subprocess_dev_sandbox_in_development`.
- **passed** `backend/tests/unit/test_sandbox_backends.py::test_subprocess_dev_fail_closed_in_production`.
- **passed** `backend/tests/unit/test_sandbox_backends.py::test_get_sandbox_engine_production_fail_closed`.
- **D / passed** `backend/tests/unit/test_sandbox_backends.py::test_hosted_container_sandbox_execution`. Phase 01.5 replaced hosted-execution expectations with defensive refusal.
- **D / passed** `backend/tests/unit/test_sandbox_backends.py::test_get_sandbox_engine_hosted_in_production`. Phase 01.5 replaced hosted-execution expectations with defensive refusal.
- **passed** `backend/tests/unit/test_sandbox_runner.py::test_sandbox_docker_command_flags`.
- **passed** `backend/tests/unit/test_sandbox_runner.py::test_strip_terminal_escapes`.
- **passed** `backend/tests/unit/test_schemas.py::test_evidence_schema_valid`.
- **passed** `backend/tests/unit/test_schemas.py::test_evidence_schema_invalid`.
- **passed** `backend/tests/unit/test_schemas.py::test_finding_schema_valid`.
- **passed** `backend/tests/unit/test_schemas.py::test_finding_schema_invalid_severity`.
- **passed** `backend/tests/unit/test_schemas.py::test_control_result_schema_valid`.
- **passed** `backend/tests/unit/test_schemas.py::test_control_result_invalid_state`.
- **passed** `backend/tests/unit/test_schemas.py::test_scanner_run_schema`.
- **passed** `backend/tests/unit/test_schemas.py::test_error_response_schema`.
- **passed** `backend/tests/unit/test_security_controls_mapping.py::test_all_32_security_controls_have_valid_mappings`.
- **passed** `backend/tests/unit/test_security_controls_mapping.py::test_coverage_calculation_denominator`.
- **passed** `backend/tests/unit/test_security_controls_mapping.py::test_nextjs_framework_security_controls_evaluation`.
- **passed** `backend/tests/unit/test_step10_dpdp_engine.py::test_verhoeff_and_pii_checksum_validation`.
- **passed** `backend/tests/unit/test_step10_dpdp_engine.py::test_processor_inventory_detection`.
- **passed** `backend/tests/unit/test_step10_dpdp_engine.py::test_consent_and_grievance_policy_audit`.
- **passed** `backend/tests/unit/test_step10_dpdp_engine.py::test_retention_and_erasure_audit`.
- **passed** `backend/tests/unit/test_step10_dpdp_engine.py::test_phased_commencement_at_three_dates`.
- **passed** `backend/tests/unit/test_step10_dpdp_engine.py::test_dpdp_readiness_engine_and_hard_cap_rule`.
- **passed** `backend/tests/unit/test_step10_dpdp_engine.py::test_no_forbidden_compliant_strings_in_dpdp_engine_output`.
- **passed** `backend/tests/unit/test_step11_ai_security.py::test_ai_security_scanner_detects_seeded_vulnerabilities`.
- **passed** `backend/tests/unit/test_step11_ai_security.py::test_ai_security_scanner_passes_clean_hardened_app`.
- **passed** `backend/tests/unit/test_step11_ai_security.py::test_ai_security_scanner_contracts_and_metadata`.
- **passed** `backend/tests/unit/test_step12_risk_intel_fix_pack.py::test_risk_intelligence_scores_and_hard_cap`.
- **passed** `backend/tests/unit/test_step12_risk_intel_fix_pack.py::test_attack_chain_correlator`.
- **passed** `backend/tests/unit/test_step12_risk_intel_fix_pack.py::test_ai_security_analyst_prompt_injection_safety`.
- **passed** `backend/tests/unit/test_step12_risk_intel_fix_pack.py::test_fix_pack_generator`.
- **passed** `backend/tests/unit/test_step12_risk_intel_fix_pack.py::test_github_draft_pr_service`.
- **passed** `backend/tests/unit/test_step12_risk_intel_fix_pack.py::test_github_draft_pr_reports_missing_provider_without_fabricating_receipt`.
- **passed** `backend/tests/unit/test_step13_reports_multiformat.py::test_sarif_export_structure_and_schema`.
- **passed** `backend/tests/unit/test_step13_reports_multiformat.py::test_markdown_export_headers_and_caveat`.
- **passed** `backend/tests/unit/test_step13_reports_multiformat.py::test_api_report_endpoints`.
- **passed** `backend/tests/unit/test_step14_frontend_api.py::test_list_audits_and_cancel_pipeline`.
- **passed** `backend/tests/unit/test_step14_frontend_api.py::test_risk_intelligence_endpoint`.
- **passed** `backend/tests/unit/test_step14_frontend_api.py::test_compare_audits_endpoint`.
- **passed** `backend/tests/unit/test_step15_continuous_security_ci.py::test_finding_lifecycle_status_transitions`.
- **C / blocked** `backend/tests/unit/test_step15_continuous_security_ci.py::test_scheduled_scan_change_detection_gate`. Requires a future runtime, API assurance or continuous-assessment engine and its safe fixture runner.
- **passed** `backend/tests/unit/test_step15_continuous_security_ci.py::test_hmac_webhook_signing_and_verification`.
- **passed** `backend/tests/unit/test_step15_continuous_security_ci.py::test_ci_gate_evaluator_pass_fail`.
- **passed** `backend/tests/unit/test_step4_sast_secrets_sbom.py::test_custom_sast_expanded_detectors`.
- **B / blocked** `backend/tests/unit/test_step4_sast_secrets_sbom.py::test_git_history_deleted_secret_detection_and_redaction`. Requires the verified Phase 03 static execution sandbox and verified tools for end-to-end assessment.
- **passed** `backend/tests/unit/test_step4_sast_secrets_sbom.py::test_sbom_cyclonedx_and_spdx_generation`.
- **passed** `backend/tests/unit/test_step4_sast_secrets_sbom.py::test_missing_lockfile_yields_not_verified`.
- **passed** `backend/tests/unit/test_step5_iac_cloud_config.py::test_step5_dockerfile_and_compose_detectors`.
- **passed** `backend/tests/unit/test_step5_iac_cloud_config.py::test_step5_terraform_and_kubernetes_detectors`.
- **passed** `backend/tests/unit/test_step5_iac_cloud_config.py::test_step5_github_actions_ci_detectors`.
- **passed** `backend/tests/unit/test_step5_iac_cloud_config.py::test_step5_cloud_paas_and_env_leak_detectors`.
- **passed** `backend/tests/unit/test_step5_iac_cloud_config.py::test_step5_clean_fixtures_produce_pass_evidenced`.
- **B / blocked** `backend/tests/unit/test_step5_iac_cloud_config.py::test_step5_end_to_end_worker_pipeline_with_iac`. Requires the verified Phase 03 static execution sandbox and verified tools for end-to-end assessment.
- **passed** `backend/tests/unit/test_step6_database_security.py::test_step6_static_scanner_insecure_models`.
- **passed** `backend/tests/unit/test_step6_database_security.py::test_step6_static_scanner_clean_models_produce_pass_evidenced`.
- **D / passed** `backend/tests/unit/test_step6_database_security.py::test_step6_runtime_scanner_blocks_unverified_target`. Reopened as a refusal-before-network contract for the intentionally disabled runtime.
- **D / passed** `backend/tests/unit/test_step6_database_security.py::test_step6_runtime_scanner_blocks_private_and_gov_targets`. Reopened as a refusal-before-network contract for the intentionally disabled runtime.
- **C / blocked** `backend/tests/unit/test_step6_database_security.py::test_step6_runtime_scanner_verified_target_zero_data_extraction`. Requires a future runtime, API assurance or continuous-assessment engine and its safe fixture runner.
- **B / blocked** `backend/tests/unit/test_step6_database_security.py::test_step6_end_to_end_worker_pipeline_with_db_scanner`. Requires the verified Phase 03 static execution sandbox and verified tools for end-to-end assessment.
- **passed** `backend/tests/unit/test_step7_dast_engine.py::test_dast_crawler_scope_enforcement_and_dangerous_exclusions`.
- **passed** `backend/tests/unit/test_step7_dast_engine.py::test_dast_headers_cookies_and_cors_analysis`.
- **passed** `backend/tests/unit/test_step7_dast_engine.py::test_dast_tls_scanner_flags_plaintext_http`.
- **passed** `backend/tests/unit/test_step7_dast_engine.py::test_dast_frontend_analyzer_detects_dom_xss_secrets_and_sourcemaps`.
- **C / blocked** `backend/tests/unit/test_step7_dast_engine.py::test_dast_backend_tester_probes_and_error_leakage`. Requires a future runtime, API assurance or continuous-assessment engine and its safe fixture runner.
- **passed** `backend/tests/unit/test_step7_dast_engine.py::test_static_runtime_finding_correlation`.
- **C / blocked** `backend/tests/unit/test_step7_dast_engine.py::test_dast_pipeline_zero_data_extraction_and_progress_events`. Requires a future runtime, API assurance or continuous-assessment engine and its safe fixture runner.
- **C / blocked** `backend/tests/unit/test_step8_api_security.py::test_crapi_fixture_detects_bola_shadow_broken_auth_and_rate_limits`. Requires a future runtime, API assurance or continuous-assessment engine and its safe fixture runner.
- **passed** `backend/tests/unit/test_step8_api_security.py::test_api_inventory_exporter_json_and_csv`.
- **passed** `backend/tests/unit/test_step8_api_security.py::test_clean_api_produces_pass_evidenced_items`.
- **passed** `backend/tests/unit/test_step8_api_security.py::test_api_outbound_unsafe_consumption`.
- **C / blocked** `backend/tests/unit/test_step9_auth_authz.py::test_authz_matrix_detects_horizontal_idor_and_vertical_bfla`. Requires a future runtime, API assurance or continuous-assessment engine and its safe fixture runner.
- **C / blocked** `backend/tests/unit/test_step9_auth_authz.py::test_authz_matrix_credential_absence_proof`. Requires a future runtime, API assurance or continuous-assessment engine and its safe fixture runner.
- **C / blocked** `backend/tests/unit/test_step9_auth_authz.py::test_authz_matrix_clean_app_produces_pass_evidenced`. Requires a future runtime, API assurance or continuous-assessment engine and its safe fixture runner.
- **passed** `backend/tests/unit/test_targets_and_unified_findings.py::test_gate_a_blocks_active_scans_and_rejects_expired_or_mismatched_challenges`.
- **passed** `backend/tests/unit/test_targets_and_unified_findings.py::test_gate_b_ssrf_and_government_domains_blocked`.
- **passed** `backend/tests/unit/test_targets_and_unified_findings.py::test_gate_c_duplicate_findings_merge_with_multiple_signals`.
- **passed** `backend/tests/unit/test_targets_and_unified_findings.py::test_gate_d_migration_003_upgrade_and_downgrade`.
- **passed** `backend/tests/unit/test_targets_and_unified_findings.py::test_scope_enforcement_and_excluded_paths`.
- **A / passed** `backend/tests/unit/test_tool_doctor.py::test_run_tool_diagnostics_coverage`. Runnable with a local Git fixture or with explicit CLI/sandbox substitution.
- **passed** `backend/tests/unit/test_tool_doctor.py::test_admin_tools_api_endpoint`.
- **passed** `backend/tests/unit/test_url_parser.py::test_at02_negative_urls_rejected_without_network`.
- **passed** `backend/tests/unit/test_url_parser.py::test_valid_github_urls_canonicalized`.
- **passed** `backend/tests/unit/test_url_parser.py::test_validate_branch_safety`.
- **passed** `backend/tests/unit/test_worktree_sanitizer.py::test_at19_oversized_file_count_rejected`.
- **passed** `backend/tests/unit/test_worktree_sanitizer.py::test_at19_giant_file_rejected`.
- **passed** `backend/tests/unit/test_worktree_sanitizer.py::test_ml_model_asset_pruned_without_error`.
- **passed** `backend/tests/unit/test_worktree_sanitizer.py::test_at19_malicious_symlink_neutralized`.
- **passed** `backend/tests/unit/test_worktree_sanitizer.py::test_zero_hook_execution_proven`.
