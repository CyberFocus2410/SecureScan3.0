# WP-06AR Graph Integrity, Provenance, Correlation, Impact & Swarm Verification

**Candidate:** `e482301ba629190b9b04c51b54983e7012cc747d`  
**Script:** `wp06ar_independent_closure.py` (exit `0`)

---

## 1. Epistemic Non-Promotion & Static Data-Flow (Task 03)
- `benign_observed_flows`: `0` (`seen = set(); seen.add(user_id); print(user_id)`)
- `benign_db_or_log_edges`: `0`
- `arbitrary_non_keyword_extractor_inferred_static_rejected`: `true` (`extractor="plain_extractor_v1"` with `modality="inferred_static"` and `label=OBSERVED` rejected by `AtlasEdgeData`, proving validation does not rely solely on extractor-name keyword filtering)

---

## 2. Finding Corroboration & Dependency Association (Task 04)
- `big_py_falsely_correlated`: `false` (`ruff F401` line 1 vs `gitleaks generic-api-key` line 450)
- `near_py_unrelated_categories_within_5_lines_falsely_correlated`: `false` (`ruff F401` line 10 `quality` vs `gitleaks aws-key` line 12 `secrets`)
- `open_redirect_linked_to_dep_re`: `false` (`"Unvalidated redirect vulnerability"` never linked to `dep:re`)

---

## 3. Directional Blast Radius & Revision Validation (Task 06)
- `route_B_leaked_into_route_A`: `false` (sibling route excluded from downstream impact)
- `pkg_genuine_upstream_dependents_found`: `true` (`file:shared.py` depending on `dep:pkg` found in `upstream_dependents`)
- `nonexistent_revision_rejected`: `true` (`KeyError` / HTTP 404)

---

## 4. Swarm Atlas Tool Gateway Authorization (Task 07)
- `a24_denied`: `true` (`AGENT_ALLOWLIST_DENIED` under `AGENT_PERMISSION_MATRIX`)
- `a02_active_lease_admitted`: `true` (`SwarmFencedPersistence.assert_active_lease` verified)
- `exhausted_tool_budget_denied`: `true` (`SwarmBudgetLimits(max_tool_calls=1)` enforced)
- Missing lease (`SWARM_LEASE_REQUIRED`) and cancelled/revoked lease (`SWARM_LEASE_REVOKED`) verified in `test_wp06a_atlas_remediation.py`.
