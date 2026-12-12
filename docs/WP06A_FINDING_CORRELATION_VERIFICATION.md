# WP-06A Finding Correlation and Dependency Association Verification

**Authoritative Path:** `backend/app/atlas/intelligence.py:450-630`

---

## 1. Root Causes Corrected (`BLOCKER-03`)

1. `associate_findings_to_graph()` previously matched dependencies using `if dep_name in title_low:`, causing short package names like `dep:re` to falsely match non-SCA findings such as `"Unvalidated redirect vulnerability"` (`open-redirect`) as `OBSERVED`.
2. `correlate_graph_findings()` previously grouped any 2+ findings sharing a `source_file` into a correlation, falsely correlating `ruff F401` (line 1, `quality`) with `gitleaks generic-api-key` (line 450, `secrets`).

---

## 2. Implemented Corrections

1. **Structured SCA Dependency Association**:
   - Dependency matching is restricted exclusively to SCA/dependency findings (`category in _SCA_CATEGORIES` or `engine in _SCA_ENGINES` or `scanner_name in _SCA_SCANNERS`).
   - Matches structured package attributes (`package_name`, `purl`, `component_name`) or exact token-bounded normalized package names (`len >= 3`, regex `(?<![a-z0-9_.-])<pkg>(?![a-z0-9_.-])`).
   - Never matches non-SCA findings or 2-letter substrings inside free-form titles.
2. **Factual Corroboration Semantics**:
   - `correlate_graph_findings()` requires ALL of:
     - Same component (`target_key`)
     - Same `revision`
     - Overlapping or proximate line range (`<= 5` lines apart)
     - Compatible finding `category` or shared rule prefix
   - Unrelated co-located findings remain distinct and uncorroborated.

---

## 3. Verified Evidence (`test_wp06a_blocker03_factual_corroboration_and_structured_sca_dependency_matching`)

- Original WP-06R `repro3` (`app/big.py`: `ruff F401` line 1 vs `gitleaks generic-api-key` line 450) -> **NOT correlated** (`file:app/big.py` absent from `corrs`).
- Original WP-06R `repro3` (`open-redirect` `"Unvalidated redirect vulnerability"` vs `dep:re`) -> **NOT linked to `dep:re`**.
- Legitimate multi-engine `sast` pair (`semgrep` line 20 + `bandit` line 21 in `app/sql.py`) -> **Corroborated** (`finding_count == 2`, `confirmed_combined_exploitation == False`).
- Legitimate SCA `osv-scanner` finding for `requests 2.31.0` -> **Linked to `dep:requests`** (`method="structured_sca_package_identity"`).
