# WP-03 Regression & Verification Results

- **Branch:** `wo/wp03-functional-frontend`
- **Execution Date:** 2026-12-11
- **Baseline Delta:** `+2` new tracked WP-03 backend tests (`1013` -> `1015` collected; `991` -> `993` passed; `22` controlled deferrals preserved; `0` failed; `0` warnings) + new tracked frontend subsystem regression suite (`frontend/tests/wp03-subsystems.test.tsx`).

---

## Executed Verification Commands & Outcomes

| Check | Command | Exit Code | Result |
|---|---|---:|---|
| **Complete Safe Backend Baseline** | `$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD="1"; .venv\Scripts\python.exe backend/tests/run_baseline_review.py <scratch>/wp03_baseline_clean.json backend/tests -W default` | `0` | **1015 collected, 993 passed, 22 skipped (Class B/C controlled deferrals), 0 failed, 0 warnings** (`799.18s`) |
| **Focused WP-03 / WP-02A / WP-01B / OpenAPI / Route-Inventory (`-W error`)** | `.venv\Scripts\python.exe -m pytest backend/tests/unit/test_wp03_workspace_and_evidence.py backend/tests/security/test_route_inventory_default_deny.py backend/tests/integration/test_phase026_openapi_contract.py backend/tests/unit/test_wp02a_integrity_remediation.py backend/tests/unit/test_wp01b_egress_policy.py -W error -q` | `0` | **24 passed, 0 failed, 0 warnings** (`56.84s`) |
| **Frontend Security + WP-03 Subsystem Tests, TypeScript & Vite Build** | `Set-Location frontend; npm.cmd test; npx.cmd tsc --noEmit; npm.cmd run build` | `0` | `PHASE026_FRONTEND_SECURITY_TESTS_PASSED` + `WP03_FRONTEND_SUBSYSTEM_TESTS_PASSED`; `tsc --noEmit` (`0` errors); Vite built `1683` modules (`25.74s`) |
| **Live Browser E2E (Playwright Chromium `1440x900`)** | `Set-Location frontend; node <scratch>/wp03_browser_e2e.mjs` (against `http://127.0.0.1:3000` -> `http://127.0.0.1:8800`) | `0` | Public `/login`, workspace bootstrap (`org_owner` + `Default Project`), real offline scan (`2` redacted secret findings persisted), SPA navigation across upgraded views, `FindingDetailPage` SHA-256 provenance, logout -> `/login`, `0` uncaught page errors, `13` screenshots captured under `docs/wp03_screenshots/` |
| **OpenAPI TypeScript Sync** | `.venv\Scripts\python.exe scripts/generate_openapi_types.py` | `0` | `frontend/src/types/openapi.generated.ts` synchronized (`1196` lines) and verified by `test_phase026_openapi_contract.py` |
