# SecureScan 3.0 — WP-03R Independent Browser Verification

**Candidate:** `803d0577065d51d5e00b95ec6e5c9dfc7e9b6385`  
**Environment:** Local Vite (`http://127.0.0.1:3000`) -> Uvicorn (`http://127.0.0.1:8800`), Playwright Chromium headless (`1440x900`).  
**Authentication Mode Used:** Controlled local test-session cookie issued via `issue_authenticated_session()` (NOT external Google/GitHub OAuth; external OAuth remains `H-012` `CONFIGURATION_REQUIRED`).  
**Command:** `Set-Location frontend; node <scratch>/wp03r_browser_verify.mjs` (Exit code: `0`, Duration: `46s`).

## Observed Results
1. **Delayed-Response Project Switch (`SecurityHubPage`):**
   - Intercepted `GET /api/v1/platform/workspace/findings` for `Project Alpha` (`ALPHA_ONLY_MARKER`) with an `1800ms` delay while switching `#workspace-project-select` to `Project Beta` (`BETA_ONLY_MARKER`).
   - After `2600ms`: `betaVisible: true`, `alphaLeakedIntoBeta: false` (PASS for `['tenant', ...]`-keyed pages; note BLOCKER-03 still applies to the 5 legacy non-`'tenant'`-prefixed platform pages).
2. **All 13 Subsystem Routes (SPA Navigation):**
   - `Applications`, `Assessments`, `Code Intel`, `Security Hub`, `Dependencies`, `Credentials`, `Functional`, `API Intel`, `Database`, `Performance`, `Infrastructure`, `AI Security`, `Integrations`: **`all13RoutesPassed: true`**, `hasPlaceholderText: false` on all 13, `nonEmpty: true` on all 13.
3. **Reports Export Route (`/reports`):**
   - `reportsPageHasExport: true`.
4. **Logout & Protected Shell Teardown:**
   - Clicked `Sign out` -> redirected to `http://127.0.0.1:3000/login` (`logoutRedirectedToLogin: true`), `navAfterLogout: 0`.
5. **Uncaught Frontend Errors:**
   - `pageErrors: []`.
