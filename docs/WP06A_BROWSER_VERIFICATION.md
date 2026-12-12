# WP-06A Authenticated Playwright Chromium Browser Verification

**Browser Runtime:** Node Playwright `1.65.2` (headless Chromium via `frontend/node_modules/playwright`)  
**Seed & Verification Harness:** `wp06r_browser_seed.py` + `wp06a_browser_verify.mjs` (persisted in scratch directory)  
**Live Services:** Vite (`http://127.0.0.1:3000`) proxied to live WP-06A Uvicorn (`http://127.0.0.1:8800`)

---

## 1. Root Cause Corrected (`BLOCKER-04`)

In `backend/app/api/v1/platform.py:682-703`, `get_platform_atlas()` referenced three nonexistent ORM attributes (`n.node_id`, `e.edge_id`, `e.relationship`), causing HTTP 500 `AttributeError` on every populated project. Corrected to `n.id`, `e.id`, and `e.relation_type`.

---

## 2. Observed Authenticated Playwright Chromium Output (`exit code 0`)

```json
{
  "atlasGetStatus": 200,
  "alphaLoaded": true,
  "hasSvg": true,
  "hasOntology": true,
  "riskPathTabOk": true,
  "compareTabOk": true,
  "betaLoaded": true,
  "alphaLeakedToBeta": false,
  "loggedOutToLogin": true,
  "http500Count": 0,
  "pageErrors": [],
  "consoleErrors": []
}
```

---

## 3. Verified Interactive Criteria (Task 15)

| Criterion | Verified Result |
|---|---|
| Legacy populated `GET /api/v1/platform/atlas` status | `HTTP 200` (`atlasGetStatus=200`) |
| Populated Project Alpha graph & SVG load | `alphaLoaded=true`, `hasSvg=true`, `hasOntology=true` |
| Potential Risk Paths tab (`POTENTIAL_PATH`) | `riskPathTabOk=true` |
| Revision Comparison tab | `compareTabOk=true` |
| Project switching (`#workspace-project-select`) with delayed Alpha interception | `betaLoaded=true`, `alphaLeakedToBeta=false` |
| Logout clears protected graph state & redirects to `/login` | `loggedOutToLogin=true` |
| Unexpected HTTP 500 responses | `0` |
| Browser `pageerror` / console errors | `0` (`[]`) |
| Frontend tests (`npm test`), `tsc --noEmit`, `vite build` | `exit code 0` (`1684 modules transformed`) |
