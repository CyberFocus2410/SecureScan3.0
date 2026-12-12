# WP-06R Authenticated Browser Verification (Playwright Chromium)

**Reviewed Candidate:** `cdab73d6e63ebfa22c5a8a72867ec54b4eb1839e`  
**Browser Runtime:** Playwright `1.65.2` (headless Chromium via `frontend/node_modules/playwright`)  
**Seed & Test Harness:** `wp06r_browser_seed.py` + `wp06r_browser_verify.mjs` (persisted in scratch directory)  
**Target URL:** `http://127.0.0.1:3000/atlas` (proxied to live Uvicorn backend on `http://127.0.0.1:8800`)

---

## 1. Execution & Observed Result

Playwright Chromium authenticated cleanly using an issued local session cookie and navigated to `http://127.0.0.1:3000/atlas` with real persisted WP-06 Atlas graphs seeded for two projects (`Atlas Alpha` with `ALPHA_ROUTE_MARKER` across `rev-v1`/`rev-v2`, and `Atlas Beta` with `BETA_ROUTE_MARKER`).

Observed Playwright output (`exit code 0`):
```json
{
  "finalUrl": "http://127.0.0.1:3000/atlas",
  "alphaLoaded": false,
  "hasSvg": true,
  "hasOntology": true,
  "riskPathTabOk": true,
  "compareTabOk": true,
  "betaLoaded": false,
  "alphaLeakedToBeta": false,
  "pageErrors": [],
  "consoleErrors": [
    "Failed to load resource: the server responded with a status of 500 (Internal Server Error)",
    "Failed to load resource: the server responded with a status of 500 (Internal Server Error)",
    "Failed to load resource: the server responded with a status of 500 (Internal Server Error)"
  ]
}
```

---

## 2. Root Cause of Live Browser Failure (`BLOCKER-04`)

Inspecting the live Uvicorn backend log (`task-9286`) revealed the exact traceback for all three HTTP 500 responses:

```text
  File "backend/app/api/v1/platform.py", line 682, in get_platform_atlas
    nodes=[
  File "backend/app/api/v1/platform.py", line 684, in <listcomp>
    node_id=n.node_id,
            ^^^^^^^^^
AttributeError: 'AtlasNode' object has no attribute 'node_id'
```

Direct code inspection of `backend/app/api/v1/platform.py:682-703` confirmed **three invalid ORM attribute accesses** in `GET /api/v1/platform/atlas`:
1. Line 684: `node_id=n.node_id` (ORM column on `AtlasNode` is `n.id`)
2. Line 693: `edge_id=e.edge_id` (ORM column on `AtlasEdge` is `e.id`)
3. Line 696: `relationship=e.relationship` (ORM column on `AtlasEdge` is `e.relation_type`)

**Impact:** Because `AtlasPage.tsx` loads the interactive graph and tabular nodes/edges from `GET /api/v1/platform/atlas`, **every project with any persisted Atlas node fails with HTTP 500**, leaving `alphaLoaded=false` and `betaLoaded=false` in the browser.

This proves why HTTP 200 on the Vite HTML shell and unauthenticated 401 on `/atlas/summary` were insufficient evidence of working frontend integration.
