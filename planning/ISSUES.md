# ISSUES.md — issue ledger (every defect found anywhere)
| ID | Severity (Critical/High/Medium/Low) | Area | Evidence (command/test/file:line) | Status (Open/Fixed/Accepted) | Fixing WO | Regression test |
|---|---|---|---|---|---|---|
| ISS-001 | High | Secrets / Git History | `gitleaks detect --no-banner --redact -v`: `.env.render:37` `WEBHOOK_SECRET` in commit `5966152` (removed in `675d19d`); 3 synthetic test fixtures in `7d0538d`, `c762889` | Open (H1 in HANDOFF.md) | 17 (human rotation/purge) | `gitleaks detect --no-git` clean (0 leaks) |
| ISS-002 | High | Dependencies / Python | `.venv\Scripts\pip-audit.exe -r backend/requirements.txt`: 19 CVEs across `jinja2 3.1.5`, `weasyprint 63.1`, `python-multipart 0.0.20`, `pytest 8.3.4`, `starlette 0.41.3` | Open | 02.8 / 17 | `pip-audit -r backend/requirements.txt` |
| ISS-003 | Medium | Dependencies / Frontend | `npm audit --json` in `frontend/`: `react-router` advisories (GHSA-wrjc-x8rr-h8h6, GHSA-337j-9hxr-rhxg) | Open | 02.6 / 16 | `npm audit` |
| ISS-004 | Low | Static Analysis / Sandbox | `bandit -r backend/app -ll -q`: 5 Medium B108 (`/tmp` mount args in `bubblewrap.py:66`, `docker.py:79`, `runner.py:51`, literal check in `bandit.py:98`) | Open | 03 | Review & container-mount justification |
| ISS-005 | Medium | Docs / Claims | `README.md` (`164 Passed`, `100% test coverage`, `100% Up`, `SecureScan.git`), `DEPLOYMENT.md` (`SecureScan.git`) | Fixed | 00 | Claims audit in `planning/BASELINE.md` |
