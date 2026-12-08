# Phase 02.2A Regression Results

**Branch:** `feature/phase02-platform-foundation`  
**Accepted Phase 02.1 Parent Commit:** `078a406044bd8a1d76c8643ea1d6ded7b9be7e9c`  
**Candidate SHA-256:** `38414e64467d3188aa776db59fcd77ca9bf21a11d31434de3f3ccdbe6fe6eb45` (`16` paths)

---

## 1. Complete Safe Backend Suite (`run_baseline_review.py`)

- **Command:** `$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD='1'; .\.venv\Scripts\python.exe backend\tests\run_baseline_review.py "<scratch>\phase02_2a_baseline_review.json"`
- **Exit Code:** `0`
- **Outcome:** `348 passed, 22 skipped, 5 warnings in 174.46s` (`370` collected = `369` Phase 02.2 + `1` new `test_oidc_network_ssrf_dns_rebinding_sni_and_limits`).
- **Controlled Deferrals:** All `22` controlled deferrals preserved and skipped; zero unexpected failures.

---

## 2. Targeted Security, Outbound & Dependency Checks

| Check | Command | Exit Code | Result |
|---|---|---|---|
| Original SSRF probe | `..\.venv\Scripts\python.exe "<scratch>\probe_oidc_ssrf.py"` | `0` | All `5` alternate/IPv4-mapped IPs `BLOCKED`; DNS rebinding blocked at `safe_fetch_bytes` |
| OIDC + `test_baseline_integrity.py` | `..\.venv\Scripts\python.exe -m pytest tests\unit\test_baseline_integrity.py tests\integration\test_oidc_authentication.py -v` | `0` | `14 passed, 5 warnings in 4.34s` |
| `pip-audit` (`PyJWT==2.15.1`, `cryptography==51.0.1`) | `..\.venv\Scripts\python.exe -m pip_audit -r "<scratch>\oidc_deps_patched.txt" --no-deps --disable-pip` | `0` | `No known vulnerabilities found` |
| `pip check` | `..\.venv\Scripts\python.exe -m pip check` | `0` | `No broken requirements found.` |
| `alembic heads` | `..\.venv\Scripts\python.exe -m alembic heads` | `0` | `011_oidc_auth_transactions (head)` |
| `ast.parse` (`backend/`) | `AST_OK=205` | `0` | `0` syntax errors |
| Whitespace (`git diff --check` + untracked) | `WHITESPACE_OK` (`16` paths) | `0` | Clean |
| Cold CLI (`app.cli.ci_gate --help`) | `CLI_OK=0` | `0` | Clean startup |
| `execution_capabilities()` | `{'static': 'UNAVAILABLE', 'dynamic': 'UNAVAILABLE', 'runtime_database': 'UNAVAILABLE'}` | `0` | All unavailable engines remain denied |
