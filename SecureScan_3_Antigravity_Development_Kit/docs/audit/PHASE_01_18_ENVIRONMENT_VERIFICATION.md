# Phase 01.18 Python Environment Verification (`pip check` / `greenlet`)

## Observed Failure

- **Command:** `.venv/Scripts/python.exe -m pip check`
- **Exit code:** `1`
- **Output:** `sqlalchemy 2.0.36 requires greenlet, which is not installed.`

## Independent Root-Cause Investigation

1. **Active interpreter:** `C:\Users\Vivan\OneDrive\Documents\PROJECTS\SecureScan\tmp\phase01-blocker-fixes\.venv\Scripts\python.exe` — `CPython 3.11.9` (`MSC v.1938 64 bit (AMD64)`), `platform.machine() == "AMD64"`.
2. **SQLAlchemy installed version & metadata:** `SQLAlchemy 2.0.36` (`.venv/Lib/site-packages/SQLAlchemy-2.0.36.dist-info/METADATA`) declares:
   ```text
   Requires-Dist: greenlet !=0.4.17 ; python_version < "3.13" and (platform_machine == "aarch64" or (platform_machine == "ppc64le" or (platform_machine == "x86_64" or (platform_machine == "amd64" or (platform_machine == "AMD64" or (platform_machine == "win32" or platform_machine == "WIN32"))))))
   ```
   On `CPython 3.11.9` `AMD64`, this marker evaluates to **True**.
3. **Greenlet installation state:** Not installed in `.venv` (`importlib.metadata.distribution("greenlet")` raises `PackageNotFoundError`; no `*greenlet*` directory in `.venv/Lib/site-packages`).
4. **Application requirements & Windows lock:**
   - `backend/requirements.txt` pins `sqlalchemy==2.0.36` and does not list `greenlet`.
   - `backend/requirements.windows.lock` pins `SQLAlchemy==2.0.36` (line 124) among 144 pinned packages and **omits `greenlet`**.
5. **Lock-to-venv comparison:** Comparing all 144 entries in `backend/requirements.windows.lock` against `.venv` installed distributions returned:
   - `LOCK_COUNT: 144`, `INSTALLED_COUNT: 146` (`pip==24.0`, `setuptools==65.5.0`)
   - `MISSING_FROM_VENV: {}`
   - `VERSION_MISMATCH: {}`
6. **Local cache check:** `pip cache list` and `%LOCALAPPDATA%\pip\cache` contain no `greenlet` wheel (only `docx-0.2.4-py3-none-any.whl`).

## Conclusion & Required Action

The `.venv` matches `backend/requirements.windows.lock` 100%, and `.venv` `.dist-info` timestamps (`05-12-2026`) show it was cleanly populated from that lockfile. The `pip check` failure occurs because `backend/requirements.windows.lock` omitted SQLAlchemy 2.0.36's conditional `greenlet` dependency for Python `< 3.13` on `AMD64`.

Per Phase 01.18 rules (do not choose an arbitrary latest version, do not modify `requirements.txt` or `requirements.windows.lock` during review, and do not modify global packages), no package was installed. Before baseline acceptance, an authorized change must pin the exact approved `greenlet` version in `backend/requirements.windows.lock` and install it into `.venv` from an approved wheel source so `pip check` exits `0`.
