# Phase 01.20 Python Environment Verification

- **Active interpreter:** `C:\Users\Vivan\OneDrive\Documents\PROJECTS\SecureScan\tmp\phase01-blocker-fixes\.venv\Scripts\python.exe` (`Python 3.11.9`)
- **`pip check`:** `No broken requirements found.` (`PIP_CHECK:0`)
- **Installed `greenlet` (`pip show greenlet`):** `Version: 3.1.1`, `Requires: `, `Required-by: SQLAlchemy`
- **Installed `SQLAlchemy` (`pip show SQLAlchemy`):** `Version: 2.0.36`, `Requires: greenlet, typing-extensions`, `Required-by: alembic`
- **Installed wheel metadata (`.venv/Lib/site-packages/greenlet-3.1.1.dist-info/WHEEL`):** `Wheel-Version: 1.0`, `Generator: setuptools (75.1.0)`, `Root-Is-Purelib: false`, `Tag: cp311-cp311-win_amd64`
- **Lockfile consistency (`backend/requirements.windows.lock`):** `145` locked packages matched against `.venv` (`MISSING: {}`, `MISMATCH: {}`). `backend/requirements.txt` remains unchanged (direct dependencies only).
- **Runtime imports & DB transactions:** `import greenlet, sqlalchemy` succeeded (`3.1.1`, `2.0.36`), and SQLite ORM persistence + transaction checks executed in the independent probe and 338-case safe-suite runs.
- **Provenance note:** Installed wheel metadata (`cp311-cp311-win_amd64`) was freshly verified in `.venv`; the `.whl` archive SHA-256 (`48ca08c771c268a768087b408658e216133aecd835c0ded47ce955381105ba39` for `greenlet-3.1.1-cp311-cp311-win_amd64.whl`) is carried forward from the Phase 01.19 PyPI JSON record because pip did not retain the `.whl` file in local cache.
