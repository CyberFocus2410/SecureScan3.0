# Phase 01.19 Python Environment Repair (`greenlet`)

## Pre-Repair State
- **Interpreter:** `C:\Users\Vivan\OneDrive\Documents\PROJECTS\SecureScan\tmp\phase01-blocker-fixes\.venv\Scripts\python.exe` (`CPython 3.11.9` AMD64)
- **Observed failure:** `.venv/Scripts/python.exe -m pip check` exited `1` (`sqlalchemy 2.0.36 requires greenlet, which is not installed.`).
- **Root cause:** `SQLAlchemy==2.0.36` declares `Requires-Dist: greenlet !=0.4.17 ; python_version < "3.13" and (platform_machine == "AMD64" ...)`, which evaluates to `True` on Python 3.11.9 AMD64, while `backend/requirements.windows.lock` omitted `greenlet`.

## Selected Pin & Provenance
- **Package & Version:** `greenlet==3.1.1`
- **Compatibility Justification:** Concurrent release era with `SQLAlchemy==2.0.36`, supports `python_version >= 3.7` (including CPython 3.11.9), satisfies `greenlet !=0.4.17`, and is unaffected by the `3.3.0`–`3.5.3` free-threaded CPython 3.14+ concurrency advisories.
- **Source:** Official PyPI (`https://pypi.org/pypi/greenlet/3.1.1/json`)
- **Wheel Filename:** `greenlet-3.1.1-cp311-cp311-win_amd64.whl`
- **SHA-256:** `48ca08c771c268a768087b408658e216133aecd835c0ded47ce955381105ba39`
- **Applicable Platform Markers:** `python_version < "3.13"` and `platform_machine == "AMD64"` (Windows x64 wheel)

## Applied Changes & Verification
1. Added `greenlet==3.1.1` to `backend/requirements.windows.lock` (alphabetical order). Left `backend/requirements.txt` unchanged (direct dependencies only; transitive dependencies are pinned in `requirements.windows.lock`).
2. Installed inside the worktree virtual environment only:
   ```powershell
   .venv/Scripts/python.exe -m pip install --only-binary=:all: greenlet==3.1.1
   ```
   (`INSTALL_EXIT:0`, global Python packages untouched).
3. Post-repair verification:
   - `.venv/Scripts/python.exe -m pip check` -> `No broken requirements found.` (`PIP_CHECK_EXIT:0`)
   - `import greenlet, sqlalchemy` -> `GREENLET: 3.1.1 SQLALCHEMY: 2.0.36`
   - Lock-to-venv comparison against `backend/requirements.windows.lock`: `145/145` locked packages installed at exact versions (`MISSING: {}`, `MISMATCH: {}`).
