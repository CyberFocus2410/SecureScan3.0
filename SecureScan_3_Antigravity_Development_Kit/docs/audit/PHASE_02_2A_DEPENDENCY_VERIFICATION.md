# Phase 02.2A Dependency Verification

**Worktree:** `C:/Users/Vivan/OneDrive/Documents/PROJECTS/SecureScan/tmp/phase01-blocker-fixes`  
**Python Environment:** `.venv/Scripts/python.exe` (`Python 3.11.9`, Windows x64, wheel-only)

---

## 1. Upgraded Authentication & Cryptography Packages

| Package | Previous Pin | Remediated Pin | Wheel Filename | Compatibility |
|---|---|---|---|---|
| `PyJWT` | `2.10.1` (`17` advisories) | `2.15.1` | `pyjwt-2.15.1-py3-none-any.whl` | Python `>=3.9`, pure Python wheel |
| `cryptography` | `44.0.0` (`7` advisories) | `51.0.1` | `cryptography-51.0.1-cp311-abi3-win_amd64.whl` | Python `3.11.9`, `cffi==2.1.1` (`>=2.0.0`) already pinned |

---

## 2. Verification Commands & Outcomes

- **Wheel-Only Install (Zero Unrelated Upgrades):**
  - `..\.venv\Scripts\python.exe -m pip install --only-binary=:all: --upgrade-strategy only-if-needed "PyJWT==2.15.1" "cryptography==51.0.1"` -> exit `0`.
- **Dependency Consistency:**
  - `..\.venv\Scripts\python.exe -m pip check` -> `No broken requirements found.` (exit `0`).
- **Authentication Dependency Vulnerability Audit:**
  - `..\.venv\Scripts\python.exe -m pip_audit -r "<scratch>\oidc_deps_patched.txt" --no-deps --disable-pip` -> `No known vulnerabilities found` (exit `0`).
  - Scope note: This audit verifies the newly added `PyJWT==2.15.1` and `cryptography==51.0.1` authentication dependencies; unrelated pre-existing project packages are outside Phase 02.2A remediation scope.
