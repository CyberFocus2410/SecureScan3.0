# SecureScan 3.0 — Remediation Fix Pack
**Scan ID:** `c9b642e7-577c-4c89-adf8-cfcd4f7a75d7`  
**Target:** `https://github.com/CyberFocus2410/SecureScan3.0`  
**Total Fix Artifacts:** 66  

---

## Fix #1: Hardcoded Secret / Password
**Rule:** `generic-secret` | **Target File:** `SECURITY_REPORT.md` (Line 90) | **Effort:** ~20 mins

### 1. Human Developer Checklist
- [ ] Open `SECURITY_REPORT.md` around line 90.
- [ ] Verify whether `SECURITY_REPORT.md` contains a real credential or a development-only placeholder/documentation example.
- [ ] Replace any hardcoded credential or connection string with an environment variable reference and rotate exposed secrets.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/SECURITY_REPORT.md
+++ b/SECURITY_REPORT.md
@@ -89,1 +89,1 @@
-WEBHOOK_SECRET="<configured-via-environment-variable>"
+# Load secret/URI from environment variable (e.g. os.environ['SECRET'] or ${VAR})
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'SECURITY_REPORT.md' around line 90, inspect and resolve 'Hardcoded Secret / Password' (generic-secret). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `gitleaks detect --source . --verbose` to verify.
```

### 4. Verification Command
```bash
gitleaks detect --source . --verbose
```

---

## Fix #2: Exposed DatabaseURI in Git History (Commit 2befb815)
**Rule:** `trufflehog.git_history.databaseuri` | **Target File:** `compose.yaml` (Line 727) | **Effort:** ~20 mins

### 1. Human Developer Checklist
- [ ] Open `compose.yaml` around line 727.
- [ ] Verify whether `compose.yaml` contains a real credential or a development-only placeholder/documentation example.
- [ ] Replace any hardcoded credential or connection string with an environment variable reference and rotate exposed secrets.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/compose.yaml
+++ b/compose.yaml
@@ -726,1 +726,1 @@
-DATABASE_URL: [REDACTED:secret]
+# Load secret/URI from environment variable (e.g. os.environ['SECRET'] or ${VAR})
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'compose.yaml' around line 727, inspect and resolve 'Exposed DatabaseURI in Git History (Commit 2befb815)' (trufflehog.git_history.databaseuri). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `gitleaks detect --source . --verbose` to verify.
```

### 4. Verification Command
```bash
gitleaks detect --source . --verbose
```

---

## Fix #3: Exposed DatabaseURI in Git History (Commit 2befb815)
**Rule:** `trufflehog.git_history.databaseuri` | **Target File:** `compose.yaml` (Line 736) | **Effort:** ~20 mins

### 1. Human Developer Checklist
- [ ] Open `compose.yaml` around line 736.
- [ ] Verify whether `compose.yaml` contains a real credential or a development-only placeholder/documentation example.
- [ ] Replace any hardcoded credential or connection string with an environment variable reference and rotate exposed secrets.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/compose.yaml
+++ b/compose.yaml
@@ -735,1 +735,1 @@
-DATABASE_URL: [REDACTED:secret]
+# Load secret/URI from environment variable (e.g. os.environ['SECRET'] or ${VAR})
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'compose.yaml' around line 736, inspect and resolve 'Exposed DatabaseURI in Git History (Commit 2befb815)' (trufflehog.git_history.databaseuri). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `gitleaks detect --source . --verbose` to verify.
```

### 4. Verification Command
```bash
gitleaks detect --source . --verbose
```

---

## Fix #4: Exposed DatabaseURI in Git History (Commit 2befb815)
**Rule:** `trufflehog.git_history.databaseuri` | **Target File:** `infrastructure/compose.yaml` (Line 749) | **Effort:** ~20 mins

### 1. Human Developer Checklist
- [ ] Open `infrastructure/compose.yaml` around line 749.
- [ ] Verify whether `infrastructure/compose.yaml` contains a real credential or a development-only placeholder/documentation example.
- [ ] Replace any hardcoded credential or connection string with an environment variable reference and rotate exposed secrets.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/infrastructure/compose.yaml
+++ b/infrastructure/compose.yaml
@@ -748,1 +748,1 @@
-DATABASE_URL: [REDACTED:secret]
+# Load secret/URI from environment variable (e.g. os.environ['SECRET'] or ${VAR})
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'infrastructure/compose.yaml' around line 749, inspect and resolve 'Exposed DatabaseURI in Git History (Commit 2befb815)' (trufflehog.git_history.databaseuri). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `gitleaks detect --source . --verbose` to verify.
```

### 4. Verification Command
```bash
gitleaks detect --source . --verbose
```

---

## Fix #5: Exposed DatabaseURI in Git History (Commit 2befb815)
**Rule:** `trufflehog.git_history.databaseuri` | **Target File:** `infrastructure/compose.yaml` (Line 758) | **Effort:** ~20 mins

### 1. Human Developer Checklist
- [ ] Open `infrastructure/compose.yaml` around line 758.
- [ ] Verify whether `infrastructure/compose.yaml` contains a real credential or a development-only placeholder/documentation example.
- [ ] Replace any hardcoded credential or connection string with an environment variable reference and rotate exposed secrets.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/infrastructure/compose.yaml
+++ b/infrastructure/compose.yaml
@@ -757,1 +757,1 @@
-DATABASE_URL: [REDACTED:secret]
+# Load secret/URI from environment variable (e.g. os.environ['SECRET'] or ${VAR})
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'infrastructure/compose.yaml' around line 758, inspect and resolve 'Exposed DatabaseURI in Git History (Commit 2befb815)' (trufflehog.git_history.databaseuri). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `gitleaks detect --source . --verbose` to verify.
```

### 4. Verification Command
```bash
gitleaks detect --source . --verbose
```

---

## Fix #6: Hardcoded DatabaseURI in Source Code
**Rule:** `trufflehog.source.databaseuri` | **Target File:** `SecureScan_3_Antigravity_Development_Kit/docs/audit/PHASE_02_1_MIGRATION_VERIFICATION.md` (Line 16) | **Effort:** ~20 mins

### 1. Human Developer Checklist
- [ ] Open `SecureScan_3_Antigravity_Development_Kit/docs/audit/PHASE_02_1_MIGRATION_VERIFICATION.md` around line 16.
- [ ] Verify whether `SecureScan_3_Antigravity_Development_Kit/docs/audit/PHASE_02_1_MIGRATION_VERIFICATION.md` contains a real credential or a development-only placeholder/documentation example.
- [ ] Replace any hardcoded credential or connection string with an environment variable reference and rotate exposed secrets.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/SecureScan_3_Antigravity_Development_Kit/docs/audit/PHASE_02_1_MIGRATION_VERIFICATION.md
+++ b/SecureScan_3_Antigravity_Development_Kit/docs/audit/PHASE_02_1_MIGRATION_VERIFICATION.md
@@ -15,1 +15,1 @@
-- Command: `$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD='1'; $env:SECURESCAN_PHASE021_DISPOSABLE_POSTGRES='postgresql://securescan:[REDACTED:url-credential]@127.0.0.1:55432/securescan_p021'; $env:SECURESCAN_PHASE015_DISPOSABLE_POSTGRES='postgresql://securescan:[REDACTED:url-credential]@127.0.0.1:55432/securescan_p015_mig'; $env:SECURESCAN_PHASE015_SCOPE_POSTGRES='postgresql://securescan:[REDACTED:url-credential]@127.0.0.1:55432/securescan_p015_scope'; ..\.venv\Scripts\python.exe -m pytest tests\unit\test_platform_foundation.py tests\unit\test_migrations.py -v`
+# Load secret/URI from environment variable (e.g. os.environ['SECRET'] or ${VAR})
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'SecureScan_3_Antigravity_Development_Kit/docs/audit/PHASE_02_1_MIGRATION_VERIFICATION.md' around line 16, inspect and resolve 'Hardcoded DatabaseURI in Source Code' (trufflehog.source.databaseuri). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `gitleaks detect --source . --verbose` to verify.
```

### 4. Verification Command
```bash
gitleaks detect --source . --verbose
```

---

## Fix #7: Debug Mode Enabled in Application Settings
**Rule:** `python.framework.security.debug-mode-enabled` | **Target File:** `backend/app/remediation/pipeline.py` (Line 454) | **Effort:** ~15 mins

### 1. Human Developer Checklist
- [ ] Open `backend/app/remediation/pipeline.py` around line 454.
- [ ] Apply the recommended control or parameterization for this rule.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/backend/app/remediation/pipeline.py
+++ b/backend/app/remediation/pipeline.py
@@ -453,1 +453,1 @@
-if rel.endswith(".env") or "DEBUG=true" in text or "DEBUG = True" in text:
+Ensure DEBUG is disabled in production via environment configuration.
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'backend/app/remediation/pipeline.py' around line 454, inspect and resolve 'Debug Mode Enabled in Application Settings' (python.framework.security.debug-mode-enabled). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `pytest -k pipeline` to verify.
```

### 4. Verification Command
```bash
pytest -k pipeline
```

---

## Fix #8: Debug Mode Enabled in Application Settings
**Rule:** `python.framework.security.debug-mode-enabled` | **Target File:** `backend/app/remediation/pipeline.py` (Line 460) | **Effort:** ~15 mins

### 1. Human Developer Checklist
- [ ] Open `backend/app/remediation/pipeline.py` around line 460.
- [ ] Apply the recommended control or parameterization for this rule.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/backend/app/remediation/pipeline.py
+++ b/backend/app/remediation/pipeline.py
@@ -459,1 +459,1 @@
-if "DEBUG = True" in text:
+Ensure DEBUG is disabled in production via environment configuration.
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'backend/app/remediation/pipeline.py' around line 460, inspect and resolve 'Debug Mode Enabled in Application Settings' (python.framework.security.debug-mode-enabled). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `pytest -k pipeline` to verify.
```

### 4. Verification Command
```bash
pytest -k pipeline
```

---

## Fix #9: Debug Mode Enabled in Application Settings
**Rule:** `python.framework.security.debug-mode-enabled` | **Target File:** `backend/app/remediation/pipeline.py` (Line 462) | **Effort:** ~15 mins

### 1. Human Developer Checklist
- [ ] Open `backend/app/remediation/pipeline.py` around line 462.
- [ ] Apply the recommended control or parameterization for this rule.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/backend/app/remediation/pipeline.py
+++ b/backend/app/remediation/pipeline.py
@@ -461,1 +461,1 @@
-code_patches=[CodePatchSpec(file_path=rel, old_snippet="DEBUG = True", new_snippet="DEBUG = False")],
+Ensure DEBUG is disabled in production via environment configuration.
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'backend/app/remediation/pipeline.py' around line 462, inspect and resolve 'Debug Mode Enabled in Application Settings' (python.framework.security.debug-mode-enabled). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `pytest -k pipeline` to verify.
```

### 4. Verification Command
```bash
pytest -k pipeline
```

---

## Fix #10: Debug Mode Enabled in Application Settings
**Rule:** `python.framework.security.debug-mode-enabled` | **Target File:** `backend/app/remediation/pipeline.py` (Line 463) | **Effort:** ~15 mins

### 1. Human Developer Checklist
- [ ] Open `backend/app/remediation/pipeline.py` around line 463.
- [ ] Apply the recommended control or parameterization for this rule.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/backend/app/remediation/pipeline.py
+++ b/backend/app/remediation/pipeline.py
@@ -462,1 +462,1 @@
-rationale="Disable DEBUG = True in settings.",
+Ensure DEBUG is disabled in production via environment configuration.
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'backend/app/remediation/pipeline.py' around line 463, inspect and resolve 'Debug Mode Enabled in Application Settings' (python.framework.security.debug-mode-enabled). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `pytest -k pipeline` to verify.
```

### 4. Verification Command
```bash
pytest -k pipeline
```

---

## Fix #11: List Endpoint Missing Mandatory Pagination Limits
**Rule:** `sec-029-missing-pagination-limits` | **Target File:** `backend/app/api/v1/audits.py` (Line 385) | **Effort:** ~15 mins

### 1. Human Developer Checklist
- [ ] Open `backend/app/api/v1/audits.py` around line 385.
- [ ] Add bounded `limit` (e.g. `ge=1, le=500`) and `offset` (`ge=0`) query parameters to the endpoint.
- [ ] Apply `.offset(offset).limit(limit)` to the database query before `.all()`.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/backend/app/api/v1/audits.py
+++ b/backend/app/api/v1/audits.py
@@ -384,1 +384,1 @@
-def compare_audits(
+limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0)  # Enforce bounded pagination
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'backend/app/api/v1/audits.py' around line 385, inspect and resolve 'List Endpoint Missing Mandatory Pagination Limits' (sec-029-missing-pagination-limits). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `pytest -k audits` to verify.
```

### 4. Verification Command
```bash
pytest -k audits
```

---

## Fix #12: Sensitive Field Exposed in API Response DTO / Model
**Rule:** `sec-004-dto-sensitive-exposure` | **Target File:** `backend/app/api/v1/auth.py` (Line 94) | **Effort:** ~15 mins

### 1. Human Developer Checklist
- [ ] Open `backend/app/api/v1/auth.py` around line 94.
- [ ] Confirm the Pydantic response DTO excludes tokens, password hashes, and internal secrets.
- [ ] Ensure sensitive endpoints set `Cache-Control: no-store`.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/backend/app/api/v1/auth.py
+++ b/backend/app/api/v1/auth.py
@@ -93,1 +93,1 @@
-csrf_token: str
+# Restrict response schema fields to non-sensitive public attributes and set Cache-Control: no-store
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'backend/app/api/v1/auth.py' around line 94, inspect and resolve 'Sensitive Field Exposed in API Response DTO / Model' (sec-004-dto-sensitive-exposure). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `pytest -k auth` to verify.
```

### 4. Verification Command
```bash
pytest -k auth
```

---

## Fix #13: Sensitive Field Exposed in API Response DTO / Model
**Rule:** `sec-004-dto-sensitive-exposure` | **Target File:** `backend/app/api/v1/auth.py` (Line 113) | **Effort:** ~15 mins

### 1. Human Developer Checklist
- [ ] Open `backend/app/api/v1/auth.py` around line 113.
- [ ] Confirm the Pydantic response DTO excludes tokens, password hashes, and internal secrets.
- [ ] Ensure sensitive endpoints set `Cache-Control: no-store`.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/backend/app/api/v1/auth.py
+++ b/backend/app/api/v1/auth.py
@@ -112,1 +112,1 @@
-csrf_token: str
+# Restrict response schema fields to non-sensitive public attributes and set Cache-Control: no-store
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'backend/app/api/v1/auth.py' around line 113, inspect and resolve 'Sensitive Field Exposed in API Response DTO / Model' (sec-004-dto-sensitive-exposure). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `pytest -k auth` to verify.
```

### 4. Verification Command
```bash
pytest -k auth
```

---

## Fix #14: Sensitive Field Exposed in API Response DTO / Model
**Rule:** `sec-004-dto-sensitive-exposure` | **Target File:** `backend/app/api/v1/auth.py` (Line 408) | **Effort:** ~15 mins

### 1. Human Developer Checklist
- [ ] Open `backend/app/api/v1/auth.py` around line 408.
- [ ] Confirm the Pydantic response DTO excludes tokens, password hashes, and internal secrets.
- [ ] Ensure sensitive endpoints set `Cache-Control: no-store`.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/backend/app/api/v1/auth.py
+++ b/backend/app/api/v1/auth.py
@@ -407,1 +407,1 @@
-csrf_token: str
+# Restrict response schema fields to non-sensitive public attributes and set Cache-Control: no-store
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'backend/app/api/v1/auth.py' around line 408, inspect and resolve 'Sensitive Field Exposed in API Response DTO / Model' (sec-004-dto-sensitive-exposure). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `pytest -k auth` to verify.
```

### 4. Verification Command
```bash
pytest -k auth
```

---

## Fix #15: List Endpoint Missing Mandatory Pagination Limits
**Rule:** `sec-029-missing-pagination-limits` | **Target File:** `backend/app/api/v1/auth.py` (Line 184) | **Effort:** ~15 mins

### 1. Human Developer Checklist
- [ ] Open `backend/app/api/v1/auth.py` around line 184.
- [ ] Add bounded `limit` (e.g. `ge=1, le=500`) and `offset` (`ge=0`) query parameters to the endpoint.
- [ ] Apply `.offset(offset).limit(limit)` to the database query before `.all()`.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/backend/app/api/v1/auth.py
+++ b/backend/app/api/v1/auth.py
@@ -183,1 +183,1 @@
-def list_linked_identities(
+limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0)  # Enforce bounded pagination
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'backend/app/api/v1/auth.py' around line 184, inspect and resolve 'List Endpoint Missing Mandatory Pagination Limits' (sec-029-missing-pagination-limits). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `pytest -k auth` to verify.
```

### 4. Verification Command
```bash
pytest -k auth
```

---

## Fix #16: List Endpoint Missing Mandatory Pagination Limits
**Rule:** `sec-029-missing-pagination-limits` | **Target File:** `backend/app/api/v1/auth.py` (Line 391) | **Effort:** ~15 mins

### 1. Human Developer Checklist
- [ ] Open `backend/app/api/v1/auth.py` around line 391.
- [ ] Add bounded `limit` (e.g. `ge=1, le=500`) and `offset` (`ge=0`) query parameters to the endpoint.
- [ ] Apply `.offset(offset).limit(limit)` to the database query before `.all()`.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/backend/app/api/v1/auth.py
+++ b/backend/app/api/v1/auth.py
@@ -390,1 +390,1 @@
-def list_own_sessions(
+limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0)  # Enforce bounded pagination
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'backend/app/api/v1/auth.py' around line 391, inspect and resolve 'List Endpoint Missing Mandatory Pagination Limits' (sec-029-missing-pagination-limits). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `pytest -k auth` to verify.
```

### 4. Verification Command
```bash
pytest -k auth
```

---

## Fix #17: List Endpoint Missing Mandatory Pagination Limits
**Rule:** `sec-029-missing-pagination-limits` | **Target File:** `backend/app/api/v1/authz.py` (Line 327) | **Effort:** ~15 mins

### 1. Human Developer Checklist
- [ ] Open `backend/app/api/v1/authz.py` around line 327.
- [ ] Add bounded `limit` (e.g. `ge=1, le=500`) and `offset` (`ge=0`) query parameters to the endpoint.
- [ ] Apply `.offset(offset).limit(limit)` to the database query before `.all()`.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/backend/app/api/v1/authz.py
+++ b/backend/app/api/v1/authz.py
@@ -326,1 +326,1 @@
-def list_my_organizations(
+limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0)  # Enforce bounded pagination
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'backend/app/api/v1/authz.py' around line 327, inspect and resolve 'List Endpoint Missing Mandatory Pagination Limits' (sec-029-missing-pagination-limits). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `pytest -k authz` to verify.
```

### 4. Verification Command
```bash
pytest -k authz
```

---

## Fix #18: List Endpoint Missing Mandatory Pagination Limits
**Rule:** `sec-029-missing-pagination-limits` | **Target File:** `backend/app/api/v1/authz.py` (Line 367) | **Effort:** ~15 mins

### 1. Human Developer Checklist
- [ ] Open `backend/app/api/v1/authz.py` around line 367.
- [ ] Add bounded `limit` (e.g. `ge=1, le=500`) and `offset` (`ge=0`) query parameters to the endpoint.
- [ ] Apply `.offset(offset).limit(limit)` to the database query before `.all()`.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/backend/app/api/v1/authz.py
+++ b/backend/app/api/v1/authz.py
@@ -366,1 +366,1 @@
-def list_org_projects(
+limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0)  # Enforce bounded pagination
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'backend/app/api/v1/authz.py' around line 367, inspect and resolve 'List Endpoint Missing Mandatory Pagination Limits' (sec-029-missing-pagination-limits). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `pytest -k authz` to verify.
```

### 4. Verification Command
```bash
pytest -k authz
```

---

## Fix #19: List Endpoint Missing Mandatory Pagination Limits
**Rule:** `sec-029-missing-pagination-limits` | **Target File:** `backend/app/api/v1/authz.py` (Line 448) | **Effort:** ~15 mins

### 1. Human Developer Checklist
- [ ] Open `backend/app/api/v1/authz.py` around line 448.
- [ ] Add bounded `limit` (e.g. `ge=1, le=500`) and `offset` (`ge=0`) query parameters to the endpoint.
- [ ] Apply `.offset(offset).limit(limit)` to the database query before `.all()`.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/backend/app/api/v1/authz.py
+++ b/backend/app/api/v1/authz.py
@@ -447,1 +447,1 @@
-def list_project_members(
+limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0)  # Enforce bounded pagination
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'backend/app/api/v1/authz.py' around line 448, inspect and resolve 'List Endpoint Missing Mandatory Pagination Limits' (sec-029-missing-pagination-limits). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `pytest -k authz` to verify.
```

### 4. Verification Command
```bash
pytest -k authz
```

---

## Fix #20: List Endpoint Missing Mandatory Pagination Limits
**Rule:** `sec-029-missing-pagination-limits` | **Target File:** `backend/app/api/v1/platform.py` (Line 849) | **Effort:** ~15 mins

### 1. Human Developer Checklist
- [ ] Open `backend/app/api/v1/platform.py` around line 849.
- [ ] Add bounded `limit` (e.g. `ge=1, le=500`) and `offset` (`ge=0`) query parameters to the endpoint.
- [ ] Apply `.offset(offset).limit(limit)` to the database query before `.all()`.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/backend/app/api/v1/platform.py
+++ b/backend/app/api/v1/platform.py
@@ -848,1 +848,1 @@
-def get_platform_settings(
+limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0)  # Enforce bounded pagination
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'backend/app/api/v1/platform.py' around line 849, inspect and resolve 'List Endpoint Missing Mandatory Pagination Limits' (sec-029-missing-pagination-limits). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `pytest -k platform` to verify.
```

### 4. Verification Command
```bash
pytest -k platform
```

---

## Fix #21: List Endpoint Missing Mandatory Pagination Limits
**Rule:** `sec-029-missing-pagination-limits` | **Target File:** `backend/app/api/v1/security.py` (Line 59) | **Effort:** ~15 mins

### 1. Human Developer Checklist
- [ ] Open `backend/app/api/v1/security.py` around line 59.
- [ ] Add bounded `limit` (e.g. `ge=1, le=500`) and `offset` (`ge=0`) query parameters to the endpoint.
- [ ] Apply `.offset(offset).limit(limit)` to the database query before `.all()`.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/backend/app/api/v1/security.py
+++ b/backend/app/api/v1/security.py
@@ -58,1 +58,1 @@
-def get_security_coverage(
+limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0)  # Enforce bounded pagination
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'backend/app/api/v1/security.py' around line 59, inspect and resolve 'List Endpoint Missing Mandatory Pagination Limits' (sec-029-missing-pagination-limits). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `pytest -k security` to verify.
```

### 4. Verification Command
```bash
pytest -k security
```

---

## Fix #22: List Endpoint Missing Mandatory Pagination Limits
**Rule:** `sec-029-missing-pagination-limits` | **Target File:** `backend/app/api/v1/targets.py` (Line 240) | **Effort:** ~15 mins

### 1. Human Developer Checklist
- [ ] Open `backend/app/api/v1/targets.py` around line 240.
- [ ] Add bounded `limit` (e.g. `ge=1, le=500`) and `offset` (`ge=0`) query parameters to the endpoint.
- [ ] Apply `.offset(offset).limit(limit)` to the database query before `.all()`.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/backend/app/api/v1/targets.py
+++ b/backend/app/api/v1/targets.py
@@ -239,1 +239,1 @@
-def list_consent_records(
+limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0)  # Enforce bounded pagination
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'backend/app/api/v1/targets.py' around line 240, inspect and resolve 'List Endpoint Missing Mandatory Pagination Limits' (sec-029-missing-pagination-limits). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `pytest -k targets` to verify.
```

### 4. Verification Command
```bash
pytest -k targets
```

---

## Fix #23: Sensitive Field Exposed in API Response DTO / Model
**Rule:** `sec-004-dto-sensitive-exposure` | **Target File:** `backend/app/remediation/retest.py` (Line 66) | **Effort:** ~15 mins

### 1. Human Developer Checklist
- [ ] Open `backend/app/remediation/retest.py` around line 66.
- [ ] Confirm the Pydantic response DTO excludes tokens, password hashes, and internal secrets.
- [ ] Ensure sensitive endpoints set `Cache-Control: no-store`.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/backend/app/remediation/retest.py
+++ b/backend/app/remediation/retest.py
@@ -65,1 +65,1 @@
-contains_potential_secret: bool = False
+# Restrict response schema fields to non-sensitive public attributes and set Cache-Control: no-store
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'backend/app/remediation/retest.py' around line 66, inspect and resolve 'Sensitive Field Exposed in API Response DTO / Model' (sec-004-dto-sensitive-exposure). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `pytest -k retest` to verify.
```

### 4. Verification Command
```bash
pytest -k retest
```

---

## Fix #24: Sensitive Field Exposed in API Response DTO / Model
**Rule:** `sec-004-dto-sensitive-exposure` | **Target File:** `backend/app/remediation/retest.py` (Line 85) | **Effort:** ~15 mins

### 1. Human Developer Checklist
- [ ] Open `backend/app/remediation/retest.py` around line 85.
- [ ] Confirm the Pydantic response DTO excludes tokens, password hashes, and internal secrets.
- [ ] Ensure sensitive endpoints set `Cache-Control: no-store`.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/backend/app/remediation/retest.py
+++ b/backend/app/remediation/retest.py
@@ -84,1 +84,1 @@
-secret_detected_in_diff: bool = False
+# Restrict response schema fields to non-sensitive public attributes and set Cache-Control: no-store
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'backend/app/remediation/retest.py' around line 85, inspect and resolve 'Sensitive Field Exposed in API Response DTO / Model' (sec-004-dto-sensitive-exposure). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `pytest -k retest` to verify.
```

### 4. Verification Command
```bash
pytest -k retest
```

---

## Fix #25: Sensitive Field Exposed in API Response DTO / Model
**Rule:** `sec-004-dto-sensitive-exposure` | **Target File:** `backend/app/swarm/contracts.py` (Line 76) | **Effort:** ~15 mins

### 1. Human Developer Checklist
- [ ] Open `backend/app/swarm/contracts.py` around line 76.
- [ ] Confirm the Pydantic response DTO excludes tokens, password hashes, and internal secrets.
- [ ] Ensure sensitive endpoints set `Cache-Control: no-store`.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/backend/app/swarm/contracts.py
+++ b/backend/app/swarm/contracts.py
@@ -75,1 +75,1 @@
-prompt_tokens: int = Field(..., ge=0)
+# Restrict response schema fields to non-sensitive public attributes and set Cache-Control: no-store
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'backend/app/swarm/contracts.py' around line 76, inspect and resolve 'Sensitive Field Exposed in API Response DTO / Model' (sec-004-dto-sensitive-exposure). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `pytest -k contracts` to verify.
```

### 4. Verification Command
```bash
pytest -k contracts
```

---

## Fix #26: Sensitive Field Exposed in API Response DTO / Model
**Rule:** `sec-004-dto-sensitive-exposure` | **Target File:** `backend/app/swarm/contracts.py` (Line 77) | **Effort:** ~15 mins

### 1. Human Developer Checklist
- [ ] Open `backend/app/swarm/contracts.py` around line 77.
- [ ] Confirm the Pydantic response DTO excludes tokens, password hashes, and internal secrets.
- [ ] Ensure sensitive endpoints set `Cache-Control: no-store`.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/backend/app/swarm/contracts.py
+++ b/backend/app/swarm/contracts.py
@@ -76,1 +76,1 @@
-completion_tokens: int = Field(..., ge=0)
+# Restrict response schema fields to non-sensitive public attributes and set Cache-Control: no-store
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'backend/app/swarm/contracts.py' around line 77, inspect and resolve 'Sensitive Field Exposed in API Response DTO / Model' (sec-004-dto-sensitive-exposure). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `pytest -k contracts` to verify.
```

### 4. Verification Command
```bash
pytest -k contracts
```

---

## Fix #27: Sensitive Field Exposed in API Response DTO / Model
**Rule:** `sec-004-dto-sensitive-exposure` | **Target File:** `backend/app/swarm/contracts.py` (Line 78) | **Effort:** ~15 mins

### 1. Human Developer Checklist
- [ ] Open `backend/app/swarm/contracts.py` around line 78.
- [ ] Confirm the Pydantic response DTO excludes tokens, password hashes, and internal secrets.
- [ ] Ensure sensitive endpoints set `Cache-Control: no-store`.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/backend/app/swarm/contracts.py
+++ b/backend/app/swarm/contracts.py
@@ -77,1 +77,1 @@
-total_tokens: int = Field(..., ge=0)
+# Restrict response schema fields to non-sensitive public attributes and set Cache-Control: no-store
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'backend/app/swarm/contracts.py' around line 78, inspect and resolve 'Sensitive Field Exposed in API Response DTO / Model' (sec-004-dto-sensitive-exposure). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `pytest -k contracts` to verify.
```

### 4. Verification Command
```bash
pytest -k contracts
```

---

## Fix #28: Sensitive Field Exposed in API Response DTO / Model
**Rule:** `sec-004-dto-sensitive-exposure` | **Target File:** `backend/app/swarm/contracts.py` (Line 393) | **Effort:** ~15 mins

### 1. Human Developer Checklist
- [ ] Open `backend/app/swarm/contracts.py` around line 393.
- [ ] Confirm the Pydantic response DTO excludes tokens, password hashes, and internal secrets.
- [ ] Ensure sensitive endpoints set `Cache-Control: no-store`.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/backend/app/swarm/contracts.py
+++ b/backend/app/swarm/contracts.py
@@ -392,1 +392,1 @@
-secret_type: str = Field(..., min_length=1)
+# Restrict response schema fields to non-sensitive public attributes and set Cache-Control: no-store
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'backend/app/swarm/contracts.py' around line 393, inspect and resolve 'Sensitive Field Exposed in API Response DTO / Model' (sec-004-dto-sensitive-exposure). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `pytest -k contracts` to verify.
```

### 4. Verification Command
```bash
pytest -k contracts
```

---

## Fix #29: Sensitive Field Exposed in API Response DTO / Model
**Rule:** `sec-004-dto-sensitive-exposure` | **Target File:** `backend/app/swarm/llm.py` (Line 103) | **Effort:** ~15 mins

### 1. Human Developer Checklist
- [ ] Open `backend/app/swarm/llm.py` around line 103.
- [ ] Confirm the Pydantic response DTO excludes tokens, password hashes, and internal secrets.
- [ ] Ensure sensitive endpoints set `Cache-Control: no-store`.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/backend/app/swarm/llm.py
+++ b/backend/app/swarm/llm.py
@@ -102,1 +102,1 @@
-max_tokens: int = Field(..., ge=64, le=32000)
+# Restrict response schema fields to non-sensitive public attributes and set Cache-Control: no-store
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'backend/app/swarm/llm.py' around line 103, inspect and resolve 'Sensitive Field Exposed in API Response DTO / Model' (sec-004-dto-sensitive-exposure). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `pytest -k llm` to verify.
```

### 4. Verification Command
```bash
pytest -k llm
```

---

## Fix #30: Sensitive Field Exposed in API Response DTO / Model
**Rule:** `sec-004-dto-sensitive-exposure` | **Target File:** `backend/app/swarm/llm.py` (Line 115) | **Effort:** ~15 mins

### 1. Human Developer Checklist
- [ ] Open `backend/app/swarm/llm.py` around line 115.
- [ ] Confirm the Pydantic response DTO excludes tokens, password hashes, and internal secrets.
- [ ] Ensure sensitive endpoints set `Cache-Control: no-store`.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/backend/app/swarm/llm.py
+++ b/backend/app/swarm/llm.py
@@ -114,1 +114,1 @@
-prompt_tokens: int = Field(default=0, ge=0)
+# Restrict response schema fields to non-sensitive public attributes and set Cache-Control: no-store
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'backend/app/swarm/llm.py' around line 115, inspect and resolve 'Sensitive Field Exposed in API Response DTO / Model' (sec-004-dto-sensitive-exposure). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `pytest -k llm` to verify.
```

### 4. Verification Command
```bash
pytest -k llm
```

---

## Fix #31: Sensitive Field Exposed in API Response DTO / Model
**Rule:** `sec-004-dto-sensitive-exposure` | **Target File:** `backend/app/swarm/llm.py` (Line 116) | **Effort:** ~15 mins

### 1. Human Developer Checklist
- [ ] Open `backend/app/swarm/llm.py` around line 116.
- [ ] Confirm the Pydantic response DTO excludes tokens, password hashes, and internal secrets.
- [ ] Ensure sensitive endpoints set `Cache-Control: no-store`.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/backend/app/swarm/llm.py
+++ b/backend/app/swarm/llm.py
@@ -115,1 +115,1 @@
-completion_tokens: int = Field(default=0, ge=0)
+# Restrict response schema fields to non-sensitive public attributes and set Cache-Control: no-store
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'backend/app/swarm/llm.py' around line 116, inspect and resolve 'Sensitive Field Exposed in API Response DTO / Model' (sec-004-dto-sensitive-exposure). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `pytest -k llm` to verify.
```

### 4. Verification Command
```bash
pytest -k llm
```

---

## Fix #32: Sensitive Field Exposed in API Response DTO / Model
**Rule:** `sec-004-dto-sensitive-exposure` | **Target File:** `backend/app/swarm/registry.py` (Line 51) | **Effort:** ~15 mins

### 1. Human Developer Checklist
- [ ] Open `backend/app/swarm/registry.py` around line 51.
- [ ] Confirm the Pydantic response DTO excludes tokens, password hashes, and internal secrets.
- [ ] Ensure sensitive endpoints set `Cache-Control: no-store`.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/backend/app/swarm/registry.py
+++ b/backend/app/swarm/registry.py
@@ -50,1 +50,1 @@
-max_tokens: int = Field(..., ge=100, le=32000)
+# Restrict response schema fields to non-sensitive public attributes and set Cache-Control: no-store
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'backend/app/swarm/registry.py' around line 51, inspect and resolve 'Sensitive Field Exposed in API Response DTO / Model' (sec-004-dto-sensitive-exposure). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `pytest -k registry` to verify.
```

### 4. Verification Command
```bash
pytest -k registry
```

---

## Fix #33: Weak Cryptographic Hash Function (MD5/SHA1)
**Rule:** `sec-sast-weak-crypto-hash` | **Target File:** `backend/app/remediation/pipeline.py` (Line 416) | **Effort:** ~15 mins

### 1. Human Developer Checklist
- [ ] Open `backend/app/remediation/pipeline.py` around line 416.
- [ ] Apply the recommended control or parameterization for this rule.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/backend/app/remediation/pipeline.py
+++ b/backend/app/remediation/pipeline.py
@@ -415,1 +415,1 @@
-if "hashlib.md5(" in text:
+Upgrade to SHA-256 (SHA-2) or SHA-3 for hashing, and bcrypt / argon2id for password verification.
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'backend/app/remediation/pipeline.py' around line 416, inspect and resolve 'Weak Cryptographic Hash Function (MD5/SHA1)' (sec-sast-weak-crypto-hash). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `pytest -k pipeline` to verify.
```

### 4. Verification Command
```bash
pytest -k pipeline
```

---

## Fix #34: Weak Cryptographic Hash Function (MD5/SHA1)
**Rule:** `sec-sast-weak-crypto-hash` | **Target File:** `backend/app/remediation/pipeline.py` (Line 421) | **Effort:** ~15 mins

### 1. Human Developer Checklist
- [ ] Open `backend/app/remediation/pipeline.py` around line 421.
- [ ] Apply the recommended control or parameterization for this rule.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/backend/app/remediation/pipeline.py
+++ b/backend/app/remediation/pipeline.py
@@ -420,1 +420,1 @@
-old_snippet="hashlib.md5(",
+Upgrade to SHA-256 (SHA-2) or SHA-3 for hashing, and bcrypt / argon2id for password verification.
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'backend/app/remediation/pipeline.py' around line 421, inspect and resolve 'Weak Cryptographic Hash Function (MD5/SHA1)' (sec-sast-weak-crypto-hash). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `pytest -k pipeline` to verify.
```

### 4. Verification Command
```bash
pytest -k pipeline
```

---

## Fix #35: Weak Cryptographic Hash Function (MD5/SHA1)
**Rule:** `sec-sast-weak-crypto-hash` | **Target File:** `backend/app/remediation/pipeline.py` (Line 427) | **Effort:** ~15 mins

### 1. Human Developer Checklist
- [ ] Open `backend/app/remediation/pipeline.py` around line 427.
- [ ] Apply the recommended control or parameterization for this rule.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/backend/app/remediation/pipeline.py
+++ b/backend/app/remediation/pipeline.py
@@ -426,1 +426,1 @@
-if "hashlib.sha1(" in text:
+Upgrade to SHA-256 (SHA-2) or SHA-3 for hashing, and bcrypt / argon2id for password verification.
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'backend/app/remediation/pipeline.py' around line 427, inspect and resolve 'Weak Cryptographic Hash Function (MD5/SHA1)' (sec-sast-weak-crypto-hash). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `pytest -k pipeline` to verify.
```

### 4. Verification Command
```bash
pytest -k pipeline
```

---

## Fix #36: Weak Cryptographic Hash Function (MD5/SHA1)
**Rule:** `sec-sast-weak-crypto-hash` | **Target File:** `backend/app/remediation/pipeline.py` (Line 432) | **Effort:** ~15 mins

### 1. Human Developer Checklist
- [ ] Open `backend/app/remediation/pipeline.py` around line 432.
- [ ] Apply the recommended control or parameterization for this rule.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/backend/app/remediation/pipeline.py
+++ b/backend/app/remediation/pipeline.py
@@ -431,1 +431,1 @@
-old_snippet="hashlib.sha1(",
+Upgrade to SHA-256 (SHA-2) or SHA-3 for hashing, and bcrypt / argon2id for password verification.
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'backend/app/remediation/pipeline.py' around line 432, inspect and resolve 'Weak Cryptographic Hash Function (MD5/SHA1)' (sec-sast-weak-crypto-hash). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `pytest -k pipeline` to verify.
```

### 4. Verification Command
```bash
pytest -k pipeline
```

---

## Fix #37: Insecure Object Deserialization
**Rule:** `sec-sast-insecure-deserialization` | **Target File:** `backend/app/remediation/pipeline.py` (Line 439) | **Effort:** ~15 mins

### 1. Human Developer Checklist
- [ ] Open `backend/app/remediation/pipeline.py` around line 439.
- [ ] Apply the recommended control or parameterization for this rule.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/backend/app/remediation/pipeline.py
+++ b/backend/app/remediation/pipeline.py
@@ -438,1 +438,1 @@
-if fam == "insecure_deserialization" and "pickle.loads(" in text:
+Use safe data formats such as JSON or specify yaml.safe_load() / yaml.SafeLoader.
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'backend/app/remediation/pipeline.py' around line 439, inspect and resolve 'Insecure Object Deserialization' (sec-sast-insecure-deserialization). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `pytest -k pipeline` to verify.
```

### 4. Verification Command
```bash
pytest -k pipeline
```

---

## Fix #38: Insecure Object Deserialization
**Rule:** `sec-sast-insecure-deserialization` | **Target File:** `backend/app/remediation/pipeline.py` (Line 440) | **Effort:** ~15 mins

### 1. Human Developer Checklist
- [ ] Open `backend/app/remediation/pipeline.py` around line 440.
- [ ] Apply the recommended control or parameterization for this rule.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/backend/app/remediation/pipeline.py
+++ b/backend/app/remediation/pipeline.py
@@ -439,1 +439,1 @@
-new_text = text.replace("import pickle", "import json").replace("pickle.loads(", "json.loads(")
+Use safe data formats such as JSON or specify yaml.safe_load() / yaml.SafeLoader.
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'backend/app/remediation/pipeline.py' around line 440, inspect and resolve 'Insecure Object Deserialization' (sec-sast-insecure-deserialization). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `pytest -k pipeline` to verify.
```

### 4. Verification Command
```bash
pytest -k pipeline
```

---

## Fix #39: Debug Mode Active in Application Source
**Rule:** `sec-sast-debug-mode-enabled` | **Target File:** `backend/app/remediation/pipeline.py` (Line 454) | **Effort:** ~15 mins

### 1. Human Developer Checklist
- [ ] Open `backend/app/remediation/pipeline.py` around line 454.
- [ ] Apply the recommended control or parameterization for this rule.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/backend/app/remediation/pipeline.py
+++ b/backend/app/remediation/pipeline.py
@@ -453,1 +453,1 @@
-if rel.endswith(".env") or "DEBUG=true" in text or "DEBUG = True" in text:
+Disable debug mode in production: read DEBUG flag from environment variable defaulting to False.
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'backend/app/remediation/pipeline.py' around line 454, inspect and resolve 'Debug Mode Active in Application Source' (sec-sast-debug-mode-enabled). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `pytest -k pipeline` to verify.
```

### 4. Verification Command
```bash
pytest -k pipeline
```

---

## Fix #40: Debug Mode Active in Application Source
**Rule:** `sec-sast-debug-mode-enabled` | **Target File:** `backend/app/remediation/pipeline.py` (Line 460) | **Effort:** ~15 mins

### 1. Human Developer Checklist
- [ ] Open `backend/app/remediation/pipeline.py` around line 460.
- [ ] Apply the recommended control or parameterization for this rule.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/backend/app/remediation/pipeline.py
+++ b/backend/app/remediation/pipeline.py
@@ -459,1 +459,1 @@
-if "DEBUG = True" in text:
+Disable debug mode in production: read DEBUG flag from environment variable defaulting to False.
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'backend/app/remediation/pipeline.py' around line 460, inspect and resolve 'Debug Mode Active in Application Source' (sec-sast-debug-mode-enabled). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `pytest -k pipeline` to verify.
```

### 4. Verification Command
```bash
pytest -k pipeline
```

---

## Fix #41: Debug Mode Active in Application Source
**Rule:** `sec-sast-debug-mode-enabled` | **Target File:** `backend/app/remediation/pipeline.py` (Line 462) | **Effort:** ~15 mins

### 1. Human Developer Checklist
- [ ] Open `backend/app/remediation/pipeline.py` around line 462.
- [ ] Apply the recommended control or parameterization for this rule.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/backend/app/remediation/pipeline.py
+++ b/backend/app/remediation/pipeline.py
@@ -461,1 +461,1 @@
-code_patches=[CodePatchSpec(file_path=rel, old_snippet="DEBUG = True", new_snippet="DEBUG = False")],
+Disable debug mode in production: read DEBUG flag from environment variable defaulting to False.
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'backend/app/remediation/pipeline.py' around line 462, inspect and resolve 'Debug Mode Active in Application Source' (sec-sast-debug-mode-enabled). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `pytest -k pipeline` to verify.
```

### 4. Verification Command
```bash
pytest -k pipeline
```

---

## Fix #42: Debug Mode Active in Application Source
**Rule:** `sec-sast-debug-mode-enabled` | **Target File:** `backend/app/remediation/pipeline.py` (Line 463) | **Effort:** ~15 mins

### 1. Human Developer Checklist
- [ ] Open `backend/app/remediation/pipeline.py` around line 463.
- [ ] Apply the recommended control or parameterization for this rule.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/backend/app/remediation/pipeline.py
+++ b/backend/app/remediation/pipeline.py
@@ -462,1 +462,1 @@
-rationale="Disable DEBUG = True in settings.",
+Disable debug mode in production: read DEBUG flag from environment variable defaulting to False.
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'backend/app/remediation/pipeline.py' around line 463, inspect and resolve 'Debug Mode Active in Application Source' (sec-sast-debug-mode-enabled). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `pytest -k pipeline` to verify.
```

### 4. Verification Command
```bash
pytest -k pipeline
```

---

## Fix #43: Insecure Object Deserialization
**Rule:** `sec-sast-insecure-deserialization` | **Target File:** `backend/app/remediation/retest.py` (Line 460) | **Effort:** ~15 mins

### 1. Human Developer Checklist
- [ ] Open `backend/app/remediation/retest.py` around line 460.
- [ ] Apply the recommended control or parameterization for this rule.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/backend/app/remediation/retest.py
+++ b/backend/app/remediation/retest.py
@@ -459,1 +459,1 @@
-'    assert "yaml.load(" not in content or "Loader=" in content\n'
+Use safe data formats such as JSON or specify yaml.safe_load() / yaml.SafeLoader.
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'backend/app/remediation/retest.py' around line 460, inspect and resolve 'Insecure Object Deserialization' (sec-sast-insecure-deserialization). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `pytest -k retest` to verify.
```

### 4. Verification Command
```bash
pytest -k retest
```

---

## Fix #44: Potential Server-Side Request Forgery (SSRF)
**Rule:** `sec-sast-ssrf-source-sink` | **Target File:** `backend/scripts/install_tools.py` (Line 39) | **Effort:** ~25 mins

### 1. Human Developer Checklist
- [ ] Open `backend/scripts/install_tools.py` around line 39.
- [ ] Enforce HTTPS-only scheme, exact allowlisted hostnames, and DNS-rebinding/private-IP checks.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/backend/scripts/install_tools.py
+++ b/backend/scripts/install_tools.py
@@ -38,1 +38,1 @@
-with urllib.request.urlopen(url, timeout=45) as response, artifact.open("wb") as output:
+# Validate URL scheme (https), exact host allowlist, and block private/loopback/metadata IP ranges
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'backend/scripts/install_tools.py' around line 39, inspect and resolve 'Potential Server-Side Request Forgery (SSRF)' (sec-sast-ssrf-source-sink). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `pytest -k install_tools` to verify.
```

### 4. Verification Command
```bash
pytest -k install_tools
```

---

## Fix #45: Missing Tenant/Owner Isolation Column on Entity Model 'UserModel'
**Rule:** `db-static-missing-tenant-rls-column` | **Target File:** `backend/app/models/platform.py` (Line 20) | **Effort:** ~15 mins

### 1. Human Developer Checklist
- [ ] Open `backend/app/models/platform.py` around line 20.
- [ ] Apply the recommended control or parameterization for this rule.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/backend/app/models/platform.py
+++ b/backend/app/models/platform.py
@@ -19,1 +19,1 @@
-class UserModel: missing tenant_id / user_id column
+Add an indexed 'user_id' or 'tenant_id' foreign key and filter all queries by authenticated owner.
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'backend/app/models/platform.py' around line 20, inspect and resolve 'Missing Tenant/Owner Isolation Column on Entity Model 'UserModel'' (db-static-missing-tenant-rls-column). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `pytest -k platform` to verify.
```

### 4. Verification Command
```bash
pytest -k platform
```

---

## Fix #46: Missing Tenant/Owner Isolation Column on Entity Model 'AgentRegistryDocument'
**Rule:** `db-static-missing-tenant-rls-column` | **Target File:** `backend/app/swarm/registry.py` (Line 82) | **Effort:** ~15 mins

### 1. Human Developer Checklist
- [ ] Open `backend/app/swarm/registry.py` around line 82.
- [ ] Apply the recommended control or parameterization for this rule.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/backend/app/swarm/registry.py
+++ b/backend/app/swarm/registry.py
@@ -81,1 +81,1 @@
-class AgentRegistryDocument: missing tenant_id / user_id column
+Add an indexed 'user_id' or 'tenant_id' foreign key and filter all queries by authenticated owner.
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'backend/app/swarm/registry.py' around line 82, inspect and resolve 'Missing Tenant/Owner Isolation Column on Entity Model 'AgentRegistryDocument'' (db-static-missing-tenant-rls-column). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `pytest -k registry` to verify.
```

### 4. Verification Command
```bash
pytest -k registry
```

---

## Fix #47: SQL Query Constructed via Dynamic String Interpolation
**Rule:** `db-static-raw-string-sql-query` | **Target File:** `backend/migrations/versions/010_platform_foundation.py` (Line 179) | **Effort:** ~30 mins

### 1. Human Developer Checklist
- [ ] Open `backend/migrations/versions/010_platform_foundation.py` around line 179.
- [ ] Replace dynamic string formatting in SQL with parameterized bind variables (`:param`).
- [ ] Confirm untrusted input cannot alter SQL syntax or identifiers.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/backend/migrations/versions/010_platform_foundation.py
+++ b/backend/migrations/versions/010_platform_foundation.py
@@ -178,1 +178,1 @@
-if connection.execute(sa.text(f"SELECT 1 FROM {table_name} LIMIT 1")).first():
+# Use parameterized queries / SQLAlchemy bindparams instead of string interpolation
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'backend/migrations/versions/010_platform_foundation.py' around line 179, inspect and resolve 'SQL Query Constructed via Dynamic String Interpolation' (db-static-raw-string-sql-query). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `pytest -k 010_platform_foundation` to verify.
```

### 4. Verification Command
```bash
pytest -k 010_platform_foundation
```

---

## Fix #48: SQL Query Constructed via Dynamic String Interpolation
**Rule:** `db-static-raw-string-sql-query` | **Target File:** `backend/migrations/versions/012_authenticated_sessions.py` (Line 110) | **Effort:** ~30 mins

### 1. Human Developer Checklist
- [ ] Open `backend/migrations/versions/012_authenticated_sessions.py` around line 110.
- [ ] Replace dynamic string formatting in SQL with parameterized bind variables (`:param`).
- [ ] Confirm untrusted input cannot alter SQL syntax or identifiers.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/backend/migrations/versions/012_authenticated_sessions.py
+++ b/backend/migrations/versions/012_authenticated_sessions.py
@@ -109,1 +109,1 @@
-if connection.execute(sa.text(f"SELECT 1 FROM {table_name} LIMIT 1")).first():
+# Use parameterized queries / SQLAlchemy bindparams instead of string interpolation
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'backend/migrations/versions/012_authenticated_sessions.py' around line 110, inspect and resolve 'SQL Query Constructed via Dynamic String Interpolation' (db-static-raw-string-sql-query). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `pytest -k 012_authenticated_sessions` to verify.
```

### 4. Verification Command
```bash
pytest -k 012_authenticated_sessions
```

---

## Fix #49: SQL Query Constructed via Dynamic String Interpolation
**Rule:** `db-static-raw-string-sql-query` | **Target File:** `backend/migrations/versions/014_resource_tenant_isolation.py` (Line 51) | **Effort:** ~30 mins

### 1. Human Developer Checklist
- [ ] Open `backend/migrations/versions/014_resource_tenant_isolation.py` around line 51.
- [ ] Replace dynamic string formatting in SQL with parameterized bind variables (`:param`).
- [ ] Confirm untrusted input cannot alter SQL syntax or identifiers.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/backend/migrations/versions/014_resource_tenant_isolation.py
+++ b/backend/migrations/versions/014_resource_tenant_isolation.py
@@ -50,1 +50,1 @@
-f"SELECT 1 FROM {table} "
+# Use parameterized queries / SQLAlchemy bindparams instead of string interpolation
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'backend/migrations/versions/014_resource_tenant_isolation.py' around line 51, inspect and resolve 'SQL Query Constructed via Dynamic String Interpolation' (db-static-raw-string-sql-query). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `pytest -k 014_resource_tenant_isolation` to verify.
```

### 4. Verification Command
```bash
pytest -k 014_resource_tenant_isolation
```

---

## Fix #50: SQL Query Constructed via Dynamic String Interpolation
**Rule:** `db-static-raw-string-sql-query` | **Target File:** `backend/migrations/versions/015_universal_evidence_engine.py` (Line 207) | **Effort:** ~30 mins

### 1. Human Developer Checklist
- [ ] Open `backend/migrations/versions/015_universal_evidence_engine.py` around line 207.
- [ ] Replace dynamic string formatting in SQL with parameterized bind variables (`:param`).
- [ ] Confirm untrusted input cannot alter SQL syntax or identifiers.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/backend/migrations/versions/015_universal_evidence_engine.py
+++ b/backend/migrations/versions/015_universal_evidence_engine.py
@@ -206,1 +206,1 @@
-if connection.execute(sa.text(f"SELECT 1 FROM {table} LIMIT 1")).first():
+# Use parameterized queries / SQLAlchemy bindparams instead of string interpolation
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'backend/migrations/versions/015_universal_evidence_engine.py' around line 207, inspect and resolve 'SQL Query Constructed via Dynamic String Interpolation' (db-static-raw-string-sql-query). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `pytest -k 015_universal_evidence_engine` to verify.
```

### 4. Verification Command
```bash
pytest -k 015_universal_evidence_engine
```

---

## Fix #51: SQL Query Constructed via Dynamic String Interpolation
**Rule:** `db-static-raw-string-sql-query` | **Target File:** `backend/migrations/versions/016_repo_intelligence_atlas.py` (Line 118) | **Effort:** ~30 mins

### 1. Human Developer Checklist
- [ ] Open `backend/migrations/versions/016_repo_intelligence_atlas.py` around line 118.
- [ ] Replace dynamic string formatting in SQL with parameterized bind variables (`:param`).
- [ ] Confirm untrusted input cannot alter SQL syntax or identifiers.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/backend/migrations/versions/016_repo_intelligence_atlas.py
+++ b/backend/migrations/versions/016_repo_intelligence_atlas.py
@@ -117,1 +117,1 @@
-if connection.execute(sa.text(f"SELECT 1 FROM {table} LIMIT 1")).first():
+# Use parameterized queries / SQLAlchemy bindparams instead of string interpolation
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'backend/migrations/versions/016_repo_intelligence_atlas.py' around line 118, inspect and resolve 'SQL Query Constructed via Dynamic String Interpolation' (db-static-raw-string-sql-query). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `pytest -k 016_repo_intelligence_atlas` to verify.
```

### 4. Verification Command
```bash
pytest -k 016_repo_intelligence_atlas
```

---

## Fix #52: BOLA / IDOR Vulnerability on Endpoint Parameter '{provider}'
**Rule:** `api-bola-missing-object-level-authz` | **Target File:** `backend/app/api/v1/auth.py` (Line 515) | **Effort:** ~20 mins

### 1. Human Developer Checklist
- [ ] Open `backend/app/api/v1/auth.py` around line 515.
- [ ] Verify central RBAC/tenant ownership check (`authorize_*_access` or `require_org_permission`) runs before reading/mutating the resource.
- [ ] Add a negative cross-tenant authorization test confirming 403/404 for unauthorized callers.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/backend/app/api/v1/auth.py
+++ b/backend/app/api/v1/auth.py
@@ -514,1 +514,1 @@
-GET /{provider}/login (object-id: provider, authz_seen: False)
+# Enforce central tenant/object authorization (require_org_permission / authorize_*_access) before access
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'backend/app/api/v1/auth.py' around line 515, inspect and resolve 'BOLA / IDOR Vulnerability on Endpoint Parameter '{provider}'' (api-bola-missing-object-level-authz). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `pytest -k auth` to verify.
```

### 4. Verification Command
```bash
pytest -k auth
```

---

## Fix #53: BOLA / IDOR Vulnerability on Endpoint Parameter '{provider}'
**Rule:** `api-bola-missing-object-level-authz` | **Target File:** `backend/app/api/v1/auth.py` (Line 547) | **Effort:** ~20 mins

### 1. Human Developer Checklist
- [ ] Open `backend/app/api/v1/auth.py` around line 547.
- [ ] Verify central RBAC/tenant ownership check (`authorize_*_access` or `require_org_permission`) runs before reading/mutating the resource.
- [ ] Add a negative cross-tenant authorization test confirming 403/404 for unauthorized callers.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/backend/app/api/v1/auth.py
+++ b/backend/app/api/v1/auth.py
@@ -546,1 +546,1 @@
-GET /{provider}/callback (object-id: provider, authz_seen: False)
+# Enforce central tenant/object authorization (require_org_permission / authorize_*_access) before access
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'backend/app/api/v1/auth.py' around line 547, inspect and resolve 'BOLA / IDOR Vulnerability on Endpoint Parameter '{provider}'' (api-bola-missing-object-level-authz). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `pytest -k auth` to verify.
```

### 4. Verification Command
```bash
pytest -k auth
```

---

## Fix #54: BOLA / IDOR Vulnerability on Endpoint Parameter '{org_id}'
**Rule:** `api-bola-missing-object-level-authz` | **Target File:** `backend/app/api/v1/authz.py` (Line 92) | **Effort:** ~20 mins

### 1. Human Developer Checklist
- [ ] Open `backend/app/api/v1/authz.py` around line 92.
- [ ] Verify central RBAC/tenant ownership check (`authorize_*_access` or `require_org_permission`) runs before reading/mutating the resource.
- [ ] Add a negative cross-tenant authorization test confirming 403/404 for unauthorized callers.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/backend/app/api/v1/authz.py
+++ b/backend/app/api/v1/authz.py
@@ -91,1 +91,1 @@
-GET /{org_id}/members (object-id: org_id, authz_seen: False)
+# Enforce central tenant/object authorization (require_org_permission / authorize_*_access) before access
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'backend/app/api/v1/authz.py' around line 92, inspect and resolve 'BOLA / IDOR Vulnerability on Endpoint Parameter '{org_id}'' (api-bola-missing-object-level-authz). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `pytest -k authz` to verify.
```

### 4. Verification Command
```bash
pytest -k authz
```

---

## Fix #55: BOLA / IDOR Vulnerability on Endpoint Parameter '{org_id}'
**Rule:** `api-bola-missing-object-level-authz` | **Target File:** `backend/app/api/v1/authz.py` (Line 116) | **Effort:** ~20 mins

### 1. Human Developer Checklist
- [ ] Open `backend/app/api/v1/authz.py` around line 116.
- [ ] Verify central RBAC/tenant ownership check (`authorize_*_access` or `require_org_permission`) runs before reading/mutating the resource.
- [ ] Add a negative cross-tenant authorization test confirming 403/404 for unauthorized callers.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/backend/app/api/v1/authz.py
+++ b/backend/app/api/v1/authz.py
@@ -115,1 +115,1 @@
-POST /{org_id}/members/{user_id}/role (object-id: org_id, authz_seen: False)
+# Enforce central tenant/object authorization (require_org_permission / authorize_*_access) before access
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'backend/app/api/v1/authz.py' around line 116, inspect and resolve 'BOLA / IDOR Vulnerability on Endpoint Parameter '{org_id}'' (api-bola-missing-object-level-authz). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `pytest -k authz` to verify.
```

### 4. Verification Command
```bash
pytest -k authz
```

---

## Fix #56: BOLA / IDOR Vulnerability on Endpoint Parameter '{org_id}'
**Rule:** `api-bola-missing-object-level-authz` | **Target File:** `backend/app/api/v1/authz.py` (Line 148) | **Effort:** ~20 mins

### 1. Human Developer Checklist
- [ ] Open `backend/app/api/v1/authz.py` around line 148.
- [ ] Verify central RBAC/tenant ownership check (`authorize_*_access` or `require_org_permission`) runs before reading/mutating the resource.
- [ ] Add a negative cross-tenant authorization test confirming 403/404 for unauthorized callers.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/backend/app/api/v1/authz.py
+++ b/backend/app/api/v1/authz.py
@@ -147,1 +147,1 @@
-POST /{org_id}/members/{user_id}/revoke (object-id: org_id, authz_seen: False)
+# Enforce central tenant/object authorization (require_org_permission / authorize_*_access) before access
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'backend/app/api/v1/authz.py' around line 148, inspect and resolve 'BOLA / IDOR Vulnerability on Endpoint Parameter '{org_id}'' (api-bola-missing-object-level-authz). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `pytest -k authz` to verify.
```

### 4. Verification Command
```bash
pytest -k authz
```

---

## Fix #57: BOLA / IDOR Vulnerability on Endpoint Parameter '{org_id}'
**Rule:** `api-bola-missing-object-level-authz` | **Target File:** `backend/app/api/v1/authz.py` (Line 172) | **Effort:** ~20 mins

### 1. Human Developer Checklist
- [ ] Open `backend/app/api/v1/authz.py` around line 172.
- [ ] Verify central RBAC/tenant ownership check (`authorize_*_access` or `require_org_permission`) runs before reading/mutating the resource.
- [ ] Add a negative cross-tenant authorization test confirming 403/404 for unauthorized callers.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/backend/app/api/v1/authz.py
+++ b/backend/app/api/v1/authz.py
@@ -171,1 +171,1 @@
-POST /{org_id}/users/{user_id}/sessions/revoke (object-id: org_id, authz_seen: False)
+# Enforce central tenant/object authorization (require_org_permission / authorize_*_access) before access
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'backend/app/api/v1/authz.py' around line 172, inspect and resolve 'BOLA / IDOR Vulnerability on Endpoint Parameter '{org_id}'' (api-bola-missing-object-level-authz). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `pytest -k authz` to verify.
```

### 4. Verification Command
```bash
pytest -k authz
```

---

## Fix #58: BOLA / IDOR Vulnerability on Endpoint Parameter '{org_id}'
**Rule:** `api-bola-missing-object-level-authz` | **Target File:** `backend/app/api/v1/authz.py` (Line 217) | **Effort:** ~20 mins

### 1. Human Developer Checklist
- [ ] Open `backend/app/api/v1/authz.py` around line 217.
- [ ] Verify central RBAC/tenant ownership check (`authorize_*_access` or `require_org_permission`) runs before reading/mutating the resource.
- [ ] Add a negative cross-tenant authorization test confirming 403/404 for unauthorized callers.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/backend/app/api/v1/authz.py
+++ b/backend/app/api/v1/authz.py
@@ -216,1 +216,1 @@
-POST /{org_id}/projects (object-id: org_id, authz_seen: False)
+# Enforce central tenant/object authorization (require_org_permission / authorize_*_access) before access
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'backend/app/api/v1/authz.py' around line 217, inspect and resolve 'BOLA / IDOR Vulnerability on Endpoint Parameter '{org_id}'' (api-bola-missing-object-level-authz). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `pytest -k authz` to verify.
```

### 4. Verification Command
```bash
pytest -k authz
```

---

## Fix #59: BOLA / IDOR Vulnerability on Endpoint Parameter '{org_id}'
**Rule:** `api-bola-missing-object-level-authz` | **Target File:** `backend/app/api/v1/authz.py` (Line 265) | **Effort:** ~20 mins

### 1. Human Developer Checklist
- [ ] Open `backend/app/api/v1/authz.py` around line 265.
- [ ] Verify central RBAC/tenant ownership check (`authorize_*_access` or `require_org_permission`) runs before reading/mutating the resource.
- [ ] Add a negative cross-tenant authorization test confirming 403/404 for unauthorized callers.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/backend/app/api/v1/authz.py
+++ b/backend/app/api/v1/authz.py
@@ -264,1 +264,1 @@
-POST /{org_id}/projects/{project_id}/members/{user_id}/role (object-id: org_id, authz_seen: False)
+# Enforce central tenant/object authorization (require_org_permission / authorize_*_access) before access
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'backend/app/api/v1/authz.py' around line 265, inspect and resolve 'BOLA / IDOR Vulnerability on Endpoint Parameter '{org_id}'' (api-bola-missing-object-level-authz). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `pytest -k authz` to verify.
```

### 4. Verification Command
```bash
pytest -k authz
```

---

## Fix #60: BOLA / IDOR Vulnerability on Endpoint Parameter '{org_id}'
**Rule:** `api-bola-missing-object-level-authz` | **Target File:** `backend/app/api/v1/authz.py` (Line 351) | **Effort:** ~20 mins

### 1. Human Developer Checklist
- [ ] Open `backend/app/api/v1/authz.py` around line 351.
- [ ] Verify central RBAC/tenant ownership check (`authorize_*_access` or `require_org_permission`) runs before reading/mutating the resource.
- [ ] Add a negative cross-tenant authorization test confirming 403/404 for unauthorized callers.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/backend/app/api/v1/authz.py
+++ b/backend/app/api/v1/authz.py
@@ -350,1 +350,1 @@
-GET /{org_id} (object-id: org_id, authz_seen: False)
+# Enforce central tenant/object authorization (require_org_permission / authorize_*_access) before access
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'backend/app/api/v1/authz.py' around line 351, inspect and resolve 'BOLA / IDOR Vulnerability on Endpoint Parameter '{org_id}'' (api-bola-missing-object-level-authz). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `pytest -k authz` to verify.
```

### 4. Verification Command
```bash
pytest -k authz
```

---

## Fix #61: BOLA / IDOR Vulnerability on Endpoint Parameter '{org_id}'
**Rule:** `api-bola-missing-object-level-authz` | **Target File:** `backend/app/api/v1/authz.py` (Line 366) | **Effort:** ~20 mins

### 1. Human Developer Checklist
- [ ] Open `backend/app/api/v1/authz.py` around line 366.
- [ ] Verify central RBAC/tenant ownership check (`authorize_*_access` or `require_org_permission`) runs before reading/mutating the resource.
- [ ] Add a negative cross-tenant authorization test confirming 403/404 for unauthorized callers.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/backend/app/api/v1/authz.py
+++ b/backend/app/api/v1/authz.py
@@ -365,1 +365,1 @@
-GET /{org_id}/projects (object-id: org_id, authz_seen: False)
+# Enforce central tenant/object authorization (require_org_permission / authorize_*_access) before access
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'backend/app/api/v1/authz.py' around line 366, inspect and resolve 'BOLA / IDOR Vulnerability on Endpoint Parameter '{org_id}'' (api-bola-missing-object-level-authz). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `pytest -k authz` to verify.
```

### 4. Verification Command
```bash
pytest -k authz
```

---

## Fix #62: BOLA / IDOR Vulnerability on Endpoint Parameter '{org_id}'
**Rule:** `api-bola-missing-object-level-authz` | **Target File:** `backend/app/api/v1/authz.py` (Line 416) | **Effort:** ~20 mins

### 1. Human Developer Checklist
- [ ] Open `backend/app/api/v1/authz.py` around line 416.
- [ ] Verify central RBAC/tenant ownership check (`authorize_*_access` or `require_org_permission`) runs before reading/mutating the resource.
- [ ] Add a negative cross-tenant authorization test confirming 403/404 for unauthorized callers.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/backend/app/api/v1/authz.py
+++ b/backend/app/api/v1/authz.py
@@ -415,1 +415,1 @@
-GET /{org_id}/projects/{project_id} (object-id: org_id, authz_seen: False)
+# Enforce central tenant/object authorization (require_org_permission / authorize_*_access) before access
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'backend/app/api/v1/authz.py' around line 416, inspect and resolve 'BOLA / IDOR Vulnerability on Endpoint Parameter '{org_id}'' (api-bola-missing-object-level-authz). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `pytest -k authz` to verify.
```

### 4. Verification Command
```bash
pytest -k authz
```

---

## Fix #63: BOLA / IDOR Vulnerability on Endpoint Parameter '{org_id}'
**Rule:** `api-bola-missing-object-level-authz` | **Target File:** `backend/app/api/v1/authz.py` (Line 447) | **Effort:** ~20 mins

### 1. Human Developer Checklist
- [ ] Open `backend/app/api/v1/authz.py` around line 447.
- [ ] Verify central RBAC/tenant ownership check (`authorize_*_access` or `require_org_permission`) runs before reading/mutating the resource.
- [ ] Add a negative cross-tenant authorization test confirming 403/404 for unauthorized callers.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/backend/app/api/v1/authz.py
+++ b/backend/app/api/v1/authz.py
@@ -446,1 +446,1 @@
-GET /{org_id}/projects/{project_id}/members (object-id: org_id, authz_seen: False)
+# Enforce central tenant/object authorization (require_org_permission / authorize_*_access) before access
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'backend/app/api/v1/authz.py' around line 447, inspect and resolve 'BOLA / IDOR Vulnerability on Endpoint Parameter '{org_id}'' (api-bola-missing-object-level-authz). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `pytest -k authz` to verify.
```

### 4. Verification Command
```bash
pytest -k authz
```

---

## Fix #64: BOLA / IDOR Vulnerability on Endpoint Parameter '{org_id}'
**Rule:** `api-bola-missing-object-level-authz` | **Target File:** `backend/app/api/v1/authz.py` (Line 479) | **Effort:** ~20 mins

### 1. Human Developer Checklist
- [ ] Open `backend/app/api/v1/authz.py` around line 479.
- [ ] Verify central RBAC/tenant ownership check (`authorize_*_access` or `require_org_permission`) runs before reading/mutating the resource.
- [ ] Add a negative cross-tenant authorization test confirming 403/404 for unauthorized callers.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/backend/app/api/v1/authz.py
+++ b/backend/app/api/v1/authz.py
@@ -478,1 +478,1 @@
-GET /{org_id}/dashboard (object-id: org_id, authz_seen: False)
+# Enforce central tenant/object authorization (require_org_permission / authorize_*_access) before access
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'backend/app/api/v1/authz.py' around line 479, inspect and resolve 'BOLA / IDOR Vulnerability on Endpoint Parameter '{org_id}'' (api-bola-missing-object-level-authz). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `pytest -k authz` to verify.
```

### 4. Verification Command
```bash
pytest -k authz
```

---

## Fix #65: BOLA / IDOR Vulnerability on Endpoint Parameter '{org_id}'
**Rule:** `api-bola-missing-object-level-authz` | **Target File:** `backend/app/api/v1/authz.py` (Line 495) | **Effort:** ~20 mins

### 1. Human Developer Checklist
- [ ] Open `backend/app/api/v1/authz.py` around line 495.
- [ ] Verify central RBAC/tenant ownership check (`authorize_*_access` or `require_org_permission`) runs before reading/mutating the resource.
- [ ] Add a negative cross-tenant authorization test confirming 403/404 for unauthorized callers.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/backend/app/api/v1/authz.py
+++ b/backend/app/api/v1/authz.py
@@ -494,1 +494,1 @@
-GET /{org_id}/audit-logs (object-id: org_id, authz_seen: False)
+# Enforce central tenant/object authorization (require_org_permission / authorize_*_access) before access
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'backend/app/api/v1/authz.py' around line 495, inspect and resolve 'BOLA / IDOR Vulnerability on Endpoint Parameter '{org_id}'' (api-bola-missing-object-level-authz). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `pytest -k authz` to verify.
```

### 4. Verification Command
```bash
pytest -k authz
```

---

## Fix #66: Direct User Input Concatenation into LLM Prompt
**Rule:** `llm-prompt-injection-concatenation` | **Target File:** `backend/app/remediation/pipeline.py` (Line 1) | **Effort:** ~30 mins

### 1. Human Developer Checklist
- [ ] Open `backend/app/remediation/pipeline.py` around line 1.
- [ ] Separate system instructions from untrusted repository/user text using explicit delimiters.
- [ ] Validate structured LLM outputs with Pydantic and reject unexpected tool/scope requests.
- [ ] Execute the verification command to confirm the vulnerability is resolved without regressions.

### 2. Suggested Patch (Unified Diff)
```diff
--- a/backend/app/remediation/pipeline.py
+++ b/backend/app/remediation/pipeline.py
@@ -1,1 +1,1 @@
-f"Unvalidated filesystem path concatenation in {file_path}
+# Wrap untrusted content in explicit XML/fence delimiters and validate model output with Pydantic
```

### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)
```text
You are a senior security engineer. In repository file 'backend/app/remediation/pipeline.py' around line 1, inspect and resolve 'Direct User Input Concatenation into LLM Prompt' (llm-prompt-injection-concatenation). First verify whether this is a true positive or an intentional pattern/test fixture; if actionable, apply a minimal, regression-free fix and run `pytest -k pipeline` to verify.
```

### 4. Verification Command
```bash
pytest -k pipeline
```

---