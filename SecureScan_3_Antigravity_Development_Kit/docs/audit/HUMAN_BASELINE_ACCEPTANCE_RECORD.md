# Human Baseline Acceptance Record (Phase 01)

**Approval Status:** `APPROVED` (`ACCEPTED_WITH_CONTROLLED_DEFERRALS`, restricted development continuation only; `2026-12-06T13:23:20+05:30`)  
**Git Preservation Status:** `COMPLETED_WITH_EXPLICIT_WHITESPACE_EXCEPTION` (local commit `9e0989bde418e4577536e1b9b7ca2e88643595d7` on `codex/phase01-blocker-fixes`; staging index empty; working tree clean)  
**Whitespace Exception Disposition:** `ACCEPTED_WITH_EXPLICIT_WHITESPACE_EXCEPTION` (`2026-12-06T13:54:44+05:30`)  
**Phase 01.20 Independent Verification Recommendation:** `PASS_WITH_CONTROLLED_DEFERRALS_RECOMMENDED`  
**Acceptance Scope:** Restricted-development baseline stabilization for Phase 02 foundation continuation only — **NOT** production deployment, **NOT** external assessment enablement, and **NOT** production security certification.

---

## 1. Frozen Candidate Identification

- **Worktree:** `C:/Users/Vivan/OneDrive/Documents/PROJECTS/SecureScan/tmp/phase01-blocker-fixes`
- **Branch:** `codex/phase01-blocker-fixes`
- **Base HEAD:** `a5b56e632c76540a379eca288a2211658e7553f3`
- **Manifest File:** [PHASE_01_19_BASELINE_CANDIDATE_MANIFEST.md](PHASE_01_19_BASELINE_CANDIDATE_MANIFEST.md)
- **Approved Path Count:** `125` paths (`102` tracked modifications, `23` untracked additions; includes `backend/requirements.windows.lock`)
- **Git Staging Index:** Empty
- **Migration Head:** `009_sbom_component_scope`
- **Aggregate SHA-256:** `c285e819fb0330f75dcf46c53eebca82831461d9ec12c3c39ba1b492ce9292a9`

---

## 2. Independent Verification & Regression Summary

- **Phase 01.18 Blockers:** Closed (Cases A, B, and C fail closed / withhold mandatory coverage; `pip check` exits `0` with `greenlet==3.1.1` and `145/145` packages matching `backend/requirements.windows.lock`).
- **Independent Probes & Targeted Suite:** `180 passed, 5 warnings in 217.94s` (exit `0`), including CycloneDX 1.6 & SPDX 2.3 schema validation and fresh-process `app.cli.ci_gate`.
- **Full Safe Backend Suite:** Run A: `338 passed, 22 skipped, 5 warnings in 210.39s` (exit `0`); Run B: `338 passed, 22 skipped, 5 warnings in 164.54s` (exit `0`), with identical `360`-case inventories and `22` preserved controlled deferrals (`15` classification B Phase 03 isolation-dependent + `7` classification C future runtime/API engines).
- **Static, CLI & Frontend Hygiene:** Cold CLI `--help` exit `0`, `git diff --check` exit `0`, 210 `.py` files AST-checked (`0` errors), `tsc --noEmit` exit `0`, React render exit `0`, Vite production build (`1,641` modules, exit `0`).
- **Carried-Forward Infrastructure:** Disposable PostgreSQL 16 (`test_migrations.py` `4 passed`, `test_nonempty_writer_transaction_and_ownership` `1 passed`) and Redis/RQ (`phase015_rq_smoke.py` exit `0`) on unchanged files.

---

## 3. Architectural Invariant Dispositions

- **INV-01:** `SUPPORTED` (unavailable execution denied before acquisition, parsing, or analysis).
- **INV-02:** `SUPPORTED` (`npm-input-validation-v2` + `npm-scope-reconciliation-v2` + canonical inventory digest parity).
- **INV-03:** `SUPPORTED` (historical records accessible, original artifact bytes unchanged, prior `npm-scope-reconciliation-v1` / v2-only / absent-manifest records ineligible).
- **FR-04 / FR-05:** `SUPPORTED` (SQLite/PostgreSQL migration atomicity, safe downgrade, foreign keys, evidence indexes, and control-plane vs. assessment readiness separation).

---

## 4. Complete Controlled-Deferral Amendment

*(Verbatim operative text from [BASELINE_ACCEPTANCE_AMENDMENT_PROPOSAL.md](BASELINE_ACCEPTANCE_AMENDMENT_PROPOSAL.md):)*

**Proposed Amendment Text Submitted for Human Approval:**
1. Amend the Phase 01 restricted-development gate to accept candidate `c285e819fb0330f75dcf46c53eebca82831461d9ec12c3c39ba1b492ce9292a9` for Phase 02 foundation work only, without authorizing assessment execution, repository upload, live provider writes, or production release.
2. Maintain unavailable execution denial before source acquisition, archive processing, transport, and parsing across all routes, worker entry points, and direct services, retaining the 22 deferred positive-path acceptance tests (`15` Phase 03 isolation-dependent, `7` future runtime/API engines).
3. Enforce `npm-input-validation-v2` and `npm-scope-reconciliation-v2` with canonical inventory digest parity for current npm SBOM assurance, keeping prior `npm-scope-reconciliation-v1` / v2-only / absent-manifest records inspectable and ineligible.
4. Preserve all nine downstream phase obligations (Phases `02`, `03`, `04`, `06`, `08`, `09`, `13`, `14`, `17`) and original production release criteria in [FINAL_CONTROLLED_DEFERRALS.md](FINAL_CONTROLLED_DEFERRALS.md).

### Nine Downstream Phase Obligations & 22 Deferred Tests

- **Phase 02 (identity/platform):** Organization identity, OIDC, centralized revocation, tenant/project isolation, RBAC.
- **Phase 03 (execution/platform):** Verified isolated ingestion/workers, capability leases, egress/resource restrictions, cancellation, and `15` classification B isolation-dependent positive tests.
- **Phase 04 (evidence/platform):** Universal Evidence Engine, durable evidence linkage, integrity, versioning, retention, and export governance.
- **Phase 06 (AI/platform):** Full AI gateway and 24 specialist AI agents.
- **Phase 08 (security engines):** External scanner integration, live OSV, dynamic engines, and `7` classification C future runtime/API positive tests (shared with Phase 09/14).
- **Phase 09 (runtime/API/database):** Scoped runtime DB/API connectors and permission boundaries.
- **Phase 13 (remediation/integrations):** Verified patch/rollback flow and authorized GitHub provider writes.
- **Phase 14 (continuous assessment):** Scoped scheduled execution, deduplication, backoff, notifications.
- **Phase 17 (production/security operations):** Production isolation, licensing, distribution checks, deployment egress validation, recovery rehearsal.

---

## 5. Remaining Limitations

- Static assessment execution, repository uploads, dynamic assessment execution, runtime database assessment, and live GitHub provider writes remain enforceably disabled.
- Live external OSV, full browser end-to-end tests, and unsupported package ecosystems remain outside Phase 01 scope.
- `greenlet-3.1.1-cp311-cp311-win_amd64.whl` `.whl` SHA-256 (`48ca08c771c268a768087b408658e216133aecd835c0ded47ce955381105ba39`) is carried forward from Phase 01.19 PyPI JSON provenance; installed `.dist-info/WHEEL` metadata (`cp311-cp311-win_amd64`) and `pip check` exit `0` were freshly verified.

---

## 6. Human Approval Fields (To Be Completed by Human Reviewer)

- **Baseline & Controlled-Deferral Amendment Decision:** `[x] APPROVED  [ ] REJECTED`
- **Approved Candidate SHA-256:** `c285e819fb0330f75dcf46c53eebca82831461d9ec12c3c39ba1b492ce9292a9`
- **Human Approver Name / Role:** `User (chat authorization message; formal name/role not provided)`
- **Approval Date (ISO-8601):** `2026-12-06T13:23:20+05:30`
- **Notes / Conditions:** `Authorizes restricted development continuation only (all 4 amendment clauses, 9 downstream obligations, 22 deferred tests). Does not authorize production deployment, external assessment execution, repository upload, live provider writes, or production security certification.`

---

## 7. Separate Git Staging & Local Commit Authorization

- **Authorize Allowlisted Staging & Local Commit on `codex/phase01-blocker-fixes`:** `[x] AUTHORIZED  [ ] HELD`
- **Authorizer Name / Date:** `User (chat authorization message) / 2026-12-06T13:23:20+05:30`
- **Resulting Local Commit SHA (record after execution):** `9e0989bde418e4577536e1b9b7ca2e88643595d7` (parent `a5b56e632c76540a379eca288a2211658e7553f3`, `125` files committed, all blobs verified against `c285e819fb0330f75dcf46c53eebca82831461d9ec12c3c39ba1b492ce9292a9`)
- **Explicit Human Whitespace Exception (`2026-12-06T13:54:44+05:30`):** Narrowly scoped exception authorized by user (`Option 1`) for `git diff --cached --check` (exit `2`) on exactly two warnings — `backend/app/core/domain_enums.py:78: new blank line at EOF.` and `backend/tests/run_baseline_review.py:189: new blank line at EOF.` — to preserve exact independently reviewed source bytes. Every other verification requirement remained mandatory and passed.

*(Run from `C:/Users/Vivan/OneDrive/Documents/PROJECTS/SecureScan/tmp/phase01-blocker-fixes` ONLY after explicit human authorization above, using the `verify-approved-baseline.py` script in [PHASE_02_HANDOFF.md](../PHASE_02_HANDOFF.md):)*

```powershell
$env:SECURESCAN_APPROVED_MANIFEST = 'C:/Users/Vivan/OneDrive/Documents/PROJECTS/SecureScan/SecureScan_3_Antigravity_Development_Kit/docs/audit/PHASE_01_19_BASELINE_CANDIDATE_MANIFEST.md'
$env:SECURESCAN_APPROVED_DIGEST   = 'c285e819fb0330f75dcf46c53eebca82831461d9ec12c3c39ba1b492ce9292a9'
$env:GIT_LITERAL_PATHSPECS = '1'
$pathspec = Join-Path (Get-Location) '.venv/approved-baseline-paths.nul'
$verifier = '.venv/verify-approved-baseline.py'
$manifest = $env:SECURESCAN_APPROVED_MANIFEST
$digest   = $env:SECURESCAN_APPROVED_DIGEST

.venv/Scripts/python.exe $verifier prepare $manifest $digest $pathspec
if ($LASTEXITCODE -ne 0) { throw 'Baseline manifest verification failed' }
git add "--pathspec-from-file=$pathspec" --pathspec-file-nul
if ($LASTEXITCODE -ne 0) { throw 'Staging failed' }
git diff --cached --no-renames --name-status
if ($LASTEXITCODE -ne 0) { throw 'Staged name/status inspection failed' }
git diff --cached --check
if ($LASTEXITCODE -ne 0) { throw 'Staged whitespace check failed' }
.venv/Scripts/python.exe $verifier verify $manifest $digest $pathspec
if ($LASTEXITCODE -ne 0) { throw 'Staged content verification failed' }

# After inspecting the staged diff and confirming commit authorization:
.venv/Scripts/python.exe $verifier verify $manifest $digest $pathspec
if ($LASTEXITCODE -ne 0) { throw 'Final staged content verification failed' }
git commit -m 'Preserve reviewed SecureScan Phase 01 baseline'
if ($LASTEXITCODE -ne 0) { throw 'Baseline commit failed' }
git rev-parse --verify HEAD
```
