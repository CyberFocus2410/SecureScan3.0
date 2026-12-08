# Phase 01.20 Final Independent Baseline Verification and Closure

**Recommendation:** `PASS_WITH_CONTROLLED_DEFERRALS_RECOMMENDED`  
**Reviewed Candidate:** `C:/Users/Vivan/OneDrive/Documents/PROJECTS/SecureScan/tmp/phase01-blocker-fixes` (`codex/phase01-blocker-fixes`), base HEAD `a5b56e632c76540a379eca288a2211658e7553f3`, 125 paths (`102 M`, `23 A (untracked)`), empty staging index, aggregate SHA-256 `c285e819fb0330f75dcf46c53eebca82831461d9ec12c3c39ba1b492ce9292a9`, Alembic head `009_sbom_component_scope`.

---

## 1. Executive Decision

Independent verification confirms that **both Phase 01.18 blockers are closed**:
1. **Manifest-Presence & Scope Reconciliation (`npm-scope-reconciliation-v2`):**
   - Present `package.json` `{}` or empty dependency maps with nonempty `package-lock.json` root declarations now fail closed (`NOT_VERIFIED`, `LOCKFILE_CONTRADICTORY`, scopes cleared to `None`, `eligible_for_current_assurance: false`, `ci_gate` exit `1`).
   - Absent `package.json` (lockfile-only) may return informational components, withholds `scope_validation`, fails mandatory SBOM coverage (`NOT_VERIFIED`), reports `eligible_for_current_assurance: false`, and exits `1` in `ci_gate`.
   - Valid positive controls (standalone `{}` manifest, `{}` + empty lockfile, and matching nonempty `prod`/`dev`/`optional` manifests) pass and validate against official CycloneDX 1.6 and SPDX 2.3 schemas.
   - Prior `npm-scope-reconciliation-v1` and v2-only npm records remain ineligible for current assurance while historical records and original artifact bytes remain preserved.
2. **Python Dependency Environment:**
   - `.venv/Scripts/python.exe -m pip check` exited `0` (`No broken requirements found.`), with `greenlet==3.1.1` and `SQLAlchemy==2.0.36` matching `backend/requirements.windows.lock` (`145/145` locked packages, `0` missing, `0` mismatches).

All architectural invariants (`INV-01`, `INV-02`, `INV-03`, `FR-04`, `FR-05`) are supported for the restricted-development baseline. All 22 controlled deferrals (`15` Phase 03 isolation-dependent + `7` future runtime/API engines) and 9 downstream phase obligations remain preserved.

---

## 2. Explicit Human Approval Required Before Phase 02

1. **Baseline & Controlled-Deferral Amendment Approval:** Explicit human approval of candidate SHA-256 `c285e819fb0330f75dcf46c53eebca82831461d9ec12c3c39ba1b492ce9292a9` and the controlled-deferral amendment text in [BASELINE_ACCEPTANCE_AMENDMENT_PROPOSAL.md](../audit/BASELINE_ACCEPTANCE_AMENDMENT_PROPOSAL.md).
2. **Git Preservation Authorization:** Separate explicit authorization to execute the allowlisted staging and local commit procedure in [PHASE_02_HANDOFF.md](../PHASE_02_HANDOFF.md) (including `backend/requirements.windows.lock`), keeping `.venv`, scratch databases, and unrelated files excluded.

Phase 02 (`platform foundation`: identity, OIDC, RBAC, tenant/project isolation, revocation) **may begin only after** explicit human approval and completion of the local Git preservation step.

Detailed verification evidence: [PHASE_01_20_CLOSURE_EVIDENCE.md](../audit/PHASE_01_20_CLOSURE_EVIDENCE.md) | [PHASE_01_20_ENVIRONMENT_VERIFICATION.md](../audit/PHASE_01_20_ENVIRONMENT_VERIFICATION.md).
