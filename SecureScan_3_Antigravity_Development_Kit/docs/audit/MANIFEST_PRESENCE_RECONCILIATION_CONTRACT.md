# Manifest Presence and Dependency Reconciliation Contract (Phase 01.19)

**Status:** Implemented in `tmp/phase01-blocker-fixes` (`codex/phase01-blocker-fixes`), pending independent closure.  
**Governing Revision Markers:** `input_validation = "npm-input-validation-v2"` AND `scope_validation = "npm-scope-reconciliation-v2"`

---

## 1. Separated Concepts (TASK 04)

`backend/app/services/sbom.py` and `backend/app/services/assessment_outcome.py` strictly separate:
1. **Manifest physically exists & decoded (`has_manifest`):** `package.json` is present on disk, is not a symlink, is within `16 MiB`, and decodes cleanly with unique JSON object keys and valid declaration map types.
2. **Manifest declaration sections vs. nonempty declarations:** When `has_manifest=True`, `_reconcile_root_declarations` reconciles `manifest` against `lock_root` across `dependencies`, `devDependencies`, and `optionalDependencies` **even when `manifest` is `{}` or declares empty maps**. Empty manifest + nonempty `lock_root` (or undeclared `node_modules/` slots) fails closed as `LOCKFILE_CONTRADICTORY`.
3. **Absent `package.json` (lockfile-only):** `package-lock.json` may be parsed for informational components (`input_validation = "npm-input-validation-v2"`, `identity_validation = "npm-lock-identity-v1"`), **without** emitting `scope_validation`. `dependency_evidence_complete()` rejects lockfile-only inputs for mandatory SBOM coverage, CycloneDX/SPDX report `eligible_for_current_assurance: false`, and `app.cli.ci_gate` exits `1`.
4. **Standalone empty `package.json` (`{}` without `package-lock.json`):** Preserved as `EMPTY_MANIFEST_VALID` (`scope_validation = "npm-scope-reconciliation-v2"`, `0` components) for genuinely empty projects.

---

## 2. Manifest Evidence Decision Matrix (TASK 05)

| # | Case | Parser Status (`kind`) | Informational Components | Scope Verified | Emitted Markers | Mandatory SBOM Coverage | CycloneDX / SPDX Eligible | Standalone CI |
|---|---|---|---|---|---|---|---|---|
| 1 | Valid manifest + matching lockfile | `COMPLETED` (`LOCKFILE_VALID`) | Yes | Yes | `v2` input + `v2` scope + digest | `COMPLETED` | `true` | Exit `0` |
| 2 | `{}` manifest + empty lockfile (`{"": {}}`) | `COMPLETED` (`LOCKFILE_VALID`) | 0 components | Yes (empty) | `v2` input + `v2` scope + digest | `COMPLETED` | `true` | Exit `0` |
| 3 | Empty dependency maps + empty lockfile | `COMPLETED` (`LOCKFILE_VALID`) | 0 components | Yes (empty) | `v2` input + `v2` scope + digest | `COMPLETED` | `true` | Exit `0` |
| 4 | `{}` manifest + nonempty lockfile root | `NOT_VERIFIED` (`LOCKFILE_CONTRADICTORY`) | Scopes cleared (`None`) | No | None | `NOT_VERIFIED` | `false` | Exit `1` |
| 5 | Empty dependency maps + nonempty lockfile root | `NOT_VERIFIED` (`LOCKFILE_CONTRADICTORY`) | Scopes cleared (`None`) | No | None | `NOT_VERIFIED` | `false` | Exit `1` |
| 6 | Nonempty manifest + missing lockfile root decl | `NOT_VERIFIED` (`LOCKFILE_INCOMPLETE`) | Scopes cleared (`None`) | No | None | `NOT_VERIFIED` | `false` | Exit `1` |
| 7 | Nonempty manifest + extra lockfile root decl | `NOT_VERIFIED` (`LOCKFILE_CONTRADICTORY`) | Scopes cleared (`None`) | No | None | `NOT_VERIFIED` | `false` | Exit `1` |
| 8 | Required vs. optional root contradiction | `NOT_VERIFIED` (`LOCKFILE_CONTRADICTORY`) | Scopes cleared (`None`) | No | None | `NOT_VERIFIED` | `false` | Exit `1` |
| 9 | Required vs. dev root contradiction | `NOT_VERIFIED` (`LOCKFILE_CONTRADICTORY`) | Scopes cleared (`None`) | No | None | `NOT_VERIFIED` | `false` | Exit `1` |
| 10 | Absent manifest + nonempty lockfile | `COMPLETED` (`LOCKFILE_VALID`) | Yes (informational) | No manifest reconciliation | `v2` input + digest (**no** `scope_validation`) | `NOT_VERIFIED` | `false` | Exit `1` |
| 11 | Absent manifest + empty lockfile | `COMPLETED` (`LOCKFILE_VALID`) | 0 components | No manifest reconciliation | `v2` input + digest (**no** `scope_validation`) | `NOT_VERIFIED` | `false` | Exit `1` |
| 12 | Malformed manifest + valid lockfile | `FAILED` (`MALFORMED_INPUT`) | Scopes cleared (`None`) | No | None | `FAILED` | `false` | Exit `1` |
| 13 | Valid nonempty manifest without lockfile | `NOT_VERIFIED` (`MISSING_LOCKFILE`) | 0 components | No | None | `NOT_VERIFIED` | `false` | Exit `1` |
| 14 | Valid `{}` manifest without lockfile | `COMPLETED` (`EMPTY_MANIFEST_VALID`) | 0 components | Yes (empty) | `v2` input + `v2` scope + digest | `COMPLETED` | `true` | Exit `0` |
| 15 | Duplicate JSON fields | `FAILED` (`MALFORMED_INPUT`) | Scopes cleared (`None`) | No | None | `FAILED` | `false` | Exit `1` |
| 16 | Invalid declaration section types | `FAILED` (`MALFORMED_INPUT`) | Scopes cleared (`None`) | No | None | `FAILED` | `false` | Exit `1` |
| 17 | Workspaces / aliases / `peerDependencies` | `NOT_VERIFIED` (`UNSUPPORTED_*` / `LOCKFILE_CONTRADICTORY`) | Scopes cleared (`None`) | No | None | `NOT_VERIFIED` | `false` | Exit `1` |
| 18 | Valid scoped (`@scope/pkg`) & nested packages | `COMPLETED` (`LOCKFILE_VALID`) | Yes | Yes | `v2` input + `v2` scope + digest | `COMPLETED` | `true` | Exit `0` |
