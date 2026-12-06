# Dependency Scope Reconciliation Contract (Phase 01.17)

**Status:** Superseded by Phase 01.19 (`npm-scope-reconciliation-v2`) in `tmp/phase01-blocker-fixes` (`codex/phase01-blocker-fixes`). See [Manifest Presence Reconciliation Contract](MANIFEST_PRESENCE_RECONCILIATION_CONTRACT.md).  
**Governing Revision Markers:** `input_validation = "npm-input-validation-v2"` AND `scope_validation = "npm-scope-reconciliation-v2"`

---

## 1. Evidence Sources and Precedence

For supported npm v2/v3 inventories (`package.json` + `package-lock.json`), dependency scope is reconciled across three distinct sources:

1. **Root Manifest (`package.json`)**: Authoritative declared intent for `dependencies`, `devDependencies`, and `optionalDependencies`.
2. **Lockfile Root (`package-lock.json` `packages[""]`)**: Lockfile snapshot of root declarations.
3. **Lockfile Installed Slots (`package-lock.json` `packages["node_modules/..."]`)**: Resolved package version, placement depth, `dev`, `optional`, and `devOptional` flags, plus transitive `dependencies` and `optionalDependencies`.

## 2. Authoritative Reconciliation Rules

### 2.1 Unsupported Constructs (Fail Closed)
- Any non-empty `peerDependencies` or `peerDependenciesMeta` in root `package.json`, `packages[""]`, or lock slots yields `UNSUPPORTED_REQUIREMENT` (`NOT_VERIFIED`).
- `workspaces` in `package.json` yields `UNSUPPORTED_WORKSPACE` (`NOT_VERIFIED`).
- Symlinked inputs, `link: true` entries, non-registry requirement specs, and aliases (`explicit_name != slot_name`) fail closed (`NOT_VERIFIED` or `FAILED`).

### 2.2 Root Declaration Parity (`_reconcile_root_declarations`)
- When `package.json` declares any dependency section (`dependencies`, `devDependencies`, `optionalDependencies`), `package-lock.json` `packages[""]` MUST match `package.json` identically across all three sections:
  - Missing from all lock root sections → `LOCKFILE_INCOMPLETE` (`NOT_VERIFIED`).
  - Moved to a different section (e.g., `dependencies` in `package.json` vs `optionalDependencies` or `devDependencies` in `packages[""]`), spec mismatch, or unexpected extra root declaration → `LOCKFILE_CONTRADICTORY` (`NOT_VERIFIED`).
- When `package.json` is absent or empty (`{}`), `packages[""]` serves as the sole root declaration (preserving existing lockfile-only and empty-manifest compatibility).

### 2.3 Legitimate npm Precedence vs Contradictions (`_reconcile_root_slots`)
Within a reconciled root declaration:
- **`optionalDependencies` precedence:** If a package appears in both `dependencies` and `optionalDependencies` in BOTH `package.json` and `packages[""]`, npm `optionalDependencies` precedence applies → effective scope is `optional`. The lock slot must not have `dev: true` without `optional`/`devOptional` (unless also in `devDependencies`).
- **`dependencies` + `devDependencies` shared:** If a package appears in both `dependencies` and `devDependencies`, effective scope is `prod`. Lock-slot `dev: true` is tolerated and reconciled to `prod`, whereas `optional: true` or `devOptional: true` is `LOCKFILE_CONTRADICTORY`.
- **`dependencies` only (`prod`):** Lock slot MUST NOT have `optional: true`, `devOptional: true`, or `dev: true` (`LOCKFILE_CONTRADICTORY`).
- **`devDependencies` only (`dev`):** Lock slot MUST have `dev: true` and MUST NOT have `optional: true` or `devOptional: true` (`LOCKFILE_CONTRADICTORY`).

### 2.4 Transitive Scope Propagation (`_required_slots`)
- Starting from confirmed root `prod` packages (`dependencies - optionalDependencies`), transitive `dependencies` (excluding each package's own `optionalDependencies`) propagate `prod` scope to their resolved (local or hoisted) lock slots.

### 2.5 Fail-Closed Scope Clearing & Revision Stamping
- Whenever reconciliation returns any status other than `LOCKFILE_VALID`, `_clear_scopes` sets all component `scope` fields to `None` (`unknown` in exports), `inspect_dependency_inventory` sets `status = "NOT_VERIFIED"` (or `"FAILED"`), and **omits** `component_inventory_sha256`, `input_validation`, and `scope_validation`.
- `assessment_outcome.dependency_evidence_complete()` requires **both** `input_validation == "npm-input-validation-v2"` AND `scope_validation == "npm-scope-reconciliation-v1"` on `package.json` and `package-lock.json`, invalidating prior v2-only npm evidence for current mandatory coverage without modifying historical records.
