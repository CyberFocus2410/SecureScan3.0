# Phase 01.16 independent verification evidence

## Candidate and source review

Independently confirmed 125 exact file hashes and Git statuses, with 102 tracked changes and 23 untracked paths. Seven previous paths changed and three were added relative to the Phase 01.14 review. The index was empty. Worktree `tmp/phase01-blocker-fixes`, branch `codex/phase01-blocker-fixes`, HEAD `a5b56e632c76540a379eca288a2211658e7553f3`, aggregate `c4d0d5b4abc976c568efc2648facf61f0b66bde255071e3aa31ebb279a0dfa56` and verified Alembic head `009_sbom_component_scope`. [Candidate manifest](PHASE_01_15_BASELINE_CANDIDATE_MANIFEST.md)

The exact source diff aligns the canonical field snapshot with the writer, both authenticated exporters and the authoritative coverage evaluator. The digest compares a sorted multiset of identity, version, ecosystem, PURL, declared license, direct placement, scope and depth. It excludes mutable vulnerability-count enrichment, which is still persisted and exported. Audit scoping comes from the query and ownership key. Digest agreement supports internal evidence reconciliation and does not establish registry authenticity or protect against a rewrite of both the data and expected digest. Existing raw input validation, coverage scope and other required evidence are still required.

## Executed results

- The final targeted run passed **141 cases** in 181.07 seconds, exit 0. The unchanged supplemental, duplicate-input, package identity and Phase 01.8 signoff probes passed **6, 2, 2 and 4 cases**, respectively. The seven tracked semantic round-trip cases passed. The original six-case probe matched SHA-256 `2a13ad59e63f6593c14a5f405d72d81e837aacf08d458a521bc7db69220f0f83`.
- Both fresh full runs collected **332 cases**, with **310 passed, 22 blocked and zero failed**, exit 0 in 198.55 and 201.43 seconds. The complete per-case inventories and exclusion reasons were identical and matched Phase 01.15. The 22 blocked tests remain 15 isolation cases and seven later runtime-engine cases.
- Four migration tests passed, exit 0 in 14.21 seconds, against SQLite and PostgreSQL with real PostgreSQL test databases enabled. Fresh migrations and upgrade from 008 preserved legacy rows, vulnerability counts, ownership, foreign keys and indexes. A safe downgrade for unknown scope and re-upgrade succeeded. A downgrade with known scope failed atomically and retained schema, data and revision. The separate rollback and writer test passed in 7.31 seconds. A real PostgreSQL writer check reloaded production, development, optional and unknown scope and depth. The disposable PostgreSQL service was removed.
- The new supplemental fixture ran **11 cases**, with **10 passed and one failed**, exit 1 in 41.28 seconds. Replacing a row with a duplicate identity or changing version, scope, depth, PURL, ecosystem, direct flag or license at equal count made both exports ineligible and made cold CI exit 1. Moving a row to another audit also failed closed. A consistent required manifest and lock remained eligible. The fixture is `.venv/phase0116_independent.py`, SHA-256 `731ac7eedf3b28afb60aa2573cdc3b9e05eda4e2abe81ce6039823fceaac3ea5`.
- The targeted run used the local official CycloneDX 1.6 and SPDX 2.3 schemas. Their main hashes were `1ebcb88a2c845ecb6ff7bee7aeabdff9422cb0347f3d6875b241bd444b7e098f` and `239208b7ac287b3cf5d9a9af23f9d69863971102a5e1587a27a398b43490b89b`. The supplemental tests also validated both regenerated outputs. [Official local schema provenance](PHASE_01_10_CLOSURE_EVIDENCE.md)
- Fresh tracked tests covered strict decoding, original artifact bytes, legacy unknown scope, readiness, historical DPDP, cold CLI, scanner linkage, quota and cross-session protection, and execution refusal. Real Redis/RQ refusal and control-plane readiness with actual Redis are carried forward from Phase 01.15 on unchanged worker, queue and health paths. The archived Phase 01.6 classification A result remains 11 passed and one failed. No original acceptance slots were removed.

## Blocker: conflicting root declarations become verified optional scope

The synthetic manifest declares `alpha@1.0.0` in `dependencies`. The npm v3 lockfile root declares `alpha@1.0.0` in `optionalDependencies`; a matching installed slot supplies the version. An unchanged `beta` dependency serves as a control. The parser accepts both declarations because their version requirements agree. In `backend/app/services/sbom.py:111-119`, the required-name union subtracts optional names across both documents. The optional-name union at lines 171-175 marks the component optional before the result is accepted at line 176. Neither input proves a valid scope override in the other.

The actual parser reported `COMPLETED`. After the real writer persisted the component, SBOM coverage was `COMPLETED`, the fresh CLI exited 0, and the regenerated CycloneDX enum and SPDX canonical scope both reported `optional`. The regenerated artifacts used the same eligible coverage result. The conflicting case alone failed the repeat probe in 11.60 seconds. This is an enabled parser-to-export and CLI evidence defect under INV-02 and FR-03. It does not show a failure of the field digest comparison or of migration 009.

Compare effective root scope by resolved installation across the manifest and the lock root before marking an inventory complete. Apply optional overrides only within the declaration that establishes them. Contradictory root scope must yield unverified evidence or a documented authoritative decision that preserves the explicit required declaration. Include positive controls for consistent required and optional inputs and a negative test through writer, both exports and cold CI. Invalidate evidence from the incorrect reconciliation rule where scope cannot be revalidated.

## Commands

From the worktree using the established interpreter and local schemas:

```powershell
$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD='1'
$env:PYTHONDONTWRITEBYTECODE='1'
$env:SECURESCAN_PHASE019_SCHEMA_DIR=(Resolve-Path .venv).Path
.venv/Scripts/python.exe backend/tests/run_baseline_review.py .venv/phase0116_targeted.json -q --tb=short -p no:cacheprovider .venv/phase0114_independent.py .venv/phase0112_duplicate_identity.py .venv/phase0110_dependency_identity.py .venv/phase018_signoff_probes.py backend/tests/integration/test_sbom_semantic_roundtrip.py backend/tests/integration/test_phase019_closure.py backend/tests/integration/test_phase017_invariants.py backend/tests/integration/test_phase018_evidence_references.py backend/tests/integration/test_targets_api.py backend/tests/security/test_security_audit_playbook.py::test_rate_limiting_enforcement_returns_429
.venv/Scripts/python.exe backend/tests/run_baseline_review.py .venv/phase0116_full_a.json -q --tb=short -p no:cacheprovider backend/tests
.venv/Scripts/python.exe backend/tests/run_baseline_review.py .venv/phase0116_full_b.json -q --tb=short -p no:cacheprovider backend/tests
.venv/Scripts/python.exe backend/tests/run_baseline_review.py .venv/phase0116_independent.json -q --tb=short -p no:cacheprovider .venv/phase0116_independent.py
```

Fresh real database checks used cached `postgres:16-alpine` on loopback port 49875 and isolated databases `phase0116` and `phase0116_scope`. The other test data was disposable SQLite.

```powershell
$env:SECURESCAN_PHASE015_DISPOSABLE_POSTGRES='postgresql://postgres@127.0.0.1:49875/phase0116'
$env:SECURESCAN_PHASE015_SCOPE_POSTGRES='postgresql://postgres@127.0.0.1:49875/phase0116_scope'
$env:SECURESCAN_PHASE019_SBOM_POSTGRES=$env:SECURESCAN_PHASE015_DISPOSABLE_POSTGRES
.venv/Scripts/python.exe -m pytest -q --tb=short -p no:cacheprovider backend/tests/unit/test_migrations.py
.venv/Scripts/python.exe -m pytest -q --tb=short -p no:cacheprovider backend/tests/integration/test_phase019_closure.py::test_nonempty_writer_transaction_and_ownership
```

[Independent closure report](../phase-reports/PHASE_01_16_INDEPENDENT_CLOSURE.md)
