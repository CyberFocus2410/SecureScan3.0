# Phase 01.10 closure evidence

## Snapshot and scope

The worktree is `tmp/phase01-blocker-fixes`, branch `codex/phase01-blocker-fixes`, at base HEAD `a5b56e632c76540a379eca288a2211658e7553f3`. The 102 tracked modifications and 20 relevant untracked files matched the manifest path set and each SHA-256. The aggregate reproduced `f336164545eddf8da11fbb8327be99eae6809303887e692ff723b2ac49b5b292`. Migration head remains `008_evidence_indexes`. No implementation or repository test source changed during the review.

## Fix evidence

- **FIX-01, verified.** `backend/app/core/domain_enums.py` and `core/evidence.py` sit below schema and service imports. Fresh-process provenance, evaluator, CLI and web imports passed. Standalone help exited 0. Fresh evaluation returned 0 for supported complete evidence and 1 for incomplete and historical inputs. Scanner evidence in those cases was synthetic.
- **FIX-02, verified.** `backend/app/services/sbom.py:343` uses the actual ORM `vulnerabilities_count` field. The nonempty writer and ownership/rollback integration passed against both databases. The actual worker orchestration tests persisted an inventory item, using inert scanner adapters. Full live scanner execution remains outside this check.
- **FIX-03, open.** `backend/app/services/sbom.py:62-110` validates npm version constraints but uses the lock path as the component name and ignores an explicit conflicting name. In the isolated two-case probe, matching package identity passed. A declared `alpha@1.0.0` with explicit locked identity `beta@1.0.0` in the alpha slot also produced `COMPLETED`; the actual writer persisted `alpha`, coverage remained complete, the exported assurance value was true and the cold CLI returned 0. This crossed the real parser, writer, API export and standalone decision with synthetic non-SBOM supporting evidence. Only local synthetic metadata was parsed. Existing exact/range, missing, invalid, unsupported, partial and empty cases passed, but those cases did not cover explicit identity mismatch. An ordinary version requirement and an npm alias are separate package specifiers. [npm package spec](https://docs.npmjs.com/cli/using-npm/package-spec/) | [npm lockfile format](https://docs.npmjs.com/files/package-lock.json/)
- **FIX-04, verified within scanner linkage scope.** `backend/app/services/assessment_outcome.py:60`, `services/evidence_provenance.py:8`, scanner and finding endpoints, report collector and SARIF use accepted links. Valid, absent, cross-audit, wrong component/engine, unknown version, failed, competing, historical and fallback cases passed. Removing a link removed finding eligibility in each covered consumer. Scanner proof remains fixture-based.
- **FIX-05, verified for the export changes.** `backend/app/api/v1/reports.py:92` and `services/sbom.py:195,265` use shared coverage context and format-specific provenance extensions. Six CycloneDX/SPDX cases with stored nonempty inventory passed official schema validation, including known and omitted revisions and historical, incomplete and complete assessments. Original historical artifact bytes were preserved. The contradictory-identity probe demonstrates that truthful metadata formatting still depends on the upstream coverage decision under FIX-03.

## Test outcomes

| Run | Result |
|---|---|
| Unchanged Phase 01.8 probes | 4 collected, 4 passed, exit 0 |
| Targeted modules | 80 collected, 80 passed, exit 0. Phase 01.9 closure 44, Phase 01.7 invariants 30, Phase 01.8 references 6. |
| Tracked safe suite | 288 collected, 266 passed, 22 blocked pytest skips, 0 failed, 0 other skips, exit 0. Per-case inventory matches Phase 01.9. |
| Additional identity check | 2 collected, 1 passed, 1 failed, exit 1. Synthetic fixture in the ignored worktree virtual environment. Probe SHA-256 `fafbb8c0fd27ac48520e4fc7f4f375d68a8dacce50fe9ee3a38e4de554744073`. |
| Actual cold CLI help | Exit 0 |
| Archived Phase 01.6 | Prior verified 12 collected, 11 passed, 1 failed. Classification A retained. Tracked positive replacement passed in current tests. |
| SQLite and PostgreSQL migrations | 3 passed, including rollback atomicity and both evidence indexes |
| Nonempty writer and failed-batch rollback | Passed against SQLite and PostgreSQL |
| Real Redis/RQ stale delivery | Refused before source import; cancellation and synthetic failure behavior passed |
| Real readiness | PostgreSQL with registered RQ worker reported control plane ready and assessment unavailable |
| Python syntax, pip, Git whitespace | 187 Python files parsed, no broken requirements, no whitespace diagnostic |
| TypeScript, React, Vite | Passed. React server rendering checked historical and unavailable states. Vite processed 1,641 modules. |

The 22 exclusions remain identical: 15 isolation/worker integration cases and seven later runtime-engine cases. Existing repository session isolation, persisted-only DPDP reads, binary integrity, historical byte preservation, runtime and provider refusal and upload denial checks passed. Live OSV, browser end-to-end, and production isolation/egress remain unverified.

## Official schemas used

The validators used existing local files rather than fetching during validation:

| File | Version or role | SHA-256 |
|---|---|---|
| `phase019-cdx.json` | CycloneDX 1.6 | `1ebcb88a2c845ecb6ff7bee7aeabdff9422cb0347f3d6875b241bd444b7e098f` |
| `phase019-spdx.json` | SPDX 2.3 | `239208b7ac287b3cf5d9a9af23f9d69863971102a5e1587a27a398b43490b89b` |
| `spdx.schema.json` | CycloneDX referenced SPDX license enumeration | `33863a360fc4d348e183d89c1ca7aa0877f481e7eb55be2d4102a30386188a10` |
| `jsf-0.82.schema.json` | CycloneDX referenced JSF schema | `2faf5eb3651f2ae5f46091a131770d8d847bbd121139d19c85fc7051bfa58c46` |

[CycloneDX 1.6 schema](https://cyclonedx.org/schema/bom-1.6.schema.json) | [SPDX 2.3 schema](https://raw.githubusercontent.com/spdx/spdx-spec/v2.3/schemas/spdx-schema.json)

## Reproduction commands

From the remediation worktree:

```powershell
$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD='1'
$env:PYTHONDONTWRITEBYTECODE='1'
$env:SECURESCAN_PHASE019_SCHEMA_DIR=Join-Path (Get-Location) '.venv'
.venv/Scripts/python.exe backend/tests/run_baseline_review.py .venv/phase0110_original.json -q --tb=short -p no:cacheprovider .venv/phase018_signoff_probes.py
.venv/Scripts/python.exe backend/tests/run_baseline_review.py .venv/phase0110_full.json -q --tb=short -p no:cacheprovider backend/tests
.venv/Scripts/python.exe backend/tests/run_baseline_review.py .venv/phase0110_targeted.json -q --tb=short -p no:cacheprovider backend/tests/integration/test_phase019_closure.py backend/tests/integration/test_phase017_invariants.py backend/tests/integration/test_phase018_evidence_references.py
.venv/Scripts/python.exe backend/tests/run_baseline_review.py .venv/phase0110_identity.json -q --tb=short -p no:cacheprovider .venv/phase0110_dependency_identity.py
$env:PYTHONPATH=Join-Path (Get-Location) 'backend'
.venv/Scripts/python.exe -m app.cli.ci_gate --help
.venv/Scripts/python.exe -m pip check
git diff --check
```

Database checks ran with separate SQLite scratch storage, a cached PostgreSQL 16 container on loopback port 49875 and Redis 7.4.1 on loopback port 49886. The migration and writer commands were:

```powershell
$env:SECURESCAN_PHASE015_DISPOSABLE_POSTGRES='postgresql://postgres@127.0.0.1:49875/phase0110'
$env:SECURESCAN_PHASE019_SBOM_POSTGRES=$env:SECURESCAN_PHASE015_DISPOSABLE_POSTGRES
.venv/Scripts/python.exe -m pytest -q --tb=short -p no:cacheprovider backend/tests/unit/test_migrations.py
.venv/Scripts/python.exe -m pytest -q --tb=short -p no:cacheprovider backend/tests/integration/test_phase019_closure.py::test_nonempty_writer_transaction_and_ownership
.venv/Scripts/python.exe backend/tests/phase015_rq_smoke.py
```

The services were stopped and removed after testing. From the frontend worktree directory:

```powershell
& ./node_modules/.bin/tsc.cmd --noEmit
& ./node_modules/.bin/esbuild.cmd ./tests/phase015-render.tsx --bundle --platform=node --packages=external '--define:import.meta.env={}' --outfile=../.venv/phase0110-render.cjs
$env:NODE_PATH=Join-Path (Get-Location) 'node_modules'
node ../.venv/phase0110-render.cjs
& ./node_modules/.bin/vite.cmd build --outDir ../.venv/phase0110-frontend
```
