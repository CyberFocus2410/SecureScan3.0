# Phase 01.6 final test results

## Tracked backend suite

Both runs returned exit 0 and recorded identical per-test outcomes to each other and the [Phase 01.5 inventory](PHASE_01_5_TEST_INVENTORY.md). Each collected **208**, passed **184**, and reported **24 blocked pytest skips**, with **0 failures** and **0 other skips**. Elapsed time was 46.45 seconds and 24.24 seconds; each recorded 5 dependency deprecation warnings.

```powershell
$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD='1'
$env:PYTHONDONTWRITEBYTECODE='1'
.venv/Scripts/python.exe backend/tests/run_baseline_review.py .venv/phase016_baseline1.json -q --tb=short -p no:cacheprovider backend/tests
.venv/Scripts/python.exe backend/tests/run_baseline_review.py .venv/phase016_baseline2.json -q --tb=short -p no:cacheprovider backend/tests
```

The 15 class B and 9 class C labels reproduced. Source inspection confirmed that 14 class B cases explicitly exercise worker dispatch and the remaining B case is a Git-history scanner integration. None of the retained B cases is a refusal-only test. The class C entries cover dynamic, runtime database, API authorization and scheduling behaviors, but the class currently overstates some infrastructure dependencies. Two excluded cases passed when run separately under the same offline runner: the database-only scheduled comparison and static API source fixture. Some other excluded cases already substitute transport or call local fixture endpoints. They remain excluded from the historical inventory pending narrowly scoped reclassification. No exclusion was added or broadened in this review. The remaining positive-path cases were preserved.

## Independent targeted probes

```powershell
.venv/Scripts/python.exe backend/tests/run_baseline_review.py .venv/phase016_targeted_final.json -q --tb=short -p no:cacheprovider .venv/phase016_review_probes.py
```

**12 collected, 6 passed, 6 failed, 0 skipped; exit 1.** The scratch source and JSON are in the existing worktree's ignored `.venv`. The failing cases assert required behavior and report observed discrepancies.

| Probe | Result | Observed |
|---|---|---|
| DPDP data flows, worktree present | Failed | HTTP 200, source extractor stub invoked. |
| DPDP data flows, worktree absent | Failed | HTTP 200, source extractor stub invoked via fallback. |
| DPDP readiness, worktree present | Failed | HTTP 200, source worktree passed to readiness engine stub. |
| CI, complete current evidence | Passed | CLI return code 0. |
| CI, conflicting outcomes | Passed | CLI return code 1. |
| CI, missing component | Passed | CLI return code 1. |
| CI, historical evidence | Passed | CLI return code 1. |
| CI, unsupported mandatory SBOM waiver | Failed | CLI return code 0. |
| Legacy run disclosure | Failed | Historical external OSV status appears completed without a warning in the run response. |
| Actual worker with malformed SBOM manifest | Failed | Mandatory SBOM is recorded as completed. Scanner adapters were inert mocks. |
| Existing database-only scheduled comparison | Passed | Synthetic stored audit comparison ran under the offline runner. |
| Existing local source-only API fixture | Passed | Static fixture inspected without starting its application or using network transport. |

## Actual local infrastructure

```powershell
docker run --rm -d --name securescan-phase016-postgres -e POSTGRES_HOST_AUTH_METHOD=trust -e POSTGRES_DB=phase016 -p 127.0.0.1:49875:5432 postgres:16-alpine
docker run --rm -d --name securescan-phase016-redis -p 127.0.0.1:49886:6379 redis:7.4.1-alpine
$env:SECURESCAN_PHASE015_DISPOSABLE_POSTGRES='postgresql://postgres@127.0.0.1:49875/phase016'
.venv/Scripts/python.exe -m pytest -q --tb=short -p no:cacheprovider backend/tests/unit/test_migrations.py
.venv/Scripts/python.exe backend/tests/phase015_rq_smoke.py
```

- **Migrations:** 3 passed, exit 0. PostgreSQL 16.15 and SQLite verified data, FK, schema, grant, artifact and index preservation on rejected downgrade, compatible rollback/re-upgrade and offline SQL refusal.
- **Redis/RQ:** exit 0. A stale audit reached the real queue consumer and was refused before the stubbed importer; an independently queued cancellation stayed cancelled and an arithmetic failure was recorded.
- **Health:** a separate local TestClient check used the real PostgreSQL and Redis connections and an RQ worker registration. It observed 200 for ready control plane with unavailable assessment capability, 503 for assessment submission, 503 with no worker, unavailable Redis status with the Redis endpoint disconnected, and 200 for liveness. The worker registration was removed. The separate database failure fixture passed in the tracked inventory.
- Both disposable containers were stopped and removed through their `--rm` configuration.

## Build and consistency checks

From the worktree root, the Python AST syntax scan covered 181 application, migration and test files. `.venv/Scripts/python.exe -m pip check` reported no broken requirements. `git diff --check` passed.

From the worktree's `frontend` directory:

```powershell
& ./node_modules/.bin/tsc.cmd --noEmit
& ./node_modules/.bin/vite.cmd build --outDir ../.venv/phase016-frontend
& ./node_modules/.bin/esbuild.cmd ./tests/phase015-render.tsx --bundle --platform=node --packages=external '--define:import.meta.env={}' --outfile=../.venv/phase016-render.cjs
$env:NODE_PATH=Join-Path (Get-Location) 'node_modules'
node ../.venv/phase016-render.cjs
```

TypeScript, Vite and server-rendered React fixtures passed. The production build transformed 1,640 modules. React verified assessment unavailability and the historical evidence notice where the shared component is used. No browser end-to-end test, external OSV execution, or deployment isolation/egress test ran.
