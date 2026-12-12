# WP-04A — Audit Pipeline & Evidence Persistence Verification (BLOCKER-03)

**Branch:** `wo/wp04-engineering-assurance`  
**Test Suite:** `backend/tests/unit/test_wp04a_engineering_remediation.py`

## 1. Real `execute_scan_pipeline(worktree_dir=None)` End-to-End Proof

Executed `app.workers.audit_worker.execute_scan_pipeline(audit_id, worktree_dir=None, worker_id="wp04a-worker-1")` on a staged repository upload (`canonical_url="upload://<repo_id>"`) containing `pyproject.toml`, `app.py` (syntax error), and `test_app.py`:

- **Resolved Target Directory:** `audit_worker.py` resolved `target_dir` from `audit_worktree_dir(...)`, copied staged files into `target_dir`, and executed WP-04 against `target_dir` (no dependency on `worktree_dir` argument).
- **Authoritative `ExecutionContext` Propagation:** Captured `DockerSandbox.execute` `limits_override` for every E02 Ruff invocation and verified:
  - `job_id == audit_id`
  - `worker_id == "wp04a-worker-1"` (authoritative worker ID, no `"e02-worker"`)
  - `lease_id` non-empty and bound to active lease
  - `attempt == 1` (from authoritative lease attempt)
- **Persisted Records Verified:**
  - `FindingModel` (`engine == "E02"`): `>= 1` persisted with canonical fingerprint and redacted snippet
  - `EvidenceModel`: `>= 1` persisted with `evidence_digest`, `source_revision="abc123def"`, `scanner_execution_ref`, `is_security_vulnerability=False`
  - `ScannerRunModel` (`scanner == "engineering_e02"`): `1` persisted with provenance and receipt reference
  - `AtlasNode` (`node_type == "build_config"`): `1` persisted
  - `AtlasEdge` (`label == "observed"`): `>= 2` persisted
  - `audit.coverage_json["engineering"]`: persisted summary dictionary

## 2. Stale Lease Fencing Proof

- Simulated `_assert_valid_lease_fence(...)` raising `_StaleLeaseFencedError` right before WP-04 persistence inside `execute_scan_pipeline(worktree_dir=None)`:
  - `FindingModel` (`engine == "E02"`): `0` rows persisted
  - `audit.coverage_json["engineering"]`: `None` (no stale overwrite)

## 3. Controlled Engineering Exception Handling Proof

- Simulated `run_engineering_pipeline(...)` raising `RuntimeError("synthetic_eng_boom")` inside `execute_scan_pipeline(worktree_dir=None)`:
  - Zero `NameError` (`logging.getLogger("securescan.worker")` used)
  - Audit completed cleanly (`status in ("COMPLETED", "PARTIAL")`) preserving independent security scan results
  - `audit.coverage_json["engineering"]` recorded `status="ERROR"` and `"synthetic_eng_boom"`
  - `ScannerRunModel` (`scanner="engineering_pipeline"`, `status="FAILED"`) persisted

## 4. Distinct E02 vs. E06 Workspace API & Frontend Metrics

- `GET /api/v1/platform/workspace/findings` returned `engine_counts = {"E02": >=1, "E06": 1}` and per-item `engine` field.
- `CodeIntelligencePage.tsx` displays separate `"Code Quality (E02)"` and `"SAST Findings (E06)"` metric cards.
