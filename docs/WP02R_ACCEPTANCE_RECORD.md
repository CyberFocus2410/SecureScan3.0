# WP-02R Independent Acceptance Record

- **Disposition:** **`WP02_BLOCKED`**
- **WP-03 Readiness:** **NOT READY** (blocked pending WP-02A remediation of `BLOCKER-01`..`BLOCKER-06` and `MAJOR-01`)
- **Branch:** `wo/wp02-capability-completeness`
- **Reviewed Candidate SHA:** `e709c3254c34aa91909cf0597558bcd6c4689fed`
- **Accepted WP-01 Code Ancestor:** `1f04b838c55460abaa429ac3c00f34eb6ce0f65a` (preserved)
- **WP-01BR Acceptance Record:** `4fc7d419b2b9b73ed7bfe9d80fe89cd7b5323773` (preserved)
- **Review Date:** 2026-12-11

---

## 1. Commands Executed During Independent Review

| Command | Exit Code | Key Output |
|---|---:|---|
| `git rev-parse HEAD; git rev-parse --abbrev-ref HEAD; git status -s; git merge-base --is-ancestor 1f04b838... HEAD; git merge-base --is-ancestor 4fc7d419... HEAD` | `0` | `e709c3254c34aa91909cf0597558bcd6c4689fed`, `wo/wp02-capability-completeness`, clean tree, both ancestors `True` |
| `.venv\Scripts\python.exe <scratch>/wp02r_independent_audit.py` | `0` | `27/27` manifest SHA-256 matches; `105/105` unique IDs; demonstrated `scancode` crash, `psalm` native detection vs adapter loss, `talisman` 0 findings, `codeql` missing volume mount, `3` parser-less `OPERATIONAL` tools, `6` ungated offline SCA tools |
| `.venv\Scripts\python.exe <scratch>/wp02r_rootcause.py` | `0` | Captured exact errors: Psalm `Could not resolve config path to /repo/vendor` (`rc=1`), ScanCode `Exception: libmagic not found`, Talisman `unknown flag: --reportdirectory` |
| `Select-String -Path backend/app/**/*.py -Pattern 'evidence_bridge\|normalize_execution_result_to_evidence\|offline_intel\|inspect_snapshot\|require_offline_intel'` | `0` | Proved `evidence_bridge.py` has `0` callers in `backend/app/`; `require_offline_intel` set only on `DependencyCheckAdapter` |
| `$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD="1"; .venv\Scripts\python.exe -m pytest backend/tests/unit/test_wp02_capability_registry.py backend/tests/unit/test_wp01b_egress_policy.py backend/tests/integration/test_phase026_openapi_contract.py -W error -q` | `0` | `23 passed in 21.78s` (`0 warnings`) |

---

## 2. Preserved Handoff Items & Security Boundaries

- **H-013 (`CONFIGURATION_REQUIRED`):** Preserved untouched (external production Docker VM, TLS, secrets, verified egress proxy).
- **H-014 (`CONFIGURATION_REQUIRED`):** Preserved untouched (offline intelligence snapshots, licensed CodeQL query packs, credentialed connector tokens).
- **22 Controlled Deferrals & WP-01 Infrastructure Boundaries:** Preserved untouched (`983 passed, 22 deferred, 0 failed, 0 warnings` from candidate `e709c3254c34aa91909cf0597558bcd6c4689fed`).

---

## 3. Mandatory Remediation Scope (For Next Remediation Pass — WP-02A)

1. **`BLOCKER-01` (`PsalmAdapter`):** Only include `<ignoreFiles><directory name=".../vendor"/></ignoreFiles>` if `vendor/` exists; do not treat exit code `1` config failure as `COMPLETED`; verify live detection of `TaintedHtml`.
2. **`BLOCKER-02` (`ScancodeAdapter`):** Remove `>/dev/null 2>&1 || true` error swallowing; either install `libmagic1` in `securescan-sast-heavy:local` and verify real license findings, or fail closed with `ERROR`/`CONFIGURATION_REQUIRED` (never `COMPLETED / Pass` on crash).
3. **`BLOCKER-03` (`TalismanAdapter` & `CodeqlAdapter`):** Fix `TalismanAdapter` CLI flags (`unknown flag: --reportdirectory`) and remove `|| true` error swallowing; verify live detection on a `.git` secret fixture. Wire `CodeqlAdapter.execute()` to pass a read-only `cache_volume` mount for `CODEQL_QUERY_PACK_PATH:/intel/codeql-packs:ro`.
4. **`BLOCKER-04` (Capability Honesty):** Restrict `VERIFIED` strictly to tools with passing, traceable positive+negative benchmark evidence. Reclassify parser-less CLI tools (`dive`, `falcoctl`, `osquery-posture`) to `READINESS_ONLY` (or implement and verify their parsers).
5. **`BLOCKER-05` (`evidence_bridge.py` Persistence Integration):** Wire `normalize_execution_result_to_evidence()` into actual scanner result persistence (`audit_worker.py`) and verify persisted DB findings/provenance in an integration test.
6. **`BLOCKER-06` (`offline_intel.py` Coverage & Provenance):** Reconcile offline DB gating across the other 6 SCA adapters (`trivy`, `grype`, `pip-audit`, `cargo-audit`, `govulncheck`, `bundler-audit`) and explicitly distinguish SHA-256 snapshot integrity from authenticated publisher identity.
7. **`MAJOR-01` (Intensity Tiers):** Document tier assignment rationale (`QUICK`/`STANDARD`/`DEEP`) and record omitted higher-tier tools in lower-tier audit coverage metadata.
