# SecureScan 3.0 — WP-01BR Formal Acceptance Record

| Field | Value |
|---|---|
| **Work Package** | `WP-01` (`WP-01` -> `WP-01R` -> `WP-01A` -> `WP-01AR` -> `WP-01B` -> `WP-01BR`) |
| **Branch** | `wo/wp01-execution-infra` |
| **Accepted Code Candidate SHA** | `1f04b838c55460abaa429ac3c00f34eb6ce0f65a` (`1f04b83`) |
| **Preserved Prior SHAs** | `3f4f50a` (`WP-01`), `5e9f1d8` (`WP-01R`), `e8103e8` (`WP-01A`), `5f3e114` (`WP-01AR`) |
| **Final Closure Disposition** | **`WP01_ACCEPTED_LOCAL_INFRASTRUCTURE`** |
| **Follow-On Gate** | **`WP-02 READY_TO_START`** |
| **External Public Cloud Deployment** | **`CONFIGURATION_REQUIRED`** (`HANDOFF.md` `H-013`) |

## Executed Commands & Exit Codes (`WP-01BR`)

| Check | Command | Exit Code | Key Result |
|---|---|---|---|
| Candidate Git & Manifest Check | `git branch --show-current; git rev-parse HEAD; git log -n 6 --format="%H %s"; git status --short; <sha256_manifest_check>` | `0` | `HEAD == 1f04b838c55460abaa429ac3c00f34eb6ce0f65a`; clean tree; `11/11` SHA-256 hashes matched (`0` mismatches). |
| WP-01B Egress Policy Regression Suite (`-W error`) | `.venv\Scripts\python.exe -m pytest backend/tests/unit/test_wp01b_egress_policy.py -W error -v --tb=short` | `0` | `8 passed in 3.56s`, `0` warnings. |
| Independent Live Egress + Actual Offline Assessment (`task-7041`) | `.venv\Scripts\python.exe "<scratch>\wp01br_independent_verify.py"` | `0` | Reserved/missing/non-internal/failed-inspect/unavailable-proxy/override/SSRF all denied; `DIRECT_RC=101 ALLOWED=WP01BR_PROXY_OK DISALLOWED_STATUS=403`; actual offline pipeline `bandit` (`4` findings), `semgrep` (`2` findings), `gitleaks` (`0` findings), `9` persisted findings, `15/15` containers hardened & labeled, receipt + ledger persisted, `0` remaining containers. |
| Reused Candidate Full Baseline (`1f04b83`, `task-7010`) | `$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD="1"; .venv\Scripts\python.exe backend/tests/run_baseline_review.py tmp/wp01b_baseline.json backend/tests -W default` | `0` | `994` collected: `972 passed, 22 skipped` (Class B/C controlled deferrals preserved), `0` failed, `0` warnings. |

## Accepted Operational Capability Matrix

| Capability | Accepted State | Condition / Restriction |
|---|---|---|
| **Offline / Static Container Execution (Local Docker Worker)** | **`AVAILABLE` (Accepted)** | Requires Docker daemon + local scanner images (`securescan-012b-static:local`); strictly `--network=none`, `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, `--user=1000:1000`, `ExecutionContext` labels. |
| **Network-Dependent Container Scanners (`dynamic` CLI)** | **`UNAVAILABLE` / `NETWORK_POLICY_BLOCKED` (by default)** | Remains `NOT_VERIFIED` / `UNAVAILABLE` unless operator provisions both a verified `--internal` Docker network (`Internal=true`) and a reachable destination-enforcing egress proxy. |
| **Compose `worker` Container (`cap_drop: ALL`, no Docker socket)** | **`UNAVAILABLE`** | `BubblewrapSandbox` functional namespace test fails (`exit=1`); refuses to advertise readiness or run `EXECUTION_ENABLED=true`. |
| **Public Cloud Production Deployment** | **`CONFIGURATION_REQUIRED` (`H-013`)** | External Docker/microVM VM, TLS termination, production PostgreSQL/Redis credentials, `ADMIN_TOOLS_TOKEN`, `WEBHOOK_SECRET`, and egress proxy infrastructure require operator provisioning. |
