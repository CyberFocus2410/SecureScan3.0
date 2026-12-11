# WP-02 Offline Dependency Intelligence Architecture

**Module:** `backend/app/scanners/offline_intel.py`  
**Branch:** `wo/wp02-capability-completeness`

---

## 1. Design Principle

Static Software Composition Analysis (SCA) and vulnerability scanners run inside `--network=none` containers (WP-01 invariant). To avoid both (a) weakening container network isolation and (b) returning misleading "0 vulnerabilities" when a vulnerability database is empty or missing, SecureScan 3.0 separates **out-of-band trusted data mirror updates** from **read-only assessment execution**.

```mermaid
flowchart LR
    A["Approved Upstream Sources<br/>(OSV, Trivy DB, Grype DB, NVD, RustSec, RubySec, Go VulnDB)"] -->|Out-of-band Mirror Job| B["Versioned Snapshot Dir<br/>(SECURESCAN_OFFLINE_INTEL_DIR/<dataset_id>)"]
    B -->|write_snapshot_manifest| C["manifest.json<br/>(version, sha256, built_at, record_count)"]
    C -->|inspect_snapshot: SHA-256 + Freshness| D{"Snapshot Usable?"}
    D -->|MISSING or CORRUPT| E["Fail Closed:<br/>NOT_VERIFIED (MISSING/INVALID_VULN_DB_SNAPSHOT)"]
    D -->|AVAILABLE or STALE| F["Docker Read-Only Mount<br/>(<host_path>:/intel/<dataset_id>:ro)"]
    F --> G["--network=none SCA Container<br/>+ Snapshot Metadata in Evidence"]
```

---

## 2. Approved Offline Datasets (`APPROVED_OFFLINE_SOURCES`)

| Dataset ID | Source | Approved Upstream | License | Consumers | Container Mount |
|---|---|---|---|---|---|
| `osv` | OSV.dev Open Source Vulnerabilities | `https://osv-vulnerabilities.storage.googleapis.com/` | CC-BY-4.0 | `osv-scanner`, `pip-audit` | `/intel/osv` |
| `trivy_db` | Aqua Trivy Vulnerability DB (OCI) | `ghcr.io/aquasecurity/trivy-db:2` | Apache-2.0 | `trivy` | `/intel/trivy_db` |
| `grype_db` | Anchore Grype Vulnerability DB | `https://toolbox-data.anchore.io/grype/databases/listing.json` | Apache-2.0 | `grype` | `/intel/grype_db` |
| `nvd_dc` | OWASP Dependency-Check NVD H2 Snapshot | `https://services.nvd.nist.gov/rest/json/cves/2.0` | Public Domain / NIST | `dependency-check` | `/intel/nvd_dc` |
| `rustsec` | RustSec Advisory Database | `https://github.com/rustsec/advisory-db` | CC0-1.0 | `cargo-audit` | `/intel/rustsec` |
| `ruby_advisory_db` | Ruby Advisory Database | `https://github.com/rubysec/ruby-advisory-db` | Public Domain | `bundler-audit` | `/intel/ruby_advisory_db` |
| `go_vulndb` | Go Vulnerability Database | `https://vuln.go.dev` | BSD-3-Clause | `govulncheck` | `/intel/go_vulndb` |

---

## 3. Integrity, Freshness & Containment Guarantees

1. **Manifest Integrity Verification:** `inspect_snapshot()` reads `<dataset_id>/manifest.json`, validates that `payload_file` cannot escape `<dataset_id>` via path traversal, recomputes the payload's SHA-256 digest, and rejects any mismatch as `CORRUPT` (`INVALID_VULN_DB_SNAPSHOT`).
2. **Freshness / Staleness Policy:** Configurable via `SECURESCAN_OFFLINE_INTEL_MAX_AGE_HOURS` (default `168` hours / 7 days). Snapshots older than the threshold are flagged `STALE` with explicit `age_hours` and `STALE_VULN_DB_SNAPSHOT` warning metadata attached to every execution result.
3. **Read-Only Container Access:** `build_readonly_mount_spec()` produces `<host_path>:/intel/<dataset_id>:ro`, ensuring untrusted repository scans can never mutate shared intelligence databases.
4. **Honest Fail-Closed Behavior:** When `require_offline_intel=True` (enforced on `DependencyCheckAdapter` for `nvd_dc`), absent or corrupt snapshots immediately halt execution at Gate 3b with `NOT_VERIFIED` (`MISSING_VULN_DB_SNAPSHOT` / `INVALID_VULN_DB_SNAPSHOT`) and canonical evidence state `Not Verified`.
