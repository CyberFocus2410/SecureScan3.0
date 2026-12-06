# Universal Evidence Engine Specification (`EVIDENCE_SPECIFICATION.md`)

**Status:** Active design & implementation specification for WO-04 (`backend/app/evidence/`).
**Supersedes:** `SecureScan_3_Antigravity_Development_Kit/docs/EVIDENCE_SPECIFICATION.md` (target summary).
**Governing invariants:** `AGENTS.md` (Permanent Invariants 1–10), Master Plan §16, `ACCEPTANCE_GATES.md`.

---

## 1. Purpose & Core Separation

The Universal Evidence Engine is the single authoritative record layer shared by all eight SecureScan 3.0 subsystems (Inspect, Swarm, Atlas, Compliance, Risk, Resolve, Sentinel, Gateway).

It strictly separates four distinct record types:
1. **Observation** (`CanonicalObservation`): Raw, redacted output emitted by a single engine/adapter run for one rule at one location.
2. **Canonical Finding** (`CanonicalFinding`): Deduplicated, correlated, schema-validated security/privacy/engineering issue carrying full provenance, independent severity/confidence/remediation fields, and lifecycle state.
3. **Control Assessment** (`ControlAssessmentRecord`): Compliance or assurance control verdict (`Pass`, `Fail`, `Potential Gap`, `Not Verified`, `Not Applicable`, `Error`, `Upcoming`) backed by evidence references and coverage accounting.
4. **Verification Record** (`VerificationRecord`): Append-only proof of validation or retest against a specific commit SHA / environment; a retest always creates a new verification record and evidence artifact rather than overwriting historical evidence.

**Non-negotiable rules:**
- **No fabrication:** Unknown never equals `Pass`. An AI assertion is never proof.
- **No tool error as pass:** Any adapter crash, timeout, non-zero failure exit, or malformed output MUST map to `Error`.
- **Missing engine honesty:** Any missing binary, unconfigured adapter, missing lockfile, or unverified capability MUST map to `Not Verified`.
- **No dangling references:** A finding cannot transition to `Validated` without at least one non-empty, digest-verified evidence reference.

---

## 2. The Seven Evidence States

Every assessment, control check, and normalized adapter outcome uses **exactly** these seven states (`EvidenceState`):

| State | Exact String | Meaning | Permitted When |
|---|---|---|---|
| Pass | `Pass` | Required test executed cleanly and passed | Engine actually executed cleanly inside verified boundary, non-fallback, zero failures for that check |
| Fail | `Fail` | Required test failed / vulnerability or gap observed | Concrete redacted observation(s) with provenance & location |
| Potential Gap | `Potential Gap` | Evidence suggests a possible issue requiring corroboration | Heuristic/pattern match or missing safeguard without exploit/context proof |
| Not Verified | `Not Verified` | Insufficient evidence, missing engine, missing lockfile, or unverified permission | Missing CLI binary, unverified target/ownership, unsupported framework, or fallback-only run |
| Not Applicable | `Not Applicable` | Requirement or scanner does not apply to target asset | Language/framework/jurisdiction applicability rule evaluated as inapplicable |
| Error | `Error` | Assessment could not execute or produced unusable output | Crash, non-zero error exit, timeout, malformed JSON/SARIF, preexisting report tamper |
| Upcoming | `Upcoming` | Regulatory requirement not yet effective as of `as_of_date` | Statutory commencement date is strictly in the future relative to `as_of_date` |

### Coverage Calculation Rule
- **Numerator:** Number of applicable planned checks that reached a concrete assessed state (`Pass`, `Fail`, `Potential Gap`, `Not Applicable` excluded from denominator when truly inapplicable).
- **Denominator:** Total applicable planned checks, **including** `Not Verified` and `Error` checks.
- Excluded, skipped, or unknown checks MUST be disclosed explicitly and never dropped to inflate coverage percentages.

---

## 3. Canonical Finding Model (Master Plan §16)

Implemented in `backend/app/evidence/schemas.py` (`CanonicalFinding`, Pydantic v2):

| Field | Type | Description |
|---|---|---|
| `finding_id` | `str` (UUID) | Unique canonical finding identifier |
| `organization_id` | `str` | Owning tenant organization ID (mandatory for tenant isolation) |
| `project_id` | `str` | Owning project ID (mandatory for tenant isolation) |
| `scan_id` | `str` | Audit / scan run ID |
| `asset_id` | `str` | Repository, target URL, database, or infrastructure asset ID |
| `category` | `str` | Domain category (`secrets`, `injection`, `auth`, `api`, `misconfig`, `dependency`, `data_exposure`, `iac`, `dpdp`, `dast`, etc.) |
| `title` | `str` | Redacted human-readable finding title |
| `description` | `str` | Redacted detailed technical description |
| `severity` | `Severity` | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO` (preserved independently) |
| `confidence` | `Confidence` | `CONFIRMED`, `HIGH`, `MEDIUM`, `LOW`, `EXPERIMENTAL` (preserved independently) |
| `evidence_state` | `EvidenceState` | One of the 7 exact evidence states |
| `validation_state` | `FindingLifecycleState` | Current state in the enforced lifecycle state machine |
| `engine_id` | `str` | Originating adapter/engine identifier (e.g., `semgrep`, `bandit`, `gitleaks`) |
| `engine_version` | `str` | Exact pinned/observed tool version (never fabricated) |
| `rule_id` | `str` | Tool-specific or canonical rule identifier |
| `canonical_rule_id` | `str` | Normalized cross-tool rule / weakness identifier (e.g., `CWE-89`) |
| `location` | `FindingLocation` | Normalized `file_path`, `start_line`, `end_line`, `endpoint`, `method`, `symbol` |
| `evidence_references` | `list[EvidenceReference]` | Pointers (`evidence_id`, `storage_uri`, `artifact_digest_sha256`, `tier`, `redacted_excerpt`) |
| `related_findings` | `list[str]` | IDs of correlated, duplicate, or attack-chain related findings |
| `contradictory_evidence` | `list[ContradictionRecord]` | Preserved conflicting observations across engines/runs (never silently dropped) |
| `compliance_controls` | `list[str]` | Mapped CWE, OWASP, ASVS, NIST CSF, DPDP, ISO/SOC2 control IDs |
| `verification_status` | `VerificationStatusRecord` | Independent verification status, method, verifier ID, timestamps, verification evidence IDs |
| `remediation_status` | `RemediationStatusRecord` | Independent remediation state (`unassigned`, `proposed`, `approved`, `applied`, `verified`, `rejected`), patch ref, approver |
| `provenance` | `FindingProvenance` | `engine_id`, `tool_version`, `repo_revision`, `environment`, `scope`, `digest`, `validation_method`, `execution_ref`, `fallback`, `recorded_at` |
| `authorization` | `AuthorizationMetadata` | `organization_id`, `project_id`, `visibility`, `allowed_roles`, `actor_id`, `grant_ref` |
| `retention` | `RetentionMetadata` | `retention_class`, `retain_until`, `deletion_policy`, `legal_hold` |
| `fingerprint` | `str` (64-hex SHA-256) | Deterministic hash of `canonical_rule_id | asset_id | normalized_location` |
| `raw_artifact_digest` | `str | None` | SHA-256 digest of the sanitized raw artifact stored in the Evidence Store |
| `created_at` / `updated_at` | `datetime` (UTC) | Record timestamps |

Severity, confidence, and remediation status are preserved independently: changing `remediation_status` or `validation_state` never alters original observed `severity` or historical evidence.

---

## 4. Enforced Lifecycle State Machine

Implemented in `backend/app/evidence/schemas.py` (`FindingLifecycleState`, `ALLOWED_LIFECYCLE_TRANSITIONS`, `FindingLifecycleMachine`):

```
Discovered
   │
   ▼
Investigating ──────────────────────┐
   │                                │
   ▼                                ▼
Corroborated ──────────────────► Inconclusive ──► Investigating / Retesting
   │                                ▲
   ▼                                │
Validated ──────────────────────────┤
   │                                │
   ▼                                │
Patch proposed ─────────────────────┤
   │                                │
   ▼                                │
Retesting ──────────────────────────┤
   ├──► Verified fixed (terminal)   │
   └──► Still vulnerable ──► Patch proposed / Investigating
```

### Transition Rules
- `Discovered` -> `{Investigating}`
- `Investigating` -> `{Corroborated, Inconclusive}`
- `Corroborated` -> `{Validated, Inconclusive}`
- `Validated` -> `{Patch proposed, Inconclusive}` *(requires non-empty `evidence_references` with valid SHA-256 digests and complete provenance)*
- `Patch proposed` -> `{Retesting, Inconclusive}`
- `Retesting` -> `{Verified fixed, Still vulnerable, Inconclusive}` *(retest MUST record new verification evidence; never overwrites prior state history)*
- `Still vulnerable` -> `{Patch proposed, Investigating}`
- `Inconclusive` -> `{Investigating, Retesting}`
- `Verified fixed` -> `{}` *(terminal for that finding instance; reappearance creates a new finding/verification event)*

Any transition outside `ALLOWED_LIFECYCLE_TRANSITIONS` raises `IllegalLifecycleTransitionError`. Self-approval of remediation by an agent is prohibited.

---

## 5. Scanner-Output Normalizers (`backend/app/evidence/normalizers.py`)

Dedicated normalizers exist for all required adapters:
- `semgrep`
- `bandit`
- `gitleaks`
- `trufflehog`
- `osv` (`osv-scanner` / `builtin_dependency_advisories`)
- `checkov`
- `custom`
- `dast`
- `dpdp`

### Mandatory Normalizer Invariants
1. **Error containment:** Crashes, timeouts, non-zero error exit codes, preexisting-report tamper flags, or malformed JSON/payloads produce `EvidenceState.ERROR` (`"Error"`), never `Pass`.
2. **Unavailable honesty:** Missing CLI binaries, missing lockfiles, skipped engines, or unverified execution boundaries produce `EvidenceState.NOT_VERIFIED` (`"Not Verified"`), never `Pass`.
3. **Parser-boundary redaction:** Every title, description, code snippet, request/response excerpt, and metadata field is scrubbed via `redact_payload()` before a `CanonicalFinding` is instantiated.
4. **Provenance completeness:** Every normalized record carries `engine_id`, `tool_version`, `repo_revision`, `environment`, `scope`, `digest`, and `validation_method`.

---

## 6. Secret Redaction at Ingest

Before any payload enters the Evidence Store, database, hash-chain log, prompt context, or report:
- Specific credential formats (`AKIA...` AWS access keys, GitHub `ghp_/gho_/ghu_/ghs_/ghr_` tokens, GitLab `glpat-`, Slack `xox...`, AI/Stripe `sk-...` / `rk_...`, PEM private keys, JWT `eyJ...`, Bearer tokens, database/URL credentials `scheme://user:pass@host`) are replaced with `[REDACTED:<type>]`.
- Generic key-value secret assignments (`password`, `secret`, `api_key`, `token`, `aws_secret_access_key`, `client_secret`, `private_key`, etc.) are replaced with `[REDACTED:secret]`.
- Redaction runs recursively across strings, dicts, lists, tuples, and UTF-8 bytes prior to encryption, hashing, and persistence.

---

## 7. Evidence Store, Encryption, Retention & Tamper-Evident Hash Chain (`backend/app/evidence/store.py`)

### Storage Interfaces
- `EvidenceStore` (ABC) & `ObjectStorageBackend` (ABC): Defines tenant-scoped `put_blob`, `get_blob`, `delete_blob`, `export_evidence`, `verify_chain`, and `purge_expired`.
- `LocalEncryptedFsEvidenceStore`: Local filesystem implementation encrypting every sanitized artifact at rest using **AES-256-GCM** (authenticated encryption with AAD binding `organization_id|project_id|evidence_id|plaintext_sha256`) or **Fernet** (configurable), storing encrypted blobs separately from retention metadata and the append-only hash chain.
- `S3MinioEvidenceBackend`: S3/MinIO object-storage backend implementing tenant-prefixed keys (`orgs/{org_id}/projects/{project_id}/evidence/{evidence_id}.enc`), server-side encryption metadata, and object digest verification.

### Hash-Chained Tamper-Evident Log
Every store mutation (`INGEST`, `EXPORT`, `RETEST`, `RETENTION_PURGE`) appends an entry to the hash chain:
- `seq`: strictly monotonic integer (`0, 1, 2, ...`)
- `prev_hash`: `"0" * 64` for genesis (`seq == 0`), else `entry[seq - 1].entry_hash`
- `blob_digest_sha256`: SHA-256 hex digest of the canonicalized redacted plaintext payload
- `ciphertext_sha256`: SHA-256 hex digest of the encrypted artifact bytes
- `entry_hash`: SHA-256 of canonical JSON `{seq, event_id, timestamp, action, organization_id, project_id, evidence_id, blob_digest_sha256, ciphertext_sha256, prev_hash}`

`verify_chain()` recomputes every `entry_hash`, verifies `prev_hash` linkage and sequence monotonicity, and verifies every active (non-purged) artifact's ciphertext digest, authenticated decryption, and plaintext SHA-256 digest. Any modification, deletion, truncation, or reordering of either a blob or a chain entry causes `verify_chain()` to fail and report the exact violation.

### Tenant Isolation & Retention
- All reads, exports, and chain queries require `(organization_id, project_id)` matching the artifact's ownership; cross-tenant access is denied (`TenantAccessDeniedError` / HTTP 404 via central authorization helpers).
- Retention metadata (`retention_class`, `retain_until`, `legal_hold`) prevents premature deletion; expired blobs without `legal_hold` can be purged via `purge_expired()`, which writes a `RETENTION_PURGE` entry to preserve chain continuity.

---

## 8. Deduplication, Correlation & Provenance Coverage (`backend/app/evidence/correlator.py`)

### Correlation Grouping Key
Findings are grouped strictly by:
`canonical_key = (canonical_rule_id, asset_id, normalized_location)`

- **Never merge by title:** Unrelated issues sharing generic titles are kept separate.
- **Location normalization:** Backslashes converted to `/`, worktree prefixes stripped, relative `./` trimmed, line ranges normalized, URLs lowercased on scheme/host with normalized paths.
- **Canonical rule mapping:** Equivalent rules across scanners (e.g., Semgrep SQLi, Bandit `B608`, Custom SQLi -> `CWE-89`; Gitleaks/TruffleHog AWS keys -> `SECRET-AWS-ACCESS-KEY`) map to one `canonical_rule_id`.

### Contradiction Preservation
When findings sharing `(canonical_rule_id, asset_id, normalized_location)` report **conflicting** `evidence_state` values (e.g., `Fail` vs `Pass`, `Fail` vs `Not Verified`, `Fail` vs `Error`) or conflicting verdicts:
- The engine **never silently drops** the contradiction.
- All conflicting observations are preserved in `contradictory_evidence` and linked via `related_findings`.
- Conservative precedence keeps the non-pass / higher-risk verdict (`Fail` > `Potential Gap` > `Error` > `Not Verified` > `Pass`) and marks the finding for review.

### Provenance Coverage Checker
`check_provenance_coverage(findings)` verifies that 100% of stored findings contain non-empty, non-placeholder values for:
`engine_id`, `tool_version`, `repo_revision`, `environment`, `scope`, `digest`, and `validation_method`.
Any gap is reported explicitly without rounding up.
