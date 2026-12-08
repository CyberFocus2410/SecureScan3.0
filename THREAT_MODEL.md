# THREAT_MODEL.md — SecureScan 3.0 STRIDE Threat Model

## 1. Trust Boundaries
1. **External Client -> API Control Plane (`/api/v1/*`)**: Untrusted HTTP traffic; defended by TLS, SecurityHeadersMiddleware, RateLimitMiddleware, cookie+CSRF+Origin validation, and Pydantic `extra="forbid"`.
2. **Control Plane -> Tenant Data & Evidence Store**: Strict default-deny RBAC (`require_authorized`) and composite `(organization_id, project_id)` foreign keys; no cross-tenant reads, writes, or exports.
3. **Host / Worker -> Disposable Execution Sandbox (Docker)**: Hostile repository archives, source code, and URLs are untrusted; contained via `--read-only`, `--network=none`, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, `--user=1000:1000`, `--pids-limit`, memory/CPU/time quotas, and hash-chained teardown ledger.
4. **LLM / AI Swarm -> Tools & Approval Gates**: Untrusted repo/scanner inputs wrapped in nonce delimiters (`wrap_untrusted_input`); agents cannot self-escalate, approve their own remediations, or override execution policy.

## 2. STRIDE Analysis per Subsystem

| Subsystem | Spoofing | Tampering | Repudiation | Info Disclosure | DoS | Elevation of Privilege |
|---|---|---|---|---|---|---|
| **Control Plane / Auth** | OIDC PKCE + state/nonce + DB session binding | Signed HttpOnly cookies + CSRF double-submit | Immutable `AuthorizationAuditEventModel` | `[REDACTED:<type>]` + uniform 404 oracle prevention | Per-IP + `/auth/` strict rate limiters | Central `authorize()` default-deny; no self-promotion |
| **Inspect (E01–E21)** | `EngineRegistry` pins tool versions (`tools.lock`) | SHA-256 input/output digests on `ExecutionReceipt` | Signed teardown ledger | Parser-boundary secret redaction | Hard RPS/VU/time caps + `--pids-limit` | Non-`active` engines denied; zero DB writes in E16 |
| **Atlas (WO-05)** | Tenant-scoped `(org_id, project_id)` queries | Mandatory provenance & non-promotion of `inferred` edges | Extractor + revision + digest per edge | Static AST/regex only; secrets scrubbed | Bounded traversal + file size caps | Never executes repo code; symlinks rejected |
| **Universal Evidence (WO-04)** | Provenance `engine_id` + `tool_version` + `digest` | AES-256-GCM + SHA-256 hash-chained log | Append-only `finding_history` | Redaction at ingest & export | Bounded artifact sizes + legal-hold purge | State machine rejects illegal transitions |
| **Swarm (WO-06)** | HMAC-signed short-lived `AgentDelegationToken` (<=900s) | Strict Pydantic `extra="forbid"` output validation | Prompt/response audit log (redacted) | Pre-dispatch & post-output secret scrubbing | Per-tenant token/step quotas + kill-switch | `RoleKey.AGENT_RESTRICTED` ceiling; no subdelegation |
| **Compliance & Risk (E22–E24)** | Signed policy packs (`policies/manifest.json`) | SHA-256 tamper detection fails closed | Versioned Gazette/source citations | Separate non-summed statutory ceilings | Seeded bounded Monte Carlo | Legal-review flag (`H-002..H-007`); no legal claims |
| **Resolve (WO-13)** | Human-only `ApprovalWorkflowStore` | Isolated git worktree diffs + SHA-256 | Immutable verification records | Redacted diffs; live GitHub writes gated OFF | Worktree teardown in `finally` | `verifier_id != proposer_agent_id`; no self-approval |
| **Sentinel (WO-14)** | Explicit `MonitoringEnrollmentStore` + consent | Hash-verified NDJSON/Prometheus/OTel exports | Reappearance appends `finding_history` | Redacted telemetry labels & alerts | Per-tenant concurrency/hourly/daily cost quotas | Unenrolled targets strictly refused |
| **Gateway (WO-15)** | RBAC `EVIDENCE_EXPORT` + project isolation | SHA-256 deterministic export digests | Signed `decision_digest_sha256` | Redacted SARIF/CycloneDX/SPDX/JSON/PDF | Bounded export payload size | Mandatory blockers never averaged away |

## 3. Residual Risks & Human Gates (`HANDOFF.md`)
- Production runtime isolation (gVisor/microVM) and live GitHub App credentials remain behind `H-001`, `H-008`, `H-009`.
- Independent third-party penetration testing & external security assessment tracked as `H-010` (`H5`).
