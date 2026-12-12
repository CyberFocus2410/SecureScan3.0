# WP-05 — Secure Context Preparation & Tenant-Scoped Memory Architecture

**Module:** `backend/app/swarm/context_memory.py`

## 1. Secure Context Preparation (`prepare_agent_context`)
- Queries `AuditModel` strictly scoped by `(assessment_id, organization_id, project_id)`; raises `TenantContextAccessError` on mismatch.
- Bounds retrieved items (`MAX_CONTEXT_FINDINGS=40`, `MAX_CONTEXT_EVIDENCE=40`, `MAX_CONTEXT_ATLAS_NODES=40`) and records explicit `context_limitations` when truncated.
- Scrubs all finding titles and snippets via `redact_evidence_text()` and wraps untrusted snippets inside nonce-fenced `UntrustedContextBlock` envelopes (`<<<UNTRUSTED_DATA:<nonce>:source=scanner_output>>>`), neutralizing spoofed delimiters.
- Records authoritative `source_revision`, `valid_evidence_ids`, and `valid_finding_ids`.

## 2. Tenant-Scoped Swarm Working Memory (`SwarmMemoryStore`)
- Backed relationally by `SwarmTaskModel` (`task_type="swarm_memory"`) with composite FK `fk_swarm_tasks_project_org` (`organization_id`, `project_id`).
- Separates `scope="current_run"` from `scope="historical"`.
- Enforces `lease_valid=True` (`LEASE_FENCING_VIOLATION` on stale lease).
- Redacts all summaries via `redact_evidence_text()` and blocks instruction-override control directives (`MEMORY_INJECTION_BLOCKED`).
- Enforces bounded retention (`MAX_MEMORY_ENTRIES_PER_RUN * 5` per project, trimming oldest entries automatically).
- Cross-tenant reads always return `[]`.

## 3. Structured Inter-Agent Communication (`SwarmCommunicationBus`)
- Persists bounded events (`task_type="swarm_event"`) for `delegation`, `dependency_output`, `corroboration_request`, `contradiction_report`, `followup_proposal`, and `verification_request`.
- Enforces `round_number <= MAX_FOLLOWUP_ROUNDS (2)` and `lease_valid=True`.
