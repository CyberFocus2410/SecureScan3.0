# Threat Model

**Status:** Target requirements; implementation and external legal/tool compatibility verification pending. Preserve existing behavior. See MASTER_BLUEPRINT.md and ../AGENTS.md.

## Implementation requirements

Assets: customer code, evidence, secrets, tenant identities, runner capacity, model context. Trust boundaries: browser/API, control plane/worker, worker/target, private connector, model gateway, storage. Threats: cross-tenant access, malicious archives, SSRF/DNS rebinding, untrusted builds, tool output prompt injection, credential exfiltration, runaway jobs, webhook spoofing, dependency compromise and unsafe patch execution. Mitigations: strict egress and address validation at execution including redirects, fail-closed sandbox, non-root isolated workers without host mounts/socket, quotas, short-lived scoped grants, signed webhooks, redaction and audit. Test abuse cases in local fixtures. Independent security review required before public high-risk execution.

## Governing blueprint extracts

### Production security

Mandatory controls: MFA, secure sessions, project/organization RBAC, tenant isolation, SSRF protection and DNS/egress restrictions, explicit scope authorization, disposable execution environments, CPU/RAM/storage/network/runtime budgets, archive validation and filesystem containment, short-lived scoped credentials, prompt-injection defenses, encryption, tamper-evident audit logs, rate limits and quotas, retention/deletion, pinned tool images, backup and verified restore. No host Docker socket in untrusted workers, raw secrets in reports or model prompts, unsafe fallback, unrestricted third-party scanning or automatic production patch deployment. Use read-only database connectors and synthetic staging data for mutation tests. Provider key verification requires permission and supported APIs. Load tests require verified ownership, approved endpoints and workload, independent traffic budgets, cancellation and abort thresholds; prefer staging.
