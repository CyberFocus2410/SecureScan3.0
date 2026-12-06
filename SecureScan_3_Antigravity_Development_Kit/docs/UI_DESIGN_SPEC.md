# Ui Design Spec

**Status:** Target requirements; implementation and external legal/tool compatibility verification pending. Preserve existing behavior. See MASTER_BLUEPRINT.md and ../AGENTS.md.

## Implementation requirements

Retain existing visual identity unless approved. All pages use typed API clients; display loading, empty, partial, unavailable, error, canceled and success states. Agent progress uses persisted events, not timers. Evidence detail links exact revision/location; redact secrets. Show coverage and limitations beside scores; separate mandatory blockers. Accessibility: keyboard navigation, focus, semantic labels, responsive layout and contrast. Test each route and role. Demo fixtures only in clearly labeled development mode; never mix with production results.

## Governing blueprint extracts

### Complete frontend

Pages: Overview; Applications; Assessments; AI Swarm; Architecture/Atlas; Code Intelligence; Security; Dependencies; Credentials; Functional Testing; API Intelligence; Database; Performance; Infrastructure; AI Security; Compliance; Financial Risk; Remediation; Monitoring; Release Gates; Reports; Integrations; Settings. Include real execution progress, tool events, evidence viewer, scan history, graph explorer, personal data flows, agent activity, live approved load-test metrics, patch diffs, verification status, release blockers, organization management and retention settings. No simulated results in production.
