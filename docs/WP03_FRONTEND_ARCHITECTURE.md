# SecureScan 3.0 — WP-03 Frontend Architecture

**Branch:** `wo/wp03-functional-frontend`  
**Accepted Base:** `a2b19e84db379a57639490bb7ea3f158834a3d30` (`WP02_ACCEPTED_CAPABILITY_COMPLETENESS`, code `c11a20e758d7d812108dbf30a535a6f45e36a26d`)

## 1. Architecture Overview

SecureScan 3.0 frontend is a React 18 + TypeScript + Vite + Tailwind CSS + TanStack React Query v5 application (`frontend/`). WP-03 eliminates all 13 static `DomainSubsystemPage.tsx` placeholders and replaces them with tenant-scoped, live data-driven subsystem views backed by real SQLAlchemy models and authoritative capability APIs.

### Layer Structure
- **Authentication & Session Boundary (`src/auth/AuthContext.tsx`, `src/services/secureClient.ts`)**:
  - Cookie-based `HttpOnly` sessions (`credentials: 'include'`) with in-memory CSRF tokens (`X-CSRF-Token` on mutations only) and zero `localStorage` / `sessionStorage` secret persistence.
  - Strict origin validation (`resolveTrustedApiBaseUrl`, `isTrustedAuthorizationRedirect`).
  - Public `/login` and `/auth/callback/:provider` routes render without protected navigation chrome.
- **Tenant Workspace Context (`src/auth/WorkspaceContext.tsx`)**:
  - Manages `organizations`, `projects`, `activeOrgId`, `activeProjectId`, `selectedAuditId`, and idempotent personal workspace provisioning (`provisionPersonalWorkspace()` -> `POST /api/v1/platform/workspace/bootstrap`).
  - **Cache Isolation on Tenant Switch / Logout:** Every tenant-scoped React Query uses the key prefix `['tenant', activeOrgId, activeProjectId, ...]`. Switching organization/project or logging out aborts all in-flight `AbortController` requests and calls `queryClient.cancelQueries({ queryKey: ['tenant'] })` + `queryClient.removeQueries({ queryKey: ['tenant'] })`.
- **Typed API Clients (`src/services/workspaceApi.ts`, `src/services/platformApi.ts`, `src/services/api.ts`)**:
  - Backed by generated OpenAPI TypeScript contracts (`src/types/openapi.generated.ts`, synchronized via `scripts/generate_openapi_types.py` and enforced by `test_phase026_openapi_contract.py`).
- **Unified Enterprise Design System (`src/components/ui/Primitives.tsx`)**:
  - Light-first, restrained enterprise primitives (`PageHeader`, `MetricCard`, `MetricGrid`, `StatusBadge`, `SectionCard`, `RestrictedCapabilityBanner`, `LoadingState`, `ErrorState`, `EmptyState`, `EvidenceCodeBlock`, `WorkspaceRequiredState`).
  - All untrusted repository snippets, finding titles, and scanner outputs render strictly as React text nodes (no `dangerouslySetInnerHTML`).
- **Real Subsystem Views (`src/pages/Subsystems/*.tsx`)**:
  - 13 dedicated pages mounted in `src/App.tsx`, replacing every `<DomainSubsystemPage specKey="..." />` route.

## 2. Preserved Security & Scope Boundaries
- No new scanners added; 105-tool catalog and `engine-registry/registry.json` (`0` default active engines) preserved.
- Future engines (`E02`–`E05` functional/visual, `E17`–`E21` performance/load) and WP-05 adaptive AI Swarm remain explicitly labeled as restricted/deferred rather than simulated.
- `H-013` (external egress proxy / network-dependent scanners) and `H-014` (offline vulnerability intelligence datasets) remain `CONFIGURATION_REQUIRED` and accurately surfaced in UI banners and `/integrations`.
