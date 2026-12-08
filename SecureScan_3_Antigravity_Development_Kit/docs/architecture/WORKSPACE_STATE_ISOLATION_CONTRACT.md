# WORKSPACE STATE ISOLATION CONTRACT (PHASE 02.6)

## Context Module
- Implementation: `frontend/src/auth/WorkspaceContext.tsx`

## Isolation Guarantees
1. **Tenant-Scoped React Query Keys**
   - All tenant-scoped queries use keys prefixed with `['tenant', activeOrgId, activeProjectId, ...]` (e.g., dashboard, audits, targets, org/project members).
   - Public/global capability health checks remain under `['assessment-health']`.
2. **Active Context Switching (`selectOrganization`, `selectProject`)**
   - Switching organization or project:
     1. Aborts the current `AbortController` (`workspaceSignal`).
     2. Increments `requestSeqRef` so any late-arriving promise resolution is ignored.
     3. Removes all `['tenant', ...]` entries from `QueryClient` cache (`queryClient.removeQueries({ queryKey: ['tenant'] })`).
     4. Clears child project selection when switching organizations.
3. **Authentication State Transitions**
   - When `AuthContext` transitions away from `'authenticated'` (logout, `401`, revoke-all), `WorkspaceContext` resets `organizations`, `projects`, `activeOrgId`, `activeProjectId`, and aborts pending workspace requests, while `AuthContext` executes `queryClient.clear()`.
4. **Explicit Legacy Ownership Transition**
   - `WorkspacePage` provides an explicit user-triggered form calling `claimLegacyResource(orgId, projectId, resourceType, resourceId, legacySessionId)`.
   - Legacy resources are never claimed automatically in the background.
