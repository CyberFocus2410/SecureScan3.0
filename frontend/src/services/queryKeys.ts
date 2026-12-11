/**
 * Centralized tenant-aware React Query key builders (WP-03A BLOCKER-03 remediation).
 *
 * Every sensitive tenant-scoped query MUST include the `'tenant'` prefix plus
 * user, organization, project, and resource identity dimensions so that:
 * 1. Org/project switching atomically cancels and evicts prior tenant queries.
 * 2. Logout / session expiry / user switching clears the complete query cache.
 */
export function tenantQueryKey(
  userId: string | null | undefined,
  organizationId: string | null | undefined,
  projectId: string | null | undefined,
  resource: string,
  ...rest: unknown[]
): readonly unknown[] {
  return ['tenant', userId ?? 'anon', organizationId ?? '', projectId ?? '', resource, ...rest] as const;
}

export function isTenantQueryKey(queryKey: readonly unknown[]): boolean {
  return queryKey.length > 0 && queryKey[0] === 'tenant';
}
