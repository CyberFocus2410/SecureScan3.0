import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { QueryClient } from '@tanstack/react-query';
import { isTenantQueryKey, tenantQueryKey } from '../src/services/queryKeys';

async function runTests(): Promise<void> {
  // 1. Verify all 6 previously leaking query families now use tenantQueryKey + AbortSignal
  const checkedFiles: Array<{ file: string; expectedTokens: string[] }> = [
    { file: 'src/pages/Platform/AtlasPage.tsx', expectedTokens: ['tenantQueryKey(', "'platform-atlas'", 'signal'] },
    { file: 'src/pages/Platform/MonitoringPage.tsx', expectedTokens: ['tenantQueryKey(', "'platform-monitoring'", 'signal'] },
    {
      file: 'src/pages/Platform/ReleaseGatesPage.tsx',
      expectedTokens: ['tenantQueryKey(', "'platform-release-gates'", "'platform-evidence'", 'signal'],
    },
    { file: 'src/pages/Platform/RemediationPage.tsx', expectedTokens: ['tenantQueryKey(', "'platform-remediation'", 'signal'] },
    { file: 'src/components/HistoricalEvidenceNotice.tsx', expectedTokens: ['tenantQueryKey(', "'audit-evidence'", 'signal'] },
  ];

  for (const item of checkedFiles) {
    const src = fs.readFileSync(path.resolve(item.file), 'utf-8');
    for (const tok of item.expectedTokens) {
      assert.equal(src.includes(tok), true, `${item.file} missing required tenant cache token: ${tok}`);
    }
  }

  // 2. Verify WorkspaceContext calls queryClient.clear() on unauthenticated / user switch
  const ctxSrc = fs.readFileSync(path.resolve('src/auth/WorkspaceContext.tsx'), 'utf-8');
  assert.equal(ctxSrc.includes('queryClient.clear()'), true, 'WorkspaceContext must clear complete queryCache on logout/unauthenticated');
  assert.equal(ctxSrc.includes('prevUserIdRef'), true, 'WorkspaceContext must track user identity changes');

  // 3. Real QueryClient cache state assertions across all 6 query families
  const qc = new QueryClient();
  const alphaKeys = [
    tenantQueryKey('user-1', 'org-a', 'proj-alpha', 'platform-atlas'),
    tenantQueryKey('user-1', 'org-a', 'proj-alpha', 'platform-monitoring'),
    tenantQueryKey('user-1', 'org-a', 'proj-alpha', 'platform-release-gates'),
    tenantQueryKey('user-1', 'org-a', 'proj-alpha', 'platform-evidence'),
    tenantQueryKey('user-1', 'org-a', 'proj-alpha', 'platform-remediation'),
    tenantQueryKey('user-1', 'org-a', 'proj-alpha', 'audit-evidence', 'audit-alpha-1'),
  ];

  for (const k of alphaKeys) {
    assert.equal(isTenantQueryKey(k), true);
    qc.setQueryData(k, { secret: 'ALPHA_SENSITIVE_DATA' });
  }
  // Non-tenant public/platform cache entry
  qc.setQueryData(['assessment-health'], { status: 'READY' });
  assert.equal(qc.getQueryCache().getAll().length, 7);

  // Project switch eviction: removes all 6 Alpha tenant entries while leaving non-tenant health
  await qc.cancelQueries({ predicate: (q) => isTenantQueryKey(q.queryKey) });
  qc.removeQueries({ predicate: (q) => isTenantQueryKey(q.queryKey) });
  for (const k of alphaKeys) {
    assert.equal(qc.getQueryData(k), undefined, `Alpha key survived tenant eviction: ${JSON.stringify(k)}`);
  }
  assert.equal(qc.getQueryCache().getAll().length, 1);

  // Seed Beta entries, then simulate logout / session expiry -> complete cache clear
  const betaKey = tenantQueryKey('user-1', 'org-a', 'proj-beta', 'platform-atlas');
  qc.setQueryData(betaKey, { secret: 'BETA_SENSITIVE_DATA' });
  assert.equal(qc.getQueryCache().getAll().length, 2);

  await qc.cancelQueries();
  qc.clear();
  assert.equal(qc.getQueryCache().getAll().length, 0, 'Complete query cache must be empty after logout');

  console.log('WP03A_FRONTEND_CACHE_ISOLATION_TESTS_PASSED');
}

runTests().catch((err) => {
  console.error(err);
  process.exit(1);
});
