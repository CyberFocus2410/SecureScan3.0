import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import {
  EvidenceCodeBlock,
  RestrictedCapabilityBanner,
  StatusBadge,
  WorkspaceRequiredState,
} from '../src/components/ui/Primitives';
import {
  bootstrapPersonalWorkspace,
  fetchWorkspaceApplications,
  fetchWorkspaceAssessments,
  fetchWorkspaceDependencies,
  fetchWorkspaceFindings,
  fetchWorkspaceIntegrations,
  fetchWorkspacePerformance,
} from '../src/services/workspaceApi';
import { clearSecurityClientState, setInMemoryCsrfToken } from '../src/services/secureClient';

const lsWrites: string[] = [];
const ssWrites: string[] = [];
(globalThis as unknown as Record<string, unknown>).localStorage = {
  getItem: () => null,
  setItem: (k: string) => {
    lsWrites.push(k);
  },
  removeItem: () => {},
  clear: () => {},
};
(globalThis as unknown as Record<string, unknown>).sessionStorage = {
  getItem: () => null,
  setItem: (k: string) => {
    ssWrites.push(k);
  },
  removeItem: () => {},
  clear: () => {},
};

async function runTests(): Promise<void> {
  // 1. Verify all 13 DomainSubsystemPage placeholders are replaced in App.tsx
  const appSource = fs.readFileSync(path.resolve('src/App.tsx'), 'utf-8');
  assert.equal(
    appSource.includes('<DomainSubsystemPage'),
    false,
    'App.tsx must not mount any static DomainSubsystemPage placeholder routes',
  );
  for (const expectedComponent of [
    '<ApplicationsPage />',
    '<AssessmentsPage />',
    '<CodeIntelligencePage />',
    '<SecurityHubPage />',
    '<DependenciesPage />',
    '<CredentialsPage />',
    '<FunctionalTestingPage />',
    '<ApiIntelligencePage />',
    '<DatabasePage />',
    '<PerformancePage />',
    '<InfrastructurePage />',
    '<AiSecurityPage />',
    '<IntegrationsPage />',
  ]) {
    assert.equal(appSource.includes(expectedComponent), true, `Missing wired route component: ${expectedComponent}`);
  }

  // 2. Verify untrusted snippet rendering escapes HTML / script payloads (no dangerouslySetInnerHTML)
  const xssPayload = '<script>alert("xss")</script><img src=x onerror=alert(1)>';
  const snippetHtml = renderToStaticMarkup(
    React.createElement(EvidenceCodeBlock, { text: xssPayload, label: 'Digest: aaaaaaaaaaaaaaaa' }),
  );
  assert.equal(snippetHtml.includes('<script>'), false, 'Raw <script> tag must never appear in rendered HTML');
  assert.equal(
    snippetHtml.includes('&lt;script&gt;') || snippetHtml.includes('&#x3C;script&#x3E;'),
    true,
    'Script payload must be HTML-escaped',
  );
  assert.equal(snippetHtml.includes('aaaaaaaaaaaaaaaa'), true, 'Evidence digest prefix must render');

  // 3. Verify onboarding CTA and restricted capability truthfulness
  const onboardHtml = renderToStaticMarkup(
    React.createElement(WorkspaceRequiredState, {
      onProvision: () => {},
      provisioning: false,
    }),
  );
  assert.equal(onboardHtml.includes('Create Personal Workspace'), true);

  const bannerHtml = renderToStaticMarkup(
    React.createElement(RestrictedCapabilityBanner, {
      title: 'Live DAST Restricted',
      description: 'Requires verified target ownership.',
    }),
  );
  assert.equal(bannerHtml.includes('Live DAST Restricted'), true);

  const badgeHtml = renderToStaticMarkup(React.createElement(StatusBadge, { status: 'NOT_VERIFIED' }));
  assert.equal(badgeHtml.includes('NOT VERIFIED'), true);

  // 4. Verify workspaceApi sends credentials: include, CSRF on bootstrap POST, zero browser storage writes
  const calls: Array<{ url: string; init: RequestInit }> = [];
  (globalThis as unknown as Record<string, unknown>).fetch = async (url: string, init: RequestInit) => {
    calls.push({ url, init });
    return new Response(JSON.stringify({ ok: true }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  };

  setInMemoryCsrfToken('wp03-csrf-token');
  await bootstrapPersonalWorkspace();
  assert.equal(calls[0].init.method, 'POST');
  assert.equal(calls[0].init.credentials, 'include');
  assert.equal((calls[0].init.headers as Record<string, string>)['X-CSRF-Token'], 'wp03-csrf-token');

  await fetchWorkspaceApplications('org-1', 'proj-1');
  await fetchWorkspaceAssessments('org-1', 'proj-1', { status: 'COMPLETED' });
  await fetchWorkspaceFindings('org-1', 'proj-1', { severity: 'HIGH', search: 'sql' });
  await fetchWorkspaceDependencies('org-1', 'proj-1');
  await fetchWorkspacePerformance('org-1', 'proj-1');
  await fetchWorkspaceIntegrations('org-1', 'proj-1');

  assert.equal(calls.length, 7);
  for (let i = 1; i < calls.length; i++) {
    assert.equal(calls[i].init.credentials, 'include');
    assert.equal((calls[i].init.headers as Record<string, string>)['X-CSRF-Token'], undefined);
    assert.equal(calls[i].url.includes('organization_id=org-1'), true);
    assert.equal(calls[i].url.includes('project_id=proj-1'), true);
  }

  clearSecurityClientState();
  assert.equal(lsWrites.length, 0);
  assert.equal(ssWrites.length, 0);

  console.log('WP03_FRONTEND_SUBSYSTEM_TESTS_PASSED');
}

runTests().catch((err) => {
  console.error(err);
  process.exit(1);
});
