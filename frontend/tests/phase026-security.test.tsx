import assert from 'node:assert/strict';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { StaticRouter } from 'react-router-dom/server';
import {
  ApiError,
  clearSecurityClientState,
  getInMemoryCsrfToken,
  registerUnauthorizedHandler,
  resolveTrustedApiBaseUrl,
  secureRequest,
  setInMemoryCsrfToken,
} from '../src/services/secureClient';
import { isTrustedAuthorizationRedirect } from '../src/auth/AuthContext';
import { ErrorBoundary } from '../src/components/ErrorBoundary';
import { HomePage } from '../src/pages/Home/HomePage';

// Mock localStorage & sessionStorage to verify nothing is written to browser storage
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
  // 1. Trusted API origin validation
  assert.equal(resolveTrustedApiBaseUrl(''), '/api/v1');
  assert.equal(resolveTrustedApiBaseUrl('https://api.securescan.example'), 'https://api.securescan.example/api/v1');
  assert.equal(resolveTrustedApiBaseUrl('http://localhost:8000'), 'http://localhost:8000/api/v1');
  assert.throws(() => resolveTrustedApiBaseUrl('http://evil.example.com'), /Invalid or untrusted/);
  assert.throws(() => resolveTrustedApiBaseUrl('javascript:alert(1)'), /Invalid or untrusted/);

  // 2. Trusted OIDC redirect validation
  assert.equal(isTrustedAuthorizationRedirect('https://idp.example.com/authorize?client_id=1'), true);
  assert.equal(isTrustedAuthorizationRedirect('http://localhost:9000/authorize'), true);
  assert.equal(isTrustedAuthorizationRedirect('http://evil.example.com/phish'), false);
  assert.equal(isTrustedAuthorizationRedirect('javascript:alert(1)'), false);

  // 3. secureRequest: cookie credentials, CSRF on mutation only, no X-Session-ID, 401 clears CSRF + invokes handler
  const capturedCalls: Array<{ url: string; init: RequestInit }> = [];
  (globalThis as unknown as Record<string, unknown>).fetch = async (url: string, init: RequestInit) => {
    capturedCalls.push({ url, init });
    if (url.endsWith('/unauthorized')) {
      return new Response(JSON.stringify({ detail: 'expired' }), {
        status: 401,
        headers: { 'Content-Type': 'application/json' },
      });
    }
    return new Response(JSON.stringify({ ok: true }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  };

  setInMemoryCsrfToken('csrf-secret-in-memory');
  assert.equal(getInMemoryCsrfToken(), 'csrf-secret-in-memory');

  // GET must not include X-CSRF-Token or X-Session-ID
  await secureRequest<{ ok: boolean }>('/organizations');
  const getHeaders = (capturedCalls[0].init.headers ?? {}) as Record<string, string>;
  assert.equal(capturedCalls[0].init.credentials, 'include');
  assert.equal(getHeaders['X-CSRF-Token'], undefined);
  assert.equal(getHeaders['X-Session-ID'], undefined);

  // POST mutation must include X-CSRF-Token and credentials: include
  await secureRequest<{ ok: boolean }>('/organizations', {
    method: 'POST',
    body: { name: 'Acme', slug: 'acme' },
  });
  const postHeaders = (capturedCalls[1].init.headers ?? {}) as Record<string, string>;
  assert.equal(capturedCalls[1].init.credentials, 'include');
  assert.equal(postHeaders['X-CSRF-Token'], 'csrf-secret-in-memory');
  assert.equal(postHeaders['X-Session-ID'], undefined);

  // 401 must clear in-memory CSRF token and trigger unauthorized handler
  let unauthorizedCount = 0;
  registerUnauthorizedHandler(() => {
    unauthorizedCount += 1;
  });
  await assert.rejects(
    () => secureRequest('/unauthorized'),
    (err: unknown) => err instanceof ApiError && err.status === 401
  );
  assert.equal(getInMemoryCsrfToken(), null);
  assert.equal(unauthorizedCount, 1);

  clearSecurityClientState();
  registerUnauthorizedHandler(null);

  // Verify zero writes to localStorage / sessionStorage
  assert.deepEqual(lsWrites, []);
  assert.deepEqual(ssWrites, []);

  // 4. SSR render check for HomePage inside ErrorBoundary without crashing
  const client = new QueryClient();
  const html = renderToStaticMarkup(
    <ErrorBoundary>
      <QueryClientProvider client={client}>
        <StaticRouter location="/">
          <HomePage />
        </StaticRouter>
      </QueryClientProvider>
    </ErrorBoundary>
  );
  assert.ok(html.includes('Assessment execution is unavailable'));

  console.log('PHASE026_FRONTEND_SECURITY_TESTS_PASSED');
}

runTests().catch((err) => {
  console.error(err);
  process.exit(1);
});
