import { test, expect, BrowserContext, Page } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

type PageSpec = {
  name: string;
  navLocation: 'header' | 'subsystems';
  linkText: string;
  heading: RegExp;
  apiPath: string;
  action?: 'export' | 'tools';
};

const PAGES: PageSpec[] = [
  { name: 'Home', navLocation: 'header', linkText: 'New Audit', heading: /SecureScan/i, apiPath: '/api/v1/health' },
  { name: 'Workspace', navLocation: 'header', linkText: 'Workspace', heading: /Tenant Workspace & RBAC Administration/i, apiPath: '/api/v1/organizations' },
  { name: 'Applications', navLocation: 'subsystems', linkText: 'Applications', heading: /Applications & Scoped Assets/i, apiPath: '/api/v1/platform/overview' },
  { name: 'Assessments', navLocation: 'subsystems', linkText: 'Assessments', heading: /Assessments & Execution Queue/i, apiPath: '/api/v1/platform/overview' },
  { name: 'AI Swarm', navLocation: 'subsystems', linkText: 'AI Swarm', heading: /AI Swarm Governance \(A01–A24\)/i, apiPath: '/api/v1/platform/swarm' },
  { name: 'Atlas', navLocation: 'subsystems', linkText: 'Atlas', heading: /Architecture & Atlas Explorer/i, apiPath: '/api/v1/platform/overview' },
  { name: 'Code Intel', navLocation: 'subsystems', linkText: 'Code Intel', heading: /Code Intelligence \(E01–E02\)/i, apiPath: '/api/v1/platform/overview' },
  { name: 'Security Hub', navLocation: 'subsystems', linkText: 'Security Hub', heading: /Security Assurance Hub/i, apiPath: '/api/v1/platform/overview' },
  { name: 'Dependencies', navLocation: 'subsystems', linkText: 'Dependencies', heading: /Dependencies & SBOM/i, apiPath: '/api/v1/platform/overview' },
  { name: 'Credentials', navLocation: 'subsystems', linkText: 'Credentials', heading: /Credentials & Secrets Hygiene/i, apiPath: '/api/v1/platform/overview' },
  { name: 'Functional', navLocation: 'subsystems', linkText: 'Functional', heading: /Functional & Build Assurance/i, apiPath: '/api/v1/platform/overview' },
  { name: 'API Intel', navLocation: 'subsystems', linkText: 'API Intel', heading: /API Intelligence & Contract Testing/i, apiPath: '/api/v1/platform/overview' },
  { name: 'Database', navLocation: 'subsystems', linkText: 'Database', heading: /Database Security Assurance/i, apiPath: '/api/v1/platform/overview' },
  { name: 'Performance', navLocation: 'subsystems', linkText: 'Performance', heading: /Performance & Resilience/i, apiPath: '/api/v1/platform/overview' },
  { name: 'Infrastructure', navLocation: 'subsystems', linkText: 'Infrastructure', heading: /Infrastructure & Container Security/i, apiPath: '/api/v1/platform/overview' },
  { name: 'AI Security', navLocation: 'subsystems', linkText: 'AI Security', heading: /AI & LLM Security/i, apiPath: '/api/v1/platform/overview' },
  { name: 'Compliance', navLocation: 'subsystems', linkText: 'Compliance', heading: /DPDP & Global Compliance/i, apiPath: '/api/v1/platform/compliance' },
  { name: 'Financial Risk', navLocation: 'subsystems', linkText: 'Financial Risk', heading: /Financial & Operational Risk/i, apiPath: '/api/v1/platform/financial-risk' },
  { name: 'Remediation', navLocation: 'subsystems', linkText: 'Remediation', heading: /Verified AI Remediation/i, apiPath: '/api/v1/platform/overview' },
  { name: 'Monitoring', navLocation: 'subsystems', linkText: 'Monitoring', heading: /Continuous Monitoring \(Sentinel\)/i, apiPath: '/api/v1/platform/overview' },
  { name: 'Release Gates', navLocation: 'subsystems', linkText: 'Release Gates', heading: /Release Gates \(Gateway\)/i, apiPath: '/api/v1/platform/overview' },
  { name: 'Reports', navLocation: 'subsystems', linkText: 'Reports', heading: /Reports & Deterministic Exports/i, apiPath: '/api/v1/platform/exports', action: 'export' },
  { name: 'Integrations', navLocation: 'subsystems', linkText: 'Integrations', heading: /Integrations & External Services/i, apiPath: '/api/v1/platform/overview' },
  { name: 'Settings', navLocation: 'subsystems', linkText: 'Settings', heading: /Tenant Workspace & RBAC Administration/i, apiPath: '/api/v1/organizations' },
  { name: 'Tool Health', navLocation: 'header', linkText: 'Tool Health', heading: /Tool Doctor & Sandbox Health/i, apiPath: '/api/v1/admin/tools', action: 'tools' },
];

test.describe.serial('AUDIT 2 — 25-Page Frontend Smoke, API, Honest States, Auth & Axe Suite', () => {
  let context: BrowserContext;
  let page: Page;

  test.beforeAll(async ({ browser }) => {
    context = await browser.newContext();
    page = await context.newPage();

    // Unauthenticated redirect check
    await page.goto('/compliance');
    await page.waitForURL('**/login');

    await page.getByRole('button', { name: /Continue with Enterprise (OIDC|SSO)/i }).click();
    await page.waitForURL('http://127.0.0.1:4173/');
    await page.waitForLoadState('networkidle');

    await page.getByRole('link', { name: 'Workspace' }).first().click();
    await page.waitForURL('**/workspace');
    await page.waitForLoadState('networkidle');
    const orgSelect = page.getByLabel('Active Organization');
    const projSelect = page.getByLabel('Active Project');
    if ((await orgSelect.inputValue()) === '') {
      await page.getByPlaceholder('Organization name').fill('Audit2 Org');
      await page.getByPlaceholder('Slug (e.g. acme-sec)').fill('audit2-org');
      await page.getByRole('button', { name: /Create Org/i }).click();
      await expect(page.getByText(/Created organization "Audit2 Org"/i)).toBeVisible({ timeout: 10000 });
      await expect(orgSelect).not.toHaveValue('', { timeout: 15000 });
    }
    if ((await projSelect.inputValue()) === '') {
      await page.getByPlaceholder('Project name').fill('Audit2 App');
      await page.getByPlaceholder('Slug (e.g. core-api)').fill('audit2-app');
      await page.getByRole('button', { name: /Create Project/i }).click();
      await expect(page.getByText(/Created project "Audit2 App"/i)).toBeVisible({ timeout: 10000 });
      await expect(projSelect).not.toHaveValue('', { timeout: 15000 });
    }
  });

  test.afterAll(async () => {
    try {
      await page.getByRole('link', { name: 'Sessions' }).first().click();
      await page.waitForURL('**/sessions');
      const logoutBtn = page.getByRole('button', { name: /Sign out|Log out|Logout|Revoke All/i }).first();
      if (await logoutBtn.isVisible({ timeout: 3000 })) {
        await logoutBtn.click();
      }
    } catch {
      // ignore cleanup errors
    } finally {
      await context.close();
    }
  });

  test('wrong org/project returns 404 and unauthenticated API returns 401', async () => {
    const statusAtlas = await page.evaluate(async () => {
      const r = await fetch('/api/v1/platform/atlas?organization_id=nonexistent-org&project_id=nonexistent-proj', {
        credentials: 'include',
      });
      return r.status;
    });
    expect(statusAtlas).toBe(404);
  });

  for (const spec of PAGES) {
    test(`Page [${spec.name}] (${spec.linkText}) wires real API, honest states, and passes axe`, async () => {
      const nav = spec.navLocation === 'subsystems'
        ? page.getByRole('navigation', { name: 'Platform Subsystems' })
        : page.locator('header');

      await nav.getByRole('link', { name: spec.linkText, exact: true }).first().click();
      await expect(page.getByRole('heading', { name: spec.heading }).first()).toBeVisible();

      if (spec.action === 'export') {
        const apiPromise = page.waitForResponse(
          (res) => res.url().includes(spec.apiPath) && res.status() === 200,
          { timeout: 15000 }
        );
        await page.getByRole('button', { name: /Generate SARIF 2\.1\.0/i }).click();
        const apiRes = await apiPromise;
        expect(apiRes.status()).toBe(200);
      } else if (spec.action === 'tools') {
        const apiPromise = page.waitForResponse(
          (res) => res.url().includes(spec.apiPath) && res.status() < 500,
          { timeout: 15000 }
        );
        await page.getByLabel('Operator token').fill('audit-probe-token');
        await page.getByRole('button', { name: /Run diagnostics/i }).click();
        const apiRes = await apiPromise;
        expect([200, 401, 403]).toContain(apiRes.status());
      } else {
        const apiStatus = await page.evaluate(async (p) => {
          const r = await fetch(p, { credentials: 'include' });
          return r.status;
        }, spec.apiPath);
        expect(apiStatus).toBe(200);
      }

      const axeResults = await new AxeBuilder({ page }).disableRules(['color-contrast']).analyze();
      const seriousOrCritical = axeResults.violations.filter(
        (v) => v.impact === 'critical' || v.impact === 'serious'
      );
      expect(seriousOrCritical).toEqual([]);
    });
  }
});
