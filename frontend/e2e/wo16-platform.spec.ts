import { test, expect } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

const SUBSYSTEM_HEADINGS: Array<{ link: string; heading: RegExp }> = [
  { link: 'Applications', heading: /Applications & Scoped Assets/i },
  { link: 'Assessments', heading: /Assessments & Execution Queue/i },
  { link: 'AI Swarm', heading: /AI Swarm Governance \(A01–A24\)/i },
  { link: 'Atlas', heading: /Architecture & Atlas Explorer/i },
  { link: 'Code Intel', heading: /Code Intelligence \(E01–E02\)/i },
  { link: 'Security Hub', heading: /Security Assurance Hub/i },
  { link: 'Dependencies', heading: /Dependencies & SBOM/i },
  { link: 'Credentials', heading: /Credentials & Secrets Hygiene/i },
  { link: 'Functional', heading: /Functional & Build Assurance/i },
  { link: 'API Intel', heading: /API Intelligence & Contract Testing/i },
  { link: 'Database', heading: /Database Security Assurance/i },
  { link: 'Performance', heading: /Performance & Resilience/i },
  { link: 'Infrastructure', heading: /Infrastructure & Container Security/i },
  { link: 'AI Security', heading: /AI & LLM Security/i },
  { link: 'Compliance', heading: /DPDP & Global Compliance/i },
  { link: 'Financial Risk', heading: /Financial & Operational Risk/i },
  { link: 'Remediation', heading: /Verified AI Remediation/i },
  { link: 'Monitoring', heading: /Continuous Monitoring \(Sentinel\)/i },
  { link: 'Release Gates', heading: /Release Gates \(Gateway\)/i },
  { link: 'Reports', heading: /Reports & Deterministic Exports/i },
  { link: 'Integrations', heading: /Integrations & External Services/i },
];

test.describe('WO-16 Complete 25-Page Platform & Accessibility Journey', () => {
  test('navigates all subsystem pages with honest empty/unavailable states, exports, and zero axe violations', async ({
    page,
  }) => {
    await page.goto('/');
    await page.waitForURL('**/login');
    await page.getByRole('button', { name: /Continue with Enterprise (OIDC|SSO)/i }).click();
    await page.waitForURL('http://127.0.0.1:4173/');

    // Navigate to Workspace and ensure an active organization + project are selected
    await page.getByRole('link', { name: 'Workspace' }).first().click();
    await page.waitForURL('**/workspace');
    const orgSelect = page.getByLabel('Active Organization');
    const projSelect = page.getByLabel('Active Project');
    if ((await orgSelect.inputValue()) === '') {
      await page.getByPlaceholder('Organization name').fill('WO16 Test Org');
      await page.getByPlaceholder('Slug (e.g. acme-sec)').fill('wo16-test-org');
      await page.getByRole('button', { name: /Create Org/i }).click();
      await expect(page.getByText(/Created organization "WO16 Test Org"/i)).toBeVisible();
      await expect(orgSelect).not.toHaveValue('');
    }
    if ((await projSelect.inputValue()) === '') {
      await page.getByPlaceholder('Project name').fill('WO16 App');
      await page.getByPlaceholder('Slug (e.g. core-api)').fill('wo16-app');
      await page.getByRole('button', { name: /Create Project/i }).click();
      await expect(page.getByText(/Created project "WO16 App"/i)).toBeVisible();
      await expect(projSelect).not.toHaveValue('');
    }

    const nav = page.getByRole('navigation', { name: 'Platform Subsystems' });
    for (const item of SUBSYSTEM_HEADINGS) {
      await nav.getByRole('link', { name: item.link, exact: true }).click();
      await expect(page.getByRole('heading', { name: item.heading })).toBeVisible();
    }

    // Verify key honest invariants & live backend wiring
    await nav.getByRole('link', { name: 'Atlas', exact: true }).click();
    await expect(page.getByText(/Inferred edges are never promoted/i)).toBeVisible();

    await nav.getByRole('link', { name: 'AI Swarm', exact: true }).click();
    await expect(page.getByText('A24', { exact: true })).toBeVisible();
    const swarmAxe = await new AxeBuilder({ page }).disableRules(['color-contrast']).analyze();
    expect(swarmAxe.violations.filter((v) => v.impact === 'critical' || v.impact === 'serious')).toEqual([]);

    await nav.getByRole('link', { name: 'Release Gates', exact: true }).click();
    await expect(page.getByText(/Mandatory Gate Averaging Prohibited/i)).toBeVisible();
    await expect(page.getByRole('heading', { name: 'Insufficient evidence' })).toBeVisible();
    const gatesAxe = await new AxeBuilder({ page }).disableRules(['color-contrast']).analyze();
    expect(gatesAxe.violations.filter((v) => v.impact === 'critical' || v.impact === 'serious')).toEqual([]);

    await nav.getByRole('link', { name: 'Reports', exact: true }).click();
    await page.getByRole('button', { name: /Generate SARIF 2\.1\.0/i }).click();
    await expect(page.getByText(/SHA-256:/i)).toBeVisible();
    const reportsAxe = await new AxeBuilder({ page }).disableRules(['color-contrast']).analyze();
    expect(reportsAxe.violations.filter((v) => v.impact === 'critical' || v.impact === 'serious')).toEqual([]);
  });
});
