import { test, expect } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

test.describe('Phase 02.6 API + Frontend Security Integration', () => {
  test('OIDC login, cookie+CSRF session, rotation, workspace/audit-log, and axe smoke', async ({ page }) => {
    // 1. Unauthenticated root redirects to /login (fail-closed)
    await page.goto('/');
    await page.waitForURL('**/login');
    await expect(page.getByRole('heading', { name: /Sign in to SecureScan 3.0/i })).toBeVisible();
    const oidcBtn = page.getByRole('button', { name: /Continue with Enterprise (OIDC|SSO)/i });
    await expect(oidcBtn).toBeVisible();

    const loginAxe = await new AxeBuilder({ page }).disableRules(['color-contrast']).analyze();
    expect(loginAxe.violations.filter((v) => v.impact === 'critical' || v.impact === 'serious')).toEqual([]);

    // 2. Complete Mock OIDC login -> lands on / with honest capability-status banner
    await oidcBtn.click();
    await page.waitForURL('http://127.0.0.1:4173/');
    await expect(page.getByText(/Assessment execution is unavailable/i)).toBeVisible();

    // Verify zero tokens stored in localStorage or sessionStorage
    const storageDump = await page.evaluate(() => ({
      lsKeys: Object.keys(window.localStorage),
      ssKeys: Object.keys(window.sessionStorage),
    }));
    expect(storageDump.lsKeys).toEqual([]);
    expect(storageDump.ssKeys).toEqual([]);

    const homeAxe = await new AxeBuilder({ page }).disableRules(['color-contrast']).analyze();
    expect(homeAxe.violations.filter((v) => v.impact === 'critical' || v.impact === 'serious')).toEqual([]);

    // 3. Navigate via SPA link to Workspace, create Organization + Project, verify Audit Log
    await page.getByRole('link', { name: 'Workspace' }).first().click();
    await page.waitForURL('**/workspace');
    await page.getByPlaceholder('Organization name').fill('E2E Cyber Org');
    await page.getByPlaceholder('Slug (e.g. acme-sec)').fill('e2e-cyber-org');
    await page.getByRole('button', { name: /Create Org/i }).click();
    await expect(page.getByText(/Created organization "E2E Cyber Org"/i)).toBeVisible();

    await page.getByPlaceholder('Project name').fill('Core Platform');
    await page.getByPlaceholder('Slug (e.g. core-api)').fill('core-platform');
    await page.getByRole('button', { name: /Create Project/i }).click();
    await expect(page.getByText(/Created project "Core Platform"/i)).toBeVisible();

    await expect(page.getByText(/Authorization Audit Log/i)).toBeVisible();

    const wsAxe = await new AxeBuilder({ page }).disableRules(['color-contrast']).analyze();
    expect(wsAxe.violations.filter((v) => v.impact === 'critical' || v.impact === 'serious')).toEqual([]);

    // 4. Navigate via SPA link to Sessions page and verify session rotation/renewal increments rotation_count
    await page.getByRole('link', { name: 'Sessions' }).first().click();
    await page.waitForURL('**/sessions');
    await expect(page.getByText(/Your Sessions \(1\)/i)).toBeVisible();
    await page.getByRole('button', { name: /Renew Session/i }).click();
    await expect(page.getByText(/Current session renewed with a fresh CSRF token/i)).toBeVisible();
    const sessionAfterRenew = await page.evaluate(async () => {
      const r = await fetch('/api/v1/auth/session', { credentials: 'include' });
      return r.json();
    });
    expect(sessionAfterRenew.rotation_count).toBe(1);

    const sessAxe = await new AxeBuilder({ page }).disableRules(['color-contrast']).analyze();
    expect(sessAxe.violations.filter((v) => v.impact === 'critical' || v.impact === 'serious')).toEqual([]);
  });
});
