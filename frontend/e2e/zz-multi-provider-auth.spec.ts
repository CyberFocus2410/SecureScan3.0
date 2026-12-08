import { test, expect } from '@playwright/test';

test.describe('Multi-Provider Authentication UI & Navigation Guard', () => {
  test('renders 4 providers cleanly, hides protected nav when logged out, and shows linked identities after login', async ({ page }) => {
    await page.goto('/login');
    await expect(page.getByRole('heading', { name: /Sign in to SecureScan 3.0/i })).toBeVisible();

    // Protected navigation links and sign out must not be rendered when unauthenticated
    await expect(page.getByRole('link', { name: 'Workspace' })).toHaveCount(0);
    await expect(page.getByRole('link', { name: 'Sessions' })).toHaveCount(0);
    await expect(page.getByRole('button', { name: /Sign out/i })).toHaveCount(0);

    // Individual and Enterprise/Self-Hosted sections and all 4 provider buttons are visible
    await expect(page.getByText(/Individual Developer Sign-In/i)).toBeVisible();
    await expect(page.getByText(/Enterprise & Self-Hosted SSO/i)).toBeVisible();

    const googleBtn = page.getByRole('button', { name: /Continue with Google/i });
    const githubBtn = page.getByRole('button', { name: /Continue with GitHub/i });
    const enterpriseBtn = page.getByRole('button', { name: /Continue with Enterprise SSO/i });
    const keycloakBtn = page.getByRole('button', { name: /Continue with Keycloak/i });

    await expect(googleBtn).toBeVisible();
    await expect(githubBtn).toBeVisible();
    await expect(enterpriseBtn).toBeVisible();
    await expect(keycloakBtn).toBeVisible();

    // Unconfigured providers in E2E stack are honestly disabled; Enterprise SSO is enabled
    await expect(googleBtn).toBeDisabled();
    await expect(githubBtn).toBeDisabled();
    await expect(keycloakBtn).toBeDisabled();
    await expect(enterpriseBtn).toBeEnabled();

    // Sign in with Enterprise SSO
    await enterpriseBtn.click();
    await page.waitForURL('http://127.0.0.1:4173/');

    // Protected navigation is now visible
    await expect(page.getByRole('link', { name: 'Workspace' }).first()).toBeVisible();

    // Workspace and Settings both surface Linked Sign-In Identities; page reload restores in-memory CSRF token
    await page.getByRole('link', { name: 'Workspace' }).first().click();
    await page.waitForURL('**/workspace');
    await page.reload();
    await page.waitForURL('**/workspace');
    await expect(page.getByRole('heading', { name: /Linked Sign-In Identities/i })).toBeVisible();

    await page.getByRole('link', { name: 'Settings' }).first().click();
    await page.waitForURL('**/settings');
    await expect(page.getByRole('heading', { name: /Linked Sign-In Identities/i })).toBeVisible();

    // Sign out returns to /login and hides protected nav again
    await page.getByRole('button', { name: /Sign out/i }).click();
    await page.waitForURL('**/login');
    await expect(page.getByRole('link', { name: 'Workspace' })).toHaveCount(0);
  });
});
