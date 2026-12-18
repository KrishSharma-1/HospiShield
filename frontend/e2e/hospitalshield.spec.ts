import { expect, test } from '@playwright/test';

test.describe('HospitalShield End-to-End Flows', () => {
  test('login, patient workflow, attack simulation, and incident triage', async ({ page }) => {
    // 1. Login as Hospital Administrator
    await page.goto('/login');
    await expect(page.getByText('HospitalShield')).toBeVisible();
    await page.getByRole('button', { name: /Hospital Admin/i }).click();
    await page.getByRole('button', { name: /Sign In Securely/i }).click();
    await expect(page).toHaveURL(/\/dashboard\/admin/);
    await expect(page.getByText('Administrator Security & Operations Dashboard')).toBeVisible();

    // 2. Patient workflow: navigate to Patient Directory & register a synthetic patient
    await page.getByRole('link', { name: 'Patient Directory' }).click();
    await expect(page).toHaveURL(/\/patients/);
    await page.getByRole('button', { name: /Register Synthetic Patient/i }).click();
    await page.getByPlaceholder('SYN-MRN-2001').fill('SYN-MRN-9001');
    await page.getByPlaceholder('Kavya Nair (Synthetic)').fill('E2E Synthetic Patient');
    await page.getByRole('button', { name: /Save Patient/i }).click();
    await expect(page.getByText('SYN-MRN-9001')).toBeVisible();

    // Open Patient Details
    await page.getByRole('row', { name: /SYN-MRN-9001/ }).getByRole('link', { name: 'View Details' }).click();
    await expect(page.getByText('E2E Synthetic Patient')).toBeVisible();

    // 3. Attack simulation flow in Simulation Lab
    await page.getByRole('link', { name: 'Simulation Lab' }).click();
    await expect(page).toHaveURL(/\/simulations/);
    const runButtons = page.getByRole('button', { name: /Run Safe Simulation/i });
    await runButtons.nth(3).click(); // Suspicious Mass File Modification & Ransomware Indicator
    await expect(page.getByText(/Detected: YES/i)).toBeVisible();

    // 4. Incident triage flow: Threat Alerts -> Incident Investigation -> Resolve
    await page.getByRole('link', { name: 'Threat Alerts' }).click();
    await expect(page).toHaveURL(/\/security\/alerts/);
    await expect(page.getByText(/Unusual for this user\?/i).first()).toBeVisible();

    await page.getByRole('link', { name: 'Incident Investigation' }).click();
    await expect(page).toHaveURL(/\/security\/incidents/);
    await page.getByRole('button', { name: /Triage \/ Update/i }).first().click();
    await page.locator('#inc-status').selectOption('resolved');
    await page.locator('#inc-res').fill('Resolved via E2E verification.');
    await page.getByRole('button', { name: /Save Investigation Update/i }).click();
    await expect(page.getByText(/updated\./i)).toBeVisible();
  });
});
