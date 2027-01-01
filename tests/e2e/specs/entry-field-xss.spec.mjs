// Audit 2027-01 (P1, P2): entry fields are data, never markup. A flat entry's
// type went raw into the type badge, and the editor put autofill rows and
// allowed domains into value="..." with an escaper that left quotes alone.
import { test, expect } from '@playwright/test';
import { installApi, settle, entry, folder } from '../lib/api.mjs';

const TAG = '"><img src=x onerror="window.__xss=1">';
const ATTR = '" style="animation:rg-shimmer 1s" onanimationstart="window.__xss=1" x="';

async function openAcme(page) {
    await page.goto('/connections.html');
    await settle(page);
    await page.locator('.folder-row').filter({ hasText: /acme/ }).first().click();
    await expect(page.locator('#entries-title')).toHaveText('acme');
}

test('a hostile entry type is shown as text in the list', async ({ page }) => {
    const e = entry('evil', 'ssh' + TAG);
    await installApi(page, { folders: [folder('acme', { entries: [e] })] });
    await openAcme(page);
    await expect(page.locator('.type-cell')).toContainText('<IMG');
    expect(await page.locator('.type-cell img').count()).toBe(0);
    await page.waitForTimeout(300);
    expect(await page.evaluate(() => window.__xss)).toBeUndefined();
});

test('hostile autofill rows and allowed domains stay inside their inputs', async ({ page }) => {
    const e = entry('webevil', 'web', {
        fields: {
            autofill: [{ url: 'https://a.example/' + ATTR, username: 'u' + ATTR, password: '' }],
            allowed_domains: ['a.example' + ATTR]
        }
    });
    await installApi(page, { folders: [folder('acme', { entries: [e] })] });
    await openAcme(page);
    await page.locator('button[data-edit-entry="webevil"]').click();
    await page.waitForTimeout(1500);
    expect(await page.evaluate(() => window.__xss)).toBeUndefined();
    const values = await page.evaluate(() =>
        Array.from(document.querySelectorAll('input')).map(i => i.value));
    expect(values).toContain('https://a.example/' + ATTR);
    expect(values).toContain('a.example' + ATTR);
});
