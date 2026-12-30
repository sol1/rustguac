// A folder with a display name shows it as the title with the folder key as
// a sub-header, in the entries header and in the sidebar; the folder modal
// offers a Display name field.
import { test, expect } from '@playwright/test';
import { installApi, settle } from '../lib/api.mjs';

test('display name over the key in the header and the sidebar', async ({ page }) => {
    await installApi(page);
    await page.goto('/connections.html');
    await settle(page);
    // The acme folder carries a display name, beta does not.
    const acme = page.locator('.folder-row').filter({ hasText: "Dani & Fiori's Gourmet Pizzeria" }).first();
    await expect(acme).toBeVisible();
    await expect(acme).toContainText('acme');
    await acme.click();
    await expect(page.locator('#entries-title')).toHaveText("Dani & Fiori's Gourmet Pizzeria");
    await expect(page.locator('#entries-key')).toHaveText('acme');

    await page.locator('.folder-row').filter({ hasText: /beta/ }).first().click();
    await expect(page.locator('#entries-title')).toHaveText('beta');
    await expect(page.locator('#entries-key')).toBeHidden();
});

test('the folder modal has a Display name field and sends it', async ({ page }) => {
    const api = await installApi(page, { role: 'admin' });
    await page.goto('/connections.html');
    await settle(page);
    await page.locator('.folder-row').filter({ hasText: /beta/ }).first().click();
    await expect(page.locator('#entries-title')).toHaveText('beta');
    await page.locator('#btn-edit-folder').click();
    const display = page.locator('#fm-display');
    await expect(display).toBeVisible();
    await display.fill('Beta Industries Pty Ltd');
    await page.locator('#folder-modal button[type="submit"], #folder-modal .btn-primary, #fm-save').first().click();
    await expect.poll(() => api.calls.some(c => c.method === 'PUT' && /\/api\/addressbook\/folders\/shared\/beta$/.test(c.path)
        && c.body && c.body.display_name === 'Beta Industries Pty Ltd')).toBe(true);
});

test('display names survive a live folder-list refresh', async ({ page }) => {
    let triggerTreeRefresh = false;
    let acmeDisplayName = "Dani & Fiori's Gourmet Pizzeria";
    const api = await installApi(page, {
        role: 'admin',
        routes: {
            'GET /api/addressbook/version': (_req, url) => {
                if (!url.searchParams.has('since') || !triggerTreeRefresh) {
                    return { version: 1, changed_at: 0, epoch: 1, changes: url.searchParams.has('since') ? [] : null };
                }
                return {
                    version: 2,
                    changed_at: 1,
                    epoch: 1,
                    changes: [{ scope: 'shared', folder: 'beta', kind: 'tree' }],
                };
            },
            'GET /api/addressbook/folders': () => ([
                {
                    name: 'acme',
                    scope: 'shared',
                    path: 'acme',
                    description: 'Acme tenant (NetBox)',
                    display_name: acmeDisplayName,
                    has_children: false,
                },
                {
                    name: 'beta',
                    scope: 'shared',
                    path: 'beta',
                    description: 'Beta Industries',
                    display_name: '',
                    has_children: false,
                },
            ]),
        },
    });
    await page.goto('/connections.html');
    await settle(page);

    const acmeRow = page.locator('.folder-row').filter({ hasText: 'acme' }).first();
    await acmeRow.click();
    await expect(acmeRow).toContainText(acmeDisplayName);
    await expect(page.locator('#entries-title')).toHaveText(acmeDisplayName);
    await expect(page.locator('#entries-key')).toHaveText('acme');

    // Simulate a live tree change triggering reloadFolderList() via GET /api/addressbook/folders.
    acmeDisplayName = 'Dani & Fiori Updated';
    triggerTreeRefresh = true;
    await page.evaluate(() => window.dispatchEvent(new Event('focus')));

    await expect.poll(() => api.calls.some(c => c.method === 'GET' && c.path === '/api/addressbook/folders')).toBe(true);
    await expect(acmeRow).toContainText('Dani & Fiori Updated');
    await expect(page.locator('#entries-title')).toHaveText('Dani & Fiori Updated');
    await expect(page.locator('#entries-key')).toHaveText('acme');
});
