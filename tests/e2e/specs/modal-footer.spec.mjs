// Buttons in a dialog footer line up: a Save or Connect (.btn-connect, the
// smaller table-row size elsewhere) is as tall as the Close or Cancel
// beside it.
import { test, expect } from '@playwright/test';
import { installApi, settle } from '../lib/api.mjs';

for (const [modal, a, b] of [['my-creds-modal', 'my-creds-save', 'my-creds-close'], ['cred-modal', 'cred-connect', 'cred-cancel']]) {
    test(`${modal}: footer buttons line up`, async ({ page }) => {
        await installApi(page, { role: 'admin' });
        await page.goto('/connections.html');
        await settle(page);
        await page.evaluate((id) => document.getElementById(id).classList.add('active'), modal);
        const first = await page.locator('#' + a).boundingBox();
        const second = await page.locator('#' + b).boundingBox();
        expect(Math.abs(first.y - second.y)).toBeLessThan(1);
        expect(Math.abs(first.height - second.height)).toBeLessThan(1);
    });
}

test('Connect to a host: Connect, Save as entry and Cancel line up', async ({ page }) => {
    await installApi(page, { role: 'poweruser' });
    await page.goto('/connections.html');
    await settle(page);
    await page.locator('#rg-adhoc').click();
    await expect(page.locator('#entry-modal')).toHaveClass(/adhoc/);
    // Save as entry shows once the user can save; show it to measure it.
    await page.evaluate(() => { document.getElementById('em-saveas').style.display = ''; });
    const boxes = await Promise.all(['em-connect', 'em-saveas', 'em-cancel'].map(id => page.locator('#' + id).boundingBox()));
    for (const b of boxes) {
        expect(Math.abs(b.y - boxes[0].y)).toBeLessThan(1);
        expect(Math.abs(b.height - boxes[0].height)).toBeLessThan(1);
    }
});
