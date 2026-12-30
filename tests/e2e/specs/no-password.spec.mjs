// #425: an RDP or VNC entry can be set to connect without a password, for
// a shared kiosk or guest account. The editor saves the flag on the
// protocol and shows it again when the entry is reopened.
import { test, expect } from '@playwright/test';
import { installApi, settle, entry, folder } from '../lib/api.mjs';

function kiosk(type, extra = {}) {
    const e = entry('kiosk-' + type, type, { username: 'guest', hostname: '10.0.0.30', ...extra });
    return {
        ...e,
        protocol: type,
        settings: { hostname: '10.0.0.30' },
        protocols: [{ ...e, protocol: type, settings: { username: 'guest', ...(extra.settings || {}) } }]
    };
}

async function openAcme(page) {
    await page.goto('/connections.html');
    await settle(page);
    await page.locator('.folder-row').filter({ hasText: /acme/ }).first().click();
    await expect(page.locator('#entries-title')).toHaveText('acme');
}

const putBody = (api, name) => {
    const c = api.calls.find(c => c.method === 'PUT' && new RegExp('entries/' + name + '$').test(c.path));
    return c && c.body;
};

for (const type of ['rdp', 'vnc']) {
    test(`${type}: Connect without a password is saved and shown again`, async ({ page }) => {
        const api = await installApi(page, { folders: [folder('acme', { entries: [kiosk(type), kiosk(type + 'x')] })] });
        await openAcme(page);
        await page.locator(`button[data-edit-entry="kiosk-${type}"]`).click();
        const box = page.locator(`#em-${type}-no-password`);
        await expect(box).toBeVisible();
        await expect(box).not.toBeChecked();
        await expect(page.locator(`#em-${type}-no-password`).locator('xpath=..')).toContainText('Connect without a password');
        await box.check();
        await page.locator('#em-save').click();
        await expect.poll(() => putBody(api, 'kiosk-' + type)).toBeTruthy();
        const body = putBody(api, 'kiosk-' + type);
        expect(body.protocols[0].no_password).toBe(true);
        expect(body.no_password).toBeUndefined();
        expect(body.protocols[0].prompt_credentials).toBeUndefined();
    });
}

test('an entry set to no_password opens with the box ticked, and unticking drops it', async ({ page }) => {
    const e = kiosk('rdp', { settings: { no_password: true } });
    const api = await installApi(page, { folders: [folder('acme', { entries: [e] })] });
    await openAcme(page);
    await page.locator('button[data-edit-entry="kiosk-rdp"]').click();
    await expect(page.locator('#em-rdp-no-password')).toBeChecked();
    await page.locator('#em-rdp-no-password').uncheck();
    await page.locator('#em-save').click();
    await expect.poll(() => putBody(api, 'kiosk-rdp')).toBeTruthy();
    expect(putBody(api, 'kiosk-rdp').protocols[0].no_password).toBeUndefined();
});

test('the box shows on the RDP form only, not the hidden VNC one', async ({ page }) => {
    await installApi(page, { folders: [folder('acme', { entries: [kiosk('rdp')] })] });
    await openAcme(page);
    await page.locator('button[data-edit-entry="kiosk-rdp"]').click();
    await expect(page.locator('#em-rdp-no-password')).toBeVisible();
    await expect(page.locator('#em-vnc-no-password')).toBeHidden();
});
