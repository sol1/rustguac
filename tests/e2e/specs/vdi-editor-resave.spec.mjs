// audit 2027-01, F-P6: only a full admin may set or change a VDI entry's
// container_image or container_env, and the server lets a save through
// when both are unchanged. So the editor must send them back exactly as
// stored when a connection editor saves the entry without touching them.
import { test, expect } from '@playwright/test';
import { installApi, settle, entry, folder } from '../lib/api.mjs';

const ENV = { TZ: 'Australia/Sydney', LANG: 'C.UTF-8', OPTS: 'a=b c=d' };

function desktop() {
    const e = entry('desk', 'vdi', {});
    const settings = { container_image: 'corp/desktop:1', container_env: ENV, container_username: 'svc' };
    return { ...e, protocol: 'vdi', settings: {}, protocols: [{ ...e, protocol: 'vdi', settings }] };
}

const putBody = (api, name) => {
    const c = api.calls.find(c => c.method === 'PUT' && new RegExp('entries/' + name + '$').test(c.path));
    return c && c.body;
};

test('saving a VDI entry unchanged sends its image and environment back as stored', async ({ page }) => {
    const api = await installApi(page, { folders: [folder('acme', { entries: [desktop()] })] });
    await page.goto('/connections.html');
    await settle(page);
    await page.locator('.folder-row').filter({ hasText: /acme/ }).first().click();
    await page.locator('button[data-edit-entry="desk"]').click();
    await expect(page.locator('#em-vdi-image')).toHaveValue('corp/desktop:1');
    await page.locator('#em-save').click();
    await expect.poll(() => putBody(api, 'desk')).toBeTruthy();
    const body = putBody(api, 'desk');
    const p = body.protocols ? body.protocols[0] : body;
    expect(p.container_image).toBe('corp/desktop:1');
    expect(p.container_env).toEqual(ENV);
});
