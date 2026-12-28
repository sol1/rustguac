// Group mappings are site policy: only a full admin (holding every
// permission) may change them, and the server refuses anyone else. A role
// manager sees them read-only, with a note saying why, and deleting a role
// a mapping uses tells them a full admin has to move it instead of
// offering a move the server would refuse.
import { test, expect } from '@playwright/test';
import { installApi, settle, ROLE_PERMS } from '../lib/api.mjs';

const ROLE_MANAGER = ['admin.roles', 'admin.users', 'docs.view'];
const ROLES = [
    { name: 'admin', display_name: 'Admin', builtin: true, permissions: [] },
    { name: 'operator', display_name: 'Operator', builtin: true, permissions: [] },
    { name: 'support', display_name: 'Support desk', builtin: false, permissions: ['connections.connect'] },
];
const MAPPINGS = [{ id: 1, oidc_group: 'support-team', role: 'support', created_at: '2026-12-01 00:00:00' }];

async function open(page, permissions, extra = {}) {
    const api = await installApi(page, {
        role: 'admin',
        routes: {
            'GET /api/me': { name: 'tester@example.com', role: 'custom', roles: ['custom'], permissions,
                groups: [], vault_enabled: true, vault_configured: true },
            'GET /api/admin/roles': ROLES,
            'GET /api/admin/permissions': ROLE_PERMS.admin.map(name => ({ name, description: name, sensitive: false })),
            'GET /api/admin/users': [],
            'GET /api/admin/user-tokens': [],
            'GET /api/admin/group-mappings': MAPPINGS,
            ...extra,
        },
    });
    await page.goto('/admin.html');
    await settle(page);
    return api;
}

test('a role manager sees group mappings read-only', async ({ page }) => {
    await open(page, ROLE_MANAGER);
    const row = page.locator('#mappings-body tr');
    await expect(row).toHaveCount(1);
    await expect(row.locator('td').nth(1)).toHaveText('Support desk');
    await expect(row.locator('select, button')).toHaveCount(0);
    await expect(page.locator('#mapping-form')).toBeHidden();
    await expect(page.locator('#mappings-readonly')).toBeVisible();
});

test('a full admin can change group mappings', async ({ page }) => {
    await open(page, ROLE_PERMS.admin);
    const row = page.locator('#mappings-body tr');
    await expect(row.locator('select')).toHaveValue('support');
    await expect(row.locator('button')).toHaveCount(1);
    await expect(page.locator('#mapping-form')).toBeVisible();
    await expect(page.locator('#mappings-readonly')).toBeHidden();
});

test('a role manager deleting a mapped role is told a full admin has to move it', async ({ page }) => {
    const api = await open(page, ROLE_MANAGER, {
        'DELETE /api/admin/roles/support': { status: 409, contentType: 'application/json',
            body: JSON.stringify({ error: 'role in use', usage: { users: [], mappings: ['support-team'], token_caps: 0, api_keys: [] } }) },
    });
    await page.locator('#roles-body tr', { hasText: 'Support desk' }).locator('button', { hasText: 'delete' }).click();
    await page.locator('#rg-dialog-ok').click();
    const panel = page.locator('#role-form');
    await expect(panel).toBeVisible();
    await expect(panel).toContainText('only a full admin can change those');
    await expect(panel.locator('#rf-perms select, #rf-perms button')).toHaveCount(0);
    expect(api.calls.filter(c => c.method === 'DELETE' && c.query.reassign_to)).toEqual([]);
});
