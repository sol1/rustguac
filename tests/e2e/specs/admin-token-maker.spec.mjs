// Admin's user token list says who made each token, and marks one its maker
// no longer covers as refused, with the reason (the server refuses such a
// token on every request; `maker_ok` is that check).
import { test, expect } from '@playwright/test';
import { installApi, settle } from '../lib/api.mjs';

const token = (id, email, name, extra) => ({
    id, user_id: id, email, name, max_role: null, expires_at: null, disabled: false,
    created_at: '2026-12-01 00:00:00', last_used_at: null,
    minted_by: null, minted_by_kind: null, maker_ok: true, ...extra,
});

const TOKENS = [
    token(1, 'alice@example.com', 'laptop'),
    token(2, 'bob@example.com', 'netbox', { minted_by: 'helpdesk@example.com', minted_by_kind: 'user' }),
    token(3, 'carol@example.com', 'ci', { minted_by: 'ops', minted_by_kind: 'key', maker_ok: false }),
    token(4, 'dan@example.com', 'old', { minted_by: '(unknown)', minted_by_kind: 'unknown', maker_ok: false }),
    token(5, 'erin@example.com', 'off', { minted_by: 'ops', minted_by_kind: 'key', maker_ok: false, disabled: true }),
];

test('the token list shows who made each token and which are refused', async ({ page }) => {
    await installApi(page, {
        role: 'admin',
        routes: {
            'GET /api/admin/roles': [],
            'GET /api/admin/permissions': [],
            'GET /api/admin/users': [],
            'GET /api/admin/user-tokens': TOKENS,
        },
    });
    await page.goto('/admin.html');
    await settle(page);

    const header = await page.locator('#tokens-table thead th').allTextContents();
    expect(header.slice(0, 3)).toEqual(['User', 'Name', 'Made by']);

    const rows = page.locator('#tokens-body tr');
    await expect(rows).toHaveCount(5);
    const cells = async (i) => (await rows.nth(i).locator('td').allTextContents()).map(s => s.trim());
    const MADE_BY = 2;
    const STATUS = 7;

    expect((await cells(0))[MADE_BY]).toBe('owner');
    expect((await cells(0))[STATUS]).toBe('active');
    expect((await cells(1))[MADE_BY]).toBe('helpdesk@example.com');
    expect((await cells(1))[STATUS]).toBe('active');
    expect((await cells(2))[MADE_BY]).toBe('API key: ops');
    expect((await cells(2))[STATUS]).toBe('refused');
    await expect(rows.nth(2).locator('td').nth(STATUS)).toHaveAttribute('title', /no longer holds everything its owner holds/);
    await expect(rows.nth(2)).toHaveClass(/disabled-row/);
    expect((await cells(3))[MADE_BY]).toBe('unknown');
    expect((await cells(3))[STATUS]).toBe('refused');
    // Disabled says disabled, whatever its maker.
    expect((await cells(4))[STATUS]).toBe('disabled');
});
