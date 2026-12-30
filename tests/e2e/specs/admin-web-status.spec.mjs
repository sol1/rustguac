// The Web Sessions status card keeps its details (runtime, host mode,
// proxy, keep-alive) in a flyout behind a Details button, so its grid row
// is no taller than a plain card.
import { test, expect } from '@playwright/test';
import { installApi, settle } from '../lib/api.mjs';

const SYSTEM = {
    version: '1.17.1',
    sessions: { active: 2, pending: 0, total_current: 2 },
    users: { count: 7 },
    history: { total_sessions: 1234 },
    recordings: { count: 12, size_mb: 340, disk_usage_pct: 41 },
    vault: { configured: true, connected: true },
    features: { oidc: true, drive: false, tls: true },
};
const WEB = {
    configured: true, default_mode: 'container', default_browser: 'chromium', allow_host_mode: true,
    proxy_filter: true, default_proxy: 'builtin', idle_timeout_mins: 5, kept: 1,
    container: { runtime: 'Docker 28.1.1', ready: true, error: null, images: [{ image: 'sol1/rustguac-web-chromium:1.17.1', present: true }] },
    host: { ready: true, xvnc: { found: true, path: '/usr/bin/Xvnc' }, chromium: { found: true, path: '/usr/bin/chromium' } },
};

async function open(page) {
    await page.setViewportSize({ width: 1280, height: 800 });
    await installApi(page, {
        role: 'admin',
        routes: { 'GET /api/system/status': SYSTEM, 'GET /api/web/status': WEB },
    });
    await page.goto('/admin.html');
    await settle(page);
    await expect(page.locator('#ss-web')).toHaveText('Containers chromium');
}

const card = (page, id) => page.locator('.status-card').filter({ has: page.locator('#' + id) });

test('the Web Sessions card is no taller than a plain card', async ({ page }) => {
    await open(page);
    await expect(page.locator('#ss-web-detail')).toBeHidden();
    const web = await card(page, 'ss-web').boundingBox();
    const version = await card(page, 'ss-version').boundingBox();
    // The grid stretches a row to its tallest card: the row holding Web
    // Sessions is as tall as one with only a label, a value and one line.
    const recordings = await card(page, 'ss-recordings').boundingBox();
    expect(web.height).toBeLessThanOrEqual(recordings.height + 1);
    expect(version.height).toBeLessThanOrEqual(recordings.height + 1);
});

test('Details opens the facts one per line, and closes on a click elsewhere or Escape', async ({ page }) => {
    await open(page);
    const btn = page.locator('#ss-web-more');
    const fly = page.locator('#ss-web-detail');
    await btn.click();
    await expect(fly).toBeVisible();
    await expect(btn).toHaveAttribute('aria-expanded', 'true');
    await expect(fly.locator('li')).toHaveText([
        'Containers: Docker 28.1.1', 'Host: available', 'Proxy: builtin', 'Kept after disconnect: 5 min (1 now)',
    ]);
    const box = await fly.boundingBox();
    expect(box.x).toBeGreaterThanOrEqual(0);
    expect(box.x + box.width).toBeLessThanOrEqual(1280);

    await page.locator('h2').first().click();
    await expect(fly).toBeHidden();
    await expect(btn).toHaveAttribute('aria-expanded', 'false');

    await btn.click();
    await expect(fly).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(fly).toBeHidden();
    await expect(btn).toBeFocused();
});
