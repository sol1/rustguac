// The Preferences menu: the button sits left of Logout, and the theme and
// language lists open in flyouts from one row each, so the menu stays short
// however many themes and languages are installed.
import { test, expect } from '@playwright/test';
import { installApi, settle } from '../lib/api.mjs';

const IDS = ['aurora', 'dark', 'light', 'ocean', 'forest', 'sunset', 'slate', 'rose', 'mono', 'sand', 'night', 'contrast'];
const colors = (i) => ({ primary: `#2${i}3${i}4${i}`, accent: `#5${i}6${i}7${i}`, bg: '#101418', surface: '#1a2028', text: '#e6e6e6', text_dim: '#8a8f98', border: '#2a303a', input: '#141a22' });
const THEME = {
    admin_preset: 'aurora',
    admin_colors: colors(0),
    preset_order: IDS,
    presets: Object.fromEntries(IDS.map((id, i) => [id, colors(i % 10)])),
    preset_meta: Object.fromEntries(IDS.map((id) => [id, { name: id[0].toUpperCase() + id.slice(1), description: `The ${id} theme` }])),
};
const LOCALES = [
    { code: 'en', name: 'English', english_name: 'English', dir: 'ltr', hash: '' },
    { code: 'de', name: 'Deutsch', english_name: 'German', dir: 'ltr', hash: '11111111' },
    { code: 'es', name: 'Español', english_name: 'Spanish', dir: 'ltr', hash: '22222222' },
    { code: 'pl', name: 'Polski', english_name: 'Polish', dir: 'ltr', hash: '33333333' },
    { code: 'ru', name: 'Русский', english_name: 'Russian', dir: 'ltr', hash: '44444444' },
];

async function open(page, path = '/connections.html') {
    await installApi(page, {
        role: 'operator',
        routes: {
            'GET /api/auth/status': {
                oidc_enabled: false, drive_configured: false, theme: THEME,
                i18n: { default_locale: 'en', detect_browser: false, locales: LOCALES },
            },
        },
    });
    await page.goto(path);
    await settle(page);
}

const menu = (page) => page.locator('#user-menu');
const themeSub = (page) => page.locator('#um-theme-sub');
const langSub = (page) => page.locator('#um-lang-section');

for (const path of ['/connections.html', '/sessions.html']) {
    test(`Preferences sits left of Logout on ${path}`, async ({ page }) => {
        await open(page, path);
        const btn = await page.locator('#user-menu-btn').boundingBox();
        const logout = await page.locator('#logout-item').boundingBox();
        expect(btn.x + btn.width).toBeLessThanOrEqual(logout.x);
        await expect(page.locator('#user-menu-btn')).toContainText('Preferences');
        await expect(page.locator('#logout-item svg.logout-icon')).toBeVisible();
        await expect(page.locator('#logout-item')).toHaveText('Logout');
    });
}

test('the menu shows one row per list with the current choice, and fits the window', async ({ page }) => {
    await page.setViewportSize({ width: 1280, height: 600 });
    await open(page);
    await page.locator('#user-menu-btn').click();
    await expect(menu(page)).toBeVisible();
    await expect(page.locator('#um-theme-current')).toHaveText('Aurora');
    await expect(page.locator('#um-lang-current')).toHaveText('English');
    await expect(page.locator('#um-theme-list')).toBeHidden();
    await expect(page.locator('#um-lang-list')).toBeHidden();
    // Language comes straight after Theme.
    await expect(page.locator('#user-menu > .um-sub')).toHaveCount(2);
    const box = await menu(page).boundingBox();
    expect(box.y + box.height).toBeLessThanOrEqual(600);
    await expect(page.locator('#show-tour-item')).toBeInViewport();
});

test('a row opens its flyout beside the menu, and one flyout at a time', async ({ page }) => {
    await page.setViewportSize({ width: 1280, height: 600 });
    await open(page);
    await page.locator('#user-menu-btn').click();

    await page.locator('#um-theme-toggle').click();
    await expect(menu(page)).toBeVisible();
    await expect(page.locator('#um-theme-list')).toBeVisible();
    await expect(page.locator('#um-theme-toggle')).toHaveAttribute('aria-expanded', 'true');
    await expect(page.locator('#um-theme-list .um-item')).toHaveCount(IDS.length);
    const fly = await page.locator('#um-theme-list').boundingBox();
    const m = await menu(page).boundingBox();
    expect(fly.x + fly.width).toBeLessThanOrEqual(m.x);
    expect(fly.y + fly.height).toBeLessThanOrEqual(600);

    await page.locator('#um-lang-toggle').click();
    await expect(page.locator('#um-lang-list')).toBeVisible();
    await expect(page.locator('#um-theme-list')).toBeHidden();
    await expect(page.locator('#um-theme-toggle')).toHaveAttribute('aria-expanded', 'false');

    await page.locator('#um-lang-toggle').click();
    await expect(page.locator('#um-lang-list')).toBeHidden();
    await expect(menu(page)).toBeVisible();
});

test('picking a theme applies it, updates the row and closes the menu', async ({ page }) => {
    await open(page);
    await page.locator('#user-menu-btn').click();
    await page.locator('#um-theme-toggle').click();
    await page.locator('#um-theme-list .um-item', { hasText: 'Ocean' }).click();
    await expect(menu(page)).toBeHidden();
    expect(await page.evaluate(() => localStorage.getItem('rustguac_theme'))).toBe('ocean');
    await expect(page.locator('#um-theme-current')).toHaveText('Ocean');
    // Reopened, the menu starts with its flyouts closed.
    await page.locator('#user-menu-btn').click();
    await expect(page.locator('#um-theme-list')).toBeHidden();
    await expect(themeSub(page)).not.toHaveClass(/open/);
});

test('keyboard: Enter opens the menu and a flyout, Escape closes the menu', async ({ page }) => {
    await open(page);
    await page.locator('#user-menu-btn').focus();
    await page.keyboard.press('Enter');
    await expect(menu(page)).toBeVisible();
    await page.locator('#um-lang-toggle').focus();
    await page.keyboard.press('Enter');
    await expect(page.locator('#um-lang-list')).toBeVisible();
    await expect(langSub(page)).toHaveClass(/open/);
    await page.keyboard.press('Escape');
    await expect(menu(page)).toBeHidden();
    await expect(page.locator('#user-menu-btn')).toBeFocused();
    await expect(langSub(page)).not.toHaveClass(/open/);
});

test('on a phone the flyout opens inside the menu', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 800 });
    await open(page);
    await page.locator('#user-menu-btn').click();
    await page.locator('#um-lang-toggle').click();
    const fly = await page.locator('#um-lang-list').boundingBox();
    const m = await menu(page).boundingBox();
    expect(fly.x).toBeGreaterThanOrEqual(m.x);
    expect(fly.x + fly.width).toBeLessThanOrEqual(m.x + m.width + 1);
    expect(fly.x).toBeGreaterThanOrEqual(0);
});
