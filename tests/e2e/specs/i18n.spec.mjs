// #404: translated UIs. With only English installed the pages ask for no
// locale pack. With a pack installed, markup, attributes and text built in
// scripts follow it, a sentence with inline code or a link keeps those
// elements wherever the translation puts them, and Settings switches back.
import { test, expect } from '@playwright/test';
import { installApi, settle } from '../lib/api.mjs';

const RU = {
    _meta: { code: 'ru', name: 'Русский', english_name: 'Russian', dir: 'ltr' },
    strings: {
        'nav.connections': 'Подключения',
        'connections.folder.e_g_infra_servers_placeholder': 'напр. infra-servers',
        'connections.fav.add': 'В избранное',
        // English order is "... your own {link}, such as {code}."
        'connections.editor.a_one_off_connection_to': 'Пример: {code}. Подробнее: {link}.',
        'connections.editor.credential_variables': 'переменные учётных данных',
    },
};

const i18nStatus = (locales, extra = {}) => ({
    oidc_enabled: false, drive_configured: false, theme: 'dark',
    i18n: { default_locale: 'en', detect_browser: false, locales, ...extra },
});
const EN = { code: 'en', name: 'English', english_name: 'English', dir: 'ltr', hash: '' };
const RU_META = { code: 'ru', name: 'Русский', english_name: 'Russian', dir: 'ltr', hash: '0123abcd' };

test('English only: no locale requests and the inline English stays', async ({ page }) => {
    const api = await installApi(page, {
        role: 'operator',
        routes: { 'GET /api/auth/status': i18nStatus([EN]) },
    });
    await page.goto('/connections.html');
    await settle(page);
    await expect(page.locator('nav a[href="/connections.html"]').first()).toHaveText('Connections');
    expect(api.calls.filter(c => c.path.startsWith('/api/locales/'))).toEqual([]);
    await expect(page.locator('html')).toHaveAttribute('lang', 'en');
});

test('a Russian pack translates markup, attributes, script text and slotted sentences', async ({ page }) => {
    const errors = [];
    page.on('pageerror', e => errors.push(String(e)));
    const api = await installApi(page, {
        role: 'operator',
        routes: {
            'GET /api/auth/status': i18nStatus([EN, RU_META], { default_locale: 'ru' }),
            'GET /api/locales/ru': RU,
        },
    });
    await page.goto('/connections.html');
    await settle(page);

    await expect(page.locator('html')).toHaveAttribute('lang', 'ru');
    await expect(page.locator('nav a[href="/connections.html"]').first()).toHaveText('Подключения');
    await expect(page.locator('#fm-name')).toHaveAttribute('placeholder', 'напр. infra-servers');
    // Untranslated keys keep their English.
    await expect(page.locator('nav a[href="/docs.html"]').first()).toHaveText('Docs');

    // Text a script builds: the star on each entry.
    await page.locator('.folder-row').filter({ hasText: /beta/ }).first().click();
    const star = page.locator('.main .entries-table tbody tr').filter({ hasText: 'app01' }).locator('.fav-star');
    await expect(star).toHaveAttribute('title', 'В избранное');

    // The slotted hint: the same <code> and <a> elements, in the translation's order.
    const hint = await page.locator('#em-adhoc-hint').evaluate(el => ({
        text: el.textContent,
        kids: Array.from(el.children).map(c => [c.tagName, c.getAttribute('data-i18n-slot'), c.getAttribute('href'), c.textContent]),
    }));
    expect(hint.text).toBe('Пример: $my_ssh_key. Подробнее: переменные учётных данных.');
    expect(hint.kids).toEqual([
        ['CODE', 'code', null, '$my_ssh_key'],
        ['A', 'link', '/docs.html#credential-variables', 'переменные учётных данных'],
    ]);

    expect(api.calls.filter(c => c.path === '/api/locales/ru').length).toBeGreaterThan(0);
    expect(errors).toEqual([]);
});

test('picking English in Settings puts the English back', async ({ page }) => {
    await installApi(page, {
        role: 'operator',
        routes: {
            'GET /api/auth/status': i18nStatus([EN, RU_META], { default_locale: 'ru' }),
            'GET /api/locales/ru': RU,
        },
    });
    await page.goto('/connections.html');
    await settle(page);
    await expect(page.locator('nav a[href="/connections.html"]').first()).toHaveText('Подключения');

    const english = page.locator('#um-lang-list .um-item', { hasText: 'English' });
    await expect(english).toHaveCount(1);
    await english.evaluate(el => el.click());
    await expect(page.locator('nav a[href="/connections.html"]').first()).toHaveText('Connections');
    await expect(page.locator('html')).toHaveAttribute('lang', 'en');
    const hint = await page.locator('#em-adhoc-hint').evaluate(el => el.textContent.replace(/\s+/g, ' ').trim());
    expect(hint).toBe('A one-off connection to any host. Nothing is saved. Credential fields accept your own credential variables, such as $my_ssh_key.');
});
