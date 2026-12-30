// The Docs page in another language: it asks /api/docs for the reader's
// language, shows a current translation as is, marks an outdated one with a
// banner that switches to the English original and back, and shows an
// article with no translation (the server sends English) without a banner.
import { test, expect } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { installApi, settle } from '../lib/api.mjs';

const de = JSON.parse(readFileSync(join(dirname(fileURLToPath(import.meta.url)), '../../../static/locales/de.json'), 'utf8'));

const FILLER = '<p>filler</p>'.repeat(120);
const ENGLISH = [
    { slug: 'overview', title: 'Overview', html: '<h1 id="doc-overview">Overview</h1><p>English overview, see <a href="vdi.md#gpu-acceleration">GPU</a> and <a href="#further-down">further down</a>.</p>' + FILLER + '<h2 id="doc-further-down">Further down</h2><p>Lower section</p>', lang: 'en', outdated: false },
    { slug: 'vdi', title: 'VDI Desktop Containers', html: '<h1 id="doc-vdi-desktop-containers">VDI</h1><p>English VDI</p>' + FILLER + '<h2 id="doc-gpu-acceleration">GPU acceleration</h2><p>GPU section</p>', lang: 'en', outdated: false },
    { slug: 'netbox', title: 'NetBox Integration', html: '<h1>NetBox</h1><p>English NetBox</p>', lang: 'en', outdated: false },
];
const GERMAN = [
    { slug: 'overview', title: 'Überblick', html: '<h1>Überblick</h1><p>Deutscher Überblick</p>', lang: 'de', outdated: false },
    { slug: 'vdi', title: 'VDI-Desktop-Container', html: '<h1>VDI</h1><p>Alte deutsche VDI-Seite</p>', lang: 'de', outdated: true },
    ENGLISH[2],
];

async function open(page, lang, hash = '') {
    const locales = [{ code: 'en', name: 'English', english_name: 'English', dir: 'ltr', hash: '' }];
    if (lang === 'de') locales.push({ code: 'de', name: 'Deutsch', english_name: 'German', dir: 'ltr', hash: '' });
    const api = await installApi(page, {
        role: 'viewer',
        routes: {
            'GET /api/auth/status': {
                oidc_enabled: false, drive_configured: false, theme: 'dark',
                i18n: { default_locale: lang, detect_browser: false, locales },
            },
            'GET /api/locales/de': { _meta: de._meta, strings: de.strings },
            'GET /api/docs': (req, url) => (url.searchParams.get('lang') === 'de' ? GERMAN : ENGLISH),
        },
    });
    await page.goto('/docs.html' + hash);
    await settle(page);
    return api;
}

const banner = (page) => page.locator('.docs-outdated-banner');
const body = (page) => page.locator('#content .docs-body');

test('a German reader gets the German docs, a current one with no banner', async ({ page }) => {
    const api = await open(page, 'de');
    await expect(page.locator('#sidebar a')).toHaveText(['Überblick', 'VDI-Desktop-Container', 'NetBox Integration']);
    await expect(body(page)).toContainText('Deutscher Überblick');
    await expect(banner(page)).toHaveCount(0);
    expect(api.calls.some(c => c.path === '/api/docs' && c.query.lang === 'de')).toBe(true);
});

test('a German reader never fetches the English docs first', async ({ page }) => {
    const api = await open(page, 'de');
    await expect(body(page)).toContainText('Deutscher Überblick');
    // The first visit in a language reloads once (i18n.js), so German may be
    // fetched twice; English never is.
    const docsCalls = api.calls.filter(c => c.path === '/api/docs');
    expect(docsCalls.length).toBeGreaterThan(0);
    expect(docsCalls.every(c => c.query.lang === 'de')).toBe(true);
});

test('links open another doc at its section, or a section of the same doc', async ({ page }) => {
    await open(page, 'en');
    await expect(body(page)).toContainText('English overview');

    await body(page).locator('a', { hasText: 'further down' }).click();
    await expect(page).toHaveURL(/#overview\/further-down$/);
    await expect(page.locator('#doc-further-down')).toBeInViewport();

    await body(page).locator('a', { hasText: 'GPU' }).first().click();
    await expect(body(page)).toContainText('English VDI');
    await expect(page).toHaveURL(/#vdi\/gpu-acceleration$/);
    await expect(page.locator('#doc-gpu-acceleration')).toBeInViewport();
    await expect(page.locator('#sidebar a.active')).toHaveText('VDI Desktop Containers');

    await page.goBack();
    await expect(body(page)).toContainText('English overview');
    await expect(page.locator('#doc-further-down')).toBeInViewport();

    // A link with a section opens there directly.
    await page.goto('/docs.html#vdi/gpu-acceleration');
    await expect(page.locator('#doc-gpu-acceleration')).toBeInViewport();
});

test('an outdated translation has a banner that switches to English and back', async ({ page }) => {
    await open(page, 'de', '#vdi');
    await expect(body(page)).toContainText('Alte deutsche VDI-Seite');
    await expect(banner(page)).toContainText(de.strings['docs.outdated']);
    const button = banner(page).locator('button');
    await expect(button).toHaveText(de.strings['docs.view_english']);

    await button.click();
    await expect(body(page)).toContainText('English VDI');
    await expect(banner(page)).toBeVisible();
    await expect(button).toHaveText(de.strings['docs.view_translation']);

    await button.click();
    await expect(body(page)).toContainText('Alte deutsche VDI-Seite');
    await expect(button).toHaveText(de.strings['docs.view_english']);
});

test('an article with no translation shows the English without a banner', async ({ page }) => {
    await open(page, 'de', '#netbox');
    await expect(body(page)).toContainText('English NetBox');
    await expect(banner(page)).toHaveCount(0);
});

test('an English reader asks for English and never sees the banner', async ({ page }) => {
    const api = await open(page, 'en', '#vdi');
    await expect(body(page)).toContainText('English VDI');
    await expect(banner(page)).toHaveCount(0);
    const docsCalls = api.calls.filter(c => c.path === '/api/docs');
    expect(docsCalls.length).toBeGreaterThan(0);
    expect(docsCalls.every(c => !c.query.lang)).toBe(true);
});
