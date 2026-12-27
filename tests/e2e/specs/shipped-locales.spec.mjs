// The languages rustguac ships (static/locales/*.json other than en.json):
// each page loads in each one without a script error, shows no unfilled
// {placeholder}, and does not scroll sideways on a laptop-sized window,
// which longer translations are the first to break.
import { test, expect } from '@playwright/test';
import { readdirSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { installApi, settle } from '../lib/api.mjs';

const localesDir = join(dirname(fileURLToPath(import.meta.url)), '../../../static/locales');
const packs = readdirSync(localesDir)
    .filter(f => f.endsWith('.json') && f !== 'en.json')
    .map(f => JSON.parse(readFileSync(join(localesDir, f), 'utf8')));

const PAGES = ['/index.html', '/connections.html', '/sessions.html', '/recordings.html', '/reports.html', '/admin.html', '/tokens.html', '/docs.html'];

test.use({ viewport: { width: 1366, height: 768 } });

test('at least one language ships', () => {
    expect(packs.length).toBeGreaterThan(0);
});

// The stub API answers some admin calls with {}, which throws in English
// too; only errors a translation adds count.
async function visit(page, path) {
    const errors = [];
    const onErr = e => errors.push(String(e));
    page.on('pageerror', onErr);
    await page.goto(path);
    await settle(page, 400);
    page.off('pageerror', onErr);
    return errors;
}

let englishErrors = null;
async function englishBaseline(browser) {
    if (englishErrors) return englishErrors;
    const page = await browser.newPage({ viewport: { width: 1366, height: 768 } });
    await installApi(page, { role: 'admin' });
    englishErrors = {};
    for (const path of PAGES) englishErrors[path] = await visit(page, path);
    await page.close();
    return englishErrors;
}

for (const pack of packs) {
    const code = pack._meta.code;
    test(`${code}: every page loads, fills its placeholders and fits`, async ({ page, browser }) => {
        const baseline = await englishBaseline(browser);
        const errors = [];
        const meta = { code, name: pack._meta.name, english_name: pack._meta.english_name, dir: pack._meta.dir || 'ltr', hash: '' };
        await installApi(page, {
            role: 'admin',
            routes: {
                'GET /api/auth/status': {
                    oidc_enabled: false, drive_configured: false, theme: 'dark',
                    i18n: {
                        default_locale: code, detect_browser: false,
                        locales: [{ code: 'en', name: 'English', english_name: 'English', dir: 'ltr', hash: '' }, meta],
                    },
                },
                [`GET /api/locales/${code}`]: { _meta: pack._meta, strings: pack.strings },
            },
        });
        for (const path of PAGES) {
            for (const e of await visit(page, path)) if (!baseline[path].includes(e)) errors.push(`${path}: ${e}`);
            await expect(page.locator('html'), path).toHaveAttribute('lang', code);
            const m = await page.evaluate(() => {
                const shown = Array.from(document.querySelectorAll('[data-i18n]'))
                    .map(el => el.textContent)
                    .concat(Array.from(document.querySelectorAll('[data-i18n-placeholder]')).map(el => el.placeholder))
                    .concat(Array.from(document.querySelectorAll('[data-i18n-title]')).map(el => el.title));
                return {
                    unfilled: shown.filter(t => /\{[a-zA-Z0-9_]+\}/.test(t)),
                    scrollWidth: document.documentElement.scrollWidth,
                    clientWidth: document.documentElement.clientWidth,
                };
            });
            expect(m.unfilled, `${path}: unfilled placeholders`).toEqual([]);
            expect(m.scrollWidth, `${path}: page wider than the window`).toBeLessThanOrEqual(m.clientWidth);
        }
        expect(errors).toEqual([]);
    });
}
