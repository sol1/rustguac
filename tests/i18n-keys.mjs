#!/usr/bin/env node
/*
 * Key-coverage and placeholder-parity checker for static/locales/ (#404 PR 1).
 *
 * 1. Always runs built-in self-tests in a temporary directory to verify the
 *    checker catches missing keys, placeholder mismatches, and invalid plurals.
 * 2. Scans static/*.html and static/*.js (excluding static/i18n.js) for
 *    data-i18n* attributes and literal rgT('...') calls.
 *    - When neither static/locales/en.json nor any markup keys exist yet
 *      (PR 1 state), reports that no catalog is wired yet and exits 0.
 *    - Once en.json or any markup key exists (PR 2+), enforces complete key
 *      coverage and {placeholder} parity across all locale catalogs.
 *
 * Usage: node tests/i18n-keys.mjs
 */

import { mkdtemp, mkdir, readdir, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import assert from 'node:assert/strict';

const VALID_PLURAL_KEYS = new Set(['zero', 'one', 'two', 'few', 'many', 'other']);
const ATTR_RE = /\bdata-i18n(?:-(?:placeholder|title|aria-label))?\s*=\s*(?:"([^"]+)"|'([^']+)')/g;
const RGT_RE = /\brgT\(\s*(?:'([^'\\]+)'|"([^"\\]+)")/g;
const PLACEHOLDER_RE = /\{([a-zA-Z0-9_]+)\}/g;

function stripJsComments(code) {
    let out = '';
    let i = 0;
    let quote = null;
    while (i < code.length) {
        const ch = code[i];
        const next = code[i + 1];
        if (quote) {
            out += ch;
            if (ch === '\\' && i + 1 < code.length) {
                out += next;
                i += 2;
                continue;
            }
            if (ch === quote) quote = null;
            i++;
            continue;
        }
        if (ch === '"' || ch === "'" || ch === '`') {
            quote = ch;
            out += ch;
            i++;
            continue;
        }
        if (ch === '/' && next === '/') {
            while (i < code.length && code[i] !== '\n') i++;
            continue;
        }
        if (ch === '/' && next === '*') {
            i += 2;
            while (i + 1 < code.length && !(code[i] === '*' && code[i + 1] === '/')) i++;
            i += 2;
            continue;
        }
        out += ch;
        i++;
    }
    return out;
}

function extractPlaceholders(str) {
    const set = new Set();
    let m;
    PLACEHOLDER_RE.lastIndex = 0;
    while ((m = PLACEHOLDER_RE.exec(str)) !== null) {
        set.add(m[1]);
    }
    return Array.from(set).sort();
}

function entryPlaceholders(value) {
    if (typeof value === 'string') return extractPlaceholders(value);
    if (value && typeof value === 'object' && !Array.isArray(value)) {
        const union = new Set();
        for (const v of Object.values(value)) {
            if (typeof v === 'string') {
                for (const p of extractPlaceholders(v)) union.add(p);
            }
        }
        return Array.from(union).sort();
    }
    return [];
}

function sameList(a, b) {
    return a.length === b.length && a.every((v, i) => v === b[i]);
}

async function exists(path) {
    try {
        await stat(path);
        return true;
    } catch {
        return false;
    }
}

async function collectRefs(staticDir) {
    const refs = [];
    const entries = (await readdir(staticDir)).sort();
    for (const file of entries) {
        if (file === 'i18n.js') continue;
        if (!file.endsWith('.html') && !file.endsWith('.js')) continue;
        const src = await readFile(join(staticDir, file), 'utf8');
        if (file.endsWith('.html')) {
            ATTR_RE.lastIndex = 0;
            let m;
            while ((m = ATTR_RE.exec(src)) !== null) {
                refs.push({ file, key: m[1] || m[2] });
            }
            const scriptRe = /<script\b[^>]*>([\s\S]*?)<\/script>/gi;
            let sm;
            while ((sm = scriptRe.exec(src)) !== null) {
                const clean = stripJsComments(sm[1]);
                RGT_RE.lastIndex = 0;
                let rm;
                while ((rm = RGT_RE.exec(clean)) !== null) {
                    refs.push({ file, key: rm[1] || rm[2] });
                }
            }
        } else {
            const clean = stripJsComments(src);
            RGT_RE.lastIndex = 0;
            let rm;
            while ((rm = RGT_RE.exec(clean)) !== null) {
                refs.push({ file, key: rm[1] || rm[2] });
            }
        }
    }
    return refs;
}

async function loadLocaleFiles(localesDir) {
    const result = [];
    if (!(await exists(localesDir))) return result;
    const entries = (await readdir(localesDir, { withFileTypes: true })).sort((a, b) => a.name.localeCompare(b.name));
    for (const ent of entries) {
        if (ent.isFile() && ent.name.endsWith('.json')) {
            const code = ent.name.slice(0, -5);
            const path = join(localesDir, ent.name);
            result.push({ code, label: ent.name, data: JSON.parse(await readFile(path, 'utf8')) });
        } else if (ent.isDirectory()) {
            const manifest = join(localesDir, ent.name, 'locale.json');
            if (await exists(manifest)) {
                result.push({ code: ent.name, label: `${ent.name}/locale.json`, data: JSON.parse(await readFile(manifest, 'utf8')) });
            }
        }
    }
    return result;
}

async function checkStaticTree(staticDir) {
    const refs = await collectRefs(staticDir);
    const localesDir = join(staticDir, 'locales');
    const enPath = join(localesDir, 'en.json');
    const hasEn = await exists(enPath);
    const errors = [];

    if (!hasEn && refs.length === 0) {
        return { skipped: true, refsCount: 0, localesCount: 0, errors };
    }
    if (!hasEn && refs.length > 0) {
        errors.push(`Found ${refs.length} i18n key reference(s) but static/locales/en.json is missing`);
        return { skipped: false, refsCount: refs.length, localesCount: 0, errors };
    }

    const enData = JSON.parse(await readFile(enPath, 'utf8'));
    if (!enData || typeof enData !== 'object' || !enData.strings || typeof enData.strings !== 'object') {
        errors.push('en.json must contain a top-level "strings" object');
        return { skipped: false, refsCount: refs.length, localesCount: 0, errors };
    }
    const enStrings = enData.strings;

    // 1. Validate every HTML/JS reference exists in en.json.
    for (const ref of refs) {
        if (!Object.prototype.hasOwnProperty.call(enStrings, ref.key)) {
            errors.push(`${ref.file}: missing key "${ref.key}" in en.json`);
        }
    }

    // 2. Validate every locale file's plurals and {placeholder} parity with en.json.
    const locales = await loadLocaleFiles(localesDir);
    for (const locale of locales) {
        const strings = locale.data && locale.data.strings;
        if (!strings || typeof strings !== 'object') {
            errors.push(`${locale.label}: missing "strings" object`);
            continue;
        }
        for (const [key, val] of Object.entries(strings)) {
            if (val && typeof val === 'object' && !Array.isArray(val)) {
                const forms = Object.keys(val);
                if (!forms.includes('other')) {
                    errors.push(`${locale.label}: plural key "${key}" is missing required "other" form`);
                }
                for (const form of forms) {
                    if (!VALID_PLURAL_KEYS.has(form)) {
                        errors.push(`${locale.label}: plural key "${key}" has invalid CLDR form "${form}"`);
                    }
                }
            } else if (typeof val !== 'string') {
                errors.push(`${locale.label}: key "${key}" must be a string or plural object`);
                continue;
            }
            if (locale.code === 'en' && locale.label === 'en.json') continue;
            if (!Object.prototype.hasOwnProperty.call(enStrings, key)) continue;
            const enPh = entryPlaceholders(enStrings[key]);
            const locPh = entryPlaceholders(val);
            if (!sameList(enPh, locPh)) {
                errors.push(
                    `${locale.label}: placeholder mismatch for "${key}" (en: [${enPh.join(', ')}], ${locale.code}: [${locPh.join(', ')}])`
                );
            }
        }
    }

    return { skipped: false, refsCount: refs.length, localesCount: locales.length, errors };
}

async function runSelfTests() {
    const base = await mkdtemp(join(tmpdir(), 'rustguac-i18n-keys-'));
    try {
        // Case 1: Valid en.json + ru/locale.json passes.
        const okDir = join(base, 'ok');
        await mkdir(join(okDir, 'locales/ru'), { recursive: true });
        await writeFile(
            join(okDir, 'index.html'),
            '<button data-i18n="btn.save">Save</button><input data-i18n-placeholder="search.ph"><script>// rgT("ignored.comment")\nrgT("sessions.count", { count: 1 });</script>'
        );
        await writeFile(
            join(okDir, 'app.js'),
            'const label = rgT("msg.host", { host: "x" }); // rgT("ignored.js")\nconst url = "https://example.com";'
        );
        await writeFile(
            join(okDir, 'locales/en.json'),
            JSON.stringify({
                _meta: { code: 'en', name: 'English' },
                strings: {
                    'btn.save': 'Save',
                    'search.ph': 'Search',
                    'msg.host': 'Host: {host}',
                    'sessions.count': { one: '{count} session', other: '{count} sessions' }
                }
            })
        );
        await writeFile(
            join(okDir, 'locales/ru/locale.json'),
            JSON.stringify({
                _meta: { code: 'ru', name: 'Русский' },
                strings: {
                    'btn.save': 'Сохранить',
                    'msg.host': 'Хост: {host}',
                    'sessions.count': { one: '{count} сессия', few: '{count} сессии', many: '{count} сессий', other: '{count} сессии' }
                }
            })
        );
        const okRes = await checkStaticTree(okDir);
        assert.equal(okRes.skipped, false);
        assert.deepEqual(okRes.errors, []);

        // Case 2: Missing key in en.json is reported with file & key.
        const missDir = join(base, 'missing');
        await mkdir(join(missDir, 'locales'), { recursive: true });
        await writeFile(join(missDir, 'page.html'), '<span data-i18n="missing.key">Hi</span>');
        await writeFile(join(missDir, 'locales/en.json'), JSON.stringify({ strings: {} }));
        const missRes = await checkStaticTree(missDir);
        assert.ok(missRes.errors.some(e => e.includes('page.html') && e.includes('missing.key')));

        // Case 3: Placeholder mismatch is caught.
        const phDir = join(base, 'ph');
        await mkdir(join(phDir, 'locales'), { recursive: true });
        await writeFile(join(phDir, 'locales/en.json'), JSON.stringify({ strings: { greet: 'Hi {user} on {host}' } }));
        await writeFile(join(phDir, 'locales/ru.json'), JSON.stringify({ strings: { greet: 'Привет {user}' } }));
        const phRes = await checkStaticTree(phDir);
        assert.ok(phRes.errors.some(e => e.includes('placeholder mismatch') && e.includes('greet')));

        // Case 4: Plural missing "other" and invalid placeholder are caught.
        const plDir = join(base, 'plural');
        await mkdir(join(plDir, 'locales'), { recursive: true });
        await writeFile(join(plDir, 'locales/en.json'), JSON.stringify({ strings: { items: { one: '{count} item', other: '{count} items' } } }));
        await writeFile(join(plDir, 'locales/ru.json'), JSON.stringify({ strings: { items: { one: '{n} элемент' } } }));
        const plRes = await checkStaticTree(plDir);
        assert.ok(plRes.errors.some(e => e.includes('missing required "other"')));
        assert.ok(plRes.errors.some(e => e.includes('placeholder mismatch') && e.includes('items')));
    } finally {
        await rm(base, { recursive: true, force: true });
    }
}

await runSelfTests();

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const repoRes = await checkStaticTree(join(root, 'static'));
if (repoRes.skipped) {
    console.log('i18n-keys.mjs: self-tests passed (no static/locales/en.json or markup keys wired yet)');
    process.exit(0);
}
if (repoRes.errors.length > 0) {
    for (const err of repoRes.errors) {
        console.error(`ERROR: ${err}`);
    }
    process.exit(1);
}
console.log(`i18n-keys.mjs: passed (${repoRes.refsCount} refs, ${repoRes.localesCount} locale file(s))`);
