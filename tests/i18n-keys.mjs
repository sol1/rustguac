#!/usr/bin/env node
/*
 * Translation key check for static/ (#404).
 *
 * The English in the pages is the source text. This script collects it from
 *   - elements with data-i18n (their text) and data-i18n-placeholder /
 *     -title / -aria-label (that attribute), outside <script> blocks, and
 *   - rgT('key', params, fallback) calls in page scripts and static/*.js,
 *     where the fallback is a string or English plural forms,
 * and checks that static/locales/en.json, the reference translators copy,
 * holds exactly those keys with exactly that English. It also checks every
 * other locale pack for {placeholder} parity and valid plural forms, and
 * that every page loads /i18n.js.
 *
 * Usage:
 *   node tests/i18n-keys.mjs                 check
 *   node tests/i18n-keys.mjs --write         rewrite static/locales/en.json from the pages
 *   node tests/i18n-keys.mjs --only FILE...  check the markup in these static/ files
 *                                            alone, without en.json (while editing)
 */

import { mkdtemp, mkdir, readdir, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';

const VALID_PLURAL_KEYS = new Set(['zero', 'one', 'two', 'few', 'many', 'other']);
const KEY_RE = /^[a-z0-9_]+(\.[a-z0-9_]+)+$/;
const PLACEHOLDER_RE = /\{([a-zA-Z0-9_]+)\}/g;
const ATTR_FOR = {
    'data-i18n-placeholder': 'placeholder',
    'data-i18n-title': 'title',
    'data-i18n-aria-label': 'aria-label',
};
const ENTITIES = {
    amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: '\u00a0',
    hellip: '\u2026', mdash: '\u2014', ndash: '\u2013', times: '\u00d7',
    rarr: '\u2192', larr: '\u2190', middot: '\u00b7', bull: '\u2022', copy: '\u00a9',
};

// ---------------------------------------------------------------- parsing

function decodeEntities(text) {
    return text.replace(/&(#x[0-9a-fA-F]+|#[0-9]+|[a-zA-Z]+);/g, (m, name) => {
        if (name[0] === '#') {
            const cp = name[1] === 'x' || name[1] === 'X' ? parseInt(name.slice(2), 16) : parseInt(name.slice(1), 10);
            return String.fromCodePoint(cp);
        }
        return Object.prototype.hasOwnProperty.call(ENTITIES, name) ? ENTITIES[name] : m;
    });
}

// Whitespace as the browser shows it: runs collapse to one space.
function normalizeText(text) {
    return decodeEntities(text).replace(/[ \t\r\n]+/g, ' ').trim();
}

function lineOf(src, index) {
    let line = 1;
    for (let i = 0; i < index && i < src.length; i++) if (src.charCodeAt(i) === 10) line++;
    return line;
}

// Blank out comments, keeping offsets (and so line numbers) intact.
function blankJsComments(code) {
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
            while (i < code.length && code[i] !== '\n') { out += ' '; i++; }
            continue;
        }
        if (ch === '/' && next === '*') {
            while (i < code.length && !(code[i] === '*' && code[i + 1] === '/')) {
                out += code[i] === '\n' ? '\n' : ' ';
                i++;
            }
            out += '  ';
            i += 2;
            continue;
        }
        out += ch;
        i++;
    }
    return out;
}

function skipWs(code, i) {
    while (i < code.length && /\s/.test(code[i])) i++;
    return i;
}

// Parses a '...' or "..." literal at i. Returns { value, end } or null.
function parseStringLiteral(code, i) {
    const q = code[i];
    if (q !== "'" && q !== '"') return null;
    let out = '';
    i++;
    while (i < code.length) {
        const ch = code[i];
        if (ch === q) return { value: out, end: i + 1 };
        if (ch === '\n') return null;
        if (ch === '\\') {
            const n = code[i + 1];
            if (n === 'n') { out += '\n'; i += 2; continue; }
            if (n === 't') { out += '\t'; i += 2; continue; }
            if (n === 'x') { out += String.fromCharCode(parseInt(code.substr(i + 2, 2), 16)); i += 4; continue; }
            if (n === 'u' && code[i + 2] === '{') {
                const close = code.indexOf('}', i + 3);
                out += String.fromCodePoint(parseInt(code.slice(i + 3, close), 16));
                i = close + 1;
                continue;
            }
            if (n === 'u') { out += String.fromCharCode(parseInt(code.substr(i + 2, 4), 16)); i += 6; continue; }
            out += n;
            i += 2;
            continue;
        }
        out += ch;
        i++;
    }
    return null;
}

// Skips one argument expression; returns the index of the ',' or ')' after it.
function skipExpression(code, i) {
    let depth = 0;
    while (i < code.length) {
        const ch = code[i];
        if (ch === "'" || ch === '"') {
            const lit = parseStringLiteral(code, i);
            if (!lit) return -1;
            i = lit.end;
            continue;
        }
        if (ch === '`') {
            i++;
            while (i < code.length && code[i] !== '`') i += code[i] === '\\' ? 2 : 1;
            i++;
            continue;
        }
        if (ch === '(' || ch === '[' || ch === '{') depth++;
        else if (ch === ')' || ch === ']' || ch === '}') {
            if (depth === 0) return ch === ')' ? i : -1;
            depth--;
        } else if (ch === ',' && depth === 0) return i;
        i++;
    }
    return -1;
}

// Parses a fallback: a string literal or { form: '...', ... } of string literals.
function parseFallback(code, i) {
    const lit = parseStringLiteral(code, i);
    if (lit) return lit;
    if (code[i] !== '{') return null;
    const forms = {};
    i = skipWs(code, i + 1);
    while (code[i] !== '}') {
        let name;
        const quoted = parseStringLiteral(code, i);
        if (quoted) {
            name = quoted.value;
            i = quoted.end;
        } else {
            const m = /^[A-Za-z_]\w*/.exec(code.slice(i, i + 40));
            if (!m) return null;
            name = m[0];
            i += name.length;
        }
        i = skipWs(code, i);
        if (code[i] !== ':') return null;
        i = skipWs(code, i + 1);
        const val = parseStringLiteral(code, i);
        if (!val) return null;
        forms[name] = val.value;
        i = skipWs(code, val.end);
        if (code[i] === ',') i = skipWs(code, i + 1);
        else if (code[i] !== '}') return null;
    }
    return { value: forms, end: i + 1 };
}

// rgT('key', params, fallback) calls in a script. offset/src map positions
// back to the file for line numbers.
function collectRgtCalls(file, code, offset, src, refs, problems) {
    const clean = blankJsComments(code);
    const re = /\brgT\(/g;
    let m;
    while ((m = re.exec(clean)) !== null) {
        const at = offset + m.index;
        const where = `${file}:${lineOf(src, at)}`;
        let i = skipWs(clean, m.index + m[0].length);
        const key = parseStringLiteral(clean, i);
        if (!key) {
            // i18n.js passes keys through its own helpers.
            if (file === 'i18n.js') continue;
            problems.push(`${where}: rgT() key must be a string literal`);
            continue;
        }
        i = skipWs(clean, key.end);
        if (clean[i] !== ',') {
            problems.push(`${where}: rgT('${key.value}') has no English fallback`);
            continue;
        }
        const paramsEnd = skipExpression(clean, skipWs(clean, i + 1));
        if (paramsEnd < 0 || clean[paramsEnd] !== ',') {
            problems.push(`${where}: rgT('${key.value}') has no English fallback`);
            continue;
        }
        const fb = parseFallback(clean, skipWs(clean, paramsEnd + 1));
        if (!fb) {
            problems.push(`${where}: rgT('${key.value}') fallback must be a string or plural forms of string literals`);
            continue;
        }
        refs.push({ where, key: key.value, english: fb.value });
    }
}

const VOID_TAGS = new Set(['area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'source', 'track', 'wbr']);

// The text of an element up to its closing tag, with each direct child marked
// data-i18n-slot="name" written as {name}. Any other child markup is an
// error: the runtime replaces the element's text.
function slottedText(rest, tag) {
    const tokRe = /<(\/?)([a-zA-Z][\w-]*)\b([^>]*?)(\/?)>/g;
    let text = '';
    let last = 0;
    let depth = 0;
    const seen = new Set();
    let m;
    while ((m = tokRe.exec(rest)) !== null) {
        const [whole, closing, name, attrsSrc, selfClose] = m;
        const lname = name.toLowerCase();
        if (depth === 0) text += rest.slice(last, m.index);
        if (closing) {
            if (depth === 0) {
                if (lname !== tag.toLowerCase()) return { error: `has a stray </${name}>` };
                return { text };
            }
            depth--;
        } else if (depth === 0) {
            const sm = /\bdata-i18n-slot\s*=\s*"([^"]*)"/.exec(attrsSrc);
            if (!sm) {
                return { error: 'element has child markup; put the text in its own <span data-i18n>, or mark the child data-i18n-slot="name" and write {name} where it goes' };
            }
            if (!/^[a-zA-Z0-9_]+$/.test(sm[1])) return { error: `has a bad data-i18n-slot name "${sm[1]}"` };
            if (seen.has(sm[1])) return { error: `has two data-i18n-slot="${sm[1]}" children` };
            seen.add(sm[1]);
            text += '{' + sm[1] + '}';
            if (!selfClose && !VOID_TAGS.has(lname)) {
                depth = 1;
            }
        } else if (!selfClose && !VOID_TAGS.has(lname)) {
            depth++;
        }
        last = m.index + whole.length;
    }
    return { error: 'is never closed' };
}

function collectHtmlAttrs(file, src, refs, problems) {
    // Markup only: scripts, styles and comments are blanked, keeping offsets.
    const blank = (s) => s.replace(/[^\n]/g, ' ');
    const markup = src
        .replace(/<!--[\s\S]*?-->/g, blank)
        .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, blank)
        .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, blank);
    const tagRe = /<([a-zA-Z][\w-]*)\b([^>]*)>/g;
    let t;
    while ((t = tagRe.exec(markup)) !== null) {
        const attrsSrc = t[2];
        if (!attrsSrc.includes('data-i18n')) continue;
        const where = `${file}:${lineOf(src, t.index)}`;
        const attrs = {};
        const attrRe = /([\w:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')/g;
        let a;
        while ((a = attrRe.exec(attrsSrc)) !== null) attrs[a[1]] = a[2] !== undefined ? a[2] : a[3];
        if (attrs['data-i18n']) {
            const key = attrs['data-i18n'];
            const inner = slottedText(markup.slice(t.index + t[0].length), t[1]);
            if (inner.error) {
                problems.push(`${where}: data-i18n="${key}" ${inner.error}`);
            } else {
                refs.push({ where, key, english: normalizeText(inner.text) });
            }
        }
        for (const [dataAttr, target] of Object.entries(ATTR_FOR)) {
            if (!attrs[dataAttr]) continue;
            if (attrs[target] === undefined) {
                problems.push(`${where}: ${dataAttr}="${attrs[dataAttr]}" but no ${target} attribute with the English`);
                continue;
            }
            refs.push({ where, key: attrs[dataAttr], english: normalizeText(attrs[target]) });
        }
    }
}

async function collectRefs(staticDir) {
    const refs = [];
    const problems = [];
    const pages = [];
    const entries = (await readdir(staticDir)).sort();
    for (const file of entries) {
        if (!file.endsWith('.html') && !file.endsWith('.js')) continue;
        const src = await readFile(join(staticDir, file), 'utf8');
        if (file.endsWith('.html')) {
            pages.push(file);
            if (!/<script\s+src="\/i18n\.js"><\/script>/.test(src)) {
                problems.push(`${file}: does not load /i18n.js`);
            }
            collectHtmlAttrs(file, src, refs, problems);
            const scriptRe = /<script\b[^>]*>([\s\S]*?)<\/script>/gi;
            let sm;
            while ((sm = scriptRe.exec(src)) !== null) {
                const bodyStart = sm.index + sm[0].indexOf('>') + 1;
                collectRgtCalls(file, sm[1], bodyStart, src, refs, problems);
            }
        } else {
            collectRgtCalls(file, src, 0, src, refs, problems);
        }
    }
    return { refs, problems, pages };
}

// ---------------------------------------------------------------- checks

function extractPlaceholders(str) {
    const set = new Set();
    for (const m of str.matchAll(PLACEHOLDER_RE)) set.add(m[1]);
    return Array.from(set).sort();
}

function entryPlaceholders(value) {
    if (typeof value === 'string') return extractPlaceholders(value);
    const union = new Set();
    if (value && typeof value === 'object') {
        for (const v of Object.values(value)) {
            if (typeof v === 'string') for (const p of extractPlaceholders(v)) union.add(p);
        }
    }
    return Array.from(union).sort();
}

function sameValue(a, b) {
    return JSON.stringify(a) === JSON.stringify(b);
}

function checkPluralForms(label, key, val, errors) {
    if (typeof val === 'string') return true;
    if (!val || typeof val !== 'object' || Array.isArray(val)) {
        errors.push(`${label}: "${key}" must be a string or plural forms`);
        return false;
    }
    if (typeof val.other !== 'string') errors.push(`${label}: plural "${key}" needs an "other" form`);
    for (const [form, text] of Object.entries(val)) {
        if (!VALID_PLURAL_KEYS.has(form)) errors.push(`${label}: plural "${key}" has invalid form "${form}"`);
        if (typeof text !== 'string') errors.push(`${label}: plural "${key}" form "${form}" must be a string`);
    }
    return true;
}

// The catalog the pages imply, or errors when two places disagree.
function buildCatalog(refs, errors) {
    const strings = {};
    const firstAt = {};
    for (const ref of refs) {
        if (!KEY_RE.test(ref.key)) {
            errors.push(`${ref.where}: key "${ref.key}" must be dotted lower-case words, like "connections.new_folder"`);
            continue;
        }
        if (typeof ref.english === 'string' && ref.english === '') {
            errors.push(`${ref.where}: "${ref.key}" has no English text`);
            continue;
        }
        checkPluralForms(ref.where, ref.key, ref.english, errors);
        if (Object.prototype.hasOwnProperty.call(strings, ref.key)) {
            if (!sameValue(strings[ref.key], ref.english)) {
                errors.push(`${ref.where}: "${ref.key}" English differs from ${firstAt[ref.key]} (${JSON.stringify(ref.english)} vs ${JSON.stringify(strings[ref.key])})`);
            }
            continue;
        }
        strings[ref.key] = ref.english;
        firstAt[ref.key] = ref.where;
    }
    // Tools that nest keys can't hold "a.b" as both text and a group.
    for (const key of Object.keys(strings)) {
        const parts = key.split('.');
        for (let n = 1; n < parts.length; n++) {
            const prefix = parts.slice(0, n).join('.');
            if (Object.prototype.hasOwnProperty.call(strings, prefix)) {
                errors.push(`${firstAt[key]}: "${key}" is under "${prefix}", which is a key itself (${firstAt[prefix]}); rename one`);
            }
        }
    }
    return strings;
}

function sortedStrings(strings) {
    const out = {};
    for (const k of Object.keys(strings).sort()) out[k] = strings[k];
    return out;
}

export function renderEnJson(strings) {
    return JSON.stringify(
        { _meta: { code: 'en', name: 'English', english_name: 'English', dir: 'ltr' }, strings: sortedStrings(strings) },
        null,
        2
    ) + '\n';
}

async function exists(path) {
    try {
        await stat(path);
        return true;
    } catch {
        return false;
    }
}

async function loadLocaleFiles(localesDir) {
    const result = [];
    if (!(await exists(localesDir))) return result;
    const entries = (await readdir(localesDir, { withFileTypes: true })).sort((a, b) => a.name.localeCompare(b.name));
    for (const ent of entries) {
        if (ent.isFile() && ent.name.endsWith('.json')) {
            result.push({ code: ent.name.slice(0, -5), label: ent.name, path: join(localesDir, ent.name) });
        } else if (ent.isDirectory() && (await exists(join(localesDir, ent.name, 'locale.json')))) {
            result.push({ code: ent.name, label: `${ent.name}/locale.json`, path: join(localesDir, ent.name, 'locale.json') });
        }
    }
    for (const r of result) r.data = JSON.parse(await readFile(r.path, 'utf8'));
    return result;
}

// What a translation was made from: a short hash of the English, kept per
// key in the pack's "_source" (the server never sends it to browsers). When
// the English changes, the hash no longer matches and the key is reported
// as out of date.
export function sourceHash(english) {
    const canon = typeof english === 'string'
        ? english
        : JSON.stringify(Object.keys(english).sort().map((k) => [k, english[k]]));
    return createHash('sha256').update(canon, 'utf8').digest('hex').slice(0, 8);
}

// Per pack: keys it lacks (shown in English), keys whose English changed
// since they were translated, and translations of keys no page uses. A
// report, never an error: a UI change must not wait for its translations.
function packCoverage(locale, expected) {
    const strings = locale.data.strings || {};
    const source = (locale.data && typeof locale.data._source === 'object' && locale.data._source) || {};
    const missing = [];
    const stale = [];
    const orphaned = [];
    for (const key of Object.keys(expected)) {
        if (!Object.prototype.hasOwnProperty.call(strings, key)) missing.push(key);
        else if (source[key] !== sourceHash(expected[key])) stale.push(key);
    }
    for (const key of Object.keys(strings)) {
        if (!Object.prototype.hasOwnProperty.call(expected, key)) orphaned.push(key);
    }
    const total = Object.keys(expected).length;
    return { code: locale.code, label: locale.label, total, translated: total - missing.length, missing, stale, orphaned };
}

// Record that the pack's translations of `keys` (default: every key it
// has) were made from the current English.
async function stampPack(staticDir, code, keys) {
    const expected = JSON.parse(await readFile(join(staticDir, 'locales', 'en.json'), 'utf8')).strings;
    const locale = (await loadLocaleFiles(join(staticDir, 'locales'))).find((l) => l.code === code && l.label !== 'en.json');
    if (!locale) throw new Error(`no locale pack "${code}" in static/locales`);
    const strings = locale.data.strings || {};
    const source = Object.assign({}, locale.data._source || {});
    const wanted = keys.length > 0 ? keys : Object.keys(strings);
    let n = 0;
    for (const key of wanted) {
        if (!Object.prototype.hasOwnProperty.call(expected, key)) throw new Error(`"${key}" is not an English key`);
        if (!Object.prototype.hasOwnProperty.call(strings, key)) throw new Error(`${locale.label} has no "${key}"`);
        source[key] = sourceHash(expected[key]);
        n++;
    }
    const sorted = {};
    for (const k of Object.keys(source).sort()) if (Object.prototype.hasOwnProperty.call(strings, k)) sorted[k] = source[k];
    const out = { _meta: locale.data._meta, strings: sortedStrings(strings), _source: sorted };
    await writeFile(locale.path, JSON.stringify(out, null, 2) + '\n');
    return { label: locale.label, stamped: n };
}

async function checkStaticTree(staticDir, { write = false } = {}) {
    const { refs, problems, pages } = await collectRefs(staticDir);
    const errors = [...problems];
    const expected = buildCatalog(refs, errors);
    const enPath = join(staticDir, 'locales', 'en.json');

    if (write) {
        if (errors.length === 0) {
            await mkdir(join(staticDir, 'locales'), { recursive: true });
            await writeFile(enPath, renderEnJson(expected));
        }
        return { refs: refs.length, keys: Object.keys(expected).length, pages: pages.length, locales: 0, errors };
    }

    if (!(await exists(enPath))) {
        errors.push('static/locales/en.json is missing (run: node tests/i18n-keys.mjs --write)');
        return { refs: refs.length, keys: Object.keys(expected).length, pages: pages.length, locales: 0, errors };
    }
    const enText = await readFile(enPath, 'utf8');
    const enData = JSON.parse(enText);
    const enStrings = (enData && enData.strings) || {};
    for (const key of Object.keys(expected)) {
        if (!Object.prototype.hasOwnProperty.call(enStrings, key)) {
            errors.push(`en.json: missing "${key}"`);
        } else if (!sameValue(enStrings[key], expected[key])) {
            errors.push(`en.json: "${key}" is ${JSON.stringify(enStrings[key])} but the page says ${JSON.stringify(expected[key])}`);
        }
    }
    for (const key of Object.keys(enStrings)) {
        if (!Object.prototype.hasOwnProperty.call(expected, key)) errors.push(`en.json: "${key}" is not used by any page`);
    }
    if (errors.length === 0 && enText !== renderEnJson(expected)) {
        errors.push('en.json: not in canonical form (run: node tests/i18n-keys.mjs --write)');
    }

    const locales = (await loadLocaleFiles(join(staticDir, 'locales'))).filter((l) => l.label !== 'en.json');
    for (const locale of locales) {
        const strings = locale.data && locale.data.strings;
        if (!strings || typeof strings !== 'object') {
            errors.push(`${locale.label}: missing "strings" object`);
            continue;
        }
        for (const [key, val] of Object.entries(strings)) {
            if (!checkPluralForms(locale.label, key, val, errors)) continue;
            if (!Object.prototype.hasOwnProperty.call(expected, key)) continue;
            const enPh = entryPlaceholders(expected[key]);
            const locPh = entryPlaceholders(val);
            if (!sameValue(enPh, locPh)) {
                errors.push(`${locale.label}: placeholder mismatch for "${key}" (en: [${enPh.join(', ')}], ${locale.code}: [${locPh.join(', ')}])`);
            }
        }
    }
    const coverage = locales.filter((l) => l.data && typeof l.data.strings === 'object').map((l) => packCoverage(l, expected));
    return { refs: refs.length, keys: Object.keys(expected).length, pages: pages.length, locales: locales.length, errors, coverage };
}

// ---------------------------------------------------------------- self-tests

async function runSelfTests() {
    const base = await mkdtemp(join(tmpdir(), 'rustguac-i18n-keys-'));
    const head = '<script src="/i18n.js"></script>';
    try {
        // A page with every reference form, and a matching en.json, passes.
        const ok = join(base, 'ok');
        await mkdir(join(ok, 'locales', 'ru'), { recursive: true });
        await writeFile(join(ok, 'index.html'), head +
            '<button data-i18n="login.save">Save &amp;\n   exit</button>' +
            '<input data-i18n-placeholder="login.key" placeholder="API key">' +
            '<!-- <b data-i18n="login.commented">x</b> -->' +
            '<script>// rgT("login.ignored", null, "x")\n' +
            'el.textContent = rgT("login.count", { count: n, label: f(a, b) }, { one: "{count} key", other: "{count} keys" });\n' +
            "msg = rgT('login.dash', null, 'a \\u2014 b');</script>" +
            '<p data-i18n="login.hint">See the <a href="/d" data-i18n-slot="link" data-i18n="login.docs">docs</a>, or set\n <code data-i18n-slot="var">$x<br><b>y</b></code>.</p>');
        await writeFile(join(ok, 'app.js'), "x = rgT('app.host', { host: h }, 'Host: {host}'); /* rgT('app.no') */");
        const okStrings = {
            'app.host': 'Host: {host}',
            'login.count': { one: '{count} key', other: '{count} keys' },
            'login.dash': 'a \u2014 b',
            'login.key': 'API key',
            'login.docs': 'docs',
            'login.hint': 'See the {link}, or set {var}.',
            'login.save': 'Save & exit',
        };
        await writeFile(join(ok, 'locales', 'en.json'), renderEnJson(okStrings));
        await writeFile(join(ok, 'locales', 'ru', 'locale.json'), JSON.stringify({
            strings: { 'app.host': 'Хост: {host}', 'login.count': { one: '{count} ключ', few: '{count} ключа', many: '{count} ключей', other: '{count} ключа' } },
        }));
        const okRes = await checkStaticTree(ok);
        assert.deepEqual(okRes.errors, []);
        assert.equal(okRes.keys, 7);

        // --write produces exactly that en.json.
        const wr = join(base, 'write');
        await mkdir(wr, { recursive: true });
        await writeFile(join(wr, 'index.html'), await readFile(join(ok, 'index.html'), 'utf8'));
        await writeFile(join(wr, 'app.js'), await readFile(join(ok, 'app.js'), 'utf8'));
        await checkStaticTree(wr, { write: true });
        assert.equal(await readFile(join(wr, 'locales', 'en.json'), 'utf8'), renderEnJson(okStrings));

        // Each kind of mistake is reported.
        const bad = join(base, 'bad');
        await mkdir(join(bad, 'locales'), { recursive: true });
        await writeFile(join(bad, 'nohead.html'), '<p>no runtime</p>');
        await writeFile(join(bad, 'page.html'), head +
            '<p data-i18n="page.nested">Hi <b>there</b></p>' +
            '<span data-i18n="page.same">One</span><span data-i18n="page.same">Two</span>' +
            '<input data-i18n-title="page.tip">' +
            '<span data-i18n="Page.Bad">x</span>' +
            '<span data-i18n="page.group">g</span><span data-i18n="page.group.item">i</span>' +
            '<p data-i18n="page.twoslots">a <i data-i18n-slot="s">1</i> <i data-i18n-slot="s">2</i></p>' +
            '<p data-i18n="page.badslot">a <i data-i18n-slot="no-dash">1</i></p>' +
            '<script>rgT("page.nofb"); rgT("page.nullfb", null); rgT(k, null, "x"); rgT("page.var", null, txt);</script>');
        await writeFile(join(bad, 'locales', 'en.json'), renderEnJson({ 'page.same': 'Old', 'page.unused': 'x' }));
        await writeFile(join(bad, 'locales', 'ru.json'), JSON.stringify({ strings: { 'page.same': { one: 'x {n}' } } }));
        const errs = (await checkStaticTree(bad)).errors.join('\n');
        for (const want of [
            'nohead.html: does not load /i18n.js',
            'page.nested" element has child markup',
            '"page.group.item" is under "page.group", which is a key itself',
            'page.twoslots" has two data-i18n-slot="s" children',
            'page.badslot" has a bad data-i18n-slot name "no-dash"',
            '"page.same" English differs',
            'data-i18n-title="page.tip" but no title',
            'key "Page.Bad" must be',
            "rgT('page.nofb') has no English fallback",
            "rgT('page.nullfb') has no English fallback",
            'rgT() key must be a string literal',
            "rgT('page.var') fallback must be",
            'en.json: "page.same" is "Old"',
            'en.json: "page.unused" is not used',
            'plural "page.same" needs an "other" form',
        ]) {
            assert.ok(errs.includes(want), `expected error containing: ${want}\n--- got:\n${errs}`);
        }

        // Coverage: missing, out of date (no or wrong source hash), orphaned;
        // --stamp records the English a translation was made from.
        const cov = join(base, 'cov');
        await mkdir(join(cov, 'locales'), { recursive: true });
        await writeFile(join(cov, 'index.html'), head +
            '<b data-i18n="a.one">One</b><b data-i18n="a.two">Two</b><b data-i18n="a.three">Three</b>');
        await checkStaticTree(cov, { write: true });
        await writeFile(join(cov, 'locales', 'de.json'), JSON.stringify({
            _meta: { code: 'de' },
            strings: { 'a.one': 'Eins', 'a.two': 'Zwei', 'a.gone': 'Weg' },
            _source: { 'a.one': sourceHash('One'), 'a.two': sourceHash('Old two') },
        }));
        let c = (await checkStaticTree(cov)).coverage[0];
        assert.deepEqual([c.translated, c.missing, c.stale, c.orphaned], [2, ['a.three'], ['a.two'], ['a.gone']]);
        assert.equal((await stampPack(cov, 'de', ['a.two'])).stamped, 1);
        c = (await checkStaticTree(cov)).coverage[0];
        assert.deepEqual(c.stale, []);
        assert.notEqual(sourceHash({ one: 'x', other: 'y' }), sourceHash({ one: 'x', other: 'z' }));
        assert.equal(sourceHash({ other: 'y', one: 'x' }), sourceHash({ one: 'x', other: 'y' }));
    } finally {
        await rm(base, { recursive: true, force: true });
    }
}

// ---------------------------------------------------------------- main

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
    await runSelfTests();
    const write = process.argv.includes('--write');
    const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
    const onlyAt = process.argv.indexOf('--only');
    if (onlyAt >= 0) {
        const files = process.argv.slice(onlyAt + 1).map((f) => f.replace(/^.*\//, ''));
        const { refs, problems } = await collectRefs(join(root, 'static'));
        const mine = (where) => files.some((f) => where.startsWith(f + ':') || where === f + ': does not load /i18n.js');
        const errors = problems.filter((p) => files.some((f) => p.startsWith(f + ':')));
        const ownRefs = refs.filter((r) => mine(r.where));
        const keys = buildCatalog(ownRefs, errors);
        if (errors.length > 0) {
            for (const err of errors) console.error(`ERROR: ${err}`);
            process.exit(1);
        }
        console.log(`i18n-keys.mjs: ${files.join(', ')} OK (${Object.keys(keys).length} keys from ${ownRefs.length} references)`);
        process.exit(0);
    }
    const stampAt = process.argv.indexOf('--stamp');
    if (stampAt >= 0) {
        const [code, ...keys] = process.argv.slice(stampAt + 1);
        if (!code) {
            console.error('usage: node tests/i18n-keys.mjs --stamp <lang> [key ...]');
            process.exit(2);
        }
        const r = await stampPack(join(root, 'static'), code, keys);
        console.log(`i18n-keys.mjs: ${r.label}: marked ${r.stamped} translation(s) as made from the current English`);
        process.exit(0);
    }
    const report = process.argv.includes('--report');
    const res = await checkStaticTree(join(root, 'static'), { write });
    if (res.errors.length > 0) {
        for (const err of res.errors) console.error(`ERROR: ${err}`);
        if (write) console.error('en.json not written.');
        process.exit(1);
    }
    console.log(`i18n-keys.mjs: ${write ? 'wrote static/locales/en.json' : 'passed'} (${res.keys} keys from ${res.refs} references in ${res.pages} pages, ${res.locales} other locale pack(s))`);
    for (const c of res.coverage || []) {
        console.log(`  ${c.label}: ${c.translated}/${c.total} translated, ${c.missing.length} missing, ${c.stale.length} out of date, ${c.orphaned.length} orphaned`);
        if (report) {
            for (const [what, keys] of [['missing', c.missing], ['out of date', c.stale], ['orphaned', c.orphaned]]) {
                for (const k of keys) console.log(`    ${what}: ${k}`);
            }
        }
    }
}
