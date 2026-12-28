#!/usr/bin/env node
/*
 * Tests the shared static/i18n.js runtime (#404 PR 1):
 * anti-FOUC cache hydration, locale resolution precedence, Intl.PluralRules
 * pluralization, {var} interpolation, data-i18n* DOM updates, RTL direction,
 * Settings language picker visibility, cache hits/invalidation, and legacy
 * /api/auth/status stubs without an `i18n` block.
 *
 * Usage: node tests/i18n-runtime.mjs
 */

import { readFile } from 'node:fs/promises';
import { dirname, resolve, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';
import assert from 'node:assert/strict';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const i18nSrc = await readFile(join(root, 'static/i18n.js'), 'utf8');

function makeEnv(options = {}) {
    const store = new Map(Object.entries(options.storage || {}));
    const elements = new Map();
    const docListeners = new Map();
    const events = [];
    const fetchCalls = [];
    const warnings = [];
    let innerHtmlWrites = 0;

    function makeEl(tag, id = '', attrs = {}, text = '') {
        const classes = new Set();
        const attrMap = new Map(Object.entries(attrs));
        const listeners = new Map();
        const children = [];
        let _text = text;
        let _innerHTML = '';

        const el = {
            tagName: tag.toUpperCase(),
            id,
            style: { display: '' },
            children,
            classList: {
                add(c) { classes.add(c); },
                remove(c) { classes.delete(c); },
                contains(c) { return classes.has(c); }
            },
            get textContent() { return _text; },
            set textContent(v) { _text = String(v); },
            get innerHTML() { return _innerHTML; },
            set innerHTML(v) {
                if (v !== '') innerHtmlWrites++;
                _innerHTML = String(v);
                if (v === '') children.length = 0;
            },
            get className() { return Array.from(classes).join(' '); },
            set className(v) {
                classes.clear();
                String(v || '').split(/\s+/).filter(Boolean).forEach(c => classes.add(c));
            },
            getAttribute(k) { return attrMap.has(k) ? attrMap.get(k) : null; },
            setAttribute(k, v) { attrMap.set(k, String(v)); },
            appendChild(child) {
                children.push(child);
                if (child.id) elements.set(child.id, child);
                return child;
            },
            addEventListener(type, fn) { listeners.set(type, fn); },
            click() {
                const fn = listeners.get('click');
                if (fn) fn();
            },
            querySelectorAll(sel) {
                if (sel === '.um-item') {
                    return children.filter(c => c.classList.contains('um-item'));
                }
                const m = /^\[([a-zA-Z0-9_-]+)\]$/.exec(sel);
                if (m) {
                    const attr = m[1];
                    const found = [];
                    const walk = node => {
                        if (node.getAttribute && node.getAttribute(attr) !== null) {
                            found.push(node);
                        }
                        if (node.children) node.children.forEach(walk);
                    };
                    walk(el);
                    return found;
                }
                return [];
            }
        };
        if (id) elements.set(id, el);
        return el;
    }

    const docEl = { lang: '', dir: '' };
    const body = makeEl('body', 'body');
    if (options.withUserMenu) {
        const userMenu = makeEl('div', 'user-menu');
        userMenu.style.display = 'block';
        body.appendChild(userMenu);
    }
    if (options.elements) {
        for (const spec of options.elements) {
            body.appendChild(makeEl(spec.tag || 'span', spec.id || '', spec.attrs || {}, spec.text || ''));
        }
    }

    const document = {
        documentElement: docEl,
        body,
        getElementById(id) { return elements.get(id) || null; },
        createElement(tag) { return makeEl(tag); },
        querySelectorAll(sel) { return body.querySelectorAll(sel); },
        addEventListener(type, fn) {
            const list = docListeners.get(type) || [];
            list.push(fn);
            docListeners.set(type, list);
        },
        dispatchEvent(ev) { events.push(ev); }
    };

    const localStorage = {
        getItem(k) { return store.has(k) ? store.get(k) : null; },
        setItem(k, v) { store.set(k, String(v)); },
        removeItem(k) { store.delete(k); }
    };

    const navigator = options.navigator || { language: 'en-US', languages: ['en-US'] };

    const fetch = async (url, init) => {
        fetchCalls.push({ url, init });
        const handler = options.fetchHandler;
        if (!handler) {
            throw new Error(`unexpected fetch: ${url}`);
        }
        return handler(url, init);
    };

    class CustomEvent {
        constructor(type, init = {}) {
            this.type = type;
            this.detail = init.detail;
        }
    }

    const consoleProxy = {
        warn(...args) { warnings.push(args); },
        error(...args) { warnings.push(args); },
        log() {}
    };

    const session = new Map();
    const sessionStorage = {
        getItem(k) { return session.has(k) ? session.get(k) : null; },
        setItem(k, v) { session.set(k, String(v)); }
    };
    if (options.brokenStorage) {
        localStorage.setItem = () => { throw new Error('quota'); };
    }
    const location = { reloads: 0, reload() { this.reloads++; } };
    const observers = [];
    class FakeMutationObserver {
        constructor(cb) {
            this.cb = cb;
            this.disconnected = false;
            this.observed = null;
            observers.push(this);
        }
        observe(target, opts) { this.observed = { target, opts }; }
        disconnect() { this.disconnected = true; }
        trigger() { if (!this.disconnected) this.cb(); }
    }
    if (options.readyState) document.readyState = options.readyState;
    if (options.querySelector) document.querySelector = options.querySelector;
    const window = { document, localStorage, sessionStorage, location, navigator, fetch, CustomEvent, console: consoleProxy, Intl };
    const ctx = vm.createContext({ window, document, localStorage, navigator, fetch, CustomEvent, console: consoleProxy, Intl });
    if (options.withMutationObserver) {
        window.MutationObserver = FakeMutationObserver;
        ctx.MutationObserver = FakeMutationObserver;
    }
    vm.runInContext(i18nSrc, ctx, { filename: 'static/i18n.js' });

    return {
        window,
        document,
        docEl,
        store,
        elements,
        events,
        fetchCalls,
        warnings,
        location,
        session,
        observers,
        getInnerHtmlWrites: () => innerHtmlWrites,
        fireDomReady() {
            const list = docListeners.get('DOMContentLoaded') || [];
            list.forEach(fn => fn());
        }
    };
}

// 1. Anti-FOUC restores cached locale, dir, and strings synchronously before fetch.
{
    const env = makeEnv({
        storage: {
            rustguac_locale_cache: JSON.stringify({
                code: 'ar',
                hash: 'aaaa1111',
                dir: 'rtl',
                strings: { 'nav.connections': 'الاتصالات' }
            })
        },
        elements: [{ id: 'lnk', attrs: { 'data-i18n': 'nav.connections' }, text: 'Connections' }]
    });
    assert.equal(env.docEl.lang, 'ar');
    assert.equal(env.docEl.dir, 'rtl');
    assert.equal(env.window.rgT('nav.connections'), 'الاتصالات');
    env.fireDomReady();
    assert.equal(env.elements.get('lnk').textContent, 'الاتصالات');
    assert.equal(env.fetchCalls.length, 0);
}

// 2. Resolution precedence: localStorage > detect_browser > default_locale > en.
{
    const catalogs = {
        ru: { _meta: { code: 'ru', name: 'Русский', dir: 'ltr' }, strings: { hello: 'Привет' } },
        'pt-BR': { _meta: { code: 'pt-BR', name: 'Português', dir: 'ltr' }, strings: { hello: 'Olá' } }
    };
    const meta = (detect_browser, default_locale = 'en') => ({
        default_locale,
        detect_browser,
        locales: [
            { code: 'en', name: 'English', english_name: 'English', dir: 'ltr', hash: '' },
            { code: 'ru', name: 'Русский', english_name: 'Russian', dir: 'ltr', hash: '11112222' },
            { code: 'pt-BR', name: 'Português (Brasil)', english_name: 'Portuguese (Brazil)', dir: 'ltr', hash: '33334444' }
        ]
    });
    const fetchHandler = async url => {
        const code = decodeURIComponent(url.split('?')[0].split('/').pop());
        return { ok: true, status: 200, async json() { return catalogs[code]; } };
    };

    // Saved valid code wins over browser & default.
    const e1 = makeEnv({
        storage: { rustguac_lang: 'ru' },
        navigator: { language: 'pt-BR', languages: ['pt-BR'] },
        fetchHandler
    });
    await e1.window.rgInitI18n(meta(true, 'en'));
    assert.equal(e1.window.rgLocale(), 'ru');
    assert.equal(e1.fetchCalls[0].url, '/api/locales/ru?v=11112222');

    // Invalid saved code falls back to detect_browser (case-insensitive match).
    const e2 = makeEnv({
        storage: { rustguac_lang: '../ru' },
        navigator: { language: 'pt-br', languages: ['pt-br'] },
        fetchHandler
    });
    await e2.window.rgInitI18n(meta(true, 'en'));
    assert.equal(e2.window.rgLocale(), 'pt-BR');

    // Region stripping: ru-RU -> ru when detect_browser=true.
    const e3 = makeEnv({
        navigator: { language: 'ru-RU', languages: ['ru-RU', 'en-US'] },
        fetchHandler
    });
    await e3.window.rgInitI18n(meta(true, 'en'));
    assert.equal(e3.window.rgLocale(), 'ru');

    // detect_browser=false ignores navigator.language and uses default_locale.
    const e4 = makeEnv({
        navigator: { language: 'ru-RU', languages: ['ru-RU'] },
        fetchHandler
    });
    await e4.window.rgInitI18n(meta(false, 'pt-BR'));
    assert.equal(e4.window.rgLocale(), 'pt-BR');

    // Omitted detect_browser defaults to true and matches navigator.languages.
    const e5 = makeEnv({
        navigator: { language: 'ru-RU', languages: ['ru-RU'] },
        fetchHandler
    });
    await e5.window.rgInitI18n({
        default_locale: 'pt-BR',
        locales: meta(true).locales
    });
    assert.equal(e5.window.rgLocale(), 'ru');
}

// 3. Pluralization (ru + en), interpolation, unknown placeholder preservation, fallback.
{
    const ruCatalog = {
        _meta: { code: 'ru', dir: 'ltr' },
        strings: {
            'sessions.count': {
                one: '{count} сессия',
                few: '{count} сессии',
                many: '{count} сессий',
                other: '{count} сессии'
            },
            'greeting': 'Привет, {name}! ({unknown})'
        }
    };
    const env = makeEnv({
        fetchHandler: async () => ({ ok: true, status: 200, async json() { return ruCatalog; } })
    });
    await env.window.rgInitI18n({
        default_locale: 'ru',
        detect_browser: false,
        locales: [
            { code: 'en', name: 'English', english_name: 'English', dir: 'ltr', hash: '' },
            { code: 'ru', name: 'Русский', english_name: 'Russian', dir: 'ltr', hash: 'abcd1234' }
        ]
    });
    assert.equal(env.window.rgT('sessions.count', { count: 0 }), '0 сессий');
    assert.equal(env.window.rgT('sessions.count', { count: 1 }), '1 сессия');
    assert.equal(env.window.rgT('sessions.count', { count: 2 }), '2 сессии');
    assert.equal(env.window.rgT('sessions.count', { count: 5 }), '5 сессий');
    assert.equal(env.window.rgT('sessions.count', { count: 21 }), '21 сессия');
    assert.equal(env.window.rgT('greeting', { name: 'Алиса' }), 'Привет, Алиса! ({unknown})');
    assert.equal(env.window.rgT('missing.key', { count: 3 }, '{count} fallback'), '3 fallback');
    assert.equal(env.window.rgT('missing.bare'), 'missing.bare');

    // Switch back to built-in en -> 0 extra fetches; English fallback works.
    const beforeFetches = env.fetchCalls.length;
    await env.window.rgSetLocale('en');
    assert.equal(env.fetchCalls.length, beforeFetches);
    assert.equal(env.window.rgT('sessions.count', { count: 1 }, '{count} session'), '1 session');
    assert.equal(env.window.rgT('sessions.count', { count: 3 }, '{count} sessions'), '3 sessions');
}

// 4. All 4 data-i18n* attributes + data-i18n-params + XSS safety + en restore.
{
    const xssText = '<img src=x onerror=alert(1)>';
    const env = makeEnv({
        elements: [
            { id: 't', attrs: { 'data-i18n': 'msg.hello', 'data-i18n-params': '{"name":"Bob"}' }, text: 'Hello inline' },
            { id: 'p', attrs: { 'data-i18n-placeholder': 'input.ph', placeholder: 'Search...' } },
            { id: 'ti', attrs: { 'data-i18n-title': 'btn.title', title: 'Open' } },
            { id: 'ar', attrs: { 'data-i18n-aria-label': 'btn.aria', 'aria-label': 'Close' } },
            { id: 'u', attrs: { 'data-i18n': 'not.translated' }, text: 'Keep English' }
        ],
        fetchHandler: async () => ({
            ok: true,
            status: 200,
            async json() {
                return {
                    _meta: { code: 'ru', dir: 'ltr' },
                    strings: {
                        'msg.hello': `${xssText} {name}`,
                        'input.ph': 'Поиск...',
                        'btn.title': 'Открыть',
                        'btn.aria': 'Закрыть'
                    }
                };
            }
        })
    });
    await env.window.rgInitI18n({
        default_locale: 'ru',
        detect_browser: false,
        locales: [
            { code: 'en', name: 'English', english_name: 'English', dir: 'ltr', hash: '' },
            { code: 'ru', name: 'Русский', english_name: 'Russian', dir: 'ltr', hash: '99998888' }
        ]
    });
    assert.equal(env.elements.get('t').textContent, `${xssText} Bob`);
    assert.equal(env.elements.get('p').getAttribute('placeholder'), 'Поиск...');
    assert.equal(env.elements.get('ti').getAttribute('title'), 'Открыть');
    assert.equal(env.elements.get('ar').getAttribute('aria-label'), 'Закрыть');
    assert.equal(env.elements.get('u').textContent, 'Keep English');
    assert.equal(env.getInnerHtmlWrites(), 0, 'translations must never write non-empty innerHTML');

    await env.window.rgSetLocale('en');
    assert.equal(env.elements.get('t').textContent, 'Hello inline');
    assert.equal(env.elements.get('p').getAttribute('placeholder'), 'Search...');
    assert.equal(env.elements.get('ti').getAttribute('title'), 'Open');
    assert.equal(env.elements.get('ar').getAttribute('aria-label'), 'Close');
    assert.equal(env.elements.get('u').textContent, 'Keep English');
}

// 5. RTL direction switch, cache hit (0 fetch), and cache invalidation (1 fetch with new hash).
{
    const env = makeEnv({
        storage: {
            rustguac_lang: 'ar',
            rustguac_locale_cache: JSON.stringify({
                code: 'ar',
                hash: 'old00001',
                dir: 'rtl',
                strings: { title: 'قديم' }
            })
        },
        fetchHandler: async url => {
            assert.equal(url, '/api/locales/ar?v=new00002');
            return {
                ok: true,
                status: 200,
                async json() {
                    return { _meta: { code: 'ar', dir: 'rtl' }, strings: { title: 'جديد' } };
                }
            };
        }
    });
    // Same hash -> cache hit, 0 fetches.
    await env.window.rgInitI18n({
        default_locale: 'en',
        detect_browser: false,
        locales: [
            { code: 'en', name: 'English', english_name: 'English', dir: 'ltr', hash: '' },
            { code: 'ar', name: 'العربية', english_name: 'Arabic', dir: 'rtl', hash: 'old00001' }
        ]
    });
    assert.equal(env.fetchCalls.length, 0);
    assert.equal(env.docEl.dir, 'rtl');
    assert.equal(env.window.rgT('title'), 'قديم');

    // New hash -> invalidates cache and fetches updated catalog.
    await env.window.rgInitI18n({
        default_locale: 'en',
        detect_browser: false,
        locales: [
            { code: 'en', name: 'English', english_name: 'English', dir: 'ltr', hash: '' },
            { code: 'ar', name: 'العربية', english_name: 'Arabic', dir: 'rtl', hash: 'new00002' }
        ]
    });
    assert.equal(env.fetchCalls.length, 1);
    assert.equal(env.window.rgT('title'), 'جديد');
    assert.equal(env.docEl.dir, 'rtl');
}

// 6. Settings language picker hidden for single locale, interactive for multiple.
{
    const envSingle = makeEnv({ withUserMenu: true });
    await envSingle.window.rgInitI18n({
        default_locale: 'en',
        detect_browser: false,
        locales: [{ code: 'en', name: 'English', english_name: 'English', dir: 'ltr', hash: '' }]
    });
    assert.equal(envSingle.elements.get('um-lang-list'), undefined);
    assert.equal(envSingle.fetchCalls.length, 0);

    const envMulti = makeEnv({
        withUserMenu: true,
        fetchHandler: async () => ({
            ok: true,
            status: 200,
            async json() { return { _meta: { code: 'ru', dir: 'ltr' }, strings: { ok: 'ОК' } }; }
        })
    });
    await envMulti.window.rgInitI18n({
        default_locale: 'en',
        detect_browser: false,
        locales: [
            { code: 'en', name: 'English', english_name: 'English', dir: 'ltr', hash: '' },
            { code: 'ru', name: 'Русский', english_name: 'Russian', dir: 'ltr', hash: '55556666' }
        ]
    });
    const list = envMulti.elements.get('um-lang-list');
    assert.ok(list, 'picker list must be rendered when >1 locale installed');
    assert.equal(list.children.length, 2);
    assert.ok(list.children[0].classList.contains('active'));
    assert.ok(!list.children[1].classList.contains('active'));

    list.children[1].click();
    // Wait for async fetch inside click handler to settle.
    await new Promise(resolveTick => setTimeout(resolveTick, 0));
    assert.equal(envMulti.store.get('rustguac_lang'), 'ru');
    assert.ok(!list.children[0].classList.contains('active'));
    assert.ok(list.children[1].classList.contains('active'));
    assert.equal(envMulti.elements.get('user-menu').style.display, 'none');
    assert.equal(envMulti.window.rgT('ok'), 'ОК');
    assert.ok(envMulti.events.some(e => e.type === 'rg:localechange' && e.detail.code === 'ru'));
}

// 7. Missing / null / non-object i18n payloads succeed with 0 fetches and 0 warnings.
{
    const env = makeEnv();
    await env.window.rgInitI18n(undefined);
    await env.window.rgInitI18n(null);
    await env.window.rgInitI18n({});
    await env.window.rgInitI18n('en');
    assert.equal(env.fetchCalls.length, 0);
    assert.equal(env.warnings.length, 0);
    assert.equal(env.window.rgLocale(), 'en');
}

// 8. English plural forms as the fallback.
{
    const env = makeEnv();
    const forms = { one: '{count} entry', other: '{count} entries' };
    assert.equal(env.window.rgT('x.count', { count: 1 }, forms), '1 entry');
    assert.equal(env.window.rgT('x.count', { count: 3 }, forms), '3 entries');
    assert.equal(env.window.rgT('x.count', null, forms), '{count} entries');
}

// 9. Reload once when a different catalog activates, never in a loop.
{
    const catalog = { _meta: { code: 'ru', name: 'Русский' }, strings: { hello: 'Привет' } };
    const meta = { default_locale: 'en', locales: [{ code: 'en', name: 'English', hash: '' }, { code: 'ru', name: 'Русский', hash: 'r1' }] };
    const fetchHandler = async () => ({ ok: true, json: async () => catalog });
    const ru = { navigator: { language: 'ru-RU', languages: ['ru-RU'] }, fetchHandler };

    // First visit in Russian: the page was drawn in English, so reload once.
    const first = makeEnv(ru);
    await first.window.rgInitI18n(meta);
    assert.equal(first.location.reloads, 1);

    // The reloaded page starts with the saved catalog: no second reload.
    const again = makeEnv({ ...ru, storage: Object.fromEntries(first.store) });
    await again.window.rgInitI18n(meta);
    assert.equal(again.location.reloads, 0);

    // A pack updated on the server (new hash) reloads once more.
    const updated = makeEnv({ ...ru, storage: Object.fromEntries(first.store) });
    await updated.window.rgInitI18n({ ...meta, locales: [meta.locales[0], { code: 'ru', name: 'Русский', hash: 'r2' }] });
    assert.equal(updated.location.reloads, 1);

    // English with nothing cached never reloads.
    const en = makeEnv();
    await en.window.rgInitI18n(meta);
    assert.equal(en.location.reloads, 0);

    // A catalog that cannot be saved would reload forever, so it does not reload.
    const broken = makeEnv({ ...ru, brokenStorage: true });
    await broken.window.rgInitI18n(meta);
    assert.equal(broken.window.rgT('hello'), 'Привет');
    assert.equal(broken.location.reloads, 0);

    // The same switch is not repeated in one tab even if the cache is lost.
    const repeat = makeEnv(ru);
    repeat.session.set('rustguac_i18n_reloaded', 'ru:r1');
    await repeat.window.rgInitI18n(meta);
    assert.equal(repeat.location.reloads, 0);

    // Pages that must not reload (a live session) opt out.
    const live = makeEnv(ru);
    await live.window.rgInitI18n(meta, { reload: false });
    assert.equal(live.window.rgT('hello'), 'Привет');
    assert.equal(live.location.reloads, 0);
}

// 10. Early header translation fires once nav is closed during parsing and skips without cached strings.
{
    let navClosed = false;
    const brandLink = {
        getAttribute(k) { return k === 'data-i18n' ? 'brand.title' : null; },
        setAttribute() {},
        textContent: 'Brand'
    };
    const navLink = {
        getAttribute(k) { return k === 'data-i18n' ? 'nav.connections' : null; },
        setAttribute() {},
        textContent: 'Connections'
    };
    const brand = {
        nextElementSibling: null,
        querySelectorAll(sel) { return sel === '[data-i18n]' ? [brandLink] : []; }
    };
    const nav = {
        nextElementSibling: null,
        querySelectorAll(sel) { return sel === '[data-i18n]' ? [navLink] : []; }
    };
    const env = makeEnv({
        storage: {
            rustguac_locale_cache: JSON.stringify({
                code: 'ru',
                hash: 'r3',
                dir: 'ltr',
                strings: { 'brand.title': 'Бренд', 'nav.connections': 'Подключения' }
            })
        },
        readyState: 'loading',
        withMutationObserver: true,
        querySelector(sel) {
            if (sel === '.brand-row') return brand;
            if (sel === 'nav') return navClosed ? nav : null;
            return null;
        }
    });
    assert.equal(env.observers.length, 1);
    brand.nextElementSibling = nav;
    env.observers[0].trigger();
    assert.equal(brandLink.textContent, 'Бренд');
    assert.equal(navLink.textContent, 'Connections');
    assert.equal(env.observers[0].disconnected, false);

    navClosed = true;
    env.observers[0].trigger();
    assert.equal(navLink.textContent, 'Connections', 'must wait until nav has a following sibling');
    assert.equal(env.observers[0].disconnected, false);

    nav.nextElementSibling = {};
    env.observers[0].trigger();
    assert.equal(navLink.textContent, 'Подключения');
    assert.equal(env.observers[0].disconnected, true);

    const noCache = makeEnv({
        readyState: 'loading',
        withMutationObserver: true,
        querySelector() { return null; }
    });
    assert.equal(noCache.observers.length, 0, 'must not attach observer without cached strings');
}

console.log('i18n-runtime.mjs: all checks passed');
