#!/usr/bin/env node
/*
 * Tests static/theme.js runtime behavior (including directory theme plugins)
 * and verifies every HTML page in static/ loads /theme.js without duplicated
 * inline theme logic.
 *
 * Usage: node tests/theme.mjs
 */

import { readFile, readdir } from 'node:fs/promises';
import { dirname, resolve, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';
import assert from 'node:assert/strict';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const themeSrc = await readFile(join(root, 'static/theme.js'), 'utf8');

function makeEnv(initialStorage = {}, options = {}) {
    const store = new Map(Object.entries(initialStorage));
    const vars = {};
    const elements = new Map();
    const docAttrs = new Map();

    function makeEl(tag, id = '') {
        const classes = new Set();
        const listeners = new Map();
        const attrs = new Map();
        const children = [];
        const el = {
            tagName: tag.toUpperCase(),
            id,
            parentNode: null,
            textContent: '',
            innerHTML: '',
            src: options.initialLogoSrc || '',
            style: {
                display: '',
                background: '',
                setProperty(k, v) { vars[k] = v; },
                removeProperty(k) { delete vars[k]; },
                getPropertyValue(k) { return vars[k] || ''; }
            },
            children,
            classList: {
                add(c) { classes.add(c); },
                remove(c) { classes.delete(c); },
                contains(c) { return classes.has(c); }
            },
            getAttribute(k) { return attrs.has(k) ? attrs.get(k) : null; },
            setAttribute(k, v) { attrs.set(k, String(v)); },
            removeAttribute(k) { attrs.delete(k); },
            appendChild(child) {
                child.parentNode = el;
                children.push(child);
                if (child.id) elements.set(child.id, child);
                return child;
            },
            removeChild(child) {
                const idx = children.indexOf(child);
                if (idx >= 0) children.splice(idx, 1);
                if (child.id) elements.delete(child.id);
                child.parentNode = null;
            },
            remove() {
                if (el.parentNode) el.parentNode.removeChild(el);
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
                return [];
            }
        };
        Object.defineProperty(el, 'className', {
            get() { return Array.from(classes).join(' '); },
            set(v) {
                classes.clear();
                String(v || '').split(/\s+/).filter(Boolean).forEach(c => classes.add(c));
            }
        });
        Object.defineProperty(el, 'href', {
            get() { return attrs.get('href') || ''; },
            set(v) { attrs.set('href', String(v)); }
        });
        Object.defineProperty(el, 'rel', {
            get() { return attrs.get('rel') || ''; },
            set(v) { attrs.set('rel', String(v)); }
        });
        if (id) elements.set(id, el);
        return el;
    }

    const head = makeEl('head');
    const docEl = {
        style: {
            setProperty(k, v) { vars[k] = v; },
            removeProperty(k) { delete vars[k]; },
            getPropertyValue(k) { return vars[k] || ''; }
        },
        getAttribute(k) { return docAttrs.has(k) ? docAttrs.get(k) : null; },
        setAttribute(k, v) { docAttrs.set(k, String(v)); },
        removeAttribute(k) { docAttrs.delete(k); }
    };

    if (options.withLogo) makeEl('img', 'site-logo');
    if (options.initialFavicon) {
        const fav = makeEl('link', 'orig-favicon');
        fav.setAttribute('rel', 'icon');
        fav.setAttribute('href', options.initialFavicon);
        head.appendChild(fav);
    }
    if (options.withMenu) {
        makeEl('div', 'um-theme-list');
        const userMenu = makeEl('div', 'user-menu');
        userMenu.style.display = 'block';
    }

    const document = {
        head,
        documentElement: docEl,
        getElementById(id) { return elements.get(id) || null; },
        querySelector(sel) {
            if (sel === 'link[rel~="icon"]') {
                return head.children.find(c => c.tagName === 'LINK' && (c.getAttribute('rel') || '').split(/\s+/).includes('icon')) || null;
            }
            return null;
        },
        createElement(tag) { return makeEl(tag); }
    };

    const localStorage = {
        getItem(k) { return store.has(k) ? store.get(k) : null; },
        setItem(k, v) { store.set(k, String(v)); },
        removeItem(k) { store.delete(k); }
    };

    const window = { document, localStorage };
    const ctx = vm.createContext({ window, document, localStorage, console });
    vm.runInContext(themeSrc, ctx, { filename: 'static/theme.js' });

    return { window, document, docEl, docAttrs, head, localStorage, store, vars, elements };
}

// 1. Anti-FOUC restores cached colours, bg_pattern, tokens, stylesheet, favicon, and hide_title.
{
    const env = makeEnv({
        rustguac_theme_colors: JSON.stringify({
            primary: '#112233',
            bg_pattern: 'radial-gradient(circle, #111, #000)'
        }),
        rustguac_theme_tokens: JSON.stringify({ font_ui: 'system-ui', radius_sm: '6px' }),
        rustguac_theme_css_url: '/theme-assets/acme/override.css?v=12345678',
        rustguac_theme_favicon: '/theme-assets/acme/favicon.ico?v=87654321',
        rustguac_theme_hide_title: 'true'
    });
    assert.equal(env.vars['--primary'], '#112233');
    assert.equal(env.vars['--font-ui'], 'system-ui');
    assert.equal(env.vars['--radius-sm'], '6px');
    assert.match(env.document.getElementById('bg-pattern-style').textContent, /radial-gradient/);
    assert.equal(env.document.getElementById('rg-theme-css').getAttribute('href'), '/theme-assets/acme/override.css?v=12345678');
    assert.equal(env.document.querySelector('link[rel~="icon"]').getAttribute('href'), '/theme-assets/acme/favicon.ico?v=87654321');
    assert.equal(env.docEl.getAttribute('data-hide-title'), 'true');
}

// 2. Plugin metadata, preset_order, switching, token cleanup, stylesheet removal, and logo/favicon restore.
{
    const env = makeEnv({}, { withLogo: true, withMenu: true, initialLogoSrc: '/logo.svg', initialFavicon: '/favicon.ico' });
    env.window.rgInitTheme({
        admin_preset: 'acme',
        admin_colors: { primary: '#2563eb', accent: '#0ea5e9', bg_pattern: 'radial-gradient(circle, #000, #111)' },
        preset_order: ['acme', 'aurora'],
        presets: {
            aurora: { primary: '#3b82f6', accent: '#22d3ee', bg_pattern: 'none' },
            acme: { primary: '#2563eb', accent: '#0ea5e9', bg_pattern: 'none' }
        },
        preset_meta: {
            acme: {
                name: 'Acme Dark',
                description: 'Corporate theme',
                tokens: { font_ui: 'system-ui', radius_sm: '6px', sidebar_width: '340px' },
                stylesheet_url: '/theme-assets/acme/override.css?v=aaaabbbb',
                logo_url: '/theme-assets/acme/logo.svg?v=ccccdddd',
                favicon_url: '/theme-assets/acme/favicon.ico?v=eeeeffff',
                hide_title: true
            }
        }
    });
    assert.equal(env.vars['--primary'], '#2563eb');
    assert.equal(env.vars['--font-ui'], 'system-ui');
    assert.equal(env.vars['--sidebar-width'], '340px');
    assert.equal(env.document.getElementById('rg-theme-css').getAttribute('href'), '/theme-assets/acme/override.css?v=aaaabbbb');
    assert.equal(env.elements.get('site-logo').src, '/theme-assets/acme/logo.svg?v=ccccdddd');
    assert.equal(env.document.querySelector('link[rel~="icon"]').getAttribute('href'), '/theme-assets/acme/favicon.ico?v=eeeeffff');
    assert.equal(env.docEl.getAttribute('data-hide-title'), 'true');

    const menu = env.elements.get('um-theme-list');
    assert.equal(menu.children.length, 2);
    assert.equal(menu.children[0].children[1].children[0].textContent, 'Acme Dark');
    assert.equal(menu.children[0].children[1].children[1].textContent, 'Corporate theme');
    assert.equal(menu.children[1].children[1].children[0].textContent, 'aurora');
    assert.equal(menu.children[1].children[1].children[1].textContent, 'Midnight blue with ambient glow');

    // Switching to aurora clears tokens, removes #rg-theme-css, restores logo/favicon, and shows title.
    menu.children[1].click();
    assert.equal(env.store.get('rustguac_theme'), 'aurora');
    assert.equal(env.vars['--primary'], '#3b82f6');
    assert.equal(env.vars['--font-ui'], undefined);
    assert.equal(env.vars['--sidebar-width'], undefined);
    assert.equal(env.document.getElementById('rg-theme-css'), null);
    assert.equal(env.document.getElementById('bg-pattern-style').textContent, '');
    assert.equal(env.elements.get('site-logo').src, '/logo.svg');
    assert.equal(env.document.querySelector('link[rel~="icon"]').getAttribute('href'), '/favicon.ico');
    assert.equal(env.docEl.getAttribute('data-hide-title'), null);
    assert.equal(env.elements.get('user-menu').style.display, 'none');
}

// 3. Global logo_url and hide_title override plugin values; non-/theme-assets/ stylesheet is ignored.
{
    const env = makeEnv({}, { withLogo: true, initialLogoSrc: '/logo.svg' });
    env.window.rgInitTheme({
        admin_preset: 'acme',
        admin_colors: { primary: '#2563eb', bg_pattern: 'none' },
        logo_url: '/global-logo.svg',
        hide_title: false,
        presets: { acme: { primary: '#2563eb', bg_pattern: 'none' } },
        preset_meta: {
            acme: {
                stylesheet_url: 'https://evil.example/x.css',
                logo_url: '/theme-assets/acme/logo.svg?v=1',
                hide_title: true
            }
        }
    });
    assert.equal(env.elements.get('site-logo').src, '/global-logo.svg');
    assert.equal(env.docEl.getAttribute('data-hide-title'), null);
    assert.equal(env.document.getElementById('rg-theme-css'), null);
}

// 4. Disallowed saved rustguac_theme falls back to admin_preset.
{
    const env = makeEnv({ rustguac_theme: 'terminal' });
    env.window.initTheme({
        admin_preset: 'acme',
        admin_colors: { primary: '#2563eb', bg_pattern: 'none' },
        presets: {
            acme: { primary: '#2563eb', bg_pattern: 'none' },
            nord: { primary: '#88c0d0', bg_pattern: 'none' }
        }
    });
    assert.equal(env.vars['--primary'], '#2563eb');
}

// 5. Non-object legacy stubs and empty objects do not throw or clobber existing vars.
{
    const env = makeEnv({ rustguac_theme_colors: JSON.stringify({ primary: '#abcdef' }) });
    env.window.rgInitTheme('dark');
    env.window.rgInitTheme(null);
    env.window.rgInitTheme(undefined);
    env.window.rgInitTheme({});
    assert.equal(env.vars['--primary'], '#abcdef');
}

// 6. Every static HTML page loads /theme.js without duplicating inline theme logic.
{
    const staticDir = join(root, 'static');
    const htmlFiles = (await readdir(staticDir)).filter(f => f.endsWith('.html')).sort();
    assert.ok(htmlFiles.length > 0, 'expected HTML files in static/');
    for (const file of htmlFiles) {
        const html = await readFile(join(staticDir, file), 'utf8');
        assert.ok(html.includes('<script src="/theme.js"></script>'), `${file} must include /theme.js`);
        assert.ok(!html.includes('function applyThemeColors'), `${file} must not duplicate applyThemeColors`);
        assert.ok(!html.includes('_themeDescriptions'), `${file} must not duplicate _themeDescriptions`);
        assert.ok(!html.includes('rustguac_theme_colors'), `${file} must not access rustguac_theme_colors inline`);
    }
}

console.log('theme.mjs: all checks passed');
