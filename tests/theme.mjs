#!/usr/bin/env node
/*
 * Tests the shared static/theme.js runtime and verifies every static HTML page
 * loads /theme.js without keeping duplicated inline theme logic (#403 PR 1).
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

    function makeEl(tag, id = '') {
        const classes = new Set();
        const listeners = new Map();
        const children = [];
        const el = {
            tagName: tag.toUpperCase(),
            id,
            textContent: '',
            innerHTML: '',
            src: options.initialLogoSrc || '',
            style: {
                display: '',
                background: '',
                setProperty(k, v) { vars[k] = v; },
                getPropertyValue(k) { return vars[k] || ''; }
            },
            className: '',
            children,
            classList: {
                add(c) { classes.add(c); syncClassName(); },
                remove(c) { classes.delete(c); syncClassName(); },
                contains(c) { return classes.has(c); }
            },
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
                return [];
            }
        };
        function syncClassName() {
            el.className = Array.from(classes).join(' ');
        }
        Object.defineProperty(el, 'className', {
            get() { return Array.from(classes).join(' '); },
            set(v) {
                classes.clear();
                String(v || '').split(/\s+/).filter(Boolean).forEach(c => classes.add(c));
            }
        });
        if (id) elements.set(id, el);
        return el;
    }

    const head = makeEl('head');
    const docEl = { style: { setProperty(k, v) { vars[k] = v; }, getPropertyValue(k) { return vars[k] || ''; } } };

    if (options.withLogo) makeEl('img', 'site-logo');
    if (options.withMenu) {
        makeEl('div', 'um-theme-list');
        const userMenu = makeEl('div', 'user-menu');
        userMenu.style.display = 'block';
    }

    const document = {
        head,
        documentElement: docEl,
        getElementById(id) { return elements.get(id) || null; },
        createElement(tag) { return makeEl(tag); }
    };

    const localStorage = {
        getItem(k) { return store.has(k) ? store.get(k) : null; },
        setItem(k, v) { store.set(k, String(v)); }
    };

    const window = { document, localStorage };
    const ctx = vm.createContext({ window, document, localStorage, console });
    vm.runInContext(themeSrc, ctx, { filename: 'static/theme.js' });

    return { window, document, localStorage, store, vars, elements };
}

// 1. Anti-FOUC restores cached colours and bg_pattern synchronously on load.
{
    const env = makeEnv({
        rustguac_theme_colors: JSON.stringify({
            primary: '#112233',
            bg_pattern: 'radial-gradient(circle, #111, #000)'
        })
    });
    assert.equal(env.vars['--primary'], '#112233');
    const bgStyle = env.document.getElementById('bg-pattern-style');
    assert.ok(bgStyle, 'bg-pattern-style must be created for non-none bg_pattern');
    assert.match(bgStyle.textContent, /radial-gradient/);
}

// 2. initTheme applies admin_colors by default, updates logo, renders picker, switches theme on click.
{
    const env = makeEnv({}, { withLogo: true, withMenu: true, initialLogoSrc: '/logo.svg' });
    const payload = {
        admin_preset: 'aurora',
        admin_colors: { primary: '#3b82f6', accent: '#22d3ee', bg_pattern: 'radial-gradient(circle, #000, #111)' },
        logo_url: '/custom-logo.svg',
        presets: {
            aurora: { primary: '#3b82f6', accent: '#22d3ee', bg_pattern: 'none' },
            nord: { primary: '#88c0d0', accent: '#a3be8c', bg_pattern: 'none' }
        }
    };
    env.window.rgInitTheme(payload);
    assert.equal(env.vars['--primary'], '#3b82f6');
    assert.equal(env.elements.get('site-logo').src, '/custom-logo.svg');
    const menu = env.elements.get('um-theme-list');
    assert.equal(menu.children.length, 2);
    assert.ok(menu.children[0].classList.contains('active'));
    assert.equal(menu.children[0].children[1].children[1].textContent, 'Midnight blue with ambient glow');
    assert.equal(menu.children[1].children[1].children[1].textContent, 'Arctic, muted blues');

    // Clicking "nord" switches colours, clears bg_pattern, persists choice, and hides #user-menu.
    menu.children[1].click();
    assert.equal(env.store.get('rustguac_theme'), 'nord');
    assert.equal(env.vars['--primary'], '#88c0d0');
    assert.equal(env.document.getElementById('bg-pattern-style').textContent, '');
    assert.ok(!menu.children[0].classList.contains('active'));
    assert.ok(menu.children[1].classList.contains('active'));
    assert.equal(env.elements.get('user-menu').style.display, 'none');
}

// 3. initTheme honours saved rustguac_theme preset when present in presets.
{
    const env = makeEnv({ rustguac_theme: 'nord' });
    env.window.initTheme({
        admin_preset: 'aurora',
        admin_colors: { primary: '#3b82f6', bg_pattern: 'none' },
        presets: {
            aurora: { primary: '#3b82f6', bg_pattern: 'none' },
            nord: { primary: '#88c0d0', bg_pattern: 'none' }
        }
    });
    assert.equal(env.vars['--primary'], '#88c0d0');
}

// 4. Non-object legacy stubs and empty objects do not throw or clobber existing vars.
{
    const env = makeEnv({ rustguac_theme_colors: JSON.stringify({ primary: '#abcdef' }) });
    env.window.rgInitTheme('dark');
    env.window.rgInitTheme(null);
    env.window.rgInitTheme(undefined);
    env.window.rgInitTheme({});
    assert.equal(env.vars['--primary'], '#abcdef');
}

// 5. All 10 static HTML pages load /theme.js and contain no duplicated inline theme helpers.
{
    const staticDir = join(root, 'static');
    const htmlFiles = (await readdir(staticDir)).filter(f => f.endsWith('.html')).sort();
    assert.equal(htmlFiles.length, 10, `expected 10 static HTML files, got: ${htmlFiles.join(', ')}`);
    for (const file of htmlFiles) {
        const html = await readFile(join(staticDir, file), 'utf8');
        assert.ok(html.includes('<script src="/theme.js"></script>'), `${file} must include /theme.js`);
        assert.ok(!html.includes('function applyThemeColors'), `${file} must not duplicate applyThemeColors`);
        assert.ok(!html.includes('_themeDescriptions'), `${file} must not duplicate _themeDescriptions`);
        assert.ok(!html.includes('rustguac_theme_colors'), `${file} must not access rustguac_theme_colors inline`);
    }
}

console.log('theme.mjs: all checks passed');
