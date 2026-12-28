#!/usr/bin/env node
/*
 * Tests the shared static/nav.js API-key permission cache and checks that all
 * portal HTML pages load /nav.js and gate #my-creds-nav with credentials.self.
 *
 * Usage: node tests/nav.mjs
 */

import { readFile } from 'node:fs/promises';
import { dirname, resolve, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';
import assert from 'node:assert/strict';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const navSrc = await readFile(join(root, 'static/nav.js'), 'utf8');

const PORTAL_PAGES = [
    'admin.html',
    'connections.html',
    'docs.html',
    'recordings.html',
    'reports.html',
    'sessions.html',
    'tokens.html'
];

function makeEnv(options = {}) {
    const store = new Map(Object.entries(options.storage || {}));
    const attrs = new Map(Object.entries(options.attrs || {}));
    const docEl = {
        getAttribute(k) { return attrs.has(k) ? attrs.get(k) : null; },
        setAttribute(k, v) { attrs.set(k, String(v)); }
    };
    const sessionStorage = {
        getItem(k) { return store.has(k) ? store.get(k) : null; },
        setItem(k, v) { store.set(k, String(v)); },
        removeItem(k) { store.delete(k); }
    };
    const window = { document: { documentElement: docEl }, sessionStorage };
    const ctx = vm.createContext({ window, document: window.document, sessionStorage });
    vm.runInContext(navSrc, ctx, { filename: 'static/nav.js' });
    return { window, store, attrs };
}

// 1. All 7 portal pages load /nav.js in <head> right after /theme.js and gate #my-creds-nav.
for (const file of PORTAL_PAGES) {
    const html = await readFile(join(root, 'static', file), 'utf8');
    const headEnd = html.indexOf('</head>');
    assert.ok(headEnd > 0, `${file} must have a </head> tag`);
    const head = html.slice(0, headEnd);
    const themeIdx = head.indexOf('<script src="/theme.js"></script>');
    const navIdx = head.indexOf('<script src="/nav.js"></script>');
    assert.ok(themeIdx >= 0, `${file} must load /theme.js in <head>`);
    assert.ok(navIdx > themeIdx, `${file} must load /nav.js in <head> after /theme.js`);
    const credMatch = /<a\b[^>]*id="my-creds-nav"[^>]*>/.exec(html);
    assert.ok(credMatch, `${file} must contain #my-creds-nav`);
    assert.ok(
        credMatch[0].includes('data-perm="credentials.self"'),
        `${file} must gate #my-creds-nav with data-perm="credentials.self"`
    );
}

// 2. Save persists fingerprint + role/perms (never raw key) and restores synchronously.
{
    const rawKey = 'rgu_secret_test_key_12345';
    const first = makeEnv({
        storage: { rustguac_api_key: rawKey },
        attrs: { 'data-role-level': '0', 'data-perms': '' }
    });
    first.window.rgSaveNavAccess('admin', ['connections.connect', 'admin.users', 'bad perm!']);
    assert.equal(first.attrs.get('data-role-level'), '4');
    assert.equal(first.attrs.get('data-perms'), 'connections.connect admin.users');
    const cachedRaw = first.store.get('rustguac_nav_access');
    assert.ok(cachedRaw, 'nav access must be cached for API-key logins');
    assert.ok(!cachedRaw.includes(rawKey), 'raw API key must never be stored in cache');

    const second = makeEnv({
        storage: { rustguac_api_key: rawKey, rustguac_nav_access: cachedRaw },
        attrs: { 'data-role-level': '0', 'data-perms': '' }
    });
    assert.equal(second.attrs.get('data-role-level'), '4');
    assert.equal(second.attrs.get('data-perms'), 'connections.connect admin.users');

    // 3. Key fingerprint mismatch must not apply another key's cached permissions.
    const otherKey = makeEnv({
        storage: { rustguac_api_key: 'rgu_other_key_67890', rustguac_nav_access: cachedRaw },
        attrs: { 'data-role-level': '0', 'data-perms': '' }
    });
    assert.equal(otherKey.attrs.get('data-role-level'), '0');
    assert.equal(otherKey.attrs.get('data-perms'), '');

    // 4. Server-rendered non-anonymous attributes (OIDC cookie session) are never overwritten.
    const oidcWithKey = makeEnv({
        storage: { rustguac_api_key: rawKey, rustguac_nav_access: cachedRaw },
        attrs: { 'data-role-level': '2', 'data-perms': 'connections.connect docs.view' }
    });
    assert.equal(oidcWithKey.attrs.get('data-role-level'), '2');
    assert.equal(oidcWithKey.attrs.get('data-perms'), 'connections.connect docs.view');

    // 5. No API key clears stale nav cache and leaves attributes untouched.
    const noKey = makeEnv({
        storage: { rustguac_nav_access: cachedRaw },
        attrs: { 'data-role-level': '0', 'data-perms': '' }
    });
    assert.equal(noKey.store.has('rustguac_nav_access'), false);
    assert.equal(noKey.attrs.get('data-role-level'), '0');
    assert.equal(noKey.attrs.get('data-perms'), '');

    // 6. Clear removes cache and resets anonymous attributes while API key is set.
    second.window.rgClearNavAccess();
    assert.equal(second.store.has('rustguac_nav_access'), false);
    assert.equal(second.attrs.get('data-role-level'), '0');
    assert.equal(second.attrs.get('data-perms'), '');
}

// 7. Corrupt JSON in sessionStorage does not throw.
{
    const env = makeEnv({
        storage: { rustguac_api_key: 'rgu_corrupt', rustguac_nav_access: '{bad json' },
        attrs: { 'data-role-level': '0', 'data-perms': '' }
    });
    assert.equal(env.attrs.get('data-role-level'), '0');
    assert.equal(env.attrs.get('data-perms'), '');
}

// 8. Saving for an unknown role records level 0 while preserving valid permissions.
{
    const env = makeEnv({
        storage: { rustguac_api_key: 'rgu_custom_token' },
        attrs: { 'data-role-level': '0', 'data-perms': '' }
    });
    env.window.rgSaveNavAccess('custom-role', 'connections.connect docs.view');
    assert.equal(env.attrs.get('data-role-level'), '0');
    assert.equal(env.attrs.get('data-perms'), 'connections.connect docs.view');
}

console.log('nav.mjs: all checks passed');
