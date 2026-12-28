/*
 * Shared navigation permission cache for API-key logins.
 *
 * Loaded synchronously in <head> on portal pages right after /theme.js.
 * Cookie sessions already receive data-role-level and data-perms from the
 * server on the HTML GET, so this script never overrides them. API-key logins
 * carry no credential on the HTML GET and receive the anonymous variant
 * (data-role-level="0" data-perms=""), which briefly collapses gated links
 * until /api/me answers. Caching the key's fingerprint and resolved access in
 * sessionStorage lets first paint match the previous page without storing the
 * raw API key.
 */
(function (global) {
    'use strict';

    var API_KEY_STORAGE = 'rustguac_api_key';
    var NAV_ACCESS_STORAGE = 'rustguac_nav_access';
    var PERM_RE = /^[a-z0-9._-]+$/i;
    var ROLE_LEVEL = { admin: 4, poweruser: 3, operator: 2, viewer: 1 };

    function safeGet(key) {
        try { return global.sessionStorage ? global.sessionStorage.getItem(key) : null; } catch (e) { return null; }
    }

    function safeSet(key, value) {
        try { if (global.sessionStorage) global.sessionStorage.setItem(key, value); } catch (e) {}
    }

    function safeRemove(key) {
        try { if (global.sessionStorage) global.sessionStorage.removeItem(key); } catch (e) {}
    }

    function fnv1a(str, seed) {
        var h = seed >>> 0;
        for (var i = 0; i < str.length; i++) {
            h ^= str.charCodeAt(i);
            h = Math.imul ? Math.imul(h, 0x01000193) : ((h * 0x01000193) >>> 0);
        }
        return (h >>> 0).toString(16);
    }

    function fingerprint(key) {
        return key.length + ':' + fnv1a(key, 0x811c9dc5) + ':' + fnv1a(key, 0x050c5d1f);
    }

    function normalizePerms(perms) {
        var list = [];
        if (Array.isArray(perms)) {
            list = perms;
        } else if (typeof perms === 'string') {
            list = perms.split(/\s+/);
        }
        var out = [];
        for (var i = 0; i < list.length; i++) {
            var item = list[i];
            if (typeof item === 'string' && PERM_RE.test(item)) {
                out.push(item);
            }
        }
        return out.join(' ');
    }

    function restore() {
        var apiKey = safeGet(API_KEY_STORAGE);
        if (!apiKey) {
            safeRemove(NAV_ACCESS_STORAGE);
            return;
        }
        var docEl = global.document && global.document.documentElement;
        if (!docEl || typeof docEl.getAttribute !== 'function' || typeof docEl.setAttribute !== 'function') {
            return;
        }
        if (docEl.getAttribute('data-role-level') !== '0' || docEl.getAttribute('data-perms') !== '') {
            return;
        }
        var raw = safeGet(NAV_ACCESS_STORAGE);
        if (!raw) return;
        try {
            var parsed = JSON.parse(raw);
            if (
                parsed &&
                typeof parsed === 'object' &&
                parsed.k === fingerprint(apiKey) &&
                typeof parsed.level === 'number' &&
                typeof parsed.perms === 'string'
            ) {
                docEl.setAttribute('data-role-level', String(parsed.level));
                docEl.setAttribute('data-perms', normalizePerms(parsed.perms));
            }
        } catch (e) {}
    }

    function saveNavAccess(role, perms) {
        var level = Object.prototype.hasOwnProperty.call(ROLE_LEVEL, role) ? ROLE_LEVEL[role] : 0;
        var permsStr = normalizePerms(perms);
        var docEl = global.document && global.document.documentElement;
        if (docEl && typeof docEl.setAttribute === 'function') {
            docEl.setAttribute('data-role-level', String(level));
            docEl.setAttribute('data-perms', permsStr);
        }
        var apiKey = safeGet(API_KEY_STORAGE);
        if (apiKey) {
            safeSet(NAV_ACCESS_STORAGE, JSON.stringify({
                k: fingerprint(apiKey),
                level: level,
                perms: permsStr
            }));
        } else {
            safeRemove(NAV_ACCESS_STORAGE);
        }
    }

    function clearNavAccess() {
        safeRemove(NAV_ACCESS_STORAGE);
        var docEl = global.document && global.document.documentElement;
        if (docEl && typeof docEl.setAttribute === 'function' && safeGet(API_KEY_STORAGE)) {
            docEl.setAttribute('data-role-level', '0');
            docEl.setAttribute('data-perms', '');
        }
    }

    restore();

    global.rgSaveNavAccess = saveNavAccess;
    global.rgClearNavAccess = clearNavAccess;
})(window);
