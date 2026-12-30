/*
 * Shared i18n runtime for rustguac pages.
 *
 * Loaded synchronously in <head> so cached strings, lang, and dir apply
 * before first paint. Zero build step, zero third-party dependencies, and
 * safe to load on pages where /api/auth/status omits `i18n` or only `en` is
 * installed (no extra network requests and no Settings language picker).
 */
(function (global) {
    'use strict';

    var STORAGE_LANG_KEY = 'rustguac_lang';
    var STORAGE_CACHE_KEY = 'rustguac_locale_cache';
    var LOCALE_CODE_RE = /^[a-z]{2,3}(-[a-zA-Z0-9]{2,8})*$/;
    var PLACEHOLDER_RE = /\{([a-zA-Z0-9_]+)\}/g;

    var _activeCode = 'en';
    var _activeHash = '';
    var _activeDir = 'ltr';
    var _strings = {};
    var _locales = [];
    var _localesByCode = {};
    var _pluralRulesCache = {};
    var _hasDomReady = false;
    // The catalog the page was first rendered with, and whether to reload
    // when a different one activates (see maybeReload).
    var _pageCode = 'en';
    var _pageHash = '';
    var _reloadOnChange = true;

    function isValidCode(code) {
        return typeof code === 'string' && code.length > 0 && code.length <= 32 && LOCALE_CODE_RE.test(code);
    }

    function normalizeDir(dir) {
        return dir === 'rtl' ? 'rtl' : 'ltr';
    }

    function safeGetStorage(key) {
        try {
            return global.localStorage ? global.localStorage.getItem(key) : null;
        } catch (e) {
            return null;
        }
    }

    function safeSetStorage(key, value) {
        try {
            if (global.localStorage) global.localStorage.setItem(key, value);
        } catch (e) {}
    }

    function safeRemoveStorage(key) {
        try {
            if (global.localStorage) global.localStorage.removeItem(key);
        } catch (e) {}
    }

    function hasOwn(obj, key) {
        return !!obj && Object.prototype.hasOwnProperty.call(obj, key);
    }

    function setDocumentLocale(code, dir) {
        var docEl = global.document && global.document.documentElement;
        if (!docEl) return;
        docEl.lang = isValidCode(code) ? code : 'en';
        docEl.dir = normalizeDir(dir);
    }

    function getPluralCategory(code, count) {
        if (typeof Intl === 'undefined' || typeof Intl.PluralRules !== 'function') {
            return count === 1 ? 'one' : 'other';
        }
        var rule = _pluralRulesCache[code];
        if (!rule) {
            try {
                rule = new Intl.PluralRules(code);
            } catch (e) {
                try {
                    rule = new Intl.PluralRules('en');
                } catch (e2) {
                    return count === 1 ? 'one' : 'other';
                }
            }
            _pluralRulesCache[code] = rule;
        }
        try {
            return rule.select(count);
        } catch (e) {
            return 'other';
        }
    }

    function interpolate(template, params) {
        if (!params || typeof params !== 'object') return template;
        return template.replace(PLACEHOLDER_RE, function (match, name) {
            if (!hasOwn(params, name) || params[name] === undefined || params[name] === null) {
                return match;
            }
            return String(params[name]);
        });
    }

    // Picks a plural form by params.count, or "other" without one.
    function pickForm(forms, code, params) {
        var count = params && hasOwn(params, 'count') ? Number(params.count) : NaN;
        var cat = isNaN(count) ? 'other' : getPluralCategory(code, count);
        if (typeof forms[cat] === 'string') return forms[cat];
        if (typeof forms.other === 'string') return forms.other;
        return null;
    }

    // rgT(key, params, fallback): the active catalog's text for key, else the
    // inline English fallback. A fallback can be a string or English plural
    // forms ({ one: '{count} entry', other: '{count} entries' }).
    function rgT(key, params, fallback) {
        var defaultText = String(key);
        if (typeof fallback === 'string') {
            defaultText = fallback;
        } else if (fallback && typeof fallback === 'object') {
            defaultText = pickForm(fallback, 'en', params) || defaultText;
        }
        if (!hasOwn(_strings, key)) {
            return interpolate(defaultText, params);
        }
        var val = _strings[key];
        var chosen = defaultText;
        if (typeof val === 'string') {
            chosen = val;
        } else if (val && typeof val === 'object') {
            chosen = pickForm(val, _activeCode, params) || defaultText;
        }
        return interpolate(chosen, params);
    }

    function parseParams(el) {
        if (!el || typeof el.getAttribute !== 'function') return null;
        var raw = el.getAttribute('data-i18n-params');
        if (!raw) return null;
        try {
            var parsed = JSON.parse(raw);
            return parsed && typeof parsed === 'object' ? parsed : null;
        } catch (e) {
            return null;
        }
    }

    // An element whose text holds child elements marked data-i18n-slot="name"
    // is one string with {name} where each child goes, so a translation can
    // move them: "Fields accept your own {link}, such as {var}." The children
    // are moved, never rebuilt from markup.
    function slotsOf(el) {
        var slots = null;
        var kids = el.children || [];
        for (var i = 0; i < kids.length; i++) {
            var name = kids[i].getAttribute && kids[i].getAttribute('data-i18n-slot');
            if (!name) continue;
            slots = slots || {};
            slots[name] = kids[i];
        }
        return slots;
    }

    function slotTemplate(el) {
        var out = '';
        var nodes = el.childNodes;
        for (var i = 0; i < nodes.length; i++) {
            var n = nodes[i];
            if (n.nodeType === 3) out += n.nodeValue;
            else if (n.nodeType === 1 && n.getAttribute('data-i18n-slot')) out += '{' + n.getAttribute('data-i18n-slot') + '}';
        }
        return out;
    }

    function fillSlots(el, text, slots) {
        var doc = el.ownerDocument || global.document;
        while (el.firstChild) el.removeChild(el.firstChild);
        var used = {};
        var re = new RegExp(PLACEHOLDER_RE.source, 'g');
        var last = 0;
        var m;
        while ((m = re.exec(text)) !== null) {
            if (m.index > last) el.appendChild(doc.createTextNode(text.slice(last, m.index)));
            if (hasOwn(slots, m[1]) && !used[m[1]]) {
                el.appendChild(slots[m[1]]);
                used[m[1]] = true;
            } else {
                el.appendChild(doc.createTextNode(m[0]));
            }
            last = re.lastIndex;
        }
        if (last < text.length) el.appendChild(doc.createTextNode(text.slice(last)));
    }

    function applyAttr(root, attrName, propName, cacheProp, isText) {
        if (!root || typeof root.querySelectorAll !== 'function') return;
        var els = root.querySelectorAll('[' + attrName + ']');
        for (var i = 0; i < els.length; i++) {
            var el = els[i];
            var key = el.getAttribute(attrName);
            if (!key) continue;
            if (isText && !hasOwn(el, '__rgI18nSlots')) {
                el.__rgI18nSlots = slotsOf(el);
            }
            if (!hasOwn(el, cacheProp)) {
                el[cacheProp] = isText
                    ? (el.__rgI18nSlots ? slotTemplate(el) : (el.textContent || ''))
                    : (el.getAttribute(propName) || '');
            }
            var translated = rgT(key, parseParams(el), el[cacheProp]);
            if (isText && el.__rgI18nSlots) {
                if (translated !== slotTemplate(el)) fillSlots(el, translated, el.__rgI18nSlots);
            } else if (isText) {
                if (el.textContent !== translated) el.textContent = translated;
            } else {
                el.setAttribute(propName, translated);
            }
        }
    }

    function applyTranslations(root) {
        var target = root || global.document;
        if (!target) return;
        applyAttr(target, 'data-i18n', '', '__rgI18nOrigText', true);
        applyAttr(target, 'data-i18n-placeholder', 'placeholder', '__rgI18nOrigPlaceholder', false);
        applyAttr(target, 'data-i18n-title', 'title', '__rgI18nOrigTitle', false);
        applyAttr(target, 'data-i18n-aria-label', 'aria-label', '__rgI18nOrigAriaLabel', false);
    }

    function emitLocaleChange() {
        var doc = global.document;
        if (!doc || typeof doc.dispatchEvent !== 'function') return;
        var detail = { code: _activeCode, dir: _activeDir, hash: _activeHash };
        try {
            if (typeof global.CustomEvent === 'function') {
                doc.dispatchEvent(new global.CustomEvent('rg:localechange', { detail: detail }));
            }
        } catch (e) {}
    }

    function matchLocaleCode(candidate) {
        if (!candidate || typeof candidate !== 'string') return null;
        var parts = candidate.replace(/_/g, '-').split('-').filter(Boolean);
        while (parts.length > 0) {
            var attempt = parts.join('-').toLowerCase();
            var keys = Object.keys(_localesByCode);
            for (var i = 0; i < keys.length; i++) {
                if (keys[i].toLowerCase() === attempt) {
                    return keys[i];
                }
            }
            parts.pop();
        }
        return null;
    }

    function resolveLocale(i18nMeta) {
        var saved = safeGetStorage(STORAGE_LANG_KEY);
        if (saved && isValidCode(saved) && hasOwn(_localesByCode, saved)) {
            return saved;
        }
        if (i18nMeta.detect_browser !== false && global.navigator) {
            var candidates = [];
            if (Array.isArray(global.navigator.languages)) {
                candidates = global.navigator.languages.slice();
            }
            if (global.navigator.language) {
                candidates.push(global.navigator.language);
            }
            for (var i = 0; i < candidates.length; i++) {
                var matched = matchLocaleCode(candidates[i]);
                if (matched) return matched;
            }
        }
        if (i18nMeta.default_locale && hasOwn(_localesByCode, i18nMeta.default_locale)) {
            return i18nMeta.default_locale;
        }
        if (hasOwn(_localesByCode, 'en')) {
            return 'en';
        }
        return _locales.length > 0 ? _locales[0].code : 'en';
    }

    // A Preferences menu row that opens its list in a flyout (.um-sub in
    // rustguac.css). Opening one closes the others; closing the menu closes
    // them all. theme.js uses this for the theme list.
    function closeMenuSubs(except) {
        var doc = global.document;
        if (!doc || typeof doc.querySelectorAll !== 'function') return;
        var subs = doc.querySelectorAll('.um-sub');
        for (var i = 0; i < subs.length; i++) {
            if (subs[i] === except) continue;
            if (subs[i].classList) subs[i].classList.remove('open');
            var t = typeof subs[i].querySelector === 'function' ? subs[i].querySelector('.um-sub-toggle') : null;
            if (t && typeof t.setAttribute === 'function') t.setAttribute('aria-expanded', 'false');
        }
    }

    function isActivationKey(e) {
        return e && (e.key === 'Enter' || e.key === ' ');
    }

    var _menuWired = false;
    function wireMenuOnce() {
        var doc = global.document;
        if (_menuWired || !doc || typeof doc.addEventListener !== 'function') return;
        _menuWired = true;
        // A click that reaches the document closes the menu (each page's own
        // handler), so the flyouts close with it.
        doc.addEventListener('click', function () { closeMenuSubs(null); });
        var btn = doc.getElementById('user-menu-btn');
        if (btn && typeof btn.addEventListener === 'function') {
            btn.addEventListener('click', function () { closeMenuSubs(null); });
            btn.addEventListener('keydown', function (e) {
                if (isActivationKey(e)) { e.preventDefault(); btn.click(); }
            });
        }
        doc.addEventListener('keydown', function (e) {
            if (!e || e.key !== 'Escape') return;
            var menu = doc.getElementById('user-menu');
            if (menu && menu.style.display === 'block') {
                menu.style.display = 'none';
                closeMenuSubs(null);
                if (btn && typeof btn.focus === 'function') btn.focus();
            }
        });
    }

    // A flyout beside the menu scrolls rather than running off the bottom of
    // the window.
    function fitFlyout(sub) {
        var fly = typeof sub.querySelector === 'function' ? sub.querySelector('.um-flyout') : null;
        if (!fly || typeof fly.getBoundingClientRect !== 'function' || !global.getComputedStyle) return;
        fly.style.maxHeight = '';
        if (global.getComputedStyle(fly).position !== 'absolute') return;
        var room = (global.innerHeight || 0) - fly.getBoundingClientRect().top - 12;
        fly.style.maxHeight = Math.max(160, room) + 'px';
    }

    function wireMenuSub(sub, toggle) {
        if (!sub || !toggle || toggle._rgWired) return;
        toggle._rgWired = true;
        function flip(e) {
            if (e && typeof e.stopPropagation === 'function') e.stopPropagation();
            var open = !(sub.classList && sub.classList.contains('open'));
            closeMenuSubs(sub);
            if (sub.classList) {
                if (open) sub.classList.add('open');
                else sub.classList.remove('open');
            }
            toggle.setAttribute('aria-expanded', open ? 'true' : 'false');
            if (open) fitFlyout(sub);
        }
        toggle.addEventListener('click', flip);
        toggle.addEventListener('keydown', function (e) {
            if (isActivationKey(e)) { e.preventDefault(); flip(e); }
        });
        wireMenuOnce();
    }

    function ensurePickerContainer() {
        var doc = global.document;
        if (!doc || typeof doc.getElementById !== 'function') return null;
        var existing = doc.getElementById('um-lang-list');
        if (existing) return existing;
        var menu = doc.getElementById('user-menu');
        if (!menu || typeof doc.createElement !== 'function') return null;
        var section = doc.createElement('div');
        section.id = 'um-lang-section';
        section.className = 'um-sub';
        var toggle = doc.createElement('div');
        toggle.id = 'um-lang-toggle';
        toggle.className = 'um-item um-sub-toggle';
        toggle.setAttribute('role', 'button');
        toggle.setAttribute('tabindex', '0');
        toggle.setAttribute('aria-haspopup', 'true');
        toggle.setAttribute('aria-expanded', 'false');
        var arrow = doc.createElement('span');
        arrow.className = 'um-sub-arrow';
        arrow.setAttribute('aria-hidden', 'true');
        arrow.textContent = '\u2039';
        toggle.appendChild(arrow);
        var label = doc.createElement('span');
        label.className = 'um-sub-label';
        label.setAttribute('data-i18n', 'settings.language');
        label.textContent = rgT('settings.language', null, 'Language');
        toggle.appendChild(label);
        var current = doc.createElement('span');
        current.id = 'um-lang-current';
        current.className = 'um-sub-current';
        toggle.appendChild(current);
        section.appendChild(toggle);
        var list = doc.createElement('div');
        list.id = 'um-lang-list';
        list.className = 'um-flyout';
        section.appendChild(list);
        // Straight after the theme row when there is one, else at the end.
        var themeSub = doc.getElementById('um-theme-sub');
        if (themeSub && themeSub.parentNode === menu && typeof menu.insertBefore === 'function') {
            menu.insertBefore(section, themeSub.nextSibling);
        } else {
            menu.appendChild(section);
        }
        wireMenuSub(section, toggle);
        return list;
    }

    function showCurrentLocale(code) {
        var doc = global.document;
        if (!doc || typeof doc.getElementById !== 'function') return;
        var current = doc.getElementById('um-lang-current');
        var meta = _localesByCode[code];
        if (current) current.textContent = meta ? (meta.name || meta.code) : code;
    }

    function updatePickerActive(code) {
        var doc = global.document;
        if (!doc || typeof doc.getElementById !== 'function') return;
        showCurrentLocale(code);
        var list = doc.getElementById('um-lang-list');
        if (!list || typeof list.querySelectorAll !== 'function') return;
        var items = list.querySelectorAll('.um-item');
        for (var i = 0; i < items.length; i++) {
            var item = items[i];
            var isMatch = item.getAttribute && item.getAttribute('data-lang') === code;
            if (item.classList) {
                if (isMatch) item.classList.add('active');
                else item.classList.remove('active');
            }
        }
    }

    function renderPicker() {
        var doc = global.document;
        if (!doc || typeof doc.getElementById !== 'function') return;
        var section = doc.getElementById('um-lang-section');
        var list = doc.getElementById('um-lang-list');
        if (_locales.length <= 1) {
            if (section) section.style.display = 'none';
            if (list) list.innerHTML = '';
            return;
        }
        if (!list) list = ensurePickerContainer();
        if (!list) return;
        section = doc.getElementById('um-lang-section');
        if (section) section.style.display = '';
        list.innerHTML = '';
        showCurrentLocale(_activeCode);
        for (var i = 0; i < _locales.length; i++) {
            (function (meta) {
                var item = doc.createElement('div');
                item.className = 'um-item' + (meta.code === _activeCode ? ' active' : '');
                if (typeof item.setAttribute === 'function') {
                    item.setAttribute('data-lang', meta.code);
                }
                var info = doc.createElement('div');
                info.className = 'um-theme-info';
                var nm = doc.createElement('span');
                nm.className = 'um-theme-name';
                nm.textContent = meta.name || meta.code;
                info.appendChild(nm);
                if (meta.english_name && meta.english_name !== meta.name) {
                    var desc = doc.createElement('span');
                    desc.className = 'um-theme-desc';
                    desc.textContent = meta.english_name;
                    info.appendChild(desc);
                }
                item.appendChild(info);
                item.addEventListener('click', function () {
                    setLocale(meta.code).then(function () { maybeReload(true); });
                    var userMenu = doc.getElementById('user-menu');
                    if (userMenu) userMenu.style.display = 'none';
                    closeMenuSubs(null);
                });
                list.appendChild(item);
            })(_locales[i]);
        }
    }

    function activateLocale(code) {
        var meta = _localesByCode[code];
        if (!meta) return Promise.resolve(_activeCode);
        var hash = typeof meta.hash === 'string' ? meta.hash : '';
        var dir = normalizeDir(meta.dir);

        // Built-in English with no disk override needs no network fetch.
        if (code === 'en' && !hash) {
            _activeCode = 'en';
            _activeHash = '';
            _activeDir = dir;
            _strings = {};
            safeRemoveStorage(STORAGE_CACHE_KEY);
            setDocumentLocale('en', dir);
            applyTranslations(global.document);
            updatePickerActive('en');
            emitLocaleChange();
            return Promise.resolve('en');
        }

        // Cache hit: strings are already hydrated and match the server hash.
        if (_activeCode === code && hash && _activeHash === hash) {
            _activeDir = dir;
            setDocumentLocale(code, dir);
            applyTranslations(global.document);
            updatePickerActive(code);
            emitLocaleChange();
            return Promise.resolve(code);
        }

        if (typeof global.fetch !== 'function') {
            return Promise.resolve(_activeCode);
        }

        var url = '/api/locales/' + encodeURIComponent(code) + (hash ? '?v=' + encodeURIComponent(hash) : '');
        return global.fetch(url, { credentials: 'same-origin' })
            .then(function (resp) {
                if (!resp || !resp.ok) {
                    throw new Error('HTTP ' + (resp ? resp.status : 'error'));
                }
                return resp.json();
            })
            .then(function (payload) {
                if (!payload || typeof payload !== 'object' || !payload.strings || typeof payload.strings !== 'object') {
                    throw new Error('invalid locale catalog payload');
                }
                var payloadDir = payload._meta && payload._meta.dir ? normalizeDir(payload._meta.dir) : dir;
                _activeCode = code;
                _activeHash = hash;
                _activeDir = payloadDir;
                _strings = payload.strings;
                safeSetStorage(STORAGE_CACHE_KEY, JSON.stringify({
                    code: code,
                    hash: hash,
                    dir: payloadDir,
                    strings: payload.strings
                }));
                setDocumentLocale(code, payloadDir);
                applyTranslations(global.document);
                updatePickerActive(code);
                emitLocaleChange();
                return code;
            })
            .catch(function (err) {
                if (global.console && typeof global.console.warn === 'function') {
                    global.console.warn('Failed to load locale "' + code + '":', err);
                }
                return _activeCode;
            });
    }

    // Text a page builds in script was rendered with the catalog it started
    // with. When a different one activates (the first visit in a language, a
    // pack updated on the server, or a pick in Settings), reload once so that
    // text is redrawn too. Only when the new catalog was saved, so the reload
    // starts with it and cannot loop. Pages that must not reload, such as a
    // live session, pass { reload: false } to rgInitI18n.
    function maybeReload(userPicked) {
        if (!_reloadOnChange) return;
        if (_activeCode === _pageCode && _activeHash === _pageHash) return;
        var saved = null;
        try { saved = JSON.parse(safeGetStorage(STORAGE_CACHE_KEY) || 'null'); } catch (e) {}
        var persisted = _activeCode === 'en' && !_activeHash
            ? saved === null
            : !!saved && saved.code === _activeCode && saved.hash === _activeHash;
        if (!persisted) return;
        var marker = _activeCode + ':' + _activeHash;
        if (!userPicked) {
            try {
                if (global.sessionStorage.getItem('rustguac_i18n_reloaded') === marker) return;
                global.sessionStorage.setItem('rustguac_i18n_reloaded', marker);
            } catch (e) {
                return;
            }
        }
        if (global.location && typeof global.location.reload === 'function') {
            global.location.reload();
        }
    }

    function setLocale(code) {
        if (!isValidCode(code) || !hasOwn(_localesByCode, code)) {
            return Promise.resolve(_activeCode);
        }
        safeSetStorage(STORAGE_LANG_KEY, code);
        return activateLocale(code);
    }

    function initI18n(i18nMeta, options) {
        if (options && options.reload === false) _reloadOnChange = false;
        if (!i18nMeta || typeof i18nMeta !== 'object' || !Array.isArray(i18nMeta.locales) || i18nMeta.locales.length === 0) {
            return Promise.resolve(_activeCode);
        }
        _locales = [];
        _localesByCode = {};
        for (var i = 0; i < i18nMeta.locales.length; i++) {
            var entry = i18nMeta.locales[i];
            if (!entry || typeof entry !== 'object' || !isValidCode(entry.code)) continue;
            var clean = {
                code: entry.code,
                name: typeof entry.name === 'string' && entry.name ? entry.name : entry.code,
                english_name: typeof entry.english_name === 'string' && entry.english_name ? entry.english_name : (entry.name || entry.code),
                dir: normalizeDir(entry.dir),
                hash: typeof entry.hash === 'string' ? entry.hash : ''
            };
            _locales.push(clean);
            _localesByCode[clean.code] = clean;
        }
        if (_locales.length === 0) {
            return Promise.resolve(_activeCode);
        }
        var targetCode = resolveLocale(i18nMeta);
        renderPicker();
        return activateLocale(targetCode).then(function (code) {
            maybeReload(false);
            return code;
        });
    }

    // Hydrate cached catalog synchronously before first paint.
    var rawCache = safeGetStorage(STORAGE_CACHE_KEY);
    if (rawCache) {
        try {
            var cached = JSON.parse(rawCache);
            if (cached && typeof cached === 'object' && isValidCode(cached.code) && cached.strings && typeof cached.strings === 'object') {
                _activeCode = cached.code;
                _activeHash = typeof cached.hash === 'string' ? cached.hash : '';
                _activeDir = normalizeDir(cached.dir);
                _strings = cached.strings;
                _pageCode = _activeCode;
                _pageHash = _activeHash;
                setDocumentLocale(_activeCode, _activeDir);
            }
        } catch (e) {}
    } else {
        setDocumentLocale('en', 'ltr');
    }

    var _earlyObserver = null;
    var _earlyBrandDone = false;
    var _earlyNavDone = false;

    function disconnectEarlyObserver() {
        if (_earlyObserver) {
            _earlyObserver.disconnect();
            _earlyObserver = null;
        }
    }

    function translateHeaderAsParsed() {
        var doc = global.document;
        if (!doc || typeof doc.querySelector !== 'function') return;
        if (!_earlyBrandDone) {
            var brand = doc.querySelector('.brand-row');
            if (brand && brand.nextElementSibling) {
                _earlyBrandDone = true;
                applyTranslations(brand);
            }
        }
        if (!_earlyNavDone) {
            var nav = doc.querySelector('nav');
            if (nav && nav.nextElementSibling) {
                _earlyNavDone = true;
                applyTranslations(nav);
                disconnectEarlyObserver();
            }
        }
    }

    if (
        Object.keys(_strings).length > 0 &&
        global.document &&
        global.document.readyState === 'loading' &&
        global.document.documentElement &&
        typeof global.MutationObserver === 'function'
    ) {
        _earlyObserver = new global.MutationObserver(translateHeaderAsParsed);
        _earlyObserver.observe(global.document.documentElement, { childList: true, subtree: true });
    }

    if (global.document && typeof global.document.addEventListener === 'function' && !_hasDomReady) {
        _hasDomReady = true;
        global.document.addEventListener('DOMContentLoaded', function () {
            disconnectEarlyObserver();
            if (Object.keys(_strings).length > 0) {
                applyTranslations(global.document);
            }
        });
    }

    global.rgT = rgT;
    global.rgApplyI18n = applyTranslations;
    global.rgInitI18n = initI18n;
    global.rgSetLocale = setLocale;
    global.rgLocale = function () { return _activeCode; };
    global.rgLocales = function () { return _locales.slice(); };
    global.rgWireMenuSub = wireMenuSub;
    global.rgCloseMenuSubs = closeMenuSubs;
})(window);
