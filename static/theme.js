/*
 * Shared theme runtime for rustguac pages.
 *
 * Loaded synchronously in <head> so cached colours, tokens, plugin CSS,
 * favicon, and title visibility apply before first paint. Ignores non-object
 * theme payloads (such as minimal test stubs returning theme: "dark").
 */
(function (global) {
    'use strict';

    var STORAGE_THEME = 'rustguac_theme';
    var STORAGE_COLORS = 'rustguac_theme_colors';
    var STORAGE_TOKENS = 'rustguac_theme_tokens';
    var STORAGE_CSS_URL = 'rustguac_theme_css_url';
    var STORAGE_LOGO = 'rustguac_theme_logo';
    var STORAGE_FAVICON = 'rustguac_theme_favicon';
    var STORAGE_HIDE_TITLE = 'rustguac_theme_hide_title';

    var THEME_DESCRIPTIONS = {
        dark: 'Navy & cyan \u2014 the default',
        light: 'Clean white & blue',
        'high-contrast': 'Maximum readability',
        terminal: 'Retro green-on-black',
        nord: 'Arctic, muted blues',
        corporate: 'Slate & steel blue',
        aurora: 'Midnight blue with ambient glow',
        jaguar: 'Racing green & gold'
    };

    var _themePresets = {};
    var _presetMeta = {};
    var _adminPreset = 'aurora';
    var _globalLogoUrl = null;
    var _globalHideTitle = null;
    var _appliedTokenKeys = [];
    var _initialLogoSrc = null;
    var _initialFaviconHref = null;
    var _createdFavicon = false;

    function hasOwn(obj, key) {
        return !!obj && Object.prototype.hasOwnProperty.call(obj, key);
    }

    function safeGetStorage(key) {
        try { return localStorage.getItem(key); } catch (e) { return null; }
    }

    function safeSetStorage(key, value) {
        try { localStorage.setItem(key, value); } catch (e) {}
    }

    function safeRemoveStorage(key) {
        try { localStorage.removeItem(key); } catch (e) {}
    }

    function isThemeAssetUrl(url) {
        return typeof url === 'string' && url.indexOf('/theme-assets/') === 0;
    }

    function isSafeRelativeOrAssetUrl(url) {
        return typeof url === 'string' && url.length > 0 && url.charAt(0) === '/' && url.indexOf('//') !== 0;
    }

    function updateBgPattern(bgPattern, createIfMissing) {
        var s = document.getElementById('bg-pattern-style');
        if (!bgPattern || bgPattern === 'none') {
            if (s) s.textContent = '';
            return;
        }
        if (!s && createIfMissing) {
            s = document.createElement('style');
            s.id = 'bg-pattern-style';
            (document.head || document.documentElement).appendChild(s);
        }
        if (s) {
            s.textContent = 'body{background-image:' + bgPattern + ';background-attachment:fixed}';
        }
    }

    function setThemeVars(colors) {
        var rootStyle = document.documentElement.style;
        for (var k in colors) {
            if (hasOwn(colors, k)) {
                rootStyle.setProperty('--' + String(k).replace(/_/g, '-'), colors[k]);
            }
        }
    }

    function applyThemeColors(colors) {
        if (!colors || typeof colors !== 'object') return;
        setThemeVars(colors);
        updateBgPattern(colors.bg_pattern, true);
        safeSetStorage(STORAGE_COLORS, JSON.stringify(colors));
    }

    function applyTokens(tokens) {
        var rootStyle = document.documentElement.style;
        var i;
        for (i = 0; i < _appliedTokenKeys.length; i++) {
            if (typeof rootStyle.removeProperty === 'function') {
                rootStyle.removeProperty(_appliedTokenKeys[i]);
            } else {
                rootStyle.setProperty(_appliedTokenKeys[i], '');
            }
        }
        _appliedTokenKeys = [];
        if (!tokens || typeof tokens !== 'object') return;
        var keys = Object.keys(tokens);
        for (i = 0; i < keys.length; i++) {
            var k = keys[i];
            var v = tokens[k];
            if (typeof v !== 'string' || !v) continue;
            var cssVar = '--' + String(k).replace(/_/g, '-');
            rootStyle.setProperty(cssVar, v);
            _appliedTokenKeys.push(cssVar);
        }
    }

    function applyStylesheet(url) {
        var existing = document.getElementById('rg-theme-css');
        if (!isThemeAssetUrl(url)) {
            if (existing && existing.parentNode && typeof existing.parentNode.removeChild === 'function') {
                existing.parentNode.removeChild(existing);
            } else if (existing && typeof existing.remove === 'function') {
                existing.remove();
            }
            return;
        }
        if (!existing) {
            existing = document.createElement('link');
            existing.id = 'rg-theme-css';
            if (typeof existing.setAttribute === 'function') {
                existing.setAttribute('rel', 'stylesheet');
                existing.setAttribute('href', url);
            } else {
                existing.rel = 'stylesheet';
                existing.href = url;
            }
            (document.head || document.documentElement).appendChild(existing);
            return;
        }
        var currentHref = existing.getAttribute ? existing.getAttribute('href') : existing.href;
        if (currentHref !== url) {
            if (typeof existing.setAttribute === 'function') {
                existing.setAttribute('href', url);
            } else {
                existing.href = url;
            }
        }
    }

    function applyLogo(url) {
        var logo = document.getElementById('site-logo');
        if (!logo) return;
        if (_initialLogoSrc === null) {
            _initialLogoSrc = logo.src || '';
        }
        if (url && typeof url === 'string') {
            if (logo.src !== url && (!logo.src || !logo.src.endsWith(url))) {
                logo.src = url;
            }
            logo.style.display = '';
        } else if (_initialLogoSrc !== null && logo.src !== _initialLogoSrc) {
            logo.src = _initialLogoSrc;
        }
    }

    function findFaviconLink() {
        if (document.querySelector) {
            return document.querySelector('link[rel~="icon"]');
        }
        return document.getElementById('rg-theme-favicon');
    }

    function applyFavicon(url) {
        var link = findFaviconLink();
        if (link && _initialFaviconHref === null && !_createdFavicon) {
            _initialFaviconHref = link.getAttribute ? (link.getAttribute('href') || '') : (link.href || '');
        }
        if (isSafeRelativeOrAssetUrl(url)) {
            if (!link) {
                link = document.createElement('link');
                link.id = 'rg-theme-favicon';
                if (typeof link.setAttribute === 'function') {
                    link.setAttribute('rel', 'icon');
                    link.setAttribute('href', url);
                } else {
                    link.rel = 'icon';
                    link.href = url;
                }
                (document.head || document.documentElement).appendChild(link);
                _createdFavicon = true;
            } else if (typeof link.setAttribute === 'function') {
                link.setAttribute('href', url);
            } else {
                link.href = url;
            }
            return;
        }
        if (!link) return;
        if (_createdFavicon) {
            if (link.parentNode && typeof link.parentNode.removeChild === 'function') {
                link.parentNode.removeChild(link);
            } else if (typeof link.remove === 'function') {
                link.remove();
            }
            _createdFavicon = false;
        } else if (_initialFaviconHref !== null) {
            if (typeof link.setAttribute === 'function') {
                link.setAttribute('href', _initialFaviconHref);
            } else {
                link.href = _initialFaviconHref;
            }
        }
    }

    function applyHideTitle(flag) {
        var docEl = document.documentElement;
        if (!docEl) return;
        if (flag === true) {
            if (typeof docEl.setAttribute === 'function') {
                docEl.setAttribute('data-hide-title', 'true');
            } else if (docEl.dataset) {
                docEl.dataset.hideTitle = 'true';
            }
        } else {
            if (typeof docEl.removeAttribute === 'function') {
                docEl.removeAttribute('data-hide-title');
            } else if (docEl.dataset) {
                delete docEl.dataset.hideTitle;
            }
        }
    }

    function applyPresetState(name) {
        var meta = hasOwn(_presetMeta, name) && _presetMeta[name] && typeof _presetMeta[name] === 'object'
            ? _presetMeta[name]
            : null;
        var tokens = meta && meta.tokens && typeof meta.tokens === 'object' ? meta.tokens : null;
        var cssUrl = meta && isThemeAssetUrl(meta.stylesheet_url) ? meta.stylesheet_url : '';
        var logoUrl = _globalLogoUrl || (meta && meta.logo_url ? meta.logo_url : '');
        var faviconUrl = meta && isSafeRelativeOrAssetUrl(meta.favicon_url) ? meta.favicon_url : '';
        var hideTitle = _globalHideTitle !== null ? _globalHideTitle : Boolean(meta && meta.hide_title);

        applyTokens(tokens);
        applyStylesheet(cssUrl);
        applyLogo(logoUrl);
        applyFavicon(faviconUrl);
        applyHideTitle(hideTitle);

        if (tokens) safeSetStorage(STORAGE_TOKENS, JSON.stringify(tokens));
        else safeRemoveStorage(STORAGE_TOKENS);
        if (cssUrl) safeSetStorage(STORAGE_CSS_URL, cssUrl);
        else safeRemoveStorage(STORAGE_CSS_URL);
        if (logoUrl) safeSetStorage(STORAGE_LOGO, logoUrl);
        else safeRemoveStorage(STORAGE_LOGO);
        if (faviconUrl) safeSetStorage(STORAGE_FAVICON, faviconUrl);
        else safeRemoveStorage(STORAGE_FAVICON);
        if (hideTitle) safeSetStorage(STORAGE_HIDE_TITLE, 'true');
        else safeRemoveStorage(STORAGE_HIDE_TITLE);
    }

    function orderedPresetIds(t) {
        var out = [];
        if (Array.isArray(t.preset_order)) {
            for (var i = 0; i < t.preset_order.length; i++) {
                var id = t.preset_order[i];
                if (hasOwn(_themePresets, id) && out.indexOf(id) === -1) {
                    out.push(id);
                }
            }
        }
        var keys = Object.keys(_themePresets);
        for (var j = 0; j < keys.length; j++) {
            if (out.indexOf(keys[j]) === -1) {
                out.push(keys[j]);
            }
        }
        return out;
    }

    function initTheme(t) {
        if (!t || typeof t !== 'object') return;
        _themePresets = (t.presets && typeof t.presets === 'object') ? t.presets : {};
        _presetMeta = (t.preset_meta && typeof t.preset_meta === 'object') ? t.preset_meta : {};
        _adminPreset = t.admin_preset || 'aurora';
        _globalLogoUrl = typeof t.logo_url === 'string' && t.logo_url ? t.logo_url : null;
        _globalHideTitle = typeof t.hide_title === 'boolean' ? t.hide_title : null;

        var userChoice = safeGetStorage(STORAGE_THEME);
        var active = userChoice && hasOwn(_themePresets, userChoice)
            ? userChoice
            : _adminPreset;
        var colors = (active === _adminPreset) ? t.admin_colors : _themePresets[active];
        if (colors && typeof colors === 'object') {
            applyThemeColors(colors);
        }
        applyPresetState(active);

        var menu = document.getElementById('um-theme-list');
        if (!menu) return;
        var current = document.getElementById('um-theme-current');
        function themeName(id) {
            var m = hasOwn(_presetMeta, id) && _presetMeta[id] && typeof _presetMeta[id] === 'object'
                ? _presetMeta[id]
                : null;
            return (m && m.name) ? m.name : id;
        }
        if (current) current.textContent = themeName(active);
        // The theme list opens in a flyout from its row (i18n.js wires it).
        var sub = document.getElementById('um-theme-sub');
        var toggle = document.getElementById('um-theme-toggle');
        if (sub && toggle && typeof global.rgWireMenuSub === 'function') {
            global.rgWireMenuSub(sub, toggle);
        }
        menu.innerHTML = '';
        orderedPresetIds(t).forEach(function (id) {
            var meta = hasOwn(_presetMeta, id) && _presetMeta[id] && typeof _presetMeta[id] === 'object'
                ? _presetMeta[id]
                : null;
            var item = document.createElement('div');
            item.className = 'um-item' + (id === active ? ' active' : '');
            var sw = document.createElement('span');
            sw.className = 'um-swatch';
            var p = _themePresets[id];
            sw.style.background = 'linear-gradient(135deg,' + p.primary + ' 50%,' + p.accent + ' 50%)';
            item.appendChild(sw);
            var info = document.createElement('div');
            info.className = 'um-theme-info';
            var nm = document.createElement('span');
            nm.className = 'um-theme-name';
            nm.textContent = themeName(id);
            info.appendChild(nm);
            var desc = document.createElement('span');
            desc.className = 'um-theme-desc';
            desc.textContent = (meta && meta.description) ? meta.description : (THEME_DESCRIPTIONS[id] || '');
            info.appendChild(desc);
            item.appendChild(info);
            item.addEventListener('click', function () {
                safeSetStorage(STORAGE_THEME, id);
                applyThemeColors(_themePresets[id]);
                applyPresetState(id);
                menu.querySelectorAll('.um-item').forEach(function (el) { el.classList.remove('active'); });
                item.classList.add('active');
                var userMenu = document.getElementById('user-menu');
                if (userMenu) userMenu.style.display = 'none';
                if (current) current.textContent = themeName(id);
                if (typeof global.rgCloseMenuSubs === 'function') global.rgCloseMenuSubs(null);
            });
            menu.appendChild(item);
        });
    }

    // Restore cached colours, tokens, plugin stylesheet, favicon, and hide_title before first paint.
    var cachedColors = safeGetStorage(STORAGE_COLORS);
    if (cachedColors) {
        try {
            var parsedColors = JSON.parse(cachedColors);
            if (parsedColors && typeof parsedColors === 'object') {
                setThemeVars(parsedColors);
                if (parsedColors.bg_pattern && parsedColors.bg_pattern !== 'none') {
                    updateBgPattern(parsedColors.bg_pattern, true);
                }
            }
        } catch (e) {}
    }
    var cachedTokens = safeGetStorage(STORAGE_TOKENS);
    if (cachedTokens) {
        try {
            var parsedTokens = JSON.parse(cachedTokens);
            if (parsedTokens && typeof parsedTokens === 'object') {
                applyTokens(parsedTokens);
            }
        } catch (e) {}
    }
    var cachedCss = safeGetStorage(STORAGE_CSS_URL);
    if (isThemeAssetUrl(cachedCss)) {
        applyStylesheet(cachedCss);
    }
    var cachedFavicon = safeGetStorage(STORAGE_FAVICON);
    if (isSafeRelativeOrAssetUrl(cachedFavicon)) {
        applyFavicon(cachedFavicon);
    }
    if (safeGetStorage(STORAGE_HIDE_TITLE) === 'true') {
        applyHideTitle(true);
    }

    global.rgApplyThemeColors = global.applyThemeColors = applyThemeColors;
    global.rgInitTheme = global.initTheme = initTheme;
    global.rgThemeDescriptions = THEME_DESCRIPTIONS;
})(window);
