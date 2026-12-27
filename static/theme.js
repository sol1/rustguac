/*
 * Shared theme runtime for rustguac pages.
 *
 * Loaded synchronously in <head> so cached colours apply before first paint
 * (no flash of default colours on navigation). Handles the Settings theme
 * picker when #um-theme-list is present, and ignores non-object theme payloads
 * (for example, minimal test stubs returning theme: "dark").
 */
(function (global) {
    'use strict';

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
    var _adminPreset = 'aurora';

    function safeGetStorage(key) {
        try { return localStorage.getItem(key); } catch (e) { return null; }
    }

    function safeSetStorage(key, value) {
        try { localStorage.setItem(key, value); } catch (e) {}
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
            if (Object.prototype.hasOwnProperty.call(colors, k)) {
                rootStyle.setProperty('--' + String(k).replace(/_/g, '-'), colors[k]);
            }
        }
    }

    function applyThemeColors(colors) {
        if (!colors || typeof colors !== 'object') return;
        setThemeVars(colors);
        updateBgPattern(colors.bg_pattern, true);
        safeSetStorage('rustguac_theme_colors', JSON.stringify(colors));
    }

    function initTheme(t) {
        if (!t || typeof t !== 'object') return;
        _themePresets = (t.presets && typeof t.presets === 'object') ? t.presets : {};
        _adminPreset = t.admin_preset || 'aurora';
        var userChoice = safeGetStorage('rustguac_theme');
        var active = userChoice && Object.prototype.hasOwnProperty.call(_themePresets, userChoice)
            ? userChoice
            : _adminPreset;
        var colors = (active === _adminPreset) ? t.admin_colors : _themePresets[active];
        if (colors && typeof colors === 'object') {
            applyThemeColors(colors);
        }
        if (t.logo_url) {
            var logo = document.getElementById('site-logo');
            if (logo) {
                if (logo.src !== t.logo_url && (!logo.src || !logo.src.endsWith(t.logo_url))) {
                    logo.src = t.logo_url;
                }
                logo.style.display = '';
            }
        }
        var menu = document.getElementById('um-theme-list');
        if (!menu) return;
        menu.innerHTML = '';
        Object.keys(_themePresets).forEach(function (name) {
            var item = document.createElement('div');
            item.className = 'um-item' + (name === active ? ' active' : '');
            var sw = document.createElement('span');
            sw.className = 'um-swatch';
            var p = _themePresets[name];
            sw.style.background = 'linear-gradient(135deg,' + p.primary + ' 50%,' + p.accent + ' 50%)';
            item.appendChild(sw);
            var info = document.createElement('div');
            info.className = 'um-theme-info';
            var nm = document.createElement('span');
            nm.className = 'um-theme-name';
            nm.textContent = name;
            info.appendChild(nm);
            var desc = document.createElement('span');
            desc.className = 'um-theme-desc';
            desc.textContent = THEME_DESCRIPTIONS[name] || '';
            info.appendChild(desc);
            item.appendChild(info);
            item.addEventListener('click', function () {
                safeSetStorage('rustguac_theme', name);
                applyThemeColors(_themePresets[name]);
                menu.querySelectorAll('.um-item').forEach(function (el) { el.classList.remove('active'); });
                item.classList.add('active');
                var userMenu = document.getElementById('user-menu');
                if (userMenu) userMenu.style.display = 'none';
            });
            menu.appendChild(item);
        });
    }

    // Restore cached colours synchronously before first paint.
    var cached = safeGetStorage('rustguac_theme_colors');
    if (cached) {
        try {
            var parsed = JSON.parse(cached);
            if (parsed && typeof parsed === 'object') {
                setThemeVars(parsed);
                if (parsed.bg_pattern && parsed.bg_pattern !== 'none') {
                    updateBgPattern(parsed.bg_pattern, true);
                }
            }
        } catch (e) {}
    }

    global.rgApplyThemeColors = global.applyThemeColors = applyThemeColors;
    global.rgInitTheme = global.initTheme = initTheme;
    global.rgThemeDescriptions = THEME_DESCRIPTIONS;
})(window);
