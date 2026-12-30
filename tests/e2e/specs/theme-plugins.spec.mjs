// Theme plugins: verifies token propagation, stylesheet switching/removal,
// per-theme logo/favicon/hide_title, allowed_presets fallback, launch.html,
// client.html, and legacy string theme stubs.
import { test, expect } from '@playwright/test';
import { installApi, settle } from '../lib/api.mjs';

const PLUGIN_CSS = 'body { outline: 0px solid transparent; }';
const PLUGIN_SVG = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><rect width="10" height="10" fill="#2563eb"/></svg>';
const PLUGIN_ICO = Buffer.from([0, 0, 1, 0, 1, 0, 1, 1, 0, 0, 1, 0, 32, 0]);

function pluginThemePayload() {
    return {
        oidc_enabled: false,
        drive_configured: false,
        drive_enabled: false,
        rdp_printing_allowed: false,
        site_title: 'rustguac',
        theme: {
            admin_preset: 'acme-dark',
            admin_colors: {
                primary: '#2563eb',
                primary_hover: '#1d4ed8',
                accent: '#0ea5e9',
                accent_hover: '#0284c7',
                bg: '#0f172a',
                surface: '#1e293b',
                input: '#0f172a',
                text: '#f8fafc',
                text_muted: '#94a3b8',
                border: '#334155',
                text_dim: '#64748b',
                text_on_primary: '#ffffff',
                btn_disabled: '#475569',
                status_pending: '#eab308',
                status_active: '#22c55e',
                status_completed: '#64748b',
                status_error: '#ef4444',
                status_expired: '#475569',
                type_ssh_bg: '#14532d',
                type_ssh_fg: '#4ade80',
                type_rdp_bg: '#1e3a8a',
                type_rdp_fg: '#93c5fd',
                type_vnc_bg: '#3b0764',
                type_vnc_fg: '#d8b4fe',
                type_web_bg: '#1e293b',
                type_web_fg: '#38bdf8',
                type_vdi_bg: '#042f2e',
                type_vdi_fg: '#2dd4bf',
                hop_bg: '#14532d',
                hop_fg: '#4ade80',
                bg_pattern: 'none'
            },
            preset_order: ['acme-dark', 'aurora'],
            presets: {
                'acme-dark': {
                    primary: '#2563eb',
                    primary_hover: '#1d4ed8',
                    accent: '#0ea5e9',
                    accent_hover: '#0284c7',
                    bg: '#0f172a',
                    surface: '#1e293b',
                    input: '#0f172a',
                    text: '#f8fafc',
                    text_muted: '#94a3b8',
                    border: '#334155',
                    text_dim: '#64748b',
                    text_on_primary: '#ffffff',
                    btn_disabled: '#475569',
                    status_pending: '#eab308',
                    status_active: '#22c55e',
                    status_completed: '#64748b',
                    status_error: '#ef4444',
                    status_expired: '#475569',
                    type_ssh_bg: '#14532d',
                    type_ssh_fg: '#4ade80',
                    type_rdp_bg: '#1e3a8a',
                    type_rdp_fg: '#93c5fd',
                    type_vnc_bg: '#3b0764',
                    type_vnc_fg: '#d8b4fe',
                    type_web_bg: '#1e293b',
                    type_web_fg: '#38bdf8',
                    type_vdi_bg: '#042f2e',
                    type_vdi_fg: '#2dd4bf',
                    hop_bg: '#14532d',
                    hop_fg: '#4ade80',
                    bg_pattern: 'none'
                },
                aurora: {
                    primary: '#3b82f6',
                    accent: '#22d3ee',
                    bg: '#0b1120',
                    bg_pattern: 'none'
                }
            },
            preset_meta: {
                'acme-dark': {
                    name: 'Acme Dark',
                    description: 'Corporate slate theme',
                    color_scheme: 'dark',
                    tokens: {
                        font_ui: 'system-ui, sans-serif',
                        radius_sm: '6px',
                        radius_lg: '12px',
                        sidebar_width: '340px'
                    },
                    stylesheet_url: '/theme-assets/acme-dark/override.css?v=11111111',
                    logo_url: '/theme-assets/acme-dark/logo.svg?v=22222222',
                    favicon_url: '/theme-assets/acme-dark/favicon.ico?v=33333333',
                    hide_title: true
                }
            }
        }
    };
}

async function stubPluginAssets(page) {
    await page.route('**/theme-assets/acme-dark/override.css*', route =>
        route.fulfill({ status: 200, contentType: 'text/css; charset=utf-8', body: PLUGIN_CSS })
    );
    await page.route('**/theme-assets/acme-dark/logo.svg*', route =>
        route.fulfill({
            status: 200,
            contentType: 'image/svg+xml',
            headers: { 'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'" },
            body: PLUGIN_SVG
        })
    );
    await page.route('**/theme-assets/acme-dark/favicon.ico*', route =>
        route.fulfill({ status: 200, contentType: 'image/x-icon', body: PLUGIN_ICO })
    );
}

test('applies directory plugin metadata, tokens, assets, and cleans up on switch', async ({ page }) => {
    await stubPluginAssets(page);
    await installApi(page, {
        role: 'admin',
        routes: { 'GET /api/auth/status': pluginThemePayload() }
    });
    await page.goto('/connections.html');
    await settle(page);

    const state = await page.evaluate(() => ({
        fontUi: document.documentElement.style.getPropertyValue('--font-ui'),
        radiusSm: document.documentElement.style.getPropertyValue('--radius-sm'),
        radiusLg: document.documentElement.style.getPropertyValue('--radius-lg'),
        sidebarWidth: document.documentElement.style.getPropertyValue('--sidebar-width'),
        cssHref: document.getElementById('rg-theme-css')?.getAttribute('href'),
        logoSrc: document.getElementById('site-logo')?.getAttribute('src'),
        favHref: document.querySelector('link[rel~="icon"]')?.getAttribute('href'),
        hideTitle: document.documentElement.getAttribute('data-hide-title')
    }));
    expect(state.fontUi).toBe('system-ui, sans-serif');
    expect(state.radiusSm).toBe('6px');
    expect(state.radiusLg).toBe('12px');
    expect(state.sidebarWidth).toBe('340px');
    expect(state.cssHref).toBe('/theme-assets/acme-dark/override.css?v=11111111');
    expect(state.logoSrc).toBe('/theme-assets/acme-dark/logo.svg?v=22222222');
    expect(state.favHref).toBe('/theme-assets/acme-dark/favicon.ico?v=33333333');
    expect(state.hideTitle).toBe('true');

    await page.locator('#user-menu-btn').click();
    await expect(page.locator('#um-theme-current')).toHaveText('Acme Dark');
    await page.locator('#um-theme-toggle').click();
    const items = page.locator('#um-theme-list .um-item');
    await expect(items).toHaveCount(2);
    await expect(items.nth(0).locator('.um-theme-name')).toHaveText('Acme Dark');
    await expect(items.nth(0).locator('.um-theme-desc')).toHaveText('Corporate slate theme');

    await items.nth(1).click();
    const after = await page.evaluate(() => ({
        saved: localStorage.getItem('rustguac_theme'),
        fontUi: document.documentElement.style.getPropertyValue('--font-ui'),
        cssNode: Boolean(document.getElementById('rg-theme-css')),
        hideTitle: document.documentElement.getAttribute('data-hide-title')
    }));
    expect(after.saved).toBe('aurora');
    expect(after.fontUi).toBe('');
    expect(after.cssNode).toBe(false);
    expect(after.hideTitle).toBe(null);
});

test('falls back to admin_preset when saved theme is excluded by allowed_presets', async ({ page }) => {
    await stubPluginAssets(page);
    await installApi(page, {
        role: 'admin',
        routes: { 'GET /api/auth/status': pluginThemePayload() }
    });
    await page.addInitScript(() => localStorage.setItem('rustguac_theme', 'terminal'));
    await page.goto('/connections.html');
    await settle(page);

    const primary = await page.evaluate(() => document.documentElement.style.getPropertyValue('--primary'));
    expect(primary).toBe('#2563eb');
});

test('propagates plugin tokens and stylesheet to launch.html and client.html', async ({ page }) => {
    await stubPluginAssets(page);
    await page.route('**/api/auth/status', route =>
        route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(pluginThemePayload()) })
    );
    for (const path of ['/launch.html', '/client.html']) {
        await page.goto(path);
        await expect.poll(() =>
            page.evaluate(() => document.getElementById('rg-theme-css')?.getAttribute('href') || '')
        ).toBe('/theme-assets/acme-dark/override.css?v=11111111');
        const fontUi = await page.evaluate(() => document.documentElement.style.getPropertyValue('--font-ui'));
        expect(fontUi).toBe('system-ui, sans-serif');
    }
});

test('tolerates legacy string theme payload without errors', async ({ page }) => {
    const errors = [];
    page.on('pageerror', err => errors.push(err.message));
    await installApi(page, { role: 'admin' });
    await page.goto('/connections.html');
    await settle(page);
    expect(errors).toEqual([]);
});
