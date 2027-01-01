#!/usr/bin/env node
// demo-shopping-cart.js: example rustguac login script
//
// Demonstrates secure credential handling and CDP-based browser automation.
// Connects to the already-running Chromium via Chrome DevTools Protocol,
// navigates to a demo e-commerce site, searches for products, and adds
// items to the shopping cart. The user watches it all live through the
// VNC stream in their browser.
//
// SECURITY NOTES:
//   - Credentials are read from stdin JSON (preferred) rather than env vars.
//     This avoids /proc/<pid>/environ exposure on shared systems.
//   - If stdin is empty/unavailable, falls back to env vars.
//   - Credentials are never logged or written to disk.
//   - The script connects to DevTools where rustguac says it is
//     (cdp_host / RUSTGUAC_CDP_HOST): Chromium itself on 127.0.0.1 in host
//     mode, a relay on rustguac's own loopback address 127.0.0.2 in
//     container mode. Don't hard-code either.
//
// USAGE (run by rustguac, not by hand):
//   rustguac spawns this script with:
//     - stdin:  JSON {"username":"...","password":"...","url":"...","cdp_host":"127.0.0.2",
//                     "cdp_port":9200,"session_id":"..."}
//     - env:    RUSTGUAC_CDP_HOST, RUSTGUAC_CDP_PORT, RUSTGUAC_URL, RUSTGUAC_SESSION_ID,
//               DISPLAY (host mode)
//
// SETUP: copy this file into login_scripts_dir (default /opt/rustguac/scripts),
// make it executable, and install playwright-core there (setup-playwright.sh).
//
// EXAMPLE ADDRESS BOOK ENTRY:
//   type: web
//   url: https://www.saucedemo.com
//   username: standard_user
//   password: secret_sauce
//   login_script: demo-shopping-cart.js

'use strict';

const { chromium } = require('playwright-core');

// ── Credential handling ──────────────────────────────────────────────

/**
 * Read credentials from stdin JSON (secure) with env var fallback.
 * Stdin is preferred because env vars are visible in /proc/<pid>/environ.
 */
async function getCredentials() {
    // Try stdin first
    const stdinData = await readStdin();
    if (stdinData) {
        try {
            const creds = JSON.parse(stdinData);
            console.log('[login-script] Credentials loaded from stdin JSON');
            return {
                cdpHost:   creds.cdp_host   || process.env.RUSTGUAC_CDP_HOST || '127.0.0.1',
                cdpPort:   creds.cdp_port   || parseInt(process.env.RUSTGUAC_CDP_PORT, 10),
                url:       creds.url         || process.env.RUSTGUAC_URL || '',
                username:  creds.username    || '',
                password:  creds.password    || '',
                sessionId: creds.session_id  || process.env.RUSTGUAC_SESSION_ID || '',
            };
        } catch (e) {
            console.warn('[login-script] Failed to parse stdin JSON, falling back to env vars');
        }
    }

    // Fallback to environment variables
    console.log('[login-script] Using environment variables for credentials');
    return {
        cdpHost:   process.env.RUSTGUAC_CDP_HOST || '127.0.0.1',
        cdpPort:   parseInt(process.env.RUSTGUAC_CDP_PORT, 10),
        url:       process.env.RUSTGUAC_URL || '',
        username:  process.env.RUSTGUAC_USERNAME || '',
        password:  process.env.RUSTGUAC_PASSWORD || '',
        sessionId: process.env.RUSTGUAC_SESSION_ID || '',
    };
}

/** Read all of stdin (non-blocking, returns '' if empty/closed). */
function readStdin() {
    return new Promise((resolve) => {
        const chunks = [];
        const timer = setTimeout(() => {
            process.stdin.destroy();
            resolve(chunks.join(''));
        }, 1000); // 1s timeout: stdin should be written and closed immediately

        process.stdin.setEncoding('utf8');
        process.stdin.on('data', (chunk) => chunks.push(chunk));
        process.stdin.on('end', () => {
            clearTimeout(timer);
            resolve(chunks.join(''));
        });
        process.stdin.on('error', () => {
            clearTimeout(timer);
            resolve('');
        });
        process.stdin.resume();
    });
}

// ── Helper: slow typing for visual effect ────────────────────────────

async function slowType(page, selector, text, delayMs = 80) {
    await page.click(selector);
    for (const char of text) {
        await page.keyboard.type(char, { delay: delayMs });
    }
}

// ── CDP connection with retry ────────────────────────────────────────

/**
 * Wait for Chromium's CDP endpoint to become available, then connect.
 * Chromium takes a moment after spawning to open the DevTools port.
 */
async function waitForCDP(host, port, timeoutMs = 15000) {
    const cdpUrl = `http://${host}:${port}`;
    const deadline = Date.now() + timeoutMs;
    let lastError;

    while (Date.now() < deadline) {
        try {
            return await chromium.connectOverCDP(cdpUrl);
        } catch (e) {
            lastError = e;
            // Wait 500ms before retrying
            await new Promise(r => setTimeout(r, 500));
        }
    }
    throw new Error(`CDP not available on ${host}:${port} after ${timeoutMs}ms: ${lastError?.message}`);
}

// ── Main automation ──────────────────────────────────────────────────

async function main() {
    const creds = await getCredentials();

    if (!creds.cdpPort) {
        console.error('[login-script] No CDP port available: cannot connect to browser');
        process.exit(1);
    }

    console.log(`[login-script] Connecting to Chromium CDP on ${creds.cdpHost}:${creds.cdpPort}...`);
    console.log(`[login-script] Session: ${creds.sessionId}`);
    // NOTE: Never log creds.username or creds.password

    // Wait for Chromium's CDP endpoint to become available.
    // Chromium takes a moment to open the DevTools port after spawning.
    const browser = await waitForCDP(creds.cdpHost, creds.cdpPort, 15000);
    const contexts = browser.contexts();
    if (contexts.length === 0) {
        console.error('[login-script] No browser contexts found');
        await browser.close();
        process.exit(1);
    }

    // The session's tab. Chromium can list internal chrome:// pages too,
    // which the user never sees, so skip those.
    const pages = contexts[0].pages();
    const page = pages.find(p => /^https?:/.test(p.url()))
        || pages.find(p => !p.url().startsWith('chrome'))
        || await contexts[0].newPage();

    // Wait for the page to be ready (Chromium may still be loading the initial URL)
    await page.waitForLoadState('domcontentloaded', { timeout: 15000 }).catch(() => {});

    console.log('[login-script] Browser connected, starting automation');

    // ── Step 1: Login ────────────────────────────────────────────────
    // saucedemo.com is a public demo site specifically built for automation testing.
    // It has a login form and a product catalog with shopping cart functionality.

    // Navigate to login page (may already be there from the URL)
    const currentUrl = page.url();
    if (!currentUrl.includes('saucedemo.com')) {
        await page.goto('https://www.saucedemo.com', { waitUntil: 'networkidle', timeout: 15000 });
    }

    // Fill login form: slow typing so the user can see it happening
    console.log('[login-script] Filling login form...');
    await slowType(page, '#user-name', creds.username, 60);
    await slowType(page, '#password', creds.password, 60);

    // Small pause so the user sees the filled form before submit
    await page.waitForTimeout(500);

    // Click login
    console.log('[login-script] Submitting login...');
    await page.click('#login-button');

    // Wait for navigation to inventory page
    try {
        await page.waitForURL('**/inventory.html', { timeout: 10000 });
        console.log('[login-script] Login successful: on inventory page');
    } catch {
        // Check for error message
        const errorEl = await page.$('.error-message-container');
        if (errorEl) {
            const errorText = await errorEl.textContent();
            console.error(`[login-script] Login failed: ${errorText}`);
        } else {
            console.error('[login-script] Login failed: unexpected page state');
        }
        await browser.close();
        process.exit(1);
    }

    // ── Step 2: Add items to cart ────────────────────────────────────
    console.log('[login-script] Adding items to cart...');

    // Add the first 3 products (these are the "Add to cart" buttons on saucedemo)
    const addButtons = await page.$$('[data-test^="add-to-cart"]');
    for (let i = 0; i < Math.min(3, addButtons.length); i++) {
        await addButtons[i].click();
        console.log(`[login-script] Added item ${i + 1} to cart`);
        await page.waitForTimeout(400); // brief pause so user can see each addition
    }

    // ── Step 3: Open cart ────────────────────────────────────────────
    console.log('[login-script] Opening shopping cart...');
    await page.waitForTimeout(500);
    await page.click('.shopping_cart_link');
    await page.waitForURL('**/cart.html', { timeout: 5000 });

    console.log('[login-script] Cart page loaded: automation complete');
    console.log('[login-script] User can now continue browsing the authenticated session');

    // Disconnect from CDP: browser stays running for the user
    await browser.close();
}

main().catch((err) => {
    console.error(`[login-script] Fatal error: ${err.message}`);
    process.exit(1);
});
