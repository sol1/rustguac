#!/usr/bin/env node
/*
 * Pins what the client sends for the paste shortcuts.
 *
 * The page takes "v" before Guacamole.Keyboard sees it, gets the text from the
 * browser's paste event or from the clipboard, and then sends the key itself. A
 * desktop must get "v" with Ctrl held, also for Cmd on macOS and when the keys
 * are up before the text was there. An SSH session must get a capital "V" for
 * Cmd+V and Ctrl+Shift+V: guacd's terminal pastes on Ctrl with that, while
 * Ctrl+V is a control character there.
 * Usage: node tests/keyboard-paste.mjs
 */

import { readFile } from 'node:fs/promises';
import { dirname, resolve, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';
import assert from 'node:assert/strict';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (f) => readFile(join(root, f), 'utf8');
const [namespace, keyboardSource, html] = await Promise.all(
    ['static/guac/Namespace.js', 'static/guac/Keyboard.js', 'static/client.html'].map(read));

function part(from, to) {
    const start = html.indexOf(from);
    const end = html.indexOf(to, start);
    assert.ok(start !== -1 && end > start, `client.html must have "${from}"`);
    return html.slice(start, end);
}
const pageCode = [
    part('client.onargv = function', '// Current monitor layout'),
    part('client.onclipboard = function', '// ── Send clipboard to remote ──'),
    part('function sendClipboardToRemote(text) {', '// ── Toggle panel ──'),
    part('var _pasteIntercepted = false;', '// Release all held keys when the window loses focus'),
].join('\n');

const NAMES = { 0xFFE1: 'Shift', 0xFFE3: 'Ctrl', 0xFFE7: 'Win' };
const KEYS = {
    Control: ['ControlLeft', 17], Shift: ['ShiftLeft', 16], Meta: ['MetaLeft', 91], Enter: ['Enter', 13],
    v: ['KeyV', 86], c: ['KeyC', 67], м: ['KeyV', 86],
};

function page(platform, { terminal = false, canWrite = true } = {}) {
    const target = () => {
        const listeners = [];
        return { listeners, addEventListener: (type, fn) => listeners.push([type, fn]) };
    };
    const document = Object.assign(target(), { hasFocus: () => true }), displayEl = target(), sent = [];
    const mac = platform === 'MacIntel';
    const timers = [];
    let now = 1000, local = 'text', clipboardRead, nativePaste = false;
    const noTimers = { setTimeout: () => 0, clearTimeout() {}, setInterval: () => 0, clearInterval() {} };
    class Clock extends Date { static now() { return now; } }
    const stream = (text) => ({ text });
    const sandbox = {
        ...noTimers, setTimeout: (fn, ms) => timers.push({ fn, at: now + ms }), window: noTimers,
        document, displayEl, Date: Clock, console: { log() {} },
        remoteClipboard: '', localClipboard: '', clipboardSentAt: 0, terminalSession: false, panelOpen: false,
        clipboardTextarea: null, setClipboardStatus() {}, rgT: () => '',
        navigator: {
            platform,
            clipboard: {
                readText: () => new Promise((done) => { clipboardRead = () => done(local); }),
                writeText: async (text) => { if (!canWrite) throw new Error('NotAllowedError'); local = text; },
            },
        },
        client: {
            sendKeyEvent: (down, k) => sent.push((down ? '+' : '-') + (NAMES[k] || (k === 0xFF0D ? 'Enter' : String.fromCharCode(k)))),
            createClipboardStream: () => ({}),
        },
    };
    vm.createContext(sandbox);
    vm.runInContext(namespace + keyboardSource, sandbox);
    sandbox.Guacamole.StringWriter = function() { this.sendText = (text) => sent.push(`[${text}]`); this.sendEnd = () => {}; };
    sandbox.Guacamole.StringReader = function({ text }) { queueMicrotask(() => { this.ontext(text); this.onend(); }); };
    vm.runInContext('var keyboard = new Guacamole.Keyboard(displayEl);' + pageCode, sandbox);
    if (terminal) sandbox.client.onargv(stream('gray-black'), 'text/plain', 'color-scheme');

    let time = 0;
    const held = new Set();
    const settle = () => new Promise((done) => setImmediate(done));
    const dispatch = (type, e, isStopped = () => false) => {
        for (const { listeners } of [document, displayEl]) {
            if (isStopped()) return;
            for (const [t, fn] of listeners) if (t === type) fn(e);
        }
    };
    const fire = (type, key) => {
        const repeat = type === 'keydown' && held.has(key);
        if (type === 'keydown') held.add(key); else held.delete(key);
        // Chrome on macOS sends no keyup for a key released while Cmd is down.
        if (type === 'keyup' && !['Meta', 'Shift'].includes(key) && held.has('Meta') && mac) return;
        let stopped = false, prevented = false;
        const [code, keyCode] = KEYS[key];
        const e = {
            type, key, code, keyCode, which: keyCode, timeStamp: ++time, location: ['Control', 'Shift', 'Meta'].includes(key) ? 1 : 0,
            ctrlKey: held.has('Control'), metaKey: held.has('Meta'), altKey: false, shiftKey: held.has('Shift'), repeat,
            preventDefault() { prevented = true; }, stopPropagation() { stopped = true; }, getModifierState: () => false,
        };
        dispatch(type, e, () => stopped);
        // The browser pastes on Cmd+V on a Mac and on Ctrl+V elsewhere.
        if (type === 'keydown' && keyCode === 86 && !prevented && (mac ? e.metaKey : e.ctrlKey)) nativePaste = true;
    };
    const p = {
        sandbox,
        down: (key) => fire('keydown', key),
        up: (key) => fire('keyup', key),
        combo: (...keys) => { keys.forEach(p.down); keys.reverse().forEach(p.up); },
        tick: async (ms) => {
            now += ms;
            for (const timer of timers.splice(0)) if (timer.at <= now) timer.fn(); else timers.push(timer);
            await settle();
        },
        pasteEvent: () => dispatch('paste', { preventDefault() {}, clipboardData: { getData: () => local } }),
        // The browser hands over the text; the page must not ask for it.
        paste: async (ms = 100) => {
            assert.ok(nativePaste, 'the browser must be left to paste');
            nativePaste = false;
            p.pasteEvent();
            assert.equal(clipboardRead, undefined, 'the page must not ask for the clipboard');
            await p.tick(0);
            await p.tick(ms);
        },
        // The page asks for the clipboard, and gets it.
        read: async () => {
            assert.ok(clipboardRead, 'the page must read the clipboard itself');
            clipboardRead();
            clipboardRead = undefined;
            await p.tick(0);
            await p.tick(100);
        },
        copyLocally: (text) => { local = text; },
        copyOnRemote: async (text) => { sandbox.client.onclipboard(stream(text), 'text/plain'); await settle(); },
        keys: () => sent.splice(0).join(' '),
    };
    return p;
}

for (const [platform, modifier, text, expected] of [
    ['Win32', 'Control', 'paste', '+Ctrl [text] +v -v -Ctrl'],
    ['MacIntel', 'Control', 'read', '+Ctrl [text] +v -v -Ctrl'],
    ['MacIntel', 'Meta', 'paste', '[text] +Ctrl +v -v -Ctrl'],
]) {
    const p = page(platform);
    p.down(modifier); p.down('v'); await p[text](); p.up('v'); p.up(modifier);
    assert.equal(p.keys(), expected, `${modifier}+v on ${platform}`);
    p.down('v'); p.down('c'); p.up('v'); p.up('c'); await p.tick(1000);
    assert.equal(p.keys(), '+v +c -v -c', `v is typed and released after ${modifier}+v on ${platform}`);
}

// An SSH session. The text is there at once, so the keys that follow stay behind it.
for (const [platform, modifiers, expected] of [
    ['Win32', ['Control'], '+Ctrl [text] +v -v -Ctrl'],
    ['Win32', ['Control', 'Shift'], '+Ctrl +Shift [text] +V -V -Shift -Ctrl'],
    ['MacIntel', ['Meta'], '[text] +Ctrl +V -V -Ctrl'],
]) {
    const p = page(platform, { terminal: true });
    modifiers.forEach(p.down); p.down('v'); await p.paste(0); p.up('v'); modifiers.reverse().forEach(p.up);
    p.combo('Enter');
    assert.equal(p.keys(), `${expected} +Enter -Enter`, `${modifiers.join('+')}+v in a terminal on ${platform}`);
}

// The keys are up before the text is there, and the "v" waits for new text only.
{
    const p = page('Win32');
    p.combo('Control', 'v');
    await p.paste(99);
    assert.equal(p.keys(), '+Ctrl -Ctrl [text]');
    p.combo('Control', 'v');
    await p.paste(1);
    assert.equal(p.keys(), '+Ctrl -Ctrl +Ctrl +v -v -Ctrl +Ctrl +v -v -Ctrl', 'a second paste waits too');
    p.combo('Control', 'v');
    await p.paste(0);
    assert.equal(p.keys(), '+Ctrl -Ctrl +Ctrl +v -v -Ctrl');
}

// Text copied on the remote wins over older local text, also where the browser
// doesn't let the page write it to the local clipboard. New local text wins.
for (const canWrite of [true, false]) {
    const p = page('MacIntel', { canWrite });
    p.combo('Meta', 'v'); await p.paste(); p.keys();
    await p.copyOnRemote('remote');
    p.combo('Meta', 'v'); await p.paste();
    assert.equal(p.keys(), '+Ctrl +v -v -Ctrl', `paste after a copy on the remote, canWrite=${canWrite}`);
    p.copyLocally('new');
    p.combo('Meta', 'v'); await p.paste();
    assert.equal(p.keys(), '[new] +Ctrl +v -v -Ctrl');
}
{
    const p = page('MacIntel');
    p.combo('Meta', 'v'); await p.paste(); p.keys();
    await p.copyOnRemote('remote');
    p.copyLocally('text');
    p.combo('Meta', 'v'); await p.paste();
    assert.equal(p.keys(), '[text] +Ctrl +v -v -Ctrl', 'the same local text, copied again');
}

// Held down: every repeat is a paste, as in a local app, and never a plain "v".
for (const [platform, modifier] of [['MacIntel', 'Meta'], ['Win32', 'Control']]) {
    const p = page(platform);
    p.down(modifier); p.down('v'); await p.paste(); p.keys();
    p.down('v'); await p.paste(); p.down('v'); await p.paste();
    assert.equal(p.keys().replaceAll('+Ctrl +v -v -Ctrl', '+v -v'), '+v -v +v -v', `${modifier}+v held on ${platform}`);
    p.up('v'); p.up(modifier); p.keys();
    p.down('v'); p.down('c'); p.up('v'); p.up('c');
    assert.equal(p.keys(), '+v +c -v -c');
}

// The browser sends no paste event: the page reads the clipboard after all.
{
    const p = page('MacIntel');
    p.combo('Meta', 'v'); await p.tick(200); await p.read();
    assert.equal(p.keys(), '[text] +Ctrl +v -v -Ctrl');
}

// Cmd isn't held on the remote for the paste, and comes back for the next key.
{
    const p = page('MacIntel');
    p.down('Meta'); p.down('c'); p.up('c'); p.down('v'); await p.paste(); p.up('v');
    assert.equal(p.keys(), '+Win +c -c -Win [text] +Ctrl +v -v -Ctrl');
    p.down('c'); p.up('c'); p.up('Meta');
    assert.equal(p.keys(), '+Win +c -c -Win', 'a key after the paste still has Cmd');
}

// Cmd+Shift+V, Shift released first: no lone Win key, which opens the Start menu.
{
    const p = page('MacIntel');
    p.down('Meta'); p.down('Shift'); p.down('v'); await p.paste(); p.up('v'); p.up('Shift'); p.up('Meta');
    assert.doesNotMatch(p.keys().split('[text]')[1], /Win/);
}

// Win+V is not a paste shortcut of this computer: it goes to the remote.
{
    const p = page('Win32');
    p.combo('Meta', 'v');
    assert.equal(p.keys(), '+Win +v -v -Win');
}

// A layout without a Latin V.
{
    const p = page('Win32');
    p.down('Control'); p.down('м'); await p.paste(); p.up('м'); p.up('Control');
    assert.equal(p.keys(), '+Ctrl [text] +v -v -Ctrl');
}

// The clipboard panel is open: its text area gets the paste.
{
    const p = page('Win32');
    p.sandbox.panelOpen = true;
    p.down('Control'); p.down('v'); p.pasteEvent(); await p.tick(100);
    assert.doesNotMatch(p.keys(), /\[text\]/);
}

console.log('keyboard-paste: ok');
