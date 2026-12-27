#!/usr/bin/env node
/*
 * Fails on characters that make source read differently from how it runs
 * ("Trojan Source", CVE-2021-42574) or that are invisible in a review:
 * bidirectional controls, zero-width and other format characters, tag
 * characters, variation selectors, Hangul fillers, unusual spaces and
 * control characters. Checks every text file in the repository, and that
 * each one is valid UTF-8.
 *
 * Visible non-ASCII (translations, box drawing, emoji) is fine.
 *
 * Usage: node tests/unicode-safety.mjs
 */

import { execFileSync } from 'node:child_process';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import assert from 'node:assert/strict';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');

// Format characters (Cf) cover the bidi controls, zero-width characters,
// soft hyphen, BOM, word joiners and tag characters.
const BAD = new RegExp(
    [
        '\\p{Cf}',
        '\\p{Co}',
        '[\\u0000-\\u0008\\u000B\\u000C\\u000E-\\u001F\\u007F-\\u009F]',
        '[\\u2028\\u2029]',
        '[\\u00A0\\u1680\\u2000-\\u200A\\u202F\\u205F\\u3000]',
        '[\\uFE00-\\uFE0E]',
        '[\\u{E0100}-\\u{E01EF}]',
        '[\\u115F\\u1160\\u3164\\uFFA0\\u2800]',
    ].join('|'),
    'gu'
);

function describe(ch) {
    const cp = ch.codePointAt(0);
    const hex = 'U+' + cp.toString(16).toUpperCase().padStart(4, '0');
    if ((cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069) || cp === 0x200e || cp === 0x200f || cp === 0x061c) {
        return hex + ' (bidirectional control)';
    }
    if (cp >= 0x200b && cp <= 0x200d) return hex + ' (zero-width)';
    if (cp >= 0xe0000 && cp <= 0xe007f) return hex + ' (tag character)';
    if (cp === 0xfeff) return hex + ' (byte order mark / zero-width no-break space)';
    if (cp < 0x20 || (cp >= 0x7f && cp <= 0x9f)) return hex + ' (control character)';
    return hex;
}

function findBad(text) {
    const found = [];
    const lines = text.split('\n');
    for (let i = 0; i < lines.length; i++) {
        for (const m of lines[i].matchAll(BAD)) {
            // A CR before the newline is just a CRLF line ending.
            if (m[0] === '\r') continue;
            found.push({ line: i + 1, col: m.index + 1, what: describe(m[0]) });
        }
    }
    return found;
}

// The detector itself, on samples built from escapes so this file stays clean.
for (const sample of ['a\u202Eb', 'a\u2067b', 'a\u200Bb', 'a\uFEFFb', 'a\u{E0041}b', 'a\u00ADb', 'a\u2009b', 'a\u0007b', 'a\u3164b', 'a\uFE01b']) {
    assert.equal(findBad(sample).length, 1, JSON.stringify(sample));
}
for (const sample of ['plain ASCII\tand tabs\r', 'Русский', 'العربية', 'Olá', '\u2500\u2500 box', '\u26A0\uFE0F emoji']) {
    assert.equal(findBad(sample).length, 0, JSON.stringify(sample));
}

// Tracked files when git is there; otherwise (CI's container has no git)
// everything under the checkout except build output.
function listFiles() {
    try {
        const out = execFileSync('git', ['ls-files', '-z'], { cwd: root, stdio: ['ignore', 'pipe', 'ignore'] });
        return out.toString('utf8').split('\0').filter(Boolean);
    } catch (e) {
        const skip = new Set(['.git', 'target', 'node_modules']);
        const files = [];
        const walk = (dir) => {
            for (const name of readdirSync(dir)) {
                if (skip.has(name)) continue;
                const path = join(dir, name);
                const st = statSync(path, { throwIfNoEntry: false });
                if (!st) continue;
                if (st.isDirectory()) walk(path);
                else if (st.isFile()) files.push(relative(root, path));
            }
        };
        walk(root);
        return files;
    }
}

const utf8 = new TextDecoder('utf-8', { fatal: true });
const problems = [];
let checked = 0;
for (const file of listFiles()) {
    let data;
    try {
        data = readFileSync(join(root, file));
    } catch (e) {
        continue;
    }
    if (data.subarray(0, 8000).includes(0)) continue; // binary
    let text;
    try {
        text = utf8.decode(data);
    } catch (e) {
        problems.push(`${file}: not valid UTF-8`);
        continue;
    }
    checked++;
    for (const p of findBad(text)) problems.push(`${file}:${p.line}:${p.col}: ${p.what}`);
}

if (problems.length) {
    console.error('Invisible or direction-changing characters (see tests/unicode-safety.mjs):');
    for (const p of problems) console.error('  ' + p);
    process.exit(1);
}
console.log(`unicode-safety.mjs: ${checked} text files clean`);
