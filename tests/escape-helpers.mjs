#!/usr/bin/env node
/*
 * Audit 2027-01 (P2): every HTML escaper in static/ must escape quotes, so a
 * value is safe in text and inside a quoted attribute alike. The old helper
 * (textContent in, innerHTML out) left " and ' alone, and values put into
 * value="..." with it could break out and run script.
 *
 * Fails on the textContent/innerHTML idiom anywhere in static/, and on any
 * function named escapeHtml, escapeAttr, esc or attr whose body does not
 * produce &quot; and &#39; (or &#x27;).
 */
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..', 'static');
const files = [];
(function walk(d) {
    for (const n of readdirSync(d)) {
        const p = join(d, n);
        if (statSync(p).isDirectory()) { if (n !== 'guac') walk(p); }
        else if (/\.(html|js)$/.test(n)) files.push(p);
    }
})(root);

const problems = [];
for (const f of files) {
    const src = readFileSync(f, 'utf8');
    if (/textContent\s*=\s*\w+;\s*return\s+\w+\.innerHTML/.test(src)) {
        problems.push(`${f}: textContent/innerHTML escaper does not escape quotes`);
    }
    const re = /function\s+(escapeHtml|escapeAttr|esc|attr)\s*\(/g;
    let m;
    while ((m = re.exec(src))) {
        const body = src.slice(m.index, m.index + 400);
        const delegates = /return\s+(esc|escapeHtml|escapeAttr)\(/.test(body.split('\n').slice(0, 2).join('\n'));
        if (!delegates && !(body.includes('&quot;') && (body.includes('&#39;') || body.includes('&#x27;')))) {
            problems.push(`${f}: ${m[1]}() does not escape both quote characters`);
        }
    }
}
if (problems.length) {
    for (const p of problems) console.error(p);
    process.exit(1);
}
console.log(`escape-helpers.mjs: ${files.length} static files, every escaper escapes quotes`);
