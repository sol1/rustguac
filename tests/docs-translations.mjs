#!/usr/bin/env node
/*
 * Compares each translated doc under static/locales/<lang>/docs/ with the
 * English one in docs/, to catch a translation that left something out.
 *
 * For each pair it reports:
 *   - out of date: the front matter `source_sha256` is not the hash of the
 *     current English file (the docs page shows these with a banner);
 *   - headings, code blocks, table rows or list items that differ in count;
 *   - code that differs once comments are set aside (comments may be
 *     translated, commands and config may not);
 *   - backticked names (`like_this`) the English has and the translation
 *     does not.
 *
 * A translation falling behind is normal, so by default this only reports
 * and always passes. `--strict <lang>...` fails if any doc of those packs is
 * missing, out of date or differs in structure, which is how a pack is
 * checked before it is stamped and shipped.
 *
 * `--stamp <lang> <slug>...` writes the current English hash into those
 * translated docs' front matter: run it after bringing them up to date.
 *
 * Usage:
 *   node tests/docs-translations.mjs [--report] [--strict <lang>...]
 *   node tests/docs-translations.mjs --stamp <lang> <slug>...
 */

import { createHash } from 'node:crypto';
import { existsSync, mkdtempSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import assert from 'node:assert/strict';

export function sha256(text) {
    return createHash('sha256').update(text).digest('hex');
}

// Front matter as the server reads it (src/i18n.rs parse_doc_front_matter):
// an optional BOM, `---`, `source_sha256: <hex>`, `---`.
export function splitFrontMatter(text) {
    const src = text.replace(/^\uFEFF/, '');
    const m = src.match(/^---[ \t]*\r?\n([\s\S]*?)\r?\n---[ \t]*(?:\r?\n|$)/);
    if (!m) return { hash: null, body: src };
    const h = m[1].match(/^\s*source_sha256\s*:\s*["']?([0-9a-fA-F]{64})["']?\s*$/m);
    return { hash: h ? h[1].toLowerCase() : null, body: src.slice(m[0].length) };
}

function stripComment(line) {
    return line.replace(/(^|\s)(#|\/\/|--|;).*$/, '').trimEnd();
}

// The shape of a markdown document: what a faithful translation keeps.
export function shape(body) {
    const s = { headings: [0, 0, 0, 0, 0, 0], code: [], tableRows: 0, listItems: 0, names: new Set() };
    let fence = null;
    let block = [];
    for (const line of body.split(/\r?\n/)) {
        const f = line.match(/^\s*(```|~~~)/);
        if (fence) {
            if (f && f[1] === fence) {
                s.code.push(block.map(stripComment).filter((l) => l.trim() !== '').join('\n'));
                fence = null;
                block = [];
            } else {
                block.push(line);
            }
            continue;
        }
        if (f) {
            fence = f[1];
            continue;
        }
        const h = line.match(/^(#{1,6})\s/);
        if (h) s.headings[h[1].length - 1]++;
        if (/^\s*\|.*\|\s*$/.test(line) && !/^\s*\|[\s:|-]+\|\s*$/.test(line)) s.tableRows++;
        if (/^\s*([-*+]|\d+[.)])\s+\S/.test(line)) s.listItems++;
        for (const n of line.matchAll(/`([^`\s]+)`/g)) s.names.add(n[1]);
    }
    return s;
}

export function compare(en, tr) {
    const a = shape(en);
    const b = shape(tr);
    const problems = [];
    const levels = a.headings.map((n, i) => (n === b.headings[i] ? null : `h${i + 1} ${n} vs ${b.headings[i]}`)).filter(Boolean);
    if (levels.length) problems.push(`headings differ: ${levels.join(', ')}`);
    if (a.code.length !== b.code.length) {
        problems.push(`code blocks: ${a.code.length} in English, ${b.code.length} translated`);
    } else {
        a.code.forEach((c, i) => {
            if (c !== b.code[i]) problems.push(`code block ${i + 1} differs (beyond comments)`);
        });
    }
    if (a.tableRows !== b.tableRows) problems.push(`table rows: ${a.tableRows} in English, ${b.tableRows} translated`);
    if (a.listItems !== b.listItems) problems.push(`list items: ${a.listItems} in English, ${b.listItems} translated`);
    const missing = [...a.names].filter((n) => !b.names.has(n));
    if (missing.length) problems.push(`names missing: ${missing.map((n) => '`' + n + '`').join(' ')}`);
    return problems;
}

// The docs the server ships, in order (build.rs DOC_FILES).
export function shippedDocs(root) {
    const src = readFileSync(join(root, 'build.rs'), 'utf8');
    const list = src.match(/const DOC_FILES[^=]*=\s*&\[([\s\S]*?)\];/);
    return list ? [...list[1].matchAll(/"([^"]+)\.md"/g)].map((m) => m[1]) : [];
}

export function checkTree(root) {
    const enDir = join(root, 'docs');
    const locDir = join(root, 'static', 'locales');
    const packs = [];
    if (!existsSync(locDir)) return packs;
    for (const lang of readdirSync(locDir).sort()) {
        const dir = join(locDir, lang, 'docs');
        if (!existsSync(dir)) continue;
        const docs = [];
        for (const file of readdirSync(dir).filter((f) => f.endsWith('.md')).sort()) {
            const enPath = join(enDir, file);
            if (!existsSync(enPath)) {
                docs.push({ slug: file.slice(0, -3), orphaned: true, outdated: false, problems: [] });
                continue;
            }
            const en = readFileSync(enPath, 'utf8');
            const { hash, body } = splitFrontMatter(readFileSync(join(dir, file), 'utf8'));
            docs.push({
                slug: file.slice(0, -3),
                orphaned: false,
                outdated: hash !== sha256(en),
                problems: compare(en, body),
            });
        }
        const have = new Set(docs.map((d) => d.slug));
        const missing = existsSync(join(root, 'build.rs')) ? shippedDocs(root).filter((slug) => !have.has(slug)) : [];
        packs.push({ lang, docs, missing });
    }
    return packs;
}

export function stamp(root, lang, slugs) {
    let n = 0;
    for (const slug of slugs) {
        const path = join(root, 'static', 'locales', lang, 'docs', `${slug}.md`);
        const en = readFileSync(join(root, 'docs', `${slug}.md`), 'utf8');
        const { body } = splitFrontMatter(readFileSync(path, 'utf8'));
        writeFileSync(path, `---\nsource_sha256: ${sha256(en)}\n---\n\n${body.replace(/^\s*\n/, '')}`);
        n++;
    }
    return n;
}

function selfTest() {
    const en = '# Title\n\nUse `foo_bar`.\n\n## Part\n\n- one\n- two\n\n| a | b |\n|---|---|\n| 1 | 2 |\n\n```toml\nkey = 1  # a comment\n```\n';
    const good = '# Titel\n\nNutze `foo_bar`.\n\n## Teil\n\n- eins\n- zwei\n\n| a | b |\n|---|---|\n| 1 | 2 |\n\n```toml\nkey = 1  # ein Kommentar\n```\n';
    assert.deepEqual(compare(en, good), []);
    const short = '# Titel\n\nNutze etwas.\n\n- eins\n\n```toml\nkey = 2\n```\n';
    const p = compare(en, short).join('\n');
    for (const want of ['headings differ: h2 1 vs 0', 'code block 1 differs', 'table rows: 2', 'list items: 2', 'names missing: `foo_bar`']) {
        assert.ok(p.includes(want), `expected "${want}" in:\n${p}`);
    }
    assert.deepEqual(splitFrontMatter(`\uFEFF--- \nsource_sha256: ${'A'.repeat(64)}\n---  \n# T\n`), { hash: 'a'.repeat(64), body: '# T\n' });
    assert.equal(splitFrontMatter('# T\n').hash, null);

    const base = mkdtempSync(join(tmpdir(), 'docs-tr-'));
    try {
        mkdirSync(join(base, 'docs'));
        mkdirSync(join(base, 'static', 'locales', 'de', 'docs'), { recursive: true });
        writeFileSync(join(base, 'docs', 'a.md'), en);
        writeFileSync(join(base, 'static', 'locales', 'de', 'docs', 'a.md'), good);
        let [pack] = checkTree(base);
        assert.equal(pack.docs[0].outdated, true);
        assert.equal(stamp(base, 'de', ['a']), 1);
        [pack] = checkTree(base);
        assert.deepEqual([pack.docs[0].outdated, pack.docs[0].problems], [false, []]);
        assert.ok(readFileSync(join(base, 'static', 'locales', 'de', 'docs', 'a.md'), 'utf8').endsWith(good));
    } finally {
        rmSync(base, { recursive: true, force: true });
    }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
    selfTest();
    const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
    const args = process.argv.slice(2);
    const stampAt = args.indexOf('--stamp');
    if (stampAt >= 0) {
        const [lang, ...slugs] = args.slice(stampAt + 1);
        if (!lang || slugs.length === 0) {
            console.error('usage: node tests/docs-translations.mjs --stamp <lang> <slug>...');
            process.exit(2);
        }
        console.log(`docs-translations.mjs: stamped ${stamp(root, lang, slugs)} ${lang} doc(s) as made from the current English`);
        process.exit(0);
    }
    const strictAt = args.indexOf('--strict');
    const strict = strictAt >= 0 ? args.slice(strictAt + 1).filter((a) => !a.startsWith('--')) : [];
    const report = args.includes('--report') || strict.length > 0;
    const shipped = shippedDocs(root);
    assert.ok(shipped.length > 0, 'no DOC_FILES list found in build.rs');
    let failed = false;
    const packs = checkTree(root);
    for (const lang of strict) {
        if (!packs.some((p) => p.lang === lang)) {
            console.error(`ERROR: no docs pack for ${lang}`);
            failed = true;
        }
    }
    for (const { lang, docs, missing } of packs) {
        const outdated = docs.filter((d) => d.outdated && !d.orphaned);
        const differing = docs.filter((d) => d.problems.length > 0);
        console.log(`  ${lang}: ${docs.length}/${shipped.length} doc(s), ${missing.length} missing, ${outdated.length} out of date, ${differing.length} differ in structure from English`);
        const isStrict = strict.includes(lang);
        if (report) {
            for (const slug of missing) console.log(`    ${slug}: missing`);
            for (const d of docs) {
                if (d.orphaned) console.log(`    ${d.slug}: no English doc of that name`);
                if (d.outdated && !d.orphaned) console.log(`    ${d.slug}: out of date`);
                for (const p of d.problems) console.log(`    ${d.slug}: ${p}`);
            }
        }
        if (isStrict && (missing.length || outdated.length || differing.length || docs.some((d) => d.orphaned))) failed = true;
    }
    if (failed) {
        console.error('docs-translations.mjs: strict check failed');
        process.exit(1);
    }
    console.log(`docs-translations.mjs: passed (${shipped.length} shipped English docs)`);
}
