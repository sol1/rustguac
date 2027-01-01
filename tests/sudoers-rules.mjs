// Sudoers rules rustguac ships or documents must be exact commands.
//
// A `*` (or `?`, `[`) in a sudoers rule's arguments also matches spaces, so
// the caller can add arguments: `chown *:* /mnt/x` lets the rustguac user
// chown /etc/shadow too, which makes it root (audit 2027-01, P22). Mount
// rules must carry nosuid and nodev. Scans every shipped script, packaging
// hook and doc (translations included) for NOPASSWD lines.
//
//   node tests/sudoers-rules.mjs
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';

const files = execFileSync('git', ['ls-files'], { encoding: 'utf8' })
    .split('\n')
    .filter((f) => f && !f.startsWith('tests/') && !f.includes('node_modules'));
const problems = [];
let rules = 0;
for (const f of files) {
    let text;
    try {
        text = readFileSync(f, 'utf8');
    } catch {
        continue;
    }
    if (!text.includes('NOPASSWD:')) continue;
    text.split('\n').forEach((line, i) => {
        const at = line.indexOf('NOPASSWD:');
        if (at < 0) return;
        rules++;
        const command = line.slice(at + 'NOPASSWD:'.length);
        const where = `${f}:${i + 1}`;
        if (/[*?[]/.test(command)) problems.push(`${where}: wildcard in a sudoers rule: ${line.trim()}`);
        if (/\bmount\b/.test(command) && !/\bumount\b/.test(command)
            && !(/nosuid/.test(command) && /nodev/.test(command))) {
            problems.push(`${where}: mount rule without nosuid,nodev: ${line.trim()}`);
        }
        if (/^\s*ALL\s*$/.test(command)) problems.push(`${where}: unrestricted sudo: ${line.trim()}`);
    });
}
if (problems.length) {
    console.error(problems.join('\n'));
    console.error(`sudoers-rules.mjs: ${problems.length} problem(s)`);
    process.exit(1);
}
console.log(`sudoers-rules.mjs: ${rules} sudoers rule(s), all exact`);
