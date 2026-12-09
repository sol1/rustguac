// A folder's count pill counts the entries in its subfolders too, so a folder
// that only holds folders does not read as empty.
import { test, expect } from '@playwright/test';
import { installApi, settle, folder, entry } from '../lib/api.mjs';

const pill = (page, name) =>
    page.locator('#folder-list li[data-path="' + name + '"] > .folder-row .folder-count');

// dc holds no entries of its own: two in dc/windows, one in dc/windows/legacy,
// one in dc/network. noc holds two of its own.
const tree = {
    'dc': [],
    'dc/windows': [entry('win01', 'rdp'), entry('win02', 'rdp')],
    'dc/windows/legacy': [entry('nt4', 'rdp')],
    'dc/network': [entry('sw01', 'ssh')],
    'noc': [entry('mon01', 'ssh'), entry('mon02', 'ssh')],
};

function options() {
    return {
        folders: [
            folder('dc', { has_children: true, entries: [] }),
            folder('noc', { entries: tree.noc }),
        ],
        routes: {
            'GET /api/addressbook/search-index': {
                entries: Object.entries(tree).flatMap(([path, entries]) =>
                    entries.map(e => ({ scope: 'shared', folder_path: path, folder_display_name: '', entry: e }))),
            },
            'GET /api/addressbook/folders/shared/dc/subfolders': [
                { name: 'network', scope: 'shared', path: 'dc/network', description: '', has_children: false },
                { name: 'windows', scope: 'shared', path: 'dc/windows', description: '', has_children: true },
            ],
            'GET /api/addressbook/folders/shared/dc%2Fwindows/subfolders': [
                { name: 'legacy', scope: 'shared', path: 'dc/windows/legacy', description: '', has_children: false },
            ],
        },
    };
}

test('a folder of folders counts the entries beneath it', async ({ page }) => {
    await installApi(page, options());
    await page.goto('/connections.html');
    await settle(page);
    await expect(pill(page, 'dc')).toHaveText('4');
    await expect(pill(page, 'dc')).toHaveAttribute('title', '4 entries: 0 here, 4 in subfolders');
    await expect(pill(page, 'noc')).toHaveText('2');
    await expect(pill(page, 'noc')).toHaveAttribute('title', '2 entries');
});

test('subfolders count their own subtree once expanded', async ({ page }) => {
    await installApi(page, options());
    await page.goto('/connections.html');
    await settle(page);
    await page.locator('#folder-list li[data-path="dc"] > .folder-row .tree-chevron').click();
    await expect(pill(page, 'dc/windows')).toHaveText('3');
    await expect(pill(page, 'dc/network')).toHaveText('1');
    await page.locator('#folder-list li[data-path="dc/windows"] > .folder-row .tree-chevron').click();
    await expect(pill(page, 'dc/windows/legacy')).toHaveText('1');
});
