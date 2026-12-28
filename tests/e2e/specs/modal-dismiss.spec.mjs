// Form modals keep unsaved edits when the user clicks outside on the
// backdrop, while Escape and explicit Save/Cancel buttons still close them.
// Read-only modals (share links, onboarding) still close on Escape and clean
// backdrop clicks.
import { test, expect } from '@playwright/test';
import { installApi, settle, entry, folder } from '../lib/api.mjs';

const folders = [
    folder('devops', { allowed_groups: ['devops'] }),
    folder('software', { allowed_groups: ['software'], entries: [entry('git01', 'ssh')] }),
];

const activeSession = {
    session_id: '11111111-1111-4111-8111-111111111111',
    session_type: 'ssh',
    status: 'active',
    hostname: 'web01',
    username: 'root',
    entry_display_name: 'web01',
    active_connections: 1,
    created_by: 'tester@example.com',
    thumbnail_url: '',
    client_url: '/client/11111111-1111-4111-8111-111111111111',
    share_url: '/share/11111111-1111-4111-8111-111111111111',
    share_url_readonly: '/share/11111111-1111-4111-8111-111111111111?ro=1',
};

async function openConnections(page) {
    await installApi(page, {
        role: 'admin',
        folders,
        sessions: [activeSession],
        routes: {
            'GET /api/addressbook/folder-paths': {
                folders: [{ scope: 'shared', path: 'devops' }, { scope: 'shared', path: 'software' }],
                unavailable: [],
            },
            'GET /api/credential-variables': {
                variables: { acme_username: { entry_count: 1 } },
                domains: { acme: [{ name: 'acme_username', entry_count: 1 }] },
            },
            'GET /api/me/credentials': { credentials: {} },
        },
    });
    await page.goto('/connections.html');
    await settle(page);
    await page.locator('.folder-row').filter({ hasText: /software/ }).first().click();
}

test('form modals ignore backdrop clicks but close on Escape and Cancel', async ({ page }) => {
    await openConnections(page);

    // 1. Folder modal
    await page.locator('#btn-new-folder').click();
    const folderModal = page.locator('#folder-modal');
    await expect(folderModal).toHaveClass(/active/);
    await page.locator('#fm-name').fill('draft-folder');
    await page.mouse.click(5, 5);
    await expect(folderModal).toHaveClass(/active/);
    await expect(page.locator('#fm-name')).toHaveValue('draft-folder');
    await page.keyboard.press('Escape');
    await expect(folderModal).not.toHaveClass(/active/);

    // 2. Entry modal
    await page.locator('#btn-new-entry').click();
    const entryModal = page.locator('#entry-modal');
    await expect(entryModal).toHaveClass(/active/);
    await page.locator('#em-name').fill('draft-entry');
    await page.mouse.click(5, 5);
    await expect(entryModal).toHaveClass(/active/);
    await expect(page.locator('#em-name')).toHaveValue('draft-entry');
    await page.keyboard.press('Escape');
    await expect(entryModal).not.toHaveClass(/active/);

    // 3. Move folder modal
    await page.locator('#btn-move-folder').click();
    const fmoveModal = page.locator('#fmove-modal');
    await expect(fmoveModal).toHaveClass(/active/);
    await page.locator('#fmove-name').fill('software-draft');
    await page.mouse.click(5, 5);
    await expect(fmoveModal).toHaveClass(/active/);
    await expect(page.locator('#fmove-name')).toHaveValue('software-draft');
    await page.keyboard.press('Escape');
    await expect(fmoveModal).not.toHaveClass(/active/);

    // 4. Bulk modal
    await page.locator('.entries-table tbody tr .sel-entry').first().check();
    await page.locator('#bulk-move').click();
    const bulkModal = page.locator('#bulk-modal');
    await expect(bulkModal).toHaveClass(/active/);
    await page.locator('#bulk-folder-filter').fill('dev');
    await page.mouse.click(5, 5);
    await expect(bulkModal).toHaveClass(/active/);
    await expect(page.locator('#bulk-folder-filter')).toHaveValue('dev');
    await page.keyboard.press('Escape');
    await expect(bulkModal).not.toHaveClass(/active/);

    // 5. My Credentials modal
    await page.locator('#my-creds-nav').click();
    const credsModal = page.locator('#my-creds-modal');
    await expect(credsModal).toHaveClass(/active/);
    const credInput = page.locator('.my-cred-input[data-var="acme_username"]');
    await credInput.fill('alice');
    await page.mouse.click(5, 5);
    await expect(credsModal).toHaveClass(/active/);
    await expect(credInput).toHaveValue('alice');
    await page.keyboard.press('Escape');
    await expect(credsModal).not.toHaveClass(/active/);
});

test('share modal still closes on Escape and clean backdrop clicks, not drag-out clicks', async ({ page }) => {
    await openConnections(page);

    await page.locator('#btn-active-sessions').click();
    const shareModal = page.locator('#share-modal');
    await page.locator('#active-sessions-panel [data-share-url]').first().click();
    await expect(shareModal).toHaveClass(/active/);

    // Escape closes it.
    await page.keyboard.press('Escape');
    await expect(shareModal).not.toHaveClass(/active/);

    // Dragging from inside the modal out onto the backdrop keeps it open.
    await page.locator('#active-sessions-panel [data-share-url]').first().click();
    await expect(shareModal).toHaveClass(/active/);
    const box = await shareModal.locator('.modal').boundingBox();
    await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2);
    await page.mouse.down();
    await page.mouse.move(5, 5);
    await page.mouse.up();
    await expect(shareModal).toHaveClass(/active/);

    // A clean click directly on the backdrop closes it.
    await page.mouse.click(5, 5);
    await expect(shareModal).not.toHaveClass(/active/);
});
