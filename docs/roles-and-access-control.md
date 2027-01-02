# Roles and Access Control

## Roles and permissions

Every check on the server asks for a **permission**, and a role is a named set of permissions. There are four built-in roles, each granting everything the one below it does:

| Role | Adds | Description |
|------|------|-------------|
| **viewer** | `docs.view` | Read the docs. Can sign in, but can't open Connections. |
| **operator** | `connections.connect`, `credentials.self` | Open Connections and connect to entries in folders they can access, and save their own credential variables. |
| **poweruser** | `connections.adhoc`, `recordings.view`, `reports.view`, `tokens.self` | Ad-hoc connections (**Connect to a host**), recordings of their own sessions, reports, and their own API tokens. |
| **admin** | every permission | Everything, including any permission added in a later release. |

The permissions and what they allow:

| Permission | Allows |
|---|---|
| `connections.connect` | See folders and entries in Connections, connect to them, and list and end your own sessions and VDI containers |
| `credentials.self` | Save your own credential variables |
| `connections.adhoc` | Ad-hoc sessions to any host, ad-hoc `/api/connect` links, and the SSH host-key probe they use |
| `recordings.view` | List and play recordings of your own sessions (everyone's with `sessions.view_all` too), and list typescripts |
| `reports.view` | Reports |
| `tokens.self` | Create and revoke your own API tokens |
| `connections.edit` | Create, edit, move, copy and delete entries and folders, and folder default credentials. Sees and connects to every folder |
| `folders.manage_access` | Change who can open a folder (anyone with this can give themselves any folder) |
| `connections.unrestricted` | Ad-hoc and link sessions skip the [ad-hoc policy](api.md#post-apisessions) |
| `sessions.view_all` | See, thumbnail and end anyone's session. With `recordings.view`, also list and play anyone's recordings |
| `sessions.shadow` | Shadow someone else's session, and see its share links |
| `recordings.delete` | Delete recordings |
| `admin.users` | Manage users and the API tokens issued to them. Making a token for someone lets you act as them (see below), so give it only to people you'd trust to sign in as any user who holds no more than they do |
| `admin.roles` | Set users' roles, and view group-to-role mappings (changing them needs every permission) |
| `admin.audit` | Audit logs |
| `admin.system` | Detailed system status |
| `docs.view` | Documentation |

`GET /api/me` returns the caller's `roles` and `permissions`.

### Custom roles

Admins can build their own roles from these permissions: **Admin > Roles**, the API, or the CLI. A custom role can be assigned to users, mapped from OIDC groups, and used to cap API tokens, just like a built-in. The Roles section offers two starting points, both editable before saving:

| Template | Permissions | For |
|---|---|---|
| Connection editor | `connections.connect`, `connections.edit`, `credentials.self`, `docs.view` | Managing connections site wide, without folder access settings, reports, recordings or admin. See the note below on what an editor can reach |
| Connect only | `connections.connect` | Contractors who only see the folders they're given and connect. Entries they use need stored or prompted credentials, since they can't save their own. |

`connections.edit` is a sensitive permission: an editor can't read stored passwords and keys, but decides where entries connect. Folder default credentials are lent to any entry in the folder without credentials of its own, including one an editor creates, and an entry that uses [credential variables](credential-variables.md) sends each connecting user's values to the host it names. An editor who points an entry at a host they run receives those. Stored entry secrets are not carried to a new target: an update by anyone but a full admin that changes where an entry connects drops the secrets it leaves out (see [`PUT .../entries/:entry`](api.md#put-apiaddressbookfoldersscopefolderentriesentry-admin)). Network allowlists still apply to entry targets, and rustguac's own address is refused everywhere. Give `connections.edit` only to people you would trust with the credentials the folders use.

Rules that keep this safe:

- **Nobody can grant what they don't hold.** A role, a role assignment, a group mapping or a token cap is refused if it would grant a permission the person making the change doesn't have.
- **Nobody changes their own role**, or edits or deletes a role they're using.
- **Nobody disables, enables, deletes, force-logs-out or changes the role of a user who holds more than they do**, or creates, lists or revokes that user's API tokens. For a role change, the user's own role counts too, even while a group mapping replaces it: it applies again when the mapping stops applying.
- **A VDI entry's image and environment are a full admin's.** The image is what runs in the desktop, and `container_env` goes into a container whose entrypoint runs as root (`BASH_ENV` alone runs a command there), with each user's home directory mounted. So setting or changing an entry's `container_image` or `container_env` (creating or updating it, on the host or on any VDI protocol) needs every permission; anyone else, a connection editor included, gets `403` and nothing is written. Saving an entry again with both unchanged, or removing them, works for any editor. With `PUT ...?move=true`, a body that sets either at all needs a full admin, as the stored entry is only found by the move.
- **Group mappings are site policy: only a full admin changes them.** Creating, changing or deleting a group-to-role mapping needs every permission (an admin user, or an admin API key without a role). A mapping replaces the own role of everyone in its group, including people who join it later and users whose groups aren't recorded yet (someone added before their first login), so who it affects can't be known when it is made. Anyone with `admin.roles` can still view mappings: the Admin page shows them read-only to anyone else, and a role a mapping uses has to be moved and deleted by a full admin.
- **Nobody changes a custom role in a way that changes the permissions of a user who holds more than they do, or would then hold more.** A role edit reaches everyone holding it, so changing or deleting a custom role (including moving its holders to another role) is refused when any user it affects holds, or would end up holding, a permission the person making the change lacks. A user holds a role directly or through a group mapping (as of their last login), and the owner of an API token capped at a role counts as holding it. Changing or deleting a custom role is also refused when it currently grants a permission the person lacks. The refusal says how many users are affected, and names them only to someone who may manage users (`admin.users`). Admins, who hold every permission, are not limited by this.
- **A token made for someone else works only while its maker holds every permission that user holds.** A token acts as its owner: their credentials, sessions and folder access go with it, which a cap on its permissions doesn't limit. So whoever makes it must hold everything the owner holds, checked when the token is made and again each time it is used. If the owner later gains a permission the maker doesn't hold (a new role, or an OIDC group mapped to one), or the maker is disabled or deleted (for an admin API key: disabled, expired or deleted), the token stops working. A maker deleted and created again with the same email is a new account and doesn't count. Admin's user token list shows who made each token in **Made by**, and marks one that stopped working this way as **refused** (`minted_by` and `maker_ok` in `GET /api/admin/user-tokens`).
- **`admin.users` can act as anyone who holds no more than its holder.** A token made for a user carries their identity: their stored credentials, their sessions and the folders open to their email or groups, even ones the maker can't see. That is what tokens for other users are for (automation and service accounts acting as a given user), so treat `admin.users` as the power to sign in as any of those users. The token audit log records who made each token and for whom.
- **A token's cap follows its role.** Editing a custom role used as a token's `max_role`, or deleting it and moving its tokens to another role, changes what those tokens can do straight away.
- **Removing someone at the identity provider doesn't reach rustguac by itself.** Their group memberships are read when they sign in, so their API tokens keep the groups from their last sign-in. When someone leaves, disable or delete them in rustguac, which stops their sign-ins and tokens at once.
- **A token can't create another token**, for its owner or for anyone else. Tokens are created from a sign-in (or, for other users, with an admin API key); a request made with a user API token to `POST /api/me/tokens` or `POST /api/admin/user-tokens` is refused, so a leaked token can't leave tokens behind when it is revoked.
- **The last way to manage roles is kept.** A change that would leave no enabled admin API key with `admin.roles` (a key without a role has it) and no enabled user holding `admin.roles` is refused.
- **Built-in roles can't be changed**, and their names (in any case) can't be used for custom roles.
- **A role in use can't simply be deleted.** Its users, group mappings, token caps and admin API keys have to move to another role first (the Admin page offers this; the CLI has `--reassign-to`). The role set as `[oidc] default_role` can't be deleted.
- **New permissions are off for custom roles.** A permission added in a later release isn't granted to any custom role until an admin adds it. `admin` gets every permission automatically.

Role names are lowercase letters, digits, `-` and `_`, and can't be changed after creation; the display name can.

### Seeing what someone can do

**Admin > Users > access** shows a user's own role, which group mappings apply to them (with their groups as of their last login), the roles in effect, and which role grants each permission. The same is available as `GET /api/users/{email}/access` and `rustguac show-user --email ...`.


## Authentication paths

rustguac supports three authentication methods, tried in order: admin API key, user API token, OIDC session cookie.

### API key admins

An API key holds every permission unless it's given a role with `--role`, in which case it holds only that role's permissions (a built-in or custom role). Keys created before 1.14.3 have no role and keep full admin access. API keys are intended for automation, CI/CD, and system administration.

```bash
# Create an API key admin
rustguac add-admin --name automation

# A key for a reporting script that can only read reports
rustguac add-role --name report-reader --perm reports.view
rustguac add-admin --name reports --role report-reader

# With IP restrictions and expiry
rustguac add-admin --name ci-bot \
  --allowed-ips "10.0.0.0/8,192.168.1.0/24" \
  --expires "2026-12-31T00:00:00Z"
```

`--if-none` creates the admin only when no admin account exists yet, and otherwise exits successfully without creating anything. It is meant for first-run provisioning, such as a container entrypoint, and works wherever `db_path` points:

```bash
rustguac add-admin --name docker-admin --if-none
```

`--key-file` uses a key you already have instead of generating one, so a backend and rustguac can share a key from a secret store, such as a mounted Docker or Kubernetes secret. The key needs at least 32 visible ASCII characters without spaces, and is not printed. Use a random one:

```bash
openssl rand -hex 32 > rustguac-api-key
rustguac add-admin --name backend --role poweruser --key-file rustguac-api-key
```

### User API tokens

User API tokens authenticate as the OIDC user who owns the token, with an effective role capped by the token's `max_role`. Tokens use the same `Authorization: Bearer <token>` header as admin API keys — rustguac tries admin keys first, then user tokens. See [User API tokens](#user-api-tokens) below for details.

### OIDC users

OIDC users are assigned a role through three mechanisms (in order of precedence):

1. **Group-to-role mappings**: matching groups grant the union of all mapped roles' permissions, replacing the user's direct role for as long as they match. Group membership is recorded on login; current mappings are evaluated on each request. A mapped role is never stored as the user's own role, so it ends when the mapping stops matching.
2. **Manual role assignment**: admins can set a user's own role via CLI, API, or the Admin page. It applies whenever no mapping matches, and logins don't change it (unless `sync_role_on_login` is on, below).
3. **Default role**: new users get the `default_role` from OIDC config on first login as their own role (default: `operator`).

#### SSO-managed roles

Group mappings always grant the union of every matching role's permissions,
replacing the user's own direct role. With no matching mappings, the direct role
applies. By default, an unmatched user keeps that role and `default_role` is applied
only when creating an account.

To reset unmatched users' direct roles to the configured default on login:

```toml
[oidc]
# Other provider settings omitted.
default_role = "operator"
sync_role_on_login = true
```

Synchronization adds only that reset when no group mapping matches, including for
existing users with manually assigned roles. Matching groups continue to grant
all their mapped roles regardless of the sync setting. For example, a user mapped
to both a support role and an auditing role receives both sets of permissions.
The direct role, including `default_role`, is not a minimum or an additional grant
while any mapping matches. This also applies to pre-provisioned users with
`auto_create_users = false`; disabled accounts and identity checks still prevent login.

Synchronization requires the configured groups claim to be present in the validated
ID token. A missing or unusable claim preserves the stored role and logs a warning;
an explicit empty array synchronizes to the default. Check the provider's claim
mapping and group-overage settings if that warning appears.

For example, mapping `remote-admins` to `admin` promotes members on login. Removing
that membership returns them to `operator` at the next login if no other mapping
matches. Changing the default also updates unmatched existing users on their next
login. If resetting a user's own role would remove the last user's `admin.roles`
access and no usable admin API key remains, rustguac retains that user's own role
and logs a warning. Custom roles with `admin.roles` count as role administrators
too. This safeguard covers only the reset of the own role: a role that comes from
a group mapping ends when the user leaves the group, whatever the setting, so keep
an admin API key or a directly assigned admin for recovery. The same goes for
renaming the group or the groups claim at the identity provider: if every holder
of `admin.roles` gets it through a mapping, nobody keeps it.

Without synchronization, the same user returns at their next login to their own
role: `default_role` for an account created on login, or whatever an admin set.

`default_role` must name an existing built-in or custom role. An unknown name
prevents server startup, including when `sync_role_on_login` is false.

Role lookup or persistence errors reject the login instead of issuing a session
with stale privileges. Synchronization runs on a fresh OIDC login, not on every
request or token refresh. It does not poll the identity provider or terminate
existing remote desktop sessions; membership changes are not immediate revocation.
Local API-key admins are unaffected.

#### Only users you have added

With `auto_create_users = false` in `[oidc]`, rustguac does not create accounts on login: a user must be added first with `rustguac add-user --email <email> --role <role>`, `POST /api/users`, or **Add User** on the Admin page. Anyone else who authenticates with the identity provider is sent back to the login page with "You do not have an account here". By default the role the admin chose is kept, but group-to-role mappings still apply. With role synchronization enabled, unmatched pre-provisioned users also receive `default_role`, subject to the last-administrator safeguard.

```bash
rustguac add-user --email jsmith@example.com --role operator --name "J Smith"
```

Emails are matched ignoring case, so it does not matter whether the provider sends `JSmith@Example.com` or `jsmith@example.com`, and two users cannot differ only in case. The comparison also ignores Unicode lookalikes: emails are compared after NFKC normalisation and full Unicode lower-casing, so `ZOË@example.com` and `zoë@example.com`, or an email spelled with the Kelvin sign (U+212A) in place of `k`, are one identity, and surrounding spaces are ignored. The same comparison decides VDI desktops, folder `allowed_users`, session ownership and favourites.

A user's first login binds them to the provider account (OIDC subject) that made it. That first login must carry the user's email exactly or in another ASCII case: a lookalike (different only in Unicode case or lookalike characters) does not log in as a user nobody has logged in as yet, so it cannot claim a pre-provisioned account. The person sees "This sign-in does not match the account used here before" and the log names the email. If it really is that person, the user was added with a different spelling: delete them and, as a full admin, add them again with `--reuse-deleted-identity` (or `reuse_deleted_identity` in the API), spelled as the provider sends it. Once a user is bound, logins carrying their subject are theirs whatever the spelling.

Users created before 1.17.4 that are now the same identity (only possible for emails differing in non-ASCII case or lookalike characters) are logged as a warning at startup; delete or disable the one that should not exist.

#### How a login is matched to a user

Users are found by email, but an email on its own is not proof of who someone is: some identity providers let people set or change their own address. So the first time a user logs in, rustguac records their provider account's **subject** (the OIDC `sub` claim, a permanent ID the provider never reuses), and from then on that user can only be signed in as by that same provider account. A login with the same email but a different subject is refused with "This sign-in does not match the account used here before", and logged as a warning. This applies whether or not `auto_create_users` is on.

A user an admin added who has not logged in yet has no subject, so their first login records it.

rustguac also refuses a login when the provider explicitly marks the email as unverified (`email_verified: false`), with "Your identity provider says your email address is not verified" on the login page and a warning in the log. Providers that do not send the claim are trusted as before.

Some providers send `false` for everyone. authentik's default `email` mapping does, so every login is refused until the mapping is changed; the [Authentik setup guide](integrations.md#authentik-setup-guide) has a mapping that marks it verified. Where the provider can't be changed, `allow_unverified_email = true` under `[oidc]` accepts these logins. Only do that if users can't set their own email at the provider: a user an admin added who has never logged in has no subject yet, so whoever the provider gives that email first gets the account. rustguac logs a warning at startup while it is on.

#### Moving to a different identity provider

Every user's subject changes when you switch providers (for example from JumpCloud to Entra ID), so after the switch everyone would be refused. Clear each user's recorded subject and their next login records the new one:

```bash
rustguac reset-oidc-subject --email jsmith@example.com
```

Their role, group mappings, tokens and credentials are kept. This is CLI-only on purpose: it needs shell access to the rustguac host, and each use is written to the CLI audit log. The same command fixes a single user whose provider account was deleted and recreated.

#### Deleting users

Deleting a user (Admin page, `DELETE /api/users/:email` or `rustguac delete-user`) records their email as deleted. Their VDI home directory and credential variables stay where they are for an admin to deal with, and some folders may still name the email in `allowed_users`, so the email is not simply handed to whoever is created with it next:

- Creating a user with that email (or a lookalike of it, see above) is refused, from the Admin page, the API and `rustguac add-user`.
- An OIDC login with that email does not create an account, even with `auto_create_users = true`; the person sees "You do not have an account here", and the log says the email was deleted. This covers an organisation giving a former employee's address to someone else.
- `POST /api/sessions` with that email as `owner` is refused (`403`), as the session would open the deleted user's VDI desktop and home directory.
- A full admin can create the user again on purpose: `rustguac add-user ... --reuse-deleted-identity`, or `"reuse_deleted_identity": true` in `POST /api/users`. The new user is a new identity: a new VDI account name (so a new, empty home directory; the old one stays under its old name and is never given out again), no credential variables (they are stored under a new key; the old ones stay in Vault for manual cleanup), none of the deleted user's recordings (each recording's `.meta` names its owner's identity, and recordings from before 1.17.4, which name only the email, are not shown to a user created this way), and the deleted user's VDI containers are removed. Folder and entry `allowed_users` lists are site configuration and are not changed: a folder that named the email admits the new user too, so review them. The reuse is written to the audit log.

On upgrade to 1.17.4, users deleted earlier are recorded as deleted when the audit log has their deletion: the admin audit log (deletions from the Admin page or the API, logged since 1.14.0) or the CLI audit log (`rustguac delete-user`, logged since 1.10.0), both kept for 90 days. An email that only has a VDI account or sessions, such as someone a backend opens sessions for with `owner` who never signed in, is not recorded as deleted. A deletion the logs no longer have is not recorded either: before creating a user whose email may have belonged to someone deleted long ago, check for a VDI home directory and credential variables under that email and move them out of the way first.

If you may want someone back, disable them rather than deleting them: a disabled user keeps their email, nobody else can take it, and enabling them again restores everything.

## Endpoint access control

### Session management

| Endpoint | Required role | Notes |
|----------|--------------|-------|
| `POST /api/sessions` | poweruser | Create ad-hoc sessions. Non-admins get the [ad-hoc policy](security.md#ad-hoc-sessions-from-non-admins) |
| `GET /api/sessions` | operator | List all sessions |
| `GET /api/sessions/:id` | operator | View session details |
| `DELETE /api/sessions/:id` | operator | Non-admins can only delete their own sessions |

### Connections

| Endpoint | Required role | Notes |
|----------|--------------|-------|
| `GET /api/addressbook/folders` | operator | Filtered by OIDC group membership |
| `GET /api/addressbook/folders/:scope/:folder/entries` | operator | Requires folder group access |
| `POST .../entries/:entry/connect` | operator | Creates session from connections entry |
| `POST /api/addressbook/adhoc/connect` | poweruser | Ad-hoc connection described as an entry (Connect to a host); the caller's own credential variables only, no folder defaults. Works without Vault |
| `POST /api/addressbook/folders` | admin | Create folders. `409` if the folder exists; an existing folder is changed with `PUT` |
| `PUT /api/addressbook/folders/:scope/:folder` | admin | Update folder config |
| `DELETE /api/addressbook/folders/:scope/:folder` | admin | Delete folders |
| `POST /api/addressbook/folders/:scope/:folder/move` | admin | Move or rename a folder with everything under it. Needs `folders.manage_access` too |
| `POST .../entries` | admin | Create entries. Setting `allowed_groups` / `allowed_users` needs `folders.manage_access`; a VDI `container_image` / `container_env` needs a full admin |
| `PUT .../entries/:entry` | admin | Update entries. Changing `allowed_groups` / `allowed_users` needs `folders.manage_access`; setting or changing a VDI `container_image` / `container_env` needs a full admin |
| `DELETE .../entries/:entry` | admin | Delete entries |
| `POST .../entries/:entry/move`, `.../copy`, `POST /api/addressbook/bulk`, `PUT .../entries/:entry?move=true` | admin | Move or copy entries with their credentials. Taking stored credentials to a folder with a wider audience, or to another scope, needs `folders.manage_access` (see [Inheritance](#inheritance)) |

### Recordings

| Endpoint | Required role | Notes |
|----------|--------------|-------|
| `GET /api/recordings` | `recordings.view` | Lists the recordings of the caller's own sessions; everyone's with `sessions.view_all` |
| `GET /api/recordings/:name`, `.../mp4` | `recordings.view` | Download or convert one the caller may list; any other is `404` |
| `DELETE /api/recordings/:name` | `recordings.delete` | Delete recording |

A recording belongs to the user who opened its session, as its sidecar `.meta` file records. Before 1.17.4, `recordings.view` listed and played every recording, including sessions in folders the viewer cannot open. A custom role meant to review everyone's recordings (an auditor, say) now needs `sessions.view_all` as well; recordings with no `.meta` file, or none naming a user, are shown only with `sessions.view_all`. [Reports](reports.md) still list every session, with a link to its recording that plays only for those who may see it.

### User management

| Endpoint | Required role |
|----------|--------------|
| `GET /api/users` | admin |
| `POST /api/users` | admin |
| `PUT /api/users/:email/role` | admin |
| `DELETE /api/users/:email` | admin |
| `POST /api/users/:email/disable` | admin |
| `POST /api/users/:email/enable` | admin |
| `DELETE /api/users/:email/sessions` | admin |

### Group-to-role mappings

| Endpoint | Required role |
|----------|--------------|
| `GET /api/admin/group-mappings` | `admin.roles` |
| `POST /api/admin/group-mappings` | every permission (full admin) |
| `PUT /api/admin/group-mappings/:id` | every permission (full admin) |
| `DELETE /api/admin/group-mappings/:id` | every permission (full admin) |

### User API tokens (self-service)

| Endpoint | Required role | Notes |
|----------|--------------|-------|
| `POST /api/me/tokens` | poweruser | Create a personal API token |
| `GET /api/me/tokens` | operator | List own tokens (metadata only) |
| `DELETE /api/me/tokens/:id` | poweruser | Revoke own token |

Operators can view their tokens (created by an admin on their behalf) but cannot create or revoke them.

### User API tokens (admin)

| Endpoint | Required role | Notes |
|----------|--------------|-------|
| `POST /api/admin/user-tokens` | admin | Create token for any user |
| `GET /api/admin/user-tokens` | admin | List all user tokens |
| `DELETE /api/admin/user-tokens/:id` | admin | Revoke any user token |
| `GET /api/admin/token-audit` | admin | View token audit log |

### Public endpoints

| Endpoint | Auth required | Notes |
|----------|--------------|-------|
| `GET /api/health` | None | Always returns 200 |
| `GET /api/auth/status` | None | Returns OIDC enabled status |
| `GET /api/me` | Any authenticated | Returns current user info |
| `GET /api/docs` | `docs.view` | The documentation shown on the Docs page. Needed no login before 1.14 |

## Folder access control

Each Connections folder decides who can see it, in its `.config` entry in Vault:

- `allowed_groups`: OIDC groups that can see the folder.
- `allowed_users`: individual users who can see the folder, by login email (compared without regard to case). A user does not need to have logged in before being listed: access is checked from their identity when they use rustguac.

A user can see a folder if any of their groups is in `allowed_groups` **or** their email is in `allowed_users`.

- **Admins**, and anyone with `connections.edit`, bypass these checks and see all folders.
- **Everyone else** sees only folders that grant them access.
- If both lists are empty, the folder is visible only to admins and connection editors.
- Changing `allowed_groups`, `allowed_users` or `inherit_from_parent` needs `folders.manage_access`. Without it, a new top-level folder starts with both lists empty and a new subfolder inherits its parent's access.
- Folders the user cannot access are **hidden** from the tree, not shown-then-denied. This applies at every level, including subfolders.
- A folder the user cannot access is still shown if it leads to a subfolder they can, so a deeper grant is never orphaned out of the tree. Its own entries stay hidden; the user opens the subfolder. For example, a folder `users/jsmith` shared with `jsmith@example.com` shows `users` in jsmith's tree even if `users` itself is admin-only.
- The list of allowed users is only shown to admins. A user who can open a folder does not see who else can.

Because folder settings live in Vault, they apply on every rustguac instance sharing that Vault.

### Inheritance

A subfolder created with `inherit_from_parent: true` (the default for new subfolders) grants access to anyone who can access its parent. A subfolder with `inherit_from_parent: false` is gated solely by its own `allowed_groups` and `allowed_users`, independent of the parent.

Moving a folder (**move folder** in Connections, or [`POST .../move`](api.md#post-apiaddressbookfoldersscopefoldermove-admin)) keeps its own rules, but a folder that inherits takes its new parent's audience, so it needs `folders.manage_access` and shows who can open the folder before and after the move.

Moving or copying an entry that stores credentials (a password, key, gateway, container or Proxmox secret, or a jump host's password or key) follows the same idea: without `folders.manage_access` it may only go to a folder in the same scope whose audience is no wider than its current folder's, meaning every group and user the target folder admits (through inheritance too) is also admitted by the source. Anything else is refused with `403` and nothing is written. This covers Move, Clone, bulk move and copy, and `PUT ...?move=true`. Entries without stored credentials, and `$variable` references (which are each connecting user's own), move freely. Creating a folder never changes an existing one (`409`).

The same rules bound [folder default credentials](credential-variables.md#folder-default-credentials): defaults set on a parent flow only into a subfolder that inherits and grants no groups or users of its own. Isolating a folder, or sharing it with anyone the parent doesn't include, keeps the parent's secrets out of it.

### Examples

A folder with `allowed_groups: ["engineering", "devops"]`:
- A user with OIDC groups `["engineering", "marketing"]` **can** access it (engineering matches)
- A user with OIDC groups `["marketing", "sales"]` **cannot** access it (no match)
- An admin **can** always access it regardless of groups

A folder per user, for example a personal VM:
```json
{ "allowed_groups": [], "allowed_users": ["jsmith@example.com"] }
```
Only jsmith (and admins) can see it. Create it with `POST /api/addressbook/folders`, add the VM as an entry, and jsmith finds it in Connections on their first login.

## Entry and protocol access

Within a folder, an entry can narrow who sees and uses it, and each of its [protocols](api.md#multi-protocol-entries) can too, with the same `allowed_groups` / `allowed_users` lists as a folder `.config`, matched the same way. The folder stays the boundary: these rules only narrow it, never let anyone in who cannot open the folder. Admins, and anyone with `connections.edit`, bypass them, as they bypass folder access.

- A protocol with a rule of its own (either list set, even empty) uses it. An empty rule opens that protocol to everyone who can open the folder.
- A protocol without one follows the host's rule.
- With no rule on the host either, everyone who can open the folder may use it, as before.

Note that an empty rule here means the opposite of an empty folder `.config`. A folder whose lists are empty lets nobody in (apart from admins), while an empty rule on an entry or protocol narrows nothing: everyone who can open the folder may use it. So clearing the last group from a host rule opens the entry to the whole folder.
- An entry is shown when at least one of its protocols is, and lists only those protocols.

With a host rule and a protocol rule each allowing or denying a user, and the entry's other protocols following the host:

| Host | Protocol | Host visible | Protocol visible |
|------|----------|--------------|------------------|
| Allow | Allow | yes | yes |
| Allow | Deny | yes | no |
| Deny | Allow | yes | yes |
| Deny | Deny | no | no |

(An entry whose only protocol is denied has nothing left to show and is hidden.)

```json
{
  "hostname": "10.0.0.10",
  "allowed_groups": ["sysadmins"],
  "protocols": [
    { "type": "rdp" },
    { "type": "ssh", "allowed_groups": ["netops"] },
    { "type": "web", "allowed_groups": [], "allowed_users": [] }
  ]
}
```

`sysadmins` see RDP and the web UI, `netops` see SSH and the web UI, and everyone else who can open the folder sees only the web UI.

The rules are checked on the server wherever an entry leaves it: the folder listings, `GET /api/addressbook`, the search index, the credential variable list, the connect endpoint and `/api/connect`. A protocol a user may not use is answered as if it did not exist. The address-book change feed names only folders, and active sessions, thumbnails and recordings are visible only to the user who opened them (and to `sessions.view_all`, which admins have), so none of them shows a protocol to anyone who could not open it. The rules of an entry or protocol are shown only to those with `connections.edit`, the same people who see a folder's allowed users.

### Changing entry and protocol rules

As with a folder, changing who can use an entry needs `folders.manage_access`:

- Without it, an entry can still be created and edited. A body that leaves the rules out, or sends them as they are stored (in any order, users in any case), is saved and the rules stay as they are. One that would change them is refused with `403` and nothing is written: setting a rule on a new entry, changing or clearing the host's rule, or setting, changing or removing a protocol's own rule. Removing a protocol is allowed, since that takes access away from no one who keeps it. A rule in a `PUT ...?move=true` body is refused before anything moves.
- In the editor, the rules are shown but cannot be changed, and saving leaves them as they are.
- A rule protects the entry and protocol it is on, not the host behind them: anyone with `connections.edit` can still add another entry, or another protocol, for the same host. Limit who has `connections.edit` accordingly.

An update that renames a protocol with a rule of its own must send `renamed_from` (see [Multi-protocol entries](api.md#multi-protocol-entries)), so the rule goes with it. Without it, the update looks like the protocol was removed and a new one added, and the new one would follow the host's rule, which can be wider. Such an update is refused with `400`, whoever sends it, unless the new protocol sets a rule of its own.

An update (`PUT .../entries/:entry`) keeps the rules it leaves out, as it keeps secrets and `external_id`, so a sync body without them (such as the NetBox webhook's) never clears them:

| In the body | On the host | On a protocol |
|-------------|-------------|---------------|
| field left out | kept as stored | kept as stored (from the protocol of the same name, or its `renamed_from`) |
| a list | replaces that list | replaces that list |
| `[]` (both lists) | clears the rule: everyone who can open the folder | an empty rule of its own: the protocol is open to everyone who can open the folder |
| `null` | kept as stored | drops the protocol's own rule, so it follows the host's again |

`POST .../entries` replaces the entry as a whole, so its rules are what the body says.

Older rustguac versions do not know these rules. An entry that has any is stored in a form they cannot read, so they leave it out rather than show it to everyone (see [Migration](migration.md#multi-protocol-entries)).

## Group-to-role mappings

Admins can configure automatic role assignment based on OIDC group membership. This is managed in the Admin page, via the API, or with the `map-group` CLI command.

### How it works

1. When a user logs in via OIDC, their group memberships are extracted from the JWT and recorded.
2. Their groups are checked against the `group_role_mappings` table.
3. If any groups match, the user gets **every role** their groups map to (the union of those roles' permissions), and those replace the role set on the user.
4. If no groups match, the user's own role applies.

For the built-in roles, the union is the same as the highest matching role, which is how mappings have always resolved. Permissions are worked out on each request from the groups recorded at the user's last login and the current mappings, so a mapping change applies straight away, to sessions and API tokens already in use too; a change to someone's groups at the identity provider applies at their next login.

A mapped role is never written into the user's own role. When no mapping matches any more (the user left the group, or the mapping was deleted or now points elsewhere), their own role applies again. Where one role has to be shown for a mapped user (`GET /api/me`, the page header), it is the highest matching built-in, or the first matching custom role by name.

Releases before this one wrote the mapped role into the user's own role at every login, so it stayed after the mapping stopped applying. At the first start after upgrading with `[oidc]` configured, rustguac looks for users whose recorded groups still match mappings and whose own role is the one a login would have written. It never gives one of them more than their own role would have been:

- If the admin or CLI audit log shows a role last being set on them directly (followed through role deletions that reassigned it), and it grants nothing the recorded role doesn't, that role becomes their own role again.
- Otherwise, if `default_role` grants nothing the recorded role doesn't, their own role becomes `default_role`.
- Otherwise their own role is kept and they are listed for review (for example, a `contractors` group mapped to `viewer` with `default_role = "operator"`, or a contractor once set directly to `admin`).

Nothing changes for them while the mapping applies. Each change and each user to review is listed on stderr and in the admin audit log (actor `upgrade`, actions `user.role` and `user.role.review`). A role recorded from a mapping that no longer matched at upgrade can't be told apart from one set directly and is kept: check **Admin > Users** for own roles higher than intended.

Only a full admin (every permission: an admin user, or an admin API key without a role) can create, change or delete a mapping through the Admin page or the API, and a change that would leave nobody able to manage roles is refused. The CLI (`map-group`) runs as root and is not limited.

### Example

| OIDC Group | Mapped Role |
|-----------|-------------|
| `sysadmin` | admin |
| `engineering` | poweruser |
| `support` | operator |

A user with groups `["engineering", "support"]` gets everything `poweruser` and `operator` grant, which is `poweruser`. With custom roles the union adds up: a user in both a `reporter` group and a `recordings` group gets both roles' permissions.

### Managing mappings from the CLI

```bash
# Map a group to a role
rustguac map-group --group sysadmin --role admin

# Change the role an existing group maps to
rustguac map-group --group sysadmin --role poweruser --force

# Roles must be one of: admin, poweruser, operator, viewer
```

Each OIDC group can hold only one mapping. Running `map-group` against a group that is already mapped to a *different* role leaves the existing mapping untouched and exits non-zero, so an unattended provisioning run cannot silently change who has access:

```
$ rustguac map-group --group sysadmin --role admin
Group 'sysadmin' is already mapped to role 'poweruser'. Re-run with --force to change it to 'admin'.
```

Add `--force` to change it. Mapping a group to the role it already has is a no-op and exits zero, so repeated runs of the same provisioning script are safe.

Mapping changes affect permissions on subsequent requests using the groups recorded at the user's last login; members of a group whose mapping is removed fall back to their own role straight away. Changes to group membership at the identity provider require another login. Existing remote sessions are not terminated by changing a mapping; end those sessions separately when revoking access.

Mappings created this way are identical to those made in the Admin page or through the API, and are listed alongside them.

## User API tokens

User API tokens allow OIDC users to authenticate via bearer token for automation and scripting (e.g., creating ad-hoc sessions via CI/CD, or integrating with monitoring tools).

### Who can create tokens

| User role | Self-service | Admin creates for them |
|-----------|-------------|----------------------|
| admin | Yes | Yes |
| poweruser | Yes | Yes |
| operator | No | Yes |
| viewer | No | No |

The primary use case is powerusers creating tokens for service account automation, and admins creating tokens for select operators who need API access.

### Effective role

Each token has an optional `max_role` cap, a built-in or custom role. A token gets only the permissions both its owner and its cap allow:

```
token permissions = user's current permissions ∩ permissions of max_role
```

This means:
- A poweruser who creates a token with `max_role: operator` gets operator-level access when using that token
- If an admin later demotes the user to operator, the token's effective access drops accordingly
- The `max_role` can never grant more access than the user currently has, and a cap can only be a role granting nothing beyond what its owner holds

### Token management UI

- **Tokens page** (`/tokens.html`) — self-service for powerusers and admins to create, view, and revoke their own tokens. Operators can view tokens created for them.
- **Admin page** (`/admin.html`) — admins can create tokens for any user, view all tokens across all users, revoke any token, and view the audit log.

## User management CLI

```bash
# List all OIDC users
rustguac list-users

# Add a user ahead of their first login (needed with auto_create_users = false)
rustguac add-user --email user@example.com --role operator --name "A User"

# Forget the identity provider account a user is bound to, after a provider
# migration or a recreated provider account (see "Moving to a different
# identity provider" above)
rustguac reset-oidc-subject --email user@example.com

# Set a user's role
rustguac set-role --email user@example.com --role poweruser

# Disable a user (blocks login)
rustguac disable-user --email user@example.com

# Delete a user
rustguac delete-user --email user@example.com
```

Deleting a user, here or from the Admin page, leaves their saved [credential variables](credential-variables.md#deleting-a-user) in Vault; `delete-user` prints the key to remove by hand.

Re-enabling a disabled user is done from the Admin page or the API (`POST /api/users/{email}/enable`); there is no `enable-user` subcommand. Bear that in mind before disabling your own account from the shell.

## Role management CLI

```bash
# List built-in and custom roles with their permissions
rustguac list-roles

# Create a custom role (repeat --perm for each permission)
rustguac add-role --name connection-editor --display-name "Connection editor" \
    --perm connections.connect --perm connections.edit --perm credentials.self --perm docs.view

# Show what a user can do and why
rustguac show-user --email jsmith@example.com

# Delete a role, moving its users, group mappings and token caps first
rustguac delete-role --name connection-editor --reassign-to operator
```

`add-user`, `set-role` and `map-group` accept custom role names too. The CLI is the recovery path, so the rules about granting only what you hold don't apply to it; it's audited in the CLI audit log.

## Admin (API key) management CLI

```bash
# Create an admin
rustguac add-admin --name myadmin

# With IP restrictions
rustguac add-admin --name myadmin --allowed-ips "10.0.0.0/8,192.168.1.0/24"

# With expiry
rustguac add-admin --name myadmin --expires "2026-12-31T00:00:00Z"

# Limited to one role's permissions
rustguac add-admin --name reports --role report-reader

# With a key you already have, instead of a generated one
rustguac add-admin --name backend --key-file /run/secrets/rustguac-api-key

# List admins
rustguac list-admins

# Disable/enable
rustguac disable-admin --name myadmin
rustguac enable-admin --name myadmin

# Rotate key (generates new key, invalidates old immediately)
rustguac rotate-key --name myadmin

# Delete
rustguac delete-admin --name myadmin
```

## CLI audit log

CLI commands act on the database directly, so they never pass through the authenticated API and its audit trail. Without a record of their own, a role grant or an account deletion made from a shell would leave no trace at all. The admin, user-role and group-mapping commands above therefore write to the `cli_audit_log` table.

| Recorded | Never recorded |
|----------|----------------|
| The action, its target, and a timestamp | API keys |
| Non-sensitive detail, such as the role granted or whether an IP allowlist and expiry were set | Passwords |
| The operating system user who ran the command | Full field values |

The actor is taken from `SUDO_USER` when present, so an action run through `sudo` is attributed to the person who ran it rather than to `root`, falling back to `USER` then `LOGNAME`. Only successful actions are recorded; a command that fails validation or finds nothing to change writes no entry.

There is no UI for this log yet. Read it with `sqlite3`:

```bash
sqlite3 -header -column /opt/rustguac/data/rustguac.db \
  "SELECT created_at, os_user, action, target, details
     FROM cli_audit_log ORDER BY id DESC LIMIT 20;"
```

```
created_at           os_user  action       target  details
-------------------  -------  -----------  ------  ------------------------------
2026-09-19 04:11:02  alice    map_group    staff   role=viewer
2026-09-19 04:11:05  alice    remap_group  staff   from=viewer to=admin
2026-09-19 04:11:07  alice    add_admin    ops     ip_allowlist=true expiry=false
2026-09-19 04:11:09  alice    rotate_key   ops
```

Entries are subject to the same retention cleanup as the API audit logs and are removed after 90 days.
