# Credential Variables

Credential variables let connections entries reference shared credentials by name instead of storing passwords directly. Users maintain their own credential values in Vault via the **My Credentials** dialog (the **Credentials** link in the top navigation, or the gear menu). When a session launches, rustguac substitutes the variables from the user's saved values.

This gives a similar experience to LDAP credential passthrough in Apache Guacamole — users log in once and sessions just work — without rustguac needing to bind to LDAP. Credentials stay in Vault, never on disk or in the browser.

## How it works

1. **Admin** creates connections entries with variable references like `$corp_username` and `$corp_password` in the credential fields
2. **Users** open **My Credentials** from the gear menu and fill in their values (stored per-user in Vault)
3. **At connect time**, rustguac substitutes the variables. If all are set, the session launches silently. If any are missing, the user is prompted.

## Variable naming

Variables start with `$` and use the pattern `$<domain>_<suffix>`:

| Pattern | Purpose | Input type |
|---------|---------|------------|
| `$<domain>_username` | Username | Text |
| `$<domain>_password` | Password | Password (masked) |
| `$<domain>_domain` | AD/Windows domain | Text |
| `$<domain>_key` | SSH private key | Textarea |

The `<domain>` is a logical name chosen by the admin to group related credentials — for example `corp`, `jumpcloud`, `lab`, or `cloud-prod`. Multiple entries can reference the same domain, so users only configure their credentials once.

**Allowed characters:** lowercase letters, numbers, underscores, and hyphens. For example: `$corp_username`, `$jump-host_password`, `$cloud-prod_key`.

## Example

An admin creates two connections entries:

- **Production SSH** — username: `$corp_username`, password: `$corp_password`
- **Staging SSH** — username: `$corp_username`, password: `$corp_password`

Both reference the same `corp` domain. A user opens **My Credentials**, fills in their `corp` username and password once, and both entries work without further prompting.

An entry can also mix variables with static values. For example, an RDP entry might have a static hostname and port but use `$ad_username`, `$ad_password`, and `$ad_domain` for credentials.

## Importing from Guacamole

When migrating from Apache Guacamole, the `import-guacamole` command can convert Guacamole's `${GUAC_USERNAME}` / `${GUAC_PASSWORD}` passthrough tokens directly into credential variables with its `--map` flag, so imported connections arrive already wired to My Credentials. See [Mapping credential tokens](migration.md#mapping-credential-tokens).

## Where variables can be used

Credential variables are expanded at connect time in the following entry fields:

| Field | Applies to | Notes |
|-------|------------|-------|
| `username` | SSH, RDP, VNC, Web | Authentication username for the target |
| `password` | SSH, RDP, VNC, Web | Authentication password for the target |
| `domain` | RDP | AD/Windows domain |
| `private_key` | SSH | SSH private key contents |

VDI entries cannot use credential variables: `container_username` and `container_password` are fixed on the entry or derived per user, and an entry with a `$variable` in either is refused when connecting. The account name picks the container and the home directory, so a variable would let any operator name another user's account, or `root` (see [VDI Pattern B](vdi.md#pattern-b-baked-in-account-for-images-with-fixed-credentials)).

Your values are sent to the host the entry names when you connect, so they are only as safe as the people who can edit that entry: anyone with `connections.edit` (or write access to the Vault path) decides where an entry connects. Keep variables for credentials you would type into that host anyway, and give `connections.edit` only to people you trust with them (see [Roles and access control](roles-and-access-control.md)).

### Ad-hoc connections

**Connect to a host** (beside the search box on every page) (poweruser and up) accepts your own variables in its credential fields, so an SSH key you use everywhere is one pick rather than a paste: choose `$my_ssh_key` from the list under the private key field, or type a name the username field suggests. Only the variable names reach the browser; the server resolves them from your My Credentials when connecting, exactly as for a saved entry, and a name you have not set is reported before anything connects.

Only your own variables are used, and folder default credentials never apply (an ad-hoc connection has no folder). Variables in jump host credentials are not resolved. An admin who saves an ad-hoc connection as an entry (**Save as entry**) saves the `$name` references, not the values. `POST /api/sessions` does not resolve variables; see [`POST /api/addressbook/adhoc/connect`](api.md#post-apiaddressbookadhocconnect).

## My Credentials dialog

Open it from the **Credentials** link in the top navigation bar, or from the
gear menu. The dialog:

- Shows all credential variables used across entries the user has access to, including those in [folder default credentials](#folder-default-credentials) the entries borrow
- Groups variables by domain prefix, with each group collapsible
- Provides a filter box (shown once the list is long) to find a variable by name or domain
- Indicates how many entries use each variable
- Masks password and key fields (saved values are not shown, but a placeholder confirms they exist)
- Scrolls its body while the title and the Save/Close buttons stay pinned, so it stays usable with many variables
- Supports partial saves: fill in what you have now, come back later for the rest

### Finding what needs setting up

The Connections page surfaces missing credentials before a connection fails:

- A **"credentials needed"** pill marks entries that need a variable you have not set yet, whether the entry or its [folder default credentials](#folder-default-credentials) name it.
- A dismissible banner reports how many credentials are still to set up. The dismissal is remembered across refreshes and only reappears if a genuinely new unset credential shows up.

## Graceful degradation

- **All variables set:** the session launches immediately, no prompting.
- **Some missing:** the connect opens My Credentials focused on just the missing variables, and the connection resumes automatically once you save them.
- **None set:** full credential prompt (same as entries without variables).

## Shared and local credentials (multiple Vaults)

When more than one Vault backend is configured (see
[Multiple Vault backends](configuration.md)), each credential can be stored in
the **shared** Vault (propagates to every site) or kept **local** to this
instance. My Credentials shows a **"Shared across sites"** checkbox per
credential; the default for a new credential comes from
`user_credentials_default_scope`. Reads merge both backends (a local value wins
over a shared one of the same name), and toggling a credential moves it between
the two.

With a single Vault there is only one store, so the checkbox is hidden and every
credential is simply stored there.

Trade-off to be aware of: a credential kept in the shared Vault will not resolve
while that Vault is unreachable, so a connection that references it fails even if
the target and the local Vault are up. Keep credentials a site must never lose
(for example break-glass logins) **local**.

## Vault storage

User credentials are stored in Vault KV v2 at:

```
<base_path>/users/<key>
```

Each user gets a single Vault secret (per backend) containing their credential key-value pairs. Variable names are the keys, plaintext values are the values. The Vault policy must allow read/write to this path for authenticated users.

With multiple Vault backends configured, a user's credentials are split by scope: local credentials live at this path in the local backend, shared credentials at the same path in the shared backend. The `users/*` policy is needed on whichever backends hold credentials.

### The user key

The key is made from the email rustguac stores for the user, case and all, so a user always has the same key. It takes one of two forms:

| Email | Key | Example |
|-------|-----|---------|
| `local@domain`, both parts using only letters, digits, `.` and `-` | `local_at_domain` | `alice@example.com` is `alice_at_example.com` |
| Anything else (`+`, `_`, non-ASCII letters, and so on) | `~` and the email with every byte outside letters, digits, `.` and `-` written as `_` plus two lowercase hex digits | `bob+x@example.com` is `~bob_2bx_40example.com` |

There is one exception to the first form, described below: a newer account whose `local_at_domain` was the old key of an existing user gets the `~` form instead. No two emails share a key. Quote keys starting with `~` in a shell, for example `vault kv get 'secret/rustguac/users/~bob_2bx_40example.com'`.

### Upgrading from the old keys

Older versions used `local_at_domain` for every email, after dropping any character outside letters, digits, `.`, `_` and `-`. That let different emails share a key (`bob+x@example.com` and `bobx@example.com` were both `bobx_at_example.com`), so one user could read or overwrite another's credentials. Emails of the first form keep that key and nothing changes for them.

The first time this version opens its database it records every existing user and their old key. Those old keys are then reserved: an account created later whose `local_at_domain` is one of them gets the `~` form, so it cannot read or overwrite what is stored there.

A recorded user whose key changed takes over their credentials on first use: when nothing is stored under the new key yet and something is under the old one, rustguac copies it to the new key and then deletes the old secret. That happens only if no other recorded user had the same old key, and only when this instance can see every user of that Vault, meaning a single `[vault]` block with no `instance_name` and no `[vault_shared]` or `[vault_local]`. Otherwise nothing is copied, the user starts with no saved credentials, and rustguac logs a warning naming both keys. An admin who knows the old secret belongs to that user can copy it by hand (read the old key, write it to the new one) and then delete the old key.

Cases to know about:

- Two users who already shared an old key when you upgraded: if one has a plain email, that key is still theirs and they keep reading the shared secret, including anything the other user wrote to it. The other user, and both users when neither email is plain, get nothing copied.
- Data left under an old key by a user deleted before the upgrade is not recorded or reserved. A later account whose `local_at_domain` is that key sees it as its own. Delete such leftovers by hand (list `users/` in Vault and compare against your users).
- With several instances on one Vault, each only knows its own users, so nothing is copied automatically. Copy the old secrets by hand and delete them afterwards.

### Deleting a user

Credential variables live in Vault, which other rustguac instances may share, so deleting a user (from the Admin page, the API or `rustguac delete-user`) does not delete them. An admin removes `users/<key>` (and the user's old key, if no other user still uses it) by hand once the user is gone from every instance. `rustguac delete-user` prints the key.

A user created again with a deleted user's email (which needs a full admin, see [Deleting users](roles-and-access-control.md#deleting-users)) gets a new key, `users/<key>~r<id>`, so the deleted user's credential variables are never theirs.

### Required Vault policy

In addition to the existing connections policy, add:

```hcl
# User credential variables (read/write own credentials)
path "secret/data/rustguac/users/*" {
  capabilities = ["create", "read", "update", "delete"]
}
path "secret/metadata/rustguac/users/*" {
  capabilities = ["list", "read", "delete"]
}
```

## API endpoints

| Method | Path | Role | Description |
|--------|------|------|-------------|
| `GET` | `/api/me/credentials` | operator+ | List own saved variables (passwords masked) |
| `PUT` | `/api/me/credentials` | operator+ | Save/update own variables |
| `GET` | `/api/credential-variables` | operator+ | List all variables used across accessible entries, including those in the folder default credentials they borrow, each with `entry_count`, the number of entries that need it |

## Folder default credentials

A folder can lend credentials to entries that have none of their own, per session type. An entry created without secrets (a NetBox webhook, a bulk import) is then connectable the moment it exists, with no second pass to fill it in. Admins set them from the folder dialog in Connections ("Default credentials") or with the `/api/addressbook/folders/:scope/:folder/defaults` endpoints (see [API reference](api.md)).

### Where they live

Defaults are stored in Vault at `<folder>/.defaults`, beside the folder's `.config`:

```
<base_path>/shared/<folder>/.config      access settings
<base_path>/shared/<folder>/.defaults    default credentials, keyed by session type
```

```json
{
  "ssh": { "username": "root", "private_key": "-----BEGIN OPENSSH PRIVATE KEY-----\n..." },
  "web": { "password": "router-password" }
}
```

Each type can carry `username`, `password`, `private_key` and `domain`. A type with no password or private key lends nothing (a username alone cannot authenticate). The existing connections Vault policy covers this path; no policy change is needed. `.defaults` is a reserved name, like `.config`: it is never listed as an entry and an entry cannot be called that.

### How they apply

At connect time, an entry with no password or private key of its own, and not set to `prompt_credentials` or `no_password`, takes the defaults for its session type. The entry's own `username` and `domain` win when set; otherwise the defaults' values fill them. An entry with its own secret is never touched, and an entry set to prompt still prompts. This happens on both connect paths, the Connections page (`POST .../entries/:entry/connect`) and quick-connect links (`GET /api/connect?scope=...&folder=...&entry=...`), through the same resolver, so an entry that works from the page works from a link.

Entries covered by defaults list with `has_credentials: true` and `inherited_credentials: true`, and show a `[folder]` marker in Connections.

A default password or username can be a credential variable such as `$tenant_password`. Defaults are applied before variables are resolved, so each user connects with their own value from My Credentials. My Credentials lists these variables and the "credentials needed" marker in Connections flags them until set, as for variables in the entry itself.

### Covering entries that use credential variables

An entry whose credentials are variables (`$acme_username`, `$acme_password`) counts as having its own, so plain defaults never reach it: a user who hasn't set the variables is asked for them. A folder can opt in, per session type, to cover such entries too: tick **for $variables** on that type in the folder's default credentials (`"cover_variables": true` in the API). Then, at connect:

1. A user who has set every variable the entry uses connects as themselves, as before.
2. A user who has set **none** of them connects with the folder's default credentials for the entry's type.
3. A user who has set some but not all is asked for the rest, as before. Their username is never paired with the folder's password, or the other way round.

The defaults are the same ones a bare entry in that folder would get, through the same inheritance and the same `inherit_from_parent` boundary, so the fallback cannot reach anyone the defaults could not already reach. It does not apply when:

- the entry is set to prompt for credentials;
- the entry uses a variable in a field defaults cannot fill (RD Gateway or container credentials);
- the entry has a literal password or key of its own beside its variables;
- the defaults for its type are themselves variables, or have no password or key.

A literal username on the entry stays its own, as for a bare entry. Covered entries list with `variables_fallback: true` and show `[folder]` in Connections instead of "credentials needed". A connect that uses the fallback is logged with `credential_source="folder_defaults"`, so you can see when the shared account was used.

This suits a folder per customer with a shared service account: engineers who have their own named account for that customer set the variables and connect as themselves, and everyone else connects with the service account, from one entry per host.

### Inheritance and the `inherit_from_parent` boundary

A subfolder without its own `.defaults` uses its nearest ancestor's, per session type: the nearest folder on the path wins for each type, and a type it lacks comes from the next folder up.

A parent's defaults reach a subfolder only when exactly the parent's audience can open it: the subfolder's `.config` has `inherit_from_parent: true` and grants no `allowed_groups` or `allowed_users` of its own. The walk up the tree stops at any other folder:

- A folder with `inherit_from_parent: false` is isolated for access (see [Roles and access control](roles-and-access-control.md#inheritance)), so its parent's defaults do not flow into it.
- A folder that inherits but also grants groups or users of its own admits people the parent doesn't (access is the union of both), so its parent's defaults do not flow into it either. Otherwise a contractor added to `corp/partner` through `allowed_users` could connect with `corp`'s key.

The folder where the walk stops still applies its own `.defaults` to its entries and to subfolders that share its audience. A folder with no `.config`, or one written before the flag existed, counts as not inheriting, exactly as the access check treats it.

### Migration between Vaults

`rustguac vault-migrate` copies each folder's `.defaults` alongside its `.config`, so a DR split keeps the defaults; the dry run lists them as `[defaults] <folder>`. Deleting a folder removes its `.defaults` with it.

### Web entries: the password is visible to the user

A **web** entry with a default password has that password typed into the page by the login autofill, the same as a web entry with its own stored password. The user can read it from the page (a show-password toggle, the browser's developer tools, a form that echoes it). Treat a web default as shared with everyone who can connect through that folder, and prefer per-entry or per-user credentials (`$variables`) where the password must stay secret. SSH, RDP and VNC defaults are passed to guacd and never reach the browser.
