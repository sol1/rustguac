# NetBox Integration

rustguac integrates with [NetBox](https://netbox.dev/) to provide one-click remote console access from device pages. No NetBox plugin is required — the integration uses NetBox's built-in Custom Links, Custom Fields, and Event Rules.

**Note:** NetBox Custom Links and Webhook body templates use **Jinja2** template syntax. Filter arguments use parentheses — `default('ssh')` — not Django's colon syntax (`default:'ssh'`). Only standard Jinja2 filters are available (e.g. `lower`, `default`, `split`). Ansible filters like `regex_replace` and Django filters like `cut` are **not** available. Custom Links use `object.cf.field_name` for custom fields; Webhook body templates use `data.custom_fields.field_name` (the REST API serialization).

## Custom Fields

Go to **Customization > Custom Fields** and create the following fields. Assign each to **dcim > device** (and **virtualization > virtual machine** if you use VMs).

| Name | Type | Default | Description |
|------|------|---------|-------------|
| `console_enabled` | Boolean | false | Opt-in: enables remote console links on the device page |
| `console_mode` | Selection: `addressbook`, `adhoc` | — | How to connect: via connections entry (Vault credentials) or ad-hoc (direct to IP) |
| `remote_protocol` | Selection: `ssh`, `rdp`, `vnc`, `web` | — | Protocol for ad-hoc connections, and the primary protocol of a synced entry |
| `remote_port` | Integer | — | Port override for `remote_protocol` (leave blank for protocol default) |
| `remote_protocols` | Multiple selection: `ssh`, `rdp`, `vnc`, `web` | — | Optional. More protocols for a synced entry, besides `remote_protocol` (see [Multi-protocol entries](#multi-protocol-entries)) |
| `remote_ports` | JSON | — | Optional. Ports for protocols that do not use the standard one, e.g. `{"ssh": 2222, "web": 8443}` |

The `console_enabled` field is the master switch — no links appear until it's checked. The `console_mode` field controls which link is shown:

- **`addressbook`** — connects via a Vault connections entry. Credentials are managed in Vault and never appear in the URL. Requires a matching entry name (lowercase device name). Minimum role: **operator**.
- **`adhoc`** — connects directly to the device's primary IP. No stored credentials — the user sees guacd's login prompt. Minimum role: **poweruser**.

## Custom Links

Create **two** Custom Links in **Customization > Custom Links**. Each link only renders when `console_mode` matches its mode, so only one appears per device.

### Link 1: Connections Console (green)

| Setting | Value |
|---------|-------|
| Content Types | dcim > device, virtualization > virtual machine |
| Name | Console |
| Button class | Green |
| New window | Yes |

**Link text:**
```
{% if object.primary_ip4 and object.cf.console_enabled and object.cf.console_mode == 'addressbook' %}Console{% endif %}
```

**Link URL:**
```
https://console.example.com/api/connect?scope=shared&folder=production&entry={{ object.name | lower }}
```

Replace `production` with your connections folder name. The entry name must match the lowercase device name in Vault.

The link opens the entry's primary protocol. To offer each protocol of a [multi-protocol entry](#multi-protocol-entries), add `&protocol=<name>` (the protocol's name, which is its type unless it was given another, e.g. `ssh`). Create one Custom Link per protocol with the same **Group name** (e.g. `Console`), and NetBox shows them as one Console dropdown:

| Name | Group name | Link text | Link URL ends in |
|------|-----------|-----------|------------------|
| Console SSH | Console | `{% if object.cf.console_enabled and object.cf.console_mode == 'addressbook' and ('ssh' == (object.cf.remote_protocol or 'ssh') or 'ssh' in (object.cf.remote_protocols or [])) %}SSH{% endif %}` | `&protocol=ssh` |
| Console RDP | Console | same, with `'rdp'` | `&protocol=rdp` |
| Console Web | Console | same, with `'web'` | `&protocol=web` |

A link naming a protocol the user may not use (see [protocol access](roles-and-access-control.md#entry-and-protocol-access)) says the entry has no such protocol, the same as one that does not exist.

### Link 2: Ad-hoc SSH (blue outline)

| Setting | Value |
|---------|-------|
| Content Types | dcim > device, virtualization > virtual machine |
| Name | Quick SSH |
| Button class | Blue (outline) |
| New window | Yes |

**Link text:**
```
{% if object.primary_ip4 and object.cf.console_enabled and object.cf.console_mode == 'adhoc' %}Quick SSH{% endif %}
```

**Link URL:**
```
https://console.example.com/api/connect?hostname={{ object.primary_ip4.address.ip }}&protocol={{ object.cf.remote_protocol | default('ssh') }}{% if object.cf.remote_port %}&port={{ object.cf.remote_port }}{% endif %}
```

### Enabling on a device

1. Edit the device in NetBox
2. Check **Console Enabled**
3. Set **Console Mode** to `addressbook` or `adhoc`
4. (Ad-hoc only) Optionally set **Remote Protocol** and **Remote Port**
5. Save — the appropriate button appears on the device page

Use NetBox's **bulk edit** to enable across multiple devices at once.

### Role Requirements

| Mode | Minimum role | Description |
|------|-------------|-------------|
| Connections | operator | Connects via Vault entry (credentials from Vault) |
| Ad-hoc | poweruser | Creates session directly to hostname |

## Webhook-Driven Connections Sync

Automatically sync NetBox devices to rustguac's Vault-backed connections using Event Rules and Webhooks. This keeps connections entries in sync with NetBox — when a device is created or updated, the corresponding entry is created in Vault.

### Filtering: control what syncs

Use Event Rule **conditions** to sync only the devices you want. You can filter by any combination of:

**By console_enabled field** (recommended):
```json
{
  "and": [
    {"attr": "status.value", "value": "active"},
    {"attr": "custom_fields.console_enabled", "value": true}
  ]
}
```

**By tag**:
```json
{
  "and": [
    {"attr": "status.value", "value": "active"},
    {"attr": "tags.slug", "op": "contains", "value": "remote-console"}
  ]
}
```

**By site**:
```json
{
  "and": [
    {"attr": "status.value", "value": "active"},
    {"attr": "site.slug", "value": "dc1"}
  ]
}
```

**By device role**:
```json
{
  "and": [
    {"attr": "status.value", "value": "active"},
    {"attr": "role.slug", "value": "server"}
  ]
}
```

### Create webhook: device created/updated

1. **Create an Event Rule** (**Operations > Event Rules**):
   - Name: `rustguac-sync-create`
   - Content Types: dcim > device
   - Events: Object created, Object updated
   - Conditions: your filter (see above)
   - Action type: Webhook

2. **Create the Webhook**:
   - Name: `rustguac-sync-create`
   - URL: `https://console.example.com/api/addressbook/folders/shared/netbox-sync/entries/{{ data.name | lower }}?move=true`
   - HTTP method: PUT
   - HTTP content type: `application/json`
   - Additional headers:
     ```
     Authorization: Bearer <admin-api-key>
     ```
   - Body template (one protocol per device; see [Multi-protocol entries](#multi-protocol-entries) for the template that syncs several):
     ```json
     {
       "type": "{{ data.custom_fields.remote_protocol | default('ssh') }}",
       "hostname": "{{ data.primary_ip4.address.split('/')[0] }}",
       "port": {{ data.custom_fields.remote_port | default(22) }},
       "display_name": "{{ data.name }} ({{ data.site.name }})",
       "prompt_credentials": true,
       "external_id": "netbox:device:{{ data.id }}"
     }
     ```

     **Important:** The entry field is `type`, not `session_type` (it matches the Vault storage format). The hostname uses `.split('/')[0]` to strip the CIDR prefix from NetBox IP addresses (e.g. `10.0.0.1/24` → `10.0.0.1`). Avoid `regex_replace` and `cut` filters — they are not available in NetBox's Jinja2 environment.

     `PUT` creates the entry on first sight and updates it afterwards, keeping any password or key someone has since stored on it in Vault (NetBox carries no secrets, so the webhook never sends any). `external_id` is the device's NetBox id, prefixed so a device and a virtual machine with the same numeric id cannot collide; it is what the entry is matched on from then on, so renaming the device in NetBox is a rename here, not a second entry beside an orphan.

     `?move=true` matters when the folder is computed from the device, for example one folder per tenant: `.../folders/shared/{{ data.tenant.slug }}/entries/{{ data.name | lower }}?move=true`. When a device changes tenant, the entry carrying its `external_id` is found in the old tenant's folder and moved to the new one by the same server-side move as the Connections page uses, so its password, key and credential variables come along; the update is then applied. Entries that merely share the device's name in other folders (two tenants can each have a `fw01`) are never touched. Moving stored credentials to a folder with a different audience needs `folders.manage_access`, which the admin API key has; a key with a narrower role gets `403` for such a move and nothing changes. Full rules and responses are under [`PUT .../entries/:entry`](api.md#put-apiaddressbookfoldersscopefolderentriesentry-admin).

     With one folder per tenant, create each tenant's folder first (see [Folder setup](#folder-setup)). The webhook will write into a folder that has no settings, but only admins can see it until it has an `allowed_groups` or `allowed_users` list.

     **Upgrading from the older `POST` webhook.** `POST` writes the whole entry on every create or update, so a password added by hand to a synced entry was lost on the next sync. Switch both the URL and the method to the template above. Entries the old webhook made have no `external_id` yet; each one takes it on its device's next update, as long as it is still at the same folder and name. If the device has already been moved or renamed in NetBox, it gets a new entry and the old one is left for you to remove.

     The first time a device is seen, rustguac reads every entry in the scope to look for its `external_id`, so a first sync of thousands of devices at once is slow. Updates to a device already in place need no scan.

### Multi-protocol entries

An entry can offer several ways into one device, for example RDP, SSH and its web UI, each with its own port and, if needed, credentials and [access rules](roles-and-access-control.md#entry-and-protocol-access). The webhook's bodies carry no rules, so it never changes rules set on an entry in rustguac: an update keeps the ones it leaves out. `remote_protocol` stays the primary protocol (what the plain Console link opens) and `remote_port` its port. Add the optional `remote_protocols` and `remote_ports` custom fields from the table above, and use this body template instead of the one above:

```jinja
{%- set ip = data.primary_ip4.address.split('/')[0] -%}
{%- set primary = data.custom_fields.remote_protocol or 'ssh' -%}
{%- set ports = data.custom_fields.remote_ports or {} -%}
{%- set extra = data.custom_fields.remote_protocols or [] -%}
{%- macro proto(p, port) -%}
{"type": "{{ p }}"
{%- if p == 'web' %}, "url": "https://{{ ip }}{% if port %}:{{ port }}{% endif %}/"
{%- elif port %}, "port": {{ port }}{% endif %}}
{%- endmacro -%}
{
  "hostname": "{{ ip }}",
  "display_name": "{{ data.name }} ({{ data.site.name }})",
  "prompt_credentials": true,
  "external_id": "netbox:device:{{ data.id }}",
  "protocols": [
    {{ proto(primary, data.custom_fields.remote_port or ports.get(primary)) }}
    {%- for p in extra if p != primary %},
    {{ proto(p, ports.get(p)) }}
    {%- endfor %}
  ]
}
```

For a device with `remote_protocol: rdp`, `remote_protocols: [ssh, web]` and `remote_ports: {"ssh": 2222, "web": 8443}` it renders:

```json
{
  "hostname": "10.0.0.9",
  "display_name": "fw01 (DC1)",
  "prompt_credentials": true,
  "external_id": "netbox:device:42",
  "protocols": [
    {"type": "rdp"},
    {"type": "ssh", "port": 2222},
    {"type": "web", "url": "https://10.0.0.9:8443/"}
  ]
}
```

- The host fields (`hostname`, `display_name`, `prompt_credentials`, `external_id`) apply to every protocol. A protocol without a port uses its type's standard one (SSH 22, RDP 3389, VNC 5900); a web protocol gets a URL instead.
- A device without the new fields renders a single `{"type": "ssh"}` (or its `remote_protocol`), which is stored exactly as the single-protocol template stores it, so you can switch templates without touching existing entries.
- Passwords and keys stored on an entry are kept per protocol on every sync, matched by protocol name, and so are any host-level ones.
- The body is the whole list of protocols: a protocol added to a synced entry by hand in rustguac is removed on the device's next sync. Add it in NetBox instead (`remote_protocols`).
- The single-protocol template above keeps working unchanged. It is the same as a one-item `protocols` list.
- Every rustguac instance that shares the Vault must be on a version that knows multi-protocol entries before any device gets a second protocol: older versions cannot read such an entry and leave it out (see [Migration](migration.md)).

### Create webhook: device deleted

1. **Create an Event Rule**:
   - Name: `rustguac-sync-delete`
   - Content Types: dcim > device
   - Events: Object deleted
   - Action type: Webhook

2. **Create the Webhook**:
   - Name: `rustguac-sync-delete`
   - URL: `https://console.example.com/api/addressbook/folders/shared/netbox-sync/entries/{{ data.name | lower }}`
   - HTTP method: DELETE
   - Additional headers:
     ```
     Authorization: Bearer <admin-api-key>
     ```

   If the create webhook computes the folder (for example `{{ data.tenant.slug }}`), use the same expression here. Each update has already moved the entry to the device's current folder and name, so that is where the delete finds it.

### Folder setup

Before webhooks can create entries, create the target folder via the API:

```bash
curl -X POST https://console.example.com/api/addressbook/folders \
  -H "Authorization: Bearer <admin-api-key>" \
  -H "Content-Type: application/json" \
  -d '{
    "scope": "shared",
    "name": "netbox-sync",
    "allowed_groups": ["network-ops", "sysadmins"],
    "description": "Auto-synced from NetBox"
  }'
```

## Shared SSO

Both NetBox and rustguac support OIDC authentication. When configured with the same OIDC provider (Authentik, Keycloak, Okta, etc.), users authenticate once and get sessions in both applications. The Custom Link in NetBox opens rustguac, which recognises the existing SSO session — no second login prompt.

## Example: Full Setup

1. Configure rustguac with OIDC (see [Integrations > OIDC](integrations.md))
2. Configure NetBox with the same OIDC provider
3. Create the four custom fields (`console_enabled`, `console_mode`, `remote_protocol`, `remote_port`), plus `remote_protocols` and `remote_ports` for multi-protocol entries
4. Create the two Custom Links (Console green, Quick SSH blue)
5. On devices you want to enable: check `console_enabled`, set `console_mode`
6. For connections mode: ensure matching entries exist in Vault (manually or via webhook sync)
7. Users click the button on a device page and land in a session
