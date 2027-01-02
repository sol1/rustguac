# Security

rustguac is designed with a security-first approach. This document covers all security features and their implementation.

## TLS encryption

### Client-facing HTTPS

When `cert_path` and `key_path` are set in the `[tls]` section, rustguac serves HTTPS using rustls (a modern, memory-safe TLS implementation). The install script generates a self-signed certificate by default.

```toml
[tls]
cert_path = "/opt/rustguac/tls/cert.pem"
key_path = "/opt/rustguac/tls/key.pem"
```

If you're behind a TLS-terminating reverse proxy (e.g. Traefik, HAProxy, nginx), you can omit `cert_path`/`key_path` and rustguac will serve plain HTTP.

Generate a certificate:

```bash
rustguac generate-cert --hostname your-hostname.example.com --out-dir /opt/rustguac/tls
```

### guacd TLS

The connection between rustguac and guacd can also be encrypted with TLS. When `guacd_cert_path` is set, rustguac connects to guacd over TLS, trusting the specified certificate. This is independent of server HTTPS — you can use guacd TLS without serving HTTPS yourself.

**Full HTTPS + guacd TLS:**
```toml
[tls]
cert_path = "/opt/rustguac/tls/cert.pem"
key_path = "/opt/rustguac/tls/key.pem"
guacd_cert_path = "/opt/rustguac/tls/cert.pem"
```

**HTTP server + guacd TLS** (behind a reverse proxy):
```toml
[tls]
guacd_cert_path = "/opt/rustguac/tls/guacd-cert.pem"
```

guacd must be started with matching TLS flags:

```bash
guacd -b 127.0.0.1 -l 4822 -L info -f -C /opt/rustguac/tls/cert.pem -K /opt/rustguac/tls/key.pem
```

The install script configures both sides automatically.

## Post-quantum key exchange

A post-quantum hybrid key exchange combines a classic exchange (X25519) with a post-quantum one (ML-KEM or sntrup761), so traffic recorded today can't be decrypted later with a quantum computer, and the connection is still at least as strong as the classic exchange alone. rustguac prefers one on every link where it does the encryption itself, and falls back to a classic exchange when the other side doesn't support it. There is nothing to configure.

| Link | Post-quantum | Notes |
|---|---|---|
| Browser to rustguac (HTTPS) | Yes | `X25519MLKEM768` preferred. Current Chrome, Edge, Firefox and Safari support it. |
| Reverse proxy in front of rustguac | Depends on the proxy | HAProxy and nginx built on OpenSSL 3.5 or newer (Debian 13) offer `X25519MLKEM768` by default. |
| rustguac to guacd (`guacd_cert_path`) | Yes | Both ends support `X25519MLKEM768` (guacd uses OpenSSL 3.5 on Debian 13). |
| rustguac to Vault/OpenBao and the OIDC provider | If the server supports it | `X25519MLKEM768` is offered on every outgoing HTTPS connection. |
| SSH jump hosts (tunnels) | If the jump host supports it | `mlkem768x25519-sha256` (OpenSSH 9.9 and newer) and `sntrup761x25519-sha512` (OpenSSH 9.0 and newer) are offered first. |
| Web sessions | If the website supports it | The browser in the session does its own TLS to the website. rustguac's proxy passes it through unchanged. |
| guacd to RDP servers | Depends on the server | guacd's RDP client (FreeRDP on OpenSSL 3.5) offers `X25519MLKEM768` over TLS 1.3. Whether it is used depends on the server's TLS stack. |
| guacd to SSH servers | No | guacd's SSH client (libssh2 1.11) has no post-quantum key exchange. The strongest it offers is `curve25519-sha256`. |
| guacd to VNC servers (VeNCrypt TLS) | Not verified | Treat it as classic. Plain VNC has no encryption of its own; reach it over a jump host or VPN. |

SSH sessions from guacd to their targets are the gap. Closing it needs post-quantum key exchange in libssh2, or rustguac making those connections itself, and neither is planned. If you need it, please [open an issue](https://github.com/sol1/rustguac/issues). Meanwhile, routing SSH sessions through a jump host adds a post-quantum layer between rustguac and the jump host. From the jump host to the target, the session is protected only by guacd's classic exchange.

## Network allowlists (SSRF protection)

All session targets are validated against CIDR allowlists before connections are made. A hostname passes when it resolves to at least one address inside an allowed range; addresses outside the allowlist are ignored, so a dual-stack host whose IPv6 address is not listed still works over IPv4.

Built-in rules apply to every list, for every session type and for rustguac's web proxy:

- **A catch-all entry does not cover loopback, link-local, unspecified or cloud metadata addresses.** `0.0.0.0/0` and `::/0` mean "any host out there", not the services on the rustguac machine or the cloud instance's credentials: they do not admit `127.0.0.0/8`, `::1`, `169.254.0.0/16` (which holds the cloud metadata service at `169.254.169.254`), `fe80::/10`, the other metadata addresses (AWS `fd00:ec2::254`, GCP `fd20:ce::254`, Alibaba Cloud `100.100.100.200`, Azure `168.63.129.16`), `0.0.0.0/8` or `::`. The same goes for any entry wider than a `/8` (IPv4) or a `/10` (IPv6), so a catch-all split in halves (`0.0.0.0/1` and `128.0.0.0/1`) or `fc00::/7` does not admit them either. To reach one of these, list it in an entry at least that narrow, for example `127.0.0.0/8` (the default lists do) or `169.254.169.254/32`.
- **IPv4-mapped IPv6 addresses are checked as IPv4.** `::ffff:10.0.0.5` is matched against the IPv4 entries, because a connection to it goes to `10.0.0.5`. So `::/0` admits IPv6 only, not every IPv4 address in mapped form.
- **`127.0.0.2` is never a target**, whatever the lists say (see below).

**Upgrading from 1.17.3 or earlier:** a list that relied on `0.0.0.0/0` or `::/0` to reach loopback or link-local addresses (a web session to a service on the rustguac host, say) now refuses them. Add the range explicitly, e.g. `web_allowed_networks = ["0.0.0.0/0", "::/0", "127.0.0.0/8", "::1/128"]`. A list that named only `::ffff:` mapped forms of IPv4 addresses needs the IPv4 ranges instead. From 1.17.4 the same applies to entries wider than a `/8` or `/10` and to the Alibaba, Azure and GCP metadata addresses. Lists that name specific ranges, including the defaults, behave as before.

```toml
ssh_allowed_networks = ["127.0.0.0/8", "::1/128", "10.0.0.0/8"]
rdp_allowed_networks = ["127.0.0.0/8", "::1/128", "10.0.0.0/8"]
vnc_allowed_networks = ["127.0.0.0/8", "::1/128", "10.0.0.0/8"]
web_allowed_networks = ["127.0.0.0/8", "::1/128"]
```

**Default: localhost only** — all four default to `["127.0.0.0/8", "::1/128"]`, preventing SSRF attacks out of the box.

What each list covers:

| List | Checked |
|------|---------|
| `ssh_allowed_networks` | SSH targets. For ad-hoc sessions from non-admins, also the first jump host (rustguac dials it directly) and the SSH host-key probe |
| `rdp_allowed_networks` | RDP targets |
| `vnc_allowed_networks` | VNC and SPICE targets. For ad-hoc sessions from non-admins, also the Proxmox VE API URL and the SPICE proxy that Proxmox returns |
| `web_allowed_networks` | Web sessions. Container mode: every address a page connects to, checked by rustguac's proxy. Host mode: the host in the starting URL |

rustguac's own loopback address, `127.0.0.2`, is never a target, whatever the lists say. The VNC servers of web session browsers, the DevTools relays for container-mode login scripts, and jump-host tunnels listen there rather than on `127.0.0.1`, so no session can be pointed at another user's browser or tunnel. Don't run anything else on `127.0.0.2` on a rustguac machine.

Host mode is the exception that needs extra care: Chromium binds its DevTools port (for login scripts, `cdp_port_range_start`..`cdp_port_range_end`, default 9200-9299) on `127.0.0.1` only, and keeps it open for the life of the browser, and a host-mode browser shares the machine's loopback interface. So every host-mode browser is started with `--host-rules` that keep it off the DevTools range on `127.0.0.1`, `localhost` (and `*.localhost`) and `::1`, off `127.0.0.2` except its own jump-host tunnel, and off `0.0.0.0`, `::` and IPv4-mapped addresses, for the starting URL and for everything a page or the user opens later. Container-mode browsers' proxy refuses the same DevTools range. Before 1.17.4, a host-mode browser could open another session's DevTools page and take over that user's browser, and reach other sessions' tunnels on `127.0.0.2`.

These rules match the host as written in the URL, not the address it resolves to, so in host mode they do not stop a DNS name that resolves to `127.0.0.2` (a public wildcard DNS service such as `127.0.0.2.nip.io` does this): a host-mode browser can still reach other sessions' jump-host tunnels that way. The DevTools ports are not reachable like that, because Chromium's DevTools server refuses requests whose `Host` is not an IP address or `localhost`. An entry's `allowed_domains` limits host mode to the names it lists. Container mode, the default, is not affected: its proxy checks every address a name resolves to and never connects to `127.0.0.2`. If users you do not trust with each other's tunnels open host-mode web sessions, move those entries to container mode or give them `allowed_domains`.

Jump hosts and Proxmox clusters in connection entries, and in sessions created by admins, are not checked against the lists (they still may not be `127.0.0.2`): admins configure those, and bastions and clusters commonly sit outside the target networks. The extra checks stop a poweruser from using an ad-hoc session or the host-key probe to reach arbitrary addresses.

SSH, VNC, RDP and SPICE connections, and the SPICE proxy that Proxmox VE returns, are made to the address that was checked rather than to the hostname, so a name cannot resolve to an allowed address for the check and to another address for the connection. A name with several addresses, or one whose DNS answer changes between lookups, is enough to try that, so it matters even for names nobody has tampered with.

RDP and SPICE servers check their TLS certificate against the name they are given, and RDP's Kerberos builds the server's principal name from it, so for those two the name is kept where it can be. An RD Gateway is handled the same way as the RDP server (from 1.17.4; before, an entry's gateway name was always handed on):

- **Connection entries and admin sessions** keep the hostname when every address it resolves to is inside the allowlist. If any address is outside it, rustguac connects to the checked address instead and logs a warning; list all of the host's addresses, or use an address in the entry, if the certificate or Kerberos then fails.
- **Ad-hoc sessions from non-admins** always connect to the checked address. An RDP or SPICE server certificate issued for a name then does not match: enable **Ignore certificate** (or give the SPICE certificate subject), or use a connection entry. Kerberos (`auth_pkg = "kerberos"`) cannot work by address, so such a session is refused with a message saying so; use NTLM or negotiate, or a connection entry.

Web sessions in container mode are checked by rustguac's proxy for every connection, pinned to the address it checked. In host mode only the starting URL is checked and the browser resolves names itself. Targets reached through jump hosts are resolved by the bastion, so only the first jump host is checked locally.

### Ad-hoc sessions from non-admins

A session a poweruser creates from their own request (**Connect to a host** (beside the search box on every page), `POST /api/addressbook/adhoc/connect`, `POST /api/sessions`, or `GET /api/connect` without an entry) is not a connection entry, so it gets none of an entry's trust. Besides the allowlist checks above, which cover every target the entry editor can name, SPICE, Proxmox VE and jump hosts included:

- Settings an admin makes on an entry are ignored when a poweruser sends them: recording attribution and rotation (`address_book_entry`, `max_recordings`), typescript recording, sharing, Wake-on-LAN, a Kerberos credential cache path on the rustguac host, a Kerberos KDC URL (`kdc_url`), a SPICE proxy (`spice_proxy`), and a fixed VDI account (`container_username` / `container_password`). guacd connects to a KDC or SPICE proxy itself and no allowlist covers them, so only an entry or an admin may name one, and even then not `127.0.0.2`. A VDI session always runs in the caller's own container, with the caller's own home directory.
- A VDI session takes no environment variables from the caller, and its image is one from `[vdi] allowed_images` or else `[vdi] default_image`, never any image the caller names (see [Ad-hoc VDI sessions](vdi.md#ad-hoc-vdi-sessions)).
- Site-wide recording cannot be switched off for the session, and a drive disabled in `[drive]` cannot be switched on.
- VDI CPU, memory and idle timeout are capped at the `[vdi]` defaults.

Admins (an admin API key included) and connection entries are trusted to set all of these.

An ad-hoc connection may use [credential variables](credential-variables.md), but only the caller's own: they are resolved server side from the caller's My Credentials, and the values are never sent to the browser. [Folder default credentials](credential-variables.md#folder-default-credentials) never apply to one, since they belong to a folder and an ad-hoc connection has none.

## Authentication

rustguac supports two parallel authentication paths. See [Roles and Access Control](roles-and-access-control.md) for the full role system.

### API key authentication

- Keys are 256-bit random values (64 hex characters)
- Stored as SHA-256 hashes in SQLite — the plaintext key is only shown once at creation
- Supported in `Authorization: Bearer <key>`, `X-API-Key: <key>` headers, and a `?key=<key>` query parameter on pages and the WebSocket. Prefer the headers: a key in a URL can end up in browser history and proxy logs. The web UI never puts one there
- Optional IP allowlist (comma-separated CIDR ranges)
- Optional expiry timestamp (ISO 8601)
- A key without a role holds every permission; a key given a role (`add-admin --role`) holds only that role's

### OIDC session authentication

- Session tokens are 256-bit random values, stored in SQLite with a TTL
- Cookie: `rustguac_session` with `HttpOnly`, `Secure` (when TLS enabled), `SameSite=Lax`
- Configurable TTL (default: 24 hours)
- PKCE and nonce validation on every login flow
- Works with any OIDC provider (Authentik, Keycloak, Okta, Azure AD, Google, etc.)

### User API token authentication

User API tokens provide OIDC users with long-lived API credentials for automation and scripting, without sharing their OIDC session or admin API keys.

**Token format and storage:**

- Tokens are 60 hex characters with a `rgu_` prefix (e.g., `rgu_a1b2c3...`)
- Stored as SHA-256 hashes in SQLite — the plaintext token is shown once at creation and cannot be retrieved
- The `rgu_` prefix allows secret scanners and log monitoring tools to identify leaked tokens
- Token validation uses constant-time hash comparison (SHA-256 matching via SQLite query) to prevent timing attacks

**Effective role computation:**

When a user API token authenticates, the effective role is computed as `min(user_current_role, token_max_role)`. This means:
- If an admin demotes a user from poweruser to operator, all their existing tokens are immediately restricted to operator-level access
- The `max_role` cap on a token cannot grant more access than the user currently has
- Role evaluation happens at authentication time, not at token creation time
- A token made for another user records who made it, and is refused while its owner holds any permission its maker doesn't, or while its maker is disabled or gone. A token acts as its owner, so this is checked on every request, not only when the token is made

**Token lifecycle security:**

| Control | Implementation |
|---------|---------------|
| Creation | poweruser+ self-service; admin can create for any user |
| Revocation | immediate; hash deleted from database |
| Expiry | optional ISO 8601 timestamp, checked at authentication time |
| Disabled users | tokens for disabled users are automatically rejected |
| User deletion | all tokens cascade-deleted when user is removed |
| Cleanup | expired tokens are purged hourly by background task |

**Attack surface and mitigations:**

| Threat | Mitigation |
|--------|-----------|
| Token theft / leakage | `rgu_` prefix enables automated secret scanning; short token lifetime recommended; tokens can be revoked immediately |
| Privilege escalation via token | effective role is always `min(user_role, max_role)`; demoting the user restricts all their tokens. A token can't create another token, and a token made for someone else works only while its maker holds everything its owner holds |
| Brute-force token guessing | 240 bits of entropy (60 hex chars), which makes guessing infeasible regardless of rate limiting |
| Token abuse after user offboarding | user deletion cascade-deletes all tokens; disabling a user blocks all their tokens. Removing a user at the identity provider doesn't: tokens keep the groups from their last sign-in, so disable or delete leavers in rustguac too |
| Lateral movement from stolen token | tokens inherit the user's identity — all actions are logged with the user's email and client IP |
| Audit evasion | token creation and revocation are logged in `token_audit_log` with IP addresses; each token records when it was last used |

**Audit logging:**

All token operations are recorded in a dedicated `token_audit_log` table:
- **created** — token creation (by self-service or admin), with max_role and expiry details
- **revoked** — token revocation (by owner or admin), logged with revoker identity
- **admin_revoked** — admin revocation of another user's token

Audit logs are retained for 90 days and cleaned up hourly. Admins can view the log via the Admin UI or `GET /api/admin/token-audit`.

## Rate limiting

The OIDC login and callback routes are always rate limited, at 1 request per second per client IP with a burst of 20.

Setting `rate_limit = true` adds per-IP limits to the rest of the application. It is off by default, since deployments behind a reverse proxy usually limit there:

| Endpoint group | Rate | Burst |
|---------------|------|-------|
| API routes (including requests that fail authentication) | 20/sec | 100 |
| Session creation | 2/sec | 10 |
| WebSocket connections | 5/sec | 50 |

Every limiter keys on the resolved client IP. Forwarded headers are honoured only from `trusted_proxies`, so a client cannot get a fresh allowance by sending a different `X-Forwarded-For` on each request. Behind a proxy, set `trusted_proxies`, or every user shares the proxy's allowance.

## Security headers

All responses include the following headers:

| Header | Value |
|--------|-------|
| Content-Security-Policy | `default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self' wss: ws:; img-src 'self' data: blob:; frame-ancestors 'none'` |
| X-Frame-Options | `DENY` |
| X-Content-Type-Options | `nosniff` |
| Strict-Transport-Security | `max-age=31536000; includeSubDomains` (when TLS enabled) |
| Referrer-Policy | `strict-origin-when-cross-origin` |
| Permissions-Policy | `camera=(), microphone=(), geolocation=()` |

The one exception to the framing headers is described below.

### Framing and clickjacking

Clickjacking is when another site loads a page in an invisible frame and lines it up under something harmless, so a visitor's clicks and keystrokes land on the framed page while they are logged in. For most applications that means a stray click on a button. For rustguac it would be worse: a framed **live session** would pass the visitor's keystrokes and clicks to a remote server. So by default no rustguac page can be framed by anyone, including rustguac itself (`frame-ancestors 'none'`, `X-Frame-Options: DENY`).

**The exception: fullscreen on connect.** A browser only lets the tab that received the click go fullscreen. To open a session fullscreen on the Connect click, rather than in a new tab that needs a second click, the Connections page puts its own tab into fullscreen and loads the session in a frame inside it. For that one case, and only for it, the session client page is served with `frame-ancestors 'self'` and `X-Frame-Options: SAMEORIGIN`:

- Only the client page of a session opened from a saved entry with **Open in fullscreen on connect** turned on. That is an admin setting on the entry, so framing is opt-in per entry: with no such entries, nothing in rustguac can be framed.
- Only by pages on the rustguac origin. Every other site is still refused, exactly as for every other page.
- Never an ad-hoc session (whatever its request says), a normal entry's session, an unknown or ended session, or any other page (Connections, Admin, Tokens, Recordings and the rest).
- Someone joining such a session through a share link loads the same client page, so it is frameable by the rustguac origin too.

The **⧉** (new window) button never uses a frame.

We weighed four approaches before settling on this one:

| Approach | For | Against |
|---|---|---|
| Deny all framing | Nothing to reason about | Fullscreen on connect needs a new tab and a second click, and the session resizes after it starts |
| Allow same-origin framing for every page | One simple rule | Every page, including Admin and Tokens, becomes frameable by any page on the origin, though only the client needs it |
| Allow it for the client page only | Management pages stay unframeable | Every session's client is frameable, though only fullscreen entries need it |
| Allow it per session, for fullscreen-on-connect entries only (chosen) | Smallest exposure; off unless an admin turns it on for an entry | One more rule in the server |

**What is left.** Same-origin framing is only a risk if something other than rustguac can put a page on the rustguac origin. Nothing does today: files downloaded from a session are saved to disk, never opened as pages; recordings are played by rustguac's own script; web sessions are streamed as pixels, not rendered. An XSS flaw would already allow anything framing could. The case to avoid is a **shared origin**: if rustguac is served at `/` on the same host and port as another application (for example another app at `/grafana/` behind the same reverse proxy), that application's pages count as the same origin. Give rustguac its own hostname. To rule framing out entirely, leave **Open in fullscreen on connect** off on every entry.

## Audit logging

rustguac logs security-relevant events via the `tracing` framework:

- Authentication failures (API key, user token, and OIDC)
- Session creation, connection, and termination
- WebSocket connect/disconnect events
- Admin operations (user management, key rotation)
- Client IP addresses (resolved via trusted proxies)

Additionally, user API token operations are logged to a persistent `token_audit_log` database table (see [User API token authentication](#user-api-token-authentication) above). This provides a queryable audit trail for token creation and revocation, retained for 90 days. Each token also records when it was last used.

## Session security

- **Pending timeout** — sessions that don't receive a WebSocket connection within 60 seconds (configurable) are automatically cleaned up
- **Maximum duration** — active sessions are terminated after 8 hours (configurable) to prevent abandoned sessions
- **Session ownership** — non-admin users can only terminate their own sessions. Only the user who created a session can make its first (owner) connection; admins cannot claim another user's pending session, and watch live sessions through shadow tokens instead
- **Share tokens** — each shareable session has two share URLs, one view-only and one with keyboard and mouse control, valid until the session ends. View-only is enforced by guacd, which ignores input from a view-only participant

### Shared sessions

A session keeps running while anyone is still connected to it. When the owner leaves, a participant who joined through a share link or a shadow token can carry on, so everything a joiner does is recorded too:

- The owner's connection is recorded in `<session id>.guac`, as before.
- A joiner with keyboard and mouse control (the collaborative share link, or a shadow token) gets a recording of their own, `<session id>.<n>.guac`, written for as long as they are connected and numbered in the order they joined. It starts with the whole screen as it was when they joined, so it plays back on its own. Its `.meta` names the joiner (`share link from <address>` or `shadow by <admin> from <address>`), and the recordings list returns that as `joiner`. The owner is still the recording's `user`.
- A view-only joiner is not recorded separately: guacd ignores their input, so they cannot change the session.
- The session history row stays open until the last participant leaves, and counts the joiners (see [Reports](reports.md#session-history)).

Joiner recordings follow the same `[recording]` settings and rotation as the owner's, and are never rotated away while they are being written. An entry's **Max recordings to keep** counts sessions, not files: a session's joiner recordings go with its owner's, are deleted together with it, and never push the owner's recording or other sessions' out of the count (before 1.17.4 each joiner file counted, so with a limit of 1 the owner's recording was deleted, and a share-link holder who reconnected repeatedly could push out other sessions' recordings). Per-entry rotation also skips every session whose recording is still being written. To stop a session outliving its owner, end it from **Active Sessions** (or `DELETE /api/sessions/:id`), which disconnects every participant.

## Clipboard control

Clipboard copy (server → client) and paste (client → server) can be independently disabled per connections entry. This uses guacd's native `disable-copy` and `disable-paste` parameters, which work for all session types (SSH, RDP, VNC, and web browser sessions).

Use cases:
- **Disable copy** — prevents users from copying data out of sensitive sessions (data loss prevention)
- **Disable paste** — prevents users from pasting potentially malicious content into remote sessions
- **Disable both** — fully isolates the clipboard between the local browser and the remote session

## Web session hardening

Since 1.16 web sessions run in containers by default. Each browser container has no network (its only way out is rustguac's filtering proxy, which applies the entry's `allowed_domains` and `web_allowed_networks` to every connection), runs as the `rustguac` user's uid with all capabilities dropped, `no-new-privileges`, a read-only root, resource limits and a seccomp profile, and is removed with everything in it when the session ends (after a disconnect, once `[web] idle_timeout_mins` has passed without a reconnect by the same user to the same, unchanged entry). See [Web sessions: How container mode works](web-sessions.md#how-container-mode-works) and [Container hardening](web-sessions.md#container-hardening).

Starting containers needs Docker access (the `docker` group), which is as good as root on the rustguac machine; rootless Podman as the `rustguac` user avoids that. See [Docker access and security](web-sessions.md#docker-access-and-security).

The rest of this section describes host mode (`[web] default_mode = "host"`, or an entry set to run on this host), where Chromium runs on Xvnc on the rustguac machine with these layers:

### Chromium managed policy

A managed policy is installed at `/etc/chromium/policies/managed/rustguac.json` that restricts Chromium's capabilities. **This policy is global** — it affects all Chromium instances on the machine, not just rustguac sessions. Do not install rustguac on a machine where you want to use Chromium for normal browsing.

Policies applied:

| Policy | Value | Effect |
|--------|-------|--------|
| `AllowFileSelectionDialogs` | `false` | Blocks file open/save dialogs (prevents filesystem browsing) |
| `PasswordManagerEnabled` | `false` | No offer to save passwords (each session's profile is thrown away); passwords autofill provides are still filled in |
| `ImportSavedPasswords` | `false` | Blocks password import UI (which exposes a file browser) |
| `DeveloperToolsAvailability` | `0` | DevTools/CDP allowed (needed for login scripts). Users can't open the DevTools UI: `chrome://*` is in URLBlocklist, and `--host-rules` keep every host-mode browser off the DevTools ports (see [Network allowlists](#network-allowlists-ssrf-protection)). |
| `CommandLineFlagSecurityWarningsEnabled` | `false` | Hides Chromium's "unsupported command-line flag" bar, which `--host-rules` would otherwise show in every host-mode session |
| `DownloadRestrictions` | `3` | Blocks all downloads |
| `PrintingEnabled` | `false` | Disables printing |
| `EditBookmarksEnabled` | `false` | Prevents bookmark editing |
| `BrowserSignin` | `0` | Disables browser sign-in |
| `SyncDisabled` | `true` | Disables Chrome Sync |
| `ExtensionInstallBlocklist` | `["*"]` | Blocks all extension installation |
| `URLBlocklist` | `file://*`, `chrome://*`, etc. | Blocks dangerous URL schemes |

### Per-entry domain allowlisting

Connections entries can specify an `allowed_domains` list. When set, Chromium can only reach those domains (plus localhost, apart from the DevTools ports). All other domains are blocked via Chromium's `--host-rules` flag, which prevents DNS resolution for non-allowed hosts.

Subdomains are automatically included — adding `example.com` allows `*.example.com` as well.

**Important:** The `allowed_domains` field restricts which domains the browser can reach. This is separate from the server-side `web_allowed_networks` CIDR allowlist, which controls which target hosts rustguac will connect to when creating sessions. Both can be active simultaneously:

- `web_allowed_networks` — server-side CIDR filter applied at session creation time (controls what the rustguac server is allowed to connect to)
- `allowed_domains` — client-side DNS restriction applied inside Chromium at runtime (controls what sites the user can navigate to within the browser session)

### Profile isolation

Each web session gets a unique Chromium profile directory (UUID-based path in `/tmp/`). The profile is created fresh before launch and deleted when the session ends, or `[web] idle_timeout_mins` after a disconnect if the user doesn't reconnect. Credentials stored in the autofill database exist only that long.

### Sandbox

Chromium runs with its normal sandbox enabled. The `--no-sandbox` flag is not used. Chromium isolates its renderers in their own user, PID and network namespaces, and falls back to the SUID `chrome-sandbox` helper only where it cannot create them. If neither can start, Chromium refuses to run and the web session fails with an error that names the cause; it never runs unsandboxed.

Under Docker, the default seccomp profile blocks these namespaces. Run the container with the narrow profile shipped in `contrib/docker/seccomp-chromium.json` rather than `seccomp=unconfined`; see [Web sessions: Running under Docker](web-sessions.md#running-under-docker).

## File permissions

| Path | Mode | Owner |
|------|------|-------|
| Drive directories | 0750 (rwxr-x---) | rustguac:rustguac |
| LUKS device file | 0600 (rw-------) | rustguac:rustguac |
| Recording files | 0640 (rw-r-----) | rustguac:rustguac |
| Recording directory | 0750 (rwxr-x---) | rustguac:rustguac |
| TLS private key | 0600 (rw-------) | rustguac:rustguac |

## SQL injection protection

All database queries use parameterised statements via rusqlite's `params!` macro. No string concatenation is used in SQL queries.

## Path traversal protection

Recording file access validates filenames to block path traversal (`/`, `\`, `..`). The Vault connections also validates entry and folder names (alphanumeric, hyphens, underscores, dots only; length 1-64).

## XSS protection

The web UI uses DOM API methods (`createElement`, `textContent`, `appendChild`) instead of `innerHTML` for user-supplied content. Combined with the CSP header, this prevents cross-site scripting.

## Body size limits

HTTP request bodies are limited to 64KB to prevent memory exhaustion attacks.

## Connection limits

A connection that opens and then sends nothing, or sends its request head a byte at a time, is closed after `http_header_timeout_secs` (default 30). The same limit applies between requests on a kept-alive HTTP/1.1 connection, so an idle one is closed after that long too; browsers and proxies open a new one when they need it. An HTTP/2 connection (over HTTPS, or h2c from a proxy) with no request in progress is closed after the same time; a request counts as in progress until its whole response has been sent, so long polls and downloads are not cut, and a connection carrying a WebSocket session is left open. A request body must arrive in full within `http_body_timeout_secs` (default 60) of its request head; bodies are at most 256 KB, so that allows links down to about 4 KB/s. Downloads (response bodies) have no time limit. Once a connection is a WebSocket session it is past its request head and body, and none of these limits apply. Over HTTPS the TLS handshake has its own 10-second limit. Before 1.17.4 neither listener had these limits, so anyone who could reach the port could hold connections open, by never finishing a request head, by trickling a request body, or by leaving an HTTP/2 connection idle, until rustguac ran out of file descriptors and stopped accepting new ones.

Every connection and every session's guacd stream is a file descriptor. At start-up rustguac raises its soft open-file limit to the hard limit and logs the result (`Open file limit`). The packaged systemd unit and `install.sh` set `LimitNOFILE=65536`. Under Docker the hard limit is whatever the daemon gives containers; set one explicitly with `--ulimit nofile=65536:65536` (Compose: `ulimits: { nofile: 65536 }`).

Behind a reverse proxy that reuses upstream connections (nginx `keepalive` in an `upstream` block, HAProxy connection reuse), keep the proxy's idle time for upstream connections below `http_header_timeout_secs`, or the proxy may send a request down a connection rustguac has just closed.

## Trusted proxy support

When `trusted_proxies` is configured, rustguac extracts the real client IP from the `X-Forwarded-For` header for connections originating from trusted proxy CIDRs. This ensures correct IP allowlists, rate limiting and audit logging behind reverse proxies.

The header is read from the right, skipping addresses that are themselves trusted proxies. The leftmost entry is never trusted on its own, because a proxy that appends to an incoming header passes along whatever the client put there.

```toml
trusted_proxies = ["127.0.0.1/32"]
```

## Credential handling

- **Vault credentials** — connections entries are read server-side from Vault. Connection passwords and private keys are never sent to the browser.
- **SSH tunnel credentials** — jump host passwords and private keys are stored in Vault alongside the connections entry. They are read server-side when establishing the tunnel chain and are never sent to the browser. For ad-hoc connections, jump host credentials are provided in the request and exist only in memory during tunnel setup.
- **API keys** — only the SHA-256 hash is stored. The plaintext key is shown once at creation and cannot be retrieved.
- **User API tokens** — same SHA-256 hash storage as admin API keys. The `rgu_` prefix enables secret scanning. Plaintext shown once at creation only.
- **OIDC client secret** — can be provided via `OIDC_CLIENT_SECRET` environment variable instead of the config file.
- **LUKS encryption key** — stored in Vault, passed to cryptsetup via stdin (never on the command line or on disk).
- **Ephemeral SSH keys** — the private key exists only in memory during the guacd handshake. It is never stored on disk or returned by the API.
