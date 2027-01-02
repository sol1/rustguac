# Web Browser Sessions

Web sessions give users a full browser running on the server, streamed to their own browser via the Guacamole protocol. The user sees and interacts with a real browser without installing anything locally.

This is useful for:

- **Controlled web access**: give operators access to specific internal web applications without exposing credentials or granting direct network access
- **Credential isolation**: passwords and session cookies stay server-side, never reaching the user's machine
- **Kiosk-style portals**: lock the browser to a specific site with domain allowlisting
- **Automated login**: pre-fill credentials via native autofill or run a login script so the user lands on an authenticated page

## Two modes

| | Container mode (default) | Host mode |
|---|---|---|
| Where the browser runs | A container per session, removed when the session ends | Xvnc and Chromium as the `rustguac` user on the rustguac machine |
| Browsers | Chromium or Firefox | Chromium |
| Network | None of its own. Everything goes through rustguac's filtering proxy | The rustguac machine's network |
| `allowed_domains` | Enforced by rustguac's proxy | Enforced inside Chromium (`--host-rules`) |
| `web_allowed_networks` | Checked for every address a page connects to | Checked for the URL's host when the session starts |
| Needs | Docker or Podman ([see Podman](#podman)) and the browser images | `tigervnc-standalone-server`, `chromium`, `x11-utils` |

**Container mode is the default since 1.16**, with or without a `[web]` section in `config.toml`. Host mode is still supported: set `[web] default_mode = "host"` to make it the default, or choose it per entry. An entry's **Runs in**, **Browser**, **Proxy route** and **Filtering** settings each default to the site setting. See the [`[web]` section](configuration.md#web-section) for every setting and its default.

### Upgrading from 1.15 or earlier

**Web entries switch to container mode on upgrade** unless `config.toml` says otherwise, including on servers with no `[web]` section. There is no automatic fallback: if containers can't run, web sessions fail (SSH, RDP, VNC and VDI are not affected). Before upgrading a server that runs web sessions, do one of these.

**Run containers:**

1. Install Docker and let rustguac use it: `sudo usermod -aG docker rustguac`. (Or Podman; see [Podman](#podman).)
2. On Ubuntu 23.10 or later, load the AppArmor profile; see [AppArmor](#apparmor).
3. Upgrade and restart rustguac. It pulls the default browser's image (about 900 MB) in the background as it starts; the log says `Pulled web session image`. To pull in advance instead, see [Images](#images).
4. Check the admin page's **Web Sessions** card, then open a web entry or two and go through the list below.

**Or keep the old behaviour**, Chromium on the rustguac machine, before upgrading:

```toml
[web]
default_mode = "host"
```

You can then move entries over one at a time with each entry's **Runs in** setting, or the other way round: keep containers as the default and set **Runs in: This host** on an entry that needs host mode.

**The rustguac Docker image** has no `[web]` section in its default config, so it uses container mode too. It needs the host's Docker socket and the socket directory mounted, see [rustguac itself in Docker](#rustguac-itself-in-docker), or `default_mode = "host"` in your config.

The .deb prints a reminder when `config.toml` has no `[web]` section, and the admin page's **Web Sessions** card warns until one is added or containers work. In 1.16 the .deb no longer installs Chromium and TigerVNC itself (they are Recommends); an upgrade keeps them.

#### What can behave differently in container mode

Check these for your entries. Each has a fix that keeps container mode.

- **Pages that load from other networks.** `web_allowed_networks` used to be checked once, for the URL's host. rustguac's proxy now checks it for every connection the page makes. If it lists only internal ranges, an internal app that loads scripts or fonts from a public CDN, or signs in through a cloud identity provider (Entra ID, Okta, Google), now loses those requests: pages look broken or the login stops. Add the networks the app needs, or allow wider networks and narrow each entry with `allowed_domains`, which the proxy also enforces. The log names every refused host and address, with the session ID.
- **`allowed_domains` and localhost.** Host mode always allowed `127.0.0.1`. In container mode a `localhost` URL is the rustguac machine and must be in the entry's allowed domains like any other host. rustguac's own listening address and guacd are always refused.
- **An outbound proxy.** If the rustguac machine reaches the web only through a proxy, and host-mode Chromium picked it up from `http_proxy`/`https_proxy` in rustguac's environment, rustguac's proxy does not use those variables. Name the proxy in `[web.upstreams]` and set `[web] proxy`; see [Using Squid](#using-squid).
- **Internal CAs.** A CA that host-mode Chromium trusted on the rustguac machine is not trusted inside the containers. Add it to `[web] ca_certs`, or to an entry's **Trusted CA certificates**; see [Trusting an internal CA](#trusting-an-internal-ca).
- **Your own Chromium policy.** Changes made to `/etc/chromium/policies/managed/rustguac.json` don't reach the containers, which get a policy written per session. Use the entry's **Browser settings**, including **Extra browser policy**.
- **Login scripts.** CDP scripts (Playwright, Puppeteer, curl to DevTools) work unchanged. Scripts that drive the X display directly, for example with `xdotool`, work in host mode only. Firefox entries can't use login scripts or autofill.
- **Fonts.** The images have DejaVu, Liberation, Noto Color Emoji and WenQuanYi (CJK). Fonts installed on the rustguac machine aren't in the containers; build your own image if you need others (see [Images](#images)).

The browser's time zone is the rustguac machine's, as in host mode.

#### What changes even if you stay on host mode

- **A disconnected browser is kept for 3 minutes**, so reconnecting to the same entry brings back the same page. Set `[web] idle_timeout_mins = 0` for the old behaviour. See [Reconnecting after a disconnect](#reconnecting-after-a-disconnect).
- **Stopping rustguac** ends sessions cleanly and marks them "interrupted" in the history, instead of killing them at once.

#### Docker access and security

Being in the `docker` group lets the `rustguac` user control Docker, which is as good as root on that machine. rustguac only ever starts the containers described in [Container hardening](#container-hardening), but a compromise of rustguac would be a compromise of the machine. VDI has always needed the same access. Where that matters, run the browser containers on rootless Podman as the `rustguac` user ([Podman](#podman)), which needs no root-level access, or keep host mode.

## How container mode works

```
User's browser
    │ WebSocket (Guacamole protocol)
    ▼
rustguac ──────────── guacd ── VNC ── loopback relay ──┐
    ▲                                                  │
    │ proxy.sock (filtering proxy)          vnc.sock   │
    │                                                  ▼
    └──────────────── browser container (no network) ──┘
                      Xvnc + Chromium or Firefox, kiosk mode
```

1. rustguac makes a private directory for the session (`/run/rustguac/web/<session id>`, mode 0700) holding the browser policy, the URL and, for autofill, the profile seed.
2. It starts its filtering proxy on `proxy.sock` in that directory.
3. It starts a container from the browser's image with `network_mode: none`, the directory mounted at `/run/rg`, running as the `rustguac` user's uid.
4. Inside, Xvnc listens on `vnc.sock` and the browser's proxy setting points at a loopback port relayed to `proxy.sock`. The container can reach nothing else.
5. rustguac relays a loopback port to `vnc.sock` for guacd, and the session streams as usual.
6. When the session ends, the container and the directory are removed. Nothing from the session is kept. (After a disconnect it waits `idle_timeout_mins` first, in case the user reconnects; see [Reconnecting after a disconnect](#reconnecting-after-a-disconnect).)

A container is ready in well under a second once its image is on the machine.

### The proxy

Every request from the browser, HTTP or HTTPS (`CONNECT`), goes through rustguac's proxy, which:

1. refuses hosts outside the entry's `allowed_domains` (when set);
2. sends the entry URL's host and port through the entry's SSH tunnel, when it has jump hosts;
3. otherwise resolves the host and connects only to an address inside `web_allowed_networks`, pinned to the address it checked. guacd and rustguac's own listening address are always refused;
4. or, with an upstream proxy route, hands the request to that proxy (see [Squid](#using-squid)).

A `localhost` URL means the rustguac machine, as in host mode. Refused HTTPS requests show the browser's own "This site can't be reached" page (`ERR_TUNNEL_CONNECTION_FAILED` in Chromium); refused plain HTTP requests show a short "Blocked by rustguac" page. Refusals are logged with the session ID and target.

### Using Squid

Name your proxy in `[web.upstreams]`, then pick it as the site default (`[web] proxy`) or per entry (**Proxy route**):

```toml
[web]
proxy = "squid"

[web.upstreams]
squid = "127.0.0.1:3128"
```

- **Filtering on** (default, recommended): rustguac applies the entry's allowed domains first, then hands the request to Squid. Squid resolves and connects, so its own rules decide destinations; rustguac still refuses literal addresses outside `web_allowed_networks`.
- **Filtering off** (`proxy_filter = false`, or **Filtering: Off** on an entry): rustguac relays the browser's traffic to Squid untouched. The entry's allowed domains and `web_allowed_networks` are not applied by rustguac. Squid decides everything.

### Images

rustguac pulls `sol1/rustguac-web-chromium:<version>` and `sol1/rustguac-web-firefox:<version>` (also on ghcr.io), matching its own version. The default browser's image is pulled in the background when rustguac starts (if container mode is the default); any other is pulled the first time it is needed. To pull them in advance:

```bash
docker pull sol1/rustguac-web-chromium:<version>
docker pull sol1/rustguac-web-firefox:<version>
```

The published images are rebuilt whenever Debian ships a Chromium or Firefox ESR update (checked daily), and pushed again under the same tag, with a dated tag (`<version>-<yyyymmdd>`) beside it to go back to. rustguac checks for a newer copy of each image it already has when it starts and then every `image_refresh_hours` (default 24), so browser security fixes reach new sessions without a rustguac upgrade. Sessions already running keep the copy they started with, and a replaced copy is removed once no container uses it. Browser images that `[web.images]` no longer names, such as those of the rustguac version before an upgrade, are removed the same way: any image built from `contrib/web-images` (it carries the `org.rustguac.web.browser` label) counts. If two rustguac instances of different versions share one container runtime, set `pull_images = false` on one of them. To check by hand: `docker pull sol1/rustguac-web-chromium:<version>`.

Set `pull_images = false` if the machine can't reach a registry, and `[web.images]` to use images from your own registry. The Dockerfiles are in [`contrib/web-images`](../contrib/web-images). An image only has to follow the contract in [`contrib/web-images/entrypoint.sh`](../contrib/web-images/entrypoint.sh).

### Container hardening

Each browser container runs with:

- no network (`network_mode: none`);
- the `rustguac` user's uid and gid, never root;
- all capabilities dropped and `no-new-privileges`;
- a read-only root file system, with `/tmp` and the browser's home on tmpfs;
- memory, CPU, process and `/dev/shm` limits (`[web]` settings);
- Docker's default seccomp profile plus `clone`, `unshare`, `setns` and `chroot`, which Chromium's and Firefox's own sandboxes need. The browsers' sandboxes stay on; rustguac never uses `--no-sandbox`.

Containers left behind by a crash are removed when rustguac starts.

### AppArmor

On AppArmor 4 hosts, Docker before 29.10 applies a default profile that stops the browsers' sandboxes from creating their user namespace. The first time a container starts, rustguac checks for this. If the default profile blocks it, browser containers run without AppArmor (the other protections above still apply) and the log says:

```
The container runtime's default AppArmor profile blocks the user namespaces Chromium's and Firefox's sandboxes need ...
```

On Ubuntu 23.10 and later, unprivileged user namespaces are restricted for any program without an AppArmor profile that allows them, so running without AppArmor doesn't help there and rustguac logs that container web sessions will fail. Load the profile below.

To keep AppArmor (or, on Ubuntu, to make container mode work at all), load the profile shipped with rustguac (Docker's default profile plus `userns`) and name it. The .deb and `install.sh` install it as `/opt/rustguac/share/apparmor-rustguac-web`; in a source checkout it is `contrib/web-images/apparmor-rustguac-web`.

```bash
sudo cp /opt/rustguac/share/apparmor-rustguac-web /etc/apparmor.d/rustguac-web
sudo apparmor_parser -r /etc/apparmor.d/rustguac-web
```

```toml
[web]
apparmor_profile = "rustguac-web"
```

### rustguac itself in Docker

From inside the rustguac image, container mode needs the Docker socket and the socket directory mounted from the host at the same path, because the Docker daemon resolves the session directory on the host:

```bash
sudo install -d -m 0700 -o $(docker run --rm --entrypoint id sol1/rustguac:<version> -u rustguac) /run/rustguac/web
docker run ... \
  --group-add $(getent group docker | cut -d: -f3) \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v /run/rustguac/web:/run/rustguac/web \
  sol1/rustguac:<version>
```

`--group-add` lets the image's `rustguac` user use the host's Docker socket; the directory must be owned by the uid rustguac runs as inside its image (the `install` line does both). `/run` is cleared at reboot, so recreate the directory at boot, for example with a `tmpfiles.d` entry. Or set `default_mode = "host"` to run Chromium inside the rustguac container (see [Running under Docker](#running-under-docker)).

### Podman

Podman works through its Docker-compatible socket: point `[web] docker_socket` at it. rustguac asks the runtime what it is and adjusts: Podman is given the seccomp profile as a file (`socket_dir/seccomp.json`), and rootless Podman runs browser containers with `--userns=keep-id`, so they run as the `rustguac` user's own uid and can use its session directory. Tested with Podman 5.4 (Debian 13), rootful and rootless, Chromium and Firefox. The first web session after rustguac starts takes a second or two longer on Podman, which answers rustguac's questions about itself slowly; later sessions start as quickly as on Docker.

Rootful, with the system Podman service: let the `rustguac` group use its socket.

```bash
sudo apt install podman
sudo systemctl edit podman.socket      # add the two lines below
#   [Socket]
#   SocketGroup=rustguac
sudo systemctl enable --now podman.socket
sudo systemctl restart podman.socket
```

```toml
[web]
docker_socket = "/run/podman/podman.sock"
```

Rootless, as the `rustguac` user:

```bash
sudo apt install podman
sudo usermod --add-subuids 200000-265535 --add-subgids 200000-265535 rustguac   # if /etc/subuid has no rustguac line
sudo loginctl enable-linger rustguac
sudo -u rustguac XDG_RUNTIME_DIR=/run/user/$(id -u rustguac) systemctl --user enable --now podman.socket
```

```toml
[web]
docker_socket = "/run/user/<rustguac's uid>/podman/podman.sock"
```

Then pull the images as the `rustguac` user, or let rustguac pull them on the first session.

Rootless Docker is not supported: it maps the `rustguac` user to root inside the container, the browsers refuse to run as root, and it has no equivalent of `keep-id`. rustguac says so when a session starts. Use Docker, Podman, or host mode.

## How host mode works

```
User's browser
    │
    │ WebSocket (Guacamole protocol)
    ▼
rustguac
    │
    │ Guacamole protocol (TCP/TLS)
    ▼
guacd
    │
    │ VNC to localhost
    ▼
Xvnc (virtual display :100–:199)
    │
    └── Chromium (kiosk mode, isolated profile)
            │
            └── https://target-app.example.com
```

1. rustguac allocates an X display number and spawns Xvnc
2. A unique Chromium profile directory is created (`/tmp/rustguac-chromium-{uuid}`)
3. Optionally, the autofill database is pre-populated with credentials
4. Chromium launches on the Xvnc display, navigating to the configured URL
5. guacd connects to the Xvnc display via VNC and streams it to the user
6. Optionally, a login script runs to automate complex login flows
7. When the session ends, Chromium and Xvnc are killed and the profile directory is deleted (after `idle_timeout_mins` when the viewer disconnected; see [Reconnecting after a disconnect](#reconnecting-after-a-disconnect))

## Quick start

### Connections entry

Create a web entry in the connections with at minimum:

| Field | Value |
|-------|-------|
| Type | `web` |
| URL | `https://your-app.example.com` |

Optionally add credentials for autofill or login scripts:

| Field | Value |
|-------|-------|
| Username | `operator@example.com` |
| Password | `secret` |

### API

```bash
curl -X POST https://rustguac.example.com/api/sessions \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "session_type": "web",
    "url": "https://your-app.example.com",
    "width": 1920,
    "height": 1080
  }'
```

### Network allowlist

By default, web sessions can only connect to localhost. To allow external URLs, add the target networks to `web_allowed_networks` in your config:

```toml
web_allowed_networks = ["10.0.0.0/8", "172.16.0.0/12"]
```

In container mode rustguac's proxy applies this to every address a page connects to, not only the URL's host. In host mode it is checked once, for the URL's host, when the session starts. See [Domain allowlisting](#domain-allowlisting) for the per-entry restriction.

To browse any public site, `web_allowed_networks = ["0.0.0.0/0", "::/0"]` is enough: a catch-all entry does not cover loopback, link-local (including the cloud metadata service at `169.254.169.254`) or unspecified addresses, so pages cannot reach services on the rustguac machine or the instance's cloud credentials. List those ranges explicitly if a session needs them. See [Network allowlists](security.md#network-allowlists-ssrf-protection).

### Reconnecting after a disconnect

When the viewer disconnects (a closed tab, a dropped network, a laptop going to sleep), the session's browser is kept for `[web] idle_timeout_mins` minutes, 3 unless set. Connecting to the same entry again in that time brings back the same browser: same page, still logged in, nothing reloaded. After that it is shut down and thrown away as before. This works in both modes.

A kept browser is only handed back when all of these hold:

- the same user connects to the same entry (and the same protocol of a multi-protocol entry);
- the entry's settings and credentials are unchanged since the browser started (an edit, or another password typed at a prompt, starts a fresh browser and shuts down the kept one);
- the browser is still running.

To throw it away instead, use **End session**: in the client's Controls panel while connected, or on the Session Ended screen after a disconnect (which also offers Reconnect). It closes the browser and everything open in it at once. Only the session's owner sees it, not people the session is shared with.

It is not kept when the session ended any other way: ended with End session, from the Sessions page or the API, stopped for exceeding `session_max_duration_secs` (which counts from when the browser first started, so reconnecting doesn't extend it), the browser exiting, or rustguac stopping. Ad-hoc sessions are never kept. A login script doesn't run again on a reconnect, since the browser is already where it left it. The screen keeps the size it started with; the client scales it to a resized window.

Set `idle_timeout_mins = 0` to throw every browser away the moment its viewer leaves. The admin page's Web Sessions card shows the setting and how many browsers are kept right now.

```toml
[web]
idle_timeout_mins = 30
```

### Browser settings per entry

Container mode only. In the editor, expand **Browser settings** under Runs in / Browser. Left empty, rustguac's defaults apply.

| Setting | Default | What it does |
|---------|---------|--------------|
| **Kiosk mode** | On | No address bar, tabs or window controls. Off opens a normal maximised window, where the user can type URLs (still limited by allowed domains and networks). |
| **Blocked URLs** | none | URL patterns the browser refuses, on top of rustguac's own (`file://`, `chrome://`, `about:config` and the like). Chromium [URLBlocklist](https://chromeenterprise.google/policies/#URLBlocklist) / Firefox WebsiteFilter syntax, e.g. `example.com/admin`. |
| **Allowed URLs** | none | Exceptions to the blocked list. |
| **Trusted CA certificates** | none | PEM certificates the browser trusts for this entry, for sites signed by an internal CA. Server-wide CAs go in `[web] ca_certs`. |
| **Extra browser policy** | none | A JSON object of Chromium or Firefox enterprise policies, for anything the other settings don't cover. Keys rustguac sets itself (proxy, DevTools, downloads, printing, sign-in and so on) are ignored, and the log names them. |

Blocked and allowed URLs are a browser-level second layer. Which hosts can be reached at all is decided by rustguac's proxy from allowed domains and `web_allowed_networks`.

In the entry JSON these are one object, every key optional:

```json
"web_policy": {
  "kiosk": false,
  "url_blocklist": ["example.com/admin"],
  "url_allowlist": ["example.com/admin/help"],
  "ca_certs": "-----BEGIN CERTIFICATE-----\n...",
  "extra_json": "{\"HomepageLocation\": \"https://intranet.example.com\"}"
}
```

### Trusting an internal CA

Sites signed by a private CA open without certificate errors once the CA is trusted, and no one has to turn off certificate checks:

```toml
[web]
ca_certs = ["/opt/rustguac/certs/internal-root.pem"]
```

or per entry, in **Browser settings, Trusted CA certificates**. Chromium gets them through its `CACertificates` policy, Firefox through `Certificates.Install`. Container mode only.

### Choosing mode, browser and proxy per entry

The entry editor's **Runs in**, **Browser**, **Proxy route** and **Filtering** settings each start at **Site default**, which follows `[web]` in `config.toml` (the label shows what that currently is). The editor warns when a choice can't run on this server, for example containers chosen with Docker unreachable, or Firefox with host mode.

## Native autofill

For simple login flows (a form with username and password fields), native autofill is the easiest approach. rustguac pre-populates Chromium's built-in password manager database before launch — no scripts, no external runtimes, no CDP.

When the user clicks on a login form, Chromium shows its familiar autofill dropdown with the pre-filled credentials.

The browser never offers to save a password: each session's profile is thrown away when the session ends, so a saved password would never be used again. This doesn't affect autofill.

### Configuring autofill

The `autofill` field on an connections entry is a JSON string containing an array of credential objects:

```json
[
  {
    "url": "https://your-app.example.com",
    "username": "$USERNAME",
    "password": "$PASSWORD"
  }
]
```

| Field | Description |
|-------|-------------|
| `url` | Origin URL that Chromium matches against the login form. Must include the scheme (`https://`). |
| `username` | Username to autofill. Use `$USERNAME` to substitute the entry's username field. |
| `password` | Password to autofill. Use `$PASSWORD` to substitute the entry's password field. |

The `$USERNAME` and `$PASSWORD` placeholders are resolved server-side from the entry's credentials before Chromium launches. You can also use literal values if the credentials differ from the entry's main username/password.

### Multiple autofill entries

For SSO redirect chains where the user is redirected from one site to an identity provider and back, add multiple entries:

```json
[
  {
    "url": "https://app.example.com",
    "username": "$USERNAME",
    "password": "$PASSWORD"
  },
  {
    "url": "https://idp.example.com",
    "username": "$USERNAME",
    "password": "$PASSWORD"
  }
]
```

Chromium will offer autofill on both domains.

### How it works internally

rustguac creates a Chromium profile directory before launch and writes to `Default/Login Data` (a SQLite database that Chromium uses for its password manager). Passwords are encrypted using Chromium's Linux `os_crypt` backend:

1. Derive a 16-byte AES key via PBKDF2 (password `"peanuts"`, salt `"saltysalt"`, 1 iteration, SHA-1)
2. Encrypt with AES-128-CBC, IV = 16 × `0x20` (space characters)
3. Store as `v10` prefix + ciphertext blob

This is Chromium's own obfuscation layer for the headless Linux case (no keyring). It is not a security boundary — the security boundary is that the profile directory is ephemeral (deleted on session end) and only accessible server-side.

### UI

In the connections entry editor, the **Autofill** section provides a visual builder. Click **"Add site"** to add credential rows. The URL field auto-populates with the entry's target URL. Save the entry and the UI serialises the rows to JSON.

## Domain allowlisting

Each connections entry can specify an `allowed_domains` list to restrict which websites the browser can reach. In container mode rustguac's proxy refuses every other host, whatever the page or the user does. In host mode it is enforced inside Chromium via the `--host-rules` flag, which blocks DNS resolution for non-allowed domains.

### Configuring allowed domains

In the connections entry editor, expand the **Allowed Domains** section and add domain names:

```
example.com
cdn.example.com
```

Subdomains are automatically included: adding `example.com` also allows `*.example.com`. `*.example.com` allows subdomains only. In host mode localhost (`127.0.0.1`) is always allowed, apart from the DevTools port range; in container mode a localhost URL is the rustguac machine and must be allowed like any other host.

Each value must be a host name or an IPv4 address:

- a host name is labels of ASCII letters, digits, `-` and `_` separated by dots (`wiki.example.com`, `intranet`), optionally starting with `*.` to allow subdomains only. Enter an internationalised name in its `xn--` form.
- an IPv4 address is written as four plain numbers (`10.0.0.5`), without `*.`.

Nothing else is accepted: no other `*` or `?`, no commas or spaces, no ports, paths or `https://`, no IPv6 addresses, and no other spellings of an address (`127.1`, `0x7f.0.0.1`). Saving an entry, or starting a session through the API, with such a value is refused with a message naming it. In host mode each value becomes a `--host-rules` exception, which Chromium reads as a pattern in a comma-separated list, so a value such as `*` or `a.com, EXCLUDE *` lifted the rules that keep the browser off other sessions' DevTools ports and rustguac's own loopback address.

**Upgrading from 1.17.3 or earlier:** an entry saved with a value that is not accepted still loads in the editor, but saving it is refused until the value is fixed, and connecting to it is refused with the same message. No such value is ever passed to Chromium.

### Two-layer restriction

There are two separate mechanisms that control what a web session can access:

| Layer | Config | Applied | Scope |
|-------|--------|---------|-------|
| **`web_allowed_networks`** | `config.toml` (global) | Container mode: every connection, by rustguac's proxy. Host mode: the URL's host, at session creation | CIDR ranges: controls which addresses can be reached |
| **`allowed_domains`** | Connections entry | Container mode: rustguac's proxy. Host mode: inside Chromium | Domain names: controls which sites the browser can reach |

They don't conflict — both can be active simultaneously for defense in depth:

- `web_allowed_networks` prevents rustguac from initiating connections to disallowed networks (SSRF protection)
- `allowed_domains` prevents the user from navigating to sites outside the allowlist within an already-running session

**Example:** Your config allows `10.0.0.0/8` for web sessions (server-side). An connections entry for the internal wiki sets `allowed_domains: ["wiki.internal.example.com"]`. The session can only reach the wiki — even though the server-side allowlist permits the entire `10.0.0.0/8` range.

### API

```bash
curl -X POST https://rustguac.example.com/api/sessions \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "session_type": "web",
    "url": "https://wiki.internal.example.com",
    "allowed_domains": ["wiki.internal.example.com"]
  }'
```

## Login scripts

For complex login flows that native autofill can't handle (multi-step forms, CAPTCHAs, JavaScript-heavy SPAs, MFA prompts), login scripts provide full browser automation via the Chrome DevTools Protocol (CDP).

A login script is a server-side executable that connects to the already-running Chromium instance, performs login automation, then disconnects — leaving the user on an authenticated page.

### How it works

1. The connections entry specifies a `login_script` filename (e.g., `portal-login.js`)
2. When the session starts, Chromium is launched with `--remote-debugging-port={cdp_port}`. The script is told where to reach it: in host mode that is Chromium itself, on `127.0.0.1`; in container mode it is a relay on rustguac's own loopback address, `127.0.0.2`. In host mode the port stays open for the life of the browser (Chromium can't close it), but no session's browser can reach it: see [Chromium security hardening](#chromium-security-hardening)
3. After Chromium is ready, rustguac spawns the script as a child process
4. The script connects to Chromium via CDP, performs automation, then exits
5. The user watches the automation live (it's all happening on the VNC display) and takes over the authenticated session

### Script interface

**Environment variables:**

| Variable | Description |
|----------|-------------|
| `DISPLAY` | X display number (e.g., `:100`) |
| `RUSTGUAC_CDP_HOST` | Address of the Chrome DevTools Protocol endpoint: `127.0.0.1` in host mode, `127.0.0.2` in container mode |
| `RUSTGUAC_CDP_PORT` | Chrome DevTools Protocol port (e.g., `9200`) |
| `RUSTGUAC_URL` | Target URL |
| `RUSTGUAC_USERNAME` | Username (empty string if not set) |
| `RUSTGUAC_PASSWORD` | Password (empty string if not set) |
| `RUSTGUAC_SESSION_ID` | Session UUID |

**Stdin (preferred for credentials):**

Credentials are also sent as JSON on stdin, which is more secure than environment variables (env vars are readable via `/proc/<pid>/environ` on Linux):

```json
{
  "username": "operator@example.com",
  "password": "secret",
  "url": "https://app.example.com",
  "cdp_host": "127.0.0.1",
  "cdp_port": 9200,
  "session_id": "550e8400-e29b-41d4-a716-446655440000"
}
```

**Requirements:**

- The script must be in the `login_scripts_dir` directory (default: `/opt/rustguac/scripts`)
- The script must be executable (`chmod +x`)
- Path traversal is blocked — the filename is validated against the scripts directory
- Scripts have a timeout (default: 120 seconds, configurable via `login_script_timeout_secs`)
- Script failure is non-fatal — the session continues and the user can log in manually

### Example: Playwright login script

This example uses [Playwright](https://playwright.dev/) to automate a login flow. It reads credentials from stdin, connects to Chromium's CDP endpoint, fills a login form, and disconnects.

A complete, runnable example is in [`contrib/login-scripts`](https://github.com/sol1/rustguac/tree/main/contrib/login-scripts): `demo-shopping-cart.js` logs in to [saucedemo.com](https://www.saucedemo.com) (a public demo shop built for automation testing, user `standard_user`, password `secret_sauce`), adds three items to the cart and opens it, and `setup-playwright.sh` installs Node.js and `playwright-core` into the scripts directory. Create a web entry with the URL `https://www.saucedemo.com`, those credentials and `login_script = demo-shopping-cart.js` to try it.

```javascript
#!/usr/bin/env node
// login-example.js — Playwright login script for rustguac
//
// Install: npm install playwright-core  (in /opt/rustguac/scripts or globally)
// The script uses playwright-core (no bundled browsers) since Chromium is
// already running — it connects via CDP rather than launching a new browser.

'use strict';

const { chromium } = require('playwright-core');

// ── Read credentials from stdin (secure) or env vars (fallback) ─────

async function getCredentials() {
    const stdinData = await readStdin();
    if (stdinData) {
        try {
            const creds = JSON.parse(stdinData);
            return {
                cdpHost:  creds.cdp_host || '127.0.0.1',
                cdpPort:  creds.cdp_port,
                url:      creds.url,
                username: creds.username,
                password: creds.password,
            };
        } catch (e) {
            console.warn('[login] Failed to parse stdin, falling back to env vars');
        }
    }
    return {
        cdpHost:  process.env.RUSTGUAC_CDP_HOST || '127.0.0.1',
        cdpPort:  parseInt(process.env.RUSTGUAC_CDP_PORT, 10),
        url:      process.env.RUSTGUAC_URL || '',
        username: process.env.RUSTGUAC_USERNAME || '',
        password: process.env.RUSTGUAC_PASSWORD || '',
    };
}

function readStdin() {
    return new Promise((resolve) => {
        const chunks = [];
        const timer = setTimeout(() => {
            process.stdin.destroy();
            resolve(chunks.join(''));
        }, 1000);
        process.stdin.setEncoding('utf8');
        process.stdin.on('data', (chunk) => chunks.push(chunk));
        process.stdin.on('end', () => { clearTimeout(timer); resolve(chunks.join('')); });
        process.stdin.on('error', () => { clearTimeout(timer); resolve(''); });
        process.stdin.resume();
    });
}

// ── Connect to Chromium CDP with retry ──────────────────────────────

async function connectCDP(host, port, timeoutMs = 15000) {
    const url = `http://${host}:${port}`;
    const deadline = Date.now() + timeoutMs;
    let lastErr;
    while (Date.now() < deadline) {
        try {
            return await chromium.connectOverCDP(url);
        } catch (e) {
            lastErr = e;
            await new Promise(r => setTimeout(r, 500));
        }
    }
    throw new Error(`CDP not ready on port ${port}: ${lastErr?.message}`);
}

// ── Main ────────────────────────────────────────────────────────────

async function main() {
    const creds = await getCredentials();
    if (!creds.cdpPort) {
        console.error('[login] No CDP port — exiting');
        process.exit(1);
    }

    console.log(`[login] Connecting to CDP on ${creds.cdpHost}:${creds.cdpPort}...`);
    const browser = await connectCDP(creds.cdpHost, creds.cdpPort);
    // The session's tab. Chromium can list internal chrome:// pages too,
    // which the user never sees, so skip those.
    const pages = browser.contexts()[0]?.pages() || [];
    const page = pages.find(p => /^https?:/.test(p.url()))
        || pages.find(p => !p.url().startsWith('chrome'));
    if (!page) {
        console.error('[login] No page found');
        await browser.close();
        process.exit(1);
    }

    // Wait for the page to load (Chromium may still be navigating)
    await page.waitForLoadState('domcontentloaded', { timeout: 15000 }).catch(() => {});

    // ── Automate your login flow here ───────────────────────────────
    //
    // This example fills a simple username/password form.
    // Adapt the selectors and steps for your target application.

    // Fill the login form
    await page.fill('#username', creds.username);
    await page.fill('#password', creds.password);

    // Submit
    await page.click('button[type="submit"]');

    // Wait for navigation to confirm login succeeded
    try {
        await page.waitForURL('**/dashboard**', { timeout: 10000 });
        console.log('[login] Login successful');
    } catch {
        console.error('[login] Login may have failed — user can retry manually');
    }

    // Disconnect CDP — browser stays running for the user
    await browser.close();
}

main().catch((err) => {
    console.error(`[login] Error: ${err.message}`);
    process.exit(1);
});
```

**To use this script:**

1. Save it to `/opt/rustguac/scripts/login-example.js`
2. Make it executable: `chmod +x /opt/rustguac/scripts/login-example.js`
3. Install Playwright: `cd /opt/rustguac/scripts && npm install playwright-core`
4. Set the `login_script` field on an connections entry to `login-example.js`

### Example: Shell script with curl

Not every login needs a browser automation framework. If the target app accepts form POSTs, a shell script can set cookies directly:

```bash
#!/bin/bash
# login-cookie.sh — Set auth cookies in Chromium via CDP
#
# For apps where logging in is a simple POST that returns a session cookie.
# This approach is faster than Playwright but only works for basic form logins.

set -euo pipefail

# Read credentials from stdin JSON
CREDS=$(cat)
CDP_PORT=$(echo "$CREDS" | python3 -c "import sys,json; print(json.load(sys.stdin)['cdp_port'])")
USERNAME=$(echo "$CREDS" | python3 -c "import sys,json; print(json.load(sys.stdin)['username'])")
PASSWORD=$(echo "$CREDS" | python3 -c "import sys,json; print(json.load(sys.stdin)['password'])")
URL=$(echo "$CREDS" | python3 -c "import sys,json; print(json.load(sys.stdin)['url'])")

# POST login form and capture cookies
COOKIES=$(curl -s -c - -X POST "$URL/api/login" \
  -d "username=$USERNAME&password=$PASSWORD" \
  2>/dev/null | grep -v '^#')

# Set each cookie in Chromium via CDP
# (This uses the CDP Network.setCookie command via the /json/protocol endpoint)
echo "[login] Cookies captured, injecting into browser..."

# Navigate Chromium to trigger a reload with the new cookies
# The user lands on the authenticated page
echo "[login] Done — user should see authenticated page"
```

### Combining autofill and login scripts

Autofill and login scripts can be used together on the same entry:

- **Autofill** pre-populates the password manager — useful if the script fails or for subsequent logins during the session
- **Login script** automates the initial login flow — handles complex cases like MFA, JavaScript-heavy forms, or multi-step wizards

The autofill database is written before Chromium launches, and the login script runs after. They don't interfere with each other.

### Configuration

| Config key | Default | Description |
|------------|---------|-------------|
| `login_scripts_dir` | `/opt/rustguac/scripts` | Directory containing login scripts |
| `login_script_timeout_secs` | `120` | Maximum script runtime before it's killed |
| `cdp_port_range_start` | `9200` | First CDP port in the allocation pool (host mode) |
| `cdp_port_range_end` | `9299` | Last CDP port (host mode) |

Login scripts drive Chromium only. In container mode the script gets a loopback CDP port relayed into the container; scripts that use the X display directly (for example `xdotool`) work in host mode only.

## Clipboard control

Clipboard copy and paste can be independently disabled per connections entry. This uses guacd's native `disable-copy` and `disable-paste` parameters.

| Field | Effect |
|-------|--------|
| `disable_copy` | Prevents server → client clipboard transfer (data loss prevention) |
| `disable_paste` | Prevents client → server clipboard transfer (prevents pasting malicious content) |

These work for all session types (SSH, RDP, VNC, Web), not just web sessions. See [Security: Clipboard control](security.md#clipboard-control) for details.

## In-session keyboard shortcuts

The session page supports a small set of browser-side shortcuts:

| Shortcut | Action | Notes |
|----------|--------|-------|
| `Ctrl+Alt+Shift` | Toggle the clipboard side panel | Works globally on the session page (capture phase), including when the remote display is focused. |
| `Ctrl+V` (Windows/Linux) or `Cmd+V` (macOS); in SSH `Ctrl+Shift+V` or `Cmd+V` | Send the local clipboard text to the remote session, then paste | rustguac takes the text from the browser's own paste, which needs no permission. For a shortcut that isn't a paste on this computer, such as `Ctrl+V` on a Mac, it reads the clipboard, and the browser may ask first. |
| `Esc` (browser fullscreen) | Exit fullscreen | Browser-native fullscreen key. rustguac may request keyboard lock while in fullscreen; if lock is unavailable, an on-screen notice reminds users to press Esc. |

Additional behavior:

- No dedicated keyboard combo is currently assigned for entering fullscreen. Users can use entry-level fullscreen-on-connect, or open the `Ctrl+Alt+Shift` clipboard panel and click its **Fullscreen** button (next to **Home**).
- All other key presses are passed through to the remote host by Guacamole keyboard handling.
- Clipboard policy flags still apply: `disable_copy` and `disable_paste` can block corresponding clipboard flows regardless of local shortcuts.

## URL placeholders

The entry URL supports credential placeholders that are URL-encoded and substituted before Chromium navigates:

```
https://app.example.com/login?user=$RUSTGUAC_USERNAME&pass=$RUSTGUAC_PASSWORD
```

| Placeholder | Substituted with |
|-------------|-----------------|
| `$RUSTGUAC_USERNAME` | Entry username (URL-encoded) |
| `$RUSTGUAC_PASSWORD` | Entry password (URL-encoded) |

This is useful for applications that accept credentials as URL parameters (e.g., some IPMI/KVM web consoles).

Only the browser gets the filled-in URL. The session list, the connect response and the log show the URL as written, placeholders included. In host mode the filled-in URL is still on Chromium's command line, which other local accounts on the rustguac machine can read, and the user can see a password in the query string if they reach the address bar; prefer autofill or a login script for passwords where that matters.

## SSH tunnels for web sessions

Web sessions support [multi-hop SSH tunnel chains](overview.md#ssh-tunnel--jump-hosts) to reach targets on isolated networks. When jump hosts are configured, an SSH tunnel chain is established through the bastion hosts, and the final hop forwards to the URL's host and port. Then:

- **Container mode:** the browser keeps the original URL, and rustguac's proxy sends requests for that host and port into the tunnel. The certificate matches, so HTTPS works without warnings. Other hosts the page uses are not tunnelled; they go out directly, subject to the usual rules.
- **Host mode:** the URL is rewritten to `{scheme}://127.0.0.2:{tunnel_port}{path}` before being passed to Chromium. HTTPS targets show certificate warnings, because the hostname changes to `127.0.0.2`. The browser may reach that one port on `127.0.0.2` and no other. The original URL is still displayed in the session list.

## Chromium security hardening

In container mode the browser policy is written per session and the container itself is the boundary; see [Container hardening](#container-hardening). In host mode, every web session runs Chromium with a comprehensive managed policy and an isolated profile. See [Security: Web session hardening](security.md#web-session-hardening) for the full policy table.

**Warning:** The Chromium managed policy is installed globally at `/etc/chromium/policies/managed/rustguac.json`. This affects **all** Chromium instances on the machine — not just rustguac sessions. Do not install rustguac on a desktop machine where you want to use Chromium for normal browsing. rustguac is designed to run on a dedicated server or VM.

Key restrictions:

- DevTools UI is blocked by URL filter (`chrome://*` is in URLBlocklist), downloads, printing, and file dialogs are disabled
- `--host-rules` keep every host-mode browser off the DevTools port range on the loopback host (so no session can open another browser's DevTools, which a login script's browser keeps open for its whole life) and off rustguac's own loopback address `127.0.0.2`, apart from the session's own jump-host tunnel. The rules match host names as written, so a DNS name that resolves to `127.0.0.2` gets past them; see [Network allowlists](security.md#network-allowlists-ssrf-protection) for what that reaches and what to do about it
- Extensions cannot be installed
- Dangerous URL schemes (`file://`, `chrome://`, `javascript:`) are blocked
- Browser sign-in and sync are disabled
- Each session gets a fresh UUID-based profile directory, deleted on session end
- Chromium runs with its sandbox enabled (no `--no-sandbox`); see [Chromium sandbox](#chromium-sandbox)

## Chromium sandbox

This section is about host mode. In container mode rustguac gives each browser container the seccomp profile its sandbox needs; see [Container hardening](#container-hardening).

Chromium runs with its sandbox enabled. rustguac adds `--no-sandbox` only when it runs as root, which neither the packages nor the Docker image do.

Chromium sandboxes its renderers with Linux namespaces: each runs in its own user, PID and network namespace. If the kernel or the container runtime refuses to create those namespaces, Chromium falls back to the SUID `chrome-sandbox` helper from the `chromium-sandbox` package, which must be owned by root with mode 4755. If neither works, Chromium aborts at start-up rather than run unsandboxed, and creating the web session fails. rustguac then logs, and returns in the API error, a message that starts with `Chromium's sandbox could not start:` and names the cause, followed by Chromium's own output.

### Running under Docker

Docker's default seccomp profile only lets a container create namespaces if it has `CAP_SYS_ADMIN`. The rustguac image runs as an unprivileged user without that capability, so neither the namespace sandbox nor the SUID helper can start, and every web session fails with:

```
Chromium exited immediately (signal: 6 (SIGABRT)). Chromium's sandbox could not start: creating user, PID or network namespaces was refused. ...
```

SSH, RDP and VNC sessions are not affected.

Run the container with the seccomp profile shipped with rustguac, [`contrib/docker/seccomp-chromium.json`](../contrib/docker/seccomp-chromium.json). It is Docker's default profile with one change: `clone` and `unshare` may create user, PID and network namespaces without `CAP_SYS_ADMIN`. Mount, UTS, IPC and cgroup namespaces are still refused, every other rule is unchanged, and the profile grants no capabilities. The relaxation applies to every process in the container, not only Chromium, and user namespaces are a common way into kernel bugs, so keep the Docker host's kernel up to date. The image includes a copy that matches its version:

```bash
docker run --rm --entrypoint cat sol1/rustguac:latest /opt/rustguac/seccomp-chromium.json > seccomp-chromium.json
docker run -d -p 8089:8089 --security-opt seccomp=seccomp-chromium.json sol1/rustguac:latest
```

In Docker Compose:

```yaml
services:
  rustguac:
    image: sol1/rustguac:latest
    security_opt:
      - seccomp=./seccomp-chromium.json
```

Docker reads the file when the container is created, so after an upgrade, extract the profile from the new image again.

The host kernel must also allow unprivileged user namespaces. If the host restricts them, for example with a sysctl or an AppArmor policy, the profile alone is not enough and web sessions keep failing with the same error.

Other options, and why the profile is preferred:

| Option | Effect |
|--------|--------|
| `--security-opt seccomp=seccomp-chromium.json` | Recommended. Allows only the three namespace types Chromium needs. |
| `--security-opt seccomp=unconfined` | Also works, but turns off syscall filtering for every process in the container: rustguac, guacd, Xvnc and Chromium. Use it only where a custom profile cannot be used. |
| `--cap-add SYS_ADMIN` | Also works, but grants mount and many other administrative operations. Not recommended. |
| Running as root (`--no-sandbox`) | Disables Chromium's sandbox entirely. Not supported. |

The profile also works with `--security-opt no-new-privileges`, because the namespace sandbox does not need the SUID helper.

## API reference

### Create a web session

```
POST /api/sessions
```

```json
{
  "session_type": "web",
  "url": "https://app.example.com",
  "username": "operator",
  "password": "secret",
  "width": 1920,
  "height": 1080,
  "autofill": "[{\"url\":\"https://app.example.com\",\"username\":\"$USERNAME\",\"password\":\"$PASSWORD\"}]",
  "allowed_domains": ["app.example.com"],
  "login_script": "my-login.js",
  "disable_copy": false,
  "disable_paste": false
}
```

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `session_type` | string | Yes | Must be `"web"` |
| `url` | string | Yes | Target URL (`http://` or `https://`) |
| `username` | string | No | Username for autofill/script substitution |
| `password` | string | No | Password for autofill/script substitution |
| `width` | integer | No | Browser width in pixels (default: 1920, range: 640–8192) |
| `height` | integer | No | Browser height in pixels (default: 1080, range: 480–8192) |
| `dpi` | integer | No | Display DPI (default: 96) |
| `autofill` | string | No | JSON array of autofill credentials (see [Native autofill](#native-autofill)) |
| `allowed_domains` | array | No | Domain allowlist (see [Domain allowlisting](#domain-allowlisting)) |
| `login_script` | string | No | Script filename in `login_scripts_dir` |
| `disable_copy` | boolean | No | Disable clipboard copy (default: false) |
| `disable_paste` | boolean | No | Disable clipboard paste (default: false) |
| `jump_hosts` | array | No | SSH tunnel hops (see [SSH tunnels](#ssh-tunnels-for-web-sessions)) |
| `browser` | string | No | `"chromium"` or `"firefox"`. Default: `[web] default_browser`. Ad-hoc sessions always use the site's mode and proxy settings. |

### Connections entry fields

When creating entries via the Vault connections (UI or API), the same fields are available:

```json
{
  "type": "web",
  "url": "https://app.example.com",
  "username": "operator",
  "password": "secret",
  "display_name": "Internal App",
  "autofill": "[{\"url\":\"https://app.example.com\",\"username\":\"$USERNAME\",\"password\":\"$PASSWORD\"}]",
  "allowed_domains": ["app.example.com"],
  "login_script": "my-login.js",
  "disable_copy": false,
  "disable_paste": false,
  "enable_recording": true,
  "browser": "firefox",
  "web_mode": "container",
  "web_proxy": "squid",
  "web_proxy_filter": true
}
```

| Field | Values | Default (field left out) |
|-------|--------|--------------------------|
| `web_mode` | `"container"`, `"host"` | `[web] default_mode` (`"container"` unless set) |
| `browser` | `"chromium"`, `"firefox"` | `[web] default_browser` (`"chromium"` unless set) |
| `web_proxy` | `"direct"` or a `[web.upstreams]` name | `[web] proxy` (`"direct"` unless set) |
| `web_proxy_filter` | `true`, `false` | `[web] proxy_filter` (`true` unless set) |
| `web_policy` | object, see [Browser settings per entry](#browser-settings-per-entry) | rustguac's defaults (kiosk on, no extra rules) |

## Troubleshooting

**Web sessions fail with "cannot reach the container runtime":**
- Container mode is the default. Install Docker and let rustguac use it (`sudo usermod -aG docker rustguac`, then restart rustguac), or set `[web] default_mode = "host"`. The admin page's **Web Sessions** card shows what is missing.

**"the browser container did not become ready":**
- The error includes the container's last output. A missing image with `pull_images = false`, or a registry the machine can't reach, also fails here.

**A busy page goes blank (white) in a container, crashes ("Aw, Snap", error code 9), or is slow:**
- "Aw, Snap" with error code 9 means a page process was killed, almost always by the kernel for going over `[web] memory_limit_mb` (the host's kernel log says `Memory cgroup out of memory`). Raise the limit.
- A blank page after it started loading usually means Chromium's page process crashed because the container hit `pids_limit` (processes and threads; the host's kernel log says `fork rejected by pids controller`). Raise `[web] pids_limit`.
- Slow drawing: the browser renders in software, and a site full of ads or video can use more than a core. Raise `[web] cpu_limit`; `docker stats` shows a container sitting at its CPU limit.

**A page loads in host mode but not in a container:**
- Its host or one of the hosts it loads from is outside `web_allowed_networks` or `allowed_domains`. rustguac logs `Web proxy refused a request` with the target.

**Autofill dropdown doesn't appear:**
- Verify the `url` in the autofill JSON matches the login form's origin (scheme + host + port). For example, `https://app.example.com` won't match a form at `https://app.example.com:8443`.
- Check that the autofill JSON is valid — the server logs a warning if parsing fails.
- Ensure the entry has a username and password set (the `$USERNAME`/`$PASSWORD` placeholders need values to substitute).

**Domain blocking is too strict:**
- Remember that subdomains are automatically included — adding `example.com` allows `*.example.com`.
- CDN domains may need to be added separately (e.g., `cdn.example.com`, `fonts.googleapis.com`).
- Check the browser's address bar — if it shows "This site can't be reached", the domain is being blocked.

**Login script doesn't run:**
- The script must be executable: `chmod +x /opt/rustguac/scripts/my-script.js`
- Check the `login_scripts_dir` config points to the right directory.
- Check rustguac logs for `[login-script]` messages — script stdout/stderr is captured.
- The script has a timeout (default 120s). Increase `login_script_timeout_secs` if needed.

**Web session fails with "Chromium's sandbox could not start":**
- Chromium could not create its sandbox and refused to run without it. The message names the cause. Under Docker, run the container with the seccomp profile described in [Running under Docker](#running-under-docker).
- On a host install, make sure unprivileged user namespaces are allowed, or that `/usr/lib/chromium/chrome-sandbox` (from the `chromium-sandbox` package) is owned by root with mode 4755.

**Browser shows a blank white screen (host mode):**
- The Xvnc display may not be ready. Check logs for Xvnc startup errors.
- Verify `chromium_path` and `xvnc_path` in the config point to valid binaries.
- Ensure the `rustguac` system user has a real home directory (`/home/rustguac`) — Chromium's crashpad handler crashes without one.

**"Controlled by automated test software" or "unsupported command-line flag" banner (host mode):**
- Every host-mode browser is started with `--host-rules` (see [Chromium security hardening](#chromium-security-hardening)), about which Chromium shows an "unsupported command-line flag" bar; with `allowed_domains` set, `--enable-automation` replaces it with the "automated test software" bar. The managed policy's `CommandLineFlagSecurityWarningsEnabled: false` hides both. It is in the policy the package, `install.sh` and the Docker image install from 1.17.4; add it to `/etc/chromium/policies/managed/rustguac.json` on an install made another way. The bars are cosmetic.

**Certificate errors when using SSH tunnels (host mode):**
- Expected behaviour in host mode; container mode keeps the original URL. When tunnelling, the URL is rewritten to `127.0.0.2:{port}`, which won't match the target's TLS certificate. The user can click through the warning or use HTTP if the tunnel is trusted.
