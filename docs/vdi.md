# VDI Desktop Containers

rustguac can spawn ephemeral Docker desktop containers on demand. Each user gets their own isolated Linux desktop accessible via the browser, with no client software required.

## How it works

1. An admin creates a VDI entry in the connections, specifying a Docker image
2. When a user clicks Connect, rustguac creates a Docker container from that image
3. The container runs xrdp on port 3389, and guacd connects to it via RDP
4. The user sees a full Linux desktop in their browser
5. On disconnect (tab close, network drop), the container keeps running for reconnection
6. On logout from the desktop, the container is stopped and removed
7. Idle containers (no active session) are automatically cleaned up after a configurable timeout

## Prerequisites

VDI requires Docker on the same machine as rustguac. Install Docker and grant access:

```bash
# Install Docker (if not already installed)
curl -fsSL https://get.docker.com | sh

# Allow the rustguac user to manage containers
sudo usermod -aG docker rustguac
sudo systemctl restart rustguac
```

You also need at least one Docker image with xrdp pre-pulled on the host (see [Docker image requirements](#docker-image-requirements) below).

## Configuration

Add a `[vdi]` section to your config file:

```toml
[vdi]
enabled = true
# docker_socket = "/var/run/docker.sock"   # default
# default_cpu_limit = 2.0                   # cores, 0 = no limit
# default_memory_limit = 2048               # MB, 0 = no limit
# ready_timeout_secs = 30                   # wait for xrdp to start
# port_range_start = 39000                  # optional localhost RDP port range
# port_range_end = 39999
# container_hook_script = "/opt/rustguac/vdi-container-hook.sh"
# container_hook_timeout_secs = 10
# idle_timeout_mins = 60                    # container lifetime after disconnect
# home_base = "/vdi-homes"                  # persistent home directories
# allowed_images = ["myregistry/desktop:latest"]  # whitelist, empty = allow all (entries, admins)
# default_image = "myregistry/desktop:latest"      # ad-hoc sessions, entries without an image
# pids_limit = 4096                         # processes and threads per container, 0 = no limit
# no_new_privileges = true                  # set false if desktop users need sudo
# cap_add = []                              # extra capabilities, see Container hardening
```

The `rustguac` system user must be in the `docker` group:

```bash
sudo usermod -aG docker rustguac
sudo systemctl restart rustguac
```

## Docker image requirements

rustguac supports two patterns for image authentication:

### Pattern A: env-var driven (recommended for shared deployments)

The image reads `VDI_USERNAME` and `VDI_PASSWORD` from its entrypoint, calls `useradd` / `chpasswd` to provision the account, and starts xrdp. This is the default flow:

- `VDI_USERNAME` is the operator's VDI account name (see [Account names](#account-names)), usually everything before `@` in their email, lowercased, with anything but letters and digits replaced with `_`.
- `VDI_PASSWORD` is freshly generated per connect (32 random hex chars).
- Container name is deterministic per operator and entry (`rustguac-vdi-<username>-<entry>_<hash>`, where the hash covers the exact account and entry names so no two of them share a name), so reconnects reuse the same container. The container is labelled with its owner and only ever reused for that owner.
- xrdp listens on port 3389 with TLS certificates configured.

A minimal example image is at `contrib/vdi-test-image/` (Debian + xfce4).

### Pattern B: baked-in account (for images with fixed credentials)

If your image has a hardcoded user account that does not honour `VDI_USERNAME` / `VDI_PASSWORD`, set `container_username` and `container_password` on the entry. rustguac uses those values for the RDP login into the container.

**`VDI_USERNAME` / `VDI_PASSWORD` are still injected** with the override values, so an image that *also* happens to read them gets consistent state. Images that ignore the env vars simply continue to use their baked-in account; rustguac just makes sure the RDP login matches.

The container name is still deterministic from the resolved username, so multiple operators connecting via an entry that uses a fixed `container_username` will share the same container instance, and the same home directory under `home_base`. Confirm this is what you want before using Pattern B at scale.

A fixed `container_username` is refused when connecting if it:

- is, or was, a user's own VDI account name (see [Account names](#account-names)), as everyone using the entry would get that user's home directory and desktop;
- is a system account or group name, such as `root`, `daemon`, `xrdp`, `sudo`, `admin` or `systemd-*`, whose password the image's entrypoint would set, or is all digits (tools take it for a numeric id, and `0` is root);
- is a [credential variable](credential-variables.md). Neither `container_username` nor `container_password` can be one: an operator could otherwise name any account, another user's or `root`.

**Upgrading from 1.17.3 or earlier:** an entry whose `container_username` or `container_password` is a `$variable`, or names a user's account or a system account, no longer connects. Give it a fixed account name no user has.

### Example entrypoint

```bash
#!/bin/bash
set -e
USERNAME="${VDI_USERNAME:-user}"
PASSWORD="${VDI_PASSWORD:-password}"

if ! id "$USERNAME" &>/dev/null; then
    useradd -m -s /bin/bash "$USERNAME"
fi
echo "$USERNAME:$PASSWORD" | chpasswd
echo "xfce4-session" > /home/"$USERNAME"/.xsession
chown "$USERNAME":"$USERNAME" /home/"$USERNAME"/.xsession

# Configure TLS for xrdp
sed -i \
    -e 's|^certificate=.*|certificate=/etc/ssl/certs/ssl-cert-snakeoil.pem|' \
    -e 's|^key_file=.*|key_file=/etc/ssl/private/ssl-cert-snakeoil.key|' \
    /etc/xrdp/xrdp.ini

mkdir -p /run/dbus
dbus-daemon --system --fork 2>/dev/null || true
xrdp-sesman --nodaemon &
exec xrdp --nodaemon
```

## Connections setup

1. Create a folder in the connections (or use an existing one)
2. Add a new entry with type **VDI (Docker)**
3. Set the **Container Image** (e.g. `rustguac-vdi-test:latest`)
4. Optionally set CPU limit, memory limit, environment variables, idle timeout
5. If the image has a baked-in user account (Pattern B above), set **Container username** and **Container password** to match; otherwise leave them blank and the image's entrypoint will provision the account from `VDI_USERNAME` / `VDI_PASSWORD`
6. Click Save

Users in the folder's allowed groups can now click Connect to get a desktop.

## Container lifecycle

| Event | What happens |
|-------|-------------|
| User clicks Connect | Container created (or reused if already running) |
| User closes browser tab | Container keeps running |
| Network drops | Container keeps running (reconnect when back online) |
| User logs out of desktop | Container stopped and removed |
| Idle timeout expires | Container stopped and removed by background reaper |
| Admin terminates session | Session ends, container keeps running |

## Persistent home directories

Set `home_base` in the VDI config to enable persistent user data:

```toml
[vdi]
home_base = "/vdi-homes"
```

Each user gets `{home_base}/{username}` mounted as `/home/{username}` inside the container, where `{username}` is their VDI account name (see [Account names](#account-names)). Files persist across container restarts. The directory is created automatically on first use.

### Mount `home_base` nosuid,nodev

Whoever is root inside a VDI container can leave a set-user-ID program or a device node in a home directory, and that file is on the host. On a file system mounted `nosuid,nodev` such files do nothing, so `home_base` should be on one.

- **Podman** (`docker_socket` pointing at Podman's socket): rustguac sets `nosuid,nodev` on the bind mount itself.
- **Docker** cannot set these options on a bind mount, so mount `home_base` with them on the host. rustguac checks, and logs a warning when a VDI with a persistent home starts and `home_base` is not mounted `nosuid,nodev`.

If `home_base` is not already on its own file system, bind it onto itself with the options, in `/etc/fstab`:

```
/vdi-homes  /vdi-homes  none  bind,nosuid,nodev  0  0
```

then `sudo mount /vdi-homes` (or reboot), and check with `findmnt -T /vdi-homes`: the options should include `nosuid` and `nodev`.

Releases from 1.5.4 to 1.15.0 always asked for `nosuid,nodev` on the bind, which Docker refuses (`invalid mode: nosuid,nodev`), so a VDI with `home_base` set only started on Podman ([#366](https://github.com/sol1/rustguac/issues/366)).

## Account names

Each identity (login email, ignoring case and lookalike characters as described in [How a login is matched to a user](roles-and-access-control.md#how-a-login-is-matched-to-a-user), or admin API key name) gets its own VDI account name, recorded in the database the first time it is needed and kept from then on. The name is the account inside the container, the container name suffix and the home directory name under `home_base`.

- The usual name is the part of the email before `@`, lowercased, with anything but letters and digits replaced with `_` (`j.doe@example.com` gets `j_doe`).
- When another known user's email gives the same name (`j.doe@example.com` and `j_doe@example.com`, or `alice@corp.com` and `alice@gmail.com`), when the name is already recorded for someone else, or when a home directory of that name already exists under `home_base` without being recorded for anyone, the user gets the usual name followed by `_` and 8 hex characters from their email instead (`alice_3f2a9c1e`).
- A system account or group name (`root`, `daemon`, `sshd`, `admin` and the like) or an all-digit name is never used: `root@example.com` gets `root_` and 8 hex characters, `1000@example.com` gets `1000_` and 8 hex characters. A user an earlier version gave such a name gets a new one the next time they start a VDI, with a warning in the log naming the old one.
- A recorded name is never given to anyone else, even after its user is deleted, so a user created later can't take over an existing user's home directory. A deleted user's email can only be created again as a new identity (see [Deleting users](roles-and-access-control.md#deleting-users)), which gets a new name and an empty home directory.

Earlier versions derived the name from the email alone, so two such users shared one container and one home directory.

### Upgrading from an earlier version

On the first start after upgrading, rustguac records the old name for every user in the database, and for anyone in the session history who started a VDI session, whose name no other of them shares. Those users keep their home directories, and their running containers are reused.

When several of them share a name, none keeps it: each gets a new name with a hash, and an empty home directory. rustguac logs a warning at startup naming the shared account, and again naming the directory when one of those users first starts a VDI. The old directory may hold more than one user's files. An admin should copy what belongs to that user into their new directory (the startup warning lists the users; the `vdi_accounts` table in the database lists each user's account name, for example `sqlite3 /opt/rustguac/data/rustguac.db 'SELECT * FROM vdi_accounts'`), and fix file ownership if the image gives the new account a different user ID, for example:

```bash
sudo mkdir -p /vdi-homes/j_doe_<hash>
sudo cp -a /vdi-homes/j_doe/. /vdi-homes/j_doe_<hash>/
```

Containers made by earlier versions are named without the hash and carry no owner label. While one made for a user's account is still there, it is used instead of starting a new container beside it on the same home directory. One is reused only by the user whose old name was recorded on upgrade and whose account it was made for, or for an entry's fixed `container_username` that no user's name matches. Anyone else gets an error saying the container exists, until the idle reaper removes it or an admin does (`docker rm -f <name>`).

## Active Sessions

The **Active sessions** button on Connections opens a panel with thumbnail previews of running sessions. Thumbnails are captured every 10 seconds from the browser display. Click a thumbnail to reconnect.

Dormant VDI containers (running but no active browser session) also appear with their last captured thumbnail.

## Container hook

Set `container_hook_script` when Rustguac needs an external command to prepare
or tear down access to a container's mapped RDP port. This can be used for
deployment-specific setup that must happen after Docker has assigned the port
and before Rustguac starts probing xrdp.

Rustguac calls the script as:

```bash
/opt/rustguac/vdi-container-hook.sh up   <port> <container_id> <container_name>
/opt/rustguac/vdi-container-hook.sh down <port> <container_id> <container_name>
```

`up` runs after Docker inspect finds the mapped RDP port and before Rustguac
checks whether xrdp is ready on `127.0.0.1:<port>`. The script should return
only after the local listener is available. `down` runs before Rustguac stops
and removes the container. Hook execution is limited by
`container_hook_timeout_secs` (default: 10 seconds).

## Per-entry settings

Each VDI connections entry can override:

- **CPU limit** (cores) — overrides `default_cpu_limit`
- **Memory limit** (MB) — overrides `default_memory_limit`
- **Idle timeout** (minutes) — overrides `idle_timeout_mins`
- **Environment variables** — custom `KEY=VALUE` pairs passed to the container
- **Banner** — message shown before session starts

The image (`container_image`) and the environment variables (`container_env`) can only be set or changed by a full admin (every permission): the container's entrypoint runs as root with them, and the user's home directory is mounted, so either is root in the desktop of everyone who uses the entry. A connection editor (`connections.edit`) without every permission can change the other settings and save the entry again as it is, but an image or environment change is refused with `403`. See [Roles and access control](roles-and-access-control.md#custom-roles).

**Upgrading from 1.17.3 or earlier:** connection editors who are not full admins can no longer create VDI entries with an image or environment, or change them; a full admin does that, and editors keep managing the rest.

## Ad-hoc VDI sessions

A poweruser (anyone with `connections.adhoc` but not `connections.unrestricted`) can start a VDI desktop without an entry. Such a session never takes an image or environment variables from the caller: the image is the one asked for only when `allowed_images` lists it, and otherwise `default_image`. With neither set, ad-hoc VDI is refused for non-admins. An empty `allowed_images` still means "any image" for entries and admins, but never for an ad-hoc caller. Environment variables come only from entries.

**Upgrading from 1.17.3 or earlier:** an ad-hoc VDI request from a non-admin used to run any local image with any environment, as root inside the container. Set `default_image` (or list the images in `allowed_images`) if your powerusers start desktops without an entry.

## Container hardening

Every VDI container starts with:

- every Linux capability dropped, then only `CHOWN`, `DAC_OVERRIDE`, `FOWNER`, `SETUID`, `SETGID`, `KILL`, `AUDIT_WRITE` and `NET_BIND_SERVICE` given back: what the entrypoint needs to create the account and set its password, and what `xrdp-sesman` needs to log the user in. `NET_RAW` (which would let one desktop redirect a neighbour's traffic on the Docker bridge), `MKNOD`, `SYS_CHROOT`, `SETFCAP`, `SETPCAP` and `FSETID` are not given;
- `no-new-privileges`, so a set-user-ID program such as `sudo` gains nothing inside the desktop;
- a limit of `pids_limit` processes and threads (default 4096), so a fork bomb cannot exhaust the host.

An xrdp image does not need more: `contrib/vdi-test-image` logs in with these settings. If your image does (for example desktop users who run `sudo`), set `no_new_privileges = false` and add the capabilities it needs with `cap_add`, such as `cap_add = ["SYS_CHROOT"]`. CPU and memory limits are `default_cpu_limit` / `default_memory_limit` and the per-entry overrides.

## Security notes

- Container images must be pre-pulled on the Docker host (no automatic pull)
- Use `allowed_images` to restrict which images can be used
- Containers run without `--privileged`, with a reduced capability set, `no-new-privileges` and a process limit (see [Container hardening](#container-hardening))
- Credentials are auto-generated per session (users never see the RDP password)
- The `rustguac` user needs Docker socket access but no other elevated permissions
