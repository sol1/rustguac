# Integrations

## OIDC Single Sign-On

rustguac supports OpenID Connect for user authentication. Any OIDC provider works: Authentik, Keycloak, Okta, Azure AD, Google, etc.

### Setup

1. **Register an application** with your OIDC provider
2. Set the redirect URI to `https://your-host/auth/callback`
3. Note the client ID and client secret
4. Add the `[oidc]` section to your config:

```toml
[oidc]
issuer_url = "https://authentik.example.com/application/o/rustguac/"
client_id = "your-client-id"
client_secret = "your-client-secret"
redirect_uri = "https://your-host/auth/callback"
default_role = "operator"
groups_claim = "groups"
extra_scopes = ["groups"]
```

### Client secret

The `client_secret` can be provided via the `OIDC_CLIENT_SECRET` environment variable, which takes precedence over the config file. This is recommended for production:

```bash
# For systemd
echo 'OIDC_CLIENT_SECRET=your-secret' >> /opt/rustguac/env
chmod 600 /opt/rustguac/env
```

### OIDC groups

rustguac extracts group memberships from the OIDC ID token. The claim name is configurable (default: `groups`). Groups are used for:

- **Automatic role assignment** via group-to-role mappings (see [Roles and Access Control](roles-and-access-control.md))
- **Connections folder access** — folders can be restricted to specific OIDC groups

If your provider requires additional scopes to include groups in the token, add them to `extra_scopes`:

```toml
extra_scopes = ["groups"]
```

### Login flow

1. User clicks "Sign in with SSO" on the web UI, or is redirected automatically
   when `[oidc] auto_login = true`
2. Redirected to OIDC provider with PKCE challenge
3. After authentication, provider redirects to `/auth/callback`
4. rustguac validates the token (PKCE + nonce), extracts user info and groups
5. User is created or updated in the database
6. Group-to-role mappings are evaluated (highest matching role wins)
7. A session cookie is set and the user is redirected to the application

Set `auto_login = true` under `[oidc]` to start this flow as soon as an
unauthenticated visitor opens the login page. The redirect waits until the
provider is available, preserves the manual SSO button as a fallback, and
does not retry automatically after a callback error. To bypass automatic SSO
and use an API key, open `/login` and expand **Sign in with API key**.

### Logout

`GET /auth/logout` clears the session cookie, deletes the auth session from the database, and redirects to `/login`. This page does not start automatic OIDC login, so users can choose API-key authentication after logging out.

### Authentik setup guide

[Authentik](https://goauthentik.io/) is a recommended open-source identity provider that works well with rustguac.

**1. Create a `groups` scope mapping** in Authentik (skip if your instance already has one):

Authentik does not ship a `groups` scope mapping by default, so the `groups` scope cannot be selected on the provider until one exists.

- Go to **Customisation > Property Mappings > Create**
- Type: **Scope Mapping** (under OAuth2/OpenID)
- Name: `rustguac groups`
- Scope name: `groups`
- Description (optional): `Group memberships for rustguac`
- Expression:

  ```python
  return {
      "groups": [group.name for group in request.user.ak_groups.all()],
  }
  ```

This creates a `groups` claim in the ID token containing the user's Authentik group names. Used by rustguac for group-to-role mapping (step 7).

**2. Create an `email` scope mapping that marks the email verified:**

Authentik's default `email` mapping sends `"email_verified": False` for every user, and rustguac refuses a login whose email the provider says is unverified (see [How a login is matched to a user](roles-and-access-control.md#how-a-login-is-matched-to-a-user)). Without this step every login fails with "Your identity provider says your email address is not verified".

- Go to **Customisation > Property Mappings > Create**
- Type: **Scope Mapping** (under OAuth2/OpenID)
- Name: `rustguac email (verified)`
- Scope name: `email`
- Expression:

  ```python
  return {
      "email": request.user.email,
      "email_verified": True,
  }
  ```

This tells rustguac the address can be trusted, so only use it if your users can't change their own email in Authentik. Check **System > Settings > Allow users to change email** is off, or that every account's email is set by an admin or a trusted source such as your directory.

If you can't change the mapping, `allow_unverified_email = true` under `[oidc]` in rustguac's config accepts the logins instead, with the same caveat.

**3. Create a provider** in Authentik:

- Go to **Applications > Providers > Create**
- Select **OAuth2/OpenID Connect**
- Name: `rustguac`
- Authorization flow: pick your default authorization flow (e.g., `default-provider-authorization-implicit-consent`)
- Client type: **Confidential**
- Redirect URIs: `https://your-rustguac-host/auth/callback`
- Under **Advanced protocol settings**:
  - Scopes: select `openid` and `profile`, **the `rustguac email (verified)` mapping from step 2 instead of the default `email` one**, and the `rustguac groups` mapping from step 1

**4. Create an application:**

- Go to **Applications > Applications > Create**
- Name: `rustguac`
- Slug: `rustguac`
- Provider: select the provider you just created
- Launch URL: `https://your-rustguac-host/`

**5. Note the provider details:**

- Go back to the provider and note the **Client ID** and **Client Secret**
- The **OpenID Configuration Issuer** will be: `https://authentik.example.com/application/o/rustguac/`

**6. Configure rustguac:**

```toml
[oidc]
issuer_url = "https://authentik.example.com/application/o/rustguac/"
client_id = "your-client-id"
redirect_uri = "https://your-rustguac-host/auth/callback"
default_role = "operator"
groups_claim = "groups"
extra_scopes = ["groups"]
```

```bash
echo 'OIDC_CLIENT_SECRET=your-client-secret' >> /opt/rustguac/env
chmod 600 /opt/rustguac/env
sudo systemctl restart rustguac
```

**7. (Optional) Set up group-to-role mappings:**

Create groups in Authentik (e.g., `rustguac-admins`, `rustguac-operators`) and assign users to them. Then configure group-to-role mappings in the rustguac Admin page so that group membership automatically assigns roles on login. See [Roles and Access Control](roles-and-access-control.md) for details.

### Microsoft Entra ID (Azure AD) setup guide

Entra ID works with rustguac via OIDC, but the way it exposes group
memberships is different from Authentik / Keycloak / JumpCloud and trips
people up.

**Key difference:** Entra ID does **not** have a `groups` OAuth scope.
Groups come back as a **claim** in the ID token, configured per app
registration. If you copy `extra_scopes = ["groups"]` from the Authentik
config above into an Entra setup it will fail at login with:

```
AADSTS650053: The application asked for scope 'groups' that doesn't exist on the resource '00000003-0000-0000-c000-000000000000'
```

**1. Register the application** in the Entra portal:

- Go to **Microsoft Entra ID > App registrations > New registration**
- Name: `rustguac` (or whatever you prefer)
- Supported account types: **Single tenant** (or whichever fits your
  deployment)
- Redirect URI: type **Web**, value `https://your-rustguac-host/auth/callback`
- Note the **Application (client) ID** and **Directory (tenant) ID**

**2. Create a client secret:**

- In your new app registration, go to **Certificates & secrets > Client
  secrets > New client secret**
- Note the **Value** (it's only shown once)

**3. Add a groups claim to the ID token:**

This is the step that replaces Authentik's `groups` scope.

- In your app registration, go to **Token configuration > Add groups claim**
- Tick **ID token**
- Pick the group set to emit:
  - **Security groups** for security groups only (most common)
  - **All groups (includes distribution lists and directory roles)** if
    you need DLs too
- Under the **Group ID** subsection: keep the default to emit group
  **object IDs** (recommended; stable across rename), or expand the
  optional settings and pick **sAMAccountName** if you'd prefer group
  names. If you pick names, the group-to-role mappings you configure in
  the rustguac Admin page must reference those names.
- Save

**4. Configure rustguac:**

```toml
[oidc]
issuer_url = "https://login.microsoftonline.com/{tenant-id}/v2.0"
client_id = "{application-client-id}"
redirect_uri = "https://your-rustguac-host/auth/callback"
default_role = "operator"
groups_claim = "groups"
# DO NOT set extra_scopes = ["groups"] for Entra. Groups come from the
# claim configured in step 3, not from a scope request. Leave extra_scopes
# unset (or [] empty) unless you need other Entra scopes.
```

```bash
echo 'OIDC_CLIENT_SECRET={your-client-secret}' >> /opt/rustguac/env
chmod 600 /opt/rustguac/env
sudo systemctl restart rustguac
```

Replace `{tenant-id}` with your Directory (tenant) ID from step 1. The
`{tenant-id}/v2.0` issuer URL is required (the v1 endpoint won't return
the claims rustguac expects).

**5. (Optional) Group-to-role mappings:**

After your first successful login, the groups you belong to appear in the
**seen groups** list on the rustguac Admin page. From there you can map
group object IDs (or names, if you chose sAMAccountName in step 3) to
rustguac roles. See [Roles and Access Control](roles-and-access-control.md).

### Troubleshooting

- **`AADSTS650053: scope 'groups' doesn't exist`**: you have
  `extra_scopes = ["groups"]` in your config. Remove it. Entra's groups
  arrive via the claim configured in step 3 above, not a scope.
- **No groups in the token after login**: confirm step 3 was saved
  against the correct app registration, and that you're using the
  `v2.0` issuer URL.
- **Groups appear as object IDs, not names**: that's the default. Either
  use the object IDs in your group-to-role mappings (stable, recommended)
  or switch the claim to emit `sAMAccountName` in step 3 and use names.
- **`ID token verification failed` with `Signature verification failed`
  in the log**: the log line says whether the token's key id
  (`token_kid`) is among the provider's published keys. If it is not,
  the usual cause is an app created under **Enterprise applications**
  rather than **App registrations**: Entra then signs tokens with an
  app-specific key that the standard key set does not contain. Create
  the app as in step 1. A restart also rules out a key rotation since
  rustguac started.
- **Login succeeds but `default_role` doesn't get applied**: by default it
  applies only when creating an account; existing users keep their stored role
  unless a group mapping matches. Set `sync_role_on_login = true` to reconcile
  existing users too. See [SSO-managed roles](roles-and-access-control.md#sso-managed-roles).

### Outbound HTTP proxy (egress)

If rustguac has to reach your identity provider through an outbound HTTP proxy (for example Squid), no code change or config option is needed. The OIDC client honours the standard proxy environment variables, so set them in the service environment and restart.

```bash
# For systemd (same env file as the client secret above)
cat >> /opt/rustguac/env <<'EOF'
HTTPS_PROXY=http://squid.example.internal:3128
HTTP_PROXY=http://squid.example.internal:3128
NO_PROXY=127.0.0.1,localhost,.internal
EOF
systemctl restart rustguac
```

The proxy URL scheme is `http://` (that is your connection to Squid), even though the OIDC issuer is `https`. rustguac reaches an `https` issuer through the proxy with an HTTP `CONNECT` tunnel, which Squid allows by default. The variables are read once when rustguac builds its HTTP client at startup, so a restart is required after changing them.

Two things to watch:

- **Vault/OpenBao egress uses the same variables.** rustguac's Vault client shares the proxy configuration, so a service-wide `HTTPS_PROXY` also routes Vault traffic through Squid. If your Vault is internal, add its host to `NO_PROXY` (as with `.internal` above). Connections to guacd are local TCP and are never proxied.
- **TLS interception (SSL bump).** If Squid re-signs TLS, rustguac must trust Squid's CA. Either add it to the system trust store (`update-ca-certificates`) or point rustguac at it directly:

  ```toml
  [oidc]
  ca_cert = "/etc/rustguac/squid-ca.pem"
  ```

  Do not use `tls_skip_verify = true` to work around a bump: it disables certificate verification entirely and exposes your `client_secret` and tokens to man-in-the-middle. If Squid is a plain `CONNECT` tunnel with no bump, the provider's certificate passes through end to end and nothing extra is needed.

---

## Vault / OpenBao Connections

The connections feature stores connection entries in [HashiCorp Vault](https://www.vaultproject.io/) or [OpenBao](https://openbao.org/) KV v2. Credentials are read server-side and never sent to the browser. **Either Vault or OpenBao is required for the connections feature** (entries, folders, the Connections page); without it rustguac falls back to ad-hoc connections only, through **Connect to a host** (beside the search box on every page).

### Quickstart script

For a fresh single-host install, `contrib/vault-quickstart.sh` automates the manual steps below. It auto-detects the `vault` or `bao` CLI and supports three modes:

| Mode | What it does | Use it for |
|------|-------------|------------|
| (default) | Provision an existing Vault using `$VAULT_ADDR` and `$VAULT_TOKEN` | Already-deployed Vault |
| `--dev`   | Spawn an in-memory dev-mode server and provision it | Demos, throwaway development |
| `--local` | Install Vault or OpenBao as a systemd service with file storage and on-disk auto-unseal | Single-host rustguac deployments |

```bash
# Bootstrap an existing Vault:
export VAULT_ADDR=https://vault.example.com:8200
export VAULT_TOKEN=hvs.xxxxxxxx
./contrib/vault-quickstart.sh

# Install Vault locally with auto-unseal (after `apt install vault`):
sudo ./contrib/vault-quickstart.sh --local

# Same with OpenBao:
sudo ./contrib/vault-quickstart.sh --cli bao --local
```

The script does **not** install the Vault or OpenBao binary itself — install one from your distribution or the upstream packages first. After it runs, the script prints the `[vault]` block to drop into `config.toml` and the `VAULT_SECRET_ID` line for the systemd env file.

> **`--local` security caveat:** the unseal key is stored on disk at `/etc/vault.d/unseal-key` (or `/etc/openbao/unseal-key`) mode 0400 root:root, and a `SECURITY.txt` file is written next to it. Anyone with root or read access to that file owns the secret store. This trade is fine for single-host rustguac boxes (where root compromise already means total compromise) but unacceptable for higher-stakes deployments. For real production use cloud-KMS auto-unseal: [Vault](https://developer.hashicorp.com/vault/docs/configuration/seal) | [OpenBao](https://openbao.org/docs/configuration/seal/).

### Vault setup

The manual steps below are equivalent to what `vault-quickstart.sh` automates. Use them if you want to understand the moving parts or if you need to deviate from the defaults (mount path, policy name, AppRole TTLs).

**1. Enable KV v2** (skip if already enabled):

```bash
vault secrets enable -path=secret kv-v2
```

**2. Create a policy** for rustguac:

```bash
vault policy write rustguac - <<'EOF'
# Connections entries: create, read, update, soft-delete
path "secret/data/rustguac/*" {
  capabilities = ["create", "read", "update", "delete"]
}

# Folder/entry listing and permanent deletion
# - "list" + "read": browse the connections
# - "delete": permanently remove entries and folders
#   (KV v2 permanent deletes go through the metadata/ path, not data/)
path "secret/metadata/rustguac/*" {
  capabilities = ["list", "read", "delete"]
}
EOF
```

> **Note:** Both policy paths are required. A common mistake is omitting `delete` from the metadata path — this causes "vault access denied" errors when deleting entries or folders. See the [Vault KV v2 API docs](https://developer.hashicorp.com/vault/api-docs/secret/kv/kv-v2) for details on the `data/` vs `metadata/` path split.

**3. Enable AppRole auth** and create a role:

```bash
vault auth enable approle

vault write auth/approle/role/rustguac \
    token_policies="rustguac" \
    token_ttl=1h \
    token_max_ttl=4h \
    secret_id_ttl=0

# Get the role_id (put in config.toml)
vault read auth/approle/role/rustguac/role-id

# Generate a secret_id (set as VAULT_SECRET_ID env var)
vault write -f auth/approle/role/rustguac/secret-id
```

**4. Configure rustguac:**

```toml
[vault]
addr = "https://vault.example.com:8200"
role_id = "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
# mount = "secret"          # KV v2 mount (default)
# base_path = "rustguac"    # base path (default)
# namespace = "my-ns"       # Vault Enterprise / OpenBao
# instance_name = "prod-1"  # instance-scoped entries
```

Set the secret ID:

```bash
echo 'VAULT_SECRET_ID=<secret_id>' > /opt/rustguac/env
chmod 600 /opt/rustguac/env
```

### mTLS (client certificate authentication)

If your Vault or OpenBao server requires mutual TLS (client certificates), add the certificate paths to the `[vault]` section:

```toml
[vault]
addr = "https://openbao.example.com:8200"
role_id = "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
ca_cert = "/opt/rustguac/certs/vault-ca.pem"
client_cert = "/opt/rustguac/certs/vault-client.pem"
client_key = "/opt/rustguac/certs/vault-client-key.pem"
```

| Field | Description |
|-------|-------------|
| `ca_cert` | Custom CA certificate (PEM) for verifying the Vault server. Use this when Vault uses a private or self-signed CA. |
| `client_cert` | Client certificate (PEM) presented to Vault for mTLS. |
| `client_key` | Client private key (PEM). Required when `client_cert` is set. |

Ensure the certificate files are readable by the `rustguac` system user and have restrictive permissions:

```bash
mkdir -p /opt/rustguac/certs
cp ca.pem client.pem client-key.pem /opt/rustguac/certs/
chown rustguac:rustguac /opt/rustguac/certs/*
chmod 600 /opt/rustguac/certs/client-key.pem
chmod 644 /opt/rustguac/certs/ca.pem /opt/rustguac/certs/client.pem
```

### KV v2 path structure

| Path | Description |
|------|-------------|
| `rustguac/shared/<folder>/.config` | Folder metadata: `{"allowed_groups":[...], "description":"..."}` |
| `rustguac/shared/<folder>/<entry>` | Connection entry (shared across all instances) |
| `rustguac/instance/<name>/<folder>/<entry>` | Instance-specific entry (requires `instance_name`) |

### Workload JWT authentication

Vault and OpenBao can verify workload JWTs, including Kubernetes projected
service-account tokens. This authenticates the rustguac server to the secret
store; it does not replace OIDC authentication for browser users.

Configure a JWT auth mount with the workload issuer and a role bound to the
exact service account and a dedicated audience. For example, with the existing
`rustguac` KV policy:

```sh
vault auth enable -path=workload-jwt jwt
vault write auth/workload-jwt/config \
  oidc_discovery_url="https://issuer.example.com" \
  bound_issuer="https://issuer.example.com"
vault write auth/workload-jwt/role/rustguac \
  role_type=jwt user_claim=sub \
  bound_subject="system:serviceaccount:remote-access:rustguac" \
  bound_audiences=vault token_policies=rustguac \
  token_ttl=5m token_max_ttl=5m token_explicit_max_ttl=5m
```

Use your cluster's actual issuer URL. Its OIDC discovery and signing-key endpoints
must be reachable from the secret store. This does not require a TokenReview
credential. However, JWT verification does not check Kubernetes revocation:
deleted pods' or service accounts' JWTs remain valid until token expiry, and
already issued Vault/OpenBao sessions have their own lifetime. Keep both short.

Mount a projected token into the rustguac container (relevant pod spec excerpt):

```yaml
spec:
  serviceAccountName: rustguac
  automountServiceAccountToken: false
  containers:
    - name: rustguac
      # image and other settings omitted
      volumeMounts:
        - name: vault-identity
          mountPath: /var/run/secrets/vault
          readOnly: true
  volumes:
    - name: vault-identity
      projected:
        sources:
          - serviceAccountToken:
              path: token
              audience: vault
              expirationSeconds: 600
```

Configure rustguac without `role_id` or `VAULT_SECRET_ID`:

```toml
[vault]
addr = "https://vault.example.com:8200"
mount = "secret"
base_path = "rustguac"

[vault.jwt_auth]
mount = "workload-jwt"
role = "rustguac"
path = "/var/run/secrets/vault/token"
```

JWT mode rereads the file on login and reauthentication, including after a 403.
A missing, empty or rejected JWT does not trigger AppRole fallback. Use the same
nested block under `vault_shared` or `vault_local` for additional backends.

#### Other identity sources

The same `[vault.jwt_auth]` block works with any issuer Vault or OpenBao can verify.
Point the auth mount at that issuer's discovery URL or keys, bind the role to the
workload's identity, and give rustguac the token through `path` or `token_command`.

**Nomad.** Run rustguac as a Nomad job with a workload identity written to a file,
and trust Nomad's JWKS (`https://<nomad>/.well-known/jwks.json`) on the auth mount.
Nomad renews the token at roughly half its TTL.

```hcl
identity {
  name     = "vault_default"
  aud      = ["vault"]
  ttl      = "1h"
  file     = true
  filepath = "secrets/vault.jwt"
}
```

`filepath` is relative to the task's working directory; give rustguac the path
as the task sees it (with the `docker` and `exec` drivers the secrets directory
is `/secrets`):

```toml
[vault.jwt_auth]
mount = "nomad-jwt"
role = "rustguac"
path = "/secrets/vault.jwt"
```

**SPIRE.** On a machine running a SPIRE agent, `spiffe-helper` keeps a JWT-SVID
for an audience in a file and refreshes it before it expires. Trust the SPIRE
server's OIDC discovery provider on the auth mount and bind the role to
rustguac's SPIFFE ID.

```
# spiffe-helper helper.conf
agent_address = "/run/spire/agent/public/api.sock"
daemon_mode = true
jwt_svids = [{ jwt_audience = "vault", jwt_svid_file_name = "/run/rustguac/vault.jwt" }]
jwt_svid_file_mode = 0600
```

```toml
[vault.jwt_auth]
mount = "spire-jwt"
role = "rustguac"
path = "/run/rustguac/vault.jwt"
```

SPIRE can identify a machine without any stored secret, for example with a TPM
(`tpm_devid` node attestation), which includes Proxmox VMs with a virtual TPM.
We are working towards a documented Proxmox vTPM setup.

**Cloud VMs.** Where the platform hands a VM a signed identity token on request
(Azure managed identity, GCP's metadata server), a small script can fetch it.
It must print the token and nothing else:

```toml
[vault.jwt_auth]
mount = "azure-jwt"
role = "rustguac"
token_command = ["/opt/rustguac/bin/fetch-vault-jwt"]
```

**What JWT login does and doesn't remove.** It removes the long-lived AppRole
secret ID from the rustguac host only when the platform itself vouches for the
workload (Kubernetes, Nomad, SPIRE attestation, a cloud provider). Fetching a JWT
with a client secret from an identity provider just moves the secret elsewhere.

### Externally managed tokens (Vault/OpenBao Agent)

Use `token_file` when another process already authenticates to Vault or OpenBao
and maintains a token file. This keeps authentication plugins and bootstrap
credentials outside rustguac. The file contains an **already-issued Vault/OpenBao
token**, not a JWT to exchange through `jwt_auth`.

```toml
[vault]
addr = "https://vault.example.com:8200"
mount = "secret"
base_path = "rustguac"
ca_cert = "/run/pki/ca.pem"
token_file = "/run/vault-agent/token"
```

Omit `role_id` and `jwt_auth`; combining either with `token_file` is rejected.
On connection, rustguac validates the current token with `GET /v1/auth/token/lookup-self`.
The token policy must permit that call (normally included in the default policy).
An invalid token leaves the backend disconnected while the existing reconnect loop
retries, allowing an agent's replacement token to restore access. On Unix, startup
also warns if the sink file is group or world readable.
No `VAULT_SECRET_ID` is needed. The same option works independently in
`[vault_shared]` and `[vault_local]`, for example when each backend has its own
agent, token and least-privilege policy:

```toml
[vault_shared]
addr = "https://shared-vault.example.com:8200"
token_file = "/run/shared-agent/token"

[vault_local]
addr = "https://local-vault.example.com:8200"
token_file = "/run/local-agent/token"
```

**Example: a VM with certificate-based auto-auth.** Run Vault Agent or OpenBao
Agent as a supervised host service. Provision the server's certificate-auth role
and a suitable KV policy separately. A minimal agent configuration is:

```hcl
vault {
  address = "https://vault.example.com:8200"
  ca_cert = "/run/pki/ca.pem"
}

auto_auth {
  method "cert" {
    mount_path = "auth/cert"
    config = {
      name        = "rustguac"
      ca_cert     = "/run/pki/ca.pem"
      client_cert = "/run/agent-pki/client.pem"
      client_key  = "/run/agent-pki/client-key.pem"
      reload      = true
    }
  }
  sink "file" {
    config = {
      path = "/run/vault-agent/token"
      mode = 0600
    }
  }
}
```

The agent owns login, renewal and re-authentication; rustguac needs the sink, not
the agent's private key. `reload` rereads the certificate pair on authentication
attempts; certificate issuance/renewal remains an external responsibility. See
the [Vault](https://developer.hashicorp.com/vault/docs/agent-and-proxy/autoauth/methods/cert)
and [OpenBao](https://openbao.org/docs/agent-and-proxy/autoauth/methods/cert/)
certificate auto-auth documentation for version-specific options. Other agent
auto-auth methods work equally well: rustguac only consumes their file sink.

**Example: Docker Compose or another container runtime.** Run an agent alongside
rustguac and share a protected token directory: read-write for the agent,
read-only for rustguac. Mount the **directory**, not an individual token file,
so atomic replacement remains visible. Align UIDs/GIDs and file permissions so
rustguac can read the sink without making it world-readable. Keep the agent's
bootstrap credentials in a separate mount inaccessible to rustguac. The TOML
above is unchanged; no agent process is bundled into rustguac.

**Example: an existing credential manager.** Any trusted process can maintain
the same plain-text token file. Write a restricted temporary file in the same
directory, then rename it over the sink to avoid partial reads. Supply an
unwrapped token, not a response-wrapping envelope or JSON object.

Runtime behavior and security boundaries:

- The file is reopened on every Vault request, so replacements need no restart.
  Surrounding whitespace is trimmed; empty, malformed, unreadable or oversized
  files (more than 64 KiB) fail closed, with no fallback to another identity.
- On a 403, rustguac rereads the file and retries once only if its token changed.
  Unchanged denied tokens are not retried. It never logs the file contents.
- rustguac does not renew or revoke externally managed tokens, nor call a login
  endpoint. The manager must keep them valid and replace them when necessary.
  A readable file alone does not prove validity: the server enforces expiry and
  policy. If the agent stops, an existing valid token may work until it expires.
- Use a least-privilege application token, never a root token. The token is a
  bearer credential accessible to rustguac; a read-only mount prevents writes,
  not theft by a compromised process. Prefer memory-backed storage and consider
  swap/core-dump exposure. Protect the parent directory against untrusted writes.
- This changes only backend authentication, not user SSO, folder authorization,
  KV paths, or target credentials. Existing TLS and namespace options still apply.

### Token management

For AppRole and workload JWT authentication, rustguac manages Vault tokens automatically:

- Authenticates via AppRole (`role_id` + `secret_id`) or the configured workload JWT on startup
- Renews tokens at 50% of their TTL
- Falls back to full re-authentication on 403 Forbidden responses
- Retries every 30 seconds if Vault is unavailable at startup (non-fatal)

With `token_file`, the external manager owns token lifecycle instead, as described
above. A missing sink at startup follows the same backend reconnect behavior.

### Multi-instance support

When `instance_name` is set, rustguac sees both shared entries and entries scoped to its instance:

- `shared/` entries are visible to all rustguac instances
- `instance/<name>/` entries are only visible to the named instance

This allows a fleet of rustguac instances to share common entries while maintaining instance-specific ones.

### Entry types

Connections entries can be SSH, RDP, VNC, SPICE, Proxmox VE console, Web, or VDI connections (see [SPICE and Proxmox VE Sessions](spice-and-proxmox.md) and [VDI Desktop Containers](vdi.md)). Each entry stores:

- Connection type and target (hostname, port, URL)
- Credentials (username, password, private key)
- Protocol-specific settings (domain, security mode, certificate ignore, drive override)
- **Multi-hop SSH tunnel chain** — optional ordered list of SSH bastion hosts to route through (all session types except VDI)
- **Prompt for credentials** — when enabled, users are asked for username/password at connect time, even if stored credentials exist
- **Connect without a password** (RDP and VNC): connect with no password and no prompt, for an account or server that takes none, such as a shared kiosk or guest login
- **NLA auth package** (RDP only) — force Kerberos or NTLM for NLA authentication
- **KDC URL** (RDP only) — Kerberos Key Distribution Center proxy URL
- **Disable copy / Disable paste** — independently disable clipboard copy (server → client) and paste (client → server) per entry (all session types)
- **Autofill** (Web only) — pre-populate Chromium's native autofill database with credentials. Supports `$USERNAME` and `$PASSWORD` placeholders. Multiple URL entries can be configured for SSO redirect chains.
- **Allowed domains** (Web only) — restrict which domains the browser can reach. All other domains are blocked via DNS restriction. Useful for limiting operator access to specific web applications.
- **Login script** (Web only) — server-side script that runs after Chromium spawns for complex login automation via CDP

### Name validation

Folder and entry names are validated: alphanumeric characters, hyphens, underscores, and dots only. Length 1-64. Characters like `/`, `\`, and `..` are blocked to prevent path traversal in Vault.

### Credential prompting

Connections entries can be configured to prompt users for credentials at connect time. This is useful for:

- **Entries without stored credentials** — e.g., RDP servers where each user has their own AD account. The admin creates the entry with just hostname/port, and users supply their own credentials when connecting.
- **Entries with stored credentials but prompt enabled** — e.g., a jump host where the stored credentials are a fallback, but users should normally use their own.

The credential prompt appears automatically when:
1. The entry has **Prompt for credentials** enabled, OR
2. The entry has no stored password or private key, and is not set to **Connect without a password**

Prompted credentials are **never stored** — they're used for the current session only and discarded.

For web sessions, prompted credentials are used for autofill substitution (`$USERNAME`/`$PASSWORD` placeholders) and login script credential passing. See [Web Browser Sessions](web-sessions.md) for details.

---

## SSH Tunnel / Multi-Hop Jump Hosts

rustguac supports routing SSH, RDP, VNC, SPICE, Proxmox VE and web browser sessions through one or more SSH bastion hosts. This is useful when the target machine is not directly reachable from the rustguac server — for example, accessing an RDP server on an isolated network segment via a bastion host chain.

### How it works

Each jump host in the chain establishes an SSH connection and creates a local TCP port forward using SSH's `direct-tcpip` channel. The hops are chained sequentially:

1. **Hop 1**: rustguac SSH-connects to `bastion-1:22`, opens a `direct-tcpip` channel to `bastion-2:22`, and listens on a local TCP port
2. **Hop 2**: rustguac SSH-connects to `bastion-2:22` (via hop 1's local port), opens a `direct-tcpip` channel to `target:3389`, and listens on another local TCP port
3. **guacd**: connects to the final local port, which tunnels through the entire chain to the target

```
rustguac -> [SSH] bastion-1:22 -> [SSH] bastion-2:22 -> [TCP] target:3389
```

The chain is set up sequentially (each hop must connect before the next starts) and torn down in reverse order when the session ends.

### Configuration

#### Connections entries

Admins configure jump hosts per entry in the connections editor. Click "Add Jump Host" to add hops to the chain. Each hop has its own credentials (username + password or private key). A visual flow diagram shows the tunnel path.

Jump host credentials are stored in Vault alongside the entry's other credentials and are never sent to the browser. When editing an entry, existing hop passwords and keys are preserved if the edit form omits them (per-hop credential merge by index).

#### Ad-hoc connections

Powerusers can add jump hosts to an ad-hoc connection (**Connect to a host** (beside the search box on every page)), which uses the same entry editor: click "Add Jump Host" in the SSH Tunnel section. For non-admins the first jump host must be inside `ssh_allowed_networks`.

### Per-hop credentials

Each hop in the chain supports independent authentication:

| Field | Description |
|-------|-------------|
| `hostname` | SSH bastion hostname (required) |
| `port` | SSH port (default: 22) |
| `username` | SSH username (required) |
| `password` | SSH password |
| `private_key` | OpenSSH PEM private key |

At least one of `password` or `private_key` should be provided per hop.

### Supported session types

| Session type | Jump hosts supported | Notes |
|-------------|---------------------|-------|
| SSH | Yes | Tunnel forwards to SSH target |
| RDP | Yes | Tunnel forwards to RDP target |
| VNC | Yes | Tunnel forwards to VNC target |
| Web | Yes | Tunnel forwards to URL host:port; URL is rewritten to `127.0.0.2:{tunnel_port}` |
| SPICE | Yes | Tunnel forwards to the SPICE host; with TLS on, to `tls_port` (or `port` if no TLS port is set), otherwise to `port`. See [SPICE and Proxmox VE](spice-and-proxmox.md#ssh-tunnels-and-jump-hosts) |
| Proxmox VE | Yes | Two tunnels: one to the PVE API, one to the SPICE proxy Proxmox returns, each through the chain. See [SPICE and Proxmox VE](spice-and-proxmox.md#ssh-tunnels-and-jump-hosts) |
| VDI | Not applicable | The container runs on the rustguac host, so the connections editor and the Sessions page hide the jump host section for VDI |

**Web session URL rewriting:** When jump hosts are configured for a web browser session, the SSH tunnel forwards to the URL's host and port (inferred from the scheme: 80 for HTTP, 443 for HTTPS, or explicit port). The URL passed to Chromium is rewritten to `{scheme}://127.0.0.2:{tunnel_port}{path}`. This means HTTPS targets will show certificate warnings since the hostname no longer matches the certificate. The original URL is still displayed in the session list.

**Proxmox VE through jump hosts:** rustguac opens one tunnel chain to the PVE API (`proxmox_url`, port 8006 if the URL gives none) for the console request, then a second chain to the SPICE proxy named in the console response (port 3128 if it gives none), and points guacd at that local forward. The API call still names the API host, so its certificate is verified as on a direct connection (see [TLS verification for Proxmox](spice-and-proxmox.md#tls-verification-for-proxmox)). The SPICE TLS connection is carried inside the proxy's `CONNECT`, so when `proxmox_verify_tls` is on, the SPICE server certificate is still verified against the cluster CA.

**Allowlists:** with jump hosts configured, the target is resolved by the bastion, not by rustguac, so the target is not checked against the local network allowlists. For ad-hoc sessions from non-admins, the first jump host is checked against `ssh_allowed_networks` instead; jump hosts in connection entries and in sessions created by admins are not checked. See [Network allowlists](security.md#network-allowlists-ssrf-protection).

### Backward compatibility

The legacy flat jump host fields (`jump_host`, `jump_port`, `jump_username`, `jump_password`, `jump_private_key`) are still accepted in the API and in existing Vault entries. When present, they are automatically normalized to a single-element `jump_hosts` array. The `jump_hosts` array takes precedence when both are provided.

### Error handling

Tunnel errors include the hop index for easier debugging. For example, if hop 2 in a 3-hop chain fails to connect, the error message will indicate "hop 2" specifically. When any hop fails, all previously established hops are torn down cleanly.

---

## Pre-connect scripts

A saved entry can run a script before rustguac connects to it, for example to power on a VM that is off most of the time through its provider's API ([#329](https://github.com/sol1/rustguac/issues/329)). Wake-on-LAN covers hosts whose network card wakes on a magic packet; a script covers everything else.

The entry only names the script. Scripts live in `pre_connect_scripts_dir` (default `/opt/rustguac/pre-connect`), and only executables in that directory can run, so editing connections never lets anyone run a program of their choosing. Keep the directory owned by root and not writable by the `rustguac` user:

```bash
sudo install -d -m 0755 /opt/rustguac/pre-connect
sudo install -m 0755 power-on.sh /opt/rustguac/pre-connect/
```

In the entry editor, pick the script under **Before connecting, run** (`pre_connect_script` in the API). It runs when someone connects to the entry, from Connections or a quick-connect link, before the session is made, and not again for a repeat click that reuses the same pending session. It never runs for an ad-hoc connection, or for a VDI desktop.

### What the script gets

- **stdin:** JSON with `scope`, `folder`, `entry`, `protocol`, `session_type`, `hostname`, `port` (the entry's, or the protocol's standard port when it sets none: 22, 3389, 5900) and `user` (who is connecting). Never the entry's credentials.
- **Environment:** the same as `RUSTGUAC_SCOPE`, `RUSTGUAC_FOLDER`, `RUSTGUAC_ENTRY`, `RUSTGUAC_PROTOCOL`, `RUSTGUAC_SESSION_TYPE`, `RUSTGUAC_HOSTNAME`, `RUSTGUAC_PORT` and `RUSTGUAC_USER`, plus `PATH`, `LANG` and `HOME`. Nothing else of rustguac's environment is passed on (it holds secrets such as `VAULT_SECRET_ID`), so a script that needs an API token reads it from a file of its own.
- It runs as the `rustguac` user, in its own process group, from the scripts directory.

### What it decides

- **Exit 0:** the connection goes ahead.
- **Anything else:** the connection fails with `pre-connect script "power-on.sh" failed (exit N): <last line of stderr>`, so write a reason for the user to stderr. The whole stderr goes to rustguac's log.
- **Still running after `pre_connect_timeout_secs`** (default 120): the script and everything it started are killed, and the connection fails.

The connection waits for the script, so a script that starts a VM should also wait until it answers (see below) rather than sleep a fixed time.

### Example: start a Proxmox VM

```bash
#!/bin/bash
# /opt/rustguac/pre-connect/power-on.sh
# Starts the VM named after the entry and waits until its RDP or SSH port answers.
set -euo pipefail
PVE=https://pve.example.com:8006
TOKEN=$(cat /etc/rustguac-pre-connect/pve-token)   # PVEAPIToken=user@pve!rustguac=...
VMID=$(case "$RUSTGUAC_ENTRY" in win11) echo 101 ;; build01) echo 102 ;; *) echo "no VM for $RUSTGUAC_ENTRY" >&2; exit 2 ;; esac)
NODE=pve1

status=$(curl -fsS -H "Authorization: $TOKEN" "$PVE/api2/json/nodes/$NODE/qemu/$VMID/status/current" | jq -r .data.status)
if [ "$status" != running ]; then
    curl -fsS -X POST -H "Authorization: $TOKEN" "$PVE/api2/json/nodes/$NODE/qemu/$VMID/status/start" >/dev/null
fi
for _ in $(seq 1 90); do
    if timeout 1 bash -c "</dev/tcp/$RUSTGUAC_HOSTNAME/$RUSTGUAC_PORT" 2>/dev/null; then exit 0; fi
    sleep 1
done
echo "VM $VMID started but $RUSTGUAC_HOSTNAME:$RUSTGUAC_PORT is not answering yet, try again in a minute" >&2
exit 1
```

## RDP Kerberos NLA Authentication

rustguac includes a patched guacd with Kerberos NLA (Network Level Authentication) support. This allows RDP connections to authenticate using Kerberos instead of NTLM, which is important as Microsoft is phasing out NTLM.

### Background

Windows NLA (Network Level Authentication) normally negotiates the authentication protocol. By default, this typically uses NTLM. Microsoft has announced a multi-phase NTLM deprecation:

- **Phase 1** (current): Auditing and awareness
- **Phase 2** (H2 2026): New Kerberos features, NTLMv1 blocked by default
- **Phase 3** (future): NTLM disabled by default

AD accounts in the **Protected Users** security group already cannot use NTLM at all. The `auth_pkg` setting forces Kerberos for NLA, ensuring compatibility as NTLM is deprecated and enabling connections to Protected Users accounts.

### How it works

FreeRDP does not implement its own Kerberos stack. The chain is:

```
guacd -> libfreerdp3 -> libwinpr3 (SSPI/Negotiate) -> libgssapi_krb5 -> libkrb5 (MIT Kerberos)
```

FreeRDP's WinPR layer implements Windows SSPI on top of the system's MIT Kerberos libraries. This means it reads `/etc/krb5.conf`, uses the system credential cache, and respects `KRB5_CONFIG` and `KRB5_TRACE` environment variables. Username and password are still required — Kerberos replaces the wire authentication protocol (NTLM -> Kerberos), not the credential input.

### Per-entry configuration

These settings are configured per connections entry in the admin UI:

| Setting | Values | Description |
|---------|--------|-------------|
| **NLA Auth Package** | `(default)`, `ntlm`, `kerberos` | Force a specific NLA authentication method. Default lets the client and server negotiate. |
| **KDC URL** | URL | KDC or KDC Proxy URL. Overrides DNS SRV and krb5.conf for KDC discovery. |
| **Prompt for credentials** | checkbox | Prompt users for username/password/domain at connect time. |
| **Connect without a password** | checkbox | Connect with the entry's username and no password, without prompting, for an account that has none, such as a shared kiosk or guest login. Windows refuses network logons to accounts with a blank password unless the policy "Accounts: Limit local account use of blank passwords to console logon only" is disabled. |

### System prerequisites

#### Packages

On Debian 13, the Kerberos runtime libraries (`libkrb5-3`, `libgssapi-krb5-2`) are already installed as dependencies of FreeRDP 3 (`libwinpr3-3`). No extra packages are required for Kerberos to work.

For **testing and debugging**, install the Kerberos user tools:

```bash
apt install krb5-user
```

This provides `kinit`, `klist`, and `kdestroy`, and creates `/etc/krb5.conf` during installation.

#### Network requirements

| Port | Direction | Purpose |
|------|-----------|---------|
| TCP 88 | guacd -> Domain Controller | Kerberos AS-REQ/TGS-REQ |
| TCP 443 | guacd -> KDC Proxy | HTTPS KDC Proxy tunnel (only if using `kdc-url`) |
| TCP 3389 | guacd -> RDP target | RDP connection |

If using a **KDC Proxy URL** (`kdc-url`), direct access to port 88 is not needed. The KDC Proxy protocol tunnels Kerberos messages over HTTPS, making it ideal for environments where the guacd server is on a different network than the domain controller.

#### Time synchronisation

Kerberos has a default clock skew tolerance of **5 minutes**. Ensure NTP is configured on the rustguac server:

```bash
timedatectl status   # verify time is synced
```

#### DNS requirements

**The RDP target hostname MUST be a fully-qualified domain name (FQDN).** Kerberos constructs a service principal name (`TERMSRV/server.example.com@REALM`) from the hostname. Using IP addresses or NetBIOS short names will cause Kerberos ticket acquisition to fail.

For automatic KDC discovery (without `kdc-url` or `krb5.conf`), the domain needs DNS SRV records:

```
_kerberos._tcp.EXAMPLE.COM.  SRV  0 0 88  dc1.example.com.
```

The guacd server itself does not need to be domain-joined — it only needs network access to the KDC.

### KDC discovery: three options

FreeRDP/libkrb5 finds the KDC in this order of priority:

**Option 1: KDC Proxy URL (simplest for remote networks)**

Set the **KDC URL** field on the connections entry to your KDC Proxy endpoint (e.g., `https://dc.example.com/KdcProxy`). This bypasses DNS SRV and krb5.conf entirely. Windows Server's KDC Proxy Service can serve this role.

**Option 2: DNS SRV records (simplest for on-network)**

If the guacd server uses the domain's DNS servers and `_kerberos._tcp.REALM` SRV records exist, Kerberos will discover the KDC automatically. No configuration needed on the guacd host.

**Option 3: /etc/krb5.conf (explicit configuration)**

If DNS SRV records are not available and you're not using a KDC proxy, create `/etc/krb5.conf`:

```ini
[libdefaults]
    default_realm = EXAMPLE.COM
    dns_lookup_kdc = false
    dns_lookup_realm = false
    udp_preference_limit = 1

[realms]
    EXAMPLE.COM = {
        kdc = tcp/dc1.example.com
        admin_server = dc1.example.com
    }
    example.com = {
        kdc = tcp/dc1.example.com
        admin_server = dc1.example.com
    }

[domain_realm]
    .example.com = EXAMPLE.COM
    example.com = EXAMPLE.COM
```

Important notes for krb5.conf:

- **Define realms in both uppercase AND lowercase** — GSSAPI on Linux is case-sensitive (unlike Windows)
- **Use `tcp/` prefix** for KDC entries to force TCP transport (avoids UDP response size issues)
- **A broken krb5.conf is worse than none** — if krb5.conf points to unreachable KDCs, FreeRDP 3 can **hang indefinitely** during authentication (deadlock in the SSPI/Negotiate layer). Delete or fix any stale krb5.conf.

### Username format

Use **UPN format** for usernames: `user@EXAMPLE.COM` (e.g., `jdoe@CORP.EXAMPLE.COM`). This is more reliable with GSSAPI on Linux than the `DOMAIN\user` format.

The **Domain** field should be the AD domain name (e.g., `EXAMPLE.COM`).

### Example: Kerberos RDP entry

Create an connections entry with:

- **Type**: RDP
- **Hostname**: `fileserver.corp.example.com` (must be FQDN)
- **Port**: 3389
- **Security**: NLA
- **NLA Auth Package**: Kerberos
- **KDC URL**: `https://dc.corp.example.com/KdcProxy` (if KDC is not directly reachable)
- **Prompt for credentials**: checked (users supply their own AD credentials)
- **Domain**: `CORP.EXAMPLE.COM`

When a user connects, they'll be prompted for username, password, and domain. The connection will authenticate via Kerberos NLA to the target.

### guacd patch details

The Kerberos NLA support is provided by patch `002-kerberos-nla.patch`, which adds three connection parameters to guacd's RDP handler:

| Parameter | FreeRDP 3 setting | Description |
|-----------|-------------------|-------------|
| `auth-pkg` | `AuthenticationPackageList` | `kerberos` sets `!ntlm,kerberos`; `ntlm` sets `ntlm,!kerberos`; empty negotiates |
| `kdc-url` | `KerberosKdcUrl` | KDC or KDC Proxy URL — overrides DNS SRV and krb5.conf |
| `kerberos-cache` | `KerberosCache` | Path to a credential cache (ccache) file — advanced use |

This patch is based on the upstream [GUACAMOLE-2057](https://issues.apache.org/jira/browse/GUACAMOLE-2057) work (guacamole-server PR #581), adapted for FreeRDP 3.x on Debian 13. Differences from upstream: dropped the FreeRDP 2 code path, fixed a `guac_strdup()` memory leak, and fixed typos.

### Troubleshooting

**Enable Kerberos tracing** by adding to the rustguac environment file:

```bash
echo 'KRB5_TRACE=/dev/stderr' >> /opt/rustguac/env
sudo systemctl restart rustguac
# View trace output:
journalctl -u rustguac -f
```

**Test Kerberos manually** from the guacd server:

```bash
# Check DNS SRV records
dig SRV _kerberos._tcp.EXAMPLE.COM

# Test obtaining a ticket
kinit user@EXAMPLE.COM
klist

# Test RDP directly with xfreerdp3
xfreerdp3 /v:server.example.com /u:user@EXAMPLE.COM /d:EXAMPLE.COM \
  /auth-pkg-list:'!ntlm,kerberos' /cert:ignore
```

**Common issues:**

| Problem | Cause | Fix |
|---------|-------|-----|
| Connection hangs indefinitely | Broken `/etc/krb5.conf` with unreachable KDC entries | Delete or fix krb5.conf, or use `kdc-url` instead |
| "Authentication failed" | Wrong username format, unreachable KDC, or wrong domain | Use UPN format (`user@REALM`), verify KDC connectivity |
| "Clock skew too great" | Time out of sync by more than 5 minutes | Configure NTP: `timedatectl set-ntp true` |
| Kerberos fails, no NTLM fallback | `auth-pkg` set to `kerberos` disables NTLM | Fix Kerberos setup, or use default (negotiate) to allow fallback |
| "Cannot resolve host" / SPN failure | RDP hostname is an IP or short name | Use FQDN (e.g., `server.example.com` not `server` or `10.0.1.5`) |
| TGT succeeds but TGS fails | SPN mismatch — hostname doesn't match AD computer object | Verify the hostname matches the AD computer account's DNS name |

---

## Drive / File Transfer / LUKS Encryption

rustguac supports file transfer for RDP and SSH sessions.

### RDP drive redirection

When drive is enabled, each RDP session gets a per-session directory under `drive_path`. guacd mounts this as a virtual drive visible in the remote Windows session (e.g., "Shared Drive" in Explorer).

- Files are **temporary** — the session directory is deleted when the session ends (configurable)
- The drive appears as a network drive in the Windows session
- Upload and download can be independently enabled/disabled

```toml
[drive]
enabled = true
drive_path = "/mnt/rustguac-drives"
drive_name = "Shared Drive"
allow_download = true
allow_upload = true
cleanup_on_close = true
retention_secs = 0

[rdp]
allow_printing = false
printing_method = "download" # or "trigger_print" to open the browser's local print dialog
```

#### Cleanup behaviour

| Setting | Default | What it does |
|---------|---------|-------------|
| `cleanup_on_close` | `true` | Whether to remove the per-session drive directory when the session ends. Set to `false` to leave files on disk (still scoped to the per-session UUID subdirectory under `drive_path`). |
| `retention_secs` | `0` | When `cleanup_on_close = true`, how long to wait after session end before removing the directory. `0` removes immediately. **Has no effect when `cleanup_on_close = false`** — without cleanup the retention timer never starts. |

Each session gets its own subdirectory under `drive_path` named with the session UUID, so files do not persist *across* sessions even with `cleanup_on_close = false`. Cross-session persistence (a "personal drive" model) is not currently supported; the flag only controls whether the on-disk artefacts of a finished session linger.

### SSH SFTP

For SSH sessions, SFTP file transfer happens directly between the browser and the target SSH server via guacd. No files are stored on the rustguac server.

### LUKS encryption

For RDP drive storage, the `drive_path` can be backed by a LUKS-encrypted volume. The encryption key is stored in Vault and the volume is only unlocked while rustguac is running.

```toml
[drive]
enabled = true
drive_path = "/mnt/rustguac-drives"
luks_device = "/opt/rustguac/drives.luks"
luks_name = "rustguac-drives"
luks_key_path = "rustguac/luks-key"
```

#### LUKS lifecycle

On startup:
1. Read encryption key from Vault KV
2. Open LUKS container via `sudo cryptsetup open --type luks --key-file=-`
3. Mount the mapped device at `drive_path`
4. Set ownership to the rustguac user

On shutdown:
1. Unmount the volume
2. Close the LUKS container via `sudo cryptsetup close`

The key is passed to cryptsetup via stdin — never on the command line or written to disk.

#### Setup

Run the interactive setup script:

```bash
sudo /opt/rustguac/bin/drive-setup.sh
```

This creates the LUKS container file, generates a random encryption key, stores the key in Vault, and configures the necessary sudoers rules.

#### Sudoers rules

The rustguac user needs specific sudo permissions for LUKS operations. These are installed automatically, in `/etc/sudoers.d/rustguac-drive`:

```
rustguac ALL=(root) NOPASSWD: /usr/sbin/cryptsetup open --type luks --key-file=- <device> <name>
rustguac ALL=(root) NOPASSWD: /usr/sbin/cryptsetup close <name>
rustguac ALL=(root) NOPASSWD: /usr/bin/mount -o nosuid\,nodev\,noexec /dev/mapper/<name> <mount_point>
rustguac ALL=(root) NOPASSWD: /usr/bin/umount <mount_point>
rustguac ALL=(root) NOPASSWD: /usr/bin/chown -h <uid>\:<gid> <mount_point>
```

`<uid>` and `<gid>` are the rustguac user's numeric ids (`id -u rustguac`, `id -g rustguac`). Every rule is an exact command. Never use a wildcard (`*`) in one: in sudoers a wildcard also matches spaces, so a rule like `chown *:* <mount_point>` lets the rustguac user add any file to the command and take ownership of it, which makes it root. drive-setup.sh from before 1.17.4 installed such a rule; upgrading the package rewrites it. The LUKS container file is owned by root, since only `sudo cryptsetup` opens it. `mount` and `chown` follow symlinks, so the mount point must sit in directories owned by root that other users can't write (the default `/mnt/rustguac-drives` does); rustguac refuses to mount anywhere else. If you wrote these rules by hand in a file other than `/etc/sudoers.d/rustguac-drive`, replace them with the ones above when upgrading to 1.17.4: the mount command now passes `-o nosuid,nodev,noexec`, which older rules don't allow.

---

## HAProxy Reverse Proxy

An example HAProxy configuration is provided in `haproxy.example.cfg`. This is the recommended production deployment pattern.

For nginx, Caddy, Apache, and Traefik setups, see [reverse-proxies.md](reverse-proxies.md) — and note the `%2F` gotcha documented there if you run into 404s on nested subfolders.

### Features

- **TLS termination** at HAProxy with modern ciphersuites (TLS 1.2+, ECDHE)
- **HTTP to HTTPS redirect**
- **X-Forwarded-For handling** — strips incoming headers and adds the real client IP
- **WebSocket support** — `timeout tunnel 8h` for long-lived sessions, and `h2-workaround-bogus-websocket-clients` to keep WebSockets on HTTP/1.1 (without it, Firefox sessions drop when HTTP/2 is on; see [reverse-proxies.md](reverse-proxies.md#websockets-over-http2))
- **Health checks** against `/api/health`
- **Slowloris protection** — `timeout http-request 10s`
- **HSTS header** — `max-age=31536000; includeSubDomains`

### Minimal example

```
frontend https
    bind *:443 ssl crt /etc/ssl/private/rustguac.pem alpn h2,http/1.1
    bind *:80
    http-request redirect scheme https unless { ssl_fc }
    http-request del-header X-Forwarded-For
    option forwardfor
    default_backend rustguac

backend rustguac
    option httpchk GET /api/health
    server rustguac 127.0.0.1:8089 ssl verify none check inter 30s
```

rustguac must trust HAProxy's IP:

```toml
trusted_proxies = ["127.0.0.1/32"]
```

### Double TLS

In the default configuration, traffic is encrypted twice on the loopback:
1. HAProxy terminates the client's TLS connection
2. HAProxy connects to rustguac over TLS (rustguac's own self-signed cert)

This is belt-and-suspenders for environments where even loopback traffic should be encrypted.

---

## Knocknoc Zero-Trust Access

[Knocknoc](https://knocknoc.io) provides identity-aware network access control. The integration works at the HAProxy layer: knocknoc-agent dynamically adds and removes client IPs to HAProxy ACLs via the admin socket.

### How it works

1. User authenticates through Knocknoc (SSO, MFA, etc.)
2. knocknoc-agent adds the user's IP to HAProxy ACL #600 via the admin socket
3. HAProxy allows access to the login page (`/` path only)
4. User logs in via OIDC (rustguac's own auth layer)
5. When the Knocknoc session expires, the IP is removed from the ACL

### What is gated

Only the front page (`/`) is gated behind Knocknoc. All other paths pass through to rustguac's own authentication:

- `/api/*` — API key or OIDC session auth
- `/auth/*` — OIDC login/callback flow
- `/ws/*` — WebSocket connections (session auth)
- `/share/*` — Share links (share token auth)

This ensures OIDC callbacks and share links work even when the user hasn't authenticated through Knocknoc, while hiding the login UI from scanners and bots.

### HAProxy configuration

```
# Admin socket for knocknoc-agent
stats socket /run/haproxy/admin.sock mode 0660 level admin

# Dynamic ACL (ACL ID 600 must match Knocknoc config)
acl knoc_rustguac src -u 600
acl is_root path /

# Gate only the front page
use_backend rustguac if is_rustguac is_root knoc_rustguac
use_backend denied   if is_rustguac is_root
use_backend rustguac if is_rustguac
```

### Verifying ACL state

```bash
echo "show acl #600" | socat stdio /run/haproxy/admin.sock
```
